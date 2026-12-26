//! Audit tip anchoring (phase 47).
//!
//! The hash chain shows any change *inside* a node's audit log, but not that
//! its newest entries were cut off: a shorter chain still verifies. What
//! exposes that is a copy of the tip kept somewhere the node cannot rewrite.
//! Here that is the rest of the cluster:
//!
//! * Every `audit_anchor_interval_secs`, a node whose log has grown proposes
//!   [`Command::AnchorAudit`](crate::statemachine::Command::AnchorAudit) with
//!   its chain's first hash (which chain it is), its length and its tip. An
//!   idle node proposes nothing, so an idle cluster adds nothing to the log.
//! * Every node applies it to `sys/audit-anchor/<node>`, so every node holds
//!   every node's latest anchor, and snapshots carry them.
//! * Before anchoring, a node checks its own log against the anchor the
//!   cluster holds for it. Shorter than the anchored length, or a different
//!   entry at that position, is a **mismatch**: the node reports it (error
//!   log, `/readyz` not ready, `sentinel_audit_anchor_mismatch` = 1) and stops
//!   anchoring, so the evidence stays as it is.
//!
//! A node that starts a new log (a new data directory, or a log moved aside)
//! has a new first entry, so it is a new chain, not a mismatch: its next
//! anchor replaces the old one, and every node records in its own audit log
//! that node N's log started over, with the old chain's length and tip. So a
//! log that is deleted outright is not silent either.
//!
//! What this cannot show: entries cut off after the last anchor (at most one
//! interval's worth), and a whole cluster rewritten together.

use std::sync::Mutex as StdMutex;
use std::time::Duration;

use sentinel_audit::AuditChain;
use sentinel_storage::{Storage, StorageError};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

use crate::state::AppState;
use crate::statemachine::Command;

/// Storage keys of the anchors: this prefix and the node id.
pub const ANCHOR_PREFIX: &str = "sys/audit-anchor/";

/// One node's audit tip, as the cluster holds it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Anchor {
    pub node: u64,
    /// Hash of the chain's first entry: which chain this is.
    pub genesis: [u8; 32],
    /// How many entries the chain had.
    pub length: u64,
    /// Hash of its last entry.
    pub tip: [u8; 32],
}

impl Anchor {
    /// The anchor for `node`'s chain as it is now (`None` while it is empty).
    pub fn of(node: u64, chain: &AuditChain) -> Option<Self> {
        Some(Self {
            node,
            genesis: chain.genesis()?,
            length: chain.len(),
            tip: chain.tip_hash(),
        })
    }
}

pub fn key(node: u64) -> String {
    format!("{ANCHOR_PREFIX}{node}")
}

fn encode(anchor: &Anchor) -> Vec<u8> {
    serde_json::to_vec(anchor).expect("an anchor always serializes")
}

fn decode(bytes: &[u8]) -> Option<Anchor> {
    serde_json::from_slice(bytes).ok()
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The anchor held for `node`, if any. A value that does not parse is
/// treated as none (it can only come from a newer version).
pub async fn load(storage: &dyn Storage, node: u64) -> Result<Option<Anchor>, StorageError> {
    match storage.get(&key(node)).await {
        Ok(bytes) => Ok(decode(&bytes)),
        Err(StorageError::NotFound(_)) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Every anchor held, in node order.
pub async fn load_all(storage: &dyn Storage) -> Result<Vec<Anchor>, StorageError> {
    let mut out = Vec::new();
    for k in storage.list(ANCHOR_PREFIX).await? {
        if let Ok(bytes) = storage.get(&k).await
            && let Some(a) = decode(&bytes)
        {
            out.push(a);
        }
    }
    out.sort_by_key(|a| a.node);
    Ok(out)
}

/// Applies a committed anchor (every node does the same, from storage
/// alone, so all agree). The same chain only ever moves forward: a shorter
/// anchor of it is kept out, and noted. A different chain replaces the old
/// one, and that is noted, with the old chain's length and tip.
pub(crate) async fn apply(
    storage: &dyn Storage,
    audit: &Mutex<AuditChain>,
    anchor: &Anchor,
    index: u64,
) -> Result<(), StorageError> {
    match load(storage, anchor.node).await? {
        Some(old) if old.genesis == anchor.genesis && anchor.length < old.length => {
            audit.lock().await.append(format!(
                "audit anchor from node {} (log index {index}) is shorter than the one held ({} < {} entries) and was not taken: that node's audit log may have been cut",
                anchor.node, anchor.length, old.length
            ));
            return Ok(());
        }
        Some(old) if old.genesis != anchor.genesis => {
            audit.lock().await.append(format!(
                "audit log of node {} started over (log index {index}): its previous log had {} entries, tip {}",
                anchor.node,
                old.length,
                hex(&old.tip)
            ));
        }
        _ => {}
    }
    storage.put(&key(anchor.node), encode(anchor)).await
}

/// What is wrong with `chain` given the anchor the cluster holds for it, if
/// anything. A different chain (another first entry) is not a mismatch.
pub fn check(chain: &AuditChain, held: &Anchor) -> Option<String> {
    if chain.genesis() != Some(held.genesis) {
        return None;
    }
    let have = chain.len();
    if have < held.length {
        return Some(format!(
            "the audit log has {have} entries but the cluster holds an anchor for {}: its newest entries were removed",
            held.length
        ));
    }
    let at = held.length.saturating_sub(1);
    match chain.hash_at(at) {
        Ok(Some(hash)) if hash == held.tip => None,
        Ok(_) => Some(format!(
            "entry {at} of the audit log differs from the anchor the cluster holds: the log was rewritten"
        )),
        Err(e) => Some(format!(
            "entry {at} of the audit log, which the cluster holds an anchor for, cannot be read back: {e}"
        )),
    }
}

/// This node's anchoring state, for `/readyz`, `/metrics` and the admin route.
#[derive(Debug, Default)]
pub struct AnchorStatus {
    mismatch: StdMutex<Option<String>>,
}

impl AnchorStatus {
    pub fn mismatch(&self) -> Option<String> {
        self.mismatch.lock().unwrap().clone()
    }

    fn set(&self, problem: Option<String>) {
        *self.mismatch.lock().unwrap() = problem;
    }
}

/// One round: check this node's log against its anchor, then anchor the
/// current tip if the log has grown. Returns the anchor proposed, if any.
pub async fn run_once(state: &AppState) -> Option<Anchor> {
    let node = state.raft.node_id();
    let held = match load(&*state.storage, node).await {
        Ok(held) => held,
        Err(e) => {
            tracing::warn!(error = %e, "cannot read this node's audit anchor");
            return None;
        }
    };
    let (problem, current) = {
        let chain = state.audit.lock().await;
        (
            held.as_ref().and_then(|h| check(&chain, h)),
            Anchor::of(node, &chain),
        )
    };
    if let Some(problem) = problem {
        if state.audit_anchor.mismatch().is_none() {
            tracing::error!(%problem, "this node's audit log does not match the anchor the cluster holds for it");
        }
        state.audit_anchor.set(Some(problem));
        // Anchoring now would only record the damage as the new normal.
        return None;
    }
    state.audit_anchor.set(None);
    let current = current?;
    if held
        .as_ref()
        .is_some_and(|h| h.genesis == current.genesis && h.length >= current.length)
    {
        return None; // nothing new since the last anchor
    }
    let command = Command::AnchorAudit {
        anchor: current.clone(),
    };
    match crate::forward::propose(state, command.encode(), state.commit_timeout).await {
        Ok(_) => Some(current),
        Err(e) => {
            // No leader, or no majority: the next round tries again.
            tracing::debug!(error = %e, "could not anchor the audit tip this round");
            None
        }
    }
}

/// Runs [`run_once`] every `interval`, starting one interval after start-up.
pub fn spawn(state: AppState, interval: Duration) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(interval);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        tick.tick().await; // the first tick is immediate
        loop {
            tick.tick().await;
            run_once(&state).await;
        }
    });
}

/// `GET /sys/audit-anchors` (admins): every anchor the cluster holds, as this
/// node has applied them, and whether this node's own log matches its own.
pub async fn list_anchors(
    axum::extract::State(state): axum::extract::State<AppState>,
) -> Result<axum::Json<serde_json::Value>, crate::errors::AppError> {
    let anchors: Vec<serde_json::Value> = load_all(&*state.storage)
        .await?
        .into_iter()
        .map(|a| {
            serde_json::json!({
                "node": a.node,
                "genesis": hex(&a.genesis),
                "length": a.length,
                "tip": hex(&a.tip),
            })
        })
        .collect();
    Ok(axum::Json(serde_json::json!({
        "node": state.raft.node_id(),
        "anchors": anchors,
        "mismatch": state.audit_anchor.mismatch(),
    })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::test_support::unsealed_state;
    use std::sync::Arc;

    fn chain_of(n: usize) -> AuditChain {
        let mut c = AuditChain::new();
        for i in 0..n {
            c.append(format!("event {i}"));
        }
        c
    }

    #[test]
    fn a_log_cut_short_or_rewritten_is_a_mismatch_and_a_new_log_is_not() {
        let full = chain_of(10);
        let held = Anchor::of(1, &AuditChain::from_entries(full.entries()[..6].to_vec())).unwrap();
        assert_eq!(
            Anchor::of(1, &chain_of(0)),
            None,
            "an empty log has no anchor"
        );
        assert_eq!(held.length, 6);
        // Grown since: fine.
        assert_eq!(check(&full, &held), None);
        assert_eq!(
            check(
                &AuditChain::from_entries(full.entries()[..6].to_vec()),
                &held
            ),
            None
        );
        // Cut back below the anchor.
        let cut = AuditChain::from_entries(full.entries()[..4].to_vec());
        assert!(check(&cut, &held).unwrap().contains("removed"));
        // Cut and rebuilt with other entries (the chain still verifies).
        let mut rewritten = AuditChain::from_entries(full.entries()[..5].to_vec());
        rewritten.append("something else");
        rewritten.append("and more");
        rewritten.verify().unwrap();
        assert!(check(&rewritten, &held).unwrap().contains("rewritten"));
        // Another chain altogether (another first entry): not this check's
        // business; applying its anchor records that it started over.
        std::thread::sleep(std::time::Duration::from_millis(2));
        let other = chain_of(2);
        if other.entries()[0].hash != full.entries()[0].hash {
            assert_eq!(check(&other, &held), None);
        }
    }

    /// The same with a log on disk whose anchored entry is not in memory any
    /// more.
    #[test]
    fn an_anchor_far_back_is_checked_against_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let (mut chain, _) = sentinel_audit::open_persistent(&path).unwrap();
        for i in 0..500 {
            let _ = chain.append_deferred(format!("event {i}"));
        }
        let held = Anchor::of(1, &chain).unwrap();
        for i in 500..3000 {
            let _ = chain.append_deferred(format!("event {i}"));
        }
        assert!(chain.entries()[0].index > held.length);
        assert_eq!(check(&chain, &held), None);
        let wrong = Anchor {
            tip: [7; 32],
            ..held.clone()
        };
        assert!(check(&chain, &wrong).unwrap().contains("rewritten"));
        std::fs::write(&path, "").unwrap();
        assert!(check(&chain, &held).unwrap().contains("cannot be read"));
    }

    fn anchor(node: u64, genesis: u8, length: u64, tip: u8) -> Anchor {
        Anchor {
            node,
            genesis: [genesis; 32],
            length,
            tip: [tip; 32],
        }
    }

    #[tokio::test]
    async fn the_same_chain_only_moves_forward_and_a_new_chain_is_recorded() {
        let (state, _dir) = unsealed_state().await;
        let s = &*state.storage;
        let audit = &state.audit;
        apply(s, audit, &anchor(2, 1, 5, 9), 10).await.unwrap();
        apply(s, audit, &anchor(2, 1, 8, 7), 11).await.unwrap();
        assert_eq!(load(s, 2).await.unwrap(), Some(anchor(2, 1, 8, 7)));
        // Shorter, same chain: kept out, and noted.
        apply(s, audit, &anchor(2, 1, 3, 3), 12).await.unwrap();
        assert_eq!(load(s, 2).await.unwrap(), Some(anchor(2, 1, 8, 7)));
        let noted = |needle: &'static str| {
            let audit = audit.clone();
            async move {
                audit
                    .lock()
                    .await
                    .entries()
                    .iter()
                    .any(|e| e.event.contains(needle))
            }
        };
        assert!(noted("is shorter than the one held (3 < 8 entries)").await);
        // A new chain replaces it, with the old one's length and tip noted.
        apply(s, audit, &anchor(2, 4, 1, 4), 13).await.unwrap();
        assert_eq!(load(s, 2).await.unwrap(), Some(anchor(2, 4, 1, 4)));
        assert!(noted("audit log of node 2 started over (log index 13): its previous log had 8 entries, tip 0707").await);
        // Other nodes are separate; all are listed in node order.
        apply(s, audit, &anchor(1, 1, 2, 2), 14).await.unwrap();
        let all = load_all(s).await.unwrap();
        assert_eq!(all.iter().map(|a| a.node).collect::<Vec<_>>(), vec![1, 2]);
    }

    async fn wait_applied_anchor(state: &AppState, length: u64) {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let held = load(&*state.storage, 1).await.unwrap();
                if held.is_some_and(|h| h.length >= length) {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the anchor is applied");
    }

    #[tokio::test]
    async fn a_node_anchors_only_when_its_log_grew_and_reports_a_log_cut_short() {
        let (state, _dir) = unsealed_state().await;
        for i in 0..5 {
            state.audit.lock().await.append(format!("event {i}"));
        }
        let first = run_once(&state).await.expect("anchors its tip");
        assert_eq!(first.length, 5);
        wait_applied_anchor(&state, 5).await;
        assert_eq!(
            run_once(&state).await,
            None,
            "nothing new, nothing proposed"
        );

        state.audit.lock().await.append("event 5");
        let second = run_once(&state).await.expect("grew, so anchors again");
        assert_eq!(second.length, 6);
        wait_applied_anchor(&state, 6).await;

        // Someone cuts the newest entries off the log (and restarts the node).
        let kept = state.audit.lock().await.entries()[..3].to_vec();
        *state.audit.lock().await = AuditChain::from_entries(kept);
        assert_eq!(run_once(&state).await, None, "no anchor over the damage");
        assert!(state.audit_anchor.mismatch().unwrap().contains("removed"));
        assert_eq!(
            load(&*state.storage, 1).await.unwrap().unwrap().length,
            6,
            "the evidence stays"
        );
        // Not ready, and the metric says why.
        let resp = crate::handlers::ops::readyz(axum::extract::State(state.clone())).await;
        assert_eq!(resp.status(), axum::http::StatusCode::SERVICE_UNAVAILABLE);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        assert!(String::from_utf8_lossy(&body).contains("does not match the anchor"));
        let resp = crate::handlers::ops::metrics(axum::extract::State(state.clone())).await;
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        assert!(String::from_utf8_lossy(&body).contains("sentinel_audit_anchor_mismatch 1"));
    }

    #[tokio::test]
    async fn a_log_that_starts_over_is_anchored_anew_and_recorded() {
        let (state, _dir) = unsealed_state().await;
        state.audit.lock().await.append("old life");
        run_once(&state).await.expect("anchored");
        wait_applied_anchor(&state, 1).await;
        let old_genesis = load(&*state.storage, 1).await.unwrap().unwrap().genesis;

        // A new log (the old file moved aside): a different first entry.
        tokio::time::sleep(Duration::from_millis(5)).await;
        let mut fresh = AuditChain::new();
        fresh.append("new life");
        assert_ne!(fresh.entries()[0].hash, old_genesis);
        *state.audit.lock().await = fresh;
        run_once(&state).await.expect("a new chain is anchored");
        tokio::time::timeout(Duration::from_secs(5), async {
            while load(&*state.storage, 1).await.unwrap().unwrap().genesis == old_genesis {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(state.audit_anchor.mismatch(), None);
        assert!(
            state
                .audit
                .lock()
                .await
                .entries()
                .iter()
                .any(|e| e.event.contains("audit log of node 1 started over")),
            "the restart is on the record"
        );
    }

    #[tokio::test]
    async fn anchors_travel_in_snapshots_and_older_images_leave_them_alone() {
        use crate::snapshot::{build_image, decode_image, restore_image};
        let (a, _d1) = unsealed_state().await;
        let audit = Arc::new(Mutex::new(AuditChain::new()));
        apply(&*a.storage, &audit, &anchor(3, 1, 4, 4), 1)
            .await
            .unwrap();
        let image = decode_image(&build_image(&*a.storage, 1 << 20).await.unwrap()).unwrap();
        assert_eq!(image.anchors.len(), 1);
        assert!(!image.anchors_unknown);

        let (b, _d2) = unsealed_state().await;
        apply(&*b.storage, &audit, &anchor(9, 1, 1, 1), 1)
            .await
            .unwrap();
        restore_image(&*b.storage, &image).await.unwrap();
        let held: Vec<u64> = load_all(&*b.storage)
            .await
            .unwrap()
            .iter()
            .map(|x| x.node)
            .collect();
        assert_eq!(held, vec![3], "exactly the image's anchors");

        // An image from before phase 47 says nothing about anchors.
        let mut older = image.clone();
        older.anchors.clear();
        older.anchors_unknown = true;
        restore_image(&*b.storage, &older).await.unwrap();
        assert_eq!(load_all(&*b.storage).await.unwrap().len(), 1);

        // An image may not smuggle another key in as an anchor.
        let mut bad = image;
        bad.anchors = vec![("sys/applied-index".into(), vec![0; 8])];
        let bytes = crate::snapshot::encode_image(&bad, 1 << 20).unwrap();
        assert!(decode_image(&bytes).is_err());
    }
}
