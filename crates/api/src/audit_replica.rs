//! Copies of the other nodes' audit logs (phase 55).
//!
//! Anchoring (phase 47) and checkpoints (phase 54) show that a node's log was
//! cut or rewritten, but if a node's disk is lost, its log is gone with it.
//! Here every node keeps a copy of every other node's log:
//!
//! * Every `audit_replication_interval_secs`, a node asks each peer for the
//!   entries of its log it does not have yet (`GET /raft/audit-log`, peers
//!   only), starting one entry back, at the last one it already holds.
//! * It appends them to `<audit_path>.replicas/node-<id>.jsonl`, in the same
//!   format as the node's own log, so `sentinel-cli verify` and `audit merge`
//!   read a copy like the original, and a copy can stand in for a lost log.
//! * Before writing, it checks: the first entry sent is the one it already
//!   holds (else the peer's log was rewritten), the rest continue the chain
//!   from there, entry by entry (hashes recomputed), and the copy agrees with
//!   the anchor the cluster holds for that peer. A peer whose log is shorter
//!   than the copy has had entries removed.
//! * On any of these, the copy is left exactly as it is: it is the evidence.
//!   The node logs and audits the problem (once per new problem), reports it
//!   in `GET /sys/audit-replicas` and `sentinel_audit_replica_problems`, and
//!   tries again the next round.
//! * A peer that starts a new log (another first entry) is not a problem:
//!   the old copy is kept as `node-<id>.<n>.jsonl` and a new one starts.
//!
//! What a copy cannot hold: the entries a node wrote since the last round
//! before it was lost.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex as StdMutex;
use std::time::Duration;

use sentinel_audit::{AuditEntry, GENESIS_HASH, parse_log, verify_extends};
use serde::{Deserialize, Serialize};

use crate::audit_anchor::hex;
use crate::state::AppState;

/// The most entries one request returns.
pub const MAX_PAGE: u64 = 1000;

/// One piece of a node's audit log, as `GET /raft/audit-log` returns it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditPage {
    pub node: u64,
    /// Hash of the log's first entry (`None` while it is empty).
    pub genesis: Option<[u8; 32]>,
    /// How many entries the whole log has.
    pub length: u64,
    /// The entries asked for (possibly fewer, never more than [`MAX_PAGE`]).
    pub entries: Vec<AuditEntry>,
}

/// How a node asks a peer for part of its audit log.
#[async_trait::async_trait]
pub trait AuditFetcher: Send + Sync {
    async fn fetch_audit(&self, peer: u64, from: u64, max: u64) -> Result<AuditPage, String>;
}

#[derive(Deserialize)]
pub struct PageQuery {
    #[serde(default)]
    from: u64,
    #[serde(default)]
    max: Option<u64>,
}

/// `GET /raft/audit-log?from=N&max=M` (peers): entries `N..N+M` of this
/// node's own audit log.
pub async fn serve_audit_log(
    axum::extract::State(state): axum::extract::State<AppState>,
    axum::extract::Query(q): axum::extract::Query<PageQuery>,
) -> axum::Json<AuditPage> {
    let max = q.max.unwrap_or(MAX_PAGE).clamp(1, MAX_PAGE);
    let audit = state.audit.lock().await;
    let entries = audit.entries();
    let start = usize::try_from(q.from)
        .unwrap_or(usize::MAX)
        .min(entries.len());
    let end = start.saturating_add(max as usize).min(entries.len());
    axum::Json(AuditPage {
        node: state.raft.node_id(),
        genesis: entries.first().map(|e| e.hash),
        length: entries.len() as u64,
        entries: entries[start..end].to_vec(),
    })
}

/// What this node holds of one peer's log.
#[derive(Debug, Default)]
struct Held {
    /// The hash of every entry copied, in order.
    hashes: Vec<[u8; 32]>,
    /// The last problem reported, if it is not solved yet.
    problem: Option<String>,
    /// Old copies kept because the peer started a new log.
    archived: u32,
    /// Loaded from disk yet (a copy that does not load is left alone).
    loaded: bool,
}

impl Held {
    fn len(&self) -> u64 {
        self.hashes.len() as u64
    }
    fn tip(&self) -> [u8; 32] {
        self.hashes.last().copied().unwrap_or(GENESIS_HASH)
    }
}

/// The copies this node keeps, and what it knows about each.
#[derive(Debug, Default)]
pub struct AuditReplicas {
    /// `None`: replication is off on this node.
    dir: Option<PathBuf>,
    held: StdMutex<BTreeMap<u64, Held>>,
}

impl AuditReplicas {
    pub fn new(dir: PathBuf) -> Self {
        Self {
            dir: Some(dir),
            held: Default::default(),
        }
    }

    pub fn dir(&self) -> Option<&Path> {
        self.dir.as_deref()
    }

    fn path(dir: &Path, peer: u64) -> PathBuf {
        dir.join(format!("node-{peer}.jsonl"))
    }

    /// How many peers' copies have a problem.
    pub fn problems(&self) -> usize {
        self.held
            .lock()
            .unwrap()
            .values()
            .filter(|h| h.problem.is_some())
            .count()
    }

    /// What `GET /sys/audit-replicas` shows.
    pub fn report(&self) -> serde_json::Value {
        let held = self.held.lock().unwrap();
        let copies: Vec<serde_json::Value> = held
            .iter()
            .map(|(node, h)| {
                serde_json::json!({
                    "node": node,
                    "entries": h.len(),
                    "genesis": h.hashes.first().map(|g| hex(g)),
                    "tip": h.hashes.last().map(|t| hex(t)),
                    "archived": h.archived,
                    "problem": h.problem,
                })
            })
            .collect();
        serde_json::json!({
            "enabled": self.dir.is_some(),
            "dir": self.dir.as_ref().map(|d| d.display().to_string()),
            "copies": copies,
        })
    }
}

/// Reads a copy from disk: the hash of every entry. A final record cut short
/// (a crash mid-write) is removed from the file; anything else that does not
/// verify is an error, and the file is left as it is.
fn load(path: &Path) -> Result<Vec<[u8; 32]>, String> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    let parsed = parse_log(&text).map_err(|e| format!("{} does not parse: {e}", path.display()))?;
    verify_extends(GENESIS_HASH, 0, &parsed.entries)
        .map_err(|e| format!("{} does not verify: {e}", path.display()))?;
    if parsed.torn_tail {
        let file = std::fs::OpenOptions::new()
            .write(true)
            .open(path)
            .map_err(|e| format!("cannot open {}: {e}", path.display()))?;
        file.set_len(parsed.good_len as u64)
            .and_then(|()| file.sync_all())
            .map_err(|e| format!("cannot repair {}: {e}", path.display()))?;
    }
    Ok(parsed.entries.iter().map(|e| e.hash).collect())
}

fn append(path: &Path, entries: &[AuditEntry]) -> Result<(), String> {
    if entries.is_empty() {
        return Ok(());
    }
    let mut text = String::new();
    for e in entries {
        text.push_str(&serde_json::to_string(e).expect("an audit entry always serializes"));
        text.push('\n');
    }
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    file.write_all(text.as_bytes())
        .and_then(|()| file.sync_data())
        .map_err(|e| format!("cannot write {}: {e}", path.display()))
}

/// The first free `node-<id>.<n>.jsonl` name, for an old copy.
fn archive(dir: &Path, peer: u64) -> Result<PathBuf, String> {
    for n in 1u32.. {
        let target = dir.join(format!("node-{peer}.{n}.jsonl"));
        if !target.exists() {
            std::fs::rename(AuditReplicas::path(dir, peer), &target)
                .map_err(|e| format!("cannot keep the old copy as {}: {e}", target.display()))?;
            return Ok(target);
        }
    }
    unreachable!("u32 names run out first")
}

/// What one round for one peer did.
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Copied this many new entries (possibly 0).
    Copied(u64),
    /// The peer started a new log; the old copy was kept under this name.
    StartedOver(String),
    /// Something is wrong; the copy was left as it is.
    Problem(String),
    /// The peer did not answer.
    Unreachable(String),
}

/// One round for one peer.
pub async fn sync_peer(state: &AppState, peer: u64) -> Outcome {
    let Some(dir) = state.audit_replicas.dir() else {
        return Outcome::Copied(0);
    };
    let path = AuditReplicas::path(dir, peer);

    // Load the copy once; a copy that does not load is reported every round
    // and never written to.
    let loaded = {
        let mut all = state.audit_replicas.held.lock().unwrap();
        let held = all.entry(peer).or_default();
        let ok = if held.loaded {
            Ok(())
        } else {
            load(&path).map(|hashes| {
                held.hashes = hashes;
                held.loaded = true;
            })
        };
        ok.map(|()| (held.len(), held.tip(), held.hashes.first().copied()))
    };
    let (held_len, held_tip, held_genesis) = match loaded {
        Ok(h) => h,
        Err(e) => {
            return report(state, peer, format!("this node's copy cannot be used: {e}")).await;
        }
    };

    let from = held_len.saturating_sub(1);
    let page = match state.audit_fetcher.fetch_audit(peer, from, MAX_PAGE).await {
        Ok(p) => p,
        Err(e) => return Outcome::Unreachable(e),
    };
    if page.node != peer {
        return report(
            state,
            peer,
            format!(
                "asked node {peer} for its audit log and node {} answered",
                page.node
            ),
        )
        .await;
    }
    let Some(genesis) = page.genesis else {
        return Outcome::Copied(0);
    };

    if let Some(held_genesis) = held_genesis
        && held_genesis != genesis
    {
        // A new log: keep the old copy, start a new one next round.
        let kept = match archive(dir, peer) {
            Ok(p) => p,
            Err(e) => return report(state, peer, e).await,
        };
        let name = kept
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        {
            let mut all = state.audit_replicas.held.lock().unwrap();
            let held = all.entry(peer).or_default();
            held.hashes.clear();
            held.problem = None;
            held.archived += 1;
        }
        state.audit.lock().await.append(format!(
            "audit log of node {peer} started over (its new log begins with {}); this node's copy of the old one ({held_len} entries) was kept as {name}",
            hex(&genesis)
        ));
        return Outcome::StartedOver(name);
    }

    if page.length < held_len {
        return report(
            state,
            peer,
            format!(
                "node {peer}'s audit log has {} entries, fewer than the {held_len} this node copied: entries were removed from its end",
                page.length
            ),
        )
        .await;
    }
    let mut fresh: &[AuditEntry] = &page.entries;
    if held_len > 0 {
        match fresh.first() {
            Some(first) if first.index == from && first.hash == held_tip => fresh = &fresh[1..],
            Some(first) if first.index == from => {
                return report(
                    state,
                    peer,
                    format!(
                        "node {peer}'s entry {from} differs from this node's copy of it: its audit log was rewritten"
                    ),
                )
                .await;
            }
            _ => {
                return report(
                    state,
                    peer,
                    format!("node {peer} did not send entry {from}, which it was asked for"),
                )
                .await;
            }
        }
    }
    if held_len == 0 && fresh.first().map(|e| e.hash) != Some(genesis) {
        return report(
            state,
            peer,
            format!("node {peer} sent a first entry that is not the one it names"),
        )
        .await;
    }
    if let Err(e) = verify_extends(held_tip, held_len, fresh) {
        return report(
            state,
            peer,
            format!("node {peer} sent entries that do not continue its audit log: {e}"),
        )
        .await;
    }

    // The copy must agree with the anchor the cluster holds for this peer,
    // wherever it reaches that far.
    let anchor = crate::audit_anchor::load(&*state.storage, peer)
        .await
        .ok()
        .flatten();
    if let Some(anchor) = anchor
        && anchor.genesis == genesis
    {
        let at = anchor.length.saturating_sub(1);
        let known = {
            let all = state.audit_replicas.held.lock().unwrap();
            all.get(&peer)
                .and_then(|h| h.hashes.get(at as usize).copied())
        }
        .or_else(|| fresh.iter().find(|e| e.index == at).map(|e| e.hash));
        if let Some(hash) = known
            && hash != anchor.tip
        {
            return report(
                state,
                peer,
                format!(
                    "node {peer}'s log as copied has another entry {at} than the anchor the cluster holds for it"
                ),
            )
            .await;
        }
    }

    if let Err(e) = append(&path, fresh) {
        return report(state, peer, e).await;
    }
    let mut all = state.audit_replicas.held.lock().unwrap();
    let held = all.entry(peer).or_default();
    held.hashes.extend(fresh.iter().map(|e| e.hash));
    if held.problem.take().is_some() {
        tracing::info!(peer, "the copy of this peer's audit log is in order again");
    }
    Outcome::Copied(fresh.len() as u64)
}

/// Records a problem with a peer's copy: logged and audited when it is new.
async fn report(state: &AppState, peer: u64, problem: String) -> Outcome {
    let new = {
        let mut all = state.audit_replicas.held.lock().unwrap();
        let held = all.entry(peer).or_default();
        let new = held.problem.as_deref() != Some(problem.as_str());
        held.problem = Some(problem.clone());
        new
    };
    if new {
        tracing::error!(peer, problem = %problem, "the copy of a peer's audit log was left as it is");
        state
            .audit
            .lock()
            .await
            .append(format!("audit log copy of node {peer}: {problem}"));
    }
    Outcome::Problem(problem)
}

/// One round: every other voter.
pub async fn run_once(state: &AppState) {
    let Ok(status) = state.raft.membership().await else {
        return;
    };
    let me = state.raft.node_id();
    for peer in status.membership.all_ids() {
        if peer == me {
            continue;
        }
        // Keep copying while a peer sends full pages, so a long log is caught
        // up in one round rather than a thousand entries per round.
        for _ in 0..1000 {
            match sync_peer(state, peer).await {
                Outcome::Copied(n) if n + 1 >= MAX_PAGE => continue,
                Outcome::StartedOver(_) => continue,
                Outcome::Unreachable(e) => {
                    tracing::debug!(peer, error = %e, "could not reach a peer for its audit log this round");
                    break;
                }
                _ => break,
            }
        }
    }
}

pub fn spawn(state: AppState, interval: Duration) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(interval);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        tick.tick().await;
        loop {
            tick.tick().await;
            run_once(&state).await;
        }
    });
}

/// `GET /sys/audit-replicas` (admins).
pub async fn list_replicas(
    axum::extract::State(state): axum::extract::State<AppState>,
) -> axum::Json<serde_json::Value> {
    let mut report = state.audit_replicas.report();
    report["node"] = state.raft.node_id().into();
    axum::Json(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::test_support::unsealed_state;
    use sentinel_audit::AuditChain;
    use std::sync::Arc;

    /// Serves pages of in-memory logs, the way `serve_audit_log` does.
    #[derive(Default)]
    struct Peers {
        logs: StdMutex<BTreeMap<u64, Vec<AuditEntry>>>,
        /// Answer as this node instead (a misdirected request).
        impostor: StdMutex<Option<u64>>,
    }

    #[async_trait::async_trait]
    impl AuditFetcher for Peers {
        async fn fetch_audit(&self, peer: u64, from: u64, max: u64) -> Result<AuditPage, String> {
            let logs = self.logs.lock().unwrap();
            let entries = logs.get(&peer).ok_or("unreachable")?;
            let start = (from as usize).min(entries.len());
            let end = (start + max as usize).min(entries.len());
            Ok(AuditPage {
                node: self.impostor.lock().unwrap().unwrap_or(peer),
                genesis: entries.first().map(|e| e.hash),
                length: entries.len() as u64,
                entries: entries[start..end].to_vec(),
            })
        }
    }

    fn log(tag: &str, n: usize) -> AuditChain {
        let mut c = AuditChain::new();
        for i in 0..n {
            c.append(format!("{tag} {i}"));
        }
        c
    }

    async fn setup() -> (AppState, tempfile::TempDir, tempfile::TempDir, Arc<Peers>) {
        let (mut state, d) = unsealed_state().await;
        let dir = tempfile::tempdir().unwrap();
        let peers = Arc::new(Peers::default());
        state.audit_replicas = Arc::new(AuditReplicas::new(dir.path().to_path_buf()));
        state.audit_fetcher = peers.clone();
        (state, d, dir, peers)
    }

    fn set(peers: &Peers, node: u64, entries: &[AuditEntry]) {
        peers.logs.lock().unwrap().insert(node, entries.to_vec());
    }

    fn copy_of(dir: &Path, node: u64) -> Vec<AuditEntry> {
        let text = std::fs::read_to_string(AuditReplicas::path(dir, node)).unwrap_or_default();
        parse_log(&text).unwrap().entries
    }

    #[tokio::test]
    async fn a_peers_log_is_copied_a_piece_at_a_time_and_the_copy_verifies() {
        let (state, _d, dir, peers) = setup().await;
        let mut peer = log("two", 5);
        set(&peers, 2, peer.entries());
        assert_eq!(sync_peer(&state, 2).await, Outcome::Copied(5));
        peer.append("two 5");
        peer.append("two 6");
        set(&peers, 2, peer.entries());
        assert_eq!(sync_peer(&state, 2).await, Outcome::Copied(2));
        assert_eq!(sync_peer(&state, 2).await, Outcome::Copied(0));
        let copy = copy_of(dir.path(), 2);
        assert_eq!(copy.len(), 7);
        assert!(AuditChain::from_entries(copy.clone()).verify().is_ok());
        assert_eq!(copy.last().unwrap().hash, peer.tip_hash());
        assert_eq!(state.audit_replicas.problems(), 0);

        // A fresh start of this node reads the copy back and carries on.
        let (mut again, _d2) = unsealed_state().await;
        again.audit_replicas = Arc::new(AuditReplicas::new(dir.path().to_path_buf()));
        again.audit_fetcher = peers.clone();
        peer.append("two 7");
        set(&peers, 2, peer.entries());
        assert_eq!(sync_peer(&again, 2).await, Outcome::Copied(1));
        assert_eq!(copy_of(dir.path(), 2).len(), 8);
    }

    #[tokio::test]
    async fn a_long_log_comes_in_pages_and_a_round_catches_up() {
        let (state, _d, dir, peers) = setup().await;
        let peer = log("two", 2 * MAX_PAGE as usize + 5);
        set(&peers, 2, peer.entries());
        assert_eq!(sync_peer(&state, 2).await, Outcome::Copied(MAX_PAGE));
        assert_eq!(sync_peer(&state, 2).await, Outcome::Copied(MAX_PAGE - 1));
        assert_eq!(sync_peer(&state, 2).await, Outcome::Copied(6));
        assert_eq!(copy_of(dir.path(), 2).len(), peer.entries().len());
    }

    #[tokio::test]
    async fn a_peer_log_rewritten_or_cut_leaves_the_copy_as_it_is_and_is_audited_once() {
        let (state, _d, dir, peers) = setup().await;
        let peer = log("two", 6);
        set(&peers, 2, peer.entries());
        sync_peer(&state, 2).await;
        let before = std::fs::read(AuditReplicas::path(dir.path(), 2)).unwrap();

        // Rewritten from entry 3 on, to the same length: the entry this node
        // holds last differs.
        let mut rewritten = AuditChain::from_entries(peer.entries()[..3].to_vec());
        for i in 3..6 {
            rewritten.append(format!("forged {i}"));
        }
        set(&peers, 2, rewritten.entries());
        let Outcome::Problem(p) = sync_peer(&state, 2).await else {
            panic!("a rewritten log must be a problem");
        };
        assert!(p.contains("rewritten"), "{p}");
        assert_eq!(state.audit_replicas.problems(), 1);
        // Reported again, but audited once.
        sync_peer(&state, 2).await;
        let audited = state
            .audit
            .lock()
            .await
            .entries()
            .iter()
            .filter(|e| e.event.contains("audit log copy of node 2"))
            .count();
        assert_eq!(audited, 1);

        // Cut back.
        set(&peers, 2, &peer.entries()[..4]);
        let Outcome::Problem(p) = sync_peer(&state, 2).await else {
            panic!("a cut log must be a problem");
        };
        assert!(p.contains("removed from its end"), "{p}");
        assert_eq!(
            std::fs::read(AuditReplicas::path(dir.path(), 2)).unwrap(),
            before
        );

        // Back to the real log: in order again.
        set(&peers, 2, peer.entries());
        assert_eq!(sync_peer(&state, 2).await, Outcome::Copied(0));
        assert_eq!(state.audit_replicas.problems(), 0);
    }

    #[tokio::test]
    async fn entries_that_do_not_chain_or_a_wrong_answer_are_refused() {
        let (state, _d, dir, peers) = setup().await;
        let peer = log("two", 3);
        set(&peers, 2, peer.entries());
        sync_peer(&state, 2).await;
        let mut more = log("two", 6).entries().to_vec();
        more[..3].clone_from_slice(peer.entries());
        // Entries 3.. from another chain: entry 2 matches, entry 3 does not link.
        let mut bad = AuditChain::from_entries(peer.entries().to_vec());
        bad.append("two 3");
        let mut tampered = bad.entries().to_vec();
        tampered[3].event = "changed after hashing".into();
        set(&peers, 2, &tampered);
        let Outcome::Problem(p) = sync_peer(&state, 2).await else {
            panic!("a changed entry must be refused");
        };
        assert!(p.contains("do not continue"), "{p}");
        assert_eq!(copy_of(dir.path(), 2).len(), 3);

        set(&peers, 2, bad.entries());
        *peers.impostor.lock().unwrap() = Some(3);
        let Outcome::Problem(p) = sync_peer(&state, 2).await else {
            panic!("an answer from another node must be refused");
        };
        assert!(p.contains("node 3 answered"), "{p}");
        *peers.impostor.lock().unwrap() = None;
        assert_eq!(sync_peer(&state, 2).await, Outcome::Copied(1));
        assert!(matches!(
            sync_peer(&state, 9).await,
            Outcome::Unreachable(_)
        ));
    }

    #[tokio::test]
    async fn a_peer_that_starts_a_new_log_keeps_the_old_copy() {
        let (state, _d, dir, peers) = setup().await;
        set(&peers, 2, log("old", 4).entries());
        sync_peer(&state, 2).await;
        let new = log("new", 2);
        set(&peers, 2, new.entries());
        let Outcome::StartedOver(name) = sync_peer(&state, 2).await else {
            panic!("a new log must start a new copy");
        };
        assert_eq!(name, "node-2.1.jsonl");
        assert_eq!(
            parse_log(&std::fs::read_to_string(dir.path().join(&name)).unwrap())
                .unwrap()
                .entries
                .len(),
            4
        );
        assert_eq!(sync_peer(&state, 2).await, Outcome::Copied(2));
        assert_eq!(copy_of(dir.path(), 2)[0].hash, new.entries()[0].hash);
        assert!(
            state
                .audit
                .lock()
                .await
                .entries()
                .iter()
                .any(|e| e.event.contains("audit log of node 2 started over"))
        );
    }

    #[tokio::test]
    async fn a_copy_that_disagrees_with_the_cluster_anchor_is_a_problem() {
        let (state, _d, _dir, peers) = setup().await;
        let peer = log("two", 5);
        // The cluster anchored another log with the same first entry.
        let mut other = AuditChain::from_entries(peer.entries()[..2].to_vec());
        other.append("other 2");
        let anchor = crate::audit_anchor::Anchor::of(2, &other).unwrap();
        state
            .storage
            .put(
                &crate::audit_anchor::key(2),
                serde_json::to_vec(&anchor).unwrap(),
            )
            .await
            .unwrap();
        set(&peers, 2, peer.entries());
        let Outcome::Problem(p) = sync_peer(&state, 2).await else {
            panic!("a copy that disagrees with the anchor must be a problem");
        };
        assert!(p.contains("anchor"), "{p}");
        // The anchor of the real log is fine.
        let anchor = crate::audit_anchor::Anchor::of(2, &peer).unwrap();
        state
            .storage
            .put(
                &crate::audit_anchor::key(2),
                serde_json::to_vec(&anchor).unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(sync_peer(&state, 2).await, Outcome::Copied(5));
    }

    #[tokio::test]
    async fn a_torn_copy_is_repaired_and_a_damaged_one_is_left_alone() {
        let (state, _d, dir, peers) = setup().await;
        let peer = log("two", 4);
        let path = AuditReplicas::path(dir.path(), 2);
        let mut text: String = peer.entries()[..3]
            .iter()
            .map(|e| serde_json::to_string(e).unwrap() + "\n")
            .collect();
        text.push_str("{\"index\":3,\"timest");
        std::fs::write(&path, &text).unwrap();
        set(&peers, 2, peer.entries());
        assert_eq!(sync_peer(&state, 2).await, Outcome::Copied(1));
        assert_eq!(copy_of(dir.path(), 2).len(), 4);

        // A copy changed on disk does not verify: reported, never written to.
        let (mut other, _d2) = unsealed_state().await;
        other.audit_replicas = Arc::new(AuditReplicas::new(dir.path().to_path_buf()));
        other.audit_fetcher = peers.clone();
        let damaged = std::fs::read_to_string(&path)
            .unwrap()
            .replace("two 1", "two X");
        std::fs::write(&path, &damaged).unwrap();
        let Outcome::Problem(p) = sync_peer(&other, 2).await else {
            panic!("a damaged copy must be a problem");
        };
        assert!(p.contains("cannot be used"), "{p}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), damaged);
    }

    #[tokio::test]
    async fn the_peer_endpoint_serves_pages_of_this_nodes_log() {
        let (state, _d) = unsealed_state().await;
        for i in 0..5 {
            state.audit.lock().await.append(format!("mine {i}"));
        }
        let page = serve_audit_log(
            axum::extract::State(state.clone()),
            axum::extract::Query(PageQuery {
                from: 3,
                max: Some(10),
            }),
        )
        .await
        .0;
        let total = state.audit.lock().await.entries().len() as u64;
        assert_eq!(page.length, total);
        assert_eq!(page.entries.len() as u64, total - 3);
        assert_eq!(page.entries[0].index, 3);
        let past = serve_audit_log(
            axum::extract::State(state.clone()),
            axum::extract::Query(PageQuery {
                from: 1000,
                max: Some(u64::MAX),
            }),
        )
        .await
        .0;
        assert!(past.entries.is_empty());
    }
}
