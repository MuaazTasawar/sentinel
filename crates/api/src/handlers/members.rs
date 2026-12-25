//! Cluster membership: `GET /sys/members` and `POST /sys/members` (admins).
//!
//! Adding a node takes three steps, all on the leader:
//!
//! 1. its address is recorded, so this node can reach it;
//! 2. it is caught up as a non-voting learner (it receives the log, or a
//!    snapshot, but has no vote), so a far-behind node never joins the quorum
//!    before it can help it;
//! 3. the cluster moves to the new voter set by joint consensus (see
//!    `sentinel_consensus::membership`), and the call returns once the final
//!    configuration has committed.
//!
//! The new node must already be running with `join = true` and a certificate
//! the other nodes accept as a peer (`peer_cns`). Removing a node is step 3
//! alone; removing the leader is allowed, and it steps down once the change
//! has committed.
//!
//! A voter that comes back without its data directory does not count until it
//! is removed and added back; `replaced` in the answer names it.

use std::time::Duration;

use axum::{Extension, Json, extract::State};
use serde::Deserialize;
use serde_json::{Value, json};

use sentinel_consensus::{ConsensusError, Member, MembershipStatus, RaftHandle, Role};

use crate::errors::AppError;
use crate::handlers::secrets::require_audit_healthy;
use crate::middleware::mtls::ClientIdentity;
use crate::state::AppState;
use crate::transport::{PeerDirectory, check_peer_url};

/// How long a new node may take to catch up before the add is abandoned.
const CATCH_UP_TIMEOUT: Duration = Duration::from_secs(60);
/// The least time a configuration change is given to commit.
const MIN_CHANGE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Deserialize, Debug, PartialEq, Eq)]
#[serde(tag = "action", rename_all = "lowercase", deny_unknown_fields)]
pub enum MembersRequest {
    /// Add node `id`, reachable at `addr` (an `https://` base URL).
    Add { id: u64, addr: String },
    /// Remove node `id` (the leader included).
    Remove { id: u64 },
}

fn members_json(members: &[Member]) -> Value {
    Value::Array(
        members
            .iter()
            .map(|m| json!({ "id": m.id, "addr": m.addr }))
            .collect(),
    )
}

fn status_json(node_id: u64, role: Role, term: u64, status: &MembershipStatus) -> Value {
    json!({
        "node_id": node_id,
        "role": format!("{role:?}").to_lowercase(),
        "term": term,
        "voters": members_json(&status.membership.voters),
        "joint_old": status.membership.joint_old.as_deref().map(members_json),
        "index": status.index,
        "committed": status.committed,
        "replaced": status.replaced,
    })
}

/// `GET /sys/members`: the configuration in force on this node.
pub async fn list_members(State(state): State<AppState>) -> Result<Json<Value>, AppError> {
    let status = state.raft.membership().await?;
    let (role, term, _) = state.raft.inspect().await;
    Ok(Json(status_json(state.raft.node_id(), role, term, &status)))
}

/// `POST /sys/members`: add or remove one node.
pub async fn change_members(
    State(state): State<AppState>,
    Extension(identity): Extension<ClientIdentity>,
    Json(req): Json<MembersRequest>,
) -> Result<Json<Value>, AppError> {
    require_audit_healthy(&state).await?;
    let (role, _, _) = state.raft.inspect().await;
    if role != Role::Leader {
        return Err(AppError::NotLeader(None));
    }
    let current = state.raft.membership().await?;
    if current.membership.is_joint() || !current.committed {
        return Err(ConsensusError::MembershipChangeInProgress.into());
    }
    let mut voters = current.membership.voters.clone();
    // Carry every address this node knows, so the configuration entry tells
    // each node (a new one especially) where the others are.
    for m in voters.iter_mut() {
        if m.addr.is_empty()
            && let Some(addr) = state.peers.peer_addr(m.id)
        {
            m.addr = addr;
        }
    }

    let what = match &req {
        MembersRequest::Add { id, addr } => {
            let id = *id;
            if id == 0 {
                return Err(AppError::BadRequest("node id 0 is reserved".into()));
            }
            if voters.iter().any(|m| m.id == id) {
                return Err(AppError::Conflict(format!(
                    "node {id} is already a voter; if it lost its data directory, remove it first and then add it back"
                )));
            }
            let addr = check_peer_url(addr).map_err(AppError::BadRequest)?;
            state.peers.set_peer_addr(id, &addr);
            state.audit.lock().await.append(format!(
                "membership change requested by {}: add node {id} at {addr} (catching it up first)",
                identity.0
            ));
            match state.raft.catch_up(id, CATCH_UP_TIMEOUT).await {
                Ok(_) => {}
                Err(ConsensusError::CommitTimeout) => {
                    state.raft.drop_learner(id).await;
                    state.audit.lock().await.append(format!(
                        "membership change abandoned: node {id} did not catch up within {}s",
                        CATCH_UP_TIMEOUT.as_secs()
                    ));
                    return Err(AppError::Conflict(format!(
                        "node {id} did not catch up within {}s: is it running with join = true, reachable at {addr}, and does its certificate hold a peer identity? Nothing was changed",
                        CATCH_UP_TIMEOUT.as_secs()
                    )));
                }
                Err(e) => return Err(e.into()),
            }
            voters.push(Member::new(id, addr.clone()));
            format!("add node {id} at {addr}")
        }
        MembersRequest::Remove { id } => {
            let id = *id;
            if !voters.iter().any(|m| m.id == id) {
                return Err(AppError::NotFound);
            }
            if voters.len() == 1 {
                return Err(AppError::BadRequest("cannot remove the only voter".into()));
            }
            voters.retain(|m| m.id != id);
            state.audit.lock().await.append(format!(
                "membership change requested by {}: remove node {id}",
                identity.0
            ));
            format!("remove node {id}")
        }
    };

    let timeout = (state.commit_timeout * 2).max(MIN_CHANGE_TIMEOUT);
    let index = match state.raft.change_membership(voters.clone(), timeout).await {
        Ok(index) => index,
        Err(e) => {
            state.audit.lock().await.append(format!(
                "membership change ({what}) did not complete here: {e}"
            ));
            return Err(e.into());
        }
    };
    let ids: Vec<u64> = voters.iter().map(|m| m.id).collect();
    state.audit.lock().await.append(format!(
        "membership changed ({what}): voters are now {ids:?} (log index {index})"
    ));
    tracing::info!(voters = ?ids, index, "membership changed");
    let mut sorted = voters;
    sorted.sort_by_key(|m| m.id);
    Ok(Json(
        json!({ "index": index, "voters": members_json(&sorted) }),
    ))
}

/// Keeps this node's address book in step with the cluster configuration:
/// every member that carries an address is recorded, so a node that was
/// added while this one was running can be reached without a restart.
pub fn spawn_address_sync(raft: RaftHandle, peers: std::sync::Arc<dyn PeerDirectory>, me: u64) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        loop {
            tick.tick().await;
            let Ok(status) = raft.membership().await else {
                return; // the actor stopped
            };
            for m in status.membership.all_members() {
                if m.id == me || m.addr.is_empty() {
                    continue;
                }
                match check_peer_url(&m.addr) {
                    Ok(url) => peers.set_peer_addr(m.id, &url),
                    Err(e) => {
                        tracing::warn!(peer = m.id, error = %e, "ignoring a bad address in the cluster configuration")
                    }
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_parse_strictly() {
        let add: MembersRequest =
            serde_json::from_str(r#"{"action":"add","id":4,"addr":"https://n4:8443"}"#).unwrap();
        assert_eq!(
            add,
            MembersRequest::Add {
                id: 4,
                addr: "https://n4:8443".into()
            }
        );
        let remove: MembersRequest = serde_json::from_str(r#"{"action":"remove","id":2}"#).unwrap();
        assert_eq!(remove, MembersRequest::Remove { id: 2 });
        for bad in [
            r#"{"action":"add","id":4}"#,
            r#"{"action":"promote","id":4}"#,
            r#"{"action":"remove","id":2,"extra":1}"#,
            r#"{"id":2}"#,
        ] {
            assert!(
                serde_json::from_str::<MembersRequest>(bad).is_err(),
                "{bad}"
            );
        }
    }
}
