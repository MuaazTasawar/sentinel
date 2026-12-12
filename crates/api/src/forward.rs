//! Forwarding from a follower to the leader (phase 46).
//!
//! Only the leader can append to the Raft log or confirm a read index, so a
//! follower used to answer 421 and leave the client to find the leader. Now a
//! follower does everything it can itself (authorization, encryption, the
//! audit record) and forwards only the one Raft step it cannot do:
//!
//! * a **write** sends the encoded command to the leader's
//!   `POST /raft/forward/propose`, which proposes it, waits for a majority to
//!   commit it, and answers with its log index;
//! * a **consistent read** asks the leader's `POST /raft/forward/read-index`
//!   for a read index (Raft §6.4).
//!
//! The follower then waits until its own state machine has applied up to that
//! index, so the client reads its own write, or the latest committed value,
//! from the node it asked. The leader never acts for the client's identity:
//! the request it receives is a peer's, authorized as a cluster RPC, and the
//! client's operation is authorized and audited on the follower. The two
//! routes never forward again, so a request cannot go round in circles: if
//! the node asked is not the leader any more it answers 421, and the client
//! gets 421 too.

use std::time::Duration;

use axum::Json;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::StatusCode;
use serde::{Deserialize, Serialize};

use crate::errors::AppError;
use crate::state::AppState;
use crate::statemachine::Command;

/// The most a forwarded command may weigh: a sealed secret at the 2 MiB
/// request limit, plus its envelope and name, with room to spare.
pub const MAX_FORWARDED_COMMAND: usize = 4 * 1024 * 1024;

/// How long a forwarded call may take beyond the leader's own deadline (the
/// network round trip and a TLS handshake).
const FORWARD_MARGIN: Duration = Duration::from_secs(2);

/// The leader's answer to a forwarded proposal or read-index request.
#[derive(Debug, Serialize, Deserialize)]
pub struct ForwardedIndex {
    pub index: u64,
}

/// How a follower reaches the leader's forwarding routes.
#[async_trait::async_trait]
pub trait LeaderForwarder: Send + Sync {
    /// Has `leader` propose `command`; returns its log index once committed.
    async fn propose(
        &self,
        leader: u64,
        command: Vec<u8>,
        timeout: Duration,
    ) -> Result<u64, AppError>;

    /// Gets a read index from `leader`.
    async fn read_index(&self, leader: u64, timeout: Duration) -> Result<u64, AppError>;
}

/// What the leader's HTTP status means here. `unknown` is the error for an
/// outcome that cannot be told (a proposal may have committed; a read index
/// was not confirmed).
pub(crate) fn status_to_error(status: StatusCode, unknown: AppError, leader: u64) -> AppError {
    match status {
        StatusCode::MISDIRECTED_REQUEST => AppError::NotLeader(None),
        StatusCode::SERVICE_UNAVAILABLE => AppError::LeadershipLost,
        StatusCode::BAD_REQUEST => {
            AppError::BadRequest(format!("node {leader} refused the forwarded command"))
        }
        StatusCode::GATEWAY_TIMEOUT => unknown,
        other => {
            tracing::warn!(leader, status = %other, "unexpected answer to a forwarded request");
            unknown
        }
    }
}

/// Proposes `command` and waits for a majority to commit it: here if this
/// node leads, otherwise through the leader. Returns the log index, which is
/// the same on every node.
pub(crate) async fn propose(
    state: &AppState,
    command: Vec<u8>,
    timeout: Duration,
) -> Result<u64, AppError> {
    match state.raft.propose_and_wait(command.clone(), timeout).await {
        Err(sentinel_consensus::ConsensusError::NotLeader) => {}
        other => return other.map_err(AppError::from),
    }
    let leader = known_leader(state).await?;
    tracing::debug!(leader, "forwarding a write to the leader");
    crate::metrics::Metrics::bump(&state.metrics.forwarded_writes);
    state
        .leader_forwarder
        .propose(leader, command, timeout)
        .await
}

/// A read index (Raft §6.4): here if this node leads, otherwise from the
/// leader.
pub(crate) async fn read_index(state: &AppState, timeout: Duration) -> Result<u64, AppError> {
    match state.raft.read_index(timeout).await {
        Err(sentinel_consensus::ConsensusError::NotLeader) => {}
        other => return other.map_err(AppError::from),
    }
    let leader = known_leader(state).await?;
    tracing::debug!(leader, "asking the leader for a read index");
    crate::metrics::Metrics::bump(&state.metrics.forwarded_reads);
    state.leader_forwarder.read_index(leader, timeout).await
}

/// The leader to forward to: not this node (it just said it is not), and
/// known. During an election there is none, and the client gets 421.
async fn known_leader(state: &AppState) -> Result<u64, AppError> {
    match state.raft.leader().await {
        Some(id) if id != state.raft.node_id() => Ok(id),
        _ => Err(AppError::NotLeader(None)),
    }
}

/// `POST /raft/forward/propose` (peers only): the body is an encoded
/// [`Command`]. Proposed here and never forwarded again.
pub async fn forwarded_propose(
    State(state): State<AppState>,
    body: Bytes,
) -> Result<Json<ForwardedIndex>, AppError> {
    // Only commands this version understands: anything else would be
    // committed and then skipped by every state machine.
    if Command::decode(&body).is_none() {
        return Err(AppError::BadRequest("not a command".into()));
    }
    let index = state
        .raft
        .propose_and_wait(body.to_vec(), state.commit_timeout)
        .await
        .map_err(|e| match e {
            sentinel_consensus::ConsensusError::ReservedCommand
            | sentinel_consensus::ConsensusError::EmptyCommand => {
                AppError::BadRequest("not a command".into())
            }
            other => AppError::from(other),
        })?;
    Ok(Json(ForwardedIndex { index }))
}

/// `POST /raft/forward/read-index` (peers only). Never forwarded again.
pub async fn forwarded_read_index(
    State(state): State<AppState>,
) -> Result<Json<ForwardedIndex>, AppError> {
    let index = state.raft.read_index(state.commit_timeout).await?;
    Ok(Json(ForwardedIndex { index }))
}

/// The deadline for one forwarded HTTP call.
pub(crate) fn http_deadline(timeout: Duration) -> Duration {
    timeout + FORWARD_MARGIN
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{HashMap, HashSet};
    use std::sync::{Arc, Mutex as StdMutex};

    use axum::Router;
    use axum::routing::get;
    use sentinel_consensus::{
        AppendEntriesRequest, AppendEntriesResponse, InstallSnapshotRequest,
        InstallSnapshotResponse, RaftHandle, RequestVoteRequest, RequestVoteResponse, Role,
        Transport, TransportError,
    };
    use tower::ServiceExt;

    use crate::handlers::secrets::{delete_secret, get_secret, list_secrets, put_secret};
    use crate::handlers::unseal::UnsealState;
    use crate::middleware::mtls::ClientIdentity;
    use crate::state::test_support::{build_node, default_detector};

    /// Raft between in-process nodes; `cut` nodes neither send nor receive.
    #[derive(Default)]
    struct Net {
        handles: StdMutex<HashMap<u64, RaftHandle>>,
        cut: StdMutex<HashSet<u64>>,
    }

    struct Link(Arc<Net>, u64);

    impl Link {
        fn peer(&self, to: u64) -> Result<RaftHandle, TransportError> {
            let cut = self.0.cut.lock().unwrap();
            if cut.contains(&to) || cut.contains(&self.1) {
                return Err(TransportError::Unreachable(to));
            }
            drop(cut);
            self.0
                .handles
                .lock()
                .unwrap()
                .get(&to)
                .cloned()
                .ok_or(TransportError::Unreachable(to))
        }
    }

    #[async_trait::async_trait]
    impl Transport for Link {
        async fn send_request_vote(
            &self,
            p: u64,
            req: RequestVoteRequest,
        ) -> Result<RequestVoteResponse, TransportError> {
            Ok(self.peer(p)?.request_vote(req).await)
        }
        async fn send_append_entries(
            &self,
            p: u64,
            req: AppendEntriesRequest,
        ) -> Result<AppendEntriesResponse, TransportError> {
            Ok(self.peer(p)?.append_entries(req).await)
        }
        async fn send_install_snapshot(
            &self,
            p: u64,
            req: InstallSnapshotRequest,
        ) -> Result<InstallSnapshotResponse, TransportError> {
            Ok(self.peer(p)?.install_snapshot(req).await)
        }
    }

    /// Forwards by calling the leader's own forwarding handlers, so the
    /// leader side is exercised too (everything but HTTP and mTLS).
    #[derive(Default)]
    struct InProcess {
        states: StdMutex<HashMap<u64, AppState>>,
        net: Arc<Net>,
        calls: std::sync::atomic::AtomicUsize,
    }

    #[async_trait::async_trait]
    impl LeaderForwarder for InProcess {
        async fn propose(
            &self,
            leader: u64,
            command: Vec<u8>,
            _timeout: Duration,
        ) -> Result<u64, AppError> {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if self.net.cut.lock().unwrap().contains(&leader) {
                return Err(AppError::CommitTimeout);
            }
            let state = self.states.lock().unwrap()[&leader].clone();
            forwarded_propose(State(state), Bytes::from(command))
                .await
                .map(|j| j.0.index)
        }
        async fn read_index(&self, leader: u64, _timeout: Duration) -> Result<u64, AppError> {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let state = self.states.lock().unwrap()[&leader].clone();
            forwarded_read_index(State(state)).await.map(|j| j.0.index)
        }
    }

    struct Cluster {
        states: HashMap<u64, AppState>,
        net: Arc<Net>,
        forwarder: Arc<InProcess>,
        _dirs: Vec<tempfile::TempDir>,
    }

    impl Cluster {
        async fn leader(&self) -> u64 {
            tokio::time::timeout(Duration::from_secs(10), async {
                loop {
                    for (&id, s) in &self.states {
                        if !self.net.cut.lock().unwrap().contains(&id)
                            && s.raft.inspect().await.0 == Role::Leader
                        {
                            return id;
                        }
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("a leader")
        }

        /// A follower that already knows who leads.
        async fn follower(&self) -> u64 {
            let leader = self.leader().await;
            let id = *self.states.keys().find(|&&id| id != leader).unwrap();
            tokio::time::timeout(Duration::from_secs(10), async {
                while self.states[&id].raft.leader().await != Some(leader) {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("the follower learns the leader");
            id
        }
    }

    async fn cluster() -> Cluster {
        let net = Arc::new(Net::default());
        let forwarder = Arc::new(InProcess {
            net: net.clone(),
            ..Default::default()
        });
        let ids = [1u64, 2, 3];
        let mut states = HashMap::new();
        let mut dirs = Vec::new();
        for id in ids {
            let kek = sentinel_crypto::SecretBytes::new(vec![0x42u8; 32]);
            let (mut state, dir) = build_node(
                id,
                Some(kek),
                default_detector(),
                UnsealState::new(2),
                ids.iter().copied().filter(|&p| p != id).collect(),
                Arc::new(Link(net.clone(), id)),
                Duration::from_secs(5),
            )
            .await;
            state.leader_forwarder = forwarder.clone();
            net.handles.lock().unwrap().insert(id, state.raft.clone());
            forwarder.states.lock().unwrap().insert(id, state.clone());
            states.insert(id, state);
            dirs.push(dir);
        }
        Cluster {
            states,
            net,
            forwarder,
            _dirs: dirs,
        }
    }

    fn app(state: AppState) -> Router {
        Router::new()
            .route(
                "/secrets/{key}",
                get(get_secret).put(put_secret).delete(delete_secret),
            )
            .route("/secrets", get(list_secrets))
            .layer(axum::Extension(ClientIdentity("app".to_string())))
            .with_state(state)
    }

    async fn call(state: &AppState, method: &str, uri: &str, body: &str) -> (StatusCode, Vec<u8>) {
        let req = axum::http::Request::builder()
            .method(method)
            .uri(uri)
            .body(axum::body::Body::from(body.to_string()))
            .unwrap();
        let resp = app(state.clone()).oneshot(req).await.unwrap();
        let status = resp.status();
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        (status, body.to_vec())
    }

    fn count(c: &std::sync::atomic::AtomicU64) -> u64 {
        c.load(std::sync::atomic::Ordering::SeqCst)
    }

    #[tokio::test]
    async fn a_write_sent_to_a_follower_is_committed_and_read_back_from_it_at_once() {
        let c = cluster().await;
        let leader = c.leader().await;
        let f = c.follower().await;
        let fs = &c.states[&f];

        let (status, _) = call(fs, "PUT", "/secrets/db", "hunter2").await;
        assert_eq!(status, StatusCode::OK, "a follower takes the write");
        // Read-your-write on the node that took it, even with a plain read.
        assert_eq!(
            call(fs, "GET", "/secrets/db", "").await,
            (StatusCode::OK, b"hunter2".to_vec())
        );
        // It went through the log: the leader has it too.
        assert_eq!(
            call(&c.states[&leader], "GET", "/secrets/db", "").await,
            (StatusCode::OK, b"hunter2".to_vec())
        );
        assert!(count(&fs.metrics.forwarded_writes) >= 1);
        assert_eq!(count(&c.states[&leader].metrics.forwarded_writes), 0);
        // The follower audited the client's operation; the leader did not.
        let audited = |s: &AppState| {
            let s = s.clone();
            async move {
                s.audit
                    .lock()
                    .await
                    .entries()
                    .iter()
                    .any(|e| e.event == "secret written: db (by app)")
            }
        };
        assert!(audited(fs).await);
        assert!(!audited(&c.states[&leader]).await);

        // A delete is forwarded the same way.
        assert_eq!(
            call(fs, "DELETE", "/secrets/db", "").await.0,
            StatusCode::NO_CONTENT
        );
        assert_eq!(
            call(fs, "GET", "/secrets/db", "").await.0,
            StatusCode::NOT_FOUND
        );
    }

    #[tokio::test]
    async fn a_consistent_read_on_a_follower_sees_a_write_the_leader_just_acknowledged() {
        let c = cluster().await;
        let leader = c.leader().await;
        let f = c.follower().await;
        // The leader acknowledges a write; the follower may not have applied
        // it yet, but a consistent read waits until it has.
        assert_eq!(
            call(&c.states[&leader], "PUT", "/secrets/k", "v1").await.0,
            StatusCode::OK
        );
        let fs = &c.states[&f];
        let (status, body) = call(fs, "GET", "/secrets/k?consistent=true", "").await;
        assert_eq!((status, body), (StatusCode::OK, b"v1".to_vec()));
        assert_eq!(count(&fs.metrics.forwarded_reads), 1);
        assert_eq!(
            call(fs, "GET", "/secrets?consistent=true", "").await.0,
            StatusCode::OK,
            "listing too"
        );
    }

    #[tokio::test]
    async fn a_follower_that_knows_no_leader_answers_421_and_forwards_nothing() {
        // A node of a three-node cluster whose peers it cannot reach: it
        // never hears of a leader (and, with PreVote, never even raises its
        // term).
        let forwarder = Arc::new(InProcess::default());
        let (mut state, _dir) = build_node(
            1,
            Some(sentinel_crypto::SecretBytes::new(vec![0x42u8; 32])),
            default_detector(),
            UnsealState::new(2),
            vec![2, 3],
            Arc::new(Link(Arc::new(Net::default()), 1)),
            Duration::from_secs(5),
        )
        .await;
        state.leader_forwarder = forwarder.clone();
        assert_eq!(state.raft.leader().await, None);
        assert_eq!(
            call(&state, "PUT", "/secrets/x", "v").await.0,
            StatusCode::MISDIRECTED_REQUEST
        );
        assert_eq!(
            call(&state, "GET", "/secrets/x?consistent=true", "")
                .await
                .0,
            StatusCode::MISDIRECTED_REQUEST
        );
        assert_eq!(
            forwarder.calls.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "nobody to forward to"
        );
    }

    #[tokio::test]
    async fn a_forward_that_cannot_reach_the_leader_is_an_unknown_outcome_never_a_success() {
        let c = cluster().await;
        let leader = c.leader().await;
        let f = c.follower().await;
        // The follower still believes in the leader, which is now cut off.
        c.net.cut.lock().unwrap().insert(leader);
        let fs = &c.states[&f];
        let (status, _) = call(fs, "PUT", "/secrets/x", "v").await;
        assert_eq!(
            status,
            StatusCode::GATEWAY_TIMEOUT,
            "504: the outcome is unknown"
        );
        assert!(fs.storage.get("secrets/x").await.is_err());
        assert!(
            !fs.audit
                .lock()
                .await
                .entries()
                .iter()
                .any(|e| e.event.starts_with("secret written: x")),
            "an unconfirmed write is not audited as done"
        );
    }

    #[tokio::test]
    async fn the_forwarding_routes_never_forward_again_and_refuse_what_is_not_a_command() {
        let c = cluster().await;
        let leader = c.leader().await;
        let f = c.follower().await;
        let calls_before = c.forwarder.calls.load(std::sync::atomic::Ordering::SeqCst);
        let put = Command::Put {
            key: "k".into(),
            value: vec![1],
        }
        .encode();
        // Asked of a follower, the route answers 421 instead of passing it on.
        let r = forwarded_propose(State(c.states[&f].clone()), Bytes::from(put.clone())).await;
        assert!(matches!(r, Err(AppError::NotLeader(_))), "{r:?}");
        let r = forwarded_read_index(State(c.states[&f].clone())).await;
        assert!(matches!(r, Err(AppError::NotLeader(_))), "{r:?}");
        assert_eq!(
            c.forwarder.calls.load(std::sync::atomic::Ordering::SeqCst),
            calls_before,
            "no second hop"
        );
        // The leader refuses bytes that are not a command, and the reserved
        // marker of configuration entries.
        let ls = c.states[&leader].clone();
        for junk in [b"garbage".to_vec(), vec![]] {
            let r = forwarded_propose(State(ls.clone()), Bytes::from(junk)).await;
            assert!(matches!(r, Err(AppError::BadRequest(_))), "{r:?}");
        }
        // And takes a real one.
        let index = forwarded_propose(State(ls), Bytes::from(put))
            .await
            .unwrap()
            .0
            .index;
        assert!(index > 1);
    }

    #[tokio::test]
    async fn maintenance_stays_on_the_leader() {
        let c = cluster().await;
        let f = c.follower().await;
        let fs = c.states[&f].clone();
        let r = crate::handlers::secrets::commit_on_leader(
            &fs,
            Command::Put {
                key: "k".into(),
                value: vec![1],
            },
        )
        .await;
        assert!(matches!(r, Err(AppError::NotLeader(_))), "{r:?}");
        assert_eq!(count(&fs.metrics.forwarded_writes), 0);
    }

    // ---- the HTTP side ----------------------------------------------------

    async fn fake_leader(status: StatusCode, seen: Arc<StdMutex<Vec<Vec<u8>>>>) -> String {
        use axum::routing::post;
        let seen2 = seen.clone();
        let app = Router::new()
            .route(
                "/raft/forward/propose",
                post(move |body: Bytes| {
                    let seen = seen.clone();
                    async move {
                        seen.lock().unwrap().push(body.to_vec());
                        (status, Json(ForwardedIndex { index: 7 }))
                    }
                }),
            )
            .route(
                "/raft/forward/read-index",
                post(move || {
                    let seen = seen2.clone();
                    async move {
                        seen.lock().unwrap().push(b"read".to_vec());
                        (status, Json(ForwardedIndex { index: 9 }))
                    }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn the_http_forwarder_sends_the_command_as_is_and_maps_the_leaders_answer() {
        use crate::transport::HttpTransport;
        let t = Duration::from_secs(2);
        let seen = Arc::new(StdMutex::new(Vec::new()));
        let ok = fake_leader(StatusCode::OK, seen.clone()).await;
        let moved = fake_leader(StatusCode::MISDIRECTED_REQUEST, seen.clone()).await;
        let slow = fake_leader(StatusCode::GATEWAY_TIMEOUT, seen.clone()).await;
        let lost = fake_leader(StatusCode::SERVICE_UNAVAILABLE, seen.clone()).await;
        let peers: HashMap<u64, String> = [
            (2, ok),
            (3, moved),
            (4, slow),
            (5, lost),
            (6, "http://127.0.0.1:1".to_string()),
        ]
        .into_iter()
        .collect();
        let tr = HttpTransport::new(reqwest::Client::new(), peers);

        let cmd = vec![0u8, 1, 2, 255];
        assert_eq!(tr.propose(2, cmd.clone(), t).await.unwrap(), 7);
        assert_eq!(seen.lock().unwrap()[0], cmd, "the bytes arrive unchanged");
        assert_eq!(tr.read_index(2, t).await.unwrap(), 9);
        assert!(matches!(
            tr.propose(3, cmd.clone(), t).await,
            Err(AppError::NotLeader(_))
        ));
        assert!(matches!(
            tr.propose(4, cmd.clone(), t).await,
            Err(AppError::CommitTimeout)
        ));
        assert!(matches!(
            tr.read_index(4, t).await,
            Err(AppError::ReadTimeout)
        ));
        assert!(matches!(
            tr.propose(5, cmd.clone(), t).await,
            Err(AppError::LeadershipLost)
        ));
        // Unreachable: the write may or may not have arrived.
        assert!(matches!(
            tr.propose(6, cmd.clone(), t).await,
            Err(AppError::CommitTimeout)
        ));
        assert!(matches!(
            tr.read_index(6, t).await,
            Err(AppError::ReadTimeout)
        ));
        // No address at all for the leader: nothing was sent.
        assert!(matches!(
            tr.propose(99, cmd, t).await,
            Err(AppError::NotLeader(Some(99)))
        ));
    }
}
