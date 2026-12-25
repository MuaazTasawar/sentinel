use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use sentinel_consensus::{
    AppendEntriesRequest, AppendEntriesResponse, InstallSnapshotRequest, InstallSnapshotResponse,
    RequestVoteRequest, RequestVoteResponse, Transport, TransportError,
};

/// Sends Raft RPCs to peers over mTLS using the same client identity
/// this node presents for everything else. Peer addresses start from config
/// (`node_id -> base URL`), checked at startup so a typo fails loudly. Since
/// membership can change (phase 42b), more are learned while the node runs:
/// from the cluster configuration, whose members carry their address, and
/// from `POST /sys/members` on the leader (see [`PeerDirectory`]).
pub struct HttpTransport {
    client: reqwest::Client,
    peer_addrs: RwLock<HashMap<u64, String>>,
}

impl HttpTransport {
    pub fn new(client: reqwest::Client, peer_addrs: HashMap<u64, String>) -> Self {
        Self {
            client,
            peer_addrs: RwLock::new(peer_addrs),
        }
    }

    fn base_url(&self, peer_id: u64) -> Result<String, TransportError> {
        self.peer_addrs
            .read()
            .unwrap()
            .get(&peer_id)
            .cloned()
            .ok_or(TransportError::Unreachable(peer_id))
    }
}

/// Where this node can reach other nodes, as far as it knows.
pub trait PeerDirectory: Send + Sync {
    /// Records (or replaces) the base URL of node `id`.
    fn set_peer_addr(&self, id: u64, url: &str);
    /// The base URL known for node `id`, if any.
    fn peer_addr(&self, id: u64) -> Option<String>;
}

impl PeerDirectory for HttpTransport {
    fn set_peer_addr(&self, id: u64, url: &str) {
        let mut map = self.peer_addrs.write().unwrap();
        if map.get(&id).map(String::as_str) != Some(url) {
            tracing::info!(peer = id, url, "peer address recorded");
            map.insert(id, url.to_string());
        }
    }

    fn peer_addr(&self, id: u64) -> Option<String> {
        self.peer_addrs.read().unwrap().get(&id).cloned()
    }
}

/// Checks an address given for a node: an `https://` base URL with a host,
/// no path, query, credentials or whitespace. Returns it without a trailing
/// slash.
pub fn check_peer_url(url: &str) -> Result<String, String> {
    let url = url.trim().trim_end_matches('/');
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| format!("{url:?} must start with https://"))?;
    if rest.is_empty()
        || url.len() > 256
        || rest
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '/' | '?' | '#' | '@'))
    {
        return Err(format!(
            "{url:?} must be a base URL such as https://10.0.0.4:8443 (no path, query or credentials)"
        ));
    }
    Ok(url.to_string())
}

/// Asks the rest of the cluster to seal. Used when this node detects an
/// anomaly but is not the Raft leader and so cannot propose the seal itself.
#[async_trait::async_trait]
pub trait SealForwarder: Send + Sync {
    /// Sends the request to every peer; returns how many accepted it (only the
    /// current leader does). Best-effort: failures are logged, never raised.
    async fn forward_seal(&self, reason: &str) -> usize;
}

/// Test fixtures only: there is nobody to forward to, and no address book. (A real single-node
/// deployment uses `HttpTransport` with no peers, which also forwards to nobody.)
#[cfg(test)]
pub struct NoForwarder;

#[cfg(test)]
#[async_trait::async_trait]
impl SealForwarder for NoForwarder {
    async fn forward_seal(&self, _reason: &str) -> usize {
        0
    }
}

/// Test fixtures: nobody to forward to, so a follower still answers 421.
#[cfg(test)]
#[async_trait::async_trait]
impl crate::forward::LeaderForwarder for NoForwarder {
    async fn propose(
        &self,
        leader: u64,
        _command: Vec<u8>,
        _timeout: Duration,
    ) -> Result<u64, crate::errors::AppError> {
        Err(crate::errors::AppError::NotLeader(Some(leader)))
    }
    async fn read_index(
        &self,
        leader: u64,
        _timeout: Duration,
    ) -> Result<u64, crate::errors::AppError> {
        Err(crate::errors::AppError::NotLeader(Some(leader)))
    }
}

#[cfg(test)]
#[async_trait::async_trait]
impl crate::audit_replica::AuditFetcher for NoForwarder {
    async fn fetch_audit(
        &self,
        peer: u64,
        _from: u64,
        _max: u64,
    ) -> Result<crate::audit_replica::AuditPage, String> {
        Err(format!("no transport to node {peer}"))
    }
}

#[cfg(test)]
impl PeerDirectory for NoForwarder {
    fn set_peer_addr(&self, _id: u64, _url: &str) {}
    fn peer_addr(&self, _id: u64) -> Option<String> {
        None
    }
}

#[async_trait::async_trait]
impl SealForwarder for HttpTransport {
    async fn forward_seal(&self, reason: &str) -> usize {
        let mut tasks = Vec::new();
        let peers: Vec<(u64, String)> = self
            .peer_addrs
            .read()
            .unwrap()
            .iter()
            .map(|(&id, url)| (id, url.clone()))
            .collect();
        for (peer_id, base) in peers {
            let client = self.client.clone();
            let url = format!("{base}/raft/seal-request");
            let body = serde_json::json!({ "reason": reason });
            tasks.push(tokio::spawn(async move {
                match client.post(&url).json(&body).send().await {
                    Ok(resp) if resp.status().is_success() => true,
                    Ok(resp) => {
                        tracing::debug!(peer = peer_id, status = %resp.status(), "peer did not accept the forwarded seal (not the leader?)");
                        false
                    }
                    Err(e) => {
                        tracing::warn!(peer = peer_id, error = %e, "could not forward the seal request to peer");
                        false
                    }
                }
            }));
        }
        let mut accepted = 0;
        for t in tasks {
            if matches!(t.await, Ok(true)) {
                accepted += 1;
            }
        }
        accepted
    }
}

#[async_trait::async_trait]
impl<T: SealForwarder + ?Sized> SealForwarder for Arc<T> {
    async fn forward_seal(&self, reason: &str) -> usize {
        (**self).forward_seal(reason).await
    }
}

#[async_trait::async_trait]
impl crate::audit_replica::AuditFetcher for HttpTransport {
    async fn fetch_audit(
        &self,
        peer: u64,
        from: u64,
        max: u64,
    ) -> Result<crate::audit_replica::AuditPage, String> {
        let base = self
            .base_url(peer)
            .map_err(|_| format!("no address known for node {peer}"))?;
        let resp = self
            .client
            .get(format!("{base}/raft/audit-log?from={from}&max={max}"))
            .timeout(Duration::from_secs(30))
            .send()
            .await
            .map_err(|e| e.to_string())?;
        if !resp.status().is_success() {
            return Err(format!("node {peer} answered {}", resp.status()));
        }
        resp.json().await.map_err(|e| e.to_string())
    }
}

#[async_trait::async_trait]
impl crate::forward::LeaderForwarder for HttpTransport {
    async fn propose(
        &self,
        leader: u64,
        command: Vec<u8>,
        timeout: Duration,
    ) -> Result<u64, crate::errors::AppError> {
        use crate::errors::AppError;
        // Not knowing the leader's address, or not reaching it, leaves the
        // outcome unknown only once the request may have been sent.
        let base = self
            .base_url(leader)
            .map_err(|_| AppError::NotLeader(Some(leader)))?;
        let resp = self
            .client
            .post(format!("{base}/raft/forward/propose"))
            .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
            .body(command)
            .timeout(crate::forward::http_deadline(timeout))
            .send()
            .await
            .map_err(|e| {
                tracing::warn!(leader, error = %e, "could not forward a write to the leader");
                AppError::CommitTimeout
            })?;
        let status = resp.status();
        if !status.is_success() {
            return Err(crate::forward::status_to_error(
                status,
                AppError::CommitTimeout,
                leader,
            ));
        }
        resp.json::<crate::forward::ForwardedIndex>()
            .await
            .map(|r| r.index)
            .map_err(|_| AppError::CommitTimeout)
    }

    async fn read_index(
        &self,
        leader: u64,
        timeout: Duration,
    ) -> Result<u64, crate::errors::AppError> {
        use crate::errors::AppError;
        let base = self
            .base_url(leader)
            .map_err(|_| AppError::NotLeader(Some(leader)))?;
        let resp = self
            .client
            .post(format!("{base}/raft/forward/read-index"))
            .timeout(crate::forward::http_deadline(timeout))
            .send()
            .await
            .map_err(|e| {
                tracing::warn!(leader, error = %e, "could not ask the leader for a read index");
                AppError::ReadTimeout
            })?;
        let status = resp.status();
        if !status.is_success() {
            return Err(crate::forward::status_to_error(
                status,
                AppError::ReadTimeout,
                leader,
            ));
        }
        resp.json::<crate::forward::ForwardedIndex>()
            .await
            .map(|r| r.index)
            .map_err(|_| AppError::ReadTimeout)
    }
}

#[async_trait::async_trait]
impl Transport for HttpTransport {
    async fn send_request_vote(
        &self,
        peer_id: u64,
        req: RequestVoteRequest,
    ) -> Result<RequestVoteResponse, TransportError> {
        let url = format!("{}/raft/vote", self.base_url(peer_id)?);
        self.client
            .post(&url)
            .json(&req)
            .send()
            .await
            .map_err(|_| TransportError::Unreachable(peer_id))?
            .json()
            .await
            .map_err(|_| TransportError::Unreachable(peer_id))
    }

    async fn send_append_entries(
        &self,
        peer_id: u64,
        req: AppendEntriesRequest,
    ) -> Result<AppendEntriesResponse, TransportError> {
        let unreachable = |_| TransportError::Unreachable(peer_id);
        let url = format!("{}/raft/append-entries", self.base_url(peer_id)?);
        let body = serde_json::to_vec(&req).map_err(|_| TransportError::Unreachable(peer_id))?;
        let size = body.len();
        let mut post = self
            .client
            .post(&url)
            .header(reqwest::header::CONTENT_TYPE, "application/json");
        if let Some(allowance) = large_append_timeout(size) {
            post = post.timeout(allowance);
        }
        let resp = post.body(body).send().await.map_err(unreachable)?;
        if !resp.status().is_success() {
            tracing::warn!(peer = peer_id, status = %resp.status(), bytes = size, "peer refused an append");
            return Err(TransportError::Unreachable(peer_id));
        }
        resp.json().await.map_err(unreachable)
    }

    async fn send_install_snapshot(
        &self,
        peer_id: u64,
        req: InstallSnapshotRequest,
    ) -> Result<InstallSnapshotResponse, TransportError> {
        let unreachable = |_| TransportError::Unreachable(peer_id);
        let url = format!("{}/raft/install-snapshot", self.base_url(peer_id)?);
        let body = crate::snapshot::encode_request(&req)
            .map_err(|_| TransportError::Unreachable(peer_id))?;
        let instances = serde_json::to_string(&req.instances)
            .map_err(|_| TransportError::Unreachable(peer_id))?;
        let resp = self
            .client
            .post(&url)
            .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
            .header(crate::snapshot::INSTANCES_HEADER, instances)
            // The shared client gives a request five seconds; a snapshot is
            // much bigger than an append and gets its own allowance.
            .timeout(SNAPSHOT_REQUEST_TIMEOUT)
            .body(body)
            .send()
            .await
            .map_err(unreachable)?;
        if !resp.status().is_success() {
            tracing::warn!(peer = peer_id, status = %resp.status(), "peer refused a snapshot");
            return Err(TransportError::Unreachable(peer_id));
        }
        resp.json().await.map_err(unreachable)
    }
}

/// The largest `/raft/append-entries` body a node accepts: the largest command
/// there is, at JSON's worst case of four characters a byte, plus room for the
/// rest of the message.
pub const MAX_APPEND_BODY: usize = 4 * crate::forward::MAX_FORWARDED_COMMAND + 64 * 1024;

/// The shared client gives a request five seconds. An append above 2 MiB (one
/// large secret) gets another second for every further 256 KiB, so that a slow
/// link delays it instead of making it fail the same way for ever.
fn large_append_timeout(body: usize) -> Option<Duration> {
    let extra = body.checked_sub(2 * 1024 * 1024)?;
    Some(Duration::from_secs(5 + extra.div_ceil(256 * 1024) as u64))
}

/// How long one snapshot upload may take before it is abandoned.
const SNAPSHOT_REQUEST_TIMEOUT: Duration = Duration::from_secs(120);

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::StatusCode;
    use axum::routing::post;
    use axum::{Json, Router};
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// A tiny plain-HTTP stand-in for a peer's `/raft/seal-request`.
    async fn fake_peer(
        status: StatusCode,
        hits: Arc<AtomicUsize>,
        last_reason: Arc<std::sync::Mutex<String>>,
    ) -> String {
        let app = Router::new().route(
            "/raft/seal-request",
            post(move |Json(body): Json<serde_json::Value>| {
                let hits = hits.clone();
                let last_reason = last_reason.clone();
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    *last_reason.lock().unwrap() =
                        body["reason"].as_str().unwrap_or("").to_string();
                    status
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn forwarding_reaches_every_peer_and_counts_only_those_that_accept() {
        let hits = Arc::new(AtomicUsize::new(0));
        let reason = Arc::new(std::sync::Mutex::new(String::new()));
        let leader = fake_peer(StatusCode::ACCEPTED, hits.clone(), reason.clone()).await;
        let follower = fake_peer(
            StatusCode::MISDIRECTED_REQUEST,
            hits.clone(),
            reason.clone(),
        )
        .await;

        let peers: HashMap<u64, String> = [
            (2, leader),
            (3, follower),
            (4, "http://127.0.0.1:1".to_string()),
        ]
        .into_iter()
        .collect();
        let transport = HttpTransport::new(reqwest::Client::new(), peers);

        let accepted = transport.forward_seal("anomaly on node 1").await;
        assert_eq!(
            accepted, 1,
            "only the leader accepts; the follower and the dead peer do not"
        );
        assert_eq!(
            hits.load(Ordering::SeqCst),
            2,
            "both reachable peers were asked"
        );
        assert_eq!(&*reason.lock().unwrap(), "anomaly on node 1");
    }

    #[test]
    fn addresses_can_be_learned_and_replaced_and_bad_ones_are_refused() {
        let t = HttpTransport::new(reqwest::Client::new(), HashMap::new());
        assert!(t.base_url(4).is_err());
        t.set_peer_addr(4, "https://10.0.0.4:8443");
        assert_eq!(t.base_url(4).unwrap(), "https://10.0.0.4:8443");
        t.set_peer_addr(4, "https://node4:9000");
        assert_eq!(t.peer_addr(4).as_deref(), Some("https://node4:9000"));

        assert_eq!(
            check_peer_url(" https://10.0.0.4:8443/ ").unwrap(),
            "https://10.0.0.4:8443"
        );
        for bad in [
            "http://10.0.0.4:8443",
            "https://",
            "10.0.0.4:8443",
            "https://h/raft",
            "https://user@h",
            "https://h?x=1",
            "https://h x",
        ] {
            assert!(check_peer_url(bad).is_err(), "{bad} must be refused");
        }
    }

    #[tokio::test]
    async fn no_forwarder_accepts_nothing() {
        assert_eq!(NoForwarder.forward_seal("x").await, 0);
    }

    // ---- snapshots over real HTTP ----

    use crate::middleware::mtls::ClientIdentity;
    use crate::state::test_support::unsealed_state;

    /// The node's real router (real snapshot route and body limits) served on
    /// a local socket, with every request authenticated as peer "node2".
    async fn serve_real_node() -> (String, crate::state::AppState, tempfile::TempDir) {
        let (state, dir) = unsealed_state().await;
        let app = crate::routes::build_router(state.clone())
            .layer(axum::Extension(ClientIdentity("node2".into())));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (format!("http://{addr}"), state, dir)
    }

    fn snapshot_request(value_len: usize) -> InstallSnapshotRequest {
        use crate::snapshot::{Image, encode_image};
        InstallSnapshotRequest {
            instances: Default::default(),
            term: 99,
            leader_id: 2,
            last_included_index: 5,
            last_included_term: 1,
            membership: None,
            data: encode_image(
                &Image {
                    last_seal_index: 0,
                    secrets: vec![("secrets/big".into(), vec![9u8; value_len])],
                    ..Default::default()
                },
                sentinel_consensus::MAX_SNAPSHOT_BYTES,
            )
            .unwrap(),
        }
    }

    #[tokio::test]
    async fn a_snapshot_larger_than_the_default_body_limit_travels_to_the_real_route() {
        let (url, state, _dir) = serve_real_node().await;
        let transport = HttpTransport::new(reqwest::Client::new(), HashMap::from([(7, url)]));
        let mut req = snapshot_request(5 * 1024 * 1024);
        req.membership = Some(sentinel_consensus::Membership::from_ids([1, 2]).unwrap());
        req.instances = [(1, u64::MAX), (2, 22)].into();
        let instances = req.instances.clone();
        let resp = transport
            .send_install_snapshot(7, req)
            .await
            .expect("delivered");
        let status = state.raft.membership().await.unwrap();
        assert_eq!(status.membership.instances, instances);
        assert!(resp.success);
        assert_eq!(resp.match_index, 5);
        assert_eq!(state.raft.snapshot_status().await.unwrap().installed, 1);
        // The reply means "durable and handed over"; the state machine
        // installs it a moment later. Let it finish before the test (and its
        // data directory) goes away.
        let mut applied = state.applied.clone();
        tokio::time::timeout(Duration::from_secs(30), applied.wait_for(|&v| v >= 5))
            .await
            .expect("the state machine installs the snapshot")
            .unwrap();
    }

    #[tokio::test]
    async fn a_peer_that_refuses_a_snapshot_or_is_not_there_is_reported_as_unreachable() {
        // An HTTP error answer is a failure even when its body looks like
        // a success.
        let app = Router::new().route(
            "/raft/install-snapshot",
            post(|| async {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    axum::Json(InstallSnapshotResponse {
                        instance: None,
                        term: 1,
                        success: true,
                        match_index: 5,
                    }),
                )
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let transport = HttpTransport::new(
            reqwest::Client::new(),
            HashMap::from([(7, format!("http://{addr}"))]),
        );
        assert!(matches!(
            transport
                .send_install_snapshot(7, snapshot_request(10))
                .await,
            Err(TransportError::Unreachable(7))
        ));
        // An unknown peer id.
        assert!(
            transport
                .send_install_snapshot(8, snapshot_request(10))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn the_largest_append_reaches_the_real_route_and_there_is_a_ceiling() {
        let (url, _state, _dir) = serve_real_node().await;
        let transport = HttpTransport::new(reqwest::Client::new(), HashMap::from([(1, url)]));
        // 0xFF is JSON's worst case ("255,").
        let append = |bytes: usize| AppendEntriesRequest {
            term: 0,
            leader_id: 2,
            prev_log_index: 0,
            prev_log_term: 0,
            entries: vec![sentinel_consensus::LogEntry {
                term: 1,
                index: 1,
                command: vec![0xFF; bytes],
            }],
            leader_commit: 0,
        };
        for bytes in [1, 1024 * 1024, crate::forward::MAX_FORWARDED_COMMAND] {
            // Any answer from the node's Raft will do: the body got through.
            let answer = transport.send_append_entries(1, append(bytes)).await;
            assert!(answer.is_ok(), "{bytes} bytes: {answer:?}");
        }
        let over = append(crate::forward::MAX_FORWARDED_COMMAND + 64 * 1024);
        assert!(transport.send_append_entries(1, over).await.is_err());
    }

    #[test]
    fn a_full_batch_fits_nodes_with_the_old_limit_and_large_appends_get_longer() {
        let per_entry =
            sentinel_consensus::MAX_BYTES_PER_APPEND / sentinel_consensus::MAX_ENTRIES_PER_APPEND;
        let entry = |i: usize| sentinel_consensus::LogEntry {
            term: u64::MAX,
            index: u64::MAX - i as u64,
            command: vec![0xFF; per_entry],
        };
        let req = AppendEntriesRequest {
            term: u64::MAX,
            leader_id: u64::MAX,
            prev_log_index: u64::MAX,
            prev_log_term: u64::MAX,
            entries: (0..sentinel_consensus::MAX_ENTRIES_PER_APPEND)
                .map(entry)
                .collect(),
            leader_commit: u64::MAX,
        };
        let size = serde_json::to_vec(&req).unwrap().len();
        assert!(size < 2 * 1024 * 1024, "{size}");
        assert_eq!(large_append_timeout(size), None);
        assert_eq!(
            large_append_timeout(3 * 1024 * 1024),
            Some(Duration::from_secs(9))
        );
    }

    #[tokio::test]
    async fn a_snapshot_upload_gets_longer_than_the_shared_clients_timeout() {
        // The node's shared client allows a request 5 s; a snapshot must not
        // be held to that. Same shape, scaled down: 300 ms against a peer
        // that takes 800 ms to answer.
        let app = Router::new().route(
            "/raft/install-snapshot",
            post(|| async {
                tokio::time::sleep(Duration::from_millis(800)).await;
                axum::Json(InstallSnapshotResponse {
                    instance: None,
                    term: 1,
                    success: true,
                    match_index: 5,
                })
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let client = reqwest::Client::builder()
            .timeout(Duration::from_millis(300))
            .build()
            .unwrap();
        let transport = HttpTransport::new(client, HashMap::from([(7, format!("http://{addr}"))]));
        // An append is held to the client's timeout...
        let append = AppendEntriesRequest {
            term: 1,
            leader_id: 1,
            prev_log_index: 0,
            prev_log_term: 0,
            entries: vec![],
            leader_commit: 0,
        };
        assert!(transport.send_append_entries(7, append).await.is_err());
        // ...a snapshot is not.
        let resp = transport
            .send_install_snapshot(7, snapshot_request(10))
            .await
            .expect("the slow upload is waited for");
        assert!(resp.success);
    }
}
