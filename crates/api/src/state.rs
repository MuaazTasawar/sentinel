use std::sync::Arc;
use std::time::Duration;

use sentinel_anomaly::AnomalyDetector;
use sentinel_audit::AuditChain;
use sentinel_consensus::RaftHandle;
use sentinel_crypto::SecretBytes;
use sentinel_storage::Storage;
use tokio::sync::{Mutex, watch};

use crate::handlers::unseal::UnsealState;
use crate::middleware::authz::Policy;
use crate::transport::{PeerDirectory, SealForwarder};

/// Everything a request handler needs. Cloning this is cheap: every
/// field is already an `Arc` or a handle backed by a channel, so
/// `AppState` itself derives `Clone` the way Axum's `State` extractor
/// expects, without cloning any actual data.
#[derive(Clone)]
pub struct AppState {
    pub storage: Arc<dyn Storage>,
    pub raft: RaftHandle,
    pub audit: Arc<Mutex<AuditChain>>,
    /// `None` while sealed. Populated by `POST /sys/unseal` once a quorum
    /// of key-holder shares reconstructs a key that matches the vault's
    /// stored canary; cleared by `POST /sys/seal` or by an auto-seal.
    pub kek: Arc<Mutex<Option<SecretBytes>>>,
    /// Tracks the rate of secret-read access on this node. A single
    /// shared detector across all callers is deliberate: the anomaly
    /// signal is "how much total read traffic is this node seeing right
    /// now," not "how much traffic is any one client generating". A
    /// coordinated attack from multiple identities should still show up
    /// as one spike in the aggregate rate. Per-identity rate limiting is
    /// a different, complementary control this doesn't attempt to be.
    pub anomaly_detector: Arc<Mutex<AnomalyDetector>>,
    /// The in-progress unseal quorum (shares collected so far).
    pub unseal: UnsealState,
    /// The rekey in progress on this node, if any (see `handlers::keys`).
    pub rekey: crate::handlers::keys::RekeyState,
    /// Highest Raft log index this node's state machine has applied to
    /// storage. A write handler waits on it so a client reads its own write.
    pub applied: watch::Receiver<u64>,
    /// How long a write waits for a majority commit (and for this node to
    /// apply it) before answering 504.
    pub commit_timeout: Duration,
    /// Who may call what.
    pub policy: Arc<Policy>,
    /// Event counters exposed by `/metrics`.
    pub metrics: Arc<crate::metrics::Metrics>,
    /// How this node asks the leader to seal the cluster when it cannot do so itself.
    pub seal_forwarder: Arc<dyn SealForwarder>,
    /// Where this node can reach the others; `POST /sys/members` records a
    /// new node's address here.
    pub peers: Arc<dyn PeerDirectory>,
    /// How this node, as a follower, hands a write or a consistent read to
    /// the leader (see `forward`).
    pub leader_forwarder: Arc<dyn crate::forward::LeaderForwarder>,
    /// Whether this node's audit log matches the anchor the cluster holds
    /// for it (see `audit_anchor`).
    pub audit_anchor: Arc<crate::audit_anchor::AnchorStatus>,
    /// The archived part of this node's audit log (see `audit_archive`).
    pub audit_archive: Arc<crate::audit_archive::ArchiveStatus>,
    /// This node's copies of the other nodes' audit logs (see `audit_replica`).
    pub audit_replicas: Arc<crate::audit_replica::AuditReplicas>,
    /// How this node asks a peer for part of its audit log.
    pub audit_fetcher: Arc<dyn crate::audit_replica::AuditFetcher>,
    /// Auto-unseal through a KMS, if this node is configured for it (see
    /// `auto_unseal`).
    pub auto_unseal: Arc<crate::auto_unseal::AutoUnseal>,
    /// The certificate revocation list in force, if `crl_path` is set (see
    /// `revocation`).
    pub revocations: Arc<crate::revocation::Revocations>,
    /// Development only: let the first unseal of an empty vault define the key
    /// canary (trust on first use). Production nodes are provisioned instead.
    pub allow_canary_bootstrap: bool,
    /// Whether secrets stored in the legacy envelope format (written before
    /// values were bound to their names) may still be read. See
    /// `secret_codec`.
    pub allow_legacy_envelopes: bool,
    /// Whether reads are linearizable unless a request says otherwise.
    pub linearizable_reads: bool,
}

/// Shared fixtures for handler and router tests, so every test module
/// builds `AppState` the same way (and adding a field means touching one
/// place, not four).
#[cfg(test)]
pub mod test_support {
    use super::*;
    use sentinel_storage::RedbStorage;

    pub struct NoopTransport;

    #[async_trait::async_trait]
    impl sentinel_consensus::Transport for NoopTransport {
        async fn send_request_vote(
            &self,
            _peer_id: u64,
            _req: sentinel_consensus::RequestVoteRequest,
        ) -> Result<sentinel_consensus::RequestVoteResponse, sentinel_consensus::TransportError>
        {
            unreachable!("single-node test cluster has no peers")
        }
        async fn send_append_entries(
            &self,
            _peer_id: u64,
            _req: sentinel_consensus::AppendEntriesRequest,
        ) -> Result<sentinel_consensus::AppendEntriesResponse, sentinel_consensus::TransportError>
        {
            unreachable!("single-node test cluster has no peers")
        }
    }

    /// A transport that wins every election (grants all votes) but can never
    /// replicate: the shape of a leader that has lost its majority.
    pub struct VotesButNoReplication;

    #[async_trait::async_trait]
    impl sentinel_consensus::Transport for VotesButNoReplication {
        async fn send_request_vote(
            &self,
            _peer_id: u64,
            req: sentinel_consensus::RequestVoteRequest,
        ) -> Result<sentinel_consensus::RequestVoteResponse, sentinel_consensus::TransportError>
        {
            // Grants like a real voter: a PreVote is answered from the
            // voter's own (lower) term, a vote from the candidate's.
            Ok(sentinel_consensus::RequestVoteResponse {
                instance: None,
                term: if req.pre_vote { req.term - 1 } else { req.term },
                vote_granted: true,
            })
        }
        async fn send_append_entries(
            &self,
            peer_id: u64,
            _req: sentinel_consensus::AppendEntriesRequest,
        ) -> Result<sentinel_consensus::AppendEntriesResponse, sentinel_consensus::TransportError>
        {
            Err(sentinel_consensus::TransportError::Unreachable(peer_id))
        }
    }

    pub fn default_detector() -> AnomalyDetector {
        // Never flags: for tests that are not about the auto-seal.
        AnomalyDetector::new(std::time::Duration::from_secs(3600), 20, 3.0).with_min_burst(u32::MAX)
    }

    /// Sends the tests' `tracing` output to the test harness, so that a test
    /// which fails (for example with a 504) prints the commit diagnostics
    /// instead of leaving only the status code. Safe to call from every test.
    fn init_test_logging() {
        use std::sync::Once;
        static INIT: Once = Once::new();
        INIT.call_once(|| {
            let _ = tracing_subscriber::fmt()
                .with_test_writer()
                .with_ansi(false)
                .with_max_level(tracing::Level::INFO)
                .try_init();
        });
    }

    /// Builds a `AppState` backed by a real Raft actor and the real apply
    /// loop, in a fresh temp dir. By default it is a single-node cluster
    /// (which commits instantly) with a 5 s commit timeout.
    pub async fn build(
        kek: Option<SecretBytes>,
        detector: AnomalyDetector,
        unseal: UnsealState,
        peers: Vec<u64>,
        transport: Arc<dyn sentinel_consensus::Transport>,
        commit_timeout: Duration,
    ) -> (AppState, tempfile::TempDir) {
        build_node(1, kek, detector, unseal, peers, transport, commit_timeout).await
    }

    /// [`build`] for node `node_id` of a cluster.
    pub async fn build_node(
        node_id: u64,
        kek: Option<SecretBytes>,
        detector: AnomalyDetector,
        unseal: UnsealState,
        peers: Vec<u64>,
        transport: Arc<dyn sentinel_consensus::Transport>,
        commit_timeout: Duration,
    ) -> (AppState, tempfile::TempDir) {
        init_test_logging();
        let dir = tempfile::tempdir().unwrap();
        let storage: Arc<dyn Storage> =
            Arc::new(RedbStorage::open(dir.path().to_str().unwrap()).unwrap());
        let peers_is_empty = peers.is_empty();
        let (raft, committed) = sentinel_consensus::spawn_raft_actor_with_apply(
            node_id,
            peers,
            transport,
            std::time::Duration::from_millis(20),
            sentinel_consensus::ElectionTimeoutRange {
                min_ms: 30,
                max_ms: 60,
            },
        );
        let kek = Arc::new(Mutex::new(kek));
        let audit = Arc::new(Mutex::new(AuditChain::new()));
        let applied = crate::statemachine::spawn_apply_loop(
            committed,
            storage.clone(),
            kek.clone(),
            audit.clone(),
        );
        if peers_is_empty {
            // A single-node cluster elects itself; wait for that instead of
            // guessing how long it takes on a loaded machine.
            tokio::time::timeout(std::time::Duration::from_secs(10), async {
                while raft.inspect().await.0 != sentinel_consensus::Role::Leader {
                    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("a single-node test cluster should elect itself");
        } else {
            tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        }

        let state = AppState {
            storage,
            raft,
            audit,
            kek,
            anomaly_detector: Arc::new(Mutex::new(detector)),
            unseal,
            rekey: Default::default(),
            applied,
            commit_timeout,
            policy: Arc::new(Policy::allow_any()),
            metrics: Arc::new(crate::metrics::Metrics::default()),
            seal_forwarder: Arc::new(crate::transport::NoForwarder),
            peers: Arc::new(crate::transport::NoForwarder),
            leader_forwarder: Arc::new(crate::transport::NoForwarder),
            audit_anchor: Default::default(),
            audit_archive: Default::default(),
            audit_replicas: Default::default(),
            audit_fetcher: Arc::new(crate::transport::NoForwarder),
            auto_unseal: Default::default(),
            revocations: Default::default(),
            allow_canary_bootstrap: true,
            allow_legacy_envelopes: true,
            linearizable_reads: false,
        };
        (state, dir)
    }

    /// Builds a single-node `AppState`. `kek` is the initial key (`None` =
    /// sealed). Unseal threshold is 2 (a 2-of-3 test quorum) unless `unseal`
    /// overrides it.
    pub async fn state_with(
        kek: Option<SecretBytes>,
        detector: AnomalyDetector,
        unseal: UnsealState,
    ) -> (AppState, tempfile::TempDir) {
        build(
            kek,
            detector,
            unseal,
            vec![],
            Arc::new(NoopTransport),
            Duration::from_secs(5),
        )
        .await
    }

    pub async fn unsealed_state() -> (AppState, tempfile::TempDir) {
        let kek = SecretBytes::new(vec![0x42u8; sentinel_crypto::envelope::KEY_LEN]);
        state_with(Some(kek), default_detector(), UnsealState::new(2)).await
    }

    pub async fn sealed_state() -> (AppState, tempfile::TempDir) {
        state_with(None, default_detector(), UnsealState::new(2)).await
    }
}
