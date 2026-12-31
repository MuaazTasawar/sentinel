mod audit_anchor;
mod audit_archive;
mod audit_replica;
mod auto_unseal;
mod aws_kms;
mod bootstrap;
mod config;
mod errors;
mod forward;
mod handlers;
mod keyring;
mod metrics;
mod middleware;
mod revocation;
mod routes;
mod secret_codec;
mod snapshot;
mod state;
mod statemachine;
mod transport;

use std::sync::Arc;
use std::time::Duration;

use tokio::net::TcpListener;

use config::NodeConfig;
use middleware::mtls::{self, ClientIdentity};
use state::AppState;
use transport::HttpTransport;

/// The level used when `RUST_LOG` is unset, empty, or not a valid filter.
const DEFAULT_LOG_LEVEL: &str = "info";

/// Builds the log filter from the value of `RUST_LOG`.
///
/// `EnvFilter::from_default_env()` defaults to errors only, which hid every
/// start-up line (listening address, snapshot policy, raft state loaded). An
/// operator could not tell from the output whether the node had started. The
/// default is now `info`; an explicit `RUST_LOG` still wins, and a value that
/// does not parse falls back to `info` with a message on stderr rather than
/// silently logging nothing.
fn log_filter(rust_log: Option<&str>) -> tracing_subscriber::EnvFilter {
    use tracing_subscriber::EnvFilter;
    match rust_log.map(str::trim) {
        None | Some("") => EnvFilter::new(DEFAULT_LOG_LEVEL),
        Some(spec) => EnvFilter::try_new(spec).unwrap_or_else(|e| {
            eprintln!("RUST_LOG is not a valid filter ({e}); using \"{DEFAULT_LOG_LEVEL}\"");
            EnvFilter::new(DEFAULT_LOG_LEVEL)
        }),
    }
}

/// How long a new connection has to complete its TLS handshake. A client
/// that connects and then says nothing is closed after this.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// The most connections that may be in their TLS handshake at once. One more
/// is closed at once, so connections that never finish their handshake cannot
/// use up the node's file descriptors (with [`HANDSHAKE_TIMEOUT`], they hold
/// one for ten seconds at most).
const MAX_PENDING_HANDSHAKES: usize = 512;

/// The next connection from `accept`. A failed accept (the process is out of
/// file descriptors, a connection was reset before it was taken) is logged and
/// tried again after a pause that doubles up to a second; it used to end the
/// node.
async fn next_connection<T, F, Fut>(mut accept: F) -> T
where
    F: FnMut() -> Fut,
    Fut: Future<Output = std::io::Result<T>>,
{
    let mut pause = Duration::from_millis(10);
    loop {
        match accept().await {
            Ok(connection) => return connection,
            Err(e) => {
                tracing::warn!(error = %e, pause_ms = pause.as_millis() as u64, "accepting a connection failed; trying again");
                tokio::time::sleep(pause).await;
                pause = (pause * 2).min(Duration::from_secs(1));
            }
        }
    }
}

/// The TLS handshake of a new connection, given at most `limit`.
async fn handshake<S>(
    acceptor: &tokio_rustls::TlsAcceptor,
    stream: S,
    limit: Duration,
) -> Result<tokio_rustls::server::TlsStream<S>, String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    match tokio::time::timeout(limit, acceptor.accept(stream)).await {
        Ok(Ok(tls)) => Ok(tls),
        Ok(Err(e)) => Err(e.to_string()),
        Err(_) => Err(format!("no handshake within {} s", limit.as_secs())),
    }
}

/// What `sentinel-node --version` (or `-V`) prints; `None` for anything else.
fn version_request(arg: Option<&str>) -> Option<String> {
    matches!(arg, Some("--version" | "-V"))
        .then(|| format!("sentinel-node {}", env!("CARGO_PKG_VERSION")))
}

/// A future that completes when the process is asked to stop, with the name
/// of the signal: SIGTERM (what `docker stop`, systemd and Kubernetes send)
/// or Ctrl-C. Listening starts at the call, not at the first poll.
///
/// Without a handler, a node that is process 1 of its container ignores
/// SIGTERM altogether (the kernel applies no default action to process 1), so
/// every stop waited out its grace period and ended in a kill.
fn stop_signal() -> std::io::Result<impl Future<Output = &'static str>> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut term = signal(SignalKind::terminate())?;
        let mut int = signal(SignalKind::interrupt())?;
        Ok(async move {
            tokio::select! {
                _ = term.recv() => "SIGTERM",
                _ = int.recv() => "SIGINT",
            }
        })
    }
    #[cfg(windows)]
    {
        let mut ctrl_c = tokio::signal::windows::ctrl_c()?;
        Ok(async move {
            ctrl_c.recv().await;
            "Ctrl-C"
        })
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    if let Some(version) = version_request(std::env::args().nth(1).as_deref()) {
        println!("{version}");
        return Ok(());
    }

    tracing_subscriber::fmt()
        .with_env_filter(log_filter(std::env::var("RUST_LOG").ok().as_deref()))
        .json()
        .init();

    mtls::ensure_crypto_provider_installed();

    let mut stop = std::pin::pin!(stop_signal()?);

    let cfg = NodeConfig::load()?;
    tracing::info!(node_id = cfg.node_id, "sentinel node starting");

    let (store, opened) = sentinel_storage::open(&cfg.storage_path)?;
    match opened {
        sentinel_storage::Opened::Existing => {}
        sentinel_storage::Opened::Created => {
            tracing::info!(path = %cfg.storage_path, "created a new storage database")
        }
    }
    let storage: Arc<dyn sentinel_storage::Storage> = Arc::new(store);
    if let Some(canary_file) = &cfg.canary_file {
        match bootstrap::install_canary(&*storage, std::path::Path::new(canary_file)).await? {
            bootstrap::CanaryOutcome::Installed => {
                tracing::info!("installed the vault key canary from {canary_file}")
            }
            bootstrap::CanaryOutcome::AlreadyPresent => {
                tracing::info!("vault key canary already installed")
            }
        }
    }
    if !cfg.allow_legacy_envelopes {
        tracing::info!(
            "allow_legacy_envelopes is off: secrets stored before values were bound to their names cannot be read until rewritten"
        );
    }
    if cfg.allow_canary_bootstrap {
        tracing::warn!(
            "allow_canary_bootstrap is ON: the first unseal of an empty vault will define its key canary (trust on first use). Development only."
        );
    }
    // The audit chain is durable: entries are appended to a file as they happen
    // and the existing file is verified before anything else runs. A log that
    // fails verification is refused, never quietly replaced.
    let audit_path = cfg.audit_path();
    let opened = sentinel_audit::open_log(&audit_path, cfg.audit_archive_entries()?).map_err(|e| {
        anyhow::anyhow!(
            "the audit log {} failed to open or verify: {e}. Refusing to start. Investigate, and move the file aside only once you have preserved it as evidence",
            audit_path.display()
        )
    })?;
    let mut chain = opened.chain;
    if opened.archive.entries() > 0 {
        tracing::info!(
            archived = opened.archive.entries(),
            parts = opened.archive.parts(),
            dir = %opened.archive.dir().display(),
            "part of the audit log is archived; it is verified in the background"
        );
    }
    if opened.torn_tail {
        tracing::warn!(
            "the audit log ended in an incomplete record (a crash mid-write); it was discarded"
        );
        chain.append(
            "audit log recovery: an incomplete final record from an earlier crash was discarded",
        );
    }
    chain.append(format!(
        "node {} started (audit log: {} entries before this one)",
        cfg.node_id,
        chain.len()
    ));
    let audit = Arc::new(tokio::sync::Mutex::new(chain));
    // Sealed at startup, always: nothing in this bootstrap path ever
    // populates the KEK. A node that could unseal itself just by starting
    // up would defeat the entire point of the quorum. Unsealing is an
    // explicit operation: key holders submit their shares to
    // `POST /sys/unseal` (see `sentinel-cli unseal`).
    let kek = Arc::new(tokio::sync::Mutex::new(None));
    if cfg.unseal_threshold < 2 {
        anyhow::bail!(
            "unseal_threshold must be at least 2 (got {}); a threshold of 1 is not a quorum",
            cfg.unseal_threshold
        );
    }

    if cfg.anomaly_min_burst == 0 {
        anyhow::bail!(
            "anomaly_min_burst must be at least 1 (got 0); a floor of 0 would let a single ordinary read seal the vault"
        );
    }

    let peer_addrs = cfg.parse_peer_addrs()?;

    // Authorization is default-deny. A policy that would lock everyone out (no
    // admins, no secret clients, peers without peer identities) is a startup
    // error rather than a vault nobody can use, and the insecure development
    // switch is refused unless explicitly set.
    let policy = middleware::authz::Policy::new(&cfg.policy_config(), !peer_addrs.is_empty())
        .map_err(|e| anyhow::anyhow!("invalid authorization configuration: {e}"))?;
    for warning in policy.warnings() {
        tracing::warn!("{warning}");
    }
    let policy = Arc::new(policy);

    // Revocation without a restart: a CRL signed by the CA, re-read every
    // crl_reload_secs, and the CRL the cluster holds (phase 49), both checked
    // against ca_cert_path. A crl_path that cannot be loaded now is a refusal
    // to start.
    let revocations = revocation::Revocations::open(
        cfg.crl_path.as_deref().map(std::path::Path::new),
        std::path::Path::new(&cfg.ca_cert_path),
    )
    .map_err(|e| anyhow::anyhow!("certificate revocation: {e}"))?;
    if let Some(path) = &cfg.crl_path {
        tracing::info!(path = %path, revoked = revocations.count(), "certificate revocation list loaded");
    }
    let revocations = Arc::new(revocations);
    let peer_ids: Vec<u64> = peer_addrs.keys().copied().collect();

    let http_client = build_mtls_reqwest_client(&cfg)?;
    // One object plays two roles: the Raft RPC transport, and the way this
    // node asks the leader to seal the cluster when it is not the leader.
    let peer_transport = Arc::new(HttpTransport::new(http_client, peer_addrs));
    let raft_transport: Arc<dyn sentinel_consensus::Transport> = peer_transport.clone();
    let peer_directory: Arc<dyn transport::PeerDirectory> = peer_transport.clone();
    let leader_forwarder: Arc<dyn forward::LeaderForwarder> = peer_transport.clone();
    let audit_fetcher: Arc<dyn audit_replica::AuditFetcher> = peer_transport.clone();
    let seal_forwarder: Arc<dyn transport::SealForwarder> = peer_transport;

    // Raft's term, vote and log live on disk and are fsync'd before this node
    // answers a peer or acknowledges a client, so a crash or restart cannot
    // make it forget a vote or lose an entry it already confirmed.
    let raft_dir = cfg.raft_dir();
    let raft_store = sentinel_consensus::FileStore::open(&raft_dir)?;
    let (heartbeat, election_timeout) = cfg.raft_timing()?;
    tracing::info!(
        heartbeat_ms = cfg.heartbeat_interval_ms,
        election_timeout_ms = format!("{}-{}", election_timeout.min_ms, election_timeout.max_ms),
        "raft timing"
    );
    let (raft, committed) = if cfg.join {
        tracing::info!(
            "join = true: starting without a vote; add this node with `sentinel-cli members add` on the leader"
        );
        sentinel_consensus::spawn_raft_actor_joining(
            cfg.node_id,
            raft_transport,
            heartbeat,
            election_timeout,
            Box::new(raft_store),
        )?
    } else {
        sentinel_consensus::spawn_raft_actor_persistent(
            cfg.node_id,
            peer_ids,
            raft_transport,
            heartbeat,
            election_timeout,
            Box::new(raft_store),
        )?
    };
    tracing::info!(dir = %raft_dir.display(), "raft state loaded");
    handlers::members::spawn_address_sync(raft.clone(), peer_directory.clone(), cfg.node_id);

    // The only code path that changes the secret store: committed log entries.
    let snapshot_policy = (cfg.snapshot_threshold > 0)
        .then(|| snapshot::SnapshotPolicy::new(raft.clone(), cfg.snapshot_threshold));
    match &snapshot_policy {
        Some(p) => tracing::info!(
            threshold = p.threshold,
            tail = p.tail,
            "snapshots on: the Raft log is trimmed after this many applied entries"
        ),
        None => tracing::warn!(
            "snapshot_threshold is 0: this node never trims its Raft log, which grows without bound"
        ),
    }
    let applied = statemachine::spawn_apply_loop_with_snapshots(
        committed,
        storage.clone(),
        kek.clone(),
        audit.clone(),
        snapshot_policy,
    );

    // 1 bucket/second, 60-second rolling baseline, flag anything more
    // than 3 standard deviations above recent normal traffic. These are
    // reasonable starting defaults, not values proven optimal for any
    // particular deployment's real traffic shape - an operator running
    // this in production should expect to tune bucket width and
    // threshold against their own access patterns before trusting it to
    // seal automatically. On top of the z-score, a bucket needs at least
    // `anomaly_min_burst` reads before it can flag: after a quiet spell, or
    // right after the node starts, the baseline is all zeros, and without the floor one ordinary read is an
    // infinite-sigma outlier that would seal the vault.
    let anomaly_detector = Arc::new(tokio::sync::Mutex::new(cfg.anomaly_detector()));

    let unseal = handlers::unseal::UnsealState::new(cfg.unseal_threshold);
    let app_state = AppState {
        storage,
        raft,
        audit,
        kek,
        anomaly_detector,
        unseal,
        rekey: Default::default(),
        applied,
        commit_timeout: Duration::from_millis(cfg.commit_timeout_ms),
        policy: policy.clone(),
        metrics: Arc::new(metrics::Metrics::default()),
        seal_forwarder,
        peers: peer_directory,
        leader_forwarder,
        audit_anchor: Default::default(),
        audit_archive: Arc::new(audit_archive::ArchiveStatus::new(opened.archive)),
        audit_replicas: Arc::new(if cfg.audit_replication_interval_secs > 0 {
            audit_replica::AuditReplicas::new(cfg.audit_replica_dir(), cfg.audit_archive_entries()?)
        } else {
            audit_replica::AuditReplicas::default()
        }),
        audit_fetcher,
        auto_unseal: Arc::new(auto_unseal::AutoUnseal::from_config(&cfg)?),
        revocations,
        allow_canary_bootstrap: cfg.allow_canary_bootstrap,
        allow_legacy_envelopes: cfg.allow_legacy_envelopes,
        linearizable_reads: cfg.linearizable_reads,
    };
    audit_archive::spawn(app_state.clone());
    if cfg.audit_anchor_interval_secs > 0 {
        audit_anchor::spawn(
            app_state.clone(),
            Duration::from_secs(cfg.audit_anchor_interval_secs),
        );
    } else {
        tracing::warn!(
            "audit_anchor_interval_secs = 0: this node's audit tip is not anchored in the cluster"
        );
    }
    if cfg.audit_replication_interval_secs > 0 {
        let dir = cfg.audit_replica_dir();
        std::fs::create_dir_all(&dir).map_err(|e| {
            anyhow::anyhow!(
                "cannot create {} for copies of the other nodes' audit logs: {e}",
                dir.display()
            )
        })?;
        audit_replica::spawn(
            app_state.clone(),
            Duration::from_secs(cfg.audit_replication_interval_secs),
        );
    }
    auto_unseal::spawn(app_state.clone());
    if cfg.crl_path.is_some() && cfg.crl_reload_secs > 0 {
        revocation::spawn(app_state.clone(), Duration::from_secs(cfg.crl_reload_secs));
    }
    revocation::spawn_cluster(app_state.clone());
    let revocation_state = app_state.clone();
    let router = routes::build_router(app_state);

    let tls_config = mtls::build_server_config(
        std::path::Path::new(&cfg.tls_cert_path),
        std::path::Path::new(&cfg.tls_key_path),
        std::path::Path::new(&cfg.ca_cert_path),
    )?;
    let acceptor = tokio_rustls::TlsAcceptor::from(tls_config);

    let listener = TcpListener::bind(&cfg.api_bind_addr).await?;
    tracing::info!(addr = %cfg.api_bind_addr, "listening for mTLS connections");
    let pending = Arc::new(tokio::sync::Semaphore::new(MAX_PENDING_HANDSHAKES));
    let mut last_full_warning: Option<std::time::Instant> = None;

    loop {
        // Stopping at once is safe: whatever was acknowledged is already on
        // disk (that is what makes a crash safe), and a request cut off here
        // was never answered.
        let (stream, peer_addr) = tokio::select! {
            accepted = next_connection(|| listener.accept()) => accepted,
            signal = &mut stop => {
                tracing::info!(signal, "stopping");
                return Ok(());
            }
        };
        let acceptor = acceptor.clone();
        let router = router.clone();
        let state = revocation_state.clone();
        let Ok(permit) = pending.clone().try_acquire_owned() else {
            // Dropping the stream closes it. Warn once a minute, not per connection.
            if last_full_warning.is_none_or(|t| t.elapsed() >= Duration::from_secs(60)) {
                tracing::warn!(peer = %peer_addr, limit = MAX_PENDING_HANDSHAKES, "too many connections are in their TLS handshake; closing new ones until some finish");
                last_full_warning = Some(std::time::Instant::now());
            }
            continue;
        };

        tokio::spawn(async move {
            let tls_stream = match handshake(&acceptor, stream, HANDSHAKE_TIMEOUT).await {
                Ok(s) => s,
                Err(e) => {
                    tracing::warn!(peer = %peer_addr, error = %e, "mTLS handshake failed");
                    return;
                }
            };
            drop(permit);

            let cert_identity = {
                let (_, conn) = tls_stream.get_ref();
                conn.peer_certificates()
                    .and_then(|certs| certs.first())
                    .and_then(mtls::cert_identity)
            };
            let Some(cert_identity) = cert_identity else {
                tracing::warn!(peer = %peer_addr, "handshake succeeded but the client certificate names nobody (no readable CN or URI SAN); refusing connection");
                return;
            };
            let identity = ClientIdentity(cert_identity.display_name());

            // Revocation: refuse a certificate on the deny-list or the CRL, even
            // though the CA signed it and the handshake succeeded. Every request
            // on the connection is checked again (`revocation::reject_revoked`),
            // so a CRL loaded later cuts off a connection already open.
            let key = {
                let (_, conn) = tls_stream.get_ref();
                conn.peer_certificates()
                    .and_then(|certs| certs.first())
                    .and_then(|c| revocation::revocation_key(c.as_ref()))
            };
            let Some(key) = key else {
                tracing::warn!(peer = %peer_addr, "the client certificate cannot be parsed for its serial number; refusing connection");
                return;
            };
            if revocation::is_revoked(&state, &key) {
                tracing::warn!(peer = %peer_addr, identity = %identity.0, serial = %key.serial, sha256 = %cert_identity.sha256, "refusing a connection from a revoked certificate");
                metrics::Metrics::bump(&state.metrics.revoked_refusals);
                return;
            }

            let router_with_identity = router
                .layer(axum::Extension(identity))
                .layer(axum::Extension(cert_identity))
                .layer(axum::Extension(key));
            let hyper_service = hyper_util::service::TowerToHyperService::new(router_with_identity);

            if let Err(e) =
                hyper_util::server::conn::auto::Builder::new(hyper_util::rt::TokioExecutor::new())
                    .serve_connection(hyper_util::rt::TokioIo::new(tls_stream), hyper_service)
                    .await
            {
                tracing::warn!(peer = %peer_addr, error = %e, "connection ended with error");
            }
        });
    }
}

/// Builds the `reqwest::Client` this node uses to call peers, presenting
/// this node's own cert/key as its client identity (peer nodes verify it
/// exactly the same way the API's own mTLS listener verifies any other
/// client - cluster RPCs are not a trusted-by-default side channel).
fn build_mtls_reqwest_client(cfg: &NodeConfig) -> anyhow::Result<reqwest::Client> {
    let mut identity_pem = std::fs::read(&cfg.tls_cert_path)?;
    identity_pem.extend_from_slice(&std::fs::read(&cfg.tls_key_path)?);
    let identity = reqwest::Identity::from_pem(&identity_pem)?;
    let ca_pem = std::fs::read(&cfg.ca_cert_path)?;
    // Every CA in the file, as for incoming connections: while the cluster
    // moves from one CA to another, peers present certificates of both.
    let mut client = reqwest::Client::builder().identity(identity);
    for ca_cert in reqwest::Certificate::from_pem_bundle(&ca_pem)? {
        client = client.add_root_certificate(ca_cert);
    }

    Ok(client
        .use_rustls_tls()
        .timeout(Duration::from_secs(5))
        .build()?)
}

#[cfg(test)]
mod tests {
    use super::{handshake, log_filter, next_connection, version_request};
    use std::time::Duration;

    /// A failed accept is retried, not returned: it used to end the node.
    #[tokio::test(start_paused = true)]
    async fn a_failed_accept_is_retried_and_the_next_connection_returned() {
        let mut calls = 0;
        let got = next_connection(|| {
            calls += 1;
            let n = calls;
            async move {
                if n <= 3 {
                    Err(std::io::Error::other("too many open files"))
                } else {
                    Ok(n)
                }
            }
        })
        .await;
        assert_eq!(got, 4);
    }

    fn acceptor() -> tokio_rustls::TlsAcceptor {
        crate::middleware::mtls::ensure_crypto_provider_installed();
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.cert.der().clone()],
                rustls::pki_types::PrivateKeyDer::Pkcs8(cert.key_pair.serialize_der().into()),
            )
            .unwrap();
        tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(config))
    }

    /// A client that connects and says nothing is let go after the limit,
    /// rather than holding a connection (and a file descriptor) for ever.
    #[tokio::test(start_paused = true)]
    async fn a_client_that_never_finishes_its_handshake_is_let_go_after_the_limit() {
        let (_client, server) = tokio::io::duplex(4096);
        let started = tokio::time::Instant::now();
        let Err(err) = handshake(&acceptor(), server, Duration::from_secs(10)).await else {
            panic!("no handshake can complete");
        };
        assert!(err.contains("no handshake within 10 s"), "{err}");
        assert_eq!(started.elapsed(), Duration::from_secs(10));
        // A client that hangs up at once ends it at once.
        let (client, server) = tokio::io::duplex(4096);
        drop(client);
        let started = tokio::time::Instant::now();
        assert!(
            handshake(&acceptor(), server, Duration::from_secs(10))
                .await
                .is_err()
        );
        assert!(started.elapsed() < Duration::from_secs(1));
    }
    use tracing_subscriber::filter::LevelFilter;

    #[test]
    fn only_a_version_flag_asks_for_the_version() {
        let expected = format!("sentinel-node {}", env!("CARGO_PKG_VERSION"));
        assert_eq!(version_request(Some("--version")), Some(expected.clone()));
        assert_eq!(version_request(Some("-V")), Some(expected));
        assert_eq!(version_request(Some("--verbose")), None);
        assert_eq!(version_request(None), None);
    }

    #[test]
    fn unset_or_empty_rust_log_defaults_to_info() {
        assert_eq!(log_filter(None).max_level_hint(), Some(LevelFilter::INFO));
        assert_eq!(
            log_filter(Some("")).max_level_hint(),
            Some(LevelFilter::INFO)
        );
        assert_eq!(
            log_filter(Some("  ")).max_level_hint(),
            Some(LevelFilter::INFO)
        );
    }

    #[test]
    fn an_explicit_rust_log_wins() {
        assert_eq!(
            log_filter(Some("error")).max_level_hint(),
            Some(LevelFilter::ERROR)
        );
        assert_eq!(
            log_filter(Some("warn")).max_level_hint(),
            Some(LevelFilter::WARN)
        );
        assert_eq!(
            log_filter(Some("debug")).max_level_hint(),
            Some(LevelFilter::DEBUG)
        );
        assert_eq!(
            log_filter(Some(" off ")).max_level_hint(),
            Some(LevelFilter::OFF)
        );
    }

    #[test]
    fn an_invalid_rust_log_falls_back_to_info_instead_of_logging_nothing() {
        assert_eq!(
            log_filter(Some("sentinel_node=notalevel")).max_level_hint(),
            Some(LevelFilter::INFO)
        );
    }
}
