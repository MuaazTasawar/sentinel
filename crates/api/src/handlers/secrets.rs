use axum::Extension;
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use std::time::{Duration, Instant};

use crate::middleware::mtls::ClientIdentity;

use crate::errors::AppError;
use crate::secret_codec;
use crate::state::AppState;
use crate::statemachine::{Command, storage_key};

const MAX_KEY_LEN: usize = 512;

/// Secret names end up in storage keys and the audit log, so keep them sane.
fn validate_key(key: &str) -> Result<(), AppError> {
    if key.is_empty() || key.len() > MAX_KEY_LEN || key.chars().any(|c| c.is_control()) {
        return Err(AppError::BadRequest(format!(
            "secret names must be 1-{MAX_KEY_LEN} bytes with no control characters"
        )));
    }
    Ok(())
}

/// Secret operations are refused while the audit log cannot be written: no
/// secret is read, written, deleted or listed without a durable record. (A
/// read whose record cannot be made durable is refused too. Writes and
/// deletes in flight when the disk first failed were already committed, so
/// they complete, unrecorded; everything after them is refused. Sealing is
/// never blocked.)
pub(crate) async fn require_audit_healthy(state: &AppState) -> Result<(), AppError> {
    if state.audit.lock().await.is_healthy() {
        Ok(())
    } else {
        Err(AppError::AuditUnavailable)
    }
}

/// Records `event` in the audit log and returns once it is durable.
/// Concurrent requests share one fsync (group commit): each appends under
/// the chain's lock, then waits outside it, and whichever syncs first makes
/// the others' entries durable too. If the entry cannot be made durable the
/// chain is degraded, so later secret operations are refused, and this
/// returns `AuditUnavailable`.
pub(crate) async fn record_durably(state: &AppState, event: String) -> Result<(), AppError> {
    let deferred = {
        let mut chain = state.audit.lock().await;
        let deferred = chain.append_deferred(event);
        if !chain.is_healthy() {
            return Err(AppError::AuditUnavailable);
        }
        deferred
    };
    let failure = match tokio::task::spawn_blocking(move || deferred.wait()).await {
        Ok(Ok(())) => return Ok(()),
        Ok(Err(e)) => e.to_string(),
        Err(e) => format!("audit sync task failed: {e}"),
    };
    tracing::error!(error = %failure, "cannot make an audit entry durable; refusing secret operations from now on");
    state.audit.lock().await.mark_degraded(failure);
    Err(AppError::AuditUnavailable)
}

/// A write that takes at least this long to commit and apply is logged as slow
/// even when it succeeds, so a disk or a peer that is dragging shows up long
/// before it turns into a timeout.
const SLOW_COMMIT: Duration = Duration::from_secs(1);

/// Proposes `command` and returns only once a **majority of the cluster has
/// committed it** and this node's state machine has applied it. Handlers never
/// write storage themselves, so a 2xx from here means the change is durable on
/// a majority, not just accepted by a leader that might be about to lose its
/// majority.
///
/// A 504 can come from two different places, and the client sees the same
/// answer for both, so each one is logged with what it was waiting for:
/// `stage = "raft"` (the cluster did not commit the entry in time) or the
/// apply wait (the entry committed but this node's state machine did not
/// report it applied in time, or has stopped).
pub(crate) async fn commit(state: &AppState, command: Command) -> Result<(), AppError> {
    commit_with(state, command, true).await
}

/// Like [`commit`], but only on the leader: a follower answers 421. For
/// maintenance that reads the current state on this node and then proposes
/// a compare-and-swap of it (rotate, rewrap, rekey): on a follower a moment
/// behind, the swap would silently not apply.
pub(crate) async fn commit_on_leader(state: &AppState, command: Command) -> Result<(), AppError> {
    commit_with(state, command, false).await
}

async fn commit_with(state: &AppState, command: Command, forward: bool) -> Result<(), AppError> {
    let started = Instant::now();
    let proposed = if forward {
        crate::forward::propose(state, command.encode(), state.commit_timeout).await
    } else {
        state
            .raft
            .propose_and_wait(command.encode(), state.commit_timeout)
            .await
            .map_err(AppError::from)
    };
    let index = match proposed {
        Ok(index) => index,
        Err(e) => {
            if matches!(e, AppError::CommitTimeout) {
                tracing::error!(
                    stage = "raft",
                    elapsed_ms = started.elapsed().as_millis(),
                    timeout_ms = state.commit_timeout.as_millis(),
                    "a write timed out waiting for the cluster to commit it"
                );
            }
            return Err(e);
        }
    };
    let raft_took = started.elapsed();

    let mut applied = state.applied.clone();
    // The guard `wait_for` returns is dropped at once (it would otherwise keep
    // `applied` borrowed, and a held watch guard can block the sender).
    let outcome = tokio::time::timeout(state.commit_timeout, applied.wait_for(|&v| v >= index))
        .await
        .map(|waited| waited.map(|_| ()));
    let total = started.elapsed();
    match outcome {
        Ok(Ok(_)) => {
            if total >= SLOW_COMMIT {
                tracing::warn!(
                    index,
                    raft_ms = raft_took.as_millis(),
                    apply_ms = (total - raft_took).as_millis(),
                    "a write was slow to commit and apply"
                );
            }
            Ok(())
        }
        Ok(Err(_)) => {
            tracing::error!(
                stage = "apply",
                index,
                raft_ms = raft_took.as_millis(),
                "the state machine has stopped, so a committed write cannot be applied"
            );
            Err(AppError::CommitTimeout)
        }
        Err(_) => {
            tracing::error!(
                stage = "apply",
                index,
                applied_index = *applied.borrow(),
                raft_ms = raft_took.as_millis(),
                apply_ms = (total - raft_took).as_millis(),
                timeout_ms = state.commit_timeout.as_millis(),
                "a write committed but this node did not apply it in time"
            );
            Err(AppError::CommitTimeout)
        }
    }
}

/// Every operation that touches the secret store, including listing and
/// deleting, must refuse while sealed. A sealed vault is supposed to be
/// inert: it must not reveal which keys exist, nor accept destructive
/// operations, until a quorum has unsealed it.
async fn require_unsealed(state: &AppState) -> Result<(), AppError> {
    if state.kek.lock().await.is_none() {
        Err(AppError::Sealed)
    } else {
        Ok(())
    }
}

/// Writes a secret. Requires the vault to be unsealed and this node to be
/// the Raft leader. The value is encrypted here, the ciphertext is proposed
/// to the log, and the call returns only after a majority has committed it
/// and this node has applied it (see [`commit`]). On a follower it fails
/// with 421 (`NotLeader`); if the leader cannot reach a majority it fails
/// with 504 and **nothing is written**.
pub async fn put_secret(
    State(state): State<AppState>,
    Extension(identity): Extension<ClientIdentity>,
    Path(key): Path<String>,
    body: Bytes,
) -> Result<StatusCode, AppError> {
    require_audit_healthy(&state).await?;
    validate_key(&key)?;

    // Sealed under the keyring's active term (created on the first write the
    // leader takes) and bound to this name: the stored bytes decrypt only
    // when read back as `key`.
    let keyring = crate::keyring::ensure(&state).await?;
    let value = secret_codec::seal(&keyring, &key, &body)?;
    drop(keyring);

    commit(
        &state,
        Command::Put {
            key: key.clone(),
            value,
        },
    )
    .await?;

    // Committed already, so it is reported as done even if the record fails
    // (the chain is then degraded and the next operation is refused).
    let _ = record_durably(&state, format!("secret written: {key} (by {})", identity.0)).await;
    crate::metrics::Metrics::bump(&state.metrics.secret_writes);

    Ok(StatusCode::OK)
}

/// How fresh a read must be.
#[derive(Debug, Default, serde::Deserialize)]
pub struct ReadQuery {
    /// `true`: linearizable (see [`read_barrier`]); `false`: from this node's
    /// storage as it is. Absent: the node's `linearizable_reads` setting.
    pub consistent: Option<bool>,
}

impl ReadQuery {
    fn consistent(&self, state: &AppState) -> bool {
        self.consistent.unwrap_or(state.linearizable_reads)
    }
}

/// Makes the next read of this node's storage **linearizable**: it will see
/// every write acknowledged before this call, wherever it was taken.
///
/// This node gets a read index (the leader confirms with a majority, in a
/// fresh heartbeat round, that it is still the leader, and takes its commit
/// index) and then waits until its own state machine has applied that index.
/// A follower asks the leader for the index (phase 46, see `forward`); a
/// leader that has lost its majority answers 504, a follower that knows no
/// leader 421, and nothing is read in either case. It costs one round trip
/// to a majority (two from a follower) and writes nothing to the log.
pub(crate) async fn read_barrier(state: &AppState) -> Result<(), AppError> {
    let index = crate::forward::read_index(state, state.commit_timeout).await?;
    let mut applied = state.applied.clone();
    // The guard `wait_for` returns is dropped at once, as in `commit`.
    let caught_up = tokio::time::timeout(state.commit_timeout, applied.wait_for(|&v| v >= index))
        .await
        .is_ok_and(|waited| waited.is_ok());
    if caught_up {
        return Ok(());
    }
    tracing::error!(
        index,
        applied_index = *applied.borrow(),
        "a consistent read was confirmed but this node did not apply up to its read index in time"
    );
    Err(AppError::ReadTimeout)
}

/// Reads a secret. Requires the vault to be unsealed. By default it does not
/// require leadership: reads are served from this node's own storage, so a
/// follower that is a moment behind the leader can briefly return an older
/// value. With `?consistent=true` (or `linearizable_reads = true`) the read
/// goes through [`read_barrier`] first and never returns a stale value.
///
/// Every **successful** read is recorded against the node's anomaly detector.
/// If the resulting access rate is a statistical outlier against this node's
/// own recent baseline, the vault seals itself, withholds the secret it was
/// about to return, and asks the cluster to seal too (see [`propagate_seal`]).
///
/// Only reads that actually return a secret count. Lookups of names that do
/// not exist (404), reads against a sealed vault (503) and failed decryptions
/// reveal nothing, so they must not be able to trip the seal: otherwise any
/// client with a valid certificate could lock the whole vault by looping over
/// made-up names. Such misses are not an exfiltration signal.
pub async fn get_secret(
    State(state): State<AppState>,
    Extension(identity): Extension<ClientIdentity>,
    Path(key): Path<String>,
    Query(query): Query<ReadQuery>,
) -> Result<Bytes, AppError> {
    require_audit_healthy(&state).await?;
    if state.kek.lock().await.is_none() {
        return Err(AppError::Sealed);
    }
    if query.consistent(&state) {
        read_barrier(&state).await?;
    }
    let blob = state
        .storage
        .get(&storage_key(&key))
        .await
        .map_err(|_| AppError::NotFound)?;
    // Only a v3 value needs the keyring; older ones open with the root key.
    let keyring = match secret_codec::format_of(&blob) {
        secret_codec::Format::Keyed { .. } => crate::keyring::load(&state).await?,
        _ => None,
    };
    let (plaintext, format) = {
        let kek_guard = state.kek.lock().await;
        let kek = kek_guard.as_ref().ok_or(AppError::Sealed)?;
        secret_codec::open(
            kek,
            keyring.as_ref(),
            &key,
            &blob,
            state.allow_legacy_envelopes,
        )?
    };
    drop(keyring);

    let anomaly = state
        .anomaly_detector
        .lock()
        .await
        .record_access(Instant::now());
    if let Some(report) = anomaly {
        // Seal locally first and unconditionally: a node that detects the
        // anomaly must protect itself even if replication is degraded, which
        // is exactly when it is most likely to be. The plaintext we already
        // decrypted is dropped here, never returned.
        *state.kek.lock().await = None;
        let reason = format!(
            "access rate anomaly detected by {}: count={}, baseline_mean={:.1}, z_score={:.1}",
            identity.0, report.current_count, report.baseline_mean, report.z_score
        );
        state.audit.lock().await.append(format!(
            "AUTO-SEAL triggered by {}: access rate anomaly (count={}, baseline_mean={:.1}, z_score={:.1})",
            identity.0, report.current_count, report.baseline_mean, report.z_score
        ));
        crate::metrics::Metrics::bump(&state.metrics.auto_seals);
        propagate_seal(&state, reason).await;
        return Err(AppError::Sealed);
    }

    let note = match format {
        secret_codec::Format::Keyed { .. } | secret_codec::Format::Bound => "",
        secret_codec::Format::Legacy => {
            crate::metrics::Metrics::bump(&state.metrics.legacy_envelope_reads);
            " [legacy envelope, not bound to its name]"
        }
    };
    // No durable record, no secret.
    record_durably(
        &state,
        format!("secret read: {key} (by {}){note}", identity.0),
    )
    .await?;
    crate::metrics::Metrics::bump(&state.metrics.secret_reads);

    Ok(Bytes::from(plaintext))
}

/// Gets a seal to the rest of the cluster. If this node is the leader the
/// seal is proposed to the log and every node applies it when it commits. If
/// it is not, the request is forwarded to the peers in the background (only
/// the leader accepts it). Either way the caller has already sealed locally.
async fn propagate_seal(state: &AppState, reason: String) {
    let command = Command::Seal {
        reason: reason.clone(),
    };
    match state.raft.propose(command.encode()).await {
        Ok(_) => {}
        Err(sentinel_consensus::ConsensusError::NotLeader) => {
            let forwarder = state.seal_forwarder.clone();
            tokio::spawn(async move {
                let accepted = forwarder.forward_seal(&reason).await;
                if accepted == 0 {
                    tracing::warn!(
                        "no peer accepted the forwarded seal (no leader reachable); only this node is sealed"
                    );
                }
            });
        }
        Err(e) => tracing::warn!(error = %e, "could not propose the cluster-wide seal"),
    }
}

/// Deletes a secret. Requires the vault to be unsealed and this node to be
/// the leader, and returns only after a majority has committed the deletion
/// (same contract as [`put_secret`]).
pub async fn delete_secret(
    State(state): State<AppState>,
    Extension(identity): Extension<ClientIdentity>,
    Path(key): Path<String>,
) -> Result<StatusCode, AppError> {
    require_audit_healthy(&state).await?;
    require_unsealed(&state).await?;
    validate_key(&key)?;

    commit(&state, Command::Delete { key: key.clone() }).await?;
    // As for a write: committed, so done, even if the record fails.
    let _ = record_durably(&state, format!("secret deleted: {key} (by {})", identity.0)).await;
    crate::metrics::Metrics::bump(&state.metrics.secret_deletes);

    Ok(StatusCode::NO_CONTENT)
}

/// Lists secret keys. Requires the vault to be unsealed. (The storage
/// layer namespaces everything under `secrets/`, so callers see plain key
/// names without that prefix.)
pub async fn list_secrets(
    State(state): State<AppState>,
    Query(query): Query<ReadQuery>,
) -> Result<axum::Json<Vec<String>>, AppError> {
    require_audit_healthy(&state).await?;
    require_unsealed(&state).await?;
    if query.consistent(&state) {
        read_barrier(&state).await?;
    }
    let full_keys = state.storage.list("secrets/").await?;
    let keys = full_keys
        .into_iter()
        .map(|k| k.trim_start_matches("secrets/").to_string())
        .collect();
    Ok(axum::Json(keys))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handlers::unseal::UnsealState;
    use crate::state::test_support::{sealed_state, state_with, unsealed_state};
    use axum::{Router, routing::get};
    use sentinel_crypto::envelope::KEY_LEN;
    use std::sync::Arc;
    use tower::ServiceExt;

    async fn test_state() -> (AppState, tempfile::TempDir) {
        unsealed_state().await
    }

    async fn test_state_with_detector(
        detector: sentinel_anomaly::AnomalyDetector,
    ) -> (AppState, tempfile::TempDir) {
        let kek = sentinel_crypto::SecretBytes::new(vec![0x42u8; KEY_LEN]);
        state_with(Some(kek), detector, UnsealState::new(2)).await
    }

    fn app(state: AppState) -> Router {
        Router::new()
            .route(
                "/secrets/{key}",
                get(get_secret).put(put_secret).delete(delete_secret),
            )
            .route("/secrets", get(list_secrets))
            .layer(axum::Extension(ClientIdentity("test-client".to_string())))
            .with_state(state)
    }

    // ---- anomaly-test helpers ------------------------------------------
    //
    // These tests drive the real clock, so they must not depend on how fast
    // the machine is. The detector below has 100 ms buckets, a 10-bucket
    // (1 s) window and a floor of 8 reads per bucket. Warm-up reads are one
    // per bucket, so they can never reach the floor however slow the
    // machine is; a burst needs 8 reads inside one bucket (12.5 ms each).

    const WARM_UP_READS: usize = 8;

    fn test_detector() -> sentinel_anomaly::AnomalyDetector {
        sentinel_anomaly::AnomalyDetector::new(std::time::Duration::from_millis(100), 10, 3.0)
            .with_min_burst(8)
    }

    async fn status_of(router: &Router, uri: &str) -> StatusCode {
        let req = axum::http::Request::builder()
            .uri(uri)
            .body(axum::body::Body::empty())
            .unwrap();
        router.clone().oneshot(req).await.unwrap().status()
    }

    /// Ordinary, paced traffic: one read per bucket. Every read must succeed.
    async fn warm_up(router: &Router, uri: &str) {
        for i in 0..WARM_UP_READS {
            assert_eq!(
                status_of(router, uri).await,
                StatusCode::OK,
                "warm-up read {i} must succeed"
            );
            tokio::time::sleep(std::time::Duration::from_millis(110)).await;
        }
    }

    /// Rapid reads until the vault answers 503. Returns whether it sealed.
    async fn burst_until_sealed(router: &Router, uri: &str) -> bool {
        for _ in 0..600 {
            if status_of(router, uri).await == StatusCode::SERVICE_UNAVAILABLE {
                return true;
            }
        }
        false
    }

    #[tokio::test]
    async fn write_then_read_round_trips_through_encryption() {
        let (state, _dir) = test_state().await;
        let router = app(state);

        let put_req = axum::http::Request::builder()
            .method("PUT")
            .uri("/secrets/db-password")
            .body(axum::body::Body::from("hunter2"))
            .unwrap();
        let put_resp = router.clone().oneshot(put_req).await.unwrap();
        assert_eq!(put_resp.status(), StatusCode::OK);

        let get_req = axum::http::Request::builder()
            .uri("/secrets/db-password")
            .body(axum::body::Body::empty())
            .unwrap();
        let get_resp = router.oneshot(get_req).await.unwrap();
        assert_eq!(get_resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(get_resp.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(&body[..], b"hunter2");
    }

    async fn get_status_and_body(router: &Router, uri: &str) -> (StatusCode, Vec<u8>) {
        let req = axum::http::Request::builder()
            .uri(uri)
            .body(axum::body::Body::empty())
            .unwrap();
        let resp = router.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        (status, body.to_vec())
    }

    async fn put_value(router: &Router, name: &str, value: &'static str) {
        let req = axum::http::Request::builder()
            .method("PUT")
            .uri(format!("/secrets/{name}"))
            .body(axum::body::Body::from(value))
            .unwrap();
        assert_eq!(
            router.clone().oneshot(req).await.unwrap().status(),
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn writes_are_stored_under_the_keyring_which_the_first_write_creates() {
        let (state, _dir) = test_state().await;
        assert!(crate::keyring::load(&state).await.unwrap().is_none());
        let router = app(state.clone());
        put_value(&router, "k", "v").await;
        let ring = crate::keyring::load(&state)
            .await
            .unwrap()
            .expect("the first write creates the keyring");
        let blob = state.storage.get("secrets/k").await.unwrap();
        assert_eq!(
            secret_codec::format_of(&blob),
            secret_codec::Format::Keyed { term: 1 }
        );
        assert_eq!(
            secret_codec::open(
                &sentinel_crypto::SecretBytes::new(vec![0x42u8; KEY_LEN]),
                Some(&ring),
                "k",
                &blob,
                false
            )
            .unwrap()
            .0,
            b"v",
            "it opens under its own name with legacy reads off"
        );

        // Later writes reuse the same keyring.
        let before = state
            .storage
            .get(crate::keyring::KEYRING_KEY)
            .await
            .unwrap();
        put_value(&router, "k2", "v2").await;
        assert_eq!(
            state
                .storage
                .get(crate::keyring::KEYRING_KEY)
                .await
                .unwrap(),
            before
        );
    }

    /// A v2 value (phase 31-33, bound to the root key) is still read.
    #[tokio::test]
    async fn a_v2_value_is_still_readable() {
        let (state, _dir) = test_state().await;
        let kek = sentinel_crypto::SecretBytes::new(vec![0x42u8; KEY_LEN]);
        let v2 = secret_codec::seal_v2(&kek, "old", b"from-phase-31").unwrap();
        state.storage.put("secrets/old", v2).await.unwrap();
        let (status, body) = get_status_and_body(&app(state.clone()), "/secrets/old").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"from-phase-31");
        assert_eq!(
            crate::metrics::Metrics::get(&state.metrics.legacy_envelope_reads),
            0,
            "a v2 value is bound to its name, so it is not a legacy read"
        );
    }

    /// Concurrent first writes race to create the keyring; exactly one
    /// keyring is installed and every value opens with it.
    #[tokio::test]
    async fn concurrent_first_writes_install_one_keyring() {
        let (state, _dir) = test_state().await;
        let router = app(state.clone());
        let writes = (0..8).map(|i| {
            let router = router.clone();
            async move {
                let req = axum::http::Request::builder()
                    .method("PUT")
                    .uri(format!("/secrets/k{i}"))
                    .body(axum::body::Body::from(format!("v{i}")))
                    .unwrap();
                router.oneshot(req).await.unwrap().status()
            }
        });
        for status in futures_join_all(writes).await {
            assert_eq!(status, StatusCode::OK);
        }
        for i in 0..8 {
            let (status, body) = get_status_and_body(&router, &format!("/secrets/k{i}")).await;
            assert_eq!(status, StatusCode::OK, "k{i}");
            assert_eq!(body, format!("v{i}").into_bytes());
        }
        let audit = state.audit.lock().await;
        assert_eq!(
            audit
                .entries()
                .iter()
                .filter(|e| e.event.starts_with("data-key keyring created"))
                .count(),
            1
        );
    }

    async fn futures_join_all<F: std::future::Future<Output = StatusCode> + Send + 'static>(
        futures: impl Iterator<Item = F>,
    ) -> Vec<StatusCode> {
        let handles: Vec<_> = futures.map(tokio::spawn).collect();
        let mut out = Vec::new();
        for h in handles {
            out.push(h.await.unwrap());
        }
        out
    }

    /// The attack the bound format exists to stop: someone who can write to
    /// storage, but has no key, copies the ciphertext of one secret into the
    /// slot of another. The read must fail; it must not return the copied
    /// secret under the other name.
    #[tokio::test]
    async fn a_ciphertext_copied_to_another_name_is_not_returned() {
        let (state, _dir) = test_state().await;
        let router = app(state.clone());
        put_value(&router, "prod-db-password", "the-real-one").await;
        put_value(&router, "test-db-password", "harmless").await;

        let stolen = state.storage.get("secrets/prod-db-password").await.unwrap();
        state
            .storage
            .put("secrets/test-db-password", stolen)
            .await
            .unwrap();

        let (status, body) = get_status_and_body(&router, "/secrets/test-db-password").await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert!(
            !body.windows(12).any(|w| w == b"the-real-one"),
            "the copied secret must never be returned"
        );
        assert_eq!(
            crate::metrics::Metrics::get(&state.metrics.secret_reads),
            0,
            "a refused read is not a read"
        );
    }

    /// Vaults written by earlier versions hold unbound values; they stay
    /// readable by default, are counted, and are marked in the audit log.
    #[tokio::test]
    async fn a_legacy_value_is_readable_by_default_and_counted() {
        let (state, _dir) = test_state().await;
        let kek = sentinel_crypto::SecretBytes::new(vec![0x42u8; KEY_LEN]);
        let legacy = sentinel_codec::serialize(
            &sentinel_crypto::envelope::encrypt(&kek, b"from-an-old-version").unwrap(),
        )
        .unwrap();
        state.storage.put("secrets/old", legacy).await.unwrap();
        let router = app(state.clone());

        let (status, body) = get_status_and_body(&router, "/secrets/old").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"from-an-old-version");
        assert_eq!(
            crate::metrics::Metrics::get(&state.metrics.legacy_envelope_reads),
            1
        );
        let audit = state.audit.lock().await;
        assert!(
            audit.entries().iter().any(
                |e| e.event.contains("secret read: old") && e.event.contains("legacy envelope")
            ),
            "the audit log marks a legacy read"
        );
        drop(audit);

        // Rewriting it stores it bound, and it is no longer a legacy read.
        put_value(&router, "old", "rewritten").await;
        let (status, body) = get_status_and_body(&router, "/secrets/old").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"rewritten");
        assert_eq!(
            crate::metrics::Metrics::get(&state.metrics.legacy_envelope_reads),
            1
        );
    }

    #[tokio::test]
    async fn a_legacy_value_is_refused_once_legacy_reads_are_off() {
        let (mut state, _dir) = test_state().await;
        state.allow_legacy_envelopes = false;
        let kek = sentinel_crypto::SecretBytes::new(vec![0x42u8; KEY_LEN]);
        let legacy =
            sentinel_codec::serialize(&sentinel_crypto::envelope::encrypt(&kek, b"old").unwrap())
                .unwrap();
        state.storage.put("secrets/old", legacy).await.unwrap();
        let router = app(state.clone());

        let (status, body) = get_status_and_body(&router, "/secrets/old").await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert!(
            !body.starts_with(b"old"),
            "the refused value is not returned"
        );
        // Bound values are unaffected.
        put_value(&router, "new", "fine").await;
        assert_eq!(
            get_status_and_body(&router, "/secrets/new").await.0,
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn read_missing_key_returns_404() {
        let (state, _dir) = test_state().await;
        let router = app(state);
        let req = axum::http::Request::builder()
            .uri("/secrets/nope")
            .body(axum::body::Body::empty())
            .unwrap();
        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn read_while_sealed_returns_503() {
        let (state, _dir) = test_state().await;
        *state.kek.lock().await = None;
        let router = app(state);
        let req = axum::http::Request::builder()
            .uri("/secrets/anything")
            .body(axum::body::Body::empty())
            .unwrap();
        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn write_then_delete_then_read_returns_404() {
        let (state, _dir) = test_state().await;
        let router = app(state);

        let put_req = axum::http::Request::builder()
            .method("PUT")
            .uri("/secrets/temp")
            .body(axum::body::Body::from("gone-soon"))
            .unwrap();
        router.clone().oneshot(put_req).await.unwrap();

        let del_req = axum::http::Request::builder()
            .method("DELETE")
            .uri("/secrets/temp")
            .body(axum::body::Body::empty())
            .unwrap();
        let del_resp = router.clone().oneshot(del_req).await.unwrap();
        assert_eq!(del_resp.status(), StatusCode::NO_CONTENT);

        let get_req = axum::http::Request::builder()
            .uri("/secrets/temp")
            .body(axum::body::Body::empty())
            .unwrap();
        let get_resp = router.oneshot(get_req).await.unwrap();
        assert_eq!(get_resp.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn list_returns_written_keys_without_the_storage_prefix() {
        let (state, _dir) = test_state().await;
        let router = app(state);

        for key in ["alpha", "beta"] {
            let req = axum::http::Request::builder()
                .method("PUT")
                .uri(format!("/secrets/{key}"))
                .body(axum::body::Body::from("x"))
                .unwrap();
            router.clone().oneshot(req).await.unwrap();
        }

        let list_req = axum::http::Request::builder()
            .uri("/secrets")
            .body(axum::body::Body::empty())
            .unwrap();
        let resp = router.oneshot(list_req).await.unwrap();
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let mut keys: Vec<String> = serde_json::from_slice(&body).unwrap();
        keys.sort();
        assert_eq!(keys, vec!["alpha".to_string(), "beta".to_string()]);
    }

    #[tokio::test]
    async fn audit_log_records_every_operation() {
        let (state, _dir) = test_state().await;
        let audit = state.audit.clone();
        let router = app(state);

        let put_req = axum::http::Request::builder()
            .method("PUT")
            .uri("/secrets/k")
            .body(axum::body::Body::from("v"))
            .unwrap();
        router.clone().oneshot(put_req).await.unwrap();

        let get_req = axum::http::Request::builder()
            .uri("/secrets/k")
            .body(axum::body::Body::empty())
            .unwrap();
        router.oneshot(get_req).await.unwrap();

        let chain = audit.lock().await;
        assert!(chain.verify().is_ok());
        let events: Vec<&str> = chain.entries().iter().map(|e| e.event.as_str()).collect();
        assert!(events.contains(&"secret written: k (by test-client)"));
        assert!(events.contains(&"secret read: k (by test-client)"));
    }

    #[tokio::test]
    async fn sudden_read_burst_triggers_auto_seal_and_is_audit_logged() {
        let (state, _dir) = test_state_with_detector(test_detector()).await;
        let audit = state.audit.clone();
        let kek = state.kek.clone();
        let router = app(state);

        let put_req = axum::http::Request::builder()
            .method("PUT")
            .uri("/secrets/db-password")
            .body(axum::body::Body::from("hunter2"))
            .unwrap();
        router.clone().oneshot(put_req).await.unwrap();

        warm_up(&router, "/secrets/db-password").await;

        assert!(
            burst_until_sealed(&router, "/secrets/db-password").await,
            "a sudden read burst should trigger auto-seal"
        );
        assert!(
            kek.lock().await.is_none(),
            "KEK should be cleared once auto-seal fires"
        );

        let chain = audit.lock().await;
        assert!(
            chain.verify().is_ok(),
            "audit chain must remain internally consistent even after an auto-seal event"
        );
        assert!(
            chain
                .entries()
                .iter()
                .any(|e| e.event.starts_with("AUTO-SEAL triggered")),
            "the seal event itself must be audit-logged, not just silently applied"
        );

        drop(chain);
        assert_eq!(
            status_of(&router, "/secrets/db-password").await,
            StatusCode::SERVICE_UNAVAILABLE
        );
    }

    #[tokio::test]
    async fn a_read_burst_right_after_the_start_triggers_auto_seal() {
        // No earlier reads at all: a node that was just started and unsealed.
        // One bucket of an hour, so that a slow machine cannot spread the burst.
        let detector =
            sentinel_anomaly::AnomalyDetector::new(std::time::Duration::from_secs(3600), 10, 3.0)
                .with_min_burst(8);
        let (state, _dir) = test_state_with_detector(detector).await;
        let kek = state.kek.clone();
        let router = app(state);
        let put = axum::http::Request::builder()
            .method("PUT")
            .uri("/secrets/db-password")
            .body(axum::body::Body::from("hunter2"))
            .unwrap();
        router.clone().oneshot(put).await.unwrap();

        for i in 1..=8 {
            let expected = if i < 8 {
                StatusCode::OK
            } else {
                StatusCode::SERVICE_UNAVAILABLE
            };
            assert_eq!(
                status_of(&router, "/secrets/db-password").await,
                expected,
                "read #{i}"
            );
        }
        assert!(kek.lock().await.is_none(), "the vault sealed itself");
    }

    #[tokio::test]
    async fn list_while_sealed_returns_503() {
        let (state, _dir) = sealed_state().await;
        state.storage.put("secrets/hidden", vec![1]).await.unwrap();
        let router = app(state);
        let req = axum::http::Request::builder()
            .uri("/secrets")
            .body(axum::body::Body::empty())
            .unwrap();
        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "a sealed vault must not reveal key names"
        );
    }

    #[tokio::test]
    async fn delete_while_sealed_returns_503_and_leaves_the_secret_intact() {
        let (state, _dir) = test_state().await;
        let kek_handle = state.kek.clone();
        let router = app(state);

        let put_req = axum::http::Request::builder()
            .method("PUT")
            .uri("/secrets/keep-me")
            .body(axum::body::Body::from("v"))
            .unwrap();
        assert_eq!(
            router.clone().oneshot(put_req).await.unwrap().status(),
            StatusCode::OK
        );

        let saved_kek = kek_handle.lock().await.take();
        let del_req = axum::http::Request::builder()
            .method("DELETE")
            .uri("/secrets/keep-me")
            .body(axum::body::Body::empty())
            .unwrap();
        assert_eq!(
            router.clone().oneshot(del_req).await.unwrap().status(),
            StatusCode::SERVICE_UNAVAILABLE
        );

        *kek_handle.lock().await = saved_kek;
        let get_req = axum::http::Request::builder()
            .uri("/secrets/keep-me")
            .body(axum::body::Body::empty())
            .unwrap();
        let resp = router.oneshot(get_req).await.unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "the sealed-state delete must not have removed anything"
        );
    }

    #[tokio::test]
    async fn a_write_on_a_node_that_is_not_leader_is_refused_and_stores_nothing() {
        use crate::state::test_support::{build, default_detector};
        // Peers exist but never answer, so this node can never win an election.
        struct Silent;
        #[async_trait::async_trait]
        impl sentinel_consensus::Transport for Silent {
            async fn send_request_vote(
                &self,
                p: u64,
                _: sentinel_consensus::RequestVoteRequest,
            ) -> Result<sentinel_consensus::RequestVoteResponse, sentinel_consensus::TransportError>
            {
                Err(sentinel_consensus::TransportError::Unreachable(p))
            }
            async fn send_append_entries(
                &self,
                p: u64,
                _: sentinel_consensus::AppendEntriesRequest,
            ) -> Result<sentinel_consensus::AppendEntriesResponse, sentinel_consensus::TransportError>
            {
                Err(sentinel_consensus::TransportError::Unreachable(p))
            }
        }
        let kek = sentinel_crypto::SecretBytes::new(vec![0x42u8; KEY_LEN]);
        let (state, _dir) = build(
            Some(kek),
            default_detector(),
            UnsealState::new(2),
            vec![2, 3],
            std::sync::Arc::new(Silent),
            std::time::Duration::from_secs(1),
        )
        .await;
        let storage = state.storage.clone();
        let router = app(state);

        let req = axum::http::Request::builder()
            .method("PUT")
            .uri("/secrets/k")
            .body(axum::body::Body::from("v"))
            .unwrap();
        assert_eq!(
            router.oneshot(req).await.unwrap().status(),
            StatusCode::MISDIRECTED_REQUEST
        );
        assert!(
            storage.get("secrets/k").await.is_err(),
            "a refused write must leave no trace"
        );
    }

    #[tokio::test]
    async fn a_leader_that_cannot_reach_a_majority_does_not_apply_the_write() {
        // The bug this phase fixes: the old handler proposed and then wrote
        // straight to storage, so a partitioned leader "succeeded" with data
        // no other node had. Now the write waits for a majority, times out,
        // and storage is untouched.
        use crate::state::test_support::{VotesButNoReplication, build, default_detector};
        let kek = sentinel_crypto::SecretBytes::new(vec![0x42u8; KEY_LEN]);
        let (state, _dir) = build(
            Some(kek),
            default_detector(),
            UnsealState::new(2),
            vec![2, 3],
            std::sync::Arc::new(VotesButNoReplication),
            std::time::Duration::from_millis(400),
        )
        .await;
        // Wait until this node has actually become leader.
        tokio::time::timeout(std::time::Duration::from_secs(3), async {
            while state.raft.inspect().await.0 != sentinel_consensus::Role::Leader {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("node should win the (fake) election");

        let storage = state.storage.clone();
        let audit = state.audit.clone();
        let router = app(state);

        let put = axum::http::Request::builder()
            .method("PUT")
            .uri("/secrets/orphan")
            .body(axum::body::Body::from("secret"))
            .unwrap();
        let resp = router.clone().oneshot(put).await.unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::GATEWAY_TIMEOUT,
            "an unconfirmed write must not report success"
        );

        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert!(
            storage.get("secrets/orphan").await.is_err(),
            "the write must not have reached storage"
        );
        assert!(
            !audit
                .lock()
                .await
                .entries()
                .iter()
                .any(|e| e.event.starts_with("secret written: orphan")),
            "and must not be audited as written"
        );

        let del = axum::http::Request::builder()
            .method("DELETE")
            .uri("/secrets/orphan")
            .body(axum::body::Body::empty())
            .unwrap();
        assert_eq!(
            router.oneshot(del).await.unwrap().status(),
            StatusCode::GATEWAY_TIMEOUT
        );
    }

    #[tokio::test]
    async fn bad_secret_names_are_rejected_before_anything_is_proposed() {
        let (state, _dir) = test_state().await;
        let router = app(state);
        let long = "a".repeat(513);
        for name in [long.as_str(), "bad%0Aname", "tab%09name"] {
            let req = axum::http::Request::builder()
                .method("PUT")
                .uri(format!("/secrets/{name}"))
                .body(axum::body::Body::from("v"))
                .unwrap();
            assert_eq!(
                router.clone().oneshot(req).await.unwrap().status(),
                StatusCode::BAD_REQUEST,
                "name {name:.12?}"
            );
        }
    }

    #[tokio::test]
    async fn the_anomaly_seal_is_proposed_as_a_replicated_command_and_applied() {
        let (state, _dir) = test_state_with_detector(test_detector()).await;
        let audit = state.audit.clone();
        let router = app(state);

        let put = axum::http::Request::builder()
            .method("PUT")
            .uri("/secrets/k")
            .body(axum::body::Body::from("v"))
            .unwrap();
        router.clone().oneshot(put).await.unwrap();
        warm_up(&router, "/secrets/k").await;
        assert!(
            burst_until_sealed(&router, "/secrets/k").await,
            "the burst should seal the vault"
        );

        // The committed seal command comes back out of the log and is applied.
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            loop {
                if audit
                    .lock()
                    .await
                    .entries()
                    .iter()
                    .any(|e| e.event.contains("committed cluster-wide seal command"))
                {
                    return;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the replicated seal command should have been applied");
    }

    #[tokio::test]
    async fn lookups_of_names_that_do_not_exist_can_never_trip_the_auto_seal() {
        // The DoS this fixes: any client with a valid certificate could loop
        // over made-up names, the 404s counted as "reads", and the whole
        // vault sealed itself.
        let (state, _dir) = test_state_with_detector(test_detector()).await;
        let kek = state.kek.clone();
        let router = app(state);

        let put = axum::http::Request::builder()
            .method("PUT")
            .uri("/secrets/real")
            .body(axum::body::Body::from("v"))
            .unwrap();
        router.clone().oneshot(put).await.unwrap();
        // A normal baseline of successful reads...
        warm_up(&router, "/secrets/real").await;
        // ...then a flood of misses far larger than the burst that DOES seal the vault.
        for i in 0..600 {
            assert_eq!(
                status_of(&router, &format!("/secrets/missing-{i}")).await,
                StatusCode::NOT_FOUND,
                "request {i}"
            );
        }
        assert!(
            kek.lock().await.is_some(),
            "a flood of 404s must not seal the vault"
        );
        assert_eq!(
            status_of(&router, "/secrets/real").await,
            StatusCode::OK,
            "and the vault still serves real reads"
        );
    }

    #[tokio::test]
    async fn the_secret_that_triggers_the_seal_is_withheld() {
        let (state, _dir) = test_state_with_detector(test_detector()).await;
        let router = app(state);
        let put = axum::http::Request::builder()
            .method("PUT")
            .uri("/secrets/k")
            .body(axum::body::Body::from("TOP-SECRET"))
            .unwrap();
        router.clone().oneshot(put).await.unwrap();
        warm_up(&router, "/secrets/k").await;

        let mut leaked_after_seal = false;
        let mut sealed = false;
        for _ in 0..600 {
            let req = axum::http::Request::builder()
                .uri("/secrets/k")
                .body(axum::body::Body::empty())
                .unwrap();
            let resp = router.clone().oneshot(req).await.unwrap();
            let status = resp.status();
            let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .unwrap();
            if status == StatusCode::SERVICE_UNAVAILABLE {
                sealed = true;
                assert!(
                    !String::from_utf8_lossy(&body).contains("TOP-SECRET"),
                    "the sealing response must not carry the secret"
                );
            } else if sealed {
                leaked_after_seal = true;
            }
        }
        assert!(sealed, "the burst should have sealed the vault");
        assert!(!leaked_after_seal, "once sealed, no later read may succeed");
    }

    #[tokio::test]
    async fn one_ordinary_read_after_a_long_quiet_spell_does_not_seal_the_vault() {
        // Regression: after a quiet spell the baseline is all-zero buckets,
        // and the bare rule flagged a single, perfectly ordinary read as an
        // infinite-sigma outlier and sealed the vault. The quiet spells here
        // (1.5 s) are longer than the detector's whole 1 s window, so the
        // baseline really is all zeros when the next read arrives.
        let (state, _dir) = test_state_with_detector(test_detector()).await;
        let kek = state.kek.clone();
        let router = app(state);
        let put = axum::http::Request::builder()
            .method("PUT")
            .uri("/secrets/k")
            .body(axum::body::Body::from("v"))
            .unwrap();
        router.clone().oneshot(put).await.unwrap();

        assert_eq!(status_of(&router, "/secrets/k").await, StatusCode::OK);
        tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
        assert_eq!(
            status_of(&router, "/secrets/k").await,
            StatusCode::OK,
            "a lone read after a quiet spell must succeed"
        );
        tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
        assert_eq!(
            status_of(&router, "/secrets/k").await,
            StatusCode::OK,
            "and so must the next one"
        );
        assert!(
            kek.lock().await.is_some(),
            "the vault must still be unsealed"
        );
    }

    #[tokio::test]
    async fn an_anomaly_on_a_follower_is_forwarded_to_the_peers_instead_of_being_dropped() {
        use crate::state::test_support::build;
        use std::sync::atomic::{AtomicUsize, Ordering};
        struct Silent;
        #[async_trait::async_trait]
        impl sentinel_consensus::Transport for Silent {
            async fn send_request_vote(
                &self,
                p: u64,
                _: sentinel_consensus::RequestVoteRequest,
            ) -> Result<sentinel_consensus::RequestVoteResponse, sentinel_consensus::TransportError>
            {
                Err(sentinel_consensus::TransportError::Unreachable(p))
            }
            async fn send_append_entries(
                &self,
                p: u64,
                _: sentinel_consensus::AppendEntriesRequest,
            ) -> Result<sentinel_consensus::AppendEntriesResponse, sentinel_consensus::TransportError>
            {
                Err(sentinel_consensus::TransportError::Unreachable(p))
            }
        }
        struct Recorder(Arc<AtomicUsize>, Arc<std::sync::Mutex<String>>);
        #[async_trait::async_trait]
        impl crate::transport::SealForwarder for Recorder {
            async fn forward_seal(&self, reason: &str) -> usize {
                self.0.fetch_add(1, Ordering::SeqCst);
                *self.1.lock().unwrap() = reason.to_string();
                1
            }
        }

        let kek = sentinel_crypto::SecretBytes::new(vec![0x42u8; KEY_LEN]);
        let detector = test_detector();
        // Peers exist but never answer, so this node is permanently a follower.
        let (mut state, _dir) = build(
            Some(sentinel_crypto::SecretBytes::new(vec![0x42u8; KEY_LEN])),
            detector,
            UnsealState::new(2),
            vec![2, 3],
            Arc::new(Silent),
            std::time::Duration::from_secs(1),
        )
        .await;
        let calls = Arc::new(AtomicUsize::new(0));
        let reason = Arc::new(std::sync::Mutex::new(String::new()));
        state.seal_forwarder = Arc::new(Recorder(calls.clone(), reason.clone()));

        // A follower cannot take writes through Raft, so place the ciphertext directly.
        let blob = secret_codec::seal_v2(&kek, "k", b"v").unwrap();
        state.storage.put("secrets/k", blob).await.unwrap();
        let kek_handle = state.kek.clone();
        let router = app(state);

        warm_up(&router, "/secrets/k").await;
        assert!(
            burst_until_sealed(&router, "/secrets/k").await,
            "the burst should seal the follower"
        );
        assert!(
            kek_handle.lock().await.is_none(),
            "the follower seals itself immediately"
        );

        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            while calls.load(Ordering::SeqCst) == 0 {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the seal should have been forwarded to the peers");
        assert_eq!(calls.load(Ordering::SeqCst), 1, "forwarded exactly once");
        assert!(reason.lock().unwrap().contains("access rate anomaly"));
    }

    /// A sink that always fails, standing in for a full or failed disk.
    #[derive(Debug)]
    struct DeadDisk;
    impl sentinel_audit::AuditSink for DeadDisk {
        fn persist(
            &mut self,
            _: &sentinel_audit::AuditEntry,
        ) -> Result<(), sentinel_audit::AuditError> {
            Err(sentinel_audit::AuditError::Io("disk full".into()))
        }
    }

    #[tokio::test]
    async fn when_the_audit_log_cannot_be_written_secret_operations_are_refused() {
        let (state, _dir) = test_state().await;
        let router = app(state.clone());

        let put = axum::http::Request::builder()
            .method("PUT")
            .uri("/secrets/k")
            .body(axum::body::Body::from("v"))
            .unwrap();
        assert_eq!(
            router.clone().oneshot(put).await.unwrap().status(),
            StatusCode::OK,
            "healthy: works"
        );

        // The disk fails: the very next audit write is lost and the chain degrades.
        *state.audit.lock().await =
            sentinel_audit::AuditChain::with_sink(vec![], Box::new(DeadDisk)).unwrap();
        state
            .audit
            .lock()
            .await
            .append("this entry cannot be saved");
        assert!(!state.audit.lock().await.is_healthy());

        for (method, uri, body) in [
            ("GET", "/secrets/k", ""),
            ("PUT", "/secrets/k2", "v"),
            ("DELETE", "/secrets/k", ""),
            ("GET", "/secrets", ""),
        ] {
            let req = axum::http::Request::builder()
                .method(method)
                .uri(uri)
                .body(axum::body::Body::from(body))
                .unwrap();
            let resp = router.clone().oneshot(req).await.unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::SERVICE_UNAVAILABLE,
                "{method} {uri} must be refused without a durable audit record"
            );
        }
        assert!(
            state.storage.get("secrets/k2").await.is_err(),
            "the refused write must not have happened"
        );
        assert!(
            state.kek.lock().await.is_some(),
            "refusing is not the same as sealing"
        );
    }

    #[tokio::test]
    async fn a_read_whose_audit_record_cannot_be_saved_is_refused() {
        let (state, _dir) = test_state().await;
        let router = app(state.clone());
        let put = axum::http::Request::builder()
            .method("PUT")
            .uri("/secrets/k")
            .body(axum::body::Body::from("v"))
            .unwrap();
        assert_eq!(
            router.clone().oneshot(put).await.unwrap().status(),
            StatusCode::OK
        );

        // The disk fails while the chain still looks healthy: the read gets
        // past the health check, but its own record cannot be saved.
        *state.audit.lock().await =
            sentinel_audit::AuditChain::with_sink(vec![], Box::new(DeadDisk)).unwrap();
        assert!(state.audit.lock().await.is_healthy());
        let get = axum::http::Request::builder()
            .uri("/secrets/k")
            .body(axum::body::Body::empty())
            .unwrap();
        let resp = router.clone().oneshot(get).await.unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "no durable record, no secret"
        );
        let body = axum::body::to_bytes(resp.into_body(), 1 << 16)
            .await
            .unwrap();
        assert_ne!(&body[..], b"v", "the value is not returned");
        assert!(
            !state.audit.lock().await.is_healthy(),
            "and the chain is now degraded"
        );
    }

    // ---- linearizable reads ------------------------------------------------

    async fn status_and_body(router: &Router, uri: &str) -> (StatusCode, Vec<u8>) {
        let req = axum::http::Request::builder()
            .uri(uri)
            .body(axum::body::Body::empty())
            .unwrap();
        let resp = router.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        (status, body.to_vec())
    }

    #[tokio::test]
    async fn a_consistent_read_on_the_leader_returns_the_latest_value() {
        let (state, _dir) = test_state().await;
        let router = app(state.clone());
        let put = axum::http::Request::builder()
            .method("PUT")
            .uri("/secrets/db")
            .body(axum::body::Body::from("v2"))
            .unwrap();
        assert_eq!(
            router.clone().oneshot(put).await.unwrap().status(),
            StatusCode::OK
        );

        assert_eq!(
            status_and_body(&router, "/secrets/db?consistent=true").await,
            (StatusCode::OK, b"v2".to_vec())
        );
        let (status, body) = status_and_body(&router, "/secrets?consistent=true").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            serde_json::from_slice::<Vec<String>>(&body).unwrap(),
            vec!["db"]
        );
        assert_eq!(
            status_and_body(&router, "/secrets/nope?consistent=true")
                .await
                .0,
            StatusCode::NOT_FOUND
        );
    }

    /// Before phase 55 a consistent read on a cluster that had taken no write
    /// since its election waited for the leader's no-op, which the state
    /// machine is never given, and timed out.
    #[tokio::test]
    async fn a_consistent_read_works_before_any_write() {
        let (state, _dir) = test_state().await;
        let router = app(state.clone());
        let started = std::time::Instant::now();
        let (status, body) = status_and_body(&router, "/secrets?consistent=true").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            serde_json::from_slice::<Vec<String>>(&body).unwrap(),
            Vec::<String>::new()
        );
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
    }

    /// A leader that has lost its majority still believes it leads. A plain
    /// read is served from its storage (and may be stale); a consistent one
    /// is refused, because it cannot prove no newer leader took a write.
    #[tokio::test]
    async fn a_leader_without_a_majority_refuses_consistent_reads_but_not_plain_ones() {
        use crate::state::test_support::{VotesButNoReplication, build, default_detector};
        let kek = sentinel_crypto::SecretBytes::new(vec![0x42u8; KEY_LEN]);
        let (state, _dir) = build(
            Some(kek),
            default_detector(),
            UnsealState::new(2),
            vec![2, 3],
            std::sync::Arc::new(VotesButNoReplication),
            std::time::Duration::from_millis(300),
        )
        .await;
        tokio::time::timeout(std::time::Duration::from_secs(3), async {
            while state.raft.inspect().await.0 != sentinel_consensus::Role::Leader {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("node should win the (fake) election");
        state.storage.put("secrets/old", vec![1]).await.unwrap();
        let router = app(state.clone());

        assert_eq!(
            status_and_body(&router, "/secrets/old?consistent=true")
                .await
                .0,
            StatusCode::GATEWAY_TIMEOUT
        );
        assert_eq!(
            status_and_body(&router, "/secrets?consistent=true").await.0,
            StatusCode::GATEWAY_TIMEOUT
        );
        assert_eq!(
            status_and_body(&router, "/secrets").await.0,
            StatusCode::OK,
            "a plain listing is still served from local storage"
        );
        assert_eq!(
            crate::metrics::Metrics::get(&state.metrics.secret_reads),
            0,
            "a refused read is not a read"
        );
    }

    /// A transport through which nothing ever arrives: the node never wins an
    /// election, so it is never the leader.
    struct NobodyAnswers;

    #[async_trait::async_trait]
    impl sentinel_consensus::Transport for NobodyAnswers {
        async fn send_request_vote(
            &self,
            peer_id: u64,
            _req: sentinel_consensus::RequestVoteRequest,
        ) -> Result<sentinel_consensus::RequestVoteResponse, sentinel_consensus::TransportError>
        {
            Err(sentinel_consensus::TransportError::Unreachable(peer_id))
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

    #[tokio::test]
    async fn on_a_follower_consistent_reads_are_421_and_the_setting_makes_them_the_default() {
        use crate::state::test_support::{build, default_detector};
        let kek = sentinel_crypto::SecretBytes::new(vec![0x42u8; KEY_LEN]);
        let (mut state, _dir) = build(
            Some(kek),
            default_detector(),
            UnsealState::new(2),
            vec![2, 3],
            std::sync::Arc::new(NobodyAnswers),
            std::time::Duration::from_millis(300),
        )
        .await;
        state.storage.put("secrets/k", vec![1]).await.unwrap();

        let router = app(state.clone());
        assert_eq!(
            status_and_body(&router, "/secrets/k?consistent=true")
                .await
                .0,
            StatusCode::MISDIRECTED_REQUEST
        );

        state.linearizable_reads = true;
        let router = app(state.clone());
        assert_eq!(
            status_and_body(&router, "/secrets").await.0,
            StatusCode::MISDIRECTED_REQUEST,
            "linearizable_reads makes every read consistent"
        );
        assert_eq!(
            status_and_body(&router, "/secrets?consistent=false")
                .await
                .0,
            StatusCode::OK,
            "a request may still ask for a plain read"
        );
    }
}
