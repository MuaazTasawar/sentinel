//! Auto-unseal through AWS KMS (phase 55).
//!
//! Without it, every node that restarts comes back sealed and waits for a
//! quorum of key holders. With it, a restarted node unseals itself, by asking
//! KMS to decrypt a copy of the root key that KMS encrypted earlier.
//!
//! * **Arming.** An admin calls `POST /sys/auto-unseal` on an unsealed node
//!   configured with `auto_unseal_kms_key_id`. The node has KMS encrypt the
//!   root key under that key, bound to an encryption context that names the
//!   vault's key canary, decrypts the result once to prove the round trip,
//!   and commits it through Raft ([`Command::SetAutoUnseal`]), with the log
//!   index it is armed at. Every node holds it, and snapshots carry it.
//! * **Unsealing.** A node configured for it tries when it starts, and every
//!   10 seconds until it is unsealed (by this or by shares). It never tries
//!   again after that while it runs: a node sealed while running (by an
//!   admin, or by the anomaly detector) stays sealed until a restart.
//! * **A seal disarms it.** If a cluster-wide seal or a rekey was committed
//!   after the arming, a restart does not unseal: the key holders unseal with
//!   their shares and an admin arms it again. So a seal cannot be undone by
//!   restarting nodes. (A rekey also changes the canary, so the old copy is
//!   bound to the wrong context anyway.)
//! * `DELETE /sys/auto-unseal` disarms it for the whole cluster, sealed or not.
//!
//! What this gives away: whoever can make KMS decrypt with that key, and can
//! read a node's storage, holds the root key. The shares stay valid and stay
//! the way back; KMS becomes a second way in, which is why it is off unless
//! configured and armed.
//!
//! [`Command::SetAutoUnseal`]: crate::statemachine::Command::SetAutoUnseal

use std::collections::BTreeMap;
use std::sync::Mutex as StdMutex;
use std::time::Duration;

use axum::extract::State;
use axum::{Extension, Json};
use sentinel_crypto::SecretBytes;
use sentinel_crypto::canary;
use sentinel_crypto::envelope::{EnvelopeCiphertext, KEY_LEN};
use sentinel_storage::{Storage, StorageError};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;

use crate::audit_anchor::hex;
use crate::aws_kms::Kms;
use crate::config::NodeConfig;
use crate::errors::AppError;
use crate::handlers::unseal::CANARY_KEY;
use crate::middleware::mtls::ClientIdentity;
use crate::snapshot::{LAST_SEAL_KEY, load_u64};
use crate::state::AppState;
use crate::statemachine::Command;
use sentinel_audit::AuditChain;

/// Where the armed copy is stored.
pub const AUTO_UNSEAL_KEY: &str = "sys/auto-unseal";

/// What an admin's arming proposes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Arming {
    /// The KMS key it was encrypted under.
    pub key_id: String,
    /// The root key, as KMS encrypted it.
    pub blob: Vec<u8>,
    /// Which canary it is bound to (see [`context`]).
    pub canary_digest: String,
    /// Who armed it.
    pub by: String,
}

/// What every node stores: the arming, and where in the log it was armed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Armed {
    #[serde(flatten)]
    pub arming: Arming,
    pub armed_at: u64,
}

/// The first 128 bits of the canary's SHA-256, in hex.
pub fn canary_digest(canary_blob: &[u8]) -> String {
    hex(&Sha256::digest(canary_blob)[..16])
}

/// The KMS encryption context: the copy only decrypts for this vault's key.
pub fn context(canary_digest: &str) -> BTreeMap<String, String> {
    BTreeMap::from([
        ("sentinel-purpose".to_string(), "root-key".to_string()),
        ("sentinel-canary".to_string(), canary_digest.to_string()),
    ])
}

pub async fn load(storage: &dyn Storage) -> Result<Option<Armed>, StorageError> {
    match storage.get(AUTO_UNSEAL_KEY).await {
        Ok(bytes) => Ok(serde_json::from_slice(&bytes).ok()),
        Err(StorageError::NotFound(_)) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Applies a committed arming (`Some`) or disarming (`None`).
pub(crate) async fn apply(
    storage: &dyn Storage,
    audit: &Mutex<AuditChain>,
    arming: Option<Arming>,
    index: u64,
) -> Result<(), StorageError> {
    match arming {
        Some(arming) => {
            let note = format!(
                "auto-unseal ARMED by {} (log index {index}): a restarted node configured with KMS key {} unseals itself until the next cluster-wide seal or rekey",
                arming.by, arming.key_id
            );
            let armed = Armed {
                arming,
                armed_at: index,
            };
            storage
                .put(
                    AUTO_UNSEAL_KEY,
                    serde_json::to_vec(&armed).expect("always serializes"),
                )
                .await?;
            audit.lock().await.append(note);
        }
        None => {
            match storage.delete(AUTO_UNSEAL_KEY).await {
                Ok(()) | Err(StorageError::NotFound(_)) => {}
                Err(e) => return Err(e),
            }
            audit.lock().await.append(format!(
                "auto-unseal disarmed (log index {index}): restarted nodes wait for the key holders"
            ));
        }
    }
    Ok(())
}

/// This node's side of it: the KMS client if configured, and what happened.
#[derive(Debug, Default)]
pub struct AutoUnseal {
    kms: Option<Kms>,
    key_id: Option<String>,
    problem: StdMutex<Option<String>>,
    unsealed: StdMutex<Option<String>>,
}

impl AutoUnseal {
    pub fn from_config(cfg: &NodeConfig) -> anyhow::Result<Self> {
        let Some(key_id) = cfg.auto_unseal_kms_key_id.clone().filter(|k| !k.is_empty()) else {
            if cfg.kms_endpoint.is_some() {
                tracing::warn!(
                    "kms_endpoint is set but auto_unseal_kms_key_id is not: auto-unseal is off"
                );
            }
            return Ok(Self::default());
        };
        let kms = Kms::new(cfg.aws_region.clone(), cfg.kms_endpoint.clone())
            .map_err(|e| anyhow::anyhow!("auto-unseal: {e}"))?;
        tracing::warn!(
            key_id = %key_id,
            "auto-unseal is configured: once an admin arms it, this node unseals itself through KMS when it restarts"
        );
        Ok(Self {
            kms: Some(kms),
            key_id: Some(key_id),
            ..Self::default()
        })
    }

    #[cfg(test)]
    pub fn with_kms(kms: Kms, key_id: &str) -> Self {
        Self {
            kms: Some(kms),
            key_id: Some(key_id.into()),
            ..Self::default()
        }
    }

    pub fn problem(&self) -> Option<String> {
        self.problem.lock().unwrap().clone()
    }

    fn set_problem(&self, p: Option<String>) -> bool {
        let mut cur = self.problem.lock().unwrap();
        let changed = *cur != p;
        *cur = p;
        changed
    }
}

/// What one attempt found.
#[derive(Debug, PartialEq, Eq)]
pub enum Attempt {
    /// This node is not configured for it.
    NotConfigured,
    /// Already unsealed.
    AlreadyUnsealed,
    /// The cluster holds no armed copy.
    NotArmed,
    /// The cluster holds one, but it no longer applies.
    Disarmed(String),
    /// Unsealed.
    Unsealed,
    /// It should have worked and did not.
    Failed(String),
    /// This node could not yet confirm that it has applied everything the
    /// cluster committed (no leader yet, or no majority), so what it holds
    /// may predate a seal or a disarm. Tried again shortly; not a problem.
    Waiting(String),
}

pub async fn attempt(state: &AppState) -> Attempt {
    let au = &state.auto_unseal;
    let (Some(kms), Some(key_id)) = (&au.kms, &au.key_id) else {
        return Attempt::NotConfigured;
    };
    if state.kek.lock().await.is_some() {
        return Attempt::AlreadyUnsealed;
    }
    // What this node holds may be behind the cluster: a node that was down
    // or cut off while the cluster sealed or disarmed would otherwise act on
    // the arming it still holds. So first catch up to the leader's commit
    // index, confirmed with a majority (the read barrier of a consistent
    // read). A node that cannot reach a majority does not unseal itself.
    if let Err(e) = crate::handlers::secrets::read_barrier(state).await {
        return Attempt::Waiting(format!(
            "cannot yet confirm this node has caught up with the cluster: {e}"
        ));
    }
    let armed = match load(&*state.storage).await {
        Ok(Some(a)) => a,
        Ok(None) => return Attempt::NotArmed,
        Err(e) => return Attempt::Failed(format!("cannot read the armed copy: {e}")),
    };
    let last_seal = match load_u64(&*state.storage, LAST_SEAL_KEY).await {
        Ok(i) => i,
        Err(e) => return Attempt::Failed(format!("cannot read the last seal: {e}")),
    };
    if last_seal > armed.armed_at {
        return Attempt::Disarmed(format!(
            "a cluster-wide seal or rekey was committed at log index {last_seal}, after auto-unseal was armed at {}: unseal with the shares, then arm it again",
            armed.armed_at
        ));
    }
    if armed.arming.key_id != *key_id {
        return Attempt::Failed(format!(
            "the cluster armed auto-unseal with KMS key {} but this node is configured with {key_id}",
            armed.arming.key_id
        ));
    }
    let canary_blob = match state.storage.get(CANARY_KEY).await {
        Ok(b) => b,
        Err(e) => return Attempt::Failed(format!("cannot read the key canary: {e}")),
    };
    if canary_digest(&canary_blob) != armed.arming.canary_digest {
        return Attempt::Disarmed(
            "the vault's root key changed since auto-unseal was armed: unseal with the shares, then arm it again".into(),
        );
    }
    let plain = match kms
        .decrypt(
            key_id,
            &armed.arming.blob,
            &context(&armed.arming.canary_digest),
        )
        .await
    {
        Ok(p) => p,
        Err(e) => return Attempt::Failed(format!("KMS did not decrypt the root key: {e}")),
    };
    let canary: EnvelopeCiphertext = match sentinel_codec::deserialize(&canary_blob) {
        Ok(c) => c,
        Err(e) => return Attempt::Failed(format!("corrupt key canary: {e}")),
    };
    let kek = SecretBytes::new(plain.to_vec());
    if kek.len() != KEY_LEN || !canary::verify(&kek, &canary) {
        return Attempt::Failed(
            "KMS returned a key that does not open this vault (its canary does not verify)".into(),
        );
    }
    {
        let mut guard = state.kek.lock().await;
        if guard.is_some() {
            return Attempt::AlreadyUnsealed;
        }
        *guard = Some(kek);
    }
    crate::metrics::Metrics::bump(&state.metrics.auto_unseals);
    let note = format!(
        "vault UNSEALED automatically through KMS key {key_id} (auto-unseal armed at log index {} by {})",
        armed.armed_at, armed.arming.by
    );
    *au.unsealed.lock().unwrap() = Some(note.clone());
    state.audit.lock().await.append(note);
    Attempt::Unsealed
}

/// Tries at start-up and every 10 seconds, until this node is unsealed.
pub fn spawn(state: AppState) {
    if state.auto_unseal.kms.is_none() {
        return;
    }
    tokio::spawn(async move {
        let mut last: Option<String> = None;
        loop {
            let result = attempt(&state).await;
            let (problem, done) = match &result {
                Attempt::Unsealed => {
                    tracing::info!("unsealed through KMS");
                    (None, true)
                }
                Attempt::AlreadyUnsealed | Attempt::NotConfigured => (None, true),
                Attempt::NotArmed => (None, false),
                Attempt::Waiting(why) => {
                    tracing::debug!(reason = %why, "auto-unseal waits for the cluster");
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    continue;
                }
                Attempt::Disarmed(why) | Attempt::Failed(why) => (Some(why.clone()), false),
            };
            let failed = matches!(result, Attempt::Failed(_));
            if state
                .auto_unseal
                .set_problem(problem.clone().filter(|_| failed))
                || problem != last
            {
                if let Some(p) = &problem {
                    if failed {
                        tracing::error!(problem = %p, "auto-unseal failed; trying again in 10 s");
                        state
                            .audit
                            .lock()
                            .await
                            .append(format!("auto-unseal FAILED: {p}"));
                    } else {
                        tracing::warn!(reason = %p, "auto-unseal does not apply; waiting for the key holders");
                    }
                }
                last = problem;
            }
            if done {
                return;
            }
            tokio::time::sleep(Duration::from_secs(10)).await;
        }
    });
}

/// `POST /sys/auto-unseal` (admins): arm it for the whole cluster.
pub async fn arm(
    State(state): State<AppState>,
    Extension(identity): Extension<ClientIdentity>,
) -> Result<Json<Value>, AppError> {
    let au = &state.auto_unseal;
    let (Some(kms), Some(key_id)) = (&au.kms, &au.key_id) else {
        return Err(AppError::Conflict(
            "this node is not configured for auto-unseal: set auto_unseal_kms_key_id (and the AWS region and credentials) and restart it".into(),
        ));
    };
    let canary_blob = match state.storage.get(CANARY_KEY).await {
        Ok(b) => b,
        Err(StorageError::NotFound(_)) => {
            return Err(AppError::Conflict(
                "the vault has no key canary yet; it cannot be armed".into(),
            ));
        }
        Err(e) => return Err(e.into()),
    };
    let digest = canary_digest(&canary_blob);
    let ctx = context(&digest);
    let root = {
        let guard = state.kek.lock().await;
        let kek = guard.as_ref().ok_or(AppError::Sealed)?;
        zeroize::Zeroizing::new(kek.expose().to_vec())
    };
    let blob = kms
        .encrypt(key_id, &root, &ctx)
        .await
        .map_err(|e| AppError::Upstream(format!("KMS did not encrypt the root key: {e}")))?;
    let back = kms.decrypt(key_id, &blob, &ctx).await.map_err(|e| {
        AppError::Upstream(format!(
            "KMS encrypted the root key but did not decrypt it again, so nothing was armed: {e}"
        ))
    })?;
    if back.as_slice() != root.as_slice() {
        return Err(AppError::Upstream(
            "KMS decrypted the root key to something else, so nothing was armed".into(),
        ));
    }
    crate::handlers::secrets::commit(
        &state,
        Command::SetAutoUnseal {
            arming: Some(Arming {
                key_id: key_id.clone(),
                blob,
                canary_digest: digest,
                by: identity.0.clone(),
            }),
        },
    )
    .await?;
    Ok(Json(json!({ "armed": true, "key_id": key_id })))
}

/// `DELETE /sys/auto-unseal` (admins): disarm it for the whole cluster.
pub async fn disarm(State(state): State<AppState>) -> Result<Json<Value>, AppError> {
    crate::handlers::secrets::commit(&state, Command::SetAutoUnseal { arming: None }).await?;
    Ok(Json(json!({ "armed": false })))
}

/// `GET /sys/auto-unseal` (admins): where it stands, for the cluster and here.
pub async fn status(State(state): State<AppState>) -> Result<Json<Value>, AppError> {
    let armed = load(&*state.storage).await?;
    let last_seal = load_u64(&*state.storage, LAST_SEAL_KEY).await?;
    let au = &state.auto_unseal;
    Ok(Json(json!({
        "node": state.raft.node_id(),
        "configured_key_id": au.key_id,
        "armed": armed.as_ref().map(|a| json!({
            "key_id": a.arming.key_id,
            "armed_at": a.armed_at,
            "by": a.arming.by,
            "disarmed_by_seal": last_seal > a.armed_at,
        })),
        "last_seal_index": last_seal,
        "problem": au.problem(),
        "unsealed_automatically": au.unsealed.lock().unwrap().clone(),
    })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aws_kms::Credentials;
    use crate::state::test_support::unsealed_state;
    use axum::http::HeaderMap;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU8, Ordering};

    /// How the stub KMS behaves.
    const NORMAL: u8 = 0;
    const DOWN: u8 = 1;
    const WRONG_KEY: u8 = 2;

    /// What the stub keeps for a blob: key id, plaintext, context.
    type Stored = (String, Vec<u8>, Value);

    #[derive(Default)]
    struct Stub {
        /// blob id -> (key id, plaintext, context)
        blobs: StdMutex<BTreeMap<Vec<u8>, Stored>>,
        mode: AtomicU8,
    }

    fn creds() -> Credentials {
        Credentials {
            access_key_id: "AKIDTEST".into(),
            secret_access_key: zeroize::Zeroizing::new("test-secret".into()),
            session_token: None,
        }
    }

    fn refuse(kind: &str) -> (axum::http::StatusCode, Json<Value>) {
        (
            axum::http::StatusCode::BAD_REQUEST,
            Json(json!({ "__type": kind, "message": kind })),
        )
    }

    /// Checks the signature (by recomputing it from what arrived) and does
    /// what KMS does with the two calls.
    async fn kms(
        State(stub): State<Arc<Stub>>,
        headers: HeaderMap,
        body: axum::body::Bytes,
    ) -> (axum::http::StatusCode, Json<Value>) {
        use base64::Engine as _;
        let b64 = base64::engine::general_purpose::STANDARD;
        if stub.mode.load(Ordering::SeqCst) == DOWN {
            return (
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "__type": "KMSInternalException" })),
            );
        }
        let h = |n: &str| headers.get(n).and_then(|v| v.to_str().ok()).unwrap_or("");
        let date = h("x-amz-date").to_string();
        let signed = [
            ("content-type", h("content-type")),
            ("host", h("host")),
            ("x-amz-date", date.as_str()),
            ("x-amz-target", h("x-amz-target")),
        ];
        let want = crate::aws_kms::authorization(
            "POST",
            "/",
            "",
            &signed,
            &body,
            &creds(),
            "eu-west-1",
            "kms",
            &date,
        );
        if h("authorization") != want {
            return refuse("InvalidSignatureException");
        }
        let req: Value = serde_json::from_slice(&body).unwrap();
        let key = req["KeyId"].as_str().unwrap_or("").to_string();
        match h("x-amz-target") {
            "TrentService.Encrypt" => {
                if key != "alias/test" {
                    return refuse("NotFoundException");
                }
                let plain = b64.decode(req["Plaintext"].as_str().unwrap()).unwrap();
                let id = rand::random::<[u8; 16]>().to_vec();
                stub.blobs
                    .lock()
                    .unwrap()
                    .insert(id.clone(), (key, plain, req["EncryptionContext"].clone()));
                (
                    axum::http::StatusCode::OK,
                    Json(json!({ "CiphertextBlob": b64.encode(id) })),
                )
            }
            "TrentService.Decrypt" => {
                let id = b64.decode(req["CiphertextBlob"].as_str().unwrap()).unwrap();
                let blobs = stub.blobs.lock().unwrap();
                let Some((k, plain, ctx)) = blobs.get(&id) else {
                    return refuse("InvalidCiphertextException");
                };
                if *k != key {
                    return refuse("IncorrectKeyException");
                }
                if *ctx != req["EncryptionContext"] {
                    return refuse("InvalidCiphertextException");
                }
                let out = if stub.mode.load(Ordering::SeqCst) == WRONG_KEY {
                    vec![0x11; plain.len()]
                } else {
                    plain.clone()
                };
                (
                    axum::http::StatusCode::OK,
                    Json(json!({ "Plaintext": b64.encode(out) })),
                )
            }
            _ => refuse("UnknownOperationException"),
        }
    }

    async fn setup(key_id: &str) -> (AppState, tempfile::TempDir, Arc<Stub>, Vec<u8>) {
        let stub = Arc::new(Stub::default());
        let app = axum::Router::new()
            .route("/", axum::routing::post(kms))
            .with_state(stub.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let (mut state, dir) = unsealed_state().await;
        let root = state.kek.lock().await.as_ref().unwrap().expose().to_vec();
        let canary = canary::create(state.kek.lock().await.as_ref().unwrap()).unwrap();
        state
            .storage
            .put(CANARY_KEY, sentinel_codec::serialize(&canary).unwrap())
            .await
            .unwrap();
        let kms = Kms::for_tests(creds(), "eu-west-1", &format!("http://{addr}"));
        state.auto_unseal = Arc::new(AutoUnseal::with_kms(kms, key_id));
        (state, dir, stub, root)
    }

    fn admin() -> Extension<ClientIdentity> {
        Extension(ClientIdentity("root".into()))
    }

    async fn restart(state: &AppState) {
        *state.kek.lock().await = None;
    }

    async fn audited(state: &AppState, text: &str) -> bool {
        state
            .audit
            .lock()
            .await
            .entries()
            .iter()
            .any(|e| e.event.contains(text))
    }

    #[tokio::test]
    async fn once_armed_a_restarted_node_unseals_itself_with_the_same_key() {
        let (state, _d, _stub, root) = setup("alias/test").await;
        assert_eq!(attempt(&state).await, Attempt::AlreadyUnsealed);
        restart(&state).await;
        assert_eq!(attempt(&state).await, Attempt::NotArmed);
        *state.kek.lock().await = Some(SecretBytes::new(root.clone()));

        let _ = arm(State(state.clone()), admin()).await.unwrap();
        let armed = load(&*state.storage).await.unwrap().unwrap();
        assert_eq!(armed.arming.key_id, "alias/test");
        assert_eq!(armed.arming.by, "root");
        assert!(audited(&state, "auto-unseal ARMED by root").await);

        restart(&state).await;
        assert_eq!(attempt(&state).await, Attempt::Unsealed);
        assert_eq!(state.kek.lock().await.as_ref().unwrap().expose(), &root[..]);
        assert!(
            audited(
                &state,
                "vault UNSEALED automatically through KMS key alias/test"
            )
            .await
        );
        assert_eq!(crate::metrics::Metrics::get(&state.metrics.auto_unseals), 1);
    }

    #[tokio::test]
    async fn a_cluster_seal_after_arming_disarms_it_until_it_is_armed_again() {
        let (state, _d, _stub, root) = setup("alias/test").await;
        let _ = arm(State(state.clone()), admin()).await.unwrap();
        crate::handlers::secrets::commit(
            &state,
            Command::Seal {
                reason: "test".into(),
            },
        )
        .await
        .unwrap();
        assert!(state.kek.lock().await.is_none());
        let Attempt::Disarmed(why) = attempt(&state).await else {
            panic!("a seal after arming must disarm it");
        };
        assert!(why.contains("seal or rekey"), "{why}");
        let Json(s) = status(State(state.clone())).await.unwrap();
        assert_eq!(s["armed"]["disarmed_by_seal"], true);

        // The holders unseal, an admin arms it again: a restart unseals.
        *state.kek.lock().await = Some(SecretBytes::new(root));
        let _ = arm(State(state.clone()), admin()).await.unwrap();
        restart(&state).await;
        assert_eq!(attempt(&state).await, Attempt::Unsealed);
    }

    #[tokio::test]
    async fn a_new_root_key_or_another_configured_key_does_not_unseal() {
        let (state, _d, _stub, _root) = setup("alias/test").await;
        let _ = arm(State(state.clone()), admin()).await.unwrap();
        restart(&state).await;
        // A rekey writes another canary.
        let other = SecretBytes::new(vec![7u8; KEY_LEN]);
        let canary = canary::create(&other).unwrap();
        let original = state.storage.get(CANARY_KEY).await.unwrap();
        state
            .storage
            .put(CANARY_KEY, sentinel_codec::serialize(&canary).unwrap())
            .await
            .unwrap();
        assert!(matches!(attempt(&state).await, Attempt::Disarmed(_)));
        state.storage.put(CANARY_KEY, original).await.unwrap();

        // This node configured with another key than the one armed.
        let mut other_node = state.clone();
        other_node.auto_unseal = Arc::new(AutoUnseal::with_kms(
            Kms::for_tests(creds(), "eu-west-1", "http://127.0.0.1:1"),
            "alias/other",
        ));
        let Attempt::Failed(why) = attempt(&other_node).await else {
            panic!("another configured key must fail");
        };
        assert!(why.contains("alias/other"), "{why}");
        assert!(state.kek.lock().await.is_none());
    }

    #[tokio::test]
    async fn a_node_that_cannot_confirm_it_has_caught_up_does_not_unseal_itself() {
        // Armed on a working node; then a node of a three-node cluster that
        // reaches neither peer holds the same arming and canary (as a node
        // restarted with a disarm or a seal not yet in its log would).
        let (state, _d, _stub, _root) = setup("alias/test").await;
        let _ = arm(State(state.clone()), admin()).await.unwrap();
        let (mut cut_off, _d2) = crate::state::test_support::build_node(
            1,
            None,
            crate::state::test_support::default_detector(),
            crate::handlers::unseal::UnsealState::new(2),
            vec![2, 3],
            Arc::new(crate::state::test_support::NoopTransport),
            std::time::Duration::from_millis(300),
        )
        .await;
        for key in [AUTO_UNSEAL_KEY, CANARY_KEY] {
            let v = state.storage.get(key).await.unwrap();
            cut_off.storage.put(key, v).await.unwrap();
        }
        cut_off.auto_unseal = state.auto_unseal.clone();
        let Attempt::Waiting(why) = attempt(&cut_off).await else {
            panic!("a node that cannot reach a majority must not unseal itself");
        };
        assert!(why.contains("caught up"), "{why}");
        assert!(cut_off.kek.lock().await.is_none());
    }

    #[tokio::test]
    async fn kms_down_or_a_key_that_does_not_open_the_vault_leaves_it_sealed() {
        let (state, _d, stub, _root) = setup("alias/test").await;
        let _ = arm(State(state.clone()), admin()).await.unwrap();
        restart(&state).await;
        stub.mode.store(DOWN, Ordering::SeqCst);
        let Attempt::Failed(why) = attempt(&state).await else {
            panic!("KMS down must fail");
        };
        assert!(why.contains("KMSInternalException"), "{why}");
        stub.mode.store(WRONG_KEY, Ordering::SeqCst);
        let Attempt::Failed(why) = attempt(&state).await else {
            panic!("a wrong key must fail");
        };
        assert!(why.contains("canary does not verify"), "{why}");
        assert!(state.kek.lock().await.is_none());
        stub.mode.store(NORMAL, Ordering::SeqCst);
        assert_eq!(attempt(&state).await, Attempt::Unsealed);
    }

    #[tokio::test]
    async fn arming_needs_configuration_an_unsealed_node_and_a_working_key() {
        // Not configured.
        let (plain, _d0) = unsealed_state().await;
        assert!(matches!(
            arm(State(plain.clone()), admin()).await,
            Err(AppError::Conflict(_))
        ));
        assert_eq!(attempt(&plain).await, Attempt::NotConfigured);

        let (state, _d, _stub, _root) = setup("alias/test").await;
        restart(&state).await;
        assert!(matches!(
            arm(State(state.clone()), admin()).await,
            Err(AppError::Sealed)
        ));

        // A key KMS does not know: refused, nothing stored.
        let (unknown, _d2, _stub2, _r) = setup("alias/missing").await;
        assert!(matches!(
            arm(State(unknown.clone()), admin()).await,
            Err(AppError::Upstream(_))
        ));
        assert!(load(&*unknown.storage).await.unwrap().is_none());

        // KMS answers the check with another key: refused, nothing stored.
        let (garbled, _d4, stub4, _r4) = setup("alias/test").await;
        stub4.mode.store(WRONG_KEY, Ordering::SeqCst);
        assert!(matches!(
            arm(State(garbled.clone()), admin()).await,
            Err(AppError::Upstream(_))
        ));
        assert!(load(&*garbled.storage).await.unwrap().is_none());

        // Disarming works sealed, and removes it everywhere.
        let (armed, _d3, _stub3, _r3) = setup("alias/test").await;
        let _ = arm(State(armed.clone()), admin()).await.unwrap();
        restart(&armed).await;
        let _ = disarm(State(armed.clone())).await.unwrap();
        assert!(load(&*armed.storage).await.unwrap().is_none());
        assert!(audited(&armed, "auto-unseal disarmed").await);
        assert_eq!(attempt(&armed).await, Attempt::NotArmed);
    }
}
