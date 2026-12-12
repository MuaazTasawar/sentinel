//! Changing keys: rotating the data keys, and replacing the root key.
//!
//! **Rotate** (`POST /sys/rotate`) adds a fresh data key to the keyring as a
//! new term and makes it the active one. New values are sealed under it at
//! once; older values stay readable under their own terms until a rewrap
//! moves them. Nothing seals and nothing is unavailable.
//!
//! **Rekey** replaces the root key (the one the key holders' shares rebuild)
//! with a new one, generated with new shares by `sentinel-cli init`:
//!
//! ```text
//! POST /sys/rekey         {"canary": hex of the new canary.bin}  start
//! POST /sys/rekey/share   {"holder_id", "share", "key": "current"|"new"}
//! GET  /sys/rekey         progress
//! DELETE /sys/rekey       cancel
//! ```
//!
//! It needs a quorum of the **current** shares (holders consenting: the
//! rebuilt key must open the stored canary) and a quorum of the **new** ones
//! (proving the new shares really rebuild the key that opens the new canary,
//! so a rekey can never lock the vault out). Then one replicated
//! [`Command::Rekey`] stores the keyring re-sealed under the new root key and
//! the new canary, both as a compare-and-swap. Because values are sealed
//! under the keyring's data keys, nothing else is re-encrypted, and a write
//! that raced the rekey stays readable.
//!
//! Every node seals when it applies the rekey, since the root key in its
//! memory no longer opens the keyring. The leader that ran it already holds
//! the new key and stays unsealed; the other nodes are unsealed again with
//! the new shares. A rekey is refused while any value is still sealed
//! directly under the root key (formats v1 and v2): those would become
//! unreadable, so a rewrap has to run first.
//!
//! Admins only, and on the leader only: the session lives in the leader's
//! memory, and a half-finished one is discarded after ten minutes.

use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::Extension;
use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use bincode::Options;
use sentinel_consensus::Role;
use sentinel_crypto::SecretBytes;
use sentinel_crypto::canary;
use sentinel_crypto::envelope::{EnvelopeCiphertext, KEY_LEN};
use sentinel_crypto::quorum::{QuorumError, QuorumUnseal, UnsealFragment};
use sentinel_storage::{Storage, StorageError};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::Mutex;

use crate::errors::AppError;
use crate::handlers::secrets::{commit_on_leader, require_audit_healthy};
use crate::handlers::unseal::{CANARY_KEY, decode_share, validate_holder_id};
use crate::keyring::{self, Keyring};
use crate::middleware::mtls::ClientIdentity;
use crate::secret_codec::{self, Format};
use crate::state::AppState;
use crate::statemachine::{Command, SECRETS_PREFIX};

/// How long a half-finished rekey session survives.
const SESSION_TIMEOUT: Duration = Duration::from_secs(600);

/// A canary file is about a hundred bytes; anything far larger is not one.
const MAX_CANARY_HEX_LEN: usize = 4096;

/// The rekey session in progress on this node, if any.
#[derive(Clone, Default)]
pub struct RekeyState {
    session: Arc<Mutex<Option<Session>>>,
}

struct Session {
    /// The new canary, exactly as `sentinel-cli init` wrote it.
    canary: Vec<u8>,
    canary_env: EnvelopeCiphertext,
    current: QuorumUnseal,
    new: QuorumUnseal,
    started: Instant,
    started_by: String,
}

impl RekeyState {
    /// Discards any session in progress. Sealing a node does this: a rekey
    /// cannot finish on a sealed node anyway.
    pub async fn clear(&self) {
        *self.session.lock().await = None;
    }
}

// ---------------------------------------------------------------- rotate --

/// `POST /sys/rotate`: adds a new active term to the keyring.
pub async fn rotate(
    State(state): State<AppState>,
    Extension(identity): Extension<ClientIdentity>,
) -> Result<Json<Value>, AppError> {
    require_audit_healthy(&state).await?;
    if state.kek.lock().await.is_none() {
        return Err(AppError::Sealed);
    }
    // Leader only (it swaps the keyring this node holds): checked first, so
    // a follower changes nothing at all.
    if state.raft.inspect().await.0 != Role::Leader {
        return Err(AppError::NotLeader(None));
    }
    // Creates the keyring if the vault has none yet, so a rotation always
    // has something to rotate.
    keyring::ensure(&state).await?;
    let (mut ring, expected) = keyring::load_with_blob(&state).await?.ok_or_else(|| {
        AppError::Internal(anyhow::anyhow!("the keyring disappeared while rotating"))
    })?;
    let term = ring.rotate()?;
    let blob = {
        let guard = state.kek.lock().await;
        let root = guard.as_ref().ok_or(AppError::Sealed)?;
        ring.seal(root)?
    };
    commit_on_leader(
        &state,
        Command::SetKeyring {
            expected: Some(expected),
            blob: blob.clone(),
        },
    )
    .await?;
    if keyring::stored(&*state.storage).await? != Some(blob) {
        return Err(AppError::Conflict(
            "the keyring changed while it was being rotated; nothing was rotated, try again".into(),
        ));
    }

    let terms = ring.terms().count();
    crate::metrics::Metrics::bump(&state.metrics.keyring_rotations);
    state.audit.lock().await.append(format!(
        "keyring rotated by {}: term {term} is now active ({terms} terms held)",
        identity.0
    ));
    Ok(Json(json!({ "active_term": term, "terms": terms })))
}

// ----------------------------------------------------------------- rekey --

#[derive(Deserialize)]
pub struct StartRekey {
    /// Hex of the new `canary.bin`.
    pub canary: String,
}

#[derive(Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum WhichKey {
    Current,
    New,
}

#[derive(Deserialize)]
pub struct RekeyShare {
    pub holder_id: String,
    pub share: String,
    pub key: WhichKey,
}

/// `POST /sys/rekey`: starts a rekey session for the new canary.
pub async fn start_rekey(
    State(state): State<AppState>,
    Extension(identity): Extension<ClientIdentity>,
    Json(req): Json<StartRekey>,
) -> Result<(StatusCode, Json<Value>), AppError> {
    require_audit_healthy(&state).await?;
    if state.kek.lock().await.is_none() {
        return Err(AppError::Sealed);
    }
    if state.raft.inspect().await.0 != Role::Leader {
        return Err(AppError::NotLeader(None));
    }
    let (canary, canary_env) = decode_canary(&req.canary)?;
    refuse_root_sealed_values(&*state.storage).await?;

    let mut slot = state.rekey.session.lock().await;
    expire(&state, &mut slot).await;
    if slot.is_some() {
        return Err(AppError::Conflict(
            "a rekey is already in progress; finish it or cancel it (DELETE /sys/rekey)".into(),
        ));
    }
    let threshold = state.unseal.threshold();
    *slot = Some(Session {
        canary,
        canary_env,
        current: QuorumUnseal::new(threshold),
        new: QuorumUnseal::new(threshold),
        started: Instant::now(),
        started_by: identity.0.clone(),
    });
    drop(slot);

    state.audit.lock().await.append(format!(
        "rekey started by {}: waiting for {threshold} current and {threshold} new shares",
        identity.0
    ));
    Ok((
        StatusCode::CREATED,
        Json(json!({ "status": "started", "threshold": threshold })),
    ))
}

/// `GET /sys/rekey`: what the session in progress still needs.
pub async fn rekey_status(State(state): State<AppState>) -> Json<Value> {
    let mut slot = state.rekey.session.lock().await;
    expire(&state, &mut slot).await;
    Json(match slot.as_ref() {
        None => json!({ "status": "none" }),
        Some(s) => progress(&state, s),
    })
}

/// `DELETE /sys/rekey`: discards the session in progress, if any.
pub async fn cancel_rekey(
    State(state): State<AppState>,
    Extension(identity): Extension<ClientIdentity>,
) -> StatusCode {
    let had = state.rekey.session.lock().await.take().is_some();
    if had {
        state
            .audit
            .lock()
            .await
            .append(format!("rekey cancelled by {}", identity.0));
    }
    StatusCode::NO_CONTENT
}

/// `POST /sys/rekey/share`: one holder's current or new share. Once both
/// quorums are complete, performs the rekey.
pub async fn submit_rekey_share(
    State(state): State<AppState>,
    Extension(identity): Extension<ClientIdentity>,
    Json(req): Json<RekeyShare>,
) -> Result<Json<Value>, AppError> {
    if state.kek.lock().await.is_none() {
        return Err(AppError::Sealed);
    }
    validate_holder_id(&req.holder_id)?;
    let share = decode_share(&req.share)?;

    let mut slot = state.rekey.session.lock().await;
    expire(&state, &mut slot).await;
    let session = slot.as_mut().ok_or_else(|| {
        AppError::Conflict("no rekey is in progress; start one with POST /sys/rekey".into())
    })?;
    let quorum = match req.key {
        WhichKey::Current => &mut session.current,
        WhichKey::New => &mut session.new,
    };
    if quorum.is_satisfied() {
        return Err(AppError::Conflict(format!(
            "the {} key already has all the shares it needs",
            label(req.key)
        )));
    }
    quorum
        .contribute(UnsealFragment {
            holder_id: req.holder_id.clone(),
            share,
        })
        .map_err(|e| match e {
            QuorumError::DuplicateHolder(h) => AppError::Conflict(format!(
                "holder {h:?} already contributed a {} share to this rekey",
                label(req.key)
            )),
            other => AppError::BadRequest(other.to_string()),
        })?;
    state.audit.lock().await.append(format!(
        "rekey: {} share accepted from holder {} (submitted by {}) [current {}/{t}, new {}/{t}]",
        label(req.key),
        req.holder_id,
        identity.0,
        session.current.contributed_so_far(),
        session.new.contributed_so_far(),
        t = state.unseal.threshold(),
    ));
    if !(session.current.is_satisfied() && session.new.is_satisfied()) {
        return Ok(Json(progress(&state, session)));
    }

    // Both quorums complete: whatever happens next, the session is finished.
    let session = slot.take().expect("checked just above");
    drop(slot);
    match finish(&state, &session).await {
        Ok(()) => {
            crate::metrics::Metrics::bump(&state.metrics.rekeys);
            state.audit.lock().await.append(format!(
                "vault REKEYED by the quorum that {} started: this node holds the new key; unseal the others with the new shares",
                session.started_by
            ));
            Ok(Json(json!({ "status": "rekeyed" })))
        }
        Err(e) => {
            state
                .audit
                .lock()
                .await
                .append(format!("REKEY FAILED (completed by {}): {e}", identity.0));
            Err(e)
        }
    }
}

async fn finish(state: &AppState, session: &Session) -> Result<(), AppError> {
    let rebuild = |q: &QuorumUnseal, which: &str| -> Result<SecretBytes, AppError> {
        let key = SecretBytes::new(
            q.try_reconstruct()
                .map_err(|e| AppError::BadRequest(e.to_string()))?,
        );
        if key.len() != KEY_LEN {
            return Err(AppError::BadRequest(format!(
                "the {which} shares did not rebuild a valid key"
            )));
        }
        Ok(key)
    };
    let old_root = rebuild(&session.current, "current")?;
    let new_root = rebuild(&session.new, "new")?;

    let stored_canary = state.storage.get(CANARY_KEY).await.map_err(|e| match e {
        StorageError::NotFound(_) => AppError::Conflict("this vault has no key canary".into()),
        other => other.into(),
    })?;
    let stored_env: EnvelopeCiphertext = bincode::deserialize(&stored_canary)
        .map_err(|e| AppError::Internal(anyhow::anyhow!("corrupt key canary: {e}")))?;
    if !canary::verify(&old_root, &stored_env) {
        return Err(AppError::BadRequest(
            "the current shares did not rebuild this vault's key".into(),
        ));
    }
    if !canary::verify(&new_root, &session.canary_env) {
        return Err(AppError::BadRequest(
            "the new shares do not rebuild the key of the new canary (wrong shares, or shares from another init)".into(),
        ));
    }
    if canary::verify(&new_root, &stored_env) {
        return Err(AppError::BadRequest(
            "the new shares rebuild the current key; generate new ones with `sentinel-cli init`"
                .into(),
        ));
    }
    // Checked again here: the session may have been open for a while.
    refuse_root_sealed_values(&*state.storage).await?;

    keyring::ensure(state).await?;
    let blob = keyring::stored(&*state.storage)
        .await?
        .ok_or_else(|| AppError::Internal(anyhow::anyhow!("the keyring disappeared")))?;
    let resealed = Keyring::open(&old_root, &blob)?.seal(&new_root)?;

    commit_on_leader(
        state,
        Command::Rekey {
            expected_keyring: blob,
            keyring: resealed,
            expected_canary: stored_canary,
            canary: session.canary.clone(),
        },
    )
    .await?;
    // `commit` returned, so this node applied it (and sealed) if it matched.
    if state.storage.get(CANARY_KEY).await? != session.canary {
        return Err(AppError::Conflict(
            "the keyring or the canary changed while the rekey committed; nothing was changed, start again".into(),
        ));
    }
    *state.kek.lock().await = Some(new_root);
    Ok(())
}

/// Refuses if any secret is still sealed directly under the root key.
async fn refuse_root_sealed_values(storage: &dyn Storage) -> Result<(), AppError> {
    let mut count = 0u64;
    for slot in storage.list(SECRETS_PREFIX).await? {
        match storage.get(&slot).await {
            Ok(blob) => {
                if !matches!(secret_codec::format_of(&blob), Format::Keyed { .. }) {
                    count += 1;
                }
            }
            Err(StorageError::NotFound(_)) => {}
            Err(e) => return Err(e.into()),
        }
    }
    if count > 0 {
        return Err(AppError::Conflict(format!(
            "{count} value(s) are still sealed directly under the root key and would become unreadable; run `sentinel-cli rewrap` first"
        )));
    }
    Ok(())
}

async fn expire(state: &AppState, slot: &mut Option<Session>) {
    if slot
        .as_ref()
        .is_some_and(|s| s.started.elapsed() > SESSION_TIMEOUT)
    {
        *slot = None;
        state
            .audit
            .lock()
            .await
            .append("rekey session expired; discarded the shares collected");
    }
}

fn progress(state: &AppState, s: &Session) -> Value {
    json!({
        "status": "collecting",
        "current": s.current.contributed_so_far(),
        "new": s.new.contributed_so_far(),
        "threshold": state.unseal.threshold(),
        "started_by": s.started_by,
    })
}

fn label(key: WhichKey) -> &'static str {
    match key {
        WhichKey::Current => "current",
        WhichKey::New => "new",
    }
}

fn decode_canary(hex: &str) -> Result<(Vec<u8>, EnvelopeCiphertext), AppError> {
    let bad = || AppError::BadRequest("canary must be the hex encoding of a canary.bin".into());
    if hex.len() > MAX_CANARY_HEX_LEN {
        return Err(bad());
    }
    let bytes = crate::handlers::unseal::decode_hex(hex).ok_or_else(bad)?;
    let env = bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .reject_trailing_bytes()
        .with_limit(MAX_CANARY_HEX_LEN as u64)
        .deserialize::<EnvelopeCiphertext>(&bytes)
        .map_err(|_| bad())?;
    Ok((bytes, env))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handlers::unseal::UnsealState;
    use crate::state::test_support::{default_detector, state_with};
    use axum::Router;
    use axum::http::Method;
    use axum::routing::post;
    use rand::rngs::OsRng;
    use sentinel_crypto::shamir;
    use tower::ServiceExt;

    const OLD: [u8; KEY_LEN] = [0x42; KEY_LEN];
    const NEW: [u8; KEY_LEN] = [0x77; KEY_LEN];

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn canary_bin(key: &[u8]) -> Vec<u8> {
        bincode::serialize(&canary::create(&SecretBytes::new(key.to_vec())).unwrap()).unwrap()
    }

    fn shares(key: &[u8]) -> Vec<String> {
        shamir::split_secret(key, 2, 3, &mut OsRng)
            .unwrap()
            .iter()
            .map(|s| hex(&bincode::serialize(s).unwrap()))
            .collect()
    }

    /// An unsealed single-node vault with its canary installed, as a
    /// provisioned vault has.
    async fn vault() -> (AppState, tempfile::TempDir) {
        let (state, dir) = state_with(
            Some(SecretBytes::new(OLD.to_vec())),
            default_detector(),
            UnsealState::new(2),
        )
        .await;
        state
            .storage
            .put(CANARY_KEY, canary_bin(&OLD))
            .await
            .unwrap();
        (state, dir)
    }

    fn app(state: AppState) -> Router {
        Router::new()
            .route("/sys/rotate", post(rotate))
            .route(
                "/sys/rekey",
                post(start_rekey).get(rekey_status).delete(cancel_rekey),
            )
            .route("/sys/rekey/share", post(submit_rekey_share))
            .route(
                "/secrets/{key}",
                axum::routing::put(crate::handlers::secrets::put_secret)
                    .get(crate::handlers::secrets::get_secret),
            )
            .layer(Extension(ClientIdentity("root".to_string())))
            .with_state(state)
    }

    async fn call(state: &AppState, method: Method, uri: &str, body: Value) -> (StatusCode, Value) {
        let req = axum::http::Request::builder()
            .method(method)
            .uri(uri)
            .header("content-type", "application/json")
            .body(axum::body::Body::from(body.to_string()))
            .unwrap();
        let resp = app(state.clone()).oneshot(req).await.unwrap();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    async fn put(state: &AppState, name: &str, value: &[u8]) {
        let req = axum::http::Request::builder()
            .method("PUT")
            .uri(format!("/secrets/{name}"))
            .body(axum::body::Body::from(value.to_vec()))
            .unwrap();
        let status = app(state.clone()).oneshot(req).await.unwrap().status();
        assert!(status.is_success(), "{status}");
    }

    async fn get(state: &AppState, name: &str) -> (StatusCode, Vec<u8>) {
        let req = axum::http::Request::builder()
            .uri(format!("/secrets/{name}"))
            .body(axum::body::Body::empty())
            .unwrap();
        let resp = app(state.clone()).oneshot(req).await.unwrap();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        (status, bytes.to_vec())
    }

    async fn share(
        state: &AppState,
        holder: &str,
        which: &str,
        share: &str,
    ) -> (StatusCode, Value) {
        call(
            state,
            Method::POST,
            "/sys/rekey/share",
            json!({ "holder_id": holder, "key": which, "share": share }),
        )
        .await
    }

    async fn start(state: &AppState, canary: &[u8]) -> (StatusCode, Value) {
        call(
            state,
            Method::POST,
            "/sys/rekey",
            json!({ "canary": hex(canary) }),
        )
        .await
    }

    async fn events(state: &AppState) -> Vec<String> {
        state
            .audit
            .lock()
            .await
            .entries()
            .iter()
            .map(|e| e.event.clone())
            .collect()
    }

    #[tokio::test]
    async fn a_rotation_adds_a_term_new_writes_use_it_and_old_values_stay_readable() {
        let (state, _dir) = vault().await;
        put(&state, "before", b"one").await;

        let (status, body) = call(&state, Method::POST, "/sys/rotate", json!(null)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body, json!({ "active_term": 2, "terms": 2 }));
        put(&state, "after", b"two").await;

        let format = |name: &'static str| {
            let state = state.clone();
            async move {
                secret_codec::format_of(
                    &state.storage.get(&format!("secrets/{name}")).await.unwrap(),
                )
            }
        };
        assert_eq!(format("before").await, Format::Keyed { term: 1 });
        assert_eq!(format("after").await, Format::Keyed { term: 2 });
        assert_eq!(
            get(&state, "before").await,
            (StatusCode::OK, b"one".to_vec())
        );
        assert_eq!(
            get(&state, "after").await,
            (StatusCode::OK, b"two".to_vec())
        );
        assert!(
            events(&state)
                .await
                .iter()
                .any(|e| e == "keyring rotated by root: term 2 is now active (2 terms held)")
        );
        assert_eq!(
            crate::metrics::Metrics::get(&state.metrics.keyring_rotations),
            1
        );
    }

    #[tokio::test]
    async fn a_rotation_on_a_vault_without_a_keyring_creates_one_and_rotates_it() {
        let (state, _dir) = vault().await;
        let (status, body) = call(&state, Method::POST, "/sys/rotate", json!(null)).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["active_term"], 2);
    }

    #[tokio::test]
    async fn a_sealed_vault_refuses_rotation_and_rekey() {
        let (state, _dir) = vault().await;
        *state.kek.lock().await = None;
        let (status, _) = call(&state, Method::POST, "/sys/rotate", json!(null)).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        let (status, _) = start(&state, &canary_bin(&NEW)).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn a_full_rekey_replaces_the_root_key_and_keeps_every_value_readable() {
        let (state, _dir) = vault().await;
        put(&state, "db", b"hunter2").await;
        let old_keyring = state.storage.get(keyring::KEYRING_KEY).await.unwrap();
        let new_canary = canary_bin(&NEW);
        let (current, new) = (shares(&OLD), shares(&NEW));

        let (status, body) = start(&state, &new_canary).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        assert_eq!(
            share(&state, "alice", "current", &current[0]).await.0,
            StatusCode::OK
        );
        assert_eq!(
            share(&state, "alice", "new", &new[0]).await.0,
            StatusCode::OK
        );
        let (_, body) = share(&state, "bob", "current", &current[1]).await;
        assert_eq!(body["status"], "collecting");
        assert_eq!(
            (body["current"].as_u64(), body["new"].as_u64()),
            (Some(2), Some(1))
        );
        let (status, body) = share(&state, "carol", "new", &new[2]).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["status"], "rekeyed");

        // The node runs on the new key; the stored canary and keyring are
        // the new ones; the value was not touched and still reads.
        assert_eq!(state.kek.lock().await.as_ref().unwrap().expose(), &NEW);
        assert_eq!(state.storage.get(CANARY_KEY).await.unwrap(), new_canary);
        let keyring_now = state.storage.get(keyring::KEYRING_KEY).await.unwrap();
        assert_ne!(keyring_now, old_keyring);
        assert!(Keyring::open(&SecretBytes::new(OLD.to_vec()), &keyring_now).is_err());
        assert_eq!(
            get(&state, "db").await,
            (StatusCode::OK, b"hunter2".to_vec())
        );
        assert_eq!(crate::metrics::Metrics::get(&state.metrics.rekeys), 1);

        let events = events(&state).await;
        assert!(
            events
                .iter()
                .any(|e| e.starts_with("vault REKEYED (log index")),
            "{events:?}"
        );
        assert!(
            events
                .iter()
                .any(|e| e.starts_with("vault REKEYED by the quorum that root started"))
        );
        assert!(!events.iter().any(|e| e.contains("hunter2")));
        assert_eq!(
            rekey_status(State(state.clone())).await.0,
            json!({ "status": "none" })
        );
    }

    #[tokio::test]
    async fn wrong_current_shares_change_nothing() {
        let (state, _dir) = vault().await;
        put(&state, "db", b"x").await;
        let before = state.storage.get(keyring::KEYRING_KEY).await.unwrap();
        let canary_before = state.storage.get(CANARY_KEY).await.unwrap();
        let (stranger, new) = (shares(&[0x11; KEY_LEN]), shares(&NEW));
        start(&state, &canary_bin(&NEW)).await;
        share(&state, "a", "new", &new[0]).await;
        share(&state, "b", "new", &new[1]).await;
        share(&state, "a", "current", &stranger[0]).await;
        let (status, body) = share(&state, "b", "current", &stranger[1]).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(
            body["error"].as_str().unwrap().contains("current shares"),
            "{body}"
        );

        assert_eq!(
            state.storage.get(keyring::KEYRING_KEY).await.unwrap(),
            before
        );
        assert_eq!(state.storage.get(CANARY_KEY).await.unwrap(), canary_before);
        assert_eq!(state.kek.lock().await.as_ref().unwrap().expose(), &OLD);
        assert!(
            events(&state)
                .await
                .iter()
                .any(|e| e.starts_with("REKEY FAILED"))
        );
    }

    /// The new shares must rebuild the key the new canary was made from, so
    /// a mistake in the new set can never lock the vault out.
    #[tokio::test]
    async fn new_shares_that_do_not_match_the_new_canary_change_nothing() {
        let (state, _dir) = vault().await;
        let canary_before = state.storage.get(CANARY_KEY).await.unwrap();
        let (current, other) = (shares(&OLD), shares(&[0x99; KEY_LEN]));
        start(&state, &canary_bin(&NEW)).await;
        share(&state, "a", "current", &current[0]).await;
        share(&state, "b", "current", &current[1]).await;
        share(&state, "a", "new", &other[0]).await;
        let (status, body) = share(&state, "b", "new", &other[1]).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(
            body["error"].as_str().unwrap().contains("new canary"),
            "{body}"
        );
        assert_eq!(state.storage.get(CANARY_KEY).await.unwrap(), canary_before);
        assert_eq!(state.kek.lock().await.as_ref().unwrap().expose(), &OLD);
    }

    #[tokio::test]
    async fn a_rekey_to_the_same_key_is_refused() {
        let (state, _dir) = vault().await;
        let current = shares(&OLD);
        start(&state, &canary_bin(&OLD)).await;
        share(&state, "a", "current", &current[0]).await;
        share(&state, "b", "current", &current[1]).await;
        share(&state, "a", "new", &current[0]).await;
        let (status, body) = share(&state, "b", "new", &current[2]).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(
            body["error"]
                .as_str()
                .unwrap()
                .contains("rebuild the current key"),
            "{body}"
        );
    }

    #[tokio::test]
    async fn a_rekey_is_refused_while_values_are_sealed_under_the_root_key() {
        let (state, _dir) = vault().await;
        let v2 = secret_codec::seal_v2(&SecretBytes::new(OLD.to_vec()), "old", b"x").unwrap();
        state.storage.put("secrets/old", v2).await.unwrap();
        let (status, body) = start(&state, &canary_bin(&NEW)).await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert!(body["error"].as_str().unwrap().contains("rewrap"), "{body}");
    }

    #[tokio::test]
    async fn sessions_are_one_at_a_time_and_can_be_cancelled() {
        let (state, _dir) = vault().await;
        assert_eq!(
            start(&state, &canary_bin(&NEW)).await.0,
            StatusCode::CREATED
        );
        assert_eq!(
            start(&state, &canary_bin(&NEW)).await.0,
            StatusCode::CONFLICT
        );
        let (status, _) = call(&state, Method::DELETE, "/sys/rekey", json!(null)).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        assert_eq!(
            start(&state, &canary_bin(&NEW)).await.0,
            StatusCode::CREATED
        );
        assert!(
            events(&state)
                .await
                .iter()
                .any(|e| e == "rekey cancelled by root")
        );
    }

    #[tokio::test]
    async fn shares_are_refused_without_a_session_and_duplicates_are_refused() {
        let (state, _dir) = vault().await;
        let current = shares(&OLD);
        let (status, _) = share(&state, "a", "current", &current[0]).await;
        assert_eq!(status, StatusCode::CONFLICT, "no session yet");

        start(&state, &canary_bin(&NEW)).await;
        share(&state, "a", "current", &current[0]).await;
        let (status, _) = share(&state, "a", "current", &current[1]).await;
        assert_eq!(
            status,
            StatusCode::CONFLICT,
            "same holder twice for one key"
        );
        share(&state, "b", "current", &current[1]).await;
        let (status, _) = share(&state, "c", "current", &current[2]).await;
        assert_eq!(
            status,
            StatusCode::CONFLICT,
            "that quorum is already complete"
        );
    }

    #[tokio::test]
    async fn garbage_canaries_and_shares_are_bad_requests() {
        let (state, _dir) = vault().await;
        for canary in [
            json!("zz"),
            json!("00ff"),
            json!("a".repeat(MAX_CANARY_HEX_LEN + 2)),
        ] {
            let (status, _) = call(
                &state,
                Method::POST,
                "/sys/rekey",
                json!({ "canary": canary }),
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
        }
        start(&state, &canary_bin(&NEW)).await;
        let (status, _) = share(&state, "a", "current", "not hex").await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let (status, _) = call(
            &state,
            Method::POST,
            "/sys/rekey/share",
            json!({ "holder_id": "a", "key": "older", "share": "00" }),
        )
        .await;
        assert!(status.is_client_error());
    }

    #[tokio::test]
    async fn sealing_the_node_discards_the_rekey_session() {
        let (state, _dir) = vault().await;
        start(&state, &canary_bin(&NEW)).await;
        let req = axum::http::Request::builder()
            .method("POST")
            .uri("/sys/seal")
            .body(axum::body::Body::empty())
            .unwrap();
        let router = Router::new()
            .route("/sys/seal", post(crate::handlers::unseal::seal))
            .layer(Extension(ClientIdentity("root".to_string())))
            .with_state(state.clone());
        router.oneshot(req).await.unwrap();
        assert_eq!(
            rekey_status(State(state.clone())).await.0,
            json!({ "status": "none" })
        );
    }
}
