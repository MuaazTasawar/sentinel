//! `POST /sys/rewrap`: re-seal every stored secret in the current format:
//! v3, under the keyring's active term (see `secret_codec` and `keyring`).
//!
//! It rewrites:
//! * v1 values (before phase 31): sealed under the root key, not bound to
//!   their names, so someone who can write to storage can swap them;
//! * v2 values (phases 31-33): bound to their names but sealed directly
//!   under the root key, so a rekey would leave them unreadable;
//! * v3 values under a keyring term that is no longer the active one.
//!
//! For each it decrypts with the key in memory, seals again as v3 under the
//! active term, and proposes a compare-and-swap ([`Command::Replace`]) that
//! the whole cluster applies only if the value is still the one that was
//! read. A secret written or deleted while the rewrap runs is left as the
//! client left it. If the vault has no keyring yet, a real run creates it.
//!
//! Admins only (it is under `/sys/`). It returns counts, never plaintext,
//! and it does not count as reads for the auto-seal detector: it is an
//! operator's maintenance action, not client traffic. Run it on the leader;
//! a follower answers 421 at the first value it would change. With
//! `?dry_run=true` it only counts, changes nothing, and works on any node.
//!
//! When it reports `unbound: 0`, `allow_legacy_envelopes` can be turned off;
//! when it reports `outdated: 0`, every value is in the current format.

use axum::Extension;
use axum::Json;
use axum::extract::{Query, State};
use serde::{Deserialize, Serialize};

use sentinel_crypto::SecretBytes;
use sentinel_storage::StorageError;

use crate::errors::AppError;
use crate::handlers::secrets::{commit_on_leader, require_audit_healthy};
use crate::keyring::{self, Keyring};
use crate::middleware::mtls::ClientIdentity;
use crate::secret_codec::{self, Format};
use crate::state::AppState;
use crate::statemachine::{Command, SECRETS_PREFIX};

#[derive(Debug, Default, Deserialize)]
pub struct RewrapQuery {
    #[serde(default)]
    pub dry_run: bool,
}

/// What a rewrap found and did. Names appear only for failures, which an
/// operator has to look at one by one.
#[derive(Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct RewrapReport {
    pub dry_run: bool,
    /// Secrets looked at.
    pub scanned: u64,
    /// Already v3 under the active keyring term; nothing to do.
    pub current: u64,
    /// Not in the current format (in a dry run: what a real run would rewrite).
    pub outdated: u64,
    /// Of `outdated`, how many are v1, not bound to their names.
    pub unbound: u64,
    /// Outdated values rewritten in the current format.
    pub upgraded: u64,
    /// Outdated values written or deleted by a client while the rewrap ran;
    /// left as the client left them.
    pub changed_meanwhile: u64,
    /// Names of values that could not be decrypted with the current keys (or
    /// could not be parsed). Left untouched.
    pub failed: Vec<String>,
}

impl RewrapReport {
    fn summary(&self) -> String {
        format!(
            "scanned {}, current {}, outdated {} (unbound {}), upgraded {}, changed meanwhile {}, failed {}",
            self.scanned,
            self.current,
            self.outdated,
            self.unbound,
            self.upgraded,
            self.changed_meanwhile,
            self.failed.len()
        )
    }
}

pub async fn rewrap(
    State(state): State<AppState>,
    Extension(identity): Extension<ClientIdentity>,
    Query(query): Query<RewrapQuery>,
) -> Result<Json<RewrapReport>, AppError> {
    require_audit_healthy(&state).await?;
    if state.kek.lock().await.is_none() {
        return Err(AppError::Sealed);
    }

    let mut report = RewrapReport {
        dry_run: query.dry_run,
        ..Default::default()
    };
    let outcome = run(&state, &mut report).await;

    let what = if report.dry_run {
        "envelope rewrap dry run"
    } else {
        "envelope rewrap"
    };
    let ending = match &outcome {
        Ok(()) => String::new(),
        Err(e) => format!(" (stopped early: {e})"),
    };
    state.audit.lock().await.append(format!(
        "{what} by {}: {}{ending}",
        identity.0,
        report.summary()
    ));
    if !report.failed.is_empty() {
        tracing::warn!(
            failed = ?report.failed,
            "some secrets could not be decrypted with the current keys and were not rewrapped"
        );
    }

    outcome.map(|()| Json(report))
}

async fn run(state: &AppState, report: &mut RewrapReport) -> Result<(), AppError> {
    // A dry run never creates the keyring; with none, nothing is current.
    let keyring: Option<Keyring> = if report.dry_run {
        keyring::load(state).await?
    } else {
        Some(keyring::ensure(state).await?)
    };
    let active = keyring.as_ref().map(|k| k.active().0);

    let slots = state.storage.list(SECRETS_PREFIX).await?;
    for slot in slots {
        let name = slot.trim_start_matches(SECRETS_PREFIX).to_string();
        let blob = match state.storage.get(&slot).await {
            Ok(blob) => blob,
            // Deleted since the listing.
            Err(StorageError::NotFound(_)) => continue,
            Err(e) => return Err(e.into()),
        };
        report.scanned += 1;
        let format = secret_codec::format_of(&blob);
        if matches!(format, Format::Keyed { term } if Some(term) == active) {
            report.current += 1;
            continue;
        }
        report.outdated += 1;
        if format == Format::Legacy {
            report.unbound += 1;
        }
        let Some(keyring) = keyring.as_ref().filter(|_| !report.dry_run) else {
            continue;
        };

        // Re-seal. The plaintext lives in locked, zeroizing memory and only
        // for the length of this block.
        let resealed = {
            let kek_guard = state.kek.lock().await;
            let kek = kek_guard.as_ref().ok_or(AppError::Sealed)?;
            match secret_codec::open(kek, Some(keyring), &name, &blob, true) {
                Ok((plaintext, _)) => {
                    let plaintext = SecretBytes::new(plaintext);
                    secret_codec::seal(keyring, &name, plaintext.expose())?
                }
                Err(_) => {
                    report.failed.push(name);
                    continue;
                }
            }
        };

        commit_on_leader(
            state,
            Command::Replace {
                key: name.clone(),
                expected: blob,
                value: resealed.clone(),
            },
        )
        .await?;

        // `commit` returned, so this node has applied the command; whether
        // the swap happened is visible in storage.
        match state.storage.get(&slot).await {
            Ok(now) if now == resealed => {
                report.upgraded += 1;
                crate::metrics::Metrics::bump(&state.metrics.secret_rewraps);
            }
            Ok(_) | Err(StorageError::NotFound(_)) => report.changed_meanwhile += 1,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::test_support::{sealed_state, unsealed_state};
    use axum::Router;
    use axum::http::StatusCode;
    use axum::routing::post;
    use sentinel_crypto::envelope::{self, KEY_LEN};
    use tower::ServiceExt;

    fn key() -> SecretBytes {
        SecretBytes::new(vec![0x42u8; KEY_LEN])
    }

    fn legacy(plaintext: &[u8]) -> Vec<u8> {
        sentinel_codec::serialize(&envelope::encrypt(&key(), plaintext).unwrap()).unwrap()
    }

    fn app(state: AppState) -> Router {
        Router::new()
            .route("/sys/rewrap", post(rewrap))
            .layer(axum::Extension(ClientIdentity("root".to_string())))
            .with_state(state)
    }

    async fn call(state: &AppState, uri: &str) -> (StatusCode, Option<RewrapReport>) {
        let req = axum::http::Request::builder()
            .method("POST")
            .uri(uri)
            .body(axum::body::Body::empty())
            .unwrap();
        let resp = app(state.clone()).oneshot(req).await.unwrap();
        let status = resp.status();
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        (status, serde_json::from_slice(&body).ok())
    }

    /// Opens a stored value the way a read does, with legacy reads off.
    async fn plaintext_of(state: &AppState, name: &str) -> Vec<u8> {
        let blob = state.storage.get(&format!("secrets/{name}")).await.unwrap();
        let ring = keyring::load(state).await.unwrap();
        secret_codec::open(&key(), ring.as_ref(), name, &blob, false)
            .unwrap()
            .0
    }

    async fn format_of(state: &AppState, name: &str) -> Format {
        secret_codec::format_of(&state.storage.get(&format!("secrets/{name}")).await.unwrap())
    }

    #[tokio::test]
    async fn v1_and_v2_values_are_rewritten_as_v3_and_keep_their_plaintext() {
        let (state, _dir) = unsealed_state().await;
        state
            .storage
            .put("secrets/a", legacy(b"alpha"))
            .await
            .unwrap();
        let v2 = secret_codec::seal_v2(&key(), "b", b"beta").unwrap();
        state.storage.put("secrets/b", v2).await.unwrap();

        let (status, report) = call(&state, "/sys/rewrap").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            report.unwrap(),
            RewrapReport {
                dry_run: false,
                scanned: 2,
                current: 0,
                outdated: 2,
                unbound: 1,
                upgraded: 2,
                changed_meanwhile: 0,
                failed: vec![],
            }
        );
        assert!(
            keyring::load(&state).await.unwrap().is_some(),
            "a real run creates the keyring"
        );
        for (name, plain) in [("a", b"alpha".as_slice()), ("b", b"beta")] {
            assert_eq!(format_of(&state, name).await, Format::Keyed { term: 1 });
            assert_eq!(plaintext_of(&state, name).await, plain);
        }
        assert_eq!(
            crate::metrics::Metrics::get(&state.metrics.secret_rewraps),
            2
        );

        // A second run finds nothing left to do and leaves v3 values alone.
        let before = state.storage.get("secrets/a").await.unwrap();
        let (_, again) = call(&state, "/sys/rewrap").await;
        let again = again.unwrap();
        assert_eq!((again.outdated, again.upgraded, again.current), (0, 0, 2));
        assert_eq!(state.storage.get("secrets/a").await.unwrap(), before);
    }

    #[tokio::test]
    async fn a_dry_run_counts_changes_nothing_and_creates_no_keyring() {
        let (state, _dir) = unsealed_state().await;
        let old = legacy(b"alpha");
        state.storage.put("secrets/a", old.clone()).await.unwrap();

        let (status, report) = call(&state, "/sys/rewrap?dry_run=true").await;
        assert_eq!(status, StatusCode::OK);
        let report = report.unwrap();
        assert!(report.dry_run);
        assert_eq!(
            (
                report.scanned,
                report.outdated,
                report.unbound,
                report.upgraded
            ),
            (1, 1, 1, 0)
        );
        assert_eq!(state.storage.get("secrets/a").await.unwrap(), old);
        assert!(keyring::load(&state).await.unwrap().is_none());
    }

    /// A value the current keys cannot open is reported by name and left
    /// alone; the rest of the vault is still upgraded.
    #[tokio::test]
    async fn values_that_do_not_decrypt_are_reported_and_left_alone() {
        let (state, _dir) = unsealed_state().await;
        let foreign = sentinel_codec::serialize(
            &envelope::encrypt(&SecretBytes::new(vec![1u8; KEY_LEN]), b"x").unwrap(),
        )
        .unwrap();
        state
            .storage
            .put("secrets/foreign", foreign.clone())
            .await
            .unwrap();
        state
            .storage
            .put("secrets/ok", legacy(b"fine"))
            .await
            .unwrap();

        let (status, report) = call(&state, "/sys/rewrap").await;
        assert_eq!(status, StatusCode::OK);
        let report = report.unwrap();
        assert_eq!(report.failed, vec!["foreign".to_string()]);
        assert_eq!(report.upgraded, 1);
        assert_eq!(state.storage.get("secrets/foreign").await.unwrap(), foreign);
        assert_eq!(plaintext_of(&state, "ok").await, b"fine");
    }

    #[tokio::test]
    async fn a_sealed_vault_refuses_a_rewrap() {
        let (state, _dir) = sealed_state().await;
        state
            .storage
            .put("secrets/a", legacy(b"alpha"))
            .await
            .unwrap();
        let (status, _) = call(&state, "/sys/rewrap").await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        let (status, _) = call(&state, "/sys/rewrap?dry_run=true").await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn a_rewrap_is_audited_with_its_counts_and_never_counts_as_reads() {
        let (state, _dir) = unsealed_state().await;
        state
            .storage
            .put("secrets/a", legacy(b"alpha"))
            .await
            .unwrap();
        call(&state, "/sys/rewrap?dry_run=true").await;
        call(&state, "/sys/rewrap").await;

        let audit = state.audit.lock().await;
        let events: Vec<&str> = audit.entries().iter().map(|e| e.event.as_str()).collect();
        assert!(events.iter().any(|e| e.starts_with(
            "envelope rewrap dry run by root: scanned 1, current 0, outdated 1 (unbound 1), upgraded 0"
        )), "{events:?}");
        assert!(
            events.iter().any(|e| e.starts_with(
                "envelope rewrap by root: scanned 1, current 0, outdated 1 (unbound 1), upgraded 1"
            )),
            "{events:?}"
        );
        assert!(
            !events.iter().any(|e| e.contains("alpha")),
            "plaintext never reaches the audit log"
        );
        assert_eq!(crate::metrics::Metrics::get(&state.metrics.secret_reads), 0);
    }
}
