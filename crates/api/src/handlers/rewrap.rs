//! `POST /sys/rewrap`: re-seal every stored secret in the current, bound
//! envelope format (see `secret_codec`).
//!
//! Values written before phase 31 are not bound to their names, so someone
//! who can write to storage can swap them. This walks every secret, and for
//! each legacy one decrypts it with the in-memory key, seals it again bound
//! to its name, and proposes a compare-and-swap ([`Command::Replace`]) that
//! the whole cluster applies only if the value is still the one that was
//! read. A secret written or deleted while the rewrap runs is left as the
//! client left it.
//!
//! Admins only (it is under `/sys/`). It returns counts, never plaintext,
//! and it does not count as reads for the auto-seal detector: it is an
//! operator's maintenance action, not client traffic. Run it on the leader;
//! a follower answers 421 at the first value it would change. With
//! `?dry_run=true` it only counts, changes nothing, and works on any node.
//!
//! When it reports `legacy: 0` (or a dry run does), `allow_legacy_envelopes`
//! can be turned off.

use axum::Extension;
use axum::Json;
use axum::extract::{Query, State};
use serde::{Deserialize, Serialize};

use sentinel_crypto::SecretBytes;
use sentinel_storage::StorageError;

use crate::errors::AppError;
use crate::handlers::secrets::{commit, require_audit_healthy};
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
    /// Already in the bound format; nothing to do.
    pub already_bound: u64,
    /// Found in the legacy format (in a dry run: what a real run would rewrite).
    pub legacy: u64,
    /// Legacy values rewritten in the bound format.
    pub upgraded: u64,
    /// Legacy values written or deleted by a client while the rewrap ran;
    /// left as the client left them.
    pub changed_meanwhile: u64,
    /// Names of values that could not be decrypted with the current key (or
    /// could not be parsed). Left untouched.
    pub failed: Vec<String>,
}

impl RewrapReport {
    fn summary(&self) -> String {
        format!(
            "scanned {}, already bound {}, legacy {}, upgraded {}, changed meanwhile {}, failed {}",
            self.scanned,
            self.already_bound,
            self.legacy,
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
            "some secrets could not be decrypted with the current key and were not rewrapped"
        );
    }

    outcome.map(|()| Json(report))
}

async fn run(state: &AppState, report: &mut RewrapReport) -> Result<(), AppError> {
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
        if secret_codec::format_of(&blob) == Format::Bound {
            report.already_bound += 1;
            continue;
        }
        report.legacy += 1;
        if report.dry_run {
            continue;
        }

        // Re-seal under the key in memory. The plaintext lives in locked,
        // zeroizing memory and only for the length of this block.
        let resealed = {
            let kek_guard = state.kek.lock().await;
            let kek = kek_guard.as_ref().ok_or(AppError::Sealed)?;
            match secret_codec::open(kek, &name, &blob, true) {
                Ok((plaintext, _)) => {
                    let plaintext = SecretBytes::new(plaintext);
                    secret_codec::seal(kek, &name, plaintext.expose())?
                }
                Err(_) => {
                    report.failed.push(name);
                    continue;
                }
            }
        };

        commit(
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
        bincode::serialize(&envelope::encrypt(&key(), plaintext).unwrap()).unwrap()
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

    async fn plaintext_of(state: &AppState, name: &str) -> Vec<u8> {
        let blob = state.storage.get(&format!("secrets/{name}")).await.unwrap();
        secret_codec::open(&key(), name, &blob, false).unwrap().0
    }

    #[tokio::test]
    async fn legacy_values_are_rewritten_bound_and_keep_their_plaintext() {
        let (state, _dir) = unsealed_state().await;
        state
            .storage
            .put("secrets/a", legacy(b"alpha"))
            .await
            .unwrap();
        state
            .storage
            .put("secrets/b", legacy(b"beta"))
            .await
            .unwrap();
        let bound = secret_codec::seal(&key(), "c", b"gamma").unwrap();
        state.storage.put("secrets/c", bound.clone()).await.unwrap();

        let (status, report) = call(&state, "/sys/rewrap").await;
        assert_eq!(status, StatusCode::OK);
        let report = report.unwrap();
        assert_eq!(
            report,
            RewrapReport {
                dry_run: false,
                scanned: 3,
                already_bound: 1,
                legacy: 2,
                upgraded: 2,
                changed_meanwhile: 0,
                failed: vec![],
            }
        );

        // Readable with legacy reads off, same plaintext; the bound one untouched.
        assert_eq!(plaintext_of(&state, "a").await, b"alpha");
        assert_eq!(plaintext_of(&state, "b").await, b"beta");
        assert_eq!(state.storage.get("secrets/c").await.unwrap(), bound);
        assert_eq!(
            crate::metrics::Metrics::get(&state.metrics.secret_rewraps),
            2
        );

        // A second run finds nothing left to do.
        let (_, again) = call(&state, "/sys/rewrap").await;
        let again = again.unwrap();
        assert_eq!(
            (again.legacy, again.upgraded, again.already_bound),
            (0, 0, 3)
        );
    }

    #[tokio::test]
    async fn a_dry_run_counts_and_changes_nothing() {
        let (state, _dir) = unsealed_state().await;
        let old = legacy(b"alpha");
        state.storage.put("secrets/a", old.clone()).await.unwrap();

        let (status, report) = call(&state, "/sys/rewrap?dry_run=true").await;
        assert_eq!(status, StatusCode::OK);
        let report = report.unwrap();
        assert!(report.dry_run);
        assert_eq!((report.scanned, report.legacy, report.upgraded), (1, 1, 0));
        assert_eq!(state.storage.get("secrets/a").await.unwrap(), old);
    }

    /// A value the current key cannot open is reported by name and left
    /// alone; the rest of the vault is still upgraded.
    #[tokio::test]
    async fn values_that_do_not_decrypt_are_reported_and_left_alone() {
        let (state, _dir) = unsealed_state().await;
        let foreign = bincode::serialize(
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
            "envelope rewrap dry run by root: scanned 1, already bound 0, legacy 1, upgraded 0"
        )));
        assert!(events.iter().any(|e| e.starts_with(
            "envelope rewrap by root: scanned 1, already bound 0, legacy 1, upgraded 1"
        )));
        assert!(
            !events.iter().any(|e| e.contains("alpha")),
            "plaintext never reaches the audit log"
        );
        assert_eq!(crate::metrics::Metrics::get(&state.metrics.secret_reads), 0);
    }
}
