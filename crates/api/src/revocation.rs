//! Certificate revocation without a restart (phase 48).
//!
//! Before this phase, revocation was `revoked_serials` in the config: a
//! deny-list read at startup, so revoking a certificate meant editing every
//! node's config and restarting it. That list still works. Next to it, a node
//! can now be given a certificate revocation list (`crl_path`): the standard
//! X.509 CRL, signed by the CA, which `sentinel-cli pki crl` writes.
//!
//! - **Verified.** A CRL is accepted only if its signature verifies against a
//!   CA in `ca_cert_path` whose name is the CRL's issuer (and which may sign
//!   CRLs, when it says what its key may do). A file anyone could write is not
//!   enough to un-revoke a certificate, nor to revoke one.
//! - **Reloaded.** Every `crl_reload_secs` the node reads the file again. A new
//!   CRL takes effect at once, on new connections and on the next request of
//!   connections already open (the check runs on every request, not only after
//!   the handshake).
//! - **Never rolled back.** A replacement must be newer: a higher CRL number
//!   (or, without numbers, a later issue date). Putting an older CRL back,
//!   which would un-revoke what was revoked since, is refused.
//! - **A bad file keeps the last good list.** If the file cannot be read, does
//!   not parse, does not verify, or is older, the list in force stays in force;
//!   the node logs it, writes it to its audit log, and `/readyz` and
//!   `sentinel_crl_problem` say so until a good file is in place. A CRL past
//!   its own `nextUpdate` is still enforced (refusing everyone would take the
//!   cluster down), and reported the same way.
//! - At startup a `crl_path` that cannot be loaded is a refusal to start.
//!
//! Revocation is checked by issuer and serial number, as X.509 defines it: a
//! serial is unique only within its CA. The checks run in this crate rather
//! than inside the TLS library so that the handshake and every later request
//! ask the same question of the same list.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::Json;
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use serde_json::json;
use sha2::{Digest, Sha256};
use x509_parser::num_bigint::BigUint;
use x509_parser::prelude::*;

use crate::middleware::mtls::ClientIdentity;
use crate::state::AppState;

/// What a certificate is revoked by: its issuer's name (DER) and its serial
/// number (lowercase hex, no leading zeros). The connection loop puts it in
/// every request's extensions.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RevocationKey {
    pub issuer: Vec<u8>,
    pub serial: String,
}

/// The [`RevocationKey`] of a DER certificate, `None` if it does not parse.
pub fn revocation_key(cert_der: &[u8]) -> Option<RevocationKey> {
    let (_, cert) = parse_x509_certificate(cert_der).ok()?;
    Some(RevocationKey {
        issuer: cert.issuer().as_raw().to_vec(),
        serial: cert.tbs_certificate.serial.to_str_radix(16),
    })
}

/// A CRL that verified.
#[derive(Debug)]
struct LoadedCrl {
    issuer: Vec<u8>,
    issuer_name: String,
    serials: HashSet<String>,
    number: Option<BigUint>,
    this_update: i64,
    next_update: Option<i64>,
    digest: [u8; 32],
}

impl LoadedCrl {
    fn describe(&self) -> String {
        match &self.number {
            Some(n) => format!("CRL number {n} from {}", self.issuer_name),
            None => format!("CRL issued at {} by {}", self.this_update, self.issuer_name),
        }
    }
}

/// Parses `bytes` (PEM or DER) as a CRL and verifies it against `cas` (DER).
fn parse_and_verify(bytes: &[u8], cas: &[Vec<u8>]) -> Result<LoadedCrl, String> {
    let der = if bytes.trim_ascii_start().starts_with(b"-----BEGIN") {
        let (_, pem) = x509_parser::pem::parse_x509_pem(bytes)
            .map_err(|e| format!("it is not valid PEM: {e}"))?;
        if pem.label != "X509 CRL" {
            return Err(format!("it holds a {:?}, not an X509 CRL", pem.label));
        }
        pem.contents
    } else {
        bytes.to_vec()
    };
    let (rest, crl) = parse_x509_crl(&der).map_err(|e| format!("it is not a CRL: {e}"))?;
    if !rest.is_empty() {
        return Err("it has data after the CRL".into());
    }
    let mut signer = None;
    for ca_der in cas {
        let Ok((_, ca)) = parse_x509_certificate(ca_der) else {
            continue;
        };
        if ca.subject().as_raw() != crl.issuer().as_raw() {
            continue;
        }
        if let Ok(Some(ku)) = ca.key_usage()
            && !ku.value.crl_sign()
        {
            continue;
        }
        if crl.verify_signature(ca.public_key()).is_ok() {
            signer = Some(ca.subject().to_string());
            break;
        }
    }
    let Some(issuer_name) = signer else {
        return Err(format!(
            "its signature does not verify against any CA in ca_cert_path named {}",
            crl.issuer()
        ));
    };
    Ok(LoadedCrl {
        issuer: crl.issuer().as_raw().to_vec(),
        issuer_name,
        serials: crl
            .iter_revoked_certificates()
            .map(|r| r.user_certificate.to_str_radix(16))
            .collect(),
        number: crl.crl_number().cloned(),
        this_update: crl.last_update().timestamp(),
        next_update: crl.next_update().map(|t| t.timestamp()),
        digest: Sha256::digest(bytes).into(),
    })
}

/// Whether `new` may replace `old`: it must come from the same CA and be
/// newer, so an older CRL cannot be put back to un-revoke certificates.
fn may_replace(old: &LoadedCrl, new: &LoadedCrl) -> Result<(), String> {
    if new.issuer != old.issuer {
        return Err(format!(
            "it is issued by {}, not by {}, the CA of the CRL in force (a new CA needs a restart)",
            new.issuer_name, old.issuer_name
        ));
    }
    match (&old.number, &new.number) {
        (Some(o), Some(n)) if n <= o => Err(format!(
            "its CRL number {n} is not higher than {o}, the number of the CRL in force: \
             an older CRL would un-revoke certificates revoked since"
        )),
        (Some(_), Some(_)) => Ok(()),
        _ if new.this_update < old.this_update => Err(
            "it was issued before the CRL in force: an older CRL would un-revoke certificates revoked since"
                .into(),
        ),
        _ => Ok(()),
    }
}

/// What [`Revocations::reload`] did.
#[derive(Debug, PartialEq, Eq)]
pub enum Reload {
    /// No CRL is configured.
    Off,
    /// The file has not changed.
    Unchanged,
    /// A new CRL is in force, revoking this many certificates.
    Loaded(usize),
    /// The file was refused; the previous CRL stays in force.
    Refused(String),
}

/// The CRL in force on this node, if one is configured.
#[derive(Debug, Default)]
pub struct Revocations {
    path: Option<PathBuf>,
    cas: Vec<Vec<u8>>,
    current: RwLock<Option<Arc<LoadedCrl>>>,
    /// Why the last reload was refused, until one succeeds.
    refused: Mutex<Option<String>>,
    /// When a revoked certificate was last written to the audit log, so a
    /// client retrying in a loop does not flood it.
    last_audit: Mutex<HashMap<RevocationKey, Instant>>,
}

const AUDIT_WINDOW: Duration = Duration::from_secs(60);

impl Revocations {
    /// Loads the CRL at `path`, verified against the CA certificates in
    /// `ca_cert_path`. An error here is a refusal to start.
    pub fn open(path: &Path, ca_cert_path: &Path) -> Result<Self, String> {
        let cas = crate::middleware::mtls::load_cert_chain(ca_cert_path)
            .map_err(|e| format!("cannot read ca_cert_path: {e}"))?
            .into_iter()
            .map(|c| c.as_ref().to_vec())
            .collect();
        Self::with_cas(path, cas)
    }

    fn with_cas(path: &Path, cas: Vec<Vec<u8>>) -> Result<Self, String> {
        let bytes =
            std::fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        let crl = parse_and_verify(&bytes, &cas)
            .map_err(|e| format!("the CRL at {} was refused: {e}", path.display()))?;
        Ok(Self {
            path: Some(path.to_path_buf()),
            cas,
            current: RwLock::new(Some(Arc::new(crl))),
            ..Self::default()
        })
    }

    /// Reads the file again and puts a newer, valid CRL in force.
    pub fn reload(&self) -> Reload {
        let Some(path) = &self.path else {
            return Reload::Off;
        };
        let outcome = match std::fs::read(path) {
            Err(e) => Reload::Refused(format!("cannot read {}: {e}", path.display())),
            Ok(bytes) => {
                let digest: [u8; 32] = Sha256::digest(&bytes).into();
                let old = self.current.read().unwrap().clone();
                if old.as_ref().is_some_and(|o| o.digest == digest) {
                    Reload::Unchanged
                } else {
                    match parse_and_verify(&bytes, &self.cas).and_then(|new| {
                        if let Some(old) = &old {
                            may_replace(old, &new)?;
                        }
                        Ok(new)
                    }) {
                        Ok(new) => {
                            let count = new.serials.len();
                            *self.current.write().unwrap() = Some(Arc::new(new));
                            Reload::Loaded(count)
                        }
                        Err(e) => Reload::Refused(format!(
                            "the CRL at {} was refused: {e}; the previous one stays in force",
                            path.display()
                        )),
                    }
                }
            }
        };
        *self.refused.lock().unwrap() = match &outcome {
            Reload::Refused(why) => Some(why.clone()),
            _ => None,
        };
        outcome
    }

    /// Whether the CRL in force revokes this certificate.
    pub fn is_revoked(&self, key: &RevocationKey) -> bool {
        self.current
            .read()
            .unwrap()
            .as_ref()
            .is_some_and(|crl| crl.issuer == key.issuer && crl.serials.contains(&key.serial))
    }

    /// Whether a CRL is configured.
    pub fn configured(&self) -> bool {
        self.path.is_some()
    }

    /// How many certificates the CRL in force revokes.
    pub fn count(&self) -> usize {
        self.current
            .read()
            .unwrap()
            .as_ref()
            .map_or(0, |crl| crl.serials.len())
    }

    /// What is wrong, if anything: the last reload was refused, or the CRL in
    /// force is past its next update. Either way it is still enforced.
    pub fn problem(&self) -> Option<String> {
        if let Some(why) = self.refused.lock().unwrap().clone() {
            return Some(why);
        }
        let current = self.current.read().unwrap().clone()?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs() as i64);
        match current.next_update {
            Some(next) if next < now => Some(format!(
                "the {} is past its next update ({} seconds ago): publish a new one with \
                 `sentinel-cli pki crl`; it is still enforced",
                current.describe(),
                now - next
            )),
            _ => None,
        }
    }

    fn should_audit(&self, key: &RevocationKey, now: Instant) -> bool {
        let mut seen = self.last_audit.lock().unwrap();
        if seen.len() > 10_000 {
            seen.retain(|_, t| now.duration_since(*t) < AUDIT_WINDOW);
        }
        match seen.get(key) {
            Some(t) if now.duration_since(*t) < AUDIT_WINDOW => false,
            _ => {
                seen.insert(key.clone(), now);
                true
            }
        }
    }
}

/// Whether `key` is revoked by the config deny-list or by the CRL.
pub fn is_revoked(state: &AppState, key: &RevocationKey) -> bool {
    state.policy.is_revoked(&key.serial) || state.revocations.is_revoked(key)
}

/// Middleware on every route: a request on a connection whose certificate is
/// revoked (by the deny-list, or by a CRL loaded since the connection opened)
/// is refused with 401.
pub async fn reject_revoked(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let Some(key) = req.extensions().get::<RevocationKey>().cloned() else {
        return next.run(req).await;
    };
    if !is_revoked(&state, &key) {
        return next.run(req).await;
    }
    let who = req
        .extensions()
        .get::<ClientIdentity>()
        .map_or_else(|| "<no identity>".to_string(), |i| i.0.clone());
    tracing::warn!(identity = %who, serial = %key.serial, "refusing a request from a revoked certificate");
    crate::metrics::Metrics::bump(&state.metrics.revoked_refusals);
    if state.revocations.should_audit(&key, Instant::now()) {
        state.audit.lock().await.append(format!(
            "REVOKED CERTIFICATE REFUSED: {who} (serial {}) attempted {} {}",
            key.serial,
            req.method(),
            req.uri().path()
        ));
    }
    (
        StatusCode::UNAUTHORIZED,
        Json(json!({ "error": "this client certificate has been revoked" })),
    )
        .into_response()
}

/// Reloads the CRL every `interval`, logging and auditing each change.
pub fn spawn(state: AppState, interval: Duration) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(interval);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        tick.tick().await;
        let mut last_refusal: Option<String> = None;
        loop {
            tick.tick().await;
            match state.revocations.reload() {
                Reload::Off | Reload::Unchanged => last_refusal = None,
                Reload::Loaded(count) => {
                    last_refusal = None;
                    tracing::info!(revoked = count, "loaded a new certificate revocation list");
                    state.audit.lock().await.append(format!(
                        "certificate revocation list reloaded: {count} certificate(s) revoked"
                    ));
                }
                Reload::Refused(why) => {
                    if last_refusal.as_deref() != Some(why.as_str()) {
                        tracing::error!(reason = %why, "a new certificate revocation list was refused");
                        state
                            .audit
                            .lock()
                            .await
                            .append(format!("CERTIFICATE REVOCATION LIST REFUSED: {why}"));
                        last_refusal = Some(why);
                    }
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::test_support::unsealed_state;
    use rcgen::{
        BasicConstraints, CertificateParams, CertificateRevocationListParams, DistinguishedName,
        DnType, IsCa, KeyIdMethod, KeyPair, KeyUsagePurpose, RevokedCertParams, SerialNumber,
        date_time_ymd,
    };

    struct Ca {
        cert: rcgen::Certificate,
        key: KeyPair,
    }

    fn ca(name: &str, may_sign_crls: bool) -> Ca {
        ca_with_key(name, KeyPair::generate().unwrap(), may_sign_crls)
    }

    fn ca_with_key(name: &str, key: KeyPair, may_sign_crls: bool) -> Ca {
        let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, name);
        p.distinguished_name = dn;
        p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        p.key_usages = if may_sign_crls {
            vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign]
        } else {
            vec![KeyUsagePurpose::KeyCertSign]
        };
        let cert = p.self_signed(&key).unwrap();
        Ca { cert, key }
    }

    fn leaf(ca: &Ca, serial: u64) -> Vec<u8> {
        let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, format!("client-{serial}"));
        p.distinguished_name = dn;
        p.serial_number = Some(SerialNumber::from(serial));
        let key = KeyPair::generate().unwrap();
        p.signed_by(&key, &ca.cert, &ca.key).unwrap().der().to_vec()
    }

    fn crl_with(ca: &Ca, number: u64, serials: &[u64], next_year: i32) -> Vec<u8> {
        CertificateRevocationListParams {
            this_update: date_time_ymd(2020, 1, 1),
            next_update: date_time_ymd(next_year, 1, 1),
            crl_number: SerialNumber::from(number),
            issuing_distribution_point: None,
            revoked_certs: serials
                .iter()
                .map(|s| RevokedCertParams {
                    serial_number: SerialNumber::from(*s),
                    revocation_time: date_time_ymd(2020, 1, 1),
                    reason_code: None,
                    invalidity_date: None,
                })
                .collect(),
            key_identifier_method: KeyIdMethod::Sha256,
        }
        .signed_by(&ca.cert, &ca.key)
        .unwrap()
        .pem()
        .unwrap()
        .into_bytes()
    }

    fn crl(ca: &Ca, number: u64, serials: &[u64]) -> Vec<u8> {
        crl_with(ca, number, serials, 2099)
    }

    fn key_of(der: &[u8]) -> RevocationKey {
        revocation_key(der).unwrap()
    }

    fn open(dir: &Path, bytes: &[u8], cas: &[&Ca]) -> Result<Revocations, String> {
        let path = dir.join("crl.pem");
        std::fs::write(&path, bytes).unwrap();
        Revocations::with_cas(&path, cas.iter().map(|c| c.cert.der().to_vec()).collect())
    }

    #[test]
    fn a_crl_revokes_by_issuer_and_serial() {
        let dir = tempfile::tempdir().unwrap();
        let (a, b) = (ca("Sentinel CA", true), ca("Other CA", true));
        let r = open(dir.path(), &crl(&a, 1, &[7]), &[&a, &b]).unwrap();
        assert!(r.is_revoked(&key_of(&leaf(&a, 7))));
        assert!(!r.is_revoked(&key_of(&leaf(&a, 8))));
        assert!(
            !r.is_revoked(&key_of(&leaf(&b, 7))),
            "the same serial from another CA is another certificate"
        );
        assert_eq!(r.count(), 1);
        assert_eq!(r.problem(), None);
        assert!(r.configured());
        // DER works as well as PEM.
        let der = x509_parser::pem::parse_x509_pem(&crl(&a, 1, &[7]))
            .unwrap()
            .1
            .contents;
        assert!(
            open(dir.path(), &der, &[&a])
                .unwrap()
                .is_revoked(&key_of(&leaf(&a, 7)))
        );
    }

    #[test]
    fn a_crl_that_does_not_verify_is_refused_at_startup() {
        let dir = tempfile::tempdir().unwrap();
        let real = ca("Sentinel CA", true);
        // Same name, another key: an attacker's look-alike CA.
        let fake = ca("Sentinel CA", true);
        let err = open(dir.path(), &crl(&fake, 1, &[7]), &[&real]).unwrap_err();
        assert!(err.contains("does not verify"), "{err}");
        // The CA as the node knows it may not sign CRLs (same name and key).
        let signer = ca("Limited CA", true);
        let key = KeyPair::from_pem(&signer.key.serialize_pem()).unwrap();
        let limited = ca_with_key("Limited CA", key, false);
        assert!(open(dir.path(), &crl(&signer, 1, &[7]), &[&signer]).is_ok());
        assert!(open(dir.path(), &crl(&signer, 1, &[7]), &[&limited]).is_err());
        // Not a CRL at all; a certificate in its place; a missing file.
        assert!(open(dir.path(), b"garbage", &[&real]).is_err());
        let cert_pem = real.cert.pem().into_bytes();
        assert!(
            open(dir.path(), &cert_pem, &[&real])
                .unwrap_err()
                .contains("not an X509 CRL")
        );
        let missing = Revocations::with_cas(&dir.path().join("none.pem"), vec![]);
        assert!(missing.is_err());
    }

    #[test]
    fn reloads_take_newer_lists_and_refuse_older_or_bad_ones_keeping_the_last_good() {
        let dir = tempfile::tempdir().unwrap();
        let a = ca("Sentinel CA", true);
        let path = dir.path().join("crl.pem");
        let r = open(dir.path(), &crl(&a, 2, &[7]), &[&a]).unwrap();
        let (seven, eight) = (key_of(&leaf(&a, 7)), key_of(&leaf(&a, 8)));
        assert_eq!(r.reload(), Reload::Unchanged);

        std::fs::write(&path, crl(&a, 3, &[7, 8])).unwrap();
        assert_eq!(r.reload(), Reload::Loaded(2));
        assert!(r.is_revoked(&eight));

        // Putting an older list back would un-revoke 8: refused.
        std::fs::write(&path, crl(&a, 2, &[7])).unwrap();
        let Reload::Refused(why) = r.reload() else {
            panic!("an older CRL must be refused")
        };
        assert!(why.contains("not higher than 3"), "{why}");
        assert!(r.is_revoked(&eight), "the newer list stays in force");
        assert!(r.problem().is_some());
        // So is one with the same number and other content.
        std::fs::write(&path, crl(&a, 3, &[])).unwrap();
        assert!(matches!(r.reload(), Reload::Refused(_)));

        // A damaged file, one from another CA, a deleted file: refused, still enforced.
        std::fs::write(
            &path,
            b"-----BEGIN X509 CRL-----\nAAAA\n-----END X509 CRL-----\n",
        )
        .unwrap();
        assert!(matches!(r.reload(), Reload::Refused(_)));
        std::fs::remove_file(&path).unwrap();
        assert!(matches!(r.reload(), Reload::Refused(_)));
        assert!(r.is_revoked(&seven) && r.is_revoked(&eight));

        // A good, newer one clears the problem; a newer list may also drop entries.
        std::fs::write(&path, crl(&a, 4, &[8])).unwrap();
        assert_eq!(r.reload(), Reload::Loaded(1));
        assert_eq!(r.problem(), None);
        assert!(!r.is_revoked(&seven) && r.is_revoked(&eight));

        // Another CA's CRL (even one ca_cert_path trusts) does not replace this one.
        let dir2 = tempfile::tempdir().unwrap();
        let b = ca("Other CA", true);
        let r2 = open(dir2.path(), &crl(&a, 1, &[7]), &[&a, &b]).unwrap();
        std::fs::write(dir2.path().join("crl.pem"), crl(&b, 9, &[])).unwrap();
        assert!(matches!(r2.reload(), Reload::Refused(w) if w.contains("needs a restart")));
        assert!(r2.is_revoked(&seven));
    }

    #[test]
    fn a_crl_past_its_next_update_is_reported_and_still_enforced() {
        let dir = tempfile::tempdir().unwrap();
        let a = ca("Sentinel CA", true);
        let r = open(dir.path(), &crl_with(&a, 1, &[7], 2021), &[&a]).unwrap();
        assert!(r.is_revoked(&key_of(&leaf(&a, 7))));
        assert!(r.problem().unwrap().contains("past its next update"));
        assert_eq!(Revocations::default().reload(), Reload::Off);
        assert_eq!(Revocations::default().problem(), None);
    }

    #[tokio::test]
    async fn every_request_from_a_revoked_certificate_is_refused_and_a_bad_list_is_not_ready() {
        use axum::body::Body;
        use axum::http::Request as HttpRequest;
        use tower::ServiceExt;

        let dir = tempfile::tempdir().unwrap();
        let a = ca("Sentinel CA", true);
        let (state, _d) = unsealed_state().await;
        let state = AppState {
            revocations: Arc::new(open(dir.path(), &crl(&a, 1, &[]), &[&a]).unwrap()),
            ..state
        };
        let call = |key: RevocationKey| {
            let router = crate::routes::build_router(state.clone())
                .layer(axum::Extension(ClientIdentity("tester".into())))
                .layer(axum::Extension(key));
            async move {
                router
                    .oneshot(HttpRequest::get("/api/status").body(Body::empty()).unwrap())
                    .await
                    .unwrap()
                    .status()
            }
        };
        let seven = key_of(&leaf(&a, 7));
        assert_eq!(call(seven.clone()).await, StatusCode::OK);

        // Revoked while "connected": the very next request is refused.
        std::fs::write(dir.path().join("crl.pem"), crl(&a, 2, &[7])).unwrap();
        assert_eq!(state.revocations.reload(), Reload::Loaded(1));
        assert_eq!(call(seven.clone()).await, StatusCode::UNAUTHORIZED);
        assert_eq!(call(seven.clone()).await, StatusCode::UNAUTHORIZED);
        assert_eq!(call(key_of(&leaf(&a, 8))).await, StatusCode::OK);
        assert_eq!(
            crate::metrics::Metrics::get(&state.metrics.revoked_refusals),
            2
        );
        let audited = state
            .audit
            .lock()
            .await
            .entries()
            .iter()
            .filter(|e| {
                e.event
                    .starts_with("REVOKED CERTIFICATE REFUSED: tester (serial 7)")
            })
            .count();
        assert_eq!(audited, 1, "audited once per minute, counted every time");

        // The config deny-list is honoured on the same path.
        let cfg = crate::middleware::authz::PolicyConfig {
            admin_cns: vec!["tester".into()],
            reader_cns: vec!["tester".into()],
            revoked_serials: vec!["8".into()],
            ..Default::default()
        };
        let denied = AppState {
            policy: Arc::new(crate::middleware::authz::Policy::new(&cfg, false).unwrap()),
            ..state.clone()
        };
        let router = crate::routes::build_router(denied)
            .layer(axum::Extension(ClientIdentity("tester".into())))
            .layer(axum::Extension(key_of(&leaf(&a, 8))));
        let resp = router
            .oneshot(HttpRequest::get("/api/status").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        // A refused reload makes the node not ready, and the metric says so.
        std::fs::write(dir.path().join("crl.pem"), b"not a crl").unwrap();
        assert!(matches!(state.revocations.reload(), Reload::Refused(_)));
        let resp = crate::handlers::ops::readyz(State(state.clone())).await;
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        assert!(String::from_utf8_lossy(&body).contains("revocation list"));
        let resp = crate::handlers::ops::metrics(State(state.clone())).await;
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let text = String::from_utf8_lossy(&body).to_string();
        assert!(text.contains("sentinel_crl_problem 1"));
        assert!(text.contains("sentinel_crl_revoked_certificates 1"));
        assert!(text.contains("sentinel_revoked_refusals_total 3"));
    }
}
