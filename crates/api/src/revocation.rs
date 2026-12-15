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

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use serde_json::json;
use sha2::{Digest, Sha256};
use x509_parser::num_bigint::BigUint;
use x509_parser::prelude::*;

use sentinel_storage::{Storage, StorageError};

use crate::errors::AppError;
use crate::middleware::mtls::ClientIdentity;
use crate::state::AppState;
use crate::statemachine::Command;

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
    /// The public key (DER `SubjectPublicKeyInfo`) whose signature verified;
    /// empty when the signature was not checked.
    ca_key: Vec<u8>,
}

impl LoadedCrl {
    fn describe(&self) -> String {
        match &self.number {
            Some(n) => format!("CRL number {n} from {}", self.issuer_name),
            None => format!("CRL issued at {} by {}", self.this_update, self.issuer_name),
        }
    }

    fn summary(&self) -> serde_json::Value {
        json!({
            "ca_key": ca_id(&self.ca_key),
            "issuer": self.issuer_name,
            "number": self.number.as_ref().map(|n| n.to_string()),
            "revoked": self.serials.len(),
            "this_update": self.this_update,
            "next_update": self.next_update,
        })
    }
}

/// Who a CRL's signature is checked against.
enum Signer<'a> {
    /// One of these CA certificates (DER), named as the CRL's issuer.
    AnyOf(&'a [Vec<u8>]),
    /// This public key (DER `SubjectPublicKeyInfo`).
    Key(&'a [u8]),
    /// Nobody: only for a list that was checked before it was stored.
    Unchecked,
}

/// Parses `bytes` (PEM or DER) as a CRL and verifies it against `cas` (DER).
fn parse_and_verify(bytes: &[u8], cas: &[Vec<u8>]) -> Result<LoadedCrl, String> {
    parse_crl(bytes, Signer::AnyOf(cas))
}

fn parse_crl(bytes: &[u8], signer: Signer<'_>) -> Result<LoadedCrl, String> {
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
    let ca_key = match signer {
        Signer::Unchecked => Vec::new(),
        Signer::Key(key) => {
            let (_, spki) = SubjectPublicKeyInfo::from_der(key)
                .map_err(|e| format!("the CA key it came with is not a public key: {e}"))?;
            crl.verify_signature(&spki)
                .map_err(|_| "its signature does not verify against the CA key it came with")?;
            key.to_vec()
        }
        Signer::AnyOf(cas) => cas
            .iter()
            .find_map(|ca_der| {
                let (_, ca) = parse_x509_certificate(ca_der).ok()?;
                let may_sign = !matches!(ca.key_usage(), Ok(Some(ku)) if !ku.value.crl_sign());
                (ca.subject().as_raw() == crl.issuer().as_raw()
                    && may_sign
                    && crl.verify_signature(ca.public_key()).is_ok())
                .then(|| ca.public_key().raw.to_vec())
            })
            .ok_or_else(|| {
                format!(
                    "its signature does not verify against any CA in ca_cert_path named {}",
                    crl.issuer()
                )
            })?,
    };
    Ok(LoadedCrl {
        issuer: crl.issuer().as_raw().to_vec(),
        issuer_name: crl.issuer().to_string(),
        serials: crl
            .iter_revoked_certificates()
            .map(|r| r.user_certificate.to_str_radix(16))
            .collect(),
        number: crl.crl_number().cloned(),
        this_update: crl.last_update().timestamp(),
        next_update: crl.next_update().map(|t| t.timestamp()),
        digest: Sha256::digest(bytes).into(),
        ca_key,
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

/// One list and what became of the last attempt to replace it.
#[derive(Debug, Default)]
struct Source {
    current: RwLock<Option<Arc<LoadedCrl>>>,
    /// Why the last attempt was refused, until one succeeds.
    refused: Mutex<Option<String>>,
    /// The bytes last refused, so they are not verified again every round.
    refused_digest: Mutex<Option<[u8; 32]>>,
}

impl Source {
    fn holding(crl: LoadedCrl) -> Self {
        Self {
            current: RwLock::new(Some(Arc::new(crl))),
            ..Self::default()
        }
    }

    fn current(&self) -> Option<Arc<LoadedCrl>> {
        self.current.read().unwrap().clone()
    }

    /// Puts `bytes` in force if they verify and are newer than the list in
    /// force; `what` names the list in messages.
    fn offer(&self, bytes: &[u8], cas: &[Vec<u8>], what: &str) -> Reload {
        let digest: [u8; 32] = Sha256::digest(bytes).into();
        let old = self.current();
        if old.as_ref().is_some_and(|o| o.digest == digest) {
            self.set_refused(None, None);
            return Reload::Unchanged;
        }
        if *self.refused_digest.lock().unwrap() == Some(digest)
            && let Some(why) = self.refused.lock().unwrap().clone()
        {
            return Reload::Refused(why);
        }
        let checked = parse_and_verify(bytes, cas).and_then(|new| {
            if let Some(old) = &old {
                may_replace(old, &new)?;
            }
            Ok(new)
        });
        match checked {
            Ok(new) => {
                let count = new.serials.len();
                *self.current.write().unwrap() = Some(Arc::new(new));
                self.set_refused(None, None);
                Reload::Loaded(count)
            }
            Err(e) => {
                let why = format!("{what} was refused: {e}; the previous one stays in force");
                self.set_refused(Some(why.clone()), Some(digest));
                Reload::Refused(why)
            }
        }
    }

    /// The list could not even be read: refused, the previous one kept.
    fn fail(&self, why: String) -> Reload {
        self.set_refused(Some(why.clone()), None);
        Reload::Refused(why)
    }

    fn set_refused(&self, why: Option<String>, digest: Option<[u8; 32]>) {
        *self.refused.lock().unwrap() = why;
        *self.refused_digest.lock().unwrap() = digest;
    }

    fn is_revoked(&self, key: &RevocationKey) -> bool {
        self.current
            .read()
            .unwrap()
            .as_ref()
            .is_some_and(|crl| crl.issuer == key.issuer && crl.serials.contains(&key.serial))
    }

    fn count(&self) -> usize {
        self.current().map_or(0, |crl| crl.serials.len())
    }

    /// The last attempt was refused, or the list in force is past its next
    /// update (`publish` says how to publish a new one).
    fn problem(&self, publish: &str) -> Option<String> {
        if let Some(why) = self.refused.lock().unwrap().clone() {
            return Some(why);
        }
        let current = self.current()?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs() as i64);
        match current.next_update {
            Some(next) if next < now => Some(format!(
                "the {} is past its next update ({} seconds ago): publish a new one with \
                 {publish}; it is still enforced",
                current.describe(),
                now - next
            )),
            _ => None,
        }
    }
}

/// Where phase 49 kept the cluster's one CRL. Still read and enforced, and
/// removed when the CA that signed it publishes a newer list.
pub const LEGACY_CRL_KEY: &str = "sys/crl";

/// The cluster keeps one CRL per CA (phase 50), under this prefix and the
/// CA's [`ca_id`]. Written only by the state machine.
pub const CRL_PREFIX: &str = "sys/crl/";

/// What tells CAs apart: the SHA-256 of the public key (hex). Not the name,
/// because a CA and its replacement often have the same one (`pki init`
/// calls every CA "Sentinel CA" unless told otherwise).
fn ca_id(ca_key: &[u8]) -> String {
    Sha256::digest(ca_key)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn slot_of(ca_key: &[u8]) -> String {
    format!("{CRL_PREFIX}{}", ca_id(ca_key))
}

/// The largest CRL the cluster takes: far more than any real list.
pub const MAX_CLUSTER_CRL_BYTES: usize = 1024 * 1024;

/// The lists in force on this node: the file at `crl_path` (phase 48) and
/// the lists the cluster holds, one per CA (phases 49 and 50). They are kept
/// apart, each with its own rule against going back, and a certificate any of
/// them revokes is refused.
#[derive(Debug, Default)]
pub struct Revocations {
    path: Option<PathBuf>,
    cas: Vec<Vec<u8>>,
    file: Source,
    /// By storage key.
    cluster: RwLock<BTreeMap<String, Arc<Source>>>,
    /// Stored lists of CAs this node does not trust, by storage key: not in
    /// force, and not needed, since it accepts no certificate of such a CA.
    untrusted: RwLock<BTreeMap<String, String>>,
    /// When a revoked certificate was last written to the audit log, so a
    /// client retrying in a loop does not flood it.
    last_audit: Mutex<HashMap<RevocationKey, Instant>>,
}

const AUDIT_WINDOW: Duration = Duration::from_secs(60);

const PUBLISH_FILE: &str = "`sentinel-cli pki crl`";
const PUBLISH_CLUSTER: &str = "`sentinel-cli pki crl` and `sentinel-cli crl push`";

impl Revocations {
    /// The CA certificates in `ca_cert_path`, which every CRL must verify
    /// against, and the CRL at `path` if one is configured. An error here is
    /// a refusal to start.
    pub fn open(path: Option<&Path>, ca_cert_path: &Path) -> Result<Self, String> {
        let cas = crate::middleware::mtls::load_cert_chain(ca_cert_path)
            .map_err(|e| format!("cannot read ca_cert_path: {e}"))?
            .into_iter()
            .map(|c| c.as_ref().to_vec())
            .collect();
        match path {
            Some(path) => Self::with_cas(path, cas),
            None => Ok(Self {
                cas,
                ..Self::default()
            }),
        }
    }

    fn with_cas(path: &Path, cas: Vec<Vec<u8>>) -> Result<Self, String> {
        let bytes =
            std::fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        let crl = parse_and_verify(&bytes, &cas)
            .map_err(|e| format!("the CRL at {} was refused: {e}", path.display()))?;
        Ok(Self {
            path: Some(path.to_path_buf()),
            cas,
            file: Source::holding(crl),
            ..Self::default()
        })
    }

    /// Reads the file again and puts a newer, valid CRL in force.
    pub fn reload(&self) -> Reload {
        let Some(path) = &self.path else {
            return Reload::Off;
        };
        match std::fs::read(path) {
            Err(e) => self.file.fail(format!(
                "cannot read {}: {e}; the previous CRL stays in force",
                path.display()
            )),
            Ok(bytes) => {
                self.file
                    .offer(&bytes, &self.cas, &format!("the CRL at {}", path.display()))
            }
        }
    }

    /// The CA certificates this node trusts whose public key has this id.
    fn cas_with_id(&self, id: &str) -> Vec<Vec<u8>> {
        self.cas
            .iter()
            .filter(|der| {
                parse_x509_certificate(der).is_ok_and(|(_, ca)| ca_id(ca.public_key().raw) == id)
            })
            .cloned()
            .collect()
    }

    /// Reads the cluster's CRLs from this node's storage and puts each in
    /// force if it verifies here and is newer than the one in force. Returns
    /// what happened to each, with the name it goes by in the logs.
    pub async fn reload_cluster(&self, storage: &dyn Storage) -> Vec<(String, Reload)> {
        let unreadable = |e: StorageError| {
            // One entry for all: which lists there are is what is not known.
            let outcome = self.source("").fail(format!(
                "cannot read the cluster's CRLs from storage: {e}; the previous ones stay in force"
            ));
            vec![("the cluster's CRLs".to_string(), outcome)]
        };
        let keys = match storage.list(LEGACY_CRL_KEY).await {
            Ok(keys) => keys,
            Err(e) => return unreadable(e),
        };
        let mut stored = BTreeMap::new();
        for key in keys {
            if key != LEGACY_CRL_KEY && !key.starts_with(CRL_PREFIX) {
                continue;
            }
            match storage.get(&key).await {
                Ok(bytes) => {
                    stored.insert(key, bytes);
                }
                // Replaced since it was listed: look again next round rather
                // than act on half of a change.
                Err(StorageError::NotFound(_)) => return Vec::new(),
                Err(e) => return unreadable(e),
            }
        }

        let mut outcomes = Vec::new();
        let mut untrusted = BTreeMap::new();
        for (key, bytes) in &stored {
            let (cas, what) = match key.strip_prefix(CRL_PREFIX) {
                Some(id) => (
                    self.cas_with_id(id),
                    format!("the cluster's CRL of CA key {}", id.get(..16).unwrap_or(id)),
                ),
                None => (self.cas.clone(), "the cluster's CRL".to_string()),
            };
            let held = self.cluster.read().unwrap().contains_key(key);
            // A phase 49 list does not say whose it is, so one that does not
            // verify is taken for one of a CA no longer trusted.
            let trusted = !cas.is_empty()
                && (key != LEGACY_CRL_KEY || held || parse_and_verify(bytes, &cas).is_ok());
            if !trusted {
                let name = parse_crl(bytes, Signer::Unchecked)
                    .map_or_else(|e| format!("unreadable: {e}"), |crl| crl.describe());
                untrusted.insert(key.clone(), name);
                continue;
            }
            let outcome = self.source(key).offer(bytes, &cas, &what);
            outcomes.push((what, outcome));
        }
        // Lists the cluster no longer holds: a phase 49 list replaced by its
        // CA's newer one (put in force just above), or a snapshot's state.
        self.cluster
            .write()
            .unwrap()
            .retain(|key, _| stored.contains_key(key));
        *self.untrusted.write().unwrap() = untrusted;
        outcomes
    }

    fn source(&self, key: &str) -> Arc<Source> {
        self.cluster
            .write()
            .unwrap()
            .entry(key.to_string())
            .or_default()
            .clone()
    }

    fn cluster_sources(&self) -> Vec<(String, Arc<Source>)> {
        self.cluster
            .read()
            .unwrap()
            .iter()
            .map(|(key, source)| (key.clone(), source.clone()))
            .collect()
    }

    /// Whether a CRL in force revokes this certificate.
    pub fn is_revoked(&self, key: &RevocationKey) -> bool {
        self.file.is_revoked(key)
            || self
                .cluster
                .read()
                .unwrap()
                .values()
                .any(|source| source.is_revoked(key))
    }

    /// Whether a CRL is configured or held by the cluster.
    pub fn configured(&self) -> bool {
        self.path.is_some()
            || self
                .cluster_sources()
                .iter()
                .any(|(_, source)| source.current().is_some())
    }

    /// How many entries the CRLs in force hold (all lists added together).
    pub fn count(&self) -> usize {
        let cluster = self.cluster_sources();
        self.file.count() + cluster.iter().map(|(_, s)| s.count()).sum::<usize>()
    }

    /// What is wrong, if anything, with any list: the last reload was
    /// refused, or the list in force is past its next update. Either way it is
    /// still enforced.
    pub fn problem(&self) -> Option<String> {
        self.file.problem(PUBLISH_FILE).or_else(|| {
            self.cluster_sources()
                .iter()
                .find_map(|(_, source)| source.problem(PUBLISH_CLUSTER))
        })
    }

    /// Every list, for `GET /sys/crl`.
    pub fn summary(&self) -> serde_json::Value {
        let cluster: Vec<_> = self
            .cluster_sources()
            .iter()
            .filter_map(|(_, source)| source.current())
            .map(|crl| crl.summary())
            .collect();
        let untrusted: Vec<_> = self
            .untrusted
            .read()
            .unwrap()
            .iter()
            .map(|(key, list)| json!({ "ca_key": key.strip_prefix(CRL_PREFIX), "list": list }))
            .collect();
        json!({
            "file": self.file.current().map(|crl| crl.summary()),
            "cluster": cluster,
            "untrusted": untrusted,
            "problem": self.problem(),
        })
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

async fn load(storage: &dyn Storage, key: &str) -> Result<Option<Vec<u8>>, StorageError> {
    match storage.get(key).await {
        Ok(bytes) => Ok(Some(bytes)),
        Err(StorageError::NotFound(_)) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Why a CRL was not taken, so a push can tell a bad list from an old one.
#[derive(Debug)]
enum NotTaken {
    Bad(String),
    NotNewer(String),
}

impl NotTaken {
    fn why(self) -> String {
        match self {
            NotTaken::Bad(why) | NotTaken::NotNewer(why) => why,
        }
    }
}

/// Decides whether `crl`, signed with `ca_key`, becomes that CA's list, given
/// what the cluster holds. `Ok(.., true)` also removes the phase 49 list,
/// which this one supersedes. The one rule for both the node that takes a
/// push and the state machine of every node: it uses only its arguments, so
/// every node decides the same.
fn decide(
    ca_key: &[u8],
    crl: &[u8],
    stored: Option<&[u8]>,
    legacy: Option<&[u8]>,
) -> Result<(LoadedCrl, bool), NotTaken> {
    let new = parse_crl(crl, Signer::Key(ca_key)).map_err(NotTaken::Bad)?;
    if let Some(old) = stored.and_then(|s| parse_crl(s, Signer::Unchecked).ok()) {
        may_replace(&old, &new).map_err(NotTaken::NotNewer)?;
    }
    // The phase 49 list is this CA's if this CA's key signed it.
    let same_ca = legacy.and_then(|s| parse_crl(s, Signer::Key(ca_key)).ok());
    if let Some(old) = &same_ca {
        may_replace(old, &new).map_err(NotTaken::NotNewer)?;
    }
    Ok((new, same_ca.is_some()))
}

/// Applies a committed `SetCaCrl`: the same decision on every node, from the
/// log and the stored state alone (see [`decide`]). A list that is not taken
/// is skipped, and the audit log says why. Every node checks a stored list
/// again, against its own `ca_cert_path`, before enforcing it.
pub async fn apply_ca_crl(
    storage: &dyn Storage,
    audit: &tokio::sync::Mutex<sentinel_audit::AuditChain>,
    ca_key: &[u8],
    crl: &[u8],
    index: u64,
) -> Result<(), StorageError> {
    let slot = slot_of(ca_key);
    let stored = load(storage, &slot).await?;
    let legacy = load(storage, LEGACY_CRL_KEY).await?;
    let event = match decide(ca_key, crl, stored.as_deref(), legacy.as_deref()) {
        Ok((new, supersedes_legacy)) => {
            storage.put(&slot, crl.to_vec()).await?;
            if supersedes_legacy {
                storage.delete(LEGACY_CRL_KEY).await?;
            }
            format!(
                "cluster certificate revocation list set (log index {index}): {}, CA key {}, {} certificate(s) revoked",
                new.describe(),
                ca_id(ca_key),
                new.serials.len()
            )
        }
        Err(not_taken) => format!(
            "cluster certificate revocation list at log index {index} not applied: {}",
            not_taken.why()
        ),
    };
    audit.lock().await.append(event);
    Ok(())
}

/// Applies a committed `SetCrl`, the phase 49 command: one list for the whole
/// cluster. Nothing proposes it any more; it is still in logs, and is applied
/// exactly as it was then.
pub async fn apply_cluster_crl(
    storage: &dyn Storage,
    audit: &tokio::sync::Mutex<sentinel_audit::AuditChain>,
    crl: &[u8],
    index: u64,
) -> Result<(), StorageError> {
    let stored = load(storage, LEGACY_CRL_KEY).await?;
    let decided = parse_crl(crl, Signer::Unchecked).and_then(|new| {
        if let Some(old) = stored.and_then(|s| parse_crl(&s, Signer::Unchecked).ok()) {
            may_replace(&old, &new)?;
        }
        Ok(new)
    });
    let event = match decided {
        Ok(new) => {
            storage.put(LEGACY_CRL_KEY, crl.to_vec()).await?;
            format!(
                "cluster certificate revocation list set (log index {index}): {}, {} certificate(s) revoked",
                new.describe(),
                new.serials.len()
            )
        }
        Err(why) => {
            format!("cluster certificate revocation list at log index {index} not applied: {why}")
        }
    };
    audit.lock().await.append(event);
    Ok(())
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

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PushCrl {
    /// The CRL file (PEM or DER), hex-encoded.
    crl: String,
}

/// `POST /sys/crl` (admins): makes `crl` the cluster's revocation list for
/// the CA that signed it. It must verify against one of this node's CAs and
/// be newer than the list the cluster holds for that CA; it is then committed
/// through Raft, and every node stores it, verifies it and enforces it within
/// [`CLUSTER_CHECK`] (this one at once).
pub async fn push_crl(
    State(state): State<AppState>,
    Extension(identity): Extension<ClientIdentity>,
    Json(body): Json<PushCrl>,
) -> Result<Json<serde_json::Value>, AppError> {
    crate::handlers::secrets::require_audit_healthy(&state).await?;
    let bytes = crate::handlers::unseal::decode_hex(&body.crl)
        .ok_or_else(|| AppError::BadRequest("crl must be the hex encoding of a CRL file".into()))?;
    if bytes.len() > MAX_CLUSTER_CRL_BYTES {
        return Err(AppError::BadRequest(format!(
            "the CRL is {} bytes; the most the cluster takes is {MAX_CLUSTER_CRL_BYTES}",
            bytes.len()
        )));
    }
    let unreadable = |e| AppError::Internal(anyhow::anyhow!("cannot read the cluster's CRLs: {e}"));
    let bad = |why| AppError::BadRequest(format!("the CRL was refused: {why}"));

    let new = parse_and_verify(&bytes, &state.revocations.cas).map_err(bad)?;
    let slot = slot_of(&new.ca_key);
    let stored = load(&*state.storage, &slot).await.map_err(unreadable)?;
    let legacy = load(&*state.storage, LEGACY_CRL_KEY)
        .await
        .map_err(unreadable)?;
    decide(&new.ca_key, &bytes, stored.as_deref(), legacy.as_deref()).map_err(|e| match e {
        NotTaken::Bad(why) => bad(why),
        NotTaken::NotNewer(why) => {
            AppError::Conflict(format!("the cluster's CRL was not replaced: {why}"))
        }
    })?;
    let command = Command::SetCaCrl {
        ca_key: new.ca_key.clone(),
        crl: bytes.clone(),
    };
    crate::handlers::secrets::commit(&state, command).await?;
    // Applied on this node by now; another push may have won the race.
    if load(&*state.storage, &slot).await.map_err(unreadable)? != Some(bytes) {
        return Err(AppError::Conflict(
            "another CRL was committed first; this one was not applied (see GET /sys/crl)".into(),
        ));
    }
    state.revocations.reload_cluster(&*state.storage).await;
    let described = new.describe();
    state.audit.lock().await.append(format!(
        "cluster certificate revocation list pushed by {}: {described}",
        identity.0
    ));
    Ok(Json(json!({
        "crl": described,
        "ca_key": ca_id(&new.ca_key),
        "revocation": state.revocations.summary(),
    })))
}

/// `GET /sys/crl` (admins): the lists in force on this node.
pub async fn crl_status(State(state): State<AppState>) -> Json<serde_json::Value> {
    Json(state.revocations.summary())
}

/// How often a node looks for a new cluster CRL in its storage. A node also
/// looks at once after a push it took itself.
pub const CLUSTER_CHECK: Duration = Duration::from_secs(2);

/// Logs and audits what a reload did, a refusal only when its reason changes.
async fn report(state: &AppState, what: &str, outcome: Reload, last_refusal: &mut Option<String>) {
    match outcome {
        Reload::Off | Reload::Unchanged => *last_refusal = None,
        Reload::Loaded(count) => {
            *last_refusal = None;
            tracing::info!(
                revoked = count,
                list = what,
                "loaded a new certificate revocation list"
            );
            state
                .audit
                .lock()
                .await
                .append(format!("{what} reloaded: {count} certificate(s) revoked"));
        }
        Reload::Refused(why) => {
            if last_refusal.as_deref() != Some(why.as_str()) {
                tracing::error!(reason = %why, list = what, "a new certificate revocation list was refused");
                state
                    .audit
                    .lock()
                    .await
                    .append(format!("CERTIFICATE REVOCATION LIST REFUSED: {why}"));
                *last_refusal = Some(why);
            }
        }
    }
}

/// Reloads the CRL file every `interval`, logging and auditing each change.
pub fn spawn(state: AppState, interval: Duration) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(interval);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        tick.tick().await;
        let mut last_refusal: Option<String> = None;
        loop {
            tick.tick().await;
            let outcome = state.revocations.reload();
            report(
                &state,
                "certificate revocation list",
                outcome,
                &mut last_refusal,
            )
            .await;
        }
    });
}

/// Puts the cluster's CRLs in force on this node: at once (the lists stored
/// before a restart), then every [`CLUSTER_CHECK`].
pub fn spawn_cluster(state: AppState) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(CLUSTER_CHECK);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut last_refusals: HashMap<String, Option<String>> = HashMap::new();
        loop {
            tick.tick().await;
            for (what, outcome) in state.revocations.reload_cluster(&*state.storage).await {
                let last_refusal = last_refusals.entry(what.clone()).or_default();
                report(&state, &what, outcome, last_refusal).await;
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

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn with_cas_only(cas: &[&Ca]) -> Revocations {
        Revocations {
            cas: cas.iter().map(|c| c.cert.der().to_vec()).collect(),
            ..Revocations::default()
        }
    }

    async fn audit_has(state: &AppState, text: &str) -> bool {
        state
            .audit
            .lock()
            .await
            .entries()
            .iter()
            .any(|e| e.event.contains(text))
    }

    fn spki(ca: &Ca) -> Vec<u8> {
        let (_, cert) = parse_x509_certificate(ca.cert.der()).unwrap();
        cert.public_key().raw.to_vec()
    }

    async fn apply(state: &AppState, by: &Ca, crl: &[u8], index: u64) {
        apply_ca_crl(&*state.storage, &state.audit, &spki(by), crl, index)
            .await
            .unwrap();
    }

    async fn held(state: &AppState, by: &Ca) -> Option<Vec<u8>> {
        load(&*state.storage, &slot_of(&spki(by))).await.unwrap()
    }

    async fn reload(r: &Revocations, state: &AppState) -> Vec<Reload> {
        let outcomes = r.reload_cluster(&*state.storage).await;
        outcomes.into_iter().map(|(_, outcome)| outcome).collect()
    }

    /// Two CAs with the same name, as `pki init` makes them by default: a CA
    /// and its replacement. Each has its own list, with its own numbers.
    #[tokio::test]
    async fn the_cluster_keeps_one_list_per_ca_key_and_skips_what_is_older_or_not_signed_by_it() {
        let (state, _d) = unsealed_state().await;
        let (a, b) = (ca("Sentinel CA", true), ca("Sentinel CA", true));
        // Signatures are randomized: each list is made once and reused.
        let (a5, b1) = (crl(&a, 5, &[7]), crl(&b, 1, &[8]));

        apply(&state, &a, &a5, 10).await;
        apply(&state, &b, &b1, 11).await;
        assert_eq!(held(&state, &a).await.as_ref(), Some(&a5));
        assert_eq!(
            held(&state, &b).await.as_ref(),
            Some(&b1),
            "a lower number, another CA"
        );
        assert!(audit_has(&state, "set (log index 10): CRL number 5").await);
        assert!(
            audit_has(&state, &ca_id(&spki(&b))).await,
            "the audit log says whose"
        );

        // Skipped, and audited: older, the same number, signed by the other
        // CA than the one it claims, not a CRL, not a key.
        let junk = b"junk".to_vec();
        for (index, bad) in [
            (12, crl(&a, 4, &[])),
            (13, crl(&a, 5, &[])),
            (14, crl(&b, 9, &[])),
            (15, junk),
        ] {
            apply(&state, &a, &bad, index).await;
            assert!(
                audit_has(&state, &format!("at log index {index} not applied")).await,
                "{index}"
            );
        }
        apply_ca_crl(&*state.storage, &state.audit, b"no key", &a5, 16)
            .await
            .unwrap();
        assert!(audit_has(&state, "at log index 16 not applied").await);
        assert_eq!(held(&state, &a).await, Some(a5));
        assert_eq!(state.storage.list("sys/crl").await.unwrap().len(), 2);

        // A node that trusts both enforces both, each on its own.
        let r = with_cas_only(&[&a, &b]);
        assert_eq!(reload(&r, &state).await.len(), 2);
        let (seven, eight) = (key_of(&leaf(&a, 7)), key_of(&leaf(&b, 8)));
        assert!(r.is_revoked(&seven) && r.is_revoked(&eight));
        assert_eq!((r.count(), r.problem()), (2, None));
        apply(&state, &b, &crl(&b, 2, &[9]), 17).await;
        reload(&r, &state).await;
        assert!(
            r.is_revoked(&seven) && !r.is_revoked(&eight),
            "only b's list moved on"
        );

        // One that trusts only the new CA, after the change: the old CA's
        // list is not in force, not needed, and not a problem.
        let r = with_cas_only(&[&b]);
        assert_eq!(reload(&r, &state).await, [Reload::Loaded(1)]);
        assert_eq!((r.count(), r.problem()), (1, None));
        let summary = r.summary();
        assert_eq!(summary["cluster"][0]["ca_key"], ca_id(&spki(&b)));
        assert_eq!(summary["untrusted"][0]["ca_key"], ca_id(&spki(&a)));
        assert_eq!(
            summary["untrusted"][0]["list"],
            "CRL number 5 from CN=Sentinel CA"
        );
    }

    /// The state machine checks signatures, so a bad list can only be in
    /// storage if the storage was changed behind its back.
    #[tokio::test]
    async fn a_stored_list_that_does_not_verify_is_refused_and_the_last_good_one_kept() {
        let (state, _d) = unsealed_state().await;
        let (a, fake) = (ca("Sentinel CA", true), ca("Sentinel CA", true));
        apply(&state, &a, &crl(&a, 3, &[7]), 1).await;
        let r = with_cas_only(&[&a]);
        assert_eq!(reload(&r, &state).await, [Reload::Loaded(1)]);
        assert_eq!(reload(&r, &state).await, [Reload::Unchanged]);

        let slot = slot_of(&spki(&a));
        state.storage.put(&slot, crl(&fake, 4, &[])).await.unwrap();
        for _ in 0..2 {
            let outcomes = reload(&r, &state).await;
            let [Reload::Refused(why)] = outcomes.as_slice() else {
                panic!("a list that does not verify must be refused: {outcomes:?}")
            };
            assert!(
                why.contains("the cluster's CRL") && why.contains("does not verify"),
                "{why}"
            );
        }
        assert!(r.is_revoked(&key_of(&leaf(&a, 7))));
        assert!(r.problem().is_some());

        // A good, newer one clears it.
        apply(&state, &a, &crl(&a, 5, &[8]), 2).await;
        assert_eq!(reload(&r, &state).await, [Reload::Loaded(1)]);
        assert_eq!(r.problem(), None);
        assert!(!r.is_revoked(&key_of(&leaf(&a, 7))));
        // A snapshot whose state has no list: none in force either.
        state.storage.delete(&slot).await.unwrap();
        assert!(reload(&r, &state).await.is_empty());
        assert_eq!((r.count(), r.configured()), (0, false));
    }

    /// Phase 49 kept one list for the whole cluster under `sys/crl`.
    #[tokio::test]
    async fn the_phase_49_list_stays_in_force_until_its_own_ca_publishes_a_newer_one() {
        let (state, _d) = unsealed_state().await;
        let (a, b) = (ca("Sentinel CA", true), ca("Sentinel CA", true));
        let old = crl(&a, 4, &[7]);
        let legacy = || async { load(&*state.storage, LEGACY_CRL_KEY).await.unwrap() };
        // The old command still applies as it did: by name and number.
        for (index, list) in [(1, &old), (2, &crl(&a, 3, &[])), (3, &b"junk".to_vec())] {
            apply_cluster_crl(&*state.storage, &state.audit, list, index)
                .await
                .unwrap();
            assert_eq!(legacy().await.as_ref(), Some(&old), "entry {index}");
        }
        assert!(audit_has(&state, "at log index 2 not applied").await);

        let r = with_cas_only(&[&a, &b]);
        assert_eq!(reload(&r, &state).await, [Reload::Loaded(1)]);
        let seven = key_of(&leaf(&a, 7));
        assert!(r.is_revoked(&seven));
        // Another CA's list, even of the same name, does not replace it.
        apply(&state, &b, &crl(&b, 9, &[]), 4).await;
        // Nor does one of its own CA that is not newer.
        apply(&state, &a, &crl(&a, 4, &[]), 5).await;
        assert!(audit_has(&state, "at log index 5 not applied").await);
        assert_eq!(held(&state, &a).await, None);
        reload(&r, &state).await;
        assert!(r.is_revoked(&seven) && legacy().await.is_some());
        // A newer one does, and lifts what it no longer lists.
        apply(&state, &a, &crl(&a, 5, &[8]), 6).await;
        assert_eq!(legacy().await, None);
        reload(&r, &state).await;
        assert!(!r.is_revoked(&seven) && r.is_revoked(&key_of(&leaf(&a, 8))));

        // Where its CA is not trusted, it is shown but is not a problem.
        apply_cluster_crl(&*state.storage, &state.audit, &old, 7)
            .await
            .unwrap();
        let r = with_cas_only(&[&b]);
        reload(&r, &state).await;
        assert_eq!(r.problem(), None);
        assert_eq!(r.summary()["untrusted"].as_array().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn a_crl_pushed_through_the_api_is_committed_and_enforced_and_an_older_one_refused() {
        use axum::body::Body;
        use axum::http::Request as HttpRequest;
        use tower::ServiceExt;

        let (a, b) = (ca("Sentinel CA", true), ca("Other CA", true));
        let (state, _d) = unsealed_state().await;
        let state = AppState {
            revocations: Arc::new(with_cas_only(&[&a, &b])),
            ..state
        };
        let send = |method: &str, body: String, key: Option<RevocationKey>| {
            let mut router = crate::routes::build_router(state.clone())
                .layer(axum::Extension(ClientIdentity("tester".into())));
            if let Some(key) = key {
                router = router.layer(axum::Extension(key));
            }
            let req = HttpRequest::builder()
                .method(method)
                .uri("/sys/crl")
                .header("content-type", "application/json")
                .body(Body::from(body))
                .unwrap();
            async move {
                let resp = router.oneshot(req).await.unwrap();
                let status = resp.status();
                let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
                    .await
                    .unwrap();
                (status, String::from_utf8_lossy(&body).to_string())
            }
        };
        let push = |bytes: Vec<u8>| send("POST", json!({ "crl": hex(&bytes) }).to_string(), None);
        let seven = key_of(&leaf(&a, 7));

        let two = crl(&a, 2, &[7]);
        let (status, body) = push(two.clone()).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(body.contains("CRL number 2"), "{body}");
        assert!(
            state.revocations.is_revoked(&seven),
            "in force at once on this node"
        );
        assert_eq!(
            held(&state, &a).await.as_ref(),
            Some(&two),
            "committed through Raft and applied"
        );
        assert!(audit_has(&state, "pushed by tester: CRL number 2").await);
        let (status, _) = send("GET", String::new(), Some(seven.clone())).await;
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "the revoked certificate is refused"
        );
        let (status, body) = send("GET", String::new(), None).await;
        assert_eq!(status, StatusCode::OK);
        assert!(
            body.contains(r#""number":"2""#) && body.contains(r#""file":null"#),
            "{body}"
        );

        // An older list: 409, nothing changes.
        for bad in [crl(&a, 1, &[]), crl(&a, 2, &[])] {
            let (status, body) = push(bad).await;
            assert_eq!(status, StatusCode::CONFLICT, "{body}");
        }
        // One that does not verify, or is not a CRL, or is not hex: 400.
        let fake = ca("Sentinel CA", true);
        for bad in [
            json!({ "crl": hex(&crl(&fake, 9, &[])) }).to_string(),
            json!({ "crl": hex(b"junk") }).to_string(),
            json!({ "crl": "zz" }).to_string(),
        ] {
            let (status, body) = send("POST", bad, None).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        }
        assert_eq!(held(&state, &a).await, Some(two));
        assert!(state.revocations.is_revoked(&seven));

        // Another CA's is a list of its own, whatever its number.
        let (status, body) = push(crl(&b, 1, &[7])).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(state.revocations.is_revoked(&key_of(&leaf(&b, 7))));
        assert!(state.revocations.is_revoked(&seven));

        // A newer one lifts 7 and revokes 8.
        let (status, body) = push(crl(&a, 3, &[8])).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(!state.revocations.is_revoked(&seven));
        assert!(state.revocations.is_revoked(&key_of(&leaf(&a, 8))));
    }

    #[tokio::test]
    async fn the_file_and_the_cluster_lists_are_kept_apart_and_both_enforced() {
        let dir = tempfile::tempdir().unwrap();
        let (state, _d) = unsealed_state().await;
        let a = ca("Sentinel CA", true);
        let five = crl(&a, 5, &[7]);
        let r = open(dir.path(), &five, &[&a]).unwrap();
        // The cluster's list has a lower number than the file: no conflict,
        // each goes forward on its own.
        apply(&state, &a, &crl(&a, 2, &[8]), 1).await;
        assert_eq!(reload(&r, &state).await, [Reload::Loaded(1)]);
        assert!(r.is_revoked(&key_of(&leaf(&a, 7))) && r.is_revoked(&key_of(&leaf(&a, 8))));
        assert_eq!(r.count(), 2);
        assert_eq!(r.problem(), None);
        assert!(r.configured());
        // A bad file is reported but leaves the cluster's list alone, and the
        // reverse.
        std::fs::write(dir.path().join("crl.pem"), b"junk").unwrap();
        assert!(matches!(r.reload(), Reload::Refused(_)));
        assert!(r.is_revoked(&key_of(&leaf(&a, 8))));
        std::fs::write(dir.path().join("crl.pem"), &five).unwrap();
        assert_eq!(r.reload(), Reload::Unchanged);
        assert_eq!(r.problem(), None);
        let summary = r.summary();
        assert_eq!(summary["file"]["number"], "5");
        assert_eq!(summary["cluster"][0]["number"], "2");
        // A node with no list at all.
        assert!(!with_cas_only(&[&a]).configured());
    }
}
