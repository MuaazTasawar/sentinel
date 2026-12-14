//! Authorization: who may do what.
//!
//! mTLS proves *who* is calling (the Common Name of a certificate our CA
//! signed). It says nothing about what they may do. Before this module any
//! client with any valid certificate could call every route, including the
//! cluster-internal `/raft/*` endpoints and the seal/unseal controls. That is
//! replaced by an explicit, default-deny role policy:
//!
//! | role   | may do                                              |
//! |--------|-----------------------------------------------------|
//! | peer   | the cluster-internal `/raft/*` RPCs, and nothing else |
//! | admin  | `/sys/*` (unseal, seal, reset the unseal session, rewrap, rotate, rekey) |
//! | writer | write/delete secrets, and everything a reader can     |
//! | reader | read/list secrets, view the dashboard and status      |
//! | monitor| `/healthz`, `/readyz`, `/metrics`, and nothing else    |
//!
//! Roles are deliberately separate. A compromised node certificate cannot read
//! secrets; an unsealing operator cannot read them either (separation of
//! duties); a plain application client cannot touch the cluster protocol.
//!
//! Trust model for peers: Raft tolerates crashed nodes, not malicious ones.
//! Anyone holding a `peer_cns` certificate is fully trusted by the cluster.
//!
//! Identities: each entry in a role list names certificates one of three ways:
//!
//! | entry                         | matches a certificate whose…                  |
//! |-------------------------------|-----------------------------------------------|
//! | `name` or `cn:name`           | subject Common Name is `name`                 |
//! | `uri:spiffe://sentinel/app`   | subject alternative names include that URI    |
//! | `sha256:<64 hex digits>`      | DER encoding has that SHA-256 (one exact cert)|
//!
//! A Common Name is whatever the CA put there, so two certificates can share
//! one; a URI SAN is the same, but is the conventional place for a workload
//! identity (SPIFFE); a fingerprint names exactly one certificate (and must
//! be updated when that certificate is renewed). With
//! `allow_cn_identities = false`, plain and `cn:` entries are refused at
//! startup, so every role is held by URI or fingerprint.
//!
//! Revocation: `revoked_serials` is a deny-list of certificate serial numbers,
//! read at startup. Since phase 48 a node can also be given a CRL signed by
//! the CA and re-read while it runs (see `revocation`); both are checked after
//! the handshake and again on every request.

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use axum::Json;
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use serde_json::json;

use crate::middleware::mtls::{CertIdentity, ClientIdentity};
use crate::state::AppState;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Permission {
    /// Raft RPCs between cluster nodes.
    ClusterRpc,
    /// Unseal, seal, reset the unseal session.
    Admin,
    ReadSecrets,
    WriteSecrets,
    /// Dashboard, `/api/status`, `/cluster/status`.
    ViewStatus,
    /// `/healthz`, `/readyz`, `/metrics`: held by monitors and admins. Not by
    /// readers or writers (application clients have no business there) and not
    /// the other way round: a monitor gets no dashboard, because the dashboard
    /// shows audit events, which name secrets and identities.
    Observe,
}

#[derive(thiserror::Error, Debug, PartialEq, Eq)]
pub enum PolicyError {
    #[error(
        "no admin_cns configured: nobody would be able to unseal the vault (list at least one identity)"
    )]
    NoAdmins,
    #[error(
        "neither reader_cns nor writer_cns is configured: nobody could ever read or write a secret"
    )]
    NoSecretClients,
    #[error("peers are configured but peer_cns is empty: the cluster's own nodes would be refused")]
    NoPeerIdentities,
    #[error(
        "identity {0:?} is listed as a peer and also as an admin/reader/writer; node certificates must not double as client identities"
    )]
    PeerIsAlsoClient(String),
    #[error(
        "invalid identity {0:?}: a name must be 1-128 characters (a uri: up to 512) with no control characters, and a sha256: entry 64 hexadecimal digits (colons allowed)"
    )]
    BadIdentity(String),
    #[error(
        "identity {0:?} is matched by Common Name, but allow_cn_identities is off: use a uri: or sha256: entry"
    )]
    CnIdentityDisallowed(String),
    #[error(
        "invalid certificate serial {0:?}: expected hexadecimal digits (colons and a 0x prefix are allowed)"
    )]
    BadSerial(String),
}

/// Raw lists as they appear in configuration.
#[derive(Debug, Clone)]
pub struct PolicyConfig {
    pub peer_cns: Vec<String>,
    pub admin_cns: Vec<String>,
    pub writer_cns: Vec<String>,
    pub reader_cns: Vec<String>,
    pub monitor_cns: Vec<String>,
    pub revoked_serials: Vec<String>,
    /// Whether role entries may match by Common Name (plain or `cn:` entries).
    pub allow_cn_identities: bool,
    /// DEVELOPMENT ONLY. Restores the old behaviour: every client with a valid
    /// certificate may do everything, including cluster RPCs.
    pub insecure_allow_any_client: bool,
}

impl Default for PolicyConfig {
    /// Empty lists, Common Name entries allowed (the default configuration).
    fn default() -> Self {
        Self {
            peer_cns: Vec::new(),
            admin_cns: Vec::new(),
            writer_cns: Vec::new(),
            reader_cns: Vec::new(),
            monitor_cns: Vec::new(),
            revoked_serials: Vec::new(),
            allow_cn_identities: true,
            insecure_allow_any_client: false,
        }
    }
}

/// How long a repeated denial for the same identity+permission stays out of
/// the audit chain. (Every denial is still logged via `tracing`; the audit
/// chain lives in memory, so a client hammering a forbidden route must not be
/// able to grow it without bound.)
const DENIAL_AUDIT_WINDOW: Duration = Duration::from_secs(60);

/// One role-list entry, parsed.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Matcher {
    Cn(String),
    Uri(String),
    Sha256(String),
}

impl Matcher {
    fn parse(raw: &str, allow_cn: bool) -> Result<Self, PolicyError> {
        let bad = || PolicyError::BadIdentity(raw.to_string());
        let text = raw.trim();
        let printable = |s: &str, max: usize| {
            !s.is_empty() && s.len() <= max && !s.chars().any(char::is_control)
        };
        let matcher = if let Some(uri) = text.strip_prefix("uri:") {
            if !printable(uri, 512) || uri.contains(char::is_whitespace) {
                return Err(bad());
            }
            Matcher::Uri(uri.to_string())
        } else if let Some(hex) = text.strip_prefix("sha256:") {
            let hex = hex.replace(':', "").to_ascii_lowercase();
            if hex.len() != 64 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
                return Err(bad());
            }
            Matcher::Sha256(hex)
        } else {
            let cn = text.strip_prefix("cn:").unwrap_or(text);
            if !printable(cn, 128) {
                return Err(bad());
            }
            if !allow_cn {
                return Err(PolicyError::CnIdentityDisallowed(raw.to_string()));
            }
            Matcher::Cn(cn.to_string())
        };
        Ok(matcher)
    }

    fn matches(&self, id: &CertIdentity) -> bool {
        match self {
            Matcher::Cn(cn) => id.cn.as_deref() == Some(cn.as_str()),
            Matcher::Uri(uri) => id.uris.iter().any(|u| u == uri),
            Matcher::Sha256(hex) => !id.sha256.is_empty() && id.sha256 == *hex,
        }
    }

    /// How the entry is shown in errors and warnings.
    fn text(&self) -> String {
        match self {
            Matcher::Cn(cn) => cn.clone(),
            Matcher::Uri(uri) => format!("uri:{uri}"),
            Matcher::Sha256(hex) => format!("sha256:{hex}"),
        }
    }
}

/// The entries of one role.
#[derive(Debug, Default)]
struct Role(HashSet<Matcher>);

impl Role {
    fn matches(&self, id: &CertIdentity) -> bool {
        self.0.iter().any(|m| m.matches(id))
    }
    fn contains(&self, m: &Matcher) -> bool {
        self.0.contains(m)
    }
    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

pub struct Policy {
    peers: Role,
    admins: Role,
    writers: Role,
    readers: Role,
    monitors: Role,
    revoked: HashSet<String>,
    allow_any: bool,
    warnings: Vec<String>,
    last_denial_audit: Mutex<HashMap<(String, Permission), Instant>>,
}

fn clean_identities(list: &[String], allow_cn: bool) -> Result<Role, PolicyError> {
    list.iter()
        .map(|raw| Matcher::parse(raw, allow_cn))
        .collect::<Result<HashSet<_>, _>>()
        .map(Role)
}

/// Canonical form for comparing serials: lowercase hex, no `0x`, no colons, no
/// leading zeros (`"00:AB"` and `"0xab"` both become `"ab"`).
pub fn normalize_serial(raw: &str) -> Option<String> {
    let s = raw
        .trim()
        .trim_start_matches("0x")
        .trim_start_matches("0X")
        .replace(':', "");
    if s.is_empty() || !s.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let s = s.to_ascii_lowercase();
    let trimmed = s.trim_start_matches('0');
    Some(if trimmed.is_empty() {
        "0".to_string()
    } else {
        trimmed.to_string()
    })
}

impl Policy {
    /// Builds and validates a policy. `has_peers` says whether this node is
    /// configured with any cluster peers.
    pub fn new(cfg: &PolicyConfig, has_peers: bool) -> Result<Self, PolicyError> {
        let allow_cn = cfg.allow_cn_identities;
        let peers = clean_identities(&cfg.peer_cns, allow_cn)?;
        let admins = clean_identities(&cfg.admin_cns, allow_cn)?;
        let writers = clean_identities(&cfg.writer_cns, allow_cn)?;
        let readers = clean_identities(&cfg.reader_cns, allow_cn)?;
        let monitors = clean_identities(&cfg.monitor_cns, allow_cn)?;
        let mut revoked = HashSet::new();
        for raw in &cfg.revoked_serials {
            revoked
                .insert(normalize_serial(raw).ok_or_else(|| PolicyError::BadSerial(raw.clone()))?);
        }

        let mut warnings = Vec::new();
        if cfg.insecure_allow_any_client {
            warnings.push(
                "insecure_allow_any_client is ON: every client with a valid certificate may call every route, including /raft/* and /sys/*. Never use this in production.".to_string(),
            );
        } else {
            if admins.is_empty() {
                return Err(PolicyError::NoAdmins);
            }
            if readers.is_empty() && writers.is_empty() {
                return Err(PolicyError::NoSecretClients);
            }
            if has_peers && peers.is_empty() {
                return Err(PolicyError::NoPeerIdentities);
            }
            for p in &peers.0 {
                if admins.contains(p)
                    || writers.contains(p)
                    || readers.contains(p)
                    || monitors.contains(p)
                {
                    return Err(PolicyError::PeerIsAlsoClient(p.text()));
                }
            }
            for m in &monitors.0 {
                if writers.contains(m) || readers.contains(m) {
                    warnings.push(format!(
                        "identity {:?} is both a monitor and a secret reader/writer; a monitoring system should not be able to read secrets",
                        m.text()
                    ));
                }
            }
            for a in &admins.0 {
                if writers.contains(a) || readers.contains(a) {
                    warnings.push(format!(
                        "identity {:?} is both an admin and a secret reader/writer; separation of duties is lost for it",
                        a.text()
                    ));
                }
            }
            // Only identical entries are caught above. Different entries can
            // still name one certificate (its CN in one role, its URI in
            // another); that is the operator's call, as before.
            if let Some(cn) = [&peers, &admins, &writers, &readers, &monitors]
                .iter()
                .flat_map(|r| r.0.iter())
                .find(|m| matches!(m, Matcher::Cn(_)))
                && (peers
                    .0
                    .iter()
                    .chain(&admins.0)
                    .any(|m| !matches!(m, Matcher::Cn(_))))
            {
                warnings.push(format!(
                    "identity {:?} is matched by Common Name while other entries use URIs or fingerprints; any certificate the CA issues with that CN holds its roles",
                    cn.text()
                ));
            }
        }

        Ok(Self {
            peers,
            admins,
            writers,
            readers,
            monitors,
            revoked,
            allow_any: cfg.insecure_allow_any_client,
            warnings,
            last_denial_audit: Mutex::new(HashMap::new()),
        })
    }

    /// A policy that permits everything. Test fixtures only; production code
    /// reaches the same behaviour solely through the explicit, loudly warned
    /// `insecure_allow_any_client` setting.
    #[cfg(test)]
    pub fn allow_any() -> Self {
        Self::new(
            &PolicyConfig {
                insecure_allow_any_client: true,
                ..Default::default()
            },
            false,
        )
        .expect("always valid")
    }

    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    /// Whether a certificate with this identity holds `permission`.
    pub fn allows_identity(&self, id: &CertIdentity, permission: Permission) -> bool {
        if self.allow_any {
            return true;
        }
        match permission {
            Permission::ClusterRpc => self.peers.matches(id),
            Permission::Admin => self.admins.matches(id),
            Permission::ReadSecrets => self.readers.matches(id) || self.writers.matches(id),
            Permission::WriteSecrets => self.writers.matches(id),
            Permission::ViewStatus => {
                self.admins.matches(id) || self.readers.matches(id) || self.writers.matches(id)
            }
            Permission::Observe => self.monitors.matches(id) || self.admins.matches(id),
        }
    }

    /// [`Self::allows_identity`] for a certificate known only by its CN.
    #[cfg(test)]
    pub fn allows(&self, cn: &str, permission: Permission) -> bool {
        self.allows_identity(&CertIdentity::cn_only(cn), permission)
    }

    pub fn is_revoked(&self, serial_hex: &str) -> bool {
        normalize_serial(serial_hex)
            .map(|s| self.revoked.contains(&s))
            .unwrap_or(false)
    }

    /// True if this denial should be written to the audit chain (the first one
    /// per identity+permission per window).
    fn should_audit_denial(&self, cn: &str, permission: Permission, now: Instant) -> bool {
        let mut seen = self.last_denial_audit.lock().unwrap();
        if seen.len() > 10_000 {
            seen.retain(|_, t| now.duration_since(*t) < DENIAL_AUDIT_WINDOW);
        }
        let key = (cn.to_string(), permission);
        match seen.get(&key) {
            Some(last) if now.duration_since(*last) < DENIAL_AUDIT_WINDOW => false,
            _ => {
                seen.insert(key, now);
                true
            }
        }
    }
}

async fn enforce(state: AppState, permission: Permission, req: Request, next: Next) -> Response {
    let name = req
        .extensions()
        .get::<ClientIdentity>()
        .map(|i| i.0.clone());
    // The connection loop inserts the full certificate identity; a request
    // that carries only a name (test routers) is matched by that name as CN.
    let id = req
        .extensions()
        .get::<CertIdentity>()
        .cloned()
        .or_else(|| name.as_deref().map(CertIdentity::cn_only));

    if let Some(id) = &id
        && state.policy.allows_identity(id, permission)
    {
        return next.run(req).await;
    }

    let who = name.unwrap_or_else(|| "<no identity>".to_string());
    let what = format!("{} {}", req.method(), req.uri().path());
    tracing::warn!(identity = %who, request = %what, required = ?permission, "access denied by policy");
    if state
        .policy
        .should_audit_denial(&who, permission, Instant::now())
    {
        state.audit.lock().await.append(format!(
            "ACCESS DENIED: {who} attempted {what} (requires {permission:?})"
        ));
    }
    crate::metrics::Metrics::bump(&state.metrics.authz_denials);
    (StatusCode::FORBIDDEN, Json(json!({ "error": "forbidden: this identity is not permitted to perform this operation" }))).into_response()
}

pub async fn require_cluster_rpc(State(s): State<AppState>, req: Request, next: Next) -> Response {
    enforce(s, Permission::ClusterRpc, req, next).await
}
pub async fn require_admin(State(s): State<AppState>, req: Request, next: Next) -> Response {
    enforce(s, Permission::Admin, req, next).await
}
pub async fn require_read(State(s): State<AppState>, req: Request, next: Next) -> Response {
    enforce(s, Permission::ReadSecrets, req, next).await
}
pub async fn require_write(State(s): State<AppState>, req: Request, next: Next) -> Response {
    enforce(s, Permission::WriteSecrets, req, next).await
}
pub async fn require_view(State(s): State<AppState>, req: Request, next: Next) -> Response {
    enforce(s, Permission::ViewStatus, req, next).await
}
pub async fn require_observe(State(s): State<AppState>, req: Request, next: Next) -> Response {
    enforce(s, Permission::Observe, req, next).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    fn standard() -> PolicyConfig {
        PolicyConfig {
            peer_cns: list(&["node1", "node2"]),
            admin_cns: list(&["root"]),
            writer_cns: list(&["app-w"]),
            reader_cns: list(&["app-r"]),
            monitor_cns: list(&["watcher"]),
            ..Default::default()
        }
    }

    fn cert(cn: Option<&str>, uris: &[&str], sha256: &str) -> CertIdentity {
        CertIdentity {
            cn: cn.map(str::to_string),
            uris: uris.iter().map(|u| u.to_string()).collect(),
            sha256: sha256.to_string(),
        }
    }

    const FP: &str = "aa00000000000000000000000000000000000000000000000000000000000001";

    #[test]
    fn uri_and_fingerprint_entries_match_those_and_only_those() {
        let mut c = standard();
        c.admin_cns = list(&["uri:spiffe://sentinel/ops/root"]);
        c.writer_cns = list(&[&format!("sha256:{}", FP.to_ascii_uppercase())]);
        let p = Policy::new(&c, true).unwrap();

        let ops = cert(Some("whatever"), &["spiffe://sentinel/ops/root"], "11");
        assert!(p.allows_identity(&ops, Permission::Admin));
        assert!(!p.allows_identity(&ops, Permission::WriteSecrets));
        assert!(
            !p.allows("root", Permission::Admin),
            "the old CN entry was replaced: a CN alone no longer makes an admin"
        );
        assert!(
            !p.allows_identity(
                &cert(Some("spiffe://sentinel/ops/root"), &[], "11"),
                Permission::Admin
            ),
            "a CN that spells the URI is not the URI"
        );
        assert!(!p.allows_identity(
            &cert(None, &["spiffe://sentinel/ops/root/x"], "11"),
            Permission::Admin
        ));

        let pinned = cert(Some("app-w"), &[], FP);
        assert!(p.allows_identity(&pinned, Permission::WriteSecrets));
        let same_cn_other_cert = cert(Some("app-w"), &[], "bb");
        assert!(
            !p.allows_identity(&same_cn_other_cert, Permission::WriteSecrets),
            "a second certificate with the same CN does not inherit a pinned role"
        );
    }

    #[test]
    fn entries_are_parsed_strictly() {
        let fp_colons = FP
            .as_bytes()
            .chunks(2)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect::<Vec<_>>()
            .join(":");
        assert_eq!(
            Matcher::parse(&format!("sha256:{fp_colons}"), true).unwrap(),
            Matcher::Sha256(FP.into())
        );
        assert_eq!(
            Matcher::parse("cn:root", true).unwrap(),
            Matcher::Cn("root".into())
        );
        assert_eq!(
            Matcher::parse("cn:uri:odd", true).unwrap(),
            Matcher::Cn("uri:odd".into()),
            "cn: lets a Common Name start with a prefix word"
        );
        for bad in [
            "sha256:abc",
            &format!("sha256:{}", "g".repeat(64)),
            "uri:",
            "uri:has space",
            "cn:",
            &format!("uri:{}", "a".repeat(513)),
        ] {
            assert!(
                matches!(Matcher::parse(bad, true), Err(PolicyError::BadIdentity(_))),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn with_cn_identities_off_only_uri_and_fingerprint_entries_are_accepted() {
        let strict = |admins: &[&str]| PolicyConfig {
            admin_cns: list(admins),
            writer_cns: list(&["uri:spiffe://sentinel/app"]),
            allow_cn_identities: false,
            ..Default::default()
        };
        assert!(Policy::new(&strict(&[&format!("sha256:{FP}")]), false).is_ok());
        for cn_entry in ["root", "cn:root"] {
            assert_eq!(
                Policy::new(&strict(&[cn_entry]), false).err(),
                Some(PolicyError::CnIdentityDisallowed(cn_entry.into()))
            );
        }
    }

    #[test]
    fn mixing_cn_and_stronger_entries_is_warned_about() {
        let mut c = standard();
        c.admin_cns.push("uri:spiffe://sentinel/ops".into());
        let p = Policy::new(&c, true).unwrap();
        assert!(
            p.warnings()
                .iter()
                .any(|w| w.contains("matched by Common Name")),
            "{:?}",
            p.warnings()
        );
        assert!(
            !Policy::new(&standard(), true)
                .unwrap()
                .warnings()
                .iter()
                .any(|w| w.contains("matched by Common Name")),
            "a CN-only policy is the documented default and is not nagged about"
        );
    }

    #[test]
    fn a_uri_named_peer_cannot_also_be_a_client() {
        let mut c = standard();
        c.peer_cns = list(&["uri:spiffe://sentinel/node/1"]);
        c.reader_cns.push("uri:spiffe://sentinel/node/1".into());
        assert_eq!(
            Policy::new(&c, true).err(),
            Some(PolicyError::PeerIsAlsoClient(
                "uri:spiffe://sentinel/node/1".into()
            ))
        );
    }

    #[test]
    fn each_role_gets_exactly_its_permissions() {
        let p = Policy::new(&standard(), true).unwrap();
        use Permission::*;
        let all = [
            ClusterRpc,
            Admin,
            ReadSecrets,
            WriteSecrets,
            ViewStatus,
            Observe,
        ];
        let expect = |cn: &str, allowed: &[Permission]| {
            for perm in all {
                assert_eq!(
                    p.allows(cn, perm),
                    allowed.contains(&perm),
                    "{cn} / {perm:?}"
                );
            }
        };
        expect("node1", &[ClusterRpc]);
        expect("root", &[Admin, ViewStatus, Observe]);
        expect("app-r", &[ReadSecrets, ViewStatus]);
        expect("app-w", &[ReadSecrets, WriteSecrets, ViewStatus]);
        expect("watcher", &[Observe]);
        expect("stranger", &[]);
        expect("", &[]);
    }

    #[test]
    fn a_monitor_cannot_see_the_dashboard_because_it_shows_audit_events() {
        let p = Policy::new(&standard(), true).unwrap();
        assert!(p.allows("watcher", Permission::Observe));
        assert!(
            !p.allows("watcher", Permission::ViewStatus),
            "the dashboard lists audit events, which name secrets and identities"
        );
        for perm in [
            Permission::ReadSecrets,
            Permission::WriteSecrets,
            Permission::Admin,
            Permission::ClusterRpc,
        ] {
            assert!(!p.allows("watcher", perm), "{perm:?}");
        }
    }

    #[test]
    fn only_monitors_and_admins_may_observe() {
        let p = Policy::new(&standard(), true).unwrap();
        for cn in ["app-r", "app-w", "node1", "node2", "stranger"] {
            assert!(!p.allows(cn, Permission::Observe), "{cn}");
        }
        for cn in ["watcher", "root"] {
            assert!(p.allows(cn, Permission::Observe), "{cn}");
        }
    }

    #[test]
    fn a_node_certificate_cannot_double_as_a_monitor() {
        let mut c = standard();
        c.monitor_cns.push("node1".into());
        assert_eq!(
            Policy::new(&c, true).err(),
            Some(PolicyError::PeerIsAlsoClient("node1".into()))
        );
    }

    #[test]
    fn a_monitor_that_can_also_read_secrets_is_warned_about() {
        let mut c = standard();
        c.monitor_cns.push("app-r".into());
        let p = Policy::new(&c, true).unwrap();
        assert!(
            p.warnings()
                .iter()
                .any(|w| w.contains("monitor") && w.contains("app-r")),
            "{:?}",
            p.warnings()
        );
    }

    #[test]
    fn identity_matching_is_exact_not_substring_or_case_insensitive() {
        let p = Policy::new(&standard(), true).unwrap();
        for cn in ["node", "node11", "NODE1", "node1 ", "xnode1", "root\0"] {
            assert!(!p.allows(cn, Permission::ClusterRpc), "{cn:?}");
        }
    }

    #[test]
    fn the_insecure_switch_permits_everything_and_says_so() {
        let p = Policy::new(
            &PolicyConfig {
                insecure_allow_any_client: true,
                ..Default::default()
            },
            true,
        )
        .unwrap();
        assert!(
            p.allows("anyone", Permission::ClusterRpc) && p.allows("anyone", Permission::Admin)
        );
        assert!(
            p.warnings()
                .iter()
                .any(|w| w.contains("insecure_allow_any_client"))
        );
    }

    #[test]
    fn a_policy_that_would_lock_everyone_out_is_refused_at_startup() {
        let mut c = standard();
        c.admin_cns.clear();
        assert_eq!(Policy::new(&c, true).err(), Some(PolicyError::NoAdmins));

        let mut c = standard();
        c.writer_cns.clear();
        c.reader_cns.clear();
        assert_eq!(
            Policy::new(&c, true).err(),
            Some(PolicyError::NoSecretClients)
        );

        let mut c = standard();
        c.peer_cns.clear();
        assert_eq!(
            Policy::new(&c, true).err(),
            Some(PolicyError::NoPeerIdentities)
        );
        assert!(
            Policy::new(&c, false).is_ok(),
            "a single node needs no peer identities"
        );
    }

    #[test]
    fn a_node_certificate_cannot_also_be_a_client() {
        let mut c = standard();
        c.reader_cns.push("node1".into());
        assert_eq!(
            Policy::new(&c, true).err(),
            Some(PolicyError::PeerIsAlsoClient("node1".into()))
        );
    }

    #[test]
    fn an_admin_who_is_also_a_secret_client_is_allowed_but_warned_about() {
        let mut c = standard();
        c.reader_cns.push("root".into());
        let p = Policy::new(&c, true).unwrap();
        assert!(
            p.warnings()
                .iter()
                .any(|w| w.contains("root") && w.contains("separation of duties"))
        );
    }

    #[test]
    fn blank_overlong_or_control_character_identities_are_rejected() {
        for bad in ["", "   ", &"a".repeat(129), "bad\nname"] {
            let mut c = standard();
            c.admin_cns.push(bad.to_string());
            assert!(
                matches!(Policy::new(&c, true), Err(PolicyError::BadIdentity(_))),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn serials_are_normalised_so_formatting_cannot_dodge_the_deny_list() {
        assert_eq!(normalize_serial("00:AB:cd").as_deref(), Some("abcd"));
        assert_eq!(normalize_serial("0xABCD").as_deref(), Some("abcd"));
        assert_eq!(normalize_serial("0").as_deref(), Some("0"));
        assert_eq!(normalize_serial("0000").as_deref(), Some("0"));
        assert_eq!(normalize_serial("xyz"), None);
        assert_eq!(normalize_serial(""), None);

        let mut c = standard();
        c.revoked_serials = list(&["0x00AB:CD"]);
        let p = Policy::new(&c, true).unwrap();
        assert!(p.is_revoked("abcd") && p.is_revoked("AB:CD") && p.is_revoked("00abcd"));
        assert!(!p.is_revoked("abce") && !p.is_revoked("not hex"));

        let mut c = standard();
        c.revoked_serials = list(&["zz"]);
        assert!(matches!(
            Policy::new(&c, true),
            Err(PolicyError::BadSerial(_))
        ));
    }

    #[test]
    fn repeated_denials_are_audited_once_per_window_per_identity_and_permission() {
        let p = Policy::new(&standard(), true).unwrap();
        let t0 = Instant::now();
        assert!(p.should_audit_denial("mallory", Permission::Admin, t0));
        assert!(!p.should_audit_denial("mallory", Permission::Admin, t0 + Duration::from_secs(1)));
        assert!(
            p.should_audit_denial("mallory", Permission::ClusterRpc, t0),
            "a different permission is a new event"
        );
        assert!(
            p.should_audit_denial("eve", Permission::Admin, t0),
            "a different identity is a new event"
        );
        assert!(p.should_audit_denial(
            "mallory",
            Permission::Admin,
            t0 + DENIAL_AUDIT_WINDOW + Duration::from_secs(1)
        ));
    }
}
