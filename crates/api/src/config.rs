use std::collections::HashMap;
use std::path::Path;

use serde::Deserialize;

/// Name of the optional config file, looked up in the working directory.
/// It is always parsed as TOML. (Earlier versions asked the `config` crate
/// to resolve the bare name `.env`, which silently meant "`.env.toml`" and
/// confused everyone; the name is now spelled out.)
pub const CONFIG_FILE: &str = ".env.toml";

#[derive(Debug, Clone, Deserialize)]
pub struct NodeConfig {
    pub node_id: u64,
    pub api_bind_addr: String,
    /// Peer entries formatted `"<node_id>=<base_url>"`. From the config
    /// file this is a TOML array; from the environment it is a
    /// comma-separated list, e.g.
    /// `SENTINEL__PEERS="2=https://10.0.0.2:8443,3=https://10.0.0.3:8443"`.
    #[serde(default)]
    pub peers: Vec<String>,
    pub storage_path: String,
    pub tls_cert_path: String,
    pub tls_key_path: String,
    pub ca_cert_path: String,
    /// How many distinct key holders must submit a share before this node
    /// unseals ("2" means a 2-of-N quorum). It must match the threshold the
    /// shares were created with. Shamir needs at least 2.
    #[serde(default = "default_unseal_threshold")]
    pub unseal_threshold: u8,
    /// Directory for Raft's durable state (term, vote, log). Defaults to
    /// `<storage_path>.raft`. Keep it on durable storage, and never delete it
    /// without also deleting `storage_path` (or the reverse).
    #[serde(default)]
    pub raft_dir: Option<String>,
    /// How long a write waits for a majority of the cluster to commit it.
    #[serde(default = "default_commit_timeout_ms")]
    pub commit_timeout_ms: u64,
    /// How often the leader sends a heartbeat (an empty AppendEntries) to
    /// each follower, in milliseconds.
    #[serde(default = "default_heartbeat_interval_ms")]
    pub heartbeat_interval_ms: u64,
    /// A follower that hears nothing from a leader for a random time between
    /// this and twice this (milliseconds) stands for election. It must be
    /// well above the time one round of peer RPCs takes, TLS handshakes and
    /// network delay included: when it is not, elections split over and over
    /// and the cluster has no leader for seconds at a time (seen in the
    /// multi-container runs with 150-300 ms, the value before phase 41).
    /// Lower it only on a fast, quiet network; at least 3x the heartbeat.
    #[serde(default = "default_election_timeout_ms")]
    pub election_timeout_ms: u64,

    // ---- authorization (see middleware/authz.rs) ----
    // Every `*_cns` entry names certificates by Common Name (`name` or
    // `cn:name`), by URI subject alternative name (`uri:spiffe://...`), or by
    // SHA-256 fingerprint (`sha256:<hex>`). The lists keep their old names.
    /// Certificate Common Names of the other cluster nodes (may call /raft/*).
    #[serde(default)]
    pub peer_cns: Vec<String>,
    /// Common Names allowed to unseal/seal (/sys/*).
    #[serde(default)]
    pub admin_cns: Vec<String>,
    /// Common Names allowed to write/delete (and read) secrets.
    #[serde(default)]
    pub writer_cns: Vec<String>,
    /// Common Names allowed to read/list secrets and view status.
    #[serde(default)]
    pub reader_cns: Vec<String>,
    /// Common Names of monitoring systems: they may call only `/healthz`,
    /// `/readyz` and `/metrics`, and cannot read secrets or the dashboard.
    #[serde(default)]
    pub monitor_cns: Vec<String>,
    /// Certificate serial numbers (hex) to refuse after the TLS handshake.
    #[serde(default)]
    pub revoked_serials: Vec<String>,
    /// Whether role entries may match by Common Name. Turn off to require a
    /// `uri:` or `sha256:` entry for every identity: any certificate the CA
    /// issues can carry any Common Name.
    #[serde(default = "default_allow_cn_identities")]
    pub allow_cn_identities: bool,
    /// DEVELOPMENT ONLY: any client with a valid certificate may do anything.
    #[serde(default)]
    pub insecure_allow_any_client: bool,

    // ---- provisioning and audit ----
    /// Where the tamper-evident audit log is written (JSON lines, fsync'd per
    /// entry). Defaults to `<storage_path>.audit.jsonl`.
    #[serde(default)]
    pub audit_path: Option<String>,
    /// The `canary.bin` produced by `sentinel-cli init`. Installed into this
    /// node's storage at startup if it has none; a different canary already in
    /// storage is a startup error (wrong vault / wrong directory).
    #[serde(default)]
    pub canary_file: Option<String>,
    /// DEVELOPMENT ONLY: let the first successful unseal of an empty vault
    /// define the canary (trust on first use). Off by default: a vault must be
    /// provisioned with `sentinel-cli init`.
    #[serde(default)]
    pub allow_canary_bootstrap: bool,

    // ---- auto-seal (anomaly detection) ----
    /// The auto-seal never fires on a one-second bucket holding fewer than
    /// this many secret reads. Without such a floor, a quiet vault has an
    /// all-zero baseline and a single ordinary read after some idle time
    /// looks like an infinite-sigma outlier and seals the vault. An
    /// application that reads N secrets in one burst at start-up needs a
    /// value greater than N. Must be at least 1.
    #[serde(default = "default_anomaly_min_burst")]
    pub anomaly_min_burst: u32,
    /// Take a snapshot of the secrets, and let Raft forget the log entries it
    /// replaces, after this many applied entries since the last snapshot.
    /// Without it the Raft log (and its WAL) grows forever. 0 turns taking
    /// snapshots off; installing ones a leader sends is always on. Default
    /// 1000.
    #[serde(default = "default_snapshot_threshold")]
    pub snapshot_threshold: u64,

    // ---- stored-value format ----
    /// Whether secrets written before values were bound to their names (the
    /// legacy envelope format) may still be read. On by default so an
    /// upgraded vault stays readable. A legacy value is not bound to its
    /// name, so someone who can write to storage could swap two of them;
    /// turn this off once `sentinel_secret_legacy_envelope_reads_total`
    /// stays at zero (rewriting a secret stores it in the bound format).
    #[serde(default = "default_allow_legacy_envelopes")]
    pub allow_legacy_envelopes: bool,
    /// Serve every secret read linearizably (a read index confirmed with a
    /// majority, see `handlers::secrets::read_barrier`): only the leader then
    /// answers reads, each one a heartbeat round slower. A request can still
    /// choose with `?consistent=true|false`.
    #[serde(default)]
    pub linearizable_reads: bool,
    /// Start as a node joining an existing cluster: it has no vote and never
    /// stands for election until an admin adds it with `POST /sys/members`
    /// (`sentinel-cli members add`) on the leader. `peers` should list the
    /// existing nodes. Once the cluster's configuration has reached it, the
    /// setting no longer matters: its log or snapshot decides.
    #[serde(default)]
    pub join: bool,
    /// How often this node records the tip of its audit log in the cluster
    /// (only when it has grown), so that cutting entries off the end of it
    /// can be detected (see `audit_anchor`). 0 turns it off, for instance
    /// while nodes from before phase 47 are still running.
    #[serde(default = "default_audit_anchor_interval_secs")]
    pub audit_anchor_interval_secs: u64,
    /// A certificate revocation list (PEM or DER) signed by the CA, as
    /// `sentinel-cli pki crl` writes it. Client certificates it lists are
    /// refused (see `revocation`).
    #[serde(default)]
    pub crl_path: Option<String>,
    /// How often the CRL file is read again. 0: only at startup.
    #[serde(default = "default_crl_reload_secs")]
    pub crl_reload_secs: u64,
    /// How often this node copies the new entries of every other node's
    /// audit log into `<audit_path>.replicas/` (see `audit_replica`). 0 turns
    /// it off.
    #[serde(default = "default_audit_replication_interval_secs")]
    pub audit_replication_interval_secs: u64,
    /// Once this node's audit log, or its copy of another node's, has this
    /// many entries, they are compressed into `<audit_path>.archive/` and a
    /// new file is begun (see `audit_archive`). 0 turns it off.
    #[serde(default = "default_audit_archive_entries")]
    pub audit_archive_entries: u64,
    /// The AWS KMS key (id, ARN or alias) that wraps the root key for
    /// auto-unseal (see `auto_unseal`). Unset: this node never unseals
    /// itself, whatever the cluster holds.
    #[serde(default)]
    pub auto_unseal_kms_key_id: Option<String>,
    /// The AWS region of that key. Unset: `AWS_REGION`, then
    /// `AWS_DEFAULT_REGION`, then the instance's own region (EC2 metadata).
    #[serde(default)]
    pub aws_region: Option<String>,
    /// Another KMS endpoint than `https://kms.<region>.amazonaws.com`: a VPC
    /// endpoint, or a stand-in for tests. `http://` only on a loopback address.
    #[serde(default)]
    pub kms_endpoint: Option<String>,
}

fn default_audit_replication_interval_secs() -> u64 {
    30
}

fn default_audit_archive_entries() -> u64 {
    100_000
}

fn default_crl_reload_secs() -> u64 {
    30
}

fn default_audit_anchor_interval_secs() -> u64 {
    60
}

fn default_unseal_threshold() -> u8 {
    2
}

fn default_commit_timeout_ms() -> u64 {
    5_000
}

fn default_heartbeat_interval_ms() -> u64 {
    100
}

fn default_election_timeout_ms() -> u64 {
    1_000
}

fn default_anomaly_min_burst() -> u32 {
    10
}

fn default_snapshot_threshold() -> u64 {
    1000
}

fn default_allow_legacy_envelopes() -> bool {
    true
}

fn default_allow_cn_identities() -> bool {
    true
}

impl NodeConfig {
    pub fn policy_config(&self) -> crate::middleware::authz::PolicyConfig {
        crate::middleware::authz::PolicyConfig {
            peer_cns: self.peer_cns.clone(),
            admin_cns: self.admin_cns.clone(),
            writer_cns: self.writer_cns.clone(),
            reader_cns: self.reader_cns.clone(),
            monitor_cns: self.monitor_cns.clone(),
            revoked_serials: self.revoked_serials.clone(),
            allow_cn_identities: self.allow_cn_identities,
            insecure_allow_any_client: self.insecure_allow_any_client,
        }
    }

    /// The node's auto-seal detector: 1 s buckets, a 60-bucket rolling
    /// baseline, z > 3.0, plus the `anomaly_min_burst` count floor.
    pub fn anomaly_detector(&self) -> sentinel_anomaly::AnomalyDetector {
        sentinel_anomaly::AnomalyDetector::new(std::time::Duration::from_secs(1), 60, 3.0)
            .with_min_burst(self.anomaly_min_burst)
    }

    pub fn audit_path(&self) -> std::path::PathBuf {
        match &self.audit_path {
            Some(path) => std::path::PathBuf::from(path),
            None => std::path::PathBuf::from(format!("{}.audit.jsonl", self.storage_path)),
        }
    }

    /// `audit_archive_entries`, checked: a file for every few entries would
    /// only be a mistake.
    pub fn audit_archive_entries(&self) -> anyhow::Result<u64> {
        match self.audit_archive_entries {
            n @ 1..1000 => {
                anyhow::bail!("audit_archive_entries must be 0 (off) or at least 1000 (got {n})")
            }
            n => Ok(n),
        }
    }

    /// Where copies of the other nodes' audit logs are kept.
    pub fn audit_replica_dir(&self) -> std::path::PathBuf {
        let mut name = self.audit_path().into_os_string();
        name.push(".replicas");
        std::path::PathBuf::from(name)
    }

    pub fn raft_dir(&self) -> std::path::PathBuf {
        match &self.raft_dir {
            Some(dir) => std::path::PathBuf::from(dir),
            None => std::path::PathBuf::from(format!("{}.raft", self.storage_path)),
        }
    }

    /// Loads `.env.toml` (if present) and then the process environment.
    /// Precedence: **environment overrides the file**, which is what every
    /// twelve-factor-style deployment expects. (The previous version had
    /// this backwards: the file silently beat the environment.)
    pub fn load() -> anyhow::Result<Self> {
        Self::build(Some(Path::new(CONFIG_FILE)), None)
    }

    /// Testable core of `load`. `env_override` replaces the real process
    /// environment when `Some`, so tests never have to mutate global state.
    pub(crate) fn build(
        file: Option<&Path>,
        env_override: Option<HashMap<String, String>>,
    ) -> anyhow::Result<Self> {
        let mut builder = config::Config::builder();
        if let Some(path) = file {
            builder = builder.add_source(
                config::File::new(&path.to_string_lossy(), config::FileFormat::Toml)
                    .required(false),
            );
        }
        let env = config::Environment::with_prefix("SENTINEL")
            .prefix_separator("__")
            .separator("__")
            .list_separator(",")
            .with_list_parse_key("peers")
            .with_list_parse_key("peer_cns")
            .with_list_parse_key("admin_cns")
            .with_list_parse_key("writer_cns")
            .with_list_parse_key("reader_cns")
            .with_list_parse_key("monitor_cns")
            .with_list_parse_key("revoked_serials")
            .try_parsing(true)
            .source(env_override);
        builder = builder.add_source(env);
        Ok(builder.build()?.try_deserialize()?)
    }

    /// The heartbeat interval and the election-timeout range Raft runs with,
    /// checked: a heartbeat of at least 10 ms, and an election timeout of at
    /// least three heartbeats, so one lost heartbeat never starts an election.
    pub fn raft_timing(
        &self,
    ) -> anyhow::Result<(
        std::time::Duration,
        sentinel_consensus::ElectionTimeoutRange,
    )> {
        if self.heartbeat_interval_ms < 10 {
            anyhow::bail!(
                "heartbeat_interval_ms must be at least 10 (got {})",
                self.heartbeat_interval_ms
            );
        }
        if self.election_timeout_ms < 3 * self.heartbeat_interval_ms {
            anyhow::bail!(
                "election_timeout_ms ({}) must be at least three heartbeats ({} ms)",
                self.election_timeout_ms,
                3 * self.heartbeat_interval_ms
            );
        }
        Ok((
            std::time::Duration::from_millis(self.heartbeat_interval_ms),
            sentinel_consensus::ElectionTimeoutRange {
                min_ms: self.election_timeout_ms,
                max_ms: 2 * self.election_timeout_ms,
            },
        ))
    }

    /// Parses `peers` (each entry formatted `"<node_id>=<base_url>"`,
    /// e.g. `"2=https://10.0.0.2:8443"`) into a lookup table for
    /// `HttpTransport`. Fails loudly at startup on a malformed entry
    /// rather than silently dropping a peer, since a dropped peer is the
    /// kind of misconfiguration that's easy to miss until an election
    /// mysteriously can't reach quorum.
    pub fn parse_peer_addrs(&self) -> anyhow::Result<HashMap<u64, String>> {
        let mut out = HashMap::new();
        for entry in &self.peers {
            let entry = entry.trim();
            if entry.is_empty() {
                continue;
            }
            let (id_str, addr) = entry.split_once('=').ok_or_else(|| {
                anyhow::anyhow!("malformed peer entry {entry:?}, expected \"<node_id>=<url>\"")
            })?;
            let id: u64 = id_str
                .trim()
                .parse()
                .map_err(|_| anyhow::anyhow!("invalid node id in peer entry {entry:?}"))?;
            if id == self.node_id {
                anyhow::bail!(
                    "peer entry {entry:?} lists this node's own id ({id}); a node must not be its own peer"
                );
            }
            if out.insert(id, addr.trim().to_string()).is_some() {
                anyhow::bail!("duplicate peer id {id} in config");
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn base_env() -> HashMap<String, String> {
        [
            ("SENTINEL__NODE_ID", "1"),
            ("SENTINEL__API_BIND_ADDR", "127.0.0.1:8443"),
            ("SENTINEL__STORAGE_PATH", "data"),
            ("SENTINEL__TLS_CERT_PATH", "pki/node.crt"),
            ("SENTINEL__TLS_KEY_PATH", "pki/node.key"),
            ("SENTINEL__CA_CERT_PATH", "pki/ca.crt"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
    }

    #[test]
    fn peers_can_come_from_a_comma_separated_env_var() {
        let mut env = base_env();
        env.insert(
            "SENTINEL__PEERS".into(),
            "2=https://10.0.0.2:8443,3=https://10.0.0.3:8443".into(),
        );
        let cfg = NodeConfig::build(None, Some(env)).unwrap();
        let peers = cfg.parse_peer_addrs().unwrap();
        assert_eq!(peers.len(), 2);
        assert_eq!(peers[&2], "https://10.0.0.2:8443");
        assert_eq!(peers[&3], "https://10.0.0.3:8443");
    }

    #[test]
    fn a_single_peer_in_env_still_parses_as_a_list() {
        let mut env = base_env();
        env.insert("SENTINEL__PEERS".into(), "2=https://10.0.0.2:8443".into());
        let cfg = NodeConfig::build(None, Some(env)).unwrap();
        assert_eq!(cfg.parse_peer_addrs().unwrap().len(), 1);
    }

    #[test]
    fn missing_peers_means_a_single_node_cluster() {
        let cfg = NodeConfig::build(None, Some(base_env())).unwrap();
        assert!(cfg.parse_peer_addrs().unwrap().is_empty());
    }

    #[test]
    fn environment_overrides_the_config_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(".env.toml");
        let mut f = std::fs::File::create(&path).unwrap();
        writeln!(
            f,
            "node_id = 9\napi_bind_addr = \"0.0.0.0:1\"\npeers = [\"2=https://file:1\"]\nstorage_path = \"file-data\"\ntls_cert_path = \"c\"\ntls_key_path = \"k\"\nca_cert_path = \"ca\""
        )
        .unwrap();

        let mut env = HashMap::new();
        env.insert("SENTINEL__NODE_ID".to_string(), "4".to_string());
        let cfg = NodeConfig::build(Some(&path), Some(env)).unwrap();
        assert_eq!(cfg.node_id, 4, "env must beat the file");
        assert_eq!(
            cfg.storage_path, "file-data",
            "file values not overridden by env still apply"
        );
        assert_eq!(cfg.parse_peer_addrs().unwrap()[&2], "https://file:1");
    }

    #[test]
    fn unseal_threshold_defaults_to_two_and_can_be_overridden() {
        let cfg = NodeConfig::build(None, Some(base_env())).unwrap();
        assert_eq!(cfg.unseal_threshold, 2);

        let mut env = base_env();
        env.insert("SENTINEL__UNSEAL_THRESHOLD".into(), "3".into());
        assert_eq!(
            NodeConfig::build(None, Some(env)).unwrap().unseal_threshold,
            3
        );
    }

    #[test]
    fn raft_timing_defaults_to_100_ms_heartbeats_and_1_to_2_s_elections_and_is_checked() {
        let cfg = NodeConfig::build(None, Some(base_env())).unwrap();
        let (hb, et) = cfg.raft_timing().unwrap();
        assert_eq!(hb, std::time::Duration::from_millis(100));
        assert_eq!((et.min_ms, et.max_ms), (1_000, 2_000));

        let mut env = base_env();
        env.insert("SENTINEL__HEARTBEAT_INTERVAL_MS".into(), "50".into());
        env.insert("SENTINEL__ELECTION_TIMEOUT_MS".into(), "150".into());
        let (hb, et) = NodeConfig::build(None, Some(env))
            .unwrap()
            .raft_timing()
            .unwrap();
        assert_eq!(hb, std::time::Duration::from_millis(50));
        assert_eq!((et.min_ms, et.max_ms), (150, 300));

        for (hb, et) in [("5", "1000"), ("100", "299"), ("200", "500")] {
            let mut env = base_env();
            env.insert("SENTINEL__HEARTBEAT_INTERVAL_MS".into(), hb.into());
            env.insert("SENTINEL__ELECTION_TIMEOUT_MS".into(), et.into());
            let cfg = NodeConfig::build(None, Some(env)).unwrap();
            assert!(cfg.raft_timing().is_err(), "heartbeat {hb}, election {et}");
        }
    }

    #[test]
    fn raft_dir_defaults_next_to_the_storage_dir_and_commit_timeout_has_a_default() {
        let cfg = NodeConfig::build(None, Some(base_env())).unwrap();
        assert_eq!(cfg.raft_dir(), std::path::PathBuf::from("data.raft"));
        assert_eq!(cfg.commit_timeout_ms, 5_000);

        let mut env = base_env();
        env.insert("SENTINEL__RAFT_DIR".into(), "/var/lib/sentinel/raft".into());
        env.insert("SENTINEL__COMMIT_TIMEOUT_MS".into(), "250".into());
        let cfg = NodeConfig::build(None, Some(env)).unwrap();
        assert_eq!(
            cfg.raft_dir(),
            std::path::PathBuf::from("/var/lib/sentinel/raft")
        );
        assert_eq!(cfg.commit_timeout_ms, 250);
    }

    #[test]
    fn authorization_lists_come_from_comma_separated_env_vars_and_default_to_empty_and_secure() {
        let cfg = NodeConfig::build(None, Some(base_env())).unwrap();
        assert!(
            cfg.admin_cns.is_empty() && cfg.peer_cns.is_empty() && cfg.revoked_serials.is_empty()
        );
        assert!(
            !cfg.insecure_allow_any_client,
            "the insecure switch must default to off"
        );

        let mut env = base_env();
        env.insert("SENTINEL__ADMIN_CNS".into(), "root,deputy".into());
        env.insert("SENTINEL__WRITER_CNS".into(), "app-w".into());
        env.insert("SENTINEL__PEER_CNS".into(), "node1,node2,node3".into());
        env.insert("SENTINEL__REVOKED_SERIALS".into(), "00:ab,0xcd".into());
        let cfg = NodeConfig::build(None, Some(env)).unwrap();
        assert_eq!(cfg.admin_cns, vec!["root", "deputy"]);
        assert_eq!(cfg.writer_cns, vec!["app-w"]);
        assert_eq!(cfg.peer_cns.len(), 3);
        let policy = crate::middleware::authz::Policy::new(&cfg.policy_config(), true).unwrap();
        assert!(policy.is_revoked("ab") && policy.is_revoked("CD"));
    }

    #[test]
    fn audit_archiving_is_on_by_default_can_be_turned_off_and_refuses_tiny_parts() {
        let with = |value: Option<&str>| {
            let mut env = base_env();
            if let Some(v) = value {
                env.insert("SENTINEL__AUDIT_ARCHIVE_ENTRIES".into(), v.into());
            }
            let cfg = NodeConfig::build(None, Some(env)).unwrap();
            cfg.audit_archive_entries()
        };
        assert_eq!(with(None).unwrap(), 100_000);
        assert_eq!(with(Some("0")).unwrap(), 0);
        assert_eq!(with(Some("1000")).unwrap(), 1000);
        for tiny in ["1", "999"] {
            let e = with(Some(tiny)).unwrap_err().to_string();
            assert!(e.contains("at least 1000"), "{e}");
        }
    }

    #[test]
    fn audit_and_provisioning_settings_default_to_safe_values() {
        let cfg = NodeConfig::build(None, Some(base_env())).unwrap();
        assert_eq!(
            cfg.audit_path(),
            std::path::PathBuf::from("data.audit.jsonl")
        );
        assert!(cfg.canary_file.is_none());
        assert!(
            !cfg.allow_canary_bootstrap,
            "trust-on-first-use must be opt-in"
        );

        let mut env = base_env();
        env.insert(
            "SENTINEL__AUDIT_PATH".into(),
            "/var/log/sentinel/audit.jsonl".into(),
        );
        env.insert(
            "SENTINEL__CANARY_FILE".into(),
            "/etc/sentinel/canary.bin".into(),
        );
        env.insert("SENTINEL__ALLOW_CANARY_BOOTSTRAP".into(), "true".into());
        let cfg = NodeConfig::build(None, Some(env)).unwrap();
        assert_eq!(
            cfg.audit_path(),
            std::path::PathBuf::from("/var/log/sentinel/audit.jsonl")
        );
        assert_eq!(cfg.canary_file.as_deref(), Some("/etc/sentinel/canary.bin"));
        assert!(cfg.allow_canary_bootstrap);
    }

    #[test]
    fn the_snapshot_threshold_defaults_to_a_thousand_and_can_be_changed_or_turned_off() {
        let cfg = NodeConfig::build(None, Some(base_env())).unwrap();
        assert_eq!(cfg.snapshot_threshold, 1000);
        for (value, expected) in [("250", 250), ("0", 0)] {
            let mut env = base_env();
            env.insert("SENTINEL__SNAPSHOT_THRESHOLD".into(), value.into());
            assert_eq!(
                NodeConfig::build(None, Some(env))
                    .unwrap()
                    .snapshot_threshold,
                expected
            );
        }
        let mut env = base_env();
        env.insert("SENTINEL__SNAPSHOT_THRESHOLD".into(), "lots".into());
        assert!(NodeConfig::build(None, Some(env)).is_err());
    }

    #[test]
    fn legacy_envelope_reads_are_allowed_by_default_and_can_be_turned_off() {
        let cfg = NodeConfig::build(None, Some(base_env())).unwrap();
        assert!(
            cfg.allow_legacy_envelopes,
            "an upgraded vault must stay readable"
        );
        let mut env = base_env();
        env.insert("SENTINEL__ALLOW_LEGACY_ENVELOPES".into(), "false".into());
        assert!(
            !NodeConfig::build(None, Some(env))
                .unwrap()
                .allow_legacy_envelopes
        );
    }

    #[test]
    fn join_is_off_by_default_and_can_be_turned_on() {
        assert!(!NodeConfig::build(None, Some(base_env())).unwrap().join);
        let mut env = base_env();
        env.insert("SENTINEL__JOIN".into(), "true".into());
        assert!(NodeConfig::build(None, Some(env)).unwrap().join);
    }

    #[test]
    fn linearizable_reads_are_off_by_default_and_can_be_turned_on() {
        assert!(
            !NodeConfig::build(None, Some(base_env()))
                .unwrap()
                .linearizable_reads
        );
        let mut env = base_env();
        env.insert("SENTINEL__LINEARIZABLE_READS".into(), "true".into());
        assert!(
            NodeConfig::build(None, Some(env))
                .unwrap()
                .linearizable_reads
        );
    }

    #[test]
    fn cn_identities_are_allowed_by_default_and_can_be_turned_off() {
        let cfg = NodeConfig::build(None, Some(base_env())).unwrap();
        assert!(cfg.allow_cn_identities, "existing CN policies keep working");
        assert!(cfg.policy_config().allow_cn_identities);
        let mut env = base_env();
        env.insert("SENTINEL__ALLOW_CN_IDENTITIES".into(), "false".into());
        let cfg = NodeConfig::build(None, Some(env)).unwrap();
        assert!(!cfg.allow_cn_identities);
        assert!(!cfg.policy_config().allow_cn_identities);
    }

    #[test]
    fn anomaly_min_burst_defaults_to_ten_and_can_be_overridden() {
        let cfg = NodeConfig::build(None, Some(base_env())).unwrap();
        assert_eq!(cfg.anomaly_min_burst, 10);

        let mut env = base_env();
        env.insert("SENTINEL__ANOMALY_MIN_BURST".into(), "25".into());
        assert_eq!(
            NodeConfig::build(None, Some(env))
                .unwrap()
                .anomaly_min_burst,
            25
        );

        let mut env = base_env();
        env.insert("SENTINEL__ANOMALY_MIN_BURST".into(), "not-a-number".into());
        assert!(
            NodeConfig::build(None, Some(env)).is_err(),
            "garbage must fail loudly, not fall back"
        );
    }

    #[test]
    fn the_node_detector_uses_the_configured_floor() {
        // Synthetic clock, the node's real detector settings. Two reads 20 s
        // apart are what used to seal the vault (z = 4.36 against 3.0).
        let t0 = std::time::Instant::now();
        let lone_reads_flagged = |cfg: &NodeConfig| {
            let mut d = cfg.anomaly_detector();
            let flagged: Vec<bool> = (0..6)
                .map(|i| {
                    d.record_access(t0 + std::time::Duration::from_secs(i * 20))
                        .is_some()
                })
                .collect();
            flagged.into_iter().any(|f| f)
        };

        let default_cfg = NodeConfig::build(None, Some(base_env())).unwrap();
        assert!(
            !lone_reads_flagged(&default_cfg),
            "with the default floor, lone reads 20 s apart must never flag"
        );

        let mut env = base_env();
        env.insert("SENTINEL__ANOMALY_MIN_BURST".into(), "1".into());
        let no_floor = NodeConfig::build(None, Some(env)).unwrap();
        assert!(
            lone_reads_flagged(&no_floor),
            "a floor of 1 is the old behaviour, which does flag them"
        );

        // And a real burst still flags under the default floor.
        let mut d = default_cfg.anomaly_detector();
        for i in 0..10 {
            d.record_access(t0 + std::time::Duration::from_secs(i));
        }
        let burst = t0 + std::time::Duration::from_secs(30);
        assert!(
            (0..40).any(|_| d.record_access(burst).is_some()),
            "a 40-read burst in one second still flags"
        );
    }

    #[test]
    fn the_node_detector_flags_a_burst_right_after_the_start() {
        let cfg = NodeConfig::build(None, Some(base_env())).unwrap();
        let mut d = cfg.anomaly_detector();
        let now = std::time::Instant::now();
        assert_eq!(
            (1..=100).find(|_| d.record_access(now).is_some()),
            Some(10),
            "the first reads ever made on a node are watched too"
        );
    }

    #[test]
    fn malformed_peer_entry_fails_loudly() {
        let mut env = base_env();
        env.insert("SENTINEL__PEERS".into(), "not-a-valid-entry".into());
        let cfg = NodeConfig::build(None, Some(env)).unwrap();
        assert!(cfg.parse_peer_addrs().is_err());
    }

    #[test]
    fn a_node_cannot_list_itself_or_a_peer_twice() {
        let mut env = base_env();
        env.insert("SENTINEL__PEERS".into(), "1=https://self:1".into());
        assert!(
            NodeConfig::build(None, Some(env))
                .unwrap()
                .parse_peer_addrs()
                .is_err()
        );

        let mut env = base_env();
        env.insert(
            "SENTINEL__PEERS".into(),
            "2=https://a:1,2=https://b:1".into(),
        );
        assert!(
            NodeConfig::build(None, Some(env))
                .unwrap()
                .parse_peer_addrs()
                .is_err()
        );
    }
}
