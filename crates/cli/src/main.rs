#[macro_use]
mod out;
mod audit;
mod bench;
mod init;
mod pki;
mod translog;
mod unseal;
mod verify;

use std::collections::HashMap;
use std::io::Read;
use std::path::PathBuf;

use clap::{Parser, Subcommand};

use unseal::{NodeArgs, NodeClient, SubmitOutcome};

#[derive(Parser)]
#[command(name = "sentinel-cli", version, about = "Sentinel vault admin tool")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Submit one already-decrypted share (hex, read from stdin). For
    /// scripted setups and testing only: it puts a plaintext share in your
    /// shell. Holders should use `unseal-file` instead.
    SubmitShare {
        #[command(flatten)]
        node: NodeArgs,
        /// Label for the key holder submitting this share.
        #[arg(long)]
        holder: String,
    },
    /// Seal a running node immediately (drops its in-memory key).
    Seal {
        #[command(flatten)]
        node: NodeArgs,
    },
    /// Re-seal every secret still stored in the legacy envelope format so it
    /// is bound to its name. Run it against the leader. Once it reports no
    /// legacy values, `allow_legacy_envelopes` can be turned off.
    Rewrap {
        #[command(flatten)]
        node: NodeArgs,
        /// Only count legacy values; change nothing. Works on any node.
        #[arg(long)]
        dry_run: bool,
    },
    /// Add a fresh data key to the keyring and make it the active term. New
    /// values use it at once; run `rewrap` afterwards to move older values.
    /// No downtime. Run it against the leader.
    Rotate {
        #[command(flatten)]
        node: NodeArgs,
    },
    /// Replace the root key with a new one (new shares from `init`). Needs a
    /// quorum of the current shares and a quorum of the new ones.
    #[command(subcommand)]
    Rekey(RekeyCommand),
    /// Measure throughput and latency against a running node: N concurrent
    /// clients write and read for a fixed time. Point it at the leader with a
    /// writer certificate. Writes real secrets named <prefix>NNNNNN.
    Bench {
        #[command(flatten)]
        node: NodeArgs,
        /// Concurrent clients, each with its own mTLS connection.
        #[arg(long, default_value_t = 8)]
        workers: usize,
        /// Length of each phase, in seconds.
        #[arg(long, default_value_t = 10)]
        seconds: u64,
        /// Size of each written value, in bytes.
        #[arg(long, default_value_t = 256)]
        value_bytes: usize,
        /// Number of distinct keys written and read.
        #[arg(long, default_value_t = 200)]
        keys: usize,
        /// Prefix of the benchmark's key names.
        #[arg(long, default_value = "bench-")]
        prefix: String,
        /// Phases to run, in order: write, read, read-consistent.
        #[arg(long, default_value = "write,read,read-consistent")]
        phases: String,
        /// Print one JSON object instead of the table.
        #[arg(long)]
        json: bool,
    },
    /// Discard a half-finished unseal session on the node.
    ResetUnseal {
        #[command(flatten)]
        node: NodeArgs,
    },
    /// Verify the tamper-evident audit log chain (the node's audit file).
    Verify {
        /// The audit log: the node's JSON-lines file, or a JSON-array export.
        #[arg(default_value = "audit-log.json")]
        path: PathBuf,
        /// The tip hash recorded elsewhere (e.g. from the dashboard). Catches
        /// entries removed from the END of the log, which the chain alone cannot.
        #[arg(long)]
        expect_tip: Option<String>,
        /// Fail if the log has fewer entries than this.
        #[arg(long)]
        expect_entries: Option<usize>,
        /// Accept a final record cut short by a crash.
        #[arg(long)]
        allow_torn_tail: bool,
        /// A checkpoint file written by `audit checkpoint`, kept outside the
        /// cluster. Catches a log rewritten or cut after a checkpoint, even
        /// together with every other node's.
        #[arg(long)]
        checkpoints: Option<PathBuf>,
        /// The node this log belongs to (checked against the checkpoints).
        #[arg(long, requires = "checkpoints")]
        node_id: Option<u64>,
    },
    /// Audit logs from outside the cluster: record every node's audit tip in
    /// a file you keep elsewhere, or merge the nodes' logs into one view.
    #[command(subcommand)]
    Audit(AuditCommand),
    /// Auto-unseal through AWS KMS: arm it for the whole cluster (on an
    /// unsealed node configured with auto_unseal_kms_key_id), disarm it, or
    /// see where it stands. A restarted node then unseals itself, until the
    /// next cluster-wide seal or rekey disarms it.
    #[command(subcommand, name = "auto-unseal")]
    AutoUnseal(AutoUnsealCommand),
    /// Provision a new vault: generate the root key, split it into shares, and
    /// write the canary and one protected share file per holder.
    Init {
        /// A key holder's name. Repeat for each holder.
        #[arg(long = "holder", required = true)]
        holders: Vec<String>,
        /// How many holders must submit a share to unseal.
        #[arg(long)]
        threshold: u8,
        /// Output directory (must not already contain anything).
        #[arg(long)]
        out: PathBuf,
        /// `passphrase` (default) protects each share with its holder's
        /// passphrase; `plain` writes unprotected hex (development only).
        #[arg(long, default_value = "passphrase")]
        format: String,
        /// Read each holder's passphrase from the environment variable
        /// <PREFIX>_<HOLDER> instead of prompting (automation only: passphrases
        /// in the environment are weaker than typed ones).
        #[arg(long)]
        passphrase_env_prefix: Option<String>,
    },
    /// Unseal one share: a holder decrypts their passphrase-protected share
    /// file locally and submits just that share to the node. Each holder of
    /// a quorum runs it once.
    #[command(visible_alias = "unseal")]
    UnsealFile {
        #[command(flatten)]
        node: NodeArgs,
        /// The share-<name>.enc file produced by `init`.
        #[arg(long)]
        file: PathBuf,
        /// Read the passphrase from this environment variable instead of prompting.
        #[arg(long)]
        passphrase_env: Option<String>,
    },
    /// Create or use a certificate authority for the cluster's mTLS.
    #[command(subcommand)]
    Pki(PkiCommand),
    /// List the cluster's voters, or add or remove a node. Changes go to
    /// the leader and wait until the new configuration has committed.
    #[command(subcommand)]
    Members(MembersCommand),
    /// The cluster's certificate revocation lists, one per CA: push a new one
    /// (written by `pki crl`) to every node through the cluster, or show the
    /// lists in force on a node.
    #[command(subcommand)]
    Crl(CrlCommand),
}

#[derive(Subcommand)]
enum AuditCommand {
    /// Append every node's audit tip, as this node holds them, to a checkpoint
    /// file. Keep that file outside the cluster (a git repository, a
    /// write-once bucket): `verify --checkpoints` and `audit merge` check logs
    /// against it. Run it on a schedule; the newest checkpoint bounds what a
    /// rewrite can hide.
    Checkpoint {
        #[command(flatten)]
        node: NodeArgs,
        /// The checkpoint file to append to (created if missing).
        #[arg(long)]
        out: PathBuf,
    },
    /// Show this node's copies of the other nodes' audit logs: how far each
    /// reaches, and any problem (a copy with a problem is left as it is).
    Replicas {
        #[command(flatten)]
        node: NodeArgs,
    },
    /// Verify every node's audit log and write all their entries as one
    /// stream in time order (JSON lines: node, index, timestamp, event, hash).
    Merge {
        /// A node's log, as NODE=PATH. Repeat for each node.
        #[arg(long = "log", required = true)]
        logs: Vec<String>,
        /// Check each log against this checkpoint file first.
        #[arg(long)]
        checkpoints: Option<PathBuf>,
        /// Accept final records cut short by a crash.
        #[arg(long)]
        allow_torn_tail: bool,
        /// Where to write the merged view (standard output if not given).
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Make a key for `audit publish`: the private key at OUT, the public one
    /// at OUT.pub. Keep the private key off the cluster, and use it for
    /// nothing else; give the public one to whoever checks.
    LogKey {
        #[arg(long)]
        out: PathBuf,
    },
    /// Enter the newest checkpoint in a public transparency log (Sigstore's
    /// Rekor unless --log-url says otherwise), so that cutting the checkpoint
    /// file back later shows. PUBLIC AND PERMANENT: the checkpoint's SHA-256, a
    /// signature and the public key can be read by anybody and never removed.
    /// The checkpoint itself is not sent.
    Publish {
        /// The checkpoint file written by `audit checkpoint`.
        #[arg(long)]
        checkpoints: PathBuf,
        /// The private key made by `audit log-key`.
        #[arg(long)]
        key: PathBuf,
        #[command(flatten)]
        log: LogArgs,
    },
    /// Check a checkpoint file against what was published of it: every receipt
    /// is proven to be in the log and to name a line the file still has. Needs
    /// no network, unless --online.
    CheckPublished {
        /// The checkpoint file written by `audit checkpoint`.
        #[arg(long)]
        checkpoints: PathBuf,
        /// The public key (OUT.pub of `audit log-key`). Repeat it for every
        /// key used, if it was changed.
        #[arg(long = "key", required = true)]
        keys: Vec<PathBuf>,
        /// Also ask the log for everything signed with the key. Catches lines
        /// removed from the checkpoint file and from the receipts together.
        #[arg(long)]
        online: bool,
        #[command(flatten)]
        log: LogArgs,
    },
}

/// Which transparency log, and where its receipts are.
#[derive(clap::Args)]
struct LogArgs {
    /// The receipts file (CHECKPOINTS.receipts if not given). Keep it with the
    /// checkpoint file.
    #[arg(long)]
    receipts: Option<PathBuf>,
    /// Another log that speaks Rekor's v1 API.
    #[arg(long, requires = "log_key")]
    log_url: Option<String>,
    /// That log's public key (PEM, ECDSA P-256).
    #[arg(long)]
    log_key: Option<PathBuf>,
}

impl LogArgs {
    fn open(&self, checkpoints: &std::path::Path) -> anyhow::Result<(PathBuf, translog::Log)> {
        Ok((
            self.receipts
                .clone()
                .unwrap_or_else(|| translog::default_receipts(checkpoints)),
            translog::Log::new(self.log_url.as_deref(), self.log_key.as_deref())?,
        ))
    }
}

#[derive(Subcommand)]
enum AutoUnsealCommand {
    /// Have KMS encrypt the root key and store the result in the cluster.
    Arm {
        #[command(flatten)]
        node: NodeArgs,
    },
    /// Remove it from the cluster: restarted nodes wait for the key holders.
    Disarm {
        #[command(flatten)]
        node: NodeArgs,
    },
    /// Whether it is armed, whether a seal has disarmed it, and this node's
    /// last attempt.
    Status {
        #[command(flatten)]
        node: NodeArgs,
    },
}

#[derive(Subcommand)]
enum CrlCommand {
    /// Make this CRL the cluster's for the CA that signed it. It must be
    /// newer than the cluster's list for that CA; every node enforces it
    /// within seconds.
    Push {
        #[command(flatten)]
        node: NodeArgs,
        /// The CRL file (PEM or DER), as `pki crl` wrote it.
        #[arg(long)]
        file: PathBuf,
    },
    /// Show the lists in force on this node, and any problem with them.
    Status {
        #[command(flatten)]
        node: NodeArgs,
    },
}

#[derive(Subcommand)]
enum MembersCommand {
    /// Show the configuration in force on this node.
    List {
        #[command(flatten)]
        node: NodeArgs,
    },
    /// Add a node that is already running with `join = true`. The leader
    /// catches it up first (up to a minute), then makes it a voter.
    Add {
        #[command(flatten)]
        node: NodeArgs,
        /// The new node's id.
        #[arg(long)]
        id: u64,
        /// Its base URL, as the other nodes reach it (https://host:port).
        #[arg(long)]
        addr: String,
    },
    /// Remove a node (the leader too: it steps down once the change commits).
    Remove {
        #[command(flatten)]
        node: NodeArgs,
        /// The id of the node to remove.
        #[arg(long)]
        id: u64,
    },
}

#[derive(Subcommand)]
enum RekeyCommand {
    /// Start a rekey on the leader, for the canary.bin that `init` wrote
    /// next to the new shares.
    Start {
        #[command(flatten)]
        node: NodeArgs,
        #[arg(long)]
        canary: PathBuf,
    },
    /// Submit one holder's share: a current one (the default) or, with
    /// `--new`, one of the new set. Decrypted locally, like `unseal-file`.
    Share {
        #[command(flatten)]
        node: NodeArgs,
        /// The share-<name>.enc file.
        #[arg(long)]
        file: PathBuf,
        /// This is a share of the new key, not the current one.
        #[arg(long)]
        new: bool,
        /// Read the passphrase from this environment variable instead of prompting.
        #[arg(long)]
        passphrase_env: Option<String>,
    },
    /// Show what the rekey in progress still needs.
    Status {
        #[command(flatten)]
        node: NodeArgs,
    },
    /// Discard the rekey in progress.
    Cancel {
        #[command(flatten)]
        node: NodeArgs,
    },
}

#[derive(Subcommand)]
enum PkiCommand {
    /// Create a new certificate authority (ca.crt, ca.key).
    Ca {
        #[arg(long)]
        out: PathBuf,
        #[arg(long, default_value = "Sentinel CA")]
        cn: String,
        #[arg(long, default_value_t = 825)]
        days: u32,
    },
    /// Write or update the certificate revocation list nodes read from
    /// `crl_path`: signed by the CA, keeping what it already revokes, its
    /// number one higher. Push it to the cluster with `crl push`, or copy it
    /// to every node's `crl_path`.
    Crl {
        /// Directory holding ca.crt and ca.key.
        #[arg(long)]
        ca: PathBuf,
        /// The CRL file (PEM) to create or update.
        #[arg(long)]
        out: PathBuf,
        /// Serial number (hex) to revoke. Repeatable.
        #[arg(long = "revoke")]
        serials: Vec<String>,
        /// Certificate (PEM) to revoke. Repeatable.
        #[arg(long = "revoke-cert")]
        certs: Vec<PathBuf>,
        /// Days until the CRL's next update. Publish a new one before then:
        /// nodes report a CRL past that date (and still enforce it).
        #[arg(long, default_value_t = 7)]
        days: u32,
    },
    /// Print the `sha256:` policy entry naming exactly this certificate.
    Fingerprint {
        /// The certificate (PEM).
        cert: PathBuf,
    },
    /// Issue a node or client certificate. The Common Name is the identity the
    /// node's authorization policy (peer_cns, admin_cns, ...) matches on.
    Issue {
        /// Directory holding ca.crt and ca.key.
        #[arg(long)]
        ca: PathBuf,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        cn: String,
        /// `node` (server and client auth) or `client` (client auth only).
        #[arg(long, default_value = "client")]
        kind: String,
        /// DNS name or IP address the certificate is valid for. Repeatable.
        /// Required for `node` certificates.
        #[arg(long = "san")]
        sans: Vec<String>,
        /// URI subject alternative name (for example spiffe://sentinel/app),
        /// for a `uri:` entry in the node's policy. Repeatable.
        #[arg(long = "uri")]
        uris: Vec<String>,
        #[arg(long, default_value_t = 90)]
        days: u32,
    },
}

/// Turns the node's rewrap report into lines for the operator.
fn rewrap_summary(report: &serde_json::Value) -> Vec<String> {
    let n = |field: &str| report.get(field).and_then(|v| v.as_u64()).unwrap_or(0);
    let dry_run = report
        .get("dry_run")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let failed: Vec<&str> = report
        .get("failed")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|v| v.as_str()).collect())
        .unwrap_or_default();

    let mut lines = vec![format!(
        "{}scanned {}, current {}, outdated {} (unbound {}), upgraded {}, changed meanwhile {}, failed {}",
        if dry_run { "dry run: " } else { "" },
        n("scanned"),
        n("current"),
        n("outdated"),
        n("unbound"),
        n("upgraded"),
        n("changed_meanwhile"),
        failed.len()
    )];
    for name in &failed {
        lines.push(format!("could not decrypt with the current keys: {name}"));
    }
    let remaining = if dry_run {
        n("outdated")
    } else {
        n("outdated") - n("upgraded").min(n("outdated"))
    };
    if dry_run && remaining > 0 {
        lines.push(format!("{remaining} outdated value(s) would be rewritten"));
    } else if remaining == 0 && failed.is_empty() {
        lines.push(
            "every value is in the current format: allow_legacy_envelopes can be turned off".into(),
        );
    } else {
        lines.push(format!(
            "{remaining} value(s) not upgraded; run the rewrap again, or look at the failures"
        ));
    }
    lines
}

fn passphrase_for(holder: &str, prefix: &Option<String>) -> anyhow::Result<String> {
    if let Some(prefix) = prefix {
        let var = format!(
            "{prefix}_{}",
            holder
                .to_ascii_uppercase()
                .replace(|c: char| !c.is_ascii_alphanumeric(), "_")
        );
        return std::env::var(&var)
            .map_err(|_| anyhow::anyhow!("environment variable {var} is not set"));
    }
    let first = rpassword::prompt_password(format!(
        "Passphrase for {holder} (min {} characters): ",
        init::MIN_PASSPHRASE_LEN
    ))?;
    let second = rpassword::prompt_password(format!("Repeat passphrase for {holder}: "))?;
    if first != second {
        anyhow::bail!("the two passphrases for {holder} did not match");
    }
    Ok(first)
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Commands::SubmitShare { node, holder } => {
            let mut input = String::new();
            std::io::stdin().read_to_string(&mut input)?;
            let client = NodeClient::connect(&node)?;
            match client.submit_share(&holder, input.trim())? {
                SubmitOutcome::Unsealed => outln!("unsealed"),
                SubmitOutcome::Pending {
                    contributed,
                    threshold,
                } => outln!("pending {contributed}/{threshold}"),
            }
            Ok(())
        }
        Commands::Seal { node } => {
            NodeClient::connect(&node)?.seal()?;
            outln!("sealed");
            Ok(())
        }
        Commands::Rewrap { node, dry_run } => {
            let report = NodeClient::connect(&node)?.rewrap(dry_run)?;
            for line in rewrap_summary(&report) {
                outln!("{line}");
            }
            Ok(())
        }
        Commands::Bench {
            node,
            workers,
            seconds,
            value_bytes,
            keys,
            prefix,
            phases,
            json,
        } => {
            let opts = bench::Options {
                workers,
                duration: std::time::Duration::from_secs(seconds),
                value_bytes,
                keys,
                prefix,
                phases: bench::Phase::parse_list(&phases)?,
            };
            let results = bench::run(&node, &opts)?;
            if json {
                let v = serde_json::json!({
                    "workers": opts.workers,
                    "seconds": seconds,
                    "value_bytes": opts.value_bytes,
                    "keys": opts.keys,
                    "phases": results.iter().map(bench::PhaseResult::to_json).collect::<Vec<_>>(),
                });
                outln!("{v}");
            } else {
                outln!("{}", bench::table(&results).trim_end());
            }
            Ok(())
        }
        Commands::Rotate { node } => {
            let body = NodeClient::connect(&node)?.rotate()?;
            outln!(
                "keyring rotated: term {} is active ({} terms held). Run `sentinel-cli rewrap` to move older values to it.",
                body["active_term"],
                body["terms"]
            );
            Ok(())
        }
        Commands::Rekey(RekeyCommand::Start { node, canary }) => {
            let bytes = std::fs::read(&canary)
                .map_err(|e| anyhow::anyhow!("failed to read {}: {e}", canary.display()))?;
            let body = NodeClient::connect(&node)?.rekey_start(&bytes)?;
            outln!("{}", unseal::rekey_line(&body));
            Ok(())
        }
        Commands::Rekey(RekeyCommand::Share {
            node,
            file,
            new,
            passphrase_env,
        }) => {
            let text = std::fs::read_to_string(&file)
                .map_err(|e| anyhow::anyhow!("failed to read {}: {e}", file.display()))?;
            let passphrase = match passphrase_env {
                Some(var) => std::env::var(&var)
                    .map_err(|_| anyhow::anyhow!("environment variable {var} is not set"))?,
                None => rpassword::prompt_password("Passphrase: ")?,
            };
            let (holder, share_bytes) = init::open_share(&text, &passphrase)?;
            let which = if new { "new" } else { "current" };
            let body = NodeClient::connect(&node)?.rekey_share(
                &holder,
                which,
                &init::to_hex(&share_bytes),
            )?;
            outln!(
                "{holder}: {which} share accepted. {}",
                unseal::rekey_line(&body)
            );
            Ok(())
        }
        Commands::Rekey(RekeyCommand::Status { node }) => {
            let body = NodeClient::connect(&node)?.rekey_status()?;
            outln!("{}", unseal::rekey_line(&body));
            Ok(())
        }
        Commands::Rekey(RekeyCommand::Cancel { node }) => {
            NodeClient::connect(&node)?.rekey_cancel()?;
            outln!("rekey cancelled");
            Ok(())
        }
        Commands::ResetUnseal { node } => {
            NodeClient::connect(&node)?.reset_session()?;
            outln!("unseal session reset");
            Ok(())
        }
        Commands::Crl(CrlCommand::Push { node, file }) => {
            let crl = anyhow::Context::with_context(std::fs::read(&file), || {
                format!("reading {}", file.display())
            })?;
            let body = NodeClient::connect(&node)?.push_crl(&crl)?;
            outln!(
                "the cluster's CRL for CA key {} is now {}; every node enforces it within seconds",
                unseal::short_key(&body["ca_key"]),
                body["crl"].as_str().unwrap_or("?")
            );
            Ok(())
        }
        Commands::Crl(CrlCommand::Status { node }) => {
            let body = NodeClient::connect(&node)?.crl_status()?;
            outln!("{}", unseal::crl_text(&body).trim_end());
            Ok(())
        }
        Commands::Members(MembersCommand::List { node }) => {
            let body = NodeClient::connect(&node)?.members()?;
            outln!("{}", unseal::members_text(&body).trim_end());
            Ok(())
        }
        Commands::Members(MembersCommand::Add { node, id, addr }) => {
            let body = NodeClient::connect(&node)?
                .change_members(serde_json::json!({ "action": "add", "id": id, "addr": addr }))?;
            outln!(
                "node {id} added (log index {}); voters: {}",
                body["index"],
                unseal::voter_ids(&body["voters"])
            );
            Ok(())
        }
        Commands::Members(MembersCommand::Remove { node, id }) => {
            let body = NodeClient::connect(&node)?
                .change_members(serde_json::json!({ "action": "remove", "id": id }))?;
            outln!(
                "node {id} removed (log index {}); voters: {}",
                body["index"],
                unseal::voter_ids(&body["voters"])
            );
            Ok(())
        }
        Commands::Verify {
            path,
            expect_tip,
            expect_entries,
            allow_torn_tail,
            checkpoints,
            node_id,
        } => verify::run(
            path,
            &verify::VerifyOptions {
                expect_tip,
                expect_entries,
                allow_torn_tail,
                checkpoints,
                node_id,
            },
        ),
        Commands::Audit(AuditCommand::Checkpoint { node, out }) => {
            let client = NodeClient::connect(&node)?;
            let (from, anchors) = audit::anchors_from_response(&client.audit_anchors()?)?;
            if anchors.is_empty() {
                anyhow::bail!("node {from} holds no audit anchors yet; nothing to record");
            }
            let (cp, hash) = audit::append_checkpoint(&out, from, anchors)?;
            for a in &cp.anchors {
                outln!("node {}: {} entries, tip {}", a.node, a.length, a.tip);
            }
            outln!(
                "checkpoint appended to {} (from node {from}). Its hash, worth keeping somewhere else too: {hash}",
                out.display()
            );
            Ok(())
        }
        Commands::Audit(AuditCommand::Replicas { node }) => {
            let r = NodeClient::connect(&node)?.audit_replicas()?;
            if r["enabled"] != serde_json::Value::Bool(true) {
                outln!(
                    "audit log copies are off on this node (audit_replication_interval_secs = 0)"
                );
                return Ok(());
            }
            let copies = r["copies"].as_array().cloned().unwrap_or_default();
            if copies.is_empty() {
                outln!("no copies yet");
            }
            let mut problems = 0;
            for c in &copies {
                let tip = c["tip"].as_str().unwrap_or("-");
                outln!(
                    "node {}: {} entries, tip {}{}",
                    c["node"],
                    c["entries"],
                    tip,
                    match c["archived"].as_u64() {
                        Some(n) if n > 0 => format!(" ({n} earlier log(s) kept)"),
                        _ => String::new(),
                    }
                );
                if let Some(p) = c["problem"].as_str() {
                    problems += 1;
                    outln!("  PROBLEM: {p}");
                }
            }
            if problems > 0 {
                anyhow::bail!("{problems} copy(ies) have a problem");
            }
            Ok(())
        }
        Commands::AutoUnseal(cmd) => {
            let (node, method) = match cmd {
                AutoUnsealCommand::Arm { node } => (node, reqwest::Method::POST),
                AutoUnsealCommand::Disarm { node } => (node, reqwest::Method::DELETE),
                AutoUnsealCommand::Status { node } => (node, reqwest::Method::GET),
            };
            let get = method == reqwest::Method::GET;
            let r = NodeClient::connect(&node)?.auto_unseal(method)?;
            if !get {
                outln!(
                    "{}",
                    if r["armed"] == serde_json::Value::Bool(true) {
                        format!(
                            "auto-unseal armed with KMS key {}",
                            r["key_id"].as_str().unwrap_or("?")
                        )
                    } else {
                        "auto-unseal disarmed".to_string()
                    }
                );
                return Ok(());
            }
            outln!(
                "node {}: configured key {}",
                r["node"],
                r["configured_key_id"]
                    .as_str()
                    .unwrap_or("(none: this node never unseals itself)")
            );
            match r["armed"].as_object() {
                None => outln!("not armed"),
                Some(a) => {
                    outln!(
                        "armed with KMS key {} at log index {} by {}",
                        a["key_id"].as_str().unwrap_or("?"),
                        a["armed_at"],
                        a["by"].as_str().unwrap_or("?")
                    );
                    if a["disarmed_by_seal"] == serde_json::Value::Bool(true) {
                        outln!(
                            "DISARMED by the seal or rekey at log index {}: unseal with the shares, then arm it again",
                            r["last_seal_index"]
                        );
                    }
                }
            }
            if let Some(u) = r["unsealed_automatically"].as_str() {
                outln!("{u}");
            }
            if let Some(p) = r["problem"].as_str() {
                outln!("PROBLEM: {p}");
            }
            Ok(())
        }
        Commands::Audit(AuditCommand::LogKey { out }) => {
            let public = translog::create_key(&out)?;
            outln!(
                "private key: {} (keep it off the cluster)\npublic key:  {} (for whoever checks)",
                out.display(),
                public.display()
            );
            Ok(())
        }
        Commands::Audit(AuditCommand::Publish {
            checkpoints,
            key,
            log,
        }) => {
            let (receipts, log) = log.open(&checkpoints)?;
            match translog::publish(&checkpoints, &key, &receipts, &log)? {
                translog::Outcome::Published(f) => outln!(
                    "checkpoint {} (taken {}) published {} as log entry {}; receipt appended to {}",
                    f.line,
                    f.taken_at,
                    f.logged_at,
                    f.log_index,
                    receipts.display()
                ),
                translog::Outcome::Already(f) => outln!(
                    "checkpoint {}, the newest, was already published {} as log entry {}; nothing sent",
                    f.line,
                    f.logged_at,
                    f.log_index
                ),
            }
            Ok(())
        }
        Commands::Audit(AuditCommand::CheckPublished {
            checkpoints,
            keys,
            online,
            log,
        }) => {
            let (receipts, log) = log.open(&checkpoints)?;
            let r = translog::check_published(&checkpoints, &keys, &receipts, &log, online)?;
            for f in &r.found {
                outln!(
                    "checkpoint {} (taken {}): in the log since {}, entry {}",
                    f.line,
                    f.taken_at,
                    f.logged_at,
                    f.log_index
                );
            }
            let last = r.found.last().map_or(0, |f| f.line);
            outln!(
                "OK: checkpoints 1 to {last} of {} are covered by the log",
                r.checkpoints
            );
            if last < r.checkpoints {
                outln!("not published yet: the newest {}", r.checkpoints - last);
            }
            match r.searched {
                Some(n) => outln!(
                    "the log's search returned {n} entries for the key, all of them in the file"
                ),
                None => outln!("the log itself was not asked (--online)"),
            }
            if r.not_found_by_search > 0 {
                outln!(
                    "warning: the log's search did not return {} of the receipts (they are proven to be in the log; the search may lag or be incomplete)",
                    r.not_found_by_search
                );
            }
            Ok(())
        }
        Commands::Audit(AuditCommand::Merge {
            logs,
            checkpoints,
            allow_torn_tail,
            out,
        }) => {
            let logs = logs
                .iter()
                .map(|l| audit::parse_log_arg(l))
                .collect::<anyhow::Result<Vec<_>>>()?;
            let n = match &out {
                // Everything is verified before the file is created, so a log
                // that fails leaves no partial view behind.
                Some(path) => {
                    let mut merged = Vec::new();
                    let n = audit::run_merge(
                        &logs,
                        checkpoints.as_deref(),
                        allow_torn_tail,
                        &mut merged,
                    )?;
                    anyhow::Context::with_context(std::fs::write(path, merged), || {
                        format!("failed to write {}", path.display())
                    })?;
                    n
                }
                None => audit::run_merge(
                    &logs,
                    checkpoints.as_deref(),
                    allow_torn_tail,
                    &mut std::io::stdout().lock(),
                )?,
            };
            if let Some(path) = &out {
                outln!(
                    "{} logs verified, {n} entries merged into {}",
                    logs.len(),
                    path.display()
                );
            }
            Ok(())
        }
        Commands::Init {
            holders,
            threshold,
            out,
            format,
            passphrase_env_prefix,
        } => {
            let format = match format.as_str() {
                "passphrase" => init::ShareFormat::Passphrase,
                "plain" => init::ShareFormat::Plain,
                other => anyhow::bail!("unknown --format {other:?}: use `passphrase` or `plain`"),
            };
            let mut passphrases = HashMap::new();
            if format == init::ShareFormat::Passphrase {
                for h in &holders {
                    passphrases.insert(h.clone(), passphrase_for(h, &passphrase_env_prefix)?);
                }
            }
            let report = init::provision(
                &init::InitParams {
                    holders,
                    threshold,
                    out,
                    format,
                },
                &passphrases,
            )?;
            outln!("Vault provisioned.");
            outln!("  canary:        {}", report.canary_file.display());
            for (holder, path) in &report.share_files {
                outln!("  share ({holder}): {}", path.display());
            }
            outln!("  instructions:  {}", report.instructions.display());
            outln!("The root key was never written to disk. Read the instructions file next.");
            Ok(())
        }
        Commands::UnsealFile {
            node,
            file,
            passphrase_env,
        } => {
            let text = std::fs::read_to_string(&file)
                .map_err(|e| anyhow::anyhow!("failed to read {}: {e}", file.display()))?;
            let passphrase = match passphrase_env {
                Some(var) => std::env::var(&var)
                    .map_err(|_| anyhow::anyhow!("environment variable {var} is not set"))?,
                None => rpassword::prompt_password("Passphrase: ")?,
            };
            let (holder, share_bytes) = init::open_share(&text, &passphrase)?;
            let client = NodeClient::connect(&node)?;
            match client.submit_share(&holder, &init::to_hex(&share_bytes))? {
                SubmitOutcome::Unsealed => {
                    outln!("{holder}: share accepted. Quorum reached: the node is unsealed.")
                }
                SubmitOutcome::Pending {
                    contributed,
                    threshold,
                } => outln!("{holder}: share accepted ({contributed}/{threshold} so far)"),
            }
            Ok(())
        }
        Commands::Pki(PkiCommand::Crl {
            ca,
            out,
            serials,
            certs,
            days,
        }) => {
            let s = pki::crl(&ca, &out, &serials, &certs, days)?;
            outln!(
                "CRL number {} written to {}: {} certificate(s) revoked ({} new), valid for {days} day(s).\n\
                 Push it to the cluster with `sentinel-cli crl push --file {}`, or copy it to every node's crl_path.",
                s.number,
                out.display(),
                s.revoked,
                s.added,
                out.display()
            );
            Ok(())
        }
        Commands::Pki(PkiCommand::Fingerprint { cert }) => {
            outln!("{}", pki::fingerprint(&cert)?);
            Ok(())
        }
        Commands::Pki(PkiCommand::Ca { out, cn, days }) => {
            let (crt, key) = pki::create_ca(&out, &cn, days)?;
            outln!(
                "CA created:\n  certificate: {}\n  private key: {} (keep this offline and safe)",
                crt.display(),
                key.display()
            );
            Ok(())
        }
        Commands::Pki(PkiCommand::Issue {
            ca,
            out,
            cn,
            kind,
            sans,
            uris,
            days,
        }) => {
            let kind = match kind.as_str() {
                "node" => pki::CertKind::Node,
                "client" => pki::CertKind::Client,
                other => anyhow::bail!("unknown --kind {other:?}: use `node` or `client`"),
            };
            let (crt, key) = pki::issue_with_uris(&ca, &out, &cn, kind, &sans, &uris, days)?;
            outln!(
                "issued {cn}:\n  certificate: {}\n  private key: {}",
                crt.display(),
                key.display()
            );
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::rewrap_summary;
    use serde_json::json;

    #[test]
    fn a_finished_rewrap_says_legacy_reads_can_be_turned_off() {
        let lines = rewrap_summary(&json!({
            "dry_run": false, "scanned": 3, "current": 1, "outdated": 2, "unbound": 1,
            "upgraded": 2, "changed_meanwhile": 0, "failed": []
        }));
        assert_eq!(
            lines[0],
            "scanned 3, current 1, outdated 2 (unbound 1), upgraded 2, changed meanwhile 0, failed 0"
        );
        assert!(lines[1].contains("allow_legacy_envelopes can be turned off"));
    }

    #[test]
    fn a_dry_run_says_what_would_change() {
        let lines = rewrap_summary(&json!({
            "dry_run": true, "scanned": 5, "current": 2, "outdated": 3, "unbound": 0,
            "upgraded": 0, "changed_meanwhile": 0, "failed": []
        }));
        assert!(lines[0].starts_with("dry run: scanned 5"));
        assert_eq!(lines[1], "3 outdated value(s) would be rewritten");
    }

    #[test]
    fn failures_are_listed_by_name_and_block_the_all_clear() {
        let lines = rewrap_summary(&json!({
            "dry_run": false, "scanned": 2, "current": 0, "outdated": 2, "unbound": 2,
            "upgraded": 1, "changed_meanwhile": 0, "failed": ["broken"]
        }));
        assert!(lines.contains(&"could not decrypt with the current keys: broken".to_string()));
        assert!(!lines.iter().any(|l| l.contains("can be turned off")));
    }

    #[test]
    fn a_malformed_report_does_not_panic() {
        assert!(!rewrap_summary(&json!(null)).is_empty());
        assert!(!rewrap_summary(&json!({"outdated": "lots"})).is_empty());
    }
}
