//! Audit checkpoints in a public transparency log (phase 58).
//!
//! A checkpoint file (see `audit.rs`) is only as good as the place it is kept:
//! whoever holds it can cut its newest lines off, or replace it whole.
//! Publishing takes that away. `audit publish` signs the newest line and
//! enters its SHA-256, the signature and the public key in an append-only
//! log run by somebody else (Sigstore's Rekor by default). Because each line
//! names the one before it, the newest line stands for all of them.
//!
//! `audit check-published` proves, without the network, that the log held
//! each recorded line, and when: the log's own signatures and an RFC 6962
//! inclusion proof are kept in a receipts file and checked again. With
//! `--online` it also asks the log for *everything* signed with the key, so
//! lines removed from the file **and** from the receipts still show.
//!
//! Nothing the log answers is trusted unsigned: every entry is checked against
//! the log's public key, which is built in for Rekor and given with
//! `--log-key` for any other log.
//!
//! What goes out is a hash, a signature and a public key. It is public and it
//! is permanent: the log has no way to remove an entry.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, bail, ensure};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use ring::rand::SystemRandom;
use ring::signature::{
    ECDSA_P256_SHA256_ASN1, ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, UnparsedPublicKey,
};
use sentinel_audit::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::audit::{checkpoint_lines, hex, line_hash};
use crate::pki::write_new;

/// The public log used when none is named.
pub const REKOR_URL: &str = "https://rekor.sigstore.dev";

/// Its public key, as Sigstore publishes it in `trusted_root.json`.
const REKOR_KEY: &str = "-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE2G2Y+2tabdTV5BcGiBIx0a9fAFwr
kBbmLSGtks4L3qX6yYY0zufBnhC8Ur/iy55GhWP/9A/bY2LhC30M9+RYtw==
-----END PUBLIC KEY-----
";

/// How many entries are asked for at once (the most Rekor allows is 10).
const FETCH_BATCH: usize = 10;

/// A P-256 public key: its DER form, and the check of a signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKey {
    der: Vec<u8>,
}

impl PublicKey {
    /// Everything before the 65-byte point in a P-256 `SubjectPublicKeyInfo`.
    const PREFIX: [u8; 26] = [
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08,
        0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
    ];

    pub fn from_pem(pem: &[u8]) -> anyhow::Result<Self> {
        let (_, pem) = x509_parser::pem::parse_x509_pem(pem)
            .map_err(|e| anyhow::anyhow!("not a PEM file: {e}"))?;
        ensure!(
            pem.label == "PUBLIC KEY",
            "expected a PEM \"PUBLIC KEY\", found \"{}\"",
            pem.label
        );
        let der = pem.contents;
        ensure!(
            der.len() == Self::PREFIX.len() + 65 && der.starts_with(&Self::PREFIX),
            "not an ECDSA P-256 public key"
        );
        Ok(Self { der })
    }

    fn read(path: &Path) -> anyhow::Result<Self> {
        let pem = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
        Self::from_pem(&pem).with_context(|| path.display().to_string())
    }

    /// SHA-256 of the DER form: how the log names a key.
    fn id(&self) -> [u8; 32] {
        Sha256::digest(&self.der).into()
    }

    fn to_pem(&self) -> String {
        let mut out = String::from("-----BEGIN PUBLIC KEY-----\n");
        let text = B64.encode(&self.der);
        for chunk in text.as_bytes().chunks(64) {
            out.push_str(std::str::from_utf8(chunk).expect("base64 is ASCII"));
            out.push('\n');
        }
        out.push_str("-----END PUBLIC KEY-----\n");
        out
    }

    fn verifies(&self, message: &[u8], signature: &[u8]) -> bool {
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &self.der[Self::PREFIX.len()..])
            .verify(message, signature)
            .is_ok()
    }
}

/// A transparency log: where it answers, and the key it signs with.
pub struct Log {
    url: String,
    key: PublicKey,
}

impl Log {
    /// The log at `url` (Rekor if not given). Another log needs its key.
    pub fn new(url: Option<&str>, key: Option<&Path>) -> anyhow::Result<Self> {
        let url = url.unwrap_or(REKOR_URL).trim_end_matches('/').to_string();
        let key = match key {
            Some(path) => PublicKey::read(path)?,
            None if url == REKOR_URL => PublicKey::from_pem(REKOR_KEY.as_bytes())?,
            None => bail!("{url} is not the built-in log: give its public key with --log-key"),
        };
        Ok(Self { url, key })
    }

    fn http() -> anyhow::Result<reqwest::blocking::Client> {
        // Both `ring` and `aws-lc-rs` are in the tree, so rustls must be told.
        let _ = rustls::crypto::ring::default_provider().install_default();
        reqwest::blocking::Client::builder()
            .user_agent(concat!("sentinel-cli/", env!("CARGO_PKG_VERSION")))
            .timeout(Duration::from_secs(30))
            .build()
            .context("failed to set up the HTTP client")
    }

    fn answer(&self, sent: reqwest::Result<reqwest::blocking::Response>) -> anyhow::Result<Value> {
        let response = sent.with_context(|| format!("no answer from {}", self.url))?;
        let status = response.status();
        let text = response
            .text()
            .with_context(|| format!("the answer from {} was cut short", self.url))?;
        if !status.is_success() {
            let text: String = text.chars().take(300).collect();
            bail!("{} answered {status}: {text}", self.url);
        }
        serde_json::from_str(&text).with_context(|| format!("{} did not answer in JSON", self.url))
    }

    fn post(&self, path: &str, body: &Value) -> anyhow::Result<Value> {
        self.answer(
            Self::http()?
                .post(format!("{}/api/v1/{path}", self.url))
                .json(body)
                .send(),
        )
    }

    fn get(&self, path: &str) -> anyhow::Result<Value> {
        self.answer(
            Self::http()?
                .get(format!("{}/api/v1/{path}", self.url))
                .send(),
        )
    }

    /// Enters a signed hash. The entry returned is not yet checked.
    fn submit(&self, hash: &str, signature: &[u8], key: &PublicKey) -> anyhow::Result<Entry> {
        let entry = one_entry(self.post(
            "log/entries",
            &json!({
                "apiVersion": "0.0.1",
                "kind": "hashedrekord",
                "spec": {
                    "data": { "hash": { "algorithm": "sha256", "value": hash } },
                    "signature": {
                        "content": B64.encode(signature),
                        "publicKey": { "content": B64.encode(key.to_pem()) },
                    },
                },
            }),
        )?)?;
        if entry.verification.inclusion_proof.is_some() {
            return Ok(entry);
        }
        // Some versions answer before the proof exists; it can be asked for.
        one_entry(self.get(&format!("log/entries/{}", entry.uuid))?)
    }

    /// Every entry the log's search finds for `key`. Not yet checked.
    fn search(&self, key: &PublicKey) -> anyhow::Result<Vec<Entry>> {
        let found = self.post(
            "index/retrieve",
            &json!({ "publicKey": { "format": "x509", "content": B64.encode(key.to_pem()) } }),
        )?;
        let mut uuids: Vec<String> =
            serde_json::from_value(found).context("the log's search answer is not a list")?;
        uuids.sort();
        uuids.dedup();
        let mut entries = Vec::new();
        for batch in uuids.chunks(FETCH_BATCH) {
            let answer = self.post("log/entries/retrieve", &json!({ "entryUUIDs": batch }))?;
            let answer = answer
                .as_array()
                .context("the log's answer is not a list")?;
            ensure!(
                answer.len() == batch.len(),
                "the log's search named {} entries, but it returned only {}",
                batch.len(),
                answer.len()
            );
            for item in answer {
                entries.push(one_entry(item.clone())?);
            }
        }
        Ok(entries)
    }
}

/// A log entry, with what proves it is in the log.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Entry {
    #[serde(default)]
    uuid: String,
    body: String,
    integrated_time: i64,
    #[serde(rename = "logID")]
    log_id: String,
    log_index: u64,
    verification: Verification,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Verification {
    signed_entry_timestamp: String,
    inclusion_proof: Option<InclusionProof>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct InclusionProof {
    log_index: u64,
    tree_size: u64,
    root_hash: String,
    hashes: Vec<String>,
    checkpoint: String,
}

/// The log answers `{ "<uuid>": { entry } }`.
fn one_entry(answer: Value) -> anyhow::Result<Entry> {
    let map: BTreeMap<String, Entry> =
        serde_json::from_value(answer).context("the log's answer is not in the expected form")?;
    ensure!(
        map.len() == 1,
        "the log answered with {} entries, not one",
        map.len()
    );
    let (uuid, mut entry) = map.into_iter().next().expect("one entry");
    entry.uuid = uuid;
    Ok(entry)
}

fn unhex32(text: &str) -> anyhow::Result<[u8; 32]> {
    ensure!(
        text.len() == 64 && text.bytes().all(|b| b.is_ascii_hexdigit()),
        "{text:?} is not a SHA-256 in hex"
    );
    let mut out = [0; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[2 * i..2 * i + 2], 16)?;
    }
    Ok(out)
}

fn leaf_hash(body: &[u8]) -> [u8; 32] {
    Sha256::new()
        .chain_update([0])
        .chain_update(body)
        .finalize()
        .into()
}

fn node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    Sha256::new()
        .chain_update([1])
        .chain_update(left)
        .chain_update(right)
        .finalize()
        .into()
}

/// The root an inclusion proof leads to (RFC 9162, 2.1.3.2), or `None` when
/// the proof does not fit a tree of `size` leaves.
fn root_from_proof(leaf: [u8; 32], index: u64, size: u64, proof: &[[u8; 32]]) -> Option<[u8; 32]> {
    if index >= size {
        return None;
    }
    let (mut at, mut last, mut hash) = (index, size - 1, leaf);
    for sibling in proof {
        if last == 0 {
            return None;
        }
        if at & 1 == 1 || at == last {
            hash = node_hash(sibling, &hash);
            while at & 1 == 0 && at != 0 {
                at >>= 1;
                last >>= 1;
            }
        } else {
            hash = node_hash(&hash, sibling);
        }
        at >>= 1;
        last >>= 1;
    }
    (last == 0).then_some(hash)
}

/// Checks the log's signature on a tree head (a signed note: the text, an
/// empty line, then signatures) and returns the size and root it states.
fn verify_tree_head(note: &str, key: &PublicKey) -> anyhow::Result<(u64, [u8; 32])> {
    let (text, signatures) = note
        .split_once("\n\n")
        .context("the log's tree head is not a signed note")?;
    let text = format!("{text}\n");
    let signed = signatures.lines().any(|line| {
        line.strip_prefix("\u{2014} ")
            .and_then(|rest| rest.rsplit_once(' '))
            .and_then(|(_, sig)| B64.decode(sig).ok())
            .is_some_and(|sig| {
                sig.len() > 4
                    && sig[..4] == key.id()[..4]
                    && key.verifies(text.as_bytes(), &sig[4..])
            })
    });
    ensure!(
        signed,
        "the log's tree head is not signed with the log's key"
    );
    let mut lines = text.lines().skip(1);
    let size = lines
        .next()
        .and_then(|l| l.parse().ok())
        .context("the log's tree head states no size")?;
    let root = lines
        .next()
        .and_then(|l| B64.decode(l).ok())
        .and_then(|r| r.try_into().ok())
        .context("the log's tree head states no root")?;
    Ok((size, root))
}

impl Entry {
    /// Checks that the log holds this entry: the log's signature on the entry
    /// and its time, and a proof that leads from the entry to a tree head the
    /// log signed. Returns the entry's body.
    fn verify_in_log(&self, log: &PublicKey) -> anyhow::Result<Vec<u8>> {
        ensure!(
            self.log_id == hex(&log.id()),
            "the entry is from another log (key {})",
            self.log_id
        );
        let body = B64
            .decode(&self.body)
            .context("the entry's body is not base64")?;
        // The canonical JSON the log signs. Neither string needs escaping: one
        // is base64 and the other hex, both checked above.
        let promise = format!(
            r#"{{"body":"{}","integratedTime":{},"logID":"{}","logIndex":{}}}"#,
            self.body, self.integrated_time, self.log_id, self.log_index
        );
        let signature = B64
            .decode(&self.verification.signed_entry_timestamp)
            .context("the entry's signature is not base64")?;
        ensure!(
            log.verifies(promise.as_bytes(), &signature),
            "the log's signature on the entry and its time does not verify"
        );
        let proof = self
            .verification
            .inclusion_proof
            .as_ref()
            .context("the entry has no inclusion proof")?;
        let hashes = proof
            .hashes
            .iter()
            .map(|h| unhex32(h))
            .collect::<anyhow::Result<Vec<_>>>()?;
        let (size, root) = verify_tree_head(&proof.checkpoint, log)?;
        ensure!(
            size == proof.tree_size && root == unhex32(&proof.root_hash)?,
            "the inclusion proof is for another tree than the log signed"
        );
        ensure!(
            root_from_proof(leaf_hash(&body), proof.log_index, size, &hashes) == Some(root),
            "the inclusion proof does not lead to the tree the log signed"
        );
        Ok(body)
    }

    /// Checks that the log holds this entry (as above) and that the entry is a
    /// signed hash. Returns what it says.
    fn verify(&self, log: &PublicKey) -> anyhow::Result<Published> {
        let body: Value = serde_json::from_slice(&self.verify_in_log(log)?)
            .context("the entry's body is not JSON")?;
        let text = |path: &str| body.pointer(path).and_then(Value::as_str);
        ensure!(
            text("/kind") == Some("hashedrekord")
                && text("/spec/data/hash/algorithm") == Some("sha256"),
            "the entry is not a signed SHA-256 (kind {})",
            body["kind"]
        );
        let decode = |path: &str| {
            text(path)
                .and_then(|t| B64.decode(t).ok())
                .with_context(|| format!("the entry has no {path}"))
        };
        Ok(Published {
            hash: text("/spec/data/hash/value")
                .context("the entry names no hash")?
                .to_string(),
            signature: decode("/spec/signature/content")?,
            key: PublicKey::from_pem(&decode("/spec/signature/publicKey/content")?)
                .context("the entry's public key")?,
        })
    }

    fn time(&self) -> String {
        Timestamp::from_unix_timestamp_nanos(i128::from(self.integrated_time) * 1_000_000_000)
            .map_or_else(|| self.integrated_time.to_string(), |t| t.to_rfc3339())
    }
}

/// What a verified entry says.
#[derive(Debug)]
struct Published {
    hash: String,
    signature: Vec<u8>,
    key: PublicKey,
}

/// `audit log-key`: makes a signing key for publishing (`<out>`) and its
/// public half (`<out>.pub`).
pub fn create_key(out: &Path) -> anyhow::Result<PathBuf> {
    let public = with_suffix(out, ".pub");
    ensure!(
        !public.exists(),
        "{} already exists; refusing to overwrite",
        public.display()
    );
    let key = rcgen::KeyPair::generate()?;
    write_new(out, &key.serialize_pem(), true)?;
    write_new(&public, &key.public_key_pem(), false)?;
    Ok(public)
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(suffix);
    PathBuf::from(name)
}

/// Where receipts go when no file is named: beside the checkpoint file.
pub fn default_receipts(checkpoints: &Path) -> PathBuf {
    with_suffix(checkpoints, ".receipts")
}

/// The receipts file: one log entry a line.
fn read_receipts(path: &Path) -> anyhow::Result<Vec<Entry>> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e).with_context(|| format!("failed to read {}", path.display())),
    };
    ensure!(
        text.is_empty() || text.ends_with('\n'),
        "{} does not end with a complete line: it was cut short, or is being written",
        path.display()
    );
    text.lines()
        .enumerate()
        .map(|(i, line)| {
            serde_json::from_str(line)
                .with_context(|| format!("line {} of {} is not a receipt", i + 1, path.display()))
        })
        .collect()
}

/// One checkpoint found in the log.
#[derive(Debug, PartialEq, Eq)]
pub struct Found {
    /// Its line in the checkpoint file, counted from 1.
    pub line: usize,
    pub taken_at: String,
    /// When the log took it in, by the log's clock.
    pub logged_at: String,
    pub log_index: u64,
}

/// The lines of a checkpoint file, by hash.
struct Lines {
    lines: Vec<(crate::audit::Checkpoint, String)>,
    by_hash: BTreeMap<String, usize>,
}

impl Lines {
    fn read(path: &Path) -> anyhow::Result<Self> {
        let lines = checkpoint_lines(path)?;
        ensure!(!lines.is_empty(), "{} holds no checkpoint", path.display());
        let by_hash = lines
            .iter()
            .enumerate()
            .map(|(i, (_, line))| (line_hash(line), i))
            .collect();
        Ok(Self { lines, by_hash })
    }

    /// Checks an entry whole: it is in the log, one of `keys` signed it, and
    /// it names a line this file still has.
    fn check(&self, entry: &Entry, log: &PublicKey, keys: &[PublicKey]) -> anyhow::Result<Found> {
        let published = entry
            .verify(log)
            .with_context(|| format!("log entry {}", entry.log_index))?;
        ensure!(
            keys.contains(&published.key),
            "log entry {} was signed with another key",
            entry.log_index
        );
        let Some(&at) = self.by_hash.get(&published.hash) else {
            bail!(
                "a checkpoint published on {} (log entry {}, hash {}) is not in the checkpoint file: the file was cut back or replaced after it",
                entry.time(),
                entry.log_index,
                published.hash
            );
        };
        let (checkpoint, line) = &self.lines[at];
        ensure!(
            published
                .key
                .verifies(line.as_bytes(), &published.signature),
            "log entry {} holds a signature that does not verify",
            entry.log_index
        );
        Ok(Found {
            line: at + 1,
            taken_at: checkpoint.taken_at.clone(),
            logged_at: entry.time(),
            log_index: entry.log_index,
        })
    }
}

/// What `publish` did.
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    Published(Found),
    /// The newest checkpoint was published before; nothing was sent.
    Already(Found),
}

/// `audit publish`: enters the newest checkpoint in the log, checks the log's
/// answer, and appends it to the receipts file.
pub fn publish(
    checkpoints: &Path,
    key: &Path,
    receipts: &Path,
    log: &Log,
) -> anyhow::Result<Outcome> {
    let lines = Lines::read(checkpoints)?;
    let pem = std::fs::read_to_string(key).with_context(|| format!("reading {}", key.display()))?;
    let pair = rcgen::KeyPair::from_pem(&pem)
        .with_context(|| format!("{} is not a private key", key.display()))?;
    let public = PublicKey::from_pem(pair.public_key_pem().as_bytes())
        .with_context(|| key.display().to_string())?;
    let rng = SystemRandom::new();
    let signer =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &pair.serialize_der(), &rng)
            .map_err(|e| anyhow::anyhow!("{} cannot sign: {e}", key.display()))?;

    // A file that no longer holds what was published is not published further:
    // that would make the shortened file look like the continuation.
    let newest = lines.lines.len();
    for receipt in read_receipts(receipts)? {
        let published = receipt
            .verify(&log.key)
            .with_context(|| format!("a receipt in {}", receipts.display()))?;
        // The key may have been changed since; the file must not have been.
        let found = lines
            .check(&receipt, &log.key, &[published.key])
            .with_context(|| format!("a receipt in {}", receipts.display()))?;
        if found.line == newest {
            return Ok(Outcome::Already(found));
        }
    }

    let line = &lines.lines[newest - 1].1;
    let signature = signer
        .sign(&rng, line.as_bytes())
        .map_err(|_| anyhow::anyhow!("signing failed"))?;
    // Open the receipts first: an entry cannot be taken back once it is in.
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(receipts)
        .with_context(|| format!("failed to open {}", receipts.display()))?;
    let entry = log.submit(&line_hash(line), signature.as_ref(), &public)?;
    let found = lines
        .check(&entry, &log.key, &[public])
        .context("the log's answer does not verify, so no receipt was kept")?;
    ensure!(
        found.line == newest,
        "the log answered with the entry of checkpoint {}, not {newest}; no receipt was kept",
        found.line
    );
    let receipt = serde_json::to_string(&entry).expect("an entry always serializes");
    file.write_all(format!("{receipt}\n").as_bytes())
        .and_then(|()| file.sync_all())
        .with_context(|| {
            format!(
                "checkpoint {newest} is in the log (entry {}), but its receipt could not be written to {}",
                found.log_index,
                receipts.display()
            )
        })?;
    Ok(Outcome::Published(found))
}

/// What `check_published` found.
#[derive(Debug, PartialEq, Eq)]
pub struct PublishedReport {
    /// One per published line, the earliest entry of each, by line.
    pub found: Vec<Found>,
    /// Lines in the checkpoint file.
    pub checkpoints: usize,
    /// Entries the log's search returned (`None` when it was not asked).
    pub searched: Option<usize>,
    /// Receipts the log's search did not return.
    pub not_found_by_search: usize,
}

/// `audit check-published`: checks every receipt (and, if `online`, every
/// entry the log has for the keys) against the checkpoint file.
pub fn check_published(
    checkpoints: &Path,
    keys: &[PathBuf],
    receipts: &Path,
    log: &Log,
    online: bool,
) -> anyhow::Result<PublishedReport> {
    let lines = Lines::read(checkpoints)?;
    let keys = keys
        .iter()
        .map(|k| PublicKey::read(k))
        .collect::<anyhow::Result<Vec<_>>>()?;
    let mut found: BTreeMap<usize, Found> = BTreeMap::new();
    let mut keep = |new: Found, time: i64, times: &mut BTreeMap<usize, i64>| {
        if times.get(&new.line).is_none_or(|&t| time < t) {
            times.insert(new.line, time);
            found.insert(new.line, new);
        }
    };
    let mut times = BTreeMap::new();
    let receipt_entries = read_receipts(receipts)?;
    for receipt in &receipt_entries {
        let f = lines
            .check(receipt, &log.key, &keys)
            .with_context(|| format!("a receipt in {}", receipts.display()))?;
        keep(f, receipt.integrated_time, &mut times);
    }
    let mut searched = None;
    let mut not_found_by_search = 0;
    if online {
        let mut seen = Vec::new();
        for key in &keys {
            for entry in log.search(key)? {
                let f = lines
                    .check(&entry, &log.key, &keys)
                    .context("found by searching the log")?;
                keep(f, entry.integrated_time, &mut times);
                seen.push(entry.log_index);
            }
        }
        searched = Some(seen.len());
        not_found_by_search = receipt_entries
            .iter()
            .filter(|r| !seen.contains(&r.log_index))
            .count();
    }
    ensure!(
        !found.is_empty(),
        "nothing published was found: there is no receipt in {}{}",
        receipts.display(),
        if online {
            ", and the log's search knows no entry for this key"
        } else {
            " (--online also asks the log)"
        }
    );
    Ok(PublishedReport {
        found: found.into_values().collect(),
        checkpoints: lines.lines.len(),
        searched,
        not_found_by_search,
    })
}

#[cfg(test)]
#[path = "translog_tests.rs"]
mod tests;
