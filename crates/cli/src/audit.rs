//! Audit logs seen from outside the cluster (phase 54).
//!
//! The cluster holds every node's latest audit anchor (phase 47), so one node
//! cannot cut its own log without the others noticing. A whole cluster can:
//! whoever controls every node can rewrite every log and every anchor
//! together. Two things here close that from the outside:
//!
//! * **Checkpoints.** `audit checkpoint` copies the anchors a node holds into a
//!   file kept away from the cluster (a git repository, a write-once bucket,
//!   a ticket). Each line names the line before it by hash, so lines cannot be
//!   changed or removed from the middle without it showing. `verify
//!   --checkpoints` then checks a log against every checkpoint of its chain:
//!   a log rewritten after a checkpoint no longer has the entry the checkpoint
//!   names, at the position it names.
//! * **One merged view.** `audit merge` verifies each node's log, checks it
//!   against the checkpoints if given, and writes all entries as one stream in
//!   time order, each with the node it came from and its place in that chain.
//!
//! Logs are read one entry at a time, their archived parts (phase 63)
//! included, so how long they are does not matter for memory.
//!
//! What a checkpoint cannot show: changes made before it was taken, and
//! entries cut off since the newest one. How often to take one is the
//! operator's choice: the last checkpoint bounds what can go unnoticed.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use sentinel_audit::{AuditChain, AuditEntry, AuditError, LogReader, Timestamp, parse_log};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

/// One node's audit tip, as `GET /sys/audit-anchors` gives it (hex hashes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Anchor {
    pub node: u64,
    pub genesis: String,
    pub length: u64,
    pub tip: String,
}

/// One line of a checkpoint file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Checkpoint {
    /// When the checkpoint was taken, by the clock of the machine taking it.
    pub taken_at: String,
    /// The node the anchors were read from.
    pub from_node: u64,
    pub anchors: Vec<Anchor>,
    /// SHA-256 of the previous line, in hex (64 zeros on the first line).
    pub prev: String,
}

const NO_PREVIOUS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub(crate) fn line_hash(line: &str) -> String {
    hex(&Sha256::digest(line.as_bytes()))
}

/// The anchors in a `GET /sys/audit-anchors` answer. Refuses an answer from
/// a node that reports an anchor mismatch: its own log does not agree with
/// what the cluster holds, which is a thing to look into, not to record.
pub fn anchors_from_response(body: &Value) -> anyhow::Result<(u64, Vec<Anchor>)> {
    if let Some(why) = body.get("mismatch").and_then(Value::as_str) {
        bail!("the node reports an audit anchor mismatch, so no checkpoint was taken: {why}");
    }
    let node = body
        .get("node")
        .and_then(Value::as_u64)
        .context("the answer names no node")?;
    let anchors: Vec<Anchor> = serde_json::from_value(
        body.get("anchors")
            .cloned()
            .context("the answer holds no anchors")?,
    )
    .context("the anchors in the answer are not in the expected form")?;
    for a in &anchors {
        if a.genesis.len() != 64 || a.tip.len() != 64 || a.length == 0 {
            bail!("node {}'s anchor is not in the expected form", a.node);
        }
    }
    Ok((node, anchors))
}

/// Reads and checks a checkpoint file (see [`checkpoint_lines`]). Returns the
/// checkpoints and the hash of the last line.
pub fn read_checkpoints(path: &Path) -> anyhow::Result<(Vec<Checkpoint>, String)> {
    let lines = checkpoint_lines(path)?;
    let last = lines
        .last()
        .map_or_else(|| NO_PREVIOUS.into(), |(_, line)| line_hash(line));
    Ok((lines.into_iter().map(|(cp, _)| cp).collect(), last))
}

/// Reads and checks a checkpoint file: every line parses, and names the line
/// before it. Returns each checkpoint with its line as written. A file that
/// does not exist holds none.
pub(crate) fn checkpoint_lines(path: &Path) -> anyhow::Result<Vec<(Checkpoint, String)>> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(Vec::new());
        }
        Err(e) => return Err(e).with_context(|| format!("failed to read {}", path.display())),
    };
    if !text.is_empty() && !text.ends_with('\n') {
        bail!(
            "{} does not end with a complete line: it was cut short, or is being written",
            path.display()
        );
    }
    let mut prev = NO_PREVIOUS.to_string();
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let n = i + 1;
        let cp: Checkpoint = serde_json::from_str(line)
            .with_context(|| format!("line {n} of {} is not a checkpoint", path.display()))?;
        if cp.prev != prev {
            bail!(
                "line {n} of {} does not follow the line before it: a line was changed, removed or inserted",
                path.display()
            );
        }
        prev = line_hash(line);
        out.push((cp, line.to_string()));
    }
    Ok(out)
}

/// Appends a checkpoint of `anchors` to the file at `path`, after checking
/// the lines already there. Returns the new line's hash: keep it somewhere
/// else too, and the file cannot be cut back without it showing.
pub fn append_checkpoint(
    path: &Path,
    from_node: u64,
    anchors: Vec<Anchor>,
) -> anyhow::Result<(Checkpoint, String)> {
    let (_, prev) = read_checkpoints(path)?;
    let cp = Checkpoint {
        taken_at: Timestamp::now().to_rfc3339(),
        from_node,
        anchors,
        prev,
    };
    let line = serde_json::to_string(&cp).expect("a checkpoint always serializes");
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .with_context(|| format!("failed to open {}", path.display()))?;
    file.write_all(format!("{line}\n").as_bytes())
        .and_then(|()| file.sync_all())
        .with_context(|| format!("failed to write {}", path.display()))?;
    Ok((cp, line_hash(&line)))
}

/// What checking a log against checkpoints found.
#[derive(Debug, PartialEq, Eq)]
pub struct CheckpointReport {
    /// How many anchors of this chain the checkpoints hold (all of them agree).
    pub matched: usize,
    /// The longest of them: the log is known to be complete up to here.
    pub covered_through: u64,
}

/// Checks a verified chain against every anchor of it in the checkpoints:
/// the log must reach that length and have that entry there. `node`, if
/// given, also requires that an anchor names the chain as that node's.
pub fn check_against(
    log: &Facts,
    checkpoints: &[Checkpoint],
    node: Option<u64>,
) -> anyhow::Result<CheckpointReport> {
    let Some(first) = log.genesis else {
        bail!("the log is empty, so no checkpoint can be checked against it");
    };
    let genesis = hex(&first);
    let mut matched = 0;
    let mut covered_through = 0;
    let mut named = false;
    for (i, cp) in checkpoints.iter().enumerate() {
        for a in cp.anchors.iter().filter(|a| a.genesis == genesis) {
            if node.is_some_and(|n| n != a.node) {
                bail!(
                    "checkpoint {} (taken {}) holds this log as node {}'s, not node {}'s",
                    i + 1,
                    cp.taken_at,
                    a.node,
                    node.unwrap_or_default()
                );
            }
            named = true;
            if a.length > log.entries {
                bail!(
                    "checkpoint {} (taken {}) saw {} entries in this log, but it has {}: entries were removed from the end",
                    i + 1,
                    cp.taken_at,
                    a.length,
                    log.entries
                );
            }
            if log.hash_at(a.length - 1).map(|h| hex(&h)) != Some(a.tip.clone()) {
                bail!(
                    "checkpoint {} (taken {}) names another entry {} than this log has: the log was rewritten after it",
                    i + 1,
                    cp.taken_at,
                    a.length - 1
                );
            }
            matched += 1;
            covered_through = covered_through.max(a.length);
        }
    }
    if !named {
        bail!(
            "no checkpoint holds this log (first entry {}): it is not a log the cluster anchored, or it started after the newest checkpoint",
            &genesis[..16]
        );
    }
    Ok(CheckpointReport {
        matched,
        covered_through,
    })
}

/// What one pass over a verified log keeps of it.
#[derive(Debug, Default)]
pub struct Facts {
    pub entries: u64,
    pub genesis: Option<[u8; 32]>,
    pub tip: [u8; 32],
    /// The final record was cut short, and left out.
    pub torn_tail: bool,
    /// The hashes at the positions that were asked for.
    hashes: BTreeMap<u64, [u8; 32]>,
}

impl Facts {
    fn hash_at(&self, index: u64) -> Option<[u8; 32]> {
        self.hashes.get(&index).copied()
    }
}

/// The positions in a log that the checkpoints name.
pub fn positions(checkpoints: &[Checkpoint]) -> BTreeSet<u64> {
    let anchors = checkpoints.iter().flat_map(|cp| &cp.anchors);
    anchors.filter_map(|a| a.length.checked_sub(1)).collect()
}

/// A log's entries in order, each verified as it is read.
enum Entries {
    File(Box<LogReader>),
    /// An export as one JSON array, verified as a whole.
    Export(std::vec::IntoIter<AuditEntry>),
}

impl Entries {
    fn open(path: &Path) -> anyhow::Result<Self> {
        let failed = || format!("failed to read {}", path.display());
        if path.exists() {
            let file = std::fs::File::open(path).with_context(failed)?;
            let first = std::io::BufReader::new(file)
                .bytes()
                .find(|b| !b.as_ref().is_ok_and(u8::is_ascii_whitespace));
            if first.transpose().with_context(failed)? == Some(b'[') {
                let raw = std::fs::read_to_string(path).with_context(failed)?;
                let parsed = parse_log(&raw).map_err(|e| explain(path, e))?;
                let chain = AuditChain::from_entries(parsed.entries);
                chain.verify().map_err(|e| explain(path, e))?;
                return Ok(Self::Export(chain.entries().to_vec().into_iter()));
            }
        }
        LogReader::open(path)
            .map(|reader| Self::File(Box::new(reader)))
            .map_err(|e| explain(path, e))
    }

    fn next(&mut self, path: &Path) -> anyhow::Result<Option<AuditEntry>> {
        match self {
            Self::File(reader) => reader.next().transpose().map_err(|e| explain(path, e)),
            Self::Export(entries) => Ok(entries.next()),
        }
    }

    fn torn_tail(&self) -> bool {
        matches!(self, Self::File(reader) if reader.torn_tail())
    }
}

fn explain(path: &Path, e: AuditError) -> anyhow::Error {
    let path = path.display();
    match e {
        AuditError::Io(e) => anyhow::anyhow!("failed to read the log: {e}"),
        AuditError::Malformed { .. } => {
            anyhow::anyhow!("failed to parse {path} as an audit log: {e}")
        }
        e => anyhow::anyhow!("{path}: chain INTEGRITY VIOLATION: {e}"),
    }
}

/// Reads and verifies the log at `path` from its first entry to its last, the
/// archived ones included, and remembers the hashes at `positions`.
pub fn read_facts(path: &Path, positions: &BTreeSet<u64>) -> anyhow::Result<Facts> {
    let mut entries = Entries::open(path)?;
    let mut facts = Facts::default();
    while let Some(entry) = entries.next(path)? {
        facts.genesis.get_or_insert(entry.hash);
        facts.entries = entry.index + 1;
        facts.tip = entry.hash;
        if positions.contains(&entry.index) {
            facts.hashes.insert(entry.index, entry.hash);
        }
    }
    facts.torn_tail = entries.torn_tail();
    Ok(facts)
}

/// One entry of the merged view.
#[derive(Debug, Serialize)]
pub struct MergedEntry {
    pub node: u64,
    pub index: u64,
    pub timestamp: String,
    pub event: String,
    pub hash: String,
}

/// One log on its way into the merged view.
struct Lane {
    node: u64,
    path: PathBuf,
    entries: Entries,
    /// How many are still to come. A log in use can have grown since it was
    /// checked against the checkpoints; what is new stays out.
    left: u64,
    /// The next entry, and the latest time seen so far in this log.
    next: Option<AuditEntry>,
    high: i128,
}

impl Lane {
    fn open(node: u64, path: &Path, length: u64) -> anyhow::Result<Self> {
        let mut lane = Self {
            node,
            path: path.to_owned(),
            entries: Entries::open(path)?,
            left: length,
            next: None,
            high: i128::MIN,
        };
        lane.advance()?;
        Ok(lane)
    }

    /// Takes the next entry out and reads the one after it.
    fn advance(&mut self) -> anyhow::Result<Option<AuditEntry>> {
        let following = if self.left == 0 {
            None
        } else {
            self.left -= 1;
            let entry = self.entries.next(&self.path)?;
            if entry.is_none() {
                bail!("{} became shorter while it was read", self.path.display());
            }
            entry
        };
        if let Some(e) = &following {
            self.high = self.high.max(e.timestamp.unix_timestamp_nanos());
        }
        Ok(std::mem::replace(&mut self.next, following))
    }
}

/// Every entry of every log, ordered by time, then node. Each log's own order
/// is kept even where its clock went backwards: an entry counts as no earlier
/// than the ones before it in its log.
fn merge(
    mut lanes: Vec<Lane>,
    mut each: impl FnMut(MergedEntry) -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    while let Some(lane) = lanes
        .iter_mut()
        .filter(|l| l.next.is_some())
        .min_by_key(|l| (l.high, l.node))
    {
        if let Some(e) = lane.advance()? {
            each(MergedEntry {
                node: lane.node,
                index: e.index,
                timestamp: e.timestamp.to_rfc3339(),
                event: e.event,
                hash: hex(&e.hash),
            })?;
        }
    }
    Ok(())
}

/// `node=path` as given on the command line.
pub fn parse_log_arg(arg: &str) -> anyhow::Result<(u64, PathBuf)> {
    let (node, path) = arg
        .split_once('=')
        .with_context(|| format!("expected NODE=PATH, got {arg:?}"))?;
    let node = node
        .trim()
        .parse()
        .with_context(|| format!("{node:?} is not a node id"))?;
    Ok((node, PathBuf::from(path)))
}

/// `audit merge`: verifies every log (and checks it against the checkpoints,
/// if given), then writes the merged view as JSON lines to what `out` opens,
/// which is only asked for once every log has passed. Returns how many
/// entries it wrote.
pub fn run_merge<W: Write>(
    logs: &[(u64, PathBuf)],
    checkpoints: Option<&Path>,
    allow_torn_tail: bool,
    out: impl FnOnce() -> anyhow::Result<W>,
) -> anyhow::Result<u64> {
    if logs.is_empty() {
        bail!("give at least one log, as --log NODE=PATH");
    }
    let checkpoints = match checkpoints {
        Some(p) => Some(read_checkpoints(p)?.0),
        None => None,
    };
    let positions = positions(checkpoints.as_deref().unwrap_or_default());
    let mut lengths = BTreeMap::new();
    for (node, path) in logs {
        let facts = read_facts(path, &positions)?;
        if facts.torn_tail && !allow_torn_tail {
            bail!(
                "the final record in {} is incomplete; rerun with --allow-torn-tail if it was copied while the node was writing or after a crash",
                path.display()
            );
        }
        if let Some(cps) = &checkpoints {
            check_against(&facts, cps, Some(*node))
                .with_context(|| format!("node {node}'s log ({})", path.display()))?;
        }
        if lengths.insert(*node, facts.entries).is_some() {
            bail!("node {node} is given twice");
        }
    }
    let lanes = logs
        .iter()
        .map(|(node, path)| Lane::open(*node, path, lengths[node]))
        .collect::<anyhow::Result<Vec<_>>>()?;
    let mut out = out()?;
    let mut written = 0;
    merge(lanes, |e| {
        serde_json::to_writer(&mut out, &e)?;
        out.write_all(b"\n")?;
        written += 1;
        Ok(())
    })?;
    out.flush()?;
    Ok(written)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts(entries: &[AuditEntry]) -> Facts {
        Facts {
            entries: entries.len() as u64,
            genesis: entries.first().map(|e| e.hash),
            tip: entries.last().map(|e| e.hash).unwrap_or_default(),
            torn_tail: false,
            hashes: entries.iter().map(|e| (e.index, e.hash)).collect(),
        }
    }

    fn merge_to(
        logs: &[(u64, PathBuf)],
        checkpoints: Option<&Path>,
        out: &mut Vec<u8>,
    ) -> anyhow::Result<u64> {
        run_merge(logs, checkpoints, false, || Ok(out))
    }

    fn chain(n: usize, tag: &str) -> Vec<AuditEntry> {
        let mut c = AuditChain::new();
        for i in 0..n {
            c.append(format!("{tag} {i}"));
        }
        c.entries().to_vec()
    }

    fn anchor_of(node: u64, entries: &[AuditEntry]) -> Anchor {
        Anchor {
            node,
            genesis: hex(&entries[0].hash),
            length: entries.len() as u64,
            tip: hex(&entries.last().unwrap().hash),
        }
    }

    fn checkpoint(anchors: Vec<Anchor>) -> Checkpoint {
        Checkpoint {
            taken_at: "t".into(),
            from_node: 1,
            anchors,
            prev: NO_PREVIOUS.into(),
        }
    }

    #[test]
    fn a_log_that_grew_since_a_checkpoint_passes_and_says_how_far_it_is_covered() {
        let log = chain(10, "a");
        let cps = vec![
            checkpoint(vec![anchor_of(1, &log[..4])]),
            checkpoint(vec![anchor_of(1, &log[..7]), anchor_of(2, &chain(3, "b"))]),
        ];
        assert_eq!(
            check_against(&facts(&log), &cps, Some(1)).unwrap(),
            CheckpointReport {
                matched: 2,
                covered_through: 7
            }
        );
    }

    #[test]
    fn a_log_cut_or_rewritten_after_a_checkpoint_is_caught() {
        let log = chain(10, "a");
        let cps = vec![checkpoint(vec![anchor_of(1, &log[..7])])];
        // Cut back to before the checkpoint: the chain alone still verifies.
        let err = check_against(&facts(&log[..6]), &cps, None)
            .unwrap_err()
            .to_string();
        assert!(err.contains("removed from the end"), "{err}");
        // Cut and rebuilt to the same length, from the same first entry.
        let mut rebuilt = AuditChain::from_entries(log[..5].to_vec());
        rebuilt.append("forged 5");
        rebuilt.append("forged 6");
        rebuilt.append("forged 7");
        assert!(rebuilt.verify().is_ok());
        let err = check_against(&facts(rebuilt.entries()), &cps, None)
            .unwrap_err()
            .to_string();
        assert!(err.contains("rewritten after it"), "{err}");
        // Exactly at the checkpoint passes.
        assert!(check_against(&facts(&log[..7]), &cps, None).is_ok());
    }

    #[test]
    fn a_log_no_checkpoint_holds_or_held_for_another_node_is_refused() {
        let log = chain(5, "a");
        let other = checkpoint(vec![anchor_of(1, &chain(5, "b"))]);
        let err = check_against(&facts(&log), &[other], None)
            .unwrap_err()
            .to_string();
        assert!(err.contains("no checkpoint holds this log"), "{err}");
        let cps = vec![checkpoint(vec![anchor_of(2, &log)])];
        let err = check_against(&facts(&log), &cps, Some(1))
            .unwrap_err()
            .to_string();
        assert!(err.contains("node 2's, not node 1's"), "{err}");
        assert!(check_against(&facts(&log), &cps, Some(2)).is_ok());
        assert!(check_against(&facts(&[]), &cps, None).is_err());
    }

    #[test]
    fn checkpoint_lines_are_chained_so_a_changed_or_removed_line_shows() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("checkpoints.jsonl");
        assert!(read_checkpoints(&path).unwrap().0.is_empty());
        for n in [3, 5, 8] {
            append_checkpoint(&path, 1, vec![anchor_of(1, &chain(n, "a"))]).unwrap();
        }
        let (cps, last) = read_checkpoints(&path).unwrap();
        assert_eq!(cps.len(), 3);
        assert_eq!(cps[2].anchors[0].length, 8);
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(last, line_hash(text.lines().last().unwrap()));
        let lines: Vec<&str> = text.lines().collect();

        // Removing the middle line breaks the chain.
        std::fs::write(&path, format!("{}\n{}\n", lines[0], lines[2])).unwrap();
        let err = read_checkpoints(&path).unwrap_err().to_string();
        assert!(err.contains("line 2"), "{err}");
        // So does changing one: a smaller length, to hide a cut.
        let changed = lines[1].replace("\"length\":5", "\"length\":4");
        assert_ne!(changed, lines[1]);
        std::fs::write(&path, format!("{}\n{changed}\n{}\n", lines[0], lines[2])).unwrap();
        let err = read_checkpoints(&path).unwrap_err().to_string();
        assert!(err.contains("line 3"), "{err}");
        // A file missing only its final newline is refused: the next
        // checkpoint would otherwise be written onto the end of that line.
        std::fs::write(&path, &text[..text.len() - 1]).unwrap();
        let err = read_checkpoints(&path).unwrap_err().to_string();
        assert!(err.contains("complete line"), "{err}");
        // Appending refuses a damaged file instead of chaining onto it.
        assert!(append_checkpoint(&path, 1, vec![]).is_err());
    }

    #[test]
    fn an_answer_from_a_node_with_a_mismatch_or_a_bad_anchor_is_not_recorded() {
        let good = serde_json::json!({
            "node": 2, "mismatch": null,
            "anchors": [{"node": 1, "genesis": "a".repeat(64), "length": 3, "tip": "b".repeat(64)}],
        });
        let (node, anchors) = anchors_from_response(&good).unwrap();
        assert_eq!((node, anchors.len()), (2, 1));
        let mut bad = good.clone();
        bad["mismatch"] = "log shorter than anchored".into();
        assert!(anchors_from_response(&bad).is_err());
        let mut bad = good.clone();
        bad["anchors"][0]["tip"] = "short".into();
        assert!(anchors_from_response(&bad).is_err());
        assert!(anchors_from_response(&serde_json::json!({"node": 2})).is_err());
    }

    #[test]
    fn the_merged_view_is_in_time_order_and_keeps_each_log_in_its_own_order() {
        let at = |s: i128| Timestamp::from_unix_timestamp_nanos(s * 1_000_000_000).unwrap();
        let mk = |times: &[i128], tag: &str| {
            let mut c = AuditChain::new();
            for (i, t) in times.iter().enumerate() {
                c.append(format!("{tag} {i}"));
                let mut e = c.entries().to_vec();
                e[i].timestamp = at(*t);
                c = AuditChain::from_entries(e);
            }
            c.entries().to_vec()
        };
        let lane = |node, entries: Vec<AuditEntry>| {
            let mut lane = Lane {
                node,
                path: PathBuf::new(),
                left: entries.len() as u64,
                entries: Entries::Export(entries.into_iter()),
                next: None,
                high: i128::MIN,
            };
            lane.advance().unwrap();
            lane
        };
        // Node 2's clock steps back at its third entry.
        let lanes = vec![
            lane(2, mk(&[15, 25, 12], "two")),
            lane(1, mk(&[10, 20, 30], "one")),
        ];
        let mut order = Vec::new();
        merge(lanes, |e| {
            order.push((e.node, e.index));
            Ok(())
        })
        .unwrap();
        assert_eq!(order, vec![(1, 0), (2, 0), (1, 1), (2, 1), (2, 2), (1, 2)]);
    }

    /// A node's log with archived parts, next to a short one and an export.
    #[test]
    fn archived_parts_are_merged_and_checked_like_the_rest() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let mut log = sentinel_audit::open_log(&path, 1000).unwrap();
        for i in 0..3500 {
            let _ = log.chain.append_deferred(format!("long {i}"));
        }
        log.archive.wait_idle();
        let entries = log.chain.page(0, usize::MAX).unwrap();
        let export = dir.path().join("export.json");
        let short = chain(20, "short");
        std::fs::write(&export, serde_json::to_string_pretty(&short).unwrap()).unwrap();
        let logs = vec![(1, path.clone()), (2, export)];

        let cps = dir.path().join("cp.jsonl");
        // One anchor in an archived part, one at the end.
        for upto in [&entries[..701], &entries[..]] {
            append_checkpoint(&cps, 1, vec![anchor_of(1, upto), anchor_of(2, &short)]).unwrap();
        }
        let mut out = Vec::new();
        assert_eq!(merge_to(&logs, Some(&cps), &mut out).unwrap(), 3520);
        let mut next = BTreeMap::from([(1, 0), (2, 0)]);
        for line in String::from_utf8(out).unwrap().lines() {
            let v: Value = serde_json::from_str(line).unwrap();
            let at = next.get_mut(&v["node"].as_u64().unwrap()).unwrap();
            assert_eq!(v["index"], *at);
            *at += 1;
        }
        assert_eq!(next, BTreeMap::from([(1, 3500), (2, 20)]));

        // Another entry at an archived position than the checkpoint names.
        let mut wrong = anchor_of(1, &entries[..701]);
        wrong.tip = hex(&entries[0].hash);
        let bad = dir.path().join("bad.jsonl");
        append_checkpoint(&bad, 1, vec![wrong, anchor_of(2, &short)]).unwrap();
        let err = merge_to(&logs, Some(&bad), &mut Vec::new()).unwrap_err();
        assert!(format!("{err:#}").contains("another entry 700"), "{err:#}");

        // Without the archive the log is not whole.
        std::fs::remove_dir_all(sentinel_audit::archive_dir(&path)).unwrap();
        let mut out = Vec::new();
        let err = merge_to(&logs, None, &mut out).unwrap_err();
        assert!(format!("{err:#}").contains("are missing"), "{err:#}");
        assert!(out.is_empty());
    }

    #[test]
    fn merge_verifies_every_log_and_checks_it_against_the_checkpoints() {
        let dir = tempfile::tempdir().unwrap();
        let write = |name: &str, entries: &[AuditEntry]| {
            let p = dir.path().join(name);
            let text: String = entries
                .iter()
                .map(|e| serde_json::to_string(e).unwrap() + "\n")
                .collect();
            std::fs::write(&p, text).unwrap();
            p
        };
        let (a, b) = (chain(4, "a"), chain(3, "b"));
        let logs = vec![(1, write("1.jsonl", &a)), (2, write("2.jsonl", &b))];
        let mut out = Vec::new();
        assert_eq!(merge_to(&logs, None, &mut out).unwrap(), 7);
        let lines: Vec<Value> = String::from_utf8(out)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(lines.len(), 7);
        assert!(
            lines
                .iter()
                .all(|l| l["hash"].as_str().unwrap().len() == 64)
        );

        let cps = dir.path().join("cp.jsonl");
        append_checkpoint(&cps, 1, vec![anchor_of(1, &a), anchor_of(2, &b[..2])]).unwrap();
        assert!(merge_to(&logs, Some(&cps), &mut Vec::new()).is_ok());
        // Node 2's log cut back past its checkpoint.
        let cut = vec![(1, logs[0].1.clone()), (2, write("2cut.jsonl", &b[..1]))];
        let err = format!(
            "{:#}",
            merge_to(&cut, Some(&cps), &mut Vec::new()).unwrap_err()
        );
        assert!(
            err.contains("node 2's log") && err.contains("removed"),
            "{err}"
        );
        // Logs swapped between nodes.
        let swapped = vec![(1, logs[1].1.clone()), (2, logs[0].1.clone())];
        assert!(merge_to(&swapped, Some(&cps), &mut Vec::new()).is_err());
        // A tampered log fails before anything is written.
        let mut t = a.clone();
        t[1].event = "changed".into();
        let bad = vec![(1, write("t.jsonl", &t))];
        let mut out = Vec::new();
        assert!(merge_to(&bad, None, &mut out).is_err());
        assert!(out.is_empty());
        assert!(
            merge_to(
                &[(1, logs[0].1.clone()), (1, logs[0].1.clone())],
                None,
                &mut Vec::new()
            )
            .is_err()
        );
        assert!(parse_log_arg("3=a/b.jsonl").unwrap() == (3, PathBuf::from("a/b.jsonl")));
        assert!(parse_log_arg("x=a").is_err() && parse_log_arg("a").is_err());
    }
}
