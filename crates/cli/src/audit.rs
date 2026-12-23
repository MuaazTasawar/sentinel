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
//! What a checkpoint cannot show: changes made before it was taken, and
//! entries cut off since the newest one. How often to take one is the
//! operator's choice: the last checkpoint bounds what can go unnoticed.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use sentinel_audit::{AuditChain, AuditEntry, Timestamp, parse_log};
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
    entries: &[AuditEntry],
    checkpoints: &[Checkpoint],
    node: Option<u64>,
) -> anyhow::Result<CheckpointReport> {
    let Some(first) = entries.first() else {
        bail!("the log is empty, so no checkpoint can be checked against it");
    };
    let genesis = hex(&first.hash);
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
            let at = usize::try_from(a.length).unwrap_or(usize::MAX);
            if at > entries.len() {
                bail!(
                    "checkpoint {} (taken {}) saw {} entries in this log, but it has {}: entries were removed from the end",
                    i + 1,
                    cp.taken_at,
                    a.length,
                    entries.len()
                );
            }
            if hex(&entries[at - 1].hash) != a.tip {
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

/// Reads and verifies one node's audit log file. A torn final record (a
/// crash mid-write) is left out when `allow_torn_tail`, refused otherwise.
pub fn load_verified(path: &Path, allow_torn_tail: bool) -> anyhow::Result<Vec<AuditEntry>> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read {}", path.display()))?;
    let parsed = parse_log(&raw)
        .map_err(|e| anyhow::anyhow!("failed to parse {} as an audit log: {e}", path.display()))?;
    if parsed.torn_tail && !allow_torn_tail {
        bail!(
            "the final record in {} is incomplete; rerun with --allow-torn-tail if it was copied while the node was writing or after a crash",
            path.display()
        );
    }
    let chain = AuditChain::from_entries(parsed.entries);
    chain
        .verify()
        .map_err(|e| anyhow::anyhow!("{}: chain INTEGRITY VIOLATION: {e}", path.display()))?;
    Ok(chain.entries().to_vec())
}

/// One entry of the merged view.
#[derive(Debug, Serialize)]
pub struct MergedEntry<'a> {
    pub node: u64,
    pub index: u64,
    pub timestamp: String,
    pub event: &'a str,
    pub hash: String,
}

/// Every entry of every log, ordered by time, then node, then index. Each
/// log's own order is kept even where its clock went backwards.
pub fn merge(logs: &BTreeMap<u64, Vec<AuditEntry>>) -> Vec<MergedEntry<'_>> {
    // Sort keys use the latest time seen so far in each log, so an entry never
    // moves ahead of an earlier entry of its own log.
    let mut keyed = Vec::new();
    for (&node, entries) in logs {
        let mut high = i128::MIN;
        for e in entries {
            high = high.max(e.timestamp.unix_timestamp_nanos());
            keyed.push(((high, node, e.index), node, e));
        }
    }
    keyed.sort_by_key(|(k, _, _)| *k);
    keyed
        .into_iter()
        .map(|(_, node, e)| MergedEntry {
            node,
            index: e.index,
            timestamp: e.timestamp.to_rfc3339(),
            event: &e.event,
            hash: hex(&e.hash),
        })
        .collect()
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
/// if given), then writes the merged view as JSON lines. Returns how many
/// entries it wrote.
pub fn run_merge(
    logs: &[(u64, PathBuf)],
    checkpoints: Option<&Path>,
    allow_torn_tail: bool,
    out: &mut dyn Write,
) -> anyhow::Result<usize> {
    if logs.is_empty() {
        bail!("give at least one log, as --log NODE=PATH");
    }
    let checkpoints = match checkpoints {
        Some(p) => Some(read_checkpoints(p)?.0),
        None => None,
    };
    let mut all = BTreeMap::new();
    for (node, path) in logs {
        let entries = load_verified(path, allow_torn_tail)?;
        if let Some(cps) = &checkpoints {
            check_against(&entries, cps, Some(*node))
                .with_context(|| format!("node {node}'s log ({})", path.display()))?;
        }
        if all.insert(*node, entries).is_some() {
            bail!("node {node} is given twice");
        }
    }
    let merged = merge(&all);
    for e in &merged {
        serde_json::to_writer(&mut *out, e)?;
        out.write_all(b"\n")?;
    }
    out.flush()?;
    Ok(merged.len())
}

#[cfg(test)]
mod tests {
    use super::*;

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
            check_against(&log, &cps, Some(1)).unwrap(),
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
        let err = check_against(&log[..6], &cps, None)
            .unwrap_err()
            .to_string();
        assert!(err.contains("removed from the end"), "{err}");
        // Cut and rebuilt to the same length, from the same first entry.
        let mut rebuilt = AuditChain::from_entries(log[..5].to_vec());
        rebuilt.append("forged 5");
        rebuilt.append("forged 6");
        rebuilt.append("forged 7");
        assert!(rebuilt.verify().is_ok());
        let err = check_against(rebuilt.entries(), &cps, None)
            .unwrap_err()
            .to_string();
        assert!(err.contains("rewritten after it"), "{err}");
        // Exactly at the checkpoint passes.
        assert!(check_against(&log[..7], &cps, None).is_ok());
    }

    #[test]
    fn a_log_no_checkpoint_holds_or_held_for_another_node_is_refused() {
        let log = chain(5, "a");
        let other = checkpoint(vec![anchor_of(1, &chain(5, "b"))]);
        let err = check_against(&log, &[other], None).unwrap_err().to_string();
        assert!(err.contains("no checkpoint holds this log"), "{err}");
        let cps = vec![checkpoint(vec![anchor_of(2, &log)])];
        let err = check_against(&log, &cps, Some(1)).unwrap_err().to_string();
        assert!(err.contains("node 2's, not node 1's"), "{err}");
        assert!(check_against(&log, &cps, Some(2)).is_ok());
        assert!(check_against(&[], &cps, None).is_err());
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
        let mut logs = BTreeMap::new();
        // Node 2's clock steps back at its third entry.
        logs.insert(1, mk(&[10, 20, 30], "one"));
        logs.insert(2, mk(&[15, 25, 12], "two"));
        let order: Vec<(u64, u64)> = merge(&logs).iter().map(|e| (e.node, e.index)).collect();
        assert_eq!(order, vec![(1, 0), (2, 0), (1, 1), (2, 1), (2, 2), (1, 2)]);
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
        assert_eq!(run_merge(&logs, None, false, &mut out).unwrap(), 7);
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
        assert!(run_merge(&logs, Some(&cps), false, &mut Vec::new()).is_ok());
        // Node 2's log cut back past its checkpoint.
        let cut = vec![(1, logs[0].1.clone()), (2, write("2cut.jsonl", &b[..1]))];
        let err = format!(
            "{:#}",
            run_merge(&cut, Some(&cps), false, &mut Vec::new()).unwrap_err()
        );
        assert!(
            err.contains("node 2's log") && err.contains("removed"),
            "{err}"
        );
        // Logs swapped between nodes.
        let swapped = vec![(1, logs[1].1.clone()), (2, logs[0].1.clone())];
        assert!(run_merge(&swapped, Some(&cps), false, &mut Vec::new()).is_err());
        // A tampered log fails before anything is written.
        let mut t = a.clone();
        t[1].event = "changed".into();
        let bad = vec![(1, write("t.jsonl", &t))];
        let mut out = Vec::new();
        assert!(run_merge(&bad, None, false, &mut out).is_err());
        assert!(out.is_empty());
        assert!(
            run_merge(
                &[(1, logs[0].1.clone()), (1, logs[0].1.clone())],
                None,
                false,
                &mut Vec::new()
            )
            .is_err()
        );
        assert!(parse_log_arg("3=a/b.jsonl").unwrap() == (3, PathBuf::from("a/b.jsonl")));
        assert!(parse_log_arg("x=a").is_err() && parse_log_arg("a").is_err());
    }
}
