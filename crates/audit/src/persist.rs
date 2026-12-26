//! Durable storage for the audit chain: an append-only JSON-lines file, one
//! [`AuditEntry`] per line, fsync'd as each entry is appended.
//!
//! Crash behaviour: a process killed mid-write can leave a final line that is
//! incomplete. [`open_persistent`] recognises exactly that case (an
//! unterminated, unparseable *last* line), cuts it off, and reports that it
//! did so. A bad line anywhere else is corruption or tampering and is refused.
//!
//! What this does and does not prove: the hash chain makes any alteration,
//! insertion or deletion *inside* the log detectable. It cannot, by itself,
//! reveal that the newest entries were chopped off the end; for that, compare
//! the tip hash against a value recorded elsewhere (the dashboard shows it,
//! and `sentinel-cli verify --expect-tip` checks it).

use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::chain::KEEP;
use crate::{
    AuditChain, AuditEntry, AuditError, AuditSink, GENESIS_HASH, GroupSync, verify_extends,
};

/// A log parsed from text, plus where the trustworthy part ends.
#[derive(Debug)]
pub struct ParsedLog {
    pub entries: Vec<AuditEntry>,
    /// The final line was incomplete (typically a crash mid-write) and was ignored.
    pub torn_tail: bool,
    /// Number of bytes of the input that are complete, valid records.
    pub good_len: usize,
}

/// Parses either format the project has used: a pretty-printed JSON array
/// (the original export format) or JSON lines (what the node writes).
pub fn parse_log(text: &str) -> Result<ParsedLog, AuditError> {
    if text.trim_start().starts_with('[') {
        let entries: Vec<AuditEntry> =
            serde_json::from_str(text).map_err(|e| AuditError::Malformed {
                line: 1,
                reason: e.to_string(),
            })?;
        return Ok(ParsedLog {
            entries,
            torn_tail: false,
            good_len: text.len(),
        });
    }

    let mut entries = Vec::new();
    let mut good_len = 0usize;
    let mut offset = 0usize;
    let segments: Vec<&str> = text.split_inclusive('\n').collect();
    let last = segments.len().saturating_sub(1);
    for (i, segment) in segments.iter().enumerate() {
        let terminated = segment.ends_with('\n');
        let trimmed = segment.trim();
        offset += segment.len();
        if trimmed.is_empty() {
            if terminated {
                good_len = offset;
            }
            continue;
        }
        match serde_json::from_str::<AuditEntry>(trimmed) {
            Ok(entry) => {
                entries.push(entry);
                good_len = offset;
            }
            Err(_) if i == last && !terminated => {
                return Ok(ParsedLog {
                    entries,
                    torn_tail: true,
                    good_len,
                });
            }
            Err(e) => {
                return Err(AuditError::Malformed {
                    line: i + 1,
                    reason: e.to_string(),
                });
            }
        }
    }
    Ok(ParsedLog {
        entries,
        torn_tail: false,
        good_len,
    })
}

/// One position is remembered for this many entries.
const STEP: u64 = 256;

/// What has to be known of a JSON-lines log to extend it and to find any
/// entry in it, without holding the entries: 8 bytes for every 256 of them.
#[derive(Debug, Clone, Default)]
pub struct LogIndex {
    /// Where entry 0, 256, 512... begins in the file.
    marks: Vec<u64>,
    len: u64,
    /// The size of the file up to the end of the last entry.
    bytes: u64,
    genesis: Option<[u8; 32]>,
    tip: Option<[u8; 32]>,
}

impl LogIndex {
    /// How many entries the log has.
    pub fn len(&self) -> u64 {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The hash of the first entry.
    pub fn genesis(&self) -> Option<[u8; 32]> {
        self.genesis
    }

    /// The hash of the last entry ([`GENESIS_HASH`] for an empty log).
    pub fn tip(&self) -> [u8; 32] {
        self.tip.unwrap_or(GENESIS_HASH)
    }

    /// Records that `entry` was added to the file as a line of `line_len`
    /// bytes, its newline included.
    pub fn added(&mut self, entry: &AuditEntry, line_len: u64) {
        if self.len.is_multiple_of(STEP) {
            self.marks.push(self.bytes);
        }
        self.genesis.get_or_insert(entry.hash);
        self.tip = Some(entry.hash);
        self.len += 1;
        self.bytes += line_len;
    }

    /// Reads up to `max` entries starting with entry `from` out of the log at
    /// `path`. They are parsed, not verified; an entry that is not where it
    /// was written is an error.
    pub fn read(&self, path: &Path, from: u64, max: usize) -> Result<Vec<AuditEntry>, AuditError> {
        let end = self.len.min(from.saturating_add(max as u64));
        if from >= end {
            return Ok(Vec::new());
        }
        let io = |e: std::io::Error| AuditError::Io(format!("{}: {e}", path.display()));
        let mut file = File::open(path).map_err(io)?;
        file.seek(SeekFrom::Start(self.marks[(from / STEP) as usize]))
            .map_err(io)?;
        let mut reader = BufReader::new(file);
        let mut line = Vec::new();
        let mut at = from - from % STEP;
        let mut out = Vec::with_capacity((end - from) as usize);
        while at < end {
            line.clear();
            if reader.read_until(b'\n', &mut line).map_err(io)? == 0 {
                return Err(AuditError::Io(format!(
                    "{}: the file ends before entry {at}",
                    path.display()
                )));
            }
            if line.trim_ascii().is_empty() {
                continue;
            }
            if at >= from {
                let entry: AuditEntry =
                    serde_json::from_slice(&line).map_err(|e| AuditError::Malformed {
                        line: at as usize + 1,
                        reason: e.to_string(),
                    })?;
                if entry.index != at {
                    return Err(AuditError::NonSequentialIndex {
                        expected: at,
                        found: entry.index,
                    });
                }
                out.push(entry);
            }
            at += 1;
        }
        Ok(out)
    }
}

/// A log read from a file with [`scan_log`].
#[derive(Debug, Default)]
pub struct ScannedLog {
    pub index: LogIndex,
    /// The newest entries, at most as many as asked for.
    pub newest: Vec<AuditEntry>,
    /// The hash of the entry before the first of `newest`.
    pub before_newest: [u8; 32],
    /// The final line was incomplete (typically a crash mid-write); it is not
    /// counted, and the file is good up to `good_len`.
    pub torn_tail: bool,
    /// The final line is a whole entry that lacks its newline.
    pub no_newline: bool,
    /// Number of bytes of the file that are complete, valid records.
    pub good_len: u64,
}

/// Reads a JSON-lines log entry by entry and verifies it from its beginning,
/// keeping only the `keep` newest entries, so that the memory it takes does
/// not depend on how long the log is.
pub fn scan_log(file: &File, keep: usize) -> Result<ScannedLog, AuditError> {
    let io = |e: std::io::Error| AuditError::Io(e.to_string());
    let mut reader = BufReader::new(file);
    let mut scan = ScannedLog::default();
    let mut newest: VecDeque<AuditEntry> = VecDeque::new();
    let mut line = Vec::new();
    let mut line_no = 0usize;
    loop {
        line.clear();
        let n = reader.read_until(b'\n', &mut line).map_err(io)? as u64;
        if n == 0 {
            break;
        }
        line_no += 1;
        let terminated = line.ends_with(b"\n");
        if line.trim_ascii().is_empty() {
            // Whatever is written next comes after it, finished or not.
            scan.index.bytes += n;
            scan.good_len += n;
            continue;
        }
        let entry: AuditEntry = match serde_json::from_slice(&line) {
            Ok(entry) => entry,
            // Only the last line can lack its newline.
            Err(_) if !terminated => {
                scan.torn_tail = true;
                break;
            }
            Err(e) => {
                return Err(AuditError::Malformed {
                    line: line_no,
                    reason: e.to_string(),
                });
            }
        };
        verify_extends(
            scan.index.tip(),
            scan.index.len(),
            std::slice::from_ref(&entry),
        )?;
        scan.no_newline = !terminated;
        scan.good_len += n;
        // Whoever goes on writing adds the missing newline first.
        scan.index.added(&entry, n + u64::from(!terminated));
        newest.push_back(entry);
        if newest.len() > keep
            && let Some(old) = newest.pop_front()
        {
            scan.before_newest = old.hash;
        }
    }
    scan.newest = newest.into();
    Ok(scan)
}

/// Appends entries to a file, one JSON object per line. [`persist`] syncs
/// each one to disk; [`write_deferred`] leaves that to a [`GroupSync`] shared
/// by every caller.
///
/// [`persist`]: AuditSink::persist
/// [`write_deferred`]: AuditSink::write_deferred
#[derive(Debug)]
pub struct FileSink {
    group: Arc<GroupSync>,
    path: PathBuf,
    index: LogIndex,
}

impl FileSink {
    fn write(&mut self, entry: &AuditEntry) -> Result<(), AuditError> {
        let mut line = serde_json::to_string(entry).map_err(|e| AuditError::Io(e.to_string()))?;
        line.push('\n');
        // One write per line, under the chain's lock, so lines never
        // interleave.
        let mut file: &File = self.group.file();
        file.write_all(line.as_bytes())
            .map_err(|e| AuditError::Io(e.to_string()))?;
        self.index.added(entry, line.len() as u64);
        Ok(())
    }
}

impl AuditSink for FileSink {
    fn persist(&mut self, entry: &AuditEntry) -> Result<(), AuditError> {
        self.write(entry)?;
        self.group
            .file()
            .sync_data()
            .map_err(|e| AuditError::Io(e.to_string()))?;
        // This fsync covered every entry written before it too.
        self.group.synced_through(entry.index);
        Ok(())
    }

    fn write_deferred(&mut self, entry: &AuditEntry) -> Result<Option<Arc<GroupSync>>, AuditError> {
        self.write(entry)?;
        self.group.wrote(entry.index);
        Ok(Some(self.group.clone()))
    }

    fn can_read(&self) -> bool {
        true
    }

    fn read(&self, from: u64, max: usize) -> Result<Vec<AuditEntry>, AuditError> {
        self.index.read(&self.path, from, max)
    }
}

/// Opens (creating if needed) the audit file at `path` and returns a verified
/// chain that writes every new entry back to it, plus whether a torn final
/// record had to be discarded.
///
/// Fails, without modifying the file, if the existing log does not verify.
///
/// The file is deliberately NOT opened in append-only mode: on Windows an
/// append-only handle may not be truncated, which would make crash recovery
/// (cutting off a torn final record) fail with "Access is denied". Instead it is
/// opened read+write and positioned at the end before every use.
pub fn open_persistent(path: &Path) -> Result<(AuditChain, bool), AuditError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(|e| AuditError::Io(e.to_string()))?;
    }
    let io = |e: std::io::Error| AuditError::Io(format!("{}: {e}", path.display()));
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
        .map_err(io)?;

    // Verifies everything before the file is touched at all.
    let scan = scan_log(&file, KEEP)?;

    if scan.torn_tail {
        file.set_len(scan.good_len).map_err(io)?;
        file.sync_all().map_err(io)?;
    } else if scan.no_newline {
        // A complete final record that merely lacks its newline: add it so the
        // next entry starts on its own line.
        file.seek(SeekFrom::End(0)).map_err(io)?;
        file.write_all(b"\n").map_err(io)?;
        file.sync_data().map_err(io)?;
    }
    file.seek(SeekFrom::End(0)).map_err(io)?;

    let index = scan.index;
    let group = Arc::new(GroupSync::new(Arc::new(file), index.len()));
    let base = index.len() - scan.newest.len() as u64;
    let genesis = index.genesis();
    let sink = FileSink {
        group,
        // The node may change its working directory; the file stays the same.
        path: std::path::absolute(path).map_err(io)?,
        index,
    };
    let chain = AuditChain::resume(
        genesis,
        base,
        scan.before_newest,
        scan.newest,
        Box::new(sink),
    );
    Ok((chain, scan.torn_tail))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_log() -> (tempfile::TempDir, std::path::PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        (dir, path)
    }

    #[test]
    fn deferred_entries_share_one_fsync_and_survive_a_restart() {
        let (_dir, path) = temp_log();
        let tip;
        {
            let (mut chain, _) = open_persistent(&path).unwrap();
            chain.append("node started");
            let deferred: Vec<_> = (0..10)
                .map(|i| chain.append_deferred(format!("secret read: k{i} (by app)")))
                .collect();
            assert!(chain.is_healthy());
            let group = deferred[0].group().unwrap().clone();
            assert_eq!(group.sync_count(), 0, "nothing synced before anyone waits");
            // Waiting for the last one makes all ten durable with one fsync;
            // the other nine then return without syncing again.
            let mut deferred = deferred.into_iter().rev();
            deferred.next().unwrap().wait().unwrap();
            assert_eq!(group.sync_count(), 1);
            for d in deferred {
                d.wait().unwrap();
            }
            assert_eq!(group.sync_count(), 1, "one fsync for ten entries");
            // A durable append also covers deferred entries written before it.
            let late = chain.append_deferred("secret written: x (by app)");
            chain.append("node sealed");
            late.wait().unwrap();
            assert_eq!(group.sync_count(), 1);
            tip = chain.tip_hash();
        }
        let (chain, torn) = open_persistent(&path).unwrap();
        assert!(!torn);
        assert_eq!(chain.entries().len(), 13);
        assert_eq!(chain.tip_hash(), tip);
        chain.verify().unwrap();
    }

    #[test]
    fn concurrent_deferred_appends_all_become_durable_in_order() {
        let (_dir, path) = temp_log();
        {
            let (chain, _) = open_persistent(&path).unwrap();
            let chain = std::sync::Arc::new(std::sync::Mutex::new(chain));
            let threads: Vec<_> = (0..8)
                .map(|t| {
                    let chain = chain.clone();
                    std::thread::spawn(move || {
                        for i in 0..25 {
                            let d = chain
                                .lock()
                                .unwrap()
                                .append_deferred(format!("secret read: t{t}-{i} (by app)"));
                            d.wait().unwrap();
                        }
                    })
                })
                .collect();
            for t in threads {
                t.join().unwrap();
            }
            assert!(chain.lock().unwrap().is_healthy());
        }
        let (chain, _) = open_persistent(&path).unwrap();
        assert_eq!(chain.entries().len(), 200);
        chain.verify().unwrap();
    }

    /// The point of the file: a node that has written far more entries than
    /// it keeps in memory still gives out every one of them.
    #[test]
    fn a_long_log_keeps_few_entries_in_memory_and_reads_the_rest_from_the_file() {
        let (_dir, path) = temp_log();
        let total = 5 * KEEP + 77;
        let (mut chain, _) = open_persistent(&path).unwrap();
        for i in 0..total {
            let _ = chain.append_deferred(format!("event {i} \u{e9}\n\"x\""));
            assert!(chain.entries().len() < 2 * KEEP, "at entry {i}");
        }
        let (again, torn) = open_persistent(&path).unwrap();
        assert!(!torn);
        assert_eq!(again.entries().len(), KEEP);
        for c in [&chain, &again] {
            assert_eq!(c.len(), total as u64);
            assert_eq!(c.tip_hash(), chain.tip_hash());
            c.verify().unwrap();
            let all = c.page(0, usize::MAX).unwrap();
            assert_eq!(all.len(), total);
            verify_extends(GENESIS_HASH, 0, &all).unwrap();
            assert_eq!(c.genesis(), Some(all[0].hash));
            // Pages that begin and end around every kind of boundary.
            let base = total - c.entries().len();
            let step = STEP as usize;
            for from in [
                0,
                1,
                step - 1,
                step,
                step + 1,
                base - 3,
                base - 1,
                base,
                base + 1,
                total - 1,
                total,
                total + 9,
            ] {
                for max in [0, 1, 2, step, step + 3, KEEP] {
                    let page = c.page(from as u64, max).unwrap();
                    let want = &all[from.min(total)..(from + max).min(total).max(from.min(total))];
                    assert_eq!(page.len(), want.len(), "from {from}, max {max}");
                    assert!(
                        page.iter()
                            .zip(want)
                            .all(|(a, b)| a.hash == b.hash && a.event == b.event)
                    );
                }
                assert_eq!(
                    c.hash_at(from as u64).unwrap(),
                    all.get(from).map(|e| e.hash)
                );
            }
        }
        // Entries go on from the same tip after a restart.
        let mut again = again;
        again.append("one more");
        assert_eq!(again.hash_at(total as u64).unwrap(), Some(again.tip_hash()));
        assert_eq!(open_persistent(&path).unwrap().0.len(), total as u64 + 1);
    }

    /// An entry changed in the old part, which is no longer in memory, is
    /// still found when the log is opened.
    #[test]
    fn tampering_far_back_in_a_long_log_is_refused_at_start() {
        let (_dir, path) = temp_log();
        {
            let (mut chain, _) = open_persistent(&path).unwrap();
            for i in 0..3 * KEEP {
                let _ = chain.append_deferred(format!("event {i} by alice"));
            }
        }
        let text = std::fs::read_to_string(&path).unwrap();
        std::fs::write(
            &path,
            text.replace("event 700 by alice", "event 700 by nobody"),
        )
        .unwrap();
        assert!(matches!(
            open_persistent(&path),
            Err(AuditError::HashMismatch { index: 700 })
        ));
    }

    /// Blank lines and a missing last newline do not shift the positions.
    #[test]
    fn positions_stay_right_with_blank_lines_and_a_missing_newline() {
        let (_dir, path) = temp_log();
        {
            let (mut chain, _) = open_persistent(&path).unwrap();
            for i in 0..600 {
                let _ = chain.append_deferred(format!("event {i}"));
            }
        }
        let text = std::fs::read_to_string(&path).unwrap();
        let mut lines: Vec<&str> = text.lines().collect();
        lines.insert(300, "");
        lines.insert(100, "   ");
        std::fs::write(&path, lines.join("\n")).unwrap();
        let (mut chain, torn) = open_persistent(&path).unwrap();
        assert!(!torn);
        for i in 600..3 * KEEP {
            let _ = chain.append_deferred(format!("event {i}"));
        }
        assert!(
            chain.entries()[0].index > 600,
            "the old part is on disk only"
        );
        for at in [
            0u64, 99, 100, 255, 256, 299, 300, 511, 512, 599, 600, 601, 1023,
        ] {
            let page = chain.page(at, 2).unwrap();
            assert_eq!(page[0].event, format!("event {at}"));
            assert_eq!(page[1].index, at + 1);
        }
    }

    /// Once a write has failed, entries may exist in memory only: none is
    /// dropped any more.
    #[test]
    fn a_degraded_chain_drops_nothing() {
        let (_dir, path) = temp_log();
        let (mut chain, _) = open_persistent(&path).unwrap();
        chain.append("first");
        chain.mark_degraded("the disk is gone");
        for i in 0..3 * KEEP {
            let _ = chain.append_deferred(format!("event {i}"));
        }
        assert_eq!(chain.entries().len(), 3 * KEEP + 1);
        chain.verify().unwrap();
    }

    #[test]
    fn a_chain_in_memory_has_nothing_to_wait_for() {
        let mut chain = AuditChain::new();
        let d = chain.append_deferred("secret read: k (by app)");
        assert!(d.group().is_none());
        assert_eq!(d.index(), 0);
        d.wait().unwrap();
        chain.mark_degraded("disk gone");
        assert!(!chain.is_healthy());
        assert_eq!(chain.degradation(), Some("disk gone"));
    }

    #[test]
    fn entries_survive_a_restart_with_the_same_tip() {
        let (_dir, path) = temp_log();
        let tip;
        {
            let (mut chain, torn) = open_persistent(&path).unwrap();
            assert!(!torn && chain.entries().is_empty() && chain.is_persistent());
            chain.append("node started");
            chain.append("secret written: db (by app)");
            chain.append("secret read: db (by app)");
            assert!(chain.is_healthy());
            tip = chain.tip_hash();
        }
        let (chain, torn) = open_persistent(&path).unwrap();
        assert!(!torn);
        assert_eq!(chain.entries().len(), 3);
        assert_eq!(
            chain.tip_hash(),
            tip,
            "the reloaded chain must end at exactly the same hash"
        );
        assert!(chain.verify().is_ok());
    }

    #[test]
    fn the_chain_keeps_growing_correctly_across_restarts() {
        let (_dir, path) = temp_log();
        for round in 0..4 {
            let (mut chain, _) = open_persistent(&path).unwrap();
            assert_eq!(chain.entries().len(), round * 2);
            chain.append(format!("start {round}"));
            chain.append(format!("work {round}"));
            assert!(chain.verify().is_ok());
        }
        let (chain, _) = open_persistent(&path).unwrap();
        assert_eq!(chain.entries().len(), 8);
        assert!(chain.verify().is_ok());
    }

    #[test]
    fn a_torn_final_record_from_a_crash_is_discarded_and_the_rest_survives() {
        let (_dir, path) = temp_log();
        {
            let (mut chain, _) = open_persistent(&path).unwrap();
            chain.append("one");
            chain.append("two");
        }
        // Simulate the process dying halfway through writing record three.
        let mut f = OpenOptions::new().append(true).open(&path).unwrap();
        f.write_all(b"{\"index\":2,\"timestamp\":\"2026-01-01T00:0")
            .unwrap();
        drop(f);

        let (mut chain, torn) = open_persistent(&path).unwrap();
        assert!(torn, "the recovery must be reported, never silent");
        assert_eq!(chain.entries().len(), 2);
        chain.append("three");
        assert!(chain.verify().is_ok());

        let (again, torn_again) = open_persistent(&path).unwrap();
        assert!(!torn_again);
        assert_eq!(
            again.entries().len(),
            3,
            "the new entry landed on its own clean line"
        );
    }

    #[test]
    fn a_complete_final_record_missing_only_its_newline_is_kept() {
        let (_dir, path) = temp_log();
        {
            let (mut chain, _) = open_persistent(&path).unwrap();
            chain.append("one");
            chain.append("two");
        }
        let text = std::fs::read_to_string(&path).unwrap();
        std::fs::write(&path, text.trim_end_matches('\n')).unwrap();

        let (mut chain, torn) = open_persistent(&path).unwrap();
        assert!(!torn);
        assert_eq!(chain.entries().len(), 2);
        chain.append("three");
        let (again, _) = open_persistent(&path).unwrap();
        assert_eq!(again.entries().len(), 3);
    }

    #[test]
    fn a_tampered_entry_makes_the_node_refuse_to_open_the_log() {
        let (_dir, path) = temp_log();
        {
            let (mut chain, _) = open_persistent(&path).unwrap();
            chain.append("secret read: db (by alice)");
            chain.append("secret read: db (by bob)");
        }
        let text = std::fs::read_to_string(&path)
            .unwrap()
            .replace("by alice", "by nobody");
        std::fs::write(&path, &text).unwrap();
        let err = open_persistent(&path).expect_err("a tampered log must be refused");
        assert!(
            matches!(err, AuditError::HashMismatch { index: 0 }),
            "got {err:?}"
        );
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            text,
            "refusing must not modify the evidence"
        );
    }

    #[test]
    fn deleting_or_reordering_entries_inside_the_log_is_detected() {
        let (_dir, path) = temp_log();
        {
            let (mut chain, _) = open_persistent(&path).unwrap();
            for i in 0..4 {
                chain.append(format!("event {i}"));
            }
        }
        let text = std::fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = text.lines().collect();

        let without_second = [lines[0], lines[2], lines[3]].join("\n") + "\n";
        std::fs::write(&path, without_second).unwrap();
        assert!(
            open_persistent(&path).is_err(),
            "a deleted middle entry must break the chain"
        );

        let swapped = [lines[0], lines[2], lines[1], lines[3]].join("\n") + "\n";
        std::fs::write(&path, swapped).unwrap();
        assert!(
            open_persistent(&path).is_err(),
            "reordered entries must break the chain"
        );
    }

    #[test]
    fn dropping_the_newest_entries_is_not_detectable_from_the_file_alone() {
        // Honest limitation, pinned by a test: only an externally recorded tip
        // hash can reveal a truncated tail.
        let (_dir, path) = temp_log();
        let full_tip;
        {
            let (mut chain, _) = open_persistent(&path).unwrap();
            for i in 0..4 {
                chain.append(format!("event {i}"));
            }
            full_tip = chain.tip_hash();
        }
        let text = std::fs::read_to_string(&path).unwrap();
        let first_two: String = text.lines().take(2).map(|l| format!("{l}\n")).collect();
        std::fs::write(&path, first_two).unwrap();

        let (chain, torn) = open_persistent(&path).unwrap();
        assert!(
            !torn && chain.entries().len() == 2,
            "the truncated log still verifies"
        );
        assert_ne!(
            chain.tip_hash(),
            full_tip,
            "but its tip no longer matches the one recorded elsewhere"
        );
    }

    #[test]
    fn garbage_in_the_middle_of_the_file_is_corruption_not_a_torn_tail() {
        let (_dir, path) = temp_log();
        {
            let (mut chain, _) = open_persistent(&path).unwrap();
            chain.append("one");
            chain.append("two");
        }
        let text = std::fs::read_to_string(&path).unwrap();
        let mut lines: Vec<String> = text.lines().map(String::from).collect();
        lines.insert(1, "this is not json".to_string());
        std::fs::write(&path, lines.join("\n") + "\n").unwrap();
        assert!(matches!(
            open_persistent(&path),
            Err(AuditError::Malformed { line: 2, .. })
        ));
    }

    #[test]
    fn both_the_json_array_export_and_json_lines_parse() {
        let mut chain = AuditChain::new();
        chain.append("a");
        chain.append("b");
        let array = serde_json::to_string_pretty(chain.entries()).unwrap();
        let lines: String = chain
            .entries()
            .iter()
            .map(|e| serde_json::to_string(e).unwrap() + "\n")
            .collect();

        for text in [array, lines] {
            let parsed = parse_log(&text).unwrap();
            assert_eq!(parsed.entries.len(), 2);
            assert!(!parsed.torn_tail);
            assert!(AuditChain::from_entries(parsed.entries).verify().is_ok());
        }
        assert!(parse_log("").unwrap().entries.is_empty());
        assert!(parse_log("\n\n").unwrap().entries.is_empty());
    }

    #[derive(Debug)]
    struct DeadDisk;
    impl AuditSink for DeadDisk {
        fn persist(&mut self, _: &AuditEntry) -> Result<(), AuditError> {
            Err(AuditError::Io("disk full".into()))
        }
    }

    #[test]
    fn a_failing_disk_marks_the_chain_degraded_and_it_stays_degraded() {
        let mut chain = AuditChain::with_sink(vec![], Box::new(DeadDisk)).unwrap();
        assert!(chain.is_healthy());
        chain.append("this one cannot be saved");
        assert!(!chain.is_healthy());
        assert!(chain.degradation().unwrap().contains("disk full"));
        chain.append("later entries keep working in memory");
        assert!(!chain.is_healthy(), "degradation is sticky");
        assert_eq!(chain.entries().len(), 2);
        assert!(
            chain.verify().is_ok(),
            "the in-memory chain itself is still consistent"
        );
    }

    #[test]
    fn a_chain_without_a_sink_is_always_healthy() {
        let mut chain = AuditChain::new();
        chain.append("x");
        assert!(chain.is_healthy() && !chain.is_persistent());
    }
}
