use std::fs::File;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::timestamp::Timestamp;

pub const GENESIS_HASH: [u8; 32] = [0u8; 32];

#[derive(thiserror::Error, Debug)]
pub enum AuditError {
    #[error(
        "chain integrity violation at index {index}: stored hash does not match recomputed hash"
    )]
    HashMismatch { index: u64 },
    #[error(
        "chain integrity violation at index {index}: prev_hash does not link to entry {index_minus_one}'s hash"
    )]
    BrokenLink { index: u64, index_minus_one: u64 },
    #[error("entry indices are not sequential: expected {expected}, found {found}")]
    NonSequentialIndex { expected: u64, found: u64 },
    #[error("chain is empty")]
    EmptyChain,
    #[error("audit log I/O error: {0}")]
    Io(String),
    #[error("audit log line {line} is not a valid entry: {reason}")]
    Malformed { line: usize, reason: String },
    #[error("audit archive: {0}")]
    Archive(String),
}

/// One tamper-evident audit entry. `hash` commits to every other field
/// plus the previous entry's hash, so altering *any* past entry - its
/// event text, its timestamp, or its position - changes that entry's
/// hash and therefore breaks the link every entry after it depends on.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    pub index: u64,
    pub timestamp: Timestamp,
    pub event: String,
    pub prev_hash: [u8; 32],
    pub hash: [u8; 32],
}

fn compute_hash(index: u64, timestamp: &Timestamp, event: &str, prev_hash: &[u8; 32]) -> [u8; 32] {
    // Explicit, ordered byte concatenation rather than serde_json - this
    // is the artifact that gets hashed and later re-verified, so its
    // encoding needs to be unambiguous and stable by construction, not
    // by accident of a serializer's field ordering.
    let mut hasher = Sha256::new();
    hasher.update(index.to_be_bytes());
    hasher.update(timestamp.to_rfc3339().as_bytes());
    hasher.update(event.as_bytes());
    hasher.update(prev_hash);
    hasher.finalize().into()
}

/// Where an [`AuditChain`] makes each new entry durable. Called once per
/// appended entry, before `append` returns.
pub trait AuditSink: Send + std::fmt::Debug {
    fn persist(&mut self, entry: &AuditEntry) -> Result<(), AuditError>;

    /// Writes the entry without waiting for it to be durable, and returns
    /// what makes it durable (see [`AuditChain::append_deferred`]). The
    /// default has nothing to defer: it persists and returns `None`.
    fn write_deferred(&mut self, entry: &AuditEntry) -> Result<Option<Arc<GroupSync>>, AuditError> {
        self.persist(entry).map(|()| None)
    }

    /// Whether [`read`](Self::read) can give back what was persisted. Only
    /// then does the chain let go of old entries.
    fn can_read(&self) -> bool {
        false
    }

    /// Up to `max` persisted entries, starting with entry `from`.
    fn read(&self, _from: u64, _max: usize) -> Result<Vec<AuditEntry>, AuditError> {
        Err(AuditError::Io("this sink cannot be read back".into()))
    }
}

/// How many of the newest entries a chain on disk keeps in memory. It lets
/// them grow to twice as many before it drops the older half, so that not
/// every append has to move them.
pub(crate) const KEEP: usize = 1024;

/// Group commit for an audit file: entries written with
/// [`AuditSink::write_deferred`] are made durable by whichever caller syncs
/// first, so many concurrent appends share one fsync instead of queueing for
/// one each.
#[derive(Debug)]
pub struct GroupSync {
    file: Arc<File>,
    /// One fsync at a time; whoever waits here finds most of its work done.
    lock: Mutex<()>,
    /// How many entries have been written to the file.
    written: AtomicU64,
    /// How many entries are known to be durable.
    synced: AtomicU64,
    /// How many fsyncs `sync_through` has done.
    syncs: AtomicU64,
}

impl GroupSync {
    pub(crate) fn new(file: Arc<File>, entries: u64) -> Self {
        Self {
            file,
            lock: Mutex::new(()),
            written: AtomicU64::new(entries),
            synced: AtomicU64::new(entries),
            syncs: AtomicU64::new(0),
        }
    }

    pub(crate) fn file(&self) -> &File {
        &self.file
    }

    /// Records that entry `index` has been written (not yet synced).
    pub(crate) fn wrote(&self, index: u64) {
        self.written.fetch_max(index + 1, Ordering::SeqCst);
    }

    /// Records that everything written up to entry `index` is durable.
    pub(crate) fn synced_through(&self, index: u64) {
        self.written.fetch_max(index + 1, Ordering::SeqCst);
        self.synced.fetch_max(index + 1, Ordering::SeqCst);
    }

    /// Blocks until entry `index` is durable: returns at once if another
    /// caller's fsync already covered it, otherwise syncs the file, which
    /// covers every entry written so far. Call it off the async runtime.
    pub fn sync_through(&self, index: u64) -> Result<(), AuditError> {
        if self.synced.load(Ordering::SeqCst) > index {
            return Ok(());
        }
        let _one_at_a_time = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        if self.synced.load(Ordering::SeqCst) > index {
            return Ok(());
        }
        // Everything written before this read is in the file already, so
        // this fsync makes all of it durable, not only `index`.
        let upto = self.written.load(Ordering::SeqCst);
        self.file
            .sync_data()
            .map_err(|e| AuditError::Io(e.to_string()))?;
        self.synced.fetch_max(upto, Ordering::SeqCst);
        self.syncs.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    /// How many fsyncs [`sync_through`](Self::sync_through) has done.
    pub fn sync_count(&self) -> u64 {
        self.syncs.load(Ordering::SeqCst)
    }
}

/// An entry appended with [`AuditChain::append_deferred`]: in the chain and
/// written, but durable only once [`wait`](Self::wait) returns `Ok`.
#[derive(Debug)]
#[must_use = "the entry is not durable until `wait` returns"]
pub struct DeferredEntry {
    index: u64,
    group: Option<Arc<GroupSync>>,
}

impl DeferredEntry {
    /// The entry's index in the chain.
    pub fn index(&self) -> u64 {
        self.index
    }

    /// The group sync this entry waits on (`None` if there is nothing to
    /// wait for).
    pub fn group(&self) -> Option<&Arc<GroupSync>> {
        self.group.as_ref()
    }

    /// Blocks until the entry is durable (at once for a chain in memory, or
    /// one whose sink persisted it already). Call it off the async runtime.
    pub fn wait(self) -> Result<(), AuditError> {
        match self.group {
            Some(group) => group.sync_through(self.index),
            None => Ok(()),
        }
    }
}

/// An append-only, hash-chained audit log. Purely in memory by default; give
/// it a sink (see [`crate::open_persistent`]) and every entry is also written
/// durably as it is appended, so the log survives restarts and `sentinel-cli
/// verify` has a real file to check.
///
/// If the sink ever fails, the chain keeps accepting entries in memory but
/// becomes *degraded* (sticky): [`is_healthy`](Self::is_healthy) turns false
/// and callers that must not act without a durable record (the secret
/// handlers) refuse to proceed.
///
/// A chain on disk keeps only its newest entries in memory (a node that runs
/// for months writes millions); [`page`](Self::page) and
/// [`hash_at`](Self::hash_at) read older ones back from the file.
#[derive(Debug, Default)]
pub struct AuditChain {
    /// The entries in memory: all of them, or the newest.
    entries: Vec<AuditEntry>,
    /// The index of `entries[0]`: how many older ones are only on disk.
    base: u64,
    /// The hash of the entry before `entries[0]`.
    base_hash: [u8; 32],
    /// The hash of entry 0.
    genesis: Option<[u8; 32]>,
    sink: Option<Box<dyn AuditSink>>,
    degraded: Option<String>,
}

impl AuditChain {
    pub fn new() -> Self {
        Self::default()
    }

    /// Builds a persistent chain from entries already on disk, verifying them
    /// first. A chain that fails verification is refused outright: starting
    /// on top of a tampered log would launder the tampering.
    pub fn with_sink(
        entries: Vec<AuditEntry>,
        sink: Box<dyn AuditSink>,
    ) -> Result<Self, AuditError> {
        let mut chain = Self::from_entries(entries);
        chain.sink = Some(sink);
        chain.verify()?;
        Ok(chain)
    }

    /// A chain on disk whose older entries the caller has verified already:
    /// `entries` are the newest, the first of them with index `base`, after
    /// one with hash `base_hash`.
    pub(crate) fn resume(
        genesis: Option<[u8; 32]>,
        base: u64,
        base_hash: [u8; 32],
        entries: Vec<AuditEntry>,
        sink: Box<dyn AuditSink>,
    ) -> Self {
        Self {
            entries,
            base,
            base_hash,
            genesis,
            sink: Some(sink),
            degraded: None,
        }
    }

    /// True while every entry appended so far has reached the sink (always
    /// true for a chain with no sink).
    pub fn is_healthy(&self) -> bool {
        self.degraded.is_none()
    }

    /// Why the chain is degraded, if it is.
    pub fn degradation(&self) -> Option<&str> {
        self.degraded.as_deref()
    }

    /// Whether entries are being written durably.
    pub fn is_persistent(&self) -> bool {
        self.sink.is_some()
    }

    /// Reconstructs a chain from previously persisted entries (e.g. read
    /// back from storage at startup). Does not verify - call `verify()`
    /// explicitly after loading if you need that guarantee up front.
    pub fn from_entries(entries: Vec<AuditEntry>) -> Self {
        Self {
            genesis: entries.first().map(|e| e.hash),
            entries,
            ..Self::default()
        }
    }

    /// The entries in memory: every one for a chain in memory, the newest for
    /// one on disk. Use [`len`](Self::len) to count, [`page`](Self::page) to
    /// read any part.
    pub fn entries(&self) -> &[AuditEntry] {
        &self.entries
    }

    /// How many entries the whole log has.
    pub fn len(&self) -> u64 {
        self.base + self.entries.len() as u64
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The hash of the first entry, which tells one log from another.
    pub fn genesis(&self) -> Option<[u8; 32]> {
        self.genesis
    }

    /// Up to `max` entries starting with entry `from`, from the file where
    /// they are no longer in memory.
    pub fn page(&self, from: u64, max: usize) -> Result<Vec<AuditEntry>, AuditError> {
        let mut out = Vec::new();
        if from < self.base {
            let older = usize::try_from(self.base - from).unwrap_or(usize::MAX);
            if let Some(sink) = &self.sink {
                out = sink.read(from, older.min(max))?;
            }
        }
        let next = from.max(self.base) - self.base;
        let start = usize::try_from(next)
            .unwrap_or(usize::MAX)
            .min(self.entries.len());
        let more = (max - out.len()).min(self.entries.len() - start);
        out.extend_from_slice(&self.entries[start..start + more]);
        Ok(out)
    }

    /// The hash of entry `index` (`None` past the end).
    pub fn hash_at(&self, index: u64) -> Result<Option<[u8; 32]>, AuditError> {
        Ok(self.page(index, 1)?.first().map(|e| e.hash))
    }

    /// Drops the older half of the entries in memory once there are enough,
    /// if the file has them. A degraded chain keeps everything: its last
    /// entries may be nowhere else.
    fn trim(&mut self) {
        if self.entries.len() < 2 * KEEP
            || !self.is_healthy()
            || !self.sink.as_ref().is_some_and(|s| s.can_read())
        {
            return;
        }
        let drop = self.entries.len() - KEEP;
        self.base_hash = self.entries[drop - 1].hash;
        self.base += drop as u64;
        self.entries.drain(..drop);
    }

    /// Appends like [`append`](Self::append), but only writes the entry: the
    /// caller makes it durable with [`DeferredEntry::wait`], outside the
    /// chain's lock, where concurrent callers share one fsync. A failed
    /// write degrades the chain at once, as in `append`; a failed sync is
    /// reported by `wait`, and the caller should then call
    /// [`mark_degraded`](Self::mark_degraded).
    pub fn append_deferred(&mut self, event: impl Into<String>) -> DeferredEntry {
        let entry = self.push(event.into()).clone();
        let group = match self.sink.as_mut().map(|s| s.write_deferred(&entry)) {
            Some(Ok(group)) => group,
            Some(Err(e)) => {
                self.degraded.get_or_insert_with(|| e.to_string());
                None
            }
            None => None,
        };
        self.trim();
        DeferredEntry {
            index: entry.index,
            group,
        }
    }

    /// Marks the chain degraded (sticky), for a failure found outside it,
    /// such as a deferred entry that could not be synced.
    pub fn mark_degraded(&mut self, reason: impl Into<String>) {
        self.degraded.get_or_insert_with(|| reason.into());
    }

    fn push(&mut self, event: String) -> &AuditEntry {
        let index = self.len();
        let prev_hash = self.tip_hash();
        let timestamp = Timestamp::now();
        let hash = compute_hash(index, &timestamp, &event, &prev_hash);
        self.genesis.get_or_insert(hash);
        self.entries.push(AuditEntry {
            index,
            timestamp,
            event,
            prev_hash,
            hash,
        });
        self.entries.last().unwrap()
    }

    /// Appends a new event, computing its hash from the current chain
    /// tip, and makes it durable before returning. Returns the entry that
    /// was appended.
    pub fn append(&mut self, event: impl Into<String>) -> &AuditEntry {
        self.push(event.into());
        if let Some(sink) = self.sink.as_mut()
            && let Err(e) = sink.persist(self.entries.last().unwrap())
        {
            self.degraded.get_or_insert_with(|| e.to_string());
        }
        self.trim();
        self.entries.last().unwrap()
    }

    /// Walks the chain in memory, recomputing every entry's hash from its
    /// fields and checking it against the stored hash, and checking each
    /// entry's `prev_hash` matches the previous entry's actual hash.
    /// Returns the specific index and reason on the first break found,
    /// so an operator can see exactly where tampering occurred.
    ///
    /// For a chain on disk that is the newest entries; the older ones were
    /// checked when the file was opened, and `sentinel-cli verify` checks the
    /// file at any time.
    pub fn verify(&self) -> Result<(), AuditError> {
        verify_extends(self.base_hash, self.base, &self.entries)
    }

    pub fn tip_hash(&self) -> [u8; 32] {
        self.entries.last().map_or(self.base_hash, |e| e.hash)
    }
}

/// Checks that `entries` continue a chain whose last entry had hash `tip`
/// and whose next index is `next_index` ([`GENESIS_HASH`] and 0 for a new
/// chain): consecutive indices from there, each linked to the one before,
/// each hash recomputed. Used to extend a copy of another node's log one
/// piece at a time without re-reading what is already there.
pub fn verify_extends(
    tip: [u8; 32],
    next_index: u64,
    entries: &[AuditEntry],
) -> Result<(), AuditError> {
    let mut expected_prev = tip;
    for (i, entry) in entries.iter().enumerate() {
        let expected_index = next_index + i as u64;
        if entry.index != expected_index {
            return Err(AuditError::NonSequentialIndex {
                expected: expected_index,
                found: entry.index,
            });
        }
        if entry.prev_hash != expected_prev {
            return Err(AuditError::BrokenLink {
                index: entry.index,
                index_minus_one: entry.index.saturating_sub(1),
            });
        }
        let recomputed = compute_hash(
            entry.index,
            &entry.timestamp,
            &entry.event,
            &entry.prev_hash,
        );
        if recomputed != entry.hash {
            return Err(AuditError::HashMismatch { index: entry.index });
        }
        expected_prev = entry.hash;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A log copied a piece at a time: each piece must continue exactly
    /// from the tip and index already held.
    #[test]
    fn pieces_that_extend_the_tip_pass_and_anything_else_is_refused() {
        let mut c = AuditChain::new();
        for i in 0..6 {
            c.append(format!("event {i}"));
        }
        let e = c.entries();
        assert!(verify_extends(GENESIS_HASH, 0, &e[..3]).is_ok());
        assert!(verify_extends(e[2].hash, 3, &e[3..]).is_ok());
        assert!(verify_extends(e[2].hash, 3, &[]).is_ok());
        // A gap, a piece from another tip, and a changed entry.
        assert!(matches!(
            verify_extends(e[2].hash, 3, &e[4..]),
            Err(AuditError::NonSequentialIndex {
                expected: 3,
                found: 4
            })
        ));
        assert!(matches!(
            verify_extends(e[1].hash, 3, &e[3..]),
            Err(AuditError::BrokenLink { index: 3, .. })
        ));
        let mut changed = e[3..].to_vec();
        changed[1].event = "rewritten".into();
        assert!(matches!(
            verify_extends(e[2].hash, 3, &changed),
            Err(AuditError::HashMismatch { index: 4 })
        ));
    }

    #[test]
    fn empty_chain_verifies() {
        let chain = AuditChain::new();
        assert!(chain.verify().is_ok());
    }

    #[test]
    fn appended_chain_verifies() {
        let mut chain = AuditChain::new();
        chain.append("node started");
        chain.append("secret written: db-password");
        chain.append("secret read: db-password");
        assert!(chain.verify().is_ok());
    }

    #[test]
    fn tampering_with_event_text_breaks_verification() {
        let mut chain = AuditChain::new();
        chain.append("node started");
        chain.append("secret written: db-password");
        chain.entries[1].event = "secret written: totally-different-value".to_string();
        let err = chain.verify().unwrap_err();
        assert!(matches!(err, AuditError::HashMismatch { index: 1 }));
    }

    #[test]
    fn tampering_with_timestamp_breaks_verification() {
        let mut chain = AuditChain::new();
        chain.append("event a");
        let day = 86_400_000_000_000;
        let t = chain.entries[0].timestamp;
        chain.entries[0].timestamp =
            Timestamp::from_unix_timestamp_nanos(t.unix_timestamp_nanos() + day).unwrap();
        let err = chain.verify().unwrap_err();
        assert!(matches!(err, AuditError::HashMismatch { index: 0 }));
    }

    #[test]
    fn deleting_a_middle_entry_breaks_the_link() {
        let mut chain = AuditChain::new();
        chain.append("event a");
        chain.append("event b");
        chain.append("event c");
        chain.entries.remove(1);
        let err = chain.verify().unwrap_err();
        assert!(matches!(
            err,
            AuditError::NonSequentialIndex {
                expected: 1,
                found: 2
            }
        ));
    }

    #[test]
    fn splicing_in_a_forged_entry_breaks_the_link() {
        let mut chain = AuditChain::new();
        chain.append("event a");
        chain.append("event b");
        let forged_prev = [0xAAu8; 32];
        let forged_hash =
            compute_hash(1, &chain.entries[1].timestamp, "forged event", &forged_prev);
        chain.entries[1] = AuditEntry {
            index: 1,
            timestamp: chain.entries[1].timestamp,
            event: "forged event".to_string(),
            prev_hash: forged_prev,
            hash: forged_hash,
        };
        let err = chain.verify().unwrap_err();
        assert!(matches!(err, AuditError::BrokenLink { index: 1, .. }));
    }

    #[test]
    fn tip_hash_tracks_last_entry() {
        let mut chain = AuditChain::new();
        assert_eq!(chain.tip_hash(), GENESIS_HASH);
        chain.append("event a");
        let expected = chain.entries()[0].hash;
        assert_eq!(chain.tip_hash(), expected);
    }

    #[test]
    fn from_entries_round_trips_through_verify() {
        let mut chain = AuditChain::new();
        chain.append("event a");
        chain.append("event b");
        let entries = chain.entries().to_vec();
        let reloaded = AuditChain::from_entries(entries);
        assert!(reloaded.verify().is_ok());
    }
}
