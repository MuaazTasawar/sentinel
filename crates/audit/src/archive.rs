//! Old parts of an audit log, closed and compressed (phase 63).
//!
//! A log that only grows makes every restart slower, because a node verifies
//! its log before it answers. So once the file at `<path>` holds enough
//! entries it is closed: it moves to `<path>.archive/`, and a new file takes
//! its place. The chain does not notice. The first entry of the new file has
//! the next index and names the hash of the last archived one.
//!
//! What is in the directory:
//!
//! * `<first entry>.jsonl.gz`: an archived part. It is the closed file as it
//!   was, compressed as a series of gzip members of [`BLOCK`] entries each, so
//!   `zcat` gives the original lines back and one entry can be read without
//!   unpacking the whole part.
//! * `index.jsonl`: one line per compressed part: which entries it has, the
//!   hashes at both ends, its size and SHA-256, and where its members begin.
//! * `<first entry>.jsonl`: a part closed but not compressed yet.
//!
//! In which order that happens, so that a crash at any point loses nothing:
//!
//! 1. The live file is synced, moved into the directory, and a new one is
//!    created. Stopped in between, there is no live file, and the next start
//!    goes on after the last archived entry.
//! 2. In the background the part is compressed into a temporary file, each
//!    entry verified on the way, synced, and given its name.
//! 3. Its line is added to `index.jsonl` and synced. Until then the
//!    uncompressed part is what counts, and a later start compresses it again.
//! 4. The uncompressed part is deleted.
//!
//! Nothing here ever deletes an archived entry.
//!
//! Only one [`Archive`] at a time may write to a directory: two compressing
//! the same part would write over each other's file. The thread that does it
//! can outlive the log it was started for, so opening a directory again first
//! stops the one before and waits for its thread.

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, Weak};

use flate2::Compression;
use flate2::bufread::MultiGzDecoder;
use flate2::write::GzEncoder;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::persist::{LogIndex, scan_log};
use crate::{AuditEntry, AuditError, GENESIS_HASH, verify_extends};

/// How many entries one gzip member has.
pub(crate) const BLOCK: u64 = 1024;

const INDEX: &str = "index.jsonl";

/// Where the archived parts of the log at `path` are.
pub fn archive_dir(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".archive");
    PathBuf::from(name)
}

fn plain_name(first: u64) -> String {
    format!("{first:012}.jsonl")
}

fn packed_name(first: u64) -> String {
    format!("{first:012}.jsonl.gz")
}

fn io_at(path: &Path) -> impl Fn(std::io::Error) -> AuditError {
    let path = path.display().to_string();
    move |e| AuditError::Io(format!("{path}: {e}"))
}

/// Makes a rename or a new file in `dir` durable. Windows has no such call
/// for a directory; NTFS journals these changes in order.
pub(crate) fn sync_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    File::open(dir)?.sync_all()?;
    let _ = dir;
    Ok(())
}

mod hex32 {
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    pub fn serialize<S: Serializer>(v: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&v.iter().map(|b| format!("{b:02x}")).collect::<String>())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
        let text = String::deserialize(d)?;
        let bad = || D::Error::custom("not a 64-digit hexadecimal hash");
        if text.len() != 64 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(bad());
        }
        let mut out = [0; 32];
        for (i, byte) in out.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).map_err(|_| bad())?;
        }
        Ok(out)
    }
}

/// A compressed part, as its line in `index.jsonl` describes it.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Packed {
    first: u64,
    entries: u64,
    /// The hash of the entry before the first.
    #[serde(with = "hex32")]
    prev_hash: [u8; 32],
    #[serde(with = "hex32")]
    first_hash: [u8; 32],
    #[serde(with = "hex32")]
    tip_hash: [u8; 32],
    /// Size and SHA-256 of the compressed file.
    bytes: u64,
    #[serde(with = "hex32")]
    sha256: [u8; 32],
    /// Where each gzip member begins.
    blocks: Vec<u64>,
}

/// One archived part.
#[derive(Debug, Clone)]
enum Part {
    Plain(LogIndex),
    Packed(Arc<Packed>),
}

impl Part {
    fn first(&self) -> u64 {
        match self {
            Part::Plain(i) => i.first(),
            Part::Packed(p) => p.first,
        }
    }

    /// The index after its last entry.
    fn end(&self) -> u64 {
        match self {
            Part::Plain(i) => i.end(),
            Part::Packed(p) => p.first + p.entries,
        }
    }

    fn tip(&self) -> [u8; 32] {
        match self {
            Part::Plain(i) => i.tip(),
            Part::Packed(p) => p.tip_hash,
        }
    }
}

/// What a directory holds, read without changing anything.
struct Listing {
    packed: Vec<Arc<Packed>>,
    /// The size of `index.jsonl` up to its last whole line, if a line after
    /// that was cut short.
    torn_index: Option<u64>,
    /// First entries of the uncompressed files, in order.
    plain: Vec<u64>,
}

impl Listing {
    fn read(dir: &Path) -> Result<Self, AuditError> {
        let mut out = Self {
            packed: Vec::new(),
            torn_index: None,
            plain: Vec::new(),
        };
        let files = match std::fs::read_dir(dir) {
            Ok(files) => files,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(out),
            Err(e) => return Err(io_at(dir)(e)),
        };
        for file in files {
            let name = file.map_err(io_at(dir))?.file_name();
            if let Some(first) = name
                .to_str()
                .filter(|n| *n != INDEX)
                .and_then(|n| n.strip_suffix(".jsonl"))
                .and_then(|n| n.parse().ok())
            {
                out.plain.push(first);
            }
        }
        out.plain.sort_unstable();
        let path = dir.join(INDEX);
        let text = match std::fs::read(&path) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(out),
            Err(e) => return Err(io_at(&path)(e)),
        };
        let mut good = 0u64;
        let (mut next, mut tip) = (0, GENESIS_HASH);
        for (i, line) in text.split_inclusive(|b| *b == b'\n').enumerate() {
            if !line.ends_with(b"\n") {
                out.torn_index = Some(good);
                break;
            }
            let bad = |why: String| {
                AuditError::Archive(format!("{} line {}: {why}", path.display(), i + 1))
            };
            let part: Packed = serde_json::from_slice(line).map_err(|e| bad(e.to_string()))?;
            if part.first != next || part.prev_hash != tip {
                return Err(bad(format!(
                    "the part beginning with entry {} does not continue the one before it, which ends before entry {next}",
                    part.first
                )));
            }
            let blocks = part.entries.div_ceil(BLOCK);
            if part.entries == 0
                || part.blocks.len() as u64 != blocks
                || part.first.checked_add(part.entries).is_none()
            {
                return Err(bad("its number of entries makes no sense".into()));
            }
            next = part.first + part.entries;
            tip = part.tip_hash;
            good += line.len() as u64;
            out.packed.push(Arc::new(part));
        }
        Ok(out)
    }

    fn end(&self) -> (u64, [u8; 32]) {
        self.packed
            .last()
            .map_or((0, GENESIS_HASH), |p| (p.first + p.entries, p.tip_hash))
    }
}

#[derive(Debug, Default)]
struct Inner {
    parts: Vec<Part>,
    /// A thread is compressing.
    packing: bool,
    /// The directory was opened again: this one must not write any more.
    retired: bool,
    /// Why the last attempt to close or compress a part failed.
    error: Option<String>,
}

/// Who writes to a directory at present. The lock is held while it is opened.
type Writer = Arc<Mutex<Weak<Archive>>>;

fn writer_of(dir: &Path) -> Result<Writer, AuditError> {
    static WRITERS: Mutex<Option<HashMap<PathBuf, Writer>>> = Mutex::new(None);
    let dir = std::path::absolute(dir).map_err(io_at(dir))?;
    let mut writers = WRITERS.lock().unwrap_or_else(PoisonError::into_inner);
    let writers = writers.get_or_insert_default();
    // Nobody is opening these, and nobody has them open.
    writers.retain(|_, w| {
        Arc::strong_count(w) > 1 || w.try_lock().map_or(true, |w| w.strong_count() > 0)
    });
    Ok(writers.entry(dir).or_default().clone())
}

/// The archived parts of one log.
#[derive(Debug)]
pub struct Archive {
    dir: PathBuf,
    inner: Mutex<Inner>,
    idle: Condvar,
}

impl Archive {
    /// Reads what is there. Parts not compressed yet are verified; of the
    /// others only the index is read here (see [`check`](Self::check)).
    ///
    /// Whoever had the directory open in this process stops writing to it.
    /// That can take as long as compressing one part does.
    pub(crate) fn open(dir: PathBuf) -> Result<Arc<Self>, AuditError> {
        let writer = writer_of(&dir)?;
        let mut writer = writer.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(before) = writer.upgrade() {
            before.lock().retired = true;
            before.wait_idle();
        }
        let listing = Listing::read(&dir)?;
        if let Some(good) = listing.torn_index {
            // A crash while a line was added. The part it was about is still
            // there uncompressed, or the start of the live log will not fit.
            let path = dir.join(INDEX);
            OpenOptions::new()
                .write(true)
                .open(&path)
                .and_then(|f| {
                    f.set_len(good)?;
                    f.sync_all()
                })
                .map_err(io_at(&path))?;
        }
        let (mut next, mut tip) = listing.end();
        let mut parts: Vec<Part> = listing.packed.iter().cloned().map(Part::Packed).collect();
        for first in listing.plain {
            let path = dir.join(plain_name(first));
            if first < next {
                // Compressed, and the crash came before this was deleted.
                let done = listing.packed.iter().any(|p| {
                    p.first == first
                        && std::fs::metadata(dir.join(packed_name(first)))
                            .is_ok_and(|m| m.len() == p.bytes)
                });
                if done {
                    std::fs::remove_file(&path).map_err(io_at(&path))?;
                }
                continue;
            }
            let file = File::open(&path).map_err(io_at(&path))?;
            let scan = scan_log(&file, 0, next, tip)
                .map_err(|e| AuditError::Archive(format!("{}: {e}", path.display())))?;
            if scan.torn_tail || scan.no_newline || scan.index.count() == 0 {
                // It was whole and synced before it got this name.
                return Err(AuditError::Archive(format!(
                    "{} is incomplete",
                    path.display()
                )));
            }
            next = scan.index.end();
            tip = scan.index.tip();
            parts.push(Part::Plain(scan.index));
        }
        let archive = Arc::new(Self {
            dir,
            inner: Mutex::new(Inner {
                parts,
                ..Default::default()
            }),
            idle: Condvar::new(),
        });
        *writer = Arc::downgrade(&archive);
        archive.compress();
        Ok(archive)
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// How many entries are archived; also the index of the first that is not.
    pub fn entries(&self) -> u64 {
        self.lock().parts.last().map_or(0, Part::end)
    }

    /// How many parts there are.
    pub fn parts(&self) -> usize {
        self.lock().parts.len()
    }

    /// Why the last attempt to archive something failed, if it did. Nothing
    /// is lost then: the entries stay where they were, and it is tried again.
    pub fn error(&self) -> Option<String> {
        self.lock().error.clone()
    }

    pub(crate) fn set_error(&self, error: Option<String>) {
        self.lock().error = error;
    }

    pub(crate) fn tip(&self) -> [u8; 32] {
        self.lock().parts.last().map_or(GENESIS_HASH, Part::tip)
    }

    pub(crate) fn genesis(&self) -> Option<[u8; 32]> {
        match self.lock().parts.first()? {
            Part::Plain(i) => i.genesis(),
            Part::Packed(p) => Some(p.first_hash),
        }
    }

    /// The name a live log beginning with entry `first` gets when it is closed.
    pub(crate) fn plain_path(&self, first: u64) -> PathBuf {
        self.dir.join(plain_name(first))
    }

    /// Takes in a part just moved to its [`plain_path`](Self::plain_path).
    pub(crate) fn add(self: &Arc<Self>, index: LogIndex) {
        {
            let mut inner = self.lock();
            inner.parts.push(Part::Plain(index));
            inner.error = None;
        }
        self.compress();
    }

    /// Compresses, on a thread of its own, every part that is not compressed
    /// yet. Does nothing if that is going on already, or done.
    pub fn compress(self: &Arc<Self>) {
        {
            let mut inner = self.lock();
            if inner.packing
                || inner.retired
                || !inner.parts.iter().any(|p| matches!(p, Part::Plain(_)))
            {
                return;
            }
            inner.packing = true;
        }
        let this = self.clone();
        let started = std::thread::Builder::new()
            .name("audit-archive".into())
            .spawn(move || {
                let error = this.compress_all().err().map(|e| e.to_string());
                this.stopped(error);
            });
        if let Err(e) = started {
            self.stopped(Some(format!("cannot start a thread to compress: {e}")));
        }
    }

    fn stopped(self: &Arc<Self>, error: Option<String>) {
        let failed = error.is_some();
        {
            let mut inner = self.lock();
            inner.packing = false;
            inner.error = error;
            self.idle.notify_all();
        }
        if !failed {
            // A part added after the last look and before the flag went down.
            self.compress();
        }
    }

    /// Waits until nothing is being compressed.
    pub fn wait_idle(&self) {
        let mut inner = self.lock();
        while inner.packing {
            inner = self.idle.wait(inner).unwrap_or_else(|e| e.into_inner());
        }
    }

    fn compress_all(&self) -> Result<(), AuditError> {
        loop {
            // Always the oldest first, so `index.jsonl` is in order.
            let next = {
                let inner = self.lock();
                if inner.retired {
                    return Ok(());
                }
                inner.parts.iter().enumerate().find_map(|(at, p)| {
                    let Part::Plain(index) = p else { return None };
                    Some((at, index.clone()))
                })
            };
            let Some((at, index)) = next else {
                return Ok(());
            };
            let packed = self.pack(&index)?;
            self.lock().parts[at] = Part::Packed(Arc::new(packed));
            // Reads hold the lock, so none is using it any more. If it cannot
            // be deleted now, the next start does it.
            let _ = std::fs::remove_file(self.plain_path(index.first()));
        }
    }

    /// Steps 2 and 3 of the module's description.
    fn pack(&self, index: &LogIndex) -> Result<Packed, AuditError> {
        let source = self.plain_path(index.first());
        let target = self.dir.join(packed_name(index.first()));
        let temp = self.dir.join(format!("{}.tmp", packed_name(index.first())));
        let mut out = File::create(&temp).map_err(io_at(&temp))?;
        let mut packed = Packed {
            first: index.first(),
            entries: index.count(),
            prev_hash: index.before(),
            first_hash: index.genesis().unwrap_or(GENESIS_HASH),
            tip_hash: index.tip(),
            bytes: 0,
            sha256: [0; 32],
            blocks: Vec::new(),
        };
        let mut hasher = Sha256::new();
        let mut finish = |block: GzEncoder<Vec<u8>>, packed: &mut Packed| {
            let bytes = block.finish()?;
            packed.blocks.push(packed.bytes);
            packed.bytes += bytes.len() as u64;
            hasher.update(&bytes);
            out.write_all(&bytes)
        };
        let new_block = || GzEncoder::new(Vec::new(), Compression::default());

        let mut reader = BufReader::new(File::open(&source).map_err(io_at(&source))?);
        let mut entries = Lines::new(index.first(), index.before());
        let mut block = new_block();
        while let Some(entry) = entries.next(&mut reader, false)? {
            let at = entry.index - index.first();
            if at > 0 && at.is_multiple_of(BLOCK) {
                let full = std::mem::replace(&mut block, new_block());
                finish(full, &mut packed).map_err(io_at(&temp))?;
            }
            block.write_all(&entries.line).map_err(io_at(&temp))?;
        }
        finish(block, &mut packed).map_err(io_at(&temp))?;
        if (entries.next, entries.tip) != (index.end(), index.tip()) {
            return Err(AuditError::Archive(format!(
                "{} changed after it was closed",
                source.display()
            )));
        }
        packed.sha256 = hasher.finalize().into();
        out.sync_all().map_err(io_at(&temp))?;
        drop(out);
        std::fs::rename(&temp, &target).map_err(io_at(&target))?;
        sync_dir(&self.dir).map_err(io_at(&self.dir))?;

        let path = self.dir.join(INDEX);
        let mut line = serde_json::to_string(&packed).map_err(|e| AuditError::Io(e.to_string()))?;
        line.push('\n');
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .map_err(io_at(&path))?;
        let before = file.metadata().map_err(io_at(&path))?.len();
        if let Err(e) = file
            .write_all(line.as_bytes())
            .and_then(|()| file.sync_all())
        {
            // Without this, a line cut short would be continued by the next
            // attempt. (Windows does not truncate through an append handle.)
            drop(file);
            let _ = OpenOptions::new()
                .write(true)
                .open(&path)
                .and_then(|f| f.set_len(before));
            return Err(io_at(&path)(e));
        }
        sync_dir(&self.dir).map_err(io_at(&self.dir))?;
        Ok(packed)
    }

    /// Up to `max` archived entries starting with entry `from`: parsed, and
    /// checked to be at their place, but not verified.
    pub(crate) fn read(&self, from: u64, max: usize) -> Result<Vec<AuditEntry>, AuditError> {
        let mut out = Vec::new();
        // Held while reading, so that no part is deleted under it.
        let inner = self.lock();
        let start = inner.parts.partition_point(|p| p.end() <= from);
        for part in &inner.parts[start..] {
            let at = from + out.len() as u64;
            let want = max - out.len();
            if want == 0 {
                break;
            }
            match part {
                Part::Plain(index) => {
                    out.extend(index.read(&self.plain_path(index.first()), at, want)?);
                }
                Part::Packed(p) => self.read_packed(p, at, want, &mut out)?,
            }
        }
        Ok(out)
    }

    fn read_packed(
        &self,
        part: &Packed,
        from: u64,
        max: usize,
        out: &mut Vec<AuditEntry>,
    ) -> Result<(), AuditError> {
        let path = self.dir.join(packed_name(part.first));
        let end = (part.first + part.entries).min(from.saturating_add(max as u64));
        let block = (from - part.first) / BLOCK;
        let mut file = File::open(&path).map_err(io_at(&path))?;
        file.seek(SeekFrom::Start(part.blocks[block as usize]))
            .map_err(io_at(&path))?;
        let mut reader = BufReader::new(MultiGzDecoder::new(BufReader::new(file)));
        let mut line = Vec::new();
        let mut at = part.first + block * BLOCK;
        while at < end {
            line.clear();
            if reader.read_until(b'\n', &mut line).map_err(io_at(&path))? == 0 {
                return Err(AuditError::Archive(format!(
                    "{} ends before entry {at}",
                    path.display()
                )));
            }
            if line.trim_ascii().is_empty() {
                continue;
            }
            if at >= from {
                let entry: AuditEntry = serde_json::from_slice(&line).map_err(|e| {
                    AuditError::Archive(format!("{}, entry {at}: {e}", path.display()))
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
        Ok(())
    }

    /// Reads and verifies every archived entry, and checks each part against
    /// the index. Returns how many entries that were. It can take long; call
    /// it off the async runtime.
    pub fn check(&self) -> Result<u64, AuditError> {
        let (mut next, mut tip) = (0, GENESIS_HASH);
        for at in 0.. {
            let Some(part) = self.lock().parts.get(at).cloned() else {
                break;
            };
            let source = match &part {
                Part::Plain(index) => Source::Plain(self.dir.clone(), index.first()),
                Part::Packed(p) => Source::Packed(self.dir.clone(), p.clone()),
            };
            let mut reader = source.open(next, tip)?;
            while reader.read()?.is_some() {}
            (next, tip) = (reader.lines.next, reader.lines.tip);
            if (next, tip) != (part.end(), part.tip()) {
                return Err(AuditError::Archive(format!(
                    "the part beginning with entry {} does not end where it did",
                    part.first()
                )));
            }
        }
        Ok(next)
    }
}

/// Entries read line by line, each verified against the one before.
#[derive(Debug)]
struct Lines {
    next: u64,
    tip: [u8; 32],
    /// The line of the last entry, as it was read.
    line: Vec<u8>,
    line_no: usize,
    /// The last line was cut short.
    torn: bool,
}

impl Lines {
    fn new(next: u64, tip: [u8; 32]) -> Self {
        Self {
            next,
            tip,
            line: Vec::new(),
            line_no: 0,
            torn: false,
        }
    }

    fn next(
        &mut self,
        reader: &mut dyn BufRead,
        may_be_torn: bool,
    ) -> Result<Option<AuditEntry>, AuditError> {
        loop {
            self.line.clear();
            let n = reader
                .read_until(b'\n', &mut self.line)
                .map_err(|e| AuditError::Io(e.to_string()))?;
            if n == 0 {
                return Ok(None);
            }
            self.line_no += 1;
            if self.line.trim_ascii().is_empty() {
                continue;
            }
            let entry: AuditEntry = match serde_json::from_slice(&self.line) {
                Ok(entry) => entry,
                Err(_) if may_be_torn && !self.line.ends_with(b"\n") => {
                    self.torn = true;
                    return Ok(None);
                }
                Err(e) => {
                    return Err(AuditError::Malformed {
                        line: self.line_no,
                        reason: e.to_string(),
                    });
                }
            };
            verify_extends(self.tip, self.next, std::slice::from_ref(&entry))?;
            self.next += 1;
            self.tip = entry.hash;
            return Ok(Some(entry));
        }
    }
}

/// One file of a log, for reading it from its beginning to its end.
enum Source {
    /// The part beginning with this entry, uncompressed when last seen.
    Plain(PathBuf, u64),
    Packed(PathBuf, Arc<Packed>),
    /// The live file, opened already: it may be closed while the parts before
    /// it are read.
    Live(File),
}

struct SourceReader {
    lines: Lines,
    reader: Box<dyn BufRead + Send>,
    /// What an error is about (the live file speaks for itself).
    name: Option<String>,
    end: Option<(u64, [u8; 32])>,
}

impl Source {
    fn open(self, next: u64, tip: [u8; 32]) -> Result<SourceReader, AuditError> {
        let lines = Lines::new(next, tip);
        Ok(match self {
            Source::Live(file) => SourceReader {
                lines,
                reader: Box::new(BufReader::new(file)),
                name: None,
                end: None,
            },
            Source::Plain(dir, first) => {
                let path = dir.join(plain_name(first));
                let file = match File::open(&path) {
                    Ok(file) => file,
                    // Compressed and deleted in the meantime.
                    Err(e) => {
                        let packed = Listing::read(&dir)?.packed;
                        return match packed.into_iter().find(|p| p.first == first) {
                            Some(part) => Source::Packed(dir, part).open(next, tip),
                            None => Err(io_at(&path)(e)),
                        };
                    }
                };
                SourceReader {
                    lines,
                    reader: Box::new(BufReader::new(file)),
                    name: Some(path.display().to_string()),
                    end: None,
                }
            }
            Source::Packed(dir, part) => {
                let path = dir.join(packed_name(part.first));
                let mut file = File::open(&path).map_err(io_at(&path))?;
                let mut hasher = Sha256::new();
                let mut size = 0u64;
                let mut buffer = vec![0; 64 * 1024];
                loop {
                    let n = file.read(&mut buffer).map_err(io_at(&path))?;
                    if n == 0 {
                        break;
                    }
                    size += n as u64;
                    hasher.update(&buffer[..n]);
                }
                if size != part.bytes || <[u8; 32]>::from(hasher.finalize()) != part.sha256 {
                    return Err(AuditError::Archive(format!(
                        "{} is not the file that was archived: its size or SHA-256 differs from {INDEX}",
                        path.display()
                    )));
                }
                file.seek(SeekFrom::Start(0)).map_err(io_at(&path))?;
                SourceReader {
                    lines,
                    reader: Box::new(BufReader::new(MultiGzDecoder::new(BufReader::new(file)))),
                    name: Some(path.display().to_string()),
                    end: Some((part.first + part.entries, part.tip_hash)),
                }
            }
        })
    }
}

impl SourceReader {
    fn read(&mut self) -> Result<Option<AuditEntry>, AuditError> {
        let name = self.name.as_deref();
        let named = |e: AuditError| match name {
            Some(name) => AuditError::Archive(format!("{name}: {e}")),
            None => e,
        };
        let entry = self
            .lines
            .next(&mut *self.reader, name.is_none())
            .map_err(named)?;
        if entry.is_none()
            && self
                .end
                .is_some_and(|end| end != (self.lines.next, self.lines.tip))
        {
            return Err(named(AuditError::Archive(format!(
                "its entries end at {}, not where {INDEX} says",
                self.lines.next
            ))));
        }
        Ok(entry)
    }
}

/// Reads a whole log, archived parts first, one entry at a time, verifying
/// each. It changes nothing, so it can be used on a log in use, and it holds
/// one entry in memory however long the log is.
pub struct LogReader {
    sources: std::vec::IntoIter<Source>,
    current: Option<SourceReader>,
    next: u64,
    tip: [u8; 32],
    torn_tail: bool,
    failed: bool,
}

impl LogReader {
    /// Opens the log at `path` with what is in its [`archive_dir`]. An export
    /// as one JSON array, which older versions wrote, is not read here (see
    /// [`parse_log`](crate::parse_log)).
    pub fn open(path: &Path) -> Result<Self, AuditError> {
        let dir = archive_dir(path);
        // A node may close the live file between the steps: then what was
        // opened is also the newest archived part, or there is one part more.
        let mut tries = 0;
        let (live, listing) = loop {
            let live = match File::open(path) {
                Ok(live) => Some(live),
                // Between the two halves of closing it, or a crash there.
                Err(e) if e.kind() == std::io::ErrorKind::NotFound && dir.is_dir() => None,
                Err(e) => return Err(io_at(path)(e)),
            };
            let begins = match &live {
                Some(live) => first_index(live).map_err(io_at(path))?,
                None => None,
            };
            let listing = Listing::read(&dir)?;
            let archived = listing
                .plain
                .last()
                .copied()
                .into_iter()
                .chain(listing.packed.last().map(|p| p.first))
                .max();
            tries += 1;
            let overtaken =
                live.is_none() || matches!((begins, archived), (Some(b), Some(a)) if b <= a);
            if !overtaken || tries == 10 {
                break (live, listing);
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        };
        let (end, _) = listing.end();
        let mut sources: Vec<Source> = listing
            .packed
            .into_iter()
            .map(|p| Source::Packed(dir.clone(), p))
            .collect();
        sources.extend(
            listing
                .plain
                .into_iter()
                .filter(|first| *first >= end)
                .map(|first| Source::Plain(dir.clone(), first)),
        );
        sources.extend(live.map(Source::Live));
        Ok(Self {
            sources: sources.into_iter(),
            current: None,
            next: 0,
            tip: GENESIS_HASH,
            torn_tail: false,
            failed: false,
        })
    }

    /// How many entries have been read.
    pub fn entries_read(&self) -> u64 {
        self.next
    }

    /// The hash of the last entry read.
    pub fn tip(&self) -> [u8; 32] {
        self.tip
    }

    /// Whether the last line was cut short, once everything has been read.
    pub fn torn_tail(&self) -> bool {
        self.torn_tail
    }

    fn step(&mut self) -> Result<Option<AuditEntry>, AuditError> {
        loop {
            let begins = self.current.is_none();
            if begins {
                let Some(source) = self.sources.next() else {
                    return Ok(None);
                };
                self.current = Some(source.open(self.next, self.tip)?);
            }
            let current = self.current.as_mut().expect("just set");
            if let Some(entry) = current.read().map_err(|e| match begins {
                true => explain_gap(e, self.next),
                false => e,
            })? {
                self.next = current.lines.next;
                self.tip = current.lines.tip;
                return Ok(Some(entry));
            }
            self.torn_tail = current.lines.torn;
            self.current = None;
        }
    }
}

impl Iterator for LogReader {
    type Item = Result<AuditEntry, AuditError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed {
            return None;
        }
        let step = self.step();
        self.failed = step.is_err();
        step.transpose()
    }
}

/// The index of the first entry in a file (`None` if it has none).
fn first_index(file: &File) -> std::io::Result<Option<u64>> {
    #[derive(Deserialize)]
    struct Start {
        index: u64,
    }
    let mut reader = BufReader::new(file);
    let mut line = Vec::new();
    while reader.read_until(b'\n', &mut line)? > 0 && line.trim_ascii().is_empty() {
        line.clear();
    }
    let index = serde_json::from_slice::<Start>(&line).ok().map(|s| s.index);
    reader.seek(SeekFrom::Start(0))?;
    Ok(index)
}

/// Says what it means that a live log does not begin where the archived part
/// ends, at entry `next`.
pub(crate) fn explain_gap(e: AuditError, next: u64) -> AuditError {
    match e {
        AuditError::NonSequentialIndex { expected, found } if expected == next && next == 0 => {
            AuditError::Archive(format!(
                "the log begins with entry {found}, and the entries before it are missing: they belong in the directory next to it whose name ends in .archive"
            ))
        }
        AuditError::NonSequentialIndex { expected, found } if expected == next => {
            AuditError::Archive(format!(
                "the log begins with entry {found}, but its archived part ends before entry {next}: the two do not belong together, or entries are missing"
            ))
        }
        e => e,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AuditChain, LogFile, OpenLog, open_log, open_persistent};

    /// Takes the live file and the archive directory to another state.
    type Crash = fn(&Path, &Path);
    /// Changes something in the archive directory.
    type Change = fn(&Path);

    fn temp_log() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        (dir, path)
    }

    fn add(chain: &mut AuditChain, n: u64) {
        for _ in 0..n {
            let i = chain.len();
            let _ = chain.append_deferred(format!("event {i} \u{e9}\n\"x\" by alice"));
        }
        assert!(chain.is_healthy(), "{:?}", chain.degradation());
    }

    /// Opens a log, adds entries, waits for the compression, closes it.
    fn grow(path: &Path, after: u64, n: u64) -> [u8; 32] {
        let mut log = open_log(path, after).unwrap();
        add(&mut log.chain, n);
        log.archive.wait_idle();
        assert_eq!(log.archive.error(), None);
        log.chain.tip_hash()
    }

    fn names(path: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(archive_dir(path))
            .unwrap()
            .map(|f| f.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    fn read_all(path: &Path) -> Result<Vec<AuditEntry>, AuditError> {
        LogReader::open(path)?.collect()
    }

    /// The log is whole, in every way there is to read it, and goes on.
    fn assert_whole(path: &Path, after: u64, len: u64, tip: [u8; 32]) {
        let before = read_all(path).unwrap();
        assert_eq!(
            (before.len() as u64, before.last().unwrap().hash),
            (len, tip)
        );
        let OpenLog {
            mut chain,
            torn_tail,
            archive,
        } = open_log(path, after).unwrap();
        assert!(!torn_tail);
        assert_eq!((chain.len(), chain.tip_hash()), (len, tip));
        assert_eq!(chain.genesis(), Some(before[0].hash));
        chain.verify().unwrap();
        archive.wait_idle();
        assert_eq!(archive.error(), None);
        assert_eq!(archive.check().unwrap(), archive.entries());
        let all = chain.page(0, usize::MAX).unwrap();
        verify_extends(GENESIS_HASH, 0, &all).unwrap();
        assert_eq!(all.len() as u64, len);
        add(&mut chain, 1);
        archive.wait_idle();
        assert_eq!(read_all(path).unwrap().len() as u64, len + 1);
    }

    #[test]
    fn a_log_split_into_parts_is_still_one_chain() {
        // Parts smaller, equal to and larger than a gzip member, also odd.
        for (after, total) in [(100, 1050), (BLOCK, 5 * BLOCK), (2500, 9001)] {
            let (_dir, path) = temp_log();
            let mut log = open_log(&path, after).unwrap();
            add(&mut log.chain, total);
            log.archive.wait_idle();
            let parts = (total - 1) / after;
            assert_eq!(log.archive.parts() as u64, parts);
            assert_eq!(log.archive.entries(), parts * after);
            assert_eq!(names(&path).len() as u64, parts + 1, "{:?}", names(&path));
            let again = open_log(&path, after).unwrap();
            for chain in [&log.chain, &again.chain] {
                assert_eq!(chain.len(), total);
                let all = chain.page(0, usize::MAX).unwrap();
                verify_extends(GENESIS_HASH, 0, &all).unwrap();
                assert_eq!(all.last().unwrap().hash, chain.tip_hash());
                for edge in [0, after, BLOCK, 2 * after, parts * after, total] {
                    for from in edge.saturating_sub(2)..edge + 3 {
                        for max in [0, 1, 3, after as usize, 3 * after as usize + 1] {
                            let page = chain.page(from, max).unwrap();
                            let begin = from.min(total) as usize;
                            let want = &all[begin..(begin + max).min(all.len())];
                            assert_eq!(page.len(), want.len(), "from {from}, max {max}");
                            assert!(page.iter().zip(want).all(|(a, b)| a.hash == b.hash));
                        }
                    }
                }
            }
            assert_eq!(read_all(&path).unwrap().len() as u64, total);
            drop((log, again));
            let tip = read_all(&path).unwrap().last().unwrap().hash;
            assert_whole(&path, after, total, tip);
        }
    }

    /// What the documentation promises for the day this program is gone.
    #[test]
    fn unpacking_every_part_gives_the_original_log_back() {
        let (_dir, path) = temp_log();
        let (_dir2, plain) = temp_log();
        grow(&path, 1500, 4000);
        let mut text = Vec::new();
        for name in names(&path).iter().filter(|n| n.ends_with(".gz")) {
            let file = File::open(archive_dir(&path).join(name)).unwrap();
            MultiGzDecoder::new(BufReader::new(file))
                .read_to_end(&mut text)
                .unwrap();
        }
        text.extend(std::fs::read(&path).unwrap());
        std::fs::write(&plain, text).unwrap();
        let (chain, _) = open_persistent(&plain).unwrap();
        assert_eq!(chain.len(), 4000);
        assert_eq!(chain.tip_hash(), read_all(&path).unwrap()[3999].hash);
    }

    #[test]
    fn a_long_log_from_before_becomes_the_first_part() {
        let (_dir, path) = temp_log();
        {
            let (mut chain, _) = open_persistent(&path).unwrap();
            add(&mut chain, 5000);
        }
        assert!(!archive_dir(&path).exists(), "0 means never");
        let tip = grow(&path, 1000, 1);
        assert_eq!(names(&path), ["000000000000.jsonl.gz", INDEX]);
        assert_whole(&path, 1000, 5001, tip);
        // Turned off again, what is archived is still part of the log.
        let tip = grow(&path, 0, 3000);
        assert_eq!(names(&path).len(), 2);
        assert_whole(&path, 0, 8002, tip);
    }

    /// A crash after each step the module's description lists.
    #[test]
    fn a_crash_at_any_step_loses_nothing() {
        let steps: [(&str, Crash); 7] = [
            ("moved, no successor", |live, dir| {
                // Undo everything after the move, with an empty successor.
                unpack_last(dir);
                std::fs::remove_file(live).unwrap();
            }),
            ("successor created", |_, dir| unpack_last(dir)),
            ("compressing", |_, dir| {
                let gz = std::fs::read(dir.join(packed_name(300))).unwrap();
                unpack_last(dir);
                let temp = dir.join(format!("{}.tmp", packed_name(300)));
                std::fs::write(temp, &gz[..gz.len() / 2]).unwrap();
            }),
            ("compressed, not listed", |_, dir| {
                let gz = std::fs::read(dir.join(packed_name(300))).unwrap();
                unpack_last(dir);
                std::fs::write(dir.join(packed_name(300)), gz).unwrap();
            }),
            ("half listed", |_, dir| {
                let gz = std::fs::read(dir.join(packed_name(300))).unwrap();
                let index = std::fs::read(dir.join(INDEX)).unwrap();
                unpack_last(dir);
                std::fs::write(dir.join(packed_name(300)), gz).unwrap();
                std::fs::write(dir.join(INDEX), &index[..index.len() - 40]).unwrap();
            }),
            ("listed whole but for its newline", |_, dir| {
                let gz = std::fs::read(dir.join(packed_name(300))).unwrap();
                let index = std::fs::read(dir.join(INDEX)).unwrap();
                unpack_last(dir);
                std::fs::write(dir.join(packed_name(300)), gz).unwrap();
                std::fs::write(dir.join(INDEX), &index[..index.len() - 1]).unwrap();
            }),
            ("listed, not deleted", |_, dir| {
                let gz = std::fs::read(dir.join(packed_name(300))).unwrap();
                let index = std::fs::read(dir.join(INDEX)).unwrap();
                unpack_last(dir);
                std::fs::write(dir.join(packed_name(300)), gz).unwrap();
                std::fs::write(dir.join(INDEX), index).unwrap();
            }),
        ];
        for (what, crash) in steps {
            let (_dir, path) = temp_log();
            // Four whole parts; the live file has been created and is empty.
            grow(&path, 100, 401);
            let text = std::fs::read(&path).unwrap();
            assert_eq!(text.iter().filter(|b| **b == b'\n').count(), 1);
            std::fs::write(&path, "").unwrap();
            crash(&path, &archive_dir(&path));
            let tip = read_all(&path).unwrap()[399].hash;
            println!("crash: {what}");
            assert_whole(&path, 100, 400, tip);
            assert_eq!(
                names(&path),
                [
                    "000000000000.jsonl.gz",
                    "000000000100.jsonl.gz",
                    "000000000200.jsonl.gz",
                    "000000000300.jsonl.gz",
                    INDEX
                ],
                "{what}"
            );
        }
    }

    /// Takes the part beginning with entry 300 back to where it was closed
    /// and not compressed.
    fn unpack_last(dir: &Path) {
        let gz = dir.join(packed_name(300));
        let mut text = Vec::new();
        MultiGzDecoder::new(BufReader::new(File::open(&gz).unwrap()))
            .read_to_end(&mut text)
            .unwrap();
        std::fs::write(dir.join(plain_name(300)), text).unwrap();
        std::fs::remove_file(gz).unwrap();
        let index = std::fs::read_to_string(dir.join(INDEX)).unwrap();
        let first: String = index.split_inclusive('\n').take(3).collect();
        std::fs::write(dir.join(INDEX), first).unwrap();
    }

    #[test]
    fn changes_to_the_archive_are_found() {
        /// Repacks a part with something changed, and lists it as if that
        /// was what had been archived.
        fn forge(dir: &Path, first: u64, change: impl Fn(String) -> String) {
            let gz = dir.join(packed_name(first));
            let mut text = String::new();
            MultiGzDecoder::new(BufReader::new(File::open(&gz).unwrap()))
                .read_to_string(&mut text)
                .unwrap();
            let mut out = GzEncoder::new(Vec::new(), Compression::default());
            out.write_all(change(text).as_bytes()).unwrap();
            let bytes = out.finish().unwrap();
            let lines: String = std::fs::read_to_string(dir.join(INDEX))
                .unwrap()
                .lines()
                .map(|l| {
                    let mut p: Packed = serde_json::from_str(l).unwrap();
                    if p.first == first {
                        p.bytes = bytes.len() as u64;
                        p.sha256 = Sha256::digest(&bytes).into();
                    }
                    serde_json::to_string(&p).unwrap() + "\n"
                })
                .collect();
            std::fs::write(gz, bytes).unwrap();
            std::fs::write(dir.join(INDEX), lines).unwrap();
        }
        let changes: [(&str, Change); 6] = [
            ("SHA-256 differs", |dir| {
                let p = dir.join(packed_name(100));
                let mut bytes = std::fs::read(&p).unwrap();
                let middle = bytes.len() / 2;
                bytes[middle] ^= 1;
                std::fs::write(p, bytes).unwrap();
            }),
            ("000000000200.jsonl.gz", |dir| {
                std::fs::remove_file(dir.join(packed_name(200))).unwrap();
            }),
            ("SHA-256 differs", |dir| {
                std::fs::copy(dir.join(packed_name(0)), dir.join(packed_name(200))).unwrap();
            }),
            ("integrity violation at index 150", |dir| {
                forge(dir, 100, |t| t.replace("event 150 ", "event 151 "))
            }),
            ("entries end at 199", |dir| {
                forge(dir, 100, |t| {
                    let mut lines: Vec<&str> = t.lines().collect();
                    lines.pop();
                    lines.join("\n") + "\n"
                })
            }),
            ("not sequential", |dir| {
                forge(dir, 100, |t| {
                    let lines: Vec<&str> = t.lines().skip(1).collect();
                    lines.join("\n") + "\n"
                })
            }),
        ];
        for (expected, change) in changes {
            let (_dir, path) = temp_log();
            grow(&path, 100, 350);
            change(&archive_dir(&path));
            // The node starts, for the live log is in order; its check of the
            // archive finds it, and so does `verify`.
            let log = open_log(&path, 100).unwrap();
            let found = log.archive.check().unwrap_err().to_string();
            assert!(found.contains(expected), "{found}");
            let found = read_all(&path).unwrap_err().to_string();
            assert!(found.contains(expected), "{found}");
        }
    }

    #[test]
    fn a_log_and_an_archive_that_do_not_fit_are_refused() {
        let refused = |path: &Path, expected: &str| {
            let live = std::fs::read(path).ok();
            for e in [
                open_log(path, 100).unwrap_err().to_string(),
                read_all(path).unwrap_err().to_string(),
            ] {
                assert!(e.contains(expected), "{e}");
            }
            assert_eq!(std::fs::read(path).ok(), live, "the evidence is untouched");
        };
        let edit_index = |path: &Path, edit: &dyn Fn(Vec<&str>) -> String| {
            let index = archive_dir(path).join(INDEX);
            let text = std::fs::read_to_string(&index).unwrap();
            std::fs::write(index, edit(text.lines().collect())).unwrap();
        };
        let new = || {
            let (dir, path) = temp_log();
            grow(&path, 100, 350);
            (dir, path)
        };

        let (_d, path) = new();
        std::fs::rename(archive_dir(&path), path.with_extension("gone")).unwrap();
        refused(&path, "the entries before it are missing");

        let (_d, path) = new();
        edit_index(&path, &|l| l[..2].join("\n") + "\n");
        refused(&path, "begins with entry 300");

        let (_d, path) = new();
        edit_index(&path, &|l| [l[0], l[2]].join("\n") + "\n");
        refused(&path, "does not continue the one before it");

        // The numbers go on, the hashes do not.
        let (_d, path) = new();
        edit_index(&path, &|l| {
            let mut second: Packed = serde_json::from_str(l[1]).unwrap();
            second.prev_hash[0] ^= 1;
            let second = serde_json::to_string(&second).unwrap();
            [l[0], &second, l[2]].join("\n") + "\n"
        });
        refused(&path, "does not continue the one before it");

        let (_d, path) = new();
        edit_index(&path, &|_| "nonsense\n".into());
        refused(&path, "line 1");

        // The live file of another log, at the same place.
        let (_d, path) = new();
        let (_d2, other) = new();
        std::fs::copy(&other, &path).unwrap();
        refused(&path, "prev_hash does not link");

        // The whole log put back while its archive is still there.
        let (_d, path) = new();
        let whole: String = read_all(&path)
            .unwrap()
            .iter()
            .map(|e| serde_json::to_string(e).unwrap() + "\n")
            .collect();
        std::fs::write(&path, &whole).unwrap();
        refused(&path, "begins with entry 0");
        std::fs::remove_dir_all(archive_dir(&path)).unwrap();
        assert_eq!(open_log(&path, 100).unwrap().chain.len(), 350);

        // A part changed while it waited to be compressed.
        let (_d, path) = temp_log();
        grow(&path, 100, 401);
        let dir = archive_dir(&path);
        unpack_last(&dir);
        let plain = dir.join(plain_name(300));
        let text = std::fs::read_to_string(&plain).unwrap();
        std::fs::write(&plain, text.replace("event 350 ", "event 351 ")).unwrap();
        refused(&path, "index 350");
    }

    /// A chain waits for entries in a file that has been closed since.
    #[test]
    fn waiting_for_entries_works_across_a_change_of_files() {
        let (_dir, path) = temp_log();
        let log = open_log(&path, 40).unwrap();
        let chain = Arc::new(Mutex::new(log.chain));
        let threads: Vec<_> = (0..8)
            .map(|t| {
                let chain = chain.clone();
                std::thread::spawn(move || {
                    for i in 0..50 {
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
        log.archive.wait_idle();
        let (healthy, tip) = {
            let chain = chain.lock().unwrap();
            (chain.is_healthy(), chain.tip_hash())
        };
        assert!(healthy);
        assert_eq!(log.archive.parts(), 9);
        drop(chain);
        assert_whole(&path, 40, 400, tip);
    }

    /// Opened again while the first one is still compressing: the two must
    /// not write the same files. (Loading a copy again did that in 0.2.5.)
    #[test]
    fn opening_a_log_again_waits_for_the_compression_under_way() {
        for _ in 0..5 {
            let (_dir, path) = temp_log();
            let mut first = open_log(&path, 2000).unwrap();
            add(&mut first.chain, 2100);
            let tip = first.chain.tip_hash();
            let second = open_log(&path, 2000).unwrap();
            let third = open_log(&path, 2000).unwrap();
            for log in [&first, &second, &third] {
                log.archive.wait_idle();
                assert_eq!(log.archive.error(), None);
            }
            assert_eq!(third.archive.check().unwrap(), 2000);
            drop((first, second, third));
            assert_whole(&path, 2000, 2100, tip);
        }
    }

    /// Closing a file syncs it, so nobody has to do that again.
    #[test]
    fn entries_in_a_closed_file_are_durable_already() {
        let (_dir, path) = temp_log();
        let mut log = open_log(&path, 10).unwrap();
        let first: Vec<_> = (0..10)
            .map(|i| log.chain.append_deferred(format!("event {i}")))
            .collect();
        let group = first[0].group().unwrap().clone();
        let next = log.chain.append_deferred("in the next file");
        assert!(!Arc::ptr_eq(&group, next.group().unwrap()));
        for d in first {
            d.wait().unwrap();
        }
        assert_eq!(group.sync_count(), 0);
        next.wait().unwrap();
    }

    /// A part that cannot be compressed stays readable and is tried again;
    /// one that changed since it was closed is not taken over.
    #[test]
    fn a_part_that_changed_before_it_was_compressed_is_not_accepted() {
        let (_dir, path) = temp_log();
        let mut log = open_log(&path, 100).unwrap();
        let dir = archive_dir(&path);
        // A directory where the temporary file should be.
        let blocked = dir.join(format!("{}.tmp", packed_name(0)));
        std::fs::create_dir_all(&blocked).unwrap();
        add(&mut log.chain, 150);
        log.archive.wait_idle();
        assert!(log.archive.error().is_some());
        assert_eq!(log.archive.check().unwrap(), 100);
        assert_eq!(log.chain.page(0, 150).unwrap().len(), 150);

        // Its last entry is cut off: what is left still verifies by itself.
        let plain = dir.join(plain_name(0));
        let whole = std::fs::read_to_string(&plain).unwrap();
        let cut: String = whole.split_inclusive('\n').take(99).collect();
        std::fs::write(&plain, cut).unwrap();
        let e = log.archive.check().unwrap_err().to_string();
        assert!(e.contains("does not end where it did"), "{e}");
        std::fs::remove_dir(&blocked).unwrap();
        log.archive.compress();
        log.archive.wait_idle();
        let e = log.archive.error().unwrap();
        assert!(e.contains("changed after it was closed"), "{e}");
        assert!(plain.exists(), "the evidence is kept");

        std::fs::write(&plain, whole).unwrap();
        log.archive.compress();
        log.archive.wait_idle();
        assert_eq!(log.archive.error(), None);
        assert_eq!(names(&path), ["000000000000.jsonl.gz", INDEX]);
        let tip = log.chain.tip_hash();
        drop(log);
        assert_whole(&path, 100, 150, tip);
    }

    /// Opened again and again while a file is closed every few entries, so
    /// that some of those fall between the steps of opening.
    #[test]
    fn a_file_closed_while_the_log_is_opened_is_not_read_twice() {
        let (_dir, path) = temp_log();
        let mut log = open_log(&path, 2).unwrap();
        add(&mut log.chain, 1);
        let writer = std::thread::spawn(move || {
            add(&mut log.chain, 800);
            log.archive.wait_idle();
            assert_eq!(log.archive.error(), None);
        });
        while !writer.is_finished() {
            for entry in LogReader::open(&path).unwrap() {
                entry.unwrap();
            }
        }
        writer.join().unwrap();
        assert_eq!(read_all(&path).unwrap().len(), 801);
    }

    /// `verify` on a node that is running, and closing files all the time.
    #[test]
    fn a_log_in_use_can_be_read() {
        let (_dir, path) = temp_log();
        let mut log = open_log(&path, 150).unwrap();
        add(&mut log.chain, 1);
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stopped = stop.clone();
        let writer = std::thread::spawn(move || {
            while !stopped.load(std::sync::atomic::Ordering::SeqCst) {
                add(&mut log.chain, 10);
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            log.archive.wait_idle();
            assert_eq!(log.archive.error(), None);
            log.chain.len()
        });
        let mut last = 0;
        for _ in 0..25 {
            let mut reader = LogReader::open(&path).unwrap();
            for entry in &mut reader {
                entry.unwrap();
            }
            assert!(reader.entries_read() >= last);
            last = reader.entries_read();
        }
        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        let len = writer.join().unwrap();
        assert_eq!(read_all(&path).unwrap().len() as u64, len);
    }

    /// Failing to archive is reported, and entries go on being written.
    #[test]
    fn a_file_that_cannot_be_moved_stays_in_use_and_is_tried_again() {
        let (_dir, path) = temp_log();
        // A file where the directory should be.
        std::fs::write(archive_dir(&path), "in the way").unwrap();
        let blocked = open_log(&path, 100);
        // Whether that already fails when it is read depends on the system.
        let mut log = match blocked {
            Ok(log) => log,
            Err(_) => {
                std::fs::remove_file(archive_dir(&path)).unwrap();
                let log = open_log(&path, 100).unwrap();
                std::fs::write(archive_dir(&path), "in the way").unwrap();
                log
            }
        };
        add(&mut log.chain, 500);
        assert!(log.archive.error().is_some());
        assert_eq!(log.archive.parts(), 0);
        std::fs::remove_file(archive_dir(&path)).unwrap();
        add(&mut log.chain, 1000);
        log.archive.wait_idle();
        assert_eq!(log.archive.error(), None);
        // 1,124 entries, tried again 1,024 after the failure, and 3 times 100.
        assert_eq!(log.archive.parts(), 4);
        let tip = log.chain.tip_hash();
        drop(log);
        assert_whole(&path, 100, 1500, tip);
    }

    /// The copies of other nodes' logs are written this way.
    #[test]
    fn a_copy_is_archived_like_the_log_it_copies() {
        let mut origin = AuditChain::new();
        for i in 0..2345 {
            origin.append(format!("event {i}"));
        }
        let (_dir, path) = temp_log();
        let mut at = 0;
        while at < 2345 {
            // Opened again each time, as after a restart.
            let mut copy = LogFile::open(&path, 500).unwrap();
            assert_eq!(copy.len(), at as u64);
            for _ in 0..3 {
                let page = &origin.entries()[at..(at + 150).min(2345)];
                copy.append(page).unwrap();
                at += page.len();
            }
            assert_eq!(copy.genesis(), origin.genesis());
            assert_eq!(copy.read(at as u64 - 1, 5).unwrap()[0].hash, copy.tip());
            copy.archive().wait_idle();
        }
        let copy = LogFile::open(&path, 500).unwrap();
        assert_eq!((copy.len(), copy.tip()), (2345, origin.tip_hash()));
        assert_eq!(copy.archive().parts(), 3);
        assert_whole(&path, 500, 2345, origin.tip_hash());
    }

    /// The newest entries are in memory after a start, archived or not.
    #[test]
    fn a_new_live_file_does_not_leave_the_memory_empty() {
        let (_dir, path) = temp_log();
        grow(&path, 300, 602);
        let log = open_log(&path, 300).unwrap();
        assert_eq!(log.chain.entries().len(), 602);
        log.chain.verify().unwrap();
        grow(&path, 300, 1000);
        let log = open_log(&path, 300).unwrap();
        assert_eq!(log.chain.entries().len(), crate::chain::KEEP);
        log.chain.verify().unwrap();
    }
}
