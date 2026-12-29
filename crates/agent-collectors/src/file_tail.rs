//! Tail text files named by paths and globs, following rotation (rename and create) and
//! truncation (copytruncate).
//!
//! Files are tracked by identity (device and inode on Unix, volume serial and file index on
//! Windows), not by name: a file renamed by rotation keeps being read from its open handle
//! until it is no longer matched, drained and quiet for [`ROTATED_GRACE`] (its writer may not
//! have reopened its log yet), while the new file at the old name is read from the start. A
//! file is read by at most one reader even when several paths or globs match it.
//!
//! Every matched file is checked against the policy in [`agent_config::paths`] (canonical
//! path inside the rule's root, outside the agent's own directories, a regular file) before
//! it is opened, and all `file` rules share one cap on open files ([`OpenFiles`]). When more
//! files have something to read than the cap allows, files with nothing new are closed and only
//! their positions kept ([`Parked`]); one is opened again when a scan finds its length changed.
//!
//! Each file's checkpoint is its identity plus the byte offset after the last complete event
//! handed to the pipeline. A partial last line is not sent until its newline arrives, or until
//! the file is rotated away; a pending multiline event is checkpointed at its first line, so a
//! restart reads and joins it again. Lines left in a file that was rotated while the agent was
//! stopped are read from the renamed file next to it.
//!
//! The rule's `format` picks how bytes become events: text lines (default), audit records
//! merged per event ([`crate::auditd`], checkpointed at the first record of the oldest
//! unfinished event), or fixed-size binary utmp records ([`crate::utmp`]).

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use agent_config::multiline::{self, Assembled, Assembler, Multiline};
use agent_config::{FileFormat, MultilineConfig, Rule, StartAt, paths};
use serde_json::{Map, Value};

use crate::hash::Fnv;
use crate::open::{open_canonical, open_checked};
use crate::writer::WriterWatch;
use crate::{
    Batch, Checkpoint, Collector, CollectorError, EventTemplate, FilePosition, MAX_POLL_BYTES,
    auditd, time, utmp,
};

/// How often open files are checked for new data, rotation and truncation.
const CHECK_INTERVAL: Duration = Duration::from_millis(250);
/// How often globs are expanded again to find new files. Plain paths are checked on every
/// poll.
const GLOB_SCAN_INTERVAL: Duration = Duration::from_secs(5);
const READ_CHUNK: usize = 64 * 1024;
/// How long a drained file that is no longer matched is kept open without new data. logrotate
/// renames a log before it signals the daemon to reopen it, and lines written in between go to
/// the renamed file. Not on Windows: a writer there closes its log before it can be renamed,
/// and an open handle to a deleted file can block a new file from taking its name.
const ROTATED_GRACE: Duration = if cfg!(windows) {
    Duration::ZERO
} else {
    Duration::from_secs(30)
};
/// How long an open file must have had no new line before its slot can go to another file.
const IDLE_AFTER: Duration = Duration::from_secs(5);
/// How long a file with something to read waits for a slot before the log says so.
const SLOT_WAIT: Duration = Duration::from_secs(30);
/// Most files followed without being open, for all rules. Their positions are part of every
/// checkpoint written.
const MAX_PARKED: usize = 4096;
/// How much of what was last read of a parked file is kept, to tell whether it was written anew.
const TAIL_BYTES: u64 = 64;
/// How often, and how far apart, files rotated while the agent was stopped are looked for.
const RESUME_TRIES: u32 = 3;
const RESUME_RETRY: Duration = Duration::from_millis(100);
/// How long a copy of a followed file is left alone, for that file to be truncated. After that
/// it is only a copy, and followed from its end.
const COPY_WAIT: Duration = Duration::from_secs(60);
/// After this long without a look at the files, as while the disk buffer cannot be written, they may
/// have been rotated more than once.
const STALLED_AFTER: Duration = Duration::from_secs(5);
/// Identities of rotated-away files remembered so a rename into a matched name resumes
/// instead of re-reading.
const MAX_RETIRED: usize = 4096;
/// Cap on remembered paths that have already produced a warning.
const MAX_WARNED: usize = 4096;
/// Most paths one glob expansion walks.
const MAX_GLOB_MATCHES: usize = 100_000;
/// Rotated copies that no longer hold the lines as they were written.
const COMPRESSED: &[&str] = &[".gz", ".bz2", ".xz", ".zst", ".lz4", ".zip", ".Z"];

type FileId = (u64, u64);

/// The names in some directories, with their inode numbers where the listing has them.
type Listings = HashMap<PathBuf, Vec<(String, Option<u64>)>>;

/// The inode number of what `entry` is, without opening it. `None` for a link, which counts as
/// what it leads to, and on Windows.
#[cfg(unix)]
fn listed_ino(entry: &std::fs::DirEntry) -> Option<u64> {
    use std::os::unix::fs::DirEntryExt;
    entry
        .file_type()
        .is_ok_and(|t| !t.is_symlink())
        .then(|| entry.ino())
}

#[cfg(windows)]
fn listed_ino(_: &std::fs::DirEntry) -> Option<u64> {
    None
}

/// A cap on files open for tailing, shared by every `file` rule.
#[derive(Debug)]
pub struct OpenFiles {
    max: usize,
    used: AtomicUsize,
    /// Files with something to read and no slot.
    wanted: AtomicUsize,
}

impl OpenFiles {
    pub fn new(max: usize) -> Arc<Self> {
        Arc::new(Self {
            max,
            used: AtomicUsize::new(0),
            wanted: AtomicUsize::new(0),
        })
    }

    /// Take a slot, released when the returned guard drops. `None` at the cap.
    pub fn acquire(self: &Arc<Self>) -> Option<FileSlot> {
        self.used
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < self.max).then_some(n + 1)
            })
            .ok()
            .map(|_| FileSlot(Arc::clone(self)))
    }

    /// Take a slot also at the cap.
    fn acquire_beyond(self: &Arc<Self>) -> FileSlot {
        self.used.fetch_add(1, Ordering::AcqRel);
        FileSlot(Arc::clone(self))
    }

    pub fn in_use(&self) -> usize {
        self.used.load(Ordering::Acquire)
    }

    fn at_cap(&self) -> bool {
        self.in_use() >= self.max
    }

    /// How many slots must be given back for every waiting file to get one.
    fn short(&self) -> usize {
        let free = self.max.saturating_sub(self.in_use());
        self.wanted.load(Ordering::Acquire).saturating_sub(free)
    }
}

/// How many files of one rule are waiting for a slot; withdrawn when dropped.
#[derive(Debug)]
struct Demand {
    files: Arc<OpenFiles>,
    count: usize,
}

impl Demand {
    fn set(&mut self, count: usize) {
        self.files.wanted.fetch_add(count, Ordering::AcqRel);
        self.files.wanted.fetch_sub(self.count, Ordering::AcqRel);
        self.count = count;
    }
}

impl Drop for Demand {
    fn drop(&mut self) {
        self.set(0);
    }
}

/// One open-file slot.
#[derive(Debug)]
pub struct FileSlot(Arc<OpenFiles>);

impl Drop for FileSlot {
    fn drop(&mut self) {
        self.0.used.fetch_sub(1, Ordering::AcqRel);
    }
}

/// What collectors share across rules.
#[derive(Debug, Clone)]
pub struct CollectorEnv {
    /// Directories no rule may read (see [`agent_config::paths::protected_dirs`]).
    pub protected: Vec<PathBuf>,
    pub open_files: Arc<OpenFiles>,
    /// The cap on files followed without being open.
    parked_files: Arc<OpenFiles>,
}

impl CollectorEnv {
    pub fn new(protected: Vec<PathBuf>, max_open_files: usize) -> Self {
        Self {
            protected,
            open_files: OpenFiles::new(max_open_files),
            parked_files: OpenFiles::new(MAX_PARKED),
        }
    }

    /// As many files are followed, open or not, as may be.
    fn is_full(&self) -> bool {
        let (open, parked) = (&self.open_files, &self.parked_files);
        open.in_use() + parked.in_use() >= open.max + parked.max
    }

    pub fn for_config(config: &agent_config::AgentConfig) -> Self {
        Self::new(config.protected_dirs(), config.max_open_files as usize)
    }
}

impl Default for CollectorEnv {
    fn default() -> Self {
        Self::new(Vec::new(), agent_config::DEFAULT_MAX_OPEN_FILES as usize)
    }
}

/// What a `file` rule reads.
#[derive(Debug, Clone)]
pub struct FileSpec {
    pub paths: Vec<PathBuf>,
    pub exclude: Vec<String>,
    pub start_at: StartAt,
    pub max_line_bytes: usize,
    pub multiline: Option<MultilineConfig>,
    pub format: FileFormat,
    /// `format = "utmp"`: the record layout, [`utmp::Layout::NATIVE`] unless testing.
    pub utmp_layout: utmp::Layout,
}

impl FileSpec {
    pub fn new(paths: Vec<PathBuf>, start_at: StartAt) -> Self {
        Self {
            paths,
            exclude: Vec::new(),
            start_at,
            max_line_bytes: agent_config::DEFAULT_MAX_LINE_BYTES as usize,
            multiline: None,
            format: FileFormat::Lines,
            utmp_layout: utmp::Layout::NATIVE,
        }
    }

    pub fn from_rule(rule: &Rule) -> Self {
        Self {
            paths: rule.paths.clone(),
            exclude: rule.exclude.clone(),
            start_at: rule.start_at,
            max_line_bytes: rule.max_line_bytes(),
            multiline: rule.multiline.clone(),
            format: rule.format,
            utmp_layout: utmp::Layout::NATIVE,
        }
    }

    fn paths_hash(&self) -> u64 {
        let mut hash = Fnv::default();
        for path in &self.paths {
            hash.write(path.as_os_str().as_encoded_bytes());
        }
        // So that a path does not pass for an exclusion.
        hash.write(b"");
        for name in &self.exclude {
            hash.write(name.as_bytes());
        }
        hash.0
    }
}

#[derive(Debug)]
struct Watch {
    /// Set for a glob; plain paths are checked directly.
    glob: Option<String>,
    path: PathBuf,
    root: PathBuf,
}

#[derive(Debug)]
enum Exclude {
    /// Has a path separator: matched against the whole path.
    Path(glob::Pattern),
    /// Matched against the file name.
    Name(glob::Pattern),
}

fn match_options() -> glob::MatchOptions {
    glob::MatchOptions {
        case_sensitive: !cfg!(windows),
        require_literal_separator: true,
        require_literal_leading_dot: false,
    }
}

#[derive(Debug, Default)]
struct Retired {
    positions: HashMap<FileId, FilePosition>,
    order: VecDeque<FileId>,
}

impl Retired {
    fn insert(&mut self, pos: FilePosition, cap: usize) {
        let id = pos.id();
        if self.positions.insert(id, pos).is_none() {
            self.order.push_back(id);
            while self.positions.len() > cap {
                if let Some(oldest) = self.order.pop_front() {
                    self.positions.remove(&oldest);
                } else {
                    break;
                }
            }
        }
    }

    fn remove(&mut self, id: &FileId) -> Option<FilePosition> {
        let known = self.positions.remove(id)?;
        if let Some(pos) = self.order.iter().position(|x| x == id) {
            self.order.remove(pos);
        }
        Some(known)
    }

    fn clear(&mut self) {
        self.positions.clear();
        self.order.clear();
    }
}

#[derive(Debug)]
pub struct FileTail {
    template: EventTemplate,
    start_at: StartAt,
    max_line_bytes: usize,
    format: FileFormat,
    utmp_layout: utmp::Layout,
    watches: Vec<Watch>,
    exclude: Vec<Exclude>,
    multiline: Option<Multiline>,
    env: CollectorEnv,
    harvesters: Vec<Harvester>,
    /// Files followed without being open.
    parked: HashMap<FileId, Parked>,
    demand: Demand,
    /// Round-robin starting index across `harvesters` so one busy file cannot starve others.
    next_harvester: usize,
    retired: Retired,
    saved: BTreeMap<PathBuf, FilePosition>,
    /// Saved positions in files that were already rotated away.
    saved_rotated: Vec<(PathBuf, FilePosition)>,
    /// See [`Checkpoint::File`].
    saved_sent: Vec<auditd::Sent>,
    /// Whether the rule had the same paths, and read all they match, when `saved` was saved.
    same_paths: bool,
    /// See [`Checkpoint::File`].
    paths_hash: u64,
    /// Where reading was in files that were written anew since, to look for a copy of.
    rewritten: Vec<(PathBuf, FilePosition)>,
    /// Matched files that are copies of a followed one, and since when.
    copies: HashMap<FileId, Instant>,
    /// Last known positions for plain (non-glob) watched paths so a rotation window or temporary
    /// absence does not erase the path from `checkpoints.json` and cause `start_at = "end"` to
    /// skip a newly created file after a restart.
    plain_positions: BTreeMap<PathBuf, FilePosition>,
    first_scan: bool,
    scan_interval: Duration,
    next_scan: Instant,
    flush_after: Duration,
    rotated_grace: Duration,
    idle_after: Duration,
    slot_wait: Duration,
    copy_wait: Duration,
    /// When the files were last looked at.
    last_look: Instant,
    warned: HashMap<PathBuf, bool>,
    warned_overflow: bool,
    /// The first file or directory the latest scan could not read, and why.
    unreadable: Option<String>,
    /// For the files of syslog and auditd.
    writer: Option<WriterWatch>,
    chunk: Vec<u8>,
}

/// A matched file that is not open: it has nothing new, or is waiting for a slot.
#[derive(Debug)]
struct Parked {
    path: PathBuf,
    /// The file `path` led to, which rotation renames.
    canonical: PathBuf,
    /// The checkpoint position.
    pos: FilePosition,
    /// The length up to which it has been read: past `pos` if its last line is unfinished.
    len: u64,
    /// The bytes before `len`; empty if it has not been open.
    tail: Vec<u8>,
    /// When it was last changed, if it has been open.
    modified: Option<SystemTime>,
    /// Matched by the latest scan.
    seen: bool,
    /// Not found by the latest scan. Only a file missed twice in a row is gone: it may have been
    /// renamed while it was looked for.
    missed: bool,
    waiting_since: Option<Instant>,
    /// Since when it is no longer matched, with nothing new.
    quiet_since: Option<Instant>,
    _slot: FileSlot,
}

impl Parked {
    /// Whether `file`, now `len` bytes long, has only been added to.
    fn continues_in(&self, file: &File, len: u64) -> bool {
        self.len <= len
            && holds(file, self.pos)
            && (self.tail.is_empty() || tail(file, self.len).is_ok_and(|now| now == self.tail))
    }
}

/// The last bytes of `file` before `end`. Leaves the file's position as it was.
fn tail(mut file: &File, end: u64) -> io::Result<Vec<u8>> {
    let from = end.saturating_sub(TAIL_BYTES);
    let position = file.stream_position()?;
    file.seek(SeekFrom::Start(from))?;
    let mut bytes = Vec::new();
    let read = file.take(end - from).read_to_end(&mut bytes);
    file.seek(SeekFrom::Start(position))?;
    if (read? as u64) < end - from {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    Ok(bytes)
}

/// See [`FilePosition::mark`]. `None` at the start of a file, or if it cannot be read.
fn mark(file: &File, offset: u64) -> Option<u64> {
    try_mark(file, offset).ok().flatten()
}

fn try_mark(file: &File, offset: u64) -> io::Result<Option<u64>> {
    if offset == 0 {
        return Ok(None);
    }
    let mut hash = Fnv::default();
    hash.write(&tail(file, offset)?);
    Ok(Some(hash.0))
}

/// When `file` was last changed, in microseconds.
fn modified_us(file: &File) -> Option<u64> {
    as_us(file.metadata().ok()?.modified().ok()?)
}

fn as_us(time: SystemTime) -> Option<u64> {
    let since = time.duration_since(SystemTime::UNIX_EPOCH).ok()?;
    u64::try_from(since.as_micros()).ok()
}

/// Whether `name` is `log` as a rotation names it: with a number or a date added. A log of
/// something else may have a like name (`cron` and `cron.log`).
fn is_rotation_of(log: &str, name: &str) -> bool {
    name.strip_prefix(log).is_some_and(|added| {
        added.starts_with(['.', '-', '_'])
            && added.contains(|c: char| c.is_ascii_digit())
            && added
                .chars()
                .all(|c| c.is_ascii_digit() || ".-_".contains(c))
    })
}

/// Whether `file` still holds what was read up to `pos`, as far as can be told.
fn holds(file: &File, pos: FilePosition) -> bool {
    pos.mark.is_none()
        || match try_mark(file, pos.offset) {
            Ok(now) => now == pos.mark,
            // Too short is an answer; a file that cannot be read now is not.
            Err(e) => e.kind() != io::ErrorKind::UnexpectedEof,
        }
}

/// One line read from a file, with the offset it starts at.
#[derive(Debug)]
struct Line {
    bytes: Vec<u8>,
    truncated: bool,
    start: u64,
}

/// How the text in a file is written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Encoding {
    /// UTF-8, or anything else that is passed on as it is.
    Bytes,
    Utf16Le,
    Utf16Be,
}

impl Encoding {
    /// By the first two bytes of a file. Files in UTF-16 start with a byte order mark, which no
    /// text in UTF-8 does. After a file was truncated its writer may go on without one: `before`
    /// is what the file was in until then.
    fn of(first: [u8; 2], before: Option<Self>) -> Self {
        match (first, before) {
            ([0xff, 0xfe], _) | ([_, 0], Some(Self::Utf16Le)) => Self::Utf16Le,
            ([0xfe, 0xff], _) | ([0, _], Some(Self::Utf16Be)) => Self::Utf16Be,
            _ => Self::Bytes,
        }
    }

    fn line_feed(self) -> &'static [u8] {
        match self {
            Self::Bytes => b"\n",
            Self::Utf16Le => b"\n\0",
            Self::Utf16Be => b"\0\n",
        }
    }

    fn carriage_return(self) -> &'static [u8] {
        match self {
            Self::Bytes => b"\r",
            Self::Utf16Le => b"\r\0",
            Self::Utf16Be => b"\0\r",
        }
    }

    /// Bytes per code unit.
    fn width(self) -> usize {
        self.line_feed().len()
    }

    /// Where the first line feed in `bytes`, which start at a code unit, is.
    fn find_line_feed(self, bytes: &[u8]) -> Option<usize> {
        if self == Self::Bytes {
            return bytes.iter().position(|&b| b == b'\n');
        }
        bytes
            .chunks_exact(self.width())
            .position(|unit| unit == self.line_feed())
            .map(|i| i * self.width())
    }

    /// How many bytes of a line to keep so that it holds `max` bytes of UTF-8, to which a code
    /// unit adds at least one, after a byte order mark.
    fn room(self, max: usize) -> usize {
        match self {
            Self::Bytes => max,
            _ => max.saturating_mul(2).saturating_add(2),
        }
    }

    /// `line` in UTF-8, and whether it had to be cut to `max` bytes.
    fn decode(self, line: Vec<u8>, max: usize) -> (Vec<u8>, bool) {
        let unit = match self {
            Self::Bytes => return (line, false),
            Self::Utf16Le => u16::from_le_bytes,
            Self::Utf16Be => u16::from_be_bytes,
        };
        let units = line.chunks_exact(2).map(|b| unit([b[0], b[1]]));
        let mut text: String = char::decode_utf16(units)
            .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
            .collect();
        if text.starts_with('\u{feff}') {
            text.remove(0);
        }
        let cut = text.len() > max;
        text.truncate(text.floor_char_boundary(max));
        (text.into_bytes(), cut)
    }
}

/// Reads one file (one identity).
#[derive(Debug)]
struct Harvester {
    /// The path it was last matched at: `attrs.path` and the checkpoint key.
    path: PathBuf,
    /// Matched by the latest scan.
    seen: bool,
    closed: bool,
    /// Closed due to an I/O error rather than draining to EOF after rotation/removal.
    failed: bool,
    file: File,
    id: FileId,
    /// After the last complete line: the checkpoint offset without multiline.
    offset: u64,
    /// The position after all that was read, when it was last asked for. What was in the file before it
    /// tells whether it is still the same, and where to go on in a copy of it.
    known: Option<FilePosition>,
    /// Where to resume, if that is not `known` but the start of an event that is not finished.
    resume_at: Option<FilePosition>,
    /// When the file was last changed, as of the latest look at it.
    modified: Option<SystemTime>,
    /// Where reading was when the file was truncated.
    rewritten: Option<FilePosition>,
    /// After the last byte consumed (`offset` plus the partial line, including any bytes
    /// discarded from an over-long line).
    read_pos: u64,
    partial: Vec<u8>,
    partial_truncated: bool,
    /// Trailing `\r` held back from the previous read chunk until the next byte shows whether
    /// it belongs to `\r\n`.
    pending_cr: bool,
    assembler: Option<Assembler>,
    audit: Option<auditd::Assembler>,
    /// `format = "utmp"`: fixed-size records instead of lines.
    record_size: Option<usize>,
    /// `None` until the start of the file has been seen.
    encoding: Option<Encoding>,
    /// See [`Encoding::of`].
    encoding_before: Option<Encoding>,
    last_line: Instant,
    /// Since when a file no longer matched has had no new data.
    quiet_since: Option<Instant>,
    _slot: FileSlot,
}

/// Identity and length of the file at `path`; `None` if there is none.
#[cfg(unix)]
fn path_id(path: &Path) -> io::Result<Option<(FileId, u64)>> {
    use std::os::unix::fs::MetadataExt;
    match std::fs::metadata(path) {
        Ok(meta) => Ok(Some(((meta.dev(), meta.ino()), meta.len()))),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

#[cfg(unix)]
fn handle_id(file: &File) -> io::Result<FileId> {
    use std::os::unix::fs::MetadataExt;
    let meta = file.metadata()?;
    Ok((meta.dev(), meta.ino()))
}

// Windows has no inode in std metadata; the volume serial and file index come from the handle.
#[cfg(windows)]
fn path_id(path: &Path) -> io::Result<Option<(FileId, u64)>> {
    match File::open(path) {
        Ok(file) => Ok(Some((handle_id(&file)?, file.metadata()?.len()))),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

#[cfg(windows)]
fn handle_id(file: &File) -> io::Result<FileId> {
    crate::os::windows::file_id::file_id(file)
}

/// Whether an open file has been deleted, so its inode number can be given to a new file once
/// it is closed.
#[cfg(unix)]
fn is_deleted(file: &File) -> bool {
    use std::os::unix::fs::MetadataExt;
    file.metadata().is_ok_and(|meta| meta.nlink() == 0)
}

/// NTFS file indexes carry a sequence number, so a new file does not get a deleted one's.
#[cfg(windows)]
fn is_deleted(_: &File) -> bool {
    false
}

impl FileTail {
    pub fn new(
        template: EventTemplate,
        spec: FileSpec,
        env: CollectorEnv,
    ) -> Result<Self, CollectorError> {
        let paths_hash = spec.paths_hash();
        let multiline = spec
            .multiline
            .as_ref()
            .map(Multiline::new)
            .transpose()
            .map_err(CollectorError)?;
        let mut exclude = Vec::new();
        for pattern in &spec.exclude {
            let compiled = glob::Pattern::new(pattern)
                .map_err(|e| CollectorError(format!("exclude {pattern:?}: {e}")))?;
            exclude.push(if pattern.contains(['/', '\\']) {
                Exclude::Path(compiled)
            } else {
                Exclude::Name(compiled)
            });
        }
        let watches: Vec<Watch> = spec
            .paths
            .into_iter()
            .map(|path| {
                let text = path.to_string_lossy();
                Watch {
                    glob: paths::has_glob(&text).then(|| text.into_owned()),
                    root: paths::glob_root(&path),
                    path,
                }
            })
            .collect();
        let scan_interval = if watches.iter().any(|w| w.glob.is_some()) {
            GLOB_SCAN_INTERVAL
        } else {
            Duration::ZERO
        };
        let demand = Demand {
            files: Arc::clone(&env.open_files),
            count: 0,
        };
        Ok(Self {
            template,
            start_at: spec.start_at,
            max_line_bytes: spec.max_line_bytes,
            format: spec.format,
            utmp_layout: spec.utmp_layout,
            watches,
            exclude,
            multiline,
            env,
            harvesters: Vec::new(),
            parked: HashMap::new(),
            demand,
            next_harvester: 0,
            retired: Retired::default(),
            saved: BTreeMap::new(),
            saved_rotated: Vec::new(),
            saved_sent: Vec::new(),
            same_paths: false,
            paths_hash,
            rewritten: Vec::new(),
            copies: HashMap::new(),
            plain_positions: BTreeMap::new(),
            first_scan: true,
            scan_interval,
            next_scan: Instant::now(),
            flush_after: multiline::FLUSH_AFTER,
            rotated_grace: ROTATED_GRACE,
            idle_after: IDLE_AFTER,
            slot_wait: SLOT_WAIT,
            copy_wait: COPY_WAIT,
            last_look: Instant::now(),
            warned: HashMap::new(),
            warned_overflow: false,
            unreadable: None,
            writer: None,
            chunk: vec![0; READ_CHUNK],
        })
    }

    fn is_plain_watch(&self, path: &Path) -> bool {
        self.watches
            .iter()
            .any(|w| w.glob.is_none() && w.path == path)
    }

    fn checkpoint(&mut self) -> Checkpoint {
        let open: Vec<(bool, PathBuf, FilePosition)> = self
            .harvesters
            .iter_mut()
            .map(|h| (h.seen, h.path.clone(), h.position()))
            .collect();
        let parked = self.parked.values();
        let all: Vec<(bool, PathBuf, FilePosition)> = parked
            .map(|p| (p.seen, p.path.clone(), p.pos))
            .chain(open)
            .collect();
        let mut files = self.plain_positions.clone();
        // Files still matched win when a rotated file shares their path.
        for seen in [false, true] {
            let of_kind = all.iter().filter(|(s, ..)| *s == seen);
            files.extend(of_kind.map(|(_, path, pos)| (path.clone(), *pos)));
        }
        // A file that is still being finished must not be forgotten for the new one at its path.
        let mut rotated: Vec<(PathBuf, FilePosition)> = all
            .into_iter()
            .filter(|(seen, ..)| !seen)
            .map(|(_, path, pos)| (path, pos))
            .filter(|(path, pos)| files.get(path).is_some_and(|f| f.id() != pos.id()))
            .collect();
        rotated.sort_unstable_by(|(a, x), (b, y)| (a, x.dev, x.ino).cmp(&(b, y.dev, y.ino)));
        Checkpoint::File {
            files,
            rotated,
            paths: self.warned.is_empty().then_some(self.paths_hash),
            audit_events: self.audit_sent(),
        }
    }

    /// See [`Checkpoint::File`].
    fn audit_sent(&self) -> Vec<auditd::Sent> {
        let open = self.harvesters.iter().filter_map(|h| h.audit.as_ref());
        // Files that wait for a slot may not have been read since the start.
        let waiting = self.saved_sent.iter().filter(|_| !self.parked.is_empty());
        let mut all: Vec<_> = open
            .flat_map(auditd::Assembler::sent)
            .chain(waiting)
            .cloned()
            .collect();
        all.sort_unstable();
        all.dedup();
        all
    }

    fn excluded(&self, path: &Path) -> bool {
        let options = match_options();
        self.exclude.iter().any(|e| match e {
            Exclude::Path(p) => p.matches_path_with(path, options),
            Exclude::Name(p) => path
                .file_name()
                .is_some_and(|n| p.matches_with(&n.to_string_lossy(), options)),
        })
    }

    fn warn_once(&mut self, path: &Path, message: &str) {
        self.unreadable.get_or_insert_with(|| message.to_owned());
        if let Some(active) = self.warned.get_mut(path) {
            *active = true;
            return;
        }
        if self.warned.len() >= MAX_WARNED {
            if !self.warned_overflow {
                self.warned_overflow = true;
                log::warn!(
                    "{}: more than {MAX_WARNED} paths produced warnings; further path warnings are suppressed until existing paths recover",
                    self.template.rule_id
                );
            }
            return;
        }
        self.warned.insert(path.to_path_buf(), true);
        log::warn!("{}: {message}", self.template.rule_id);
    }

    fn warn_too_many(&mut self, path: &Path) {
        let message = format!(
            "not reading {}: {} files are open and {} more are followed (narrow the paths or raise [agent] max_open_files)",
            path.display(),
            self.env.open_files.max,
            self.env.parked_files.max,
        );
        self.warn_once(path, &message);
    }

    fn clear_warned(&mut self, path: &Path) {
        if self.warned.remove(path).is_some() && self.warned.len() < MAX_WARNED {
            self.warned_overflow = false;
        }
    }

    /// Expand paths and globs; start reading files not seen before.
    fn scan(&mut self) {
        for h in &mut self.harvesters {
            h.seen = false;
        }
        for p in self.parked.values_mut() {
            p.seen = false;
        }
        let mut waiting = 0;
        for active in self.warned.values_mut() {
            *active = false;
        }
        self.unreadable = None;
        let mut matched: Vec<(PathBuf, PathBuf, PathBuf)> = Vec::new();
        let mut matched_paths: HashSet<PathBuf> = HashSet::new();
        let mut refused: Vec<(PathBuf, String)> = Vec::new();
        for watch in &self.watches {
            let candidates: Vec<PathBuf> = match &watch.glob {
                None => vec![watch.path.clone()],
                Some(pattern) => {
                    let mut found = Vec::new();
                    let mut unlisted = None;
                    let matches = glob::glob_with(pattern, match_options());
                    for entry in matches.into_iter().flatten().take(MAX_GLOB_MATCHES) {
                        match entry {
                            Ok(path) => found.push(path),
                            Err(e) => unlisted = unlisted.or(Some(e)),
                        }
                    }
                    // A directory that cannot be listed matters when nothing else matched; a
                    // broad glob passes many that hold no logs.
                    if found.is_empty()
                        && let Some(e) = unlisted
                    {
                        let message = format!("{}: {}", e.path().display(), e.error());
                        refused.push((e.path().to_path_buf(), message));
                    }
                    found
                }
            };
            for path in candidates {
                if self.excluded(&path) || matched_paths.contains(&path) {
                    continue;
                }
                match paths::check_file(&path, &watch.root, &self.env.protected) {
                    Ok(canonical) => {
                        matched_paths.insert(path.clone());
                        matched.push((path, canonical, watch.root.clone()));
                    }
                    // A plain path that does not exist yet is picked up once it does; one that
                    // cannot be seen (a directory the agent may not read) is warned about.
                    Err(_) if matches!(path.symlink_metadata(), Err(e) if e.kind() == io::ErrorKind::NotFound) =>
                        {}
                    Err(e) => refused.push((path, e)),
                }
            }
        }
        for (path, message) in refused {
            self.warn_once(&path, &message);
        }

        let mut copies = HashMap::new();
        for (path, canonical, root) in matched {
            let Ok(Some((id, len))) = path_id(&canonical) else {
                continue;
            };
            if let Some(h) = self.harvesters.iter_mut().find(|h| h.id == id) {
                h.seen = true;
                if h.path != path && !matches!(path_id(&h.path), Ok(Some((now, _))) if now == id) {
                    // Renamed (rotated into another matched name): report it under that name.
                    h.path = path.clone();
                }
                self.clear_warned(&path);
                continue;
            }
            if let Some(p) = self.parked.get_mut(&id) {
                p.seen = true;
                p.missed = false;
                p.quiet_since = None;
                if p.path != path && !matches!(path_id(&p.path), Ok(Some((now, _))) if now == id) {
                    p.path = path.clone();
                }
                let modified = canonical.metadata().and_then(|m| m.modified()).ok();
                let changed = p.modified.is_some() && modified != p.modified;
                if changed && p.pos.offset == 0 {
                    // It may be a new file by now.
                    p.pos.modified = modified.and_then(as_us);
                }
                if p.len == len && !changed {
                    p.waiting_since = None;
                    self.clear_warned(&path);
                    continue;
                }
            }
            if !self.parked.contains_key(&id) && self.env.is_full() {
                self.warn_too_many(&path);
                continue;
            }
            let Some(slot) = self.env.open_files.acquire() else {
                waiting += usize::from(self.wait_for_slot(&path, canonical, &root, id, len));
                continue;
            };
            let mut file = match open_canonical(&canonical, &root, &self.env.protected) {
                Ok(file) => file,
                Err(e) => {
                    self.warn_once(&path, &format!("{}: {e}", path.display()));
                    continue;
                }
            };
            let (actual_id, actual_len) = match file.metadata().and_then(|meta| {
                if !meta.is_file() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "not a regular file",
                    ));
                }
                Ok((handle_id(&file)?, meta.len()))
            }) {
                Ok(info) => info,
                Err(e) => {
                    self.warn_once(&path, &format!("{}: {e}", path.display()));
                    continue;
                }
            };
            // Re-check identity on the opened handle in case the path rotated between `path_id`
            // and opening it.
            if let Some(h) = self.harvesters.iter_mut().find(|h| h.id == actual_id) {
                h.seen = true;
                if h.path != path
                    && !matches!(path_id(&h.path), Ok(Some((now, _))) if now == actual_id)
                {
                    h.path = path.clone();
                }
                self.clear_warned(&path);
                continue;
            }
            let mut copied = None;
            // A file whose place is known is not taken for a copy.
            if !self.knows(&path, &file, actual_id, actual_len)
                && self.copies_a_followed_file(&path, &file, actual_len)
            {
                // A deleted file that had the same inode number.
                self.parked.remove(&actual_id);
                let since = self.copies.get(&actual_id).copied();
                let since = since.unwrap_or_else(Instant::now);
                copies.insert(actual_id, since);
                if since.elapsed() < self.copy_wait {
                    continue;
                }
                copied = Some(self.align(FilePosition::at(actual_id, actual_len)));
            }
            let pos = match self.parked.get(&actual_id) {
                _ if copied.is_some() => copied,
                Some(p) if p.continues_in(&file, actual_len) => Some(p.pos),
                Some(p) => {
                    log::info!("{} was truncated; reading from the start", path.display());
                    if p.pos.mark.is_some() {
                        self.rewritten.push((path.clone(), p.pos));
                    }
                    None
                }
                None => Some(self.initial_position(&path, actual_id, actual_len, Some(&file))),
            };
            let pos = pos.unwrap_or(FilePosition::at(actual_id, 0));
            if let Err(e) = file.seek(SeekFrom::Start(pos.offset)) {
                self.warn_once(&path, &format!("{}: {e}", path.display()));
                continue;
            }
            let h = self.harvester(file, actual_id, path.clone(), pos.offset, slot);
            self.parked.remove(&actual_id);
            self.clear_warned(&path);
            if self.is_plain_watch(&path) {
                self.plain_positions.insert(path.clone(), pos);
            }
            self.harvesters.push(h);
        }
        self.copies = copies;
        waiting += self.follow_unmatched();
        self.demand.set(waiting);
        self.warned.retain(|_, active| *active);
        if self.warned.len() < MAX_WARNED {
            self.warned_overflow = false;
        }
        self.first_scan = false;
    }

    /// Whether a position in this file is known from before. An inode number is not enough: a new
    /// file is given that of a deleted one, on ext4 at once. Nor is the start of a file, which
    /// says nothing about it.
    fn knows(&self, path: &Path, file: &File, id: FileId, len: u64) -> bool {
        let rotated = self.saved_rotated.iter().map(|(_, pos)| pos);
        let at_path = self
            .saved
            .get(path)
            .filter(|p| self.first_scan && p.ino == id.1);
        self.saved
            .values()
            .chain(rotated)
            .filter(|p| p.id() == id)
            .chain(self.retired.positions.get(&id))
            .chain(at_path)
            .any(|&pos| pos.offset > 0 && pos.offset <= len && holds(file, pos))
            || self
                .parked
                .get(&id)
                .is_some_and(|p| p.len > 0 && p.continues_in(file, len))
    }

    /// Whether `file`, `len` bytes long, is a copy, maybe still being made, of a file that is
    /// followed next to it and has its name without something added: the first step of
    /// logrotate's copytruncate.
    fn copies_a_followed_file(&self, path: &Path, file: &File, len: u64) -> bool {
        let is_source = |source: &Path| {
            source.parent() == path.parent()
                && source != path
                && matches!((source.file_name(), path.file_name()), (Some(s), Some(p))
                    if p.as_encoded_bytes().starts_with(s.as_encoded_bytes()))
        };
        // All that was read of the source, which may have been truncated since.
        let holds_all_read =
            |pos: FilePosition| pos.mark.is_some() && pos.offset <= len && holds(file, pos);
        let so_far = mark(file, len);
        let same_so_far = |source: &File| so_far.is_some() && mark(source, len) == so_far;
        // Found to be truncated just now.
        let mut rewritten = self.rewritten.iter().filter(|(p, _)| is_source(p));
        rewritten.any(|(_, pos)| holds_all_read(*pos))
            || self
                .harvesters
                .iter()
                .filter(|h| is_source(&h.path))
                .any(|h| h.known.is_some_and(holds_all_read) || same_so_far(&h.file))
            || self
                .parked
                .values()
                .filter(|p| is_source(&p.path))
                .any(|p| {
                    holds_all_read(p.pos)
                        || self
                            .open_beside(&p.path)
                            .is_some_and(|(source, ..)| same_so_far(&source))
                })
    }

    /// Keep the place of a matched file there is no slot for. Returns whether it has something
    /// to read.
    fn wait_for_slot(
        &mut self,
        path: &Path,
        canonical: PathBuf,
        root: &Path,
        id: FileId,
        len: u64,
    ) -> bool {
        let cap = self.env.open_files.max;
        if !self.parked.contains_key(&id) {
            let Some(slot) = self.env.parked_files.acquire() else {
                self.warn_too_many(path);
                return false;
            };
            // Open for a moment, to see whether it is the file it was: by its length alone, a new
            // one with the same inode number may seem to have nothing new. There may be thousands
            // that were never read, and nothing to see in those.
            let rotated = self.saved_rotated.iter().map(|(_, pos)| pos);
            let was_read = self.retired.positions.contains_key(&id)
                || self.saved.contains_key(path)
                || self.saved.values().chain(rotated).any(|p| p.id() == id);
            let file = was_read
                .then(|| open_canonical(&canonical, root, &self.env.protected).ok())
                .flatten();
            let file = file.filter(|f| handle_id(f).is_ok_and(|now| now == id));
            let modified = canonical.metadata().and_then(|m| m.modified()).ok();
            let mut pos = self.initial_position(path, id, len, file.as_ref());
            if pos.offset == 0 {
                pos.modified = modified.and_then(as_us);
            }
            self.parked.insert(
                id,
                Parked {
                    path: path.to_path_buf(),
                    canonical,
                    pos,
                    len: pos.offset,
                    tail: Vec::new(),
                    modified,
                    seen: true,
                    missed: false,
                    waiting_since: None,
                    quiet_since: None,
                    _slot: slot,
                },
            );
        }
        let Some(p) = self
            .parked
            .get_mut(&id)
            .filter(|p| p.len != len || p.modified.is_some())
        else {
            return false;
        };
        let since = *p.waiting_since.get_or_insert_with(Instant::now);
        if since.elapsed() >= self.slot_wait {
            self.warn_once(
                path,
                &format!(
                    "{} is waiting to be read: {cap} files are already open and busy (raise [agent] max_open_files)",
                    path.display()
                ),
            );
        }
        true
    }

    /// Follow files that were rotated or removed while they were not open. Returns how many
    /// have something to read and no slot.
    fn follow_unmatched(&mut self) -> usize {
        let unmatched: Vec<(FileId, FilePosition)> = self
            .parked
            .iter()
            .filter(|(_, p)| !p.seen)
            // Still there, or not known to be gone: a directory may be unreadable for a while.
            .filter(|&(&id, p)| match path_id(&p.path) {
                Ok(now) => now.is_none_or(|(now, _)| now != id),
                Err(_) => false,
            })
            .map(|(&id, p)| (id, p.pos))
            .collect();
        let mut waiting = 0;
        let mut listings = HashMap::new();
        for (id, pos) in unmatched {
            let Some(p) = self.parked.get(&id) else {
                continue;
            };
            let path = p.path.clone();
            let found = self
                .find_rotated(&p.canonical, pos, &mut listings)
                .filter(|(file, _, len)| p.continues_in(file, *len));
            let Some((file, _, len)) = found else {
                if let Some(p) = self.parked.get_mut(&id).filter(|p| !p.missed) {
                    p.missed = true;
                    continue;
                }
                self.parked.remove(&id);
                self.let_go(&path, id, None);
                continue;
            };
            if let Some(p) = self.parked.get_mut(&id) {
                p.missed = false;
            }
            if len > pos.offset {
                let Some(slot) = self.env.open_files.acquire() else {
                    waiting += 1;
                    continue;
                };
                if self.resume(file, id, path, pos.offset, slot) {
                    self.parked.remove(&id);
                }
                continue;
            }
            let grace = self.rotated_grace;
            let quiet = self.parked.get_mut(&id).is_some_and(|p| {
                let since = p.quiet_since.get_or_insert_with(Instant::now);
                since.elapsed() >= grace
            });
            if quiet {
                self.parked.remove(&id);
                self.let_go(&path, id, Some(pos));
            }
        }
        waiting
    }

    /// Close files with nothing new, as many as other files need slots, and keep their places.
    fn park_idle(&mut self) {
        let short = self.env.open_files.short();
        if short == 0 {
            return;
        }
        let mut idle: Vec<(Instant, FileId)> = self
            .harvesters
            .iter()
            .filter(|h| h.is_idle(self.idle_after))
            .map(|h| (h.last_line, h.id))
            .collect();
        // Those quiet for longest first.
        idle.sort_unstable();
        let mut slots: HashMap<FileId, FileSlot> = idle
            .into_iter()
            .take(short)
            // At the cap too: each makes room for one that waits, and that gives its own back.
            .map(|(_, id)| (id, self.env.parked_files.acquire_beyond()))
            .collect();
        if slots.is_empty() {
            return;
        }
        let idle: Vec<Harvester> = self
            .harvesters
            .extract_if(.., |h| slots.contains_key(&h.id))
            .collect();
        for mut h in idle {
            if let Some(slot) = slots.remove(&h.id) {
                self.parked.insert(
                    h.id,
                    Parked {
                        canonical: h.path.canonicalize().unwrap_or_else(|_| h.path.clone()),
                        pos: h.position(),
                        len: h.read_pos,
                        tail: tail(&h.file, h.read_pos).unwrap_or_default(),
                        modified: h.modified,
                        path: h.path,
                        seen: true,
                        missed: false,
                        waiting_since: None,
                        quiet_since: None,
                        _slot: slot,
                    },
                );
            }
        }
        if self.demand.count > 0 {
            self.next_scan = Instant::now();
        }
    }

    /// Remember where reading a file that is no longer matched ended; `None` if it was deleted.
    fn let_go(&mut self, path: &Path, id: FileId, pos: Option<FilePosition>) {
        match pos {
            Some(pos) => self.retired.insert(pos, MAX_RETIRED),
            // A later file with this identity is a new one: read it from the start.
            None => {
                self.saved.retain(|_, pos| (pos.dev, pos.ino) != id);
                self.saved_rotated
                    .retain(|(_, pos)| (pos.dev, pos.ino) != id);
            }
        }
        if self.is_plain_watch(path)
            && self
                .plain_positions
                .get(path)
                .is_none_or(|pos| (pos.dev, pos.ino) == id)
        {
            self.plain_positions
                .insert(path.to_path_buf(), pos.unwrap_or(FilePosition::at(id, 0)));
        }
    }

    /// A reader for an open file, set up for the rule's format.
    fn harvester(
        &self,
        file: File,
        id: FileId,
        path: PathBuf,
        offset: u64,
        slot: FileSlot,
    ) -> Harvester {
        let assembler = self
            .multiline
            .is_some()
            .then(|| Assembler::new(self.max_line_bytes));
        let mut h = Harvester::from_open(file, id, path, offset, slot, assembler);
        match self.format {
            FileFormat::Auditd => {
                let assembler = auditd::Assembler::new(self.max_line_bytes);
                h.audit = Some(assembler.with_sent(self.saved_sent.clone()));
            }
            FileFormat::Utmp => h.record_size = Some(self.utmp_layout.utmp_size()),
            FileFormat::Lines | FileFormat::Lastlog => {}
        }
        h
    }

    /// Whether the rule reads `path`: named or matched by a glob, and not excluded.
    fn reads(&self, path: &Path) -> bool {
        !self.excluded(path)
            && self.watches.iter().any(|w| match &w.glob {
                None => w.path == path,
                Some(pattern) => glob::Pattern::new(pattern)
                    .is_ok_and(|p| p.matches_path_with(path, match_options())),
            })
    }

    /// Find a file that was renamed by rotation while it was not open. Such a file is still in
    /// its directory, usually under its old name with something added (`auth.log.1`,
    /// `auth.log-20261227`), which a plain path does not match. It is found by inode number;
    /// `path` itself counts, as a link to it may lead elsewhere now.
    fn find_rotated(
        &self,
        path: &Path,
        pos: FilePosition,
        listings: &mut Listings,
    ) -> Option<(File, FileId, u64)> {
        self.beside(path, Some(pos.ino), listings)
            .iter()
            .find_map(|p| {
                let (file, id, len) = self.open_beside(p)?;
                // The device number is not compared: see `initial_position`.
                let found = id.1 == pos.ino
                    && len >= pos.offset
                    && holds(&file, pos)
                    && !self.harvesters.iter().any(|h| h.id == id);
                found.then_some((file, id, len))
            })
    }

    /// The newest copy of the file that was at `path` when it was read up to `pos`, made before
    /// that was truncated (copytruncate). It is a file of its own, known by what it holds.
    fn find_copy(
        &self,
        path: &Path,
        pos: FilePosition,
        starting: bool,
        listings: &mut Listings,
    ) -> Option<(File, FileId, u64)> {
        // An open file keeps its inode number.
        let is_open = |id: FileId| self.harvesters.iter().any(|h| h.id == id);
        self.beside(path, None, listings)
            .iter()
            .filter_map(|p| self.open_beside(p))
            .filter(|(file, id, len)| {
                *len >= pos.offset
                    && holds(file, pos)
                    && (starting || !is_open(*id))
                    && !self.knows(path, file, *id, *len)
            })
            .max_by_key(|(file, ..)| file.metadata().and_then(|m| m.modified()).ok())
    }

    /// `path` and the files next to it that are named like it with something added, only those
    /// that may have the inode number `ino` if there is one.
    fn beside(&self, path: &Path, ino: Option<u64>, listings: &mut Listings) -> Vec<PathBuf> {
        let (Some(dir), Some(name)) = (path.parent(), path.file_name()) else {
            return Vec::new();
        };
        let name = name.to_string_lossy();
        let names = listings.entry(dir.to_path_buf()).or_insert_with(|| {
            std::fs::read_dir(dir)
                .map(|entries| {
                    entries
                        .filter_map(|e| {
                            let e = e.ok()?;
                            Some((e.file_name().into_string().ok()?, listed_ino(&e)))
                        })
                        .collect()
                })
                .unwrap_or_default()
        });
        names
            .iter()
            .filter(|(_, listed)| ino.is_none() || listed.is_none() || *listed == ino)
            .map(|(n, _)| n)
            .filter(|n| n.starts_with(&*name))
            .filter(|n| !COMPRESSED.iter().any(|c| n.ends_with(c)))
            .map(|n| dir.join(n))
            .filter(|p| !self.excluded(p))
            .collect()
    }

    fn open_beside(&self, path: &Path) -> Option<(File, FileId, u64)> {
        let file = open_checked(path, path.parent()?, &self.env.protected).ok()?;
        let (id, len) = (handle_id(&file).ok()?, file.metadata().ok()?.len());
        Some((file, id, len))
    }

    /// Read the rest of a rotated file, and let it go like any other. False if it cannot be read.
    fn resume(
        &mut self,
        mut file: File,
        id: FileId,
        path: PathBuf,
        offset: u64,
        slot: FileSlot,
    ) -> bool {
        if file.seek(SeekFrom::Start(offset)).is_err() {
            return false;
        }
        let mut h = self.harvester(file, id, path, offset, slot);
        h.seen = false;
        // Before the files opened by the scan: these lines are older.
        self.harvesters.insert(0, h);
        true
    }

    /// Read what was left in files that were rotated while the agent was stopped.
    fn resume_rotated(&mut self) {
        let saved = self.saved.clone().into_iter();
        let mut left: Vec<(PathBuf, FilePosition)> =
            saved.chain(self.saved_rotated.clone()).collect();
        for attempt in 0..RESUME_TRIES {
            if attempt > 0 {
                // Files being renamed right now (at boot, logrotate may run as the agent starts)
                // are missed between listing the directory and opening them.
                thread::sleep(RESUME_RETRY);
            }
            let mut listings = HashMap::new();
            left.retain(|(path, pos)| !self.resume_one(path, *pos, &mut listings));
            if left.is_empty() {
                break;
            }
        }
    }

    /// Read what was written before a file was copied and truncated, and not read yet.
    fn resume_copies(&mut self, starting: bool) {
        let mut listings = HashMap::new();
        for (path, pos) in std::mem::take(&mut self.rewritten) {
            if let Some((file, id, _)) = self.find_copy(&path, pos, starting, &mut listings) {
                // A glob may match the copy too. Nothing has been read from it yet.
                self.harvesters.retain(|h| h.id != id);
                self.parked.remove(&id);
                self.finish(&path, file, pos, id);
            }
        }
    }

    /// Read the files that were both written and rotated while the agent was stopped, between the
    /// one that was being read and the one that is there now. A glob matches them itself.
    fn resume_skipped(&mut self) {
        let mut listings = HashMap::new();
        for (path, pos) in self.saved.clone() {
            if !self.is_plain_watch(&path) {
                continue;
            }
            // The same file still, and not emptied since.
            let same = matches!(path_id(&path), Ok(Some((id, _))) if id.1 == pos.ino)
                && pos.offset > 0
                && !self.rewritten.iter().any(|(p, _)| *p == path);
            let Some(name) = path.file_name().filter(|_| !same) else {
                continue;
            };
            let name = name.to_string_lossy();
            let found: Vec<(File, FileId, u64)> = self
                .beside(&path, None, &mut listings)
                .iter()
                .filter(|p| {
                    p.file_name()
                        .is_some_and(|n| is_rotation_of(&name, &n.to_string_lossy()))
                })
                .filter_map(|p| self.open_beside(p))
                .collect();
            let holds_it =
                |file: &File, len: u64, pos: FilePosition| pos.offset <= len && holds(file, pos);
            // The one that was being read: `resume_rotated` sees to the rest of it.
            let is_it = |(file, id, len): &(File, FileId, u64)| {
                id.1 == pos.ino && holds_it(file, *len, pos)
            };
            let it = found.iter().find(|f| is_it(f));
            let is_there = it.is_some();
            // 0.1.0 did not save when it read a file, but what is newer than the file came after it.
            let read_at = pos.modified.or_else(|| modified_us(&it?.0));
            let Some(read_at) = read_at else { continue };
            let mut skipped: Vec<(u64, File, FilePosition)> = found
                .into_iter()
                .filter(|f| !is_it(f))
                .filter(|(file, id, len)| {
                    let mut rotated = self.saved_rotated.iter().map(|(_, p)| *p);
                    !rotated.any(|p| p.ino == id.1 && holds_it(file, *len, p))
                        && !self.harvesters.iter().any(|h| h.id == *id)
                        && !self.parked.contains_key(id)
                })
                .filter_map(|(file, id, len)| {
                    let modified = modified_us(&file).filter(|&m| m > read_at)?;
                    // A copy of it, made before it was truncated.
                    let is_copy = pos.mark.is_some() && holds_it(&file, len, pos);
                    let from = if is_copy { pos.offset } else { 0 };
                    (!is_copy || !is_there).then(|| {
                        (
                            modified,
                            file,
                            FilePosition {
                                offset: from,
                                mark: pos.mark.filter(|_| is_copy),
                                ..FilePosition::at(id, 0)
                            },
                        )
                    })
                })
                .collect();
            // Each goes before those that are there, so the newest first.
            skipped.sort_unstable_by_key(|(modified, ..)| std::cmp::Reverse(*modified));
            for (_, file, from) in skipped {
                self.finish(&path, file, from, from.id());
            }
        }
    }

    /// Go on as after a restart, which finds the files that came and went meanwhile. What was open and is
    /// not found any more, such as a file that was deleted, is still read to its end.
    fn resume_after_stall(&mut self) {
        let checkpoint = self.checkpoint();
        let open = std::mem::take(&mut self.harvesters);
        self.resume_from(Some(checkpoint), true);
        for mut h in open.into_iter().rev() {
            if !self.harvesters.iter().any(|now| now.id == h.id) && !self.parked.contains_key(&h.id)
            {
                h.seen = false;
                self.harvesters.insert(0, h);
            }
        }
    }

    /// Start reading where `checkpoint` says. `watched`: whatever is not in it is new.
    fn resume_from(&mut self, checkpoint: Option<Checkpoint>, watched: bool) {
        self.saved_sent.clear();
        (self.saved, self.saved_rotated, self.same_paths) = match checkpoint {
            Some(Checkpoint::File {
                files,
                rotated,
                paths,
                audit_events,
            }) => {
                self.saved_sent = audit_events;
                (files, rotated, watched || paths == Some(self.paths_hash))
            }
            _ => (BTreeMap::new(), Vec::new(), false),
        };
        self.plain_positions = self
            .saved
            .iter()
            .filter(|(p, _)| self.is_plain_watch(p))
            .map(|(p, &pos)| (p.clone(), pos))
            .collect();
        self.harvesters.clear();
        self.parked.clear();
        self.next_harvester = 0;
        self.retired.clear();
        self.warned.clear();
        self.warned_overflow = false;
        self.unreadable = None;
        self.rewritten.clear();
        self.copies.clear();
        self.first_scan = true;
        self.scan();
        self.resume_skipped();
        self.resume_copies(true);
        self.resume_rotated();
        self.next_scan = Instant::now() + self.scan_interval;
        self.last_look = Instant::now();
    }

    /// Resume one saved position. False if its file is not found.
    fn resume_one(&mut self, path: &Path, pos: FilePosition, listings: &mut Listings) -> bool {
        let known =
            |id: FileId, at: &Path| id == (pos.dev, pos.ino) || (id.1 == pos.ino && at == path);
        if self.harvesters.iter().any(|h| known(h.id, &h.path))
            || self.parked.iter().any(|(&id, p)| known(id, &p.path))
            || !self.reads(path)
        {
            return true;
        }
        let Some((file, id, _)) = self.find_rotated(path, pos, listings) else {
            return false;
        };
        if !self.parked.contains_key(&id) {
            self.finish(path, file, pos, id);
        }
        true
    }

    /// Read `file`, which was at `path`, from `pos` to its end.
    fn finish(&mut self, path: &Path, file: File, pos: FilePosition, id: FileId) {
        let pos = self.align(FilePosition {
            dev: id.0,
            ino: id.1,
            ..pos
        });
        if let Some(slot) = self.env.open_files.acquire() {
            log::info!(
                "{} was rotated; reading what was left in it",
                path.display()
            );
            self.resume(file, id, path.to_path_buf(), pos.offset, slot);
        } else if let Some(slot) = self.env.parked_files.acquire() {
            let modified = file.metadata().and_then(|m| m.modified()).ok();
            // The next scan looks for a slot, or lets it go if there is nothing left in it. A glob
            // may match it, so it must be known until then.
            self.parked.insert(
                id,
                Parked {
                    canonical: path.to_path_buf(),
                    path: path.to_path_buf(),
                    pos,
                    len: pos.offset,
                    tail: Vec::new(),
                    modified,
                    seen: false,
                    missed: false,
                    waiting_since: None,
                    quiet_since: None,
                    _slot: slot,
                },
            );
        }
    }

    /// `pos` with its mark, moved back to where a binary record starts.
    fn align(&self, mut pos: FilePosition) -> FilePosition {
        let past = match self.format {
            FileFormat::Utmp => pos.offset % self.utmp_layout.utmp_size() as u64,
            _ => 0,
        };
        pos.offset -= past;
        pos.mark = pos.mark.filter(|_| past == 0);
        pos
    }

    /// Where to start reading a file that is not followed yet. `file` is `None` if it cannot be
    /// opened now; what it holds is then checked when it is.
    fn initial_position(
        &mut self,
        path: &Path,
        id: FileId,
        len: u64,
        file: Option<&File>,
    ) -> FilePosition {
        let start = FilePosition {
            modified: file.and_then(modified_us),
            ..FilePosition::at(id, 0)
        };
        let retired = self.retired.remove(&id);
        let rotated = self.saved_rotated.iter().map(|(_, pos)| pos);
        let known = retired
            .or_else(|| {
                let mut saved = self.saved.values().chain(rotated);
                saved.find(|p| p.id() == id).copied()
            })
            // The same inode number at the same path is the same file: device numbers can
            // change when the host reboots (btrfs, LVM, several NVMe disks).
            .or_else(|| {
                let at_path = self.saved.get(path).copied();
                at_path.filter(|p| self.first_scan && p.ino == id.1)
            });
        if known.is_some_and(|pos| pos.offset == 0) {
            // Nothing was read, so this says nothing about the file, which may be a new one.
            return start;
        }
        if let Some(pos) = known {
            // A shorter file, or one with something else before the offset, was written anew,
            // or is a new one with the inode number of one that was deleted.
            if pos.offset > len || file.is_some_and(|f| !holds(f, pos)) {
                log::info!(
                    "{} was written anew; reading from the start",
                    path.display()
                );
                if self.first_scan && pos.mark.is_some() {
                    // It may have been renamed since; its copy has the name it had.
                    let mut saved = self.saved.iter();
                    let was_at = saved.find(|(_, p)| **p == pos).map_or(path, |(at, _)| at);
                    self.rewritten.push((was_at.to_path_buf(), pos));
                }
                return start;
            }
            return self.align(FilePosition {
                dev: id.0,
                ino: id.1,
                ..pos
            });
        }
        // A different file at a path read before was rotated while the agent was stopped.
        let is_new = !self.first_scan || self.same_paths || self.saved.contains_key(path);
        if self.start_at == StartAt::End && !is_new {
            return self.align(FilePosition::at(id, len));
        }
        // New since the agent last looked, or start_at = "beginning".
        start
    }

    fn to_events(
        &self,
        path: &Path,
        events: Vec<Assembled>,
        audit: Vec<auditd::Event>,
        out: &mut Vec<crate::RawEvent>,
    ) {
        let path_text = path.to_string_lossy();
        for ev in audit {
            let mut event = self.template.event(ev.ts_us, None, ev.fields);
            event
                .attrs
                .insert("path".into(), Value::from(path_text.as_ref()));
            if ev.truncated {
                event.attrs.insert("truncated".into(), Value::Bool(true));
            }
            out.push(event);
        }
        let path = path_text;
        // utmp records are named after the file: wtmp, btmp (also wtmp.1 after rotation).
        let log = Path::new(path.as_ref())
            .file_name()
            .map(|n| {
                n.to_string_lossy()
                    .split('.')
                    .next()
                    .unwrap_or("")
                    .to_owned()
            })
            .unwrap_or_default();
        for Assembled { bytes, truncated } in events {
            if bytes.is_empty() && !truncated {
                continue;
            }
            let mut ev = if self.format == FileFormat::Utmp {
                let Some((ts, fields)) = utmp::decode_utmp(&bytes, &log, self.utmp_layout) else {
                    continue;
                };
                self.template.event(ts, None, fields)
            } else {
                self.template.event(
                    time::now_us(),
                    Some(String::from_utf8_lossy(&bytes).into_owned()),
                    Map::new(),
                )
            };
            ev.attrs.insert("path".into(), Value::from(path.as_ref()));
            if truncated {
                ev.attrs.insert("truncated".into(), Value::Bool(true));
            }
            out.push(ev);
        }
    }
}

impl Harvester {
    fn from_open(
        file: File,
        id: FileId,
        path: PathBuf,
        offset: u64,
        slot: FileSlot,
        assembler: Option<Assembler>,
    ) -> Self {
        Self {
            path,
            seen: true,
            closed: false,
            failed: false,
            id,
            file,
            offset,
            known: None,
            resume_at: None,
            modified: None,
            rewritten: None,
            read_pos: offset,
            partial: Vec::new(),
            partial_truncated: false,
            pending_cr: false,
            assembler,
            audit: None,
            record_size: None,
            encoding: None,
            encoding_before: None,
            last_line: Instant::now(),
            quiet_since: None,
            _slot: slot,
        }
    }

    /// Whether the file can be closed and opened again later without losing anything: read to
    /// its end, no event under way, and no new line for `after`.
    fn is_idle(&self, after: Duration) -> bool {
        self.seen
            && !self.closed
            && self.last_line.elapsed() >= after
            && self.checkpoint_offset() == self.offset
            && !is_deleted(&self.file)
            && self
                .file
                .metadata()
                .is_ok_and(|meta| meta.len() == self.read_pos)
    }

    fn checkpoint_offset(&self) -> u64 {
        self.assembler
            .as_ref()
            .and_then(Assembler::pending_start)
            .or_else(|| {
                self.audit
                    .as_ref()
                    .and_then(auditd::Assembler::pending_start)
            })
            .unwrap_or(self.offset)
    }

    /// Where to resume.
    fn position(&mut self) -> FilePosition {
        let read_to = self.position_at(self.offset, self.known);
        self.known = Some(read_to);
        let offset = self.checkpoint_offset();
        if offset == self.offset {
            self.resume_at = None;
            return read_to;
        }
        let pos = self.position_at(offset, self.resume_at);
        self.resume_at = Some(pos);
        pos
    }

    /// `offset` with its mark, which is only worked out if it is not the `latest` one.
    fn position_at(&self, offset: u64, latest: Option<FilePosition>) -> FilePosition {
        latest
            .filter(|pos| pos.offset == offset)
            .unwrap_or_else(|| FilePosition {
                mark: mark(&self.file, offset),
                modified: modified_us(&self.file),
                ..FilePosition::at(self.id, offset)
            })
    }

    /// Find out how the file is written. `None` if it is too short to tell.
    fn detect_encoding(&mut self) -> io::Result<Option<Encoding>> {
        if self.encoding.is_some() {
            return Ok(self.encoding);
        }
        if self.record_size.is_some() || self.audit.is_some() {
            self.encoding = Some(Encoding::Bytes);
            return Ok(self.encoding);
        }
        self.file.seek(SeekFrom::Start(0))?;
        let mut first = Vec::new();
        Read::by_ref(&mut self.file)
            .take(2)
            .read_to_end(&mut first)?;
        self.encoding = match first[..] {
            [a, b] => Some(Encoding::of([a, b], self.encoding_before)),
            // Half a byte order mark: the rest is on its way.
            [0xfe | 0xff] if self.seen => None,
            [_] => Some(Encoding::Bytes),
            _ => None,
        };
        if self.encoding.is_some_and(|e| e.width() == 2) && self.read_pos % 2 == 1 {
            // The file ended in the middle of a code unit when it was opened.
            self.read_pos -= 1;
            self.offset = self.offset.min(self.read_pos);
        }
        self.file.seek(SeekFrom::Start(self.read_pos))?;
        Ok(self.encoding)
    }

    /// Read complete lines until EOF, until `out` holds `max` lines, or until about
    /// `max_bytes` have been read. Returns true at EOF.
    fn read_lines(
        &mut self,
        chunk: &mut [u8],
        max: usize,
        max_bytes: usize,
        max_line_bytes: usize,
        out: &mut Vec<Line>,
    ) -> io::Result<bool> {
        let Some(encoding) = self.detect_encoding()? else {
            return Ok(true);
        };
        let (cr, width) = (encoding.carriage_return(), encoding.width());
        let stop_at = self.read_pos.saturating_add(max_bytes as u64);
        loop {
            if out.len() >= max || self.read_pos >= stop_at {
                return Ok(false);
            }
            let n = match self.file.read(chunk) {
                Ok(0) => return Ok(true),
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            };
            // Leave half a code unit for the next time.
            let half = n % width;
            let n = n - half;
            if half > 0 {
                self.file.seek(SeekFrom::Start(self.read_pos + n as u64))?;
                if n == 0 {
                    return Ok(true);
                }
            }
            let mut start = 0;
            while start < n && out.len() < max {
                let rest = &chunk[start..n];
                if let Some(size) = self.record_size {
                    let take = (size - self.partial.len()).min(rest.len());
                    self.partial.extend_from_slice(&rest[..take]);
                    start += take;
                    self.read_pos += take as u64;
                    if self.partial.len() == size {
                        out.push(Line {
                            bytes: std::mem::take(&mut self.partial),
                            truncated: false,
                            start: self.offset,
                        });
                        self.offset = self.read_pos;
                    }
                    continue;
                }
                match encoding.find_line_feed(rest) {
                    Some(i) => {
                        let line = &rest[..i];
                        if line.is_empty() {
                            // A `\r` held from the previous chunk belongs to this `\r\n`.
                            self.pending_cr = false;
                        } else {
                            if self.pending_cr {
                                self.push_partial(cr, max_line_bytes);
                                self.pending_cr = false;
                            }
                            let body = line.strip_suffix(cr).unwrap_or(line);
                            self.push_partial(body, max_line_bytes);
                        }
                        let line = self.take_line(max_line_bytes);
                        out.push(line);
                        start += i + width;
                        self.read_pos += (i + width) as u64;
                        self.offset = self.read_pos;
                    }
                    None => {
                        if self.pending_cr {
                            self.push_partial(cr, max_line_bytes);
                            self.pending_cr = false;
                        }
                        if let Some(head) = rest.strip_suffix(cr) {
                            self.push_partial(head, max_line_bytes);
                            self.pending_cr = true;
                        } else {
                            self.push_partial(rest, max_line_bytes);
                        }
                        self.read_pos += rest.len() as u64;
                        start = n;
                    }
                }
            }
            if start < n {
                // Hit `max` mid-chunk: rewind to the first unconsumed byte.
                self.file.seek(SeekFrom::Start(self.read_pos))?;
                return Ok(false);
            }
        }
    }

    /// The line in `partial`, which is complete.
    fn take_line(&mut self, max_line_bytes: usize) -> Line {
        let mut raw = std::mem::take(&mut self.partial);
        // A byte order mark is not part of the text. `decode` sees to those in UTF-16.
        if self.offset == 0 && raw.starts_with(b"\xef\xbb\xbf") {
            raw.drain(..3);
        }
        let (bytes, cut) = self
            .encoding
            .unwrap_or(Encoding::Bytes)
            .decode(raw, max_line_bytes);
        Line {
            bytes,
            truncated: std::mem::take(&mut self.partial_truncated) || cut,
            start: self.offset,
        }
    }

    fn push_partial(&mut self, bytes: &[u8], max_line_bytes: usize) {
        let room = self
            .encoding
            .unwrap_or(Encoding::Bytes)
            .room(max_line_bytes)
            .saturating_sub(self.partial.len());
        if bytes.len() > room {
            self.partial_truncated = true;
        }
        self.partial
            .extend_from_slice(&bytes[..bytes.len().min(room)]);
    }

    /// Hand over a partial last line of a file that will not grow any more.
    fn flush_partial(&mut self, out: &mut Vec<Line>, max_line_bytes: usize) {
        if self.record_size.is_some() {
            // Keep binary utmp offsets on a record boundary; never emit a truncated record.
            self.partial.clear();
            return;
        }
        if self.pending_cr {
            let cr = self.encoding.unwrap_or(Encoding::Bytes).carriage_return();
            self.push_partial(cr, max_line_bytes);
            self.pending_cr = false;
        }
        if !self.partial.is_empty() || self.partial_truncated {
            let line = self.take_line(max_line_bytes);
            out.push(line);
        }
        self.offset = self.read_pos;
    }

    /// Read what is new, handling truncation; at EOF of a file no longer matched and quiet for
    /// `grace`, finish and close. Returns the events in order, and how many bytes were read.
    #[allow(clippy::too_many_arguments)]
    fn poll(
        &mut self,
        chunk: &mut [u8],
        max: usize,
        max_bytes: usize,
        max_line_bytes: usize,
        grace: Duration,
        multiline: Option<&Multiline>,
        out: &mut Vec<Assembled>,
        audit_out: &mut Vec<auditd::Event>,
    ) -> io::Result<usize> {
        let mut lines = Vec::new();
        let meta = self.file.metadata()?;
        let modified = meta.modified().ok();
        // It may have grown back since, to where reading was or past it.
        let anew = |pos| modified != self.modified && !holds(&self.file, pos);
        let is_anew = meta.len() < self.read_pos || self.known.is_some_and(anew);
        self.modified = modified;
        if is_anew {
            // Truncated in place (copytruncate): finish what was pending, start again at 0.
            log::info!(
                "{} was truncated; reading from the start",
                self.path.display()
            );
            self.flush_partial(&mut lines, max_line_bytes);
            self.assemble(lines.drain(..), multiline, out, audit_out);
            if let Some(a) = &mut self.assembler {
                a.flush(out);
            }
            if let Some(a) = &mut self.audit {
                a.flush_all(audit_out);
            }
            self.file.seek(SeekFrom::Start(0))?;
            self.offset = 0;
            // What was held has just been sent, so a copy is read from after that.
            self.rewritten = self.known.take().filter(|pos| pos.mark.is_some());
            self.resume_at = None;
            self.read_pos = 0;
            self.encoding_before = self.encoding.take().or(self.encoding_before);
        }
        let read_from = self.read_pos;
        let read_result = self.read_lines(chunk, max, max_bytes, max_line_bytes, &mut lines);
        // It may have gone back by half a code unit.
        let read = self.read_pos.saturating_sub(read_from);
        let read = usize::try_from(read).unwrap_or(usize::MAX);
        let eof = matches!(read_result, Ok(true));
        if self.seen {
            self.quiet_since = None;
        } else {
            if read > 0 {
                self.quiet_since = None;
            }
            let quiet_since = *self.quiet_since.get_or_insert_with(Instant::now);
            if eof && quiet_since.elapsed() >= grace {
                // Rotated away or deleted, drained, and its writer has moved on.
                self.flush_partial(&mut lines, max_line_bytes);
                self.closed = true;
            }
        }
        self.assemble(lines.drain(..), multiline, out, audit_out);
        if self.closed {
            if let Some(a) = &mut self.assembler {
                a.flush(out);
            }
            if let Some(a) = &mut self.audit {
                a.flush_all(audit_out);
            }
        }
        read_result.map(|_| read)
    }

    fn assemble(
        &mut self,
        lines: impl Iterator<Item = Line>,
        multiline: Option<&Multiline>,
        out: &mut Vec<Assembled>,
        audit_out: &mut Vec<auditd::Event>,
    ) {
        for line in lines {
            self.last_line = Instant::now();
            if let Some(a) = &mut self.audit {
                a.push(
                    &line.bytes,
                    line.truncated,
                    line.start,
                    self.last_line,
                    audit_out,
                );
                continue;
            }
            match (multiline, &mut self.assembler) {
                (Some(ml), Some(a)) => a.push(ml, &line.bytes, line.truncated, line.start, out),
                _ => out.push(Assembled {
                    bytes: line.bytes,
                    truncated: line.truncated,
                }),
            }
        }
    }
}

impl Collector for FileTail {
    fn rule_id(&self) -> &str {
        &self.template.rule_id
    }

    /// What is wrong with a file counts only while none is followed: a rule often names files of
    /// which a host has just one.
    fn problem(&self) -> Option<&str> {
        (self.harvesters.is_empty() && self.parked.values().all(|p| p.waiting_since.is_some()))
            .then_some(self.unreadable.as_deref())
            .flatten()
            .or_else(|| self.writer.as_ref()?.problem())
    }

    fn start(&mut self, checkpoint: Option<Checkpoint>) -> Result<(), CollectorError> {
        let plain = self.watches.iter().filter(|w| w.glob.is_none());
        self.writer = WriterWatch::for_paths(plain.map(|w| w.path.as_path()));
        self.resume_from(checkpoint, false);
        Ok(())
    }

    fn poll(&mut self, max_events: usize, wait: Duration) -> Result<Batch, CollectorError> {
        let deadline = Instant::now() + wait;
        if let Some(writer) = &mut self.writer {
            writer.check(Instant::now());
        }
        let mut events = Vec::new();
        let mut assembled = Vec::new();
        let mut audit = Vec::new();
        let mut bytes = 0;
        if self.last_look.elapsed() >= STALLED_AFTER {
            self.resume_after_stall();
        }
        loop {
            let bytes_before = bytes;
            if Instant::now() >= self.next_scan {
                self.scan();
                self.next_scan = Instant::now() + self.scan_interval;
            }
            let count = self.harvesters.len();
            if count > 0 {
                let start = self.next_harvester % count;
                let mut visited = 0;
                let mut failed_warnings: Vec<(PathBuf, String)> = Vec::new();
                // Rotated files give up their slots at once when other files need them.
                let grace = if self.env.open_files.at_cap() {
                    Duration::ZERO
                } else {
                    self.rotated_grace
                };
                while visited < count && events.len() < max_events && bytes < MAX_POLL_BYTES {
                    let i = (start + visited) % count;
                    visited += 1;
                    let h = &mut self.harvesters[i];
                    let poll_result = h.poll(
                        &mut self.chunk,
                        max_events - events.len(),
                        MAX_POLL_BYTES - bytes,
                        self.max_line_bytes,
                        grace,
                        self.multiline.as_ref(),
                        &mut assembled,
                        &mut audit,
                    );
                    if h.last_line.elapsed() >= self.flush_after
                        && let Some(a) = &mut h.assembler
                    {
                        a.flush(&mut assembled);
                    }
                    if let Some(a) = &mut h.audit {
                        a.flush_idle(Instant::now(), &mut audit);
                    }
                    let path = h.path.clone();
                    let had_error = poll_result.is_err();
                    bytes += *poll_result.as_ref().unwrap_or(&0);
                    if let Err(e) = poll_result {
                        // In a multi-file rule (or after already collecting events), isolate the
                        // failing handle so sibling files keep draining and nothing is lost.
                        if count == 1
                            && events.is_empty()
                            && assembled.is_empty()
                            && audit.is_empty()
                        {
                            return Err(CollectorError(format!("{}: {e}", path.display())));
                        }
                        h.closed = true;
                        h.failed = true;
                        failed_warnings.push((path.clone(), format!("{}: {e}", path.display())));
                    }
                    self.to_events(
                        &path,
                        std::mem::take(&mut assembled),
                        std::mem::take(&mut audit),
                        &mut events,
                    );
                    if had_error {
                        continue;
                    }
                }
                self.next_harvester = (start + visited) % count;
                for (path, message) in failed_warnings {
                    self.warn_once(&path, &message);
                }
            }
            for h in &mut self.harvesters {
                if let Some(pos) = h.rewritten.take() {
                    self.rewritten.push((h.path.clone(), pos));
                }
            }
            if !self.rewritten.is_empty() {
                self.resume_copies(false);
            }
            let closed: Vec<Harvester> = self.harvesters.extract_if(.., |h| h.closed).collect();
            for mut h in closed {
                if !h.failed {
                    log::info!("{} was rotated or removed; done with it", h.path.display());
                }
                let pos = (!is_deleted(&h.file)).then(|| h.position());
                self.let_go(&h.path, h.id, pos);
            }
            self.park_idle();
            if self.harvesters.is_empty() {
                self.next_harvester = 0;
            }
            let now = Instant::now();
            if !events.is_empty() || now >= deadline {
                break;
            }
            if bytes > bytes_before {
                // Part way through something long: carry on rather than wait for new data.
                bytes = 0;
                continue;
            }
            thread::sleep(CHECK_INTERVAL.min(deadline - now));
        }
        self.last_look = Instant::now();
        Ok(Batch {
            events,
            checkpoint: Some(self.checkpoint()),
        })
    }
}

#[cfg(test)]
mod tests;
