//! Durable, bounded on-disk buffer between the collectors and the shipper.
//!
//! Layout in the buffer directory:
//! - `<id>.seg` segment files (16 hex digit ids), each a run of framed records:
//!   `u32 length (LE) | u32 CRC-32 (LE) | payload` where the payload is one NDJSON line.
//! - `meta.json`: a random nonce for this buffer, the ack cursor (first unacknowledged record)
//!   and the in-flight batch, if any, with a checksum. Written to a temporary file, fsynced and renamed.
//!
//! Guarantees:
//! - [`DiskBuffer::append`] returns only after the records are fsynced. If it fails, none of
//!   them are kept, so the same records can be appended again.
//! - A batch is recorded in `meta.json` before it is sent ([`DiskBuffer::begin`]), and the
//!   cursor moves past it only when the server acknowledges it ([`DiskBuffer::ack`]). After a
//!   crash the same records are sent again under the same batch id, so the server's
//!   idempotency store can drop the repeat: at most the unacknowledged batch is resent.
//! - When the buffer is over its cap, whole segments are dropped oldest first and the
//!   unacknowledged records in them are counted in [`DiskBuffer::dropped_full`].
//! - A torn record at the end of the newest segment (crash mid-write) is cut off on open.
//! - A segment that is gone or cannot be read (a disk fault, antivirus software) costs the
//!   events in it, not those in the others. Without a readable `meta.json` sending starts again
//!   at the oldest record there is. That also goes for files removed while the agent runs, and the
//!   directory is made again.
//! - Sending goes on while the disk is full, when `meta.json` cannot be written, because it is
//!   what frees the space this buffer takes. A crash in that state sends the batches since the
//!   last save again.

use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

use crate::credential::give_to_owner;

const HEADER: u64 = 8;
const META: &str = "meta.json";
const MAX_META_BYTES: u64 = 64 * 1024;
/// A record can never be larger than this, nor empty; anything claiming to be is corruption. After a
/// power cut a file may end in zeros.
const MAX_RECORD: u32 = 16 * 1024 * 1024;
static ATOMIC_TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// A point in the buffer: a segment and a byte offset within it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Position {
    pub segment: u64,
    pub offset: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Inflight {
    id: String,
    end: Position,
    records: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Meta {
    nonce: String,
    cursor: Position,
    inflight: Option<Inflight>,
}

/// The CRC-32 of the rest of `meta.json`, as [`Meta`] is written without it. Not there in one written
/// by 0.1.0.
#[derive(Deserialize)]
struct MetaCrc {
    crc: Option<u32>,
}

#[derive(Debug)]
struct Segment {
    id: u64,
    len: u64,
    records: u64,
}

/// What the cursor has behind it in its segment. Only this and the number of records per segment
/// are kept in memory: a buffer may hold a hundred million records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Passed {
    /// The cursor this is for.
    at: Position,
    records: u64,
    /// The cursor is where a record ends, not inside one.
    whole: bool,
}

/// Fast in-memory summary of unacknowledged data in the buffer (no disk I/O).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PendingSummary {
    /// Unacknowledged records at or past the cursor.
    pub records: u64,
    /// Unacknowledged NDJSON bytes (payload plus newline per record), or remaining segment bytes
    /// if the cursor sits mid-record.
    pub raw_bytes: u64,
    /// Whether an in-flight batch is currently recorded.
    pub has_inflight: bool,
}

/// Records read from the cursor, ready to encode into a batch.
#[derive(Debug)]
pub struct Peeked {
    pub start: Position,
    pub lines: Vec<Vec<u8>>,
    /// `ends[i]` is the position just after `lines[i]`.
    pub ends: Vec<Position>,
    /// Set when these records are a batch that was in flight before a restart: it must be
    /// resent with this id.
    pub inflight_id: Option<String>,
    /// Position after corrupt data skipped during the peek. When `lines` is empty and this is
    /// set, pass it to [`DiskBuffer::skip_corrupt`] so the queue moves past the corrupt bytes.
    pub skipped_to: Option<Position>,
}

#[derive(Debug)]
pub struct DiskBuffer {
    dir: PathBuf,
    max_bytes: u64,
    segment_max: u64,
    meta: Meta,
    segments: VecDeque<Segment>,
    passed: Passed,
    /// The next segment gets at least this id, so not that of a file that cannot be used.
    next_id: u64,
    writer: Option<BufWriter<File>>,
    dropped_full: u64,
    /// `meta` has changes the full disk had no room for.
    meta_unsaved: bool,
    /// See [`close`](Self::close).
    closed: bool,
}

fn segment_path(dir: &Path, id: u64) -> PathBuf {
    dir.join(format!("{id:016x}.seg"))
}

impl DiskBuffer {
    /// Open or create the buffer in `dir`, capped at `max_bytes`.
    pub fn open(dir: &Path, max_bytes: u64) -> io::Result<Self> {
        create_dir(dir)?;
        let meta = match retry_read(|| open_meta(dir))? {
            None => Meta::new(),
            Some(file) => read_meta(file).unwrap_or_else(|e| {
                log::error!(
                    "disk buffer: {META} is damaged: {e}; sending everything in the buffer again"
                );
                Meta::new()
            }),
        };

        let mut ids = Vec::new();
        for entry in fs::read_dir(dir)? {
            let name = entry?.file_name();
            let name = name.to_string_lossy();
            if let Some(hex) = name.strip_suffix(".seg")
                && hex.len() == 16
                && hex
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                && let Ok(id) = u64::from_str_radix(hex, 16)
            {
                ids.push(id);
            }
        }
        ids.sort_unstable();

        let mut segments = VecDeque::new();
        let last = ids.last().copied();
        for id in ids {
            match retry_read(|| scan_segment(dir, id, Some(id) == last)) {
                Ok(segment) => segments.push_back(segment),
                // Sent already: there is nothing in it to lose.
                Err(_) if id < meta.cursor.segment => {
                    let _ = fs::remove_file(segment_path(dir, id));
                }
                Err(e) => {
                    log::error!(
                        "disk buffer: cannot read segment {id:016x}: {e}; going on without its events"
                    );
                }
            }
        }

        let start = Position {
            segment: meta.cursor.segment,
            offset: 0,
        };
        let mut buffer = Self {
            passed: Passed {
                at: start,
                records: 0,
                whole: true,
            },
            dir: dir.to_path_buf(),
            max_bytes,
            segment_max: (max_bytes / 16).clamp(64 * 1024, 16 * 1024 * 1024),
            meta,
            segments,
            next_id: last.map_or(0, |id| id.saturating_add(1)),
            writer: None,
            dropped_full: 0,
            meta_unsaved: false,
            closed: false,
        };
        buffer.normalise_cursor();
        buffer.save_meta_if_room()?;
        buffer.prune_acknowledged_segments();
        Ok(buffer)
    }

    /// Bytes on disk in segments.
    pub fn bytes(&self) -> u64 {
        self.segments.iter().map(|s| s.len).sum()
    }

    /// Records not yet acknowledged by the server.
    pub fn pending_records(&self) -> u64 {
        self.pending_summary().records
    }

    /// Fast in-memory summary of unacknowledged records, NDJSON bytes and in-flight state.
    pub fn pending_summary(&self) -> PendingSummary {
        let mut records = 0u64;
        let mut raw_bytes = 0u64;
        for seg in self
            .segments
            .iter()
            .filter(|s| s.id >= self.meta.cursor.segment)
        {
            let from = if seg.id == self.meta.cursor.segment {
                self.meta.cursor.offset
            } else {
                0
            };
            if from >= seg.len {
                continue;
            }
            let (passed, whole) = if seg.id == self.meta.cursor.segment {
                (self.passed.records, self.passed.whole)
            } else {
                (0, true)
            };
            let count = seg.records.saturating_sub(passed);
            records = records.saturating_add(count);
            let bytes = if count > 0 && whole {
                // Each framed record is `HEADER + payload`; as NDJSON it is `payload + '\n'`.
                (seg.len - from).saturating_sub(count.saturating_mul(HEADER - 1))
            } else {
                seg.len - from
            };
            raw_bytes = raw_bytes.saturating_add(bytes);
        }
        PendingSummary {
            records,
            raw_bytes,
            has_inflight: self.meta.inflight.is_some(),
        }
    }

    /// Unacknowledged records dropped because the buffer was full, since open.
    pub fn dropped_full(&self) -> u64 {
        self.dropped_full
    }

    /// Append records and fsync. Then drop the oldest segments if over the cap.
    pub fn append<L: AsRef<[u8]>>(&mut self, lines: &[L]) -> io::Result<()> {
        if lines.is_empty() {
            return Ok(());
        }
        // Validate every record length before writing so an oversized item never leaves a partial
        // batch in the active segment.
        for line in lines {
            if !u32::try_from(line.as_ref().len()).is_ok_and(|l| l <= MAX_RECORD) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "record larger than the buffer allows",
                ));
            }
        }
        self.notice_removed_tail()?;
        if self.writer.is_none()
            && let Some(tail) = self.segments.back()
            && tail.id >= self.meta.cursor.segment
        {
            // Reopened buffer: keep appending to the newest live segment.
            match open_tail(&segment_path(&self.dir, tail.id), tail.len) {
                Ok(file) => self.writer = Some(BufWriter::with_capacity(64 * 1024, file)),
                Err(e) => log::warn!(
                    "disk buffer: cannot add to segment {:016x}: {e}; starting another",
                    tail.id
                ),
            }
        }
        let segments_before = self.segments.len();
        let tail_before = self.segments.back().map(|t| (t.len, t.records));
        let write_result: io::Result<()> = (|| {
            for line in lines {
                let payload = line.as_ref();
                let len = payload.len() as u32;
                if len == 0 {
                    // It would pass for damage. No event is empty.
                    continue;
                }
                let tail_full = self.writer.is_none()
                    || self.segments.back().is_none_or(|s| {
                        s.id < self.meta.cursor.segment
                            || (s.len > 0 && s.len + HEADER + u64::from(len) > self.segment_max)
                    });
                if tail_full {
                    self.roll()?;
                }
                let (writer, tail) = match (self.writer.as_mut(), self.segments.back_mut()) {
                    (Some(w), Some(t)) => (w, t),
                    _ => return Err(io::Error::other("buffer has no open segment")),
                };
                writer.write_all(&len.to_le_bytes())?;
                writer.write_all(&crc32fast::hash(payload).to_le_bytes())?;
                writer.write_all(payload)?;
                tail.records += 1;
                tail.len += HEADER + u64::from(len);
            }
            self.sync_writer()
        })();
        if let Err(e) = write_result {
            self.roll_back(segments_before, tail_before);
            return Err(e);
        }
        self.enforce_cap();
        Ok(())
    }

    /// On Unix a file that is open can still be written after it was removed, by hand or by a clean-up
    /// program, but nobody can read what comes after that. If this happened to the newest segment, give
    /// it up, and the others that are gone with it.
    fn notice_removed_tail(&mut self) -> io::Result<()> {
        let dir = &self.dir;
        let gone = |s: &Segment| {
            fs::symlink_metadata(segment_path(dir, s.id))
                .is_err_and(|e| e.kind() == io::ErrorKind::NotFound)
        };
        if !self.segments.back().is_some_and(gone) {
            return Ok(());
        }
        let unsent_before = self.pending_records();
        self.writer = None;
        self.segments.retain(|s| !gone(s));
        self.normalise_cursor();
        log::error!(
            "disk buffer: files were removed from {}; {} unsent events are lost",
            self.dir.display(),
            unsent_before.saturating_sub(self.pending_records())
        );
        self.save_meta_if_room()
    }

    /// Undo a failed append: remove the segments it started and cut the one it began in back to
    /// `tail` (length and record count).
    fn roll_back(&mut self, segments: usize, tail: Option<(u64, u64)>) {
        // Dropping the writer flushes what it still holds, so that comes before the cut.
        self.writer = None;
        while self.segments.len() > segments
            && let Some(started) = self.segments.pop_back()
        {
            // If this fails, the next segment has the same id and overwrites the file.
            let _ = fs::remove_file(segment_path(&self.dir, started.id));
            self.next_id = started.id;
        }
        if let Some((len, records)) = tail
            && let Some(tail) = self.segments.back_mut()
        {
            tail.len = len;
            tail.records = records;
            // If this fails, the next append cuts the file before writing to it.
            let _ = cut(&segment_path(&self.dir, tail.id), len);
        }
    }

    fn sync_writer(&mut self) -> io::Result<()> {
        if let Some(w) = self.writer.as_mut() {
            w.flush()?;
            w.get_ref().sync_data()?;
        }
        Ok(())
    }

    /// Start a new segment for appends.
    fn roll(&mut self) -> io::Result<()> {
        self.sync_writer()?;
        let id = self.next_id.max(self.meta.cursor.segment);
        let path = segment_path(&self.dir, id);
        match fs::remove_file(&path) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            // Gone: what is created is neither an old file nor what a link leads to.
            _ => {}
        }
        let file = OpenOptions::new().write(true).create_new(true).open(path)?;
        let _ = give_to_owner(&self.dir, &file);
        sync_dir(&self.dir)?;
        self.writer = Some(BufWriter::with_capacity(64 * 1024, file));
        self.next_id = id.saturating_add(1);
        self.segments.push_back(Segment {
            id,
            len: 0,
            records: 0,
        });
        Ok(())
    }

    fn enforce_cap(&mut self) {
        let mut changed = false;
        while self.bytes() > self.max_bytes && self.segments.len() > 1 {
            let Some(oldest) = self.segments.front() else {
                break;
            };
            let id = oldest.id;
            match fs::remove_file(segment_path(&self.dir, id)) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => {
                    log::warn!("disk buffer: cannot remove oldest segment {id:016x}: {e}");
                    break;
                }
            }
            let Some(oldest) = self.segments.pop_front() else {
                break;
            };
            let unacked = match oldest.id.cmp(&self.meta.cursor.segment) {
                std::cmp::Ordering::Less => 0,
                std::cmp::Ordering::Equal => oldest.records.saturating_sub(self.passed.records),
                std::cmp::Ordering::Greater => oldest.records,
            };
            if unacked > 0 {
                self.dropped_full += unacked;
                log::warn!("disk buffer full: dropped {unacked} unsent events");
            }
            changed = true;
        }
        if changed {
            self.normalise_cursor();
            if let Err(e) = self.save_meta() {
                log::warn!("disk buffer: cannot save metadata after dropping oldest segments: {e}");
            } else {
                self.prune_acknowledged_segments();
            }
        }
    }

    /// Remove closed segments strictly before the committed cursor. A transient deletion failure
    /// leaves the segment tracked so a later ack, cap check or restart can retry without leaking
    /// the file on disk.
    fn prune_acknowledged_segments(&mut self) {
        while let Some(oldest) = self.segments.front() {
            if oldest.id >= self.meta.cursor.segment {
                break;
            }
            let id = oldest.id;
            match fs::remove_file(segment_path(&self.dir, id)) {
                Ok(()) => {
                    self.segments.pop_front();
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    self.segments.pop_front();
                }
                Err(e) => {
                    log::warn!("disk buffer: cannot remove acknowledged segment {id:016x}: {e}");
                    break;
                }
            }
        }
    }

    /// Keep the cursor inside the existing segments and drop an in-flight batch whose records
    /// are gone or empty.
    fn normalise_cursor(&mut self) {
        let (cursor, inflight) = (self.meta.cursor, self.meta.inflight.is_some());
        self.fit_cursor();
        if self.meta.cursor < cursor || (inflight && self.meta.inflight.is_none()) {
            // Other records can now come where a batch began that the server may have. A batch
            // of them must not get its id, or the server would drop it as a repeat.
            self.meta.nonce = new_nonce();
        }
        self.count_passed();
    }

    /// Bring `passed` up to the cursor, from where it was if that is before it in the same
    /// segment. Records that cannot be read count as passed: `peek` deals with them.
    fn count_passed(&mut self) {
        let cursor = self.meta.cursor;
        let mut passed = self.passed;
        if passed.at == cursor {
            return;
        }
        if passed.at.segment != cursor.segment || passed.at.offset > cursor.offset || !passed.whole
        {
            passed.records = 0;
            passed.whole = true;
            passed.at.offset = 0;
        }
        let segment = self.segments.iter().find(|s| s.id == cursor.segment);
        if let Some(segment) = segment.filter(|_| cursor.offset > passed.at.offset) {
            let counted = if cursor.offset >= segment.len {
                None
            } else {
                let path = segment_path(&self.dir, cursor.segment);
                count_records(&path, passed.at.offset, cursor.offset).ok()
            };
            (passed.records, passed.whole) = match counted {
                Some((records, whole)) => (passed.records + records, whole),
                None => (segment.records, true),
            };
        }
        passed.at = cursor;
        self.passed = passed;
    }

    fn fit_cursor(&mut self) {
        let Some(first_live) = self
            .segments
            .iter()
            .find(|s| s.id >= self.meta.cursor.segment)
        else {
            // No live segments at or past the cursor: the next roll starts at `cursor.segment`.
            self.meta.inflight = None;
            self.meta.cursor.offset = 0;
            return;
        };
        if self.meta.cursor.segment < first_live.id {
            self.meta.cursor = Position {
                segment: first_live.id,
                offset: 0,
            };
            self.meta.inflight = None;
        } else if self.meta.cursor.offset > first_live.len {
            self.meta.cursor.offset = first_live.len;
            self.meta.inflight = None;
        }
        self.advance_past_closed_segments();
        if let Some(inflight) = &self.meta.inflight {
            let valid = !inflight.id.is_empty()
                && inflight.records > 0
                && inflight.end > self.meta.cursor
                && self
                    .segments
                    .iter()
                    .any(|s| s.id == inflight.end.segment && inflight.end.offset <= s.len)
                && self.has_bytes_until(inflight.end);
            if !valid {
                self.meta.inflight = None;
            }
        }
    }

    /// Move the cursor to the next existing segment whenever it sits at the end of a closed one.
    fn advance_past_closed_segments(&mut self) {
        while let Some(idx) = self
            .segments
            .iter()
            .position(|s| s.id == self.meta.cursor.segment)
        {
            let seg = &self.segments[idx];
            let is_tail = idx + 1 == self.segments.len();
            if is_tail || self.meta.cursor.offset < seg.len {
                break;
            }
            self.meta.cursor = Position {
                segment: self.segments[idx + 1].id,
                offset: 0,
            };
        }
    }

    /// Whether at least one byte lies in `[cursor, end)` across live segments.
    fn has_bytes_until(&self, end: Position) -> bool {
        let start = self.meta.cursor;
        for seg in self.segments.iter().filter(|s| s.id >= start.segment) {
            if seg.id > end.segment {
                break;
            }
            let from = if seg.id == start.segment {
                start.offset
            } else {
                0
            };
            let limit = if seg.id == end.segment {
                seg.len.min(end.offset)
            } else {
                seg.len
            };
            if from < limit {
                return true;
            }
        }
        false
    }

    fn save_meta(&self) -> io::Result<()> {
        let meta = self.meta.to_bytes()?;
        match write_atomic(&self.dir, META, &meta) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                create_dir(&self.dir)?;
                write_atomic(&self.dir, META, &meta)
            }
            saved => saved,
        }
    }

    /// Save the metadata, or keep it in memory for now if the disk is full.
    fn save_meta_if_room(&mut self) -> io::Result<()> {
        match self.save_meta() {
            Ok(()) => {
                self.meta_unsaved = false;
                Ok(())
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded
                ) =>
            {
                if !self.meta_unsaved {
                    log::warn!("disk buffer: {e}; still sending, which frees space");
                }
                self.meta_unsaved = true;
                Ok(())
            }
            Err(e) => Err(e),
        }
    }

    /// Stop changing anything on disk: a request still in progress may be answered after
    /// another `DiskBuffer` has opened the directory. Its batch is sent again from there,
    /// under the same id.
    pub fn close(&mut self) {
        self.closed = true;
        self.writer = None;
    }

    /// Read up to `max_records` records or `max_bytes` of payload from the cursor. If a batch
    /// was in flight, returns exactly that batch.
    pub fn peek(&self, max_records: usize, max_bytes: u64) -> io::Result<Peeked> {
        self.read(self.meta.inflight.as_ref(), max_records, max_bytes)
    }

    /// The record after the first unacknowledged one, whatever is in flight.
    pub fn second(&self) -> io::Result<Option<Vec<u8>>> {
        Ok(self.read(None, 2, u64::MAX)?.lines.into_iter().nth(1))
    }

    fn read(
        &self,
        inflight: Option<&Inflight>,
        max_records: usize,
        max_bytes: u64,
    ) -> io::Result<Peeked> {
        let (limit_records, inflight_end, inflight_id) = match inflight {
            Some(i) => (
                usize::try_from(i.records).unwrap_or(usize::MAX),
                Some(i.end),
                Some(i.id.clone()),
            ),
            None => (max_records, None, None),
        };
        let start = self.meta.cursor;
        let mut lines = Vec::new();
        let mut ends = Vec::new();
        let mut skipped_to = None;
        let mut total = 0u64;
        'segments: for seg in self.segments.iter().filter(|s| s.id >= start.segment) {
            if inflight_end.is_some_and(|end| seg.id > end.segment) {
                break;
            }
            let from = if seg.id == start.segment {
                start.offset
            } else {
                0
            };
            let seg_limit = match inflight_end {
                Some(end) if seg.id == end.segment => seg.len.min(end.offset),
                _ => seg.len,
            };
            if from >= seg_limit {
                continue;
            }
            let mut file = match File::open(segment_path(&self.dir, seg.id)) {
                Ok(file) => file,
                // First send what comes before it.
                Err(_) if inflight_end.is_none() && !lines.is_empty() => break,
                Err(e) => return Err(e),
            };
            file.seek(SeekFrom::Start(from))?;
            let mut reader = io::BufReader::new(file.take(seg_limit - from));
            let mut offset = from;
            while offset < seg_limit && lines.len() < limit_records {
                if offset + HEADER > seg_limit {
                    log::warn!(
                        "disk buffer: truncated header in segment {:016x} at offset {offset}; skipping remainder",
                        seg.id
                    );
                    skipped_to = Some(Position {
                        segment: seg.id,
                        offset: seg_limit,
                    });
                    break;
                }
                let mut header = [0u8; 8];
                match reader.read_exact(&mut header) {
                    Ok(()) => {}
                    Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                        log::warn!(
                            "disk buffer: unexpected end of segment {:016x} at offset {offset}; skipping remainder",
                            seg.id
                        );
                        skipped_to = Some(Position {
                            segment: seg.id,
                            offset: seg_limit,
                        });
                        break;
                    }
                    Err(_) if inflight_end.is_none() && !lines.is_empty() => break 'segments,
                    Err(e) => return Err(e),
                }
                let len = u32::from_le_bytes([header[0], header[1], header[2], header[3]]);
                let crc = u32::from_le_bytes([header[4], header[5], header[6], header[7]]);
                if !(1..=MAX_RECORD).contains(&len) || offset + HEADER + u64::from(len) > seg_limit
                {
                    log::warn!(
                        "disk buffer: corrupt record length ({len}) in segment {:016x} at offset {offset}; skipping remainder",
                        seg.id
                    );
                    skipped_to = Some(Position {
                        segment: seg.id,
                        offset: seg_limit,
                    });
                    break;
                }
                if inflight_id.is_none()
                    && !lines.is_empty()
                    && total + u64::from(len) + 1 > max_bytes
                {
                    break 'segments;
                }
                let mut payload = vec![0u8; len as usize];
                match reader.read_exact(&mut payload) {
                    Ok(()) => {}
                    Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                        log::warn!(
                            "disk buffer: truncated payload in segment {:016x} at offset {offset}; skipping remainder",
                            seg.id
                        );
                        skipped_to = Some(Position {
                            segment: seg.id,
                            offset: seg_limit,
                        });
                        break;
                    }
                    Err(_) if inflight_end.is_none() && !lines.is_empty() => break 'segments,
                    Err(e) => return Err(e),
                }
                let record_start = offset;
                offset += HEADER + u64::from(len);
                if crc32fast::hash(&payload) != crc {
                    // Bit rot: skip the record rather than ship garbage.
                    log::warn!(
                        "disk buffer: skipped a corrupt record in segment {:016x} at offset {record_start}",
                        seg.id
                    );
                    skipped_to = Some(Position {
                        segment: seg.id,
                        offset,
                    });
                    continue;
                }
                total += u64::from(len) + 1;
                lines.push(payload);
                ends.push(Position {
                    segment: seg.id,
                    offset,
                });
            }
            if lines.len() >= limit_records {
                break;
            }
        }
        // If corruption skipped trailing bytes or records inside an in-flight batch, keep the
        // batch's original end position on the final surviving record so `begin` reuses the
        // existing batch id instead of minting a new id for already-sent records.
        if let Some(end) = inflight_end
            && skipped_to.is_some()
            && let Some(last_end) = ends.last_mut()
        {
            *last_end = end;
        }
        Ok(Peeked {
            start,
            lines,
            ends,
            inflight_id,
            skipped_to,
        })
    }

    /// After [`peek`](Self::peek) failed: give up the first unsent segment that cannot be read,
    /// so that the ones after it are sent. Returns how many unsent events were in it. An error,
    /// and nothing is given up, if `meta.json` cannot be read either: then it is not the segment
    /// but, for example, too many open files, and that may pass.
    pub fn give_up_unreadable(&mut self) -> io::Result<u64> {
        if let Some(file) = open_meta(&self.dir)? {
            read_meta(file)?;
        }
        let Some((idx, error)) = self
            .segments
            .iter()
            .enumerate()
            .filter(|(_, s)| s.id >= self.meta.cursor.segment)
            .find_map(|(idx, s)| Some((idx, self.read_through(s).err()?)))
        else {
            return Ok(0);
        };
        if idx + 1 == self.segments.len() {
            self.writer = None;
        }
        let Some(segment) = self.segments.remove(idx) else {
            return Ok(0);
        };
        let lost = if segment.id == self.meta.cursor.segment {
            segment.records.saturating_sub(self.passed.records)
        } else {
            segment.records
        };
        log::error!(
            "disk buffer: cannot read segment {:016x}: {error}; {lost} unsent events are lost",
            segment.id
        );
        let _ = fs::remove_file(segment_path(&self.dir, segment.id));
        self.normalise_cursor();
        self.save_meta_if_room()?;
        self.prune_acknowledged_segments();
        Ok(lost)
    }

    /// Read `segment` to its end, to see whether that works.
    fn read_through(&self, segment: &Segment) -> io::Result<u64> {
        let file = File::open(segment_path(&self.dir, segment.id))?;
        io::copy(&mut file.take(segment.len), &mut io::sink())
    }

    /// Advance the cursor past corrupt bytes skipped during [`peek`](Self::peek) when no valid
    /// records could be read. A no-op if the cursor moved since the peek.
    pub fn skip_corrupt(&mut self, start: Position, end: Position) -> io::Result<()> {
        if start != self.meta.cursor || end <= start {
            return Ok(());
        }
        self.advance_cursor(end)
    }

    /// Record that the first `records` peeked records are about to be sent, ending at `end`.
    /// Returns the batch id, or `None` if the cursor moved since the peek (records were dropped
    /// for space) and the caller should peek again.
    pub fn begin(
        &mut self,
        start: Position,
        records: usize,
        end: Position,
    ) -> io::Result<Option<String>> {
        if self.closed || start != self.meta.cursor {
            return Ok(None);
        }
        if records == 0 || end <= start {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cannot begin an empty batch",
            ));
        }
        if let Some(inflight) = &self.meta.inflight {
            if inflight.end == end {
                return Ok(Some(inflight.id.clone()));
            }
            // Limits changed after a restart or the server returned 413; replace with the new
            // smaller batch.
            log::warn!(
                "replacing in-flight batch {} with a smaller batch",
                inflight.id
            );
        }
        let id = format!(
            "{}-{:x}-{:x}-{records}",
            self.meta.nonce, start.segment, start.offset
        );
        let prev = self.meta.clone();
        self.meta.inflight = Some(Inflight {
            id: id.clone(),
            end,
            records: records as u64,
        });
        if let Err(e) = self.save_meta_if_room() {
            self.meta = prev;
            return Err(e);
        }
        Ok(Some(id))
    }

    /// The server accepted (or permanently rejected) batch `id`: move the cursor past it and
    /// delete fully acknowledged segments.
    pub fn ack(&mut self, id: &str) -> io::Result<()> {
        let Some(end) = self
            .meta
            .inflight
            .as_ref()
            .filter(|i| i.id == id && !self.closed)
            .map(|i| i.end)
        else {
            // The batch's records were dropped for space while it was being sent, or the agent
            // did not wait for the reply.
            return Ok(());
        };
        self.advance_cursor(end)
    }

    fn advance_cursor(&mut self, to: Position) -> io::Result<()> {
        let prev = self.meta.clone();
        self.meta.inflight = None;
        self.meta.cursor = to;
        self.advance_past_closed_segments();
        if let Err(e) = self.save_meta_if_room() {
            self.meta = prev;
            return Err(e);
        }
        self.count_passed();
        self.prune_acknowledged_segments();
        if self.meta_unsaved {
            // Now that a segment may have made room.
            self.save_meta_if_room()?;
        }
        Ok(())
    }
}

fn new_nonce() -> String {
    format!("{:016x}", fastrand::u64(..))
}

impl Meta {
    fn new() -> Self {
        Self {
            nonce: new_nonce(),
            cursor: Position {
                segment: 0,
                offset: 0,
            },
            inflight: None,
        }
    }

    fn crc(&self) -> io::Result<u32> {
        Ok(crc32fast::hash(&serde_json::to_vec(self)?))
    }

    fn to_bytes(&self) -> io::Result<Vec<u8>> {
        let mut value = serde_json::to_value(self)?;
        value["crc"] = self.crc()?.into();
        Ok(serde_json::to_vec(&value)?)
    }
}

/// `meta.json`, or `None` if there is none.
fn open_meta(dir: &Path) -> io::Result<Option<File>> {
    match File::open(dir.join(META)) {
        Ok(file) => Ok(Some(file)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

fn read_meta(file: File) -> io::Result<Meta> {
    let mut bytes = Vec::new();
    file.take(MAX_META_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_META_BYTES {
        return Err(io::Error::other("too large"));
    }
    let meta: Meta = serde_json::from_slice(&bytes)?;
    // A few wrong bits may leave it readable. In the position they would skip events, and in the nonce
    // give every batch an id that the server refuses.
    let MetaCrc { crc } = serde_json::from_slice(&bytes)?;
    if crc.is_some_and(|crc| meta.crc().ok() != Some(crc)) {
        return Err(io::Error::other("its checksum is wrong"));
    }
    Ok(meta)
}

/// Try `read` a few times: another program, such as a virus scanner, may have the file open.
fn retry_read<T>(mut read: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    for _ in 0..3 {
        if let Ok(value) = read() {
            return Ok(value);
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    read()
}

/// Open the segment at `path` to add to it after `len` bytes.
fn open_tail(path: &Path, len: u64) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.append(true);
    // The agent may have been run as root, in a directory of the service's.
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::custom_flags(&mut options, libc::O_NOFOLLOW);
    let file = options.open(path)?;
    if file.metadata()?.len() > len {
        // Left by a failed append that could not be cut off at the time.
        cut(path, len)?;
    }
    Ok(file)
}

fn cut(path: &Path, len: u64) -> io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::custom_flags(&mut options, libc::O_NOFOLLOW);
    options.open(path)?.set_len(len)
}

/// Create `dir` if it is not there, for the owner of the directory it is in.
fn create_dir(dir: &Path) -> io::Result<()> {
    if dir.is_dir() {
        return Ok(());
    }
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    if let Some(parent) = dir.parent().and_then(|p| fs::metadata(p).ok()) {
        use std::os::unix::fs::MetadataExt;
        if fs::symlink_metadata(dir)?.uid() != parent.uid() {
            let _ = std::os::unix::fs::lchown(dir, Some(parent.uid()), Some(parent.gid()));
        }
    }
    Ok(())
}

/// Count a segment's records. A torn or corrupt tail on the newest segment is cut off;
/// on older segments it is ignored (they are never appended to again).
fn scan_segment(dir: &Path, id: u64, newest: bool) -> io::Result<Segment> {
    let path = segment_path(dir, id);
    let file = File::open(&path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(io::Error::other(format!(
            "disk buffer segment {id:016x} is not a regular file"
        )));
    }
    let file_len = meta.len();
    let mut reader = io::BufReader::new(file);
    let mut records = 0;
    let mut offset = 0u64;
    let mut header = [0u8; 8];
    while offset + HEADER <= file_len {
        reader.read_exact(&mut header)?;
        let len = u32::from_le_bytes([header[0], header[1], header[2], header[3]]);
        let crc = u32::from_le_bytes([header[4], header[5], header[6], header[7]]);
        if !(1..=MAX_RECORD).contains(&len) || offset + HEADER + u64::from(len) > file_len {
            break;
        }
        if newest {
            // Verify the newest segment fully: a crash can leave a record with a valid length
            // but unwritten payload.
            let mut payload = vec![0u8; len as usize];
            reader.read_exact(&mut payload)?;
            if crc32fast::hash(&payload) != crc {
                break;
            }
        } else {
            reader.seek_relative(i64::from(len))?;
        }
        records += 1;
        offset += HEADER + u64::from(len);
    }
    if offset < file_len {
        log::warn!(
            "disk buffer: segment {id:016x} has {} bytes of torn data",
            file_len - offset
        );
        if newest {
            cut(&path, offset)?;
        }
    }
    Ok(Segment {
        id,
        len: offset,
        records,
    })
}

/// How many records of the segment at `path` start in `from..to`, and whether one ends at `to`.
/// A record starts at `from`.
fn count_records(path: &Path, from: u64, to: u64) -> io::Result<(u64, bool)> {
    let mut file = File::open(path)?;
    file.seek(SeekFrom::Start(from))?;
    let mut reader = io::BufReader::with_capacity(64 * 1024, file);
    let mut header = [0u8; 8];
    let (mut records, mut offset) = (0, from);
    while offset < to {
        reader.read_exact(&mut header)?;
        let len = u32::from_le_bytes([header[0], header[1], header[2], header[3]]);
        reader.seek_relative(i64::from(len))?;
        records += 1;
        offset += HEADER + u64::from(len);
    }
    Ok((records, offset == to))
}

/// Replace `dst` with `src`. On Windows, briefly retry transient `PermissionDenied` errors when
/// a concurrent reader or antivirus scanner holds `dst` open, unless `dst` is a directory.
pub fn replace_file(src: &Path, dst: &Path) -> io::Result<()> {
    #[cfg(windows)]
    {
        retry_replace(|| fs::rename(src, dst), || dst.is_dir(), std::thread::sleep)
    }
    #[cfg(not(windows))]
    {
        fs::rename(src, dst)
    }
}

#[cfg(any(windows, test))]
fn retry_replace(
    mut rename: impl FnMut() -> io::Result<()>,
    is_dir: impl Fn() -> bool,
    mut sleep: impl FnMut(std::time::Duration),
) -> io::Result<()> {
    const MAX_ATTEMPTS: u32 = 5;
    let mut attempt = 1u32;
    loop {
        match rename() {
            Ok(()) => return Ok(()),
            Err(e)
                if e.kind() == io::ErrorKind::PermissionDenied
                    && attempt < MAX_ATTEMPTS
                    && !is_dir() =>
            {
                sleep(std::time::Duration::from_millis(u64::from(attempt) * 10));
                attempt += 1;
            }
            Err(e) => return Err(e),
        }
    }
}

/// Write `name` in `dir` via a call-specific temporary file, fsync and rename.
pub fn write_atomic(dir: &Path, name: &str, bytes: &[u8]) -> io::Result<()> {
    let seq = ATOMIC_TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp = dir.join(format!("{name}.{}.{seq}.tmp", std::process::id()));
    let mut file = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
    let write_and_replace = || -> io::Result<()> {
        file.write_all(bytes)?;
        let _ = give_to_owner(dir, &file);
        file.sync_all()?;
        drop(file);
        replace_file(&tmp, &dir.join(name))?;
        Ok(())
    };
    if let Err(e) = write_and_replace() {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    sync_dir(dir)
}

/// Make a rename or create in `dir` durable. Windows has no directory fsync; NTFS journals the
/// metadata change.
pub(crate) fn sync_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    File::open(dir)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) struct TempDir(pub PathBuf);

    impl TempDir {
        pub(crate) fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "wt-buf-{name}-{}-{}",
                std::process::id(),
                fastrand::u32(..)
            ));
            Self(dir)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn lines(range: std::ops::Range<u32>) -> Vec<Vec<u8>> {
        range
            .map(|i| format!("{{\"n\":{i}}}").into_bytes())
            .collect()
    }

    fn take_batch(buf: &mut DiskBuffer, max: usize) -> (String, Vec<Vec<u8>>) {
        let peeked = buf.peek(max, u64::MAX).expect("peek");
        let n = peeked.lines.len();
        let end = *peeked.ends.last().expect("records");
        let id = buf
            .begin(peeked.start, n, end)
            .expect("begin")
            .expect("cursor unchanged");
        (id, peeked.lines)
    }

    /// Where the records of a segment start.
    fn starts(dir: &Path, id: u64) -> Vec<u64> {
        let data = fs::read(segment_path(dir, id)).expect("segment");
        let mut starts = Vec::new();
        let mut at = 0;
        while at + 8 <= data.len() {
            starts.push(at as u64);
            let len = u32::from_le_bytes([data[at], data[at + 1], data[at + 2], data[at + 3]]);
            at += 8 + len as usize;
        }
        starts
    }

    #[test]
    fn counts_stay_right_whatever_happens() {
        let mut rng = fastrand::Rng::with_seed(3);
        let dir = TempDir::new("counts");
        // Small enough for the oldest segments to be dropped now and then.
        let open = || DiskBuffer::open(&dir.0, 160 << 10).expect("open");
        let mut buf = open();
        let (mut acked, mut dropped) = (0, 0);
        for step in 0..200 {
            match rng.u32(..10) {
                0..=3 => {
                    let sizes = (0..rng.usize(1..30)).map(|_| rng.usize(1..2000));
                    let batch: Vec<Vec<u8>> = sizes.map(|n| vec![b'x'; n]).collect();
                    buf.append(&batch).expect("append");
                }
                4..=7 if buf.pending_records() > 0 => {
                    let (id, _) = take_batch(&mut buf, rng.usize(1..40));
                    if rng.u32(..5) > 0 {
                        buf.ack(&id).expect("ack");
                        acked += 1;
                    }
                }
                8 => {
                    dropped += buf.dropped_full();
                    drop(buf);
                    buf = open();
                }
                _ => {}
            }
            let cursor = buf.meta.cursor;
            let (mut records, mut bytes) = (0, 0);
            for segment in buf.segments.iter().filter(|s| s.id >= cursor.segment) {
                let from = if segment.id == cursor.segment {
                    cursor.offset
                } else {
                    0
                };
                let left = starts(&dir.0, segment.id)
                    .iter()
                    .filter(|&&s| s >= from)
                    .count() as u64;
                records += left;
                bytes += segment.len - from - left * (HEADER - 1);
            }
            let summary = buf.pending_summary();
            assert_eq!(
                (summary.records, summary.raw_bytes),
                (records, bytes),
                "step {step}"
            );
        }
        assert!(
            acked > 20 && dropped > 0,
            "acked {acked}, dropped {dropped}"
        );
    }

    #[test]
    fn survives_crash_without_clean_shutdown() {
        let dir = TempDir::new("crash");
        {
            let mut buf = DiskBuffer::open(&dir.0, 64 << 20).expect("open");
            buf.append(&lines(0..100)).expect("append");
            // Dropped without any shutdown call, as in a crash after fsync.
        }
        let buf = DiskBuffer::open(&dir.0, 64 << 20).expect("reopen");
        assert_eq!(buf.pending_records(), 100);
        let peeked = buf.peek(1000, u64::MAX).expect("peek");
        assert_eq!(peeked.lines, lines(0..100));
    }

    #[test]
    fn torn_tail_is_cut_and_appends_continue() {
        let dir = TempDir::new("torn");
        {
            let mut buf = DiskBuffer::open(&dir.0, 64 << 20).expect("open");
            buf.append(&lines(0..10)).expect("append");
        }
        // Simulate a crash mid-write: a header promising 100 bytes and 3 bytes of payload.
        let seg = segment_path(&dir.0, 0);
        let mut f = OpenOptions::new()
            .append(true)
            .open(&seg)
            .expect("open seg");
        f.write_all(&100u32.to_le_bytes()).expect("w");
        f.write_all(&0u32.to_le_bytes()).expect("w");
        f.write_all(b"abc").expect("w");
        drop(f);
        let mut buf = DiskBuffer::open(&dir.0, 64 << 20).expect("reopen");
        assert_eq!(buf.pending_records(), 10);
        buf.append(&lines(10..12)).expect("append");
        let peeked = buf.peek(1000, u64::MAX).expect("peek");
        assert_eq!(peeked.lines, lines(0..12));
    }

    /// After a power cut a file may be longer than what was written, with zeros at its end. Eight of them
    /// would be a record with nothing in it, as the CRC of nothing is zero.
    #[test]
    fn zeros_after_a_power_cut_are_no_records() {
        let zeros = |path: &Path| {
            let mut file = OpenOptions::new().append(true).open(path).expect("open");
            file.write_all(&[0; 8000]).expect("write");
        };
        for newest in [true, false] {
            let dir = TempDir::new("zeros");
            let mut buf = DiskBuffer::open(&dir.0, 64 << 20).expect("open");
            buf.append(&lines(0..10)).expect("append");
            if !newest {
                buf.roll().expect("roll");
                buf.append(&lines(10..12)).expect("append");
            }
            buf.append(&[b""]).expect("nothing to add");
            drop(buf);
            zeros(&segment_path(&dir.0, 0));
            let mut buf = DiskBuffer::open(&dir.0, 64 << 20).expect("reopen");
            let n = if newest { 10 } else { 12 };
            assert_eq!(buf.pending_records(), u64::from(n), "newest: {newest}");
            buf.append(&lines(n..n + 2)).expect("append");
            let sent = buf.peek(100_000, u64::MAX).expect("peek").lines;
            assert_eq!(sent, lines(0..n + 2), "newest: {newest}");
        }
    }

    #[test]
    fn restart_mid_batch_resends_only_the_unacked_batch_with_same_id() {
        let dir = TempDir::new("midbatch");
        let first_id;
        {
            let mut buf = DiskBuffer::open(&dir.0, 64 << 20).expect("open");
            buf.append(&lines(0..30)).expect("append");
            let (id, sent) = take_batch(&mut buf, 10);
            assert_eq!(sent, lines(0..10));
            buf.ack(&id).expect("ack");
            let (id, sent) = take_batch(&mut buf, 10);
            assert_eq!(sent, lines(10..20));
            first_id = id;
            // Killed after sending, before the ack arrived. More data arrives meanwhile.
            buf.append(&lines(30..35)).expect("append");
        }
        let mut buf = DiskBuffer::open(&dir.0, 64 << 20).expect("reopen");
        assert_eq!(buf.pending_records(), 25);
        // Even with a larger limit, the in-flight batch comes back exactly, with its id.
        let peeked = buf.peek(1000, u64::MAX).expect("peek");
        assert_eq!(peeked.inflight_id.as_deref(), Some(first_id.as_str()));
        assert_eq!(peeked.lines, lines(10..20));
        let (id, _) = take_batch(&mut buf, 1000);
        assert_eq!(id, first_id);
        buf.ack(&id).expect("ack");
        let (_, rest) = take_batch(&mut buf, 1000);
        assert_eq!(rest, lines(20..35));
    }

    #[test]
    fn overflow_drops_oldest_and_counts() {
        let dir = TempDir::new("overflow");
        // 16 MiB cap, 1 MiB segments. Each record is ~100 KiB.
        let mut buf = DiskBuffer::open(&dir.0, 16 << 20).expect("open");
        let record = vec![b'x'; 100 * 1024];
        for _ in 0..400 {
            buf.append(&[&record]).expect("append");
        }
        assert!(buf.bytes() <= 16 << 20, "{}", buf.bytes());
        assert!(buf.dropped_full() > 0);
        assert_eq!(buf.dropped_full() + buf.pending_records(), 400);
        // The surviving records are the newest ones, readable from the cursor.
        let peeked = buf.peek(10_000, u64::MAX).expect("peek");
        assert_eq!(peeked.lines.len() as u64, buf.pending_records());
        drop(buf);
        let buf = DiskBuffer::open(&dir.0, 16 << 20).expect("reopen");
        assert!(buf.pending_records() > 100);
    }

    #[test]
    fn overflow_during_inflight_does_not_move_cursor_backwards() {
        let dir = TempDir::new("overflow-inflight");
        let mut buf = DiskBuffer::open(&dir.0, 16 << 20).expect("open");
        let record = vec![b'x'; 100 * 1024];
        buf.append(&[&record]).expect("append");
        let (id, _) = take_batch(&mut buf, 1);
        for _ in 0..400 {
            buf.append(&[&record]).expect("append");
        }
        let before = buf.meta.cursor;
        buf.ack(&id).expect("ack of a dropped batch is a no-op");
        assert_eq!(buf.meta.cursor, before);
        assert!(buf.peek(1, u64::MAX).expect("peek").inflight_id.is_none());
    }

    #[test]
    fn ack_deletes_finished_segments_and_counts_stay_right() {
        let dir = TempDir::new("ack");
        let mut buf = DiskBuffer::open(&dir.0, 16 << 20).expect("open");
        let record = vec![b'y'; 300 * 1024];
        for _ in 0..10 {
            buf.append(&[&record]).expect("append");
        }
        let segs_before = buf.segments.len();
        assert!(segs_before > 2);
        loop {
            let peeked = buf.peek(3, u64::MAX).expect("peek");
            if peeked.lines.is_empty() {
                break;
            }
            let end = *peeked.ends.last().expect("end");
            let id = buf
                .begin(peeked.start, peeked.lines.len(), end)
                .expect("begin")
                .expect("id");
            buf.ack(&id).expect("ack");
        }
        assert_eq!(buf.pending_records(), 0);
        assert_eq!(buf.segments.len(), 1, "only the tail segment is kept");
        buf.append(&lines(0..2)).expect("append after drain");
        assert_eq!(buf.peek(10, u64::MAX).expect("peek").lines, lines(0..2));
    }

    #[test]
    fn peek_respects_byte_limit_but_returns_at_least_one() {
        let dir = TempDir::new("bytes");
        let mut buf = DiskBuffer::open(&dir.0, 16 << 20).expect("open");
        buf.append(&lines(0..100)).expect("append");
        let peeked = buf.peek(1000, 50).expect("peek");
        assert!(peeked.lines.len() < 10 && !peeked.lines.is_empty());
        let peeked = buf.peek(1000, 1).expect("peek");
        assert_eq!(peeked.lines.len(), 1);
    }

    #[test]
    fn a_damaged_meta_file_loses_no_events() {
        let dir = TempDir::new("meta");
        let mut buf = DiskBuffer::open(&dir.0, 16 << 20).expect("open");
        buf.append(&lines(0..5)).expect("append");
        let (id, _) = take_batch(&mut buf, 2);
        drop(buf);
        for damaged in [&b"{not json"[..], b"", &[0; 200], &[b' '; 70_000]] {
            fs::write(dir.0.join(META), damaged).expect("write");
            let mut buf = DiskBuffer::open(&dir.0, 16 << 20).expect("open");
            let (new_id, got) = take_batch(&mut buf, 100);
            assert_eq!(got, lines(0..5), "all that is still on disk is sent");
            assert_ne!(new_id, id);
        }
    }

    #[test]
    fn no_segment_is_given_up_when_nothing_can_be_read() {
        let dir = TempDir::new("nothing-readable");
        let mut buf = DiskBuffer::open(&dir.0, 1 << 20).expect("open");
        buf.append(&lines(0..3)).expect("append");
        for name in [META, "0000000000000000.seg"] {
            fs::rename(dir.0.join(name), dir.0.join(format!("away-{name}"))).expect("rename");
            fs::create_dir(dir.0.join(name)).expect("mkdir");
        }
        assert!(buf.give_up_unreadable().is_err());
        assert_eq!(buf.pending_records(), 3);
        for name in [META, "0000000000000000.seg"] {
            fs::remove_dir(dir.0.join(name)).expect("rmdir");
            fs::rename(dir.0.join(format!("away-{name}")), dir.0.join(name)).expect("rename");
        }
        assert_eq!(take_batch(&mut buf, 9).1, lines(0..3));
    }

    #[test]
    fn a_batch_after_a_lost_segment_gets_an_id_of_its_own() {
        for reopen in [false, true] {
            let dir = TempDir::new("lost-id");
            let mut buf = DiskBuffer::open(&dir.0, 1 << 20).expect("open");
            buf.append(&lines(0..3)).expect("append");
            let (id, _) = take_batch(&mut buf, 3);
            fs::remove_file(segment_path(&dir.0, 0)).expect("remove");
            if reopen {
                drop(buf);
                buf = DiskBuffer::open(&dir.0, 1 << 20).expect("reopen");
            } else {
                let e = buf.peek(3, u64::MAX).expect_err("gone");
                assert_eq!(e.kind(), io::ErrorKind::NotFound);
                assert_eq!(buf.give_up_unreadable().expect("give up"), 3);
            }
            buf.append(&lines(3..6)).expect("append");
            let (new_id, got) = take_batch(&mut buf, 3);
            assert_eq!(got, lines(3..6));
            assert_ne!(
                new_id, id,
                "reopen {reopen}: the server would drop it as a repeat"
            );
        }
    }

    /// After `sudo wedgetail-agent run` on Linux the service has to be able to go on. Only root can
    /// give files away: CI runs this one with sudo.
    #[cfg(unix)]
    #[test]
    fn root_gives_the_buffer_to_the_owner_of_the_state_directory() {
        use std::os::unix::fs::{MetadataExt, chown};
        const SERVICE: u32 = 54_321;
        let state = TempDir::new("give-buffer");
        fs::create_dir_all(&state.0).expect("mkdir");
        if chown(&state.0, Some(SERVICE), Some(SERVICE)).is_err() {
            eprintln!("not root; skipping");
            return;
        }
        let dir = state.0.join("buffer");
        let mut buf = DiskBuffer::open(&dir, 1 << 20).expect("open");
        buf.append(&lines(0..3)).expect("append");
        write_atomic(&state.0, "checkpoints.json", b"{}").expect("write");
        let (meta, segment) = (dir.join(META), segment_path(&dir, 0));
        for path in [dir, meta, segment, state.0.join("checkpoints.json")] {
            let owner = fs::metadata(&path).expect("metadata");
            assert_eq!((owner.uid(), owner.gid()), (SERVICE, SERVICE), "{path:?}");
        }
        println!("written as root");
    }

    /// Run as root, the agent must not write where a link leads that the service's account put in
    /// its own directory.
    #[cfg(unix)]
    #[test]
    fn segments_are_not_written_through_links() {
        let dir = TempDir::new("links");
        let outside = TempDir::new("links-outside");
        fs::create_dir_all(&outside.0).expect("mkdir");
        let target = outside.0.join("target");
        fs::write(&target, "untouched").expect("write");
        let link = |id| {
            let path = segment_path(&dir.0, id);
            let _ = fs::remove_file(&path);
            std::os::unix::fs::symlink(&target, path).expect("symlink");
        };
        let mut buf = DiskBuffer::open(&dir.0, 1 << 20).expect("open");
        // In the place of a segment that is about to be made.
        link(0);
        buf.append(&lines(0..3)).expect("append");
        assert_eq!(take_batch(&mut buf, 9).1, lines(0..3));
        drop(buf);
        // In the place of the one to add to. What it leads to looks like torn data, to be cut.
        link(0);
        if let Ok(mut buf) = DiskBuffer::open(&dir.0, 1 << 20) {
            buf.append(&lines(3..6)).expect("append");
        }
        assert_eq!(fs::read_to_string(&target).expect("read"), "untouched");
    }

    /// Four segments with one record each, the first of them sent. `spoil` gets the path of
    /// the third (or the last) one. Returns the buffer and the records.
    fn spoiled(
        dir: &TempDir,
        last: bool,
        reopen: bool,
        spoil: impl Fn(&Path),
    ) -> (DiskBuffer, Vec<Vec<u8>>) {
        let records: Vec<Vec<u8>> = (b'a'..=b'd').map(|c| vec![c; 40 * 1024]).collect();
        let mut buf = DiskBuffer::open(&dir.0, 1 << 20).expect("open");
        buf.append(&records).expect("append");
        assert_eq!(buf.segments.len(), 4);
        let (id, _) = take_batch(&mut buf, 1);
        buf.ack(&id).expect("ack");
        let path = segment_path(&dir.0, if last { 3 } else { 2 });
        if reopen {
            drop(buf);
            spoil(&path);
            buf = DiskBuffer::open(&dir.0, 1 << 20).expect("reopen");
        } else {
            spoil(&path);
        }
        (buf, records)
    }

    /// Antivirus software may remove or block a segment, as the events in it can look like the
    /// attack they describe. That must not stop the agent.
    #[test]
    fn a_segment_that_is_gone_or_cannot_be_read_does_not_block_the_others() {
        let gone = |path: &Path| fs::remove_file(path).expect("remove");
        // Fails to open or to read on every system, whoever runs the test.
        let blocked = |path: &Path| {
            fs::remove_file(path).expect("remove");
            fs::create_dir(path).expect("mkdir");
        };
        for (n, spoil) in [&gone as &dyn Fn(&Path), &blocked].into_iter().enumerate() {
            for last in [false, true] {
                for reopen in [false, true] {
                    let what = format!("spoil {n}, last {last}, reopen {reopen}");
                    let dir = TempDir::new("spoiled");
                    let (mut buf, mut records) = spoiled(&dir, last, reopen, spoil);
                    records.remove(if last { 3 } else { 2 });
                    let new = vec![b'e'; 40 * 1024];
                    buf.append(&[&new]).expect(&what);
                    records.push(new);
                    let mut got = vec![records[0].clone()];
                    while buf.pending_records() > 0 {
                        match buf.peek(100, u64::MAX) {
                            Ok(peeked) => {
                                let end = *peeked.ends.last().expect(&what);
                                let id = buf.begin(peeked.start, peeked.lines.len(), end);
                                buf.ack(&id.expect(&what).expect(&what)).expect(&what);
                                got.extend(peeked.lines);
                            }
                            Err(_) => assert!(buf.give_up_unreadable().expect(&what) <= 2),
                        }
                    }
                    let first = |r: &[Vec<u8>]| r.iter().map(|l| l[0] as char).collect::<String>();
                    assert_eq!(first(&got), first(&records), "{what}");
                }
            }
        }
    }

    /// By hand or by a clean-up program, while nothing can be sent. On Unix a file that is open can
    /// be written after it was removed, and all of it is gone once it is closed.
    #[test]
    #[cfg(unix)]
    fn what_comes_after_the_buffer_was_removed_is_kept() {
        for whole_directory in [false, true] {
            let dir = TempDir::new("removed");
            let open = || DiskBuffer::open(&dir.0, 16 << 20).expect("open");
            let mut buf = open();
            buf.append(&lines(0..3)).expect("append");
            if whole_directory {
                fs::remove_dir_all(&dir.0).expect("remove");
            } else {
                fs::remove_file(segment_path(&dir.0, 0)).expect("remove");
            }
            buf.append(&lines(3..6)).expect("append");
            assert_eq!(buf.pending_records(), 3, "directory: {whole_directory}");
            // As after a crash.
            drop(buf);
            let mut buf = open();
            let (id, sent) = take_batch(&mut buf, 10);
            assert_eq!(sent, lines(3..6), "directory: {whole_directory}");
            buf.ack(&id).expect("ack");
            assert_eq!(buf.pending_records(), 0);
        }
    }

    /// The same while a batch is on its way, and after everything was sent.
    #[test]
    #[cfg(unix)]
    fn sending_goes_on_after_the_buffer_was_removed() {
        for sent_before in [false, true] {
            let dir = TempDir::new("removed-sending");
            let mut buf = DiskBuffer::open(&dir.0, 16 << 20).expect("open");
            buf.append(&lines(0..3)).expect("append");
            let (id, _) = take_batch(&mut buf, 10);
            if sent_before {
                buf.ack(&id).expect("ack");
            }
            fs::remove_dir_all(&dir.0).expect("remove");
            if !sent_before {
                buf.ack(&id).expect("ack");
            }
            buf.append(&lines(3..6)).expect("append");
            let (next, sent) = take_batch(&mut buf, 10);
            assert_eq!(sent, lines(3..6), "sent before: {sent_before}");
            assert_ne!(next, id);
            buf.ack(&next).expect("ack");
        }
    }

    #[test]
    fn batch_ids_are_valid_and_unique_per_buffer() {
        let a = TempDir::new("id-a");
        let b = TempDir::new("id-b");
        let mut ba = DiskBuffer::open(&a.0, 16 << 20).expect("open");
        let mut bb = DiskBuffer::open(&b.0, 16 << 20).expect("open");
        ba.append(&lines(0..1)).expect("append");
        bb.append(&lines(0..1)).expect("append");
        let (ida, _) = take_batch(&mut ba, 10);
        let (idb, _) = take_batch(&mut bb, 10);
        assert_ne!(ida, idb);
        for id in [ida, idb] {
            assert!(
                id.len() <= 64
                    && id
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_'),
                "{id}"
            );
        }
    }

    #[test]
    fn corrupt_crc_at_tail_advances_via_skip_corrupt() {
        let dir = TempDir::new("corrupt-crc");
        let mut buf = DiskBuffer::open(&dir.0, 16 << 20).expect("open");
        buf.append(&lines(0..2)).expect("append");
        // Flip a byte in the second record's payload on disk while the buffer is open.
        let seg = segment_path(&dir.0, 0);
        let mut data = fs::read(&seg).expect("read");
        let last = data.len() - 1;
        data[last] ^= 0xff;
        fs::write(&seg, &data).expect("corrupt");

        // First peek delivers the valid record; ack moves the cursor to the corrupt second record.
        let (id, got) = take_batch(&mut buf, 10);
        assert_eq!(got, lines(0..1));
        buf.ack(&id).expect("ack");

        // Second peek sees only the corrupt record and tells the caller where to advance.
        let peeked = buf.peek(10, u64::MAX).expect("peek");
        assert!(peeked.lines.is_empty());
        let to = peeked.skipped_to.expect("skipped_to");
        buf.skip_corrupt(peeked.start, to).expect("skip_corrupt");
        assert_eq!(buf.pending_records(), 0);
        let again = buf.peek(10, u64::MAX).expect("peek again");
        assert!(again.lines.is_empty() && again.skipped_to.is_none());
    }

    #[test]
    fn corrupt_length_header_in_older_segment_does_not_oom_or_stall() {
        let dir = TempDir::new("corrupt-len");
        // 1 MiB cap -> 64 KiB segments so we quickly span two segments.
        let mut buf = DiskBuffer::open(&dir.0, 1 << 20).expect("open");
        let big = vec![b'a'; 40 * 1024];
        buf.append(&[&big, &big]).expect("append two segments");
        assert_eq!(buf.segments.len(), 2);

        // Corrupt the first record's length field in segment 0 to claim 2 GiB.
        let seg0 = segment_path(&dir.0, 0);
        let mut data = fs::read(&seg0).expect("read");
        data[0..4].copy_from_slice(&0x7fff_ffffu32.to_le_bytes());
        fs::write(&seg0, &data).expect("corrupt");

        // Peek skips the unreadable remainder of segment 0 and returns segment 1's valid record.
        let peeked = buf.peek(10, u64::MAX).expect("peek");
        assert_eq!(peeked.lines, vec![big]);
        let end = *peeked.ends.last().expect("end");
        let id = buf.begin(peeked.start, 1, end).expect("begin").expect("id");
        buf.ack(&id).expect("ack");
        assert_eq!(buf.pending_records(), 0);
        assert_eq!(buf.segments.len(), 1);
    }

    #[test]
    fn inflight_batch_with_corrupt_record_does_not_pull_past_inflight_end() {
        let dir = TempDir::new("corrupt-inflight");
        let mut buf = DiskBuffer::open(&dir.0, 16 << 20).expect("open");
        buf.append(&lines(0..5)).expect("append");
        // Put the first 2 records in flight.
        let (id, sent) = take_batch(&mut buf, 2);
        assert_eq!(sent, lines(0..2));

        // Corrupt the trailing record (record 1) of the in-flight batch on disk.
        let seg = segment_path(&dir.0, 0);
        let mut data = fs::read(&seg).expect("read");
        let second_start = starts(&dir.0, 0)[1] as usize;
        data[second_start + HEADER as usize] ^= 0xff;
        fs::write(&seg, &data).expect("corrupt second");

        // Re-peeking must return only record 0 (not record 2!), and replaying it must reuse the
        // original in-flight batch id and range so record 0 is not deduplicated as a new batch.
        let peeked = buf.peek(100, u64::MAX).expect("peek");
        assert_eq!(peeked.lines, lines(0..1));
        assert_eq!(peeked.inflight_id.as_deref(), Some(id.as_str()));
        let retry_id = buf
            .begin(peeked.start, peeked.lines.len(), peeked.ends[0])
            .expect("begin retry")
            .expect("retry id");
        assert_eq!(retry_id, id);
        buf.ack(&retry_id).expect("ack retry");

        // Next batch starts at record 2; put records 2..4 in flight and corrupt both so
        // `skip_corrupt` clears inflight and leaves record 4 intact.
        let (_id2, sent2) = take_batch(&mut buf, 2);
        assert_eq!(sent2, lines(2..4));
        let third_start = starts(&dir.0, 0)[2] as usize;
        let fourth_start = starts(&dir.0, 0)[3] as usize;
        data[third_start + HEADER as usize] ^= 0xff;
        data[fourth_start + HEADER as usize] ^= 0xff;
        fs::write(&seg, &data).expect("corrupt 2 and 3");

        let peeked = buf.peek(100, u64::MAX).expect("peek corrupt pair");
        assert!(peeked.lines.is_empty());
        let to = peeked.skipped_to.expect("skipped_to");
        buf.skip_corrupt(peeked.start, to).expect("skip");
        let next = buf.peek(100, u64::MAX).expect("peek next");
        assert!(next.inflight_id.is_none());
        assert_eq!(next.lines, lines(4..5));
    }

    #[test]
    fn append_rejects_oversize_record_without_partial_write() {
        let dir = TempDir::new("oversize-append");
        let mut buf = DiskBuffer::open(&dir.0, 16 << 20).expect("open");
        let huge = vec![b'x'; MAX_RECORD as usize + 1];
        let err = buf
            .append(&[b"valid".as_slice(), huge.as_slice()])
            .expect_err("oversize");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(buf.pending_records(), 0);
        assert_eq!(buf.bytes(), 0);
    }

    #[test]
    fn failed_append_across_segments_is_rolled_back_and_can_be_retried() {
        let dir = TempDir::new("append-rollback");
        // 1 MiB buffer: 64 KiB segments.
        let mut buf = DiskBuffer::open(&dir.0, 1 << 20).expect("open");
        buf.append(&lines(0..2)).expect("append");
        let before = buf.bytes();
        // Fills segment 0, all of segment 1, and fails to start segment 2.
        let batch: Vec<Vec<u8>> = (0..5u8).map(|i| vec![b'a' + i; 30 * 1024]).collect();
        let blocker = segment_path(&dir.0, 2);
        fs::create_dir(&blocker).expect("dir blocker");
        for _ in 0..2 {
            assert!(buf.append(&batch).is_err());
            assert_eq!(buf.pending_records(), 2);
            assert_eq!(buf.bytes(), before);
            assert_eq!(
                fs::metadata(segment_path(&dir.0, 0)).expect("meta").len(),
                before
            );
            assert!(!segment_path(&dir.0, 1).exists());
        }

        fs::remove_dir(&blocker).expect("rmdir blocker");
        buf.append(&batch).expect("retry");
        let mut want = lines(0..2);
        want.extend(batch);
        assert_eq!(buf.peek(100, u64::MAX).expect("peek").lines, want);
        drop(buf);
        let buf = DiskBuffer::open(&dir.0, 1 << 20).expect("reopen");
        assert_eq!(buf.peek(100, u64::MAX).expect("peek").lines, want);
    }

    #[test]
    fn write_atomic_cleans_up_temp_file_on_failure() {
        let dir = TempDir::new("atomic-cleanup");
        fs::create_dir_all(dir.0.join("meta.json")).expect("mkdir blocker");
        assert!(write_atomic(&dir.0, "meta.json", b"{}").is_err());
        let leftovers: Vec<_> = fs::read_dir(&dir.0)
            .expect("readdir")
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
        assert!(DiskBuffer::open(&dir.0, 16 << 20).is_err());
    }

    #[test]
    fn begin_and_ack_roll_back_metadata_when_save_fails() {
        let dir = TempDir::new("meta-rollback");
        let mut buf = DiskBuffer::open(&dir.0, 16 << 20).expect("open");
        buf.append(&lines(0..2)).expect("append");
        let peeked = buf.peek(10, u64::MAX).expect("peek");
        assert_eq!(peeked.lines.len(), 2);

        // Block meta.json replacement so save_meta fails during begin().
        let meta = dir.0.join(META);
        fs::remove_file(&meta).expect("rm meta");
        fs::create_dir(&meta).expect("dir blocker");
        assert!(
            buf.begin(peeked.start, peeked.lines.len(), peeked.ends[1])
                .is_err()
        );
        assert!(buf.meta.inflight.is_none());

        // Clearing the blocker lets begin() succeed and persist meta.json.
        fs::remove_dir(&meta).expect("rmdir blocker");
        let id = buf
            .begin(peeked.start, peeked.lines.len(), peeked.ends[1])
            .expect("begin ok")
            .expect("batch id");
        assert!(buf.meta.inflight.is_some());

        // Block meta.json again so save_meta fails during ack(): inflight and cursor stay intact.
        fs::remove_file(&meta).expect("rm meta");
        fs::create_dir(&meta).expect("dir blocker");
        assert!(buf.ack(&id).is_err());
        assert_eq!(
            buf.meta.inflight.as_ref().map(|i| i.id.as_str()),
            Some(id.as_str())
        );
        assert_eq!(buf.pending_records(), 2);

        fs::remove_dir(&meta).expect("rmdir blocker");
        buf.ack(&id).expect("ack ok");
        assert!(buf.meta.inflight.is_none());
        assert_eq!(buf.pending_records(), 0);
    }

    /// On a real full disk, with TMPDIR on a small volume of its own. On macOS:
    /// `hdiutil create -size 12m -fs HFS+ -volname full full.dmg`, then `hdiutil attach`.
    #[test]
    #[ignore = "fills the volume TMPDIR is on; run it on one of a few MiB"]
    fn a_full_disk_is_emptied_by_sending() {
        let dir = TempDir::new("full-disk");
        let mut buf = DiskBuffer::open(&dir.0, 16 << 20).expect("open");
        let record = vec![vec![b'x'; 64 * 1024]];
        let err = loop {
            if let Err(e) = buf.append(&record) {
                break e;
            }
            assert!(
                buf.bytes() < 15 << 20,
                "the volume is too large for this test"
            );
        };
        assert_eq!(err.kind(), io::ErrorKind::StorageFull);
        let mut filler = File::create(dir.0.join("filler")).expect("filler");
        while filler.write_all(&[0; 512]).is_ok() {}
        let pending = buf.pending_records();
        assert!(pending > 40, "{pending}");

        // The agent restarts, and the server can be reached again.
        drop(buf);
        let mut buf = DiskBuffer::open(&dir.0, 16 << 20).expect("open on a full disk");
        assert_eq!(buf.pending_records(), pending);
        while buf.pending_records() > 0 {
            let (id, _) = take_batch(&mut buf, 8);
            buf.ack(&id).expect("ack");
        }
        buf.append(&record).expect("there is room again");
        drop(buf);
        let buf = DiskBuffer::open(&dir.0, 16 << 20).expect("reopen");
        assert_eq!(buf.pending_records(), 1, "nothing sent is left behind");
    }

    #[test]
    fn open_prunes_already_acknowledged_segments_and_ignores_uppercase_names() {
        let dir = TempDir::new("prune-open");
        // 1 MiB cap -> 64 KiB segments so two 40 KiB records span segments 0 and 1.
        let big = vec![b'a'; 40 * 1024];
        {
            let mut buf = DiskBuffer::open(&dir.0, 1 << 20).expect("open");
            buf.append(&[&big, &big]).expect("append two segments");
            let (id, _) = take_batch(&mut buf, 1);
            buf.ack(&id).expect("ack segment 0");
            assert_eq!(buf.meta.cursor.segment, 1);
        }
        // Simulate a leftover acknowledged segment from a crash before unlink, plus a
        // non-canonical uppercase segment filename that must be ignored.
        let stale = segment_path(&dir.0, 0);
        fs::write(&stale, b"stale").expect("write stale");
        let upper = dir.0.join("000000000000000A.seg");
        fs::write(&upper, b"not-canonical").expect("write upper");

        let buf = DiskBuffer::open(&dir.0, 1 << 20).expect("reopen");
        assert!(!stale.exists(), "acknowledged segment should be pruned");
        assert!(upper.exists(), "non-canonical filename should be ignored");
        assert_eq!(buf.segments.len(), 1);
        assert_eq!(buf.segments[0].id, 1);
        assert_eq!(buf.pending_records(), 1);
        assert_eq!(buf.peek(10, u64::MAX).expect("peek").lines, vec![big]);
    }

    #[test]
    fn open_with_cursor_ahead_of_stale_segment_resets_offset_and_appends_live() {
        let dir = TempDir::new("cursor-ahead");
        fs::create_dir_all(&dir.0).expect("mkdir");
        // Stale segment 0 exists, while meta.json says cursor is already at segment 5.
        let stale = segment_path(&dir.0, 0);
        fs::write(&stale, b"").expect("write stale");
        let meta = Meta {
            nonce: "0123456789abcdef".into(),
            cursor: Position {
                segment: 5,
                offset: 42,
            },
            inflight: None,
        };
        fs::write(dir.0.join(META), serde_json::to_vec(&meta).expect("json")).expect("write meta");

        let mut buf = DiskBuffer::open(&dir.0, 1 << 20).expect("open");
        assert!(!stale.exists());
        assert_eq!(
            buf.meta.cursor,
            Position {
                segment: 5,
                offset: 0
            }
        );
        buf.append(&lines(0..2)).expect("append");
        assert_eq!(buf.segments.len(), 1);
        assert_eq!(buf.segments[0].id, 5);
        assert_eq!(buf.peek(10, u64::MAX).expect("peek").lines, lines(0..2));
    }

    #[test]
    fn ack_and_enforce_cap_tolerate_transient_segment_remove_failure() {
        // Part 1: ack() still succeeds once meta.json commits, keeping an unremovable closed
        // segment tracked until a subsequent ack/prune can delete it.
        let dir = TempDir::new("ack-remove-fail");
        let big = vec![b'b'; 40 * 1024];
        let mut buf = DiskBuffer::open(&dir.0, 1 << 20).expect("open");
        buf.append(&[&big, &big, &big])
            .expect("append three segments");
        assert_eq!(buf.segments.len(), 3);

        let (id0, _) = take_batch(&mut buf, 1);
        let seg0 = segment_path(&dir.0, 0);
        // Replace seg0 with a non-empty directory so fs::remove_file fails on all platforms.
        fs::remove_file(&seg0).expect("rm seg0");
        fs::create_dir(&seg0).expect("mkdir blocker");
        fs::write(seg0.join("hold"), b"x").expect("hold");

        buf.ack(&id0)
            .expect("ack succeeds after meta.json is saved");
        assert_eq!(buf.meta.cursor.segment, 1);
        assert_eq!(
            buf.segments.front().map(|s| s.id),
            Some(0),
            "failed deletion must stay tracked for retry"
        );

        // Once the file can be removed again, the next ack prunes both seg0 and seg1.
        fs::remove_dir_all(&seg0).expect("clear blocker");
        fs::write(&seg0, b"restored").expect("restore file");
        let (id1, _) = take_batch(&mut buf, 1);
        buf.ack(&id1).expect("ack seg1");
        assert!(!seg0.exists());
        assert!(!segment_path(&dir.0, 1).exists());
        assert_eq!(buf.segments.len(), 1);
        assert_eq!(buf.segments[0].id, 2);

        // Part 2: enforce_cap() does not lose track of segments or miscount dropped_full when
        // deleting the oldest segment fails transiently.
        let cap_dir = TempDir::new("cap-remove-fail");
        // 160 KiB cap -> 64 KiB segments; four 40 KiB records cross the cap on the 4th append.
        let mut cap = DiskBuffer::open(&cap_dir.0, 160 * 1024).expect("open cap");
        cap.append(&[&big, &big, &big]).expect("append 3");
        assert_eq!(cap.segments.len(), 3);
        assert_eq!(cap.dropped_full(), 0);

        let cap_seg0 = segment_path(&cap_dir.0, 0);
        fs::remove_file(&cap_seg0).expect("rm cap seg0");
        fs::create_dir(&cap_seg0).expect("mkdir cap blocker");
        fs::write(cap_seg0.join("hold"), b"x").expect("hold");

        // The 4th record is durably appended even though deleting seg0 fails.
        cap.append(&[&big]).expect("append 4 succeeds");
        assert_eq!(cap.segments.front().map(|s| s.id), Some(0));
        assert_eq!(cap.dropped_full(), 0, "unremoved segment was not dropped");

        // Clearing the blocker lets the next append remove seg0 and count it accurately.
        fs::remove_dir_all(&cap_seg0).expect("clear cap blocker");
        fs::write(&cap_seg0, b"restored").expect("restore cap file");
        cap.append(&[&big]).expect("append 5 prunes");
        assert!(!cap_seg0.exists());
        assert!(cap.dropped_full() >= 1);
        assert!(cap.bytes() <= 160 * 1024);
    }

    #[test]
    fn pending_summary_tracks_records_bytes_inflight_and_mid_record_cursor() {
        let dir = TempDir::new("pending-summary");
        let mut buf = DiskBuffer::open(&dir.0, 1 << 20).expect("open");
        assert_eq!(
            buf.pending_summary(),
            PendingSummary {
                records: 0,
                raw_bytes: 0,
                has_inflight: false,
            }
        );

        let batch = vec![b"alpha".to_vec(), b"b".to_vec(), b"gamma-123".to_vec()];
        buf.append(&batch).expect("append");
        let expected_bytes: u64 = batch.iter().map(|l| (l.len() + 1) as u64).sum();
        assert_eq!(
            buf.pending_summary(),
            PendingSummary {
                records: 3,
                raw_bytes: expected_bytes,
                has_inflight: false,
            }
        );

        let peeked = buf.peek(2, u64::MAX).expect("peek");
        let id = buf
            .begin(peeked.start, 2, peeked.ends[1])
            .expect("begin")
            .expect("id");
        assert!(buf.pending_summary().has_inflight);
        buf.ack(&id).expect("ack");
        assert_eq!(
            buf.pending_summary(),
            PendingSummary {
                records: 1,
                raw_bytes: (batch[2].len() + 1) as u64,
                has_inflight: false,
            }
        );

        // Multi-segment summary sums remaining records and NDJSON bytes across live segments.
        let big = vec![b'x'; 40 * 1024];
        buf.append(&[&big, &big]).expect("append big");
        assert!(buf.segments.len() >= 2);
        let summary = buf.pending_summary();
        assert_eq!(summary.records, 3);
        assert_eq!(
            summary.raw_bytes,
            (batch[2].len() + 1) as u64 + 2 * (big.len() + 1) as u64
        );
        assert!(!summary.has_inflight);

        // A cursor sitting mid-record (corrupt meta.json) still reports non-zero bytes so the
        // shipper will peek and skip the corrupt remainder.
        buf.meta.cursor = Position {
            segment: buf.segments.back().expect("tail").id,
            offset: buf.segments.back().expect("tail").len - 3,
        };
        buf.count_passed();
        let corrupt_summary = buf.pending_summary();
        assert_eq!(corrupt_summary.records, 0);
        assert_eq!(corrupt_summary.raw_bytes, 3);
    }

    #[test]
    fn open_clears_degenerate_inflight_batches_so_shipper_cannot_stall() {
        let dir = TempDir::new("degenerate-inflight");
        let big = vec![b'z'; 40 * 1024];
        let mut buf = DiskBuffer::open(&dir.0, 1 << 20).expect("open");
        buf.append(&[&big, &big]).expect("append two segments");
        assert_eq!(buf.segments.len(), 2);
        let seg0_len = buf.segments[0].len;
        let seg1_len = buf.segments[1].len;
        drop(buf);

        let write_meta = |cursor: Position, inflight: Inflight| {
            let meta = Meta {
                nonce: "0123456789abcdef".into(),
                cursor,
                inflight: Some(inflight),
            };
            fs::write(dir.0.join(META), serde_json::to_vec(&meta).expect("json"))
                .expect("write meta");
        };

        // 1. records == 0 with valid end must be cleared.
        write_meta(
            Position {
                segment: 0,
                offset: 0,
            },
            Inflight {
                id: "zero-records".into(),
                end: Position {
                    segment: 0,
                    offset: seg0_len,
                },
                records: 0,
            },
        );
        let reopened = DiskBuffer::open(&dir.0, 1 << 20).expect("reopen zero records");
        assert!(!reopened.pending_summary().has_inflight);
        assert_eq!(reopened.peek(10, u64::MAX).expect("peek").lines.len(), 2);
        drop(reopened);

        // 2. Empty id or end <= cursor must be cleared.
        write_meta(
            Position {
                segment: 0,
                offset: 0,
            },
            Inflight {
                id: String::new(),
                end: Position {
                    segment: 0,
                    offset: seg0_len,
                },
                records: 1,
            },
        );
        let reopened = DiskBuffer::open(&dir.0, 1 << 20).expect("reopen empty id");
        assert!(!reopened.pending_summary().has_inflight);
        drop(reopened);

        write_meta(
            Position {
                segment: 0,
                offset: 0,
            },
            Inflight {
                id: "reversed".into(),
                end: Position {
                    segment: 0,
                    offset: 0,
                },
                records: 1,
            },
        );
        let reopened = DiskBuffer::open(&dir.0, 1 << 20).expect("reopen end == cursor");
        assert!(!reopened.pending_summary().has_inflight);
        drop(reopened);

        // 3. Cursor at end of closed seg 0 with inflight ending at seg 1 offset 0 spans zero bytes:
        //    cursor must advance to seg 1, seg 0 must be pruned, and inflight must be cleared.
        write_meta(
            Position {
                segment: 0,
                offset: seg0_len,
            },
            Inflight {
                id: "cross-empty".into(),
                end: Position {
                    segment: 1,
                    offset: 0,
                },
                records: 1,
            },
        );
        let mut reopened = DiskBuffer::open(&dir.0, 1 << 20).expect("reopen closed seg boundary");
        assert!(!reopened.pending_summary().has_inflight);
        assert_eq!(
            reopened.meta.cursor,
            Position {
                segment: 1,
                offset: 0
            }
        );
        assert!(!segment_path(&dir.0, 0).exists(), "closed seg 0 pruned");
        assert_eq!(reopened.peek(10, u64::MAX).expect("peek").lines, vec![big]);

        // begin() also refuses empty batches directly.
        let cur = reopened.meta.cursor;
        assert!(
            reopened
                .begin(
                    cur,
                    0,
                    Position {
                        segment: 1,
                        offset: seg1_len
                    }
                )
                .is_err()
        );
        assert!(reopened.begin(cur, 1, cur).is_err());
    }

    #[test]
    fn retry_replace_retries_transient_permission_denied_only_for_non_directories() {
        // Succeeds after transient PermissionDenied conflicts (e.g. Windows reader/AV lock).
        let mut attempts = 0u32;
        let mut sleeps = Vec::new();
        retry_replace(
            || {
                attempts += 1;
                if attempts < 3 {
                    Err(io::Error::new(io::ErrorKind::PermissionDenied, "busy"))
                } else {
                    Ok(())
                }
            },
            || false,
            |d| sleeps.push(d.as_millis()),
        )
        .expect("should recover on 3rd attempt");
        assert_eq!(attempts, 3);
        assert_eq!(sleeps, [10, 20]);

        // Never retries when destination is a directory.
        let mut dir_attempts = 0u32;
        let mut dir_sleeps = 0usize;
        let err = retry_replace(
            || {
                dir_attempts += 1;
                Err(io::Error::new(io::ErrorKind::PermissionDenied, "is dir"))
            },
            || true,
            |_| dir_sleeps += 1,
        )
        .expect_err("dir must fail immediately");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(dir_attempts, 1);
        assert_eq!(dir_sleeps, 0);

        // Non-PermissionDenied errors fail immediately without sleeping.
        let mut other_attempts = 0u32;
        let err = retry_replace(
            || {
                other_attempts += 1;
                Err(io::Error::new(io::ErrorKind::NotFound, "missing"))
            },
            || false,
            |_| panic!("must not sleep on NotFound"),
        )
        .expect_err("NotFound must fail immediately");
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        assert_eq!(other_attempts, 1);
    }
}
