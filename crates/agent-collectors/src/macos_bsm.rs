//! macOS OpenBSM audit trail, read from `/var/audit` and converted with `praudit`.
//!
//! auditd writes binary BSM records to `/var/audit/<start>.not_terminated` and points the
//! `/var/audit/current` symlink at it; on rotation the file is renamed `<start>.<end>` and a
//! new one is started. The collector reads complete records from the trail file itself (each
//! record starts with a header token holding its length and ends with a trailer token
//! repeating it), so the checkpoint is a byte offset like a file rule's. Each chunk of records
//! is piped through `/usr/sbin/praudit -x -r` (XML, numeric form: times in epoch seconds,
//! numeric ids and errors, so nothing depends on the time zone or the user database) and the
//! XML is turned into `fields`. Event names and classes come from `/etc/security/audit_event`.
//!
//! Starting `praudit` can itself be audited. So that the collector neither feeds on its own
//! records nor starts a process for every record of others, it runs `praudit` at most every
//! half second unless there is a backlog, and leaves its own runs out.
//!
//! Framing, the event table and the XML conversion are portable and tested everywhere; the
//! collector is macOS only.

use std::collections::HashMap;

use quick_xml::XmlVersion;
use quick_xml::escape::resolve_predefined_entity;
use quick_xml::events::{BytesStart, Event};
use serde_json::{Map, Value};

use crate::MAX_LINE_BYTES;

/// Largest record accepted. The kernel's limit is far lower; anything bigger is corrupt. Kept
/// below the collector's 512 KiB read so a bogus length is always skipped, never waited for.
pub const MAX_RECORD_BYTES: usize = 256 * 1024;
/// Most string bytes kept per record (token values and arguments). The rest is dropped and
/// the event is marked `attrs.truncated`, so a huge command line cannot push the event over
/// the agent's event size limit and get it dropped whole.
const MAX_RECORD_STRING_BYTES: usize = 128 * 1024;
/// Most tokens, attributes per element and `exec_args`/`exec_env` entries kept per record.
const MAX_TOKENS: usize = 256;
const MAX_ATTRS: usize = 64;
const MAX_ARGS: usize = 1024;

const PRAUDIT: &str = "/usr/sbin/praudit";

const HEADER_TOKENS: [u8; 4] = [0x14, 0x15, 0x74, 0x79];
const TRAILER_TOKEN: u8 = 0x13;
const TRAILER_MAGIC: [u8; 2] = [0xb1, 0x05];
/// Header id + length + version + event + modifier + time, plus the 7-byte trailer.
const MIN_RECORD_BYTES: usize = 18 + 7;

/// Tokens that may appear more than once in a record; always sent as arrays.
const REPEATED: &[&str] = &["text", "path", "attribute", "argument", "arbitrary"];

/// Complete records found at the start of a buffer.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Frames {
    /// The complete records, back to back, ready for `praudit`.
    pub data: Vec<u8>,
    pub records: usize,
    /// Complete records left out because `keep` refused their event.
    pub filtered: usize,
    /// Bytes of the buffer used up: records plus skipped bytes. The offset advances by this.
    pub consumed: usize,
    /// Bytes skipped because they were not a valid record.
    pub skipped: usize,
}

/// Split up to `max_records` complete records off the start of `buf`, keeping those whose
/// event number (from the header) `keep` accepts, so `praudit` only converts wanted records.
/// Bytes that are not a valid record are skipped until the next valid header. A record that
/// is valid so far but not complete yet ends the scan; it is read again on the next call.
pub fn frame_records(buf: &[u8], max_records: usize, keep: impl Fn(u32) -> bool) -> Frames {
    let mut f = Frames::default();
    let mut pos = 0;
    while pos < buf.len() && f.records < max_records {
        match record_len(&buf[pos..]) {
            Some(Ok(len)) => {
                // Every header token starts: id, length (4), version (1), event type (2).
                let event = u32::from(u16::from_be_bytes([buf[pos + 6], buf[pos + 7]]));
                if keep(event) {
                    f.data.extend_from_slice(&buf[pos..pos + len]);
                    f.records += 1;
                } else {
                    f.filtered += 1;
                }
                pos += len;
            }
            Some(Err(())) => {
                pos += 1;
                f.skipped += 1;
            }
            None => break,
        }
    }
    f.consumed = pos;
    f
}

/// `Some(Ok(len))` for a complete record, `None` when `buf` may be the start of one that is
/// still being written, `Some(Err(()))` when it is not a record.
fn record_len(buf: &[u8]) -> Option<Result<usize, ()>> {
    if !HEADER_TOKENS.contains(&buf[0]) {
        return Some(Err(()));
    }
    let len_bytes = buf.get(1..5)?;
    let len = u32::from_be_bytes([len_bytes[0], len_bytes[1], len_bytes[2], len_bytes[3]]);
    let len = len as usize;
    if !(MIN_RECORD_BYTES..=MAX_RECORD_BYTES).contains(&len) {
        return Some(Err(()));
    }
    let record = buf.get(..len)?;
    let trailer = &record[len - 7..];
    let valid = trailer[0] == TRAILER_TOKEN
        && trailer[1..3] == TRAILER_MAGIC
        && trailer[3..7] == record[1..5];
    Some(if valid { Ok(len) } else { Err(()) })
}

/// Event numbers to names and classes, from `/etc/security/audit_event`
/// (`45028:AUE_sudo:sudo(1):aa`).
#[derive(Debug, Default)]
pub struct EventTable(HashMap<u32, (String, Vec<String>)>);

impl EventTable {
    pub fn parse(text: &str) -> Self {
        let mut map = HashMap::new();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let mut parts = line.split(':');
            let (Some(num), Some(name), Some(_desc), Some(classes)) =
                (parts.next(), parts.next(), parts.next(), parts.next())
            else {
                continue;
            };
            let Ok(num) = num.parse::<u32>() else {
                continue;
            };
            let classes = classes
                .split(',')
                .map(str::trim)
                .filter(|c| !c.is_empty())
                .map(str::to_owned)
                .collect();
            map.insert(num, (name.to_owned(), classes));
        }
        Self(map)
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether `filter` keeps event number `event`.
    pub fn keeps(&self, event: u32, filter: &EventFilter) -> bool {
        let Some((name, classes)) = self.0.get(&event) else {
            // Unknown numbers have no class; kept only without a class filter.
            return filter.classes.is_empty();
        };
        !filter.exclude.contains(name)
            && (filter.classes.is_empty() || classes.iter().any(|c| filter.classes.contains(c)))
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// Which audit events a rule keeps: any of `classes` (all when empty), minus the event names in
/// `exclude`.
#[derive(Debug, Clone, Default)]
pub struct EventFilter {
    pub classes: Vec<String>,
    pub exclude: Vec<String>,
}

/// One converted audit record.
#[derive(Debug, PartialEq)]
pub struct BsmRecord {
    pub ts_us: u64,
    pub fields: Map<String, Value>,
    /// Some strings were dropped to stay within the per-record budget.
    pub truncated: bool,
}

/// What [`parse_praudit`] found.
#[derive(Debug, Default)]
pub struct Parsed {
    pub records: Vec<BsmRecord>,
    /// Records the filter refused.
    pub filtered: usize,
    /// Records that could not be converted (no valid time, malformed XML).
    pub errors: usize,
}

#[derive(Debug, Default)]
struct Token {
    name: String,
    attrs: Vec<(String, String)>,
    text: String,
    /// `<arg>`/`<env>` children of `exec_args`/`exec_env`.
    items: Vec<String>,
}

#[derive(Debug, Default)]
struct Record {
    attrs: Vec<(String, String)>,
    tokens: Vec<Token>,
    budget: usize,
    truncated: bool,
    /// Inside a token dropped after `MAX_TOKENS`: ignore its text and nested children so they
    /// never attach to the preceding kept token.
    skip_token: bool,
    /// Inside an `<arg>`/`<env>` item dropped after `MAX_ARGS`: ignore its text so it never
    /// appends to the preceding kept item.
    skip_item: bool,
}

impl Record {
    /// Take up to the remaining budget of `s`.
    fn keep(&mut self, s: &str) -> Option<String> {
        if self.budget == 0 {
            self.truncated |= !s.is_empty();
            return None;
        }
        let limit = self.budget.min(MAX_LINE_BYTES);
        let kept = cut(s, limit);
        if kept.len() < s.len() {
            self.truncated = true;
        }
        self.budget -= kept.len();
        Some(kept)
    }
}

/// Convert `praudit -x -r` output. Records `filter` refuses are counted as filtered.
///
/// A record praudit cannot decode it leaves unclosed, and goes on with the next. So each is read
/// for itself, and one that ends early is kept with what there is of it and marked truncated.
/// praudit escapes every `<` in a value, so that a record starts here is never part of one.
pub fn parse_praudit(xml: &str, table: &EventTable, filter: &EventFilter) -> Parsed {
    const START: &str = "<record ";
    let mut out = Parsed::default();
    let mut starts = xml.match_indices(START).map(|(at, _)| at).peekable();
    if starts.peek().is_none() && !is_empty_document(xml) {
        out.errors += 1;
    }
    while let Some(start) = starts.next() {
        let end = starts.peek().copied().unwrap_or(xml.len());
        parse_record(&xml[start..end], table, filter, &mut out);
    }
    out
}

/// Whether this is what praudit prints when it was given no records, or nothing at all.
fn is_empty_document(xml: &str) -> bool {
    let mut reader = quick_xml::Reader::from_str(xml);
    loop {
        match reader.read_event() {
            Ok(Event::Eof) => return true,
            Ok(Event::DocType(_)) | Err(_) => return false,
            Ok(_) => {}
        }
    }
}

fn parse_record(xml: &str, table: &EventTable, filter: &EventFilter, out: &mut Parsed) {
    let mut reader = quick_xml::Reader::from_str(xml);
    // Depth 1: <audit>, 2: <record>, 3: token, 4: arg/env.
    let mut depth = 1usize;
    let mut record: Option<Record> = None;
    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                depth += 1;
                open(&mut record, depth, &e, true);
            }
            Ok(Event::Empty(e)) => {
                open(&mut record, depth + 1, &e, false);
                if depth == 1 {
                    return finish(&mut record, table, filter, out);
                }
            }
            Ok(Event::End(_)) => {
                if depth == 2 {
                    return finish(&mut record, table, filter, out);
                }
                if let Some(r) = &mut record {
                    if depth == 3 {
                        r.skip_token = false;
                        r.skip_item = false;
                    } else if depth == 4 {
                        r.skip_item = false;
                    }
                }
                depth = depth.saturating_sub(1);
            }
            Ok(Event::Text(t)) => text(&mut record, depth, &t.xml_content(XmlVersion::Implicit1_0)),
            Ok(Event::CData(t)) => {
                text(&mut record, depth, &t.xml_content(XmlVersion::Implicit1_0));
            }
            Ok(Event::GeneralRef(r)) => {
                let resolved = match r.resolve_char_ref() {
                    Ok(Some(c)) => c.to_string(),
                    _ => resolve_predefined_entity(&r).unwrap_or_default().to_owned(),
                };
                text(&mut record, depth, &resolved);
            }
            // The record is not closed, or what follows is not XML.
            Err(_) | Ok(Event::DocType(_) | Event::Eof) => {
                match &mut record {
                    Some(r) => r.truncated = true,
                    None => out.errors += 1,
                }
                return finish(&mut record, table, filter, out);
            }
            Ok(Event::Comment(_) | Event::Decl(_) | Event::PI(_)) => {}
        }
    }
}

fn attrs(e: &BytesStart<'_>) -> Vec<(String, String)> {
    e.attributes()
        .take(MAX_ATTRS)
        .filter_map(Result::ok)
        .filter_map(|a| {
            let key = a.key.as_ref().replace('-', "_");
            let value = a.normalized_value(XmlVersion::Implicit1_0).ok()?;
            Some((key, value.into_owned()))
        })
        .collect()
}

fn parse_ascii_u64(s: &str) -> Option<u64> {
    (!s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
        .then(|| s.parse().ok())
        .flatten()
}

fn parse_ascii_u32(s: &str) -> Option<u32> {
    (!s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
        .then(|| s.parse().ok())
        .flatten()
}

fn open(record: &mut Option<Record>, depth: usize, e: &BytesStart<'_>, has_body: bool) {
    let name = e.local_name();
    let name: &str = name.as_ref();
    match depth {
        2 if name == "record" => {
            *record = Some(Record {
                attrs: attrs(e),
                budget: MAX_RECORD_STRING_BYTES,
                ..Record::default()
            });
        }
        3 => {
            if let Some(r) = record {
                if has_body {
                    r.skip_token = false;
                    r.skip_item = false;
                }
                if r.tokens.len() >= MAX_TOKENS {
                    r.truncated = true;
                    if has_body {
                        r.skip_token = true;
                    }
                    return;
                }
                let mut token = Token {
                    name: name.replace('-', "_"),
                    ..Token::default()
                };
                for (k, v) in attrs(e) {
                    if let Some(v) = r.keep(&v) {
                        token.attrs.push((k, v));
                    }
                }
                r.tokens.push(token);
            }
        }
        // `<arg>`/`<env>`: the text that follows is one item.
        4 => {
            if let Some(r) = record
                && !r.skip_token
                && let Some(token) = r.tokens.last_mut()
            {
                if has_body {
                    r.skip_item = false;
                }
                if token.items.len() >= MAX_ARGS {
                    r.truncated = true;
                    if has_body {
                        r.skip_item = true;
                    }
                } else {
                    token.items.push(String::new());
                }
            }
        }
        _ => {}
    }
}

fn text(record: &mut Option<Record>, depth: usize, s: &str) {
    let Some(r) = record else { return };
    if !(3..=4).contains(&depth) || r.skip_token || r.tokens.is_empty() {
        return;
    }
    if depth == 4 && r.skip_item {
        return;
    }
    let Some(kept) = r.keep(s) else { return };
    let Some(token) = r.tokens.last_mut() else {
        return;
    };
    if depth == 3 {
        token.text.push_str(&kept);
    } else if let Some(item) = token.items.last_mut() {
        item.push_str(&kept);
    }
}

fn finish(record: &mut Option<Record>, table: &EventTable, filter: &EventFilter, out: &mut Parsed) {
    let Some(r) = record.take() else { return };
    let attr = |k: &str| {
        r.attrs
            .iter()
            .find(|(key, _)| key == k)
            .map(|(_, v)| v.trim())
    };
    let secs = attr("time").and_then(parse_ascii_u64);
    let msec = attr("msec").and_then(parse_ascii_u64).unwrap_or(0);
    let (Some(secs), Some(event_id)) = (secs, attr("event").and_then(parse_ascii_u32)) else {
        out.errors += 1;
        return;
    };
    let (name, event_classes) = match table.0.get(&event_id) {
        Some((name, c)) => (name.clone(), c.clone()),
        None => (event_id.to_string(), Vec::new()),
    };
    if !table.keeps(event_id, filter) {
        out.filtered += 1;
        return;
    }

    let mut fields = Map::new();
    fields.insert("event".into(), Value::String(name));
    fields.insert("event_id".into(), Value::from(event_id));
    fields.insert(
        "classes".into(),
        Value::Array(event_classes.into_iter().map(Value::String).collect()),
    );
    if let Some(m) = attr("modifier").and_then(parse_ascii_u64) {
        fields.insert("modifier".into(), Value::from(m));
    }
    for token in r.tokens {
        let value = if token.name == "exec_args" {
            Value::Array(token.items.into_iter().map(Value::String).collect())
        } else if token.name == "exec_env" {
            // Variable names only: values often hold tokens and passwords.
            Value::Array(
                token
                    .items
                    .into_iter()
                    .map(|v| Value::String(v.split('=').next().unwrap_or_default().to_owned()))
                    .collect(),
            )
        } else if token.attrs.is_empty() {
            Value::String(token.text)
        } else {
            let mut obj: Map<String, Value> = token
                .attrs
                .into_iter()
                .map(|(k, v)| (k, Value::String(v)))
                .collect();
            if !token.text.trim().is_empty() {
                obj.insert("value".into(), Value::String(token.text));
            }
            Value::Object(obj)
        };
        if REPEATED.contains(&token.name.as_str()) {
            match fields
                .entry(token.name)
                .or_insert_with(|| Value::Array(Vec::new()))
            {
                Value::Array(items) => items.push(value),
                other => *other = Value::Array(vec![other.take(), value]),
            }
            continue;
        }
        match fields.get_mut(&token.name) {
            Some(Value::Array(items)) => items.push(value),
            Some(existing) => {
                let first = existing.take();
                *existing = Value::Array(vec![first, value]);
            }
            None => {
                fields.insert(token.name, value);
            }
        }
    }
    out.records.push(BsmRecord {
        ts_us: secs
            .saturating_mul(1_000_000)
            .saturating_add(msec.min(999) * 1000),
        fields,
        truncated: r.truncated,
    });
}

/// Whether a record is one of `pids` starting `praudit`: the agent, or the process it became.
pub fn starts_praudit(fields: &Map<String, Value>, pids: &[u32]) -> bool {
    let pid = fields
        .get("subject")
        .and_then(|s| s.get("pid")?.as_str())
        .and_then(parse_ascii_u32);
    let path = fields.get("path").and_then(Value::as_array);
    pid.is_some_and(|pid| pids.contains(&pid))
        && path.is_some_and(|p| p.iter().any(|p| p.as_str() == Some(PRAUDIT)))
}

/// The trail auditd started after the one that started at `start` (the 14-digit prefix of a
/// trail name, `20261021080000` in `20261021080000.20261021090000`), from a directory listing.
/// Trails are named by start time, so this is the smallest later start.
pub fn next_trail<'a>(names: &'a [String], start: &str) -> Option<&'a str> {
    names
        .iter()
        .map(String::as_str)
        .filter(|n| trail_start(n).is_some_and(|s| s > start))
        .min_by_key(|n| trail_start(n))
}

/// The start time of a trail file name, `None` for other files (`current`, `crash...`).
pub fn trail_start(name: &str) -> Option<&str> {
    let (start, end) = name.split_once('.')?;
    let digits = |s: &str| s.len() == 14 && s.bytes().all(|b| b.is_ascii_digit());
    (digits(start) && (digits(end) || end == "not_terminated")).then_some(start)
}

fn cut(s: &str, max: usize) -> String {
    let mut end = s.len().min(max);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}

#[cfg(target_os = "macos")]
pub use collector::BsmTrail;

#[cfg(target_os = "macos")]
mod collector {
    use std::collections::BTreeMap;
    use std::fs::{self, File};
    use std::io::{Read, Seek, SeekFrom, Write};
    use std::os::unix::fs::MetadataExt;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::thread;
    use std::time::{Duration, Instant};

    use serde_json::Value;

    use super::{
        EventFilter, EventTable, PRAUDIT, frame_records, next_trail, parse_praudit, starts_praudit,
        trail_start,
    };
    use crate::{Batch, Checkpoint, Collector, CollectorError, EventTemplate, FilePosition};

    pub const AUDIT_DIR: &str = "/var/audit";
    pub const AUDIT_EVENT: &str = "/etc/security/audit_event";
    /// Largest `/etc/security/audit_event` file read.
    const MAX_EVENT_FILE_BYTES: u64 = 4 * 1024 * 1024;
    /// Bytes of trail read per `praudit` run.
    const CHUNK_BYTES: usize = 512 * 1024;
    /// Largest `praudit` output read for one chunk.
    const MAX_OUTPUT_BYTES: u64 = 64 * 1024 * 1024;
    const CHECK_INTERVAL: Duration = Duration::from_millis(500);
    /// Least time between two runs of `praudit`, unless there is a backlog.
    const RUN_INTERVAL: Duration = Duration::from_millis(500);

    #[derive(Debug)]
    struct Trail {
        file: File,
        path: PathBuf,
        dev: u64,
        ino: u64,
        offset: u64,
    }

    impl Trail {
        fn open(path: &Path, offset: Option<u64>) -> Result<Self, CollectorError> {
            let mut file =
                File::open(path).map_err(|e| CollectorError(format!("{}: {e}", path.display())))?;
            let meta = file.metadata()?;
            // No offset: start at the end, like a file rule's `start_at = "end"`.
            let offset = match offset {
                Some(o) if o <= meta.len() => o,
                Some(_) => 0,
                None => meta.len(),
            };
            file.seek(SeekFrom::Start(offset))?;
            Ok(Self {
                file,
                path: path.to_owned(),
                dev: meta.dev(),
                ino: meta.ino(),
                offset,
            })
        }
    }

    /// The `macos_bsm` collector.
    #[derive(Debug)]
    pub struct BsmTrail {
        template: EventTemplate,
        filter: EventFilter,
        dir: PathBuf,
        event_file: PathBuf,
        praudit: PathBuf,
        table: EventTable,
        trail: Option<Trail>,
        /// `current` moved on and the old trail has been read once more since.
        rotation_drained: bool,
        run_interval: Duration,
        next_run: Instant,
        /// The process id of the last `praudit`.
        praudit_pid: u32,
        buf: Vec<u8>,
    }

    impl BsmTrail {
        pub fn new(template: EventTemplate, filter: EventFilter) -> Self {
            Self::with_paths(template, filter, AUDIT_DIR.into(), AUDIT_EVENT.into())
        }

        /// A trail directory and event table other than the system ones (tests).
        pub fn with_paths(
            template: EventTemplate,
            filter: EventFilter,
            dir: PathBuf,
            event_file: PathBuf,
        ) -> Self {
            Self {
                template,
                filter,
                dir,
                event_file,
                praudit: PathBuf::from(PRAUDIT),
                table: EventTable::default(),
                trail: None,
                rotation_drained: false,
                run_interval: RUN_INTERVAL,
                next_run: Instant::now(),
                praudit_pid: 0,
                buf: Vec::new(),
            }
        }

        #[cfg(test)]
        pub(super) fn with_praudit(mut self, praudit: PathBuf) -> Self {
            self.praudit = praudit;
            self
        }

        #[cfg(test)]
        pub(super) fn with_run_interval(mut self, run_interval: Duration) -> Self {
            self.run_interval = run_interval;
            self
        }

        /// The active trail file, `current` resolved.
        fn current(&self) -> Result<PathBuf, CollectorError> {
            let link = self.dir.join("current");
            fs::canonicalize(&link).map_err(|e| {
                CollectorError(format!(
                    "no active audit trail ({}: {e}); is auditd running?",
                    link.display()
                ))
            })
        }

        /// The file in the trail directory with this inode number (a rotated, renamed trail).
        /// The device number can change when the Mac restarts, so it is not compared.
        fn find(&self, ino: u64) -> Option<PathBuf> {
            fs::read_dir(&self.dir)
                .ok()?
                .filter_map(Result::ok)
                .find(|e| e.metadata().is_ok_and(|m| m.is_file() && m.ino() == ino))
                .map(|e| e.path())
        }

        /// The trail after `path` (by start time), else `current`.
        fn next(&self, path: &Path, current: PathBuf) -> PathBuf {
            let names: Vec<String> = fs::read_dir(&self.dir)
                .map(|d| {
                    d.filter_map(Result::ok)
                        .filter_map(|e| e.file_name().into_string().ok())
                        .collect()
                })
                .unwrap_or_default();
            path.file_name()
                .and_then(|n| n.to_str())
                .and_then(trail_start)
                .and_then(|start| next_trail(&names, start))
                .map_or(current, |n| self.dir.join(n))
        }

        /// Read and convert the next complete records of the open trail.
        fn read(
            &mut self,
            max_events: usize,
            events: &mut Vec<crate::RawEvent>,
        ) -> Result<bool, CollectorError> {
            let Some(trail) = &mut self.trail else {
                return Ok(false);
            };
            self.buf.resize(CHUNK_BYTES, 0);
            let mut filled = 0;
            while filled < self.buf.len() {
                match trail.file.read(&mut self.buf[filled..]) {
                    Ok(0) => break,
                    Ok(n) => filled += n,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(e) => {
                        let _ = trail.file.seek(SeekFrom::Start(trail.offset));
                        return Err(e.into());
                    }
                }
            }
            // This chunk can only hold the record of the previous run.
            let own_last = self.praudit_pid;
            let (table, filter) = (&self.table, &self.filter);
            let frames = frame_records(&self.buf[..filled], max_events.max(1), |event| {
                table.keeps(event, filter)
            });
            if frames.skipped > 0 {
                log::warn!(
                    "{}: skipped {} bytes that are not audit records",
                    trail.path.display(),
                    frames.skipped
                );
            }
            // Convert before advancing the trail offset so a transient `praudit` failure
            // retries the same records instead of permanently skipping them.
            let xml = if frames.records > 0 {
                match run_praudit(&self.praudit, &frames.data, &mut self.praudit_pid) {
                    Ok(xml) => {
                        // More is waiting if the read or the batch was full.
                        let backlog = filled == self.buf.len() || frames.records >= max_events;
                        self.next_run = Instant::now();
                        if !backlog {
                            self.next_run += self.run_interval;
                        }
                        Some(xml)
                    }
                    Err(e) => {
                        let _ = trail.file.seek(SeekFrom::Start(trail.offset));
                        return Err(e);
                    }
                }
            } else {
                None
            };
            // Leave the file positioned just after what was used.
            let next_offset = trail.offset + frames.consumed as u64;
            trail.file.seek(SeekFrom::Start(next_offset))?;
            trail.offset = next_offset;
            let Some(xml) = xml else {
                return Ok(frames.consumed > 0);
            };
            let own = [std::process::id(), own_last];
            let parsed = parse_praudit(&xml, &self.table, &self.filter);
            let missing = frames
                .records
                .saturating_sub(parsed.records.len() + parsed.filtered + parsed.errors);
            if missing > 0 {
                log::warn!(
                    "{}: praudit stopped before the last {missing} audit records",
                    trail.path.display()
                );
            }
            if parsed.errors > 0 {
                log::warn!(
                    "{}: {} audit records could not be converted",
                    trail.path.display(),
                    parsed.errors
                );
            }
            let path = Value::String(trail.path.display().to_string());
            for record in parsed.records {
                if starts_praudit(&record.fields, &own) {
                    continue;
                }
                let mut event = self.template.event(record.ts_us, None, record.fields);
                event.attrs.insert("path".into(), path.clone());
                if record.truncated {
                    event.attrs.insert("truncated".into(), Value::Bool(true));
                }
                events.push(event);
            }
            Ok(true)
        }

        fn checkpoint(&self) -> Option<Checkpoint> {
            let t = self.trail.as_ref()?;
            let mut files = BTreeMap::new();
            files.insert(
                t.path.clone(),
                FilePosition {
                    dev: t.dev,
                    ino: t.ino,
                    offset: t.offset,
                    mark: None,
                    modified: None,
                },
            );
            Some(Checkpoint::File {
                files,
                rotated: Vec::new(),
                paths: None,
                audit_events: Vec::new(),
            })
        }
    }

    /// `praudit -x -r` over `data`, fed on stdin.
    fn run_praudit(praudit: &Path, data: &[u8], pid: &mut u32) -> Result<String, CollectorError> {
        let mut child = Command::new(praudit)
            .args(["-x", "-r"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| CollectorError(format!("cannot start {}: {e}", praudit.display())))?;
        *pid = child.id();
        let (Some(mut stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else {
            let _ = child.kill();
            let _ = child.wait();
            return Err(CollectorError(format!(
                "{}: no stdin/stdout pipe",
                praudit.display()
            )));
        };
        let mut out = Vec::new();
        // Write on another thread so a full stdout pipe cannot deadlock the two.
        let read = thread::scope(|s| {
            s.spawn(move || {
                let _ = stdin.write_all(data);
            });
            let mut limited = stdout.take(MAX_OUTPUT_BYTES);
            let res = limited.read_to_end(&mut out);
            drop(limited);
            res
        });
        if out.len() as u64 >= MAX_OUTPUT_BYTES || read.is_err() {
            let _ = child.kill();
        }
        // praudit exits 1 even after a clean read to the end of its input, so the status alone
        // does not distinguish EOF from failure; however, with valid framed records on stdin,
        // empty stdout means praudit failed before converting anything and the trail offset must
        // not advance.
        let status = child.wait();
        read?;
        if out.is_empty() {
            let status = status
                .map(|s| s.to_string())
                .unwrap_or_else(|e| e.to_string());
            return Err(CollectorError(format!(
                "{} produced no output ({status})",
                praudit.display()
            )));
        }
        // Text tokens may hold any bytes; praudit copies them as they are.
        Ok(String::from_utf8_lossy(&out).into_owned())
    }

    impl Collector for BsmTrail {
        fn rule_id(&self) -> &str {
            &self.template.rule_id
        }

        fn start(&mut self, checkpoint: Option<Checkpoint>) -> Result<(), CollectorError> {
            self.rotation_drained = false;
            let text = crate::read_bounded(&self.event_file, MAX_EVENT_FILE_BYTES)
                .map_err(|e| CollectorError(format!("{}: {e}", self.event_file.display())))?;
            self.table = EventTable::parse(&text);
            let current = self.current()?;
            let saved = match checkpoint {
                Some(Checkpoint::File { files, .. }) => files.into_iter().next(),
                _ => None,
            };
            let previous = self.trail.take().map(|t| {
                (
                    t.path,
                    FilePosition {
                        dev: t.dev,
                        ino: t.ino,
                        offset: t.offset,
                        mark: None,
                        modified: None,
                    },
                )
            });
            self.trail = Some(match saved.or(previous) {
                Some((path, pos)) => match self.find(pos.ino) {
                    // The trail we were reading, possibly renamed by a rotation since.
                    Some(path) => Trail::open(&path, Some(pos.offset))?,
                    // Deleted, as auditd does with old ones: everything in those after it is
                    // new to us.
                    None => {
                        let next = self.next(&path, current);
                        log::warn!(
                            "audit trail {} is gone; reading on from {}",
                            path.display(),
                            next.display()
                        );
                        Trail::open(&next, Some(0))?
                    }
                },
                None => Trail::open(&current, None)?,
            });
            Ok(())
        }

        fn poll(&mut self, max_events: usize, wait: Duration) -> Result<Batch, CollectorError> {
            let deadline = Instant::now() + wait;
            let mut events = Vec::new();
            loop {
                let now = Instant::now();
                if now < self.next_run {
                    thread::sleep(
                        (self.next_run - now).min(deadline.saturating_duration_since(now)),
                    );
                    if Instant::now() < self.next_run {
                        break;
                    }
                }
                let progressed = self.read(max_events, &mut events)?;
                if !events.is_empty() {
                    self.rotation_drained = false;
                    break;
                }
                if progressed {
                    self.rotation_drained = false;
                    if Instant::now() >= deadline {
                        break;
                    }
                    continue;
                }
                // Nothing new: has auditd moved on to a new trail?
                let current = self.current()?;
                let meta = fs::metadata(&current)?;
                if let Some(old) = self
                    .trail
                    .as_ref()
                    .filter(|t| (t.dev, t.ino) != (meta.dev(), meta.ino()))
                {
                    // Read the old trail once more after seeing the switch, for records
                    // written just before it, then move to the next trail by start time
                    // (more than one may have been started while the agent was stopped).
                    if !self.rotation_drained {
                        self.rotation_drained = true;
                        continue;
                    }
                    let next = self.next(&old.path, current);
                    log::info!("audit trail rotated to {}", next.display());
                    self.trail = Some(Trail::open(&next, Some(0))?);
                    self.rotation_drained = false;
                    continue;
                }
                let now = Instant::now();
                if now >= deadline {
                    break;
                }
                thread::sleep(CHECK_INTERVAL.min(deadline - now));
            }
            Ok(Batch {
                events,
                checkpoint: self.checkpoint(),
            })
        }
    }
}

#[cfg(test)]
mod tests;
