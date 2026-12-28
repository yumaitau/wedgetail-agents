//! Windows Event Log collector: a pull subscription (`EvtSubscribe` with a signal event) that
//! starts after a saved bookmark. Event XML parsing and script block reassembly are in the
//! portable `wineventlog` module.
//!
//! Without a saved bookmark the subscription starts after the newest event in the channel, and
//! that position is saved at once, so a rule's first event is not missed if it comes while the
//! agent restarts.
//!
//! If the bookmarked event is gone, because the log was cleared, rolled over or made anew, all
//! that is in the log came after it, and is read from the oldest event on.
//!
//! The bookmark only moves past an event once everything read up to it has been handed to the
//! pipeline: while PowerShell script block parts are held for reassembly it stays before
//! them, so a restart reads them again rather than losing them.

use std::time::{Duration, Instant};

use agent_config::presets::windows::{ChannelState, channel_state};
use windows::Win32::Foundation::{
    CloseHandle, ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_OPERATION, ERROR_NO_MORE_ITEMS, HANDLE,
    WAIT_OBJECT_0,
};
use windows::Win32::System::EventLog::{
    EVT_HANDLE, EVT_RENDER_FLAGS, EvtClose, EvtCreateBookmark, EvtNext, EvtQuery,
    EvtQueryChannelPath, EvtRender, EvtRenderBookmark, EvtRenderEventXml, EvtSeek,
    EvtSeekRelativeToFirst, EvtSeekRelativeToLast, EvtSubscribe, EvtSubscribeStartAfterBookmark,
    EvtSubscribeStartAtOldestRecord, EvtSubscribeToFutureEvents, EvtUpdateBookmark,
};
use windows::Win32::System::Threading::{CreateEventW, ResetEvent, WaitForSingleObject};
use windows::core::{HSTRING, PCWSTR};

use crate::wineventlog::script_block::ScriptBlocks;
use crate::wineventlog::{
    MAX_EVENT_XML_BYTES, bookmark_before_first, bookmark_matches_query, bookmark_record_id,
    is_structured_query, reads_only, to_event,
};
use crate::{Batch, Checkpoint, Collector, CollectorError, EventTemplate, MAX_POLL_BYTES};

/// Events fetched per `EvtNext` call.
const NEXT_BATCH: usize = 64;
/// How often in a row an event that Windows cannot render stops the rule, in case the cause
/// passes, before it is skipped. Never skipping it would hold up everything after it for good.
const UNREADABLE_TRIES: u32 = 3;
/// Longest wait for the oldest or newest event of a channel, in milliseconds.
const EDGE_TIMEOUT_MS: u32 = 5_000;

/// How often an idle rule looks whether its channel is switched on. Windows gives a subscription
/// that was made while the channel was off nothing once it is on.
const STATE_CHECK_INTERVAL: Duration = Duration::from_secs(5);
/// Longest bookmark XML, in bytes of UTF-16.
const MAX_BOOKMARK_BYTES: usize = 64 * 1024;

/// An Event Log API handle, closed on drop.
struct EvtHandle(EVT_HANDLE);

impl Drop for EvtHandle {
    fn drop(&mut self) {
        if self.0.0 != 0 {
            // SAFETY: the handle came from an Evt* call, is owned by this wrapper and is closed
            // exactly once.
            let _ = unsafe { EvtClose(self.0) };
        }
    }
}

/// A Win32 event object, closed on drop.
struct SignalEvent(HANDLE);

impl Drop for SignalEvent {
    fn drop(&mut self) {
        // SAFETY: the handle came from CreateEventW, is owned by this wrapper and is closed
        // exactly once.
        let _ = unsafe { CloseHandle(self.0) };
    }
}

/// Which events a subscription starts with.
enum Start {
    After(EvtHandle),
    Oldest,
    Future,
}

#[derive(Clone, Copy)]
enum Edge {
    Oldest,
    Newest,
}

/// Field order matters: the subscription is closed before the signal event it uses.
struct Subscription {
    handle: EvtHandle,
    bookmark: EvtHandle,
    /// The last event read, for moving the bookmark when held events are released later.
    last: Option<EvtHandle>,
    /// The bookmark moved since it was last rendered.
    moved: bool,
    /// The last error came from an event that could not be rendered.
    unreadable: bool,
    signal: SignalEvent,
}

// SAFETY: Event Log and event object handles are process-wide kernel handles that may be used
// from any thread. The subscription is owned by one collector and used by one thread at a time.
unsafe impl Send for Subscription {}

impl std::fmt::Debug for Subscription {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Subscription")
    }
}

impl Subscription {
    fn create_bookmark(xml: &str) -> windows::core::Result<EvtHandle> {
        // SAFETY: the bookmark XML is a valid NUL-terminated wide string for the call.
        Ok(EvtHandle(unsafe {
            EvtCreateBookmark(&HSTRING::from(xml))
        }?))
    }

    /// A bookmark at the oldest or newest event in `channel`; `None` if it has no events.
    fn at(edge: Edge, channel: &str) -> windows::core::Result<Option<EvtHandle>> {
        // SAFETY: the channel and query are valid NUL-terminated wide strings for the call.
        let results = EvtHandle(unsafe {
            EvtQuery(
                None,
                &HSTRING::from(channel),
                &HSTRING::from("*"),
                EvtQueryChannelPath.0,
            )
        }?);
        // Forward with a seek: a bookmark from a reversed query would point backwards.
        let from = match edge {
            Edge::Oldest => EvtSeekRelativeToFirst,
            Edge::Newest => EvtSeekRelativeToLast,
        };
        // SAFETY: the result set handle is open.
        unsafe { EvtSeek(results.0, 0, None, None, from.0) }?;
        let mut raw = [0isize; 1];
        let mut returned = 0u32;
        // SAFETY: `raw` is a writable array of one event handle slot and `returned` a valid out
        // pointer.
        match unsafe { EvtNext(results.0, &mut raw, EDGE_TIMEOUT_MS, 0, &mut returned) } {
            Ok(()) if returned == 1 => {}
            Ok(()) => return Ok(None),
            Err(e) if e.code() == ERROR_NO_MORE_ITEMS.to_hresult() => return Ok(None),
            Err(e) => return Err(e),
        }
        let event = EvtHandle(EVT_HANDLE(raw[0]));
        // SAFETY: a null string asks for a new, empty bookmark.
        let bookmark = EvtHandle(unsafe { EvtCreateBookmark(PCWSTR::null()) }?);
        // SAFETY: both handles are open.
        unsafe { EvtUpdateBookmark(bookmark.0, event.0) }?;
        Ok(Some(bookmark))
    }

    /// Whether the event with this record number is still in `channel`, as far as can be told.
    fn has_record(channel: &str, record: u64) -> bool {
        let id = |edge| {
            let bookmark = Self::at(edge, channel)?;
            let xml = bookmark.map(|b| render_bounded(b.0, EvtRenderBookmark, MAX_BOOKMARK_BYTES));
            Ok(xml.transpose()?.flatten())
        };
        let range: windows::core::Result<_> =
            id(Edge::Oldest).and_then(|a| Ok((a, id(Edge::Newest)?)));
        match range {
            Ok((Some(oldest), Some(newest))) => {
                match (bookmark_record_id(&oldest), bookmark_record_id(&newest)) {
                    (Some(oldest), Some(newest)) => (oldest..=newest).contains(&record),
                    _ => true,
                }
            }
            Ok(_) => false,
            Err(_) => true,
        }
    }

    fn open(channel: &str, query: &str, start: Start) -> windows::core::Result<Self> {
        // SAFETY: no security attributes or name; manual-reset, initially signalled event.
        let signal = SignalEvent(unsafe { CreateEventW(None, true, true, PCWSTR::null()) }?);
        // SAFETY: a null string asks for a new, empty bookmark.
        let empty = || {
            Ok::<_, windows::core::Error>(EvtHandle(unsafe { EvtCreateBookmark(PCWSTR::null()) }?))
        };
        let (bookmark, start_after, flags) = match start {
            Start::After(bm) => {
                let raw = bm.0;
                (bm, Some(raw), EvtSubscribeStartAfterBookmark.0)
            }
            Start::Oldest => (empty()?, None, EvtSubscribeStartAtOldestRecord.0),
            Start::Future => (empty()?, None, EvtSubscribeToFutureEvents.0),
        };
        // A structured query (<QueryList>) names its channels; EvtSubscribe then takes none.
        let channel = HSTRING::from(channel);
        let channel = if is_structured_query(query) {
            PCWSTR::null()
        } else {
            PCWSTR(channel.as_ptr())
        };
        // SAFETY: channel (null or borrowed from an HSTRING that lives to the end of this
        // function) and query are valid wide strings for the call; the signal and bookmark
        // handles are open and outlive the subscription (field drop order); no callback or
        // context is used (pull model).
        let handle = EvtHandle(unsafe {
            EvtSubscribe(
                None,
                Some(signal.0),
                channel,
                &HSTRING::from(query),
                start_after,
                None,
                None,
                flags,
            )
        }?);
        Ok(Self {
            handle,
            bookmark,
            last: None,
            moved: false,
            unreadable: false,
            signal,
        })
    }

    /// Move the bookmark to the last event read.
    fn advance(&mut self) -> windows::core::Result<()> {
        if let Some(last) = &self.last {
            // SAFETY: both handles are open.
            unsafe { EvtUpdateBookmark(self.bookmark.0, last.0) }?;
            self.moved = true;
        }
        Ok(())
    }

    /// Up to `max` events or about [`MAX_POLL_BYTES`] of event XML, waiting up to `wait` for
    /// the first. `each` gets every event in order, as XML or why there is none (it exceeds
    /// [`MAX_EVENT_XML_BYTES`] or, with `skip_unreadable`, cannot be rendered), and returns
    /// whether the bookmark may move past it.
    fn next(
        &mut self,
        max: usize,
        wait: Duration,
        skip_unreadable: bool,
        mut each: impl FnMut(Result<String, String>) -> bool,
    ) -> windows::core::Result<usize> {
        let mut out = 0;
        let mut bytes = 0;
        let mut waited = false;
        loop {
            // Reset before draining so an event that arrives after the drain re-signals.
            // SAFETY: the signal handle is open.
            unsafe { ResetEvent(self.signal.0) }?;
            while out < max && bytes < MAX_POLL_BYTES {
                let mut raw = [0isize; NEXT_BATCH];
                let want = (max - out).min(NEXT_BATCH);
                let mut returned = 0u32;
                // SAFETY: `raw[..want]` is a writable array of event handle slots and
                // `returned` a valid out pointer; a zero timeout never blocks.
                let result =
                    unsafe { EvtNext(self.handle.0, &mut raw[..want], 0, 0, &mut returned) };
                match result {
                    Ok(()) => {
                        // Own every returned handle first so each is closed even if
                        // rendering one fails.
                        let events: Vec<EvtHandle> = raw[..(returned as usize).min(want)]
                            .iter()
                            .map(|&h| EvtHandle(EVT_HANDLE(h)))
                            .collect();
                        for event in events {
                            // Any UTF-16 XML beyond `(MAX_EVENT_XML_BYTES + 1) * 2` bytes
                            // necessarily exceeds `MAX_EVENT_XML_BYTES` in UTF-8; skip it
                            // cleanly so a single huge event cannot stall the bookmark.
                            let xml = match render_bounded(
                                event.0,
                                EvtRenderEventXml,
                                (MAX_EVENT_XML_BYTES + 1) * 2,
                            ) {
                                Ok(Some(xml)) => Ok(xml),
                                Ok(None) => Err("its XML is larger than 1 MiB".to_owned()),
                                Err(e) if skip_unreadable => Err(e.to_string()),
                                Err(e) => {
                                    self.unreadable = true;
                                    return Err(e);
                                }
                            };
                            bytes += xml.as_ref().map_or(0, String::len);
                            let release = each(xml);
                            self.last = Some(event);
                            out += 1;
                            if release {
                                self.advance()?;
                            }
                        }
                    }
                    // A pull subscription with nothing new reports ERROR_NO_MORE_ITEMS, or
                    // ERROR_INVALID_OPERATION before its first event.
                    Err(e)
                        if e.code() == ERROR_NO_MORE_ITEMS.to_hresult()
                            || e.code() == ERROR_INVALID_OPERATION.to_hresult() =>
                    {
                        break;
                    }
                    Err(e) => return Err(e),
                }
            }
            if out > 0 || waited {
                return Ok(out);
            }
            let ms = u32::try_from(wait.as_millis()).unwrap_or(u32::MAX);
            // SAFETY: the signal handle is open.
            let status = unsafe { WaitForSingleObject(self.signal.0, ms) };
            if status != WAIT_OBJECT_0 {
                return Ok(out);
            }
            waited = true;
        }
    }

    /// The bookmark, if it moved since the last call.
    fn take_bookmark_xml(&mut self) -> windows::core::Result<Option<String>> {
        if !self.moved {
            return Ok(None);
        }
        let xml = render_bounded(self.bookmark.0, EvtRenderBookmark, MAX_BOOKMARK_BYTES)?
            .ok_or_else(|| {
                windows::core::Error::from_hresult(ERROR_INSUFFICIENT_BUFFER.to_hresult())
            })?;
        self.moved = false;
        Ok(Some(xml))
    }
}

/// Render an event or bookmark as XML, returning `Ok(None)` without allocating if its UTF-16
/// representation exceeds `max_utf16_bytes`.
fn render_bounded(
    fragment: EVT_HANDLE,
    flags: EVT_RENDER_FLAGS,
    max_utf16_bytes: usize,
) -> windows::core::Result<Option<String>> {
    let mut used = 0u32;
    let mut count = 0u32;
    // SAFETY: a zero-sized query for the needed buffer size; the out pointers are valid.
    match unsafe { EvtRender(None, fragment, flags.0, 0, None, &mut used, &mut count) } {
        Ok(()) => return Ok(Some(String::new())),
        Err(e) if e.code() == ERROR_INSUFFICIENT_BUFFER.to_hresult() => {}
        Err(e) => return Err(e),
    }
    if (used as usize) > max_utf16_bytes {
        return Ok(None);
    }
    // `used` is in bytes of UTF-16, including the terminating NUL.
    let units = (used as usize).div_ceil(2);
    let mut buf = vec![0u16; units];
    // SAFETY: `buf` is writable for `units * 2` bytes, which is the size passed.
    unsafe {
        EvtRender(
            None,
            fragment,
            flags.0,
            (units * 2) as u32,
            Some(buf.as_mut_ptr().cast()),
            &mut used,
            &mut count,
        )
    }?;
    let len = ((used as usize) / 2).min(units);
    let text = &buf[..len];
    let text = text.strip_suffix(&[0]).unwrap_or(text);
    Ok(Some(String::from_utf16_lossy(text)))
}

#[derive(Debug)]
pub struct EventLog {
    template: EventTemplate,
    channel: String,
    query: String,
    bookmark_xml: Option<String>,
    subscription: Option<Subscription>,
    script_blocks: ScriptBlocks,
    /// The position of an empty log, until it is saved.
    unsaved: Option<String>,
    /// The channel was switched off at the latest look.
    was_off: bool,
    /// It was switched off since the rule first read it, as someone may do who wants to go
    /// unseen. One that never had an event is not a problem: some are off by default.
    problem: Option<String>,
    next_state_check: Instant,
    /// How often in a row reading stopped at an event Windows could not render.
    unreadable_tries: u32,
}

impl EventLog {
    pub fn new(template: EventTemplate, channel: String, query: String) -> Self {
        Self {
            template,
            channel,
            query,
            bookmark_xml: None,
            subscription: None,
            script_blocks: ScriptBlocks::default(),
            unsaved: None,
            was_off: false,
            problem: None,
            next_state_check: Instant::now(),
            unreadable_tries: 0,
        }
    }
}

/// Say that a channel is switched off, and return it as the rule's problem.
fn switched_off(rule_id: &str, channel: &str) -> String {
    let problem = format!("the channel {channel} was switched off: nothing is logged to it");
    log::warn!("{rule_id}: {problem}");
    problem
}

fn win_err(context: &str, e: windows::core::Error) -> CollectorError {
    CollectorError(format!("{context}: {e}"))
}

impl Collector for EventLog {
    fn rule_id(&self) -> &str {
        &self.template.rule_id
    }

    fn problem(&self) -> Option<&str> {
        self.problem.as_deref()
    }

    fn start(&mut self, checkpoint: Option<Checkpoint>) -> Result<(), CollectorError> {
        self.bookmark_xml = match checkpoint {
            Some(Checkpoint::Wineventlog { bookmark_xml }) => Some(bookmark_xml),
            _ => None,
        };
        self.subscription = None;
        // Held script block parts are read again from the bookmark.
        self.script_blocks = ScriptBlocks::default();
        self.was_off = channel_state(&self.channel) == ChannelState::Disabled;
        if !self.was_off {
            self.problem = None;
        }
        self.next_state_check = Instant::now() + STATE_CHECK_INTERVAL;
        self.unsaved = None;
        if self
            .bookmark_xml
            .as_deref()
            .is_some_and(|xml| !bookmark_matches_query(xml, &self.channel, &self.query))
        {
            log::warn!(
                "{}: saved bookmark does not match channel {}; starting from future events",
                self.template.rule_id,
                self.channel
            );
            self.bookmark_xml = None;
        }
        // A position in one channel is all that can be checked or made up.
        let one_channel = reads_only(&self.channel, &self.query);
        let record = self.bookmark_xml.as_deref().and_then(bookmark_record_id);
        if self.was_off && self.problem.is_none() && record.is_some_and(|record| record > 0) {
            self.problem = Some(switched_off(&self.template.rule_id, &self.channel));
        }
        let gone = record
            .filter(|&record| one_channel && !Subscription::has_record(&self.channel, record));
        let saved_bookmark = match self.bookmark_xml.as_deref() {
            Some(xml) if gone.is_none() => match Subscription::create_bookmark(xml) {
                Ok(bm) => Some(bm),
                Err(e) => {
                    log::warn!(
                        "{}: ignoring unreadable saved bookmark ({e}); starting from future events",
                        self.template.rule_id
                    );
                    self.bookmark_xml = None;
                    None
                }
            },
            _ => None,
        };
        let mut first_start = false;
        let start = match (saved_bookmark, gone) {
            (_, Some(record)) => {
                if record > 0 {
                    log::info!(
                        "{}: event {record}, the last one read, is no longer in {}: it was cleared, rolled over or made anew; reading what is in it",
                        self.template.rule_id,
                        self.channel
                    );
                }
                Start::Oldest
            }
            (Some(bookmark), None) => Start::After(bookmark),
            (None, None) if one_channel => {
                match Subscription::at(Edge::Newest, &self.channel) {
                    Ok(Some(newest)) => {
                        first_start = true;
                        Start::After(newest)
                    }
                    Ok(None) => {
                        // Empty: all that comes is new, also if it comes during a restart.
                        self.unsaved = Some(bookmark_before_first(&self.channel));
                        Start::Oldest
                    }
                    // No access, say: the subscription reports the problem itself.
                    Err(_) => Start::Future,
                }
            }
            (None, None) => Start::Future,
        };
        let mut sub = Subscription::open(&self.channel, &self.query, start)
            .map_err(|e| win_err(&format!("subscribe to {}", self.channel), e))?;
        // Save it with the first poll.
        sub.moved = first_start;
        self.subscription = Some(sub);
        Ok(())
    }

    fn poll(&mut self, max_events: usize, wait: Duration) -> Result<Batch, CollectorError> {
        let sub = self
            .subscription
            .as_mut()
            .ok_or_else(|| CollectorError("not subscribed".into()))?;
        let (template, blocks) = (&self.template, &mut self.script_blocks);
        let mut events = Vec::new();
        let skip_unreadable = self.unreadable_tries >= UNREADABLE_TRIES;
        let read = sub.next(max_events, wait, skip_unreadable, |xml| {
            match xml {
                Ok(xml) => {
                    events.extend(blocks.push(to_event(template, &xml), Instant::now()));
                }
                Err(e) => log::error!("{}: skipped an event: {e}", template.rule_id),
            }
            blocks.is_idle()
        });
        match read {
            Ok(0) if Instant::now() >= self.next_state_check => {
                self.next_state_check = Instant::now() + STATE_CHECK_INTERVAL;
                let is_off = channel_state(&self.channel) == ChannelState::Disabled;
                if self.was_off && !is_off {
                    log::info!(
                        "{}: {} was switched on; subscribing again",
                        self.template.rule_id,
                        self.channel
                    );
                    let bookmark = self.bookmark_xml.clone().or(self.unsaved.take());
                    self.start(
                        bookmark.map(|bookmark_xml| Checkpoint::Wineventlog { bookmark_xml }),
                    )?;
                    return Ok(Batch::default());
                }
                if is_off && !self.was_off {
                    self.problem = Some(switched_off(&self.template.rule_id, &self.channel));
                }
                self.was_off = is_off;
            }
            Ok(0) => {}
            Ok(_) => self.unreadable_tries = 0,
            Err(e) => {
                self.unreadable_tries += u32::from(sub.unreadable);
                return Err(win_err("read events", e));
            }
        }
        // Script blocks that waited too long for missing parts are sent with what arrived.
        let flushed = blocks.flush_expired(Instant::now());
        if !flushed.is_empty() && blocks.is_idle() {
            sub.advance().map_err(|e| win_err("update bookmark", e))?;
        }
        events.extend(flushed);
        let checkpoint = sub
            .take_bookmark_xml()
            .map_err(|e| win_err("render bookmark", e))?
            .or(self.unsaved.take())
            .map(|bookmark_xml| {
                self.bookmark_xml = Some(bookmark_xml.clone());
                Checkpoint::Wineventlog { bookmark_xml }
            });
        Ok(Batch { events, checkpoint })
    }
}

/// Real subscriptions on the Application channel. Writing test events with `eventcreate` needs
/// an administrator (as on GitHub's Windows runners); those tests are skipped otherwise.
#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::Path;
    use std::process::Command;
    use std::time::{Duration, Instant};

    use windows::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_EVT_CHANNEL_NOT_FOUND};

    use super::{EventLog, Start, Subscription};
    use crate::wineventlog::{MAX_IDS_PER_SELECT, build_xpath, is_structured_query};
    use crate::{Checkpoint, Collector, EventTemplate};

    const SOURCE: &str = "WedgetailAgentTest";

    fn eventcreate(id: u32, message: &str) -> bool {
        Command::new("eventcreate")
            .args([
                "/T",
                "INFORMATION",
                "/ID",
                &id.to_string(),
                "/L",
                "APPLICATION",
            ])
            .args(["/SO", SOURCE, "/D", message])
            .output()
            .is_ok_and(|o| o.status.success())
    }

    fn collect(
        c: &mut EventLog,
        token: &str,
        want: usize,
        secs: u64,
    ) -> (Vec<String>, Option<Checkpoint>) {
        let deadline = Instant::now() + Duration::from_secs(secs);
        let (mut got, mut cp) = (Vec::new(), None);
        while Instant::now() < deadline && got.len() < want {
            let batch = c.poll(100, Duration::from_millis(500)).expect("poll");
            for e in &batch.events {
                assert_eq!(e.fields["System"]["Channel"], "Application");
                if e.fields["System"]["Provider"]["Name"] != SOURCE {
                    continue;
                }
                if let Some(data) = e.fields["EventData"]["Data"][0].as_str()
                    && data.starts_with(token)
                {
                    got.push(data.to_owned());
                }
            }
            cp = batch.checkpoint.or(cp);
        }
        (got, cp)
    }

    #[test]
    fn subscribes_and_resumes_after_bookmark() {
        let token = format!("wt-test-{}", std::process::id());
        let query = format!("*[System[Provider[@Name='{SOURCE}']]]");
        let template = EventTemplate::new("w", "windows.eventlog", None, &BTreeMap::new());
        let mut c = EventLog::new(template.clone(), "Application".into(), query.clone());
        c.start(None).expect("subscribe");
        if !eventcreate(100, &format!("{token} one")) {
            eprintln!("eventcreate failed (not an administrator?); skipping");
            return;
        }
        let (got, cp) = collect(&mut c, &token, 1, 20);
        assert_eq!(got, [format!("{token} one")]);
        let Some(Checkpoint::Wineventlog { bookmark_xml }) = &cp else {
            panic!("no bookmark: {cp:?}")
        };
        assert!(bookmark_xml.contains("Application"), "{bookmark_xml}");
        drop(c);

        // Written while stopped: delivered after the bookmark, without repeating "one".
        assert!(eventcreate(100, &format!("{token} two")));
        let mut c = EventLog::new(template, "Application".into(), query);
        c.start(cp).expect("resubscribe");
        let (got, _) = collect(&mut c, &token, 2, 5);
        assert_eq!(got, [format!("{token} two")]);
    }

    /// The first event of a rule may come while the agent is stopped.
    #[test]
    fn a_rule_without_events_yet_resumes_from_where_it_started() {
        let token = format!("wt-quiet-{}", std::process::id());
        let query = format!("*[System[Provider[@Name='{SOURCE}'] and (EventID=98)]]");
        let template = EventTemplate::new("w", "windows.eventlog", None, &BTreeMap::new());
        if !eventcreate(98, &format!("{token} before the rule")) {
            eprintln!("eventcreate failed (not an administrator?); skipping");
            return;
        }
        let mut c = EventLog::new(template.clone(), "Application".into(), query.clone());
        c.start(None).expect("subscribe");
        let batch = c.poll(100, Duration::from_millis(500)).expect("poll");
        assert!(batch.events.is_empty(), "{:?}", batch.events);
        let cp = batch.checkpoint;
        assert!(cp.is_some(), "no bookmark before the first event");
        drop(c);

        assert!(eventcreate(98, &format!("{token} first")));
        let mut c = EventLog::new(template, "Application".into(), query);
        c.start(cp).expect("resubscribe");
        let (got, _) = collect(&mut c, &token, 2, 5);
        assert_eq!(got, [format!("{token} first")]);
    }

    /// A long id list becomes a structured query with several Selects; an id in the last
    /// chunk is delivered, and an id that is not listed is not.
    #[test]
    fn long_event_id_lists_are_split_and_still_filter() {
        let ids: Vec<u32> = (101..=160).collect();
        let query = build_xpath("Application", &ids, None);
        assert!(is_structured_query(&query));
        // Evidence for the per-Select limit: the same ids as one expression.
        let ors: Vec<String> = ids.iter().map(|id| format!("EventID={id}")).collect();
        let single = format!("*[System[({})]]", ors.join(" or "));
        match Subscription::open("Application", &single, Start::Future) {
            Ok(_) => eprintln!("a single {}-term XPath was accepted here", ids.len()),
            Err(e) => eprintln!("a single {}-term XPath was refused: {e}", ids.len()),
        }

        let token = format!("wt-split-{}", std::process::id());
        let template = EventTemplate::new("w", "windows.eventlog", None, &BTreeMap::new());
        let mut c = EventLog::new(template, "Application".into(), query);
        c.start(None).expect("subscribe with a structured query");
        assert!(ids.len() > 2 * MAX_IDS_PER_SELECT);
        if !eventcreate(99, &format!("{token} not listed")) {
            eprintln!("eventcreate failed (not an administrator?); skipping");
            return;
        }
        assert!(eventcreate(155, &format!("{token} listed")));
        let (got, cp) = collect(&mut c, &token, 2, 10);
        assert_eq!(got, [format!("{token} listed")]);
        assert!(cp.is_some());
    }

    /// Every Windows preset rule's query is accepted by the Event Log service. Channels that
    /// do not exist on this host are reported, not failed; Security needs an administrator.
    #[test]
    fn preset_queries_are_valid() {
        let presets: Vec<&str> = agent_config::presets::BUILTIN
            .iter()
            .filter(|p| p.os == "windows")
            .map(|p| p.id)
            .collect();
        let main =
            format!("[agent]\nendpoint = \"https://ingest.example.com\"\npresets = {presets:?}\n");
        let config = agent_config::AgentConfig::from_sources(
            Path::new("agent.toml"),
            &main,
            &[],
            agent_config::presets::BUILTIN,
            "windows",
            None,
        )
        .expect("presets load");
        let mut problems = Vec::new();
        for rule in &config.rules {
            let channel = rule.channel.as_deref().expect("channel");
            let query = build_xpath(channel, &rule.event_ids, rule.xpath.as_deref());
            match Subscription::open(channel, &query, Start::Future) {
                Ok(_) => eprintln!("{}: {channel}: subscribed", rule.id),
                Err(e) if e.code() == ERROR_EVT_CHANNEL_NOT_FOUND.to_hresult() => {
                    eprintln!("{}: {channel}: channel not on this host", rule.id);
                }
                Err(e) if e.code() == ERROR_ACCESS_DENIED.to_hresult() => {
                    eprintln!(
                        "{}: {channel}: access denied (not an administrator?)",
                        rule.id
                    );
                }
                Err(e) => problems.push(format!("{}: {channel}: {query}: {e}", rule.id)),
            }
        }
        assert!(problems.is_empty(), "{problems:#?}");
    }

    fn powershell(command: &str) -> bool {
        Command::new("powershell.exe")
            .args(["-NoProfile", "-Command", command])
            .status()
            .is_ok_and(|s| s.success())
    }

    /// What is in a log that was cleared or made anew while the agent was stopped is all new,
    /// whatever its record numbers.
    #[test]
    fn a_log_cleared_or_made_anew_while_stopped_is_read_from_its_start() {
        let log = format!("WedgetailTest{}", std::process::id());
        let source = format!("{log}Source");
        let make = format!("New-EventLog -LogName {log} -Source {source} -ErrorAction Stop");
        let remove = format!("Remove-EventLog -LogName {log} -ErrorAction Stop");
        let write = |text: &str| {
            assert!(powershell(&format!(
                "Write-EventLog -LogName {log} -Source {source} -EventId 1 -Message '{text}' -ErrorAction Stop"
            )));
        };
        if !powershell(&make) {
            eprintln!("New-EventLog failed (not an administrator?); skipping");
            return;
        }
        let template = EventTemplate::new("w", "windows.eventlog", None, &BTreeMap::new());
        let read = |cp: Option<Checkpoint>, want: usize| {
            let mut c = EventLog::new(template.clone(), log.clone(), "*".into());
            c.start(cp.clone()).expect("subscribe");
            let (mut got, mut last) = (Vec::new(), cp);
            // Longer than it takes to get them, to see any that should not come.
            let deadline = Instant::now() + Duration::from_secs(if want == 0 { 1 } else { 6 });
            while Instant::now() < deadline {
                let batch = c.poll(100, Duration::from_millis(500)).expect("poll");
                for e in &batch.events {
                    got.push(
                        e.fields["EventData"]["Data"][0]
                            .as_str()
                            .unwrap_or("?")
                            .to_owned(),
                    );
                }
                last = batch.checkpoint.or(last);
            }
            (got, last)
        };
        write("before the rule");
        let (got, cp) = read(None, 0);
        assert!(got.is_empty(), "{got:?}");
        for text in ["one", "two", "three"] {
            write(text);
        }
        let (got, cp) = read(cp, 3);
        assert_eq!(got, ["one", "two", "three"]);

        assert!(powershell(&format!(
            "Clear-EventLog -LogName {log} -ErrorAction Stop"
        )));
        write("after clearing");
        let (got, cp) = read(cp, 1);
        assert_eq!(got, ["after clearing"], "{cp:?}");

        // Emptied, with nothing in it when a new rule starts.
        assert!(powershell(&format!(
            "Clear-EventLog -LogName {log} -ErrorAction Stop"
        )));
        let (got, empty) = read(None, 0);
        assert!(got.is_empty(), "{got:?}");
        assert!(empty.is_some(), "no position in an empty log");
        write("the first ever");
        let (got, _) = read(empty, 1);
        assert_eq!(got, ["the first ever"]);

        // Its record numbers start again.
        assert!(powershell(&remove) && powershell(&make));
        write("in a new log");
        let (got, cp) = read(cp, 1);
        let removed = powershell(&remove);
        assert_eq!(got, ["in a new log"], "{cp:?}");
        assert!(removed);
    }

    #[test]
    fn stale_or_corrupt_bookmark_falls_back_to_future_events() {
        let template = EventTemplate::new("w", "windows.eventlog", None, &BTreeMap::new());
        let mut c = EventLog::new(template, "Application".into(), "*".into());
        for bad in [
            "<not xml",
            "<BookmarkList><Bookmark Channel='Security' RecordId='1' IsCurrent='true'/></BookmarkList>",
            "<BookmarkList><Bookmark Channel='Application' RecordId='notanumber' IsCurrent='true'/></BookmarkList>",
        ] {
            c.start(Some(Checkpoint::Wineventlog {
                bookmark_xml: bad.into(),
            }))
            .unwrap_or_else(|e| panic!("failed to recover from bookmark {bad:?}: {e}"));
            assert!(c.bookmark_xml.is_none());
        }
    }
}
