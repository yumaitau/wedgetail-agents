//! Sends batches from the disk buffer to `POST <endpoint>/v1/agent/events`.
//!
//! One batch is in flight at a time. Its id (`X-Wedgetail-Batch-Id`) is fixed before the first
//! attempt and reused on every retry and after a restart, so the server can answer a repeat
//! from its idempotency store instead of storing the events twice.

use std::io;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use serde::Deserialize;
use ureq::tls::{RootCerts, TlsConfig, TlsProvider};

use crate::backoff::{Backoff, RateLimiter, parse_retry_after};
use crate::batch::{self, BatchLimits, Oversize};
use crate::buffer::DiskBuffer;
use crate::credential::{CredentialProvider, Secret};
use crate::stop::Stop;
use crate::telemetry::{AGENT_VERSION, Metrics, sanitise_text};

/// Refusals in a row, not from the ingest API, after which a batch is split.
const REFUSALS: u32 = 3;
/// How often an event must be refused while another is accepted before it is dropped.
const CONFIRMATIONS: u32 = 5;
/// How long to wait after an error of the disk buffer.
const BUFFER_RETRY_INTERVAL: Duration = Duration::from_secs(10);
/// Failed attempts to read the disk buffer before the file that cannot be read is given up.
const UNREADABLE_TRIES: u32 = 6;

/// How long a request may take, unless a batch needs longer on a slow link.
pub(crate) const REQUEST_TIMEOUT: Duration = Duration::from_secs(120);
/// Bytes a second of the slowest link that a batch is waited for on. A full one takes under nine
/// minutes at this rate.
const SLOWEST_UPLOAD: u64 = 2048;

const EVENTS_PATH: &str = "/v1/agent/events";
const MAX_RESPONSE_BYTES: u64 = 64 * 1024;
/// Empty `2xx` replies in a row to one batch before it counts as delivered.
const EMPTY_REPLIES: u32 = 3;
const IDLE_POLL_INTERVAL: Duration = Duration::from_secs(1);
/// Polling interval while waiting for enrolment or a readable credential.
const CREDENTIAL_POLL_INTERVAL: Duration = Duration::from_secs(5);

#[derive(Debug, Clone)]
pub struct ShipperOptions {
    /// Base URL, `https://` only outside tests.
    pub endpoint: String,
    /// See [`agent_config::AgentConfig::proxy`].
    pub proxy: Option<String>,
    pub limits: BatchLimits,
    pub max_requests_per_minute: u32,
    /// A partly filled batch is sent once its oldest record has waited this long.
    pub flush_interval: Duration,
    /// How long a request may take at first.
    pub request_timeout: Duration,
    pub backoff_base: Duration,
    pub backoff_cap: Duration,
}

impl ShipperOptions {
    pub fn new(endpoint: &str) -> Self {
        Self {
            endpoint: endpoint.trim_end_matches('/').to_owned(),
            proxy: None,
            limits: BatchLimits::default(),
            max_requests_per_minute: agent_config::SERVER_MAX_REQUESTS_PER_MINUTE,
            flush_interval: Duration::from_secs(5),
            request_timeout: REQUEST_TIMEOUT,
            backoff_base: Duration::from_secs(1),
            backoff_cap: Duration::from_secs(300),
        }
    }
}

/// Server reply to an accepted batch.
#[derive(Debug, Default, Deserialize)]
pub struct Accepted {
    #[serde(default)]
    pub accepted: u64,
    #[serde(default)]
    pub skipped: u64,
    #[serde(default)]
    pub errors: Vec<RecordError>,
    /// The server never said so in its own format: every reply was empty.
    #[serde(skip)]
    pub unconfirmed: bool,
}

#[derive(Debug, Deserialize)]
pub struct RecordError {
    #[serde(default)]
    pub index: u64,
    #[serde(default)]
    pub reason: String,
}

/// How one POST ended.
#[derive(Debug)]
pub enum Outcome {
    Accepted(Accepted),
    /// The server will never take this batch (malformed): drop it.
    Rejected(String),
    /// 413: split the batch.
    TooLarge,
    /// Refused, but not in the way of the ingest API: by a firewall, a gateway or a proxy, or by
    /// something in front of the API that does not like what is in the batch.
    Refused(String),
    /// A `2xx` with nothing in it. Most likely the server took the batch, but it may not have
    /// come from the server.
    Empty,
    /// Try again later, after `after` if the server said so.
    Retry {
        after: Option<Duration>,
        reason: String,
    },
}

/// Map an HTTP reply to an outcome. `retry_after` is the raw header; `json` is whether the
/// `Content-Type` says JSON.
pub fn classify(status: u16, retry_after: Option<&str>, json: bool, body: &str) -> Outcome {
    let after = retry_after.and_then(parse_retry_after);
    match status {
        200..=299 => match serde_json::from_str(body) {
            Ok(reply) => Outcome::Accepted(reply),
            // Too long to read whole, or cut off: it still came from the ingest API.
            Err(_) if json => Outcome::Accepted(Accepted::default()),
            Err(_) if body.trim().is_empty() => Outcome::Empty,
            Err(_) => not_the_ingest_api(status),
        },
        413 => Outcome::TooLarge,
        403 if !(json || is_json_object(body)) => Outcome::Refused(foreign(status)),
        // Auth failures keep the data: the host may be re-enrolled or the credential rotated.
        401 | 403 => Outcome::Retry {
            after: None,
            reason: format!("HTTP {status}: credential rejected"),
        },
        // Wrong endpoint or path: a configuration problem, not a reason to lose data.
        404 | 405 => Outcome::Retry {
            after: None,
            reason: format!("HTTP {status}: check the endpoint"),
        },
        408 | 425 | 429 | 500..=599 => Outcome::Retry {
            after,
            reason: format!("HTTP {status}"),
        },
        300..=399 => Outcome::Retry {
            after: None,
            reason: format!("HTTP {status}: redirects are not followed"),
        },
        407 => Outcome::Retry {
            after: None,
            reason: "HTTP 407: the proxy asks for a login".into(),
        },
        // The events are gone after this, so it has to be the ingest API that says so.
        _ if json || is_json_object(body) => {
            Outcome::Rejected(format!("HTTP {status}: {}", sanitise_text(body, 200)))
        }
        _ => Outcome::Refused(foreign(status)),
    }
}

fn is_json_object(body: &str) -> bool {
    serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(body).is_ok()
}

/// A proxy's block page, another site, or a reply that was cut off. The events are not stored
/// anywhere yet.
fn not_the_ingest_api(status: u16) -> Outcome {
    Outcome::Retry {
        after: None,
        reason: foreign(status),
    }
}

fn foreign(status: u16) -> String {
    format!("HTTP {status} without the ingest reply: check the endpoint")
}

/// The HTTP client for every agent request: rustls (TLS 1.2 and 1.3 only, the ring provider)
/// with the OS certificate verifier, which is always on; no redirects; `https://` only. Plain
/// HTTP exists only for the in-process test server, so release builds cannot use it.
///
/// Each request has to set its own timeout, even if it is the same. Otherwise ureq keeps the
/// certificate authorities that Linux trusted at the first request, and one that is added or replaced
/// later is not trusted before the agent starts again.
///
/// Through a proxy the connection is a `CONNECT` tunnel: the proxy looks up the endpoint's name
/// and relays the encrypted connection.
pub(crate) fn http_agent(endpoint: &str, proxy: Option<&str>) -> Result<ureq::Agent, String> {
    let allow_http = cfg!(test);
    check_scheme(endpoint, allow_http)?;
    let tls = TlsConfig::builder()
        .provider(TlsProvider::Rustls)
        .root_certs(RootCerts::PlatformVerifier)
        .unversioned_rustls_crypto_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .build();
    let proxy = match proxy {
        // The address is validated with the configuration; the error does not repeat it.
        Some(address) => Some(ureq::Proxy::new(address).map_err(|_| "proxy is not a valid URL")?),
        None => ureq::Proxy::try_from_env(),
    };
    Ok(ureq::Agent::config_builder()
        .proxy(proxy)
        .https_only(!allow_http)
        .tls_config(tls)
        .http_status_as_error(false)
        .max_redirects(0)
        .timeout_connect(Some(Duration::from_secs(15)))
        .timeout_global(Some(REQUEST_TIMEOUT))
        .user_agent(format!("wedgetail-agent/{AGENT_VERSION}"))
        .build()
        .new_agent())
}

/// Refuse anything but `https://` unless `allow_http` (tests only).
pub fn check_scheme(endpoint: &str, allow_http: bool) -> Result<(), String> {
    if endpoint.starts_with("https://") || (allow_http && endpoint.starts_with("http://")) {
        Ok(())
    } else {
        Err("endpoint must use https://".into())
    }
}

#[derive(Debug)]
pub struct Shipper {
    opts: ShipperOptions,
    url: String,
    agent: ureq::Agent,
    credential: Arc<dyn CredentialProvider>,
    metrics: Arc<Metrics>,
    rate: RateLimiter,
    backoff: Backoff,
    /// How long the next request may take. More after one that took too long, or else a full batch
    /// would never get through on a slow link; a link that is dead is noticed soon all the same.
    patience: Duration,
    /// How many bytes of events are likely to fit in a request once compressed, going by the last large
    /// one. To read and compress more would be work for nothing.
    likely_fit: usize,
    pending_since: Option<Instant>,
    /// The server's last word was an empty reply, and asking again did not change that.
    answers_empty: bool,
    warned_not_enrolled: bool,
    last_credential_error: Option<String>,
    /// Times in a row the disk buffer could not be read.
    unreadable: u32,
}

impl Shipper {
    pub fn new(
        opts: ShipperOptions,
        credential: Arc<dyn CredentialProvider>,
        metrics: Arc<Metrics>,
    ) -> Result<Self, String> {
        let agent = http_agent(&opts.endpoint, opts.proxy.as_deref())?;
        match (&opts.proxy, agent.config().proxy()) {
            (Some(proxy), _) => log::info!("sending through the proxy {proxy}"),
            // Not shown: it may hold a password.
            (None, Some(_)) => log::info!("sending through the proxy set in the environment"),
            (None, None) => {}
        }
        Ok(Self {
            url: format!("{}{EVENTS_PATH}", opts.endpoint),
            rate: RateLimiter::new(opts.max_requests_per_minute),
            backoff: Backoff::new(opts.backoff_base, opts.backoff_cap),
            patience: opts.request_timeout,
            likely_fit: usize::MAX,
            opts,
            agent,
            credential,
            metrics,
            pending_since: None,
            answers_empty: false,
            warned_not_enrolled: false,
            last_credential_error: None,
            unreadable: 0,
        })
    }

    /// Ship until stopped.
    pub fn run(mut self, buffer: Arc<Mutex<DiskBuffer>>, stop: Stop) {
        while !stop.is_stopped() {
            match self.ship_once(&buffer, &stop) {
                Ok(true) => {}
                Ok(false) => {
                    let wait = if self.credential_unavailable() {
                        CREDENTIAL_POLL_INTERVAL
                    } else {
                        IDLE_POLL_INTERVAL
                    };
                    stop.wait(wait);
                }
                Err(e) => {
                    log::error!("disk buffer: {e}");
                    self.metrics.ship_error(&format!("disk buffer: {e}"));
                    stop.wait(BUFFER_RETRY_INTERVAL);
                }
            }
        }
    }

    fn credential_unavailable(&self) -> bool {
        self.warned_not_enrolled || self.last_credential_error.is_some()
    }

    /// Send the next batch if one is due. Returns true if a batch was finished (sent or
    /// dropped), false if there was nothing to do or a stop was requested.
    pub fn ship_once(&mut self, buffer: &Mutex<DiskBuffer>, stop: &Stop) -> io::Result<bool> {
        let limits = self.opts.limits;
        let pending = lock(buffer).pending_summary();
        if pending.records == 0 && pending.raw_bytes == 0 && !pending.has_inflight {
            self.pending_since = None;
            return Ok(false);
        }
        let since = *self.pending_since.get_or_insert_with(Instant::now);
        let full = pending.records >= limits.max_records as u64
            || pending.raw_bytes.saturating_mul(2) >= limits.max_uncompressed_bytes as u64;
        if !pending.has_inflight && !full && since.elapsed() < self.opts.flush_interval {
            return Ok(false);
        }
        // Not enrolled (or the credential is unreadable): keep buffering without reading segment
        // files from disk or fixing a batch yet so the first one sent is as full as allowed.
        let Some(secret) = self.current_credential() else {
            return Ok(false);
        };
        let mut initial_credential = Some(secret);
        let max_bytes = self.likely_fit.min(limits.max_uncompressed_bytes) as u64;
        let peeked = lock(buffer).peek(limits.max_records, max_bytes);
        let peeked = match peeked {
            Ok(peeked) => peeked,
            Err(e) => {
                self.unreadable += 1;
                // A file that is gone does not come back. Anything else may pass.
                if e.kind() != io::ErrorKind::NotFound && self.unreadable < UNREADABLE_TRIES {
                    return Err(e);
                }
                self.unreadable = 0;
                let lost = lock(buffer).give_up_unreadable()?;
                self.metrics
                    .ship_error(&format!("disk buffer: {e}; {lost} unsent events are lost"));
                return Ok(true);
            }
        };
        self.unreadable = 0;
        if peeked.lines.is_empty() {
            if let Some(to) = peeked.skipped_to {
                lock(buffer).skip_corrupt(peeked.start, to)?;
                return Ok(true);
            }
            self.pending_since = None;
            return Ok(false);
        }

        // A batch that was on its way may have arrived. It has to go out again as it was, also when
        // the limits have been lowered since: in other pieces, under other ids, the server would
        // store it twice. If it is too large for the server now, it says so.
        let limits = if peeked.inflight_id.is_some() {
            BatchLimits::default()
        } else {
            limits
        };
        let mut lines = peeked.lines;
        loop {
            let encoded = match batch::encode(&lines, &limits) {
                Ok(e) => e,
                Err(Oversize) => {
                    // A single record too big for any request: drop it so the queue moves.
                    log::warn!("dropping one event too large for a request");
                    let mut buf = lock(buffer);
                    if let Some(id) = buf.begin(peeked.start, 1, peeked.ends[0])? {
                        buf.ack(&id)?;
                        Metrics::add(&self.metrics.dropped_oversize, 1);
                    }
                    return Ok(true);
                }
            };
            let n = encoded.records;
            self.learn_fit(&lines[..n], encoded.body.len(), &limits);
            let Some(id) = lock(buffer).begin(peeked.start, n, peeked.ends[n - 1])? else {
                // Records were dropped for space since the peek; start over.
                return Ok(true);
            };
            match self.send_with_retry(&id, &encoded.body, initial_credential.take(), stop) {
                // Stopped: the batch stays in flight and is resent with the same id next time.
                None | Some(Outcome::Retry { .. } | Outcome::Empty) => return Ok(false),
                Some(Outcome::Refused(_)) if n > 1 => {
                    // Down to the event that is refused, if it is not all of them.
                    lines.truncate(n / 2);
                    continue;
                }
                Some(Outcome::Refused(reason)) => {
                    if !self.only_this_is_refused(&id, &encoded.body, buffer, stop)? {
                        stop.wait(self.backoff.next_delay());
                        return Ok(false);
                    }
                    log::error!(
                        "dropping one event that is refused where others are not: {reason}"
                    );
                    lock(buffer).ack(&id)?;
                    Metrics::add(&self.metrics.rejected_events, 1);
                }
                Some(Outcome::TooLarge) if n > 1 => {
                    log::warn!("server said batch {id} was too large; splitting it");
                    lines.truncate(n / 2);
                    continue;
                }
                Some(Outcome::TooLarge) => {
                    log::warn!(
                        "server rejected single event in batch {id} as too large (HTTP 413); dropping it"
                    );
                    lock(buffer).ack(&id)?;
                    Metrics::add(&self.metrics.dropped_oversize, 1);
                }
                Some(Outcome::Accepted(reply)) => {
                    lock(buffer).ack(&id)?;
                    Metrics::add(&self.metrics.sent_events, n as u64);
                    Metrics::add(&self.metrics.sent_batches, 1);
                    self.metrics.ship_ok();
                    if reply.unconfirmed {
                        self.metrics
                            .ship_error("empty reply from the server; taken as delivered");
                    }
                    if !reply.errors.is_empty() || reply.skipped > 0 {
                        let first = reply.errors.first().map(|e| {
                            format!(" (record {}: {})", e.index, sanitise_text(&e.reason, 200))
                        });
                        log::warn!(
                            "batch {id}: {} accepted, {} skipped{}",
                            reply.accepted,
                            reply.skipped,
                            first.unwrap_or_default()
                        );
                    }
                }
                Some(Outcome::Rejected(reason)) => {
                    log::error!("batch {id} rejected, dropping {n} events: {reason}");
                    lock(buffer).ack(&id)?;
                    Metrics::add(&self.metrics.rejected_events, n as u64);
                    self.metrics.ship_error(&reason);
                }
            }
            self.pending_since = None;
            return Ok(true);
        }
    }

    /// See `likely_fit`. That a small batch compresses badly says little: the more there is, the better.
    fn learn_fit(&mut self, lines: &[Vec<u8>], compressed: usize, limits: &BatchLimits) {
        let raw: usize = lines.iter().map(|l| l.len() + 1).sum();
        let room = limits.max_compressed_bytes as u128 * 9 / 10;
        let fit = raw as u128 * room / compressed.max(1) as u128;
        let fit = usize::try_from(fit).unwrap_or(usize::MAX);
        if fit > self.likely_fit || compressed >= limits.max_compressed_bytes / 8 {
            self.likely_fit = fit;
        }
    }

    /// After the single event in `body`, batch `id`, was refused: whether that is because of the
    /// event. Then the one after it is accepted and it is refused, [`CONFIRMATIONS`] times in turn.
    /// Once would not do: if half of all requests are refused, whatever is in them, that happens
    /// by chance. The other event is sent again with its batch, so the server may store it twice.
    fn only_this_is_refused(
        &mut self,
        id: &str,
        body: &[u8],
        buffer: &Mutex<DiskBuffer>,
        stop: &Stop,
    ) -> io::Result<bool> {
        let Some(next) = lock(buffer).second()? else {
            return Ok(false);
        };
        let (next_id, next) = (format!("{id}-next"), batch::gzip(&[next]));
        for _ in 0..CONFIRMATIONS {
            for (id, body, accepted) in [(next_id.as_str(), &next[..], true), (id, body, false)] {
                let Some(secret) = self.current_credential() else {
                    return Ok(false);
                };
                let wait = self.rate.wait(Instant::now());
                if stop.wait(wait) {
                    return Ok(false);
                }
                self.rate.record(Instant::now());
                let as_expected = match self.post(id, body, secret.expose()) {
                    Outcome::Accepted(_) => accepted,
                    Outcome::Refused(_) => !accepted,
                    _ => false,
                };
                if !as_expected {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }

    /// The credential, or `None` (logged once per distinct state and reported in status) when
    /// there is none yet or it cannot be read.
    fn current_credential(&mut self) -> Option<Secret> {
        match self.credential.credential() {
            Ok(Some(s)) => {
                self.warned_not_enrolled = false;
                self.last_credential_error = None;
                Some(s)
            }
            Ok(None) => {
                self.last_credential_error = None;
                if !self.warned_not_enrolled {
                    log::warn!(
                        "not enrolled yet: buffering events until a credential is available"
                    );
                    self.warned_not_enrolled = true;
                }
                self.metrics.ship_error("not enrolled");
                None
            }
            Err(e) => {
                self.warned_not_enrolled = false;
                if self.last_credential_error.as_deref() != Some(e.as_str()) {
                    log::error!("credential: {e}");
                    self.last_credential_error = Some(e.clone());
                }
                self.metrics.ship_error(&format!("credential: {e}"));
                None
            }
        }
    }

    /// POST until the outcome is final (never `Retry` or `Empty`). `None` if stopped first.
    /// `Refused` only after [`REFUSALS`] in a row.
    ///
    /// An empty `2xx` is asked about again, which is harmless as the batch keeps its id and the
    /// server drops repeats. Once that has brought nothing but [`EMPTY_REPLIES`] of them, the
    /// batch counts as delivered, and so do later ones at once until the server answers
    /// anything else.
    fn send_with_retry(
        &mut self,
        id: &str,
        body: &[u8],
        mut initial_credential: Option<Secret>,
        stop: &Stop,
    ) -> Option<Outcome> {
        let mut empty = 0;
        let mut refused = 0;
        loop {
            if stop.is_stopped() {
                return None;
            }
            let wait = self.rate.wait(Instant::now());
            if !wait.is_zero() {
                // Drop any pre-fetched credential before sleeping so rotation is picked up on wake.
                initial_credential = None;
                if stop.wait(wait) {
                    return None;
                }
                continue;
            }
            let Some(secret) = initial_credential
                .take()
                .or_else(|| self.current_credential())
            else {
                if stop.wait(Duration::from_secs(30)) {
                    return None;
                }
                continue;
            };
            self.rate.record(Instant::now());
            let outcome = match self.post(id, body, secret.expose()) {
                Outcome::Empty => {
                    empty += 1;
                    if self.answers_empty || empty >= EMPTY_REPLIES {
                        if !self.answers_empty {
                            log::warn!(
                                "batch {id}: the server only sends empty replies; taking that as delivered"
                            );
                        }
                        self.answers_empty = true;
                        Outcome::Accepted(Accepted {
                            unconfirmed: true,
                            ..Accepted::default()
                        })
                    } else {
                        Outcome::Retry {
                            after: None,
                            reason: "empty reply from the server; asking again".into(),
                        }
                    }
                }
                Outcome::Refused(reason) => {
                    refused += 1;
                    if refused >= REFUSALS {
                        log::warn!("batch {id}: {reason}");
                        self.metrics.ship_error(&reason);
                        return Some(Outcome::Refused(reason));
                    }
                    Outcome::Retry {
                        after: None,
                        reason,
                    }
                }
                other => {
                    empty = 0;
                    refused = 0;
                    self.answers_empty = false;
                    other
                }
            };
            match outcome {
                Outcome::Retry { after, reason } => {
                    let delay = match after {
                        Some(a) => self.backoff.retry_after(a),
                        None => self.backoff.next_delay(),
                    };
                    log::warn!(
                        "batch {id}: {reason}; retrying in {:.1}s",
                        delay.as_secs_f32()
                    );
                    self.metrics.ship_error(&reason);
                    if stop.wait(delay) {
                        return None;
                    }
                }
                other => {
                    self.backoff.reset();
                    return Some(other);
                }
            }
        }
    }

    fn post(&mut self, id: &str, body: &[u8], credential: &str) -> Outcome {
        let auth = Secret::new(format!("Bearer {credential}"));
        let shortest = self.opts.request_timeout;
        let longest = shortest + Duration::from_secs(body.len() as u64 / SLOWEST_UPLOAD);
        let allowed = self.patience.clamp(shortest, longest);
        let started = Instant::now();
        let result = self
            .agent
            .post(&self.url)
            .config()
            .timeout_global(Some(allowed))
            .build()
            .header("Authorization", auth.expose())
            .header("Content-Type", "application/x-ndjson")
            .header("Content-Encoding", "gzip")
            .header("X-Wedgetail-Batch-Id", id)
            .send(body);
        match &result {
            Ok(_) => self.patience = started.elapsed() * 2,
            Err(ureq::Error::Timeout(ureq::Timeout::Global)) => self.patience = allowed * 2,
            Err(_) => {}
        }
        match result {
            Ok(mut resp) => {
                let status = resp.status().as_u16();
                let retry_after = resp
                    .headers()
                    .get("retry-after")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);
                let json = resp
                    .headers()
                    .get("content-type")
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|v| v.to_ascii_lowercase().contains("json"));
                let text = resp
                    .body_mut()
                    .with_config()
                    .limit(MAX_RESPONSE_BYTES)
                    .read_to_string();
                match text {
                    Ok(text) => classify(status, retry_after.as_deref(), json, &text),
                    // Cut off or too long, which must not pass for an empty reply.
                    Err(_) if (200..300).contains(&status) && !json => not_the_ingest_api(status),
                    Err(_) => classify(status, retry_after.as_deref(), json, ""),
                }
            }
            // Transport errors (DNS, connect, TLS, timeout) are always retried. The error text
            // never includes request headers, so the credential cannot leak into logs.
            Err(e) => Outcome::Retry {
                after: None,
                reason: sanitise_text(&e.to_string(), 512),
            },
        }
    }
}

fn lock(buffer: &Mutex<DiskBuffer>) -> std::sync::MutexGuard<'_, DiskBuffer> {
    buffer.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
pub(crate) mod test_server {
    //! A tiny HTTP/1.1 server for tests: records each request and answers from a script.

    use std::collections::{HashMap, VecDeque};
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::Instant;

    use flate2::read::GzDecoder;

    #[derive(Debug, Clone)]
    pub struct Request {
        pub at: Instant,
        pub path: String,
        pub headers: HashMap<String, String>,
        /// The body, gunzipped if it was sent with `Content-Encoding: gzip`.
        pub body: String,
        pub lines: Vec<String>,
    }

    impl Request {
        pub fn bearer(&self) -> &str {
            self.headers
                .get("authorization")
                .and_then(|v| v.strip_prefix("Bearer "))
                .unwrap_or("")
        }
    }

    /// `(status, extra headers, body)`; `None` closes the connection without answering.
    pub type Reply = Option<(u16, Vec<(String, String)>, String)>;

    type Handler = Box<dyn Fn(&Request) -> Reply + Send + Sync>;

    #[derive(Clone)]
    pub struct Server {
        pub url: String,
        pub requests: Arc<Mutex<Vec<Request>>>,
        handler: Arc<Handler>,
    }

    impl std::fmt::Debug for Server {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("Server").field("url", &self.url).finish()
        }
    }

    pub fn ok_reply(n: usize) -> Reply {
        Some((
            200,
            vec![],
            format!(r#"{{"accepted":{n},"skipped":0,"errors":[]}}"#),
        ))
    }

    /// A `CONNECT` proxy that leads to `server` whatever name it is asked for. Returns its
    /// address and the `host:port` of each request.
    pub fn connect_proxy(server: &Server) -> (String, Arc<Mutex<Vec<String>>>) {
        let to = server.url.trim_start_matches("http://").to_owned();
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let address = format!("http://{}", listener.local_addr().expect("addr"));
        let asked: Arc<Mutex<Vec<String>>> = Arc::default();
        let seen = Arc::clone(&asked);
        thread::spawn(move || {
            for client in listener.incoming() {
                let Ok(mut client) = client else { continue };
                // Byte by byte, so nothing after the head is taken.
                let mut head = Vec::new();
                let mut byte = [0];
                while !head.ends_with(b"\r\n\r\n") && client.read(&mut byte).is_ok_and(|n| n > 0) {
                    head.push(byte[0]);
                }
                let head = String::from_utf8_lossy(&head).into_owned();
                let mut words = head.split_whitespace();
                assert_eq!(words.next(), Some("CONNECT"), "{head}");
                let target = words.next().unwrap_or_default().to_owned();
                seen.lock().expect("lock").push(target);
                let mut upstream = TcpStream::connect(&to).expect("connect");
                client.write_all(b"HTTP/1.1 200 OK\r\n\r\n").expect("reply");
                let (mut from, mut into) = (
                    client.try_clone().expect("clone"),
                    upstream.try_clone().expect("clone"),
                );
                thread::spawn(move || std::io::copy(&mut from, &mut into));
                let _ = std::io::copy(&mut upstream, &mut client);
                let _ = client.shutdown(std::net::Shutdown::Both);
            }
        });
        (address, asked)
    }

    impl Server {
        /// Answers from `script` in order, then 200 for everything.
        pub fn start(script: Vec<Reply>) -> Self {
            let script = Mutex::new(VecDeque::from(script));
            Self::with_handler(move |req| {
                script
                    .lock()
                    .expect("lock")
                    .pop_front()
                    .unwrap_or_else(|| ok_reply(req.lines.len()))
            })
        }

        /// Answers every request with `handler`.
        pub fn with_handler(handler: impl Fn(&Request) -> Reply + Send + Sync + 'static) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
            let url = format!("http://{}", listener.local_addr().expect("addr"));
            let server = Self {
                url,
                requests: Arc::default(),
                handler: Arc::new(Box::new(handler)),
            };
            let s = server.clone();
            thread::spawn(move || {
                for stream in listener.incoming() {
                    let Ok(mut stream) = stream else { continue };
                    let mut reader = BufReader::new(stream.try_clone().expect("clone"));
                    let mut request_line = String::new();
                    if reader.read_line(&mut request_line).unwrap_or(0) == 0 {
                        continue;
                    }
                    let mut headers = HashMap::new();
                    loop {
                        let mut line = String::new();
                        // A client that was killed half way ends the request.
                        let _ = reader.read_line(&mut line);
                        let line = line.trim_end();
                        if line.is_empty() {
                            break;
                        }
                        if let Some((k, v)) = line.split_once(':') {
                            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
                        }
                    }
                    let len: usize = headers
                        .get("content-length")
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(0);
                    let mut body = vec![0; len];
                    if reader.read_exact(&mut body).is_err() {
                        continue;
                    }
                    let mut text = String::new();
                    if headers.get("content-encoding").map(String::as_str) == Some("gzip") {
                        GzDecoder::new(&body[..])
                            .read_to_string(&mut text)
                            .expect("gzip body");
                    } else {
                        text = String::from_utf8(body).expect("utf-8 body");
                    }
                    let path = request_line
                        .split_whitespace()
                        .nth(1)
                        .unwrap_or("")
                        .to_owned();
                    let lines: Vec<String> = text.lines().map(str::to_owned).collect();
                    let request = Request {
                        at: Instant::now(),
                        path,
                        headers,
                        body: text,
                        lines,
                    };
                    let reply = (s.handler)(&request);
                    s.requests.lock().expect("lock").push(request);
                    let Some((status, extra, body)) = reply else {
                        continue;
                    };
                    let mut resp = format!("HTTP/1.1 {status} X\r\nConnection: close\r\n");
                    let given = |name: &str| extra.iter().any(|(k, _)| k == name);
                    if !given("Content-Length") {
                        resp.push_str(&format!("Content-Length: {}\r\n", body.len()));
                    }
                    if !given("Content-Type") {
                        resp.push_str("Content-Type: application/json\r\n");
                    }
                    for (k, v) in extra {
                        resp.push_str(&format!("{k}: {v}\r\n"));
                    }
                    resp.push_str("\r\n");
                    resp.push_str(&body);
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.flush();
                    let _ = stream.shutdown(std::net::Shutdown::Write);
                }
            });
            server
        }

        pub fn requests(&self) -> Vec<Request> {
            self.requests.lock().expect("lock").clone()
        }
    }
}

#[cfg(test)]
mod tests {
    use std::thread;

    use super::test_server::{Reply, Request, Server, ok_reply};
    use super::*;
    use crate::buffer::tests::TempDir;
    use crate::credential::{Secret, StaticCredential};

    const CRED: &str = "wgh_abc123def456_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    fn shipper(url: &str, max_records: usize) -> Shipper {
        let mut opts = ShipperOptions::new(url);
        opts.limits.max_records = max_records;
        opts.flush_interval = Duration::ZERO;
        opts.backoff_base = Duration::from_millis(50);
        opts.backoff_cap = Duration::from_millis(200);
        let cred = Arc::new(StaticCredential(Some(Secret::new(CRED.into()))));
        Shipper::new(opts, cred, Arc::new(Metrics::default())).expect("shipper")
    }

    fn records(range: std::ops::Range<u32>) -> Vec<String> {
        range.map(|i| format!(r#"{{"v":1,"n":{i}}}"#)).collect()
    }

    fn filled(dir: &TempDir, range: std::ops::Range<u32>) -> Arc<Mutex<DiskBuffer>> {
        let mut buf = DiskBuffer::open(&dir.0, 16 << 20).expect("open");
        buf.append(&records(range)).expect("append");
        Arc::new(Mutex::new(buf))
    }

    #[test]
    fn posts_gzip_ndjson_with_contract_headers() {
        let server = Server::start(vec![]);
        let dir = TempDir::new("ship-headers");
        let buf = filled(&dir, 0..3);
        let mut s = shipper(&server.url, 100);
        assert!(s.ship_once(&buf, &Stop::new()).expect("ship"));
        let reqs = server.requests();
        assert_eq!(reqs.len(), 1);
        let r = &reqs[0];
        assert_eq!(r.path, "/v1/agent/events");
        assert_eq!(r.headers["authorization"], format!("Bearer {CRED}"));
        assert_eq!(r.headers["content-encoding"], "gzip");
        assert_eq!(r.headers["content-type"], "application/x-ndjson");
        let id = &r.headers["x-wedgetail-batch-id"];
        assert!(
            id.len() <= 64
                && id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        );
        assert!(r.headers["user-agent"].starts_with("wedgetail-agent/"));
        assert_eq!(r.lines, records(0..3));
        assert_eq!(lock(&buf).pending_records(), 0);
        assert_eq!(
            s.metrics
                .sent_events
                .load(std::sync::atomic::Ordering::Relaxed),
            3
        );
    }

    /// A batch that takes longer than a request may at first has to get through nevertheless.
    #[test]
    fn a_slow_link_is_waited_for() {
        let server = Server::with_handler(|req| {
            thread::sleep(Duration::from_secs(1));
            ok_reply(req.lines.len())
        });
        let dir = TempDir::new("ship-slow");
        let mut rng = fastrand::Rng::with_seed(5);
        // Does not compress, so that a slow link would need a while for it.
        let mut line = || {
            let text: String = (0..40_000).map(|_| rng.alphanumeric()).collect();
            format!(r#"{{"v":1,"n":"{text}"}}"#)
        };
        let mut buffer = DiskBuffer::open(&dir.0, 16 << 20).expect("open");
        buffer.append(&[line(), line()]).expect("append");
        let buffer = Mutex::new(buffer);
        let mut s = shipper(&server.url, 1);
        s.opts.request_timeout = Duration::from_millis(300);
        s.patience = s.opts.request_timeout;
        assert!(s.ship_once(&buffer, &Stop::new()).expect("ship"));
        let tries = server.requests().len();
        assert!(tries > 1, "not put to the test");
        let ids: std::collections::HashSet<_> = server
            .requests()
            .iter()
            .map(|r| r.headers["x-wedgetail-batch-id"].clone())
            .collect();
        assert_eq!(ids.len(), 1, "the same batch each time");
        // The next one is given the time at once.
        assert!(s.ship_once(&buffer, &Stop::new()).expect("ship"));
        assert_eq!(server.requests().len(), tries + 1);
        assert_eq!(lock(&buffer).pending_records(), 0);
    }

    const TLS_DIR: &str = "WEDGETAIL_TEST_TLS_DIR";

    /// The rest runs in a process of its own, as `SSL_CERT_FILE` is for all of a process.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_certificate_authority_added_later_is_trusted() {
        let dir = TempDir::new("ship-tls");
        std::fs::create_dir_all(&dir.0).expect("mkdir");
        std::fs::write(
            dir.0.join("ext"),
            "basicConstraints=CA:FALSE\nsubjectAltName=IP:127.0.0.1\n",
        )
        .expect("write");
        let new_key = "-newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes";
        for args in [
            format!("req -x509 {new_key} -keyout other.key -out roots.pem -days 2 -subj /CN=other"),
            format!("req -x509 {new_key} -keyout ca.key -out ca.pem -days 2 -subj /CN=ca"),
            format!("req -new {new_key} -keyout key.pem -out leaf.csr -subj /CN=leaf"),
            "x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 -extfile ext -out leaf.pem".into(),
        ] {
            let out = std::process::Command::new("openssl")
                .args(args.split(' '))
                .current_dir(&dir.0)
                .output()
                .expect("openssl");
            assert!(out.status.success(), "{args}: {}", String::from_utf8_lossy(&out.stderr));
        }
        let out = std::process::Command::new(std::env::current_exe().expect("exe"))
            .args(["shipper::tests::tls_test_process", "--exact", "--nocapture"])
            .env(TLS_DIR, &dir.0)
            .env("SSL_CERT_FILE", dir.0.join("roots.pem"))
            .env_remove("SSL_CERT_DIR")
            .output()
            .expect("run");
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success() && text.contains("all trusted"),
            "{text}{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[test]
    fn tls_test_process() {
        use std::io::{BufRead, BufReader, Read, Write};

        use rustls::pki_types::pem::PemObject;
        use rustls::pki_types::{CertificateDer, PrivateKeyDer};

        let Some(dir) = std::env::var_os(TLS_DIR).map(std::path::PathBuf::from) else {
            return;
        };
        let certificate = CertificateDer::from_pem_file(dir.join("leaf.pem")).expect("leaf");
        let key = PrivateKeyDer::from_pem_file(dir.join("key.pem")).expect("key");
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_no_client_auth()
            .with_single_cert(vec![certificate], key)
            .expect("certificate");
        let config = Arc::new(config);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let url = format!("https://{}", listener.local_addr().expect("address"));
        thread::spawn(move || {
            for stream in listener.incoming() {
                let tls = rustls::ServerConnection::new(Arc::clone(&config)).expect("tls");
                let mut reader =
                    BufReader::new(rustls::StreamOwned::new(tls, stream.expect("accept")));
                let (mut line, mut length) = (String::new(), 0);
                // Ends at once if the client does not trust the certificate.
                while reader.read_line(&mut line).is_ok_and(|n| n > 2) {
                    let lower = line.to_ascii_lowercase();
                    if let Some(n) = lower.strip_prefix("content-length:") {
                        length = n.trim().parse().expect("length");
                    }
                    line.clear();
                }
                let _ = reader.read_exact(&mut vec![0; length]);
                let body = format!(r#"{{"credential":"{CRED}","accepted":1}}"#);
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                let stream = reader.get_mut();
                let _ = stream.write_all(reply.as_bytes());
                stream.conn.send_close_notify();
                let _ = stream.flush();
            }
        });

        let mut s = shipper(&url, 1);
        let client = crate::enrolment::Client::new(&url).expect("client");
        let secret = Secret::new(CRED.into());
        for _ in 0..2 {
            let outcome = s.post("id", b"body", CRED);
            assert!(matches!(outcome, Outcome::Retry { .. }), "{outcome:?}");
            let refused = client.rotate(&secret);
            assert!(
                matches!(refused, Err(crate::enrolment::ApiError::Tls(_))),
                "{refused:?}"
            );
        }
        std::fs::copy(dir.join("ca.pem"), dir.join("roots.pem")).expect("trust");
        let outcome = s.post("id", b"body", CRED);
        assert!(matches!(outcome, Outcome::Accepted(_)), "{outcome:?}");
        client.rotate(&secret).expect("rotate");
        let mut out = io::stdout();
        writeln!(out, "all trusted").expect("print");
    }

    /// Nothing that does not answer is waited for without end, and little is not waited for long.
    #[test]
    fn patience_has_a_limit() {
        let silent = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let url = format!("http://{}", silent.local_addr().expect("address"));
        let mut s = shipper(&url, 1);
        s.opts.request_timeout = Duration::from_millis(50);
        for _ in 0..8 {
            assert!(matches!(
                s.post("id", b"small", CRED),
                Outcome::Retry { .. }
            ));
            assert!(s.patience <= Duration::from_millis(100), "{:?}", s.patience);
        }
    }

    /// Change the file at `path` as a failing disk or a power cut may.
    fn damage(rng: &mut fastrand::Rng, path: &std::path::Path) -> String {
        let mut data = std::fs::read(path).expect("read");
        let at = rng.usize(..data.len());
        let end = (at + rng.usize(1..64)).min(data.len());
        let how = rng.u32(..8);
        match how {
            0..=2 => data[at] ^= 1 << rng.u32(..8),
            3 => data[at..end].fill(0),
            4 => data[at..end].fill(0xff),
            5 => data.truncate(at),
            6 => drop(data.drain(at..end)),
            _ => {
                // A number in `meta.json`, or a few bytes elsewhere.
                let text = String::from_utf8_lossy(&data).into_owned();
                let digits = numbers(&text);
                match digits.get(rng.usize(..digits.len().max(1))) {
                    Some(range) if path.ends_with("meta.json") => {
                        let new = ["0", "1", "7", "65536", "18446744073709551615"];
                        data.splice(range.clone(), new[rng.usize(..5)].bytes());
                    }
                    _ => data[at] = rng.u8(..),
                }
            }
        }
        std::fs::write(path, &data).expect("write");
        format!("{how} at {at} of {}", path.display())
    }

    /// Where the numbers in `text` are that stand after a colon.
    fn numbers(text: &str) -> Vec<std::ops::Range<usize>> {
        let mut out = Vec::new();
        for (i, _) in text.match_indices(':') {
            let digits = text[i + 1..].bytes().take_while(u8::is_ascii_digit).count();
            if digits > 0 {
                out.push(i + 1..i + 1 + digits);
            }
        }
        out
    }

    /// Whatever became of its files, the buffer opens, what was not damaged is sent, and so is
    /// what comes after: the host must not go silent. `DAMAGED_BUFFER_RUNS` sets how often.
    #[test]
    fn a_damaged_buffer_is_sent_as_far_as_it_can_be_read() {
        let runs = std::env::var("DAMAGED_BUFFER_RUNS").map_or(60, |n| n.parse().expect("number"));
        // Most of the time is spent waiting for the disk.
        thread::scope(|s| {
            for worker in 0..8 {
                s.spawn(move || (worker..runs).step_by(8).for_each(damaged_buffer));
            }
        });
    }

    fn damaged_buffer(seed: u64) {
        let mut rng = fastrand::Rng::with_seed(seed);
        // As the server does with an id that it would not have been sent.
        let server = Server::with_handler(|req| {
            let id = &req.headers["x-wedgetail-batch-id"];
            let good = |b: u8| b.is_ascii_alphanumeric() || b == b'-' || b == b'_';
            if id.is_empty() || id.len() > 64 || !id.bytes().all(good) {
                return Some((400, vec![], r#"{"error":"Invalid batch id."}"#.into()));
            }
            ok_reply(req.lines.len())
        });
        let dir = TempDir::new(&format!("ship-damaged-{seed}"));
        let open = || DiskBuffer::open(&dir.0, 1 << 20);
        let mut line = |name: String| format!("{name} {}", "x".repeat(rng.usize(..30_000)));
        let before: Vec<String> = (0..12).map(|n| line(format!("before {n}"))).collect();
        let after: Vec<String> = (0..3).map(|n| line(format!("after {n}"))).collect();
        let mut buffer = open().expect("open");
        buffer.append(&before).expect("append");
        // Some were sent, and mostly a batch is on its way.
        let sent = rng.usize(..5);
        for (count, ack) in [(sent, true), (rng.usize(..4), false)] {
            if count > 0 {
                let peeked = buffer.peek(count, u64::MAX).expect("peek");
                let id = buffer.begin(peeked.start, count, peeked.ends[count - 1]);
                if ack {
                    buffer.ack(&id.expect("begin").expect("id")).expect("ack");
                }
            }
        }
        drop(buffer);
        let mut files: Vec<_> = std::fs::read_dir(&dir.0)
            .expect("dir")
            .map(|e| e.expect("entry").path())
            .collect();
        files.sort();
        let meta = files.iter().position(|p| p.ends_with("meta.json"));
        let hit = if rng.bool() {
            meta.expect("meta.json")
        } else {
            rng.usize(..files.len())
        };
        // Before anything is sent: which records are in files that stay as they are.
        let whole: Vec<String> = files
            .iter()
            .enumerate()
            .filter(|(i, p)| *i != hit && !p.ends_with("meta.json"))
            .map(|(_, p)| String::from_utf8_lossy(&std::fs::read(p).expect("read")).into_owned())
            .collect();
        let what = format!("seed {seed}: {}", damage(&mut rng, &files[hit]));

        let mut buffer = open().unwrap_or_else(|e| panic!("{what}: {e}"));
        buffer
            .append(&after)
            .unwrap_or_else(|e| panic!("{what}: {e}"));
        let buffer = Mutex::new(buffer);
        let mut s = shipper(&server.url, 5);
        let stop = Stop::new();
        let mut turns = 0;
        while lock(&buffer).pending_summary().records > 0 && turns < 100 {
            let _ = s.ship_once(&buffer, &stop);
            turns += 1;
        }
        assert!(turns < 100, "{what}: does not come to an end");
        let got: std::collections::HashSet<String> = server
            .requests()
            .into_iter()
            .filter(|r| {
                r.headers["x-wedgetail-batch-id"]
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            })
            .flat_map(|r| r.lines)
            .collect();
        for line in &got {
            assert!(
                before.contains(line) || after.contains(line),
                "{what}: garbage was sent"
            );
        }
        for line in &after {
            assert!(got.contains(line), "{what}: {} was not sent", &line[..8]);
        }
        for (n, line) in before.iter().enumerate().skip(sent) {
            let is_whole = whole.iter().any(|file| file.contains(line.as_str()));
            assert!(
                !is_whole || got.contains(line),
                "{what}: before {n} was not sent"
            );
        }
    }

    #[test]
    fn honours_retry_after_on_429_and_keeps_the_batch_id() {
        let server = Server::start(vec![
            Some((429, vec![("Retry-After".into(), "1".into())], "{}".into())),
            ok_reply(2),
        ]);
        let dir = TempDir::new("ship-429");
        let buf = filled(&dir, 0..2);
        let mut s = shipper(&server.url, 100);
        assert!(s.ship_once(&buf, &Stop::new()).expect("ship"));
        let reqs = server.requests();
        // It once got four on a very busy machine, and there was nothing to tell whose they were.
        let who = |r: &Request| {
            let id = r.headers.get("x-wedgetail-batch-id").cloned();
            (r.at - reqs[0].at, r.path.clone(), id, r.lines.len())
        };
        let got: Vec<_> = reqs.iter().map(who).collect();
        assert_eq!(got.len(), 2, "{got:?}");
        assert!(
            reqs[1].at - reqs[0].at >= Duration::from_secs(1),
            "waited {:?}",
            reqs[1].at - reqs[0].at
        );
        assert_eq!(
            reqs[0].headers["x-wedgetail-batch-id"],
            reqs[1].headers["x-wedgetail-batch-id"]
        );
        assert_eq!(reqs[1].lines, records(0..2));
        assert_eq!(lock(&buf).pending_records(), 0);
    }

    #[test]
    fn backs_off_on_503_without_retry_after_and_never_drops_on_401() {
        let server = Server::start(vec![
            Some((503, vec![], String::new())),
            Some((
                401,
                vec![],
                r#"{"error":"Missing or invalid credential."}"#.into(),
            )),
            Some((500, vec![], String::new())),
            ok_reply(1),
        ]);
        let dir = TempDir::new("ship-503");
        let buf = filled(&dir, 0..1);
        let mut s = shipper(&server.url, 100);
        assert!(s.ship_once(&buf, &Stop::new()).expect("ship"));
        let reqs = server.requests();
        assert_eq!(reqs.len(), 4);
        assert!(reqs.iter().all(|r| r.lines == records(0..1)));
        assert_eq!(lock(&buf).pending_records(), 0);
    }

    #[test]
    fn revoked_credential_backs_off_and_keeps_the_events() {
        let server = Server::with_handler(|_| {
            Some((
                401,
                vec![],
                r#"{"error":"Missing or invalid credential."}"#.into(),
            ))
        });
        let dir = TempDir::new("ship-revoked");
        let buf = filled(&dir, 0..5);
        let stop = Stop::new();
        let worker = {
            let (buf, stop, url) = (Arc::clone(&buf), stop.clone(), server.url.clone());
            thread::spawn(move || shipper(&url, 100).ship_once(&buf, &stop).expect("ship"))
        };
        thread::sleep(Duration::from_secs(1));
        stop.stop();
        assert!(!worker.join().expect("join"));
        // Backoff (50 ms doubling to 200 ms, with jitter) allows a handful of attempts a
        // second, not a storm, and the batch is kept for when the host is enrolled again.
        let attempts = server.requests().len();
        assert!((2..40).contains(&attempts), "{attempts} attempts");
        assert_eq!(lock(&buf).pending_records(), 5);
    }

    #[test]
    fn permanent_rejection_drops_the_batch_and_counts_it() {
        let server = Server::start(vec![Some((400, vec![], r#"{"error":"bad"}"#.into()))]);
        let dir = TempDir::new("ship-400");
        let buf = filled(&dir, 0..4);
        let mut s = shipper(&server.url, 100);
        assert!(s.ship_once(&buf, &Stop::new()).expect("ship"));
        assert_eq!(lock(&buf).pending_records(), 0);
        assert_eq!(
            s.metrics
                .rejected_events
                .load(std::sync::atomic::Ordering::Relaxed),
            4
        );
    }

    /// Something in front of the server may not like one event. It must not hold up the others, and
    /// must not cost more than that event.
    #[test]
    fn an_event_that_is_always_refused_does_not_hold_up_the_others() {
        for body in ["<html>refused</html>", ""] {
            for status in [400, 403] {
                let server = Server::with_handler(move |req| {
                    if req.lines.iter().any(|l| l == &records(5..6)[0]) {
                        plain(status, body)
                    } else {
                        ok_reply(req.lines.len())
                    }
                });
                let dir = TempDir::new("ship-poison");
                let buf = filled(&dir, 0..12);
                let mut s = shipper(&server.url, 100);
                while lock(&buf).pending_records() > 0 {
                    s.ship_once(&buf, &Stop::new()).expect("ship");
                }
                let mut stored: Vec<String> = server
                    .requests()
                    .iter()
                    .filter(|r| !r.headers["x-wedgetail-batch-id"].ends_with("-next"))
                    .filter(|r| !r.lines.contains(&records(5..6)[0]))
                    .flat_map(|r| r.lines.clone())
                    .collect();
                stored.sort_by_key(|l| l.len() * 1000 + usize::from(l.as_bytes()[l.len() - 2]));
                let want: Vec<String> = records(0..12)
                    .into_iter()
                    .filter(|l| l != &records(5..6)[0])
                    .collect();
                assert_eq!(stored, want, "HTTP {status}");
                assert_eq!(
                    s.metrics
                        .rejected_events
                        .load(std::sync::atomic::Ordering::Relaxed),
                    1
                );
            }
        }
    }

    /// As when one of two proxies is broken.
    #[test]
    fn nothing_is_dropped_when_requests_are_refused_at_random() {
        let rng = Mutex::new(fastrand::Rng::with_seed(5));
        let server = Server::with_handler(move |req| {
            if rng.lock().expect("rng").bool() {
                plain(400, "<html>Bad gateway configuration</html>")
            } else {
                ok_reply(req.lines.len())
            }
        });
        let dir = TempDir::new("ship-refuses-some");
        let buf = filled(&dir, 0..600);
        // Small batches, so that single events are often refused several times.
        let mut s = shipper(&server.url, 2);
        s.backoff = Backoff::new(Duration::ZERO, Duration::ZERO);
        s.rate = RateLimiter::new(1_000_000);
        while lock(&buf).pending_records() > 0 {
            s.ship_once(&buf, &Stop::new()).expect("ship");
        }
        let count = |c: &std::sync::atomic::AtomicU64| c.load(std::sync::atomic::Ordering::Relaxed);
        assert_eq!(count(&s.metrics.rejected_events), 0);
        assert_eq!(count(&s.metrics.sent_events), 600);
        let tried = server.requests();
        let next = |r: &&Request| r.headers["x-wedgetail-batch-id"].ends_with("-next");
        assert!(
            tried.iter().filter(next).count() > 10,
            "not put to the test"
        );
    }

    /// If everything is refused, it is not the events. However long that lasts, none is dropped.
    #[test]
    fn nothing_is_dropped_while_something_refuses_everything() {
        let open = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let server = {
            let open = Arc::clone(&open);
            Server::with_handler(move |req| {
                if open.load(std::sync::atomic::Ordering::Relaxed) {
                    ok_reply(req.lines.len())
                } else {
                    plain(400, "<html>Bad gateway configuration</html>")
                }
            })
        };
        let dir = TempDir::new("ship-refuses-all");
        let buf = filled(&dir, 0..8);
        let mut s = shipper(&server.url, 100);
        for _ in 0..6 {
            assert!(!s.ship_once(&buf, &Stop::new()).expect("ship"));
            assert_eq!(lock(&buf).pending_records(), 8);
        }
        let refused = server.requests().len();
        assert!(refused > 20, "{refused}");
        // Also after a restart in the middle of it.
        drop(buf);
        let buf = Mutex::new(DiskBuffer::open(&dir.0, 16 << 20).expect("reopen"));
        let mut s = shipper(&server.url, 100);
        assert!(!s.ship_once(&buf, &Stop::new()).expect("ship"));
        open.store(true, std::sync::atomic::Ordering::Relaxed);
        while s.ship_once(&buf, &Stop::new()).expect("ship") {}
        assert_eq!(lock(&buf).pending_records(), 0);
        let count = |c: &std::sync::atomic::AtomicU64| c.load(std::sync::atomic::Ordering::Relaxed);
        assert_eq!(count(&s.metrics.rejected_events), 0);
        assert_eq!(count(&s.metrics.sent_events), 8);
    }

    /// A firewall, a gateway or a proxy between here and the server may refuse a request itself.
    #[test]
    fn a_rejection_that_is_not_from_the_ingest_api_keeps_the_events() {
        let page = "<html><h1>400 Bad Request</h1></html>";
        let dir = TempDir::new("ship-foreign-400");
        let buf = filled(&dir, 0..5);
        let server = Server::start(vec![
            plain(400, page),
            Some((407, vec![], "{}".into())),
            plain(451, ""),
        ]);
        let mut s = shipper(&server.url, 10);
        while s.ship_once(&buf, &Stop::new()).expect("ship") {}
        let requests = server.requests();
        assert_eq!(requests.len(), 4);
        assert_eq!(requests[3].lines, records(0..5));
        assert_eq!(
            s.metrics
                .rejected_events
                .load(std::sync::atomic::Ordering::Relaxed),
            0
        );
        assert_eq!(
            s.metrics
                .sent_events
                .load(std::sync::atomic::Ordering::Relaxed),
            5
        );
    }

    /// A proxy's block page or the wrong site can answer 200 too: only the ingest API's own
    /// reply may remove events from the buffer.
    #[test]
    fn a_success_from_something_else_does_not_drop_the_batch() {
        let html = |body: &str| {
            Some((
                200,
                vec![("Content-Type".into(), "text/html".into())],
                body.into(),
            ))
        };
        let server = Server::start(vec![html("<html>Blocked by policy</html>"), html("")]);
        let dir = TempDir::new("ship-html");
        let buf = filled(&dir, 0..4);
        let mut s = shipper(&server.url, 100);
        assert!(s.ship_once(&buf, &Stop::new()).expect("ship"));
        let reqs = server.requests();
        assert_eq!(reqs.len(), 3, "retried until the ingest API answered");
        assert_eq!(reqs[2].lines, records(0..4));
        assert_eq!(
            reqs[0].headers["x-wedgetail-batch-id"],
            reqs[2].headers["x-wedgetail-batch-id"]
        );
        assert_eq!(lock(&buf).pending_records(), 0);
    }

    fn plain(status: u16, body: &str) -> Reply {
        let headers = vec![("Content-Type".into(), "text/plain".into())];
        Some((status, headers, body.into()))
    }

    /// A server that answers an accepted batch with an empty 200 must not be sent the same one
    /// for ever. It is asked again first, in case the reply was not the ingest API's.
    #[test]
    fn an_empty_success_is_accepted_after_asking_again() {
        for status in [200, 204] {
            let server = Server::with_handler(move |_| plain(status, ""));
            let dir = TempDir::new("ship-empty");
            let buf = filled(&dir, 0..6);
            let mut s = shipper(&server.url, 2);
            let stop = Stop::new();
            let timer = {
                let stop = stop.clone();
                thread::spawn(move || {
                    let done = stop.wait(Duration::from_secs(10));
                    stop.stop();
                    !done
                })
            };
            while s.ship_once(&buf, &stop).expect("ship") {}
            stop.stop();
            assert!(
                !timer.join().expect("join"),
                "still sending the first batch after 10 s"
            );
            assert_eq!(lock(&buf).pending_records(), 0);
            // The first batch three times under one id, then each once.
            let reqs = server.requests();
            let ids: Vec<&str> = reqs
                .iter()
                .map(|r| r.headers["x-wedgetail-batch-id"].as_str())
                .collect();
            assert_eq!(ids.len(), 5, "{ids:?}");
            assert!(ids[0] == ids[1] && ids[1] == ids[2] && ids[2] != ids[3]);
            // Delivered, but not without a word.
            let shown = s.metrics.last_ship.lock().expect("lock").clone();
            assert!(shown.last_success.is_some());
            let note = shown.last_error.expect("note");
            assert!(note.contains("empty reply"), "{note}");
        }
    }

    /// Only empty replies in a row count, and a reply that was cut off is not an empty one.
    #[test]
    fn other_replies_start_the_count_of_empty_ones_again() {
        let cut_off = || {
            Some((
                200,
                vec![
                    ("Content-Type".into(), "text/plain".into()),
                    ("Content-Length".into(), "500".into()),
                ],
                String::new(),
            ))
        };
        let script = vec![
            plain(200, ""),
            plain(200, ""),
            plain(200, "<html>Blocked by policy</html>"),
            plain(200, ""),
            plain(200, ""),
            cut_off(),
            cut_off(),
            cut_off(),
            plain(200, ""),
            plain(503, ""),
            ok_reply(4),
        ];
        let expected = script.len();
        let server = Server::start(script);
        let dir = TempDir::new("ship-empty-reset");
        let buf = filled(&dir, 0..4);
        let mut s = shipper(&server.url, 100);
        assert!(s.ship_once(&buf, &Stop::new()).expect("ship"));
        assert_eq!(server.requests().len(), expected);
        assert_eq!(lock(&buf).pending_records(), 0);
        assert_eq!(s.metrics.last_ship.lock().expect("lock").last_error, None);
    }

    /// The ingest API took the batch, whatever the length of its list of bad records.
    #[test]
    fn a_reply_too_long_to_read_still_accepts_the_batch() {
        let errors = vec![r#"{"index":1,"reason":"bad"}"#; 5_000].join(",");
        let server = Server::start(vec![Some((
            200,
            vec![],
            format!(r#"{{"accepted":0,"skipped":4,"errors":[{errors}]}}"#),
        ))]);
        let dir = TempDir::new("ship-long-reply");
        let buf = filled(&dir, 0..4);
        let mut s = shipper(&server.url, 100);
        assert!(s.ship_once(&buf, &Stop::new()).expect("ship"));
        assert_eq!(server.requests().len(), 1);
        assert_eq!(lock(&buf).pending_records(), 0);
    }

    #[test]
    fn splits_on_413() {
        let server = Server::start(vec![Some((
            413,
            vec![],
            r#"{"error":"too large","limit":1048576}"#.into(),
        ))]);
        let dir = TempDir::new("ship-413");
        let buf = filled(&dir, 0..10);
        let mut s = shipper(&server.url, 100);
        assert!(s.ship_once(&buf, &Stop::new()).expect("ship"));
        assert!(s.ship_once(&buf, &Stop::new()).expect("ship"));
        let reqs = server.requests();
        assert_eq!(
            reqs.iter().map(|r| r.lines.len()).collect::<Vec<_>>(),
            [10, 5, 5]
        );
        assert_ne!(
            reqs[0].headers["x-wedgetail-batch-id"],
            reqs[1].headers["x-wedgetail-batch-id"]
        );
        assert_eq!(lock(&buf).pending_records(), 0);
    }

    /// Events that hardly compress: once that is known, only what fits is read and compressed.
    #[test]
    fn a_batch_is_not_much_larger_than_what_fits() {
        let dir = TempDir::new("fit");
        let mut rng = fastrand::Rng::with_seed(1);
        let mut line = |len: usize, varied: bool| -> Vec<u8> {
            let of = |_| if varied { rng.alphanumeric() } else { 'x' };
            (0..len).map(of).collect::<String>().into_bytes()
        };
        let mut buf = DiskBuffer::open(&dir.0, 64 << 20).expect("open");
        for varied in [true, false] {
            let lines: Vec<Vec<u8>> = (0..3000).map(|_| line(1000, varied)).collect();
            buf.append(&lines).expect("append");
        }
        let buffer = Arc::new(Mutex::new(buf));
        let server = Server::start(vec![]);
        let mut s = shipper(&server.url, 5000);
        s.opts.limits.max_compressed_bytes = 100 << 10;
        s.opts.limits.max_uncompressed_bytes = 2 << 20;
        s.rate = RateLimiter::new(1000);
        assert_eq!(s.likely_fit, usize::MAX);
        let stop = Stop::new();
        s.ship_once(&buffer, &stop).expect("ship");
        // Three quarters of the size is left, so this is what fits, less a margin.
        assert!(
            (100 << 10..130 << 10).contains(&s.likely_fit),
            "{}",
            s.likely_fit
        );
        let mut biggest = 0;
        while s.ship_once(&buffer, &stop).expect("ship") {
            biggest = biggest.max(s.likely_fit);
        }
        assert_eq!(lock(&buffer).pending_records(), 0);
        let requests = server.requests();
        let sent: usize = requests.iter().map(|r| r.lines.len()).sum();
        assert_eq!(sent, 6000);
        assert!(requests.len() < 45, "{} requests", requests.len());
        // And more again once they compress well.
        let last = requests.iter().map(|r| r.body.len()).max();
        assert!(last > Some(1 << 20), "{last:?}");
        assert!(biggest > 1 << 20, "{biggest}");
    }

    #[test]
    fn splits_at_record_limit_into_separate_requests() {
        let server = Server::start(vec![]);
        let dir = TempDir::new("ship-split");
        let buf = filled(&dir, 0..25);
        let mut s = shipper(&server.url, 10);
        while s.ship_once(&buf, &Stop::new()).expect("ship") {}
        let sizes: Vec<usize> = server.requests().iter().map(|r| r.lines.len()).collect();
        assert_eq!(sizes, [10, 10, 5]);
    }

    #[test]
    fn waits_for_flush_interval_before_sending_a_partial_batch() {
        let server = Server::start(vec![]);
        let dir = TempDir::new("ship-flush");
        let buf = filled(&dir, 0..3);
        let mut s = shipper(&server.url, 100);
        s.opts.flush_interval = Duration::from_millis(300);
        assert!(!s.ship_once(&buf, &Stop::new()).expect("ship"));
        assert!(server.requests().is_empty());
        thread::sleep(Duration::from_millis(350));
        assert!(s.ship_once(&buf, &Stop::new()).expect("ship"));
        assert_eq!(server.requests().len(), 1);
    }

    #[test]
    fn a_batch_on_its_way_is_sent_again_whole_after_the_limit_is_lowered() {
        let dir = TempDir::new("ship-lowered");
        let buffer = filled(&dir, 0..10);
        // It arrives, but the agent stops before it gets to know.
        let stop = Stop::new();
        let server = {
            let stop = stop.clone();
            Server::with_handler(move |_| {
                stop.stop();
                None
            })
        };
        let _ = shipper(&server.url, 10).ship_once(&buffer, &stop);
        let first = server.requests()[0].clone();
        assert_eq!(first.lines.len(), 10);

        let server = Server::start(vec![]);
        assert!(
            shipper(&server.url, 4)
                .ship_once(&buffer, &Stop::new())
                .expect("ship")
        );
        let again = server.requests()[0].clone();
        let id = |r: &Request| r.headers["x-wedgetail-batch-id"].clone();
        assert_eq!((id(&again), &again.lines), (id(&first), &first.lines));
        assert_eq!(lock(&buffer).pending_records(), 0);
    }

    #[test]
    fn kill_mid_batch_then_restart_resends_only_the_unacked_batch() {
        // First process: the server reads the request but the process dies before any reply.
        let first = Server::start(vec![None, None, None, None, None, None]);
        let dir = TempDir::new("ship-kill");
        let buf = filled(&dir, 0..25);
        let stop = Stop::new();
        let worker = {
            let buf = Arc::clone(&buf);
            let stop = stop.clone();
            let url = first.url.clone();
            thread::spawn(move || {
                let mut s = shipper(&url, 10);
                s.ship_once(&buf, &stop).expect("ship")
            })
        };
        while first.requests().is_empty() {
            thread::sleep(Duration::from_millis(10));
        }
        stop.stop();
        assert!(!worker.join().expect("join"), "stopped before an ack");
        let unacked = first.requests()[0].clone();
        assert_eq!(unacked.lines, records(0..10));
        drop(buf); // no clean shutdown

        // Restart: a new buffer and shipper on the same directory.
        let second = Server::start(vec![]);
        let buf = Arc::new(Mutex::new(
            DiskBuffer::open(&dir.0, 16 << 20).expect("reopen"),
        ));
        let mut s = shipper(&second.url, 10);
        while s.ship_once(&buf, &Stop::new()).expect("ship") {}
        let reqs = second.requests();
        assert_eq!(
            reqs[0].headers["x-wedgetail-batch-id"],
            unacked.headers["x-wedgetail-batch-id"]
        );
        assert_eq!(reqs[0].lines, unacked.lines);
        let all: Vec<String> = reqs.iter().flat_map(|r| r.lines.clone()).collect();
        assert_eq!(
            all,
            records(0..25),
            "every record exactly once after the restart"
        );
    }

    #[test]
    fn a_segment_that_cannot_be_read_is_given_up_and_the_rest_is_sent() {
        let server = Server::start(vec![]);
        for (gone, failures) in [(true, 0), (false, UNREADABLE_TRIES - 1)] {
            let dir = TempDir::new("ship-unreadable");
            let mut buf = DiskBuffer::open(&dir.0, 1 << 20).expect("open");
            let event =
                |c: &str| format!("{{\"v\":1,\"s\":\"{}\"}}", c.repeat(40_000)).into_bytes();
            buf.append(&[event("a"), event("b")]).expect("append");
            let first = dir.0.join("0000000000000000.seg");
            std::fs::remove_file(&first).expect("remove");
            if !gone {
                std::fs::create_dir(&first).expect("mkdir");
            }
            let buf = Mutex::new(buf);
            let mut s = shipper(&server.url, 10);
            for _ in 0..failures {
                assert!(s.ship_once(&buf, &Stop::new()).is_err());
                assert_eq!(lock(&buf).pending_records(), 2);
            }
            assert!(s.ship_once(&buf, &Stop::new()).expect("given up"));
            assert!(s.ship_once(&buf, &Stop::new()).expect("sent"));
            assert_eq!(lock(&buf).pending_records(), 0);
            let sent = server.requests().last().expect("request").lines.concat();
            assert!(sent.contains("bbb") && !sent.contains("aaa"));
        }
    }

    #[test]
    fn not_enrolled_keeps_buffering() {
        let server = Server::start(vec![]);
        let dir = TempDir::new("ship-noenrol");
        let buf = filled(&dir, 0..2);
        let mut opts = ShipperOptions::new(&server.url);
        opts.flush_interval = Duration::ZERO;
        let mut s = Shipper::new(
            opts,
            Arc::new(StaticCredential(None)),
            Arc::new(Metrics::default()),
        )
        .expect("shipper");
        let stop = Stop::new();
        let stopper = stop.clone();
        let t = thread::spawn(move || {
            thread::sleep(Duration::from_millis(200));
            stopper.stop();
        });
        assert!(!s.ship_once(&buf, &stop).expect("ship"));
        t.join().expect("join");
        assert!(server.requests().is_empty());
        assert_eq!(lock(&buf).pending_records(), 2);
    }

    #[test]
    fn tls_is_1_2_or_1_3_only() {
        // The client's rustls build offers these versions and nothing older.
        for v in rustls::ALL_VERSIONS {
            assert!(
                matches!(
                    v.version,
                    rustls::ProtocolVersion::TLSv1_2 | rustls::ProtocolVersion::TLSv1_3
                ),
                "{:?}",
                v.version
            );
        }
        assert!(http_agent("https://ingest.example.com", None).is_ok());
        assert!(http_agent("ftp://ingest.example.com", None).is_err());
    }

    #[test]
    fn scheme_and_status_classification() {
        assert!(check_scheme("http://ingest.example.com", false).is_err());
        assert!(check_scheme("ftp://ingest.example.com", true).is_err());
        assert!(check_scheme("https://ingest.example.com", false).is_ok());
        assert!(matches!(
            classify(200, None, false, r#"{"accepted":3}"#),
            Outcome::Accepted(Accepted { accepted: 3, .. })
        ));
        assert!(matches!(
            classify(200, None, true, "not json"),
            Outcome::Accepted(_)
        ));
        assert!(matches!(classify(200, None, false, " \n"), Outcome::Empty));
        for body in ["OK", "<html></html>"] {
            assert!(matches!(
                classify(200, None, false, body),
                Outcome::Retry { .. }
            ));
        }
        assert!(
            matches!(classify(429, Some("7"), true, ""), Outcome::Retry { after: Some(d), .. } if d == Duration::from_secs(7))
        );
        assert!(matches!(
            classify(503, Some("soon"), true, ""),
            Outcome::Retry { after: None, .. }
        ));
        assert!(matches!(
            classify(401, None, true, ""),
            Outcome::Retry { .. }
        ));
        assert!(matches!(
            classify(302, None, true, ""),
            Outcome::Retry { .. }
        ));
        assert!(matches!(classify(413, None, true, ""), Outcome::TooLarge));
        assert!(matches!(
            classify(400, None, true, ""),
            Outcome::Rejected(_)
        ));
        assert!(matches!(
            classify(415, None, true, ""),
            Outcome::Rejected(_)
        ));
        // By its body, if the reply does not say that it is JSON.
        assert!(matches!(
            classify(400, None, false, r#"{"error":"bad"}"#),
            Outcome::Rejected(_)
        ));
        match classify(400, None, true, "bad\nforged\x1b[31m") {
            Outcome::Rejected(reason) => {
                assert!(
                    !reason.contains('\n') && !reason.contains('\x1b'),
                    "{reason}"
                );
                assert_eq!(reason, "HTTP 400: bad forged[31m");
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn shipper_advances_past_corrupt_buffer_record_without_stalling() {
        let server = Server::start(vec![]);
        let dir = TempDir::new("ship-corrupt");
        let buf = filled(&dir, 0..1);
        // Flip a byte in the only buffered record so CRC verification fails.
        let seg = dir.0.join("0000000000000000.seg");
        let mut data = std::fs::read(&seg).expect("read");
        let last = data.len() - 1;
        data[last] ^= 0xff;
        std::fs::write(&seg, &data).expect("corrupt");

        let mut s = shipper(&server.url, 100);
        // First pass advances past the corrupt record; second pass sees an empty buffer.
        assert!(s.ship_once(&buf, &Stop::new()).expect("skip corrupt"));
        assert_eq!(lock(&buf).pending_records(), 0);
        assert!(!s.ship_once(&buf, &Stop::new()).expect("empty"));
        assert!(server.requests().is_empty());

        // Subsequent healthy records still ship normally.
        lock(&buf).append(&records(1..3)).expect("append");
        assert!(s.ship_once(&buf, &Stop::new()).expect("ship valid"));
        assert_eq!(server.requests().len(), 1);
        assert_eq!(server.requests()[0].lines, records(1..3));
    }

    #[test]
    fn unreadable_credential_keeps_buffering_deduplicates_errors_and_recovers() {
        #[derive(Debug)]
        struct FlakyCred(Mutex<Option<String>>);

        impl CredentialProvider for FlakyCred {
            fn credential(&self) -> Result<Option<Secret>, String> {
                match self.0.lock().expect("lock").as_ref() {
                    Some(err) => Err(err.clone()),
                    None => Ok(Some(Secret::new(CRED.into()))),
                }
            }
        }

        let server = Server::start(vec![]);
        let dir = TempDir::new("ship-cred-err");
        let buf = filled(&dir, 0..2);
        let cred = Arc::new(FlakyCred(Mutex::new(Some("permission denied".into()))));
        let metrics = Arc::new(Metrics::default());
        let mut opts = ShipperOptions::new(&server.url);
        opts.flush_interval = Duration::ZERO;
        let mut s = Shipper::new(opts, cred.clone(), Arc::clone(&metrics)).expect("shipper");

        assert!(!s.ship_once(&buf, &Stop::new()).expect("first err"));
        assert_eq!(
            s.last_credential_error.as_deref(),
            Some("permission denied")
        );
        assert!(!s.ship_once(&buf, &Stop::new()).expect("repeat err"));
        assert_eq!(
            metrics
                .last_ship
                .lock()
                .expect("lock")
                .last_error
                .as_deref(),
            Some("credential: permission denied")
        );
        assert!(server.requests().is_empty());
        assert_eq!(lock(&buf).pending_records(), 2);

        // Once the credential becomes readable, buffered events ship and the error clears.
        *cred.0.lock().expect("lock") = None;
        assert!(s.ship_once(&buf, &Stop::new()).expect("recover"));
        assert_eq!(s.last_credential_error, None);
        assert_eq!(metrics.last_ship.lock().expect("lock").last_error, None);
        assert_eq!(server.requests().len(), 1);
        assert_eq!(server.requests()[0].lines, records(0..2));
        assert_eq!(lock(&buf).pending_records(), 0);
    }

    #[test]
    fn flush_wait_and_unenrolled_skip_redundant_credential_and_segment_reads() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        #[derive(Debug)]
        struct CountingCred {
            reads: AtomicUsize,
            present: bool,
        }

        impl CredentialProvider for CountingCred {
            fn credential(&self) -> Result<Option<Secret>, String> {
                self.reads.fetch_add(1, Ordering::Relaxed);
                Ok(self.present.then(|| Secret::new(CRED.into())))
            }
        }

        // Part 1: waiting for flush_interval reads neither segment files nor credentials, and a
        // successful send reads the credential once rather than twice.
        let server = Server::start(vec![]);
        let dir = TempDir::new("ship-flush-reads");
        let buf = filled(&dir, 0..2);
        let cred = Arc::new(CountingCred {
            reads: AtomicUsize::new(0),
            present: true,
        });
        let mut opts = ShipperOptions::new(&server.url);
        opts.flush_interval = Duration::from_millis(250);
        let mut s =
            Shipper::new(opts, cred.clone(), Arc::new(Metrics::default())).expect("shipper");
        assert!(!s.ship_once(&buf, &Stop::new()).expect("wait 1"));
        assert!(!s.ship_once(&buf, &Stop::new()).expect("wait 2"));
        assert_eq!(cred.reads.load(Ordering::Relaxed), 0);
        thread::sleep(Duration::from_millis(300));
        assert!(s.ship_once(&buf, &Stop::new()).expect("flush"));
        assert_eq!(cred.reads.load(Ordering::Relaxed), 1);
        assert_eq!(server.requests().len(), 1);

        // Part 2: when not enrolled, ship_once does not open segment files from disk.
        let dir2 = TempDir::new("ship-noenrol-nodisk");
        {
            let _ = filled(&dir2, 0..2);
        }
        // Reopen so no writer holds the segment handle (required on Windows before replacing it).
        let buf2 = Arc::new(Mutex::new(
            DiskBuffer::open(&dir2.0, 16 << 20).expect("reopen"),
        ));
        let seg = dir2.0.join("0000000000000000.seg");
        std::fs::remove_file(&seg).expect("rm seg");
        std::fs::create_dir(&seg).expect("replace seg with dir so peek would fail");

        let no_cred = Arc::new(CountingCred {
            reads: AtomicUsize::new(0),
            present: false,
        });
        let metrics = Arc::new(Metrics::default());
        let mut opts = ShipperOptions::new(&server.url);
        opts.flush_interval = Duration::ZERO;
        let mut s = Shipper::new(opts, no_cred.clone(), Arc::clone(&metrics)).expect("shipper");
        assert!(!s.ship_once(&buf2, &Stop::new()).expect("no disk read"));
        assert_eq!(no_cred.reads.load(Ordering::Relaxed), 1);
        assert!(s.credential_unavailable());
        assert_eq!(
            metrics
                .last_ship
                .lock()
                .expect("lock")
                .last_error
                .as_deref(),
            Some("not enrolled")
        );
    }
}
