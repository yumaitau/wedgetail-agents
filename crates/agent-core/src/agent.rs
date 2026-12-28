//! The runtime: collector threads feed a writer that runs the [`Processor`] hook, writes to
//! the disk buffer and saves checkpoints; a shipper thread drains the buffer; the writer also
//! emits the heartbeat.
//!
//! ```text
//! collector threads ──batches──▶ writer (processor → buffer.append+fsync → checkpoint) ──▶ disk
//!                                  │ every interval: heartbeat event + status.json
//! shipper thread ◀── peek/begin/ack ── disk buffer ──▶ POST /v1/agent/events
//! ```

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{File, TryLockError};
use std::path::Path;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use agent_collectors::{Batch, Checkpoint, Collector, CollectorEnv, RawEvent};
use agent_config::{AgentConfig, presets};

use crate::backoff::Backoff;
use crate::batch::BatchLimits;
use crate::buffer::{DiskBuffer, write_atomic};
use crate::checkpoints::CheckpointStore;
use crate::credential::{CredentialProvider, CredentialStore};
use crate::enrolment::{RotationOptions, Rotator};
use crate::host::HostInfo;
use crate::processor::{Processor, Verdict};
use crate::rules::RuleProcessor;
use crate::shipper::{Shipper, ShipperOptions};
use crate::stop::Stop;
use crate::telemetry::{self, BufferStats, Metrics};

/// Most events a collector returns per poll.
const POLL_MAX_EVENTS: usize = 1000;
const POLL_WAIT: Duration = Duration::from_secs(1);
/// Batches queued between collectors and the writer.
const QUEUE_BATCHES: usize = 16;
/// Least time between two writes to the disk buffer. Each makes the disk write several times over, so
/// what comes in between, from whichever collector, goes with the next.
const WRITE_INTERVAL: Duration = Duration::from_millis(200);
/// Bytes of events after which a write does not wait for more. A part of the smallest buffer.
const WRITE_BYTES: usize = 2 * 1024 * 1024;
/// How often `status.json` is refreshed for `wedgetail-agent status`.
const STATUS_INTERVAL: Duration = Duration::from_secs(5);
/// Longest wait at a stop or reload for a request in progress. Within the 30 seconds systemd
/// and the Windows service manager allow, unlike the request's own timeout.
const SHIPPER_STOP_WAIT: Duration = Duration::from_secs(10);
/// Longest wait between attempts to write a batch the disk buffer would not take.
const APPEND_RETRY_MAX: Duration = Duration::from_secs(30);

#[derive(Debug)]
pub struct AgentError(pub String);

impl fmt::Display for AgentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for AgentError {}

struct Message {
    collector: usize,
    batch: Batch,
}

/// Processed batches the disk buffer does not hold yet.
#[derive(Default)]
struct Unwritten {
    lines: Vec<Vec<u8>>,
    bytes: usize,
    /// The collectors they came from, each with its latest checkpoint.
    collectors: BTreeMap<usize, Option<Checkpoint>>,
}

impl Unwritten {
    fn add(&mut self, collector: usize, lines: Vec<Vec<u8>>, checkpoint: Option<Checkpoint>) {
        self.bytes += lines.iter().map(Vec::len).sum::<usize>();
        self.lines.extend(lines);
        let latest = self.collectors.entry(collector).or_default();
        if checkpoint.is_some() {
            *latest = checkpoint;
        }
    }
}

/// What comes from the collectors until `until`, or until there is enough of it. What has come by now
/// is taken in any case. `None` if they have all ended.
fn gather(
    rx: &Receiver<Message>,
    until: Instant,
    mut process: impl FnMut(Vec<RawEvent>) -> Vec<Vec<u8>>,
) -> Option<Unwritten> {
    let mut gathered = Unwritten::default();
    let mut wait = Duration::from_secs(1);
    loop {
        match rx.recv_timeout(wait) {
            Ok(Message { collector, batch }) => {
                gathered.add(collector, process(batch.events), batch.checkpoint);
            }
            Err(RecvTimeoutError::Timeout) => return Some(gathered),
            // What was gathered comes first.
            Err(RecvTimeoutError::Disconnected) => {
                return (!gathered.collectors.is_empty()).then_some(gathered);
            }
        }
        if gathered.bytes >= WRITE_BYTES {
            return Some(gathered);
        }
        wait = until.saturating_duration_since(Instant::now());
    }
}

/// A configured agent, ready to [`run`](Agent::run).
pub struct Agent {
    config: AgentConfig,
    collectors: Vec<Box<dyn Collector>>,
    processor: Box<dyn Processor>,
    credential: Arc<dyn CredentialProvider>,
    /// Reads the host facts; called for every heartbeat, as addresses and names change.
    host: fn() -> HostInfo,
    presets: Vec<String>,
    shipper_options: ShipperOptions,
    rotation: Option<(Arc<dyn CredentialStore>, RotationOptions)>,
}

impl fmt::Debug for Agent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Agent")
            .field("collectors", &self.collectors.len())
            .finish_non_exhaustive()
    }
}

impl Agent {
    /// Build the collectors for every enabled rule, and the rule pipeline (filters, sampling,
    /// rate limits, redaction, parsers) as the processor. Fails if a rule's type is not
    /// supported on this OS.
    pub fn new(
        config: AgentConfig,
        credential: Arc<dyn CredentialProvider>,
    ) -> Result<Self, AgentError> {
        let env = CollectorEnv::for_config(&config);
        let mut collectors = Vec::new();
        for rule in config.rules.iter().filter(|r| r.enabled) {
            collectors.push(agent_collectors::from_rule(rule, &env).map_err(|e| AgentError(e.0))?);
        }
        let processor = RuleProcessor::new(&config.rules).map_err(AgentError)?;
        let presets = config.presets.clone();
        let mut shipper_options = ShipperOptions::new(config.endpoint_base());
        shipper_options.limits = BatchLimits::from(&config.limits);
        shipper_options.proxy.clone_from(&config.proxy);
        shipper_options.max_requests_per_minute = config.limits.max_requests_per_minute;
        Ok(Self {
            config,
            collectors,
            processor: Box::new(processor),
            credential,
            host: HostInfo::detect,
            presets,
            shipper_options,
            rotation: None,
        })
    }

    /// Rotate the host credential in `store` in the background when it is due (see
    /// [`Rotator`]). `store` should be the same store the agent reads its credential from.
    pub fn with_rotation(
        mut self,
        store: Arc<dyn CredentialStore>,
        options: RotationOptions,
    ) -> Self {
        self.rotation = Some((store, options));
        self
    }

    /// Replace the rule pipeline that runs before events reach the disk buffer (tests, custom
    /// pipelines). The replacement is then responsible for redaction.
    pub fn with_processor(mut self, processor: Box<dyn Processor>) -> Self {
        self.processor = processor;
        self
    }

    /// Add a collector that is not built from a config rule.
    pub fn with_collector(mut self, collector: Box<dyn Collector>) -> Self {
        self.collectors.push(collector);
        self
    }

    /// Preset names reported in the heartbeat.
    pub fn with_presets(mut self, presets: Vec<String>) -> Self {
        self.presets = presets;
        self
    }

    /// Override shipping options (tests, tuning).
    pub fn with_shipper_options(mut self, options: ShipperOptions) -> Self {
        self.shipper_options = options;
        self
    }

    /// Run until `stop` is triggered. Everything durable is fsynced as it happens, so the
    /// process can also be killed at any point without losing acknowledged state.
    pub fn run(self, stop: Stop) -> Result<(), AgentError> {
        let Self {
            config,
            collectors,
            mut processor,
            credential,
            host: read_host,
            presets,
            shipper_options,
            rotation,
        } = self;
        let state_dir = config.state_dir.clone();
        // Held until this returns.
        let _lock = lock_state_dir(&state_dir)?;
        let mut host = read_host();
        let started = Instant::now();
        let io_err = |what: &str, e: std::io::Error| {
            AgentError(format!("{what} in {}: {e}", state_dir.display()))
        };

        let buffer = DiskBuffer::open(
            &state_dir.join("buffer"),
            config.buffer.max_mb * 1024 * 1024,
        )
        .map_err(|e| io_err("cannot open the disk buffer", e))?;
        let buffer = Arc::new(Mutex::new(buffer));
        let mut checkpoints =
            CheckpointStore::open(&state_dir).map_err(|e| io_err("cannot open checkpoints", e))?;
        // Preset rules that this host does not use now. Another variant reads the same messages from
        // somewhere else meanwhile, so if the host uses one of these again it starts anew: from
        // where it was, it would send all of them a second time.
        let unused = |id: &str| {
            presets::has_rule_check(id) && config.rules.iter().any(|r| r.id == id && !r.enabled)
        };
        if let Err(e) = checkpoints.forget(unused) {
            log::warn!("cannot save checkpoints: {e}");
        }
        let metrics = Arc::new(Metrics::default());

        let rotator = match rotation {
            Some((store, mut options)) => {
                options.proxy.clone_from(&shipper_options.proxy);
                Some(
                    Rotator::new(&shipper_options.endpoint, store, &state_dir, options)
                        .map_err(AgentError)?,
                )
            }
            None => None,
        };
        let shipper =
            Shipper::new(shipper_options, credential, Arc::clone(&metrics)).map_err(AgentError)?;
        let shipper_thread = {
            let buffer = Arc::clone(&buffer);
            let stop = stop.clone();
            thread::Builder::new()
                .name("shipper".into())
                .spawn(move || shipper.run(buffer, stop))
                .map_err(|e| AgentError(format!("cannot start the shipper: {e}")))?
        };
        let rotation_thread = match rotator {
            Some(rotator) => {
                let stop_for_rotation = stop.clone();
                match thread::Builder::new()
                    .name("rotation".into())
                    .spawn(move || rotator.run(stop_for_rotation))
                {
                    Ok(handle) => Some(handle),
                    Err(e) => {
                        stop.stop();
                        let _ = shipper_thread.join();
                        return Err(AgentError(format!("cannot start rotation: {e}")));
                    }
                }
            }
            None => None,
        };

        let (tx, rx) = mpsc::sync_channel::<Message>(QUEUE_BATCHES);
        let mut rule_ids = Vec::new();
        let mut collector_threads = Vec::new();
        for collector in collectors {
            let idx = metrics.register_collector(collector.rule_id());
            let rule_id = collector.rule_id().to_owned();
            let checkpoint = checkpoints.get(&rule_id);
            let (tx_clone, metrics_clone, stop_clone) =
                (tx.clone(), Arc::clone(&metrics), stop.clone());
            match thread::Builder::new()
                .name(format!("collector-{rule_id}"))
                .spawn(move || {
                    collect(
                        collector,
                        idx,
                        checkpoint,
                        &tx_clone,
                        &metrics_clone,
                        &stop_clone,
                    )
                }) {
                Ok(handle) => {
                    rule_ids.push(rule_id);
                    collector_threads.push(handle);
                }
                Err(e) => {
                    stop.stop();
                    drop(tx);
                    drop(rx);
                    for handle in collector_threads {
                        let _ = handle.join();
                    }
                    let _ = shipper_thread.join();
                    if let Some(handle) = rotation_thread {
                        let _ = handle.join();
                    }
                    return Err(AgentError(format!("cannot start a collector: {e}")));
                }
            }
        }
        drop(tx);
        log::info!(
            "agent {} started with {} collectors",
            telemetry::AGENT_VERSION,
            rule_ids.len()
        );

        let max_event_bytes = usize::try_from(config.limits.max_event_bytes).unwrap_or(usize::MAX);
        let interval = Duration::from_secs(config.heartbeat.interval_s);
        let mut next_heartbeat = Instant::now();
        let mut next_status = Instant::now();
        let mut collectors_done = false;
        // A batch the disk buffer would not take (disk full, I/O error) is kept and tried again.
        // Nothing more is received meanwhile, so the queue fills and the collectors wait, leaving
        // new events in their sources.
        let mut unwritten: Option<Unwritten> = None;
        let mut append_backoff = Backoff::new(Duration::from_secs(1), APPEND_RETRY_MAX);
        let mut next_append = Instant::now();
        let mut next_write = Instant::now();
        // A batch given up on at shutdown stops its collector's persisted checkpoint, so later
        // (including checkpoint-only) batches cannot skip the unbuffered events on restart.
        let mut append_failed = vec![false; rule_ids.len()];
        loop {
            if !stop.is_stopped() {
                let now = Instant::now();
                if now >= next_heartbeat {
                    host = read_host();
                    let fields = snapshot(&buffer, &metrics, &host, started, &presets);
                    let line = telemetry::heartbeat_event(fields).to_wire_line();
                    if let Err(e) = buffer
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .append(&[line])
                    {
                        log::error!("cannot buffer the heartbeat: {e}");
                    }
                    next_heartbeat = now + interval;
                }
                if now >= next_status {
                    let fields = snapshot(&buffer, &metrics, &host, started, &presets);
                    write_status(
                        &state_dir,
                        &telemetry::status_json_with_state(&fields, &metrics, "running"),
                    );
                    next_status = now + STATUS_INTERVAL;
                }
            }
            let retrying = unwritten.is_some();
            let pending = if let Some(pending) = unwritten.take() {
                let wait = next_append.saturating_duration_since(Instant::now());
                if !wait.is_zero() && !stop.wait(wait.min(Duration::from_secs(1))) {
                    unwritten = Some(pending);
                    continue;
                }
                pending
            } else if collectors_done {
                if stop.wait(Duration::from_secs(1)) {
                    break;
                }
                continue;
            } else {
                let process =
                    |events| process(events, processor.as_mut(), max_event_bytes, &metrics);
                match gather(&rx, next_write, process) {
                    Some(gathered) if gathered.collectors.is_empty() => continue,
                    Some(gathered) => gathered,
                    None => {
                        collectors_done = true;
                        continue;
                    }
                }
            };
            let appended = buffer
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .append(&pending.lines);
            match appended {
                Ok(()) => {
                    if retrying {
                        log::info!("the disk buffer can be written again; collection continues");
                        for &collector in pending.collectors.keys() {
                            metrics.collector_running(collector);
                        }
                        append_backoff.reset();
                    }
                    let latest = pending.collectors.into_iter();
                    let latest = latest.filter(|(collector, _)| !append_failed[*collector]);
                    let latest = latest.filter_map(|(collector, checkpoint)| {
                        Some((rule_ids[collector].clone(), checkpoint?))
                    });
                    if let Err(e) = checkpoints.save_all(latest.collect()) {
                        log::error!("cannot save checkpoints: {e}");
                    }
                    next_write = Instant::now() + WRITE_INTERVAL;
                }
                Err(e) if stop.is_stopped() => {
                    // Without the checkpoint these events are read again after a restart.
                    let mut without = Vec::new();
                    for &collector in pending.collectors.keys() {
                        append_failed[collector] = true;
                        without.push(rule_ids[collector].as_str());
                    }
                    log::error!(
                        "cannot write to the disk buffer: {e}; stopping without the last events of {}",
                        without.join(", ")
                    );
                }
                Err(e) => {
                    log::error!(
                        "cannot write to the disk buffer: {e}; collection waits until it can be written"
                    );
                    for &collector in pending.collectors.keys() {
                        metrics.collector_error(
                            collector,
                            &format!("cannot write to the disk buffer: {e}"),
                        );
                    }
                    next_append = Instant::now() + append_backoff.next_delay();
                    unwritten = Some(pending);
                }
            }
        }

        for (rule_id, handle) in rule_ids.iter().zip(collector_threads) {
            if handle.join().is_err() {
                log::error!("collector thread {rule_id} panicked");
            }
        }
        let deadline = Instant::now() + SHIPPER_STOP_WAIT;
        while !shipper_thread.is_finished() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(20));
        }
        if !shipper_thread.is_finished() {
            log::warn!("not waiting for the server any longer; the batch will be sent again");
            buffer
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .close();
        } else if shipper_thread.join().is_err() {
            log::error!("shipper thread panicked");
        }
        if let Some(handle) = rotation_thread
            && handle.join().is_err()
        {
            log::error!("rotation thread panicked");
        }
        let fields = snapshot(&buffer, &metrics, &host, started, &presets);
        write_status(
            &state_dir,
            &telemetry::status_json_with_state(&fields, &metrics, "stopped"),
        );
        log::info!("agent stopped");
        Ok(())
    }
}

/// Make sure that no other agent uses `dir`: both would write to the same buffer files and lose
/// events. The system lets go of the lock when the process ends, however it does.
fn lock_state_dir(dir: &Path) -> Result<File, AgentError> {
    let failed = |e: std::io::Error| AgentError(format!("cannot lock {}: {e}", dir.display()));
    std::fs::create_dir_all(dir).map_err(failed)?;
    // The directory itself, where that can be opened: a file left by an agent that was run by
    // hand as root could keep the service's account out.
    #[cfg(unix)]
    let file = File::open(dir).map_err(failed)?;
    #[cfg(not(unix))]
    let file = File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(dir.join("agent.lock"))
        .map_err(failed)?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(TryLockError::WouldBlock) => Err(AgentError(format!(
            "another agent is running with the state directory {}; stop it first, or see what it \
             does with: wedgetail-agent status",
            dir.display()
        ))),
        // Such as on a network file system.
        Err(TryLockError::Error(e)) => {
            log::warn!(
                "cannot lock {}: {e}; make sure that only one agent uses it",
                dir.display()
            );
            Ok(file)
        }
    }
}

/// Run the redaction/filter hook and serialise. Oversize events are cut to fit; one that cannot
/// be is dropped and counted.
fn process(
    events: Vec<RawEvent>,
    processor: &mut dyn Processor,
    max_event_bytes: usize,
    metrics: &Metrics,
) -> Vec<Vec<u8>> {
    let mut lines = Vec::with_capacity(events.len());
    for event in events {
        match processor.process(event) {
            Verdict::Keep(event) => match event.to_wire_line_within(max_event_bytes) {
                Some(line) => lines.push(line),
                None => Metrics::add(&metrics.dropped_oversize, 1),
            },
            Verdict::Filtered => {}
            Verdict::Sampled => Metrics::add(&metrics.dropped_sampled, 1),
            Verdict::RateLimited => Metrics::add(&metrics.dropped_rate_limited, 1),
        }
    }
    lines
}

/// Heartbeat fields for the current buffer and counters.
fn snapshot(
    buffer: &Mutex<DiskBuffer>,
    metrics: &Metrics,
    host: &HostInfo,
    started: Instant,
    presets: &[String],
) -> serde_json::Map<String, serde_json::Value> {
    let stats = {
        let buf = buffer.lock().unwrap_or_else(PoisonError::into_inner);
        metrics
            .dropped_buffer_full
            .store(buf.dropped_full(), std::sync::atomic::Ordering::Relaxed);
        BufferStats {
            bytes: buf.bytes(),
            events: buf.pending_records(),
        }
    };
    telemetry::heartbeat_fields(host, started, stats, metrics, presets)
}

fn write_status(dir: &Path, status: &serde_json::Value) {
    let bytes = serde_json::to_vec_pretty(status).unwrap_or_default();
    if let Err(e) = write_atomic(dir, telemetry::STATUS_FILE, &bytes) {
        log::warn!("cannot write {}: {e}", telemetry::STATUS_FILE);
    }
}

/// One collector's thread: start, poll, hand batches to the writer, restart with backoff on
/// errors.
fn collect(
    mut collector: Box<dyn Collector>,
    idx: usize,
    mut checkpoint: Option<Checkpoint>,
    tx: &SyncSender<Message>,
    metrics: &Metrics,
    stop: &Stop,
) {
    let mut backoff = Backoff::new(Duration::from_secs(1), Duration::from_secs(60));
    let mut running = false;
    let mut problem: Option<String> = None;
    while !stop.is_stopped() {
        if !running {
            match collector.start(checkpoint.clone()) {
                Ok(()) => {
                    running = true;
                    problem = None;
                    metrics.collector_running(idx);
                }
                Err(e) => {
                    log::warn!("collector {}: {e}", collector.rule_id());
                    metrics.collector_error(idx, &e.0);
                    stop.wait(backoff.next_delay());
                    continue;
                }
            }
        }
        match collector.poll(POLL_MAX_EVENTS, POLL_WAIT) {
            Ok(batch) => {
                backoff.reset();
                if collector.problem() != problem.as_deref() {
                    problem = collector.problem().map(str::to_owned);
                    match &problem {
                        Some(e) => metrics.collector_error(idx, e),
                        None => metrics.collector_running(idx),
                    }
                }
                let checkpoint_changed = batch
                    .checkpoint
                    .as_ref()
                    .is_some_and(|cp| checkpoint.as_ref() != Some(cp));
                if batch.events.is_empty() && !checkpoint_changed {
                    continue;
                }
                if let Some(cp) = &batch.checkpoint {
                    checkpoint = Some(cp.clone());
                }
                if tx
                    .send(Message {
                        collector: idx,
                        batch,
                    })
                    .is_err()
                {
                    break;
                }
            }
            Err(e) => {
                log::warn!("collector {}: {e}", collector.rule_id());
                metrics.collector_error(idx, &e.0);
                running = false;
                stop.wait(backoff.next_delay());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::io::Write;
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, Ordering};

    use agent_collectors::EventTemplate;
    use serde_json::{Value, json};

    use super::*;
    use crate::buffer::tests::TempDir;
    use crate::credential::{Secret, StaticCredential};
    use crate::shipper::test_server::Server;

    #[test]
    fn end_to_end_file_to_server_with_redaction_before_disk() {
        let dir = TempDir::new("agent-e2e");
        std::fs::create_dir_all(&dir.0).expect("mkdir");
        let log_path = dir.0.join("app.log");
        let noisy_path = dir.0.join("noisy.log");
        let sampled_path = dir.0.join("sampled.log");
        for p in [&log_path, &noisy_path, &sampled_path] {
            std::fs::write(p, "").expect("create");
        }
        let server = Server::start(vec![]);
        // Redaction, filtering, rate limiting and sampling all come from the rules.
        let config = AgentConfig::parse(&format!(
            r#"[agent]
endpoint = "{}"
state_dir = {:?}
[[rule]]
id = "app"
type = "file"
paths = [{:?}]
source_label = "web/app"
exclude_match = ['^drop me$']
redact = [{{ pattern = 'password=\S+', replace = "password=[REDACTED]" }}]
parser = "logfmt"
[[rule]]
id = "noisy"
type = "file"
paths = [{:?}]
rate_limit = {{ events_per_second = 1, burst = 2 }}
[[rule]]
id = "sampled"
type = "file"
paths = [{:?}]
sample_rate = 0.000000001
"#,
            server.url,
            dir.0.join("state"),
            log_path,
            noisy_path,
            sampled_path,
        ))
        .expect("config");
        let cred = Arc::new(StaticCredential(Some(Secret::new(
            "wgh_abc123def456_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
        ))));
        let mut opts = ShipperOptions::new(&server.url);
        opts.flush_interval = Duration::from_millis(100);
        let agent = Agent::new(config, cred)
            .expect("agent")
            .with_shipper_options(opts);
        let stop = Stop::new();
        let runner = {
            let stop = stop.clone();
            thread::spawn(move || agent.run(stop))
        };

        thread::sleep(Duration::from_millis(500));
        let append = |path: &Path, lines: &[&str]| {
            let mut f = std::fs::OpenOptions::new()
                .append(true)
                .open(path)
                .expect("open");
            for line in lines {
                writeln!(f, "{line}").expect("write");
            }
        };
        append(
            &log_path,
            &[
                "login user=alice password=hunter2",
                "drop me",
                "second line",
            ],
        );
        append(&noisy_path, &["noise"; 10]);
        append(&sampled_path, &["sample"; 20]);

        let deadline = Instant::now() + Duration::from_secs(10);
        let lines = loop {
            let lines: Vec<Value> = server
                .requests()
                .iter()
                .flat_map(|r| {
                    r.lines
                        .iter()
                        .map(|l| serde_json::from_str(l).expect("json"))
                })
                .collect();
            if lines.iter().filter(|l| l["source_type"] == "file").count() >= 4
                || Instant::now() > deadline
            {
                break lines;
            }
            thread::sleep(Duration::from_millis(50));
        };
        stop.stop();
        runner.join().expect("join").expect("run");

        let app: Vec<&Value> = lines.iter().filter(|l| l["rule_id"] == "app").collect();
        assert_eq!(app.len(), 2, "{lines:?}");
        assert_eq!(app[0]["body"], "login user=alice password=[REDACTED]");
        assert_eq!(app[0]["fields"]["user"], "alice");
        assert_eq!(app[0]["fields"]["password"], "[REDACTED]");
        assert_eq!(app[0]["attrs"]["source_label"], "web/app");
        assert_eq!(app[1]["body"], "second line");
        let noisy = lines.iter().filter(|l| l["rule_id"] == "noisy").count();
        assert!((2..=3).contains(&noisy), "{noisy}");
        assert!(!lines.iter().any(|l| l["rule_id"] == "sampled"));
        assert!(lines.iter().any(|l| l["source_type"] == "agent.heartbeat"));

        // The secret never reached the disk buffer.
        for entry in std::fs::read_dir(dir.0.join("state/buffer")).expect("buffer dir") {
            let bytes = std::fs::read(entry.expect("entry").path()).expect("read");
            assert!(!bytes.windows(7).any(|w| w == b"hunter2"));
        }
        // Drops are counted in the heartbeat fields (status.json carries the same fields).
        let status: Value = serde_json::from_slice(
            &std::fs::read(dir.0.join("state/status.json")).expect("status"),
        )
        .expect("json");
        assert_eq!(status["collectors"][0]["rule_id"], "app");
        assert_eq!(status["dropped"]["sampled"], 20);
        assert_eq!(status["dropped"]["rate_limited"], 10 - noisy);
    }

    /// Dropping an event for its size would let one long string hide everything else in it.
    #[test]
    fn an_event_over_the_size_limit_is_cut_to_fit() {
        const MAX: usize = 256 * 1024;
        let template = EventTemplate::new("r", "file", None, &BTreeMap::new());
        let event = |body: Option<String>, fields: Value| {
            let Value::Object(fields) = fields else {
                panic!("not an object")
            };
            template.event(1, body, fields)
        };
        let send = |event: RawEvent, max: usize| {
            let metrics = Metrics::default();
            let lines = process(
                vec![event],
                &mut crate::processor::PassThrough,
                max,
                &metrics,
            );
            assert!(lines.iter().all(|l| l.len() <= max));
            let dropped = metrics.dropped_oversize.load(Ordering::Relaxed);
            let line = lines
                .first()
                .map(|l| serde_json::from_slice::<Value>(l).expect("json"));
            (line, dropped)
        };

        // Each control character takes six bytes in JSON.
        let noise = "\u{1}".repeat(64 * 1024);
        let fields = json!({"user": "mallory", "args": ["sudo", noise]});
        let (line, dropped) = send(event(None, fields), MAX);
        let line = line.expect("kept");
        assert_eq!(dropped, 0);
        assert_eq!(line["attrs"]["truncated"], true);
        assert_eq!(line["fields"]["user"], "mallory");
        assert_eq!(line["fields"]["args"][0], "sudo");
        let kept = line["fields"]["args"][1].as_str().expect("string");
        assert!(kept.len() >= 1024 && noise.starts_with(kept));

        // A long JSON line is sent twice, as it was and parsed: the fields are worth more.
        let users: Vec<Value> = (0..4_000)
            .map(|i| json!({"id": i, "name": format!("user {i} é"), "shell": "/bin/sh"}))
            .collect();
        let fields = json!({ "users": users });
        let body = fields.to_string();
        let (line, dropped) = send(event(Some(body.clone()), fields.clone()), MAX);
        let line = line.expect("kept");
        assert_eq!((dropped, &line["fields"]), (0, &fields));
        assert!(body.starts_with(line["body"].as_str().expect("body")));

        // One that fits is not touched; one of nothing but small parts cannot be cut.
        let (line, _) = send(event(Some("x".repeat(200_000)), json!({})), MAX);
        let line = line.expect("kept");
        assert_eq!(line["body"].as_str().map(str::len), Some(200_000));
        assert!(line["attrs"].get("truncated").is_none());
        let (line, dropped) = send(event(None, fields), 1024);
        assert_eq!((line, dropped), (None, 1));
    }

    #[test]
    fn a_second_agent_does_not_start_with_the_same_state_directory() {
        let dir = TempDir::new("two-agents");
        let config = || {
            AgentConfig::parse(&format!(
                "[agent]\nendpoint = \"https://ingest.example.com\"\nstate_dir = {:?}\npresets = []\n",
                dir.0
            ))
            .expect("config")
        };
        let agent = || Agent::new(config(), Arc::new(StaticCredential(None))).expect("agent");
        for _ in 0..2 {
            let stop = Stop::new();
            let first = {
                let (agent, stop) = (agent(), stop.clone());
                thread::spawn(move || agent.run(stop))
            };
            let status = dir.0.join(telemetry::STATUS_FILE);
            let deadline = Instant::now() + Duration::from_secs(20);
            while !status.exists() && Instant::now() < deadline {
                thread::sleep(Duration::from_millis(10));
            }
            let error = agent().run(Stop::new()).expect_err("a second agent");
            assert!(error.0.contains("another agent is running"), "{error}");
            assert!(!first.is_finished());
            stop.stop();
            first.join().expect("join").expect("run");
            std::fs::remove_file(status).expect("remove");
            // Free again: the next round, as after a reload.
        }
    }

    const CRASH_DIR: &str = "WT_CRASH_TEST_DIR";
    const CRASH_RECORDS: &str = "WT_CRASH_TEST_RECORDS";

    /// The process that [`killed_agents_and_a_failing_server_lose_nothing`] kills.
    #[test]
    fn crash_test_agent() {
        let Ok(dir) = std::env::var(CRASH_DIR) else {
            return;
        };
        let dir = Path::new(&dir);
        let url = std::fs::read_to_string(dir.join("url")).expect("url");
        let config = AgentConfig::parse(&format!(
            "[agent]\nendpoint = \"{url}\"\nstate_dir = {:?}\npresets = []\n[[rule]]\nid = \"app\"\ntype = \"file\"\npaths = [{:?}]\nstart_at = \"beginning\"\n",
            dir.join("state"),
            dir.join("app.log"),
        ))
        .expect("config");
        let cred = Arc::new(StaticCredential(Some(Secret::new(
            "wgh_abc123def456_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
        ))));
        let mut opts = ShipperOptions::new(&url);
        opts.flush_interval = Duration::from_millis(20);
        opts.backoff_base = Duration::from_millis(5);
        opts.backoff_cap = Duration::from_millis(40);
        opts.max_requests_per_minute = 1_000_000;
        opts.limits.max_records = std::env::var(CRASH_RECORDS)
            .expect("records")
            .parse()
            .expect("number");
        let agent = Agent::new(config, cred)
            .expect("agent")
            .with_shipper_options(opts);
        agent.run(Stop::new()).expect("run");
    }

    /// The server drops a batch it has had before by its id. So whatever happened to the agent in
    /// between, a batch that may have arrived has to be sent again as it was, under its old id.
    #[test]
    fn killed_agents_and_a_failing_server_lose_nothing() {
        #[derive(Default)]
        struct Received {
            batches: std::collections::HashMap<String, Vec<String>>,
            events: BTreeMap<u32, u32>,
            changed: Vec<String>,
            lines: std::collections::HashSet<String>,
            stored_twice: Vec<String>,
            repeated: u32,
        }
        let dir = TempDir::new("crash");
        std::fs::create_dir_all(&dir.0).expect("mkdir");
        let received = Arc::new(Mutex::new(Received::default()));
        let server = {
            let received = Arc::clone(&received);
            let rng = Mutex::new(fastrand::Rng::with_seed(7));
            Server::with_handler(move |req| {
                let dice = rng.lock().expect("rng").u32(..100);
                if dice < 10 {
                    return Some((503, vec![], r#"{"error":"busy"}"#.into()));
                }
                let id = req.headers["x-wedgetail-batch-id"].clone();
                let mut r = received.lock().expect("lock");
                if let Some(before) = r.batches.get(&id) {
                    if *before != req.lines {
                        r.changed.push(id);
                    }
                    r.repeated += 1;
                } else {
                    for line in &req.lines {
                        // An event read again after a crash has another time, so this is one
                        // that was buffered once and is here under two ids.
                        if !r.lines.insert(line.clone()) {
                            r.stored_twice.push(line.clone());
                        }
                        let v: Value = serde_json::from_str(line).expect("json");
                        if v["rule_id"] == "app" {
                            let n = v["body"].as_str().expect("body").parse().expect("number");
                            *r.events.entry(n).or_default() += 1;
                        }
                    }
                    r.batches.insert(id, req.lines.clone());
                }
                // The events are stored, but the agent does not always get to know.
                match dice {
                    10..25 => None,
                    25..35 => Some((500, vec![], String::new())),
                    35..40 => Some((200, vec![], r#"{"accep"#.into())),
                    40..45 => Some((200, vec![], String::new())),
                    _ => crate::shipper::test_server::ok_reply(req.lines.len()),
                }
            })
        };
        std::fs::write(dir.0.join("url"), &server.url).expect("write");
        // Small batches, so that it is mostly killed while one is on its way. The limit changes
        // with every start: a batch made again, not remembered, would hold other events.
        let start = |kills: usize| {
            std::process::Command::new(std::env::current_exe().expect("exe"))
                .args(["agent::tests::crash_test_agent", "--exact"])
                .env(CRASH_DIR, &dir.0)
                .env(CRASH_RECORDS, ["40", "15", "90"][kills % 3])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .expect("spawn")
        };
        let mut log = File::create(dir.0.join("app.log")).expect("create");
        let mut rng = fastrand::Rng::with_seed(11);
        let mut written = 0u32;
        let mut kills = 0;
        let writing = Instant::now();
        let enough = || received.lock().expect("lock").repeated > 5;
        while writing.elapsed() < Duration::from_secs(3)
            || (!enough() && writing.elapsed() < Duration::from_secs(60))
        {
            let mut agent = start(kills);
            let until = Instant::now() + Duration::from_millis(rng.u64(100..700));
            while Instant::now() < until {
                for _ in 0..rng.u32(1..10) {
                    writeln!(log, "{written}").expect("write");
                    written += 1;
                }
                thread::sleep(Duration::from_millis(5));
            }
            agent.kill().expect("kill");
            agent.wait().expect("wait");
            kills += 1;
        }
        let mut agent = start(kills);
        // On a busy machine it takes a while. What is lost stops the count for good.
        let (mut arrived, mut last) = (0, Instant::now());
        while arrived < written as usize && last.elapsed() < Duration::from_secs(60) {
            thread::sleep(Duration::from_millis(50));
            let now = received.lock().expect("lock").events.len();
            if now > arrived {
                (arrived, last) = (now, Instant::now());
            }
        }
        agent.kill().expect("kill");
        agent.wait().expect("wait");

        let r = received.lock().expect("lock");
        let twice: u32 = r.events.values().map(|n| n - 1).sum();
        println!(
            "{written} events, {kills} kills, {} batches, {} sent again, {twice} events twice",
            r.batches.len(),
            r.repeated
        );
        let lost: Vec<u32> = (0..written).filter(|n| !r.events.contains_key(n)).collect();
        assert!(
            lost.is_empty(),
            "lost {}: {:?}",
            lost.len(),
            &lost[..lost.len().min(9)]
        );
        assert!(
            r.changed.is_empty(),
            "other events under one id: {:?}",
            r.changed
        );
        let twice = &r.stored_twice;
        assert!(
            twice.is_empty(),
            "{} under two ids: {:?}",
            twice.len(),
            twice.first()
        );
        assert!(r.repeated > 5, "not put to the test: {}", r.repeated);
    }

    /// One write for all that comes within a while, and no waiting once there is a lot.
    #[test]
    fn batches_are_gathered_for_one_write() {
        let event = |body: String| {
            EventTemplate::new("r", "file", None, &Default::default()).event(
                1,
                Some(body),
                serde_json::Map::new(),
            )
        };
        let checkpoint = |n: u64| Checkpoint::Lastlog { mtime_us: n };
        let lines = |events: Vec<RawEvent>| -> Vec<Vec<u8>> {
            events
                .into_iter()
                .filter_map(|e| Some(e.body?.into_bytes()))
                .collect()
        };
        let (tx, rx) = mpsc::sync_channel::<Message>(QUEUE_BATCHES);
        let send = |collector: usize, body: String, n: Option<u64>| {
            let batch = Batch {
                events: vec![event(body)],
                checkpoint: n.map(checkpoint),
            };
            tx.send(Message { collector, batch }).expect("send");
        };
        send(1, "a".into(), Some(1));
        send(0, "b".into(), Some(2));
        send(1, "c".into(), Some(3));
        send(1, "d".into(), None);
        // The time is up already: what is there is taken all the same.
        let got = gather(&rx, Instant::now(), lines).expect("running");
        assert_eq!(got.lines, [b"a", b"b", b"c", b"d"]);
        let want = [(0, Some(checkpoint(2))), (1, Some(checkpoint(3)))];
        assert_eq!(got.collectors, want.into());

        // What comes a little later still goes along.
        let started = Instant::now();
        thread::scope(|s| {
            s.spawn(|| {
                send(0, "e".into(), None);
                thread::sleep(Duration::from_millis(50));
                send(0, "f".into(), None);
            });
            let got = gather(&rx, started + Duration::from_secs(2), lines).expect("running");
            assert_eq!(got.lines, [b"e", b"f"]);
        });
        assert!(started.elapsed() >= Duration::from_secs(2));

        // A lot does not wait.
        let far = Instant::now() + Duration::from_secs(600);
        send(0, "x".repeat(WRITE_BYTES), None);
        send(0, "next".into(), None);
        assert_eq!(gather(&rx, far, lines).expect("running").lines.len(), 1);
        // Nor does anything once the collectors have ended, and none of it is lost.
        drop(tx);
        assert_eq!(gather(&rx, far, lines).expect("the rest").lines, [b"next"]);
        assert!(gather(&rx, far, lines).is_none());
    }

    /// A service may start before the network is up, and a laptop changes networks.
    #[test]
    fn heartbeats_carry_the_current_addresses() {
        fn moving_host() -> HostInfo {
            static READS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
            let n = READS.fetch_add(1, Ordering::Relaxed);
            HostInfo {
                hostname: "laptop-01".into(),
                // No network at first.
                ips: (n > 1)
                    .then(|| format!("192.0.2.{n}"))
                    .into_iter()
                    .collect(),
                ..HostInfo::default()
            }
        }
        let dir = TempDir::new("agent-moving");
        let server = Server::start(vec![]);
        let mut config = AgentConfig::parse(&format!(
            "[agent]\nendpoint = \"{}\"\nstate_dir = {:?}\npresets = []\n",
            server.url,
            dir.0.join("state"),
        ))
        .expect("config");
        config.heartbeat.interval_s = 1;
        let cred = Arc::new(StaticCredential(Some(Secret::new(
            "wgh_abc123def456_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
        ))));
        let mut opts = ShipperOptions::new(&server.url);
        opts.flush_interval = Duration::from_millis(100);
        let mut agent = Agent::new(config, cred)
            .expect("agent")
            .with_shipper_options(opts);
        agent.host = moving_host;
        let stop = Stop::new();
        let runner = {
            let stop = stop.clone();
            thread::spawn(move || agent.run(stop))
        };
        let heartbeats = || -> Vec<Value> {
            let requests = server.requests();
            let lines = requests.iter().flat_map(|r| r.lines.iter());
            lines
                .map(|l| serde_json::from_str::<Value>(l).expect("json")["fields"]["ips"].clone())
                .collect()
        };
        let deadline = Instant::now() + Duration::from_secs(20);
        while heartbeats().len() < 3 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(50));
        }
        stop.stop();
        runner.join().expect("join").expect("run");
        let got = heartbeats();
        assert_eq!(
            got[..3],
            [Value::Null, json!(["192.0.2.2"]), json!(["192.0.2.3"])]
        );
    }

    #[test]
    fn rule_drops_are_counted_in_the_heartbeat() {
        let config = AgentConfig::parse(
            "[agent]\nendpoint = \"https://ingest.example.com\"\n[[rule]]\nid = \"r\"\ntype = \"journald\"\nsample_rate = 0.5\nrate_limit = { events_per_second = 1, burst = 3 }\n",
        )
        .expect("config");
        let mut processor = RuleProcessor::new(&config.rules)
            .expect("processor")
            .with_seed(1);
        let template = EventTemplate::new("r", "journald", None, &BTreeMap::new());
        let events = (0..100)
            .map(|_| template.event(1, None, serde_json::Map::new()))
            .collect();
        let metrics = Metrics::default();
        let lines = process(events, &mut processor, 1 << 20, &metrics);
        assert_eq!(lines.len(), 3);
        let fields = telemetry::heartbeat_fields(
            &HostInfo::detect(),
            Instant::now(),
            BufferStats::default(),
            &metrics,
            &[],
        );
        let sampled = fields["dropped"]["sampled"].as_u64().expect("sampled");
        let limited = fields["dropped"]["rate_limited"].as_u64().expect("limited");
        assert!(sampled > 20 && limited > 20, "{fields:?}");
        assert_eq!(sampled + limited + 3, 100);
        let event = telemetry::heartbeat_event(fields);
        let line: Value = serde_json::from_slice(&event.to_wire_line()).expect("json");
        assert_eq!(line["fields"]["dropped"]["rate_limited"], limited);
    }

    /// A collector that fails on start a few times, then produces one event.
    struct Flaky {
        template: EventTemplate,
        failures: u32,
        sent: bool,
    }

    impl Collector for Flaky {
        fn rule_id(&self) -> &str {
            "flaky"
        }

        fn start(&mut self, _: Option<Checkpoint>) -> Result<(), agent_collectors::CollectorError> {
            if self.failures > 0 {
                self.failures -= 1;
                return Err(agent_collectors::CollectorError("not yet".into()));
            }
            Ok(())
        }

        fn poll(
            &mut self,
            _: usize,
            wait: Duration,
        ) -> Result<Batch, agent_collectors::CollectorError> {
            if self.sent {
                thread::sleep(wait.min(Duration::from_millis(50)));
                return Ok(Batch::default());
            }
            self.sent = true;
            Ok(Batch {
                events: vec![
                    self.template
                        .event(1, Some("hello".into()), Default::default()),
                ],
                checkpoint: None,
            })
        }
    }

    #[test]
    fn collector_errors_are_reported_and_retried() {
        let dir = TempDir::new("agent-flaky");
        let server = Server::start(vec![]);
        let config = AgentConfig::parse(&format!(
            "endpoint = \"{}\"\nstate_dir = {:?}\n",
            server.url, dir.0
        ))
        .expect("config");
        let template = EventTemplate::new("flaky", "file", None, &BTreeMap::new());
        let mut opts = ShipperOptions::new(&server.url);
        opts.flush_interval = Duration::ZERO;
        let agent = Agent::new(config, Arc::new(StaticCredential(None)))
            .expect("agent")
            .with_collector(Box::new(Flaky {
                template,
                failures: 1,
                sent: false,
            }))
            .with_shipper_options(opts);
        let stop = Stop::new();
        let runner = {
            let stop = stop.clone();
            thread::spawn(move || agent.run(stop))
        };
        // One failed start, a backoff of up to 1 s, then the event is buffered (not shipped:
        // the host is not enrolled).
        thread::sleep(Duration::from_millis(2500));
        stop.stop();
        runner.join().expect("join").expect("run");
        let buf = DiskBuffer::open(&dir.0.join("buffer"), 16 << 20).expect("open");
        let lines = buf.peek(100, u64::MAX).expect("peek").lines;
        assert!(
            lines
                .iter()
                .any(|l| String::from_utf8_lossy(l).contains("\"hello\""))
        );
        let status: Value =
            serde_json::from_slice(&std::fs::read(dir.0.join("status.json")).expect("status"))
                .expect("json");
        assert_eq!(status["ship"]["last_error"], "not enrolled");
        assert_eq!(status["agent_state"], "stopped");
        assert!(server.requests().is_empty());
    }

    /// rsyslog was removed long after the host had moved from the journal to its files: the journal
    /// must not be read from where it was left then, as the files had the same messages.
    #[test]
    fn a_rule_the_host_did_not_use_starts_anew() {
        let dir = TempDir::new("agent-unused");
        let logs = dir.0.join("logs");
        std::fs::create_dir_all(&logs).expect("mkdir");
        let server = Server::start(vec![]);
        // `site.app` is no variant of a preset rule: switched off for a while, it goes on.
        let ids = ["linux-core.auth.journald", "site.app"];
        let log = |id: &str| logs.join(id);
        for id in ids {
            std::fs::write(log(id), "").expect("write");
        }
        let run = |enabled: bool| {
            let mut text = format!(
                "[agent]\nendpoint = {:?}\nstate_dir = {:?}\npresets = []\n",
                server.url,
                dir.0.join("state")
            );
            for id in ids {
                text += &format!(
                    "[[rule]]\nid = {id:?}\ntype = \"file\"\npaths = [{:?}]\nenabled = {enabled}\n",
                    log(id)
                );
            }
            let config = AgentConfig::parse(&text).expect("config");
            let agent = Agent::new(config, Arc::new(StaticCredential(None))).expect("agent");
            let stop = Stop::new();
            let running = {
                let stop = stop.clone();
                thread::spawn(move || agent.run(stop))
            };
            thread::sleep(Duration::from_millis(2500));
            stop.stop();
            running.join().expect("join").expect("run");
        };
        let append = |text: &str| {
            for id in ids {
                let mut f = File::options().append(true).open(log(id)).expect("open");
                f.write_all(text.as_bytes()).expect("append");
            }
        };
        run(true);
        append("sent by the other variant\n");
        run(false);
        run(true);
        let buffered: Vec<u8> = std::fs::read_dir(dir.0.join("state").join("buffer"))
            .expect("buffer")
            .filter_map(|e| Some(e.ok()?.path()))
            .filter(|p| p.extension().is_some_and(|e| e == "seg"))
            .flat_map(|p| std::fs::read(p).expect("segment"))
            .collect();
        let text = String::from_utf8_lossy(&buffered);
        // The heartbeat names every rule, so not just the id.
        let sent =
            |id: &str| text.contains(&format!("\"source_type\":\"file\",\"rule_id\":\"{id}\""));
        assert!(sent("site.app"), "{text}");
        assert!(!sent("linux-core.auth.journald"), "{text}");
    }

    #[test]
    fn start_at_end_persists_initial_checkpoint_for_lines_written_while_stopped() {
        let dir = TempDir::new("agent-cp-idle");
        std::fs::create_dir_all(&dir.0).expect("mkdir");
        let log_path = dir.0.join("app.log");
        std::fs::write(&log_path, "before-start\n").expect("write");
        let state_dir = dir.0.join("state");
        let server = Server::start(vec![]);

        let make_config = || {
            AgentConfig::parse(&format!(
                r#"[agent]
endpoint = "{}"
state_dir = {:?}
[[rule]]
id = "app"
type = "file"
paths = [{:?}]
"#,
                server.url, state_dir, log_path,
            ))
            .expect("config")
        };

        // First run: start_at = "end" with no new lines arriving before shutdown.
        let mut opts = ShipperOptions::new(&server.url);
        opts.flush_interval = Duration::from_millis(50);
        let agent = Agent::new(make_config(), Arc::new(StaticCredential(None)))
            .expect("agent")
            .with_shipper_options(opts.clone());
        let stop = Stop::new();
        let runner = {
            let stop = stop.clone();
            thread::spawn(move || agent.run(stop))
        };
        let cp_path = state_dir.join("checkpoints.json");
        let deadline = Instant::now() + Duration::from_secs(5);
        while !cp_path.exists() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(50));
        }
        assert!(
            cp_path.exists(),
            "initial checkpoint should be persisted even with no events"
        );
        stop.stop();
        runner.join().expect("join").expect("run");

        let status: Value =
            serde_json::from_slice(&std::fs::read(state_dir.join("status.json")).expect("status"))
                .expect("json");
        assert_eq!(status["agent_state"], "stopped");

        // Write a line while the agent is stopped, then start a second run with a credential so
        // it ships to the test server.
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&log_path)
            .expect("open");
        writeln!(f, "written-while-stopped").expect("write");
        drop(f);

        let cred = Arc::new(StaticCredential(Some(Secret::new(
            "wgh_abc123def456_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
        ))));
        let agent = Agent::new(make_config(), cred)
            .expect("agent")
            .with_shipper_options(opts);
        let stop = Stop::new();
        let runner = {
            let stop = stop.clone();
            thread::spawn(move || agent.run(stop))
        };
        let deadline = Instant::now() + Duration::from_secs(10);
        let found = loop {
            let lines: Vec<String> = server
                .requests()
                .into_iter()
                .flat_map(|r| r.lines)
                .collect();
            if lines.iter().any(|l| l.contains("written-while-stopped"))
                || Instant::now() >= deadline
            {
                break lines;
            }
            thread::sleep(Duration::from_millis(50));
        };
        stop.stop();
        runner.join().expect("join").expect("run");

        assert!(
            found.iter().any(|l| l.contains("written-while-stopped")),
            "line written during downtime must not be lost: {found:?}"
        );
        assert!(
            !found.iter().any(|l| l.contains("before-start")),
            "pre-existing line before start_at=end must not be replayed: {found:?}"
        );
    }

    /// A collector that emits one batch larger than a buffer segment once told to.
    struct Bulk {
        template: EventTemplate,
        go: Arc<AtomicBool>,
        sent: bool,
    }

    impl Collector for Bulk {
        fn rule_id(&self) -> &str {
            "bulk"
        }

        fn start(&mut self, _: Option<Checkpoint>) -> Result<(), agent_collectors::CollectorError> {
            Ok(())
        }

        fn poll(
            &mut self,
            _: usize,
            wait: Duration,
        ) -> Result<Batch, agent_collectors::CollectorError> {
            if self.sent || !self.go.load(Ordering::Acquire) {
                thread::sleep(wait.min(Duration::from_millis(25)));
                return Ok(Batch::default());
            }
            self.sent = true;
            let body = |i| Some(format!("bulk-{i} {}", "x".repeat(200 * 1024)));
            Ok(Batch {
                events: (0..8)
                    .map(|i| self.template.event(1, body(i), Default::default()))
                    .collect(),
                checkpoint: Some(Checkpoint::Journald {
                    cursor: "s=bulk".into(),
                }),
            })
        }
    }

    #[test]
    fn events_survive_a_disk_buffer_that_cannot_be_written_for_a_while() {
        let dir = TempDir::new("agent-buffer-blocked");
        let server = Server::start(vec![]);
        let config = AgentConfig::parse(&format!(
            "endpoint = \"{}\"\nstate_dir = {:?}\n[buffer]\nmax_mb = 16\n",
            server.url, dir.0
        ))
        .expect("config");
        let go = Arc::new(AtomicBool::new(false));
        let agent = Agent::new(config, Arc::new(StaticCredential(None)))
            .expect("agent")
            .with_collector(Box::new(Bulk {
                template: EventTemplate::new("bulk", "file", None, &BTreeMap::new()),
                go: Arc::clone(&go),
                sent: false,
            }));
        let stop = Stop::new();
        let runner = {
            let stop = stop.clone();
            thread::spawn(move || agent.run(stop))
        };
        let wait_for = |what: &str, done: &dyn Fn() -> bool| {
            let deadline = Instant::now() + Duration::from_secs(20);
            while !done() {
                assert!(Instant::now() < deadline, "timed out waiting for {what}");
                thread::sleep(Duration::from_millis(25));
            }
        };
        let status = || -> Option<Value> {
            serde_json::from_slice(&std::fs::read(dir.0.join("status.json")).ok()?).ok()
        };

        // The first heartbeat starts segment 0; a directory in the way of segment 1 makes the
        // bulk batch fail part way through.
        let segments = dir.0.join("buffer");
        wait_for("segment 0", &|| {
            segments.join("0000000000000000.seg").exists()
        });
        let blocker = segments.join("0000000000000001.seg");
        std::fs::create_dir(&blocker).expect("dir blocker");
        go.store(true, Ordering::Release);
        wait_for("the failure in status.json", &|| {
            status().is_some_and(|s| {
                s["collectors"][0]["last_error"]
                    .as_str()
                    .is_some_and(|e| e.contains("disk buffer"))
            })
        });
        let checkpoints = dir.0.join("checkpoints.json");
        assert!(!checkpoints.exists(), "checkpoint saved without its events");

        std::fs::remove_dir(&blocker).expect("rmdir blocker");
        wait_for("the checkpoint", &|| checkpoints.exists());
        stop.stop();
        runner.join().expect("join").expect("run");

        // Every event was kept, once.
        let buf = DiskBuffer::open(&segments, 16 << 20).expect("open");
        let lines = buf.peek(1000, u64::MAX).expect("peek").lines;
        for i in 0..8 {
            let needle = format!("\"bulk-{i} ");
            let count = lines
                .iter()
                .filter(|l| String::from_utf8_lossy(l).contains(&needle))
                .count();
            assert_eq!(count, 1, "bulk-{i}");
        }
        assert_eq!(
            status().expect("status")["collectors"][0]["state"],
            "running"
        );
    }

    /// A rule that can read nothing, such as the audit log without the right to open it, must
    /// not look healthy in `status` and the heartbeat.
    #[test]
    fn a_rule_that_cannot_read_its_file_is_reported() {
        let dir = TempDir::new("agent-unreadable");
        // Refused on every OS and for every user, unlike a file without read permission.
        let path = dir.0.join("audit.log");
        std::fs::create_dir_all(&path).expect("mkdir");
        let fine = dir.0.join("fine.log");
        std::fs::write(&fine, "").expect("write");
        let state = dir.0.join("state");
        let config = AgentConfig::parse(&format!(
            "endpoint = \"https://ingest.example.com\"\nstate_dir = {state:?}\n\
             [[rule]]\nid = \"audit\"\ntype = \"file\"\npaths = [{path:?}]\n\
             [[rule]]\nid = \"fine\"\ntype = \"file\"\npaths = [{fine:?}, {path:?}]\n"
        ))
        .expect("config");
        let agent = Agent::new(config, Arc::new(StaticCredential(None))).expect("agent");
        let stop = Stop::new();
        let runner = {
            let stop = stop.clone();
            thread::spawn(move || agent.run(stop))
        };
        let health = |rule: usize| -> Option<(String, String)> {
            let status: Value =
                serde_json::from_slice(&std::fs::read(state.join("status.json")).ok()?).ok()?;
            let c = &status["collectors"][rule];
            Some((
                c["state"].as_str()?.to_owned(),
                c["last_error"].as_str().unwrap_or_default().to_owned(),
            ))
        };
        let wait_for = |what: &str, done: &dyn Fn() -> bool| {
            let deadline = Instant::now() + Duration::from_secs(15);
            while !done() {
                assert!(
                    Instant::now() < deadline,
                    "timed out waiting for {what}: {:?} {:?}",
                    health(0),
                    health(1)
                );
                thread::sleep(Duration::from_millis(50));
            }
        };
        wait_for("the rule to be in error", &|| {
            health(0).is_some_and(|(state, e)| state == "error" && e.contains("audit.log"))
        });
        // The other rule still reads one of its files.
        assert_eq!(health(1).map(|h| h.0).as_deref(), Some("running"));

        std::fs::remove_dir(&path).expect("rmdir");
        std::fs::write(&path, "readable now\n").expect("write");
        wait_for("the rule to recover", &|| {
            health(0).is_some_and(|(state, _)| state == "running")
        });
        stop.stop();
        runner.join().expect("join").expect("run");
    }

    /// `[agent] proxy` carries everything: events, enrolment and rotation. The endpoint's name
    /// means nothing on this host, as behind a proxy, so only the proxy can lead to the server.
    #[test]
    fn everything_goes_through_the_configured_proxy() {
        use crate::enrolment::{Client, EnrolRequest, EnrolmentInfo};
        use crate::shipper::test_server::connect_proxy;

        const NEW: &str = "wgh_abc123def456_BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";
        let endpoint = "http://ingest.example.invalid:8000";
        let server = Server::with_handler(|req| {
            let body = if req.path == "/v1/agent/events" {
                return crate::shipper::test_server::ok_reply(req.lines.len());
            } else {
                format!(r#"{{"host_id":"h0st00000001","credential":"{NEW}"}}"#)
            };
            Some((200, vec![], body))
        });
        let (proxy, asked) = connect_proxy(&server);

        let request = EnrolRequest {
            hostname: "web-01".into(),
            os: "linux".into(),
            os_version: "test".into(),
            arch: "x86_64".into(),
            machine_id: "4c4c4544004d3510804bc4c04f4e4a32".into(),
            agent_version: "0.1.0".into(),
        };
        let token =
            Secret::new("wge_0123456789az_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into());
        Client::through(endpoint, Some(&proxy))
            .expect("client")
            .enrol(&token, &request)
            .expect("enrol through the proxy");

        // A credential long due for rotation.
        let dir = TempDir::new("agent-proxy");
        std::fs::create_dir_all(&dir.0).expect("mkdir");
        let store = Arc::new(crate::credential::FileCredential {
            path: dir.0.join("credential"),
        });
        store
            .store(&Secret::new(
                "wgh_abc123def456_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
            ))
            .expect("store");
        EnrolmentInfo::new("h0st00000001", endpoint, 30, 1_000_000_000)
            .save(&dir.0)
            .expect("save");
        let config = AgentConfig::parse(&format!(
            "[agent]\nendpoint = {endpoint:?}\nproxy = {proxy:?}\nstate_dir = {:?}\n",
            dir.0
        ))
        .expect("config");
        let agent = Agent::new(config, store.clone())
            .expect("agent")
            .with_rotation(store, RotationOptions::default());
        let stop = Stop::new();
        let runner = {
            let stop = stop.clone();
            thread::spawn(move || agent.run(stop))
        };
        let paths = || -> std::collections::BTreeSet<String> {
            server.requests().into_iter().map(|r| r.path).collect()
        };
        let deadline = Instant::now() + Duration::from_secs(20);
        while paths().len() < 3 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(50));
        }
        stop.stop();
        runner.join().expect("join").expect("run");
        assert_eq!(
            paths().into_iter().collect::<Vec<_>>(),
            ["/v1/agent/enrol", "/v1/agent/events", "/v1/agent/rotate"]
        );
        let asked = asked.lock().expect("lock").clone();
        assert!(asked.len() >= 3, "{asked:?}");
        assert!(
            asked.iter().all(|a| a == "ingest.example.invalid:8000"),
            "{asked:?}"
        );
    }

    /// A stop or reload must not wait out a request the server never answers, and the reply, if
    /// it does come, must not touch a buffer the next agent has opened.
    #[test]
    fn stopping_does_not_wait_for_a_hung_request() {
        let dir = TempDir::new("agent-hung-request");
        let (arrived_tx, arrived) = mpsc::channel();
        let (release, released) = mpsc::channel::<()>();
        let (answered_tx, answered) = mpsc::channel();
        let hooks = Mutex::new((arrived_tx, released, answered_tx));
        let server = Server::with_handler(move |req| {
            let (arrived, released, answered) = &*hooks.lock().expect("lock");
            arrived.send(()).expect("send");
            let _ = released.recv();
            answered.send(()).expect("send");
            crate::shipper::test_server::ok_reply(req.lines.len())
        });
        let config = AgentConfig::parse(&format!(
            "endpoint = \"{}\"\nstate_dir = {:?}\n",
            server.url, dir.0
        ))
        .expect("config");
        let cred = Arc::new(StaticCredential(Some(Secret::new(
            "wgh_abc123def456_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
        ))));
        let mut opts = ShipperOptions::new(&server.url);
        opts.flush_interval = Duration::ZERO;
        let agent = Agent::new(config, cred)
            .expect("agent")
            .with_shipper_options(opts);
        let stop = Stop::new();
        let runner = {
            let stop = stop.clone();
            thread::spawn(move || agent.run(stop))
        };
        // The first heartbeat is being sent.
        arrived
            .recv_timeout(Duration::from_secs(10))
            .expect("request");
        let stopping = Instant::now();
        stop.stop();
        while !runner.is_finished() && stopping.elapsed() < Duration::from_secs(20) {
            thread::sleep(Duration::from_millis(20));
        }
        let took = stopping.elapsed();
        let finished = runner.is_finished();

        // The next agent opens the buffer: the batch is still there to be sent again.
        let batch = |buf: &DiskBuffer| {
            let peeked = buf.peek(100, u64::MAX).expect("peek");
            (peeked.inflight_id, peeked.lines.len())
        };
        let next = DiskBuffer::open(&dir.0.join("buffer"), 16 << 20).expect("open");
        let before = batch(&next);
        drop(next);
        drop(release);
        answered
            .recv_timeout(Duration::from_secs(10))
            .expect("answered");
        thread::sleep(Duration::from_millis(300));
        let next = DiskBuffer::open(&dir.0.join("buffer"), 16 << 20).expect("open");
        runner.join().expect("join").expect("run");
        assert!(finished, "still waiting after {took:?}");
        assert!(before.0.is_some() && before.1 > 0, "{before:?}");
        assert_eq!(batch(&next), before, "the late reply changed the buffer");
    }

    /// A collector that advances its checkpoint without emitting any events.
    struct CheckpointOnly {
        advanced: bool,
    }

    impl Collector for CheckpointOnly {
        fn rule_id(&self) -> &str {
            "cp-only"
        }

        fn start(&mut self, _: Option<Checkpoint>) -> Result<(), agent_collectors::CollectorError> {
            Ok(())
        }

        fn poll(
            &mut self,
            _: usize,
            wait: Duration,
        ) -> Result<Batch, agent_collectors::CollectorError> {
            if self.advanced {
                thread::sleep(wait.min(Duration::from_millis(50)));
            }
            self.advanced = true;
            Ok(Batch {
                events: Vec::new(),
                checkpoint: Some(Checkpoint::Journald {
                    cursor: "s=42".into(),
                }),
            })
        }
    }

    #[test]
    fn checkpoint_only_batches_are_persisted() {
        let dir = TempDir::new("agent-cp-only");
        let server = Server::start(vec![]);
        let config = AgentConfig::parse(&format!(
            "endpoint = \"{}\"\nstate_dir = {:?}\n",
            server.url, dir.0
        ))
        .expect("config");
        let agent = Agent::new(config, Arc::new(StaticCredential(None)))
            .expect("agent")
            .with_collector(Box::new(CheckpointOnly { advanced: false }));
        let stop = Stop::new();
        let runner = {
            let stop = stop.clone();
            thread::spawn(move || agent.run(stop))
        };
        let deadline = Instant::now() + Duration::from_secs(5);
        while !dir.0.join("checkpoints.json").exists() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(25));
        }
        stop.stop();
        runner.join().expect("join").expect("run");

        let store = CheckpointStore::open(&dir.0).expect("open");
        assert_eq!(
            store.get("cp-only"),
            Some(Checkpoint::Journald {
                cursor: "s=42".into()
            })
        );
    }
}
