//! A child process whose stdout lines are read on a background thread.
//!
//! Used for `journalctl` and `log`. The command is always an absolute path with an argument
//! vector, never a shell string.

use std::io::BufReader;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::Duration;

use crate::CollectorError;
use crate::lines::read_line_bounded;

/// Lines buffered between the reader thread and the collector. When full, the reader blocks
/// and the child blocks on its stdout pipe, so memory stays bounded.
const CHANNEL_LINES: usize = 128;
/// Longest JSON line accepted from a child. Longer lines cannot be parsed once cut, so they are
/// skipped; field values inside accepted lines are still cut to `MAX_LINE_BYTES`.
const MAX_JSON_LINE_BYTES: usize = 256 * 1024;
/// Maximum time `exit_error` waits for the stderr reader thread to finish after child exit.
const STDERR_DRAIN_TIMEOUT: Duration = Duration::from_millis(50);

/// One line of child output, without the newline.
pub type Line = Vec<u8>;

#[derive(Debug, Default)]
struct StderrState {
    tail: String,
    done: bool,
}

#[derive(Debug)]
pub struct LineProcess {
    name: String,
    child: Child,
    rx: Receiver<Line>,
    stderr: Arc<(Mutex<StderrState>, Condvar)>,
    exited: Option<String>,
}

fn kill_child(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

impl LineProcess {
    pub fn spawn(mut command: Command) -> Result<Self, CollectorError> {
        let name = command.get_program().to_string_lossy().into_owned();
        command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = command
            .spawn()
            .map_err(|e| CollectorError(format!("cannot start {name}: {e}")))?;
        let (stdout, stderr_pipe) = match (child.stdout.take(), child.stderr.take()) {
            (Some(out), Some(err)) => (out, err),
            _ => {
                kill_child(&mut child);
                return Err(CollectorError(format!("{name}: no stdout/stderr pipe")));
            }
        };

        let (tx, rx) = mpsc::sync_channel(CHANNEL_LINES);
        let reader_name = name.clone();
        if let Err(e) = thread::Builder::new()
            .name("collector-stdout".into())
            .spawn(move || {
                let mut reader = BufReader::with_capacity(64 * 1024, stdout);
                let mut buf = Vec::new();
                while let Ok(Some(truncated)) =
                    read_line_bounded(&mut reader, &mut buf, MAX_JSON_LINE_BYTES)
                {
                    if truncated {
                        log::warn!(
                            "{reader_name}: skipped an output line over {MAX_JSON_LINE_BYTES} bytes"
                        );
                        continue;
                    }
                    if tx.send(std::mem::take(&mut buf)).is_err() {
                        break;
                    }
                }
            })
        {
            kill_child(&mut child);
            return Err(CollectorError(format!("cannot start reader thread: {e}")));
        }

        // Keep draining stderr for the lifetime of the child (in O(1) memory) so long-lived
        // processes do not hit SIGPIPE, while retaining the last non-empty line for errors.
        let stderr = Arc::new((Mutex::new(StderrState::default()), Condvar::new()));
        let stderr_state = Arc::clone(&stderr);
        if let Err(e) = thread::Builder::new()
            .name("collector-stderr".into())
            .spawn(move || {
                let mut reader = BufReader::new(stderr_pipe);
                let mut buf = Vec::new();
                while let Ok(Some(_)) = read_line_bounded(&mut reader, &mut buf, 512) {
                    let line: String = String::from_utf8_lossy(&buf)
                        .trim()
                        .chars()
                        .filter(|c| !c.is_control())
                        .collect();
                    if !line.is_empty()
                        && let Ok(mut state) = stderr_state.0.lock()
                    {
                        state.tail = line;
                    }
                }
                if let Ok(mut state) = stderr_state.0.lock() {
                    state.done = true;
                    stderr_state.1.notify_all();
                }
            })
        {
            kill_child(&mut child);
            return Err(CollectorError(format!("cannot start reader thread: {e}")));
        }

        Ok(Self {
            name,
            child,
            rx,
            stderr,
            exited: None,
        })
    }

    /// Next line, waiting up to `wait`. `Ok(None)` on timeout; an error once the process has
    /// exited and its output is drained.
    pub fn recv(&mut self, wait: Duration) -> Result<Option<Line>, CollectorError> {
        match self.rx.recv_timeout(wait) {
            Ok(line) => Ok(Some(line)),
            Err(RecvTimeoutError::Timeout) => Ok(None),
            Err(RecvTimeoutError::Disconnected) => Err(self.exit_error()),
        }
    }

    /// Next line if one is ready.
    pub fn try_recv(&mut self) -> Result<Option<Line>, CollectorError> {
        match self.rx.try_recv() {
            Ok(line) => Ok(Some(line)),
            Err(mpsc::TryRecvError::Empty) => Ok(None),
            Err(mpsc::TryRecvError::Disconnected) => Err(self.exit_error()),
        }
    }

    fn exit_error(&mut self) -> CollectorError {
        if let Some(message) = &self.exited {
            return CollectorError(message.clone());
        }
        let status = self
            .child
            .wait()
            .map(|s| s.to_string())
            .unwrap_or_else(|e| e.to_string());
        let (lock, cvar) = &*self.stderr;
        let tail = match lock.lock() {
            Ok(guard) => {
                let (guard, _) = cvar
                    .wait_timeout_while(guard, STDERR_DRAIN_TIMEOUT, |s| !s.done)
                    .unwrap_or_else(|e| e.into_inner());
                guard.tail.clone()
            }
            Err(_) => String::new(),
        };
        let message = if tail.is_empty() {
            format!("{} exited ({status})", self.name)
        } else {
            format!("{} exited ({status}): {tail}", self.name)
        };
        self.exited = Some(message.clone());
        CollectorError(message)
    }
}

impl Drop for LineProcess {
    fn drop(&mut self) {
        kill_child(&mut self.child);
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn sh(script: &str) -> Command {
        let mut cmd = Command::new("/bin/sh");
        cmd.arg("-c").arg(script);
        cmd
    }

    #[test]
    fn streams_stdout_and_captures_last_stderr_line_on_exit() {
        let mut proc = LineProcess::spawn(sh(
            "printf 'alpha\\nbeta\\n'; printf 'first warning\\n\\033[31mpermission denied\\033[0m\\n' >&2; exit 2",
        ))
        .expect("spawn");
        let mut lines = Vec::new();
        let err = loop {
            match proc.recv(Duration::from_secs(5)) {
                Ok(Some(line)) => lines.push(String::from_utf8_lossy(&line).into_owned()),
                Ok(None) => panic!("timed out waiting for child"),
                Err(e) => break e,
            }
        };
        assert_eq!(lines, ["alpha", "beta"]);
        assert!(err.0.contains("permission denied"), "{err}");
        assert!(!err.0.chars().any(char::is_control), "{:?}", err.0);
        // Subsequent recv/try_recv calls replay the exact cached exit error.
        assert_eq!(proc.try_recv().expect_err("cached try_recv").0, err.0);
        assert_eq!(
            proc.recv(Duration::from_secs(1))
                .expect_err("cached recv")
                .0,
            err.0
        );
    }

    #[test]
    fn drains_more_than_one_mib_of_stderr_without_sigpipe() {
        // 1200 lines of 1024 bytes (~1.2 MiB) exceed the old 1 MiB cap; the child must finish
        // cleanly and emit its final stdout marker instead of dying from SIGPIPE.
        let script = r#"
s="0123456789abcdef0123456789abcdef"
s="$s$s$s$s$s$s$s$s"
s="$s$s$s$s"
i=0
while [ "$i" -lt 1200 ]; do
    printf '%s\n' "$s" >&2
    i=$((i + 1))
done
printf 'finished\n'
"#;
        let mut proc = LineProcess::spawn(sh(script)).expect("spawn");
        let line = proc
            .recv(Duration::from_secs(10))
            .expect("recv")
            .expect("line");
        assert_eq!(line, b"finished");
        let err = proc.recv(Duration::from_secs(5)).expect_err("exit");
        assert!(err.0.contains("exit status: 0"), "{err}");
    }
}
