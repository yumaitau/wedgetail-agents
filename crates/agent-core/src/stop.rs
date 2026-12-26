use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// A shared stop flag that threads can sleep on.
#[derive(Debug, Clone, Default)]
pub struct Stop(Arc<(Mutex<bool>, Condvar)>);

impl Stop {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn stop(&self) {
        let (flag, cv) = &*self.0;
        *flag.lock().unwrap_or_else(PoisonError::into_inner) = true;
        cv.notify_all();
    }

    pub fn is_stopped(&self) -> bool {
        *self.0.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Sleep for `d` or until stopped. Returns true if stopped.
    pub fn wait(&self, d: Duration) -> bool {
        let (flag, cv) = &*self.0;
        let deadline = Instant::now().checked_add(d);
        let mut stopped = flag.lock().unwrap_or_else(PoisonError::into_inner);
        while !*stopped {
            match deadline {
                Some(deadline) => {
                    let now = Instant::now();
                    if now >= deadline {
                        break;
                    }
                    stopped = cv
                        .wait_timeout(stopped, deadline - now)
                        .unwrap_or_else(PoisonError::into_inner)
                        .0;
                }
                None => {
                    stopped = cv.wait(stopped).unwrap_or_else(PoisonError::into_inner);
                }
            }
        }
        *stopped
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wait_wakes_on_stop_and_handles_max_duration() {
        let stop = Stop::new();
        assert!(!stop.wait(Duration::from_millis(5)));
        let s2 = stop.clone();
        let t = std::thread::spawn(move || s2.wait(Duration::MAX));
        std::thread::sleep(Duration::from_millis(10));
        stop.stop();
        assert!(t.join().expect("join"));
        assert!(stop.wait(Duration::MAX));
    }
}
