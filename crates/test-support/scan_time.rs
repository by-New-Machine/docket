//! Measure synchronous scans on the calling thread. Stop this clock before
//! I/O and use wall time for publishing, subprocesses and nextest deadlines.
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub use std::time::Instant as ScanClock;

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub struct ScanClock(rustix::time::Timespec);

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl ScanClock {
    pub fn now() -> Self {
        use rustix::time::{ClockId, clock_gettime};
        Self(clock_gettime(ClockId::ThreadCPUTime))
    }

    pub fn elapsed(&self) -> std::time::Duration {
        Self::now()
            .0
            .checked_sub(self.0)
            .and_then(|delta| delta.try_into().ok())
            .unwrap_or(std::time::Duration::MAX)
    }
}
