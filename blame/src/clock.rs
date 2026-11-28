//! Kernel stamps (`CLOCK_BOOTTIME`) and the wall clock.

use anyhow::{Context as _, Result};

/// Nanoseconds to add to a `CLOCK_BOOTTIME` stamp to get wall clock time.
///
/// Computed once: events carry boot time because that is what is cheap and
/// monotonic in the kernel, and the conversion happens only at display time.
pub fn boot_to_wall_offset_ns() -> Result<i128> {
    let wall = clock_gettime_ns(libc::CLOCK_REALTIME).context("clock_gettime(CLOCK_REALTIME)")?;
    let boot = clock_gettime_ns(libc::CLOCK_BOOTTIME).context("clock_gettime(CLOCK_BOOTTIME)")?;
    Ok(wall - boot)
}

pub fn clock_gettime_ns(clock: libc::clockid_t) -> Result<i128> {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a valid, properly aligned `timespec` we own.
    let ret = unsafe { libc::clock_gettime(clock, &mut ts) };
    anyhow::ensure!(
        ret == 0,
        "clock_gettime failed: {}",
        std::io::Error::last_os_error()
    );
    Ok(ts.tv_sec as i128 * 1_000_000_000 + ts.tv_nsec as i128)
}

/// Format a boot-time stamp as `HH:MM:SS.mmm` UTC.
pub fn format_wall_clock(ts_boot_ns: u64, wall_offset: i128) -> String {
    let wall_ns = ts_boot_ns as i128 + wall_offset;
    if wall_ns < 0 {
        return "??:??:??.???".to_string();
    }
    let seconds = (wall_ns / 1_000_000_000) as u64;
    let millis = (wall_ns % 1_000_000_000) / 1_000_000;
    format!(
        "{:02}:{:02}:{:02}.{:03}",
        (seconds / 3600) % 24,
        (seconds / 60) % 60,
        seconds % 60,
        millis,
    )
}
