//! XDrive configuration parameters and defaults.

use std::time::Duration;
use xray_config::XDriveConfig;

pub(crate) const MAX_SEGMENT_BYTES: usize = 16 * 1024 * 1024;
pub(crate) const MAX_CONCURRENCY: usize = 256;

#[derive(Debug, Clone)]
pub(crate) struct Params {
    pub segment_bytes: usize,
    pub flush_interval: Duration,
    pub min_poll_interval: Duration,
    pub max_poll_interval: Duration,
    pub eager_window: Duration,
    pub hole_timeout: Duration,
    pub session_ttl: Duration,
    pub concurrency: usize,
}

fn millis(value: u32, fallback: Duration) -> Duration {
    if value == 0 {
        fallback
    } else {
        Duration::from_millis(u64::from(value))
    }
}

fn seconds(value: u32, fallback: Duration) -> Duration {
    if value == 0 {
        fallback
    } else {
        Duration::from_secs(u64::from(value))
    }
}

fn capped(value: u32, fallback: usize, limit: usize) -> usize {
    if value == 0 {
        fallback
    } else if (value as u64) > (limit as u64) {
        limit
    } else {
        value as usize
    }
}

pub(crate) fn params_from_config(c: &XDriveConfig) -> Params {
    let mut p = Params {
        segment_bytes: capped(c.SegmentBytes, 512 * 1024, MAX_SEGMENT_BYTES),
        flush_interval: millis(c.FlushIntervalMs, Duration::from_millis(20)),
        min_poll_interval: millis(c.PollIntervalMs, Duration::from_millis(50)),
        max_poll_interval: millis(c.MaxPollIntervalMs, Duration::from_millis(500)),
        eager_window: millis(c.EagerWindowMs, Duration::from_secs(2)),
        hole_timeout: millis(c.HoleTimeoutMs, Duration::from_secs(30)),
        session_ttl: seconds(c.SessionTTLSeconds, Duration::from_secs(5 * 60)),
        concurrency: capped(c.Concurrency, 8, MAX_CONCURRENCY),
    };
    if p.max_poll_interval < p.min_poll_interval {
        p.max_poll_interval = p.min_poll_interval;
    }
    p
}

/// Drive slots use their own default ring depth and idle poll interval.
pub(crate) fn params_for_storage(c: &XDriveConfig, is_drive: bool) -> Params {
    let mut p = params_from_config(c);
    if is_drive {
        p.concurrency = capped(c.Concurrency, 64, MAX_CONCURRENCY);
        p.max_poll_interval = p.min_poll_interval.max(millis(
            c.MaxPollIntervalMs,
            Duration::from_millis(200),
        ));
    }
    p
}
