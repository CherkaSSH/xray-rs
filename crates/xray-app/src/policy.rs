//! Runtime policy values. Session timers are durations and buffer sizes are bytes.

use crate::stats::{Direction, TrafficObserver, observe_packet, observe_stream};
use std::{
    collections::BTreeMap,
    env,
    sync::{
        Arc,
        atomic::{AtomicU8, Ordering::Relaxed},
    },
    time::Duration,
};
use tokio::sync::Notify;
use xray_common::{BoxedStream, PacketConn, Result, XrayError};
use xray_config::{Policy, PolicyConfig};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Session {
    pub Handshake: Duration,
    pub ConnectionIdle: Duration,
    pub UplinkOnly: Duration,
    pub DownlinkOnly: Duration,
    /// Per connection, in bytes. Zero disables buffering; -1 is unlimited.
    pub PerConnection: i64,
    pub UserUplink: bool,
    pub UserDownlink: bool,
    pub UserOnline: bool,
}

fn default_buffer_size(mebibytes: Option<i32>) -> i64 {
    // Xray's environment setting is in MiB, unlike the per-level KiB setting.
    match mebibytes {
        Some(0) => -1,
        None | Some(-17) => match env::consts::ARCH {
            "arm" | "mips" => 0,
            "aarch64" | "mips64" => 4 * 1024,
            _ if cfg!(feature = "low-mem") => 64 * 1024,
            _ => 512 * 1024,
        },
        Some(n) => i64::from(n) * 1024 * 1024,
    }
}

impl Default for Session {
    fn default() -> Self {
        let size = env::var("xray.ray.buffer.size")
            .or_else(|_| env::var("XRAY_RAY_BUFFER_SIZE"))
            .ok()
            .and_then(|s| s.parse().ok());
        Self {
            Handshake: Duration::from_secs(60),
            ConnectionIdle: Duration::from_secs(300),
            UplinkOnly: Duration::from_secs(1),
            DownlinkOnly: Duration::from_secs(1),
            PerConnection: default_buffer_size(size),
            UserUplink: false,
            UserDownlink: false,
            UserOnline: false,
        }
    }
}

impl Session {
    /// Drive the handler and the idle timer in the same task. The timeout must
    /// also interrupt a pending dial, a stalled shutdown, or a blocked write.
    pub async fn run_tcp<F>(
        self,
        stream: BoxedStream,
        run: impl FnOnce(BoxedStream) -> F,
    ) -> Result<()>
    where
        F: Future<Output = Result<()>>,
    {
        let activity = Arc::new(Activity::default());
        let stream = observe_stream(stream, Arc::clone(&activity));
        let handler = run(stream);
        tokio::select! {
            biased;
            () = activity.expired(self) => Err(XrayError::Timeout),
            result = handler => result,
        }
    }

    pub async fn run_udp<F>(
        self,
        conn: Box<dyn PacketConn>,
        run: impl FnOnce(Box<dyn PacketConn>) -> F,
    ) -> Result<()>
    where
        F: Future<Output = Result<()>>,
    {
        let activity = Arc::new(Activity::default());
        let conn = observe_packet(conn, Arc::clone(&activity));
        self.run(activity, run(conn)).await
    }

    async fn run(
        self,
        activity: Arc<Activity>,
        handler: impl Future<Output = Result<()>>,
    ) -> Result<()> {
        tokio::select! {
            biased;
            () = activity.expired(self) => Err(XrayError::Timeout),
            result = handler => result,
        }
    }

    fn with_overrides(self, cfg: &Policy) -> Self {
        let seconds = |value: u32| Duration::from_secs(u64::from(value));
        Self {
            Handshake: cfg.Handshake.map_or(self.Handshake, seconds),
            ConnectionIdle: cfg.ConnectionIdle.map_or(self.ConnectionIdle, seconds),
            UplinkOnly: cfg.UplinkOnly.map_or(self.UplinkOnly, seconds),
            DownlinkOnly: cfg.DownlinkOnly.map_or(self.DownlinkOnly, seconds),
            PerConnection: cfg.buffer_bytes().unwrap_or(self.PerConnection),
            UserUplink: cfg.StatsUserUplink,
            UserDownlink: cfg.StatsUserDownlink,
            UserOnline: cfg.StatsUserOnline,
        }
    }
}

const ACTIVE: u8 = 1;
const UP_CLOSED: u8 = 2;
const DOWN_CLOSED: u8 = 4;

#[derive(Default)]
struct Activity {
    state: AtomicU8,
    changed: Notify,
}

impl TrafficObserver for Arc<Activity> {
    fn transfer(&self, _: Direction, _: usize) {
        self.state.fetch_or(ACTIVE, Relaxed);
    }

    fn half_close(&self, direction: Direction) {
        let flag = match direction {
            Direction::Uplink => UP_CLOSED,
            Direction::Downlink => DOWN_CLOSED,
        };
        // Changing the interval starts a fresh inactivity window. Repeated EOF
        // reads or pending shutdown polls must not keep restarting that window.
        if self
            .state
            .try_update(Relaxed, Relaxed, |state| {
                (state & flag == 0).then_some((state & !ACTIVE) | flag)
            })
            .is_ok()
        {
            self.changed.notify_one();
        }
    }
}

impl Activity {
    async fn expired(&self, policy: Session) {
        // Match common/signal.ActivityTimer: each tick consumes one activity
        // bit. Only a half-close wakes the timer ahead of the next tick.
        loop {
            let closed = self.state.load(Relaxed) & !ACTIVE;
            let interval = match closed {
                0 => policy.ConnectionIdle,
                UP_CLOSED => policy.DownlinkOnly,
                DOWN_CLOSED => policy.UplinkOnly,
                _ => policy.UplinkOnly.min(policy.DownlinkOnly),
            };
            if interval.is_zero() {
                return;
            }
            tokio::select! {
                biased;
                () = self.changed.notified() => {}
                () = tokio::time::sleep(interval) => {
                    let state = self.state.fetch_and(!ACTIVE, Relaxed);
                    if state == closed { return }
                }
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SystemStats {
    pub InboundUplink: bool,
    pub InboundDownlink: bool,
    pub OutboundUplink: bool,
    pub OutboundDownlink: bool,
}

/// `default()` represents an absent policy section. An explicit `{}` has
/// different level-one behavior and must go through `New`.
#[derive(Debug, Default)]
pub struct Instance {
    levels: Option<BTreeMap<u32, Session>>,
    defaults: Session,
    system: SystemStats,
}

impl Instance {
    pub fn New(cfg: &PolicyConfig) -> Self {
        let defaults = Session::default();
        let levels = cfg
            .Levels
            .iter()
            .map(|(&level, policy)| (level, defaults.with_overrides(policy)))
            .collect();
        let system = &cfg.System;
        Self {
            levels: Some(levels),
            defaults,
            system: SystemStats {
                InboundUplink: system.StatsInboundUplink,
                InboundDownlink: system.StatsInboundDownlink,
                OutboundUplink: system.StatsOutboundUplink,
                OutboundDownlink: system.StatsOutboundDownlink,
            },
        }
    }

    pub fn ForLevel(&self, level: u32) -> Session {
        match &self.levels {
            Some(levels) => levels.get(&level).copied().unwrap_or(self.defaults),
            None if level == 1 => Session {
                ConnectionIdle: Duration::from_secs(600),
                ..self.defaults
            },
            None => self.defaults,
        }
    }

    pub fn ForSystem(&self) -> SystemStats {
        self.system
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_overrides_only_configured_fields_at_the_selected_level() {
        let cfg = serde_json::from_str(r#"{"levels":{"0":{"handshake":2}}}"#).unwrap();
        let manager = Instance::New(&cfg);
        assert_eq!(manager.ForLevel(0).Handshake, Duration::from_secs(2));
        assert_eq!(manager.ForLevel(0).ConnectionIdle, Duration::from_secs(300));
        assert_eq!(manager.ForLevel(1).Handshake, Duration::from_secs(60));
        assert_eq!(manager.ForLevel(1).UplinkOnly, Duration::from_secs(1));
        assert_eq!(manager.ForLevel(1).DownlinkOnly, Duration::from_secs(1));
    }

    #[test]
    fn absent_and_empty_policy_level_one() {
        let absent = Instance::default();
        let explicit = Instance::New(&PolicyConfig::default());
        assert_eq!(absent.ForLevel(1).ConnectionIdle, Duration::from_secs(600));
        assert_eq!(
            explicit.ForLevel(1).ConnectionIdle,
            Duration::from_secs(300)
        );
        assert_eq!(absent.ForLevel(0), explicit.ForLevel(0));
        assert_eq!(absent.ForLevel(2), explicit.ForLevel(2));
    }

    #[test]
    fn zero_timeouts_buffer_units_and_directional_stats() {
        let cfg = serde_json::from_str(
            r#"{
            "levels": {
                "2": {"handshake":0, "connIdle":9, "uplinkOnly":0, "downlinkOnly":6,
                      "bufferSize":4, "statsUserUplink":true, "statsUserOnline":true},
                "3": {"bufferSize":-2, "statsUserDownlink":true},
                "4": {"bufferSize":0}
            },
            "system": {"statsInboundUplink":true, "statsOutboundDownlink":true}
        }"#,
        )
        .unwrap();
        let manager = Instance::New(&cfg);
        assert_eq!(
            manager.ForLevel(2),
            Session {
                Handshake: Duration::ZERO,
                ConnectionIdle: Duration::from_secs(9),
                UplinkOnly: Duration::ZERO,
                DownlinkOnly: Duration::from_secs(6),
                PerConnection: 4096,
                UserUplink: true,
                UserDownlink: false,
                UserOnline: true,
            }
        );
        assert_eq!(manager.ForLevel(3).PerConnection, -1);
        assert!(manager.ForLevel(3).UserDownlink);
        assert_eq!(manager.ForLevel(4).PerConnection, 0);
        assert_eq!(
            manager.ForSystem(),
            SystemStats {
                InboundUplink: true,
                OutboundDownlink: true,
                ..Default::default()
            }
        );
        assert_eq!(default_buffer_size(Some(0)), -1);
        assert_eq!(default_buffer_size(Some(2)), 2 * 1024 * 1024);
        assert_eq!(default_buffer_size(Some(-17)), default_buffer_size(None));
    }

    #[tokio::test]
    async fn read_eof_starts_downlink_only_deadline_without_progress() {
        use tokio::io::AsyncReadExt;
        let (stream, peer) = tokio::io::duplex(16);
        drop(peer);
        let policy = Session {
            DownlinkOnly: Duration::ZERO,
            ..Default::default()
        };
        let result = tokio::time::timeout(
            Duration::from_secs(1),
            policy.run_tcp(Box::new(stream), |mut s| async move {
                let mut byte = [0u8; 1];
                assert_eq!(s.read(&mut byte).await?, 0);
                std::future::pending().await
            }),
        )
        .await
        .unwrap();
        assert!(matches!(result, Err(XrayError::Timeout)));
    }

    #[tokio::test]
    async fn write_shutdown_starts_uplink_only_deadline_while_read_blocks() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (stream, _peer) = tokio::io::duplex(16);
        let policy = Session {
            UplinkOnly: Duration::from_millis(5),
            ..Default::default()
        };
        let result = tokio::time::timeout(
            Duration::from_secs(1),
            policy.run_tcp(Box::new(stream), |mut s| async move {
                s.shutdown().await?;
                s.read_u8().await?;
                Ok(())
            }),
        )
        .await
        .unwrap();
        assert!(matches!(result, Err(XrayError::Timeout)));
    }

    #[tokio::test]
    async fn read_eof_restarts_timer_for_downlink_only_interval() {
        use tokio::io::AsyncReadExt;
        let (stream, peer) = tokio::io::duplex(16);
        drop(peer);
        let policy = Session {
            ConnectionIdle: Duration::from_millis(5),
            DownlinkOnly: Duration::from_millis(200),
            ..Default::default()
        };
        let result = tokio::time::timeout(
            Duration::from_secs(1),
            policy.run_tcp(Box::new(stream), |mut s| async move {
                let mut byte = [0u8; 1];
                assert_eq!(s.read(&mut byte).await?, 0);
                tokio::time::sleep(Duration::from_millis(40)).await;
                Ok(())
            }),
        )
        .await
        .unwrap();
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn idle_udp_interrupts_a_pending_packet_read() {
        let (conn, _peer) = xray_common::PacketPipe::pair(1);
        let policy = Session {
            ConnectionIdle: Duration::from_millis(5),
            ..Default::default()
        };
        let result = tokio::time::timeout(
            Duration::from_secs(1),
            policy.run_udp(Box::new(conn), |mut conn| async move {
                conn.read_packet().await?;
                Ok(())
            }),
        )
        .await
        .unwrap();
        assert!(matches!(result, Err(XrayError::Timeout)));
    }
}
