//! Hysteria congestion control integration.
//!
//! Ports the selection rules from upstream
//! `transport/internet/hysteria/congestion/{utils.go,brutal/brutal.go}` and
//! adapts Brutal to quinn's `congestion::Controller` trait.

use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicU8, AtomicU16, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use quinn::congestion::{BbrConfig, Controller, ControllerFactory, NewRenoConfig};
use quinn_proto::RttEstimator;
use xray_common::{Result, XrayError};

use super::HysteriaTransportSettings;

const PKT_INFO_SLOT_COUNT: usize = 5;
const MIN_SAMPLE_COUNT: u64 = 50;
const MIN_ACK_RATE: f64 = 0.8;
const INITIAL_WINDOW: u64 = 10_240;
const BASE_DATAGRAM_SIZE: u64 = 1200;

/// Normalized congestion controller selection, mirroring the Go switch in
/// `dialer.go`/`hub.go`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum SelectedCongestion {
    Reno,
    Bbr,
    Brutal { bps: u64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum CongestionKind {
    Bbr = 0,
    Reno = 1,
    Brutal = 2,
}

impl CongestionKind {
    fn from_u8(value: u8) -> Self {
        match value {
            1 => Self::Reno,
            2 => Self::Brutal,
            _ => Self::Bbr,
        }
    }
}

/// Shared, dynamically updatable congestion state attached to one QUIC
/// connection.
pub(crate) struct ControlShared {
    kind: AtomicU8,
    brutal_bps: AtomicU64,
    disable_loss_compensation: bool,
    bbr_config: Arc<BbrConfig>,
}

impl ControlShared {
    fn new(
        initial: SelectedCongestion,
        bbr_profile: &str,
        disable_loss_compensation: bool,
    ) -> Result<Arc<Self>> {
        let bbr_config = bbr_config_for_profile(bbr_profile)?;
        let shared = Arc::new(Self {
            kind: AtomicU8::new(CongestionKind::Bbr as u8),
            brutal_bps: AtomicU64::new(0),
            disable_loss_compensation,
            bbr_config,
        });
        shared.apply(initial);
        Ok(shared)
    }

    fn apply(&self, selected: SelectedCongestion) {
        match selected {
            SelectedCongestion::Reno => {
                self.kind
                    .store(CongestionKind::Reno as u8, Ordering::Relaxed);
            }
            SelectedCongestion::Bbr => {
                self.kind
                    .store(CongestionKind::Bbr as u8, Ordering::Relaxed);
            }
            SelectedCongestion::Brutal { bps } => {
                self.brutal_bps.store(bps, Ordering::Relaxed);
                self.kind
                    .store(CongestionKind::Brutal as u8, Ordering::Relaxed);
            }
        }
    }

    fn kind(&self) -> CongestionKind {
        CongestionKind::from_u8(self.kind.load(Ordering::Relaxed))
    }

    fn brutal_bps(&self) -> u64 {
        self.brutal_bps.load(Ordering::Relaxed)
    }

    /// Applies the client-side post-auth negotiation (upstream `dialer.go`).
    pub(crate) fn apply_client_auth(&self, settings: &HysteriaTransportSettings, remote_rx: u64) {
        self.apply(select_client_congestion(
            &settings.congestion,
            settings.brutal_up,
            remote_rx,
        ));
    }

    /// Applies the server-side post-auth negotiation (upstream `hub.go`).
    pub(crate) fn apply_server_auth(&self, settings: &HysteriaTransportSettings, remote_rx: u64) {
        self.apply(select_server_congestion(
            &settings.congestion,
            settings.brutal_up,
            remote_rx,
        ));
    }
}

/// Parses the `Hysteria-CC-RX` header like Go's
/// `strconv.ParseUint(value, 10, 64)`: missing or malformed values become 0.
pub(crate) fn parse_cc_rx(value: Option<&str>) -> u64 {
    value.and_then(|v| v.parse::<u64>().ok()).unwrap_or(0)
}

/// Selects the congestion controller after a client `/auth` response.
pub(crate) fn select_client_congestion(
    congestion: &str,
    brutal_up: u64,
    remote_rx: u64,
) -> SelectedCongestion {
    match congestion {
        "reno" => SelectedCongestion::Reno,
        "bbr" => SelectedCongestion::Bbr,
        "force-brutal" => SelectedCongestion::Brutal { bps: brutal_up },
        "" | "brutal" => {
            if brutal_up == 0 {
                SelectedCongestion::Bbr
            } else {
                let bps = if remote_rx > 0 {
                    brutal_up.min(remote_rx)
                } else {
                    brutal_up
                };
                SelectedCongestion::Brutal { bps }
            }
        }
        _ => SelectedCongestion::Bbr,
    }
}

/// Selects the congestion controller after a server `/auth` request.
pub(crate) fn select_server_congestion(
    congestion: &str,
    brutal_up: u64,
    remote_rx: u64,
) -> SelectedCongestion {
    match congestion {
        "reno" => SelectedCongestion::Reno,
        "bbr" => SelectedCongestion::Bbr,
        "force-brutal" => SelectedCongestion::Brutal { bps: brutal_up },
        "" | "brutal" => {
            if remote_rx == 0 {
                SelectedCongestion::Bbr
            } else {
                let bps = if brutal_up > 0 {
                    remote_rx.min(brutal_up)
                } else {
                    remote_rx
                };
                SelectedCongestion::Brutal { bps }
            }
        }
        _ => SelectedCongestion::Bbr,
    }
}

/// Builds a quinn BBR configuration tuned for the Hysteria BBR profile.
///
/// Quinn's `BbrConfig` exposes only `initial_window`; upstream's profiles tune
/// startup/overshoot gains, so we map their relative aggressiveness onto the
/// initial window in packets (upstream uses 32 packets as the baseline).
pub(crate) fn bbr_config_for_profile(profile: &str) -> Result<Arc<BbrConfig>> {
    let initial_window = match profile.to_ascii_lowercase().as_str() {
        "" | "standard" => 32 * BASE_DATAGRAM_SIZE,
        "conservative" => 16 * BASE_DATAGRAM_SIZE,
        "aggressive" => 64 * BASE_DATAGRAM_SIZE,
        _ => return Err(XrayError::Config("unknown bbr profile".into())),
    };
    let mut config = BbrConfig::default();
    config.initial_window(initial_window);
    Ok(Arc::new(config))
}

fn initial_congestion(settings: &HysteriaTransportSettings) -> SelectedCongestion {
    match settings.congestion.as_str() {
        "reno" => SelectedCongestion::Reno,
        "" | "brutal" if settings.brutal_up > 0 => SelectedCongestion::Brutal {
            bps: settings.brutal_up,
        },
        "force-brutal" => SelectedCongestion::Brutal {
            bps: settings.brutal_up,
        },
        _ => SelectedCongestion::Bbr,
    }
}

/// Creates the per-connection controller factory and the shared handle used to
/// apply negotiated Brutal rates after `/auth`.
pub(crate) fn controller_factory(
    settings: &HysteriaTransportSettings,
) -> Result<(Arc<HysteriaControllerFactory>, Arc<ControlShared>)> {
    let profile = settings
        .quic
        .as_ref()
        .map(|q| q.BbrProfile.as_str())
        .unwrap_or("");
    let disable_loss_compensation = settings
        .quic
        .as_ref()
        .is_some_and(|q| q.BrutalDisableLossCompensation);
    let shared = ControlShared::new(
        initial_congestion(settings),
        profile,
        disable_loss_compensation,
    )?;
    Ok((
        Arc::new(HysteriaControllerFactory {
            shared: shared.clone(),
        }),
        shared,
    ))
}

pub(crate) struct HysteriaControllerFactory {
    shared: Arc<ControlShared>,
}

impl ControllerFactory for HysteriaControllerFactory {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(SwitchableController::new(
            self.shared.clone(),
            now,
            current_mtu,
        ))
    }
}

struct InnerState {
    kind: CongestionKind,
    inner: Box<dyn Controller>,
    last_now: Instant,
}

struct SwitchableController {
    shared: Arc<ControlShared>,
    mtu: AtomicU16,
    inner: Mutex<InnerState>,
}

impl SwitchableController {
    fn new(shared: Arc<ControlShared>, now: Instant, current_mtu: u16) -> Self {
        let kind = shared.kind();
        let inner = build_inner(&shared, kind, now, current_mtu);
        Self {
            shared,
            mtu: AtomicU16::new(current_mtu),
            inner: Mutex::new(InnerState {
                kind,
                inner,
                last_now: now,
            }),
        }
    }

    fn current_mtu(&self) -> u16 {
        self.mtu.load(Ordering::Relaxed)
    }

    fn sync(&self, state: &mut InnerState, now: Instant) {
        state.last_now = now;
        let kind = self.shared.kind();
        if kind != state.kind {
            state.kind = kind;
            state.inner = build_inner(&self.shared, kind, now, self.current_mtu());
        }
    }

    fn with_inner<R>(&self, now: Instant, f: impl FnOnce(&mut dyn Controller) -> R) -> R {
        let mut state = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        self.sync(&mut state, now);
        f(&mut *state.inner)
    }
}

fn build_inner(
    shared: &Arc<ControlShared>,
    kind: CongestionKind,
    now: Instant,
    current_mtu: u16,
) -> Box<dyn Controller> {
    match kind {
        CongestionKind::Bbr => Arc::clone(&shared.bbr_config).build(now, current_mtu),
        CongestionKind::Reno => Arc::new(NewRenoConfig::default()).build(now, current_mtu),
        CongestionKind::Brutal => Box::new(BrutalController::new(shared.clone(), now, current_mtu)),
    }
}

impl Controller for SwitchableController {
    fn on_sent(&mut self, now: Instant, bytes: u64, last_packet_number: u64) {
        self.with_inner(now, |inner| inner.on_sent(now, bytes, last_packet_number));
    }

    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        app_limited: bool,
        rtt: &RttEstimator,
    ) {
        self.with_inner(now, |inner| {
            inner.on_ack(now, sent, bytes, app_limited, rtt);
        });
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        app_limited: bool,
        largest_packet_num_acked: Option<u64>,
    ) {
        self.with_inner(now, |inner| {
            inner.on_end_acks(now, in_flight, app_limited, largest_packet_num_acked);
        });
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        sent: Instant,
        is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        self.with_inner(now, |inner| {
            inner.on_congestion_event(now, sent, is_persistent_congestion, lost_bytes);
        });
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        let state = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let now = state.last_now;
        drop(state);
        self.mtu.store(new_mtu, Ordering::Relaxed);
        self.with_inner(now, |inner| inner.on_mtu_update(new_mtu));
    }

    fn window(&self) -> u64 {
        let state = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let now = state.last_now;
        drop(state);
        self.with_inner(now, |inner| inner.window())
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        let state = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let now = state.last_now;
        drop(state);
        Box::new(Self::new(self.shared.clone(), now, self.current_mtu()))
    }

    fn initial_window(&self) -> u64 {
        let state = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let now = state.last_now;
        drop(state);
        self.with_inner(now, |inner| inner.initial_window())
    }

    fn into_any(self: Box<Self>) -> Box<dyn std::any::Any> {
        self
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct PktInfo {
    timestamp: i64,
    ack_count: u64,
    loss_count: u64,
}

/// Brutal congestion controller, adapted to quinn.
///
/// Quinn derives its packet pacer from `window() / smoothed_rtt`, so the window
/// returned here is the upstream Brutal pacing rate `bps / ackRate` scaled by
/// the smoothed RTT. ACKs and losses feed the same five-slot rolling sample
/// window as upstream `congestion/brutal/brutal.go`.
#[derive(Clone)]
pub(crate) struct BrutalController {
    shared: Arc<ControlShared>,
    max_datagram_size: u64,
    smoothed_rtt: Duration,
    start: Instant,
    pkt_info_slots: [PktInfo; PKT_INFO_SLOT_COUNT],
    ack_rate: f64,
}

impl BrutalController {
    fn new(shared: Arc<ControlShared>, start: Instant, current_mtu: u16) -> Self {
        Self {
            shared,
            max_datagram_size: if current_mtu == 0 {
                BASE_DATAGRAM_SIZE
            } else {
                current_mtu as u64
            },
            smoothed_rtt: Duration::ZERO,
            start,
            pkt_info_slots: [PktInfo::default(); PKT_INFO_SLOT_COUNT],
            ack_rate: 1.0,
        }
    }

    fn timestamp(&self, now: Instant) -> i64 {
        now.saturating_duration_since(self.start).as_secs() as i64
    }

    fn bump_slot(&mut self, now: Instant, ack_count: u64, loss_count: u64) -> i64 {
        let current = self.timestamp(now);
        let slot_index = current.rem_euclid(PKT_INFO_SLOT_COUNT as i64) as usize;
        let slot = &mut self.pkt_info_slots[slot_index];
        if slot.timestamp == current {
            slot.ack_count = slot.ack_count.saturating_add(ack_count);
            slot.loss_count = slot.loss_count.saturating_add(loss_count);
        } else {
            slot.timestamp = current;
            slot.ack_count = ack_count;
            slot.loss_count = loss_count;
        }
        current
    }

    fn record_event(&mut self, now: Instant, ack_count: u64, loss_count: u64) {
        let current = self.bump_slot(now, ack_count, loss_count);
        self.update_ack_rate(current);
    }

    fn record_ack(&mut self, now: Instant, rtt: Duration) {
        self.smoothed_rtt = rtt;
        self.bump_slot(now, 1, 0);
    }

    fn update_ack_rate(&mut self, current_timestamp: i64) {
        if self.shared.disable_loss_compensation {
            self.ack_rate = 1.0;
            return;
        }
        let min_timestamp = current_timestamp - PKT_INFO_SLOT_COUNT as i64;
        let mut ack_count = 0u64;
        let mut loss_count = 0u64;
        for info in &self.pkt_info_slots {
            if info.timestamp < min_timestamp {
                continue;
            }
            ack_count = ack_count.saturating_add(info.ack_count);
            loss_count = loss_count.saturating_add(info.loss_count);
        }
        let total = ack_count.saturating_add(loss_count);
        if total < MIN_SAMPLE_COUNT {
            self.ack_rate = 1.0;
            return;
        }
        let rate = ack_count as f64 / total as f64;
        self.ack_rate = if rate < MIN_ACK_RATE {
            MIN_ACK_RATE
        } else {
            rate
        };
    }

    fn pacing_window(&self) -> u64 {
        if self.smoothed_rtt.is_zero() {
            return INITIAL_WINDOW;
        }
        let bps = self.shared.brutal_bps() as f64;
        let window = bps * self.smoothed_rtt.as_secs_f64() / self.ack_rate;
        let window = window.max(self.max_datagram_size as f64);
        if window >= u64::MAX as f64 {
            u64::MAX
        } else {
            window as u64
        }
    }
}

impl Controller for BrutalController {
    fn on_ack(
        &mut self,
        now: Instant,
        _sent: Instant,
        _bytes: u64,
        _app_limited: bool,
        rtt: &RttEstimator,
    ) {
        self.record_ack(now, rtt.get());
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        _in_flight: u64,
        _app_limited: bool,
        _largest_packet_num_acked: Option<u64>,
    ) {
        let current = self.timestamp(now);
        self.update_ack_rate(current);
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        _sent: Instant,
        _is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        let lost_packets = if lost_bytes == 0 {
            0
        } else {
            lost_bytes.div_ceil(self.max_datagram_size.max(1)).max(1)
        };
        self.record_event(now, 0, lost_packets);
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        if new_mtu > 0 {
            self.max_datagram_size = new_mtu as u64;
        }
    }

    fn window(&self) -> u64 {
        self.pacing_window()
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        INITIAL_WINDOW
    }

    fn into_any(self: Box<Self>) -> Box<dyn std::any::Any> {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shared(bps: u64, disable: bool) -> Arc<ControlShared> {
        ControlShared::new(SelectedCongestion::Brutal { bps }, "standard", disable).unwrap()
    }

    #[test]
    fn brutal_pacing_window_tracks_bps_and_rtt() {
        let start = Instant::now();
        let mut controller = BrutalController::new(shared(1_000_000, false), start, 1200);
        assert_eq!(controller.window(), INITIAL_WINDOW);

        controller.record_ack(start, Duration::from_millis(100));
        controller.on_end_acks(start, 0, false, Some(1));
        assert_eq!(controller.window(), 100_000);

        controller.record_ack(
            start + Duration::from_millis(100),
            Duration::from_millis(150),
        );
        assert_eq!(controller.window(), 150_000);
    }

    #[test]
    fn brutal_loss_compensation_and_disable_flag() {
        let start = Instant::now();
        let mut controller = BrutalController::new(shared(1_000_000, false), start, 1200);
        controller.smoothed_rtt = Duration::from_millis(100);
        assert_eq!(controller.window(), 100_000);

        controller.record_event(start, 50, 50);
        assert_eq!(controller.ack_rate, 0.5f64.max(MIN_ACK_RATE));
        assert_eq!(controller.window(), 125_000);

        // Once the lossy samples roll out of the 5-slot window, pacing recovers.
        controller.record_event(start + Duration::from_secs(6), 50, 0);
        assert_eq!(controller.ack_rate, 1.0);
        assert_eq!(controller.window(), 100_000);

        // Compensation can be disabled entirely.
        let mut disabled = BrutalController::new(shared(1_000_000, true), start, 1200);
        disabled.smoothed_rtt = Duration::from_millis(100);
        disabled.record_event(start, 10, 40);
        assert_eq!(disabled.ack_rate, 1.0);
        assert_eq!(disabled.window(), 100_000);
    }

    #[test]
    fn brutal_min_sample_floor_keeps_ack_rate_at_one() {
        let start = Instant::now();
        let mut controller = BrutalController::new(shared(1_000_000, false), start, 1200);
        controller.smoothed_rtt = Duration::from_millis(100);
        controller.record_event(start, 10, 39);
        assert_eq!(controller.ack_rate, 1.0);
        assert_eq!(controller.window(), 100_000);
    }

    #[test]
    fn brutal_mtu_floor_and_congestion_events() {
        let start = Instant::now();
        let mut controller = BrutalController::new(shared(65_536, false), start, 1500);
        controller.smoothed_rtt = Duration::from_millis(10);
        // 65536 * 0.01 = 655 bytes, floored to the MTU.
        assert_eq!(controller.window(), 1500);
        controller.on_mtu_update(1400);
        assert_eq!(controller.window(), 1400);

        controller.on_congestion_event(start, start, false, 1400 * 60);
        assert_eq!(controller.ack_rate, MIN_ACK_RATE);
    }

    #[test]
    fn bbr_profiles_tune_initial_window() {
        let now = Instant::now();
        let conservative = bbr_config_for_profile("conservative")
            .unwrap()
            .build(now, 1200)
            .initial_window();
        let standard = bbr_config_for_profile("standard")
            .unwrap()
            .build(now, 1200)
            .initial_window();
        let aggressive = bbr_config_for_profile("aggressive")
            .unwrap()
            .build(now, 1200)
            .initial_window();
        assert!(conservative < standard);
        assert!(standard < aggressive);
        assert_eq!(standard, 32 * 1200);
        assert!(bbr_config_for_profile("turbo").is_err());
    }

    #[test]
    fn cc_rx_header_parsing_and_selection() {
        assert_eq!(parse_cc_rx(Some("1048576")), 1_048_576);
        assert_eq!(parse_cc_rx(Some("")), 0);
        assert_eq!(parse_cc_rx(Some("not-a-number")), 0);
        assert_eq!(parse_cc_rx(Some("-1")), 0);
        assert_eq!(parse_cc_rx(None), 0);

        assert_eq!(
            select_client_congestion("", 0, 500_000),
            SelectedCongestion::Bbr
        );
        assert_eq!(
            select_client_congestion("", 1_000_000, 0),
            SelectedCongestion::Brutal { bps: 1_000_000 }
        );
        assert_eq!(
            select_client_congestion("brutal", 1_000_000, 500_000),
            SelectedCongestion::Brutal { bps: 500_000 }
        );
        assert_eq!(
            select_client_congestion("", 1_000_000, 2_000_000),
            SelectedCongestion::Brutal { bps: 1_000_000 }
        );
        assert_eq!(
            select_client_congestion("force-brutal", 1_000_000, 500),
            SelectedCongestion::Brutal { bps: 1_000_000 }
        );
        assert_eq!(
            select_client_congestion("bbr", 1_000_000, 500_000),
            SelectedCongestion::Bbr
        );
        assert_eq!(
            select_client_congestion("reno", 1_000_000, 500_000),
            SelectedCongestion::Reno
        );

        assert_eq!(
            select_server_congestion("", 1_000_000, 0),
            SelectedCongestion::Bbr
        );
        assert_eq!(
            select_server_congestion("", 1_000_000, 500_000),
            SelectedCongestion::Brutal { bps: 500_000 }
        );
        assert_eq!(
            select_server_congestion("", 1_000_000, 2_000_000),
            SelectedCongestion::Brutal { bps: 1_000_000 }
        );
        assert_eq!(
            select_server_congestion("", 0, 500_000),
            SelectedCongestion::Brutal { bps: 500_000 }
        );
        assert_eq!(
            select_server_congestion("force-brutal", 1_000_000, 1),
            SelectedCongestion::Brutal { bps: 1_000_000 }
        );
    }

    #[test]
    fn switchable_controller_switches_from_bbr_to_brutal() {
        let now = Instant::now();
        let state = ControlShared::new(SelectedCongestion::Bbr, "standard", false).unwrap();
        let controller = Arc::new(HysteriaControllerFactory {
            shared: state.clone(),
        })
        .build(now, 1200);
        assert_eq!(controller.initial_window(), 32 * 1200);

        state.apply(SelectedCongestion::Brutal { bps: 1_000_000 });
        assert_eq!(controller.initial_window(), INITIAL_WINDOW);
        assert_eq!(controller.window(), INITIAL_WINDOW);
    }
}
