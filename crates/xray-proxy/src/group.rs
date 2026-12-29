//! Sing-box / Clash / Rawline outbound proxy groups: `selector` and `urltest` (`auto-selector`).
//!
//! - `selector`: routes TCP and UDP traffic to the currently selected member outbound,
//!   configurable via `default` and switchable live at runtime (e.g. via Clash API
//!   `PUT /proxies/{tag}`).
//! - `urltest` / `auto-selector`: periodically probes each member outbound against `url`
//!   (HTTP/TCP RTT), automatically picking the lowest-latency healthy member within
//!   `tolerance` ms hysteresis, while also honoring optional manual `pinned` selection.

use crate::{Dispatcher, OutboundHandler, ProxyBuildContext};
use dashmap::DashMap;
use std::{
    sync::{Arc, LazyLock, OnceLock, RwLock, Weak},
    time::{Duration, Instant},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;
use xray_common::{Address, BoxedStream, Destination, Network, PacketConn, Result, XrayError};
use xray_config::{OutboundDetourConfig, SelectorConfig, UrlTestConfig};

/// Live observable state of one `selector` or `urltest` outbound group.
#[derive(Debug, Clone)]
pub struct GroupSnapshot {
    pub tag: String,
    pub kind: String,
    pub all: Vec<String>,
    pub now: String,
    pub delays: Vec<(String, u64)>,
}

/// Shared handle allowing runtime inspection and manual switching from Clash API.
pub struct GroupControl {
    tag: String,
    kind: String,
    members: Vec<String>,
    selected: RwLock<String>,
    delays: DashMap<String, u64>,
}

impl GroupControl {
    fn new(tag: String, kind: &str, members: Vec<String>, initial: String) -> Arc<Self> {
        Arc::new(Self {
            tag,
            kind: kind.to_owned(),
            members,
            selected: RwLock::new(initial),
            delays: DashMap::new(),
        })
    }

    pub fn selected(&self) -> String {
        self.selected
            .read()
            .map(|g| g.clone())
            .unwrap_or_else(|_| self.members.first().cloned().unwrap_or_default())
    }

    pub fn select(&self, target: &str) -> bool {
        if !self.members.iter().any(|m| m == target) {
            return false;
        }
        if let Ok(mut g) = self.selected.write() {
            *g = target.to_owned();
            return true;
        }
        false
    }

    pub fn set_delay(&self, member: &str, ms: u64) {
        self.delays.insert(member.to_owned(), ms);
    }

    pub fn snapshot(&self) -> GroupSnapshot {
        let mut delays = Vec::with_capacity(self.members.len());
        for m in &self.members {
            if let Some(d) = self.delays.get(m) {
                delays.push((m.clone(), *d));
            }
        }
        GroupSnapshot {
            tag: self.tag.clone(),
            kind: self.kind.clone(),
            all: self.members.clone(),
            now: self.selected(),
            delays,
        }
    }
}

/// Process-wide registry of active outbound groups so `clash_api` can query/switch them
/// cleanly without tight coupling.
static GROUPS: LazyLock<DashMap<String, Arc<GroupControl>>> = LazyLock::new(DashMap::new);

fn group_registry() -> &'static DashMap<String, Arc<GroupControl>> {
    &GROUPS
}

pub fn list_groups() -> Vec<GroupSnapshot> {
    group_registry()
        .iter()
        .map(|entry| entry.value().snapshot())
        .collect()
}

pub fn get_group(tag: &str) -> Option<GroupSnapshot> {
    group_registry().get(tag).map(|e| e.value().snapshot())
}

pub fn select_group_member(group_tag: &str, member: &str) -> bool {
    group_registry()
        .get(group_tag)
        .is_some_and(|e| e.value().select(member))
}

fn parse_interval(text: &str) -> Duration {
    let s = text.trim().to_ascii_lowercase();
    if s.is_empty() {
        return Duration::from_secs(180);
    }
    if let Some(v) = s.strip_suffix("ms")
        && let Ok(n) = v.parse::<u64>()
    {
        return Duration::from_millis(n.max(100));
    }
    if let Some(v) = s.strip_suffix('s')
        && let Ok(n) = v.parse::<u64>()
    {
        return Duration::from_secs(n.max(1));
    }
    if let Some(v) = s.strip_suffix('m')
        && let Ok(n) = v.parse::<u64>()
    {
        return Duration::from_secs(n.max(1) * 60);
    }
    if let Some(v) = s.strip_suffix('h')
        && let Ok(n) = v.parse::<u64>()
    {
        return Duration::from_secs(n.max(1) * 3600);
    }
    Duration::from_secs(180)
}

/// Measure latency (ms) through outbound `member` by dialing `url` via `dispatcher`.
pub async fn probe_outbound_delay(
    dispatcher: &Arc<dyn Dispatcher>,
    member: &str,
    url_str: &str,
    timeout_ms: u64,
) -> Option<u64> {
    let probe_url = if url_str.is_empty() {
        "http://www.gstatic.com/generate_204"
    } else {
        url_str
    };
    let parsed = url::Url::parse(probe_url).ok()?;
    let host = parsed.host_str()?.to_owned();
    let port = parsed.port_or_known_default().unwrap_or(80);
    let path = if let Some(q) = parsed.query() {
        format!("{}?{q}", parsed.path())
    } else {
        parsed.path().to_owned()
    };
    let addr = match host.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => Address::IPv4(v4),
        Ok(std::net::IpAddr::V6(v6)) => Address::IPv6(v6),
        Err(_) => Address::Domain(host.clone()),
    };
    let dest = Destination {
        Network: Network::TCP,
        Address: addr,
        Port: port,
    };

    let started = Instant::now();
    let fut = async {
        let mut stream = dispatcher.dial_outbound_tcp(member, &dest).await?;
        if parsed.scheme() == "http" {
            let req = format!(
                "GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nUser-Agent: xray-urltest\r\n\r\n"
            );
            stream.write_all(req.as_bytes()).await?;
            let mut buf = [0u8; 64];
            let _ = stream.read(&mut buf).await?;
        }
        Ok::<(), XrayError>(())
    };
    match tokio::time::timeout(Duration::from_millis(timeout_ms.max(200)), fut).await {
        Ok(Ok(())) => Some(started.elapsed().as_millis().max(1) as u64),
        _ => None,
    }
}

pub struct SelectorOutbound {
    tag: String,
    control: Arc<GroupControl>,
    dispatcher: OnceLock<Weak<dyn Dispatcher>>,
}

impl Drop for SelectorOutbound {
    fn drop(&mut self) {
        group_registry().remove(&self.tag);
    }
}

#[async_trait::async_trait]
impl OutboundHandler for SelectorOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    async fn start(
        &self,
        dispatcher: Arc<dyn Dispatcher>,
        _cancel: CancellationToken,
    ) -> Result<()> {
        let _ = self.dispatcher.set(Arc::downgrade(&dispatcher));
        Ok(())
    }

    async fn dial_tcp(&self, dest: &Destination) -> Result<BoxedStream> {
        let disp = self
            .dispatcher
            .get()
            .and_then(Weak::upgrade)
            .ok_or(XrayError::Closed)?;
        let target = self.control.selected();
        disp.dial_outbound_tcp(&target, dest).await
    }

    async fn dial_udp(&self, dest: &Destination) -> Result<Box<dyn PacketConn>> {
        let disp = self
            .dispatcher
            .get()
            .and_then(Weak::upgrade)
            .ok_or(XrayError::Closed)?;
        let target = self.control.selected();
        disp.dial_outbound_udp(&target, dest).await
    }
}

pub struct UrlTestOutbound {
    tag: String,
    control: Arc<GroupControl>,
    url: String,
    interval: Duration,
    tolerance: u64,
    pinned: String,
    dispatcher: OnceLock<Weak<dyn Dispatcher>>,
}

impl Drop for UrlTestOutbound {
    fn drop(&mut self) {
        group_registry().remove(&self.tag);
    }
}

#[async_trait::async_trait]
impl OutboundHandler for UrlTestOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    async fn start(
        &self,
        dispatcher: Arc<dyn Dispatcher>,
        cancel: CancellationToken,
    ) -> Result<()> {
        let _ = self.dispatcher.set(Arc::downgrade(&dispatcher));
        let control = self.control.clone();
        let url = self.url.clone();
        let interval = self.interval;
        let tolerance = self.tolerance;
        let pinned = self.pinned.clone();
        let members = control.members.clone();

        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    _ = ticker.tick() => {
                        let mut best: Option<(String, u64)> = None;
                        let mut current_delay: Option<u64> = None;
                        let current = control.selected();
                        for member in &members {
                            if let Some(ms) = probe_outbound_delay(&dispatcher, member, &url, 3000).await {
                                control.set_delay(member, ms);
                                if *member == current {
                                    current_delay = Some(ms);
                                }
                                if best.as_ref().is_none_or(|(_, b)| ms < *b) {
                                    best = Some((member.clone(), ms));
                                }
                            }
                        }
                        if !pinned.is_empty() {
                            control.select(&pinned);
                        } else if let Some((best_tag, best_ms)) = best {
                            let should_switch = match current_delay {
                                Some(cur_ms) => best_ms + tolerance < cur_ms,
                                None => true,
                            };
                            if should_switch {
                                control.select(&best_tag);
                            }
                        }
                    }
                }
            }
        });
        Ok(())
    }

    async fn dial_tcp(&self, dest: &Destination) -> Result<BoxedStream> {
        let disp = self
            .dispatcher
            .get()
            .and_then(Weak::upgrade)
            .ok_or(XrayError::Closed)?;
        let target = self.control.selected();
        disp.dial_outbound_tcp(&target, dest).await
    }

    async fn dial_udp(&self, dest: &Destination) -> Result<Box<dyn PacketConn>> {
        let disp = self
            .dispatcher
            .get()
            .and_then(Weak::upgrade)
            .ok_or(XrayError::Closed)?;
        let target = self.control.selected();
        disp.dial_outbound_udp(&target, dest).await
    }
}

pub fn NewSelector(
    cfg: &OutboundDetourConfig,
    _ctx: &ProxyBuildContext,
) -> Result<Arc<dyn OutboundHandler>> {
    let settings: SelectorConfig = cfg.settings_as()?;
    if settings.Outbounds.is_empty() {
        return Err(XrayError::Config("selector requires non-empty outbounds".into()));
    }
    let initial = if !settings.Default.is_empty()
        && settings.Outbounds.iter().any(|m| m == &settings.Default)
    {
        settings.Default.clone()
    } else {
        settings.Outbounds[0].clone()
    };
    let control = GroupControl::new(cfg.Tag.clone(), "Selector", settings.Outbounds, initial);
    group_registry().insert(cfg.Tag.clone(), control.clone());
    Ok(Arc::new(SelectorOutbound {
        tag: cfg.Tag.clone(),
        control,
        dispatcher: OnceLock::new(),
    }))
}

pub fn NewUrlTest(
    cfg: &OutboundDetourConfig,
    _ctx: &ProxyBuildContext,
) -> Result<Arc<dyn OutboundHandler>> {
    let settings: UrlTestConfig = cfg.settings_as()?;
    if settings.Outbounds.is_empty() {
        return Err(XrayError::Config("urltest requires non-empty outbounds".into()));
    }
    let initial = if !settings.Pinned.is_empty()
        && settings.Outbounds.iter().any(|m| m == &settings.Pinned)
    {
        settings.Pinned.clone()
    } else {
        settings.Outbounds[0].clone()
    };
    let control = GroupControl::new(cfg.Tag.clone(), "URLTest", settings.Outbounds, initial);
    group_registry().insert(cfg.Tag.clone(), control.clone());
    let tolerance = if settings.Tolerance == 0 {
        50
    } else {
        settings.Tolerance as u64
    };
    Ok(Arc::new(UrlTestOutbound {
        tag: cfg.Tag.clone(),
        control,
        url: settings.Url,
        interval: parse_interval(&settings.Interval),
        tolerance,
        pinned: settings.Pinned,
        dispatcher: OnceLock::new(),
    }))
}
