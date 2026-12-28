//! Shared HTTP helpers for the network-backed XDrive adapters.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio_util::sync::CancellationToken;
use xray_common::{Address, Destination};
use xray_config::{StreamConfig, XmuxConfig};

use super::xmux::XmuxPool;
use super::{Error, Result};

pub(crate) const DRIVE_MAX_ATTEMPTS: usize = 8;
pub(crate) const DRIVE_INITIAL_BACKOFF: Duration = Duration::from_millis(200);
pub(crate) const DRIVE_MAX_BACKOFF: Duration = Duration::from_secs(8);
pub(crate) const DRIVE_TIMEOUT: Duration = Duration::from_secs(60);

pub(crate) async fn resolve_front(front: &Destination) -> Result<SocketAddr> {
    match &front.Address {
        Address::IPv4(ip) => Ok(SocketAddr::new((*ip).into(), front.Port)),
        Address::IPv6(ip) => Ok(SocketAddr::new((*ip).into(), front.Port)),
        Address::Domain(domain) => {
            let mut addrs: Vec<SocketAddr> = tokio::net::lookup_host((domain.as_str(), 443))
                .await
                .map_err(|e| Error::Message(format!("failed to resolve front {domain}: {e}")))?
                .collect();
            if addrs.is_empty() {
                return Err(Error::Message(format!("no address for front {domain}")));
            }
            addrs.sort_by_key(|a| !a.is_ipv4());
            Ok(SocketAddr::new(addrs[0].ip(), front.Port))
        }
    }
}

/// One pooled HTTP connection exposed to `splithttp::XmuxManager`.
pub(crate) struct HttpConn {
    client: reqwest::Client,
    closed: AtomicBool,
}

impl HttpConn {
    pub fn new(client: reqwest::Client) -> Self {
        Self {
            client,
            closed: AtomicBool::new(false),
        }
    }

    pub fn client(&self) -> &reqwest::Client {
        &self.client
    }
}

impl crate::splithttp::XmuxConn for HttpConn {
    fn IsClosed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    fn Close(&self) {
        self.closed.store(true, Ordering::Release);
    }
}

#[derive(Clone)]
struct HttpClientFactory {
    insecure: bool,
    follow_redirects: bool,
    resolves: Vec<(String, SocketAddr)>,
    keepalive: Option<Duration>,
}

impl HttpClientFactory {
    async fn new(
        stream: &StreamConfig,
        front: Option<&Destination>,
        hosts: &[String],
        follow_redirects: bool,
        keep_alive_period: i64,
    ) -> Result<Self> {
        let insecure = stream.Security.eq_ignore_ascii_case("tls")
            && stream.TLSSettings.as_ref().is_some_and(|t| t.AllowInsecure);
        let mut resolves = Vec::new();
        if let Some(front) = front {
            let addr = resolve_front(front).await?;
            let mut seen = std::collections::BTreeSet::new();
            for host in hosts {
                if host.is_empty() || !seen.insert(host.clone()) {
                    continue;
                }
                let target =
                    SocketAddr::new(addr.ip(), if addr.port() != 0 { addr.port() } else { 443 });
                resolves.push((host.clone(), target));
            }
        }
        let keepalive =
            (keep_alive_period > 0).then(|| Duration::from_secs(keep_alive_period as u64));
        let factory = Self {
            insecure,
            follow_redirects,
            resolves,
            keepalive,
        };
        // Validate the builder configuration eagerly so pool construction can
        // use an infallible factory.
        let _ = factory.try_build()?;
        Ok(factory)
    }

    fn try_build(&self) -> Result<reqwest::Client> {
        let mut builder = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(30))
            .pool_max_idle_per_host(8);
        builder = if self.follow_redirects {
            builder.redirect(reqwest::redirect::Policy::limited(10))
        } else {
            builder.redirect(reqwest::redirect::Policy::none())
        };
        if self.insecure {
            builder = builder.danger_accept_invalid_certs(true);
        }
        if let Some(period) = self.keepalive {
            builder = builder
                .tcp_keepalive(Some(period))
                .http2_keep_alive_interval(period)
                .http2_keep_alive_timeout(period.max(Duration::from_secs(1)))
                .http2_keep_alive_while_idle(true);
        }
        for (host, target) in &self.resolves {
            builder = builder.resolve(host, *target);
        }
        builder
            .build()
            .map_err(|e| Error::Message(format!("failed to build HTTP client: {e}")))
    }

    fn build(&self) -> reqwest::Client {
        self.try_build()
            .expect("validated HTTP client configuration")
    }
}

/// Build an XMUX-pooled HTTP client honoring the transport's TLS-insecure
/// switch, optional front override, and every XMUX tuning parameter.
pub(crate) async fn build_http_pool(
    stream: &StreamConfig,
    front: Option<&Destination>,
    hosts: &[String],
    follow_redirects: bool,
    xmux: &XmuxConfig,
    lanes: usize,
) -> Result<XmuxPool<HttpConn>> {
    let factory = HttpClientFactory::new(
        stream,
        front,
        hosts,
        follow_redirects,
        xmux.HKeepAlivePeriod,
    )
    .await?;
    Ok(XmuxPool::new(
        xmux,
        move || HttpConn::new(factory.build()),
        lanes,
    ))
}

pub(crate) async fn sleep_ctx(cancel: &CancellationToken, delay: Duration) -> Result<()> {
    if delay.is_zero() {
        if cancel.is_cancelled() {
            return Err(Error::Closed);
        }
        return Ok(());
    }
    tokio::select! {
        biased;
        _ = cancel.cancelled() => Err(Error::Closed),
        _ = tokio::time::sleep(delay) => Ok(()),
    }
}

pub(crate) fn jitter(backoff: Duration) -> Duration {
    let half = backoff / 2;
    let base = half.as_millis() as u64;
    if base == 0 {
        return half;
    }
    let extra = rand::Rng::gen_range(&mut rand::thread_rng(), 0..base.max(1));
    Duration::from_millis(base + extra)
}

pub(crate) async fn read_limited(mut resp: reqwest::Response, limit: usize) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| Error::Message(format!("failed to read response: {e}")))?
    {
        if out.len().saturating_add(chunk.len()) > limit {
            return Err(Error::Permanent(format!(
                "adapter response exceeds the {limit} byte cap"
            )));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

pub(crate) fn retryable_status(status: u16) -> bool {
    matches!(status, 429 | 500 | 502 | 503 | 504)
}

/// Parse the HTTP-date format used by `Retry-After` into a delay.
pub(crate) fn parse_retry_after(value: &str) -> Option<Duration> {
    let trimmed = value.trim();
    if !trimmed.is_empty() && trimmed.chars().all(|c| c.is_ascii_digit()) {
        let secs: u64 = trimmed.parse().ok()?;
        if secs > 0 {
            return Some(Duration::from_secs(secs).min(DRIVE_MAX_BACKOFF));
        }
        return None;
    }
    let when = httpdate_parse(trimmed)?;
    let now = std::time::SystemTime::now();
    when.duration_since(now)
        .ok()
        .map(|d| d.min(DRIVE_MAX_BACKOFF))
}

/// Tiny RFC 7231 IMF-fixdate parser (used only for Retry-After).
fn httpdate_parse(value: &str) -> Option<std::time::SystemTime> {
    let parts: Vec<&str> = value.split_whitespace().collect();
    if parts.len() != 6 {
        return None;
    }
    let day: u32 = parts[1].parse().ok()?;
    let month = match parts[2] {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    };
    let year: i32 = parts[3].parse().ok()?;
    let time: Vec<&str> = parts[4].split(':').collect();
    if time.len() != 3 {
        return None;
    }
    let hour: u32 = time[0].parse().ok()?;
    let minute: u32 = time[1].parse().ok()?;
    let second: u32 = time[2].parse().ok()?;
    let date =
        time::Date::from_calendar_date(year, time::Month::try_from(month as u8).ok()?, day as u8)
            .ok()?;
    let clock = time::Time::from_hms(hour as u8, minute as u8, second as u8).ok()?;
    let dt = date.with_time(clock).assume_utc();
    let unix = dt.unix_timestamp();
    if unix < 0 {
        return None;
    }
    Some(std::time::UNIX_EPOCH + Duration::from_secs(unix as u64))
}
