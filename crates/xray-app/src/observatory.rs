//! Periodic HTTP probes through tagged outbounds. Build an `Arc<Observer>`
//! with `Default` before building the router. Populate `Router::set_outbound_tags`
//! after each registry change, then call `start` (or `start_burst`) once the dispatcher
//! can dial those tags. The instance cancellation token stops in-flight probes too.

use bytes::Bytes;
use futures_util::{StreamExt, stream::FuturesUnordered};
use http::{Method, Request, header};
use http_body_util::{BodyExt, Empty};
use hyper_util::rt::TokioIo;
use rand::Rng;
use serde::Serialize;
use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    sync::{Arc, RwLock},
    time::{Duration, SystemTime},
};
use tokio::{
    sync::watch,
    time::{Instant, sleep, timeout},
};
use tokio_util::sync::CancellationToken;
use url::Url;
use xray_common::{BoxedStream, Destination, Network, Result, XrayError};
use xray_config::{BurstObservatoryConfig, HealthCheckSettings, ObservatoryConfig, TLSConfig};
use xray_proxy::Dispatcher;

const UNREACHABLE: u64 = 99_999_999;
const TIMEOUT: Duration = Duration::from_secs(5);

fn zero(n: &u64) -> bool {
    *n == 0
}

/// Statistics for the last burst sampling window. RTT fields are nanoseconds.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct HealthPingMeasurementResult {
    #[serde(rename = "all", skip_serializing_if = "zero")]
    pub All: u64,
    #[serde(rename = "fail", skip_serializing_if = "zero")]
    pub Fail: u64,
    #[serde(rename = "deviation", skip_serializing_if = "zero")]
    pub Deviation: u64,
    #[serde(rename = "average", skip_serializing_if = "zero")]
    pub Average: u64,
    #[serde(rename = "max", skip_serializing_if = "zero")]
    pub Max: u64,
    #[serde(rename = "min", skip_serializing_if = "zero")]
    pub Min: u64,
}

/// The Go metrics endpoint serializes protobuf fields in snake case and omits zeros.
#[derive(Debug, Clone, Default, Serialize)]
pub struct OutboundStatus {
    #[serde(rename = "alive", skip_serializing_if = "std::ops::Not::not")]
    pub Alive: bool,
    #[serde(rename = "delay", skip_serializing_if = "zero")]
    pub Delay: u64,
    #[serde(rename = "last_error_reason", skip_serializing_if = "String::is_empty")]
    pub LastErrorReason: String,
    #[serde(rename = "outbound_tag")]
    pub OutboundTag: String,
    #[serde(rename = "last_seen_time", skip_serializing_if = "zero")]
    pub LastSeenTime: u64,
    #[serde(rename = "last_try_time", skip_serializing_if = "zero")]
    pub LastTryTime: u64,
    #[serde(rename = "health_ping", skip_serializing_if = "Option::is_none")]
    pub HealthPing: Option<HealthPingMeasurementResult>,
}

#[derive(Default)]
struct Record {
    status: OutboundStatus,
    // Expiration time and RTT, or None for a failed probe.
    samples: VecDeque<(Instant, Option<u64>)>,
}

impl Record {
    fn statistics(&self, now: Instant) -> HealthPingMeasurementResult {
        let valid = self.samples.iter().filter(|(expiry, _)| *expiry >= now);
        let mut stats = HealthPingMeasurementResult::default();
        let mut sum = 0u128;
        let mut min = u64::MAX;
        for &(_, sample) in valid.clone() {
            stats.All += 1;
            if let Some(value) = sample {
                min = min.min(value);
                stats.Max = stats.Max.max(value);
                sum += u128::from(value);
            } else {
                stats.Fail += 1;
            }
        }
        let count = stats.All - stats.Fail;
        if count > 0 {
            stats.Min = min;
            stats.Average = (sum / u128::from(count)) as u64;
            stats.Deviation = if count == 1 {
                stats.Average / 2
            } else {
                let variance = valid
                    .filter_map(|(_, sample)| *sample)
                    .map(|rtt| (stats.Average.abs_diff(rtt) as f64).powi(2))
                    .sum::<f64>();
                (variance / count as f64).sqrt() as u64
            };
        }
        stats
    }

    fn refresh(&mut self, now: Instant) {
        while self
            .samples
            .front()
            .is_some_and(|(expiry, _)| *expiry < now)
        {
            self.samples.pop_front();
        }
        let stats = self.statistics(now);
        self.status.HealthPing = Some(stats);
        self.status.Alive = stats.All > stats.Fail;
        self.status.Delay = stats.Average / 1_000_000;
    }

    fn sample(&mut self, now: Instant, window: &Window, value: Option<u64>) {
        if self.samples.len() == window.count {
            self.samples.pop_front();
        }
        self.samples.push_back((now + 2 * window.period, value));
        self.refresh(now);
    }
}

/// Outbound health shared by the router and metrics handler.
#[derive(Default)]
pub struct Observer {
    tags: watch::Sender<Arc<[String]>>,
    records: RwLock<HashMap<String, Record>>,
}

impl Observer {
    pub(crate) fn set_tags(&self, tags: Arc<[String]>) {
        self.tags.send_if_modified(|current| {
            if *current == tags {
                return false;
            }
            *current = tags;
            true
        });
    }

    fn prune(&self, tags: &[&str]) {
        self.records
            .write()
            .expect("observatory lock")
            .retain(|tag, _| tags.binary_search(&tag.as_str()).is_ok());
    }

    pub(crate) fn measurement(
        &self,
        tag: &str,
    ) -> Option<(bool, u64, Option<HealthPingMeasurementResult>)> {
        let records = self.records.read().expect("observatory lock");
        let record = records.get(tag)?;
        if record
            .samples
            .front()
            .is_some_and(|(expiry, _)| *expiry < Instant::now())
        {
            let stats = record.statistics(Instant::now());
            return Some((
                stats.All > stats.Fail,
                stats.Average / 1_000_000,
                Some(stats),
            ));
        }
        Some((
            record.status.Alive,
            record.status.Delay,
            record.status.HealthPing,
        ))
    }

    pub fn is_alive(&self, tag: &str) -> bool {
        self.measurement(tag).is_some_and(|s| s.0)
    }

    pub fn delay_ms(&self, tag: &str) -> Option<u64> {
        self.measurement(tag)
            .and_then(|(alive, delay, _)| alive.then_some(delay))
    }

    pub fn snapshot(&self) -> BTreeMap<String, OutboundStatus> {
        let now = Instant::now();
        self.records
            .write()
            .expect("observatory lock")
            .iter_mut()
            .map(|(tag, record)| {
                if record
                    .samples
                    .front()
                    .is_some_and(|(expiry, _)| *expiry < now)
                {
                    record.refresh(now);
                }
                (tag.clone(), record.status.clone())
            })
            .collect()
    }

    pub fn Start(
        self: &Arc<Self>,
        cfg: &ObservatoryConfig,
        dialer: Arc<dyn Dispatcher>,
        cancel: CancellationToken,
    ) -> Result<()> {
        if cfg.SubjectSelector.is_empty() {
            return Ok(());
        }
        let url = if cfg.ProbeURL.is_empty() {
            "https://www.google.com/generate_204"
        } else {
            &cfg.ProbeURL
        };
        let plan = Plan {
            selectors: cfg.SubjectSelector.clone(),
            probe: Probe::new(url, Method::GET, TIMEOUT)?,
            interval: if cfg.ProbeInterval.0 <= 0 {
                Duration::from_secs(10)
            } else {
                cfg.ProbeInterval.duration()
            },
            concurrent: cfg.EnableConcurrency,
            window: None,
        };
        self.spawn(plan, dialer, cancel);
        Ok(())
    }

    pub fn start_burst(
        self: &Arc<Self>,
        cfg: &BurstObservatoryConfig,
        dialer: Arc<dyn Dispatcher>,
        cancel: CancellationToken,
    ) -> Result<()> {
        if cfg.SubjectSelector.is_empty() {
            return Ok(());
        }
        let default_ping = HealthCheckSettings::default();
        let ping = cfg.HealthCheck.as_ref().unwrap_or(&default_ping);
        let method = match ping.HttpMethod.trim() {
            "" => Method::HEAD,
            m => m
                .parse()
                .map_err(|_| XrayError::Config("invalid health check HTTP method".into()))?,
        };
        let url = match ping.Destination.trim() {
            "" => "https://connectivitycheck.gstatic.com/generate_204",
            url => url,
        };
        let timeout = if ping.Timeout.0 <= 0 {
            TIMEOUT
        } else {
            ping.Timeout.duration()
        };
        let count = if ping.SamplingCount <= 0 {
            10
        } else {
            ping.SamplingCount as u32
        };
        let interval = if ping.Interval.0 == 0 {
            Duration::from_secs(60)
        } else {
            ping.Interval.duration().max(Duration::from_secs(10))
        };
        let period = interval
            .checked_mul(count)
            .filter(|v| v.as_nanos() <= i64::MAX as u128 / 2)
            .ok_or_else(|| XrayError::Config("burst observation period too long".into()))?;
        let connectivity = match ping.Connectivity.trim() {
            "" => None,
            url => Some(Probe::new(url, method.clone(), timeout)?),
        };
        self.spawn(
            Plan {
                selectors: cfg.SubjectSelector.clone(),
                probe: Probe::new(url, method, timeout)?,
                interval,
                concurrent: true,
                window: Some(Window {
                    count: count as usize,
                    period,
                    connectivity,
                }),
            },
            dialer,
            cancel,
        );
        Ok(())
    }

    fn spawn(self: &Arc<Self>, plan: Plan, dialer: Arc<dyn Dispatcher>, cancel: CancellationToken) {
        if plan.selectors.is_empty() {
            return;
        }
        let engine = Arc::clone(self);
        tokio::spawn(async move {
            let mut tags = engine.tags.subscribe();
            loop {
                let active = Arc::clone(&tags.borrow_and_update());
                let selected: Vec<_> = active
                    .iter()
                    .filter(|t| plan.selectors.iter().any(|s| t.starts_with(s)))
                    .map(String::as_str)
                    .collect();
                engine.prune(&selected);
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => return,
                    _ = tags.changed() => continue,
                    _ = plan.run(&engine, dialer.as_ref(), &selected), if !selected.is_empty() => return,
                }
            }
        });
    }

    pub(crate) fn record(&self, tag: &str, result: Result<Duration>) {
        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let mut records = self.records.write().expect("observatory lock");
        let status = &mut records.entry(tag.into()).or_default().status;
        status.OutboundTag.clone_from(&tag.to_owned());
        status.LastTryTime = now;
        status.Alive = result.is_ok();
        match result {
            Ok(delay) => {
                status.Delay = delay.as_millis() as u64;
                status.LastSeenTime = now;
                status.LastErrorReason.clear();
            }
            Err(err) => {
                status.Delay = UNREACHABLE;
                status.LastErrorReason = err.to_string();
            }
        }
    }
}

struct Window {
    count: usize,
    period: Duration,
    connectivity: Option<Probe>,
}

struct Plan {
    selectors: Vec<String>,
    probe: Probe,
    interval: Duration,
    concurrent: bool,
    window: Option<Window>,
}

impl Plan {
    fn run<'a>(
        &'a self,
        engine: &'a Observer,
        dialer: &'a dyn Dispatcher,
        tags: &'a [&'a str],
    ) -> std::pin::Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        Box::pin(async move {
            if let Some(window) = &self.window {
                let mut first = true;
                loop {
                    let deadline = Instant::now() + window.period;
                    let mut checks = FuturesUnordered::new();
                    for &tag in tags {
                        if first {
                            checks.push(self.check(engine, dialer, tag, Duration::ZERO));
                        }
                        for _ in 0..window.count {
                            let delay = rand::thread_rng().gen_range(Duration::ZERO..window.period);
                            checks.push(self.check(engine, dialer, tag, delay));
                        }
                    }
                    first = false;
                    // The next sampling period cancels any checks still in flight.
                    tokio::select! {
                        _ = tokio::time::sleep_until(deadline) => {},
                        _ = async { while checks.next().await.is_some() {} } => tokio::time::sleep_until(deadline).await,
                    }
                }
            }
            loop {
                if self.concurrent {
                    let mut checks: FuturesUnordered<_> = tags
                        .iter()
                        .map(|tag| self.check(engine, dialer, tag, Duration::ZERO))
                        .collect();
                    while checks.next().await.is_some() {}
                    sleep(self.interval).await;
                } else {
                    for tag in tags {
                        self.check(engine, dialer, tag, Duration::ZERO).await;
                        sleep(self.interval).await;
                    }
                }
            }
        })
    }

    fn check<'a>(
        &'a self,
        engine: &'a Observer,
        dialer: &'a dyn Dispatcher,
        tag: &'a str,
        delay: Duration,
    ) -> std::pin::Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        Box::pin(async move {
            if !delay.is_zero() {
                sleep(delay).await;
            }
            let result = self
                .probe
                .measure(Some((dialer, tag)), self.window.is_some())
                .await;
            if let Some(window) = &self.window {
                if result.is_err()
                    && let Some(connectivity) = &window.connectivity
                    && connectivity.measure(None, true).await.is_err()
                {
                    return;
                }
                let mut records = engine.records.write().expect("observatory lock");
                let record = records.entry(tag.into()).or_default();
                tag.clone_into(&mut record.status.OutboundTag);
                record.sample(
                    Instant::now(),
                    window,
                    result.ok().map(|d| d.as_nanos() as u64),
                );
            } else {
                engine.record(tag, result);
            }
        })
    }
}

struct Probe {
    destination: Destination,
    tls: Option<TLSConfig>,
    request: Request<Empty<Bytes>>,
    timeout: Duration,
}

impl Probe {
    fn new(url: &str, method: Method, timeout: Duration) -> Result<Self> {
        let invalid = || XrayError::Config("invalid observatory HTTP(S) URL".into());
        let url = Url::parse(url).map_err(|_| invalid())?;
        let tls = match url.scheme() {
            "https" => Some(TLSConfig {
                ALPN: vec!["http/1.1".into()],
                ..Default::default()
            }),
            "http" => None,
            _ => return Err(invalid()),
        };
        let destination = Destination {
            Network: Network::TCP,
            Address: url.host_str().ok_or_else(invalid)?.parse()?,
            Port: url.port_or_known_default().ok_or_else(invalid)?,
        };
        let request = Request::builder()
            .method(method)
            .uri(&url[url::Position::BeforePath..url::Position::AfterQuery])
            .header(
                header::HOST,
                &url[url::Position::BeforeHost..url::Position::AfterPort],
            )
            .header(header::CONNECTION, "close")
            .header(header::ACCEPT, "*/*")
            .body(Empty::new())
            .map_err(|_| invalid())?;
        Ok(Self {
            destination,
            tls,
            request,
            timeout,
        })
    }

    async fn measure(
        &self,
        outbound: Option<(&dyn Dispatcher, &str)>,
        drain: bool,
    ) -> Result<Duration> {
        let start = Instant::now();
        timeout(self.timeout, async {
            let mut stream: BoxedStream = if let Some((dispatcher, tag)) = outbound {
                dispatcher.dial_outbound_tcp(tag, &self.destination).await?
            } else {
                Box::new(
                    tokio::net::TcpStream::connect((
                        self.destination.Address.host().as_ref(),
                        self.destination.Port,
                    ))
                    .await?,
                )
            };
            if let Some(config) = &self.tls {
                stream = xray_transport::tls::UClient(
                    stream,
                    &self.destination.Address.host(),
                    config,
                    false,
                )
                .await?;
            }
            self.exchange(stream, drain).await?;
            Ok(start.elapsed())
        })
        .await
        .map_err(|_| XrayError::Timeout)?
    }

    async fn exchange(&self, stream: BoxedStream, drain: bool) -> Result<()> {
        fn protocol(err: hyper::Error) -> XrayError {
            XrayError::Protocol(err.to_string())
        }
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .map_err(protocol)?;
        let request = async {
            // Any valid response, including a redirect, proves that the outbound works.
            let response = sender
                .send_request(self.request.clone())
                .await
                .map_err(protocol)?;
            if drain && self.request.method() == Method::GET {
                let mut body = response.into_body();
                while let Some(frame) = body.frame().await {
                    frame.map_err(protocol)?;
                }
            }
            Ok(())
        };
        tokio::pin!(request);
        tokio::select! {
            result = &mut request => result,
            done = connection => { done.map_err(protocol)?; request.await }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn observer_update_status_prunes_stale_and_clears_all() {
        let observer = Observer::default();
        observer.record("keep", Ok(Duration::from_millis(42)));
        observer.record("drop", Err(XrayError::Timeout));
        assert_eq!(observer.snapshot()["drop"].Delay, UNREACHABLE);
        observer.prune(&["keep"]);
        assert_eq!(observer.delay_ms("keep"), Some(42));
        assert!(!observer.snapshot().contains_key("drop"));
        let last = observer.snapshot()["keep"].LastSeenTime;
        observer.record("keep", Err(XrayError::Closed));
        assert_eq!(observer.snapshot()["keep"].LastSeenTime, last);
        assert!(!observer.is_alive("keep"));
        observer.prune(&[]);
        assert!(observer.snapshot().is_empty());
    }

    #[test]
    fn health_ping_results_and_expiry() {
        let mut record = Record::default();
        let window = Window {
            count: 4,
            period: Duration::from_millis(5),
            connectivity: None,
        };
        let now = Instant::now();
        for rtt in [60, 140, 60, 140, 60, 60, 140, 60, 140] {
            record.sample(now, &window, Some(rtt));
        }
        let mut expected = HealthPingMeasurementResult {
            All: 4,
            Fail: 0,
            Deviation: 40,
            Average: 100,
            Max: 140,
            Min: 60,
        };
        assert_eq!(record.statistics(now), expected);
        for _ in 0..2 {
            record.sample(now, &window, None);
        }
        expected.Fail = 2;
        assert_eq!(record.statistics(now), expected);
        for _ in 0..2 {
            record.sample(now, &window, None);
        }
        assert_eq!(
            record.statistics(now),
            HealthPingMeasurementResult {
                All: 4,
                Fail: 4,
                ..Default::default()
            }
        );
        assert!(!record.status.Alive);
        let later = now + Duration::from_millis(11);
        assert_eq!(
            record.statistics(later),
            HealthPingMeasurementResult::default()
        );
        record.sample(later, &window, Some(60));
        assert_eq!(record.statistics(later).Deviation, 30);
        record.sample(later, &window, Some(140));
        assert_eq!(
            record.statistics(later),
            HealthPingMeasurementResult {
                All: 2,
                Fail: 0,
                ..expected
            }
        );
    }

    #[tokio::test]
    async fn probe_sends_path_and_host_without_following_redirects() {
        let (client, mut server) = tokio::io::duplex(1024);
        let probe = Probe::new("http://[::1]:8080/path?x=3#ignore", Method::GET, TIMEOUT).unwrap();
        let response = async {
            let mut request = vec![0; 1024];
            let n = server.read(&mut request).await.unwrap();
            let raw = std::str::from_utf8(&request[..n]).unwrap();
            assert!(raw.starts_with("GET /path?x=3 HTTP/1.1\r\n"));
            assert!(raw.contains("host: [::1]:8080\r\n"));
            server
                .write_all(
                    b"HTTP/1.1 302 Found\r\nLocation: /elsewhere\r\nContent-Length: 0\r\n\r\n",
                )
                .await
                .unwrap();
        };
        let (result, ()) = tokio::join!(probe.exchange(Box::new(client), false), response);
        result.unwrap();
    }

    #[test]
    fn health_ping_zero_rtt_keeps_zero_minimum() {
        let mut record = Record::default();
        let window = Window {
            count: 4,
            period: Duration::from_millis(5),
            connectivity: None,
        };
        let now = Instant::now();
        record.sample(now, &window, Some(0));
        record.sample(now, &window, Some(100));
        assert_eq!(
            record.statistics(now),
            HealthPingMeasurementResult {
                All: 2,
                Fail: 0,
                Deviation: 50,
                Average: 50,
                Max: 100,
                Min: 0
            }
        );
    }

    #[test]
    fn snapshot_json_uses_proto_field_names_and_omits_zero_values() {
        let observer = Observer::default();
        observer.record("live", Ok(Duration::from_millis(15)));
        observer.record("dead", Err(XrayError::Timeout));
        let value = serde_json::to_value(observer.snapshot()).unwrap();
        assert_eq!(value["live"]["alive"], true);
        assert_eq!(value["live"]["delay"], 15);
        assert_eq!(value["live"]["outbound_tag"], "live");
        assert!(value["live"].get("last_error_reason").is_none());
        assert!(value["live"].get("health_ping").is_none());
        assert!(value["live"]["last_seen_time"].as_u64().unwrap() > 0);
        assert_eq!(value["dead"]["delay"], UNREACHABLE);
        assert!(value["dead"].get("alive").is_none());
        assert!(value["dead"]["last_error_reason"].is_string());
        assert!(value["dead"].get("last_seen_time").is_none());
    }

    #[test]
    fn probe_validates_scheme_and_builds_tls_probe() {
        assert!(Probe::new("ftp://example.com/x", Method::GET, TIMEOUT).is_err());
        let probe =
            Probe::new("https://example.com:8443/probe?q=1", Method::HEAD, TIMEOUT).unwrap();
        assert_eq!(
            probe.destination,
            Destination {
                Network: Network::TCP,
                Address: "example.com".parse().unwrap(),
                Port: 8443,
            }
        );
        assert!(probe.tls.is_some());
        assert_eq!(probe.request.method(), Method::HEAD);
    }
}
