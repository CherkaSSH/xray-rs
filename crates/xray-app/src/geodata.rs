//! Scheduled geodata asset updater matching `app/geodata`.
//!
//! Downloads HTTPS assets (optionally through a configured outbound), verifies
//! gzip compression and size limits, atomically replaces the local `.dat`
//! files and reloads [`GeoDataLoader`] caches.

use async_trait::async_trait;
use bytes::Bytes;
use croner::{
    CivilDateTime, Cron, CronDateTime, Resolution,
    parser::{CronParser, Seconds, Year},
};
use flate2::read::GzDecoder;
use http::{Method, Request, header};
use http_body_util::{BodyExt, Full};
use hyper::{
    body::Incoming,
    client::conn::{http1, http2},
};
use hyper_util::rt::{TokioExecutor, TokioIo};
use std::{
    env,
    fs::{self, File, OpenOptions},
    io::{self, Cursor, Read, Write},
    path::{Component, Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};
use time::{Date, Month, OffsetDateTime, PrimitiveDateTime, Time};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use url::Url;
use xray_common::{
    Address, BoxedStream, Destination, Network, Result, XrayError,
    log::{RecordGeneral, Severity},
};
use xray_config::{GeoDataLoader, GeodataAssetConfig, GeodataConfig, TLSConfig};
use xray_transport::{DefaultSystemDialer, SystemDialer, tls::TlsClient};

const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_DOWNLOAD_SIZE: usize = 256 * 1024 * 1024;
const MAX_REDIRECTS: usize = 20;
/// Rejected by Lua and ignored by the geodata reader.
const LUA_GUARD_HEADER: [u8; 3] = [0x12, 0x01, 0x00];

const CHROME_UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/160.0.0.0 Safari/537.36";
const CHROME_UA_CH: &str =
    "\"Chromium\";v=\"160\", \"Not=A?Brand\";v=\"24\", \"Google Chrome\";v=\"160\"";
const ACCEPT_NAV: &str = "text/html,application/xhtml+xml,application/xml;q=0.9,image/jxl,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7";

/// Resolves an outbound tag (or the default route when empty) to a TCP stream
/// for geodata downloads.
#[async_trait]
pub trait GeoDataDialer: Send + Sync + 'static {
    async fn dial_tagged(&self, outbound: &str, dest: &Destination) -> Result<BoxedStream>;
}

enum Schedule {
    Cron(Box<Cron>),
    Every(Duration),
}

impl Schedule {
    fn parse(spec: &str) -> Result<Self> {
        let spec = spec.trim();
        if spec.is_empty() {
            return Err(XrayError::Config("invalid geodata cron".into()));
        }
        if spec
            .get(..6)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("@every"))
        {
            let rest = &spec[6..];
            if !rest.is_empty() && !rest.chars().next().is_some_and(char::is_whitespace) {
                return Err(XrayError::Config(format!("invalid geodata cron: {spec}")));
            }
            let rest = rest.trim();
            if rest.is_empty() {
                return Err(XrayError::Config(format!("invalid geodata cron: {spec}")));
            }
            let nanos = parse_duration(rest)
                .ok_or_else(|| XrayError::Config(format!("invalid geodata cron: {spec}")))?;
            if nanos < 60_000_000_000 {
                return Err(XrayError::Config(
                    "geodata cron interval must be at least 1 minute".into(),
                ));
            }
            let nanos = u64::try_from(nanos)
                .map_err(|_| XrayError::Config(format!("invalid geodata cron: {spec}")))?;
            return Ok(Self::Every(Duration::from_nanos(nanos)));
        }
        let parser = CronParser::builder()
            .seconds(Seconds::Disallowed)
            .year(Year::Disallowed)
            .build();
        let cron = parser
            .parse(spec)
            .map_err(|error| XrayError::Config(format!("invalid geodata cron: {error}")))?;
        Ok(Self::Cron(Box::new(cron)))
    }

    fn next_delay(&self, now: LocalDateTime) -> Option<Duration> {
        match self {
            Self::Every(interval) => Some(*interval),
            Self::Cron(cron) => {
                let next = cron.find_next_occurrence(&now, false).ok()?;
                let delta = next.0 - now.0;
                if delta.is_negative() {
                    Some(Duration::ZERO)
                } else {
                    Some(Duration::from_nanos(delta.whole_nanoseconds() as u64))
                }
            }
        }
    }
}

fn parse_duration(s: &str) -> Option<i128> {
    let input = s.trim();
    if input.is_empty() {
        return Some(0);
    }
    let mut s = input.strip_prefix('-').unwrap_or(input);
    if s.is_empty() {
        return None;
    }
    let mut total = 0i128;
    while !s.is_empty() {
        let end = s.find(|c: char| !c.is_ascii_digit() && c != '.')?;
        let (num, rest) = s.split_at(end);
        let (unit, multiplier) = [
            ("ns", 1),
            ("us", 1000),
            ("µs", 1000),
            ("μs", 1000),
            ("ms", 1_000_000),
            ("s", 1_000_000_000),
            ("m", 60_000_000_000),
            ("h", 3_600_000_000_000i128),
        ]
        .into_iter()
        .find(|(unit, _)| rest.starts_with(unit))?;
        let (integer, fraction) = num.split_once('.').unwrap_or((num, ""));
        if integer.is_empty() && fraction.is_empty() {
            return None;
        }
        if !integer.is_empty() {
            total = total.checked_add(integer.parse::<i128>().ok()?.checked_mul(multiplier)?)?;
        }
        if !fraction.is_empty() {
            if !fraction.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let digits = &fraction[..fraction.len().min(20)];
            total = total.checked_add(
                digits.parse::<i128>().ok()? * multiplier / 10i128.pow(digits.len() as u32),
            )?;
        }
        s = &rest[unit.len()..];
    }
    if input.starts_with('-') {
        total = -total;
    }
    Some(total)
}

/// A local wall-clock date/time used to evaluate cron schedules with `croner`
/// without pulling in `chrono` directly.
#[derive(Clone, Copy, Debug)]
struct LocalDateTime(OffsetDateTime);

impl LocalDateTime {
    fn now() -> Self {
        Self(OffsetDateTime::now_local().unwrap_or_else(|_| OffsetDateTime::now_utc()))
    }
}

impl CronDateTime for LocalDateTime {
    fn to_civil(&self) -> CivilDateTime {
        CivilDateTime::from_ymd_hms_opt(
            self.0.year(),
            u32::from(u8::from(self.0.month())),
            u32::from(self.0.day()),
            u32::from(self.0.hour()),
            u32::from(self.0.minute()),
            u32::from(self.0.second()),
        )
        .expect("OffsetDateTime components form a valid civil time")
    }

    fn civil_weekday(&self) -> croner::Weekday {
        use time::Weekday as W;
        match self.0.weekday() {
            W::Sunday => croner::Weekday::Sunday,
            W::Monday => croner::Weekday::Monday,
            W::Tuesday => croner::Weekday::Tuesday,
            W::Wednesday => croner::Weekday::Wednesday,
            W::Thursday => croner::Weekday::Thursday,
            W::Friday => croner::Weekday::Friday,
            W::Saturday => croner::Weekday::Saturday,
        }
    }

    fn resolve_civil(
        &self,
        civil: CivilDateTime,
    ) -> std::result::Result<Resolution<Self>, croner::errors::CronError> {
        let month = Month::try_from(civil.month() as u8)
            .map_err(|_| croner::errors::CronError::InvalidTime)?;
        let date = Date::from_calendar_date(civil.year(), month, civil.day() as u8)
            .map_err(|_| croner::errors::CronError::InvalidTime)?;
        let time = Time::from_hms(
            civil.hour() as u8,
            civil.minute() as u8,
            civil.second() as u8,
        )
        .map_err(|_| croner::errors::CronError::InvalidTime)?;
        let value = PrimitiveDateTime::new(date, time).assume_offset(self.0.offset());
        Ok(Resolution::Single(Self(value)))
    }

    fn checked_add_seconds(&self, seconds: i64) -> Option<Self> {
        self.0
            .checked_add(time::Duration::seconds(seconds))
            .map(Self)
    }

    fn cmp_instant(&self, other: &Self) -> std::cmp::Ordering {
        self.0.cmp(&other.0)
    }
}

struct Stage {
    target: PathBuf,
    temp: PathBuf,
}

impl Drop for Stage {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.temp);
    }
}

struct TempGuard {
    path: PathBuf,
    keep: bool,
}

impl Drop for TempGuard {
    fn drop(&mut self) {
        if !self.keep {
            let _ = fs::remove_file(&self.path);
        }
    }
}

struct Swap {
    target: PathBuf,
    backup: PathBuf,
    had_original: bool,
}

/// Downloads and atomically replaces configured geodata assets on a cron
/// schedule, then clears [`GeoDataLoader`] caches.
pub struct GeoDataUpdater {
    cancel: CancellationToken,
    assets: Vec<GeodataAssetConfig>,
    geodata: Arc<GeoDataLoader>,
    dialer: Option<Arc<dyn GeoDataDialer>>,
    outbound: String,
    schedule: Option<Arc<Schedule>>,
    tls: TLSConfig,
    dirs: Vec<PathBuf>,
    running: AtomicBool,
    task: Mutex<Option<JoinHandle<()>>>,
}

impl GeoDataUpdater {
    pub fn New(
        cfg: &GeodataConfig,
        geodata: Arc<GeoDataLoader>,
        dialer: Option<Arc<dyn GeoDataDialer>>,
    ) -> Result<Self> {
        let tls = TLSConfig {
            ALPN: vec!["h2".into(), "http/1.1".into()],
            ..Default::default()
        };
        Self::with_dirs(cfg, geodata, dialer, asset_dirs(), tls)
    }

    fn with_dirs(
        cfg: &GeodataConfig,
        geodata: Arc<GeoDataLoader>,
        dialer: Option<Arc<dyn GeoDataDialer>>,
        dirs: Vec<PathBuf>,
        tls: TLSConfig,
    ) -> Result<Self> {
        let spec = cfg.Cron.as_deref().map(str::trim).unwrap_or("");
        if spec.is_empty() {
            return Ok(Self {
                cancel: CancellationToken::new(),
                assets: Vec::new(),
                geodata,
                dialer,
                outbound: cfg.Outbound.clone(),
                schedule: None,
                tls,
                dirs,
                running: AtomicBool::new(false),
                task: Mutex::new(None),
            });
        }
        let schedule = Some(Arc::new(Schedule::parse(spec)?));
        if cfg.Assets.len() > 100 {
            return Err(XrayError::Config(
                "geodata supports at most 100 assets".into(),
            ));
        }
        for asset in &cfg.Assets {
            validate_asset_file(&asset.File)?;
            validate_asset_url(&asset.URL)?;
            let _ = resolve_asset(&asset.File, &dirs).map_err(|_| {
                XrayError::Config(format!("invalid geodata asset file: {}", asset.File))
            })?;
        }
        if let Some(spec) = cfg.Cron.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            RecordGeneral(
                Severity::Info,
                None,
                "app/geodata",
                &format!("scheduled geodata reload with cron: {spec}"),
            );
        }
        Ok(Self {
            cancel: CancellationToken::new(),
            assets: cfg.Assets.clone(),
            geodata,
            dialer,
            outbound: cfg.Outbound.clone(),
            schedule,
            tls,
            dirs,
            running: AtomicBool::new(false),
            task: Mutex::new(None),
        })
    }

    /// Start the background schedule task. Idempotent when already running.
    pub fn Start(self: &Arc<Self>) -> Result<()> {
        let mut task = self.task.lock().unwrap_or_else(|e| e.into_inner());
        if task.is_some() {
            return Ok(());
        }
        let Some(schedule) = self.schedule.clone() else {
            return Ok(());
        };
        let this = Arc::clone(self);
        let cancel = self.cancel.clone();
        let handle = tokio::spawn(async move { this.run(schedule, cancel).await });
        *task = Some(handle);
        self.running.store(true, Ordering::Release);
        Ok(())
    }

    /// Cancel and await the background task.
    pub async fn Close(&self) {
        self.cancel.cancel();
        let handle = self.task.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(handle) = handle {
            let _ = handle.await;
        }
        self.running.store(false, Ordering::Release);
    }

    /// Perform one download/reload cycle immediately.
    pub async fn update(&self) -> Result<()> {
        self.execute().await
    }

    async fn run(self: Arc<Self>, schedule: Arc<Schedule>, cancel: CancellationToken) {
        loop {
            let delay = schedule
                .next_delay(LocalDateTime::now())
                .unwrap_or(Duration::from_secs(60));
            tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                _ = tokio::time::sleep(delay) => {}
            }
            if cancel.is_cancelled() {
                break;
            }
            let result = tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                result = self.execute() => result,
            };
            if let Err(error) = result {
                RecordGeneral(
                    Severity::Error,
                    None,
                    "app/geodata",
                    &format!("scheduled geodata reload failed > {error}"),
                );
            }
        }
    }

    async fn execute(&self) -> Result<()> {
        if self.assets.is_empty() {
            self.geodata.reload();
            return Ok(());
        }
        let mut staged = Vec::with_capacity(self.assets.len());
        for asset in &self.assets {
            staged.push(self.download_one(asset).await?);
        }
        if self.cancel.is_cancelled() {
            return Err(XrayError::Closed);
        }
        let tx = swap_all(&staged)?;
        self.geodata.reload();
        commit_swaps(tx)?;
        Ok(())
    }

    async fn download_one(&self, asset: &GeodataAssetConfig) -> Result<Stage> {
        let target = resolve_asset(&asset.File, &self.dirs).map_err(|_| {
            XrayError::Config(format!("invalid geodata asset file: {}", asset.File))
        })?;
        RecordGeneral(
            Severity::Info,
            None,
            "app/geodata",
            &format!(
                "downloading geodata asset from {} to {}",
                asset.URL,
                target.display()
            ),
        );
        let parent = target
            .parent()
            .ok_or_else(|| XrayError::Config("invalid geodata asset file".into()))?;
        fs::create_dir_all(parent)?;
        let (mut file, temp) = create_temp_file(parent, &target, ".tmp")?;
        let mut guard = TempGuard {
            path: temp.clone(),
            keep: false,
        };
        file.write_all(&LUA_GUARD_HEADER)?;
        self.fetch(&asset.URL, &mut file).await?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o644))?;
        }
        drop(file);
        guard.keep = true;
        Ok(Stage { target, temp })
    }

    async fn fetch(&self, raw_url: &str, out: &mut File) -> Result<()> {
        let mut url = Url::parse(raw_url)
            .map_err(|error| XrayError::Config(format!("invalid geodata URL: {error}")))?;
        for redirect in 0..=MAX_REDIRECTS {
            if url.scheme() != "https" {
                return Err(XrayError::Config(
                    "geodata assets require an HTTPS URL".into(),
                ));
            }
            let host = url
                .host_str()
                .ok_or_else(|| XrayError::Config("geodata URL missing host".into()))?
                .to_owned();
            let port = url.port_or_known_default().unwrap_or(443);
            let address: Address = host
                .parse()
                .map_err(|_| XrayError::Config(format!("invalid geodata host: {host}")))?;
            let dest = Destination {
                Network: Network::TCP,
                Address: address,
                Port: port,
            };
            let stream = match &self.dialer {
                Some(dialer) => dialer.dial_tagged(&self.outbound, &dest).await?,
                None => DefaultSystemDialer::new(None).DialTCP(&dest, None).await?,
            };
            let tls = TlsClient::new(&self.tls)?;
            let name = host.trim_start_matches('[').trim_end_matches(']');
            let stream = tls.connect(stream, name, false).await?;
            let use_h2 = stream.alpn().is_some_and(|alpn| alpn == b"h2");
            let mut sender = if use_h2 {
                let (sender, connection) =
                    http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
                        .await
                        .map_err(|error| XrayError::Protocol(error.to_string()))?;
                tokio::spawn(async move {
                    if let Err(error) = connection.await {
                        tracing::debug!(%error, "geodata HTTP/2 connection closed");
                    }
                });
                HttpSender::H2(sender)
            } else {
                let (sender, connection) = http1::handshake(TokioIo::new(stream))
                    .await
                    .map_err(|error| XrayError::Protocol(error.to_string()))?;
                tokio::spawn(async move {
                    if let Err(error) = connection.await {
                        tracing::debug!(%error, "geodata HTTP connection closed");
                    }
                });
                HttpSender::H1(sender)
            };
            let host_header = if url.port().is_some() {
                format!("{host}:{port}")
            } else {
                host.clone()
            };
            let target = {
                let path = &url[url::Position::BeforePath..url::Position::AfterQuery];
                if path.is_empty() { "/" } else { path }
            };
            let mut builder = Request::builder()
                .method(Method::GET)
                .uri(if use_h2 {
                    format!("https://{host_header}{target}")
                } else {
                    target.to_owned()
                })
                .header(header::USER_AGENT, CHROME_UA)
                .header(header::ACCEPT, ACCEPT_NAV)
                .header(header::ACCEPT_LANGUAGE, "en-US,en;q=0.9")
                .header(header::CACHE_CONTROL, "max-age=0")
                .header(header::UPGRADE_INSECURE_REQUESTS, "1")
                .header(header::DNT, "1")
                .header("sec-ch-ua", CHROME_UA_CH)
                .header("sec-ch-ua-mobile", "?0")
                .header("sec-ch-ua-platform", "\"Windows\"")
                .header("sec-fetch-site", "none")
                .header("sec-fetch-mode", "navigate")
                .header("sec-fetch-user", "?1")
                .header("sec-fetch-dest", "document")
                .header("priority", "u=0, i");
            if !use_h2 {
                builder = builder
                    .header(header::HOST, host_header)
                    .header(header::CONNECTION, "close");
            }
            let request = builder
                .body(Full::new(Bytes::new()))
                .map_err(|error| XrayError::Protocol(error.to_string()))?;
            sender.ready().await?;
            let response = sender.send_request(request).await?;
            let status = response.status();
            if status.is_redirection() {
                let location = response
                    .headers()
                    .get(header::LOCATION)
                    .and_then(|value| value.to_str().ok())
                    .ok_or_else(|| XrayError::Protocol("redirect without Location".into()))?;
                let next = url
                    .join(location)
                    .map_err(|error| XrayError::Protocol(error.to_string()))?;
                if next.scheme() != "https" {
                    return Err(XrayError::Protocol(format!(
                        "redirected to non-https URL: {next}"
                    )));
                }
                if redirect == MAX_REDIRECTS {
                    return Err(XrayError::Protocol("stopped after 20 redirects".into()));
                }
                url = next;
                continue;
            }
            if !status.is_success() {
                return Err(XrayError::Protocol(format!(
                    "unexpected status code: {}",
                    status.as_u16()
                )));
            }
            if let Some(length) = response
                .headers()
                .get(header::CONTENT_LENGTH)
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.parse::<u64>().ok())
                && length > MAX_DOWNLOAD_SIZE as u64
            {
                return Err(XrayError::Protocol(
                    "geodata download exceeds 256 MiB".into(),
                ));
            }
            let mut body = response.into_body();
            let mut compressed = Vec::new();
            loop {
                match tokio::time::timeout(IDLE_TIMEOUT, body.frame()).await {
                    Ok(Some(Ok(frame))) => {
                        if let Ok(data) = frame.into_data() {
                            if compressed.len().saturating_add(data.len()) > MAX_DOWNLOAD_SIZE {
                                return Err(XrayError::Protocol(
                                    "geodata download exceeds 256 MiB".into(),
                                ));
                            }
                            compressed.extend_from_slice(&data);
                        }
                    }
                    Ok(Some(Err(error))) => {
                        return Err(XrayError::Protocol(error.to_string()));
                    }
                    Ok(None) => break,
                    Err(_) => {
                        return Err(XrayError::Protocol("connection idle timeout".into()));
                    }
                }
            }
            write_body(&compressed, out)?;
            return Ok(());
        }
        Err(XrayError::Protocol("stopped after 20 redirects".into()))
    }
}

enum HttpSender {
    H1(http1::SendRequest<Full<Bytes>>),
    H2(http2::SendRequest<Full<Bytes>>),
}

impl HttpSender {
    async fn ready(&mut self) -> Result<()> {
        match self {
            Self::H1(sender) => sender.ready().await,
            Self::H2(sender) => sender.ready().await,
        }
        .map_err(|error| XrayError::Protocol(error.to_string()))
    }

    async fn send_request(
        &mut self,
        request: Request<Full<Bytes>>,
    ) -> Result<http::Response<Incoming>> {
        match self {
            Self::H1(sender) => sender.send_request(request).await,
            Self::H2(sender) => sender.send_request(request).await,
        }
        .map_err(|error| XrayError::Protocol(error.to_string()))
    }
}

fn write_body(compressed: &[u8], out: &mut File) -> Result<()> {
    let mut count = 0usize;
    if compressed.len() >= 2 && compressed[0] == 0x1f && compressed[1] == 0x8b {
        let decoder = GzDecoder::new(Cursor::new(compressed));
        let mut limited = decoder.take((MAX_DOWNLOAD_SIZE + 1) as u64);
        let mut buffer = [0u8; 64 * 1024];
        loop {
            let read = limited.read(&mut buffer)?;
            if read == 0 {
                break;
            }
            count = count.saturating_add(read);
            if count > MAX_DOWNLOAD_SIZE {
                return Err(XrayError::Protocol(
                    "geodata download exceeds 256 MiB".into(),
                ));
            }
            out.write_all(&buffer[..read])?;
        }
    } else {
        if compressed.len() > MAX_DOWNLOAD_SIZE {
            return Err(XrayError::Protocol(
                "geodata download exceeds 256 MiB".into(),
            ));
        }
        count = compressed.len();
        out.write_all(compressed)?;
    }
    if count == 0 {
        return Err(XrayError::Protocol("empty response body".into()));
    }
    Ok(())
}

fn asset_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(dir) = env::var_os("XRAY_LOCATION_ASSET")
        .or_else(|| env::var_os("xray.location.asset"))
        .filter(|dir| !dir.is_empty())
    {
        dirs.push(PathBuf::from(dir));
    } else if let Ok(exe) = env::current_exe()
        && let Some(parent) = exe.parent()
    {
        dirs.push(parent.to_owned());
    } else {
        dirs.push(PathBuf::from("."));
    }
    dirs.extend([
        PathBuf::from("/usr/local/share/xray"),
        PathBuf::from("/usr/share/xray"),
        PathBuf::from("/opt/share/xray"),
    ]);
    dirs
}

fn validate_asset_file(file: &str) -> Result<()> {
    if file.is_empty() || file.contains(['\\', '\0']) {
        return Err(XrayError::Config(format!(
            "invalid geodata asset file: {file}"
        )));
    }
    let path = Path::new(file);
    let mut normal = 0;
    for component in path.components() {
        match component {
            Component::Normal(_) => normal += 1,
            Component::CurDir => (),
            _ => {
                return Err(XrayError::Config(format!(
                    "invalid geodata asset file: {file}"
                )));
            }
        }
    }
    if normal == 0 {
        return Err(XrayError::Config(format!(
            "invalid geodata asset file: {file}"
        )));
    }
    if !path
        .extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| extension.eq_ignore_ascii_case("dat"))
    {
        return Err(XrayError::Config(
            "geodata asset file extension must be .dat".into(),
        ));
    }
    Ok(())
}

fn validate_asset_url(url: &str) -> Result<()> {
    let parsed = Url::parse(url)
        .map_err(|_| XrayError::Config("geodata assets require an HTTPS URL".into()))?;
    if parsed.scheme() != "https" || parsed.host_str().is_none() {
        return Err(XrayError::Config(
            "geodata assets require an HTTPS URL".into(),
        ));
    }
    Ok(())
}

fn resolve_asset(file: &str, dirs: &[PathBuf]) -> Result<PathBuf> {
    validate_asset_file(file)?;
    let mut fallback = None;
    for dir in dirs {
        let path = dir.join(file);
        if let Ok(metadata) = fs::metadata(&path) {
            if !metadata.is_file() {
                return Err(XrayError::Config("asset is not a regular file".into()));
            }
            return Ok(path);
        }
        if fallback.is_none() {
            fallback = Some(path);
        }
    }
    Err(XrayError::Io(io::Error::new(
        io::ErrorKind::NotFound,
        format!(
            "geodata asset not found: {}",
            fallback.unwrap_or_else(|| PathBuf::from(file)).display()
        ),
    )))
}

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn create_temp_file(dir: &Path, target: &Path, suffix: &str) -> Result<(File, PathBuf)> {
    let base = target
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("asset");
    for _ in 0..32 {
        let nonce = rand::random::<u64>() ^ TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let name = format!(".{base}.{}.{nonce:016x}{suffix}", std::process::id());
        let path = dir.join(name);
        match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(file) => return Ok((file, path)),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error.into()),
        }
    }
    Err(XrayError::Io(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "cannot create temporary geodata file",
    )))
}

fn backup_file(target: &Path) -> Result<PathBuf> {
    let dir = target
        .parent()
        .ok_or_else(|| XrayError::Config("invalid geodata asset file".into()))?;
    let (file, path) = create_temp_file(dir, target, ".bak")?;
    drop(file);
    fs::remove_file(&path)?;
    Ok(path)
}

fn swap_all(stages: &[Stage]) -> Result<Vec<Swap>> {
    let mut swaps = Vec::with_capacity(stages.len());
    for stage in stages {
        match swap_one(stage) {
            Ok(swap) => swaps.push(swap),
            Err(error) => {
                rollback_swaps(&mut swaps);
                return Err(error);
            }
        }
    }
    Ok(swaps)
}

fn swap_one(stage: &Stage) -> Result<Swap> {
    let backup = backup_file(&stage.target)?;
    let mut swap = Swap {
        target: stage.target.clone(),
        backup,
        had_original: false,
    };
    match fs::rename(&stage.target, &swap.backup) {
        Ok(()) => swap.had_original = true,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let _ = fs::remove_file(&swap.backup);
        }
        Err(error) => return Err(error.into()),
    }
    if let Err(error) = fs::rename(&stage.temp, &stage.target) {
        if swap.had_original {
            let _ = fs::rename(&swap.backup, &stage.target);
        }
        return Err(error.into());
    }
    Ok(swap)
}

fn rollback_swaps(swaps: &mut Vec<Swap>) {
    while let Some(swap) = swaps.pop() {
        let _ = fs::remove_file(&swap.target);
        if swap.had_original {
            let _ = fs::rename(&swap.backup, &swap.target);
        } else {
            let _ = fs::remove_file(&swap.backup);
        }
    }
}

fn commit_swaps(swaps: Vec<Swap>) -> Result<()> {
    for swap in swaps {
        match fs::remove_file(&swap.backup) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Compression, write::GzEncoder};
    use prost::Message;
    use std::net::SocketAddr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use xray_config::TLSCertConfig;
    use xray_config::geodata::{CIDR, GeoIP, GeoIPList};

    const TEST_CA_PEM: &str = "-----BEGIN CERTIFICATE-----
MIIBYjCCAQigAwIBAgIUHWNyR/wSUhunKStzfBn3YAdH+xgwCgYIKoZIzj0EAwIw
FjEUMBIGA1UEAwwLRE5TIFRlc3QgQ0EwIBcNNzUwMTAxMDAwMDAwWhgPNDA5NjAx
MDEwMDAwMDBaMBYxFDASBgNVBAMMC0ROUyBUZXN0IENBMFkwEwYHKoZIzj0CAQYI
KoZIzj0DAQcDQgAEZ0iZNUENqMyK2GJKoi+mMhmV1PZT2zWffzYged/5tOgdRIHv
u8Ptzhmec3BnrDu1sVAfb6Z9GGlziWZWoUVQlKMyMDAwHQYDVR0OBBYEFE4TKkQM
/F+V+Cq4I1vuE8AJnK/mMA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDSAAw
RQIhAKKxN5VhXSGNRlVtAWM6NZ/f1uJp9aV4abTjoFqWfuYlAiBfwDXq+bVpz/9x
eiZT8b9Ycze5cZFhMWKBz5pB+PMkQA==
-----END CERTIFICATE-----
";

    const TEST_CERT_PEM: &str = "-----BEGIN CERTIFICATE-----
MIIBRDCB7KADAgECAhQubm80QL2x1peKRo6oteJiuwFMeDAKBggqhkjOPQQDAjAW
MRQwEgYDVQQDDAtETlMgVGVzdCBDQTAgFw03NTAxMDEwMDAwMDBaGA80MDk2MDEw
MTAwMDAwMFowFDESMBAGA1UEAwwJbG9jYWxob3N0MFkwEwYHKoZIzj0CAQYIKoZI
zj0DAQcDQgAE8Zlf3dwE3Sn0IL9uD4D+byY7Y0KCB94ZJYlTqhLrBY/Y8J3fiDRj
vp8FBAta80eaiTf0Rz8Daq+HzVt4xx2EXaMYMBYwFAYDVR0RBA0wC4IJbG9jYWxo
b3N0MAoGCCqGSM49BAMCA0cAMEQCIB5UY1mm8EA3Zg/Mkba4JCMIGxnDPjIqfvz1
ORo/GliGAiBzh19/lBvYQ/mepm5Y33wmp1+JYmWWHZ3AYiZU7Xvj6g==
-----END CERTIFICATE-----
";

    const TEST_KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgtBpRkN0iiAjWbncj
iD6SOp0js+1HYmJfGd8UAwInuIGhRANCAATxmV/d3ATdKfQgv24PgP5vJjtjQoIH
3hkliVOqEusFj9jwnd+INGO+nwUEC1rzR5qJN/RHPwNqr4fNW3jHHYRd
-----END PRIVATE KEY-----
";

    fn server_tls() -> TLSConfig {
        TLSConfig {
            Certs: vec![TLSCertConfig {
                CertStr: vec![TEST_CERT_PEM.into()],
                KeyStr: vec![TEST_KEY_PEM.into()],
                ..Default::default()
            }],
            ALPN: vec!["http/1.1".into()],
            ..Default::default()
        }
    }

    fn client_tls() -> TLSConfig {
        TLSConfig {
            Certs: vec![TLSCertConfig {
                CertStr: vec![TEST_CA_PEM.into()],
                ..Default::default()
            }],
            ALPN: vec!["h2".into(), "http/1.1".into()],
            ..Default::default()
        }
    }

    fn server_tls_h2() -> TLSConfig {
        TLSConfig {
            ALPN: vec!["h2".into(), "http/1.1".into()],
            ..server_tls()
        }
    }

    fn geo_payload() -> Vec<u8> {
        GeoIPList {
            Entry: vec![GeoIP {
                Code: "XX".into(),
                Cidr: vec![CIDR {
                    Ip: vec![10, 0, 0, 0],
                    Prefix: 8,
                }],
                ReverseMatch: false,
            }],
        }
        .encode_to_vec()
    }

    async fn serve_once(body: Vec<u8>) -> Result<SocketAddr> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let tls = xray_transport::tls::TlsServer::new(&server_tls())?;
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut stream = tls.accept(Box::new(stream), false).await.unwrap();
            let mut buffer = Vec::new();
            let mut chunk = [0u8; 1024];
            loop {
                let read = stream.read(&mut chunk).await.unwrap();
                if read == 0 {
                    return;
                }
                buffer.extend_from_slice(&chunk[..read]);
                if buffer.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            stream.write_all(header.as_bytes()).await.unwrap();
            stream.write_all(&body).await.unwrap();
            stream.shutdown().await.unwrap();
        });
        Ok(addr)
    }

    async fn serve_once_h2(body: Vec<u8>, saw_h2: Arc<AtomicBool>) -> Result<SocketAddr> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let tls = xray_transport::tls::TlsServer::new(&server_tls_h2())?;
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let stream = tls.accept(Box::new(stream), false).await.unwrap();
            let service = hyper::service::service_fn(move |request: Request<Incoming>| {
                let body = body.clone();
                let saw_h2 = Arc::clone(&saw_h2);
                async move {
                    saw_h2.store(request.version() == http::Version::HTTP_2, Ordering::SeqCst);
                    Ok::<_, std::convert::Infallible>(
                        hyper::Response::builder()
                            .status(200)
                            .header(header::CONTENT_LENGTH, body.len())
                            .body(Full::new(Bytes::from(body)))
                            .unwrap(),
                    )
                }
            });
            let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(stream), service)
                .await;
        });
        Ok(addr)
    }

    #[test]
    fn cron_validation_matches_upstream() {
        assert!(Schedule::parse("*/5 * * * *").is_ok());
        assert!(Schedule::parse("@daily").is_ok());
        assert!(Schedule::parse("@every 5m").is_ok());
        let error = Schedule::parse("@every 30s").err().unwrap();
        assert!(
            error
                .to_string()
                .contains("geodata cron interval must be at least 1 minute"),
            "{error}"
        );
        let error = Schedule::parse("not a cron").err().unwrap();
        assert!(
            error.to_string().contains("invalid geodata cron"),
            "{error}"
        );
        assert!(Schedule::parse("").is_err());
    }

    #[test]
    fn asset_filename_and_url_safety() {
        let dir = tempfile::tempdir().unwrap();
        let base = GeodataConfig {
            Cron: Some("*/5 * * * *".into()),
            Outbound: String::new(),
            Assets: vec![GeodataAssetConfig {
                URL: "https://example.com/geoip.dat".into(),
                File: "../geoip.dat".into(),
            }],
        };
        let geodata = Arc::new(GeoDataLoader::from_dir(dir.path()));
        let error = GeoDataUpdater::with_dirs(
            &base,
            geodata.clone(),
            None,
            vec![dir.path().to_path_buf()],
            client_tls(),
        )
        .err()
        .unwrap();
        assert!(
            error.to_string().contains("invalid geodata asset file"),
            "{error}"
        );

        let bad_ext = GeodataConfig {
            Assets: vec![GeodataAssetConfig {
                URL: "https://example.com/geoip.txt".into(),
                File: "geoip.txt".into(),
            }],
            ..base.clone()
        };
        let error = GeoDataUpdater::with_dirs(
            &bad_ext,
            geodata.clone(),
            None,
            vec![dir.path().to_path_buf()],
            client_tls(),
        )
        .err()
        .unwrap();
        assert!(
            error
                .to_string()
                .contains("geodata asset file extension must be .dat"),
            "{error}"
        );

        let bad_url = GeodataConfig {
            Assets: vec![GeodataAssetConfig {
                URL: "http://example.com/geoip.dat".into(),
                File: "geoip.dat".into(),
            }],
            ..base
        };
        let error = GeoDataUpdater::with_dirs(
            &bad_url,
            geodata,
            None,
            vec![dir.path().to_path_buf()],
            client_tls(),
        )
        .err()
        .unwrap();
        assert!(error.to_string().contains("HTTPS URL"), "{error}");
    }

    #[tokio::test]
    async fn loopback_https_gzip_download_replaces_and_reloads() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("geoip.dat");
        fs::write(&target, b"old").unwrap();

        let payload = geo_payload();
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&payload).unwrap();
        let gzipped = encoder.finish().unwrap();
        let addr = serve_once(gzipped).await.unwrap();

        let cfg = GeodataConfig {
            Cron: Some("*/5 * * * *".into()),
            Outbound: String::new(),
            Assets: vec![GeodataAssetConfig {
                URL: format!("https://localhost:{}/geoip.dat.gz", addr.port()),
                File: "geoip.dat".into(),
            }],
        };
        let geodata = Arc::new(GeoDataLoader::from_dir(dir.path()));
        let updater = GeoDataUpdater::with_dirs(
            &cfg,
            geodata.clone(),
            None,
            vec![dir.path().to_path_buf()],
            client_tls(),
        )
        .unwrap();
        updater.update().await.unwrap();

        let written = fs::read(&target).unwrap();
        assert_eq!(&written[..3], &LUA_GUARD_HEADER);
        assert_eq!(&written[3..], payload.as_slice());
        let matcher = geodata.geoip("geoip:XX").unwrap();
        assert!(matcher.Match("10.1.2.3".parse().unwrap()));
        assert!(!matcher.Match("11.0.0.1".parse().unwrap()));
        // No temporary or backup files remain.
        let names: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(names.len(), 1, "{names:?}");
        updater.Close().await;
    }

    #[tokio::test]
    async fn loopback_https_h2_download_uses_negotiated_http2() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("geoip.dat");
        fs::write(&target, b"old").unwrap();

        let payload = geo_payload();
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&payload).unwrap();
        let gzipped = encoder.finish().unwrap();
        let saw_h2 = Arc::new(AtomicBool::new(false));
        let addr = serve_once_h2(gzipped, Arc::clone(&saw_h2)).await.unwrap();

        let cfg = GeodataConfig {
            Cron: Some("*/5 * * * *".into()),
            Outbound: String::new(),
            Assets: vec![GeodataAssetConfig {
                URL: format!("https://localhost:{}/geoip.dat.gz", addr.port()),
                File: "geoip.dat".into(),
            }],
        };
        let geodata = Arc::new(GeoDataLoader::from_dir(dir.path()));
        let updater = GeoDataUpdater::with_dirs(
            &cfg,
            geodata.clone(),
            None,
            vec![dir.path().to_path_buf()],
            client_tls(),
        )
        .unwrap();
        updater.update().await.unwrap();

        assert!(
            saw_h2.load(Ordering::SeqCst),
            "downloader did not use HTTP/2"
        );
        let written = fs::read(&target).unwrap();
        assert_eq!(&written[..3], &LUA_GUARD_HEADER);
        assert_eq!(&written[3..], payload.as_slice());
        let matcher = geodata.geoip("geoip:XX").unwrap();
        assert!(matcher.Match("10.1.2.3".parse().unwrap()));
        updater.Close().await;
    }
}
