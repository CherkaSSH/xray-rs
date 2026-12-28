//! Per-instance HTTP diagnostics, available over routed streams and a TCP listener.

use std::{
    collections::BTreeMap,
    convert::Infallible,
    fmt::Write,
    net::SocketAddr,
    sync::{Arc, OnceLock},
    time::Duration,
};

use bytes::Bytes;
use http::{HeaderValue, Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::{body::Incoming, server::conn::http1, service::service_fn};
use hyper_util::rt::{TokioIo, TokioTimer};
use serde::Serialize;
use tokio::{net::TcpListener, runtime::Handle, task::JoinSet};
use tokio_util::sync::CancellationToken;
use xray_common::{BoxedStream, Destination, Result, XrayError};
use xray_config::MetricsConfig;
use xray_proxy::{OutboundHandler, SessionContext};

use crate::{Observer, observatory::OutboundStatus, stats::Instance};

/// The two entry points use the same counters and HTTP routes.
pub struct MetricsHandler {
    config: MetricsConfig,
    service: MetricsService,
    running: OnceLock<Running>,
}

struct Running {
    addr: Option<SocketAddr>,
    cancel: CancellationToken,
}

#[derive(Clone)]
struct MetricsService {
    stats: Arc<Instance>,
    observatory: Option<Arc<Observer>>,
}

impl MetricsHandler {
    pub fn NewMetricsHandler(cfg: &MetricsConfig, stats: Arc<Instance>) -> Self {
        Self {
            config: cfg.clone(),
            service: MetricsService {
                stats,
                observatory: None,
            },
            running: OnceLock::new(),
        }
    }

    /// Include the instance's most recent probe results in `/debug/vars`.
    pub fn with_observatory(mut self, observatory: Arc<Observer>) -> Self {
        self.service.observatory = Some(observatory);
        self
    }

    /// Bind before returning. A tag alone enables routed requests without opening a socket.
    pub async fn Start(&self, cancel: CancellationToken) -> Result<()> {
        let listen = &self.config.Listen;
        let listener = if listen.is_empty() {
            if self.config.Tag.is_empty() {
                return Err(XrayError::Config(
                    "metrics must have a tag or listen address".into(),
                ));
            }
            None
        } else if let Some(port) = listen.strip_prefix(':') {
            let port = port
                .parse::<u16>()
                .map_err(|_| XrayError::Config("invalid metrics port".into()))?;
            Some(TcpListener::bind((std::net::Ipv6Addr::UNSPECIFIED, port)).await?)
        } else {
            Some(TcpListener::bind(listen).await?)
        };
        let addr = listener.as_ref().map(TcpListener::local_addr).transpose()?;
        let cancel = cancel.child_token();
        self.running
            .set(Running {
                addr,
                cancel: cancel.clone(),
            })
            .map_err(|_| XrayError::Config("metrics handler already started".into()))?;
        if let Some(listener) = listener {
            tokio::spawn(self.service.clone().accept(listener, cancel));
        }
        Ok(())
    }

    /// Return the bound endpoint, including the OS-assigned port for `:0`.
    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.running
            .get()
            .filter(|r| !r.cancel.is_cancelled())
            .and_then(|r| r.addr)
    }

    fn cancellation(&self) -> CancellationToken {
        self.running
            .get()
            .map(|r| r.cancel.clone())
            .unwrap_or_default()
    }
}

impl Drop for MetricsHandler {
    fn drop(&mut self) {
        if let Some(running) = self.running.get() {
            running.cancel.cancel();
        }
    }
}

#[async_trait::async_trait]
impl OutboundHandler for MetricsHandler {
    fn tag(&self) -> &str {
        &self.config.Tag
    }

    async fn handle_tcp(&self, _ctx: SessionContext, stream: BoxedStream) -> Result<()> {
        self.service.serve(stream, self.cancellation()).await
    }

    async fn dial_tcp(&self, _dest: &Destination) -> Result<BoxedStream> {
        let cancel = self.cancellation();
        if cancel.is_cancelled() {
            return Err(XrayError::Closed);
        }
        let (client, server) = tokio::io::duplex(16 * 1024);
        let service = self.service.clone();
        tokio::spawn(async move {
            if let Err(error) = service.serve(Box::new(server), cancel).await {
                tracing::debug!(%error, "metrics dial ended");
            }
        });
        Ok(Box::new(client))
    }
}

impl MetricsService {
    async fn accept(self, listener: TcpListener, cancel: CancellationToken) {
        let mut connections = JoinSet::new();
        loop {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                Some(result) = connections.join_next(), if !connections.is_empty() => {
                    if let Err(error) = result {
                        tracing::warn!(%error, "metrics connection task failed");
                    }
                }
                accepted = listener.accept(), if connections.len() < 256 => {
                    match accepted {
                        Ok((stream, _)) => {
                            let service = self.clone();
                            let cancel = cancel.clone();
                            connections.spawn(async move {
                                if let Err(error) = service.serve(Box::new(stream), cancel).await {
                                    tracing::debug!(%error, "metrics connection ended");
                                }
                            });
                        }
                        Err(error) => {
                            tracing::warn!(%error, "metrics accept failed");
                            tokio::select! {
                                _ = cancel.cancelled() => break,
                                _ = tokio::time::sleep(Duration::from_millis(100)) => {}
                            }
                        }
                    }
                }
            }
        }
    }

    async fn serve(&self, stream: BoxedStream, cancel: CancellationToken) -> Result<()> {
        let service =
            service_fn(|request| async move { Ok::<_, Infallible>(self.respond(request).await) });
        let connection = http1::Builder::new()
            .timer(TokioTimer::new())
            .header_read_timeout(Duration::from_secs(15))
            .half_close(true)
            .serve_connection(TokioIo::new(stream), service);
        tokio::select! {
            biased;
            _ = cancel.cancelled() => Ok(()),
            result = connection => result.map_err(|error| XrayError::Protocol(format!("metrics HTTP: {error}"))),
        }
    }

    async fn respond(&self, request: Request<Incoming>) -> Response<Full<Bytes>> {
        const TEXT: &str = "text/plain; charset=utf-8";
        let method = request.method().clone();
        let path = request.uri().path().to_owned();
        let query = request.uri().query().unwrap_or_default().to_owned();
        if !matches!(method, Method::GET | Method::HEAD)
            && !(path == "/debug/pprof/symbol" && method == Method::POST)
        {
            let mut response =
                response(StatusCode::METHOD_NOT_ALLOWED, TEXT, "method not allowed\n");
            response.headers_mut().insert(
                header::ALLOW,
                HeaderValue::from_static(if path == "/debug/pprof/symbol" {
                    "GET, HEAD, POST"
                } else {
                    "GET, HEAD"
                }),
            );
            return response;
        }
        match path.as_str() {
            "/debug/vars" => match self.debug_vars() {
                Ok(body) => response(StatusCode::OK, "application/json; charset=utf-8", body),
                Err(error) => {
                    tracing::error!(%error, "metrics JSON serialization failed");
                    response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        TEXT,
                        "cannot serialize metrics\n",
                    )
                }
            },
            "/metrics" => response(
                StatusCode::OK,
                "text/plain; version=0.0.4; charset=utf-8",
                self.prometheus(),
            ),
            "/debug/pprof" => {
                let mut reply = response(StatusCode::MOVED_PERMANENTLY, TEXT, "/debug/pprof/\n");
                reply
                    .headers_mut()
                    .insert(header::LOCATION, HeaderValue::from_static("/debug/pprof/"));
                reply
            }
            "/debug/pprof/" => {
                let mut reply = response(
                    StatusCode::OK,
                    "text/html; charset=utf-8",
                    self.pprof_index(),
                );
                reply.headers_mut().insert(
                    "x-content-type-options",
                    HeaderValue::from_static("nosniff"),
                );
                reply
            }
            "/debug/pprof/cmdline" => {
                let mut reply = response(StatusCode::OK, TEXT, self.pprof_cmdline());
                reply.headers_mut().insert(
                    "x-content-type-options",
                    HeaderValue::from_static("nosniff"),
                );
                reply
            }
            "/debug/pprof/symbol" => {
                let input = if method == Method::POST {
                    match request.into_body().collect().await {
                        Ok(body) => body.to_bytes().to_vec(),
                        Err(_) => {
                            return pprof_error(
                                StatusCode::BAD_REQUEST,
                                "reading request failed\n",
                            );
                        }
                    }
                } else {
                    query.into_bytes()
                };
                let mut reply = response(StatusCode::OK, TEXT, pprof_symbol(&input));
                reply.headers_mut().insert(
                    "x-content-type-options",
                    HeaderValue::from_static("nosniff"),
                );
                reply
            }
            "/debug/pprof/profile" => pprof_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Could not enable CPU profiling: not supported by the Rust runtime\n",
            ),
            "/debug/pprof/trace" => pprof_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Could not enable tracing: not supported by the Rust runtime\n",
            ),
            "/debug/pprof/goroutine"
            | "/debug/pprof/heap"
            | "/debug/pprof/allocs"
            | "/debug/pprof/block"
            | "/debug/pprof/mutex"
            | "/debug/pprof/threadcreate" => {
                let body = match path.as_str() {
                    "/debug/pprof/goroutine" => runtime_profile(),
                    "/debug/pprof/heap" | "/debug/pprof/allocs" => pprof_memory_profile(&path),
                    "/debug/pprof/block" | "/debug/pprof/mutex" => pprof_empty_profile(&path),
                    "/debug/pprof/threadcreate" => pprof_threadcreate_profile(),
                    _ => unreachable!("matched pprof subpath"),
                };
                let mut reply = response(StatusCode::OK, TEXT, body);
                reply
                    .headers_mut()
                    .insert("x-xray-runtime", HeaderValue::from_static("rust-tokio"));
                reply.headers_mut().insert(
                    "x-content-type-options",
                    HeaderValue::from_static("nosniff"),
                );
                reply
            }
            _ => response(StatusCode::NOT_FOUND, TEXT, "404 page not found\n"),
        }
    }

    fn pprof_cmdline(&self) -> Vec<u8> {
        #[cfg(target_os = "linux")]
        if let Ok(mut bytes) = std::fs::read("/proc/self/cmdline") {
            if bytes.last() == Some(&0) {
                bytes.pop();
            }
            return bytes;
        }
        std::env::args_os()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join("\0")
            .into_bytes()
    }

    fn pprof_index(&self) -> String {
        let runtime = Handle::current().metrics();
        let memory = process_memory();
        format!(
            "<!DOCTYPE html>\n<html><head><title>/debug/pprof/</title></head>\n<body>\n<h1>/debug/pprof/ (Rust Tokio runtime)</h1>\n<p>workers: {}</p>\n<table>\n<tr><td><a href=\"allocs?debug=1\">allocs</a></td><td>{}</td><td>memory allocations of the process</td></tr>\n<tr><td><a href=\"block?debug=1\">block</a></td><td>0</td><td>blocking profile (not tracked by the Rust runtime)</td></tr>\n<tr><td><a href=\"goroutine?debug=1\">goroutine</a></td><td>{}</td><td>stack traces of all current Tokio tasks</td></tr>\n<tr><td><a href=\"heap?debug=1\">heap</a></td><td>{}</td><td>memory usage of the process</td></tr>\n<tr><td><a href=\"mutex?debug=1\">mutex</a></td><td>0</td><td>mutex contention profile (not tracked by the Rust runtime)</td></tr>\n<tr><td><a href=\"threadcreate?debug=1\">threadcreate</a></td><td>{}</td><td>OS threads in the process</td></tr>\n<tr><td><a href=\"cmdline\">cmdline</a></td><td></td><td>command line of the current process</td></tr>\n<tr><td><a href=\"symbol\">symbol</a></td><td></td><td>symbol lookup</td></tr>\n<tr><td><a href=\"profile\">profile</a></td><td></td><td>CPU profile (unsupported by the Rust runtime)</td></tr>\n<tr><td><a href=\"trace\">trace</a></td><td></td><td>execution trace (unsupported by the Rust runtime)</td></tr>\n</table>\n</body></html>\n",
            runtime.num_workers(),
            memory.rss,
            runtime.num_alive_tasks(),
            memory.rss,
            memory.threads,
        )
    }

    fn debug_vars(&self) -> serde_json::Result<Vec<u8>> {
        let counters = self.stats.query("", false);
        let mut stats = BTreeMap::from([
            ("inbound", BTreeMap::new()),
            ("outbound", BTreeMap::new()),
            ("user", BTreeMap::new()),
        ]);
        for (name, value) in &counters {
            if let Some((kind, tag, _, direction)) = counter_fields(name) {
                let entry: &mut BTreeMap<&str, i64> =
                    stats.entry(kind).or_default().entry(tag).or_default();
                // Xray reads only the fourth segment, even for custom counters.
                entry.insert(
                    direction
                        .split_once(">>>")
                        .map_or(direction, |(first, _)| first),
                    *value,
                );
            }
        }
        let memory = process_memory();
        serde_json::to_vec(&DebugVars {
            cmdline: std::env::args_os()
                .map(|arg| arg.to_string_lossy().into_owned())
                .collect(),
            memstats: memory_stats(),
            uptime: process_uptime_secs(),
            rss: usize::try_from(memory.rss).unwrap_or(usize::MAX),
            stats,
            observatory: self.observatory.as_ref().map(|engine| engine.snapshot()),
        })
    }

    fn prometheus(&self) -> String {
        let counters = self.stats.query("", false);
        let mut text = String::from(
            "# HELP xray_traffic_bytes_total Traffic in bytes by scope, tag or user, and direction.\n\
            # TYPE xray_traffic_bytes_total counter\n",
        );
        let mut extra = String::new();
        for (name, value) in &counters {
            if let Some((scope, tag, "traffic", direction)) = counter_fields(name)
                && !direction.contains(">>>")
            {
                let _ = writeln!(
                    text,
                    "xray_traffic_bytes_total{{type=\"{}\",tag=\"{}\",direction=\"{}\"}} {value}",
                    Label(scope),
                    Label(tag),
                    Label(direction)
                );
            } else {
                let _ = writeln!(extra, "xray_stats{{name=\"{}\"}} {value}", Label(name));
            }
        }
        if !extra.is_empty() {
            text.push_str(
                "# HELP xray_stats Additional named Xray counters.\n# TYPE xray_stats gauge\n",
            );
            text.push_str(&extra);
        }
        text.push_str("# HELP xray_user_online_ips Current number of distinct online IPs per user.\n# TYPE xray_user_online_ips gauge\n");
        for email in self.stats.GetAllOnlineUsers() {
            let _ = writeln!(
                text,
                "xray_user_online_ips{{email=\"{}\"}} {}",
                Label(&email),
                self.stats.online_count(&email)
            );
        }
        let runtime = Handle::current().metrics();
        let _ = writeln!(
            text,
            "# HELP xray_runtime_workers Tokio worker threads.\n# TYPE xray_runtime_workers gauge\nxray_runtime_workers {}",
            runtime.num_workers()
        );
        text
    }
}

fn pprof_error(status: StatusCode, text: &'static str) -> Response<Full<Bytes>> {
    let mut response = response(status, "text/plain; charset=utf-8", text);
    response.headers_mut().insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    response
        .headers_mut()
        .insert("x-go-pprof", HeaderValue::from_static("1"));
    response
}

fn pprof_symbol(input: &[u8]) -> String {
    let mut output = String::from("num_symbols: 1\n");
    for word in input.split(|byte| *byte == b'+') {
        let word = std::str::from_utf8(word).unwrap_or("").trim();
        if word.is_empty() {
            continue;
        }
        if let Some(pc) = parse_go_uint(word) {
            // Rust has no runtime symbol table comparable to runtime.FuncForPC;
            // report the requested program counter as an unknown symbol.
            let _ = writeln!(output, "0x{pc:x} ?");
        }
    }
    output
}

fn parse_go_uint(word: &str) -> Option<u64> {
    let word = word.trim();
    let (radix, digits) =
        if let Some(rest) = word.strip_prefix("0x").or_else(|| word.strip_prefix("0X")) {
            (16, rest)
        } else if word.len() > 1 && word.starts_with('0') {
            (8, &word[1..])
        } else {
            (10, word)
        };
    u64::from_str_radix(digits, radix).ok()
}

fn response(
    status: StatusCode,
    content_type: &'static str,
    body: impl Into<Bytes>,
) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(body.into()));
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    response
}

fn counter_fields(name: &str) -> Option<(&str, &str, &str, &str)> {
    let mut fields = name.splitn(4, ">>>");
    Some((
        fields.next()?,
        fields.next()?,
        fields.next()?,
        fields.next()?,
    ))
}

/// Prometheus text labels escape only backslash, double quote and line feed.
struct Label<'a>(&'a str);

impl std::fmt::Display for Label<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for c in self.0.chars() {
            match c {
                '\\' => f.write_str("\\\\")?,
                '"' => f.write_str("\\\"")?,
                '\n' => f.write_str("\\n")?,
                _ => f.write_char(c)?,
            }
        }
        Ok(())
    }
}

#[derive(Serialize)]
struct DebugVars<'a> {
    cmdline: Vec<String>,
    memstats: BTreeMap<&'static str, usize>,
    uptime: u64,
    rss: usize,
    stats: BTreeMap<&'a str, BTreeMap<&'a str, BTreeMap<&'a str, i64>>>,
    observatory: Option<BTreeMap<String, OutboundStatus>>,
}

#[derive(Clone, Copy, Default, Debug)]
pub(crate) struct ProcessMemory {
    pub(crate) rss: u64,
    pub(crate) vsize: u64,
    pub(crate) peak_rss: u64,
    pub(crate) threads: u64,
}

#[cfg(target_os = "linux")]
fn status_value(text: &str, key: &str) -> Option<u64> {
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix(key) {
            return rest.split_whitespace().next()?.parse().ok();
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn linux_process_memory() -> ProcessMemory {
    let mut memory = ProcessMemory::default();
    let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    let page_size = if page_size > 0 {
        page_size as u64
    } else {
        4096
    };
    if let Ok(statm) = std::fs::read_to_string("/proc/self/statm") {
        let mut fields = statm.split_whitespace();
        let size = fields.next().and_then(|value| value.parse::<u64>().ok());
        let resident = fields.next().and_then(|value| value.parse::<u64>().ok());
        if let Some(size) = size {
            memory.vsize = size.saturating_mul(page_size);
        }
        if let Some(resident) = resident {
            memory.rss = resident.saturating_mul(page_size);
        }
    }
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        let kb = |key: &str| {
            status_value(&status, key)
                .map(|value| value.saturating_mul(1024))
                .unwrap_or(0)
        };
        if memory.rss == 0 {
            memory.rss = kb("VmRSS:");
        }
        if memory.vsize == 0 {
            memory.vsize = kb("VmSize:");
        }
        memory.peak_rss = kb("VmHWM:");
        memory.threads = status_value(&status, "Threads:").unwrap_or(0);
    }
    memory.peak_rss = memory.peak_rss.max(memory.rss);
    memory
}

#[cfg(target_os = "linux")]
pub(crate) fn process_memory() -> ProcessMemory {
    linux_process_memory()
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn process_memory() -> ProcessMemory {
    let mut memory = ProcessMemory::default();
    #[cfg(unix)]
    {
        let mut usage = std::mem::MaybeUninit::<libc::rusage>::uninit();
        // SAFETY: getrusage initialises the entire rusage structure on success.
        if unsafe { libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr()) } == 0 {
            // SAFETY: getrusage succeeded above.
            let usage = unsafe { usage.assume_init() };
            if let Ok(peak) = u64::try_from(usage.ru_maxrss) {
                let unit = if cfg!(target_vendor = "apple") {
                    1
                } else {
                    1024
                };
                memory.peak_rss = peak.saturating_mul(unit);
                memory.rss = memory.peak_rss;
            }
        }
    }
    memory
}

#[cfg(target_os = "linux")]
fn linux_process_uptime_secs() -> Option<u64> {
    let uptime = std::fs::read_to_string("/proc/uptime").ok()?;
    let boot_seconds = uptime.split_whitespace().next()?.parse::<f64>().ok()?;
    let stat = std::fs::read_to_string("/proc/self/stat").ok()?;
    let (_, rest) = stat.rsplit_once(')')?;
    // Field 22 (starttime) is the 20th whitespace field after "comm)".
    let start_ticks = rest.split_whitespace().nth(19)?.parse::<u64>().ok()?;
    let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    let hz = if hz > 0 { hz as f64 } else { 100.0 };
    let elapsed = boot_seconds - start_ticks as f64 / hz;
    (elapsed.is_finite() && elapsed >= 0.0).then_some(elapsed as u64)
}

pub(crate) fn process_uptime_secs() -> u64 {
    #[cfg(target_os = "linux")]
    if let Some(secs) = linux_process_uptime_secs() {
        return secs;
    }
    static START: OnceLock<std::time::Instant> = OnceLock::new();
    START
        .get_or_init(std::time::Instant::now)
        .elapsed()
        .as_secs()
}

fn pprof_memory_profile(path: &str) -> String {
    let memory = process_memory();
    let mut profile = format!(
        "{} profile: total {} bytes\nrss: {} bytes\nvsize: {} bytes\npeak_rss: {} bytes\nthreads: {}\nuptime: {}s\n",
        path.rsplit('/').next().unwrap_or("memory"),
        memory.rss,
        memory.rss,
        memory.vsize,
        memory.peak_rss,
        memory.threads,
        process_uptime_secs(),
    );
    for (key, value) in memory_stats() {
        let _ = writeln!(profile, "# {key}: {value}");
    }
    profile
}

fn pprof_empty_profile(path: &str) -> String {
    let name = path.rsplit('/').next().unwrap_or("profile");
    format!("{name} profile: total 0\nRust Tokio runtime does not record {name} profiles\n")
}

fn pprof_threadcreate_profile() -> String {
    let memory = process_memory();
    format!(
        "threadcreate profile: total {}\nOS threads: {}\nuptime: {}s\n",
        memory.threads,
        memory.threads,
        process_uptime_secs(),
    )
}

// Only publish expvar fields with a native allocator equivalent. Rust has no GC counters.
#[cfg(all(target_os = "linux", target_env = "gnu"))]
pub(crate) fn memory_stats() -> BTreeMap<&'static str, usize> {
    // SAFETY: mallinfo2 has no arguments and returns a snapshot by value.
    let info = unsafe { libc::mallinfo2() };
    let allocated = info.uordblks.saturating_add(info.hblkhd);
    let reserved = info.arena.saturating_add(info.hblkhd);
    let memory = process_memory();
    let mut stats = BTreeMap::from([
        ("Alloc", allocated),
        ("Sys", reserved),
        ("HeapAlloc", allocated),
        ("HeapSys", reserved),
        ("HeapIdle", info.fordblks),
    ]);
    stats.insert("RSS", usize::try_from(memory.rss).unwrap_or(usize::MAX));
    stats.insert(
        "VmSize",
        usize::try_from(memory.vsize).unwrap_or(usize::MAX),
    );
    stats.insert(
        "PeakRSS",
        usize::try_from(memory.peak_rss).unwrap_or(usize::MAX),
    );
    stats.insert(
        "Threads",
        usize::try_from(memory.threads).unwrap_or(usize::MAX),
    );
    stats
}

#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
pub(crate) fn memory_stats() -> BTreeMap<&'static str, usize> {
    let memory = process_memory();
    let mut stats = BTreeMap::from([
        ("Alloc", usize::try_from(memory.rss).unwrap_or(usize::MAX)),
        ("Sys", usize::try_from(memory.vsize).unwrap_or(usize::MAX)),
        ("RSS", usize::try_from(memory.rss).unwrap_or(usize::MAX)),
        (
            "VmSize",
            usize::try_from(memory.vsize).unwrap_or(usize::MAX),
        ),
        (
            "PeakRSS",
            usize::try_from(memory.peak_rss).unwrap_or(usize::MAX),
        ),
        (
            "Threads",
            usize::try_from(memory.threads).unwrap_or(usize::MAX),
        ),
    ]);
    if memory.peak_rss > 0 {
        stats.insert(
            "PeakResidentBytes",
            usize::try_from(memory.peak_rss).unwrap_or(usize::MAX),
        );
    }
    stats
}

fn runtime_profile() -> String {
    let runtime = Handle::current().metrics();
    let workers = runtime.num_workers();
    // Keep the text profile's first line for Xray clients, but identify the real scheduler.
    let mut profile = format!(
        "goroutine profile: total {}\nRust Tokio runtime: {workers} workers, {} tasks in the global queue\n",
        runtime.num_alive_tasks(),
        runtime.global_queue_depth()
    );
    #[cfg(target_has_atomic = "64")]
    for id in 0..workers {
        let _ = writeln!(
            profile,
            "worker {id}: busy_ns={} parks={}",
            runtime.worker_total_busy_duration(id).as_nanos(),
            runtime.worker_park_count(id)
        );
    }
    profile
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpStream,
        time::timeout,
    };
    use xray_common::Network;

    fn destination() -> Destination {
        Destination::from_socket(Network::TCP, "127.0.0.1:80".parse().unwrap())
    }

    async fn raw_request(mut stream: BoxedStream, path: &str) -> (String, String) {
        timeout(Duration::from_secs(3), async {
            let request =
                format!("GET {path} HTTP/1.1\r\nHost: metrics\r\nConnection: close\r\n\r\n");
            stream.write_all(request.as_bytes()).await.unwrap();
            let mut result = String::new();
            stream.read_to_string(&mut result).await.unwrap();
            let (headers, body) = result.split_once("\r\n\r\n").unwrap();
            (headers.to_owned(), body.to_owned())
        })
        .await
        .unwrap()
    }

    async fn request(stream: BoxedStream, path: &str) -> (String, String) {
        let (headers, body) = raw_request(stream, path).await;
        assert!(headers.starts_with("HTTP/1.1 200 OK"), "{headers}");
        (headers, body)
    }

    async fn routed(handler: &MetricsHandler, path: &str) -> (String, String) {
        let (client, server) = tokio::io::duplex(256);
        let ctx = SessionContext::new(
            "metrics_in",
            "127.0.0.1:1234".parse().unwrap(),
            destination(),
        );
        let (outcome, response) = tokio::join!(
            handler.handle_tcp(ctx, Box::new(server)),
            request(Box::new(client), path)
        );
        outcome.unwrap();
        response
    }

    #[tokio::test]
    async fn pprof_routes_return_minimal_honest_responses() {
        let stats = Arc::new(Instance::NewManager());
        let handler = MetricsHandler::NewMetricsHandler(
            &MetricsConfig {
                Tag: "metrics".into(),
                Listen: "127.0.0.1:0".into(),
            },
            stats,
        );
        let cancel = CancellationToken::new();
        handler.Start(cancel.clone()).await.unwrap();
        let socket = TcpStream::connect(handler.local_addr().unwrap())
            .await
            .unwrap();
        let (headers, index) = request(Box::new(socket), "/debug/pprof/").await;
        assert!(headers.contains("text/html; charset=utf-8"), "{headers}");
        assert!(index.contains("goroutine"));
        assert!(index.contains("cmdline"));
        assert!(index.contains("profile"));
        assert!(index.contains("symbol"));
        assert!(index.contains("trace"));

        let (headers, cmdline) = request(
            handler.dial_tcp(&destination()).await.unwrap(),
            "/debug/pprof/cmdline",
        )
        .await;
        assert!(headers.contains("text/plain; charset=utf-8"));
        assert!(headers.contains("x-content-type-options: nosniff"));
        assert!(!cmdline.is_empty());
        let expected = std::env::args().collect::<Vec<_>>().join("\0");
        assert_eq!(
            cmdline.trim_end_matches('\0'),
            expected.trim_end_matches('\0')
        );

        let (_, symbol) = request(
            handler.dial_tcp(&destination()).await.unwrap(),
            "/debug/pprof/symbol",
        )
        .await;
        assert_eq!(symbol, "num_symbols: 1\n");

        let (headers, profile) = raw_request(
            handler.dial_tcp(&destination()).await.unwrap(),
            "/debug/pprof/profile",
        )
        .await;
        assert!(headers.starts_with("HTTP/1.1 500"), "{headers}");
        assert!(headers.contains("x-go-pprof: 1"), "{headers}");
        assert!(profile.contains("Could not enable CPU profiling"));

        let (headers, trace) = raw_request(
            handler.dial_tcp(&destination()).await.unwrap(),
            "/debug/pprof/trace",
        )
        .await;
        assert!(headers.starts_with("HTTP/1.1 500"), "{headers}");
        assert!(trace.contains("Could not enable tracing"));
        cancel.cancel();
    }

    #[tokio::test]
    async fn routed_expvars_and_profile_can_restart() {
        for n in 1..=2 {
            let stats = Arc::new(Instance::NewManager());
            stats.add("inbound>>>metrics_in>>>traffic>>>uplink", n);
            stats.add("inbound>>>metrics_in>>>traffic>>>downlink", 91);
            stats.add("user>>>alice>>>traffic>>>downlink", 1000);
            stats.add("extra>>>tag>>>measure>>>count>>>suffix", 7);
            stats.add("unstructured", 9);
            let config = MetricsConfig {
                Tag: "metrics_out".into(),
                Listen: String::new(),
            };
            let handler = MetricsHandler::NewMetricsHandler(&config, stats.clone());
            let cancel = CancellationToken::new();
            handler.Start(cancel.clone()).await.unwrap();
            assert!(handler.local_addr().is_none());
            assert_eq!(handler.tag(), "metrics_out");
            let (headers, profile) = routed(&handler, "/debug/pprof/goroutine?debug=1").await;
            assert!(headers.contains("x-xray-runtime: rust-tokio"));
            assert!(profile.starts_with("goroutine profile: total "));
            assert!(profile.contains(&format!(
                "Rust Tokio runtime: {} workers",
                Handle::current().metrics().num_workers()
            )));
            let (headers, body) = routed(&handler, "/debug/vars").await;
            assert!(headers.contains("application/json; charset=utf-8"));
            let vars: Value = serde_json::from_str(&body).unwrap();
            assert_eq!(
                vars["stats"],
                json!({
                    "inbound": {"metrics_in": {"uplink": n, "downlink": 91}},
                    "outbound": {}, "user": {"alice": {"downlink": 1000}},
                    "extra": {"tag": {"count": 7}}
                })
            );
            assert_eq!(vars.get("observatory"), Some(&Value::Null));
            assert!(vars["memstats"].is_object());
            #[cfg(all(target_os = "linux", target_env = "gnu"))]
            assert!(vars["memstats"]["Alloc"].as_u64().unwrap() > 0);
            assert_eq!(
                stats.get("inbound>>>metrics_in>>>traffic>>>uplink", false),
                Some(n)
            );
            cancel.cancel();
        }
    }

    #[tokio::test]
    async fn independent_instances_and_listen_only() {
        let config = MetricsConfig {
            Tag: String::new(),
            Listen: "127.0.0.1:0".into(),
        };
        let stats = Arc::new(Instance::NewManager());
        let first = MetricsHandler::NewMetricsHandler(&config, stats.clone());
        let second = MetricsHandler::NewMetricsHandler(&config, Arc::new(Instance::NewManager()));
        let cancel = CancellationToken::new();
        first.Start(cancel.clone()).await.unwrap();
        second.Start(cancel.clone()).await.unwrap();
        assert_eq!(first.tag(), "");
        stats.add("outbound>>>direct>>>traffic>>>uplink", 4096);
        for (instance, expected) in [
            (&first, json!({"direct":{"uplink":4096}})),
            (&second, json!({})),
        ] {
            let client = TcpStream::connect(instance.local_addr().unwrap())
                .await
                .unwrap();
            let (_, body) = request(Box::new(client), "/debug/vars").await;
            let vars: Value = serde_json::from_str(&body).unwrap();
            assert_eq!(vars["stats"]["outbound"], expected);
        }
        let mut idle = TcpStream::connect(first.local_addr().unwrap())
            .await
            .unwrap();
        cancel.cancel();
        let closed = timeout(Duration::from_secs(3), idle.read_u8())
            .await
            .unwrap();
        assert!(closed.is_err());
    }

    #[tokio::test]
    async fn prometheus_escapes_labels_on_both_entry_points() {
        let stats = Arc::new(Instance::NewManager());
        stats.add("outbound>>>a\"b\\c\nd>>>traffic>>>downlink", 42);
        stats.record_online("alice", "10.0.0.1".parse().unwrap());
        let config = MetricsConfig {
            Tag: "metrics".into(),
            Listen: "127.0.0.1:0".into(),
        };
        let handler = MetricsHandler::NewMetricsHandler(&config, stats);
        let cancel = CancellationToken::new();
        handler.Start(cancel.clone()).await.unwrap();
        let socket = TcpStream::connect(handler.local_addr().unwrap())
            .await
            .unwrap();
        let (headers, body) = request(Box::new(socket), "/metrics").await;
        assert!(headers.contains("text/plain; version=0.0.4"));
        assert!(body.contains("xray_traffic_bytes_total{type=\"outbound\",tag=\"a\\\"b\\\\c\\nd\",direction=\"downlink\"} 42\n"));
        assert!(body.contains("xray_user_online_ips{email=\"alice\"} 1\n"));
        let stream = handler.dial_tcp(&destination()).await.unwrap();
        assert_eq!(request(stream, "/metrics").await.1, body);
        cancel.cancel();
        assert!(matches!(
            handler.dial_tcp(&destination()).await,
            Err(XrayError::Closed)
        ));
    }

    #[tokio::test]
    async fn startup_rejects_missing_endpoint_and_reports_bind_errors() {
        let stats = Arc::new(Instance::NewManager());
        let handler = MetricsHandler::NewMetricsHandler(&MetricsConfig::default(), stats.clone());
        assert!(matches!(
            handler.Start(CancellationToken::new()).await,
            Err(XrayError::Config(_))
        ));
        let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let config = MetricsConfig {
            Tag: String::new(),
            Listen: socket.local_addr().unwrap().to_string(),
        };
        let handler = MetricsHandler::NewMetricsHandler(&config, stats);
        assert!(
            matches!(handler.Start(CancellationToken::new()).await, Err(XrayError::Io(error)) if error.kind() == std::io::ErrorKind::AddrInUse)
        );
    }
    #[tokio::test]
    async fn pprof_memory_profiles_and_debug_vars_expose_process_snapshots() {
        let stats = Arc::new(Instance::NewManager());
        let config = MetricsConfig {
            Tag: "metrics_out".into(),
            Listen: String::new(),
        };
        let handler = MetricsHandler::NewMetricsHandler(&config, stats);
        let cancel = CancellationToken::new();
        handler.Start(cancel.clone()).await.unwrap();
        for path in [
            "/debug/pprof/goroutine",
            "/debug/pprof/heap",
            "/debug/pprof/allocs",
            "/debug/pprof/block",
            "/debug/pprof/mutex",
            "/debug/pprof/threadcreate",
        ] {
            let (headers, body) = routed(&handler, path).await;
            assert!(
                headers.contains("x-xray-runtime: rust-tokio"),
                "{path}: {headers}"
            );
            assert!(!body.is_empty(), "{path} returned an empty profile");
            if path.ends_with("/goroutine") {
                assert!(body.starts_with("goroutine profile: total "), "{body}");
            } else if path.ends_with("/heap") || path.ends_with("/allocs") {
                assert!(body.contains("profile: total "), "{body}");
                assert!(body.contains("rss: "), "{body}");
                assert!(body.contains("vsize: "), "{body}");
            } else if path.ends_with("/threadcreate") {
                assert!(body.starts_with("threadcreate profile: total "), "{body}");
            } else {
                assert!(body.contains("profile: total 0"), "{body}");
            }
        }
        let (headers, body) = routed(&handler, "/debug/vars").await;
        assert!(headers.contains("application/json; charset=utf-8"));
        let vars: Value = serde_json::from_str(&body).unwrap();
        assert!(vars["uptime"].is_u64(), "{body}");
        assert!(vars["rss"].as_u64().unwrap() > 0, "{body}");
        assert!(vars["memstats"]["RSS"].as_u64().unwrap() > 0, "{body}");
        assert!(vars["memstats"]["VmSize"].as_u64().unwrap() > 0, "{body}");
        assert!(vars["memstats"]["Threads"].as_u64().unwrap() > 0, "{body}");
        cancel.cancel();
    }
}
