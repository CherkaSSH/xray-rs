//! Port of `common/log`: severities, messages, handlers and formatting.
//!
//! The exported names intentionally mirror the Go package (`common/log`) so
//! callers can be translated mechanically.

use std::fmt;
use std::future::Future;
use std::net::IpAddr;
use std::sync::{
    Arc, LazyLock, RwLock,
    atomic::{AtomicBool, AtomicU8, Ordering},
};
use std::time::Duration;

use time::OffsetDateTime;

/// `xray.common.log.Severity`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
#[repr(u8)]
pub enum Severity {
    #[default]
    Unknown = 0,
    Error = 1,
    Warning = 2,
    Info = 3,
    Debug = 4,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Severity::Unknown => "Unknown",
            Severity::Error => "Error",
            Severity::Warning => "Warning",
            Severity::Info => "Info",
            Severity::Debug => "Debug",
        })
    }
}

/// Parses a severity name case-insensitively. Unknown values default to `Warning`.
pub fn ParseSeverity(s: &str) -> Severity {
    let s = s.trim();
    if s.eq_ignore_ascii_case("error") {
        Severity::Error
    } else if s.eq_ignore_ascii_case("warning") {
        Severity::Warning
    } else if s.eq_ignore_ascii_case("info") {
        Severity::Info
    } else if s.eq_ignore_ascii_case("debug") {
        Severity::Debug
    } else if s.eq_ignore_ascii_case("unknown") {
        Severity::Unknown
    } else {
        Severity::Warning
    }
}

/// Interface implemented by every log message.
pub trait Message: Send + Sync {
    fn String(&self) -> String;

    /// Optional downcast hook used by log handlers to classify concrete
    /// message types (access/DNS/general) without parsing `String()`.
    fn as_any(&self) -> Option<&dyn std::any::Any> {
        None
    }
}

/// Interface implemented by log handlers.
pub trait Handler: Send + Sync {
    fn Handle(&self, msg: &dyn Message);

    fn Severity(&self) -> Severity {
        Severity::Debug
    }

    fn handles_access(&self) -> bool {
        true
    }

    fn handles_dns(&self) -> bool {
        true
    }
}

/// General log message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeneralMessage {
    pub Severity: Severity,
    pub Content: String,
}

impl Message for GeneralMessage {
    fn String(&self) -> String {
        format!("[{}] {}", self.Severity, self.Content)
    }

    fn as_any(&self) -> Option<&dyn std::any::Any> {
        Some(self)
    }
}

/// Outcome of an access logging decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AccessStatus {
    Accepted,
    Rejected,
}

impl fmt::Display for AccessStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            AccessStatus::Accepted => "accepted",
            AccessStatus::Rejected => "rejected",
        })
    }
}

/// Access log message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessMessage {
    pub From: String,
    pub To: String,
    pub Status: AccessStatus,
    pub Reason: String,
    pub Email: String,
    pub Detour: String,
}

impl Message for AccessMessage {
    fn String(&self) -> String {
        let mut builder = String::new();
        builder.push_str("from ");
        builder.push_str(&self.From);
        builder.push(' ');
        builder.push_str(&self.Status.to_string());
        builder.push(' ');
        builder.push_str(&self.To);

        if !self.Detour.is_empty() {
            builder.push_str(" [");
            builder.push_str(&self.Detour);
            builder.push(']');
        }

        if !self.Reason.is_empty() {
            builder.push(' ');
            builder.push_str(&self.Reason);
        }

        if !self.Email.is_empty() {
            builder.push_str(" email: ");
            builder.push_str(&self.Email);
        }

        builder
    }

    fn as_any(&self) -> Option<&dyn std::any::Any> {
        Some(self)
    }
}

/// DNS resolution status marker.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DNSStatus {
    Queried,
    CacheHit,
    CacheOptimiste,
}

impl fmt::Display for DNSStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            DNSStatus::Queried => "got answer:",
            DNSStatus::CacheHit => "cache HIT:",
            DNSStatus::CacheOptimiste => "cache OPTIMISTE:",
        })
    }
}

/// DNS resolution log message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DNSLog {
    pub Server: String,
    pub Domain: String,
    pub Result: Vec<IpAddr>,
    pub Status: DNSStatus,
    pub Elapsed: Option<Duration>,
    pub Error: Option<String>,
}

impl Message for DNSLog {
    fn String(&self) -> String {
        let mut builder = String::new();
        builder.push_str(&self.Server);
        builder.push(' ');
        builder.push_str(&self.Status.to_string());
        builder.push(' ');
        builder.push_str(&self.Domain);
        builder.push_str(" -> [");
        let ips = self
            .Result
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        builder.push_str(&ips);
        builder.push(']');

        if let Some(elapsed) = self.Elapsed
            && elapsed > Duration::ZERO
        {
            builder.push(' ');
            builder.push_str(&FormatGoDuration(elapsed));
        }
        if let Some(error) = &self.Error {
            builder.push_str(" <");
            builder.push_str(error);
            builder.push('>');
        }
        builder
    }

    fn as_any(&self) -> Option<&dyn std::any::Any> {
        Some(self)
    }
}

struct DefaultHandler;

impl Handler for DefaultHandler {
    fn Handle(&self, msg: &dyn Message) {
        let line = format!("{} {}", FormatTimestamp(), msg.String());
        WriteStdoutLine(&line);
    }
}

static HANDLER: LazyLock<RwLock<Option<Arc<dyn Handler>>>> =
    LazyLock::new(|| RwLock::new(Some(Arc::new(DefaultHandler))));
static CACHED_SEVERITY: AtomicU8 = AtomicU8::new(Severity::Debug as u8);
static CACHED_ACCESS: AtomicBool = AtomicBool::new(true);
static CACHED_DNS: AtomicBool = AtomicBool::new(true);

fn severity_from_u8(v: u8) -> Severity {
    match v {
        0 => Severity::Unknown,
        1 => Severity::Error,
        2 => Severity::Warning,
        3 => Severity::Info,
        _ => Severity::Debug,
    }
}

fn handler_slot() -> &'static RwLock<Option<Arc<dyn Handler>>> {
    &HANDLER
}

/// Fast atomic check whether messages at `severity` will be accepted.
#[inline]
pub fn IsSeverityEnabled(severity: Severity) -> bool {
    CACHED_SEVERITY.load(Ordering::Relaxed) >= severity as u8
}

/// Fast atomic check whether access logging is enabled on the active handler.
#[inline]
pub fn IsAccessEnabled() -> bool {
    CACHED_ACCESS.load(Ordering::Relaxed)
}

/// Fast atomic check whether DNS logging is enabled on the active handler.
#[inline]
pub fn IsDNSEnabled() -> bool {
    CACHED_DNS.load(Ordering::Relaxed)
}

/// Writes a message into the current log stream.
pub fn Record(msg: &dyn Message) {
    let handler = handler_slot()
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    if let Some(handler) = handler {
        handler.Handle(msg);
    }
}

/// Registers a new handler as the current log handler. Any previous handler is discarded.
pub fn RegisterHandler(handler: Arc<dyn Handler>) {
    let sev = handler.Severity() as u8;
    let access = handler.handles_access();
    let dns = handler.handles_dns();
    let mut slot = handler_slot().write().unwrap_or_else(|e| e.into_inner());
    *slot = Some(handler);
    CACHED_SEVERITY.store(sev, Ordering::Release);
    CACHED_ACCESS.store(access, Ordering::Release);
    CACHED_DNS.store(dns, Ordering::Release);
}

/// Removes the current log handler (used by tests and shutdown paths).
pub fn ClearHandler() {
    let mut slot = handler_slot().write().unwrap_or_else(|e| e.into_inner());
    *slot = None;
    CACHED_SEVERITY.store(Severity::Debug as u8, Ordering::Release);
    CACHED_ACCESS.store(false, Ordering::Release);
    CACHED_DNS.store(false, Ordering::Release);
}

/// Returns the severity level of the current handler, or `Debug` when the
/// handler does not expose one.
#[inline]
pub fn GetSeverity() -> Severity {
    severity_from_u8(CACHED_SEVERITY.load(Ordering::Relaxed))
}

/// Formats an error prefix/message matching `common/errors.Error.Error()`.
pub fn FormatError(session_id: Option<u32>, caller: &str, msg: &str) -> String {
    let mut out = String::new();
    if let Some(id) = session_id
        && id > 0
    {
        out.push('[');
        out.push_str(&id.to_string());
        out.push_str("] ");
    }
    if !caller.is_empty() {
        out.push_str(caller);
        out.push_str(": ");
    }
    out.push_str(msg);
    out
}

/// Records a general message using the current handler.
pub fn RecordGeneral(severity: Severity, session_id: Option<u32>, caller: &str, content: &str) {
    if GetSeverity() < severity {
        return;
    }
    let content = FormatError(session_id, caller, content);
    Record(&GeneralMessage {
        Severity: severity,
        Content: content,
    });
}

/// Records an access message.
pub fn RecordAccess(msg: AccessMessage) {
    if !IsAccessEnabled() {
        return;
    }
    Record(&msg);
}

/// Records a DNS log message.
pub fn RecordDNS(msg: DNSLog) {
    if !IsDNSEnabled() {
        return;
    }
    Record(&msg);
}

/// Formats the current local time as `YYYY/MM/DD HH:MM:SS.ffffff`.
pub fn FormatTimestamp() -> String {
    let now = OffsetDateTime::now_local().unwrap_or_else(|_| OffsetDateTime::now_utc());
    format!(
        "{:04}/{:02}/{:02} {:02}:{:02}:{:02}.{:06}",
        now.year(),
        u8::from(now.month()),
        now.day(),
        now.hour(),
        now.minute(),
        now.second(),
        now.microsecond()
    )
}

/// Formats a duration exactly like Go's `time.Duration.String()`.
pub fn FormatGoDuration(d: Duration) -> String {
    let u = d.as_nanos();
    if u < 1_000_000_000 {
        if u == 0 {
            return "0s".to_string();
        }
        let (prec, unit) = if u < 1_000 {
            (0u32, "ns")
        } else if u < 1_000_000 {
            (3u32, "µs")
        } else {
            (6u32, "ms")
        };
        let (frac, rest) = fmt_frac(u, prec);
        return format!("{}{}{}", rest, frac, unit);
    }

    let (frac, mut secs) = fmt_frac(u, 9);
    let mut out = format!("{}{}s", secs % 60, frac);
    secs /= 60;
    if secs > 0 {
        out = format!("{}m{}", secs % 60, out);
        secs /= 60;
        if secs > 0 {
            out = format!("{secs}h{out}");
        }
    }
    out
}

fn fmt_frac(mut v: u128, prec: u32) -> (String, u128) {
    let mut digits = Vec::with_capacity(prec as usize);
    let mut print = false;
    for _ in 0..prec {
        let digit = v % 10;
        print = print || digit != 0;
        if print {
            digits.push((b'0' + digit as u8) as char);
        }
        v /= 10;
    }
    if print {
        let mut out = String::with_capacity(digits.len() + 1);
        out.push('.');
        out.extend(digits.iter().rev());
        (out, v)
    } else {
        (String::new(), v)
    }
}

static NEXT_SESSION_ID: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// Allocates the next session id (1-based).
pub fn NextSessionID() -> u32 {
    NEXT_SESSION_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1
}

tokio::task_local! {
    static SESSION_ID: u32;
}

/// Returns the session id of the current async task, if any.
pub fn CurrentSessionID() -> Option<u32> {
    SESSION_ID.try_with(|id| *id).ok()
}

/// Runs a future with the supplied session id bound to the current task.
pub fn WithSessionID<F: Future>(id: u32, f: F) -> impl Future<Output = F::Output> {
    SESSION_ID.scope(id, f)
}

/// Writes a single line to stdout, appending a newline when missing.
pub fn WriteStdoutLine(line: &str) {
    use std::io::Write;
    let mut out = std::io::stdout().lock();
    let _ = out.write_all(line.as_bytes());
    if !line.ends_with('\n') {
        let _ = out.write_all(b"\n");
    }
    let _ = out.flush();
}

/// Writes a single line to stderr, appending a newline when missing.
pub fn WriteStderrLine(line: &str) {
    use std::io::Write;
    let mut err = std::io::stderr().lock();
    let _ = err.write_all(line.as_bytes());
    if !line.ends_with('\n') {
        let _ = err.write_all(b"\n");
    }
    let _ = err.flush();
}

#[cfg(test)]
pub(crate) static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    struct CaptureHandler {
        messages: Mutex<Vec<String>>,
        level: Severity,
    }

    impl Handler for CaptureHandler {
        fn Handle(&self, msg: &dyn Message) {
            self.messages.lock().unwrap().push(msg.String());
        }

        fn Severity(&self) -> Severity {
            self.level
        }
    }

    #[test]
    fn access_message_string() {
        let msg = AccessMessage {
            From: "127.0.0.1:1234".into(),
            To: "tcp:example.com:443".into(),
            Status: AccessStatus::Accepted,
            Reason: String::new(),
            Email: String::new(),
            Detour: String::new(),
        };
        assert_eq!(
            msg.String(),
            "from 127.0.0.1:1234 accepted tcp:example.com:443"
        );

        let full = AccessMessage {
            From: "127.0.0.1:1234".into(),
            To: "tcp:1.2.3.4:443".into(),
            Status: AccessStatus::Rejected,
            Reason: "connection rejected".into(),
            Email: "user@example.com".into(),
            Detour: "proxy".into(),
        };
        assert_eq!(
            full.String(),
            "from 127.0.0.1:1234 rejected tcp:1.2.3.4:443 [proxy] connection rejected email: user@example.com"
        );
    }

    #[test]
    fn dns_log_string() {
        let msg = DNSLog {
            Server: "localhost".into(),
            Domain: "example.com".into(),
            Result: vec!["8.8.8.8".parse().unwrap(), "2001:db8::1".parse().unwrap()],
            Status: DNSStatus::Queried,
            Elapsed: Some(Duration::from_millis(23)),
            Error: None,
        };
        assert_eq!(
            msg.String(),
            "localhost got answer: example.com -> [8.8.8.8, 2001:db8::1] 23ms"
        );

        let failed = DNSLog {
            Server: "udp://8.8.8.8".into(),
            Domain: "missing.invalid".into(),
            Result: vec![],
            Status: DNSStatus::CacheHit,
            Elapsed: Some(Duration::ZERO),
            Error: Some("timeout".into()),
        };
        assert_eq!(
            failed.String(),
            "udp://8.8.8.8 cache HIT: missing.invalid -> [] <timeout>"
        );
    }

    #[test]
    fn format_go_duration_matches_go() {
        assert_eq!(FormatGoDuration(Duration::ZERO), "0s");
        assert_eq!(FormatGoDuration(Duration::from_nanos(1)), "1ns");
        assert_eq!(FormatGoDuration(Duration::from_nanos(250)), "250ns");
        assert_eq!(FormatGoDuration(Duration::from_micros(1)), "1µs");
        assert_eq!(FormatGoDuration(Duration::from_nanos(1_500)), "1.5µs");
        assert_eq!(FormatGoDuration(Duration::from_micros(500)), "500µs");
        assert_eq!(FormatGoDuration(Duration::from_millis(1)), "1ms");
        assert_eq!(FormatGoDuration(Duration::from_micros(1500)), "1.5ms");
        assert_eq!(FormatGoDuration(Duration::from_secs(1)), "1s");
        assert_eq!(FormatGoDuration(Duration::from_millis(1500)), "1.5s");
        assert_eq!(FormatGoDuration(Duration::from_secs(60)), "1m0s");
        assert_eq!(FormatGoDuration(Duration::from_millis(60_500)), "1m0.5s");
        assert_eq!(FormatGoDuration(Duration::from_secs(3600)), "1h0m0s");
        assert_eq!(
            FormatGoDuration(Duration::from_millis(3_723_004)),
            "1h2m3.004s"
        );
    }

    #[test]
    fn format_timestamp_shape() {
        let ts = FormatTimestamp();
        assert_eq!(ts.len(), 26, "timestamp {ts:?}");
        let bytes = ts.as_bytes();
        assert_eq!(bytes[4], b'/');
        assert_eq!(bytes[7], b'/');
        assert_eq!(bytes[10], b' ');
        assert_eq!(bytes[13], b':');
        assert_eq!(bytes[16], b':');
        assert_eq!(bytes[19], b'.');
    }

    #[test]
    fn general_record_and_severity_filter() {
        let _guard = TEST_LOCK.lock().unwrap();
        ClearHandler();
        assert_eq!(GetSeverity(), Severity::Debug);

        let handler = Arc::new(CaptureHandler {
            messages: Mutex::new(Vec::new()),
            level: Severity::Warning,
        });
        RegisterHandler(handler.clone());
        assert_eq!(GetSeverity(), Severity::Warning);

        RecordGeneral(Severity::Info, None, "caller", "filtered");
        RecordGeneral(Severity::Warning, Some(42), "caller", "kept");
        assert_eq!(
            handler.messages.lock().unwrap().as_slice(),
            &["[Warning] [42] caller: kept".to_string()]
        );
        ClearHandler();
    }

    #[test]
    fn session_id_roundtrip() {
        assert_eq!(CurrentSessionID(), None);
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let (inside, inside_id) = rt.block_on(WithSessionID(7, async {
            (CurrentSessionID(), NextSessionID())
        }));
        assert_eq!(inside, Some(7));
        assert!(inside_id >= 1);
        assert_eq!(CurrentSessionID(), None);
    }

    #[test]
    fn parse_severity_defaults_to_warning() {
        assert_eq!(ParseSeverity("error"), Severity::Error);
        assert_eq!(ParseSeverity("WARNING"), Severity::Warning);
        assert_eq!(ParseSeverity("Info"), Severity::Info);
        assert_eq!(ParseSeverity("debug"), Severity::Debug);
        assert_eq!(ParseSeverity("bogus"), Severity::Warning);
    }
}
