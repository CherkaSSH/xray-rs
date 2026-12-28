//! Logging sinks, IP masking, and tracing bridge matching Xray-core `app/log`.

#![allow(non_snake_case)]

use std::{
    io::Write,
    net::Ipv6Addr,
    sync::{
        Arc, LazyLock, Mutex, Once,
        atomic::{AtomicBool, Ordering},
    },
};

use regex::Regex;
use xray_common::{
    Result, XrayError,
    log::{
        AccessMessage, AccessStatus, DNSLog, FormatTimestamp, GeneralMessage, Handler, Message,
        RecordGeneral, RegisterHandler, Severity,
    },
};
use xray_config::LogConfig;
use xray_proxy::SessionContext;

/// Parse an Xray `log.maskAddress` string into IPv4 and IPv6 prefix lengths.
pub fn ParseMaskAddress(c: &str) -> Result<(u8, u8)> {
    let mut m4: i64 = 0;
    let mut m6: i64 = 0;
    match c {
        "half" => {
            m4 = 16;
            m6 = 32;
        }
        "quarter" => {
            m4 = 8;
            m6 = 16;
        }
        "full" | "" => {}
        _ => {
            let mut parts = c.split('+');
            if let Some(part) = parts.next().filter(|part| !part.is_empty()) {
                m4 = parse_mask_part(part)?;
            }
            if let Some(part) = parts.next().filter(|part| !part.is_empty()) {
                m6 = parse_mask_part(part)?;
            }
        }
    }

    if m4 % 8 != 0 || !(0..=32).contains(&m4) {
        return Err(XrayError::Config(
            "Log Mask: ipv4 mask must be divisible by 8 and between 0-32".into(),
        ));
    }
    if !(0..=128).contains(&m6) {
        return Err(XrayError::Config(
            "Log Mask: ipv6 mask must be between 0-128".into(),
        ));
    }
    Ok((m4 as u8, m6 as u8))
}

fn parse_mask_part(part: &str) -> Result<i64> {
    let text = part.strip_prefix('/').unwrap_or(part);
    text.parse::<i64>()
        .map_err(|_| XrayError::Config(format!("strconv.Atoi: parsing \"{text}\": invalid syntax")))
}

/// Wraps a log message and masks every IPv4 and IPv6 address in its full string form.
pub struct MaskedMsgWrapper<'a> {
    pub Message: &'a dyn Message,
    pub Mask4: u8,
    pub Mask6: u8,
}

impl MaskedMsgWrapper<'_> {
    pub fn String(&self) -> String {
        mask_message(&self.Message.String(), self.Mask4, self.Mask6)
    }
}

impl Message for MaskedMsgWrapper<'_> {
    fn String(&self) -> String {
        MaskedMsgWrapper::String(self)
    }
}

static IPV4_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"([0-9]{1,3}\.){3}[0-9]{1,3}").expect("valid ipv4 regex"));
static IPV6_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:[\da-fA-F]{0,4}:[\da-fA-F]{0,4}){2,7}").expect("valid ipv6 regex")
});

fn mask_message(text: &str, mask4: u8, mask6: u8) -> String {
    let mut current = text.to_owned();
    if mask4 != 32 {
        current = IPV4_RE
            .replace_all(&current, |captures: &regex::Captures| {
                let matched = captures.get(0).map_or("", |m| m.as_str());
                mask_ipv4_match(matched, mask4)
            })
            .into_owned();
    }
    if mask6 != 128 {
        current = IPV6_RE
            .replace_all(&current, |captures: &regex::Captures| {
                let matched = captures.get(0).map_or("", |m| m.as_str());
                mask_ipv6_match(matched, mask6)
            })
            .into_owned();
    }
    current
}

fn mask_ipv4_match(s: &str, mask4: u8) -> String {
    if mask4 == 32 {
        return s.to_owned();
    }
    if mask4 == 0 {
        return "[Masked IPv4]".into();
    }
    let keep = usize::from(mask4 / 8);
    let parts: Vec<&str> = s.split('.').collect();
    let mut out = String::with_capacity(s.len());
    for (i, part) in parts.iter().enumerate() {
        if i != 0 {
            out.push('.');
        }
        if i < keep {
            out.push_str(part);
        } else {
            out.push('*');
        }
    }
    out
}

fn mask_ipv6_match(s: &str, mask6: u8) -> String {
    if mask6 == 128 {
        return s.to_owned();
    }
    if mask6 == 0 {
        return "Masked IPv6".into();
    }
    if mask6 > 128 {
        return format!("<nil>/{mask6}");
    }
    let Ok(ip) = s.parse::<Ipv6Addr>() else {
        return s.to_owned();
    };
    let masked = u128::from(ip) & (!0u128 << (128 - mask6));
    format!("{}/{}", Ipv6Addr::from(masked), mask6)
}

fn parse_log_level(level: &str) -> Severity {
    match level.to_ascii_lowercase().as_str() {
        "debug" => Severity::Debug,
        "info" => Severity::Info,
        "error" => Severity::Error,
        "none" => Severity::Unknown,
        _ => Severity::Warning,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum SinkSpec {
    None,
    Console,
    File(String),
}

impl SinkSpec {
    fn parse(value: &str) -> Self {
        match value {
            "none" => Self::None,
            "" => Self::Console,
            path => Self::File(path.to_owned()),
        }
    }
}

enum LogSink {
    Console,
    File(std::fs::File),
}

impl LogSink {
    fn write_line(&mut self, line: &str) -> std::io::Result<()> {
        match self {
            Self::Console => {
                let stdout = std::io::stdout();
                let mut lock = stdout.lock();
                lock.write_all(line.as_bytes())?;
                lock.flush()
            }
            Self::File(file) => {
                file.write_all(line.as_bytes())?;
                file.flush()
            }
        }
    }
}

fn open_sink(spec: &SinkSpec) -> Result<Option<LogSink>> {
    match spec {
        SinkSpec::None => Ok(None),
        SinkSpec::Console => Ok(Some(LogSink::Console)),
        SinkSpec::File(path) => {
            let mut options = std::fs::OpenOptions::new();
            options.create(true).append(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let file = options
                .open(path)
                .map_err(|error| XrayError::Config(format!("cannot open log {path}: {error}")))?;
            Ok(Some(LogSink::File(file)))
        }
    }
}

struct Sinks {
    access: Option<LogSink>,
    error: Option<LogSink>,
}

impl Sinks {
    fn open(access: &SinkSpec, error: &SinkSpec) -> Result<Self> {
        Ok(Self {
            access: open_sink(access)?,
            error: open_sink(error)?,
        })
    }
}

struct InstanceInner {
    access: SinkSpec,
    error: SinkSpec,
    severity: Severity,
    dns: bool,
    mask_address: String,
    mask4: u8,
    mask6: u8,
    active: AtomicBool,
    sinks: Mutex<Sinks>,
}

/// Global-registered Xray log handler with per-instance sinks.
#[derive(Clone)]
pub struct Instance {
    inner: Arc<InstanceInner>,
}

impl Instance {
    /// Create and start a logger, replacing the process-wide log handler.
    pub fn New(config: &LogConfig) -> Result<Self> {
        Self::build(config)
    }

    fn build(config: &LogConfig) -> Result<Self> {
        let (mask4, mask6) = ParseMaskAddress(&config.MaskAddress)?;
        let severity = parse_log_level(&config.LogLevel);
        let (mut access, mut error) = (
            SinkSpec::parse(&config.AccessLog),
            SinkSpec::parse(&config.ErrorLog),
        );
        if severity == Severity::Unknown {
            access = SinkSpec::None;
            error = SinkSpec::None;
        }
        let sinks = Sinks::open(&access, &error)?;
        let instance = Self {
            inner: Arc::new(InstanceInner {
                access,
                error,
                severity,
                dns: config.DNSLog,
                mask_address: config.MaskAddress.clone(),
                mask4,
                mask6,
                active: AtomicBool::new(true),
                sinks: Mutex::new(sinks),
            }),
        };
        RegisterHandler(Arc::new(instance.clone()));
        let _ = instance.write_message(&GeneralMessage {
            Severity: Severity::Debug,
            Content: "app/log: Logger started".into(),
        });
        Ok(instance)
    }

    fn lock_sinks(&self) -> std::sync::MutexGuard<'_, Sinks> {
        self.inner
            .sinks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Reopen access and error sinks if the logger is currently closed.
    pub fn Start(&self) -> Result<()> {
        if self.inner.active.load(Ordering::Acquire) {
            return Ok(());
        }
        let mut sinks = self.lock_sinks();
        if self.inner.active.load(Ordering::Acquire) {
            return Ok(());
        }
        *sinks = Sinks::open(&self.inner.access, &self.inner.error)?;
        self.inner.active.store(true, Ordering::Release);
        Ok(())
    }

    /// Close the logger, emitting the debug closing line first.
    pub fn Close(&self) -> Result<()> {
        if !self.inner.active.load(Ordering::Acquire) {
            return Ok(());
        }
        let closing = GeneralMessage {
            Severity: Severity::Debug,
            Content: "app/log: Logger closing".into(),
        };
        let result = self.write_message(&closing);
        let mut sinks = self.lock_sinks();
        self.inner.active.store(false, Ordering::Release);
        sinks.access = None;
        sinks.error = None;
        result
    }

    /// Close and reopen sinks, matching the `RestartLogger` API command.
    pub fn restart(&self) -> Result<()> {
        self.Close()?;
        self.Start()
    }

    pub fn Severity(&self) -> Severity {
        self.inner.severity
    }

    fn write_message(&self, msg: &dyn Message) -> Result<()> {
        if !self.inner.active.load(Ordering::Acquire) {
            return Ok(());
        }
        let Some(any) = msg.as_any() else {
            return Ok(());
        };
        enum Target {
            Access,
            Error,
        }
        let target = if any.is::<AccessMessage>() {
            if self.inner.access == SinkSpec::None {
                return Ok(());
            }
            Target::Access
        } else if any.is::<DNSLog>() {
            if !self.inner.dns || self.inner.access == SinkSpec::None {
                return Ok(());
            }
            Target::Access
        } else if let Some(general) = any.downcast_ref::<GeneralMessage>() {
            if general.Severity > self.inner.severity || self.inner.error == SinkSpec::None {
                return Ok(());
            }
            Target::Error
        } else {
            return Ok(());
        };

        let rendered = if self.inner.mask_address.is_empty() {
            msg.String()
        } else {
            MaskedMsgWrapper {
                Message: msg,
                Mask4: self.inner.mask4,
                Mask6: self.inner.mask6,
            }
            .String()
        };
        let line = format!("{} {}\n", FormatTimestamp(), rendered);
        let mut sinks = self.lock_sinks();
        let sink = match target {
            Target::Access => sinks.access.as_mut(),
            Target::Error => sinks.error.as_mut(),
        };
        if let Some(sink) = sink {
            sink.write_line(&line)?;
        }
        Ok(())
    }
}

impl Handler for Instance {
    fn Handle(&self, msg: &dyn Message) {
        let _ = self.write_message(msg);
    }

    fn Severity(&self) -> Severity {
        self.inner.severity
    }

    fn handles_access(&self) -> bool {
        self.inner.access != SinkSpec::None
    }

    fn handles_dns(&self) -> bool {
        self.inner.dns && self.inner.access != SinkSpec::None
    }
}

pub(crate) struct RuntimeLog {
    instance: Instance,
}

impl RuntimeLog {
    fn config(value: Option<&serde_json::Value>) -> Result<LogConfig> {
        use serde::Deserialize;
        match value {
            Some(log) => {
                LogConfig::deserialize(log).map_err(|e| XrayError::Config(format!("log: {e}")))
            }
            None => Ok(LogConfig {
                AccessLog: "none".into(),
                ..LogConfig::default()
            }),
        }
    }

    pub(crate) fn validate(value: Option<&serde_json::Value>) -> Result<()> {
        let cfg = Self::config(value)?;
        ParseMaskAddress(&cfg.MaskAddress).map(|_| ())
    }

    pub(crate) async fn open(value: Option<&serde_json::Value>) -> Result<Self> {
        let cfg = Self::config(value)?;
        Ok(Self {
            instance: Instance::New(&cfg)?,
        })
    }

    pub(crate) async fn restart(&self) -> Result<()> {
        self.instance.restart()
    }

    pub(crate) async fn started(&self) -> Result<()> {
        self.instance.write_message(&GeneralMessage {
            Severity: Severity::Warning,
            Content: "core: Xray 26.12.22 started".into(),
        })
    }

    pub(crate) async fn rejected(&self, ctx: &SessionContext, reason: &str) {
        let message = access_message(ctx, AccessStatus::Rejected, reason, String::new());
        self.instance.Handle(&message);
    }

    pub(crate) async fn close(&self) {
        let _ = self.instance.Close();
    }
}

fn access_message(
    ctx: &SessionContext,
    status: AccessStatus,
    reason: &str,
    detour: String,
) -> AccessMessage {
    AccessMessage {
        From: ctx.source.to_string(),
        To: ctx.destination.to_string(),
        Status: status,
        Reason: reason.to_owned(),
        Email: ctx.user_email.clone().unwrap_or_default(),
        Detour: detour,
    }
}

const NOISY_TARGETS: &[&str] = &[
    "h2",
    "hyper",
    "hyper_util",
    "quinn",
    "quinn_proto",
    "rustls",
    "tonic",
    "tower",
    "reqwest",
    "hickory_proto",
];

fn is_noisy_target(target: &str) -> bool {
    let crate_name = target.split("::").next().unwrap_or(target);
    NOISY_TARGETS.contains(&crate_name)
}

#[derive(Default)]
struct MessageVisitor {
    message: Option<String>,
    fields: Vec<String>,
}

impl MessageVisitor {
    fn finish(mut self) -> String {
        if self.message.is_none() && self.fields.is_empty() {
            return String::new();
        }
        match self.message.take() {
            Some(message) if self.fields.is_empty() => message,
            Some(message) => format!("{message} {}", self.fields.join(" ")),
            None => self.fields.join(" "),
        }
    }
}

impl tracing::field::Visit for MessageVisitor {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        let rendered = format!("{value:?}");
        if field.name() == "message" {
            self.message = Some(rendered);
        } else {
            self.fields.push(format!("{}={rendered}", field.name()));
        }
    }

    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        if field.name() == "message" {
            self.message = Some(value.to_owned());
        } else {
            self.fields.push(format!("{}={value}", field.name()));
        }
    }
}

struct LogBridgeLayer;

impl<S> tracing_subscriber::Layer<S> for LogBridgeLayer
where
    S: tracing::Subscriber,
{
    fn on_event(
        &self,
        event: &tracing::Event<'_>,
        _ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        let metadata = event.metadata();
        if is_noisy_target(metadata.target()) {
            return;
        }
        let severity = match *metadata.level() {
            tracing::Level::ERROR => Severity::Error,
            tracing::Level::WARN => Severity::Warning,
            tracing::Level::INFO => Severity::Info,
            tracing::Level::DEBUG | tracing::Level::TRACE => Severity::Debug,
        };
        let mut visitor = MessageVisitor::default();
        event.record(&mut visitor);
        let content = visitor.finish();
        RecordGeneral(severity, None, metadata.target(), &content);
    }
}

/// Install the process-wide `tracing` subscriber bridge exactly once.
pub fn InitTracingBridge() {
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        use tracing_subscriber::prelude::*;
        let subscriber = tracing_subscriber::registry().with(LogBridgeLayer);
        let _ = tracing::subscriber::set_global_default(subscriber);
    });
}

#[cfg(test)]
pub(crate) mod tests {
    use std::{os::fd::AsRawFd, sync::Mutex, time::Duration};

    use super::*;
    use xray_common::log::{DNSStatus, Message};

    pub(crate) static GLOBAL_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    static STDOUT_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    fn accepted(log: &RuntimeLog, ctx: &SessionContext, outbound: &str) {
        let detour = if outbound.is_empty() {
            String::new()
        } else if ctx.inbound_tag.is_empty() {
            outbound.to_owned()
        } else {
            format!("{} -> {}", ctx.inbound_tag, outbound)
        };
        log.instance
            .Handle(&access_message(ctx, AccessStatus::Accepted, "", detour));
    }

    struct TextMessage(String);

    impl Message for TextMessage {
        fn String(&self) -> String {
            self.0.clone()
        }
    }

    fn timestamp_regex() -> Regex {
        Regex::new(r"^[0-9]{4}/[0-9]{2}/[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6} ").unwrap()
    }

    fn strip_timestamp(line: &str) -> &str {
        let re = timestamp_regex();
        let matched = re.find(line).expect("line must start with timestamp");
        &line[matched.end()..]
    }

    fn body_of_line(contents: &str) -> Vec<String> {
        contents
            .lines()
            .map(|line| strip_timestamp(line).to_owned())
            .collect()
    }

    #[test]
    fn parse_mask_address_matches_upstream() {
        assert_eq!(ParseMaskAddress("half").unwrap(), (16, 32));
        assert_eq!(ParseMaskAddress("quarter").unwrap(), (8, 16));
        assert_eq!(ParseMaskAddress("full").unwrap(), (0, 0));
        assert_eq!(ParseMaskAddress("").unwrap(), (0, 0));
        assert_eq!(ParseMaskAddress("/16+/64").unwrap(), (16, 64));
        assert_eq!(ParseMaskAddress("/32+/128").unwrap(), (32, 128));
        assert_eq!(ParseMaskAddress("+/64").unwrap(), (0, 64));
        assert_eq!(ParseMaskAddress("8+").unwrap(), (8, 0));

        for invalid in ["/31+/64", "/40+/64", "8+129", "bad"] {
            assert!(ParseMaskAddress(invalid).is_err(), "{invalid} must fail");
        }
        let error = ParseMaskAddress("/31+/64").unwrap_err().to_string();
        assert!(
            error.contains("Log Mask: ipv4 mask must be divisible by 8 and between 0-32"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn masked_msg_wrapper_matches_upstream() {
        let v6_text = "11:45:14:19:19:81:0::"
            .parse::<Ipv6Addr>()
            .unwrap()
            .to_string();
        for (setting, expected_v6) in [("half", "11:45::/32"), ("/16+/64", "11:45:14:19::/64")] {
            let (m4, m6) = ParseMaskAddress(setting).unwrap();
            let v4 = TextMessage("11.45.1.4".into());
            assert_eq!(
                MaskedMsgWrapper {
                    Message: &v4,
                    Mask4: m4,
                    Mask6: m6,
                }
                .String(),
                "11.45.*.*"
            );
            let v6 = TextMessage(v6_text.clone());
            assert_eq!(
                MaskedMsgWrapper {
                    Message: &v6,
                    Mask4: m4,
                    Mask6: m6,
                }
                .String(),
                expected_v6
            );
        }

        let full = TextMessage(format!("11.45.1.4 and {v6_text}"));
        assert_eq!(
            MaskedMsgWrapper {
                Message: &full,
                Mask4: 0,
                Mask6: 0,
            }
            .String(),
            "[Masked IPv4] and Masked IPv6"
        );

        let whole = TextMessage(format!("connect 11.45.1.4 via {v6_text} ok"));
        assert_eq!(
            MaskedMsgWrapper {
                Message: &whole,
                Mask4: 16,
                Mask6: 32,
            }
            .String(),
            "connect 11.45.*.* via 11:45::/32 ok"
        );
    }

    #[tokio::test]
    async fn restart_switches_to_new_file_after_rotation() -> Result<()> {
        let _global = GLOBAL_TEST_LOCK.lock().await;
        let dir = tempfile::tempdir()?;
        let current = dir.path().join("access");
        let rotated = dir.path().join("previous");
        let cfg = serde_json::json!({"access":current,"maskAddress":"half"});
        let log = RuntimeLog::open(Some(&cfg)).await?;
        let ctx = SessionContext::new(
            "in",
            "127.0.0.1:1234".parse().unwrap(),
            "tcp:192.0.2.1:443".parse()?,
        );
        accepted(&log, &ctx, "first");
        tokio::fs::rename(&current, &rotated).await?;
        log.restart().await?;
        accepted(&log, &ctx, "second");
        let rotated_text = tokio::fs::read_to_string(&rotated).await?;
        let current_text = tokio::fs::read_to_string(&current).await?;
        assert_eq!(
            body_of_line(&rotated_text),
            vec!["from 127.0.*.*:1234 accepted tcp:192.0.*.*:443 [in -> first]"]
        );
        assert_eq!(
            body_of_line(&current_text),
            vec!["from 127.0.*.*:1234 accepted tcp:192.0.*.*:443 [in -> second]"]
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&current)?.permissions().mode() & 0o777,
                0o600
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn file_format_email_rejected_dns_and_masking() -> Result<()> {
        let _global = GLOBAL_TEST_LOCK.lock().await;
        let dir = tempfile::tempdir()?;
        let access_path = dir.path().join("access");
        let error_path = dir.path().join("error");
        let cfg = serde_json::json!({
            "access": access_path,
            "error": error_path,
            "logLevel": "debug",
            "dnsLog": true,
            "maskAddress": "half",
        });
        let log = RuntimeLog::open(Some(&cfg)).await?;
        log.started().await?;

        log.instance.Handle(&GeneralMessage {
            Severity: Severity::Warning,
            Content: "upsert 11.45.1.4 failed".into(),
        });

        let mut ctx = SessionContext::new(
            "in",
            "127.0.0.1:1234".parse().unwrap(),
            "tcp:example.com:443".parse()?,
        );
        ctx.user_email = Some("alice@example.com".into());
        accepted(&log, &ctx, "out");

        let mut rejected_ctx = SessionContext::new(
            "in",
            "127.0.0.1:1234".parse().unwrap(),
            "tcp:192.0.2.1:443".parse()?,
        );
        rejected_ctx.user_email = Some("bob@example.com".into());
        log.rejected(&rejected_ctx, "blocked by rule").await;

        log.instance.Handle(&DNSLog {
            Server: "1.1.1.1".into(),
            Domain: "example.com".into(),
            Result: vec![
                "93.184.216.34".parse().unwrap(),
                "2606:2800:220:1:248:1893:25c8:1946".parse().unwrap(),
            ],
            Status: DNSStatus::Queried,
            Elapsed: Some(Duration::from_millis(23)),
            Error: None,
        });

        log.close().await;

        let access_text = tokio::fs::read_to_string(&access_path).await?;
        assert_eq!(
            body_of_line(&access_text),
            vec![
                "from 127.0.*.*:1234 accepted tcp:example.com:443 [in -> out] email: alice@example.com",
                "from 127.0.*.*:1234 rejected tcp:192.0.*.*:443 blocked by rule email: bob@example.com",
                "1.1.*.* got answer: example.com -> [93.184.*.*, 2606:2800::/32] 23ms",
            ]
        );

        let error_text = tokio::fs::read_to_string(&error_path).await?;
        let error_lines: Vec<String> = body_of_line(&error_text)
            .into_iter()
            .filter(|line| !line.contains("app/router: routing script initialized"))
            .collect();
        assert_eq!(
            error_lines,
            vec![
                "[Debug] app/log: Logger started",
                "[Warning] core: Xray 26.12.22 started",
                "[Warning] upsert 11.45.*.* failed",
                "[Debug] app/log: Logger closing",
            ]
        );
        Ok(())
    }

    #[tokio::test]
    async fn append_mode_preserves_existing_file_contents() -> Result<()> {
        let _global = GLOBAL_TEST_LOCK.lock().await;
        let dir = tempfile::tempdir()?;
        let access_path = dir.path().join("access");
        std::fs::write(&access_path, "previous\n")?;
        let cfg = serde_json::json!({"access": access_path, "error": "none"});
        let log = RuntimeLog::open(Some(&cfg)).await?;
        let ctx = SessionContext::new(
            "in",
            "127.0.0.1:1234".parse().unwrap(),
            "tcp:example.com:443".parse()?,
        );
        accepted(&log, &ctx, "out");
        log.close().await;
        let text = tokio::fs::read_to_string(&access_path).await?;
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0], "previous");
        assert_eq!(
            strip_timestamp(lines[1]),
            "from 127.0.0.1:1234 accepted tcp:example.com:443 [in -> out]"
        );
        Ok(())
    }

    #[tokio::test]
    async fn log_level_filtering_and_disable() -> Result<()> {
        let _global = GLOBAL_TEST_LOCK.lock().await;
        let dir = tempfile::tempdir()?;
        let access_path = dir.path().join("access");
        let error_path = dir.path().join("error");
        let cfg = serde_json::json!({
            "access": access_path,
            "error": error_path,
            "logLevel": "error",
            "dnsLog": false,
            "maskAddress": "half",
        });
        let log = RuntimeLog::open(Some(&cfg)).await?;
        log.started().await?;
        let ctx = SessionContext::new(
            "in",
            "127.0.0.1:1234".parse().unwrap(),
            "tcp:192.0.2.1:443".parse()?,
        );
        accepted(&log, &ctx, "out");
        log.rejected(&ctx, "no").await;
        log.instance.Handle(&DNSLog {
            Server: "1.1.1.1".into(),
            Domain: "example.com".into(),
            Result: vec!["93.184.216.34".parse().unwrap()],
            Status: DNSStatus::Queried,
            Elapsed: None,
            Error: None,
        });
        log.instance.Handle(&GeneralMessage {
            Severity: Severity::Warning,
            Content: "warning".into(),
        });
        log.instance.Handle(&GeneralMessage {
            Severity: Severity::Info,
            Content: "info".into(),
        });
        log.instance.Handle(&GeneralMessage {
            Severity: Severity::Debug,
            Content: "debug".into(),
        });
        log.instance.Handle(&GeneralMessage {
            Severity: Severity::Error,
            Content: "error 11.45.1.4".into(),
        });
        log.close().await;

        let access_text = tokio::fs::read_to_string(&access_path).await?;
        assert_eq!(
            body_of_line(&access_text),
            vec![
                "from 127.0.*.*:1234 accepted tcp:192.0.*.*:443 [in -> out]",
                "from 127.0.*.*:1234 rejected tcp:192.0.*.*:443 no",
            ]
        );
        let error_text = tokio::fs::read_to_string(&error_path).await?;
        assert_eq!(body_of_line(&error_text), vec!["[Error] error 11.45.*.*"]);

        let none_dir = tempfile::tempdir()?;
        let none_path = none_dir.path().join("none");
        let cfg = serde_json::json!({
            "access": none_path,
            "error": none_path,
            "logLevel": "none",
            "dnsLog": true,
        });
        let log = RuntimeLog::open(Some(&cfg)).await?;
        assert_eq!(log.instance.Severity(), Severity::Unknown);
        log.started().await?;
        accepted(&log, &ctx, "out");
        log.rejected(&ctx, "no").await;
        log.instance.Handle(&DNSLog {
            Server: "1.1.1.1".into(),
            Domain: "example.com".into(),
            Result: vec![],
            Status: DNSStatus::Queried,
            Elapsed: None,
            Error: None,
        });
        log.close().await;
        assert!(!none_path.exists());
        Ok(())
    }

    #[tokio::test]
    async fn default_log_section_matches_upstream_config() -> Result<()> {
        let absent = RuntimeLog::config(None)?;
        assert_eq!(absent.AccessLog, "none");
        assert_eq!(absent.ErrorLog, "");
        assert_eq!(absent.LogLevel, "");
        assert_eq!(SinkSpec::parse(&absent.AccessLog), SinkSpec::None);
        assert_eq!(SinkSpec::parse(&absent.ErrorLog), SinkSpec::Console);
        assert_eq!(parse_log_level(&absent.LogLevel), Severity::Warning);

        let present = serde_json::json!({});
        let present = RuntimeLog::config(Some(&present))?;
        assert_eq!(present.AccessLog, "");
        assert_eq!(present.ErrorLog, "");
        assert_eq!(present.LogLevel, "");
        assert_eq!(SinkSpec::parse(&present.AccessLog), SinkSpec::Console);
        assert_eq!(SinkSpec::parse(&present.ErrorLog), SinkSpec::Console);
        assert_eq!(parse_log_level(&present.LogLevel), Severity::Warning);
        Ok(())
    }

    #[test]
    fn global_handlers_route_record_messages_into_the_registered_instance() {
        let _guard = GLOBAL_TEST_LOCK.blocking_lock();
        let dir = tempfile::tempdir().unwrap();
        let access_path = dir.path().join("access");
        let error_path = dir.path().join("error");
        let cfg = serde_json::json!({
            "access": access_path,
            "error": error_path,
            "logLevel": "debug",
            "dnsLog": true,
        });
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let log = runtime.block_on(RuntimeLog::open(Some(&cfg))).unwrap();
        runtime.block_on(async {
            log.instance.Handle(&GeneralMessage {
                Severity: Severity::Debug,
                Content: "direct".into(),
            });
        });
        let mut delivered = false;
        for attempt in 0..100 {
            RegisterHandler(Arc::new(log.instance.clone()));
            let marker = format!("through record {attempt}");
            let from = format!("1.2.3.4:{}", 1000 + attempt);
            let server = format!("1.1.1.{}", attempt % 200 + 1);
            xray_common::log::Record(&GeneralMessage {
                Severity: Severity::Info,
                Content: marker.clone(),
            });
            xray_common::log::Record(&AccessMessage {
                From: from.clone(),
                To: "tcp:5.6.7.8:2".into(),
                Status: AccessStatus::Accepted,
                Reason: String::new(),
                Email: String::new(),
                Detour: String::new(),
            });
            xray_common::log::Record(&DNSLog {
                Server: server.clone(),
                Domain: "example.com".into(),
                Result: vec!["9.9.9.9".parse().unwrap()],
                Status: DNSStatus::Queried,
                Elapsed: None,
                Error: None,
            });
            let error_text = std::fs::read_to_string(&error_path).unwrap_or_default();
            let access_text = std::fs::read_to_string(&access_path).unwrap_or_default();
            if error_text
                .lines()
                .any(|line| strip_timestamp(line) == format!("[Info] {marker}"))
                && access_text.lines().any(|line| {
                    strip_timestamp(line) == format!("from {from} accepted tcp:5.6.7.8:2")
                })
                && access_text.lines().any(|line| {
                    strip_timestamp(line)
                        == format!("{server} got answer: example.com -> [9.9.9.9]")
                })
            {
                delivered = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        let _ = log.instance.Close();
        let error_text = std::fs::read_to_string(&error_path).unwrap();
        assert!(
            error_text
                .lines()
                .any(|line| strip_timestamp(line) == "[Debug] direct"),
            "{error_text:?}"
        );
        assert!(delivered, "global handler registration was overwritten");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn console_sink_writes_timestamped_lines_to_stdout() -> Result<()> {
        let _stdout = STDOUT_TEST_LOCK.lock().await;
        let _global = GLOBAL_TEST_LOCK.lock().await;
        let cfg = serde_json::json!({"access": "", "error": "none"});
        let log = RuntimeLog::open(Some(&cfg)).await?;
        let ctx = SessionContext::new(
            "stdout-in",
            "127.0.0.1:2345".parse().unwrap(),
            "tcp:198.51.100.7:443".parse()?,
        );

        struct RestoreStdout(i32);
        impl Drop for RestoreStdout {
            fn drop(&mut self) {
                unsafe {
                    libc::dup2(self.0, 1);
                    libc::close(self.0);
                }
            }
        }

        let capture = tempfile::NamedTempFile::new()?;
        let raw = capture.as_raw_fd();
        let saved = unsafe { libc::dup(1) };
        assert!(saved >= 0);
        assert_eq!(unsafe { libc::dup2(raw, 1) }, 1);
        let restore = RestoreStdout(saved);
        accepted(&log, &ctx, "stdout-out");
        drop(restore);

        let captured = tokio::fs::read_to_string(capture.path()).await?;
        let line = captured
            .lines()
            .find(|line| line.contains("stdout-in"))
            .expect("stdout line");
        assert_eq!(
            strip_timestamp(line),
            "from 127.0.0.1:2345 accepted tcp:198.51.100.7:443 [stdout-in -> stdout-out]"
        );
        drop(log);
        Ok(())
    }

    #[test]
    fn tracing_bridge_routes_filtered_events_to_record_general() {
        let _guard = GLOBAL_TEST_LOCK.blocking_lock();
        struct Capture {
            lines: Mutex<Vec<String>>,
        }
        impl Handler for Capture {
            fn Handle(&self, msg: &dyn Message) {
                self.lines.lock().unwrap().push(msg.String());
            }
        }
        let capture = Arc::new(Capture {
            lines: Mutex::new(Vec::new()),
        });
        use tracing_subscriber::prelude::*;
        let mut delivered = false;
        for attempt in 0..100 {
            RegisterHandler(capture.clone());
            let token = format!("hello {attempt}");
            let subscriber = tracing_subscriber::registry().with(LogBridgeLayer);
            tracing::subscriber::with_default(subscriber, || {
                tracing::warn!(target: "test_target", "{}", token);
                tracing::warn!(target: "hyper::proto", "noisy");
                tracing::error!(answer = 42, "boom");
            });
            let lines = capture.lines.lock().unwrap();
            if lines
                .iter()
                .any(|line| line.starts_with("[Warning]") && line.contains(&token))
                && lines
                    .iter()
                    .any(|line| line.starts_with("[Error]") && line.contains("boom"))
            {
                delivered = true;
                break;
            }
            drop(lines);
            std::thread::sleep(Duration::from_millis(2));
        }
        xray_common::log::ClearHandler();
        let lines = capture.lines.lock().unwrap();
        assert!(
            delivered,
            "tracing bridge events were overwritten: {lines:?}"
        );
        assert!(
            !lines.iter().any(|line| line.contains("noisy")),
            "{lines:?}"
        );
    }
}
