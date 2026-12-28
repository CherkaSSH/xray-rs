//! Ordered routing rules and outbound balancing. The runtime supplies the live
//! tag list via `set_outbound_tags` after installing or removing outbounds.

use crate::{DNS, Observer, router_lua};
use rand::seq::SliceRandom;
use regex::Regex;
use serde::Serialize;
use serde_json::Value;
use std::{
    borrow::Cow,
    cmp::Reverse,
    collections::{HashMap, HashSet},
    net::IpAddr,
    sync::{
        Arc, LazyLock, Mutex, RwLock,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::sync::broadcast;
use xray_common::{
    Address, Destination, Network, PortList, Result, SniffProtocol, XrayError,
    log::{RecordGeneral, Severity},
};
use xray_config::{
    BalancingRule, GeoDataLoader, LeastLoadSettings, RouterConfig, RouterRule,
    geodata::{Domain_Type, DomainMatcher, IPMatcher},
};
use xray_proxy::{DnsLookup, SessionContext};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Strategy {
    AsIs,
    IpIfNonMatch,
    IpOnDemand,
}

/// The fields in a rule are ANDed. Multiple values of one field are alternatives.
enum Condition {
    LocalOs(bool),
    Inbound(Vec<String>),
    Network {
        tcp: bool,
        udp: bool,
    },
    Protocol(Vec<String>),
    Port(PortList),
    SourcePort(PortList),
    LocalPort(PortList),
    VlessRoute(PortList),
    User {
        names: Vec<String>,
        patterns: Vec<Regex>,
    },
    Attributes(Vec<(String, Regex)>),
    Source(IPMatcher),
    Local(IPMatcher),
    Domain(Box<DomainMatcher>),
    Process(router_lua::ProcessMatcher),
}

pub(crate) fn session_protocol(ctx: &SessionContext) -> Cow<'_, str> {
    if let Some(protocol) = ctx.attrs.get(router_lua::PROTOCOL_ATTR) {
        return Cow::Borrowed(protocol.as_str());
    }
    if ctx
        .attrs
        .get(router_lua::SNIFF_COMPOSITE_ATTR)
        .is_some_and(|value| value == "1")
    {
        return Cow::Borrowed("fakedns+others");
    }
    Cow::Borrowed(match ctx.sniffed_protocol {
        Some(SniffProtocol::Http) => "http",
        Some(SniffProtocol::Tls) => "tls",
        Some(SniffProtocol::Quic) => "quic",
        Some(SniffProtocol::BitTorrent) => "bittorrent",
        Some(SniffProtocol::FakeDns) => "fakedns",
        None => "",
    })
}

pub(crate) fn session_domain(ctx: &SessionContext) -> Option<&str> {
    ctx.sniffed_domain
        .as_deref()
        .filter(|s| !s.is_empty())
        .or(match &ctx.destination.Address {
            Address::Domain(name) if !name.is_empty() => Some(name.as_str()),
            _ => None,
        })
}

pub(crate) fn source_ips(ctx: &SessionContext) -> Option<Vec<IpAddr>> {
    let ip = ctx.source.ip().to_canonical();
    (!ip.is_unspecified()).then(|| vec![ip])
}

pub(crate) fn session_skip_dns_resolve(ctx: &SessionContext) -> bool {
    ctx.attrs
        .get(router_lua::SKIP_DNS_RESOLVE_ATTR)
        .is_some_and(|value| value == "1")
}

#[derive(Serialize)]
struct WebhookEvent {
    email: Option<String>,
    level: Option<u32>,
    protocol: Option<String>,
    network: Option<String>,
    source: Option<String>,
    destination: Option<String>,
    #[serde(rename = "originalTarget")]
    original_target: Option<String>,
    #[serde(rename = "routeTarget")]
    route_target: Option<String>,
    #[serde(rename = "inboundTag")]
    inbound_tag: Option<String>,
    #[serde(rename = "inboundName")]
    inbound_name: Option<String>,
    #[serde(rename = "inboundLocal")]
    inbound_local: Option<String>,
    #[serde(rename = "outboundTag")]
    outbound_tag: Option<String>,
    ts: i64,
}

fn join_host_port(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn build_event(ctx: &SessionContext, outbound_tag: &str) -> WebhookEvent {
    let mut event = WebhookEvent {
        email: None,
        level: None,
        protocol: Some(session_protocol(ctx).into_owned()),
        network: Some(
            match ctx.destination.Network {
                Network::TCP => "tcp",
                Network::UDP => "udp",
            }
            .into(),
        ),
        source: None,
        destination: None,
        original_target: ctx
            .attrs
            .get(router_lua::ORIGINAL_TARGET_ATTR)
            .cloned()
            .or_else(|| Some(ctx.destination.to_string())),
        route_target: ctx
            .attrs
            .get(router_lua::ROUTE_TARGET_ATTR)
            .cloned()
            .or_else(|| route_target_from_context(ctx)),
        inbound_tag: Some(ctx.inbound_tag.clone()),
        inbound_name: Some(ctx.inbound_protocol.clone()),
        inbound_local: None,
        outbound_tag: Some(outbound_tag.to_owned()),
        ts: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |duration| duration.as_secs() as i64),
    };
    if let Some(email) = ctx.user_email.as_ref().filter(|email| !email.is_empty()) {
        event.email = Some(email.clone());
    }
    if ctx
        .user_email
        .as_ref()
        .is_some_and(|email| !email.is_empty())
        || ctx.user_level != 0
    {
        event.level = Some(ctx.user_level);
    }
    if let Some(ips) = source_ips(ctx)
        && let Some(ip) = ips.first()
    {
        event.source = Some(join_host_port(&ip.to_string(), ctx.source.port()));
    }
    let target_port = ctx.destination.Port;
    if let Some(domain) = session_domain(ctx).filter(|domain| !domain.is_empty()) {
        event.destination = Some(join_host_port(domain, target_port));
    } else if let Some(ip) = ctx.destination.Address.IP() {
        event.destination = Some(join_host_port(&ip.to_canonical().to_string(), target_port));
    }
    if let Some(local) = ctx.local {
        event.inbound_local = Some(join_host_port(
            &local.ip().to_canonical().to_string(),
            local.port(),
        ));
    }
    event
}

fn route_target_from_context(ctx: &SessionContext) -> Option<String> {
    let domain = ctx.sniffed_domain.as_deref().filter(|d| !d.is_empty())?;
    if matches!(
        &ctx.destination.Address,
        Address::Domain(current) if current.eq_ignore_ascii_case(domain)
    ) {
        return None;
    }
    let address: Address = domain.parse().ok()?;
    Some(
        Destination {
            Network: ctx.destination.Network,
            Address: address,
            Port: ctx.destination.Port,
        }
        .to_string(),
    )
}

fn split_http_unix_url(raw: &str) -> (String, Option<String>) {
    if raw.is_empty() || !(raw.starts_with('/') || raw.starts_with('@')) {
        return (raw.to_owned(), None);
    }
    if let Some(index) = raw.find(":/") {
        (
            format!("http://localhost{}", &raw[index + 1..]),
            Some(raw[..index].to_owned()),
        )
    } else {
        ("http://localhost/".to_owned(), Some(raw.to_owned()))
    }
}

struct WebhookNotifier {
    url: String,
    headers: reqwest::header::HeaderMap,
    deduplication: u32,
    client: reqwest::Client,
    seen: Mutex<HashMap<String, Instant>>,
    last_sweep: Mutex<Option<Instant>>,
    closed: Arc<AtomicBool>,
    tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
}

impl WebhookNotifier {
    fn new(cfg: &xray_config::WebhookRuleConfig) -> Result<Option<Self>> {
        if cfg.URL.is_empty() {
            return Ok(None);
        }
        let (url, socket_path) = split_http_unix_url(&cfg.URL);
        let mut builder = reqwest::Client::builder().timeout(Duration::from_secs(5));
        #[cfg(unix)]
        if let Some(socket_path) = socket_path {
            let socket_path = if socket_path.starts_with("@@") {
                socket_path[1..].to_owned()
            } else {
                socket_path
            };
            builder = builder.unix_socket(socket_path);
        }
        #[cfg(not(unix))]
        let _ = socket_path;
        let client = builder
            .build()
            .map_err(|error| XrayError::Config(format!("webhook client: {error}")))?;
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert(
            reqwest::header::CONTENT_TYPE,
            reqwest::header::HeaderValue::from_static("application/json"),
        );
        for (key, value) in &cfg.Headers {
            if let (Ok(name), Ok(value)) = (
                reqwest::header::HeaderName::from_bytes(key.as_bytes()),
                reqwest::header::HeaderValue::from_str(value),
            ) {
                headers.insert(name, value);
            }
        }
        Ok(Some(Self {
            url,
            headers,
            deduplication: cfg.Deduplication,
            client,
            seen: Mutex::default(),
            last_sweep: Mutex::default(),
            closed: Arc::new(AtomicBool::new(false)),
            tasks: Mutex::default(),
        }))
    }

    fn fire(&self, ctx: &SessionContext, outbound_tag: &str) {
        if self.closed.load(Ordering::Relaxed) {
            return;
        }
        let event = build_event(ctx, outbound_tag);
        let email = event.email.clone().unwrap_or_default();
        if self.is_duplicate(&email) {
            return;
        }
        let body = match serde_json::to_vec(&event) {
            Ok(body) => body,
            Err(error) => {
                RecordGeneral(
                    Severity::Warning,
                    None,
                    "webhook",
                    &format!("webhook: marshal failed: {error}"),
                );
                return;
            }
        };
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let client = self.client.clone();
        let url = self.url.clone();
        let headers = self.headers.clone();
        let closed = Arc::clone(&self.closed);
        let task = runtime.spawn(async move {
            if closed.load(Ordering::Relaxed) {
                return;
            }
            let response = client.post(&url).headers(headers).body(body).send().await;
            match response {
                Ok(response) => {
                    let status = response.status();
                    if status.as_u16() >= 400 {
                        RecordGeneral(
                            Severity::Warning,
                            None,
                            "webhook",
                            &format!("webhook: POST returned status {}", status.as_u16()),
                        );
                    }
                }
                Err(error) => {
                    RecordGeneral(
                        Severity::Info,
                        None,
                        "webhook",
                        &format!("webhook: POST failed: {error}"),
                    );
                }
            }
        });
        if let Ok(mut tasks) = self.tasks.lock() {
            tasks.retain(|task| !task.is_finished());
            tasks.push(task);
        }
    }

    fn close(&self) {
        self.closed.store(true, Ordering::Relaxed);
        if let Ok(mut tasks) = self.tasks.lock() {
            for task in tasks.drain(..) {
                task.abort();
            }
        }
    }

    fn is_duplicate(&self, email: &str) -> bool {
        if self.deduplication == 0 || email.is_empty() {
            return false;
        }
        let ttl = Duration::from_secs(u64::from(self.deduplication));
        let now = Instant::now();
        self.maybe_sweep(now, ttl);
        let mut seen = self.seen.lock().expect("webhook seen lock");
        if let Some(previous) = seen.get(email)
            && now.duration_since(*previous) < ttl
        {
            return true;
        }
        seen.insert(email.to_owned(), now);
        false
    }

    fn maybe_sweep(&self, now: Instant, ttl: Duration) {
        let mut last = self.last_sweep.lock().expect("webhook sweep lock");
        if let Some(previous) = *last
            && now.duration_since(previous) < ttl
        {
            return;
        }
        *last = Some(now);
        let mut seen = self.seen.lock().expect("webhook seen lock");
        seen.retain(|_, when| now.duration_since(*when) < ttl);
    }
}

impl Drop for WebhookNotifier {
    fn drop(&mut self) {
        self.close();
    }
}

impl Condition {
    fn matches(&self, ctx: &SessionContext, domain: Option<&str>) -> bool {
        match self {
            Self::LocalOs(matches) => *matches,
            Self::Inbound(tags) => !ctx.inbound_tag.is_empty() && tags.contains(&ctx.inbound_tag),
            Self::Network { tcp, udp } => match ctx.destination.Network {
                Network::TCP => *tcp,
                Network::UDP => *udp,
            },
            Self::Protocol(names) => names
                .iter()
                .any(|name| !name.is_empty() && session_protocol(ctx).starts_with(name)),
            Self::Port(ports) => ports.Contains(ctx.destination.Port),
            Self::SourcePort(ports) => ports.Contains(ctx.source.port()),
            Self::LocalPort(ports) => ports.Contains(ctx.local.map_or(0, |addr| addr.port())),
            Self::VlessRoute(ports) => ports.Contains(ctx.vless_route),
            Self::User { names, patterns } => ctx.user_email.as_ref().is_some_and(|user| {
                !user.is_empty()
                    && (names.contains(user) || patterns.iter().any(|re| re.is_match(user)))
            }),
            Self::Attributes(attrs) => attrs.iter().all(|(key, re)| {
                ctx.attrs
                    .get(key)
                    .or_else(|| {
                        ctx.attrs
                            .iter()
                            .find(|(k, _)| k.eq_ignore_ascii_case(key))
                            .map(|(_, v)| v)
                    })
                    .is_some_and(|value| re.is_match(value))
            }),
            Self::Source(m) => m.Match(ctx.source.ip().to_canonical()),
            Self::Local(m) => ctx
                .local
                .is_some_and(|addr| m.Match(addr.ip().to_canonical())),
            Self::Domain(m) => domain.is_some_and(|name| m.MatchAny(name)),
            Self::Process(matcher) => matcher.matches(ctx),
        }
    }
}

struct Rule {
    tag: String,
    outbound: String,
    balancer: Option<Arc<Balancer>>,
    conditions: Vec<Condition>,
    // Kept separate so a DNS request is only needed after cheaper conditions pass.
    ip: Option<IPMatcher>,
    webhook: Option<Arc<WebhookNotifier>>,
}

fn close_webhooks(rules: &[Arc<Rule>]) {
    for rule in rules {
        if let Some(webhook) = &rule.webhook {
            webhook.close();
        }
    }
}

impl Rule {
    fn compile(
        cfg: &RouterRule,
        geo: &GeoDataLoader,
        balancers: &HashMap<String, Arc<Balancer>>,
    ) -> Result<Self> {
        let balancer = if cfg.OutboundTag.is_empty() {
            Some(Arc::clone(balancers.get(&cfg.BalancerTag).ok_or_else(
                || XrayError::Config(format!("balancer {} not found", cfg.BalancerTag)),
            )?))
        } else {
            None
        };
        let mut conditions = Vec::new();
        if !cfg.LocalOS.is_empty() {
            let os = match std::env::consts::OS {
                "macos" => "darwin",
                os => os,
            };
            conditions.push(Condition::LocalOs(
                cfg.LocalOS.iter().any(|name| name.eq_ignore_ascii_case(os)),
            ));
        }
        if !cfg.InboundTag.is_empty() {
            conditions.push(Condition::Inbound(cfg.InboundTag.clone()));
        }
        if !cfg.Network.is_empty() {
            let has = |name| cfg.Network.iter().any(|net| net.eq_ignore_ascii_case(name));
            conditions.push(Condition::Network {
                tcp: has("tcp"),
                udp: has("udp"),
            });
        }
        if !cfg.Protocols.is_empty() {
            conditions.push(Condition::Protocol(cfg.Protocols.clone()));
        }
        if !cfg.Port.0.is_empty() {
            conditions.push(Condition::Port(cfg.Port.clone()));
        }
        if !cfg.SourcePort.0.is_empty() {
            conditions.push(Condition::SourcePort(cfg.SourcePort.clone()));
        }
        if !cfg.LocalPort.0.is_empty() {
            conditions.push(Condition::LocalPort(cfg.LocalPort.clone()));
        }
        if !cfg.VlessRoute.0.is_empty() {
            conditions.push(Condition::VlessRoute(cfg.VlessRoute.clone()));
        }
        if !cfg.User.is_empty() {
            let mut names = Vec::new();
            let mut patterns = Vec::new();
            for name in &cfg.User {
                if let Some(pattern) = name.strip_prefix("regexp:").filter(|p| !p.is_empty()) {
                    // Upstream ignores invalid user regexes rather than failing the rule.
                    if let Ok(re) = Regex::new(pattern) {
                        patterns.push(re);
                    }
                } else if !name.is_empty() {
                    names.push(name.clone());
                }
            }
            conditions.push(Condition::User { names, patterns });
        }
        if !cfg.Attributes.is_empty() {
            let attrs = cfg
                .Attributes
                .iter()
                .map(|(key, value)| {
                    let re = Regex::new(value).map_err(|e| {
                        XrayError::Config(format!("invalid routing attribute {key}: {e}"))
                    })?;
                    Ok((key.to_lowercase(), re))
                })
                .collect::<Result<_>>()?;
            conditions.push(Condition::Attributes(attrs));
        }
        if !cfg.Source.is_empty() {
            conditions.push(Condition::Source(geo.compile_ips(&cfg.Source)?));
        }
        if !cfg.LocalIP.is_empty() {
            conditions.push(Condition::Local(geo.compile_ips(&cfg.LocalIP)?));
        }
        if !cfg.Domain.is_empty() {
            conditions.push(Condition::Domain(Box::new(
                geo.compile_domains(&cfg.Domain, Domain_Type::Domain_Substr)?,
            )));
        }
        if !cfg.Domain.is_empty() {
            conditions.push(Condition::Domain(Box::new(
                geo.compile_domains(&cfg.Domain, Domain_Type::Domain_Substr)?,
            )));
        }
        if !cfg.Process.is_empty() {
            conditions.push(Condition::Process(router_lua::ProcessMatcher::new(
                &cfg.Process,
            )));
        }
        let ip = (!cfg.IP.is_empty())
            .then(|| geo.compile_ips(&cfg.IP))
            .transpose()?;
        let webhook = match &cfg.Webhook {
            Some(webhook) if !webhook.URL.is_empty() => {
                WebhookNotifier::new(webhook)?.map(Arc::new)
            }
            _ => None,
        };
        if conditions.is_empty() && ip.is_none() {
            return Err(XrayError::Config(
                "routing rule has no effective fields".into(),
            ));
        }
        Ok(Self {
            tag: cfg.RuleTag.clone(),
            outbound: cfg.OutboundTag.clone(),
            balancer,
            conditions,
            ip,
            webhook,
        })
    }
}

#[derive(Clone, Default)]
struct Table {
    rules: Vec<Arc<Rule>>,
    balancers: HashMap<String, Arc<Balancer>>,
}

impl Table {
    fn extend(
        &mut self,
        cfg: &RouterConfig,
        geo: &GeoDataLoader,
        observer: Option<&Arc<Observer>>,
        tags: &[String],
    ) -> Result<()> {
        cfg.validate()?;
        for b in &cfg.Balancers {
            if self.balancers.contains_key(&b.Tag) {
                return Err(XrayError::Config(format!("duplicate balancer {}", b.Tag)));
            }
            let balancer = Balancer::compile(b, observer, tags)?;
            self.balancers.insert(b.Tag.clone(), Arc::new(balancer));
        }
        let mut seen: HashSet<_> = self.rules.iter().map(|r| r.tag.as_str()).collect();
        for r in &cfg.RuleList {
            if !r.RuleTag.is_empty() && !seen.insert(&r.RuleTag) {
                return Err(XrayError::Config(format!(
                    "duplicate ruleTag {}",
                    r.RuleTag
                )));
            }
        }
        self.rules.reserve(cfg.RuleList.len());
        for r in &cfg.RuleList {
            self.rules
                .push(Arc::new(Rule::compile(r, geo, &self.balancers)?));
        }
        Ok(())
    }
}

#[cfg(feature = "lua")]
struct ScriptEngine {
    pool: xray_common::lua::Pool,
}

#[cfg(feature = "lua")]
impl ScriptEngine {
    fn new(
        source: &str,
        table: Arc<RwLock<Arc<Table>>>,
        geodata: Arc<GeoDataLoader>,
        dns: Option<Arc<DNS>>,
    ) -> Result<Self> {
        let program = router_lua::load_script(source)
            .and_then(|code| {
                let name = if source.ends_with(".lua") {
                    source
                } else {
                    "routing script"
                };
                xray_common::lua::Program::Compile(name, code)
            })
            .map_err(|error| {
                XrayError::Config(format!("failed to prepare routing script: {error}"))
            })?;
        let pick_table = Arc::clone(&table);
        let pick_outbound: router_lua::PickOutbound = Arc::new(move |tag| {
            let snapshot = Arc::clone(&pick_table.read().expect("routing table lock"));
            let Some(balancer) = snapshot.balancers.get(tag) else {
                return Err((true, format!("balancer {tag} not found")));
            };
            balancer.pick().map_err(|error| (false, error.to_string()))
        });
        let script_geodata = Arc::clone(&geodata);
        let script_dns = dns.clone();
        let pool = xray_common::lua::Pool::New(program, move |lua| {
            xray_common::log_lua::RegisterLua(lua)?;
            xray_config::geodata_lua::RegisterLua(lua, Arc::clone(&script_geodata))?;
            router_lua::register_module(lua, Arc::clone(&pick_outbound))?;
            crate::dns::register_router_lua(lua, script_dns.clone())?;
            Ok(())
        })
        .map_err(|error| {
            XrayError::Config(format!("failed to initialize routing script: {error}"))
        })?;
        pool.WithState(router_lua::validate_handle_route)
            .map_err(|error| {
                XrayError::Config(format!("failed to initialize routing script: {error}"))
            })?;
        RecordGeneral(
            Severity::Info,
            None,
            "app/router",
            "routing script initialized",
        );
        Ok(Self { pool })
    }

    async fn PickRoute(self: &Arc<Self>, ctx: &SessionContext) -> Result<Option<(String, String)>> {
        let script = Arc::clone(self);
        let ctx = ctx.clone();
        router_lua::run_script(move || {
            script
                .pool
                .WithState(|lua| router_lua::call_handle_route(lua, &ctx))
        })
        .await
    }
}

/// Readers take one snapshot before routing, so DNS and rule reload never block one another.
pub struct Router {
    strategy: Strategy,
    geodata: Arc<GeoDataLoader>,
    dns: Option<Arc<DNS>>,
    observer: Option<Arc<Observer>>,
    table: Arc<RwLock<Arc<Table>>>,
    #[cfg(feature = "lua")]
    script: Option<Arc<ScriptEngine>>,
    // Serializes writers while keeping asset loading out of the table's write lock.
    outbound_tags: Mutex<Arc<[String]>>,
    events: broadcast::Sender<(SessionContext, String)>,
}

impl Router {
    pub fn Init(
        cfg: &RouterConfig,
        geodata: Arc<GeoDataLoader>,
        dns: Option<Arc<DNS>>,
        observatory: Option<Arc<Observer>>,
    ) -> Result<Self> {
        let strategy = match cfg
            .DomainStrategy
            .as_deref()
            .unwrap_or_default()
            .to_ascii_lowercase()
            .as_str()
        {
            "ipondemand" => Strategy::IpOnDemand,
            "ipifnonmatch" => Strategy::IpIfNonMatch,
            _ => Strategy::AsIs,
        };
        let mut table = Table::default();
        table.extend(cfg, &geodata, observatory.as_ref(), &[])?;
        let table = Arc::new(RwLock::new(Arc::new(table)));
        #[cfg(not(feature = "lua"))]
        if !cfg.Script.is_empty() {
            return Err(XrayError::Unsupported(
                "routing Lua script disabled in minimal router build".into(),
            ));
        }
        #[cfg(feature = "lua")]
        let script = if cfg.Script.is_empty() {
            None
        } else {
            Some(Arc::new(ScriptEngine::new(
                &cfg.Script,
                Arc::clone(&table),
                Arc::clone(&geodata),
                dns.clone(),
            )?))
        };
        Ok(Self {
            strategy,
            geodata,
            dns,
            observer: observatory,
            table,
            #[cfg(feature = "lua")]
            script,
            outbound_tags: Mutex::default(),
            events: broadcast::channel(256).0,
        })
    }

    fn snapshot(&self) -> Arc<Table> {
        Arc::clone(&self.table.read().expect("routing table lock"))
    }

    /// Outbound tags are selected by prefix, deduplicated and sorted as in the Go manager.
    pub fn set_outbound_tags(&self, mut tags: Vec<String>) {
        tags.retain(|t| !t.is_empty());
        tags.sort_unstable();
        tags.dedup();
        let mut current = self.outbound_tags.lock().expect("router update lock");
        if current.as_ref() == tags {
            return;
        }
        *current = tags.into();
        for b in self.snapshot().balancers.values() {
            b.update(&current);
        }
        if let Some(observer) = &self.observer {
            observer.set_tags(Arc::clone(&current));
        }
    }

    pub async fn PickRoute(&self, ctx: &SessionContext) -> Result<Option<String>> {
        self.test_route(ctx, true).await
    }

    /// Commander can run a route without publishing a synthetic traffic event.
    pub async fn test_route(&self, ctx: &SessionContext, publish: bool) -> Result<Option<String>> {
        #[cfg(feature = "lua")]
        if let Some(script) = &self.script {
            let picked = script.PickRoute(ctx).await?;
            let Some((tag, _rule)) = picked else {
                return Ok(None);
            };
            if publish && self.events.receiver_count() > 0 {
                let _ = self.events.send((ctx.clone(), tag.clone()));
            }
            return Ok(Some(tag));
        }
        let table = self.snapshot();
        let name = session_domain(ctx);
        let lower = name.map(|n| {
            if n.chars().any(char::is_uppercase) {
                Cow::Owned(n.to_lowercase())
            } else {
                Cow::Borrowed(n)
            }
        });
        let literal = ctx.destination.Address.IP();
        let skip_dns = session_skip_dns_resolve(ctx);
        let passes = if self.strategy == Strategy::IpIfNonMatch && name.is_some() && !skip_dns {
            2
        } else {
            1
        };
        let mut resolved = None;
        for pass in 0..passes {
            let resolve = (self.strategy == Strategy::IpOnDemand && !skip_dns) || pass == 1;
            for rule in &table.rules {
                if !rule
                    .conditions
                    .iter()
                    .all(|c| c.matches(ctx, lower.as_deref()))
                {
                    continue;
                }
                if let Some(matcher) = &rule.ip {
                    if resolve
                        && resolved.is_none()
                        && let Some(host) = name
                    {
                        resolved = Some(self.resolve(host).await.unwrap_or_default());
                    }
                    let matched = match &resolved {
                        Some(ips) if !ips.is_empty() => matcher.AnyMatch(ips),
                        _ => literal.is_some_and(|ip| matcher.Match(ip)),
                    };
                    if !matched {
                        continue;
                    }
                }
                let tag = match &rule.balancer {
                    Some(b) => b.pick()?,
                    None => rule.outbound.clone(),
                };
                if let Some(webhook) = &rule.webhook {
                    webhook.fire(ctx, &tag);
                }
                if publish && self.events.receiver_count() > 0 {
                    let _ = self.events.send((ctx.clone(), tag.clone()));
                }
                return Ok(Some(tag));
            }
        }
        Ok(None)
    }

    async fn resolve(&self, host: &str) -> Result<Vec<IpAddr>> {
        if let Some(dns) = &self.dns {
            let mut ips = dns.LookupIP(host, true, true).await?;
            ips.retain(|ip| dns.reverse_fake_ip(*ip).is_none());
            return Ok(ips);
        }
        Ok(tokio::net::lookup_host((host, 0))
            .await?
            .map(|a| a.ip())
            .collect())
    }

    /// Accept a single field rule or the routing config carried by AddRule.
    /// A failed update leaves all existing rules, overrides and rotation state intact.
    pub fn AddRule(&self, rule: Value, append: bool) -> Result<()> {
        let value = if rule.get("rules").is_some()
            || rule.get("balancers").is_some()
            || rule.get("script").is_some()
        {
            rule
        } else {
            Value::Object(serde_json::Map::from_iter([(
                "rules".into(),
                Value::Array(vec![rule]),
            )]))
        };
        let cfg: RouterConfig = serde_json::from_value(value)
            .map_err(|e| XrayError::Config(format!("invalid routing update: {e}")))?;
        let tags = self.outbound_tags.lock().expect("router update lock");
        let previous = (!append).then(|| self.snapshot());
        let mut next = if append {
            self.snapshot().as_ref().clone()
        } else {
            Table::default()
        };
        next.extend(&cfg, &self.geodata, self.observer.as_ref(), &tags)?;
        *self.table.write().expect("routing table lock") = Arc::new(next);
        if let Some(previous) = previous {
            close_webhooks(&previous.rules);
        }
        Ok(())
    }

    pub fn RemoveRule(&self, tag: &str) -> Result<()> {
        if tag.is_empty() {
            return Err(XrayError::Routing("empty rule tag".into()));
        }
        let _writer = self.outbound_tags.lock().expect("router update lock");
        let removed = {
            let mut table = self.table.write().expect("routing table lock");
            let mut removed = Vec::new();
            Arc::make_mut(&mut table).rules.retain(|rule| {
                if rule.tag == tag {
                    removed.push(Arc::clone(rule));
                    false
                } else {
                    true
                }
            });
            removed
        };
        close_webhooks(&removed);
        Ok(())
    }

    pub fn ListRule(&self) -> Vec<(String, String)> {
        self.snapshot()
            .rules
            .iter()
            .map(|r| (r.outbound.clone(), r.tag.clone()))
            .collect()
    }

    pub fn subscribe(&self) -> broadcast::Receiver<(SessionContext, String)> {
        self.events.subscribe()
    }

    fn balancer(&self, tag: &str) -> Result<Arc<Balancer>> {
        self.snapshot()
            .balancers
            .get(tag)
            .cloned()
            .ok_or_else(|| XrayError::Routing(format!("unknown balancer {tag}")))
    }

    pub fn GetPrincipleTarget(&self, tag: &str) -> Result<(Vec<String>, Option<String>)> {
        let balancer = self.balancer(tag)?;
        let candidates = balancer
            .candidates
            .read()
            .expect("balancer candidates lock");
        let targets = match &balancer.strategy {
            Balance::LeastPing => {
                vec![balancer.fastest(&candidates).unwrap_or_default().to_owned()]
            }
            Balance::LeastLoad(load) => load
                .qualified(&candidates)
                .into_iter()
                .map(|n| n.tag.into())
                .collect(),
            _ => candidates.iter().map(|c| c.tag.clone()).collect(),
        };
        let target = balancer
            .target
            .read()
            .expect("balancer override lock")
            .clone();
        Ok((targets, target))
    }

    pub fn SetOverrideTarget(&self, tag: &str, target: &str) -> Result<()> {
        *self
            .balancer(tag)?
            .target
            .write()
            .expect("balancer override lock") = (!target.is_empty()).then(|| target.into());
        Ok(())
    }
}

/// Populate HTTP routing attributes from the prefix already read by the dispatcher.
/// A plain HTTP inbound can supply its own attributes before sniffing.
pub fn sniff_http_attributes(ctx: &mut SessionContext, prefix: &[u8]) {
    if ctx.attrs.keys().any(|key| !key.starts_with("__xray_"))
        || ctx.sniffed_protocol != Some(SniffProtocol::Http)
    {
        return;
    }
    let mut lines = prefix.split(|b| *b == b'\n');
    if let Some(first) = lines.next().and_then(|line| std::str::from_utf8(line).ok()) {
        let mut parts = first.split(' ');
        if let (Some(method), Some(path), Some(_), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        {
            ctx.attrs.insert(":method".into(), method.into());
            ctx.attrs.insert(":path".into(), path.into());
        }
    }
    for line in lines {
        if line.is_empty() || line == b"\r" {
            break;
        }
        if let Ok(header) = std::str::from_utf8(line)
            && let Some((name, value)) = header.split_once(':')
        {
            ctx.attrs
                .insert(name.to_ascii_lowercase(), value.trim().into());
        }
    }
}

struct Candidate {
    tag: String,
    factor: f64,
}

enum Balance {
    Random,
    RoundRobin(AtomicUsize),
    LeastPing,
    LeastLoad(Load),
}

struct Balancer {
    selectors: Vec<String>,
    strategy: Balance,
    fallback: String,
    observer: Option<Arc<Observer>>,
    target: RwLock<Option<String>>,
    candidates: RwLock<Vec<Candidate>>,
}

impl Balancer {
    fn compile(
        cfg: &BalancingRule,
        observer: Option<&Arc<Observer>>,
        tags: &[String],
    ) -> Result<Self> {
        let needs_observer =
            || XrayError::Config(format!("balancer {} requires an observatory", cfg.Tag));
        let strategy = match cfg.Strategy.Type.to_ascii_lowercase().as_str() {
            "roundrobin" => Balance::RoundRobin(AtomicUsize::new(0)),
            "leastping" => Balance::LeastPing,
            "leastload" => Balance::LeastLoad(Load::new(
                &cfg.Strategy.Settings,
                observer.cloned().ok_or_else(needs_observer)?,
            )),
            "" | "random" => Balance::Random,
            _ => {
                return Err(XrayError::Config(format!(
                    "unrecognized balancer type {}",
                    cfg.Strategy.Type
                )));
            }
        };
        let observer = if !cfg.FallbackTag.is_empty() || matches!(strategy, Balance::LeastPing) {
            Some(observer.cloned().ok_or_else(needs_observer)?)
        } else {
            None
        };
        let balancer = Self {
            selectors: cfg.Selectors.clone(),
            strategy,
            fallback: cfg.FallbackTag.clone(),
            observer,
            target: RwLock::default(),
            candidates: RwLock::default(),
        };
        balancer.update(tags);
        Ok(balancer)
    }

    fn update(&self, tags: &[String]) {
        let candidates = tags
            .iter()
            .filter(|t| self.selectors.iter().any(|s| t.starts_with(s)))
            .map(|tag| {
                let factor = match &self.strategy {
                    Balance::LeastLoad(load) => load.weight(tag).sqrt(),
                    _ => 1.0,
                };
                Candidate {
                    tag: tag.clone(),
                    factor,
                }
            })
            .collect();
        *self.candidates.write().expect("balancer candidates lock") = candidates;
    }

    fn fastest<'a>(&self, candidates: &'a [Candidate]) -> Option<&'a str> {
        let observer = self.observer.as_ref()?;
        candidates
            .iter()
            .filter_map(|c| observer.delay_ms(&c.tag).map(|d| (d, c.tag.as_str())))
            .filter(|(delay, _)| *delay < 99_999_999)
            .min_by_key(|(delay, _)| *delay)
            .map(|(_, tag)| tag)
    }

    fn pick(&self) -> Result<String> {
        if let Some(tag) = self.target.read().expect("balancer override lock").as_ref() {
            return Ok(tag.clone());
        }
        let candidates = self.candidates.read().expect("balancer candidates lock");
        let chosen = match &self.strategy {
            Balance::LeastPing => self.fastest(&candidates),
            Balance::LeastLoad(load) => load
                .qualified(&candidates)
                .choose(&mut rand::thread_rng())
                .map(|n| n.tag),
            strategy => {
                // Random/round robin only consult health with fallbackTag. Unknown tags stay eligible.
                let alive = self.observer.as_ref().map(|obs| {
                    candidates
                        .iter()
                        .filter(|c| obs.measurement(&c.tag).is_none_or(|m| m.0))
                        .collect::<Vec<_>>()
                });
                let n = alive.as_ref().map_or(candidates.len(), Vec::len);
                if n == 0 {
                    None
                } else {
                    let index = if let Balance::RoundRobin(index) = strategy {
                        index
                            .try_update(Ordering::Relaxed, Ordering::Relaxed, |old| {
                                Some((old + 1) % n)
                            })
                            .expect("unconditional update")
                            % n
                    } else {
                        rand::Rng::gen_range(&mut rand::thread_rng(), 0..n)
                    };
                    Some(match &alive {
                        Some(tags) => tags[index].tag.as_str(),
                        None => candidates[index].tag.as_str(),
                    })
                }
            }
        };
        chosen
            .or_else(|| (!self.fallback.is_empty()).then_some(self.fallback.as_str()))
            .map(str::to_owned)
            .ok_or_else(|| XrayError::Routing("balancing strategy returned no outbound".into()))
    }
}

struct Load {
    observer: Arc<Observer>,
    costs: Vec<(Regex, f64)>,
    baselines: Vec<u64>,
    expected: usize,
    max_rtt_ms: Option<u64>,
    tolerance: f64,
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct Node<'a> {
    cost: u64,
    average: u64,
    failures: u64,
    samples: Reverse<u64>,
    tag: &'a str,
}

impl Load {
    fn new(cfg: &LeastLoadSettings, observer: Arc<Observer>) -> Self {
        let costs = cfg
            .Costs
            .iter()
            .filter_map(|c| {
                let pattern = if c.Regexp {
                    Cow::Borrowed(c.Match.as_str())
                } else {
                    Cow::Owned(regex::escape(&c.Match))
                };
                Regex::new(&pattern).ok().map(|re| (re, f64::from(c.Value)))
            })
            .collect();
        Self {
            observer,
            costs,
            expected: cfg.Expected.max(0) as usize,
            baselines: cfg
                .Baselines
                .iter()
                .filter(|b| b.0 > 0)
                .map(|b| b.0 as u64)
                .collect(),
            max_rtt_ms: (cfg.MaxRTT.0 > 0).then(|| cfg.MaxRTT.duration().as_millis() as u64),
            tolerance: cfg.Tolerance.clamp(0., 1.),
        }
    }

    fn weight(&self, tag: &str) -> f64 {
        static NUMBER: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"[0-9]+(?:\.[0-9]+)?").expect("valid numeric regex"));
        for (regex, value) in &self.costs {
            if let Some(found) = regex.find(tag).filter(|m| !m.is_empty()) {
                if *value > 0. {
                    return *value;
                }
                return NUMBER
                    .find(found.as_str())
                    .and_then(|n| n.as_str().parse().ok())
                    .unwrap_or(1.);
            }
        }
        1.
    }

    fn qualified<'a>(&self, candidates: &'a [Candidate]) -> Vec<Node<'a>> {
        let mut nodes: Vec<_> = candidates
            .iter()
            .filter_map(|c| {
                let (alive, delay, stats) = self.observer.measurement(&c.tag)?;
                if !alive || self.max_rtt_ms.is_some_and(|limit| delay >= limit) {
                    return None;
                }
                let (average, deviation, failures, samples) = if let Some(stats) = stats {
                    if stats.All > 0
                        && self.tolerance > 0.
                        && stats.Fail as f64 / stats.All as f64 > self.tolerance
                    {
                        return None;
                    }
                    (stats.Average, stats.Deviation, stats.Fail, stats.All)
                } else {
                    let ns = delay.saturating_mul(1_000_000);
                    (ns, ns, 1, 1)
                };
                Some(Node {
                    cost: (deviation as f64 * c.factor) as u64,
                    average,
                    failures,
                    samples: Reverse(samples),
                    tag: &c.tag,
                })
            })
            .collect();
        nodes.sort_unstable();
        let count = self.select_count(&nodes);
        nodes.truncate(count);
        nodes
    }

    fn select_count(&self, nodes: &[Node<'_>]) -> usize {
        let expected = self.expected.max(1);
        if self.baselines.is_empty() || expected > nodes.len() {
            return expected.min(nodes.len());
        }
        let mut count = 0;
        for baseline in &self.baselines {
            count += nodes[count..].partition_point(|node| node.cost < *baseline);
            if count >= expected {
                break;
            }
        }
        count.max(self.expected)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::{collections::BTreeMap, time::Duration};
    use xray_common::Destination;
    use xray_config::{DNSConfig, LeastLoadSettings, StrategyWeight, WebhookRuleConfig};

    fn loader() -> Arc<GeoDataLoader> {
        Arc::new(GeoDataLoader::default())
    }

    fn engine(config: Value) -> Router {
        let cfg: RouterConfig = serde_json::from_value(config).unwrap();
        Router::Init(&cfg, loader(), None, None).unwrap()
    }

    fn ctx(address: Address, network: Network, port: u16) -> SessionContext {
        SessionContext::new(
            "in",
            "127.0.0.1:12345".parse().unwrap(),
            Destination {
                Network: network,
                Address: address,
                Port: port,
            },
        )
    }

    fn domain_ctx(domain: &str, port: u16) -> SessionContext {
        ctx(Address::Domain(domain.into()), Network::TCP, port)
    }

    fn ip_ctx(ip: &str, port: u16) -> SessionContext {
        ctx(ip.parse::<IpAddr>().unwrap().into(), Network::TCP, port)
    }

    async fn pick(engine: &Router, ctx: &SessionContext) -> Option<String> {
        engine.PickRoute(ctx).await.unwrap()
    }

    #[tokio::test]
    async fn routing_conditions_match_upstream() {
        let domains = engine(json!({
            "rules": [{
                "outboundTag": "test",
                "domain": ["example.com", "domain:google.com", "regexp:^facebook\\.com$"]
            }]
        }));
        for name in [
            "example.com",
            "www.example.com.www",
            "www.google.com",
            "facebook.com",
        ] {
            assert_eq!(
                pick(&domains, &domain_ctx(name, 80)).await.as_deref(),
                Some("test"),
                "{name}"
            );
        }
        for name in ["example.co", "www.facebook.com"] {
            assert_eq!(pick(&domains, &domain_ctx(name, 80)).await, None, "{name}");
        }

        let ips = engine(json!({
            "rules": [{
                "outboundTag": "test",
                "ip": ["8.8.8.8/32", "2001:db8::1/128"]
            }]
        }));
        assert_eq!(
            pick(&ips, &ip_ctx("8.8.8.8", 80)).await.as_deref(),
            Some("test")
        );
        assert_eq!(pick(&ips, &ip_ctx("8.8.4.4", 80)).await, None);
        assert_eq!(
            pick(&ips, &ip_ctx("2001:db8::1", 80)).await.as_deref(),
            Some("test")
        );

        let endpoints = engine(json!({
            "rules": [{
                "outboundTag": "test",
                "source": ["192.168.0.0/16"],
                "localIP": ["10.0.0.0/8"]
            }]
        }));
        let mut c = domain_ctx("x", 80);
        c.source = "192.168.0.1:5555".parse().unwrap();
        c.local = Some("10.1.2.3:443".parse().unwrap());
        assert_eq!(pick(&endpoints, &c).await.as_deref(), Some("test"));
        c.source = "10.0.0.1:5555".parse().unwrap();
        assert_eq!(pick(&endpoints, &c).await, None);

        let users = engine(json!({
            "rules": [{
                "inboundTag": ["in"],
                "user": ["admin@example.com", "regexp:^dev-"],
                "outboundTag": "test"
            }]
        }));
        let mut c = domain_ctx("x", 80);
        assert_eq!(pick(&users, &c).await, None);
        c.user_email = Some("other@example.com".into());
        assert_eq!(pick(&users, &c).await, None);
        for user in ["admin@example.com", "dev-1"] {
            c.user_email = Some(user.into());
            assert_eq!(pick(&users, &c).await.as_deref(), Some("test"), "{user}");
        }
        c.user_email = Some("admin@example.com".into());
        c.inbound_tag = "other".into();
        assert_eq!(pick(&users, &c).await, None);

        let http = engine(json!({
            "rules": [{
                "protocol": ["http"],
                "attrs": {":path": "/test"},
                "outboundTag": "test"
            }]
        }));
        let mut c = domain_ctx("x", 80);
        c.attrs.insert(":path".into(), "/test/1".into());
        assert_eq!(pick(&http, &c).await, None);
        c.sniffed_protocol = Some(SniffProtocol::Http);
        assert_eq!(pick(&http, &c).await.as_deref(), Some("test"));

        let attrs = engine(json!({
            "rules": [{
                "attrs": {"Custom": "p([a-z]+)ch"},
                "outboundTag": "test"
            }]
        }));
        let mut c = domain_ctx("x", 80);
        c.attrs.insert("custom".into(), "peach".into());
        assert_eq!(pick(&attrs, &c).await.as_deref(), Some("test"));
        c.attrs.insert("custom".into(), "peach-extra".into());
        assert_eq!(pick(&attrs, &c).await.as_deref(), Some("test"));
        c.attrs.insert("custom".into(), "leach".into());
        assert_eq!(pick(&attrs, &c).await, None);

        let ports = engine(json!({
            "rules": [{
                "outboundTag": "test",
                "port": "443,1000-1100",
                "sourcePort": "9993-9999",
                "localPort": "8443",
                "vlessRoute": 5,
                "network": "tcp"
            }]
        }));
        let mut c = ctx(Address::Domain("x".into()), Network::TCP, 1005);
        c.source = "127.0.0.1:9994".parse().unwrap();
        c.local = Some("127.0.0.1:8443".parse().unwrap());
        c.vless_route = 5;
        assert_eq!(pick(&ports, &c).await.as_deref(), Some("test"));
        c.destination.Port = 53;
        assert_eq!(pick(&ports, &c).await, None);
        c.destination.Port = 1005;
        c.vless_route = 6;
        assert_eq!(pick(&ports, &c).await, None);
        c.vless_route = 5;
        c.destination.Network = Network::UDP;
        assert_eq!(pick(&ports, &c).await, None);

        let os = match std::env::consts::OS {
            "macos" => "darwin",
            other => other,
        };
        let local_os = engine(json!({
            "rules": [{
                "localOS": [os.to_uppercase()],
                "outboundTag": "test"
            }]
        }));
        assert_eq!(
            pick(&local_os, &domain_ctx("x", 80)).await.as_deref(),
            Some("test")
        );
    }

    #[tokio::test]
    async fn ip_strategies_resolve_domains() {
        let dns_cfg = DNSConfig {
            Hosts: BTreeMap::from([("example.com".to_string(), vec!["192.168.0.1".to_string()])]),
            ..Default::default()
        };
        let dns = Arc::new(DNS::New(&dns_cfg, None, loader()).unwrap());

        for strategy in ["IPOnDemand", "IPIfNonMatch"] {
            let cfg: RouterConfig = serde_json::from_value(json!({
                "domainStrategy": strategy,
                "rules": [{
                    "outboundTag": "test",
                    "ip": ["192.168.0.0/16"]
                }]
            }))
            .unwrap();
            let router = Router::Init(&cfg, loader(), Some(dns.clone()), None).unwrap();
            assert_eq!(
                pick(&router, &domain_ctx("example.com", 80))
                    .await
                    .as_deref(),
                Some("test"),
                "{strategy}"
            );
        }

        let cfg: RouterConfig = serde_json::from_value(json!({
            "domainStrategy": "IPIfNonMatch",
            "rules": [
                {"outboundTag": "domain-out", "domain": ["example.com"]},
                {"outboundTag": "ip-out", "ip": ["192.168.0.0/16"]}
            ]
        }))
        .unwrap();
        let router = Router::Init(&cfg, loader(), Some(dns), None).unwrap();
        assert_eq!(
            pick(&router, &domain_ctx("example.com", 80))
                .await
                .as_deref(),
            Some("domain-out")
        );
        assert_eq!(
            pick(&router, &ip_ctx("127.0.0.1", 80)).await.as_deref(),
            None
        );
    }

    #[tokio::test]
    async fn skip_dns_resolve_bypasses_ip_strategy_resolution() {
        let dns_cfg = DNSConfig {
            Hosts: BTreeMap::from([("example.com".to_string(), vec!["192.168.0.1".to_string()])]),
            ..Default::default()
        };
        let dns = Arc::new(DNS::New(&dns_cfg, None, loader()).unwrap());
        for strategy in ["IPOnDemand", "IPIfNonMatch"] {
            let cfg: RouterConfig = serde_json::from_value(json!({
                "domainStrategy": strategy,
                "rules": [{
                    "outboundTag": "test",
                    "ip": ["192.168.0.0/16"]
                }]
            }))
            .unwrap();
            let router = Router::Init(&cfg, loader(), Some(dns.clone()), None).unwrap();
            let mut c = domain_ctx("example.com", 80);
            assert_eq!(
                pick(&router, &c).await.as_deref(),
                Some("test"),
                "{strategy}"
            );
            c.attrs
                .insert(router_lua::SKIP_DNS_RESOLVE_ATTR.into(), "1".into());
            assert_eq!(pick(&router, &c).await, None, "{strategy}");
        }
    }

    #[test]
    fn webhook_event_populates_session_enrichment() {
        let mut c = domain_ctx("example.com", 443);
        c.inbound_protocol = "vless".into();
        c.user_email = Some("user@example.com".into());
        c.user_level = 7;
        let event = build_event(&c, "direct");
        assert_eq!(event.email.as_deref(), Some("user@example.com"));
        assert_eq!(event.level, Some(7));
        assert_eq!(event.inbound_name.as_deref(), Some("vless"));
        assert_eq!(
            event.original_target.as_deref(),
            Some("tcp:example.com:443")
        );
        assert_eq!(event.route_target, None);

        c.destination = Destination {
            Network: Network::TCP,
            Address: "93.184.216.34".parse().unwrap(),
            Port: 443,
        };
        c.sniffed_domain = Some("route.example".into());
        let event = build_event(&c, "direct");
        assert_eq!(
            event.original_target.as_deref(),
            Some("tcp:93.184.216.34:443")
        );
        assert_eq!(event.route_target.as_deref(), Some("tcp:route.example:443"));
        assert_eq!(event.destination.as_deref(), Some("route.example:443"));

        c.attrs.insert(
            router_lua::ORIGINAL_TARGET_ATTR.into(),
            "tcp:original:443".into(),
        );
        let event = build_event(&c, "direct");
        assert_eq!(event.original_target.as_deref(), Some("tcp:original:443"));
    }

    #[test]
    fn remove_rule_closes_attached_webhook_notifier() {
        let router = engine(json!({
            "rules": [{
                "ruleTag": "hook",
                "outboundTag": "direct",
                "network": "tcp",
                "webhook": {"url": "http://127.0.0.1:1/hook"}
            }]
        }));
        let notifier = router.snapshot().rules[0].webhook.clone().unwrap();
        assert!(!notifier.closed.load(Ordering::Relaxed));
        router.RemoveRule("hook").unwrap();
        assert!(notifier.closed.load(Ordering::Relaxed));
    }

    #[test]
    fn lua_script_and_invalid_balancer_are_explicitly_rejected() {
        let script = RouterConfig {
            Script: "function HandleRoute() return \"direct\" end".into(),
            ..Default::default()
        };
        assert!(Router::Init(&script, loader(), None, None).is_ok());

        let script_with_rules = RouterConfig {
            Script: "return function() end".into(),
            RuleList: vec![RouterRule {
                OutboundTag: "direct".into(),
                Network: vec!["tcp".into()],
                ..Default::default()
            }],
            ..Default::default()
        };
        assert!(matches!(
            Router::Init(&script_with_rules, loader(), None, None),
            Err(XrayError::Config(_))
        ));

        let unknown = RouterConfig {
            Balancers: vec![BalancingRule {
                Tag: "balance".into(),
                Selectors: vec!["test-".into()],
                Strategy: xray_config::StrategyConfig {
                    Type: "bogus".into(),
                    ..Default::default()
                },
                ..Default::default()
            }],
            ..Default::default()
        };
        match Router::Init(&unknown, loader(), None, None) {
            Err(XrayError::Config(message)) => {
                assert!(message.contains("unknown balancing strategy"), "{message}");
            }
            other => panic!("expected config error, got {:?}", other.is_ok()),
        }
        match Balancer::compile(&unknown.Balancers[0], None, &[]) {
            Err(XrayError::Config(message)) => {
                assert!(message.contains("unrecognized balancer type"), "{message}");
            }
            _ => panic!("expected unrecognized balancer error"),
        }

        let webhook_rule = RouterConfig {
            RuleList: vec![RouterRule {
                OutboundTag: "direct".into(),
                Network: vec!["tcp".into()],
                Webhook: Some(WebhookRuleConfig {
                    URL: "https://example.com/hook".into(),
                    ..Default::default()
                }),
                ..Default::default()
            }],
            ..Default::default()
        };
        assert!(Router::Init(&webhook_rule, loader(), None, None).is_ok());
    }

    #[tokio::test]
    async fn add_remove_list_and_route_events() {
        let router = engine(json!({
            "rules": [{
                "ruleTag": "r1",
                "outboundTag": "direct",
                "network": "tcp"
            }]
        }));
        assert_eq!(
            router.ListRule(),
            vec![("direct".to_string(), "r1".to_string())]
        );

        let mut events = router.subscribe();
        let c = domain_ctx("example.com", 80);
        assert_eq!(pick(&router, &c).await.as_deref(), Some("direct"));
        let (event_ctx, tag) = events.try_recv().unwrap();
        assert_eq!(event_ctx.destination, c.destination);
        assert_eq!(tag, "direct");

        assert_eq!(
            router.test_route(&c, false).await.unwrap().as_deref(),
            Some("direct")
        );
        assert!(matches!(
            events.try_recv(),
            Err(tokio::sync::broadcast::error::TryRecvError::Empty)
        ));

        router
            .AddRule(
                json!({
                    "ruleTag": "r2",
                    "outboundTag": "block",
                    "network": "udp"
                }),
                true,
            )
            .unwrap();
        assert_eq!(router.ListRule().len(), 2);

        let before = router.ListRule();
        assert!(
            router
                .AddRule(
                    json!({
                        "ruleTag": "r2",
                        "outboundTag": "block",
                        "network": "udp"
                    }),
                    true,
                )
                .is_err()
        );
        assert!(
            router
                .AddRule(json!({"script": "return function() end"}), true)
                .is_ok()
        );
        assert_eq!(router.ListRule(), before);

        router
            .AddRule(
                json!({
                    "ruleTag": "only",
                    "outboundTag": "direct",
                    "domain": ["example.com"]
                }),
                false,
            )
            .unwrap();
        assert_eq!(
            router.ListRule(),
            vec![("direct".to_string(), "only".to_string())]
        );

        assert!(router.RemoveRule("").is_err());
        router.RemoveRule("only").unwrap();
        assert!(router.ListRule().is_empty());
        router.RemoveRule("missing").unwrap();
    }

    #[tokio::test]
    async fn balancers_round_robin_fallback_override_and_least_ping() {
        let round_robin = engine(json!({
            "rules": [{"balancerTag": "rr", "network": "tcp"}],
            "balancers": [{
                "tag": "rr",
                "selector": ["test-"],
                "strategy": {"type": "roundRobin"}
            }]
        }));
        round_robin.set_outbound_tags(vec!["other".into(), "test-b".into(), "test-a".into()]);
        let c = domain_ctx("example.com", 80);
        assert_eq!(pick(&round_robin, &c).await.as_deref(), Some("test-a"));
        assert_eq!(pick(&round_robin, &c).await.as_deref(), Some("test-b"));
        assert_eq!(pick(&round_robin, &c).await.as_deref(), Some("test-a"));
        assert_eq!(
            round_robin.GetPrincipleTarget("rr").unwrap(),
            (vec!["test-a".to_string(), "test-b".to_string()], None)
        );
        round_robin.SetOverrideTarget("rr", "test-b").unwrap();
        assert_eq!(pick(&round_robin, &c).await.as_deref(), Some("test-b"));
        assert_eq!(
            round_robin.GetPrincipleTarget("rr").unwrap(),
            (
                vec!["test-a".to_string(), "test-b".to_string()],
                Some("test-b".to_string())
            )
        );
        round_robin.SetOverrideTarget("rr", "").unwrap();
        assert_eq!(round_robin.GetPrincipleTarget("rr").unwrap().1, None);
        assert!(round_robin.GetPrincipleTarget("missing").is_err());
        assert!(round_robin.SetOverrideTarget("missing", "x").is_err());

        #[cfg(feature = "extra-apps")]
        {
            let observer = Arc::new(Observer::default());
            let least_ping_cfg: RouterConfig = serde_json::from_value(json!({
                "rules": [{"balancerTag": "lp", "network": "tcp"}],
                "balancers": [{
                    "tag": "lp",
                    "selector": ["a", "b"],
                    "strategy": {"type": "leastPing"}
                }]
            }))
            .unwrap();
            let least_ping =
                Router::Init(&least_ping_cfg, loader(), None, Some(observer.clone())).unwrap();
            observer.record("a", Ok(Duration::from_millis(20)));
            observer.record("b", Ok(Duration::from_millis(10)));
            least_ping.set_outbound_tags(vec!["a".into(), "b".into()]);
            assert_eq!(pick(&least_ping, &c).await.as_deref(), Some("b"));
            assert_eq!(
                least_ping.GetPrincipleTarget("lp").unwrap(),
                (vec!["b".to_string()], None)
            );
        }

        let fallback_observer = Arc::new(Observer::default());
        let fallback_cfg: RouterConfig = serde_json::from_value(json!({
            "rules": [{"balancerTag": "fb", "network": "tcp"}],
            "balancers": [{
                "tag": "fb",
                "selector": ["missing-"],
                "fallbackTag": "fallback",
                "strategy": {"type": "random"}
            }]
        }))
        .unwrap();
        let fallback =
            Router::Init(&fallback_cfg, loader(), None, Some(fallback_observer)).unwrap();
        fallback.set_outbound_tags(vec!["other".into()]);
        assert_eq!(pick(&fallback, &c).await.as_deref(), Some("fallback"));

        let needs_observer: RouterConfig = serde_json::from_value(json!({
            "balancers": [{
                "tag": "lp",
                "selector": ["a"],
                "strategy": {"type": "leastPing"}
            }]
        }))
        .unwrap();
        assert!(Router::Init(&needs_observer, loader(), None, None).is_err());
    }

    #[test]
    fn least_load_selection_matches_upstream() {
        fn load(expected: i32, baselines: &[i64]) -> Load {
            Load::new(
                &LeastLoadSettings {
                    Expected: expected,
                    Baselines: baselines
                        .iter()
                        .copied()
                        .map(xray_config::Duration)
                        .collect(),
                    ..Default::default()
                },
                Arc::new(Observer::default()),
            )
        }
        fn nodes<'a>(costs: &[(&'a str, u64)]) -> Vec<Node<'a>> {
            costs
                .iter()
                .map(|&(tag, cost)| Node {
                    cost,
                    average: cost,
                    failures: 0,
                    samples: Reverse(0),
                    tag,
                })
                .collect()
        }

        type Case<'a> = (i32, &'a [i64], &'a [(&'a str, u64)], usize);
        let cases: &[Case<'_>] = &[
            (3, &[], &[("a", 100), ("b", 200), ("c", 300), ("d", 350)], 3),
            (3, &[], &[("a", 100), ("b", 200)], 2),
            (
                3,
                &[200, 300, 400],
                &[("a", 100), ("b", 200), ("c", 250), ("d", 300), ("e", 310)],
                3,
            ),
            (
                3,
                &[200, 300, 400],
                &[("a", 500), ("b", 600), ("c", 700), ("d", 800), ("e", 900)],
                3,
            ),
            (
                0,
                &[200, 400, 600],
                &[("a", 100), ("b", 200), ("c", 300)],
                1,
            ),
            (0, &[200, 400, 600], &[("a", 800), ("b", 1000)], 0),
        ];
        for &(expected, baselines, costs, want) in cases {
            let nodes = nodes(costs);
            assert_eq!(
                load(expected, baselines).select_count(&nodes),
                want,
                "expected {expected}, baselines {baselines:?}"
            );
        }

        let weighted = Load::new(
            &LeastLoadSettings {
                Costs: vec![
                    StrategyWeight {
                        Regexp: false,
                        Match: "a".into(),
                        Value: 9.0,
                    },
                    StrategyWeight {
                        Regexp: true,
                        Match: r"b(\d+)".into(),
                        Value: 0.0,
                    },
                ],
                ..Default::default()
            },
            Arc::new(Observer::default()),
        );
        assert_eq!(weighted.weight("node-a"), 9.0);
        assert_eq!(weighted.weight("node-b5"), 5.0);
        assert_eq!(weighted.weight("other"), 1.0);
    }

    #[test]
    fn sniff_http_attributes_parses_request() {
        let mut c = domain_ctx("x", 80);
        sniff_http_attributes(&mut c, b"GET /test/1?q=2 HTTP/1.1\r\n");
        assert!(c.attrs.is_empty());

        c.sniffed_protocol = Some(SniffProtocol::Http);
        sniff_http_attributes(
            &mut c,
            b"GET /test/1?q=2 HTTP/1.1\r\nHost: Example.com\r\nX-Test:  a  \r\n\r\nbody",
        );
        assert_eq!(c.attrs[":method"], "GET");
        assert_eq!(c.attrs[":path"], "/test/1?q=2");
        assert_eq!(c.attrs["host"], "Example.com");
        assert_eq!(c.attrs["x-test"], "a");
        assert!(!c.attrs.contains_key("body"));

        c.attrs.clear();
        c.attrs.insert("custom".into(), "keep".into());
        sniff_http_attributes(&mut c, b"POST /other HTTP/1.1\r\n\r\n");
        assert_eq!(c.attrs.len(), 1);
        assert_eq!(c.attrs["custom"], "keep");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn lua_script_routes_and_exposes_modules() {
        let dns_cfg = DNSConfig {
            Hosts: BTreeMap::from([("example.com".to_string(), vec!["1.2.3.4".to_string()])]),
            ..Default::default()
        };
        let dns = Arc::new(DNS::New(&dns_cfg, None, loader()).unwrap());
        let script = r#"
local router = require("xray.router")
local dns = require("xray.dns")
local geodata = require("xray.geodata")
assert(type(require("xray.log").Info) == "function")
assert(type(geodata.BuildIPMatcher) == "function")
assert(router.NetworkUnknown == 0 and router.NetworkTCP == 2)
assert(router.NetworkUDP == 3 and router.NetworkUNIX == 4)
function HandleRoute(ctx, inboundTag, sourcePort, targetPort, localPort,
    targetDomain, network, protocol, user, vlessRoute, skipDNSResolve)
    if inboundTag == "second" then return "second-out", "second-rule" end
    assert(inboundTag == "in" and sourcePort == 12345 and targetPort == 443 and localPort == 5678)
    assert(targetDomain == "mixed.example." and network == router.NetworkTCP)
    assert(protocol == "tls" and user == "user@example.com" and vlessRoute == 4321)
    assert(skipDNSResolve == false)
    local sourceIPs = ctx:GetSourceIPs()
    local targetIPs = ctx:GetTargetIPs()
    local localIPs = ctx:GetLocalIPs()
    assert(type(sourceIPs) == "userdata" and #sourceIPs == 1)
    assert(sourceIPs[1]:String() == "127.0.0.1")
    assert(targetIPs == nil)
    assert(type(localIPs) == "userdata" and localIPs[1]:String() == "127.0.0.2")
    local attrs = ctx:GetAttributes()
    assert(attrs.key == "value" and attrs.missing == nil)
    local ips, ttl, err = dns.Query("example.com", true, false, false)
    assert(not err and ttl == 10 and #ips == 1 and ips[1]:String() == "1.2.3.4")
    local tag, pickErr = router.PickOutbound("missing")
    assert(tag == nil and pickErr ~= nil and tostring(pickErr):match("not found"))
    return "lua-out", "lua-rule"
end
"#;
        let cfg = RouterConfig {
            Script: script.into(),
            ..Default::default()
        };
        let router = Router::Init(&cfg, loader(), Some(dns), None).unwrap();
        let mut ctx = SessionContext::new(
            "in",
            "127.0.0.1:12345".parse().unwrap(),
            Destination {
                Network: Network::TCP,
                Address: Address::Domain("MiXeD.Example.".into()),
                Port: 443,
            },
        );
        ctx.local = Some("127.0.0.2:5678".parse().unwrap());
        ctx.user_email = Some("user@example.com".into());
        ctx.vless_route = 4321;
        ctx.sniffed_protocol = Some(SniffProtocol::Tls);
        ctx.attrs.insert("key".into(), "value".into());
        assert_eq!(pick(&router, &ctx).await.as_deref(), Some("lua-out"));
        ctx.inbound_tag = "second".into();
        assert_eq!(pick(&router, &ctx).await.as_deref(), Some("second-out"));

        let failing = RouterConfig {
            Script: "function HandleRoute() return nil, nil, \"blocked\" end".into(),
            ..Default::default()
        };
        let failing = Router::Init(&failing, loader(), None, None).unwrap();
        let error = failing.PickRoute(&ctx).await.unwrap_err();
        assert!(error.to_string().contains("blocked"), "{error}");
    }

    #[test]
    fn lua_script_validation_matches_upstream() {
        for (source, compile) in [
            ("function HandleRoute(", true),
            ("value = 1", false),
            ("HandleRoute = true", false),
            ("error('setup failed')", false),
        ] {
            let cfg = RouterConfig {
                Script: source.into(),
                ..Default::default()
            };
            let error = Router::Init(&cfg, loader(), None, None)
                .err()
                .expect("invalid script must fail");
            let text = error.to_string();
            if compile {
                assert!(text.contains("failed to prepare routing script"), "{text}");
            } else {
                assert!(
                    text.contains("failed to initialize routing script"),
                    "{text}"
                );
            }
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn lua_script_balancer_override_and_reload() {
        let script = r#"
local router = require("xray.router")
function HandleRoute()
    local tag, err = router.PickOutbound("balance")
    return tag, "balanced", err
end
"#;
        let make = |selector: &str| RouterConfig {
            Script: script.into(),
            Balancers: vec![BalancingRule {
                Tag: "balance".into(),
                Selectors: vec![selector.into()],
                Strategy: xray_config::StrategyConfig {
                    Type: "roundrobin".into(),
                    ..Default::default()
                },
                ..Default::default()
            }],
            ..Default::default()
        };
        let router = Router::Init(&make("old"), loader(), None, None).unwrap();
        router.set_outbound_tags(vec!["old".into()]);
        let ctx = domain_ctx("example.com", 80);
        assert_eq!(pick(&router, &ctx).await.as_deref(), Some("old"));
        router.SetOverrideTarget("balance", "override").unwrap();
        assert_eq!(pick(&router, &ctx).await.as_deref(), Some("override"));
        router.SetOverrideTarget("balance", "").unwrap();
        assert_eq!(pick(&router, &ctx).await.as_deref(), Some("old"));
        router
            .AddRule(
                json!({"balancers": [{
                    "tag": "balance",
                    "selector": ["new"],
                    "strategy": {"type": "roundRobin"}
                }]}),
                false,
            )
            .unwrap();
        router.set_outbound_tags(vec!["new".into()]);
        assert_eq!(pick(&router, &ctx).await.as_deref(), Some("new"));
    }

    #[tokio::test]
    async fn process_rule_matches_current_process() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let router = engine(json!({
            "rules": [{
                "outboundTag": "self",
                "network": "tcp",
                "process": ["self/"]
            }]
        }));
        let mut routing_ctx = ctx(Address::Domain("example.com".into()), Network::TCP, 443);
        routing_ctx.source = format!("127.0.0.1:{port}").parse().unwrap();
        assert_eq!(pick(&router, &routing_ctx).await.as_deref(), Some("self"));

        let other = engine(json!({
            "rules": [{
                "outboundTag": "other",
                "network": "tcp",
                "process": ["definitely-not-this-process"]
            }]
        }));
        assert_eq!(pick(&other, &routing_ctx).await, None);
        drop(listener);
    }

    #[tokio::test]
    async fn webhook_posts_json_and_deduplicates_by_email() {
        use http_body_util::BodyExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<(String, Vec<u8>)>();
        let server = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let tx = tx.clone();
                tokio::spawn(async move {
                    let service = hyper::service::service_fn(
                        move |request: hyper::Request<hyper::body::Incoming>| {
                            let tx = tx.clone();
                            async move {
                                let content_type = request
                                    .headers()
                                    .get("content-type")
                                    .and_then(|value| value.to_str().ok())
                                    .unwrap_or_default()
                                    .to_owned();
                                let custom = request
                                    .headers()
                                    .get("x-test")
                                    .and_then(|value| value.to_str().ok())
                                    .unwrap_or_default()
                                    .to_owned();
                                let body = request
                                    .into_body()
                                    .collect()
                                    .await
                                    .unwrap()
                                    .to_bytes()
                                    .to_vec();
                                let _ = tx.send((format!("{content_type}|{custom}"), body));
                                Ok::<_, std::convert::Infallible>(hyper::Response::new(
                                    http_body_util::Full::new(bytes::Bytes::from_static(b"ok")),
                                ))
                            }
                        },
                    );
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
                        .await;
                });
            }
        });

        let router = engine(json!({
            "rules": [{
                "ruleTag": "hook",
                "outboundTag": "direct",
                "network": "tcp",
                "webhook": {
                    "url": format!("http://{addr}/hook"),
                    "deduplication": 60,
                    "headers": {"X-Test": "yes"}
                }
            }]
        }));
        let mut ctx = domain_ctx("Example.com", 443);
        ctx.source = "127.0.0.9:5555".parse().unwrap();
        ctx.user_email = Some("user@example.com".into());
        ctx.user_level = 5;
        ctx.local = Some("127.0.0.2:8443".parse().unwrap());
        ctx.inbound_protocol = "vless".into();
        ctx.sniffed_protocol = Some(SniffProtocol::Tls);

        assert_eq!(pick(&router, &ctx).await.as_deref(), Some("direct"));
        let (headers, body) = tokio::time::timeout(Duration::from_secs(3), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(headers, "application/json|yes");
        let event: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(event["email"], "user@example.com");
        assert_eq!(event["level"], 5);
        assert_eq!(event["protocol"], "tls");
        assert_eq!(event["network"], "tcp");
        assert_eq!(event["source"], "127.0.0.9:5555");
        assert_eq!(event["destination"], "Example.com:443");
        assert_eq!(event["inboundTag"], "in");
        assert_eq!(event["inboundLocal"], "127.0.0.2:8443");
        assert_eq!(event["outboundTag"], "direct");
        assert!(event["ts"].as_i64().unwrap() > 0);
        assert_eq!(event["originalTarget"], "tcp:Example.com:443");
        assert!(event["routeTarget"].is_null());
        assert_eq!(event["inboundName"], "vless");

        assert_eq!(pick(&router, &ctx).await.as_deref(), Some("direct"));
        assert!(
            tokio::time::timeout(Duration::from_millis(300), rx.recv())
                .await
                .is_err(),
            "duplicate email should be suppressed"
        );
        ctx.user_email = Some("other@example.com".into());
        assert_eq!(pick(&router, &ctx).await.as_deref(), Some("direct"));
        let (_, body) = tokio::time::timeout(Duration::from_secs(3), rx.recv())
            .await
            .unwrap()
            .unwrap();
        let event: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(event["email"], "other@example.com");
        server.abort();
    }
}
