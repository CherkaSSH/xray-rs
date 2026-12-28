//! Xray DNS policy, recursive host replacements and wire-format A/AAAA queries.

use std::{
    borrow::Cow,
    collections::HashMap,
    future::Future,
    io,
    net::{IpAddr, SocketAddr},
    num::NonZeroUsize,
    pin::Pin,
    sync::{Arc, Mutex, RwLock},
    task::{Context as TaskContext, Poll},
    time::Duration,
};

use async_trait::async_trait;
use bytes::Bytes;
use futures_util::{StreamExt, stream::FuturesUnordered};
use hickory_proto::{
    op::{Edns, Message, MessageType, OpCode, Query, ResponseCode},
    rr::{
        DNSClass, Name, RData, Record, RecordType,
        rdata::{
            A, AAAA,
            opt::{ClientSubnet, EdnsOption},
        },
    },
};
use http_body_util::{BodyExt, Full};
use hyper::Request;
use hyper_util::rt::{TokioExecutor, TokioIo};
use lru::LruCache;
use rand::{Rng, distributions::Alphanumeric};
use rustls::pki_types::pem::PemObject;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket, lookup_host},
    sync::Mutex as AsyncMutex,
    time::{Instant, timeout},
};
use tokio_util::sync::CancellationToken;
use url::Url;
use xray_common::{
    Address, BoxedStream, Destination, Network, PacketConn, Result, UdpPacket, XrayError,
    log::{AccessMessage, AccessStatus, DNSLog, DNSStatus, RecordAccess, RecordDNS},
};
use xray_config::{
    DNSConfig, GeoDataLoader, NameServerConfig,
    geodata::{Domain_Type, DomainMatcher, IPMatcher},
};
use xray_proxy::{Dispatcher, DnsLookup, SessionContext};

#[cfg(feature = "lua")]
use crate::dns_lua;
use crate::{HolderMulti, router_lua};

const DEFAULT_TTL: u32 = 300;
const MAX_MESSAGE: usize = u16::MAX as usize;
const LOCAL_RULES: [&str; 9] = [
    "regexp:^[^.]+$",
    "domain:local",
    "domain:localdomain",
    "domain:localhost",
    "domain:lan",
    "domain:home.arpa",
    "domain:example",
    "domain:invalid",
    "domain:test",
];

fn dns_error(e: impl std::fmt::Display) -> XrayError {
    XrayError::Dns(e.to_string())
}

#[derive(Clone, Copy)]
struct Families {
    v4: bool,
    v6: bool,
}

impl Families {
    const BOTH: Self = Self { v4: true, v6: true };

    fn accepts(self, ip: IpAddr) -> bool {
        if ip.is_ipv4() { self.v4 } else { self.v6 }
    }

    fn empty(self) -> bool {
        !self.v4 && !self.v6
    }
}

#[derive(Clone, Copy)]
enum Strategy {
    Both,
    V4,
    V6,
    System,
}

impl Strategy {
    fn parse(value: &str) -> Self {
        match value.to_ascii_lowercase().replace(['_', '-'], "").as_str() {
            "useipv4" | "useip4" => Self::V4,
            "useipv6" | "useip6" => Self::V6,
            "usesystem" | "usesys" => Self::System,
            _ => Self::Both,
        }
    }

    fn restrict(self, mut families: Families) -> Families {
        match self {
            Self::Both => (),
            Self::V4 => families.v6 = false,
            Self::V6 => families.v4 = false,
            Self::System => {
                families.v4 = families.v4 && has_route("0.0.0.0:0", "192.33.4.12:53");
                families.v6 = families.v6 && has_route("[::]:0", "[2001:500:2::c]:53");
            }
        }
        families
    }
}

// A successful lookup with no matching addresses is NOERROR/NODATA, not NXDOMAIN.
// UDP connect checks the local routing table without sending a packet.
fn has_route(local: &str, remote: &str) -> bool {
    std::net::UdpSocket::bind(local)
        .and_then(|s| s.connect(remote))
        .is_ok()
}

/// Combined global and per-server query strategy, matching `Client.QueryIP`.
#[derive(Clone, Copy)]
struct FamilyPolicy {
    v4: bool,
    v6: bool,
    check_system: bool,
}

impl FamilyPolicy {
    fn build(ns: &NameServerConfig, cfg: &DNSConfig) -> Result<Self> {
        let global = Strategy::parse(&cfg.QueryStrategy);
        let local = Strategy::parse(&ns.QueryStrategy);
        if matches!(
            (local, global),
            (Strategy::V4, Strategy::V6) | (Strategy::V6, Strategy::V4)
        ) {
            return Err(XrayError::Config("no compatible DNS query strategy".into()));
        }
        let v4 = !matches!(global, Strategy::V6) && !matches!(local, Strategy::V6);
        let v6 = !matches!(global, Strategy::V4) && !matches!(local, Strategy::V4);
        if !v4 && !v6 {
            return Err(XrayError::Config("no compatible DNS query strategy".into()));
        }
        let check_system = matches!(global, Strategy::System) || matches!(local, Strategy::System);
        Ok(Self {
            v4,
            v6,
            check_system,
        })
    }

    fn restrict(self, mut families: Families) -> Families {
        families.v4 = families.v4 && self.v4;
        families.v6 = families.v6 && self.v6;
        if self.check_system {
            families.v4 = families.v4 && has_route("0.0.0.0:0", "192.33.4.12:53");
            families.v6 = families.v6 && has_route("[::]:0", "[2001:500:2::c]:53");
        }
        families
    }
}

#[derive(Clone, Debug)]
struct Answer {
    ips: Vec<IpAddr>,
    ttl: u32,
    code: ResponseCode,
    error: Option<String>,
}

impl Answer {
    fn new(ips: Vec<IpAddr>, ttl: u32) -> Self {
        Self {
            ips,
            ttl,
            code: ResponseCode::NoError,
            error: None,
        }
    }

    fn negative(code: ResponseCode) -> Self {
        Self {
            ips: Vec::new(),
            ttl: DEFAULT_TTL,
            code,
            error: None,
        }
    }

    #[cfg(feature = "lua")]
    fn failed(error: String, code: ResponseCode) -> Self {
        Self {
            ips: Vec::new(),
            ttl: 0,
            code,
            error: Some(error),
        }
    }

    fn error_message(&self) -> Option<String> {
        if let Some(error) = &self.error {
            return Some(error.clone());
        }
        if !self.ips.is_empty() {
            return None;
        }
        if self.code == ResponseCode::NoError {
            Some("empty response".into())
        } else {
            Some(format!("rcode: {}", u16::from(self.code)))
        }
    }

    fn merge(mut self, other: Self) -> Self {
        self.ttl = self.ttl.min(other.ttl).min(DEFAULT_TTL);
        self.ips.extend(other.ips);
        if self.error.is_none() {
            self.error = other.error;
        }
        if !self.ips.is_empty() {
            self.code = ResponseCode::NoError;
        } else if self.code != other.code {
            self.code = ResponseCode::ServFail;
        }
        self
    }

    fn from_message(message: &Message, kind: RecordType) -> Self {
        let mut answer = Self::negative(message.response_code());
        answer.error = None;
        let mut ttl = None;
        for record in message.answers() {
            let seconds = record.ttl().max(1);
            ttl = Some(seconds.min(ttl.unwrap_or(seconds)));
            if answer.code != ResponseCode::NoError || record.dns_class() != DNSClass::IN {
                continue;
            }
            match (kind, record.data()) {
                (RecordType::A, Some(RData::A(A(ip)))) => answer.ips.push(IpAddr::V4(*ip)),
                (RecordType::AAAA, Some(RData::AAAA(AAAA(ip))))
                    if ip.to_ipv4_mapped().is_none() =>
                {
                    answer.ips.push(IpAddr::V6(*ip))
                }
                _ => (),
            }
        }
        answer.ttl = ttl.unwrap_or(DEFAULT_TTL);
        answer
    }
}

fn lower(domain: &str) -> Cow<'_, str> {
    if domain.bytes().any(|b| b.is_ascii_uppercase()) {
        Cow::Owned(domain.to_ascii_lowercase())
    } else {
        Cow::Borrowed(domain)
    }
}

enum Mapping {
    Ips(Vec<IpAddr>),
    Alias(String),
    Reject(ResponseCode),
}

impl Mapping {
    fn parse(values: &[String]) -> Result<Self> {
        let mut ips = Vec::with_capacity(values.len());
        for value in values {
            if let Some(code) = value.strip_prefix('#') {
                let code = code
                    .parse::<u16>()
                    .ok()
                    .filter(|n| *n <= 15)
                    .ok_or_else(|| {
                        XrayError::Config(format!("invalid hosts response code: {value}"))
                    })?;
                return Ok(Self::Reject(ResponseCode::from_low(code as u8)));
            }
            match value.parse::<IpAddr>() {
                Ok(ip) => ips.push(ip),
                Err(_) => return Ok(Self::Alias(value.trim_end_matches('.').to_owned())),
            }
        }
        Ok(Self::Ips(ips))
    }
}

struct Hosts {
    matcher: DomainMatcher,
    values: Vec<Mapping>,
}

enum HostLookup<'a> {
    Answer(Answer),
    Upstream(&'a str),
}

impl Hosts {
    fn new(cfg: &DNSConfig, geo: &GeoDataLoader) -> Result<Self> {
        let mut rules = Vec::with_capacity(cfg.Hosts.len());
        let mut values = Vec::with_capacity(cfg.Hosts.len());
        for (domain, addresses) in &cfg.Hosts {
            rules.push(domain.clone());
            values.push(Mapping::parse(addresses)?);
        }
        if cfg.UseSystemHosts {
            #[cfg(windows)]
            let path = std::path::PathBuf::from(
                std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into()),
            )
            .join("System32/drivers/etc/hosts");
            #[cfg(not(windows))]
            let path = "/etc/hosts";
            let file = std::fs::read_to_string(path)?;
            for line in file.lines() {
                let mut fields = line
                    .split('#')
                    .next()
                    .unwrap_or_default()
                    .split_whitespace();
                let Some(ip) = fields.next().and_then(|s| s.parse().ok()) else {
                    continue;
                };
                for name in fields {
                    rules.push(name.trim_end_matches('.').to_ascii_lowercase());
                    values.push(Mapping::Ips(vec![ip]));
                }
            }
        }
        let matcher = if rules.is_empty() {
            DomainMatcher::default()
        } else {
            geo.compile_domains(&rules, Domain_Type::Domain_Full)?
        };
        Ok(Self { matcher, values })
    }

    fn lookup<'a>(&'a self, domain: &'a str, families: Families) -> HostLookup<'a> {
        self.lookup_depth(domain, families, 5)
            .unwrap_or(HostLookup::Upstream(domain))
    }

    fn lookup_depth<'a>(
        &'a self,
        domain: &'a str,
        families: Families,
        depth: u8,
    ) -> Option<HostLookup<'a>> {
        let hits = self.matcher.Match(&lower(domain));
        if hits.is_empty() {
            return None;
        }
        let mut aliases = Vec::new();
        let mut ips = Vec::new();
        let mut count = 0usize;
        for index in hits {
            match &self.values[index] {
                Mapping::Reject(code) => {
                    return Some(HostLookup::Answer(Answer::negative(*code)));
                }
                Mapping::Alias(name) => {
                    aliases.push(name.as_str());
                    count += 1;
                }
                Mapping::Ips(list) => {
                    ips.extend_from_slice(list);
                    count += list.len();
                }
            }
        }
        if count == 0 {
            return Some(HostLookup::Answer(Answer::new(Vec::new(), 10)));
        }
        if count == 1 && aliases.len() == 1 {
            let alias = aliases[0];
            if depth > 0
                && let Some(found) = self.lookup_depth(alias, families, depth - 1)
            {
                return Some(found);
            }
            // Like upstream, an alias chain that reaches the depth limit is
            // handed to the upstream resolvers as the replaced domain.
            return Some(HostLookup::Upstream(alias));
        }
        ips.retain(|ip| families.accepts(*ip));
        Some(HostLookup::Answer(Answer::new(ips, 10)))
    }
}

struct IpFilter {
    matcher: IPMatcher,
    prefer: bool,
    exclude: bool,
}

impl IpFilter {
    fn compile(geo: &GeoDataLoader, rules: &[String], exclude: bool) -> Result<Option<Self>> {
        let ips: Vec<_> = rules.iter().filter(|s| s.as_str() != "*").collect();
        if ips.is_empty() {
            return Ok(None);
        }
        Ok(Some(Self {
            matcher: geo.compile_ips(&ips)?,
            prefer: ips.len() < rules.len(),
            exclude,
        }))
    }

    fn apply(&self, ips: &mut Vec<IpAddr>) {
        let keep = |ip: &IpAddr| self.matcher.Match(*ip) != self.exclude;
        if !self.prefer || ips.iter().any(keep) {
            ips.retain(keep);
        }
    }
}

fn edns(client: Option<IpAddr>, padding: usize) -> Edns {
    let mut opt = Edns::new();
    opt.set_max_payload(1350).set_dnssec_ok(true);
    if let Some(ip) = client {
        let prefix = if ip.is_ipv4() { 24 } else { 96 };
        opt.options_mut()
            .insert(EdnsOption::Subnet(ClientSubnet::new(ip, prefix, 0)));
    }
    if padding > 0 {
        opt.options_mut()
            .insert(EdnsOption::Unknown(12, vec![0; padding]));
    }
    opt
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

enum Transport {
    Udp {
        address: Address,
        host: String,
        port: u16,
        local: bool,
    },
    Tcp {
        address: Address,
        host: String,
        port: u16,
        local: bool,
    },
    Doh {
        client: reqwest::Client,
        url: Url,
        public_url: String,
        address: Address,
        port: u16,
        local: bool,
        h2c: bool,
    },
    Quic {
        address: Address,
        host: String,
        port: u16,
        local: bool,
        server_name: String,
        tls: Arc<rustls::ClientConfig>,
    },
}

fn default_port(scheme: &str) -> u16 {
    match scheme {
        "quic" => 853,
        "https" | "h2c" => 443,
        _ => 53,
    }
}

fn parse_ip_address(host: &str) -> Address {
    host.trim_matches(['[', ']'])
        .parse::<IpAddr>()
        .map(Address::from)
        .unwrap_or_else(|_| Address::Domain(host.to_owned()))
}

#[allow(deprecated)]
fn build_quic_tls_config() -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    let env = std::env::var_os("SSL_CERT_FILE");
    let candidates = [
        env.as_deref()
            .and_then(|path| path.to_str().map(str::to_owned)),
        Some("/etc/ssl/certs/ca-certificates.crt".into()),
        Some("/etc/pki/tls/certs/ca-bundle.crt".into()),
        Some("/etc/ssl/ca-bundle.pem".into()),
        Some("/etc/pki/tls/cacert.pem".into()),
        Some("/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem".into()),
    ];
    for path in candidates.into_iter().flatten() {
        if let Ok(certs) = rustls::pki_types::CertificateDer::pem_file_iter(&path) {
            let mut added = false;
            for cert in certs.flatten() {
                if roots.add(cert).is_ok() {
                    added = true;
                }
            }
            if added {
                break;
            }
        }
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3 is always supported")
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"doq".to_vec()];
    Arc::new(config)
}

impl Transport {
    fn new(ns: &NameServerConfig, hosts: &Hosts) -> Result<(Self, String)> {
        let raw = ns.Address.as_str();
        let (raw_scheme, endpoint) = raw.split_once("://").unwrap_or(("", raw));
        let scheme = if raw_scheme.is_empty() {
            "udp".to_owned()
        } else {
            raw_scheme.to_ascii_lowercase()
        };
        let local = scheme.ends_with("+local");
        let base = scheme.strip_suffix("+local").unwrap_or(&scheme).to_owned();
        if !matches!(base.as_str(), "udp" | "tcp" | "https" | "h2c" | "quic") {
            return Err(XrayError::Unsupported(format!("DNS transport {base}")));
        }
        let fallback_port = if ns.Port == 0 {
            default_port(&base)
        } else {
            ns.Port
        };

        let (host, port, url, h2c, public_url) = if matches!(base.as_str(), "udp" | "tcp") {
            if let Ok(ip) = endpoint.parse::<IpAddr>() {
                (ip.to_string(), fallback_port, None, false, None)
            } else {
                let url = Url::parse(&format!("{base}://{endpoint}"))
                    .map_err(|error| XrayError::Config(format!("invalid DNS endpoint: {error}")))?;
                let host = url
                    .host_str()
                    .ok_or_else(|| XrayError::Config("missing DNS server hostname".into()))?
                    .trim_matches(['[', ']'])
                    .to_owned();
                let port = url.port().unwrap_or(fallback_port);
                (host, port, None, false, None)
            }
        } else {
            let protocol = if base == "h2c" { "http" } else { "https" };
            let url = Url::parse(&format!("{protocol}://{endpoint}"))
                .map_err(|error| XrayError::Config(format!("invalid DNS endpoint: {error}")))?;
            let host = url
                .host_str()
                .ok_or_else(|| XrayError::Config("missing DNS server hostname".into()))?
                .trim_matches(['[', ']'])
                .to_owned();
            let port = url.port().unwrap_or(fallback_port);
            let public_url = if base == "quic" {
                None
            } else {
                Some(format!("https://{endpoint}"))
            };
            (host, port, Some(url), base == "h2c", public_url)
        };

        let resolved = if host.parse::<IpAddr>().is_ok() {
            Vec::new()
        } else {
            match hosts.lookup(&host, Families::BOTH) {
                HostLookup::Answer(answer) if answer.ips.is_empty() => {
                    return Err(XrayError::Config(format!(
                        "blocked DNS server hostname {host}"
                    )));
                }
                HostLookup::Answer(answer) => answer.ips,
                HostLookup::Upstream(_) => Vec::new(),
            }
        };
        let direct_host = resolved
            .first()
            .map_or_else(|| host.clone(), ToString::to_string);
        let address = parse_ip_address(&host);

        let transport = match base.as_str() {
            "udp" => Self::Udp {
                address,
                host: direct_host,
                port,
                local,
            },
            "tcp" => Self::Tcp {
                address,
                host: direct_host,
                port,
                local,
            },
            "https" | "h2c" => {
                let mut client = reqwest::Client::builder()
                    .no_proxy()
                    .redirect(reqwest::redirect::Policy::none())
                    .http2_initial_stream_window_size(6 << 20);
                if h2c {
                    client = client.http2_prior_knowledge();
                }
                if !resolved.is_empty() {
                    let addrs: Vec<_> = resolved
                        .into_iter()
                        .map(|ip| SocketAddr::new(ip, 0))
                        .collect();
                    client = client.resolve_to_addrs(&host, &addrs);
                }
                Self::Doh {
                    client: client.build().map_err(dns_error)?,
                    url: url.expect("DoH URL"),
                    public_url: public_url.unwrap_or_default(),
                    address,
                    port,
                    local,
                    h2c,
                }
            }
            "quic" => Self::Quic {
                address,
                host: direct_host,
                port,
                local,
                server_name: host.clone(),
                tls: build_quic_tls_config(),
            },
            _ => unreachable!("validated DNS transport"),
        };
        let name = match &transport {
            Self::Udp { local, .. } => {
                if *local {
                    format!("UDPL//{host}:{port}")
                } else {
                    format!("udp:{host}:{port}").to_ascii_uppercase()
                }
            }
            Self::Tcp { local, .. } => {
                if *local {
                    format!("TCPL//{host}:{port}")
                } else {
                    format!("TCP//{host}:{port}")
                }
            }
            Self::Doh { local, url, .. } => {
                let host = url.host_str().unwrap_or_default().trim_matches(['[', ']']);
                let host = match url.port() {
                    Some(port) => format!("{host}:{port}"),
                    None => host.to_owned(),
                };
                if *local {
                    format!("DOHL//{host}")
                } else {
                    format!("DOH//{host}")
                }
            }
            Self::Quic { .. } => {
                if raw.contains("://") {
                    raw.to_owned()
                } else {
                    format!("quic://{host}:{port}")
                }
            }
        };
        Ok((transport, name))
    }

    fn local(&self) -> bool {
        match self {
            Self::Udp { local, .. }
            | Self::Tcp { local, .. }
            | Self::Doh { local, .. }
            | Self::Quic { local, .. } => *local,
        }
    }

    fn dispatch_destination(&self) -> Option<Destination> {
        match self {
            Self::Udp { address, port, .. } => Some(Destination {
                Network: Network::UDP,
                Address: address.clone(),
                Port: *port,
            }),
            Self::Tcp { address, port, .. } => Some(Destination {
                Network: Network::TCP,
                Address: address.clone(),
                Port: *port,
            }),
            Self::Doh { address, port, .. } => Some(Destination {
                Network: Network::TCP,
                Address: address.clone(),
                Port: *port,
            }),
            Self::Quic { address, port, .. } => Some(Destination {
                Network: Network::UDP,
                Address: address.clone(),
                Port: *port,
            }),
        }
    }

    fn protocol_for_dispatch(&self) -> &'static str {
        match self {
            Self::Udp { .. } => "",
            Self::Tcp { .. } => "dns",
            Self::Doh { .. } => "https",
            Self::Quic { .. } => "quic",
        }
    }

    fn skip_dns_dispatch(&self) -> bool {
        !matches!(self, Self::Udp { .. })
    }

    fn access_target(&self) -> String {
        match self {
            Self::Doh { public_url, .. } => public_url.clone(),
            Self::Udp { address, port, .. } => {
                format!("udp:{}:{}", address.host(), port)
            }
            Self::Tcp { address, port, .. } => {
                format!("tcp:{}:{}", address.host(), port)
            }
            Self::Quic { address, port, .. } => {
                format!("udp:{}:{}", address.host(), port)
            }
        }
    }

    fn record_access(&self, dispatcher_used: bool) {
        let should_log = match self {
            Self::Doh { .. } | Self::Quic { .. } => true,
            Self::Udp { local, .. } | Self::Tcp { local, .. } => !*local,
        };
        if !should_log {
            return;
        }
        let detour = if self.local() || !dispatcher_used {
            "local".to_owned()
        } else {
            String::new()
        };
        RecordAccess(AccessMessage {
            From: "DNS".into(),
            To: self.access_target(),
            Status: AccessStatus::Accepted,
            Reason: String::new(),
            Email: String::new(),
            Detour: detour,
        });
    }

    fn dispatch_context(&self, tag: &str, destination: &Destination) -> SessionContext {
        let source = match destination.Address {
            Address::IPv6(_) => SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), 0),
            _ => SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 0),
        };
        let mut ctx = SessionContext::new(tag, source, destination.clone());
        ctx.inbound_protocol.clear();
        let protocol = self.protocol_for_dispatch();
        if !protocol.is_empty() {
            ctx.attrs
                .insert(router_lua::PROTOCOL_ATTR.into(), protocol.into());
        }
        if self.skip_dns_dispatch() {
            ctx.attrs
                .insert(router_lua::SKIP_DNS_RESOLVE_ATTR.into(), "1".into());
        }
        ctx
    }

    fn exchange<'a>(
        &'a self,
        mut query: Message,
        dispatcher: Option<&'a Arc<dyn Dispatcher>>,
        tag: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Message>> + Send + 'a>> {
        Box::pin(async move {
            let dispatch = dispatcher.filter(|_| !self.local());
            self.record_access(dispatch.is_some());
            match self {
                Self::Udp { host, port, .. } => {
                    if let Some(dispatcher) = dispatch {
                        let destination = self.dispatch_destination().expect("UDP destination");
                        udp_exchange_dispatched(
                            dispatcher,
                            self.dispatch_context(tag, &destination),
                            destination,
                            &mut query,
                        )
                        .await
                    } else {
                        udp_exchange_direct(host, *port, &mut query).await
                    }
                }
                Self::Tcp { host, port, .. } => {
                    if let Some(dispatcher) = dispatch {
                        let destination = self.dispatch_destination().expect("TCP destination");
                        let (client, server) = tokio::io::duplex(64 * 1024);
                        let ctx = self.dispatch_context(tag, &destination);
                        let dispatcher = Arc::clone(dispatcher);
                        let task = AbortOnDrop(tokio::spawn(async move {
                            let server_stream: BoxedStream = Box::new(server);
                            let _ = dispatcher.dispatch_tcp(ctx, server_stream).await;
                        }));
                        let mut stream: BoxedStream = Box::new(client);
                        let result = tcp_exchange_stream(&mut stream, &query).await;
                        drop(task);
                        result
                    } else {
                        let mut stream = TcpStream::connect((host.as_str(), *port)).await?;
                        tcp_exchange_stream(&mut stream, &query).await
                    }
                }
                Self::Doh {
                    client, url, h2c, ..
                } => {
                    if let Some(dispatcher) = dispatch {
                        let destination = self.dispatch_destination().expect("DoH destination");
                        doh_exchange_dispatched(
                            dispatcher,
                            self.dispatch_context(tag, &destination),
                            url,
                            *h2c,
                            &query,
                        )
                        .await
                    } else {
                        doh_exchange_direct(client, url, &query).await
                    }
                }
                Self::Quic {
                    host,
                    port,
                    server_name,
                    tls,
                    ..
                } => {
                    if let Some(dispatcher) = dispatch {
                        let destination = self.dispatch_destination().expect("QUIC destination");
                        quic_exchange_dispatched(
                            dispatcher,
                            self.dispatch_context(tag, &destination),
                            destination,
                            &query,
                            server_name,
                            tls,
                        )
                        .await
                    } else {
                        quic_exchange_direct(host, *port, server_name, tls, &query).await
                    }
                }
            }
        })
    }
}

async fn tcp_exchange_stream<S>(stream: &mut S, query: &Message) -> Result<Message>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let bytes = query.to_vec().map_err(dns_error)?;
    stream
        .write_u16(u16::try_from(bytes.len()).map_err(dns_error)?)
        .await?;
    stream.write_all(&bytes).await?;
    stream.flush().await?;
    let length = stream.read_u16().await?;
    let mut response = vec![0u8; usize::from(length)];
    stream.read_exact(&mut response).await?;
    decode_reply(&response, query)
}

async fn udp_exchange_direct(host: &str, port: u16, query: &mut Message) -> Result<Message> {
    let addr = lookup_host((host, port))
        .await?
        .next()
        .ok_or_else(|| dns_error("unknown DNS upstream"))?;
    let socket = UdpSocket::bind(if addr.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    })
    .await?;
    socket.connect(addr).await?;
    let mut bytes = vec![0; MAX_MESSAGE];
    socket.send(&query.to_vec().map_err(dns_error)?).await?;
    loop {
        let n = socket.recv(&mut bytes).await?;
        let Ok(reply) = decode_reply(&bytes[..n], query) else {
            continue;
        };
        if !reply.truncated() || query.extensions().is_some() {
            return Ok(reply);
        }
        // Xray retries a truncated classic query once with EDNS0.
        query.set_id(rand::random()).set_edns(edns(None, 0));
        socket.send(&query.to_vec().map_err(dns_error)?).await?;
    }
}

async fn udp_exchange_dispatched(
    dispatcher: &Arc<dyn Dispatcher>,
    ctx: SessionContext,
    destination: Destination,
    query: &mut Message,
) -> Result<Message> {
    let (client_tx, server_rx) = tokio::sync::mpsc::channel(16);
    let (server_tx, client_rx) = tokio::sync::mpsc::channel(16);
    let mut client = xray_common::PacketPipe {
        tx: client_tx,
        rx: client_rx,
    };
    let server = xray_common::PacketPipe {
        tx: server_tx,
        rx: server_rx,
    };
    let dispatcher = Arc::clone(dispatcher);
    let task = AbortOnDrop(tokio::spawn(async move {
        let _ = dispatcher.dispatch_udp(ctx, Box::new(server)).await;
    }));
    let result = (async {
        let payload = Bytes::copy_from_slice(&query.to_vec().map_err(dns_error)?);
        client
            .write_packet(UdpPacket {
                payload,
                source: None,
                destination: destination.clone(),
            })
            .await?;
        loop {
            let packet = client.read_packet().await?;
            let Ok(reply) = decode_reply(&packet.payload, query) else {
                continue;
            };
            if !reply.truncated() || query.extensions().is_some() {
                return Ok(reply);
            }
            query.set_id(rand::random()).set_edns(edns(None, 0));
            let payload = Bytes::copy_from_slice(&query.to_vec().map_err(dns_error)?);
            client
                .write_packet(UdpPacket {
                    payload,
                    source: None,
                    destination: destination.clone(),
                })
                .await?;
        }
    })
    .await;
    drop(task);
    result
}

fn doh_padding() -> String {
    rand::thread_rng()
        .sample_iter(Alphanumeric)
        .take(rand::thread_rng().gen_range(100..1000))
        .map(char::from)
        .collect()
}

async fn doh_exchange_direct(
    client: &reqwest::Client,
    url: &Url,
    query: &Message,
) -> Result<Message> {
    let mut response = client
        .post(url.clone())
        .header("accept", "application/dns-message")
        .header("content-type", "application/dns-message")
        .header("x-padding", doh_padding())
        .body(query.to_vec().map_err(dns_error)?)
        .send()
        .await
        .map_err(dns_error)?;
    if response.status() != reqwest::StatusCode::OK {
        return Err(dns_error(format!("DoH status {}", response.status())));
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(dns_error)? {
        if bytes.len() + chunk.len() > MAX_MESSAGE {
            return Err(dns_error("oversized DoH response"));
        }
        bytes.extend_from_slice(&chunk);
    }
    decode_reply(&bytes, query)
}

async fn doh_exchange_dispatched(
    dispatcher: &Arc<dyn Dispatcher>,
    ctx: SessionContext,
    url: &Url,
    h2c: bool,
    query: &Message,
) -> Result<Message> {
    let (client, server) = tokio::io::duplex(64 * 1024);
    let dispatcher = Arc::clone(dispatcher);
    let task = AbortOnDrop(tokio::spawn(async move {
        let server_stream: BoxedStream = Box::new(server);
        let _ = dispatcher.dispatch_tcp(ctx, server_stream).await;
    }));
    let stream: BoxedStream = Box::new(client);
    let result = (async {
        let stream = if h2c {
            stream
        } else {
            let host = url
                .host_str()
                .unwrap_or_default()
                .trim_matches(['[', ']'])
                .to_owned();
            let tls = xray_config::TLSConfig {
                ALPN: vec!["h2".into()],
                ..Default::default()
            };
            xray_transport::tls::UClient(stream, &host, &tls, false).await?
        };
        let (mut sender, connection) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
                .await
                .map_err(dns_error)?;
        let driver = AbortOnDrop(tokio::spawn(async move {
            let _ = connection.await;
        }));
        let host = url.host_str().unwrap_or_default();
        let authority = match url.port() {
            Some(port) => format!("{host}:{port}"),
            None => host.to_owned(),
        };
        let scheme = if h2c { "http" } else { "https" };
        let path = match url.query() {
            Some(query) => format!("{}?{query}", url.path()),
            None => url.path().to_owned(),
        };
        let uri: hyper::Uri = format!("{scheme}://{authority}{path}")
            .parse()
            .map_err(dns_error)?;
        let request = Request::builder()
            .method("POST")
            .uri(uri)
            .header("accept", "application/dns-message")
            .header("content-type", "application/dns-message")
            .header("x-padding", doh_padding())
            .body(Full::new(Bytes::from(query.to_vec().map_err(dns_error)?)))
            .map_err(dns_error)?;
        let response = sender.send_request(request).await.map_err(dns_error)?;
        let status = response.status();
        let bytes = response
            .into_body()
            .collect()
            .await
            .map_err(dns_error)?
            .to_bytes();
        drop(driver);
        if status != hyper::StatusCode::OK {
            return Err(dns_error(format!("DoH status {status}")));
        }
        if bytes.len() > MAX_MESSAGE {
            return Err(dns_error("oversized DoH response"));
        }
        decode_reply(&bytes, query)
    })
    .await;
    drop(task);
    result
}

fn quic_client_config(tls: &Arc<rustls::ClientConfig>) -> Result<quinn::ClientConfig> {
    let crypto =
        quinn::crypto::rustls::QuicClientConfig::try_from(Arc::clone(tls)).map_err(dns_error)?;
    let mut config = quinn::ClientConfig::new(Arc::new(crypto));
    let mut transport = quinn::TransportConfig::default();
    transport.max_idle_timeout(Some(
        Duration::from_secs(8)
            .try_into()
            .map_err(|error| dns_error(format!("{error:?}")))?,
    ));
    config.transport_config(Arc::new(transport));
    Ok(config)
}

async fn doq_query(connection: quinn::Connection, query: &Message) -> Result<Message> {
    let (mut send, mut recv) = connection.open_bi().await.map_err(dns_error)?;
    let bytes = query.to_vec().map_err(dns_error)?;
    let length = u16::try_from(bytes.len()).map_err(dns_error)?;
    send.write_all(&length.to_be_bytes())
        .await
        .map_err(dns_error)?;
    send.write_all(&bytes).await.map_err(dns_error)?;
    send.finish().map_err(dns_error)?;
    let mut length = [0u8; 2];
    recv.read_exact(&mut length).await.map_err(dns_error)?;
    let mut response = vec![0u8; usize::from(u16::from_be_bytes(length))];
    if !response.is_empty() {
        recv.read_exact(&mut response).await.map_err(dns_error)?;
    }
    connection.close(0u32.into(), b"");
    decode_reply(&response, query)
}

async fn quic_exchange_direct(
    host: &str,
    port: u16,
    server_name: &str,
    tls: &Arc<rustls::ClientConfig>,
    query: &Message,
) -> Result<Message> {
    let remote = lookup_host((host, port))
        .await?
        .next()
        .ok_or_else(|| dns_error("unknown DNS upstream"))?;
    let local = if remote.is_ipv4() {
        SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), 0)
    };
    let mut endpoint = quinn::Endpoint::client(local)?;
    endpoint.set_default_client_config(quic_client_config(tls)?);
    let connection = endpoint
        .connect(remote, server_name)
        .map_err(dns_error)?
        .await
        .map_err(dns_error)?;
    doq_query(connection, query).await
}

async fn quic_exchange_dispatched(
    dispatcher: &Arc<dyn Dispatcher>,
    ctx: SessionContext,
    destination: Destination,
    query: &Message,
    server_name: &str,
    tls: &Arc<rustls::ClientConfig>,
) -> Result<Message> {
    let port = destination.Port;
    let remote = match &destination.Address {
        Address::IPv4(ip) => SocketAddr::new(IpAddr::V4(*ip), port),
        Address::IPv6(ip) => SocketAddr::new(IpAddr::V6(*ip), port),
        Address::Domain(_) => SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), port),
    };
    let local = match &destination.Address {
        Address::IPv6(_) => SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), 0),
        _ => SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 0),
    };
    let (client_tx, server_rx) = tokio::sync::mpsc::channel(256);
    let (server_tx, client_rx) = tokio::sync::mpsc::channel(256);
    let socket = Arc::new(DispatchedUdpSocket {
        tx: client_tx,
        rx: Mutex::new(client_rx),
        local,
        remote,
        destination: destination.clone(),
    });
    let server = xray_common::PacketPipe {
        tx: server_tx,
        rx: server_rx,
    };
    let dispatcher = Arc::clone(dispatcher);
    let task = AbortOnDrop(tokio::spawn(async move {
        let _ = dispatcher.dispatch_udp(ctx, Box::new(server)).await;
    }));
    let result = (async {
        let runtime =
            quinn::default_runtime().ok_or_else(|| dns_error("no async runtime for QUIC"))?;
        let endpoint = quinn::Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            None,
            socket,
            runtime,
        )?;
        let connection = endpoint
            .connect_with(quic_client_config(tls)?, remote, server_name)
            .map_err(dns_error)?
            .await
            .map_err(dns_error)?;
        doq_query(connection, query).await
    })
    .await;
    drop(task);
    result
}

#[derive(Debug)]
struct DispatchedUdpSocket {
    tx: tokio::sync::mpsc::Sender<UdpPacket>,
    rx: Mutex<tokio::sync::mpsc::Receiver<UdpPacket>>,
    local: SocketAddr,
    remote: SocketAddr,
    destination: Destination,
}

#[derive(Debug)]
struct AlwaysWritable;

impl quinn::UdpPoller for AlwaysWritable {
    fn poll_writable(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl quinn::AsyncUdpSocket for DispatchedUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn quinn::UdpPoller>> {
        Box::pin(AlwaysWritable)
    }

    fn try_send(&self, transmit: &quinn::udp::Transmit<'_>) -> io::Result<()> {
        let packet = UdpPacket {
            payload: Bytes::copy_from_slice(transmit.contents),
            source: Some(self.local),
            destination: self.destination.clone(),
        };
        match self.tx.try_send(packet) {
            Ok(()) => Ok(()),
            Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "DNS UDP queue is full",
            )),
            Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "DNS UDP channel is closed",
            )),
        }
    }

    fn poll_recv(
        &self,
        cx: &mut TaskContext<'_>,
        bufs: &mut [io::IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let mut rx = self.rx.lock().expect("DNS UDP receive lock");
        match rx.poll_recv(cx) {
            Poll::Ready(Some(packet)) => {
                if bufs.is_empty() || meta.is_empty() {
                    return Poll::Ready(Ok(0));
                }
                let len = packet.payload.len().min(bufs[0].len());
                bufs[0][..len].copy_from_slice(&packet.payload[..len]);
                meta[0].addr = self.remote;
                meta[0].len = len;
                meta[0].stride = len;
                meta[0].ecn = None;
                meta[0].dst_ip = None;
                Poll::Ready(Ok(1))
            }
            Poll::Ready(None) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "DNS UDP channel is closed",
            ))),
            Poll::Pending => Poll::Pending,
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local)
    }
}

fn decode_reply(data: &[u8], request: &Message) -> Result<Message> {
    let message = Message::from_vec(data).map_err(dns_error)?;
    if message.id() != request.id()
        || message.message_type() != MessageType::Response
        || message.op_code() != OpCode::Query
        || message.queries() != request.queries()
    {
        return Err(dns_error("DNS response does not match request"));
    }
    Ok(message)
}

struct Upstream {
    transport: Transport,
    name: String,
    client_ip: Option<IpAddr>,
    timeout: Duration,
}

impl Upstream {
    fn fetch<'a>(
        &'a self,
        name: &'a Name,
        kind: RecordType,
        dispatcher: Option<&'a Arc<dyn Dispatcher>>,
        tag: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Answer>> + Send + 'a>> {
        Box::pin(async move {
            let doh = matches!(self.transport, Transport::Doh { .. });
            let mut query = Message::new();
            query
                .set_id(if doh { 0 } else { rand::random() })
                .set_recursion_desired(true)
                .add_query(Query::query(name.clone(), kind));
            if doh || self.client_ip.is_some() {
                let padding = if doh {
                    rand::thread_rng().gen_range(100..300)
                } else {
                    0
                };
                query.set_edns(edns(self.client_ip, padding));
            }
            if matches!(self.transport, Transport::Doh { .. }) {
                let fqdn_name = name.to_ascii().to_ascii_lowercase();
                if let Some(host) = self.name.strip_prefix("DOH//")
                    && fqdn_name == format!("{host}.")
                {
                    return Err(dns_error(
                        "tries to resolve itself! Use IP or set \"hosts\" instead",
                    ));
                }
            }
            let reply = timeout(
                self.timeout,
                self.transport.exchange(query, dispatcher, tag),
            )
            .await
            .map_err(|_| XrayError::Timeout)??;
            Ok(Answer::from_message(&reply, kind))
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CacheStatus {
    Hit,
    Stale,
    Miss,
}

impl CacheStatus {
    fn log_status(self) -> DNSStatus {
        match self {
            Self::Hit => DNSStatus::CacheHit,
            Self::Stale => DNSStatus::CacheOptimiste,
            Self::Miss => DNSStatus::Queried,
        }
    }
}

fn record_dns_log(
    server: &str,
    domain: &str,
    answer: &Answer,
    status: DNSStatus,
    elapsed: Duration,
) {
    RecordDNS(DNSLog {
        Server: server.to_owned(),
        Domain: domain.to_owned(),
        Result: answer.ips.clone(),
        Status: status,
        Elapsed: Some(elapsed),
        Error: answer.error_message(),
    });
}

fn fqdn(domain: &str) -> String {
    if domain.ends_with('.') {
        domain.to_owned()
    } else {
        format!("{domain}.")
    }
}

// Per-server, per-family keys prevent cached answers crossing policy boundaries.
// A refresh lock covers one question only, never the entire cache.
#[derive(Default)]
struct Slot {
    answer: Mutex<Option<(Instant, Answer)>>,
    refresh: Arc<AsyncMutex<()>>,
}

impl Slot {
    fn get(&self, serve_stale: bool, grace: u32) -> Option<(Answer, bool)> {
        let entry = self.answer.lock().expect("DNS entry lock poisoned");
        let (when, answer) = entry.as_ref()?;
        let elapsed = when.elapsed().as_secs();
        let stale = elapsed >= u64::from(answer.ttl);
        if stale
            && (!serve_stale || (grace != 0 && elapsed >= u64::from(answer.ttl) + u64::from(grace)))
        {
            return None;
        }
        let mut result = answer.clone();
        result.ttl = if stale {
            1
        } else {
            answer.ttl - elapsed as u32
        };
        Some((result, stale))
    }

    async fn update(
        &self,
        server: &Upstream,
        name: &Name,
        kind: RecordType,
        dispatcher: Option<&Arc<dyn Dispatcher>>,
        tag: &str,
    ) -> Result<Answer> {
        let answer = server.fetch(name, kind, dispatcher, tag).await?;
        *self.answer.lock().expect("DNS entry lock poisoned") =
            Some((Instant::now(), answer.clone()));
        Ok(answer)
    }
}

struct Cache {
    slots: [Mutex<LruCache<Name, Arc<Slot>>>; 2],
    serve_stale: bool,
    grace: u32,
    cancel: CancellationToken,
}

impl Cache {
    fn new(serve_stale: bool, grace: u32) -> Self {
        Self {
            slots: std::array::from_fn(|_| {
                Mutex::new(LruCache::new(
                    NonZeroUsize::new(if cfg!(feature = "low-mem") { 256 } else { 8192 })
                        .expect("nonzero capacity"),
                ))
            }),
            serve_stale,
            grace,
            cancel: CancellationToken::new(),
        }
    }

    async fn query(
        &self,
        server: &Arc<Upstream>,
        name: &Name,
        kind: RecordType,
        dispatcher: Option<&Arc<dyn Dispatcher>>,
        tag: &str,
    ) -> Result<(Answer, CacheStatus, Duration)> {
        let slot = {
            let mut slots = self.slots[usize::from(kind == RecordType::AAAA)]
                .lock()
                .expect("DNS cache lock poisoned");
            if let Some(slot) = slots.get(name) {
                Arc::clone(slot)
            } else {
                let slot = Arc::new(Slot::default());
                slots.put(name.clone(), Arc::clone(&slot));
                slot
            }
        };
        if let Some((answer, stale)) = slot.get(self.serve_stale, self.grace) {
            if stale && let Ok(guard) = Arc::clone(&slot.refresh).try_lock_owned() {
                let name = name.clone();
                let log_name = fqdn(&name.to_ascii());
                let server = Arc::clone(server);
                let server_name = server.name.clone();
                let dispatcher = dispatcher.cloned();
                let tag = tag.to_owned();
                let cancel = self.cancel.clone();
                tokio::spawn(async move {
                    let _guard = guard;
                    tokio::select! {
                        _ = cancel.cancelled() => (),
                        answer = Box::pin(slot.update(&server, &name, kind, dispatcher.as_ref(), &tag)) => {
                            if let Ok(answer) = answer {
                                record_dns_log(
                                    &server_name,
                                    &log_name,
                                    &answer,
                                    DNSStatus::Queried,
                                    Duration::ZERO,
                                );
                            }
                        }
                    }
                });
            }
            return Ok((
                answer,
                if stale {
                    CacheStatus::Stale
                } else {
                    CacheStatus::Hit
                },
                Duration::ZERO,
            ));
        }
        let _guard = slot.refresh.lock().await;
        if let Some((answer, _)) = slot.get(false, 0) {
            return Ok((answer, CacheStatus::Hit, Duration::ZERO));
        }
        let started = Instant::now();
        let answer = slot.update(server, name, kind, dispatcher, tag).await?;
        Ok((answer, CacheStatus::Miss, started.elapsed()))
    }
}

impl Drop for Cache {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

async fn fetch_record(
    server: &Arc<Upstream>,
    name: &Name,
    kind: RecordType,
    cache: Option<&Cache>,
    dispatcher: Option<&Arc<dyn Dispatcher>>,
    tag: &str,
) -> Result<(Answer, CacheStatus, Duration)> {
    if let Some(cache) = cache {
        cache.query(server, name, kind, dispatcher, tag).await
    } else {
        let started = Instant::now();
        let answer = server.fetch(name, kind, dispatcher, tag).await?;
        Ok((answer, CacheStatus::Miss, started.elapsed()))
    }
}

enum Resolver {
    Local,
    Fake(Arc<HolderMulti>),
    Network {
        server: Arc<Upstream>,
        cache: Option<Box<Cache>>,
    },
}

fn record_dns_failure(server: &str, domain: &str, error: &str, elapsed: Duration) {
    RecordDNS(DNSLog {
        Server: server.to_owned(),
        Domain: domain.to_owned(),
        Result: Vec::new(),
        Status: DNSStatus::Queried,
        Elapsed: Some(elapsed),
        Error: Some(error.to_owned()),
    });
}

impl Resolver {
    async fn query(
        &self,
        domain: &str,
        families: Families,
        limit: Duration,
        allow_fake: bool,
        dispatcher: Option<&Arc<dyn Dispatcher>>,
        tag: &str,
    ) -> Result<Answer> {
        match self {
            Self::Fake(fake) => {
                if !allow_fake {
                    return Err(dns_error("empty response"));
                }
                Ok(Answer::new(
                    fake.GetFakeIPForDomain3(domain, families.v4, families.v6),
                    1,
                ))
            }
            Self::Local => {
                let started = Instant::now();
                let addresses = timeout(limit, lookup_host((domain, 0)))
                    .await
                    .map_err(|_| XrayError::Timeout)??;
                let mut ips = Vec::new();
                for addr in addresses {
                    let ip = addr.ip().to_canonical();
                    if families.accepts(ip) && !ips.contains(&ip) {
                        ips.push(ip);
                    }
                }
                let answer = Answer::new(ips, DEFAULT_TTL);
                if !answer.ips.is_empty() {
                    RecordDNS(DNSLog {
                        Server: "localhost".into(),
                        Domain: domain.to_owned(),
                        Result: answer.ips.clone(),
                        Status: DNSStatus::Queried,
                        Elapsed: Some(started.elapsed()),
                        Error: None,
                    });
                }
                Ok(answer)
            }
            Self::Network { server, cache } => {
                let name =
                    Name::from_labels(domain.split('.').map(str::as_bytes)).map_err(dns_error)?;
                let fqdn_domain = fqdn(domain);
                let started = Instant::now();
                if !families.v6 {
                    return match fetch_record(
                        server,
                        &name,
                        RecordType::A,
                        cache.as_deref(),
                        dispatcher,
                        tag,
                    )
                    .await
                    {
                        Ok((answer, status, elapsed)) => {
                            record_dns_log(
                                &server.name,
                                &fqdn_domain,
                                &answer,
                                status.log_status(),
                                elapsed,
                            );
                            Ok(answer)
                        }
                        Err(error) => {
                            record_dns_failure(
                                &server.name,
                                &fqdn_domain,
                                &error.to_string(),
                                started.elapsed(),
                            );
                            Err(error)
                        }
                    };
                }
                if !families.v4 {
                    return match fetch_record(
                        server,
                        &name,
                        RecordType::AAAA,
                        cache.as_deref(),
                        dispatcher,
                        tag,
                    )
                    .await
                    {
                        Ok((answer, status, elapsed)) => {
                            record_dns_log(
                                &server.name,
                                &fqdn_domain,
                                &answer,
                                status.log_status(),
                                elapsed,
                            );
                            Ok(answer)
                        }
                        Err(error) => {
                            record_dns_failure(
                                &server.name,
                                &fqdn_domain,
                                &error.to_string(),
                                started.elapsed(),
                            );
                            Err(error)
                        }
                    };
                }
                let (v4, v6) = tokio::join!(
                    fetch_record(
                        server,
                        &name,
                        RecordType::A,
                        cache.as_deref(),
                        dispatcher,
                        tag,
                    ),
                    fetch_record(
                        server,
                        &name,
                        RecordType::AAAA,
                        cache.as_deref(),
                        dispatcher,
                        tag,
                    ),
                );
                match (v4, v6) {
                    (Ok((a, sa, ea)), Ok((b, sb, eb))) => {
                        let status = if sa == CacheStatus::Hit && sb == CacheStatus::Hit {
                            CacheStatus::Hit
                        } else if sa == CacheStatus::Stale || sb == CacheStatus::Stale {
                            CacheStatus::Stale
                        } else {
                            CacheStatus::Miss
                        };
                        let merged = a.merge(b);
                        record_dns_log(
                            &server.name,
                            &fqdn_domain,
                            &merged,
                            status.log_status(),
                            ea.max(eb),
                        );
                        Ok(merged)
                    }
                    (Ok((a, sa, ea)), Err(error)) => {
                        if a.ips.is_empty() {
                            record_dns_failure(
                                &server.name,
                                &fqdn_domain,
                                &error.to_string(),
                                started.elapsed(),
                            );
                            Err(error)
                        } else {
                            record_dns_log(&server.name, &fqdn_domain, &a, sa.log_status(), ea);
                            Ok(a)
                        }
                    }
                    (Err(error), Ok((b, sb, eb))) => {
                        if b.ips.is_empty() {
                            record_dns_failure(
                                &server.name,
                                &fqdn_domain,
                                &error.to_string(),
                                started.elapsed(),
                            );
                            Err(error)
                        } else {
                            record_dns_log(&server.name, &fqdn_domain, &b, sb.log_status(), eb);
                            Ok(b)
                        }
                    }
                    (Err(error), Err(_)) => {
                        record_dns_failure(
                            &server.name,
                            &fqdn_domain,
                            &error.to_string(),
                            started.elapsed(),
                        );
                        Err(error)
                    }
                }
            }
        }
    }
}

pub(crate) struct Server {
    #[cfg(feature = "lua")]
    id: String,
    tag: String,
    resolver: Resolver,
    family_policy: FamilyPolicy,
    domains: DomainMatcher,
    filters: Vec<IpFilter>,
    timeout: Duration,
    skip_fallback: bool,
    final_query: bool,
    policy: usize,
}

impl Server {
    fn new(
        ns: &NameServerConfig,
        cfg: &DNSConfig,
        geo: &GeoDataLoader,
        hosts: &Hosts,
        fake: Option<&Arc<HolderMulti>>,
        policy: usize,
    ) -> Result<Self> {
        let family_policy = FamilyPolicy::build(ns, cfg)?;
        let timeout = Duration::from_millis(if ns.TimeoutMs == 0 {
            4000
        } else {
            ns.TimeoutMs
        });
        let tag = if !ns.Tag.is_empty() {
            ns.Tag.clone()
        } else if !cfg.Tag.is_empty() {
            cfg.Tag.clone()
        } else {
            format!("xray.system.{}", uuid::Uuid::new_v4())
        };
        let mut rules: Vec<&str> = ns.Domains.iter().map(String::as_str).collect();
        let resolver = if ns.Address.eq_ignore_ascii_case("localhost") {
            rules.extend(LOCAL_RULES);
            Resolver::Local
        } else if ns.Address.eq_ignore_ascii_case("fakedns") {
            Resolver::Fake(
                fake.cloned()
                    .ok_or_else(|| XrayError::Config("fakedns requires a FakeDNS engine".into()))?,
            )
        } else {
            let (transport, name) = Transport::new(ns, hosts)?;
            let server = Arc::new(Upstream {
                transport,
                name,
                client_ip: ns.ClientIP.or(cfg.ClientIP),
                timeout,
            });
            let cache = (!ns.DisableCache.unwrap_or(cfg.DisableCache)).then(|| {
                Box::new(Cache::new(
                    ns.ServeStale.unwrap_or(cfg.ServeStale),
                    ns.ServeExpiredTTL.unwrap_or(cfg.ServeExpiredTTL),
                ))
            });
            Resolver::Network { server, cache }
        };
        let domains = if rules.is_empty() {
            DomainMatcher::default()
        } else {
            geo.compile_domains(&rules, Domain_Type::Domain_Substr)?
        };
        let mut filters: Vec<_> = [
            IpFilter::compile(geo, &ns.ExpectedIPs, false)?,
            IpFilter::compile(geo, &ns.UnexpectedIPs, true)?,
        ]
        .into_iter()
        .flatten()
        .collect();
        filters.sort_by_key(|filter| filter.prefer);
        Ok(Self {
            #[cfg(feature = "lua")]
            id: ns.ID.clone(),
            tag,
            resolver,
            family_policy,
            domains,
            filters,
            timeout,
            skip_fallback: ns.SkipFallback,
            final_query: ns.FinalQuery,
            policy,
        })
    }

    async fn query(
        &self,
        domain: &str,
        families: Families,
        allow_fake: bool,
        dispatcher: Option<&Arc<dyn Dispatcher>>,
    ) -> Result<Answer> {
        if matches!(self.resolver, Resolver::Fake(_)) && !allow_fake {
            return Err(dns_error("empty response"));
        }
        let families = self.family_policy.restrict(families);
        if families.empty() {
            return Err(dns_error("empty response"));
        }
        let mut answer = self
            .resolver
            .query(
                domain,
                families,
                self.timeout,
                allow_fake,
                dispatcher,
                &self.tag,
            )
            .await?;
        for filter in &self.filters {
            filter.apply(&mut answer.ips);
        }
        Ok(answer)
    }

    fn lookup<'a>(
        &'a self,
        domain: &'a str,
        families: Families,
        allow_fake: bool,
        dispatcher: Option<&'a Arc<dyn Dispatcher>>,
    ) -> Pin<Box<dyn Future<Output = Answer> + Send + 'a>> {
        Box::pin(async move {
            match self.query(domain, families, allow_fake, dispatcher).await {
                Ok(answer) => answer,
                Err(error) => {
                    tracing::debug!(%error, "DNS upstream query failed");
                    Answer::negative(ResponseCode::ServFail)
                }
            }
        })
    }

    #[cfg(feature = "lua")]
    async fn query_ip(
        &self,
        domain: &str,
        ipv4: bool,
        ipv6: bool,
        fake: bool,
        dispatcher: Option<&Arc<dyn Dispatcher>>,
    ) -> Result<(Vec<IpAddr>, u32)> {
        let answer = self
            .query(domain, Families { v4: ipv4, v6: ipv6 }, fake, dispatcher)
            .await?;
        if !answer.ips.is_empty() {
            return Ok((answer.ips, answer.ttl));
        }
        if let Some(error) = answer.error {
            return Err(dns_error(error));
        }
        if answer.code == ResponseCode::NoError {
            Err(dns_error("empty response"))
        } else {
            Err(dns_error(format!("rcode: {}", u16::from(answer.code))))
        }
    }
}

#[derive(Debug, Hash, Eq, PartialEq)]
struct Policy {
    client_ip: Option<IpAddr>,
    skip_fallback: bool,
    strategy: String,
    tag: String,
    rules: [Vec<String>; 3],
}

impl From<&NameServerConfig> for Policy {
    fn from(ns: &NameServerConfig) -> Self {
        let rules = [&ns.Domains, &ns.ExpectedIPs, &ns.UnexpectedIPs].map(|list| {
            let mut sorted: Vec<_> = list.iter().map(|s| s.trim().to_ascii_lowercase()).collect();
            sorted.sort_unstable();
            sorted
        });
        Self {
            client_ip: ns.ClientIP,
            skip_fallback: ns.SkipFallback,
            strategy: ns.QueryStrategy.trim().to_ascii_lowercase(),
            tag: ns.Tag.trim().to_ascii_lowercase(),
            rules,
        }
    }
}

/// Resolver shared by routing, direct outbounds, and the DNS proxy.
type DispatcherSlot = Arc<RwLock<Option<Arc<dyn Dispatcher>>>>;

#[cfg(feature = "lua")]
struct DnsScript {
    pool: xray_common::lua::Pool,
}

#[cfg(feature = "lua")]
impl DnsScript {
    fn new(
        source: &str,
        servers: Vec<Arc<Server>>,
        geodata: Arc<GeoDataLoader>,
        dispatcher: DispatcherSlot,
    ) -> Result<Self> {
        let program = router_lua::load_script(source)
            .and_then(|code| {
                let name = if source.ends_with(".lua") {
                    source
                } else {
                    "DNS script"
                };
                xray_common::lua::Program::Compile(name, code)
            })
            .map_err(|error| XrayError::Config(format!("failed to prepare DNS script: {error}")))?;
        let script_geodata = Arc::clone(&geodata);
        let script_dispatcher = Arc::clone(&dispatcher);
        let pool = xray_common::lua::Pool::New(program, move |lua| {
            xray_config::geodata_lua::RegisterLua(lua, Arc::clone(&script_geodata))?;
            xray_common::log_lua::RegisterLua(lua)?;
            let entries = lua_server_entries(&servers, &script_dispatcher);
            dns_lua::register_module(lua, Some(entries), None)
        })
        .map_err(|error| XrayError::Config(format!("failed to initialize DNS script: {error}")))?;
        pool.WithState(dns_lua::validate_handle_dns_query)
            .map_err(|error| {
                XrayError::Config(format!("failed to initialize DNS script: {error}"))
            })?;
        xray_common::log::RecordGeneral(
            xray_common::log::Severity::Info,
            None,
            "app/dns",
            "DNS script initialized",
        );
        Ok(Self { pool })
    }

    async fn query(
        self: &Arc<Self>,
        domain: &str,
        ipv4: bool,
        ipv6: bool,
        fake: bool,
    ) -> Result<(Vec<IpAddr>, u32)> {
        let script = Arc::clone(self);
        let domain = domain.to_owned();
        router_lua::run_script(move || {
            script
                .pool
                .WithState(|lua| dns_lua::call_handle_dns_query(lua, &domain, ipv4, ipv6, fake))
        })
        .await
    }
}

#[cfg(feature = "lua")]
fn lua_server_entries(
    servers: &[Arc<Server>],
    dispatcher: &DispatcherSlot,
) -> Vec<dns_lua::LuaServerEntry> {
    servers
        .iter()
        .map(|server| {
            let id = server.id.clone();
            let server = Arc::clone(server);
            let slot = Arc::clone(dispatcher);
            let query: dns_lua::LuaQuery = Arc::new(move |domain, ipv4, ipv6, fake| {
                let server = Arc::clone(&server);
                let dispatcher = slot.read().ok().and_then(|slot| slot.clone());
                dns_lua::run_async(async move {
                    server
                        .query_ip(domain, ipv4, ipv6, fake, dispatcher.as_ref())
                        .await
                        .map_err(|error| error.to_string())
                })
            });
            dns_lua::LuaServerEntry { id, query }
        })
        .collect()
}

#[cfg(feature = "lua")]
pub(crate) fn register_router_lua(lua: &mlua::Lua, dns: Option<Arc<DNS>>) -> mlua::Result<()> {
    match dns {
        Some(engine) => {
            let entries = lua_server_entries(&engine.servers, &engine.dispatcher);
            let query_engine = Arc::clone(&engine);
            let query: dns_lua::LuaQuery = Arc::new(move |domain, ipv4, ipv6, fake| {
                let engine = Arc::clone(&query_engine);
                dns_lua::run_async(async move {
                    engine
                        .lookup_option(domain, ipv4, ipv6, fake)
                        .await
                        .map_err(|error| error.to_string())
                })
            });
            dns_lua::register_module(lua, Some(entries), Some(query))
        }
        None => dns_lua::register_module(lua, None, None),
    }
}

#[cfg(feature = "lua")]
fn rcode_from_message(message: &str) -> Option<ResponseCode> {
    let code = message.strip_prefix("rcode: ")?.parse::<u8>().ok()?;
    Some(ResponseCode::from_low(code))
}

/// Resolver shared by routing, direct outbounds, and the DNS proxy.
pub struct DNS {
    hosts: Hosts,
    servers: Vec<Arc<Server>>,
    fake: Option<Arc<HolderMulti>>,
    strategy: Strategy,
    disable_fallback: bool,
    disable_fallback_if_match: bool,
    parallel: bool,
    #[cfg(feature = "lua")]
    script: Option<Arc<DnsScript>>,
    dispatcher: DispatcherSlot,
}

impl DNS {
    /// Compile matchers once and keep each upstream's records separate.
    pub fn New(
        cfg: &DNSConfig,
        fakedns: Option<Arc<HolderMulti>>,
        geodata: Arc<GeoDataLoader>,
    ) -> Result<Self> {
        cfg.validate()?;
        let hosts = Hosts::new(cfg, &geodata)?;
        let mut servers = Vec::with_capacity(cfg.Servers.len().max(1));
        let mut policies = HashMap::new();
        for ns in &cfg.Servers {
            let policy = if cfg.EnableParallelQuery {
                let next = policies.len();
                *policies.entry(Policy::from(ns)).or_insert(next)
            } else {
                0
            };
            servers.push(Arc::new(Server::new(
                ns,
                cfg,
                &geodata,
                &hosts,
                fakedns.as_ref(),
                policy,
            )?));
        }
        if servers.is_empty() {
            let local = NameServerConfig {
                ID: "localhost".into(),
                Address: "localhost".into(),
                ..Default::default()
            };
            servers.push(Arc::new(Server::new(
                &local, cfg, &geodata, &hosts, None, 0,
            )?));
        }
        let dispatcher: DispatcherSlot = Arc::new(RwLock::new(None));
        #[cfg(not(feature = "lua"))]
        if !cfg.Script.is_empty() {
            return Err(XrayError::Unsupported(
                "DNS Lua script disabled in minimal router build".into(),
            ));
        }
        #[cfg(feature = "lua")]
        let script = if cfg.Script.is_empty() {
            None
        } else {
            Some(Arc::new(DnsScript::new(
                &cfg.Script,
                servers.clone(),
                Arc::clone(&geodata),
                Arc::clone(&dispatcher),
            )?))
        };
        Ok(Self {
            hosts,
            servers,
            fake: fakedns,
            strategy: Strategy::parse(&cfg.QueryStrategy),
            disable_fallback: cfg.DisableFallback,
            disable_fallback_if_match: cfg.DisableFallbackIfMatch,
            parallel: cfg.EnableParallelQuery,
            #[cfg(feature = "lua")]
            script,
            dispatcher,
        })
    }

    /// Attach the runtime dispatcher so non-local name servers route through Xray.
    pub fn set_dispatcher(&self, dispatcher: Arc<dyn Dispatcher>) {
        *self.dispatcher.write().expect("DNS dispatcher lock") = Some(dispatcher);
    }

    fn dispatcher(&self) -> Option<Arc<dyn Dispatcher>> {
        self.dispatcher.read().ok().and_then(|slot| slot.clone())
    }

    /// Includes domain-specific localhost resolvers, even if not the default.
    pub fn MayUseSystemResolver(&self) -> bool {
        self.servers
            .iter()
            .any(|s| matches!(s.resolver, Resolver::Local))
    }

    fn select(&self, domain: &str) -> Vec<&Arc<Server>> {
        let domain = lower(domain);
        let mut chosen: Vec<&Arc<Server>> = Vec::with_capacity(self.servers.len());
        for server in &self.servers {
            if server.domains.MatchAny(&domain) {
                chosen.push(server);
                if server.final_query {
                    return chosen;
                }
            }
        }
        if !self.disable_fallback && (!self.disable_fallback_if_match || chosen.is_empty()) {
            let matches = chosen.len();
            for server in &self.servers {
                if !server.skip_fallback
                    && !chosen[..matches]
                        .iter()
                        .any(|chosen| Arc::ptr_eq(chosen, server))
                {
                    chosen.push(server);
                    if server.final_query {
                        break;
                    }
                }
            }
        }
        if chosen.is_empty() {
            chosen.push(&self.servers[0]);
        }
        chosen
    }

    async fn resolve(&self, domain: &str, families: Families, allow_fake: bool) -> Answer {
        let domain = domain.strip_suffix('.').unwrap_or(domain);
        if domain.is_empty() {
            return Answer::negative(ResponseCode::FormErr);
        }
        let families = self.strategy.restrict(families);
        if families.empty() {
            return Answer::negative(ResponseCode::NoError);
        }
        let domain = match self.hosts.lookup(domain, families) {
            HostLookup::Answer(answer) => return answer,
            HostLookup::Upstream(domain) => domain,
        };
        #[cfg(feature = "lua")]
        if let Some(script) = &self.script {
            return match script
                .query(domain, families.v4, families.v6, allow_fake)
                .await
            {
                Ok((ips, ttl)) if !ips.is_empty() => Answer::new(ips, ttl),
                Ok(_) => Answer::failed("empty response".into(), ResponseCode::NoError),
                Err(error) => {
                    let message = error.to_string();
                    let code = rcode_from_message(&message).unwrap_or(ResponseCode::ServFail);
                    Answer::failed(message, code)
                }
            };
        }
        let dispatcher = self.dispatcher();
        let mut servers = self.select(domain);
        if !allow_fake {
            // Routing and outbound dialing must never resolve to the synthetic
            // destination of an intercepted client connection.
            servers.retain(|s| !matches!(s.resolver, Resolver::Fake(_)));
        }
        let mut negative: Option<Answer> = None;
        if self.parallel && servers.len() > 1 {
            let mut queries = FuturesUnordered::new();
            let mut pending = Vec::new();
            for (group, members) in servers.chunk_by(|a, b| a.policy == b.policy).enumerate() {
                pending.push(members.len());
                for server in members {
                    let dispatcher = dispatcher.clone();
                    queries.push(async move {
                        (
                            group,
                            server
                                .lookup(domain, families, allow_fake, dispatcher.as_ref())
                                .await,
                        )
                    });
                }
            }
            let mut winner: Option<(usize, Answer)> = None;
            while let Some((group, answer)) = queries.next().await {
                pending[group] -= 1;
                if answer.ips.is_empty() {
                    negative = Some(match negative {
                        Some(a) => a.merge(answer),
                        None => answer,
                    });
                } else if winner.as_ref().is_none_or(|(best, _)| group < *best) {
                    winner = Some((group, answer));
                }
                if let Some((best, _)) = &winner
                    && pending[..*best].iter().all(|n| *n == 0)
                {
                    break;
                }
            }
            if let Some((_, answer)) = winner {
                return answer;
            }
        } else {
            for server in servers {
                let answer = server
                    .lookup(domain, families, allow_fake, dispatcher.as_ref())
                    .await;
                if !answer.ips.is_empty() {
                    return answer;
                }
                negative = Some(match negative {
                    Some(a) => a.merge(answer),
                    None => answer,
                });
            }
        }
        negative.unwrap_or_else(|| Answer::negative(ResponseCode::NoError))
    }

    pub(crate) async fn lookup_option(
        &self,
        domain: &str,
        ipv4: bool,
        ipv6: bool,
        fake: bool,
    ) -> Result<(Vec<IpAddr>, u32)> {
        let answer = self
            .resolve(domain, Families { v4: ipv4, v6: ipv6 }, fake)
            .await;
        if let Some(error) = &answer.error {
            return Err(dns_error(error.clone()));
        }
        if !answer.ips.is_empty() {
            return Ok((answer.ips, answer.ttl));
        }
        if answer.code == ResponseCode::NoError {
            Err(dns_error("empty response"))
        } else {
            Err(dns_error(format!("rcode: {}", u16::from(answer.code))))
        }
    }
}

#[async_trait]
impl DnsLookup for DNS {
    async fn LookupIP(&self, domain: &str, ipv4: bool, ipv6: bool) -> Result<Vec<IpAddr>> {
        self.lookup_option(domain, ipv4, ipv6, false)
            .await
            .map(|(ips, _)| ips)
    }

    async fn query_raw(&self, packet: &[u8]) -> Result<Vec<u8>> {
        let mut request = Message::from_vec(packet).map_err(dns_error)?;
        if request.message_type() != MessageType::Query
            || request.op_code() != OpCode::Query
            || request.queries().len() != 1
        {
            return Err(dns_error("expected a single DNS question"));
        }
        let question = request.take_queries().pop().expect("one question");
        let kind = question.query_type();
        let mut response = Message::new();
        response
            .set_id(request.id())
            .set_message_type(MessageType::Response)
            .set_recursion_desired(true)
            .set_recursion_available(true)
            .set_authoritative(true);
        if question.query_class() == DNSClass::IN
            && matches!(kind, RecordType::A | RecordType::AAAA)
        {
            let mut domain = String::new();
            for label in question.name().iter() {
                let text = std::str::from_utf8(label).map_err(dns_error)?;
                if text.contains(['.', '\0']) {
                    return Err(dns_error("invalid DNS label"));
                }
                if !domain.is_empty() {
                    domain.push('.');
                }
                domain.push_str(text);
            }
            let answer = self
                .resolve(
                    &domain,
                    Families {
                        v4: kind == RecordType::A,
                        v6: kind == RecordType::AAAA,
                    },
                    true,
                )
                .await;
            response.set_response_code(answer.code);
            for ip in answer.ips {
                let data = match ip {
                    IpAddr::V4(ip) => RData::A(A(ip)),
                    IpAddr::V6(ip) => RData::AAAA(AAAA(ip)),
                };
                response.add_answer(Record::from_rdata(
                    question.name().clone(),
                    answer.ttl,
                    data,
                ));
            }
        }
        response.add_query(question);
        response.to_vec().map_err(dns_error)
    }

    fn reverse_fake_ip(&self, ip: IpAddr) -> Option<String> {
        self.fake.as_ref()?.GetDomainFromFakeDNS(ip)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use tokio::{net::TcpListener, task::JoinHandle};
    use xray_config::{FakeDNSConfig, FakeDNSPoolElementConfig};

    #[derive(Default)]
    struct TestReply {
        code: Option<ResponseCode>,
        records: Vec<(RData, u32)>,
        delay: Duration,
        truncated: bool,
    }

    impl TestReply {
        fn ok(records: Vec<(RData, u32)>) -> Self {
            Self {
                records,
                ..Self::default()
            }
        }

        fn code(code: ResponseCode) -> Self {
            Self {
                code: Some(code),
                ..Self::default()
            }
        }

        fn delayed(mut self, delay: Duration) -> Self {
            self.delay = delay;
            self
        }

        fn truncated(mut self) -> Self {
            self.truncated = true;
            self
        }
    }

    fn a(addr: &str) -> RData {
        RData::A(A(addr.parse::<Ipv4Addr>().unwrap()))
    }

    fn aaaa(addr: &str) -> RData {
        RData::AAAA(AAAA(addr.parse().unwrap()))
    }

    fn finish_reply(request: &Message, reply: TestReply) -> Vec<u8> {
        let mut message = Message::new();
        message
            .set_id(request.id())
            .set_message_type(MessageType::Response)
            .set_op_code(request.op_code())
            .set_recursion_desired(request.recursion_desired())
            .set_recursion_available(true)
            .set_truncated(reply.truncated)
            .set_response_code(reply.code.unwrap_or(ResponseCode::NoError));
        for query in request.queries() {
            message.add_query(query.clone());
        }
        if let Some(query) = request.queries().first() {
            for (data, ttl) in reply.records {
                message.add_answer(Record::from_rdata(query.name().clone(), ttl, data));
            }
        }
        message.to_vec().expect("encode test answer")
    }

    struct MockDns {
        addr: SocketAddr,
        task: JoinHandle<()>,
    }

    impl Drop for MockDns {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    async fn mock_udp<F>(handler: F) -> MockDns
    where
        F: Fn(&Message) -> TestReply + Send + Sync + 'static,
    {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let handler = Arc::new(handler);
        let task = tokio::spawn(async move {
            let mut buffer = vec![0; MAX_MESSAGE];
            loop {
                let Ok((len, peer)) = socket.recv_from(&mut buffer).await else {
                    return;
                };
                let Ok(request) = Message::from_vec(&buffer[..len]) else {
                    continue;
                };
                let reply = handler(&request);
                if !reply.delay.is_zero() {
                    tokio::time::sleep(reply.delay).await;
                }
                let payload = finish_reply(&request, reply);
                let _ = socket.send_to(&payload, peer).await;
            }
        });
        MockDns { addr, task }
    }

    async fn mock_tcp<F>(handler: F) -> MockDns
    where
        F: Fn(&Message) -> TestReply + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handler = Arc::new(handler);
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                let handler = Arc::clone(&handler);
                tokio::spawn(async move {
                    loop {
                        let Ok(len) = stream.read_u16().await else {
                            return;
                        };
                        let mut buffer = vec![0; usize::from(len)];
                        if stream.read_exact(&mut buffer).await.is_err() {
                            return;
                        }
                        let Ok(request) = Message::from_vec(&buffer) else {
                            return;
                        };
                        let payload = finish_reply(&request, handler(&request));
                        let Ok(len) = u16::try_from(payload.len()) else {
                            return;
                        };
                        if stream.write_u16(len).await.is_err()
                            || stream.write_all(&payload).await.is_err()
                        {
                            return;
                        }
                        let _ = stream.flush().await;
                    }
                });
            }
        });
        MockDns { addr, task }
    }

    fn ns_udp(addr: SocketAddr) -> NameServerConfig {
        NameServerConfig {
            Address: addr.ip().to_string(),
            Port: addr.port(),
            TimeoutMs: 1000,
            ..Default::default()
        }
    }

    fn query_message(id: u16, domain: &str, kind: RecordType) -> Message {
        let mut message = Message::new();
        message
            .set_id(id)
            .set_message_type(MessageType::Query)
            .set_op_code(OpCode::Query)
            .set_recursion_desired(true);
        let name = Name::from_labels(domain.trim_end_matches('.').split('.')).unwrap();
        message.add_query(Query::query(name, kind));
        message
    }

    fn answer_ips(message: &Message) -> Vec<IpAddr> {
        message
            .answers()
            .iter()
            .filter_map(|record| match record.data() {
                Some(RData::A(A(ip))) => Some(IpAddr::V4(*ip)),
                Some(RData::AAAA(AAAA(ip))) => Some(IpAddr::V6(*ip)),
                _ => None,
            })
            .collect()
    }

    fn build_engine(cfg: DNSConfig, fake: Option<Arc<HolderMulti>>) -> DNS {
        DNS::New(&cfg, fake, Arc::new(GeoDataLoader::default())).unwrap()
    }

    #[test]
    fn hosts_rules_aliases_and_families() {
        let mut cfg = DNSConfig::default();
        cfg.Hosts.insert("domain:lan".into(), vec!["#3".into()]);
        cfg.Hosts
            .insert("example.com".into(), vec!["1.1.1.1".into()]);
        cfg.Hosts.insert(
            "proxy.xray.com".into(),
            vec!["another-proxy.xray.com".into()],
        );
        cfg.Hosts
            .insert("proxy2.xray.com".into(), vec!["proxy.xray.com".into()]);
        cfg.Hosts
            .insert("domain:example.cn".into(), vec!["2.2.2.2".into()]);
        cfg.Hosts
            .insert("baidu.com".into(), vec!["127.0.0.1".into(), "::1".into()]);
        cfg.Hosts.insert("empty.example".into(), vec![]);
        cfg.Hosts
            .insert("blocked.example".into(), vec!["#0".into()]);
        for index in 0..7 {
            cfg.Hosts
                .insert(format!("c{index}"), vec![format!("c{}", index + 1)]);
        }
        let geo = GeoDataLoader::default();
        let hosts = Hosts::new(&cfg, &geo).unwrap();

        match hosts.lookup("example.com.lan", Families::BOTH) {
            HostLookup::Answer(answer) => {
                assert_eq!(answer.code, ResponseCode::NXDomain);
                assert!(answer.ips.is_empty());
            }
            _ => panic!("expected NXDOMAIN from hosts rule"),
        }
        match hosts.lookup("EXAMPLE.COM", Families::BOTH) {
            HostLookup::Answer(answer) => {
                assert_eq!(answer.ips, vec![IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))]);
                assert_eq!(answer.ttl, 10);
            }
            _ => panic!("expected full hosts match"),
        }
        match hosts.lookup("www.example.cn", Families::BOTH) {
            HostLookup::Answer(answer) => {
                assert_eq!(answer.ips, vec![IpAddr::V4(Ipv4Addr::new(2, 2, 2, 2))]);
            }
            _ => panic!("expected domain suffix hosts match"),
        }
        match hosts.lookup(
            "baidu.com",
            Families {
                v4: true,
                v6: false,
            },
        ) {
            HostLookup::Answer(answer) => {
                assert_eq!(answer.ips, vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))]);
            }
            _ => panic!("expected IPv4 hosts match"),
        }
        match hosts.lookup(
            "baidu.com",
            Families {
                v4: false,
                v6: true,
            },
        ) {
            HostLookup::Answer(answer) => {
                assert_eq!(answer.ips, vec![IpAddr::V6("::1".parse().unwrap())]);
            }
            _ => panic!("expected IPv6 hosts match"),
        }
        match hosts.lookup("proxy2.xray.com", Families::BOTH) {
            HostLookup::Upstream(domain) => assert_eq!(domain, "another-proxy.xray.com"),
            _ => panic!("expected alias chain target"),
        }
        match hosts.lookup("empty.example", Families::BOTH) {
            HostLookup::Answer(answer) => {
                assert_eq!(answer.code, ResponseCode::NoError);
                assert!(answer.ips.is_empty());
            }
            _ => panic!("expected empty hosts record"),
        }
        match hosts.lookup("blocked.example", Families::BOTH) {
            HostLookup::Answer(answer) => {
                assert_eq!(answer.code, ResponseCode::NoError);
                assert!(answer.ips.is_empty());
            }
            _ => panic!("expected rcode 0 block"),
        }
        match hosts.lookup("unknown.example", Families::BOTH) {
            HostLookup::Upstream(domain) => assert_eq!(domain, "unknown.example"),
            _ => panic!("unmatched domain must go upstream"),
        }
        match hosts.lookup("c0", Families::BOTH) {
            HostLookup::Upstream(domain) => assert_eq!(domain, "c6"),
            _ => panic!("alias depth limit must hand off to upstream"),
        }

        let mut bad = DNSConfig::default();
        bad.Hosts.insert("bad.example".into(), vec!["#16".into()]);
        assert!(Hosts::new(&bad, &geo).is_err());
    }

    #[tokio::test]
    async fn hosts_alias_resolves_through_upstream() {
        let queried = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&queried);
        let server = mock_udp(move |request| {
            let question = &request.queries()[0];
            seen.lock().unwrap().push(question.name().to_ascii());
            if question.query_type() == RecordType::A {
                TestReply::ok(vec![(a("8.8.8.8"), 300)])
            } else {
                TestReply::default()
            }
        })
        .await;
        let mut cfg = DNSConfig {
            Servers: vec![ns_udp(server.addr)],
            ..Default::default()
        };
        cfg.Hosts
            .insert("example.com".into(), vec!["google.com".into()]);
        let engine = build_engine(cfg, None);
        let ips = engine.LookupIP("example.com.", true, false).await.unwrap();
        assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))]);
        assert_eq!(*queried.lock().unwrap(), vec!["google.com."]);
    }

    #[tokio::test]
    async fn udp_resolution_caches_and_sends_client_subnet() {
        let counts = Arc::new(Mutex::new((0usize, 0usize)));
        let seen = Arc::clone(&counts);
        let server = mock_udp(move |request| {
            let question = &request.queries()[0];
            let subnet = request.extensions().as_ref().and_then(|edns| {
                match edns.option(hickory_proto::rr::rdata::opt::EdnsCode::Subnet) {
                    Some(EdnsOption::Subnet(subnet)) => Some(*subnet),
                    _ => None,
                }
            });
            let mut counts = seen.lock().unwrap();
            match question.query_type() {
                RecordType::A => counts.0 += 1,
                RecordType::AAAA => counts.1 += 1,
                _ => (),
            }
            match (question.query_type(), subnet) {
                (RecordType::A, Some(subnet)) => {
                    assert_eq!(subnet, ClientSubnet::new("7.8.9.0".parse().unwrap(), 24, 0));
                    TestReply::ok(vec![(a("8.8.4.4"), 300)])
                }
                (RecordType::A, None) => TestReply::ok(vec![(a("8.8.8.8"), 300)]),
                _ => TestReply::default(),
            }
        })
        .await;
        let cfg = DNSConfig {
            ClientIP: Some("7.8.9.10".parse().unwrap()),
            Servers: vec![ns_udp(server.addr)],
            ..Default::default()
        };
        let engine = build_engine(cfg, None);

        let ips = engine.LookupIP("google.com", true, true).await.unwrap();
        assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(8, 8, 4, 4))]);
        assert_eq!(*counts.lock().unwrap(), (1, 1));
        let cached = engine.LookupIP("google.com", true, true).await.unwrap();
        assert_eq!(cached, ips);
        let v4_only = engine.LookupIP("google.com", true, false).await.unwrap();
        assert_eq!(v4_only, ips);
        assert_eq!(*counts.lock().unwrap(), (1, 1));

        let response = engine
            .query_raw(
                &query_message(7, "ipv4only.google.com", RecordType::AAAA)
                    .to_vec()
                    .unwrap(),
            )
            .await
            .unwrap();
        let response = Message::from_vec(&response).unwrap();
        assert_eq!(response.id(), 7);
        assert_eq!(response.response_code(), ResponseCode::NoError);
        assert!(answer_ips(&response).is_empty());
    }

    #[tokio::test]
    async fn udp_query_raw_returns_not_found_and_hosts_rcode() {
        let server = mock_udp(|request| {
            let question = &request.queries()[0];
            if question.query_type() == RecordType::A
                && question.name().to_ascii().starts_with("notexist")
            {
                TestReply::code(ResponseCode::NXDomain)
            } else {
                TestReply::default()
            }
        })
        .await;
        let cfg = DNSConfig {
            Servers: vec![ns_udp(server.addr)],
            ..Default::default()
        };
        let engine = build_engine(cfg, None);
        let response = engine
            .query_raw(
                &query_message(9, "notexist.google.com", RecordType::A)
                    .to_vec()
                    .unwrap(),
            )
            .await
            .unwrap();
        let response = Message::from_vec(&response).unwrap();
        assert_eq!(response.id(), 9);
        assert_eq!(response.response_code(), ResponseCode::NXDomain);
        assert!(answer_ips(&response).is_empty());
    }

    #[tokio::test]
    async fn udp_truncated_answer_retries_with_edns() {
        let queries = Arc::new(Mutex::new(0usize));
        let count = Arc::clone(&queries);
        let server = mock_udp(move |request| {
            *count.lock().unwrap() += 1;
            if request.extensions().is_none() {
                TestReply::default().truncated()
            } else {
                TestReply::ok(vec![(a("10.0.0.1"), 60)])
            }
        })
        .await;
        let cfg = DNSConfig {
            Servers: vec![ns_udp(server.addr)],
            ..Default::default()
        };
        let engine = build_engine(cfg, None);
        let ips = engine.LookupIP("google.com", true, false).await.unwrap();
        assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))]);
        assert_eq!(*queries.lock().unwrap(), 2);
    }

    #[tokio::test]
    async fn stale_cache_serves_and_refreshes_in_background() {
        let calls = Arc::new(Mutex::new(0usize));
        let count = Arc::clone(&calls);
        let server = mock_udp(move |request| {
            if request.queries()[0].query_type() != RecordType::A {
                return TestReply::default();
            }
            let call = {
                let mut calls = count.lock().unwrap();
                *calls += 1;
                *calls
            };
            let ip = if call == 1 { "10.0.0.1" } else { "10.0.0.2" };
            TestReply::ok(vec![(a(ip), 1)])
        })
        .await;
        let cfg = DNSConfig {
            ServeStale: true,
            Servers: vec![ns_udp(server.addr)],
            ..Default::default()
        };
        let engine = build_engine(cfg, None);

        let old = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let new = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        assert_eq!(
            engine.LookupIP("example.com", true, false).await.unwrap(),
            [old]
        );
        tokio::time::sleep(Duration::from_millis(1100)).await;
        assert_eq!(
            engine.LookupIP("example.com", true, false).await.unwrap(),
            [old]
        );
        let mut refreshed = false;
        for _ in 0..40 {
            tokio::time::sleep(Duration::from_millis(50)).await;
            if engine.LookupIP("example.com", true, false).await.unwrap() == [new] {
                refreshed = true;
                break;
            }
        }
        assert!(refreshed, "stale entry was not refreshed");
        assert!(*calls.lock().unwrap() >= 2);
    }

    #[tokio::test]
    async fn domain_priority_expected_ips_and_fallback() {
        let primary_hits = Arc::new(Mutex::new(0usize));
        let hits = Arc::clone(&primary_hits);
        let primary = mock_udp(move |request| {
            *hits.lock().unwrap() += 1;
            let question = &request.queries()[0];
            if question.query_type() != RecordType::A {
                return TestReply::default();
            }
            if question
                .name()
                .to_ascii()
                .eq_ignore_ascii_case("google.com.")
            {
                TestReply::ok(vec![(a("10.0.0.1"), 300)])
            } else {
                TestReply::ok(vec![(a("10.0.0.9"), 300)])
            }
        })
        .await;
        let secondary = mock_udp(|request| {
            if request.queries()[0].query_type() == RecordType::A {
                TestReply::ok(vec![(a("10.0.0.2"), 300)])
            } else {
                TestReply::default()
            }
        })
        .await;

        let mut cfg = DNSConfig::default();
        let mut first = ns_udp(primary.addr);
        first.Domains = vec!["full:google.com".into()];
        first.ExpectedIPs = vec!["10.0.0.1/32".into()];
        let mut second = ns_udp(secondary.addr);
        second.ExpectedIPs = vec!["10.0.0.2/32".into()];
        cfg.Servers = vec![first.clone(), second.clone()];
        let engine = build_engine(cfg, None);
        assert_eq!(
            engine.LookupIP("google.com", true, false).await.unwrap(),
            [IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))]
        );
        assert_eq!(
            engine.LookupIP("example.com", true, false).await.unwrap(),
            [IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))]
        );
        assert_eq!(*primary_hits.lock().unwrap(), 2);

        // When the matched server's answer is rejected by expectedIPs, the
        // fallback server is queried even for a domain-specific match.
        first.ExpectedIPs = vec!["192.168.11.1/32".into()];
        let cfg = DNSConfig {
            Servers: vec![first, second],
            ..Default::default()
        };
        let engine = build_engine(cfg, None);
        assert_eq!(
            engine.LookupIP("google.com", true, false).await.unwrap(),
            [IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))]
        );
    }

    #[tokio::test]
    async fn domain_fallback_flags_control_selection() {
        let empty = mock_udp(|_| TestReply::default()).await;
        let fallback = mock_udp(|request| {
            if request.queries()[0].query_type() == RecordType::A {
                TestReply::ok(vec![(a("10.0.0.2"), 300)])
            } else {
                TestReply::default()
            }
        })
        .await;
        let mut matching = ns_udp(empty.addr);
        matching.Domains = vec!["full:google.com".into()];
        let backup = ns_udp(fallback.addr);

        let mut cfg = DNSConfig::default();
        matching.FinalQuery = true;
        cfg.Servers = vec![backup.clone(), matching.clone()];
        let engine = build_engine(cfg, None);
        assert!(engine.LookupIP("google.com", true, false).await.is_err());
        assert_eq!(
            engine.LookupIP("example.com", true, false).await.unwrap(),
            [IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))]
        );

        let mut cfg = DNSConfig::default();
        matching.FinalQuery = false;
        cfg.DisableFallbackIfMatch = true;
        cfg.Servers = vec![backup.clone(), matching.clone()];
        let engine = build_engine(cfg, None);
        assert!(engine.LookupIP("google.com", true, false).await.is_err());
        assert_eq!(
            engine.LookupIP("example.com", true, false).await.unwrap(),
            [IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))]
        );

        let cfg = DNSConfig {
            Servers: vec![backup, matching],
            ..Default::default()
        };
        let engine = build_engine(cfg, None);
        assert_eq!(
            engine.LookupIP("google.com", true, false).await.unwrap(),
            [IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))]
        );
    }

    #[tokio::test]
    async fn expected_and_unexpected_ip_filters() {
        let server = mock_udp(|request| {
            if request.queries()[0].query_type() == RecordType::A {
                TestReply::ok(vec![(a("8.8.8.8"), 300), (a("9.9.9.9"), 300)])
            } else {
                TestReply::default()
            }
        })
        .await;
        let v4 = |ip: &str| IpAddr::V4(ip.parse().unwrap());
        let resolve = |expect: Vec<&str>, unexpected: Vec<&str>| {
            let mut cfg = DNSConfig::default();
            let mut server_cfg = ns_udp(server.addr);
            server_cfg.ExpectedIPs = expect.into_iter().map(Into::into).collect();
            server_cfg.UnexpectedIPs = unexpected.into_iter().map(Into::into).collect();
            cfg.Servers = vec![server_cfg];
            build_engine(cfg, None)
        };

        let engine_a = resolve(vec!["8.8.8.8/32"], vec![]);
        assert_eq!(
            engine_a.LookupIP("example.com", true, false).await.unwrap(),
            [v4("8.8.8.8")]
        );
        let engine_b = resolve(vec!["*", "8.8.8.8/32"], vec![]);
        assert_eq!(
            engine_b.LookupIP("example.com", true, false).await.unwrap(),
            [v4("8.8.8.8")]
        );
        let engine_c = resolve(vec!["*", "1.2.3.4/32"], vec![]);
        assert_eq!(
            engine_c.LookupIP("example.com", true, false).await.unwrap(),
            [v4("8.8.8.8"), v4("9.9.9.9")]
        );
        let engine_d = resolve(vec![], vec!["9.9.9.9/32"]);
        assert_eq!(
            engine_d.LookupIP("example.com", true, false).await.unwrap(),
            [v4("8.8.8.8")]
        );
        let engine_e = resolve(vec![], vec!["*", "9.9.9.9/32"]);
        assert_eq!(
            engine_e.LookupIP("example.com", true, false).await.unwrap(),
            [v4("8.8.8.8")]
        );
        let engine_f = resolve(vec![], vec!["*", "8.8.8.8/32", "9.9.9.9/32"]);
        assert_eq!(
            engine_f.LookupIP("example.com", true, false).await.unwrap(),
            [v4("8.8.8.8"), v4("9.9.9.9")]
        );
        let engine_g = resolve(vec!["1.2.3.4/32"], vec![]);
        assert!(engine_g.LookupIP("example.com", true, false).await.is_err());
    }

    #[tokio::test]
    async fn query_strategy_limits_families_and_rejects_conflicts() {
        let counts = Arc::new(Mutex::new((0usize, 0usize)));
        let seen = Arc::clone(&counts);
        let server = mock_udp(move |request| {
            let question = &request.queries()[0];
            match question.query_type() {
                RecordType::A => {
                    seen.lock().unwrap().0 += 1;
                    TestReply::ok(vec![(a("8.8.8.8"), 300)])
                }
                RecordType::AAAA => {
                    seen.lock().unwrap().1 += 1;
                    TestReply::ok(vec![(aaaa("2001:db8::1"), 300)])
                }
                _ => TestReply::default(),
            }
        })
        .await;
        let cfg = DNSConfig {
            QueryStrategy: "useip4".into(),
            Servers: vec![ns_udp(server.addr)],
            ..Default::default()
        };
        let engine_v4 = build_engine(cfg, None);
        assert_eq!(
            engine_v4
                .LookupIP("ipv6.google.com", true, true)
                .await
                .unwrap(),
            [IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))]
        );
        assert_eq!(*counts.lock().unwrap(), (1, 0));

        let mut server_cfg = ns_udp(server.addr);
        server_cfg.QueryStrategy = "useip6".into();
        let cfg = DNSConfig {
            QueryStrategy: "useip4".into(),
            Servers: vec![server_cfg],
            ..Default::default()
        };
        assert!(DNS::New(&cfg, None, Arc::new(GeoDataLoader::default())).is_err());

        let cfg = DNSConfig {
            QueryStrategy: "useip6".into(),
            Servers: vec![ns_udp(server.addr)],
            ..Default::default()
        };
        let engine_v6 = build_engine(cfg, None);
        assert_eq!(
            engine_v6
                .LookupIP("ipv6.google.com", true, true)
                .await
                .unwrap(),
            [IpAddr::V6("2001:db8::1".parse().unwrap())]
        );
        assert_eq!(*counts.lock().unwrap(), (1, 1));

        let mut cfg = DNSConfig::default();
        let mut server_cfg = ns_udp(server.addr);
        server_cfg.QueryStrategy = "useip4".into();
        cfg.Servers = vec![server_cfg];
        let engine_override = build_engine(cfg, None);
        assert_eq!(
            engine_override
                .LookupIP("ipv6.google.com", true, true)
                .await
                .unwrap(),
            [IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))]
        );
        assert_eq!(*counts.lock().unwrap(), (2, 1));
    }

    #[tokio::test]
    async fn parallel_query_returns_first_matching_group_result() {
        let slow = mock_udp(|_| {
            TestReply::ok(vec![(a("10.0.0.2"), 300)]).delayed(Duration::from_millis(800))
        })
        .await;
        let fast = mock_udp(|_| TestReply::ok(vec![(a("10.0.0.1"), 300)])).await;
        let mut first = ns_udp(slow.addr);
        first.Domains = vec!["full:google.com".into()];
        let mut second = ns_udp(fast.addr);
        second.Domains = vec!["full:google.com".into()];
        let cfg = DNSConfig {
            EnableParallelQuery: true,
            Servers: vec![first, second],
            ..Default::default()
        };
        let engine = build_engine(cfg, None);
        let started = Instant::now();
        let ips = engine.LookupIP("google.com", true, false).await.unwrap();
        assert_eq!(ips, [IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))]);
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "parallel query waited for slow server: {:?}",
            started.elapsed()
        );
    }

    #[tokio::test]
    async fn tcp_nameserver_resolves() {
        let server = mock_tcp(|request| {
            if request.queries()[0].query_type() == RecordType::A {
                TestReply::ok(vec![(a("9.9.9.9"), 300)])
            } else {
                TestReply::default()
            }
        })
        .await;
        let cfg = DNSConfig {
            Servers: vec![NameServerConfig {
                Address: format!("tcp://{}", server.addr),
                TimeoutMs: 1000,
                ..Default::default()
            }],
            ..Default::default()
        };
        let engine = build_engine(cfg, None);
        assert_eq!(
            engine.LookupIP("facebook.com", true, false).await.unwrap(),
            [IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9))]
        );
    }

    #[tokio::test]
    async fn fakedns_query_and_reverse_lookup() {
        let fake = Arc::new(
            HolderMulti::NewFakeDNSHolderMulti(&FakeDNSConfig {
                pools: vec![
                    FakeDNSPoolElementConfig {
                        IPPool: "198.18.0.0/15".into(),
                        LRUSize: 32768,
                    },
                    FakeDNSPoolElementConfig {
                        IPPool: "2001:2::/48".into(),
                        LRUSize: 32768,
                    },
                ],
            })
            .unwrap(),
        );
        let cfg = DNSConfig {
            Servers: vec![NameServerConfig {
                Address: "fakedns".into(),
                TimeoutMs: 1000,
                ..Default::default()
            }],
            ..Default::default()
        };
        let engine = build_engine(cfg, Some(Arc::clone(&fake)));

        // Normal resolution must never hand a synthetic address to dialers.
        assert!(
            engine
                .LookupIP("fakednstest.example.com", true, true)
                .await
                .is_err()
        );

        let response = engine
            .query_raw(
                &query_message(42, "fakednstest.example.com", RecordType::A)
                    .to_vec()
                    .unwrap(),
            )
            .await
            .unwrap();
        let response = Message::from_vec(&response).unwrap();
        assert_eq!(response.id(), 42);
        assert_eq!(response.response_code(), ResponseCode::NoError);
        let v4 = answer_ips(&response);
        assert_eq!(v4.len(), 1);
        assert!(v4[0].is_ipv4());
        assert!(fake.IsIPInIPPool(v4[0]));
        assert_eq!(
            engine.reverse_fake_ip(v4[0]).as_deref(),
            Some("fakednstest.example.com")
        );
        let repeated = engine
            .query_raw(
                &query_message(43, "fakednstest.example.com", RecordType::A)
                    .to_vec()
                    .unwrap(),
            )
            .await
            .unwrap();
        let repeated = Message::from_vec(&repeated).unwrap();
        assert_eq!(answer_ips(&repeated), v4);

        let response = engine
            .query_raw(
                &query_message(44, "fakednstest.example.com", RecordType::AAAA)
                    .to_vec()
                    .unwrap(),
            )
            .await
            .unwrap();
        let response = Message::from_vec(&response).unwrap();
        let v6 = answer_ips(&response);
        assert_eq!(v6.len(), 1);
        assert!(v6[0].is_ipv6());
        assert_eq!(
            engine.reverse_fake_ip(v6[0]).as_deref(),
            Some("fakednstest.example.com")
        );

        let response = engine
            .query_raw(
                &query_message(45, "fakednstest.example.com", RecordType::MX)
                    .to_vec()
                    .unwrap(),
            )
            .await
            .unwrap();
        let response = Message::from_vec(&response).unwrap();
        assert_eq!(response.response_code(), ResponseCode::NoError);
        assert!(answer_ips(&response).is_empty());
    }

    #[test]
    fn system_resolver_detection() {
        let geo = Arc::new(GeoDataLoader::default());
        let default_engine = DNS::New(&DNSConfig::default(), None, geo.clone()).unwrap();
        assert!(default_engine.MayUseSystemResolver());

        let mut cfg = DNSConfig {
            Servers: vec![NameServerConfig {
                Address: "127.0.0.1".into(),
                Port: 53,
                ..Default::default()
            }],
            ..Default::default()
        };
        let remote = DNS::New(&cfg, None, geo.clone()).unwrap();
        assert!(!remote.MayUseSystemResolver());

        cfg.Servers = vec![NameServerConfig {
            Address: "localhost".into(),
            ..Default::default()
        }];
        let local = DNS::New(&cfg, None, geo).unwrap();
        assert!(local.MayUseSystemResolver());
    }

    use crate::log::tests::GLOBAL_TEST_LOCK as LOG_LOCK;

    struct CaptureLog {
        lines: Mutex<Vec<String>>,
    }

    impl xray_common::log::Handler for CaptureLog {
        fn Handle(&self, msg: &dyn xray_common::log::Message) {
            self.lines.lock().unwrap().push(msg.String());
        }
        fn Severity(&self) -> xray_common::log::Severity {
            xray_common::log::Severity::Debug
        }
    }

    #[tokio::test]
    async fn dns_script_module_servers_and_option_handling() {
        let server = mock_udp(|request| {
            if request.queries()[0].query_type() == RecordType::A {
                TestReply::ok(vec![(a("10.0.0.7"), 300)])
            } else {
                TestReply::default()
            }
        })
        .await;
        let mut cfg = DNSConfig {
            Servers: vec![NameServerConfig {
                ID: "s1".into(),
                Address: server.addr.ip().to_string(),
                Port: server.addr.port(),
                TimeoutMs: 1000,
                ..Default::default()
            }],
            ..Default::default()
        };
        cfg.Script = r#"
local dns = require("xray.dns")
assert(dns.Servers[1].ID == "s1")
assert(dns.Query == nil)
function HandleDNSQuery(domain, ipv4, ipv6, fake)
    assert(domain == "mixed.example")
    assert(ipv4 and not ipv6)
    local ips, ttl, err = dns.Servers[1]:Query(domain, ipv4, ipv6, fake)
    if err then return nil, 0, err end
    return ips, 61, nil
end
"#
        .into();
        let engine = build_engine(cfg, None);
        let ips = engine
            .LookupIP("MiXeD.Example.", true, false)
            .await
            .unwrap();
        assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 7))]);

        let response = engine
            .query_raw(
                &query_message(77, "Mixed.Example", RecordType::A)
                    .to_vec()
                    .unwrap(),
            )
            .await
            .unwrap();
        let response = Message::from_vec(&response).unwrap();
        assert_eq!(
            answer_ips(&response),
            vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 7))]
        );
        assert_eq!(response.answers()[0].ttl(), 61);

        let cfg = DNSConfig {
            Script: r#"
local dns = require("xray.dns")
assert(dns.Servers[1].ID == "localhost")
function HandleDNSQuery()
    local ips, ttl, err = dns.Servers[1]:Query("127.0.0.1", true, false, false)
    if err then return nil, 0, err end
    return ips, 30, nil
end
"#
            .into(),
            ..Default::default()
        };
        let engine = build_engine(cfg, None);
        let ips = engine.LookupIP("example.com", true, false).await.unwrap();
        assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]);
    }

    #[tokio::test]
    async fn dns_script_validation_and_results_match_upstream() {
        for (source, compile) in [
            ("function HandleDNSQuery(", true),
            ("value = 1", false),
            ("HandleDNSQuery = true", false),
            ("error('setup failed')", false),
        ] {
            let cfg = DNSConfig {
                Script: source.into(),
                ..Default::default()
            };
            let error = DNS::New(&cfg, None, Arc::new(GeoDataLoader::default()))
                .err()
                .expect("invalid DNS script must fail");
            let text = error.to_string();
            if compile {
                assert!(text.contains("failed to prepare DNS script"), "{text}");
            } else {
                assert!(text.contains("failed to initialize DNS script"), "{text}");
            }
        }

        for (script, needle) in [
            (
                "function HandleDNSQuery() return nil, nil, 'blocked' end",
                "blocked",
            ),
            (
                "function HandleDNSQuery() return false, 60, nil end",
                "native IP slice",
            ),
            (
                "function HandleDNSQuery() return nil, 0, nil end",
                "empty response",
            ),
            (
                r#"
local dns = require("xray.dns")
function HandleDNSQuery()
    local ips = dns.Servers[1]:Query("127.0.0.1", true, false, false)
    return ips, 1.5, nil
end
"#,
                "invalid TTL",
            ),
        ] {
            let cfg = DNSConfig {
                Script: script.into(),
                ..Default::default()
            };
            let engine = build_engine(cfg, None);
            let error = engine
                .LookupIP("example.com", true, false)
                .await
                .unwrap_err();
            assert!(
                error.to_string().contains(needle),
                "{error} does not contain {needle}"
            );
        }
    }

    #[tokio::test]
    async fn dns_logs_queried_cache_hit_and_optimiste() {
        let _guard = LOG_LOCK.lock().await;
        let server = mock_udp(|request| {
            if request.queries()[0].query_type() == RecordType::A {
                TestReply::ok(vec![(a("10.1.1.1"), 1)])
            } else {
                TestReply::default()
            }
        })
        .await;
        let cfg = DNSConfig {
            ServeStale: true,
            Servers: vec![ns_udp(server.addr)],
            ..Default::default()
        };
        let engine = build_engine(cfg, None);
        let capture = Arc::new(CaptureLog {
            lines: Mutex::new(Vec::new()),
        });
        xray_common::log::RegisterHandler(capture.clone());

        let expected = IpAddr::V4(Ipv4Addr::new(10, 1, 1, 1));
        assert_eq!(
            engine
                .LookupIP("logtest.example", true, false)
                .await
                .unwrap(),
            vec![expected]
        );
        assert_eq!(
            engine
                .LookupIP("logtest.example", true, false)
                .await
                .unwrap(),
            vec![expected]
        );
        tokio::time::sleep(Duration::from_millis(1100)).await;
        assert_eq!(
            engine
                .LookupIP("logtest.example", true, false)
                .await
                .unwrap(),
            vec![expected]
        );

        let local_cfg = DNSConfig {
            Servers: vec![NameServerConfig {
                Address: "localhost".into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let local = build_engine(local_cfg, None);
        assert_eq!(
            local.LookupIP("localhost", true, false).await.unwrap(),
            vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]
        );
        xray_common::log::ClearHandler();

        let name = format!("udp:127.0.0.1:{}", server.addr.port()).to_ascii_uppercase();
        let lines = capture.lines.lock().unwrap();
        for (status, prefix) in [
            (
                "got answer:",
                format!("{name} got answer: logtest.example."),
            ),
            ("cache HIT:", format!("{name} cache HIT: logtest.example.")),
            (
                "cache OPTIMISTE:",
                format!("{name} cache OPTIMISTE: logtest.example."),
            ),
        ] {
            let line = lines
                .iter()
                .find(|line| line.starts_with(&prefix))
                .unwrap_or_else(|| panic!("missing {status} DNS log: {lines:?}"));
            assert!(line.contains("-> [10.1.1.1]"), "{line}");
        }
        assert!(
            lines
                .iter()
                .any(|line| line.starts_with("localhost got answer: localhost -> [")),
            "{lines:?}"
        );
    }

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

    struct MockDoq {
        addr: SocketAddr,
        task: JoinHandle<()>,
    }

    impl Drop for MockDoq {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    #[allow(deprecated)]
    async fn mock_doq<F>(handler: F) -> MockDoq
    where
        F: Fn(&Message) -> TestReply + Send + Sync + 'static,
    {
        let cert = rustls::pki_types::CertificateDer::pem_slice_iter(TEST_CERT_PEM.as_bytes())
            .next()
            .unwrap()
            .unwrap();
        let key =
            rustls::pki_types::PrivateKeyDer::from_pem_slice(TEST_KEY_PEM.as_bytes()).unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut tls = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap();
        tls.alpn_protocols = vec![b"doq".to_vec()];
        let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(Arc::new(tls)).unwrap();
        let server_config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
        let endpoint =
            quinn::Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = endpoint.local_addr().unwrap();
        let handler = Arc::new(handler);
        let task = tokio::spawn(async move {
            while let Some(incoming) = endpoint.accept().await {
                let handler = Arc::clone(&handler);
                tokio::spawn(async move {
                    let Ok(connection) = incoming.await else {
                        return;
                    };
                    while let Ok((mut send, mut recv)) = connection.accept_bi().await {
                        let mut length = [0u8; 2];
                        if recv.read_exact(&mut length).await.is_err() {
                            break;
                        }
                        let mut request = vec![0u8; usize::from(u16::from_be_bytes(length))];
                        if recv.read_exact(&mut request).await.is_err() {
                            break;
                        }
                        let Ok(message) = Message::from_vec(&request) else {
                            break;
                        };
                        let payload = finish_reply(&message, handler(&message));
                        let Ok(len) = u16::try_from(payload.len()) else {
                            break;
                        };
                        if send.write_all(&len.to_be_bytes()).await.is_err() {
                            break;
                        }
                        if send.write_all(&payload).await.is_err() {
                            break;
                        }
                        let _ = send.finish();
                    }
                });
            }
        });
        MockDoq { addr, task }
    }

    #[allow(deprecated)]
    #[tokio::test]
    async fn quic_local_doq_roundtrip_and_access_log() {
        let _guard = LOG_LOCK.lock().await;
        let server = mock_doq(|request| {
            if request.queries()[0].query_type() == RecordType::A {
                TestReply::ok(vec![(a("10.9.9.9"), 60)])
            } else {
                TestReply::default()
            }
        })
        .await;
        let ca = rustls::pki_types::CertificateDer::pem_slice_iter(TEST_CA_PEM.as_bytes())
            .next()
            .unwrap()
            .unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(ca).unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls.alpn_protocols = vec![b"doq".to_vec()];
        let transport = Transport::Quic {
            address: xray_common::Address::IPv4(Ipv4Addr::LOCALHOST),
            host: "127.0.0.1".into(),
            port: server.addr.port(),
            local: true,
            server_name: "localhost".into(),
            tls: Arc::new(tls),
        };
        let capture = Arc::new(CaptureLog {
            lines: Mutex::new(Vec::new()),
        });
        xray_common::log::RegisterHandler(capture.clone());
        let query = query_message(123, "doq.example", RecordType::A);
        let reply = transport.exchange(query, None, "doq-tag").await.unwrap();
        xray_common::log::ClearHandler();
        assert_eq!(
            answer_ips(&reply),
            vec![IpAddr::V4(Ipv4Addr::new(10, 9, 9, 9))]
        );
        let lines = capture.lines.lock().unwrap();
        assert!(
            lines.iter().any(|line| line
                == &format!(
                    "from DNS accepted udp:127.0.0.1:{} [local]",
                    server.addr.port()
                )),
            "{lines:?}"
        );
    }

    #[test]
    fn hosts_mixed_alias_and_ip_drops_alias_like_upstream() {
        let mut cfg = DNSConfig::default();
        cfg.Hosts
            .insert("alias.mixed.test".into(), vec!["target.other".into()]);
        cfg.Hosts
            .insert("target.other".into(), vec!["9.9.9.9".into()]);
        cfg.Hosts
            .insert("domain:mixed.test".into(), vec!["1.2.3.4".into()]);
        let geo = GeoDataLoader::default();
        let hosts = Hosts::new(&cfg, &geo).unwrap();

        match hosts.lookup("alias.mixed.test", Families::BOTH) {
            HostLookup::Answer(answer) => {
                assert_eq!(answer.ips, vec![IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))]);
                assert_eq!(answer.ttl, 10);
            }
            _ => panic!("mixed alias and IP must return the matched IPs"),
        }
        match hosts.lookup(
            "alias.mixed.test",
            Families {
                v4: false,
                v6: true,
            },
        ) {
            HostLookup::Answer(answer) => assert!(answer.ips.is_empty()),
            _ => panic!("mixed alias and IPv4 must not unwrap the alias"),
        }
        match hosts.lookup("target.other", Families::BOTH) {
            HostLookup::Answer(answer) => {
                assert_eq!(answer.ips, vec![IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9))]);
            }
            _ => panic!("exact alias target must resolve"),
        }
    }

    #[test]
    fn policy_grouping_normalizes_query_strategy_and_tag() {
        let first = NameServerConfig {
            QueryStrategy: " UseIP4 ".into(),
            Tag: " Tag ".into(),
            Domains: vec![" Full:Example.COM ".into()],
            ..Default::default()
        };
        let mut second = NameServerConfig {
            QueryStrategy: "useip4".into(),
            Tag: "tag".into(),
            Domains: vec!["full:example.com".into()],
            ..Default::default()
        };
        second.ExpectedIPs = Vec::new();
        assert_eq!(Policy::from(&first), Policy::from(&second));

        let mut different = second.clone();
        different.QueryStrategy = "useip6".into();
        assert_ne!(Policy::from(&first), Policy::from(&different));
    }
}
