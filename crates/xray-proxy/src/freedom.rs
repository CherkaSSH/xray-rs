//! Freedom outbound: direct TCP/UDP with firewall rules, destination
//! override, TLS ClientHello fragmentation and UDP noise.
use crate::{
    Dispatcher, DnsLookup, OutboundHandler, ProxyBuildContext, SessionContext, blackhole::Block,
    loopback::tcp_pipe,
};
use async_trait::async_trait;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use bytes::Bytes;
use rand::{Rng, seq::SliceRandom};
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{Arc, LazyLock, OnceLock, Weak},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::UdpSocket,
    time::sleep,
};
use tokio_util::sync::CancellationToken;
use xray_common::{
    Address, BoxedStream, Destination, Network, PacketConn, PortList, Result, UdpPacket, XrayError,
    log::{RecordGeneral, Severity},
};
use xray_config::{
    Fragment, FreedomConfig, FreedomFirewallConfig, GeoDataLoader, Int32Range, Noise,
    OutboundDetourConfig, SocketConfig, StreamConfig, geodata::IPMatcher,
};
use xray_transport::{Dialer, SystemDialer, build_dialer};

fn log_general(severity: Severity, content: &str) {
    RecordGeneral(
        severity,
        xray_common::log::CurrentSessionID(),
        "proxy/freedom",
        content,
    );
}

pub fn New(
    cfg: &OutboundDetourConfig,
    ctx: &ProxyBuildContext,
) -> Result<Arc<dyn OutboundHandler>> {
    let settings: FreedomConfig = cfg.settings_as()?;
    let stream = cfg.StreamSetting.as_ref();

    let mut sockopt = stream.and_then(|s| s.SocketSettings.clone());
    let target = cfg.TargetStrategy.trim();
    let freedom_strategy = settings.DomainStrategy.trim();
    let mut explicit_strategy = None;
    if !target.is_empty() && !target.eq_ignore_ascii_case("asis") {
        explicit_strategy = Some(target.to_owned());
    } else if !freedom_strategy.is_empty() && !freedom_strategy.eq_ignore_ascii_case("asis") {
        explicit_strategy = Some(freedom_strategy.to_owned());
    }
    if let Some(value) = &explicit_strategy {
        match &mut sockopt {
            Some(s) => s.DomainStrategy = value.clone(),
            None => {
                sockopt = Some(SocketConfig {
                    DomainStrategy: value.clone(),
                    ..Default::default()
                });
            }
        }
    }
    let strategy_name = explicit_strategy
        .or_else(|| sockopt.as_ref().map(|s| s.DomainStrategy.clone()))
        .unwrap_or_default();
    let strategy = Strategy::parse(&strategy_name)?;
    let dialer_proxy = sockopt
        .as_ref()
        .map(|s| s.DialerProxy.clone())
        .unwrap_or_default();
    let uses_dialer_proxy = !dialer_proxy.is_empty();

    let (redirect_address, redirect_port) = if settings.Redirect.is_empty() {
        (None, None)
    } else {
        let (host, port) = settings
            .Redirect
            .rsplit_once(':')
            .ok_or_else(|| XrayError::Config("invalid redirect address".into()))?;
        let address = (!host.is_empty())
            .then(|| host.parse::<Address>())
            .transpose()
            .map_err(|_| XrayError::Config("invalid redirect address".into()))?;
        let port: u16 = port
            .parse()
            .map_err(|_| XrayError::Config("invalid redirect port".into()))?;
        (address, (port != 0).then_some(port))
    };

    if settings.Noise.is_some() {
        return Err(XrayError::Config(
            "freedom \"noise\" was removed; use \"noises\"".into(),
        ));
    }
    let mut noises = Vec::with_capacity(settings.Noises.len());
    for noise in &settings.Noises {
        noises.push(NoiseGenerator::parse(noise)?);
    }
    let fragment = settings
        .Fragment
        .as_ref()
        .map(Fragmenter::from_config)
        .transpose()?;

    let geo = GeoDataLoader::default();
    let mut firewall = Vec::new();
    if uses_dialer_proxy {
        if !settings.Firewall.is_empty() {
            log_general(
                Severity::Warning,
                "The \"firewall\" setting is ignored when \"sockopt.dialerProxy\" is set, since freedom is not the final outbound.",
            );
        }
    } else {
        for rule in settings.Firewall {
            firewall.push(Firewall::build(rule, &geo)?);
        }
    }
    let fast_block = firewall
        .first()
        .filter(|rule| rule.is_wildcard_block())
        .and_then(|rule| rule.block.clone());

    let proxy_protocol = settings.ProxyProtocol;
    if proxy_protocol > 0 {
        if proxy_protocol > 2 {
            return Err(XrayError::Config(
                "PROXY protocol version must be 1 or 2".into(),
            ));
        }
        log_general(
            Severity::Warning,
            "This feature \"proxyProtocol\" in Freedom is deprecated, will be removed soon and being migrated to \"proxy-protocol\" in \"streamSettings.finalmask.tcp\". Please update your config(s) according to release note and documentation before removal.",
        );
    }

    let plain = cfg.StreamSetting.as_ref().is_none_or(plain_raw);
    let transport = transport_for_sockopt(cfg, ctx, sockopt.clone())?;
    let udp = UdpDialer::from_sockopt(ctx.base_dialer.clone(), sockopt);
    Ok(Arc::new(Freedom {
        tag: cfg.Tag.clone(),
        strategy,
        redirect_address,
        redirect_port,
        fragment,
        noises,
        firewall,
        fast_block,
        plain,
        transport,
        udp,
        dns: ctx.dns.clone(),
        proxy_protocol,
    }))
}

/// Build the TCP transport for an outbound, using the direct base dialer for
/// plain raw streams so plain configs do not require transport wrappers.
pub(crate) fn transport_for(
    cfg: &OutboundDetourConfig,
    ctx: &ProxyBuildContext,
) -> Result<Arc<dyn Dialer>> {
    let sockopt = cfg
        .StreamSetting
        .as_ref()
        .and_then(|s| s.SocketSettings.clone());
    transport_for_sockopt(cfg, ctx, sockopt)
}

fn transport_for_sockopt(
    cfg: &OutboundDetourConfig,
    ctx: &ProxyBuildContext,
    sockopt: Option<SocketConfig>,
) -> Result<Arc<dyn Dialer>> {
    let base = ctx.base_dialer.clone();
    match cfg.StreamSetting.as_ref() {
        None => Ok(Arc::new(DirectTransport { base, sockopt })),
        Some(stream) if plain_raw(stream) => Ok(Arc::new(DirectTransport {
            base,
            sockopt: sockopt.or_else(|| stream.SocketSettings.clone()),
        })),
        Some(stream) => {
            let mut stream = stream.clone();
            if sockopt.is_some() {
                stream.SocketSettings = sockopt;
            }
            build_dialer(Some(&stream), base)
        }
    }
}

fn plain_raw(stream: &StreamConfig) -> bool {
    let network = stream.Network.as_str();
    let security = stream.Security.as_str();
    let raw = stream.RAWSettings.as_ref().is_none_or(|raw| {
        !raw.AcceptProxyProtocol
            && raw.HeaderConfig.as_ref().is_none_or(|header| {
                header.Type.is_empty() || header.Type.eq_ignore_ascii_case("none")
            })
    });
    let has_masks = stream.FinalMask.as_ref().is_some_and(|value| match value {
        serde_json::Value::Null => false,
        serde_json::Value::Object(map) => map.values().any(|value| match value {
            serde_json::Value::Array(items) => !items.is_empty(),
            serde_json::Value::Null => false,
            _ => true,
        }),
        _ => true,
    });
    (network.is_empty() || network == "raw")
        && (security.is_empty() || security == "none")
        && raw
        && !has_masks
}

struct DirectTransport {
    base: Arc<dyn SystemDialer>,
    sockopt: Option<SocketConfig>,
}

#[async_trait]
impl Dialer for DirectTransport {
    async fn Dial(&self, dest: &Destination) -> Result<BoxedStream> {
        self.base.DialTCP(dest, self.sockopt.as_ref()).await
    }
}

#[derive(Clone, Copy, Debug)]
struct Strategy {
    force: bool,
    prefer4: bool,
    prefer6: bool,
    fallback4: bool,
    fallback6: bool,
}

impl Strategy {
    fn parse(name: &str) -> Result<Option<Self>> {
        Ok(Some(match name.trim().to_ascii_lowercase().as_str() {
            "" | "asis" => return Ok(None),
            "useip" => Self::new(false, true, true, false, false),
            "useipv4" => Self::new(false, true, false, false, false),
            "useipv6" => Self::new(false, false, true, false, false),
            "useipv4v6" => Self::new(false, true, false, false, true),
            "useipv6v4" => Self::new(false, false, true, true, false),
            "forceip" => Self::new(true, true, true, false, false),
            "forceipv4" => Self::new(true, true, false, false, false),
            "forceipv6" => Self::new(true, false, true, false, false),
            "forceipv4v6" => Self::new(true, true, false, false, true),
            "forceipv6v4" => Self::new(true, false, true, true, false),
            _ => {
                return Err(XrayError::Config(format!(
                    "unsupported domain strategy: {name}"
                )));
            }
        }))
    }

    const fn new(
        force: bool,
        prefer4: bool,
        prefer6: bool,
        fallback4: bool,
        fallback6: bool,
    ) -> Self {
        Self {
            force,
            prefer4,
            prefer6,
            fallback4,
            fallback6,
        }
    }

    fn has_fallback(&self) -> bool {
        self.fallback4 || self.fallback6
    }

    async fn lookup(&self, dns: &Arc<dyn DnsLookup>, domain: &str) -> Result<Vec<IpAddr>> {
        let mut result = dns.LookupIP(domain, self.prefer4, self.prefer6).await;
        if result.as_ref().map_or(true, Vec::is_empty) && self.has_fallback() {
            result = dns.LookupIP(domain, self.fallback4, self.fallback6).await;
        }
        match result {
            Ok(ips) if ips.is_empty() => Err(XrayError::Dns("empty response".into())),
            other => other,
        }
    }

    fn filter_system(&self, ips: Vec<IpAddr>) -> Result<Vec<IpAddr>> {
        if ips.is_empty() {
            return Err(XrayError::Dns("empty response".into()));
        }
        let only4 = ips
            .iter()
            .filter(|ip| ip.is_ipv4())
            .copied()
            .collect::<Vec<_>>();
        let only6 = ips
            .iter()
            .filter(|ip| ip.is_ipv6())
            .copied()
            .collect::<Vec<_>>();
        if self.prefer4 && self.prefer6 {
            return Ok(ips);
        }
        if self.prefer4 {
            if !only4.is_empty() {
                return Ok(only4);
            }
            if self.fallback6 && !only6.is_empty() {
                return Ok(only6);
            }
        } else if self.prefer6 {
            if !only6.is_empty() {
                return Ok(only6);
            }
            if self.fallback4 && !only4.is_empty() {
                return Ok(only4);
            }
        }
        Err(XrayError::Dns("empty response".into()))
    }

    async fn system_lookup(&self, domain: &str, port: u16) -> Result<Vec<IpAddr>> {
        let ips = system_lookup(domain, port).await?;
        self.filter_system(ips)
    }
}

async fn system_lookup(domain: &str, port: u16) -> Result<Vec<IpAddr>> {
    Ok(tokio::net::lookup_host((domain, port))
        .await?
        .map(|addr| addr.ip())
        .collect())
}

struct Freedom {
    tag: String,
    strategy: Option<Strategy>,
    redirect_address: Option<Address>,
    redirect_port: Option<u16>,
    fragment: Option<Fragmenter>,
    noises: Vec<NoiseGenerator>,
    firewall: Vec<Firewall>,
    fast_block: Option<Block>,
    plain: bool,
    transport: Arc<dyn Dialer>,
    udp: UdpDialer,
    dns: Option<Arc<dyn DnsLookup>>,
    proxy_protocol: u32,
}

impl Freedom {
    fn apply_override(&self, dest: &Destination) -> Destination {
        let mut out = dest.clone();
        if let Some(address) = &self.redirect_address {
            out.Address = address.clone();
        }
        if let Some(port) = self.redirect_port {
            out.Port = port;
        }
        out
    }

    fn uses_dialer_proxy(&self) -> bool {
        self.udp.uses_dialer_proxy()
    }

    fn blocked(
        &self,
        network: Network,
        address: &Address,
        port: u16,
        default_rule: Option<&Firewall>,
    ) -> Option<Block> {
        for rule in &self.firewall {
            if rule.apply(network, address, port) {
                return match rule.action {
                    RuleAction::Block => rule.block.clone(),
                    RuleAction::Allow => None,
                };
            }
        }
        if let Some(rule) = default_rule
            && rule.apply(network, address, port)
        {
            return match rule.action {
                RuleAction::Block => rule.block.clone(),
                RuleAction::Allow => None,
            };
        }
        None
    }

    async fn firewall_ips(&self, domain: &str, port: u16) -> Result<Vec<IpAddr>> {
        match self.strategy {
            Some(strategy) => match &self.dns {
                Some(dns) => strategy.lookup(dns, domain).await,
                None => strategy.system_lookup(domain, port).await,
            },
            None => system_lookup(domain, port).await,
        }
    }

    async fn precheck(
        &self,
        dest: &Destination,
        default_rule: Option<&Firewall>,
    ) -> Result<Option<(Block, Destination)>> {
        if self.firewall.is_empty() && default_rule.is_none() {
            return Ok(None);
        }
        match &dest.Address {
            Address::Domain(domain) => {
                let ips = match self.firewall_ips(domain, dest.Port).await {
                    Ok(ips) => ips,
                    Err(error) => {
                        if self.strategy.is_some_and(|s| s.force) {
                            return Err(error);
                        }
                        log_general(
                            Severity::Info,
                            &format!("failed to get IP address for domain {domain}: {error}"),
                        );
                        Vec::new()
                    }
                };
                for ip in ips {
                    let address = Address::from(ip);
                    if let Some(block) =
                        self.blocked(dest.Network, &address, dest.Port, default_rule)
                    {
                        let mut blocked = dest.clone();
                        blocked.Address = address;
                        return Ok(Some((block, blocked)));
                    }
                }
            }
            address => {
                if let Some(block) = self.blocked(dest.Network, address, dest.Port, default_rule) {
                    return Ok(Some((block, dest.clone())));
                }
            }
        }
        Ok(None)
    }

    async fn resolve_dial_dest(&self, dest: &Destination) -> Result<Destination> {
        if self.uses_dialer_proxy() {
            return Ok(dest.clone());
        }
        let Address::Domain(domain) = &dest.Address else {
            return Ok(dest.clone());
        };
        let (Some(strategy), Some(dns)) = (self.strategy, &self.dns) else {
            return Ok(dest.clone());
        };
        // A TCP transport with TLS/WS/protocol wrappers must keep the domain
        // for SNI and transport headers; its base dialer applies sockopt
        // domainStrategy after the wrappers are established.
        if dest.Network == Network::TCP && !self.plain {
            return Ok(dest.clone());
        }
        match strategy.lookup(dns, domain).await {
            Ok(ips) => {
                let Some(ip) = ips.choose(&mut rand::thread_rng()).copied() else {
                    return Ok(dest.clone());
                };
                let mut out = dest.clone();
                out.Address = Address::from(ip);
                Ok(out)
            }
            Err(error) => {
                if strategy.force {
                    return Err(error);
                }
                log_general(
                    Severity::Info,
                    &format!("failed to get IP address for domain {domain}: {error}"),
                );
                Ok(dest.clone())
            }
        }
    }
}

impl Freedom {
    async fn connect_tcp(
        &self,
        ctx: SessionContext,
        stream: BoxedStream,
    ) -> Result<Option<(BoxedStream, BoxedStream)>> {
        let original = ctx.destination;
        if let Some(block) = &self.fast_block {
            block.tcp(&original, stream).await?;
            return Ok(None);
        }
        let uses_dialer_proxy = self.uses_dialer_proxy();
        let default_rule = if uses_dialer_proxy {
            None
        } else {
            default_rule(&ctx.inbound_protocol)
        };
        let dest = self.apply_override(&original);
        if !uses_dialer_proxy
            && let Some((block, blocked)) = self.precheck(&dest, default_rule).await?
        {
            block.tcp(&blocked, stream).await?;
            return Ok(None);
        }
        let mut dial_dest = self.resolve_dial_dest(&dest).await?;
        dial_dest.Network = Network::TCP;
        let remote = self.dial_tcp_dest(&dial_dest).await?;
        if xray_common::log::IsSeverityEnabled(Severity::Info) {
            log_general(
                Severity::Info,
                &format!(
                    "connection opened to {dial_dest}, local endpoint {}, remote endpoint {}",
                    remote
                        .local_addr()
                        .map_or_else(|| "unknown".to_owned(), |addr| addr.to_string()),
                    remote
                        .peer_addr()
                        .map_or_else(|| "unknown".to_owned(), |addr| addr.to_string())
                ),
            );
        }
        if !uses_dialer_proxy
            && matches!(dest.Address, Address::Domain(_))
            && (default_rule.is_some() || !self.firewall.is_empty())
            && let Some(peer) = remote.peer_addr()
        {
            let remote_dest = Destination::from_socket(Network::TCP, peer);
            if let Some(block) = self.blocked(
                Network::TCP,
                &remote_dest.Address,
                remote_dest.Port,
                default_rule,
            ) {
                drop(remote);
                block.tcp(&remote_dest, stream).await?;
                return Ok(None);
            }
        }
        Ok(Some((stream, remote)))
    }
}

#[async_trait]
impl OutboundHandler for Freedom {
    fn tag(&self) -> &str {
        &self.tag
    }

    async fn start(
        &self,
        dispatcher: Arc<dyn Dispatcher>,
        _cancel: CancellationToken,
    ) -> Result<()> {
        self.udp.start(&dispatcher)
    }

    async fn handle_tcp(&self, ctx: SessionContext, stream: BoxedStream) -> Result<()> {
        let Some((mut stream, mut remote)) = Box::pin(self.connect_tcp(ctx, stream)).await? else {
            return Ok(());
        };
        match &self.fragment {
            Some(fragment) => Box::pin(relay_fragmented(stream, remote, fragment)).await,
            None => {
                xray_common::copy_bidirectional_adaptive(&mut stream, &mut remote).await?;
                Ok(())
            }
        }
    }

    async fn handle_udp(&self, ctx: SessionContext, conn: Box<dyn PacketConn>) -> Result<()> {
        let original = ctx.destination.clone();
        if let Some(block) = &self.fast_block {
            return block.udp(&original, conn).await;
        }
        let uses_dialer_proxy = self.uses_dialer_proxy();
        let default_rule = if uses_dialer_proxy {
            None
        } else {
            default_rule(&ctx.inbound_protocol)
        };
        let dest = self.apply_override(&original);
        if !uses_dialer_proxy
            && let Some((block, blocked)) = self.precheck(&dest, default_rule).await?
        {
            return block.udp(&blocked, conn).await;
        }
        let mut dial_dest = self.resolve_dial_dest(&dest).await?;
        dial_dest.Network = Network::UDP;
        let inner = self.udp.dial(&dial_dest).await?;
        let remote = UdpConn::new(
            inner,
            original,
            dial_dest,
            self.redirect_address.clone(),
            self.redirect_port,
            self.firewall.clone(),
            default_rule.cloned(),
            self.strategy,
            self.dns.clone(),
            self.noises.clone(),
            uses_dialer_proxy,
        );
        xray_common::relay_packets(conn, Box::new(remote)).await
    }

    async fn dial_tcp(&self, dest: &Destination) -> Result<BoxedStream> {
        let original = dest.clone();
        if let Some(block) = &self.fast_block {
            return Ok(block.tcp_endpoint(original));
        }
        let uses_dialer_proxy = self.uses_dialer_proxy();
        let dest = self.apply_override(dest);
        if !uses_dialer_proxy && let Some((block, blocked)) = self.precheck(&dest, None).await? {
            return Ok(block.tcp_endpoint(blocked));
        }
        let mut dial_dest = self.resolve_dial_dest(&dest).await?;
        dial_dest.Network = Network::TCP;
        let remote = self.dial_tcp_dest(&dial_dest).await?;
        if !uses_dialer_proxy
            && matches!(dest.Address, Address::Domain(_))
            && !self.firewall.is_empty()
            && let Some(peer) = remote.peer_addr()
        {
            let remote_dest = Destination::from_socket(Network::TCP, peer);
            if let Some(block) =
                self.blocked(Network::TCP, &remote_dest.Address, remote_dest.Port, None)
            {
                drop(remote);
                return Ok(block.tcp_endpoint(remote_dest));
            }
        }
        match &self.fragment {
            Some(fragment) => {
                let fragment = fragment.clone();
                Ok(tcp_pipe(move |local| async move {
                    relay_fragmented(local, remote, &fragment).await
                }))
            }
            None => Ok(remote),
        }
    }

    async fn dial_udp(&self, dest: &Destination) -> Result<Box<dyn PacketConn>> {
        let original = dest.clone();
        if let Some(block) = &self.fast_block {
            return Ok(block.udp_endpoint(original));
        }
        let uses_dialer_proxy = self.uses_dialer_proxy();
        let dest = self.apply_override(dest);
        if !uses_dialer_proxy && let Some((block, blocked)) = self.precheck(&dest, None).await? {
            return Ok(block.udp_endpoint(blocked));
        }
        let mut dial_dest = self.resolve_dial_dest(&dest).await?;
        dial_dest.Network = Network::UDP;
        let inner = self.udp.dial(&dial_dest).await?;
        let conn = UdpConn::new(
            inner,
            original,
            dial_dest,
            self.redirect_address.clone(),
            self.redirect_port,
            self.firewall.clone(),
            None,
            self.strategy,
            self.dns.clone(),
            self.noises.clone(),
            uses_dialer_proxy,
        );
        Ok(Box::new(conn))
    }
}

impl Freedom {
    async fn dial_tcp_dest(&self, dest: &Destination) -> Result<BoxedStream> {
        let stream = match self.udp.dial_tcp_via_proxy(dest).await? {
            Some(stream) => stream,
            None => self.transport.Dial(dest).await?,
        };
        if self.proxy_protocol != 0 {
            let settings = serde_json::json!({"version": self.proxy_protocol});
            return xray_transport::finalmask::proxy_protocol::WrapClient(stream, &settings);
        }
        Ok(stream)
    }
}

async fn relay_fragmented(
    stream: BoxedStream,
    remote: BoxedStream,
    fragment: &Fragmenter,
) -> Result<()> {
    let (mut client_read, mut client_write) = tokio::io::split(stream);
    let (mut remote_read, mut remote_write) = tokio::io::split(remote);
    let uplink = async {
        let mut buf = vec![0u8; 8192];
        let mut count = 0u64;
        loop {
            let n = client_read.read(&mut buf).await?;
            if n == 0 {
                remote_write.shutdown().await?;
                return Ok::<(), XrayError>(());
            }
            count += 1;
            fragment
                .write_chunk(&mut remote_write, &buf[..n], count)
                .await?;
        }
    };
    let downlink = async {
        tokio::io::copy(&mut remote_read, &mut client_write).await?;
        client_write.shutdown().await?;
        Ok::<(), XrayError>(())
    };
    tokio::try_join!(uplink, downlink)?;
    Ok(())
}

#[derive(Clone)]
struct Fragmenter {
    packets_from: u64,
    packets_to: u64,
    length_min: u64,
    length_max: u64,
    interval_min: u64,
    interval_max: u64,
    max_split_min: u64,
    max_split_max: u64,
}

impl Fragmenter {
    fn from_config(config: &Fragment) -> Result<Self> {
        let (packets_from, packets_to) = match config.Packets.trim().to_ascii_lowercase().as_str() {
            "tlshello" => (0, 1),
            "" => (0, 0),
            other => {
                let range: Int32Range = other
                    .parse()
                    .map_err(|_| XrayError::Config("Invalid PacketsFrom".into()))?;
                if range.From <= 0 {
                    return Err(XrayError::Config("PacketsFrom can't be 0".into()));
                }
                (range.From as u64, range.To as u64)
            }
        };
        if config.Length.From <= 0 {
            return Err(XrayError::Config("LengthMin can't be 0".into()));
        }
        if config.Interval.From < 0 {
            return Err(XrayError::Config("Interval can't be negative".into()));
        }
        let max_split = config.MaxSplit.unwrap_or_default();
        Ok(Self {
            packets_from,
            packets_to,
            length_min: config.Length.From.max(1) as u64,
            length_max: config.Length.To.max(config.Length.From).max(1) as u64,
            interval_min: config.Interval.From.max(0) as u64,
            interval_max: config.Interval.To.max(config.Interval.From.max(0)) as u64,
            max_split_min: max_split.From.max(0) as u64,
            max_split_max: max_split.To.max(max_split.From.max(0)) as u64,
        })
    }

    fn random(min: u64, max: u64) -> u64 {
        if max <= min {
            min
        } else {
            rand::thread_rng().gen_range(min..=max)
        }
    }

    async fn sleep_interval(&self) {
        if self.interval_max == 0 && self.interval_min == 0 {
            return;
        }
        let ms = Self::random(self.interval_min, self.interval_max);
        if ms > 0 {
            sleep(Duration::from_millis(ms)).await;
        }
    }

    async fn write_chunk<W: AsyncWrite + Unpin>(
        &self,
        writer: &mut W,
        data: &[u8],
        count: u64,
    ) -> Result<()> {
        if self.packets_from == 0 && self.packets_to == 1 {
            if count != 1 || data.len() <= 5 || data[0] != 22 {
                writer.write_all(data).await?;
                return Ok(());
            }
            let record_len = 5 + (((data[3] as usize) << 8) | data[4] as usize);
            if data.len() < record_len {
                writer.write_all(data).await?;
                return Ok(());
            }
            let payload = &data[5..record_len];
            let mut combined = Vec::new();
            let max_split = Self::random(self.max_split_min, self.max_split_max);
            let mut split_num = 0u64;
            let mut from = 0usize;
            loop {
                let mut to = from + Self::random(self.length_min, self.length_max) as usize;
                split_num += 1;
                if to > payload.len() || (max_split > 0 && split_num >= max_split) {
                    to = payload.len();
                }
                let len = to - from;
                let mut record = Vec::with_capacity(5 + len);
                record.extend_from_slice(&data[..3]);
                record.extend_from_slice(&(len as u16).to_be_bytes());
                record.extend_from_slice(&payload[from..to]);
                if self.interval_max == 0 {
                    combined.extend_from_slice(&record);
                } else {
                    writer.write_all(&record).await?;
                    self.sleep_interval().await;
                }
                from = to;
                if from >= payload.len() {
                    if !combined.is_empty() {
                        writer.write_all(&combined).await?;
                    }
                    if data.len() > record_len {
                        writer.write_all(&data[record_len..]).await?;
                    }
                    return Ok(());
                }
            }
        }
        if self.packets_from != 0 && (count < self.packets_from || count > self.packets_to) {
            writer.write_all(data).await?;
            return Ok(());
        }
        let max_split = Self::random(self.max_split_min, self.max_split_max);
        let mut split_num = 0u64;
        let mut from = 0usize;
        while from < data.len() {
            let mut to = from + Self::random(self.length_min, self.length_max) as usize;
            split_num += 1;
            if to > data.len() || (max_split > 0 && split_num >= max_split) {
                to = data.len();
            }
            writer.write_all(&data[from..to]).await?;
            from = to;
            self.sleep_interval().await;
        }
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ApplyTo {
    Ip,
    Ipv4,
    Ipv6,
}

#[derive(Clone)]
struct NoiseGenerator {
    packet: Option<Bytes>,
    length: (u64, u64),
    delay: (u64, u64),
    apply_to: ApplyTo,
}

impl NoiseGenerator {
    fn parse(config: &Noise) -> Result<Self> {
        let raw = config.Packet.trim();
        let delay = config.Delay.unwrap_or_default();
        let apply_to = match config.ApplyTo.trim().to_ascii_lowercase().as_str() {
            "" | "ip" | "all" => ApplyTo::Ip,
            "ipv4" => ApplyTo::Ipv4,
            "ipv6" => ApplyTo::Ipv6,
            _ => return Err(XrayError::Config("invalid noise applyTo".into())),
        };
        let delay = (
            delay.From.max(0) as u64,
            delay.To.max(delay.From.max(0)) as u64,
        );
        match config.Type.trim() {
            "rand" => {
                let range: Int32Range = raw
                    .parse()
                    .map_err(|_| XrayError::Config("invalid noise random length".into()))?;
                if range.From <= 0 {
                    return Err(XrayError::Config(
                        "noise random length cannot be zero".into(),
                    ));
                }
                Ok(Self {
                    packet: None,
                    length: (range.From as u64, range.To as u64),
                    delay,
                    apply_to,
                })
            }
            "str" => Ok(Self {
                packet: Some(Bytes::copy_from_slice(raw.as_bytes())),
                length: (0, 0),
                delay,
                apply_to,
            }),
            "hex" => Ok(Self {
                packet: Some(Bytes::from(
                    hex::decode(raw).map_err(|_| XrayError::Config("invalid hex noise".into()))?,
                )),
                length: (0, 0),
                delay,
                apply_to,
            }),
            "base64" => {
                let normalized = raw.replace('+', "-").replace('/', "_").replace('=', "");
                let decoded = URL_SAFE_NO_PAD
                    .decode(normalized)
                    .map_err(|_| XrayError::Config("invalid base64 noise".into()))?;
                Ok(Self {
                    packet: Some(Bytes::from(decoded)),
                    length: (0, 0),
                    delay,
                    apply_to,
                })
            }
            _ => Err(XrayError::Config(
                "invalid noise packet type, expected rand/str/hex/base64".into(),
            )),
        }
    }

    fn matches(&self, address: &Address) -> bool {
        match self.apply_to {
            ApplyTo::Ip => true,
            ApplyTo::Ipv4 => !matches!(address, Address::IPv6(_)),
            ApplyTo::Ipv6 => !matches!(address, Address::IPv4(_)),
        }
    }

    fn render(&self) -> Result<Bytes> {
        if let Some(packet) = &self.packet {
            return Ok(packet.clone());
        }
        let length = if self.length.1 <= self.length.0 {
            self.length.0
        } else {
            rand::thread_rng().gen_range(self.length.0..=self.length.1)
        };
        let length = usize::try_from(length)
            .map_err(|_| XrayError::Config("noise packet too large".into()))?;
        let mut data = vec![0u8; length];
        rand::thread_rng().fill(&mut data[..]);
        Ok(Bytes::from(data))
    }

    async fn wait_delay(&self) {
        if self.delay.0 == 0 && self.delay.1 == 0 {
            return;
        }
        let ms = if self.delay.1 <= self.delay.0 {
            self.delay.0
        } else {
            rand::thread_rng().gen_range(self.delay.0..=self.delay.1)
        };
        if ms > 0 {
            sleep(Duration::from_millis(ms)).await;
        }
    }
}

struct UdpConn {
    inner: Box<dyn PacketConn>,
    original: Destination,
    dial_dest: Destination,
    redirect_address: Option<Address>,
    redirect_port: Option<u16>,
    firewall: Vec<Firewall>,
    default_rule: Option<Firewall>,
    strategy: Option<Strategy>,
    dns: Option<Arc<dyn DnsLookup>>,
    noises: Vec<NoiseGenerator>,
    uses_dialer_proxy: bool,
    first_write: bool,
    resolved: HashMap<String, IpAddr>,
}

impl UdpConn {
    #[allow(clippy::too_many_arguments)]
    fn new(
        inner: Box<dyn PacketConn>,
        original: Destination,
        dial_dest: Destination,
        redirect_address: Option<Address>,
        redirect_port: Option<u16>,
        firewall: Vec<Firewall>,
        default_rule: Option<Firewall>,
        strategy: Option<Strategy>,
        dns: Option<Arc<dyn DnsLookup>>,
        noises: Vec<NoiseGenerator>,
        uses_dialer_proxy: bool,
    ) -> Self {
        Self {
            inner,
            original,
            dial_dest,
            redirect_address,
            redirect_port,
            firewall,
            default_rule,
            strategy,
            dns,
            noises,
            uses_dialer_proxy,
            first_write: true,
            resolved: HashMap::new(),
        }
    }

    fn is_overridden(&self) -> bool {
        self.redirect_address.is_some() || self.redirect_port.is_some()
    }

    fn blocked(&self, address: &Address, port: u16) -> bool {
        if self.uses_dialer_proxy {
            return false;
        }
        if self.firewall.is_empty() && self.default_rule.is_none() {
            return false;
        }
        for rule in &self.firewall {
            if rule.apply(Network::UDP, address, port) {
                return matches!(rule.action, RuleAction::Block);
            }
        }
        if let Some(rule) = &self.default_rule
            && rule.apply(Network::UDP, address, port)
        {
            return matches!(rule.action, RuleAction::Block);
        }
        false
    }

    async fn resolve_packet_domain(&mut self, domain: &str, port: u16) -> Option<IpAddr> {
        if let Some(ip) = self.resolved.get(domain) {
            return Some(*ip);
        }
        if let Some(strategy) = self.strategy {
            let result = match &self.dns {
                Some(dns) => strategy.lookup(dns, domain).await,
                None => strategy.system_lookup(domain, port).await,
            };
            match result {
                Ok(ips) => {
                    if let Some(ip) = ips.choose(&mut rand::thread_rng()).copied() {
                        self.resolved.insert(domain.to_owned(), ip);
                        return Some(ip);
                    }
                }
                Err(error) => {
                    if strategy.force {
                        log_general(
                            Severity::Info,
                            &format!("failed to get IP address for domain {domain}: {error}"),
                        );
                        return None;
                    }
                }
            }
        }
        match system_lookup(domain, port).await {
            Ok(ips) => {
                if let Some(ip) = ips.into_iter().next() {
                    self.resolved.insert(domain.to_owned(), ip);
                    return Some(ip);
                }
                None
            }
            Err(error) => {
                log_general(
                    Severity::Info,
                    &format!("failed to get IP address for domain {domain}: {error}"),
                );
                None
            }
        }
    }
}

#[async_trait]
impl PacketConn for UdpConn {
    async fn read_packet(&mut self) -> Result<UdpPacket> {
        loop {
            let packet = self.inner.read_packet().await?;
            let source = packet.source.or_else(|| packet.destination.socket_addr());
            if let Some(source) = source {
                let address = Address::from(source.ip());
                if self.blocked(&address, source.port()) {
                    continue;
                }
            }
            let (source, destination) = if self.is_overridden() {
                (
                    self.original.socket_addr().or(source),
                    self.original.clone(),
                )
            } else if matches!(self.original.Address, Address::Domain(_)) {
                (
                    source,
                    Destination {
                        Network: Network::UDP,
                        Address: self.original.Address.clone(),
                        Port: source.map_or(self.original.Port, |s| s.port()),
                    },
                )
            } else if let Some(source) = source {
                (Some(source), Destination::from_socket(Network::UDP, source))
            } else {
                (None, self.original.clone())
            };
            return Ok(UdpPacket {
                payload: packet.payload,
                source,
                destination,
            });
        }
    }

    async fn write_packet(&mut self, mut packet: UdpPacket) -> Result<()> {
        if let Some(address) = &self.redirect_address {
            packet.destination.Address = address.clone();
        }
        if let Some(port) = self.redirect_port {
            packet.destination.Port = port;
        }
        packet.destination.Network = Network::UDP;

        if !self.uses_dialer_proxy && (!self.firewall.is_empty() || self.default_rule.is_some()) {
            if let Address::Domain(domain) = packet.destination.Address.clone() {
                let Some(ip) = self
                    .resolve_packet_domain(&domain, packet.destination.Port)
                    .await
                else {
                    return Ok(());
                };
                packet.destination.Address = Address::from(ip);
            }
            if self.blocked(&packet.destination.Address, packet.destination.Port) {
                return Ok(());
            }
        }

        if self.first_write {
            self.first_write = false;
            if self.redirect_port != Some(53) {
                let remote = self.dial_dest.Address.clone();
                for noise in &self.noises {
                    if !noise.matches(&remote) {
                        continue;
                    }
                    let payload = noise.render()?;
                    self.inner
                        .write_packet(UdpPacket {
                            payload,
                            source: None,
                            destination: self.dial_dest.clone(),
                        })
                        .await?;
                    noise.wait_delay().await;
                }
            }
        }
        self.inner.write_packet(packet).await
    }

    async fn close(&mut self) -> Result<()> {
        self.inner.close().await
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RuleAction {
    Allow,
    Block,
}

#[derive(Clone)]
struct Firewall {
    action: RuleAction,
    all_networks: bool,
    tcp: bool,
    udp: bool,
    ports: PortList,
    ip: Option<IPMatcher>,
    block: Option<Block>,
}

impl Firewall {
    fn build(rule: FreedomFirewallConfig, geo: &GeoDataLoader) -> Result<Self> {
        let action = match rule.Action.trim().to_ascii_lowercase().as_str() {
            "allow" => RuleAction::Allow,
            "block" => RuleAction::Block,
            _ => return Err(XrayError::Config("unknown firewall action".into())),
        };
        let mut tcp = false;
        let mut udp = false;
        let all_networks = rule.Network.is_empty();
        if all_networks {
            tcp = true;
            udp = true;
        } else {
            for network in &rule.Network {
                match network.trim().to_ascii_lowercase().as_str() {
                    "tcp" => tcp = true,
                    "udp" => udp = true,
                    "unix" => {}
                    _ => return Err(XrayError::Config("unknown firewall network".into())),
                }
            }
        }
        let ip = if rule.IP.is_empty() {
            None
        } else {
            Some(geo.compile_ips(&rule.IP)?)
        };
        let block = if action == RuleAction::Block {
            let level = if rule.LogLevel.is_empty() {
                "info"
            } else {
                rule.LogLevel.as_str()
            };
            Some(Block::new(rule.Delay, level, rule.Reply)?)
        } else {
            None
        };
        Ok(Self {
            action,
            all_networks,
            tcp,
            udp,
            ports: rule.Port,
            ip,
            block,
        })
    }

    fn apply(&self, network: Network, address: &Address, port: u16) -> bool {
        let network_ok = match network {
            Network::TCP => self.tcp,
            Network::UDP => self.udp,
        };
        if !network_ok {
            return false;
        }
        if !self.ports.0.is_empty() && !self.ports.Contains(port) {
            return false;
        }
        match &self.ip {
            Some(matcher) => address.IP().is_some_and(|ip| matcher.Match(ip)),
            None => true,
        }
    }

    fn is_wildcard_block(&self) -> bool {
        self.action == RuleAction::Block
            && self.all_networks
            && self.ports.0.is_empty()
            && self.ip.is_none()
    }

    fn default_private() -> Self {
        // IANA special-purpose address registries, matching
        // common/geodata/consts.go's privateIPMatcher.
        const PRIVATE: &[&str] = &[
            "0.0.0.0/8",
            "0.0.0.0/32",
            "10.0.0.0/8",
            "100.64.0.0/10",
            "127.0.0.0/8",
            "169.254.0.0/16",
            "172.16.0.0/12",
            "192.0.0.0/29",
            "192.0.0.8/32",
            "192.0.0.9/32",
            "192.0.0.10/32",
            "192.0.0.170/32",
            "192.0.0.171/32",
            "192.0.2.0/24",
            "192.52.193.0/24",
            "192.88.99.2/32",
            "192.168.0.0/16",
            "198.18.0.0/15",
            "198.51.100.0/24",
            "203.0.113.0/24",
            "240.0.0.0/4",
            "255.255.255.255/32",
            "224.0.0.0/4",
            "::1/128",
            "::/128",
            "64:ff9b::/96",
            "64:ff9b:1::/48",
            "100::/64",
            "100:0:0:1::/64",
            "2001::/32",
            "2001:1::1/128",
            "2001:1::2/128",
            "2001:1::3/128",
            "2001:2::/48",
            "2001:3::/32",
            "2001:20::/28",
            "2001:30::/28",
            "2001:db8::/32",
            "2002::/16",
            "3fff::/20",
            "5f00::/16",
            "fc00::/7",
            "fe80::/10",
            "ff00::/8",
        ];
        let matcher = GeoDataLoader::default()
            .compile_ips(PRIVATE)
            .expect("static private IP rules");
        Self {
            action: RuleAction::Block,
            all_networks: true,
            tcp: true,
            udp: true,
            ports: PortList::default(),
            ip: Some(matcher),
            block: Some(Block::new(None, "warning", None).expect("default block rule")),
        }
    }

    fn block_all() -> Self {
        Self {
            action: RuleAction::Block,
            all_networks: true,
            tcp: true,
            udp: true,
            ports: PortList::default(),
            ip: None,
            block: Some(Block::new(None, "warning", None).expect("default block rule")),
        }
    }
}

static PRIVATE_RULE: LazyLock<Firewall> = LazyLock::new(Firewall::default_private);
static BLOCK_ALL_RULE: LazyLock<Firewall> = LazyLock::new(Firewall::block_all);

fn default_rule(inbound_protocol: &str) -> Option<&'static Firewall> {
    match inbound_protocol {
        "vless-reverse" => Some(&*BLOCK_ALL_RULE),
        "vless" | "vmess" | "trojan" | "hysteria" | "wireguard" | "masque" => Some(&*PRIVATE_RULE),
        protocol if protocol.starts_with("shadowsocks") => Some(&*PRIVATE_RULE),
        _ => None,
    }
}

pub(crate) struct UdpDialer {
    base: Arc<dyn SystemDialer>,
    sockopt: Option<SocketConfig>,
    dialer_proxy: String,
    dispatcher: OnceLock<Weak<dyn Dispatcher>>,
}

impl UdpDialer {
    pub(crate) fn new(cfg: &OutboundDetourConfig, ctx: &ProxyBuildContext) -> Self {
        let sockopt = cfg
            .StreamSetting
            .as_ref()
            .and_then(|s| s.SocketSettings.clone());
        Self::from_sockopt(ctx.base_dialer.clone(), sockopt)
    }

    pub(crate) fn from_sockopt(base: Arc<dyn SystemDialer>, sockopt: Option<SocketConfig>) -> Self {
        let dialer_proxy = sockopt
            .as_ref()
            .map(|s| s.DialerProxy.clone())
            .unwrap_or_default();
        Self {
            base,
            sockopt,
            dialer_proxy,
            dispatcher: OnceLock::new(),
        }
    }

    pub(crate) fn uses_dialer_proxy(&self) -> bool {
        !self.dialer_proxy.is_empty()
    }

    pub(crate) fn start(&self, dispatcher: &Arc<dyn Dispatcher>) -> Result<()> {
        self.dispatcher
            .set(Arc::downgrade(dispatcher))
            .map_err(|_| XrayError::Config("freedom dialer already started".into()))
    }

    async fn dispatcher(&self) -> Result<Arc<dyn Dispatcher>> {
        self.dispatcher
            .get()
            .and_then(Weak::upgrade)
            .ok_or_else(|| XrayError::Routing("dialerProxy outbound manager unavailable".into()))
    }

    pub(crate) async fn dial(&self, dest: &Destination) -> Result<Box<dyn PacketConn>> {
        if !self.dialer_proxy.is_empty() {
            return self
                .dispatcher()
                .await?
                .dial_outbound_udp(&self.dialer_proxy, dest)
                .await;
        }
        let socket = self.base.DialUDP(dest, self.sockopt.as_ref()).await?;
        Ok(Box::new(SocketConn::new(socket, dest.clone())?))
    }

    pub(crate) async fn dial_tcp_via_proxy(
        &self,
        dest: &Destination,
    ) -> Result<Option<BoxedStream>> {
        if self.dialer_proxy.is_empty() {
            return Ok(None);
        }
        let stream = self
            .dispatcher()
            .await?
            .dial_outbound_tcp(&self.dialer_proxy, dest)
            .await?;
        Ok(Some(stream))
    }
}

struct SocketConn {
    socket: UdpSocket,
    dest: Destination,
    peer: SocketAddr,
    buffer: Vec<u8>,
}

impl SocketConn {
    fn new(socket: UdpSocket, dest: Destination) -> Result<Self> {
        let peer = socket
            .peer_addr()
            .ok()
            .or_else(|| dest.socket_addr())
            .ok_or_else(|| XrayError::Config("unconnected UDP socket".into()))?;
        Ok(Self {
            socket,
            dest,
            peer,
            buffer: vec![0u8; 65535],
        })
    }
}

#[async_trait]
impl PacketConn for SocketConn {
    async fn read_packet(&mut self) -> Result<UdpPacket> {
        let n = self.socket.recv(&mut self.buffer).await?;
        Ok(UdpPacket {
            payload: Bytes::copy_from_slice(&self.buffer[..n]),
            source: Some(self.peer),
            destination: self.dest.clone(),
        })
    }

    async fn write_packet(&mut self, packet: UdpPacket) -> Result<()> {
        self.socket.send(&packet.payload).await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ReverseRegistry;
    use base64::engine::general_purpose::STANDARD;
    use serde_json::json;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::sync::mpsc;
    use tokio::time::timeout;
    use xray_common::PacketPipe;
    use xray_transport::DefaultSystemDialer;

    struct NoReverse;

    #[async_trait::async_trait]
    impl ReverseRegistry for NoReverse {
        async fn register_portal_session(
            &self,
            _tag: &str,
            _sender: mpsc::Sender<(Destination, BoxedStream)>,
        ) -> Result<()> {
            Err(XrayError::Unsupported("test".into()))
        }

        async fn dial_portal(&self, _tag: &str, _dest: Destination) -> Result<BoxedStream> {
            Err(XrayError::Unsupported("test".into()))
        }
    }

    struct PanicDialer {
        called: AtomicBool,
    }

    impl PanicDialer {
        fn new() -> Self {
            Self {
                called: AtomicBool::new(false),
            }
        }
    }

    #[async_trait::async_trait]
    impl SystemDialer for PanicDialer {
        async fn DialTCP(
            &self,
            _dest: &Destination,
            _sockopt: Option<&SocketConfig>,
        ) -> Result<BoxedStream> {
            self.called.store(true, Ordering::SeqCst);
            Err(XrayError::Unsupported("must not dial".into()))
        }

        async fn DialUDP(
            &self,
            _dest: &Destination,
            _sockopt: Option<&SocketConfig>,
        ) -> Result<UdpSocket> {
            self.called.store(true, Ordering::SeqCst);
            Err(XrayError::Unsupported("must not dial".into()))
        }
    }

    fn ctx(base: Arc<dyn SystemDialer>, dns: Option<Arc<dyn DnsLookup>>) -> ProxyBuildContext {
        ProxyBuildContext {
            base_dialer: base,
            dns,
            reverse: Arc::new(NoReverse),
        }
    }

    fn outbound(settings: serde_json::Value) -> OutboundDetourConfig {
        OutboundDetourConfig {
            Tag: "direct".into(),
            Protocol: "freedom".into(),
            Settings: settings,
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn unconditional_block_fast_path() -> Result<()> {
        let reply = STANDARD.encode(b"blocked");
        let cfg = outbound(json!({
            "firewall": [{
                "action": "block",
                "delay": 0,
                "reply": {"type": "custom", "customResponseData": reply}
            }]
        }));
        let dialer = Arc::new(PanicDialer::new());
        let handler = New(&cfg, &ctx(dialer.clone(), None))?;

        let dest: Destination = "tcp:blocked.invalid:443".parse()?;
        let session = SessionContext::new("in", "127.0.0.1:1234".parse().unwrap(), dest);
        let (mut client, server) = tokio::io::duplex(1024);
        let task = tokio::spawn(async move {
            let _ = handler.handle_tcp(session, Box::new(server)).await;
        });
        let mut got = vec![0; 7];
        timeout(Duration::from_secs(1), client.read_exact(&mut got))
            .await
            .map_err(|_| XrayError::Timeout)??;
        assert_eq!(&got, b"blocked");
        task.abort();
        assert!(!dialer.called.load(Ordering::SeqCst));

        let cfg = outbound(json!({
            "firewall": [{
                "action": "block",
                "delay": 0,
                "reply": {"type": "custom", "customResponseData": STANDARD.encode(b"blocked")}
            }]
        }));
        let dialer = Arc::new(PanicDialer::new());
        let handler = New(&cfg, &ctx(dialer.clone(), None))?;
        let dest: Destination = "udp:blocked.invalid:443".parse()?;
        let session = SessionContext::new("in", "127.0.0.1:1234".parse().unwrap(), dest);
        let (handler_side, mut client_side) = PacketPipe::pair(4);
        let task = tokio::spawn(async move {
            let _ = handler.handle_udp(session, Box::new(handler_side)).await;
        });
        let packet = timeout(Duration::from_secs(1), client_side.read_packet())
            .await
            .map_err(|_| XrayError::Timeout)??;
        assert_eq!(&packet.payload[..], b"blocked");
        task.abort();
        assert!(!dialer.called.load(Ordering::SeqCst));
        Ok(())
    }

    #[test]
    fn firewall_matching_and_defaults() -> Result<()> {
        let geo = GeoDataLoader::default();
        let rule_json = json!({
            "action": "block",
            "network": "tcp",
            "port": "53,443",
            "ip": ["10.0.0.0/8"]
        });
        let rule: FreedomFirewallConfig =
            serde_json::from_value(rule_json).map_err(|e| XrayError::Config(e.to_string()))?;
        let rule = Firewall::build(rule, &geo)?;
        assert!(rule.apply(Network::TCP, &"10.1.2.3".parse()?, 443));
        assert!(!rule.apply(Network::TCP, &"10.1.2.3".parse()?, 80));
        assert!(!rule.apply(Network::UDP, &"10.1.2.3".parse()?, 443));
        assert!(!rule.apply(Network::TCP, &"example.com".parse()?, 443));

        assert!(
            default_rule("vless")
                .unwrap()
                .apply(Network::TCP, &"127.0.0.1".parse()?, 80)
        );
        assert!(default_rule("shadowsocks-2022").unwrap().apply(
            Network::UDP,
            &"fe80::1".parse()?,
            53
        ));
        assert!(default_rule("dokodemo-door").is_none());
        assert!(default_rule("vless-reverse").unwrap().apply(
            Network::TCP,
            &"8.8.8.8".parse()?,
            443
        ));
        Ok(())
    }

    #[tokio::test]
    async fn udp_noise_and_redirect() -> Result<()> {
        let server = UdpSocket::bind("127.0.0.1:0").await?;
        let server_addr = server.local_addr()?;
        let cfg = outbound(json!({
            "noises": [
                {"type": "str", "packet": "noise"},
                {"type": "hex", "packet": "aabb"}
            ]
        }));
        let handler = New(&cfg, &ctx(Arc::new(DefaultSystemDialer::default()), None))?;
        let target: Destination = format!("udp:{server_addr}").parse()?;
        let mut conn = handler.dial_udp(&target).await?;
        conn.write_packet(UdpPacket {
            destination: target.clone(),
            payload: Bytes::from_static(b"data"),
            source: None,
        })
        .await?;
        let mut buf = [0u8; 64];
        let (n, _) = timeout(Duration::from_secs(1), server.recv_from(&mut buf))
            .await
            .map_err(|_| XrayError::Timeout)??;
        assert_eq!(&buf[..n], b"noise");
        let (n, _) = timeout(Duration::from_secs(1), server.recv_from(&mut buf))
            .await
            .map_err(|_| XrayError::Timeout)??;
        assert_eq!(&buf[..n], &[0xaa, 0xbb]);
        let (n, _) = timeout(Duration::from_secs(1), server.recv_from(&mut buf))
            .await
            .map_err(|_| XrayError::Timeout)??;
        assert_eq!(&buf[..n], b"data");

        let redirect_target = UdpSocket::bind("127.0.0.1:0").await?;
        let redirect_addr = redirect_target.local_addr()?;
        let cfg = outbound(json!({"redirect": redirect_addr.to_string()}));
        let handler = New(&cfg, &ctx(Arc::new(DefaultSystemDialer::default()), None))?;
        let target: Destination = "udp:127.0.0.1:9".parse()?;
        let mut conn = handler.dial_udp(&target).await?;
        conn.write_packet(UdpPacket {
            destination: target,
            payload: Bytes::from_static(b"redirected"),
            source: None,
        })
        .await?;
        let (n, _) = timeout(Duration::from_secs(1), redirect_target.recv_from(&mut buf))
            .await
            .map_err(|_| XrayError::Timeout)??;
        assert_eq!(&buf[..n], b"redirected");
        Ok(())
    }

    #[tokio::test]
    async fn tls_hello_fragment_splits_records() -> Result<()> {
        let fragment = Fragmenter::from_config(&Fragment {
            Packets: "tlshello".into(),
            Length: Int32Range { From: 2, To: 2 },
            Interval: Int32Range { From: 0, To: 0 },
            MaxSplit: None,
        })?;
        let payload: Vec<u8> = (0..16).collect();
        let mut record = vec![22, 3, 3];
        record.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        record.extend_from_slice(&payload);
        let (mut writer, mut reader) = tokio::io::duplex(4096);
        fragment.write_chunk(&mut writer, &record, 1).await?;
        writer.shutdown().await?;
        let mut out = Vec::new();
        reader.read_to_end(&mut out).await?;
        let mut expected = Vec::new();
        for chunk in payload.chunks(2) {
            expected.extend_from_slice(&[22, 3, 3, 0, 2]);
            expected.extend_from_slice(chunk);
        }
        assert_eq!(out, expected);
        Ok(())
    }

    #[tokio::test]
    async fn proxy_protocol_header_precedes_tcp_payload() -> Result<()> {
        for version in [1u32, 2] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
            let addr = listener.local_addr()?;
            let cfg = outbound(json!({"proxyProtocol": version}));
            let handler = New(&cfg, &ctx(Arc::new(DefaultSystemDialer::default()), None))?;
            let target: Destination = format!("tcp:{addr}").parse()?;
            let mut stream = handler.dial_tcp(&target).await?;
            let server = async {
                let (mut conn, _) = listener.accept().await?;
                let mut received = Vec::new();
                conn.read_to_end(&mut received).await?;
                Ok::<_, XrayError>(received)
            };
            let client = async {
                stream.write_all(b"payload").await?;
                stream.shutdown().await?;
                Ok::<_, XrayError>(())
            };
            let (received, ()) = tokio::try_join!(server, client)?;
            if version == 1 {
                assert!(received.starts_with(b"PROXY TCP4 127.0.0.1 127.0.0.1 "));
                assert!(received.ends_with(b"payload"));
            } else {
                assert!(received.starts_with(b"\r\n\r\n\0\r\nQUIT\n\x21"));
                assert!(received.ends_with(b"payload"));
            }
        }
        Ok(())
    }
}
