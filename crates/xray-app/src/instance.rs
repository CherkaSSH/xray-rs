//! Assemble a running Xray instance from a JSON schema config.

#[cfg(feature = "extra-apps")]
use crate::geodata::{GeoDataDialer, GeoDataUpdater};
#[cfg(feature = "extra-apps")]
use crate::metrics::MetricsHandler;
use crate::{
    CommanderControl, InboundSummary,
    dispatcher::DefaultDispatcher,
    dns::DNS,
    fakedns::HolderMulti,
    log::RuntimeLog,
    observatory::Observer,
    registry::{
        InboundEntry, OutboundKind, Registry, SESSION_GATEWAY, SessionGateway, SniffPolicy,
        build_inbound_handler, build_outbound_handler, canonical_protocol, validate_outbound_graph,
        validate_sniffing,
    },
    router::Router,
};
use async_trait::async_trait;
use ipnet::IpNet;
use rand::Rng;
use std::{
    collections::{BTreeMap, HashSet},
    net::{IpAddr, SocketAddr},
    sync::{Arc, Weak},
    time::Duration,
};
use tokio::net::UdpSocket;
use tokio_util::sync::CancellationToken;
use xray_common::{BoxedStream, Destination, MemoryUser, PacketConn, Result, UdpPacket, XrayError};
use xray_config::*;
#[cfg(any(feature = "commander", feature = "extra-apps"))]
use xray_proxy::OutboundHandler;
use xray_proxy::{
    Dispatcher, DnsLookup, InboundHandler, ProxyBuildContext, ReverseRegistry,
    serve::ListenerScope,
};
use xray_transport::{DefaultSystemDialer, SystemDialer};

#[derive(Clone, Copy, Debug)]
enum SendThrough {
    None,
    Origin,
    Source,
    Fixed(IpAddr),
    Cidr(IpNet),
}

impl SendThrough {
    fn address(self) -> Option<IpAddr> {
        match self {
            Self::None => None,
            Self::Fixed(ip) => Some(ip),
            Self::Origin => SESSION_GATEWAY
                .try_with(|gateway: &SessionGateway| gateway.origin)
                .ok()
                .flatten(),
            Self::Source => SESSION_GATEWAY
                .try_with(|gateway: &SessionGateway| gateway.source)
                .ok()
                .flatten(),
            Self::Cidr(net) => Some(random_ip_in(net)),
        }
    }
}

fn random_ip_in(net: IpNet) -> IpAddr {
    let prefix = u32::from(net.prefix_len());
    match net.network() {
        IpAddr::V4(base) => {
            let host_bits = 32 - prefix;
            let mask: u64 = if host_bits == 32 {
                u64::from(u32::MAX)
            } else {
                (1u64 << host_bits) - 1
            };
            let base = u64::from(u32::from(base)) & !mask;
            let random = rand::thread_rng().gen_range(0..=mask);
            IpAddr::V4(((base | random) as u32).into())
        }
        IpAddr::V6(base) => {
            let host_bits = 128 - prefix;
            let mask: u128 = if host_bits == 128 {
                u128::MAX
            } else {
                (1u128 << host_bits) - 1
            };
            let base = u128::from(base) & !mask;
            let random = rand::random::<u128>() & mask;
            IpAddr::V6((base | random).into())
        }
    }
}

fn parse_send_through(value: Option<&str>) -> Result<SendThrough> {
    let Some(text) = value.map(str::trim).filter(|text| !text.is_empty()) else {
        return Ok(SendThrough::None);
    };
    match text {
        "origin" => Ok(SendThrough::Origin),
        "srcip" => Ok(SendThrough::Source),
        _ if text.contains('/') => text
            .parse::<IpNet>()
            .map(SendThrough::Cidr)
            .map_err(|_| XrayError::Config(format!("invalid sendThrough: {text}"))),
        _ => text
            .parse::<IpAddr>()
            .map(SendThrough::Fixed)
            .map_err(|_| XrayError::Config(format!("invalid sendThrough: {text}"))),
    }
}

#[derive(Clone)]
struct InstanceBaseDialer {
    send_through: SendThrough,
    dispatcher: Weak<DefaultDispatcher>,
    cancel: CancellationToken,
}

impl InstanceBaseDialer {
    async fn dial_udp_via_proxy(&self, proxy: &str, dest: &Destination) -> Result<UdpSocket> {
        let dispatcher = self.dispatcher.upgrade().ok_or(XrayError::Closed)?;
        let conn = dispatcher.dial_outbound_udp(proxy, dest).await?;
        loopback_udp(conn, dest.clone(), self.cancel.clone()).await
    }
}

async fn loopback_udp(
    mut conn: Box<dyn PacketConn>,
    dest: Destination,
    cancel: CancellationToken,
) -> Result<UdpSocket> {
    let client = UdpSocket::bind("127.0.0.1:0").await?;
    let server = UdpSocket::bind("127.0.0.1:0").await?;
    client.connect(server.local_addr()?).await?;
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        let mut peer: Option<SocketAddr> = None;
        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                result = server.recv_from(&mut buf) => {
                    let (len, from) = match result {
                        Ok(value) => value,
                        Err(_) => break,
                    };
                    peer = Some(from);
                    let packet = UdpPacket {
                        payload: bytes::Bytes::copy_from_slice(&buf[..len]),
                        source: None,
                        destination: dest.clone(),
                    };
                    if conn.write_packet(packet).await.is_err() {
                        break;
                    }
                }
                packet = conn.read_packet() => {
                    let packet = match packet {
                        Ok(packet) => packet,
                        Err(_) => break,
                    };
                    let target = peer.unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], 0)));
                    if server.send_to(&packet.payload, target).await.is_err() {
                        break;
                    }
                }
                _ = tokio::time::sleep(Duration::from_secs(300)) => break,
            }
        }
    });
    Ok(client)
}

#[async_trait]
impl SystemDialer for InstanceBaseDialer {
    async fn DialTCP(
        &self,
        dest: &Destination,
        sockopt: Option<&SocketConfig>,
    ) -> Result<BoxedStream> {
        if let Some(proxy) = sockopt
            .map(|sock| sock.DialerProxy.as_str())
            .filter(|proxy| !proxy.is_empty())
        {
            let dispatcher = self.dispatcher.upgrade().ok_or(XrayError::Closed)?;
            return dispatcher.dial_outbound_tcp(proxy, dest).await;
        }
        let ip = self.send_through.address();
        DefaultSystemDialer::new(ip).DialTCP(dest, sockopt).await
    }

    async fn DialUDP(
        &self,
        dest: &Destination,
        sockopt: Option<&SocketConfig>,
    ) -> Result<UdpSocket> {
        if let Some(proxy) = sockopt
            .map(|sock| sock.DialerProxy.as_str())
            .filter(|proxy| !proxy.is_empty())
        {
            return self.dial_udp_via_proxy(proxy, dest).await;
        }
        let ip = self.send_through.address();
        DefaultSystemDialer::new(ip).DialUDP(dest, sockopt).await
    }
}

pub struct Instance {
    registry: Arc<Registry>,
    dispatcher: Arc<DefaultDispatcher>,
    cancel: CancellationToken,
    #[cfg(feature = "extra-apps")]
    geodata: Option<Arc<GeoDataUpdater>>,
}

fn canonicalize_config(config: &mut Config) {
    for inbound in &mut config.InboundConfigs {
        inbound.Protocol = canonical_protocol(&inbound.Protocol);
    }
    for outbound in &mut config.OutboundConfigs {
        outbound.Protocol = canonical_protocol(&outbound.Protocol);
    }
}

fn validate_duplicate_inbounds(inbounds: &[InboundDetourConfig]) -> Result<()> {
    let mut tags = HashSet::new();
    for inbound in inbounds {
        if !inbound.Tag.is_empty() && !tags.insert(inbound.Tag.as_str()) {
            return Err(XrayError::Config(format!(
                "existing tag found: {}",
                inbound.Tag
            )));
        }
    }
    Ok(())
}

const CORE_VERSION: &str = "26.12.22";

fn compare_versions(v1: &str, v2: &str) -> Result<i32> {
    let mut v1_parts: Vec<&str> = v1.split('.').collect();
    let mut v2_parts: Vec<&str> = v2.split('.').collect();
    while v1_parts.len() < v2_parts.len() {
        v1_parts.push("0");
    }
    while v2_parts.len() < v1_parts.len() {
        v2_parts.push("0");
    }
    for (left, right) in v1_parts.iter().zip(&v2_parts) {
        let n1 = left
            .parse::<i32>()
            .map_err(|_| XrayError::Config(format!("invalid version component {left} in {v1}")))?;
        let n2 = right
            .parse::<i32>()
            .map_err(|_| XrayError::Config(format!("invalid version component {right} in {v2}")))?;
        if n1 < n2 {
            return Ok(-1);
        }
        if n1 > n2 {
            return Ok(1);
        }
    }
    Ok(0)
}

fn check_version(config: Option<&VersionConfig>) -> Result<()> {
    let Some(config) = config else {
        return Ok(());
    };
    if !config.MinVersion.is_empty() && compare_versions(&config.MinVersion, CORE_VERSION)? > 0 {
        return Err(XrayError::Config(format!(
            "this config must be run on version {} or higher",
            config.MinVersion
        )));
    }
    if !config.MaxVersion.is_empty() && compare_versions(&config.MaxVersion, CORE_VERSION)? < 0 {
        return Err(XrayError::Config(format!(
            "this config should be run on version {} or lower",
            config.MaxVersion
        )));
    }
    Ok(())
}

fn apply_env(env: &BTreeMap<String, String>) -> Result<()> {
    if env.is_empty() {
        return Ok(());
    }
    for (key, value) in env {
        if key.is_empty() || key.contains('=') || key.contains('\0') || value.contains('\0') {
            return Err(XrayError::Config(
                "failed to apply environment configuration".into(),
            ));
        }
        // SAFETY: matching Xray's config `env`, application happens once on
        // instance startup before any worker task is spawned.
        unsafe { std::env::set_var(key, value) };
    }
    Ok(())
}

fn validate_observatory(config: &Config) -> Result<()> {
    if let Some(observatory) = &config.Observatory
        && !observatory.ProbeURL.is_empty()
    {
        let url = url::Url::parse(&observatory.ProbeURL)
            .map_err(|e| XrayError::Config(format!("invalid observatory probeURL: {e}")))?;
        if !matches!(url.scheme(), "http" | "https") {
            return Err(XrayError::Config(
                "observatory probeURL must use http or https".into(),
            ));
        }
    }
    if let Some(burst) = &config.BurstObservatory
        && let Some(ping) = &burst.HealthCheck
    {
        let method = ping.HttpMethod.trim();
        if !method.is_empty()
            && !matches!(
                method.to_ascii_uppercase().as_str(),
                "GET" | "HEAD" | "POST" | "PUT" | "DELETE" | "OPTIONS" | "PATCH"
            )
        {
            return Err(XrayError::Config("invalid health check HTTP method".into()));
        }
        for url in [&ping.Destination, &ping.Connectivity] {
            if url.is_empty() {
                continue;
            }
            let parsed = url::Url::parse(url)
                .map_err(|e| XrayError::Config(format!("invalid health check URL: {e}")))?;
            if !matches!(parsed.scheme(), "http" | "https") {
                return Err(XrayError::Config(
                    "health check URL must use http or https".into(),
                ));
            }
        }
    }
    Ok(())
}

impl Instance {
    pub async fn New(mut config: Config) -> Result<Arc<Self>> {
        apply_env(&config.Env)?;
        check_version(config.Version.as_ref())?;
        canonicalize_config(&mut config);
        config.apply_defaults();
        config.validate()?;
        RuntimeLog::validate(config.LogConfig.as_ref())?;
        validate_outbound_graph(&config.OutboundConfigs)?;
        validate_duplicate_inbounds(&config.InboundConfigs)?;
        validate_observatory(&config)?;

        let geodata = Arc::new(GeoDataLoader::default());
        validate_sniffing(&config.InboundConfigs, &config.OutboundConfigs, &geodata)?;
        let log = Arc::new(RuntimeLog::open(config.LogConfig.as_ref()).await?);
        let stats = Arc::new(if config.Stats.is_some() {
            crate::stats::Instance::NewManager()
        } else {
            crate::stats::Instance::default()
        });
        let policy = Arc::new(match &config.Policy {
            Some(policy) => crate::policy::Instance::New(policy),
            None => crate::policy::Instance::default(),
        });
        let fakedns = config
            .FakeDNS
            .as_ref()
            .map(HolderMulti::NewFakeDNSHolderMulti)
            .transpose()?
            .map(Arc::new);
        let dns = config
            .DNSConfig
            .as_ref()
            .map(|dns| DNS::New(dns, fakedns.clone(), geodata.clone()))
            .transpose()?
            .map(Arc::new);
        let observatory = if config.Observatory.is_some() || config.BurstObservatory.is_some() {
            Some(Arc::new(Observer::default()))
        } else {
            None
        };
        let routing_default = RouterConfig::default();
        let router = Arc::new(Router::Init(
            config.RouterConfig.as_ref().unwrap_or(&routing_default),
            geodata.clone(),
            dns.clone(),
            observatory.clone(),
        )?);
        let cancel = CancellationToken::new();
        let registry = Arc::new(Registry::new(
            log, stats, policy, router, dns, fakedns, geodata,
        ));
        let dispatcher = Arc::new(DefaultDispatcher::new(Arc::downgrade(&registry)));
        if let Some(dns) = &registry.dns {
            dns.set_dispatcher(dispatcher.clone());
        }
        #[cfg(feature = "extra-apps")]
        let geodata_updater = match config.Geodata.as_ref().filter(|geodata| {
            geodata
                .Cron
                .as_deref()
                .is_some_and(|cron| !cron.trim().is_empty())
        }) {
            Some(geodata_config) => {
                let dialer: Arc<dyn GeoDataDialer> = dispatcher.clone();
                match GeoDataUpdater::New(geodata_config, registry.geodata.clone(), Some(dialer)) {
                    Ok(updater) => Some(Arc::new(updater)),
                    Err(error) => {
                        registry.log.close().await;
                        return Err(error);
                    }
                }
            }
            None => None,
        };
        #[cfg(not(feature = "extra-apps"))]
        if config.Geodata.as_ref().is_some_and(|geodata| {
            geodata
                .Cron
                .as_deref()
                .is_some_and(|cron| !cron.trim().is_empty())
        }) {
            registry.log.close().await;
            return Err(XrayError::Unsupported(
                "geodata cron auto-updater disabled in minimal router build".into(),
            ));
        }
        let instance = Arc::new(Self {
            registry,
            dispatcher,
            cancel,
            #[cfg(feature = "extra-apps")]
            geodata: geodata_updater,
        });
        match instance.finish_start(config, observatory).await {
            Ok(()) => Ok(instance),
            Err(error) => {
                instance.rollback().await;
                Err(error)
            }
        }
    }

    fn proxy_context(&self, send_through: SendThrough) -> ProxyBuildContext {
        let base: Arc<dyn SystemDialer> = Arc::new(InstanceBaseDialer {
            send_through,
            dispatcher: Arc::downgrade(&self.dispatcher),
            cancel: self.cancel.clone(),
        });
        ProxyBuildContext {
            base_dialer: base,
            dns: self
                .registry
                .dns
                .clone()
                .map(|dns| dns as Arc<dyn DnsLookup>),
            reverse: self.dispatcher.reverse(),
        }
    }

    fn inbound_counter(
        &self,
        tag: &str,
    ) -> Option<Arc<dyn Fn(BoxedStream) -> BoxedStream + Send + Sync>> {
        if tag.is_empty() {
            return None;
        }
        let system = self.registry.policy.ForSystem();
        if !system.InboundUplink && !system.InboundDownlink {
            return None;
        }
        let uplink = if system.InboundUplink {
            format!("inbound>>>{tag}>>>traffic>>>uplink")
        } else {
            String::new()
        };
        let downlink = if system.InboundDownlink {
            format!("inbound>>>{tag}>>>traffic>>>downlink")
        } else {
            String::new()
        };
        let stats = self.registry.stats.clone();
        Some(Arc::new(move |stream: BoxedStream| {
            stats.wrap_stream(stream, &uplink, &downlink)
        }))
    }

    async fn start_inbound_entry(
        &self,
        config: &InboundDetourConfig,
        handler: Arc<dyn InboundHandler>,
    ) -> Result<()> {
        let sniff = match &config.SniffingConfig {
            Some(sniff) => Some(SniffPolicy::compile(sniff, &self.registry.geodata)?),
            None => None,
        };
        let token = self.cancel.child_token();
        let deadline = self.registry.policy.ForLevel(0).Handshake;
        let scope = ListenerScope::new(deadline, self.inbound_counter(&config.Tag));
        let entry = InboundEntry {
            config: config.clone(),
            handler: handler.clone(),
            cancel: token.clone(),
            scope: scope.clone(),
        };
        self.registry.insert_inbound(entry)?;
        self.registry.set_inbound_sniff(&config.Tag, sniff);
        if let Err(error) = scope
            .start(handler.start(self.dispatcher.clone(), token.clone()))
            .await
        {
            let _ = self.registry.remove_inbound_entry(&config.Tag);
            self.registry.set_inbound_sniff(&config.Tag, None);
            token.cancel();
            scope.wait().await;
            return Err(error);
        }
        Ok(())
    }

    #[cfg(any(feature = "commander", feature = "extra-apps"))]
    fn replace_outbound_with_internal(&self, tag: &str) -> Result<()> {
        if tag.is_empty() {
            return Ok(());
        }
        if let Some(existing) = self.registry.remove_outbound_entry(tag) {
            existing.cancel.cancel();
            self.registry.rebuild_virtual_sniff()?;
            self.registry.refresh_router_tags();
        }
        Ok(())
    }

    async fn finish_start(
        self: &Arc<Self>,
        config: Config,
        observatory: Option<Arc<Observer>>,
    ) -> Result<()> {
        // Build every outbound before exposing any listener, preserving declaration order.
        for outbound in &config.OutboundConfigs {
            let send_through = parse_send_through(outbound.SendThrough.as_deref())?;
            let ctx = self.proxy_context(send_through);
            let handler = build_outbound_handler(outbound, &ctx)?;
            let token = self.cancel.child_token();
            self.registry.insert_outbound(
                outbound.clone(),
                handler,
                token,
                OutboundKind::Regular,
            )?;
        }
        self.registry.rebuild_virtual_sniff()?;
        self.registry.refresh_router_tags();
        for entry in self.registry.outbound_entries() {
            if entry.kind.is_internal() {
                continue;
            }
            entry
                .handler
                .start(self.dispatcher.clone(), entry.cancel.clone())
                .await?;
        }

        if let Some(engine) = &observatory {
            if let Some(observatory_cfg) = &config.Observatory {
                engine.Start(
                    observatory_cfg,
                    self.dispatcher.clone(),
                    self.cancel.clone(),
                )?;
            }
            if let Some(burst) = &config.BurstObservatory {
                engine.start_burst(burst, self.dispatcher.clone(), self.cancel.clone())?;
            }
        }

        #[cfg(feature = "extra-apps")]
        if let Some(updater) = &self.geodata {
            updater.Start()?;
        }

        self.registry.stats.Start();

        // Metrics and the commander are ordinary internal outbounds when tagged.
        #[cfg(feature = "extra-apps")]
        if let Some(metrics_cfg) = &config.Metrics {
            let mut metrics =
                MetricsHandler::NewMetricsHandler(metrics_cfg, self.registry.stats.clone());
            if let Some(engine) = &observatory {
                metrics = metrics.with_observatory(engine.clone());
            }
            let metrics = Arc::new(metrics);
            metrics.Start(self.cancel.clone()).await?;
            if !metrics_cfg.Tag.is_empty() {
                self.replace_outbound_with_internal(&metrics_cfg.Tag)?;
                let outbound_cfg = OutboundDetourConfig {
                    Tag: metrics_cfg.Tag.clone(),
                    Protocol: "metrics".into(),
                    ..Default::default()
                };
                let token = self.cancel.child_token();
                let handler: Arc<dyn OutboundHandler> = metrics;
                self.registry.insert_outbound(
                    outbound_cfg,
                    handler,
                    token,
                    OutboundKind::Metrics,
                )?;
            }
        }

        #[cfg(not(feature = "extra-apps"))]
        if config.Metrics.is_some() {
            return Err(XrayError::Unsupported(
                "metrics disabled in minimal router build".into(),
            ));
        }

        #[cfg(feature = "commander")]
        if let Some(api_cfg) = &config.API {
            let control: Arc<dyn CommanderControl> = self.clone();
            let handler = crate::commander::start_with_observatory(
                api_cfg,
                control,
                self.registry.stats.clone(),
                self.registry.router.clone(),
                observatory.clone(),
                self.cancel.clone(),
            )
            .await?;
            if !api_cfg.Tag.is_empty() {
                self.replace_outbound_with_internal(&api_cfg.Tag)?;
                let outbound_cfg = OutboundDetourConfig {
                    Tag: api_cfg.Tag.clone(),
                    Protocol: "api".into(),
                    ..Default::default()
                };
                let token = self.cancel.child_token();
                self.registry.insert_outbound(
                    outbound_cfg,
                    handler,
                    token,
                    OutboundKind::Commander,
                )?;
            }
        }
        #[cfg(not(feature = "commander"))]
        if config.API.is_some() {
            return Err(XrayError::Unsupported(
                "gRPC API commander disabled in minimal router build".into(),
            ));
        }
        self.registry.refresh_router_tags();

        // Start sing-box / Clash REST API if configured under `experimental.clash_api`.
        #[cfg(feature = "singbox")]
        if let Some(exp) = &config.Experimental
            && let Some(clash_cfg) = &exp.ClashApi
            && !clash_cfg.ExternalController.is_empty()
        {
            crate::clash_api::start(
                clash_cfg,
                &config,
                self.registry.clone(),
                self.dispatcher.clone(),
                self.cancel.clone(),
            )
            .await?;
        }
        #[cfg(not(feature = "singbox"))]
        if config
            .Experimental
            .as_ref()
            .and_then(|e| e.ClashApi.as_ref())
            .is_some_and(|c| !c.ExternalController.is_empty())
        {
            return Err(XrayError::Unsupported(
                "clash_api disabled in this build (enable feature `singbox`)".into(),
            ));
        }

        // Bind and start all inbound listeners last.
        for inbound in &config.InboundConfigs {
            let ctx = self.proxy_context(SendThrough::None);
            let handler = build_inbound_handler(inbound, &ctx)?;
            self.start_inbound_entry(inbound, handler).await?;
        }

        // Exactly once, after every socket is bound.
        self.registry.log.started().await?;
        Ok(())
    }

    async fn rollback(&self) {
        self.cancel.cancel();
        #[cfg(feature = "extra-apps")]
        if let Some(updater) = &self.geodata {
            updater.Close().await;
        }
        let inbounds = self.registry.take_inbounds();
        let outbounds = self.registry.take_outbounds();
        for entry in &inbounds {
            entry.cancel.cancel();
        }
        for entry in &outbounds {
            entry.cancel.cancel();
        }
        for entry in inbounds {
            entry.scope.wait().await;
        }
        drop(outbounds);
        self.registry.stats.Close();
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        self.registry.log.close().await;
    }

    pub async fn Close(&self) {
        self.rollback().await;
    }

    pub fn validate(config: &Config) -> Result<()> {
        let mut config = config.clone();
        check_version(config.Version.as_ref())?;
        canonicalize_config(&mut config);
        config.apply_defaults();
        config.validate()?;
        RuntimeLog::validate(config.LogConfig.as_ref())?;
        validate_outbound_graph(&config.OutboundConfigs)?;
        validate_duplicate_inbounds(&config.InboundConfigs)?;
        validate_observatory(&config)?;

        let geodata = Arc::new(GeoDataLoader::default());
        validate_sniffing(&config.InboundConfigs, &config.OutboundConfigs, &geodata)?;
        let fakedns = config
            .FakeDNS
            .as_ref()
            .map(HolderMulti::NewFakeDNSHolderMulti)
            .transpose()?
            .map(Arc::new);
        let dns = config
            .DNSConfig
            .as_ref()
            .map(|dns| DNS::New(dns, fakedns.clone(), geodata.clone()))
            .transpose()?
            .map(Arc::new);
        let observatory = if config.Observatory.is_some() || config.BurstObservatory.is_some() {
            Some(Arc::new(Observer::default()))
        } else {
            None
        };
        let routing_default = RouterConfig::default();
        let _router = Router::Init(
            config.RouterConfig.as_ref().unwrap_or(&routing_default),
            geodata.clone(),
            dns.clone(),
            observatory.clone(),
        )?;
        let _ = match &config.Policy {
            Some(policy) => crate::policy::Instance::New(policy),
            None => crate::policy::Instance::default(),
        };

        let dns_lookup = dns.map(|dns| dns as Arc<dyn DnsLookup>);
        let reverse: Arc<dyn ReverseRegistry> = Arc::new(ValidateReverse);
        let base: Arc<dyn SystemDialer> = Arc::new(ValidateDialer);
        for outbound in &config.OutboundConfigs {
            let ctx = ProxyBuildContext {
                base_dialer: base.clone(),
                dns: dns_lookup.clone(),
                reverse: reverse.clone(),
            };
            let _ = build_outbound_handler(outbound, &ctx)?;
            xray_transport::factory::validate_stream_dialer(outbound.StreamSetting.as_ref())?;
        }
        for inbound in &config.InboundConfigs {
            let ctx = ProxyBuildContext {
                base_dialer: base.clone(),
                dns: dns_lookup.clone(),
                reverse: reverse.clone(),
            };
            let _ = build_inbound_handler(inbound, &ctx)?;
            xray_transport::factory::validate_stream_listener(inbound.StreamSetting.as_ref())?;
        }
        Ok(())
    }
}

struct ValidateDialer;

#[async_trait]
impl SystemDialer for ValidateDialer {
    async fn DialTCP(
        &self,
        _dest: &Destination,
        _sockopt: Option<&SocketConfig>,
    ) -> Result<BoxedStream> {
        Err(XrayError::Unsupported("validation dialer".into()))
    }

    async fn DialUDP(
        &self,
        _dest: &Destination,
        _sockopt: Option<&SocketConfig>,
    ) -> Result<UdpSocket> {
        Err(XrayError::Unsupported("validation dialer".into()))
    }
}

struct ValidateReverse;

#[async_trait]
impl ReverseRegistry for ValidateReverse {
    async fn register_portal_session(
        &self,
        _tag: &str,
        _sender: tokio::sync::mpsc::Sender<(Destination, BoxedStream)>,
    ) -> Result<()> {
        Err(XrayError::Unsupported("validation reverse registry".into()))
    }

    async fn dial_portal(&self, _tag: &str, _dest: Destination) -> Result<BoxedStream> {
        Err(XrayError::Unsupported("validation reverse registry".into()))
    }
}

#[async_trait]
impl CommanderControl for Instance {
    async fn add_inbound(&self, config: InboundDetourConfig) -> Result<()> {
        config.validate()?;
        let ctx = self.proxy_context(SendThrough::None);
        let handler = build_inbound_handler(&config, &ctx)?;
        self.start_inbound_entry(&config, handler).await?;
        Ok(())
    }

    async fn remove_inbound(&self, tag: &str) -> Result<()> {
        let Some(entry) = self.registry.remove_inbound_entry(tag) else {
            return Err(XrayError::Routing(format!("handler not found: {tag}")));
        };
        entry.cancel.cancel();
        entry.scope.wait().await;
        self.registry.set_inbound_sniff(tag, None);
        Ok(())
    }

    async fn list_inbounds(&self, only_user_inbounds: bool) -> Vec<InboundSummary> {
        self.registry.list_inbound_summaries(only_user_inbounds)
    }

    async fn add_outbound(&self, config: OutboundDetourConfig) -> Result<()> {
        let mut config = config;
        config.Protocol = canonical_protocol(&config.Protocol);
        config.validate()?;
        let mut graph = self.registry.outbound_configs();
        graph.push(config.clone());
        validate_outbound_graph(&graph)?;

        let send_through = parse_send_through(config.SendThrough.as_deref())?;
        let ctx = self.proxy_context(send_through);
        let handler = build_outbound_handler(&config, &ctx)?;
        let token = self.cancel.child_token();
        self.registry.insert_outbound(
            config.clone(),
            handler.clone(),
            token.clone(),
            OutboundKind::Regular,
        )?;
        if let Err(error) = self.registry.rebuild_virtual_sniff() {
            let _ = self.registry.remove_outbound_entry(&config.Tag);
            token.cancel();
            return Err(error);
        }
        if let Err(error) = handler.start(self.dispatcher.clone(), token.clone()).await {
            let _ = self.registry.remove_outbound_entry(&config.Tag);
            token.cancel();
            let _ = self.registry.rebuild_virtual_sniff();
            self.registry.refresh_router_tags();
            return Err(error);
        }
        self.registry.refresh_router_tags();
        Ok(())
    }

    async fn remove_outbound(&self, tag: &str) -> Result<()> {
        if tag.is_empty() {
            return Err(XrayError::Routing("outbound tag is required".into()));
        }
        let Some(entry) = self.registry.remove_outbound_entry(tag) else {
            return Err(XrayError::Routing(format!("handler not found: {tag}")));
        };
        entry.cancel.cancel();
        self.registry.rebuild_virtual_sniff()?;
        self.registry.refresh_router_tags();
        // Give cancelled outbound background tasks a chance to observe the
        // cancellation before the RPC returns.
        tokio::task::yield_now().await;
        Ok(())
    }

    async fn list_outbounds(&self) -> Vec<String> {
        self.registry
            .outbound_configs()
            .into_iter()
            .map(|config| config.Tag)
            .collect()
    }

    async fn outbound_configs(&self) -> Vec<OutboundDetourConfig> {
        self.registry.outbound_configs()
    }

    async fn restart_logger(&self) -> Result<()> {
        self.registry.log.restart().await
    }

    async fn alter_inbound_add_user(&self, tag: &str, user: MemoryUser) -> Result<()> {
        let handler = self
            .registry
            .inbound_handler(tag)
            .ok_or_else(|| XrayError::Routing(format!("handler not found: {tag}")))?;
        handler.AddUser(user).await
    }

    async fn alter_inbound_remove_user(&self, tag: &str, email: &str) -> Result<()> {
        let handler = self
            .registry
            .inbound_handler(tag)
            .ok_or_else(|| XrayError::Routing(format!("handler not found: {tag}")))?;
        handler.RemoveUser(email).await
    }

    async fn inbound_users(&self, tag: &str) -> Result<Vec<MemoryUser>> {
        let handler = self
            .registry
            .inbound_handler(tag)
            .ok_or_else(|| XrayError::Routing(format!("handler not found: {tag}")))?;
        handler.GetUsers().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tokio::net::TcpListener;

    fn base_config() -> Config {
        serde_json::from_value(json!({
            "log": {"logLevel": "warning", "access": "none"},
            "inbounds": [{
                "tag": "in",
                "listen": "127.0.0.1",
                "port": 0,
                "protocol": "tunnel",
                "settings": {"address": "127.0.0.1", "port": 80, "network": "tcp"}
            }],
            "outbounds": [{"protocol": "direct", "settings": {}}]
        }))
        .unwrap()
    }

    #[test]
    fn untagged_first_outbound_becomes_default() {
        let mut cfg = base_config();
        cfg.OutboundConfigs.insert(
            1,
            serde_json::from_value(json!({"tag": "named", "protocol": "block", "settings": {}}))
                .unwrap(),
        );
        let _global_log = crate::log::tests::GLOBAL_TEST_LOCK.blocking_lock();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let instance = rt.block_on(Instance::New(cfg)).unwrap();
        let registry = instance.registry.clone();
        let default = registry.default_outbound().unwrap();
        assert_eq!(default.tag(), "");
        assert_eq!(registry.outbound_configs().len(), 2);
        rt.block_on(instance.Close());
    }

    #[test]
    fn dialer_proxy_cycle_is_rejected() {
        let cfg: Config = serde_json::from_value(json!({
            "log": {"logLevel": "warning", "access": "none"},
            "inbounds": [],
            "outbounds": [
                {"tag": "a", "protocol": "freedom", "settings": {}, "streamSettings": {"sockopt": {"dialerProxy": "b"}}},
                {"tag": "b", "protocol": "freedom", "settings": {}, "streamSettings": {"sockopt": {"dialerProxy": "a"}}}
            ]
        }))
        .unwrap();
        let error = Instance::validate(&cfg).unwrap_err();
        assert!(error.to_string().contains("cycle"), "{error}");
    }

    #[test]
    fn startup_rolls_back_bound_listeners_on_failure() {
        let _global_log = crate::log::tests::GLOBAL_TEST_LOCK.blocking_lock();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let probe = rt.block_on(TcpListener::bind("127.0.0.1:0")).unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);
        let occupied = rt.block_on(TcpListener::bind("127.0.0.1:0")).unwrap();
        let occupied_port = occupied.local_addr().unwrap().port();
        let cfg: Config = serde_json::from_value(json!({
            "log": {"logLevel": "warning", "access": "none"},
            "inbounds": [
                {"tag": "one", "listen": "127.0.0.1", "port": port, "protocol": "tunnel", "settings": {"address": "127.0.0.1", "port": 80, "network": "tcp"}},
                {"tag": "two", "listen": "127.0.0.1", "port": occupied_port, "protocol": "tunnel", "settings": {"address": "127.0.0.1", "port": 81, "network": "tcp"}}
            ],
            "outbounds": [{"protocol": "freedom", "settings": {}}]
        }))
        .unwrap();
        assert!(rt.block_on(Instance::New(cfg)).is_err());
        let rebound = rt.block_on(TcpListener::bind(("127.0.0.1", port))).unwrap();
        drop(rebound);
        drop(occupied);
    }

    #[test]
    fn removal_releases_listening_port() {
        let _global_log = crate::log::tests::GLOBAL_TEST_LOCK.blocking_lock();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let probe = rt.block_on(TcpListener::bind("127.0.0.1:0")).unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);
        let cfg: Config = serde_json::from_value(json!({
            "log": {"logLevel": "warning", "access": "none"},
            "inbounds": [
                {"tag": "d", "listen": "127.0.0.1", "port": port, "protocol": "tunnel", "settings": {"address": "127.0.0.1", "port": 80, "network": "tcp"}}
            ],
            "outbounds": [{"protocol": "freedom", "settings": {}}]
        }))
        .unwrap();
        let instance = rt.block_on(Instance::New(cfg)).unwrap();
        assert!(rt.block_on(TcpListener::bind(("127.0.0.1", port))).is_err());
        rt.block_on(instance.remove_inbound("d")).unwrap();
        let rebound = rt.block_on(TcpListener::bind(("127.0.0.1", port))).unwrap();
        drop(rebound);
        rt.block_on(instance.Close());
    }

    #[test]
    fn validate_accepts_basic_config_and_aliases() {
        let cfg = base_config();
        Instance::validate(&cfg).unwrap();
    }

    #[test]
    fn version_min_max_are_enforced() {
        check_version(Some(&VersionConfig {
            MinVersion: "26.12.22".into(),
            MaxVersion: "26.12.22".into(),
        }))
        .unwrap();
        check_version(Some(&VersionConfig {
            MinVersion: "26.12".into(),
            MaxVersion: "27.0.0".into(),
        }))
        .unwrap();
        let error = check_version(Some(&VersionConfig {
            MinVersion: "27.0.0".into(),
            MaxVersion: String::new(),
        }))
        .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("this config must be run on version 27.0.0 or higher"),
            "{error}"
        );
        let error = check_version(Some(&VersionConfig {
            MinVersion: String::new(),
            MaxVersion: "26.12.21".into(),
        }))
        .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("this config should be run on version 26.12.21 or lower"),
            "{error}"
        );
        let error = check_version(Some(&VersionConfig {
            MinVersion: "abc".into(),
            MaxVersion: String::new(),
        }))
        .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("invalid version component abc in abc"),
            "{error}"
        );
    }

    #[test]
    fn invalid_env_keys_are_rejected() {
        assert!(apply_env(&BTreeMap::new()).is_ok());
        let mut env = BTreeMap::new();
        env.insert("BAD=KEY".into(), "value".into());
        let error = apply_env(&env).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("failed to apply environment configuration"),
            "{error}"
        );
    }
    #[test]
    fn remove_outbound_rejects_empty_and_missing_tags() {
        let _global_log = crate::log::tests::GLOBAL_TEST_LOCK.blocking_lock();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let mut cfg = base_config();
        cfg.InboundConfigs.clear();
        cfg.OutboundConfigs[0].Tag = "direct".into();
        rt.block_on(async {
            let instance = Instance::New(cfg).await.unwrap();
            let empty = instance.remove_outbound("").await.unwrap_err();
            assert!(empty.to_string().contains("tag"), "{empty}");
            let missing = instance
                .remove_outbound("does-not-exist")
                .await
                .unwrap_err();
            assert!(
                missing.to_string().contains("handler not found"),
                "{missing}"
            );
            instance.remove_outbound("direct").await.unwrap();
            let removed = instance.remove_outbound("direct").await.unwrap_err();
            assert!(
                removed.to_string().contains("handler not found"),
                "{removed}"
            );
            instance.Close().await;
        });
    }

    #[test]
    fn list_outbounds_includes_metrics_but_excludes_commander() {
        let _global_log = crate::log::tests::GLOBAL_TEST_LOCK.blocking_lock();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let cfg: Config = serde_json::from_value(json!({
            "log": {"logLevel": "warning", "access": "none"},
            "inbounds": [],
            "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}}],
            "metrics": {"tag": "metrics_out"},
            "api": {"tag": "api", "services": ["HandlerService"]},
        }))
        .unwrap();
        rt.block_on(async {
            let instance = Instance::New(cfg).await.unwrap();
            let configured: Vec<String> = instance
                .outbound_configs()
                .await
                .into_iter()
                .map(|config| config.Tag)
                .collect();
            assert_eq!(configured, ["direct", "metrics_out"]);
            let listed = instance.list_outbounds().await;
            assert_eq!(listed, ["direct", "metrics_out"]);
            instance.Close().await;
        });
    }

    #[test]
    fn observatory_service_requires_configured_observatory() {
        let _global_log = crate::log::tests::GLOBAL_TEST_LOCK.blocking_lock();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let mut cfg = base_config();
        cfg.InboundConfigs.clear();
        cfg.API = Some(APIConfig {
            Tag: "api".into(),
            Listen: String::new(),
            Services: vec!["ObservatoryService".into()],
        });
        rt.block_on(async {
            let error = match Instance::New(cfg).await {
                Ok(_) => panic!("expected startup to fail without observatory"),
                Err(error) => error,
            };
            assert!(
                error
                    .to_string()
                    .contains("observatory service requires an observatory"),
                "{error}"
            );
        });
    }

    #[cfg(unix)]
    #[test]
    fn unix_socket_inbound_accepts_connections() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let _global_log = crate::log::tests::GLOBAL_TEST_LOCK.blocking_lock();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("xray-in.sock");
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let cfg: Config = serde_json::from_value(json!({
            "log": {"logLevel": "warning", "access": "none"},
            "inbounds": [{
                "tag": "unix-in",
                "listen": path.to_string_lossy(),
                "protocol": "socks",
                "settings": {"auth": "noauth"}
            }],
            "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}}],
        }))
        .unwrap();
        rt.block_on(async {
            let instance = Instance::New(cfg).await.unwrap();
            assert!(path.exists());
            let mut stream = tokio::net::UnixStream::connect(&path).await.unwrap();
            stream.write_all(&[5, 1, 0]).await.unwrap();
            let mut greeting = [0u8; 2];
            stream.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [5, 0]);
            drop(stream);
            instance.Close().await;
            assert!(!path.exists());
        });
    }
}
