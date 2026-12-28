//! Runtime dispatcher: sniffing, routing, accounting, and reverse portals.

#[cfg(feature = "extra-apps")]
use crate::geodata::GeoDataDialer;
use crate::{
    registry::{Registry, SESSION_GATEWAY, SessionGateway, SniffPolicy},
    router, router_lua,
};
use async_trait::async_trait;
use bytes::Bytes;
use std::{
    future::Future,
    sync::{Arc, Mutex, Weak},
    time::Duration,
};
use tokio::{io::AsyncReadExt, sync::mpsc};
use xray_common::{
    Address, BoxedStream, Destination, PacketConn, Result, SniffProtocol, SniffResult, UdpPacket,
    XrayError,
    log::{
        AccessMessage, AccessStatus, CurrentSessionID, NextSessionID, RecordAccess, RecordGeneral,
        Severity, WithSessionID,
    },
    prefixed,
};
use xray_proxy::{Dispatcher, DnsLookup, OutboundHandler, ReverseRegistry, SessionContext, serve};

const SNIFF_LIMIT: usize = 32767;
const SNIFF_TIMEOUT: Duration = Duration::from_millis(200);
const PORTAL_BUFFER: usize = 64 * 1024;

type PortalSender = Arc<mpsc::Sender<(Destination, BoxedStream)>>;

#[derive(Clone)]
pub(crate) struct PortalRegistry {
    portals: Arc<Mutex<std::collections::HashMap<String, PortalSender>>>,
    registry: Weak<Registry>,
}

impl PortalRegistry {
    fn new(registry: Weak<Registry>) -> Self {
        Self {
            portals: Arc::new(Mutex::new(std::collections::HashMap::new())),
            registry,
        }
    }

    fn is_active(&self, tag: &str) -> bool {
        self.portals
            .lock()
            .expect("portal lock")
            .get(tag)
            .is_some_and(|sender| !sender.is_closed())
    }

    fn remove(&self, tag: &str, sender: &PortalSender) {
        let mut portals = self.portals.lock().expect("portal lock");
        let matches = portals
            .get(tag)
            .is_some_and(|current| Arc::ptr_eq(current, sender));
        if matches {
            portals.remove(tag);
            drop(portals);
            if let Some(registry) = self.registry.upgrade() {
                registry.remove_virtual_tag(tag);
            }
        }
    }
}

#[async_trait]
impl ReverseRegistry for PortalRegistry {
    async fn register_portal_session(
        &self,
        tag: &str,
        sender: mpsc::Sender<(Destination, BoxedStream)>,
    ) -> Result<()> {
        if tag.is_empty() {
            return Err(XrayError::Config("VLESS reverse requires a tag".into()));
        }
        let registry = self.registry.upgrade().ok_or(XrayError::Closed)?;
        registry.add_virtual_tag(tag)?;
        let sender = Arc::new(sender);
        self.portals
            .lock()
            .expect("portal lock")
            .insert(tag.to_owned(), sender.clone());
        let watch = self.clone();
        let watch_tag = tag.to_owned();
        tokio::spawn(async move {
            sender.closed().await;
            watch.remove(&watch_tag, &sender);
        });
        Ok(())
    }

    async fn dial_portal(&self, tag: &str, dest: Destination) -> Result<BoxedStream> {
        let sender = self
            .portals
            .lock()
            .expect("portal lock")
            .get(tag)
            .cloned()
            .ok_or_else(|| XrayError::Routing(format!("reverse portal {tag} is not active")))?;
        if sender.is_closed() {
            self.remove(tag, &sender);
            return Err(XrayError::Closed);
        }
        let (client, server) = tokio::io::duplex(PORTAL_BUFFER);
        if sender.send((dest, Box::new(server))).await.is_err() {
            self.remove(tag, &sender);
            return Err(XrayError::Closed);
        }
        Ok(Box::new(client))
    }
}

pub struct DefaultDispatcher {
    registry: Weak<Registry>,
    portals: Arc<PortalRegistry>,
}

enum Target {
    Handler(Arc<dyn OutboundHandler>),
    Portal(String),
}

impl Target {
    fn tag(&self) -> &str {
        match self {
            Self::Handler(handler) => handler.tag(),
            Self::Portal(tag) => tag,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DetourKind {
    /// Currently unreachable until `SessionContext` carries a forced outbound tag.
    #[allow(dead_code)]
    Forced,
    Route,
    Default,
}

fn detour_for(inbound: &str, outbound: &str, kind: DetourKind) -> String {
    if outbound.is_empty() {
        String::new()
    } else if inbound.is_empty() {
        outbound.to_owned()
    } else {
        match kind {
            DetourKind::Forced => format!("{inbound} ==> {outbound}"),
            DetourKind::Route => format!("{inbound} -> {outbound}"),
            DetourKind::Default => format!("{inbound} >> {outbound}"),
        }
    }
}

fn log_general(severity: Severity, content: &str) {
    RecordGeneral(severity, CurrentSessionID(), "app/dispatcher", content);
}

fn with_dispatch_session<F: Future>(future: F) -> impl Future<Output = F::Output> {
    WithSessionID(NextSessionID(), future)
}

enum RouteOutcome {
    Selected { target: Target, picked: bool },
    Dropped(String),
}

impl DefaultDispatcher {
    pub(crate) fn new(registry: Weak<Registry>) -> Self {
        let portals = Arc::new(PortalRegistry::new(registry.clone()));
        Self { registry, portals }
    }

    fn registry(&self) -> Result<Arc<Registry>> {
        self.registry.upgrade().ok_or(XrayError::Closed)
    }

    async fn route(&self, registry: &Registry, ctx: &SessionContext) -> RouteOutcome {
        let destination = &ctx.destination;
        match registry.router.PickRoute(ctx).await {
            Ok(Some(tag)) => {
                if let Some(handler) = registry.outbound_handler(&tag) {
                    if xray_common::log::IsSeverityEnabled(Severity::Info) {
                        log_general(
                            Severity::Info,
                            &format!("taking detour [{tag}] for [{destination}]"),
                        );
                    }
                    RouteOutcome::Selected {
                        target: Target::Handler(handler),
                        picked: true,
                    }
                } else if self.portals.is_active(&tag) {
                    if xray_common::log::IsSeverityEnabled(Severity::Info) {
                        log_general(
                            Severity::Info,
                            &format!("taking detour [{tag}] for [{destination}]"),
                        );
                    }
                    RouteOutcome::Selected {
                        target: Target::Portal(tag),
                        picked: true,
                    }
                } else {
                    let reason = format!("non existing outTag: {tag}");
                    log_general(Severity::Warning, &reason);
                    RouteOutcome::Dropped(reason)
                }
            }
            Ok(None) => {
                if xray_common::log::IsSeverityEnabled(Severity::Info) {
                    log_general(Severity::Info, &format!("default route for {destination}"));
                }
                match registry.default_outbound() {
                    Some(handler) => RouteOutcome::Selected {
                        target: Target::Handler(handler),
                        picked: false,
                    },
                    None => {
                        let reason = "default outbound handler not exist".to_owned();
                        log_general(Severity::Info, &reason);
                        RouteOutcome::Dropped(reason)
                    }
                }
            }
            Err(error) => {
                if xray_common::log::IsSeverityEnabled(Severity::Error) {
                    log_general(
                        Severity::Error,
                        &format!("failed to pick route for {destination} > {error}"),
                    );
                }
                if xray_common::log::IsSeverityEnabled(Severity::Info) {
                    log_general(Severity::Info, &format!("default route for {destination}"));
                }
                match registry.default_outbound() {
                    Some(handler) => RouteOutcome::Selected {
                        target: Target::Handler(handler),
                        picked: false,
                    },
                    None => {
                        let reason = "default outbound handler not exist".to_owned();
                        log_general(Severity::Info, &reason);
                        RouteOutcome::Dropped(reason)
                    }
                }
            }
        }
    }

    async fn prepare_stream(
        &self,
        registry: Arc<Registry>,
        mut ctx: SessionContext,
        mut stream: BoxedStream,
    ) -> Option<(crate::policy::Session, BoxedStream, SessionGateway, Target, SessionContext)> {
        let policy = registry.sniff_policy(&ctx);
        record_original_target(&mut ctx);
        let fake_domain = metadata_domain(&registry, &ctx.destination);
        let mut prefix = Vec::new();
        let mut content = None;
        if policy.enabled && !policy.metadata_only {
            let (next, bytes, result) = sniff_tcp_stream(stream, &policy).await;
            stream = next;
            prefix = bytes;
            content = result;
        }
        apply_sniff(&registry, &policy, &mut ctx, content, fake_domain);
        if ctx.sniffed_protocol == Some(SniffProtocol::Http) {
            router::sniff_http_attributes(&mut ctx, &prefix);
        }

        let (target, picked) = match self.route(&registry, &ctx).await {
            RouteOutcome::Selected { target, picked } => (target, picked),
            RouteOutcome::Dropped(reason) => {
                registry.log.rejected(&ctx, &reason).await;
                return None;
            }
        };
        let tag = target.tag();
        if xray_common::log::IsAccessEnabled() {
            let detour = detour_for(
                &ctx.inbound_tag,
                tag,
                if picked {
                    DetourKind::Route
                } else {
                    DetourKind::Default
                },
            );
            RecordAccess(AccessMessage {
                From: ctx.source.to_string(),
                To: ctx.destination.to_string(),
                Status: AccessStatus::Accepted,
                Reason: String::new(),
                Email: ctx.user_email.clone().unwrap_or_default(),
                Detour: detour,
            });
        }
        let level = registry.policy.ForLevel(ctx.user_level);
        let stats = registry.stats.session(&ctx, tag, &registry.policy);
        let stream = stats.wrap_stream(stream);
        let gateway = gateway(ctx.local, ctx.source);
        Some((level, stream, gateway, target, ctx))
    }

    async fn dispatch_stream(
        &self,
        registry: Arc<Registry>,
        ctx: SessionContext,
        stream: BoxedStream,
    ) -> Result<()> {
        let Some((level, stream, gateway, target, ctx)) =
            Box::pin(self.prepare_stream(registry, ctx, stream)).await
        else {
            return Ok(());
        };
        match target {
            Target::Handler(handler) => {
                level
                    .run_tcp(stream, move |stream| {
                        SESSION_GATEWAY.scope(gateway, async move {
                            handler.handle_tcp(ctx, stream).await
                        })
                    })
                    .await
            }
            Target::Portal(portal) => {
                let dest = ctx.destination;
                let portals = self.portals.clone();
                Box::pin(level.run_tcp(stream, move |mut stream| {
                    SESSION_GATEWAY.scope(gateway, async move {
                        let mut remote = portals.dial_portal(&portal, dest).await?;
                        xray_common::copy_bidirectional_adaptive(&mut stream, &mut remote).await?;
                        Ok(())
                    })
                }))
                .await
            }
        }
    }

    async fn dispatch_datagram(
        &self,
        registry: Arc<Registry>,
        mut ctx: SessionContext,
        mut conn: Box<dyn PacketConn>,
    ) -> Result<()> {
        let policy = registry.sniff_policy(&ctx);
        record_original_target(&mut ctx);
        let fake_domain = metadata_domain(&registry, &ctx.destination);
        let mut first = None;
        let mut content = None;
        if policy.enabled && !policy.metadata_only {
            match tokio::time::timeout(SNIFF_TIMEOUT, conn.read_packet()).await {
                Ok(Ok(packet)) => {
                    content = xray_common::sniff::sniff_udp(&packet.payload);
                    first = Some(packet);
                }
                Ok(Err(error)) => return Err(error),
                Err(_) => {}
            }
        }
        let original = ctx.destination.Address.clone();
        apply_sniff(&registry, &policy, &mut ctx, content, fake_domain);
        let replacement =
            (ctx.destination.Address != original).then(|| ctx.destination.Address.clone());
        let conn: Box<dyn PacketConn> = if first.is_some() || replacement.is_some() {
            Box::new(RewritePacketConn {
                inner: conn,
                first,
                original,
                replacement,
            })
        } else {
            conn
        };

        let (target, picked) = match Box::pin(self.route(&registry, &ctx)).await {
            RouteOutcome::Selected { target, picked } => (target, picked),
            RouteOutcome::Dropped(reason) => {
                Box::pin(registry.log.rejected(&ctx, &reason)).await;
                return Ok(());
            }
        };
        let tag = target.tag();
        if xray_common::log::IsAccessEnabled() {
            let detour = detour_for(
                &ctx.inbound_tag,
                tag,
                if picked {
                    DetourKind::Route
                } else {
                    DetourKind::Default
                },
            );
            RecordAccess(AccessMessage {
                From: ctx.source.to_string(),
                To: ctx.destination.to_string(),
                Status: AccessStatus::Accepted,
                Reason: String::new(),
                Email: ctx.user_email.clone().unwrap_or_default(),
                Detour: detour,
            });
        }
        let level = registry.policy.ForLevel(ctx.user_level);
        let stats = registry.stats.session(&ctx, tag, &registry.policy);
        let conn = stats.wrap_packet(conn);
        let gateway = gateway(ctx.local, ctx.source);
        match target {
            Target::Handler(handler) => {
                level
                    .run_udp(conn, move |conn| {
                        SESSION_GATEWAY
                            .scope(gateway, async move { handler.handle_udp(ctx, conn).await })
                    })
                    .await
            }
            Target::Portal(portal) => {
                let dest = ctx.destination;
                let portals = self.portals.clone();
                level
                    .run_udp(conn, move |conn| {
                        SESSION_GATEWAY.scope(gateway, async move {
                            let stream = portals.dial_portal(&portal, dest.clone()).await?;
                            let remote = xray_proxy::vless::udp_stream(stream, dest);
                            xray_common::relay_packets(conn, remote).await
                        })
                    })
                    .await
            }
        }
    }
}

fn gateway(local: Option<std::net::SocketAddr>, source: std::net::SocketAddr) -> SessionGateway {
    SessionGateway {
        origin: local.map(|addr| addr.ip()),
        source: Some(source.ip()),
    }
}

#[async_trait]
impl Dispatcher for DefaultDispatcher {
    async fn dispatch_tcp(&self, mut ctx: SessionContext, stream: BoxedStream) -> Result<()> {
        serve::handshake_complete();
        let registry = self.registry()?;
        registry.fill_protocol(&mut ctx);
        with_dispatch_session(self.dispatch_stream(registry, ctx, stream)).await
    }

    async fn dispatch_udp(&self, ctx: SessionContext, conn: Box<dyn PacketConn>) -> Result<()> {
        serve::handshake_complete();
        with_dispatch_session(async move {
            let registry = self.registry()?;
            let mut ctx = ctx;
            registry.fill_protocol(&mut ctx);
            self.dispatch_datagram(registry, ctx, conn).await
        })
        .await
    }

    async fn dial_outbound_tcp(&self, tag: &str, dest: &Destination) -> Result<BoxedStream> {
        serve::handshake_complete();
        let registry = self.registry()?;
        if let Some(handler) = registry.outbound_handler(tag) {
            return handler.dial_tcp(dest).await;
        }
        if self.portals.is_active(tag) {
            return self.portals.dial_portal(tag, dest.clone()).await;
        }
        Err(XrayError::Routing(format!("no outbound handler for {tag}")))
    }

    async fn dial_outbound_udp(
        &self,
        tag: &str,
        dest: &Destination,
    ) -> Result<Box<dyn PacketConn>> {
        serve::handshake_complete();
        let registry = self.registry()?;
        if let Some(handler) = registry.outbound_handler(tag) {
            return handler.dial_udp(dest).await;
        }
        if self.portals.is_active(tag) {
            let stream = self.portals.dial_portal(tag, dest.clone()).await?;
            return Ok(xray_proxy::vless::udp_stream(stream, dest.clone()));
        }
        Err(XrayError::Routing(format!("no outbound handler for {tag}")))
    }

    fn dns(&self) -> Option<Arc<dyn DnsLookup>> {
        let registry = self.registry.upgrade()?;
        registry.dns.clone().map(|dns| dns as Arc<dyn DnsLookup>)
    }

    fn reverse(&self) -> Arc<dyn ReverseRegistry> {
        self.portals.clone()
    }

    async fn verify_dns_routing(
        &self,
        inbound_tag: &str,
        source: std::net::IpAddr,
        dns_ip: std::net::IpAddr,
    ) -> Result<()> {
        if source.is_ipv4() != dns_ip.is_ipv4() {
            return Err(XrayError::Routing(format!(
                "invalid source address {source}"
            )));
        }
        let registry = self.registry()?;
        match &registry.dns {
            None => {
                return Err(XrayError::Routing(
                    "DNS feature is the system resolver, takeover would loop".into(),
                ));
            }
            Some(dns) if dns.MayUseSystemResolver() => {
                return Err(XrayError::Routing(
                    "DNS configuration may resolve through the system resolver, takeover would loop"
                        .into(),
                ));
            }
            Some(_) => {}
        }
        let mut ctx = SessionContext::new(
            inbound_tag,
            std::net::SocketAddr::new(source, 49152),
            Destination::from_socket(
                xray_common::Network::UDP,
                std::net::SocketAddr::new(dns_ip, 53),
            ),
        );
        ctx.inbound_protocol = "tun".into();
        let Some(tag) = registry.router.PickRoute(&ctx).await? else {
            return Err(XrayError::Routing(format!("no route for {dns_ip}:53")));
        };
        let Some(outbound) = registry
            .outbound_configs()
            .into_iter()
            .find(|cfg| cfg.Tag == tag)
        else {
            return Err(XrayError::Routing(format!("outbound {tag} does not exist")));
        };
        if crate::registry::canonical_protocol(&outbound.Protocol) != "dns" {
            return Err(XrayError::Routing(format!(
                "outbound {tag} does not handle DNS"
            )));
        }
        Ok(())
    }
}

#[cfg(feature = "extra-apps")]
#[async_trait]
impl GeoDataDialer for DefaultDispatcher {
    async fn dial_tagged(&self, outbound: &str, dest: &Destination) -> Result<BoxedStream> {
        if !outbound.is_empty() {
            return self.dial_outbound_tcp(outbound, dest).await;
        }
        serve::handshake_complete();
        let registry = self.registry()?;
        let source = std::net::SocketAddr::from(([0, 0, 0, 0], 0));
        let ctx = SessionContext::new("", source, dest.clone());
        let target = match self.route(&registry, &ctx).await {
            RouteOutcome::Selected { target, .. } => target,
            RouteOutcome::Dropped(reason) => return Err(XrayError::Routing(reason)),
        };
        match target {
            Target::Handler(handler) => handler.dial_tcp(dest).await,
            Target::Portal(tag) => self.portals.dial_portal(&tag, dest.clone()).await,
        }
    }
}

struct RewritePacketConn {
    inner: Box<dyn PacketConn>,
    first: Option<UdpPacket>,
    original: Address,
    replacement: Option<Address>,
}

impl RewritePacketConn {
    fn uplink(&self, mut packet: UdpPacket) -> UdpPacket {
        if let Some(replacement) = &self.replacement
            && packet.destination.Address == self.original
        {
            packet.destination.Address = replacement.clone();
        }
        packet
    }

    fn downlink(&self, mut packet: UdpPacket) -> UdpPacket {
        if let Some(replacement) = &self.replacement
            && packet.destination.Address == *replacement
        {
            packet.destination.Address = self.original.clone();
        }
        packet
    }
}

#[async_trait]
impl PacketConn for RewritePacketConn {
    async fn read_packet(&mut self) -> Result<UdpPacket> {
        let packet = match self.first.take() {
            Some(packet) => packet,
            None => self.inner.read_packet().await?,
        };
        Ok(self.uplink(packet))
    }

    async fn write_packet(&mut self, packet: UdpPacket) -> Result<()> {
        self.inner.write_packet(self.downlink(packet)).await
    }

    async fn close(&mut self) -> Result<()> {
        self.inner.close().await
    }
}

fn metadata_domain(registry: &Registry, dest: &Destination) -> Option<String> {
    let ip = dest.Address.IP()?;
    let engine = registry.fakedns.as_ref()?;
    engine
        .GetDomainFromFakeDNS(ip.to_canonical())
        .filter(|domain| !domain.is_empty())
}

fn destination_is_fake_ip(registry: &Registry, dest: &Destination) -> bool {
    let Some(ip) = dest.Address.IP() else {
        return false;
    };
    registry
        .fakedns
        .as_ref()
        .is_some_and(|engine| engine.IsIPInIPPool(ip.to_canonical()))
}

fn sniff_protocol_name(protocol: SniffProtocol) -> &'static str {
    match protocol {
        SniffProtocol::Http => "http",
        SniffProtocol::Tls => "tls",
        SniffProtocol::Quic => "quic",
        SniffProtocol::BitTorrent => "bittorrent",
        SniffProtocol::FakeDns => "fakedns",
    }
}

fn record_original_target(ctx: &mut SessionContext) {
    let target = ctx.destination.to_string();
    ctx.attrs
        .entry(router_lua::ORIGINAL_TARGET_ATTR.to_owned())
        .or_insert(target);
}

fn record_route_target(ctx: &mut SessionContext, domain: &str) {
    if let Ok(address) = domain.parse::<Address>() {
        let destination = Destination {
            Network: ctx.destination.Network,
            Address: address,
            Port: ctx.destination.Port,
        };
        ctx.attrs.insert(
            router_lua::ROUTE_TARGET_ATTR.into(),
            destination.to_string(),
        );
    }
}

struct DNSThenOthersSniffResult {
    domain_name: Option<String>,
    protocol_original_name: &'static str,
}

impl DNSThenOthersSniffResult {
    const PROTOCOL: &'static str = "fakedns+others";

    fn domain(&self) -> Option<&str> {
        self.domain_name.as_deref()
    }

    fn is_proto_subset_of(&self, protocol_name: &str) -> bool {
        protocol_name.starts_with(self.protocol_original_name)
    }
}

fn apply_sniff(
    registry: &Registry,
    policy: &SniffPolicy,
    ctx: &mut SessionContext,
    content: Option<SniffResult>,
    fake_domain: Option<String>,
) {
    record_original_target(ctx);
    if !policy.enabled {
        return;
    }
    ctx.attrs.remove(router_lua::SNIFF_COMPOSITE_ATTR);
    let fake_domain = fake_domain.filter(|domain| !domain.is_empty());
    let content_protocol = content.as_ref().map(|result| result.Protocol);
    let content_domain = content
        .as_ref()
        .and_then(|result| result.Domain.clone())
        .filter(|domain| !domain.is_empty());

    if content_protocol.is_none() && fake_domain.is_none() {
        return;
    }

    let is_fake_ip = destination_is_fake_ip(registry, &ctx.destination);
    let composite = fake_domain.is_none() && content_protocol.is_some() && is_fake_ip;
    let composite_result = composite.then(|| DNSThenOthersSniffResult {
        domain_name: content_domain.clone(),
        protocol_original_name: content_protocol
            .map(sniff_protocol_name)
            .unwrap_or_default(),
    });
    let reported_protocol = if fake_domain.is_some() {
        "fakedns"
    } else if composite_result.is_some() {
        DNSThenOthersSniffResult::PROTOCOL
    } else {
        content_protocol
            .map(sniff_protocol_name)
            .unwrap_or_default()
    };
    let result_domain = if fake_domain.is_some() {
        fake_domain.clone()
    } else {
        content_domain.clone()
    };

    ctx.sniffed_protocol = if fake_domain.is_some() {
        Some(SniffProtocol::FakeDns)
    } else {
        content_protocol
    };
    if composite_result.is_some() {
        ctx.attrs
            .insert(router_lua::SNIFF_COMPOSITE_ATTR.into(), "1".into());
    }

    let mut should_override = policy.overrides(reported_protocol);
    if !should_override
        && let Some(composite) = &composite_result
        && policy
            .dest_override
            .iter()
            .any(|entry| composite.is_proto_subset_of(entry))
    {
        should_override = true;
    }
    if !should_override
        && fake_domain.is_none()
        && policy.allows_fakedns()
        && is_fake_ip
        && content_protocol != Some(SniffProtocol::BitTorrent)
    {
        if let Some(protocol) = content_protocol {
            log_general(
                Severity::Info,
                &format!(
                    "Using sniffer {} since the fake DNS missed",
                    sniff_protocol_name(protocol)
                ),
            );
        }
        should_override = true;
    }
    if !should_override {
        return;
    }
    let Some(domain) = composite_result
        .as_ref()
        .and_then(DNSThenOthersSniffResult::domain)
        .map(str::to_owned)
        .or_else(|| result_domain.clone())
    else {
        return;
    };
    if policy.excluded(Some(&domain), ctx.destination.Address.IP()) {
        return;
    }
    let Ok(new_address) = domain.parse::<Address>() else {
        return;
    };
    log_general(Severity::Info, &format!("sniffed domain: {domain}"));
    let route_only = policy.route_only
        && !is_fake_ip
        && !matches!(reported_protocol, "fakedns" | "fakedns+others");
    if route_only {
        record_route_target(ctx, &domain);
        ctx.sniffed_domain = Some(domain);
    } else {
        ctx.destination.Address = new_address;
        ctx.sniffed_domain = Some(domain);
    }
}

fn might_need_more(data: &[u8]) -> bool {
    if data.is_empty() {
        return true;
    }
    const METHODS: [&[u8]; 7] = [
        b"GET ",
        b"POST ",
        b"HEAD ",
        b"PUT ",
        b"DELETE ",
        b"OPTIONS ",
        b"CONNECT ",
    ];
    const BITTORRENT: &[u8] = b"\x13BitTorrent protocol";
    if BITTORRENT.starts_with(data) && data.len() < BITTORRENT.len() {
        return true;
    }
    if data[0] == 0x16 {
        return data.len() < SNIFF_LIMIT;
    }
    if data.len() < 8 && METHODS.iter().any(|method| method.starts_with(data)) {
        return true;
    }
    if METHODS.iter().any(|method| data.starts_with(method)) {
        return !data.windows(4).any(|window| window == b"\r\n\r\n");
    }
    false
}

async fn sniff_tcp_stream(
    mut stream: BoxedStream,
    policy: &SniffPolicy,
) -> (BoxedStream, Vec<u8>, Option<SniffResult>) {
    if !policy.enabled || policy.metadata_only {
        return (stream, Vec::new(), None);
    }
    let mut buffer = vec![0u8; SNIFF_LIMIT];
    let mut len = 0usize;
    let deadline = tokio::time::Instant::now() + SNIFF_TIMEOUT;
    let mut result = None;
    loop {
        if len > 0 {
            if let Some(found) = xray_common::sniff::sniff_tcp(&buffer[..len]) {
                result = Some(found);
                break;
            }
            if len >= SNIFF_LIMIT || !might_need_more(&buffer[..len]) {
                break;
            }
        }
        if len >= SNIFF_LIMIT {
            break;
        }
        match tokio::time::timeout_at(deadline, stream.read(&mut buffer[len..])).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
            Ok(Ok(read)) => len += read,
        }
    }
    let prefix = buffer[..len].to_vec();
    if !prefix.is_empty() {
        stream = prefixed(stream, Bytes::from(prefix.clone()));
    }
    (stream, prefix, result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::SniffPolicy;
    use std::net::IpAddr;
    use tokio::io::AsyncWriteExt;
    use xray_common::{Destination, Network};
    use xray_config::{FakeDNSConfig, FakeDNSPoolElementConfig, SniffingConfig};

    fn ctx(tag: &str, dest: Destination) -> SessionContext {
        SessionContext::new(tag, "127.0.0.1:1234".parse().unwrap(), dest)
    }

    fn policy(protocols: &[&str], route_only: bool) -> SniffPolicy {
        let cfg = SniffingConfig {
            Enabled: true,
            DestOverride: protocols.iter().map(|p| p.to_string()).collect(),
            RouteOnly: route_only,
            ..Default::default()
        };
        let geo = xray_config::GeoDataLoader::default();
        SniffPolicy::compile(&cfg, &geo).unwrap()
    }

    async fn registry_with_fake() -> Arc<Registry> {
        let geo = Arc::new(xray_config::GeoDataLoader::default());
        let fake = Arc::new(
            crate::fakedns::HolderMulti::NewFakeDNSHolderMulti(&FakeDNSConfig {
                pools: vec![FakeDNSPoolElementConfig {
                    IPPool: "198.18.0.0/15".into(),
                    LRUSize: 1024,
                }],
            })
            .unwrap(),
        );
        let dns = Arc::new(
            crate::dns::DNS::New(
                &xray_config::DNSConfig::default(),
                Some(fake.clone()),
                geo.clone(),
            )
            .unwrap(),
        );
        let stats = Arc::new(crate::stats::Instance::NewManager());
        let policy = Arc::new(crate::policy::Instance::default());
        let router = Arc::new(
            crate::router::Router::Init(
                &xray_config::RouterConfig::default(),
                geo.clone(),
                Some(dns.clone()),
                None,
            )
            .unwrap(),
        );
        let log = Arc::new(crate::log::RuntimeLog::open(None).await.unwrap());
        Arc::new(Registry::new(
            log,
            stats,
            policy,
            router,
            Some(dns),
            Some(fake),
            geo,
        ))
    }

    #[test]
    fn detour_strings_match_go_access_log() {
        assert_eq!(detour_for("", "out", DetourKind::Forced), "out");
        assert_eq!(detour_for("", "out", DetourKind::Route), "out");
        assert_eq!(detour_for("", "out", DetourKind::Default), "out");
        assert_eq!(detour_for("in", "out", DetourKind::Forced), "in ==> out");
        assert_eq!(detour_for("in", "out", DetourKind::Route), "in -> out");
        assert_eq!(detour_for("in", "out", DetourKind::Default), "in >> out");
        assert_eq!(detour_for("in", "", DetourKind::Route), "");
    }

    #[tokio::test]
    async fn dispatch_session_ids_are_allocated_and_scoped() {
        let first = with_dispatch_session(async { CurrentSessionID() }).await;
        let second = with_dispatch_session(async { CurrentSessionID() }).await;
        assert!(first.is_some());
        assert!(second.is_some());
        assert!(second.unwrap() > first.unwrap());
        assert_eq!(CurrentSessionID(), None);
    }

    #[tokio::test]
    async fn sniffing_replays_http_prefix_and_rewrites_when_overridden() {
        let _global_log = crate::log::tests::GLOBAL_TEST_LOCK.lock().await;
        let registry = registry_with_fake().await;
        let mut context = ctx("in", "tcp:93.184.216.34:80".parse().unwrap());
        let payload = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let policy = policy(&["http"], false);
        let (mut client, server) = tokio::io::duplex(4096);
        client.write_all(payload).await.unwrap();
        drop(client);
        let (_stream, prefix, result) = sniff_tcp_stream(Box::new(server), &policy).await;
        assert_eq!(prefix, payload);
        let result = result.expect("http sniff result");
        assert_eq!(result.Protocol, SniffProtocol::Http);
        assert_eq!(result.Domain.as_deref(), Some("example.com"));
        apply_sniff(&registry, &policy, &mut context, Some(result), None);
        assert_eq!(context.destination.Address, "example.com".parse().unwrap());
    }

    #[tokio::test]
    async fn route_only_keeps_destination_but_records_domain() {
        let _global_log = crate::log::tests::GLOBAL_TEST_LOCK.lock().await;
        let registry = registry_with_fake().await;
        let mut context = ctx("in", "tcp:93.184.216.34:443".parse().unwrap());
        let payload = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let policy = policy(&["http"], true);
        let result = xray_common::sniff::sniff_tcp(payload).unwrap();
        apply_sniff(&registry, &policy, &mut context, Some(result), None);
        assert_eq!(context.sniffed_domain.as_deref(), Some("example.com"));
        assert_eq!(
            context.destination.Address,
            "93.184.216.34".parse::<Address>().unwrap()
        );
    }

    #[tokio::test]
    async fn fakedns_still_rewrites_in_route_only_mode() {
        let _global_log = crate::log::tests::GLOBAL_TEST_LOCK.lock().await;
        let registry = registry_with_fake().await;
        let addresses =
            registry
                .fakedns
                .as_ref()
                .unwrap()
                .GetFakeIPForDomain3("fake.example", true, false);
        let ip = addresses[0];
        let mut context = ctx(
            "in",
            Destination {
                Network: Network::TCP,
                Address: ip.into(),
                Port: 80,
            },
        );
        let fake = registry
            .fakedns
            .as_ref()
            .unwrap()
            .GetDomainFromFakeDNS(ip.to_canonical());
        let policy = policy(&["fakedns"], true);
        apply_sniff(&registry, &policy, &mut context, None, fake);
        assert_eq!(context.sniffed_domain.as_deref(), Some("fake.example"));
        assert_eq!(context.destination.Address, "fake.example".parse().unwrap());
    }

    #[tokio::test]
    async fn udp_destination_rewrite_applies_to_packets_in_both_directions() {
        let original: Address = "93.184.216.34".parse().unwrap();
        let replacement: Address = "example.com".parse().unwrap();
        let pipe = xray_common::PacketPipe::pair(4);
        let mut conn = RewritePacketConn {
            inner: Box::new(pipe.0),
            first: Some(UdpPacket {
                payload: Bytes::from_static(b"hello"),
                source: None,
                destination: Destination {
                    Network: Network::UDP,
                    Address: original.clone(),
                    Port: 443,
                },
            }),
            original: original.clone(),
            replacement: Some(replacement.clone()),
        };
        let packet = conn.read_packet().await.unwrap();
        assert_eq!(packet.destination.Address, replacement);
        let reply = UdpPacket {
            payload: Bytes::from_static(b"world"),
            source: None,
            destination: Destination {
                Network: Network::UDP,
                Address: replacement.clone(),
                Port: 443,
            },
        };
        conn.write_packet(reply).await.unwrap();
    }

    #[tokio::test]
    async fn fakedns_metadata_takes_priority_over_payload_sniffing() {
        let _global_log = crate::log::tests::GLOBAL_TEST_LOCK.lock().await;
        let registry = registry_with_fake().await;
        let addresses =
            registry
                .fakedns
                .as_ref()
                .unwrap()
                .GetFakeIPForDomain3("fake.example", true, false);
        let ip = addresses[0];
        let mut context = ctx(
            "in",
            Destination {
                Network: Network::TCP,
                Address: ip.into(),
                Port: 80,
            },
        );
        let payload = b"GET / HTTP/1.1\r\nHost: payload.example\r\n\r\n";
        let result = xray_common::sniff::sniff_tcp(payload).unwrap();
        let policy = policy(&["fakedns"], false);
        apply_sniff(
            &registry,
            &policy,
            &mut context,
            Some(result),
            Some("fake.example".into()),
        );
        assert_eq!(context.sniffed_protocol, Some(SniffProtocol::FakeDns));
        assert_eq!(router::session_protocol(&context), "fakedns");
        assert_eq!(context.sniffed_domain.as_deref(), Some("fake.example"));
        assert_eq!(context.destination.Address, "fake.example".parse().unwrap());
        assert!(!context.attrs.contains_key(router_lua::SNIFF_COMPOSITE_ATTR));
    }

    #[tokio::test]
    async fn fakedns_pool_with_payload_sniffing_returns_composite_protocol() {
        let _global_log = crate::log::tests::GLOBAL_TEST_LOCK.lock().await;
        let registry = registry_with_fake().await;
        let ip: IpAddr = "198.19.255.254".parse().unwrap();
        assert!(registry.fakedns.as_ref().unwrap().IsIPInIPPool(ip));
        assert_eq!(
            registry.fakedns.as_ref().unwrap().GetDomainFromFakeDNS(ip),
            None
        );
        let mut context = ctx(
            "in",
            Destination {
                Network: Network::TCP,
                Address: ip.into(),
                Port: 443,
            },
        );
        let payload = b"GET / HTTP/1.1\r\nHost: others.example\r\n\r\n";
        let result = xray_common::sniff::sniff_tcp(payload).unwrap();
        let policy = policy(&["fakedns+others"], false);
        apply_sniff(&registry, &policy, &mut context, Some(result), None);
        assert_eq!(
            context
                .attrs
                .get(router_lua::SNIFF_COMPOSITE_ATTR)
                .map(String::as_str),
            Some("1")
        );
        assert_eq!(router::session_protocol(&context), "fakedns+others");
        assert_eq!(context.sniffed_domain.as_deref(), Some("others.example"));
        assert_eq!(
            context.destination.Address,
            "others.example".parse().unwrap()
        );
        assert_eq!(
            context
                .attrs
                .get(router_lua::ORIGINAL_TARGET_ATTR)
                .map(String::as_str),
            Some("tcp:198.19.255.254:443")
        );
        assert!(!context.attrs.contains_key(router_lua::ROUTE_TARGET_ATTR));
    }

    #[tokio::test]
    async fn fakedns_composite_rewrites_even_in_route_only_mode() {
        let _global_log = crate::log::tests::GLOBAL_TEST_LOCK.lock().await;
        let registry = registry_with_fake().await;
        let ip: IpAddr = "198.19.255.253".parse().unwrap();
        let mut context = ctx(
            "in",
            Destination {
                Network: Network::TCP,
                Address: ip.into(),
                Port: 80,
            },
        );
        let payload = b"GET / HTTP/1.1\r\nHost: route-only.example\r\n\r\n";
        let result = xray_common::sniff::sniff_tcp(payload).unwrap();
        let policy = policy(&["http", "fakedns"], true);
        apply_sniff(&registry, &policy, &mut context, Some(result), None);
        assert_eq!(router::session_protocol(&context), "fakedns+others");
        assert_eq!(
            context.destination.Address,
            "route-only.example".parse().unwrap()
        );
        assert!(!context.attrs.contains_key(router_lua::ROUTE_TARGET_ATTR));
    }
}
