#[cfg(feature = "proto-tls-quic")]
pub mod anytls;
pub mod blackhole;
pub mod dns;
#[cfg(feature = "proto-dns-tunnels")]
pub mod dns_tunnel;
pub mod dokodemo;
#[cfg(feature = "proto-s3-bypass")]
pub mod fedarisha;
pub mod freedom;
#[cfg(feature = "singbox")]
pub mod group;
pub mod http;
pub mod hysteria;
#[cfg(feature = "proto-tls-quic")]
pub mod hysteria1;
#[cfg(feature = "proto-tls-quic")]
pub mod juicity;
pub mod loopback;
pub mod masque;
#[cfg(feature = "proto-tls-quic")]
pub mod mieru;
#[cfg(feature = "proto-tls-quic")]
pub mod naive;
#[cfg(feature = "proto-wg-obfs")]
pub mod phobos;
#[cfg(any(
    feature = "proto-tls-quic",
    feature = "proto-dns-tunnels",
    feature = "proto-rtc-tunnels"
))]
pub(crate) mod quic_common;
#[cfg(feature = "proto-rtc-tunnels")]
pub mod rtc_tunnel;
pub mod serve;
pub mod shadowsocks;
pub mod shadowsocks_2022;
#[cfg(feature = "proto-tls-quic")]
pub mod shadowtls;
#[cfg(feature = "proto-tls-quic")]
pub mod snell;
pub mod socks;
#[cfg(feature = "proto-tls-quic")]
pub mod ssh;
#[cfg(feature = "proto-tls-quic")]
pub mod ssr;
pub mod trojan;
#[cfg(feature = "proto-tls-quic")]
pub mod trusttunnel;
#[cfg(feature = "proto-tls-quic")]
pub mod tuic;
pub mod tun;
pub mod vless;
pub mod vmess;
pub mod wireguard;

use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
};
use tokio_util::sync::CancellationToken;
use xray_common::{
    BoxedStream, Destination, MemoryUser, PacketConn, RawBypassHandle, Result, SniffProtocol,
    XrayError,
};
use xray_transport::SystemDialer;

#[derive(Debug, Clone)]
pub struct SessionContext {
    pub inbound_tag: String,
    pub inbound_protocol: String,
    /// The listener counts wire bytes, including handshakes, before decoding.
    pub inbound_counted: bool,
    pub local: Option<SocketAddr>,
    pub attrs: std::collections::HashMap<String, String>,
    pub vless_route: u16,
    pub source: SocketAddr,
    pub destination: Destination,
    pub user_email: Option<String>,
    pub user_level: u32,
    pub sniffed_domain: Option<String>,
    pub sniffed_protocol: Option<SniffProtocol>,
    pub raw_bypass: Option<RawBypassHandle>,
    pub hop_count: u8,
}
impl SessionContext {
    pub fn new(
        inbound_tag: impl Into<String>,
        source: SocketAddr,
        destination: Destination,
    ) -> Self {
        Self {
            inbound_tag: inbound_tag.into(),
            inbound_protocol: serve::protocol(),
            inbound_counted: serve::wire_counted(),
            local: serve::local_addr(),
            attrs: std::collections::HashMap::new(),
            vless_route: 0,
            source,
            destination,
            user_email: None,
            user_level: 0,
            sniffed_domain: None,
            sniffed_protocol: None,
            raw_bypass: None,
            hop_count: 0,
        }
    }
    pub fn with_user(mut self, user: &MemoryUser) -> Self {
        if !user.Email.is_empty() {
            self.user_email = Some(user.Email.clone());
        }
        self.user_level = user.Level;
        self
    }
}

#[async_trait::async_trait]
pub trait DnsLookup: Send + Sync + 'static {
    async fn LookupIP(&self, domain: &str, ipv4: bool, ipv6: bool) -> Result<Vec<IpAddr>>;
    async fn query_raw(&self, packet: &[u8]) -> Result<Vec<u8>>;
    fn reverse_fake_ip(&self, ip: IpAddr) -> Option<String>;
}
#[async_trait::async_trait]
pub trait ReverseRegistry: Send + Sync + 'static {
    async fn register_portal_session(
        &self,
        tag: &str,
        sender: tokio::sync::mpsc::Sender<(Destination, BoxedStream)>,
    ) -> Result<()>;
    async fn dial_portal(&self, tag: &str, dest: Destination) -> Result<BoxedStream>;
}
#[async_trait::async_trait]
pub trait Dispatcher: Send + Sync + 'static {
    async fn dispatch_tcp(&self, ctx: SessionContext, stream: BoxedStream) -> Result<()>;
    async fn dispatch_udp(&self, ctx: SessionContext, conn: Box<dyn PacketConn>) -> Result<()>;
    async fn dial_outbound_tcp(&self, tag: &str, dest: &Destination) -> Result<BoxedStream>;
    async fn dial_outbound_udp(&self, tag: &str, dest: &Destination)
    -> Result<Box<dyn PacketConn>>;
    fn dns(&self) -> Option<Arc<dyn DnsLookup>>;
    fn reverse(&self) -> Arc<dyn ReverseRegistry>;
    async fn verify_dns_routing(
        &self,
        _inbound_tag: &str,
        _source: IpAddr,
        _dns_ip: IpAddr,
    ) -> Result<()> {
        Err(XrayError::Routing("router feature unavailable".into()))
    }
}
#[async_trait::async_trait]
pub trait InboundHandler: Send + Sync + 'static {
    fn tag(&self) -> &str;
    /// Return once all listener sockets are bound; cancellation stops accepting.
    async fn start(&self, dispatcher: Arc<dyn Dispatcher>, cancel: CancellationToken)
    -> Result<()>;
    async fn AddUser(&self, _user: MemoryUser) -> Result<()> {
        Err(XrayError::Unsupported("AddUser".into()))
    }
    async fn RemoveUser(&self, _email: &str) -> Result<()> {
        Err(XrayError::Unsupported("RemoveUser".into()))
    }
    async fn GetUsers(&self) -> Result<Vec<MemoryUser>> {
        Ok(Vec::new())
    }
}
#[async_trait::async_trait]
pub trait OutboundHandler: Send + Sync + 'static {
    fn tag(&self) -> &str;
    /// Outbounds with background work (reverse, loopback) receive the fully populated router here.
    async fn start(
        &self,
        _dispatcher: Arc<dyn Dispatcher>,
        _cancel: CancellationToken,
    ) -> Result<()> {
        Ok(())
    }
    async fn handle_tcp(&self, ctx: SessionContext, mut stream: BoxedStream) -> Result<()> {
        let mut remote = self.dial_tcp(&ctx.destination).await?;
        xray_common::copy_bidirectional_adaptive(&mut stream, &mut remote).await?;
        Ok(())
    }
    async fn handle_udp(&self, ctx: SessionContext, conn: Box<dyn PacketConn>) -> Result<()> {
        xray_common::relay_packets(conn, self.dial_udp(&ctx.destination).await?).await
    }
    async fn dial_tcp(&self, dest: &Destination) -> Result<BoxedStream>;
    async fn dial_udp(&self, _dest: &Destination) -> Result<Box<dyn PacketConn>> {
        Err(XrayError::Unsupported(format!(
            "{} has no UDP dialer",
            self.tag()
        )))
    }
}
#[derive(Clone)]
pub struct ProxyBuildContext {
    pub base_dialer: Arc<dyn SystemDialer>,
    pub dns: Option<Arc<dyn DnsLookup>>,
    pub reverse: Arc<dyn ReverseRegistry>,
}
