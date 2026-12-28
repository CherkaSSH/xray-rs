use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

use tokio::net::UdpSocket;
use xray_common::{
    BoxedStream, Destination, Network, PacketConn, Result, UdpPacket, XrayError,
    log::{RecordGeneral, Severity},
};
use xray_config::{OutboundDetourConfig, ShadowsocksClientConfig, SocketConfig};
use xray_transport::{Dialer, SystemDialer, build_dialer};

use super::{User, cipher, decode_udp};
use crate::{OutboundHandler, ProxyBuildContext};

struct Endpoint {
    server: Destination,
    user: Arc<User>,
}

pub(super) struct Client {
    tag: String,
    endpoints: Vec<Endpoint>,
    next: AtomicUsize,
    transport: Arc<dyn Dialer>,
    base: Arc<dyn SystemDialer>,
    sockopt: Option<SocketConfig>,
}

impl Client {
    pub(super) fn new(cfg: &OutboundDetourConfig, ctx: &ProxyBuildContext) -> Result<Self> {
        let settings: ShadowsocksClientConfig = cfg.settings_as()?;
        let mut endpoints = Vec::new();
        for endpoint in settings.endpoints() {
            if endpoint.Port == 0 || endpoint.Address.is_empty() {
                return Err(XrayError::Config(
                    "Shadowsocks requires a server address and port".into(),
                ));
            }
            for account in endpoint.accounts() {
                let server = Destination {
                    Address: endpoint.Address.parse()?,
                    Port: endpoint.Port,
                    Network: Network::TCP,
                };
                endpoints.push(Endpoint {
                    server,
                    user: User::from_config(account.clone())?,
                });
            }
        }
        let stream = cfg.StreamSetting.as_ref();
        Ok(Self {
            tag: cfg.Tag.clone(),
            endpoints,
            next: AtomicUsize::new(0),
            transport: build_dialer(stream, ctx.base_dialer.clone())?,
            base: ctx.base_dialer.clone(),
            sockopt: stream.and_then(|s| s.SocketSettings.clone()),
        })
    }

    fn endpoint(&self) -> &Endpoint {
        let i = self.next.fetch_add(1, Ordering::Relaxed) % self.endpoints.len();
        &self.endpoints[i]
    }
}

#[async_trait::async_trait]
impl OutboundHandler for Client {
    fn tag(&self) -> &str {
        &self.tag
    }

    async fn dial_tcp(&self, dest: &Destination) -> Result<BoxedStream> {
        let endpoint = self.endpoint();
        RecordGeneral(
            Severity::Info,
            xray_common::log::CurrentSessionID(),
            "proxy/shadowsocks",
            &format!(
                "tunneling request to {dest} via tcp:{}",
                endpoint.server.NetAddr()
            ),
        );
        let stream = self.transport.Dial(&endpoint.server).await?;
        cipher::request(stream, endpoint.user.clone(), dest).await
    }

    async fn dial_udp(&self, dest: &Destination) -> Result<Box<dyn PacketConn>> {
        let endpoint = self.endpoint();
        RecordGeneral(
            Severity::Info,
            xray_common::log::CurrentSessionID(),
            "proxy/shadowsocks",
            &format!(
                "tunneling request to {dest} via udp:{}",
                endpoint.server.NetAddr()
            ),
        );
        let server = Destination {
            Network: Network::UDP,
            ..endpoint.server.clone()
        };
        let socket = self.base.DialUDP(&server, self.sockopt.as_ref()).await?;
        Ok(Box::new(Datagrams::new(socket, endpoint.user.clone())))
    }
}

struct Datagrams {
    socket: UdpSocket,
    user: Arc<User>,
    rx: Box<[u8]>,
    tx: Vec<u8>,
}

impl Datagrams {
    fn new(socket: UdpSocket, user: Arc<User>) -> Self {
        Self {
            socket,
            user,
            rx: vec![0; 65535].into_boxed_slice(),
            tx: Vec::new(),
        }
    }
}

#[async_trait::async_trait]
impl PacketConn for Datagrams {
    async fn read_packet(&mut self) -> Result<UdpPacket> {
        loop {
            let n = self.socket.recv(&mut self.rx).await?;
            if let Ok((_, mut packet)) =
                decode_udp(std::slice::from_ref(&self.user), &self.rx[..n]).await
            {
                packet.source = packet.destination.socket_addr();
                return Ok(packet);
            }
        }
    }

    async fn write_packet(&mut self, packet: UdpPacket) -> Result<()> {
        self.user.encode_udp(&packet, &mut self.tx)?;
        self.socket.send(&self.tx).await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::account;
    use super::*;
    use bytes::Bytes;
    use tokio::time::{Duration, timeout};

    #[tokio::test]
    async fn udp_reader_writer() -> Result<()> {
        for method in [
            "chacha20-ietf-poly1305",
            "xchacha20-ietf-poly1305",
            "aes-256-gcm",
            "none",
        ] {
            let a = UdpSocket::bind("127.0.0.1:0").await?;
            let b = UdpSocket::bind("127.0.0.1:0").await?;
            a.connect(b.local_addr()?).await?;
            b.connect(a.local_addr()?).await?;
            let mut writer = Datagrams::new(a, account(method, "test-password"));
            let mut reader = Datagrams::new(b, account(method, "test-password"));
            for data in [b"test payload".as_slice(), b"test payload 2"] {
                let packet = UdpPacket {
                    destination: "udp:example.com:123".parse()?,
                    payload: Bytes::from_static(data),
                    source: None,
                };
                writer.write_packet(packet.clone()).await?;
                let decoded = timeout(Duration::from_secs(2), reader.read_packet())
                    .await
                    .unwrap()?;
                assert_eq!(decoded.payload, packet.payload);
                assert_eq!(decoded.destination, packet.destination);
            }
        }
        Ok(())
    }
}
