//! VMess AEAD outbound: direct TCP/UDP streams, single-target XUDP and the
//! shared native multiplex pools.

use super::{
    body::Body,
    encoding::{Command, Security, Session},
};
use crate::{OutboundHandler, ProxyBuildContext, SessionContext, serve::mux::Pool};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use tokio::{
    io::{AsyncWriteExt, WriteHalf, split},
    sync::{Mutex, mpsc},
};
use xray_common::log::{RecordGeneral, Severity};
use xray_common::{
    BoxedStream, Destination, Network, PacketConn, Result, UdpPacket, XrayError,
    crypto::{ParseString, vmess_cmd_key},
    xudp,
};
use xray_config::{MultiplexConfig, OutboundDetourConfig, VMessOutboundConfig};
use xray_transport::{Dialer, build_dialer};

pub fn New(
    cfg: &OutboundDetourConfig,
    ctx: &ProxyBuildContext,
) -> Result<Arc<dyn OutboundHandler>> {
    Ok(Arc::new(Outbound::new(cfg, ctx)?))
}

struct Account {
    key: [u8; 16],
    security: Security,
    authenticated_length: bool,
    no_termination: bool,
}

struct Server {
    destination: Destination,
    account: Account,
}

fn servers(settings: &VMessOutboundConfig) -> Result<Vec<Server>> {
    let legacy = !settings.servers.is_empty();
    let mut servers = Vec::new();
    for endpoint in settings.endpoints() {
        if endpoint.Address.is_empty() || endpoint.Port == 0 {
            return Err(XrayError::Config(
                "VMess server address and port are required".into(),
            ));
        }
        let destination = Destination {
            Network: Network::TCP,
            Address: endpoint.Address.parse()?,
            Port: endpoint.Port,
        };
        for user in endpoint.accounts() {
            let id = ParseString(&user.ID)?;
            servers.push(Server {
                destination: destination.clone(),
                account: Account {
                    key: vmess_cmd_key(&id),
                    security: Security::from_config(&user.Security, legacy),
                    authenticated_length: user.Experiments.contains("AuthenticatedLength"),
                    no_termination: user.Experiments.contains("NoTerminationSignal"),
                },
            });
        }
    }
    if servers.is_empty() {
        return Err(XrayError::Config("VMess outbound has no servers".into()));
    }
    Ok(servers)
}

#[derive(Default)]
struct Pools {
    tcp: Option<Arc<Pool>>,
    udp: Option<Arc<Pool>>,
    policy: String,
}

impl Pools {
    fn new(config: Option<MultiplexConfig>) -> Result<Self> {
        let config = config.unwrap_or_default().normalized()?.unwrap_or_default();
        let pool = |max_inner: i16, max_reuse: i32| {
            Arc::new(Pool::new(max_inner as usize, max_reuse as usize))
        };
        Ok(Self {
            tcp: (config.MaxInnerConns > 0)
                .then(|| pool(config.MaxInnerConns, config.MaxReuseTimes)),
            udp: (config.XudpMaxInnerConns > 0)
                .then(|| pool(config.XudpMaxInnerConns, config.XudpMaxReuseTimes)),
            policy: config.XudpProxyUDP443,
        })
    }

    /// UDP uses the XUDP pool, falling back to the stream pool. The UDP/443
    /// policy applies only when multiplexing is enabled at all.
    fn udp(&self, port: u16) -> Result<Option<&Pool>> {
        let pool = self.udp.as_deref().or(self.tcp.as_deref());
        if port == 443 && pool.is_some() {
            match self.policy.as_str() {
                "skip" => return Ok(None),
                "allow" => (),
                _ => return Err(XrayError::Protocol("XUDP rejected UDP/443".into())),
            }
        }
        Ok(pool)
    }
}

pub(super) struct Outbound {
    tag: String,
    dialer: Arc<dyn Dialer>,
    servers: Vec<Server>,
    next: AtomicUsize,
    pools: Pools,
}

impl Outbound {
    pub(super) fn new(cfg: &OutboundDetourConfig, ctx: &ProxyBuildContext) -> Result<Self> {
        let settings: VMessOutboundConfig = cfg.settings_as()?;
        let pools = Pools::new(settings.Multiplex.clone())?;
        Ok(Self {
            tag: cfg.Tag.clone(),
            dialer: build_dialer(cfg.StreamSetting.as_ref(), ctx.base_dialer.clone())?,
            servers: servers(&settings)?,
            next: AtomicUsize::new(0),
            pools,
        })
    }

    fn server(&self) -> &Server {
        if let [server] = self.servers.as_slice() {
            server
        } else {
            &self.servers[self.next.fetch_add(1, Ordering::Relaxed) % self.servers.len()]
        }
    }

    async fn open(&self, command: Command, target: &Destination) -> Result<Body> {
        let server = self.server();
        if xray_common::log::IsSeverityEnabled(Severity::Info) {
            RecordGeneral(
                Severity::Info,
                xray_common::log::CurrentSessionID(),
                "proxy/vmess/outbound",
                &format!(
                    "tunneling request to {target} via {}",
                    server.destination.NetAddr()
                ),
            );
        }
        let mut stream = self.dialer.Dial(&server.destination).await?;
        let session = Session::client(
            server.account.security,
            server.account.authenticated_length,
            command,
        );
        let header = session.encode(&server.account.key, command, target)?;
        stream.write_all(&header).await?;
        // The peer may wait for the header before replying; do not leave it in
        // a transport's write buffer while waiting for the response.
        stream.flush().await?;
        Ok(Body::client(stream, session, server.account.no_termination))
    }

    async fn open_stream(&self, command: Command, target: &Destination) -> Result<BoxedStream> {
        Ok(Box::new(self.open(command, target).await?))
    }

    async fn udp(&self, dest: &Destination, global_id: [u8; 8]) -> Result<Box<dyn PacketConn>> {
        if dest.Network == Network::UDP {
            if let Some(pool) = self.pools.udp(dest.Port)? {
                return pool
                    .udp(dest, global_id, || self.open_stream(Command::Mux, dest))
                    .await;
            }
            if dest.Port != 53 && dest.Port != 443 {
                let body = self.open(Command::Mux, dest).await?;
                return Ok(xudp_packets(body, dest.clone(), global_id));
            }
        }
        let body = self.open(Command::Udp, dest).await?;
        Ok(body.datagrams(dest.clone()))
    }
}

#[async_trait::async_trait]
impl OutboundHandler for Outbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    async fn handle_udp(&self, ctx: SessionContext, conn: Box<dyn PacketConn>) -> Result<()> {
        let global_id = if ctx.destination.Network == Network::UDP {
            xudp::GetGlobalID(
                &ctx.inbound_protocol,
                &Destination::from_socket(Network::UDP, ctx.source),
            )?
        } else {
            [0; 8]
        };
        let remote = self.udp(&ctx.destination, global_id).await?;
        xray_common::relay_packets(conn, remote).await
    }

    async fn dial_tcp(&self, dest: &Destination) -> Result<BoxedStream> {
        if let Some(pool) = &self.pools.tcp {
            return pool
                .tcp(dest, || self.open_stream(Command::Mux, dest))
                .await;
        }
        self.open_stream(Command::Tcp, dest).await
    }

    async fn dial_udp(&self, dest: &Destination) -> Result<Box<dyn PacketConn>> {
        self.udp(dest, [0; 8]).await
    }
}

/// Session-zero XUDP framing over a VMess `Mux` body stream. Frames are read in
/// a dedicated task so a cancelled `read_packet` never loses a partial frame.
fn xudp_packets(body: Body, dest: Destination, global_id: [u8; 8]) -> Box<dyn PacketConn> {
    let stream: BoxedStream = Box::new(body);
    let (mut reader, writer) = split(stream);
    let fallback = dest.clone();
    let (tx, rx) = mpsc::channel(8);
    tokio::spawn(async move {
        loop {
            let result = tokio::select! {
                _ = tx.closed() => break,
                packet = xudp::read_packet(&mut reader, &fallback) => packet,
            };
            let failed = result.is_err();
            if tx.send(result).await.is_err() || failed {
                break;
            }
        }
    });
    Box::new(Xudp {
        rx,
        writer: Mutex::new(writer),
        packets: xudp::PacketWriter::NewPacketWriter(dest, global_id),
        buf: Vec::new(),
    })
}

struct Xudp {
    rx: mpsc::Receiver<Result<UdpPacket>>,
    writer: Mutex<WriteHalf<BoxedStream>>,
    packets: xudp::PacketWriter,
    buf: Vec<u8>,
}

#[async_trait::async_trait]
impl PacketConn for Xudp {
    async fn read_packet(&mut self) -> Result<UdpPacket> {
        self.rx.recv().await.ok_or(XrayError::Closed)?
    }

    async fn write_packet(&mut self, packet: UdpPacket) -> Result<()> {
        self.buf.clear();
        let Some(frame) = self.packets.frame(packet.payload, Some(packet.destination)) else {
            return Ok(());
        };
        frame.WriteTo(&mut self.buf)?;
        let writer = self.writer.get_mut();
        writer.write_all(&self.buf).await?;
        writer.flush().await?;
        Ok(())
    }

    async fn close(&mut self) -> Result<()> {
        self.rx.close();
        self.writer.get_mut().shutdown().await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vmess::{
        body::Body,
        encoding::{self, Command as WireCommand, Security},
        validator::Validator,
    };
    use serde_json::json;
    use std::sync::Mutex as StdMutex;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt, duplex},
        time::{Duration, timeout},
    };
    use xray_common::{MemoryUser, UserAccount, mux::FrameMetadata};
    use xray_config::OutboundDetourConfig;

    struct MockDialer(StdMutex<Option<BoxedStream>>);

    #[async_trait::async_trait]
    impl Dialer for MockDialer {
        async fn Dial(&self, _: &Destination) -> Result<BoxedStream> {
            self.0
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take()
                .ok_or(XrayError::Closed)
        }
    }

    fn validator(id: &str) -> Result<(Validator, uuid::Uuid)> {
        let id = ParseString(id)?;
        let users = Validator::new();
        users.add(MemoryUser {
            Email: "u@example.com".into(),
            Level: 1,
            Account: UserAccount::Vmess {
                id,
                alter_id: 0,
                security: "aes-128-gcm".into(),
            },
        })?;
        Ok((users, id))
    }

    fn outbound(id: uuid::Uuid, client: BoxedStream, experiments: &str) -> Outbound {
        Outbound {
            tag: "vmess-out".into(),
            dialer: Arc::new(MockDialer(StdMutex::new(Some(client)))),
            servers: vec![Server {
                destination: "127.0.0.1:443".parse().unwrap(),
                account: Account {
                    key: vmess_cmd_key(&id),
                    security: Security::Aes,
                    authenticated_length: experiments.contains("AuthenticatedLength"),
                    no_termination: experiments.contains("NoTerminationSignal"),
                },
            }],
            next: AtomicUsize::new(0),
            pools: Pools::default(),
        }
    }

    #[tokio::test]
    async fn tcp_roundtrip_with_authenticated_length_and_padding() -> Result<()> {
        timeout(Duration::from_secs(5), async {
            let (users, id) = validator("e641f5ad-9397-41e3-bf1a-e8740dfed019")?;
            let (client, mut server) = duplex(8192);
            let out = outbound(id, Box::new(client), "AuthenticatedLength");
            let dest: Destination = "tcp:example.com:443".parse()?;
            let server_task = tokio::spawn(async move {
                let request = encoding::read_request(&mut server, &users, false).await?;
                assert_eq!(request.command, WireCommand::Tcp);
                assert_eq!(request.dest, "tcp:example.com:443".parse()?);
                assert_ne!(request.session.options & encoding::AUTH_LENGTH, 0);
                let response = request.session.response_header()?;
                server.write_all(&response).await?;
                let mut body = Body::server(Box::new(server), request.session);
                let mut buf = [0; 5];
                body.read_exact(&mut buf).await?;
                body.write_all(&buf).await?;
                body.flush().await?;
                body.shutdown().await?;
                Ok::<_, XrayError>(())
            });

            let mut stream = out.dial_tcp(&dest).await?;
            stream.write_all(b"hello").await?;
            stream.flush().await?;
            let mut echoed = [0; 5];
            stream.read_exact(&mut echoed).await?;
            assert_eq!(&echoed, b"hello");
            drop(stream);
            server_task.await.unwrap()?;
            Ok(())
        })
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn single_xudp_roundtrip_on_non_dns_port() -> Result<()> {
        timeout(Duration::from_secs(5), async {
            let (users, id) = validator("e641f5ad-9397-41e3-bf1a-e8740dfed019")?;
            let (client, mut server) = duplex(8192);
            let out = outbound(id, Box::new(client), "");
            let dest: Destination = "udp:example.com:9000".parse()?;
            let remote: Destination = "udp:1.1.1.1:9000".parse()?;
            let server_remote = remote.clone();
            let server_task = tokio::spawn(async move {
                let request = encoding::read_request(&mut server, &users, false).await?;
                assert_eq!(request.command, WireCommand::Mux);
                let response = request.session.response_header()?;
                server.write_all(&response).await?;
                let mut body = Body::server(Box::new(server), request.session);
                let frame = FrameMetadata::Unmarshal(&mut body, false).await?;
                assert_eq!(frame.SessionID, 0);
                let expected: Destination = "udp:example.com:9000".parse()?;
                assert_eq!(frame.Target.as_ref(), Some(&expected));
                assert_eq!(frame.data.as_deref(), Some(&b"ping"[..]));
                let mut reply = FrameMetadata::new(0, xray_common::mux::SessionStatus::Keep);
                reply.Target = Some(server_remote);
                reply.data = Some(b"pong".as_slice().into());
                reply.write_to(&mut body).await?;
                body.flush().await?;
                Ok::<_, XrayError>(())
            });

            let mut conn = out.dial_udp(&dest).await?;
            conn.write_packet(UdpPacket {
                payload: b"ping".as_slice().into(),
                source: None,
                destination: dest.clone(),
            })
            .await?;
            let reply = conn.read_packet().await?;
            assert_eq!(reply.payload, &b"pong"[..]);
            assert_eq!(reply.destination, remote);
            server_task.await.unwrap()?;
            Ok(())
        })
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn command_udp_roundtrip_for_port_53() -> Result<()> {
        timeout(Duration::from_secs(5), async {
            let (users, id) = validator("e641f5ad-9397-41e3-bf1a-e8740dfed019")?;
            let (client, mut server) = duplex(8192);
            let out = outbound(id, Box::new(client), "");
            let dest: Destination = "udp:8.8.8.8:53".parse()?;
            let server_dest = dest.clone();
            let server_task = tokio::spawn(async move {
                let request = encoding::read_request(&mut server, &users, false).await?;
                assert_eq!(request.command, WireCommand::Udp);
                assert_eq!(request.dest, server_dest);
                let response = request.session.response_header()?;
                server.write_all(&response).await?;
                let body = Body::server(Box::new(server), request.session);
                let mut packet = body.datagrams(server_dest);
                let request_packet = packet.read_packet().await?;
                assert_eq!(request_packet.payload, &b"query"[..]);
                packet
                    .write_packet(UdpPacket {
                        payload: b"answer".as_slice().into(),
                        source: None,
                        destination: request_packet.destination,
                    })
                    .await?;
                Ok::<_, XrayError>(())
            });

            let mut conn = out.dial_udp(&dest).await?;
            conn.write_packet(UdpPacket {
                payload: b"query".as_slice().into(),
                source: None,
                destination: dest.clone(),
            })
            .await?;
            let reply = conn.read_packet().await?;
            assert_eq!(reply.payload, &b"answer"[..]);
            assert_eq!(reply.destination, dest);
            server_task.await.unwrap()?;
            Ok(())
        })
        .await
        .unwrap()
    }

    #[test]
    fn flat_security_is_aead_and_legacy_vnext_opts_into_code_5() -> Result<()> {
        for flat_name in ["auto", "", "none", "zero", "unknown"] {
            let cfg = OutboundDetourConfig {
                Settings: json!({
                    "address": "127.0.0.1",
                    "port": 443,
                    "id": "e641f5ad-9397-41e3-bf1a-e8740dfed019",
                    "security": flat_name,
                    "experiments": "AuthenticatedLength|NoTerminationSignal"
                }),
                ..Default::default()
            };
            let settings: VMessOutboundConfig = cfg.settings_as()?;
            let servers = servers(&settings)?;
            assert_eq!(servers.len(), 1);
            assert!(matches!(
                servers[0].account.security,
                Security::Aes | Security::ChaCha
            ));
            assert!(servers[0].account.authenticated_length);
            assert!(servers[0].account.no_termination);
        }
        let legacy = OutboundDetourConfig {
            Settings: json!({
                "vnext": [{
                    "address": "127.0.0.1",
                    "port": 443,
                    "users": [{"id": "e641f5ad-9397-41e3-bf1a-e8740dfed019", "security": "none"}]
                }]
            }),
            ..Default::default()
        };
        let settings: VMessOutboundConfig = legacy.settings_as()?;
        assert_eq!(servers(&settings)?[0].account.security, Security::None);
        let legacy = OutboundDetourConfig {
            Settings: json!({
                "servers": [{
                    "address": "127.0.0.1",
                    "port": 443,
                    "users": [{"id": "e641f5ad-9397-41e3-bf1a-e8740dfed019", "security": "zero"}]
                }]
            }),
            ..Default::default()
        };
        let settings: VMessOutboundConfig = legacy.settings_as()?;
        assert_eq!(servers(&settings)?[0].account.security, Security::Zero);
        Ok(())
    }

    #[test]
    fn pools_follow_xudp_443_policy() -> Result<()> {
        for policy in ["", "reject", "skip", "allow"] {
            let mut cfg = MultiplexConfig {
                XudpProxyUDP443: policy.into(),
                ..Default::default()
            };
            assert!(Pools::new(Some(cfg.clone()))?.udp(443)?.is_none());
            cfg.MaxInnerConns = 1;
            let pools = Pools::new(Some(cfg.clone()))?;
            match policy {
                "skip" => assert!(pools.udp(443)?.is_none()),
                "allow" => assert!(pools.udp(443)?.is_some()),
                _ => assert!(pools.udp(443).is_err()),
            }
            assert!(std::ptr::eq(
                pools.tcp.as_deref().unwrap(),
                pools.udp(53)?.unwrap()
            ));
            cfg.XudpMaxInnerConns = 1;
            let pools = Pools::new(Some(cfg))?;
            assert!(!std::ptr::eq(
                pools.tcp.as_deref().unwrap(),
                pools.udp(53)?.unwrap()
            ));
        }
        Ok(())
    }
}
