//! VLESS outbound: Vision, native multiplex, XUDP and reverse intranet.
use super::{
    VISION, VISION_UDP443,
    encoding::{self, Request, Response},
    encryption::ClientInstance,
    multiplex::Pools,
    reverse, vision,
};
use crate::{Dispatcher, OutboundHandler, ProxyBuildContext, SessionContext};
use async_trait::async_trait;
use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{
    io::AsyncWriteExt,
    sync::{Mutex as AsyncMutex, mpsc},
};
use tokio_util::sync::CancellationToken;
use xray_common::{
    BoxedStream, Destination, MemoryUser, Network, PacketConn, Result, UserAccount, XrayError,
    log::Severity, xudp,
};
use xray_config::{OutboundDetourConfig, VLessOutboundConfig};
use xray_transport::{Dialer, build_dialer};

struct PreConn {
    stream: BoxedStream,
    expire: Instant,
}

struct PrePool {
    destination: Destination,
    count: u32,
    rx: AsyncMutex<Option<mpsc::Receiver<PreConn>>>,
}

impl PrePool {
    fn new(destination: Destination, count: u32) -> Self {
        Self {
            destination,
            count,
            rx: AsyncMutex::new(None),
        }
    }

    async fn take(
        &self,
        transport: Arc<dyn Dialer>,
        cancel: CancellationToken,
    ) -> Result<BoxedStream> {
        let mut guard = self.rx.lock().await;
        if guard.is_none() {
            let (tx, rx) = mpsc::channel(self.count.max(1) as usize);
            for _ in 0..self.count {
                let tx = tx.clone();
                let transport = transport.clone();
                let destination = self.destination.clone();
                let cancel = cancel.clone();
                tokio::spawn(async move {
                    loop {
                        if cancel.is_cancelled() {
                            break;
                        }
                        let stream = tokio::select! {
                            _ = cancel.cancelled() => break,
                            result = transport.Dial(&destination) => match result {
                                Ok(stream) => stream,
                                Err(error) => {
                                    log_general(
                                        Severity::Warning,
                                        "proxy/vless/outbound",
                                        &format!("pre-connect failed > {error}"),
                                    );
                                    tokio::select! {
                                        _ = cancel.cancelled() => break,
                                        _ = tokio::time::sleep(Duration::from_millis(200)) => {}
                                    }
                                    continue;
                                }
                            }
                        };
                        let item = PreConn {
                            stream,
                            expire: Instant::now() + Duration::from_secs(120),
                        };
                        tokio::select! {
                            _ = cancel.cancelled() => break,
                            result = tx.send(item) => {
                                if result.is_err() {
                                    break;
                                }
                            }
                        }
                        tokio::select! {
                            _ = cancel.cancelled() => break,
                            _ = tokio::time::sleep(Duration::from_millis(200)) => {}
                        }
                    }
                });
            }
            *guard = Some(rx);
        }
        let rx = guard.as_mut().expect("initialized pre-connect pool");
        loop {
            let item = tokio::select! {
                _ = cancel.cancelled() => return Err(XrayError::Closed),
                item = rx.recv() => item,
            };
            let Some(item) = item else {
                return Err(XrayError::Closed);
            };
            if Instant::now() < item.expire {
                return Ok(item.stream);
            }
        }
    }
}

fn log_general(severity: Severity, caller: &str, content: &str) {
    xray_common::log::RecordGeneral(
        severity,
        xray_common::log::CurrentSessionID(),
        caller,
        content,
    );
}

#[derive(Clone)]
pub(super) struct Server {
    destination: Destination,
    user: MemoryUser,
    id: [u8; 16],
    flow: String,
    padding: vision::Padding,
    encryption: Option<Arc<ClientInstance>>,
    testpre: u32,
    pre: Arc<PrePool>,
    reverse_tag: Option<String>,
}

impl Server {
    fn vision(&self) -> bool {
        matches!(self.flow.as_str(), VISION | VISION_UDP443)
    }
}

fn parse_servers(cfg: &OutboundDetourConfig) -> Result<Vec<Arc<Server>>> {
    let settings: VLessOutboundConfig = cfg.settings_as()?;
    let mut servers = Vec::new();
    for endpoint in settings.endpoints() {
        if endpoint.Address.is_empty() || endpoint.Port == 0 {
            return Err(XrayError::Config(
                "VLESS server address and port are required".into(),
            ));
        }
        let destination = Destination {
            Network: Network::TCP,
            Address: endpoint.Address.parse()?,
            Port: endpoint.Port,
        };
        for account in endpoint.accounts() {
            let parsed_encryption = super::parse_encryption(&account.Encryption, true)?;
            let encryption = if parsed_encryption.key == "none" {
                None
            } else {
                let keys = super::decode_key_segments(&parsed_encryption.key)?;
                let mut encryption = ClientInstance::default();
                encryption.Init(
                    keys,
                    parsed_encryption.xor_mode,
                    parsed_encryption.seconds,
                    &parsed_encryption.padding,
                )?;
                Some(Arc::new(encryption))
            };
            match account.Flow.as_str() {
                "" | VISION | VISION_UDP443 => {}
                _ => {
                    return Err(XrayError::Config("unsupported outbound VLESS flow".into()));
                }
            }
            let user = super::account(account)?;
            let UserAccount::Vless {
                id,
                flow,
                reverse_tag,
                ..
            } = &user.Account
            else {
                unreachable!("VLESS account builder")
            };
            let testpre = if reverse_tag.is_some() {
                0
            } else {
                account.Testpre
            };
            let pre = Arc::new(PrePool::new(destination.clone(), testpre));
            servers.push(Arc::new(Server {
                destination: destination.clone(),
                id: id.into_bytes(),
                flow: flow.clone(),
                padding: vision::Padding::new(&account.Testseed)?,
                encryption,
                testpre,
                pre,
                reverse_tag: reverse_tag.clone(),
                user,
            }));
        }
    }
    if servers.is_empty() {
        return Err(XrayError::Config(
            "VLESS server address and port are required".into(),
        ));
    }
    Ok(servers)
}

async fn dial_and_open(
    transport: Arc<dyn Dialer>,
    server: Arc<Server>,
    cancel: CancellationToken,
    request: Request,
) -> Result<BoxedStream> {
    let stream = if server.testpre > 0 {
        server.pre.take(transport, cancel).await?
    } else {
        transport.Dial(&server.destination).await?
    };
    open_request(stream, server, request).await
}

async fn open_request(
    mut stream: BoxedStream,
    server: Arc<Server>,
    request: Request,
) -> Result<BoxedStream> {
    if let Some(encryption) = &server.encryption {
        let common = encryption
            .Handshake(stream)
            .await
            .map_err(|e| XrayError::Protocol(format!("ML-KEM-768 handshake failed > {e}")))?;
        stream = Box::new(common);
    }
    let uses_vision = server.vision();
    let bypass = if uses_vision {
        Some(vision::handle(&stream)?)
    } else {
        None
    };
    let mut header = request.header(&server.id, uses_vision)?;
    if bypass.is_some() {
        server.padding.start(&mut header, &server.id);
    }
    stream.write_all(&header).await?;
    stream.flush().await?;
    let stream = Response::wrap(stream);
    Ok(match bypass {
        Some(handle) => vision::wrap(stream, handle, server.id, server.padding, true),
        None => stream,
    })
}

pub fn New(
    cfg: &OutboundDetourConfig,
    ctx: &ProxyBuildContext,
) -> Result<Arc<dyn OutboundHandler>> {
    Ok(Arc::new(Outbound::new(cfg, ctx)?))
}

pub(super) struct Outbound {
    tag: String,
    servers: Vec<Arc<Server>>,
    next: AtomicUsize,
    transport: Arc<dyn Dialer>,
    pools: Pools,
    cancel: CancellationToken,
}

impl Drop for Outbound {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

impl Outbound {
    pub(super) fn new(cfg: &OutboundDetourConfig, ctx: &ProxyBuildContext) -> Result<Self> {
        let servers = parse_servers(cfg)?;
        let settings: VLessOutboundConfig = cfg.settings_as()?;
        let xdrive = cfg
            .StreamSetting
            .as_ref()
            .is_some_and(|stream| stream.Network == "xdrive");
        Ok(Self {
            tag: cfg.Tag.clone(),
            servers,
            next: AtomicUsize::new(0),
            transport: build_dialer(cfg.StreamSetting.as_ref(), ctx.base_dialer.clone())?,
            pools: Pools::new(settings.Multiplex, xdrive)?,
            cancel: CancellationToken::new(),
        })
    }

    fn pick(&self) -> Arc<Server> {
        if self.servers.len() == 1 {
            return self.servers[0].clone();
        }
        self.servers[self.next.fetch_add(1, Ordering::Relaxed) % self.servers.len()].clone()
    }

    async fn open_tcp(&self, destination: &Destination) -> Result<BoxedStream> {
        let server = self.pick();
        dial_and_open(
            self.transport.clone(),
            server,
            self.cancel.clone(),
            Request::Forward(destination.clone()),
        )
        .await
    }

    fn source_of(&self, ctx: &SessionContext) -> Destination {
        Destination::from_socket(Network::UDP, ctx.source)
    }
}

#[async_trait]
impl OutboundHandler for Outbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    async fn start(
        &self,
        dispatcher: Arc<dyn Dispatcher>,
        cancel: CancellationToken,
    ) -> Result<()> {
        let internal = self.cancel.clone();
        let external = cancel.clone();
        tokio::spawn(async move {
            external.cancelled().await;
            internal.cancel();
        });
        let Some(server) = self
            .servers
            .iter()
            .find(|server| server.reverse_tag.is_some())
            .cloned()
        else {
            return Ok(());
        };
        let tag = server
            .reverse_tag
            .clone()
            .ok_or_else(|| XrayError::Config("VLESS reverse requires a tag".into()))?;
        let transport = self.transport.clone();
        let open_cancel = self.cancel.clone();
        reverse::start_intranet(
            tag,
            server.user.clone(),
            server.destination.clone(),
            move || {
                let transport = transport.clone();
                let server = server.clone();
                let open_cancel = open_cancel.clone();
                async move { dial_and_open(transport, server, open_cancel, Request::Reverse).await }
            },
            Arc::downgrade(&dispatcher),
            self.cancel.clone(),
        )
    }

    async fn handle_tcp(&self, ctx: SessionContext, mut stream: BoxedStream) -> Result<()> {
        if let Some(pool) = self.pools.tcp.clone() {
            let server = self.pick();
            let transport = self.transport.clone();
            let cancel = self.cancel.clone();
            let mut remote = pool
                .tcp(&ctx.destination, || {
                    let transport = transport.clone();
                    let server = server.clone();
                    let cancel = cancel.clone();
                    async move { dial_and_open(transport, server, cancel, Request::Mux).await }
                })
                .await?;
            xray_common::copy_bidirectional_adaptive(&mut stream, &mut remote).await?;
            return Ok(());
        }
        let mut remote = self.open_tcp(&ctx.destination).await?;
        xray_common::copy_bidirectional_adaptive(&mut stream, &mut remote).await?;
        Ok(())
    }

    async fn handle_udp(&self, ctx: SessionContext, conn: Box<dyn PacketConn>) -> Result<()> {
        let server = self.pick();
        if let Some(pool) = self.pools.pool_for_udp(ctx.destination.Port)? {
            let transport = self.transport.clone();
            let cancel = self.cancel.clone();
            let global_id = xudp::GetGlobalID(&ctx.inbound_protocol, &self.source_of(&ctx))?;
            let open_server = server;
            let remote = pool
                .udp(&ctx.destination, global_id, || {
                    let transport = transport.clone();
                    let open_server = open_server.clone();
                    let cancel = cancel.clone();
                    async move { dial_and_open(transport, open_server, cancel, Request::Mux).await }
                })
                .await?;
            return xray_common::relay_packets(conn, remote).await;
        }
        if server.flow == VISION && ctx.destination.Port == 443 {
            return Err(XrayError::Protocol("XTLS rejected UDP/443 traffic".into()));
        }
        let single = server.vision() || (ctx.destination.Port != 53 && ctx.destination.Port != 443);
        let remote = if single {
            let global_id = xudp::GetGlobalID(&ctx.inbound_protocol, &self.source_of(&ctx))?;
            let stream = dial_and_open(
                self.transport.clone(),
                server,
                self.cancel.clone(),
                Request::Mux,
            )
            .await?;
            encoding::packets(stream, ctx.destination.clone(), Some(global_id))
        } else {
            let stream = dial_and_open(
                self.transport.clone(),
                server,
                self.cancel.clone(),
                Request::Forward(ctx.destination.clone()),
            )
            .await?;
            encoding::packets(stream, ctx.destination.clone(), None)
        };
        xray_common::relay_packets(conn, remote).await
    }

    async fn dial_tcp(&self, dest: &Destination) -> Result<BoxedStream> {
        if let Some(pool) = self.pools.tcp.clone() {
            let server = self.pick();
            let transport = self.transport.clone();
            let cancel = self.cancel.clone();
            return pool
                .tcp(dest, || {
                    let transport = transport.clone();
                    let server = server.clone();
                    let cancel = cancel.clone();
                    async move { dial_and_open(transport, server, cancel, Request::Mux).await }
                })
                .await;
        }
        self.open_tcp(dest).await
    }

    async fn dial_udp(&self, dest: &Destination) -> Result<Box<dyn PacketConn>> {
        let server = self.pick();
        if let Some(pool) = self.pools.pool_for_udp(dest.Port)? {
            let transport = self.transport.clone();
            let cancel = self.cancel.clone();
            let remote = pool
                .udp(dest, [0; 8], || {
                    let transport = transport.clone();
                    let server = server.clone();
                    let cancel = cancel.clone();
                    async move { dial_and_open(transport, server, cancel, Request::Mux).await }
                })
                .await?;
            return Ok(remote);
        }
        if server.flow == VISION && dest.Port == 443 {
            return Err(XrayError::Protocol("XTLS rejected UDP/443 traffic".into()));
        }
        let single = server.vision() || (dest.Port != 53 && dest.Port != 443);
        let stream = if single {
            dial_and_open(
                self.transport.clone(),
                server,
                self.cancel.clone(),
                Request::Mux,
            )
            .await?
        } else {
            dial_and_open(
                self.transport.clone(),
                server,
                self.cancel.clone(),
                Request::Forward(dest.clone()),
            )
            .await?
        };
        Ok(encoding::packets(
            stream,
            dest.clone(),
            single.then_some([0; 8]),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use serde_json::json;

    struct FakeDialer {
        count: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl Dialer for FakeDialer {
        async fn Dial(&self, _dest: &Destination) -> Result<BoxedStream> {
            self.count.fetch_add(1, Ordering::SeqCst);
            let (client, peer) = tokio::io::duplex(64);
            drop(peer);
            Ok(Box::new(client))
        }
    }

    #[tokio::test]
    async fn testpre_pool_preconnects_and_cancels_cleanly() -> Result<()> {
        let count = Arc::new(AtomicUsize::new(0));
        let transport: Arc<dyn Dialer> = Arc::new(FakeDialer {
            count: count.clone(),
        });
        let cancel = CancellationToken::new();
        let pool = PrePool::new("tcp:127.0.0.1:443".parse()?, 2);
        let first = pool.take(transport.clone(), cancel.clone()).await?;
        let second = pool.take(transport.clone(), cancel.clone()).await?;
        assert!(count.load(Ordering::SeqCst) >= 2);
        drop(first);
        drop(second);
        cancel.cancel();
        let result = tokio::time::timeout(Duration::from_secs(1), pool.take(transport, cancel))
            .await
            .map_err(|_| XrayError::Timeout)?;
        assert!(result.is_err());
        Ok(())
    }

    #[test]
    fn flat_and_legacy_servers_parse_encryption() -> Result<()> {
        let id = "27848739-7e62-4138-9fd3-098a63964b6b";
        let endpoint = json!({
            "address": "127.0.0.1",
            "port": 443,
            "id": id,
            "flow": "xtls-rprx-vision",
            "encryption": "none"
        });
        for settings in [endpoint.clone(), json!({"servers": [endpoint]})] {
            let servers = parse_servers(&OutboundDetourConfig {
                Settings: settings,
                ..Default::default()
            })?;
            assert_eq!(servers.len(), 1);
            assert_eq!(servers[0].destination, "tcp:127.0.0.1:443".parse()?);
            assert_eq!(
                servers[0].id,
                xray_common::crypto::ParseString(id)?.into_bytes()
            );
            assert_eq!(servers[0].flow, VISION);
        }
        for encryption in ["", "mlkem768x25519plus.native.0rtt.abc"] {
            let bad = json!({
                "address": "127.0.0.1",
                "port": 443,
                "id": id,
                "encryption": encryption
            });
            assert!(
                parse_servers(&OutboundDetourConfig {
                    Settings: bad,
                    ..Default::default()
                })
                .is_err()
            );
        }
        let key = URL_SAFE_NO_PAD.encode([7u8; 32]);
        for encryption in [
            format!("mlkem768x25519plus.native.0rtt.{key}"),
            format!("mlkem768x25519plus.xorpub.1rtt.100-35-35.100-0-0.100-0-0.{key}"),
            format!("mlkem768x25519plus.random.0rtt.{key}"),
        ] {
            let good = json!({
                "address": "127.0.0.1",
                "port": 443,
                "id": id,
                "encryption": encryption,
                "testpre": 2
            });
            let servers = parse_servers(&OutboundDetourConfig {
                Settings: good,
                ..Default::default()
            })?;
            assert!(servers[0].encryption.is_some());
            assert_eq!(servers[0].testpre, 2);
        }
        Ok(())
    }
}
