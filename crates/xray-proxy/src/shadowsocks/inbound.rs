use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{Arc, RwLock},
    time::Duration,
};

use tokio::{net::UdpSocket, sync::mpsc, task::JoinSet, time::timeout};
use tokio_util::sync::CancellationToken;
use xray_common::{
    BoxedStream, Destination, MemoryUser, PacketConn, Result, UdpPacket, XrayError,
    log::{AccessMessage, AccessStatus, RecordAccess, RecordGeneral, Severity},
};
use xray_config::{InboundDetourConfig, ShadowsocksServerConfig};

use super::{User, cipher, decode_udp};
use crate::{Dispatcher, InboundHandler, SessionContext, serve};

fn log_general(severity: Severity, content: &str) {
    RecordGeneral(
        severity,
        xray_common::log::CurrentSessionID(),
        "proxy/shadowsocks",
        content,
    );
}

fn error_reason(error: &XrayError) -> String {
    match error {
        XrayError::Auth(message)
        | XrayError::Protocol(message)
        | XrayError::Config(message)
        | XrayError::Routing(message)
        | XrayError::Dns(message)
        | XrayError::Tls(message)
        | XrayError::Unsupported(message) => message.clone(),
        XrayError::Io(error) => error.to_string(),
        XrayError::Timeout => "timeout".into(),
        XrayError::Closed => "closed".into(),
    }
}

fn reject(source: SocketAddr, reason: &str) {
    RecordAccess(AccessMessage {
        From: source.to_string(),
        To: String::new(),
        Status: AccessStatus::Rejected,
        Reason: reason.to_owned(),
        Email: String::new(),
        Detour: String::new(),
    });
}

#[derive(Default)]
struct Users(RwLock<Arc<[Arc<User>]>>);

impl Users {
    fn snapshot(&self) -> Arc<[Arc<User>]> {
        self.0.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    fn insert(users: &mut Vec<Arc<User>>, user: Arc<User>) -> Result<()> {
        if !users.is_empty() && (user.key.salt_len() == 0 || users[0].key.salt_len() == 0) {
            return Err(XrayError::Config(
                "plaintext Shadowsocks cannot share a port with other users".into(),
            ));
        }
        users.push(user);
        Ok(())
    }

    fn add(&self, user: MemoryUser) -> Result<()> {
        let user = User::new(user)?;
        let mut current = self.0.write().unwrap_or_else(|e| e.into_inner());
        let mut next = current.to_vec();
        Self::insert(&mut next, user)?;
        *current = next.into();
        Ok(())
    }

    fn remove(&self, email: &str) -> Result<()> {
        if email.is_empty() {
            return Err(XrayError::Config("empty Shadowsocks user email".into()));
        }
        let mut current = self.0.write().unwrap_or_else(|e| e.into_inner());
        let index = current
            .iter()
            .position(|u| u.info.Email.eq_ignore_ascii_case(email))
            .ok_or_else(|| XrayError::Config("Shadowsocks user not found".into()))?;
        let mut next = current.to_vec();
        next.swap_remove(index).removed.cancel();
        *current = next.into();
        Ok(())
    }
}

pub(super) struct Server {
    cfg: InboundDetourConfig,
    users: Arc<Users>,
    tcp: bool,
    udp: bool,
}

async fn accept_connection(
    stream: BoxedStream,
    users: Arc<[Arc<User>]>,
    source: SocketAddr,
) -> Result<(Arc<User>, Destination, BoxedStream)> {
    match cipher::accept(stream, users).await {
        Ok((user, destination, stream)) => {
            log_general(
                Severity::Info,
                &format!("tunnelling request to {destination}"),
            );
            Ok((user, destination, stream))
        }
        Err(error) => {
            let reason = error_reason(&error);
            reject(source, &reason);
            log_general(Severity::Info, &format!("connection ends: {reason}"));
            Err(error)
        }
    }
}

impl Server {
    pub(super) fn new(cfg: &InboundDetourConfig) -> Result<Self> {
        let settings: ShadowsocksServerConfig = cfg.settings_as()?;
        let mut tcp = settings.NetworkList.is_empty();
        let mut udp = false;
        for name in settings.NetworkList {
            match name.to_ascii_lowercase().as_str() {
                "tcp" => tcp = true,
                "udp" => udp = true,
                _ => {
                    return Err(XrayError::Config(
                        "expected tcp or udp for Shadowsocks".into(),
                    ));
                }
            }
        }
        let mut users = vec![];
        if let Some(entries) = settings.Users {
            users.reserve(entries.len());
            for mut entry in entries {
                if entry.account.Cipher.is_empty() {
                    entry.account.Cipher.clone_from(&settings.account.Cipher);
                }
                Users::insert(&mut users, User::from_config(entry.account)?)?;
            }
        } else {
            users.push(User::from_config(settings.account)?);
        }
        Ok(Self {
            cfg: cfg.clone(),
            users: Arc::new(Users(RwLock::new(users.into()))),
            tcp,
            udp,
        })
    }
}

#[async_trait::async_trait]
impl InboundHandler for Server {
    fn tag(&self) -> &str {
        &self.cfg.Tag
    }

    async fn start(
        &self,
        dispatcher: Arc<dyn Dispatcher>,
        cancel: CancellationToken,
    ) -> Result<()> {
        let mut sockets = vec![];
        if self.udp {
            for addr in serve::listen_addrs(&self.cfg).await? {
                sockets.push(Arc::new(UdpSocket::bind(addr).await?));
            }
        }
        if self.tcp {
            let users = self.users.clone();
            let tag = self.cfg.Tag.clone();
            let dispatcher = dispatcher.clone();
            serve::serve_tcp(&self.cfg, cancel.clone(), move |stream, source| {
                let users = users.snapshot();
                let tag = tag.clone();
                let dispatcher = dispatcher.clone();
                async move {
                    let (user, destination, stream) =
                        accept_connection(stream, users, source).await?;
                    serve::handshake_complete();
                    let ctx = SessionContext::new(tag, source, destination).with_user(&user.info);
                    tokio::select! {
                        biased;
                        _ = user.removed.cancelled() => Ok(()),
                        result = dispatcher.dispatch_tcp(ctx, stream) => result,
                    }
                }
            })
            .await?;
        }
        for socket in sockets {
            serve::spawn_listener(serve_udp(
                socket,
                self.users.clone(),
                self.cfg.Tag.clone(),
                dispatcher.clone(),
                cancel.clone(),
            ));
        }
        Ok(())
    }

    async fn AddUser(&self, user: MemoryUser) -> Result<()> {
        self.users.add(user)
    }
    async fn RemoveUser(&self, email: &str) -> Result<()> {
        self.users.remove(email)
    }
    async fn GetUsers(&self) -> Result<Vec<MemoryUser>> {
        Ok(self
            .users
            .snapshot()
            .iter()
            .map(|user| user.info.clone())
            .collect())
    }
}

struct Peer {
    rx: mpsc::Receiver<UdpPacket>,
    user: Arc<User>,
    socket: Arc<UdpSocket>,
    addr: SocketAddr,
    wire: Vec<u8>,
}

#[async_trait::async_trait]
impl PacketConn for Peer {
    async fn read_packet(&mut self) -> Result<UdpPacket> {
        timeout(Duration::from_secs(60), self.rx.recv())
            .await
            .map_err(|_| XrayError::Timeout)?
            .ok_or(XrayError::Closed)
    }

    async fn write_packet(&mut self, packet: UdpPacket) -> Result<()> {
        self.user.encode_udp(&packet, &mut self.wire)?;
        self.socket.send_to(&self.wire, self.addr).await?;
        Ok(())
    }
}

struct Association {
    user: Arc<User>,
    tx: mpsc::Sender<UdpPacket>,
}

async fn serve_udp(
    socket: Arc<UdpSocket>,
    users: Arc<Users>,
    tag: String,
    dispatcher: Arc<dyn Dispatcher>,
    cancel: CancellationToken,
) {
    let mut peers = HashMap::<SocketAddr, Association>::new();
    let mut handlers = JoinSet::new();
    let mut wire = vec![0; 65535];
    loop {
        let (size, source) = tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            Some(result) = handlers.join_next(), if !handlers.is_empty() => {
                match result {
                    Ok((addr, result)) => {
                        if peers.get(&addr).is_some_and(|entry| entry.tx.is_closed()) {
                            peers.remove(&addr);
                        }
                        if let Err(e) = result {
                            log_general(
                                Severity::Info,
                                &format!("connection ends: {e}"),
                            );
                        }
                    }
                    Err(e) => log_general(
                        Severity::Error,
                        &format!("connection ends: {e}"),
                    ),
                }
                continue;
            }
            next = socket.recv_from(&mut wire) => match next {
                Ok(datagram) => datagram,
                Err(e) => {
                    log_general(
                        Severity::Warning,
                        &format!("failed to read UDP msg: {e}"),
                    );
                    break;
                }
            }
        };
        let active = peers
            .get(&source)
            .filter(|p| !p.tx.is_closed() && !p.user.removed.is_cancelled());
        // A UDP source is bound to the first successfully authenticated account.
        let decoded = match active {
            Some(peer) => decode_udp(std::slice::from_ref(&peer.user), &wire[..size]).await,
            None => decode_udp(&users.snapshot(), &wire[..size]).await,
        };
        let (user, mut packet) = match decoded {
            Ok(decoded) => decoded,
            Err(error) => {
                let reason = error_reason(&error);
                log_general(
                    Severity::Info,
                    &format!("dropping invalid UDP packet from: {source}: {reason}"),
                );
                reject(source, &reason);
                continue;
            }
        };
        packet.source = Some(source);
        if let Some(peer) = active {
            // Drop on overload rather than stalling all other clients on this listener.
            let _ = peer.tx.try_send(packet);
            continue;
        }
        log_general(
            Severity::Info,
            &format!("tunnelling request to {}", packet.destination),
        );
        let mut ctx =
            SessionContext::new(&tag, source, packet.destination.clone()).with_user(&user.info);
        ctx.local = socket.local_addr().ok();
        let (tx, rx) = mpsc::channel(64);
        if tx.try_send(packet).is_err() {
            continue;
        }
        peers.insert(
            source,
            Association {
                user: user.clone(),
                tx,
            },
        );
        let conn = Peer {
            rx,
            user: user.clone(),
            socket: socket.clone(),
            addr: source,
            wire: vec![],
        };
        let dispatcher = dispatcher.clone();
        handlers.spawn(async move {
            let result = tokio::select! {
                biased;
                _ = user.removed.cancelled() => Ok(()),
                result = dispatcher.dispatch_udp(ctx, Box::new(conn)) => result,
            };
            (source, result)
        });
    }
    handlers.shutdown().await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::socks::test_log;
    use tokio::io::AsyncWriteExt;
    use xray_common::UserAccount;

    #[tokio::test]
    async fn dynamic_accounts_and_removal() -> Result<()> {
        let cfg = InboundDetourConfig {
            Settings: serde_json::json!({"clients": [], "network":"tcp,udp"}),
            ..Default::default()
        };
        let server = Server::new(&cfg)?;
        let user = MemoryUser {
            Email: "Test@Example.com".into(),
            Level: 1,
            Account: UserAccount::Shadowsocks {
                method: "aes-256-gcm".into(),
                password: "test".into(),
            },
        };
        server.AddUser(user.clone()).await?;
        let snapshot = server.users.snapshot();
        assert_eq!(server.GetUsers().await?[0].Email, user.Email);
        assert!(
            server
                .AddUser(super::super::tests::account("none", "").info.clone())
                .await
                .is_err()
        );
        assert!(server.RemoveUser("").await.is_err());
        server.RemoveUser("test@example.com").await?;
        assert!(snapshot[0].removed.is_cancelled());
        assert!(server.GetUsers().await?.is_empty());
        assert!(server.RemoveUser(&user.Email).await.is_err());
        Ok(())
    }

    #[tokio::test]
    async fn invalid_cipher_logs_rejection_and_general_message() -> Result<()> {
        let source: SocketAddr = "127.0.0.1:1234".parse().unwrap();
        let cfg = InboundDetourConfig {
            Settings: serde_json::json!({
                "method": "aes-256-gcm",
                "password": "test-password",
                "network": "tcp,udp"
            }),
            ..Default::default()
        };
        let server = Server::new(&cfg)?;
        let users = server.users.snapshot();
        let (mut client, server_side) = tokio::io::duplex(4096);
        let writer = tokio::spawn(async move {
            client.write_all(&[0x5a; 128]).await?;
            client.shutdown().await?;
            Ok::<_, XrayError>(())
        });
        let (result, captured) =
            test_log::capture(accept_connection(Box::new(server_side), users, source)).await;
        assert!(result.is_err());
        writer.await.expect("writer task")?;
        assert!(
            captured.access.iter().any(|message| {
                message.Status == xray_common::log::AccessStatus::Rejected
                    && !message.Reason.is_empty()
                    && message.From == source.to_string()
            }),
            "missing rejected access message: {:?}",
            captured.access
        );
        assert!(
            captured
                .general
                .iter()
                .any(|message| message.Content.contains("connection ends: ")),
            "missing general rejection log: {:?}",
            captured.general
        );
        Ok(())
    }
}
