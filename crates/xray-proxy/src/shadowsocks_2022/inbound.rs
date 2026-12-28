use super::{
    protocol::{Block, Key, Method},
    tcp, udp,
};
use crate::{Dispatcher, InboundHandler, SessionContext, serve};
use async_trait::async_trait;
use std::{
    collections::HashMap,
    sync::{Arc, RwLock},
    time::Duration,
};
use tokio::net::UdpSocket;
use tokio_util::sync::CancellationToken;
use xray_common::{
    Destination, MemoryUser, Network, Result, UserAccount, XrayError,
    antireplay::ReplayFilter,
    log::{AccessMessage, AccessStatus, RecordAccess, RecordGeneral, Severity},
};
use xray_config::{InboundDetourConfig, ShadowsocksAccount, ShadowsocksServerConfig};

pub(super) fn log_general(severity: Severity, content: &str) {
    RecordGeneral(
        severity,
        xray_common::log::CurrentSessionID(),
        "proxy/shadowsocks_2022",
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

pub(super) fn reject(source: std::net::SocketAddr, reason: &str, email: &str) {
    RecordAccess(AccessMessage {
        From: source.to_string(),
        To: String::new(),
        Status: AccessStatus::Rejected,
        Reason: reason.to_owned(),
        Email: email.to_owned(),
        Detour: String::new(),
    });
}

pub(super) struct User {
    pub key: Arc<Key>,
    pub info: MemoryUser,
    pub relay: Option<Destination>,
    pub removed: CancellationToken,
}

#[derive(Default)]
struct Accounts {
    users: HashMap<Block, Arc<User>>,
    emails: HashMap<String, Block>,
}

impl Accounts {
    fn add(&mut self, user: User) -> Result<()> {
        let hash = user.key.hash;
        let email = user.info.Email.to_lowercase();
        if self.users.contains_key(&hash) || (!email.is_empty() && self.emails.contains_key(&email))
        {
            return Err(XrayError::Config("duplicate Shadowsocks 2022 user".into()));
        }
        if !email.is_empty() {
            self.emails.insert(email, hash);
        }
        self.users.insert(hash, Arc::new(user));
        Ok(())
    }
}

fn memory(account: ShadowsocksAccount) -> MemoryUser {
    MemoryUser {
        Email: account.Email,
        Level: account.Level,
        Account: UserAccount::Shadowsocks {
            method: account.Cipher,
            password: account.Password,
        },
    }
}

pub(super) struct Server {
    pub master: Arc<Key>,
    pub single: Option<Arc<User>>,
    pub relay: bool,
    users: RwLock<Accounts>,
    pub salts: ReplayFilter,
}

impl Server {
    pub fn new(settings: ShadowsocksServerConfig) -> Result<Self> {
        let method = Method::parse(&settings.account.Cipher)?;
        let master = Arc::new(Key::parse(method, &settings.account.Password)?);
        let users = settings.Users.unwrap_or_default();
        let relay = users.first().is_some_and(|u| !u.Address.is_empty());
        let single = users.is_empty().then(|| {
            Arc::new(User {
                key: master.clone(),
                info: memory(settings.account),
                relay: None,
                removed: CancellationToken::new(),
            })
        });
        if method == Method::ChaCha && single.is_none() {
            return Err(XrayError::Config(
                "Shadowsocks 2022 multi-user requires AES".into(),
            ));
        }
        let server = Self {
            master,
            single,
            relay,
            users: RwLock::default(),
            salts: ReplayFilter::NewMapFilter(Duration::from_secs(60)),
        };
        for (index, user) in users.into_iter().enumerate() {
            if !user.account.Cipher.is_empty()
                || relay == user.Address.is_empty()
                || (relay && user.Port == 0)
            {
                return Err(XrayError::Config(
                    "invalid Shadowsocks 2022 user or relay".into(),
                ));
            }
            let target = if relay {
                Some(Destination {
                    Network: Network::TCP,
                    Address: user.Address.parse()?,
                    Port: user.Port,
                })
            } else {
                None
            };
            let mut info = memory(user.account);
            if info.Email.is_empty() {
                let kind = if relay { "destination" } else { "user" };
                info.Email = format!("unnamed-{kind}-{index}-{}", uuid::Uuid::new_v4());
            }
            server.insert(info, target)?;
        }
        Ok(server)
    }

    fn insert(&self, info: MemoryUser, relay: Option<Destination>) -> Result<()> {
        let UserAccount::Shadowsocks { method, password } = &info.Account else {
            return Err(XrayError::Config("expected Shadowsocks account".into()));
        };
        if !method.is_empty() && Method::parse(method)? != self.master.method {
            return Err(XrayError::Config(
                "Shadowsocks 2022 user method mismatch".into(),
            ));
        }
        let key = Arc::new(Key::parse(self.master.method, password)?);
        self.users
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .add(User {
                key,
                info,
                relay,
                removed: CancellationToken::new(),
            })
    }

    pub fn lookup(&self, hash: Block) -> Result<Arc<User>> {
        self.users
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .users
            .get(&hash)
            .cloned()
            .ok_or_else(|| XrayError::Auth("unknown Shadowsocks 2022 identity".into()))
    }

    fn ensure_dynamic(&self) -> Result<()> {
        if self.single.is_some() || self.relay {
            return Err(XrayError::Unsupported(
                "Shadowsocks 2022 user updates require multi-user mode".into(),
            ));
        }
        Ok(())
    }
}

pub(super) struct Inbound {
    cfg: InboundDetourConfig,
    server: Arc<Server>,
    tcp: bool,
    udp: bool,
}

impl Inbound {
    pub fn new(cfg: &InboundDetourConfig) -> Result<Self> {
        let settings: ShadowsocksServerConfig = cfg.settings_as()?;
        // NetworkList.Build defaults a missing list to TCP. An explicit empty list
        // reaches NewServer, whose default is both TCP and UDP.
        let mut tcp = settings.NetworkList.is_empty();
        let mut udp = tcp && cfg.Settings.get("network").is_some_and(|v| v.is_array());
        for network in &settings.NetworkList {
            match network.to_ascii_lowercase().as_str() {
                "tcp" => tcp = true,
                "udp" => udp = true,
                _ => {
                    return Err(XrayError::Config(
                        "unsupported Shadowsocks 2022 network".into(),
                    ));
                }
            }
        }
        let server = Arc::new(Server::new(settings)?);
        Ok(Self {
            cfg: cfg.clone(),
            server,
            tcp,
            udp,
        })
    }
}

#[async_trait]
impl InboundHandler for Inbound {
    fn tag(&self) -> &str {
        &self.cfg.Tag
    }

    async fn start(
        &self,
        dispatcher: Arc<dyn Dispatcher>,
        cancel: CancellationToken,
    ) -> Result<()> {
        let mut sockets = Vec::new();
        if self.udp {
            for addr in serve::listen_addrs(&self.cfg).await? {
                sockets.push(Arc::new(UdpSocket::bind(addr).await?));
            }
        }
        if self.tcp {
            let dispatcher = dispatcher.clone();
            let server = self.server.clone();
            let tag = self.cfg.Tag.clone();
            serve::serve_tcp(&self.cfg, cancel.clone(), move |stream, source| {
                let (dispatcher, server, tag) = (dispatcher.clone(), server.clone(), tag.clone());
                async move {
                    let local = stream.local_addr();
                    let (stream, destination, user) = match tokio::time::timeout(
                        Duration::from_secs(60),
                        tcp::accept(stream, &server),
                    )
                    .await
                    {
                        Ok(Ok(accepted)) => accepted,
                        Ok(Err(error)) => {
                            let reason = error_reason(&error);
                            reject(source, &reason, "");
                            log_general(Severity::Info, &format!("connection ends: {reason}"));
                            return Err(error);
                        }
                        Err(_) => {
                            reject(source, "timeout", "");
                            log_general(Severity::Info, "connection ends: timeout");
                            return Err(XrayError::Timeout);
                        }
                    };
                    serve::handshake_complete();
                    if server.single.is_some() {
                        log_general(
                            Severity::Info,
                            &format!("tunneling request to {destination}"),
                        );
                    } else {
                        log_general(
                            Severity::Info,
                            &format!(
                                "tunneling request to {destination} for user {}",
                                user.info.Email
                            ),
                        );
                    }
                    let mut ctx =
                        SessionContext::new(tag, source, destination).with_user(&user.info);
                    ctx.local = local;
                    tokio::select! {
                        biased;
                        _ = user.removed.cancelled() => Err(XrayError::Closed),
                        result = dispatcher.dispatch_tcp(ctx,stream) => result,
                    }
                }
            })
            .await?;
        }
        if self.udp {
            serve::spawn_listener(udp::serve(
                sockets,
                self.server.clone(),
                self.cfg.Tag.clone(),
                dispatcher,
                cancel,
            ));
        }
        Ok(())
    }

    async fn AddUser(&self, user: MemoryUser) -> Result<()> {
        self.server.ensure_dynamic()?;
        self.server.insert(user, None)
    }

    async fn RemoveUser(&self, email: &str) -> Result<()> {
        self.server.ensure_dynamic()?;
        let user = {
            let mut users = self.server.users.write().unwrap_or_else(|e| e.into_inner());
            let hash = users
                .emails
                .remove(&email.to_lowercase())
                .ok_or_else(|| XrayError::Config("Shadowsocks 2022 user not found".into()))?;
            users
                .users
                .remove(&hash)
                .expect("email and hash indexes agree")
        };
        user.removed.cancel();
        Ok(())
    }

    async fn GetUsers(&self) -> Result<Vec<MemoryUser>> {
        if let Some(user) = &self.server.single {
            return Ok(vec![user.info.clone()]);
        }
        let users = self.server.users.read().unwrap_or_else(|e| e.into_inner());
        Ok(users.users.values().map(|user| user.info.clone()).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine, engine::general_purpose::STANDARD};
    use serde_json::json;

    #[tokio::test]
    async fn multi_user_manager() {
        let cfg = InboundDetourConfig {
            Settings: json!({"method":"2022-blake3-aes-128-gcm", "password":STANDARD.encode([1;16]),"clients":[{"email":"User1@example.com","password":STANDARD.encode([2;16])}],"network":"tcp,udp"}),
            ..Default::default()
        };
        let inbound = Inbound::new(&cfg).unwrap();
        assert!(inbound.tcp && inbound.udp);
        let hash = Key::parse(Method::Aes128, &STANDARD.encode([2; 16]))
            .unwrap()
            .hash;
        let session = inbound.server.lookup(hash).unwrap();
        assert_eq!(session.info.Email, "User1@example.com");
        let user = MemoryUser {
            Email: "user2@example.com".into(),
            Level: 2,
            Account: UserAccount::Shadowsocks {
                method: String::new(),
                password: STANDARD.encode([3; 16]),
            },
        };
        inbound.AddUser(user.clone()).await.unwrap();
        assert!(inbound.AddUser(user).await.is_err());
        assert_eq!(inbound.GetUsers().await.unwrap().len(), 2);
        inbound.RemoveUser("user1@example.com").await.unwrap();
        assert!(session.removed.is_cancelled());
        assert!(inbound.server.lookup(hash).is_err());
        let users = inbound.GetUsers().await.unwrap();
        assert_eq!(users.len(), 1);
        assert_eq!(users[0].Email, "user2@example.com");
        assert_eq!(users[0].Level, 2);
    }
}
