use super::protocol::{self, Key};
use crate::{Dispatcher, InboundHandler, SessionContext, serve::serve_tcp};
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::RwLock,
    time::timeout,
};
use tokio_util::sync::CancellationToken;
use xray_common::{
    BoxedStream, Destination, MemoryUser, Network, Result, UserAccount, XrayError,
    log::{AccessMessage, AccessStatus, RecordAccess, RecordGeneral, Severity},
};
use xray_config::{FallbackConfig, InboundDetourConfig, TrojanServerConfig};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(60);

fn log_general(severity: Severity, content: &str) {
    RecordGeneral(
        severity,
        xray_common::log::CurrentSessionID(),
        "proxy/trojan",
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

struct Account {
    user: MemoryUser,
    cancel: CancellationToken,
}

#[derive(Default)]
struct Users {
    by_key: HashMap<Key, Arc<Account>>,
    by_email: HashMap<String, (Key, Arc<Account>)>,
}

impl Users {
    fn add(&mut self, user: MemoryUser) -> Result<()> {
        let UserAccount::Trojan { password } = &user.Account else {
            return Err(XrayError::Config("expected a Trojan account".into()));
        };
        let key = protocol::key(password)?;
        let email = user.Email.to_lowercase();
        if self.by_email.contains_key(&email) {
            return Err(XrayError::Config("Trojan user already exists".into()));
        }
        let account = Arc::new(Account {
            user,
            cancel: CancellationToken::new(),
        });
        if !email.is_empty() {
            self.by_email.insert(email, (key, account.clone()));
        }
        self.by_key.insert(key, account);
        Ok(())
    }

    fn remove(&mut self, email: &str) -> Result<()> {
        if email.is_empty() {
            return Err(XrayError::Config("Trojan email must not be empty".into()));
        }
        let (key, account) = self
            .by_email
            .remove(&email.to_lowercase())
            .ok_or_else(|| XrayError::Config("Trojan user not found".into()))?;
        if self
            .by_key
            .get(&key)
            .is_some_and(|active| Arc::ptr_eq(active, &account))
        {
            self.by_key.remove(&key);
        }
        account.cancel.cancel();
        Ok(())
    }
}

pub(super) struct Inbound {
    cfg: InboundDetourConfig,
    server: Arc<Server>,
}

struct Server {
    tag: String,
    users: RwLock<Users>,
    fallbacks: Vec<FallbackConfig>,
}

enum Handshake<'a> {
    Request(Arc<Account>, Destination),
    Fallback(&'a FallbackConfig, usize),
}

impl Inbound {
    pub(super) fn new(cfg: &InboundDetourConfig) -> Result<Self> {
        let settings: TrojanServerConfig = cfg.settings_as()?;
        let mut users = Users::default();
        for user in settings.Users {
            users.add(MemoryUser {
                Email: user.Email,
                Level: user.Level,
                Account: UserAccount::Trojan {
                    password: user.Password,
                },
            })?;
        }
        let mut fallbacks = settings.Fallbacks;
        for rule in &mut fallbacks {
            if rule.Dest.is_empty()
                || rule.Xver > 2
                || (!rule.Path.is_empty() && !rule.Path.starts_with('/'))
            {
                return Err(XrayError::Config("invalid Trojan fallback".into()));
            }
            rule.Name.make_ascii_lowercase();
            rule.Alpn.make_ascii_lowercase();
            match rule.transport() {
                "tcp" => {
                    let _: Destination = rule.Dest.parse()?;
                }
                #[cfg(unix)]
                "unix" => {
                    rule.Type = "unix".into();
                    #[cfg(any(target_os = "linux", target_os = "android"))]
                    if let Some(name) = rule.Dest.strip_prefix('@') {
                        // A doubled @ requests a full-width, NUL-padded sockaddr_un.
                        rule.Dest = if let Some(name) = name.strip_prefix('@') {
                            let padding = 107usize.checked_sub(name.len()).ok_or_else(|| {
                                XrayError::Config("Trojan abstract socket name too long".into())
                            })?;
                            format!("\0{name}{}", "\0".repeat(padding))
                        } else {
                            format!("\0{name}")
                        };
                    }
                }
                kind => {
                    return Err(XrayError::Unsupported(format!(
                        "Trojan fallback transport {kind}"
                    )));
                }
            }
        }
        Ok(Self {
            cfg: cfg.clone(),
            server: Arc::new(Server {
                tag: cfg.Tag.clone(),
                users: RwLock::new(users),
                fallbacks,
            }),
        })
    }
}

#[async_trait::async_trait]
impl InboundHandler for Inbound {
    fn tag(&self) -> &str {
        &self.cfg.Tag
    }

    async fn start(
        &self,
        dispatcher: Arc<dyn Dispatcher>,
        cancel: CancellationToken,
    ) -> Result<()> {
        let server = self.server.clone();
        serve_tcp(&self.cfg, cancel, move |stream, source| {
            let server = server.clone();
            let dispatcher = dispatcher.clone();
            async move { server.handle(stream, source, dispatcher).await }
        })
        .await
    }

    async fn AddUser(&self, user: MemoryUser) -> Result<()> {
        self.server.users.write().await.add(user)
    }

    async fn RemoveUser(&self, email: &str) -> Result<()> {
        self.server.users.write().await.remove(email)
    }

    async fn GetUsers(&self) -> Result<Vec<MemoryUser>> {
        Ok(self
            .server
            .users
            .read()
            .await
            .by_email
            .values()
            .map(|(_, u)| u.user.clone())
            .collect())
    }
}

impl Server {
    async fn handle(
        &self,
        mut stream: BoxedStream,
        source: SocketAddr,
        dispatcher: Arc<dyn Dispatcher>,
    ) -> Result<()> {
        let mut prefix = [0; 64];
        let session = match timeout(
            HANDSHAKE_TIMEOUT,
            self.handshake(&mut stream, &mut prefix, source),
        )
        .await
        {
            Ok(Ok(session)) => session,
            Ok(Err(error)) => {
                if !matches!(error, XrayError::Closed) {
                    log_general(
                        Severity::Info,
                        &format!("connection ends: {}", error_reason(&error)),
                    );
                }
                return Err(error);
            }
            Err(_) => {
                log_general(Severity::Info, "connection ends: timeout");
                return Err(XrayError::Timeout);
            }
        };
        crate::serve::handshake_complete();
        match session {
            Handshake::Fallback(rule, n) => fallback(rule, stream, source, &prefix[..n]).await,
            Handshake::Request(account, destination) => {
                let mut ctx = SessionContext::new(&self.tag, source, destination.clone())
                    .with_user(&account.user);
                tokio::select! {
                    _ = account.cancel.cancelled() => Ok(()),
                    result = async {
                        match ctx.destination.Network {
                            Network::TCP => {
                                log_general(
                                    Severity::Info,
                                    &format!("received request for {destination}"),
                                );
                                dispatcher.dispatch_tcp(ctx, stream).await
                            }
                            Network::UDP => {
                                let (target, packets) = timeout(Duration::from_secs(300), protocol::incoming_packets(stream, source))
                                    .await.map_err(|_| XrayError::Timeout)??;
                                log_general(
                                    Severity::Info,
                                    &format!("tunnelling request to {target}"),
                                );
                                ctx.destination = target;
                                dispatcher.dispatch_udp(ctx, packets).await
                            }
                        }
                    } => result,
                }
            }
        }
    }

    async fn handshake<'a>(
        &'a self,
        stream: &mut BoxedStream,
        prefix: &mut [u8; 64],
        source: SocketAddr,
    ) -> Result<Handshake<'a>> {
        let mut n = protocol::read_login(stream, prefix).await?;
        log_general(Severity::Info, &format!("firstLen = {n}"));
        let invalid_reason = if n == 58 && &prefix[56..58] == b"\r\n" {
            let account = self.users.read().await.by_key.get(&prefix[..56]).cloned();
            if let Some(account) = account {
                let destination = match protocol::read_target(stream).await {
                    Ok(destination) => destination,
                    Err(error) => {
                        let reason = error_reason(&error);
                        reject(source, &reason);
                        log_general(
                            Severity::Info,
                            &format!(
                                "connection ends: failed to create request from: {source}: {reason}"
                            ),
                        );
                        return Err(error);
                    }
                };
                return Ok(Handshake::Request(account, destination));
            }
            "not a valid user"
        } else {
            "not trojan protocol"
        };
        reject(source, invalid_reason);
        if self.fallbacks.is_empty() {
            log_general(
                Severity::Info,
                &format!("connection ends: invalid protocol or invalid user ({invalid_reason})"),
            );
            return Err(XrayError::Auth("invalid protocol or invalid user".into()));
        }
        log_general(
            Severity::Info,
            &format!("fallback starts: {invalid_reason}"),
        );
        let name = stream
            .server_name()
            .unwrap_or_default()
            .to_ascii_lowercase();
        let alpn = stream.alpn().unwrap_or_default().to_ascii_lowercase();
        let selected = fallback_name(&self.fallbacks, &name);
        let alpn = effective_alpn(&self.fallbacks, selected, &alpn);
        let layers = fallback_layers(selected, alpn);
        if self.fallbacks.iter().any(|rule| {
            !rule.Path.is_empty() && layers.contains(&(rule.Name.as_str(), rule.Alpn.as_bytes()))
        }) {
            while n < prefix.len() && request_path(&prefix[..n]).is_none() {
                let count = stream.read(&mut prefix[n..]).await?;
                if count == 0 {
                    break;
                }
                n += count;
            }
        }
        let path = request_path(&prefix[..n]).unwrap_or_default();
        let rule = match_fallback(&self.fallbacks, &layers, path)?;
        Ok(Handshake::Fallback(rule, n))
    }
}

// A selected name inherits rules from the unnamed group, never from a
// less-specific named group. Each ALPN inherits the empty ALPN's paths.
fn fallback_name<'a>(rules: &'a [FallbackConfig], name: &'a str) -> &'a str {
    if rules.iter().any(|rule| rule.Name == name) {
        return name;
    }
    rules
        .iter()
        .map(|rule| rule.Name.as_str())
        .filter(|&pattern| !pattern.is_empty() && name.contains(pattern))
        .max_by_key(|pattern| pattern.len())
        .unwrap_or_default()
}

fn has_alpn_group(rules: &[FallbackConfig], name: &str, alpn: &[u8]) -> bool {
    rules.iter().any(|rule| {
        (rule.Name == name || (!name.is_empty() && rule.Name.is_empty()))
            && rule.Alpn.as_bytes() == alpn
    })
}

fn effective_alpn<'a>(rules: &[FallbackConfig], name: &str, alpn: &'a [u8]) -> &'a [u8] {
    if has_alpn_group(rules, name, alpn) {
        alpn
    } else {
        b""
    }
}

fn fallback_layers<'a>(name: &'a str, alpn: &'a [u8]) -> Vec<(&'a str, &'a [u8])> {
    let mut layers = Vec::with_capacity(3);
    if name.is_empty() {
        if !alpn.is_empty() {
            layers.push(("", alpn));
        }
        layers.push(("", b""));
    } else {
        if !alpn.is_empty() {
            layers.push((name, alpn));
        }
        layers.push((name, b""));
        layers.push(("", alpn));
    }
    layers
}

fn match_fallback<'a>(
    rules: &'a [FallbackConfig],
    layers: &[(&str, &[u8])],
    path: &[u8],
) -> Result<&'a FallbackConfig> {
    for candidate in [path, &b""[..]] {
        for &(group, mechanism) in layers {
            if let Some(rule) = rules.iter().rev().find(|rule| {
                rule.Name == group
                    && rule.Alpn.as_bytes() == mechanism
                    && rule.Path.as_bytes() == candidate
            }) {
                return Ok(rule);
            }
        }
        if candidate.is_empty() {
            break;
        }
    }
    Err(XrayError::Auth("no matching Trojan fallback".into()))
}

/// None means the request line is split and may still match. Only inspect the
/// same 64-byte window Xray uses, without waiting for a full HTTP header.
fn request_path(prefix: &[u8]) -> Option<&[u8]> {
    let method = prefix.iter().take_while(|b| b.is_ascii_uppercase()).count();
    if method > 7 || method == 0 {
        return Some(b"");
    }
    if method == prefix.len() {
        return None;
    }
    if method < 3 || prefix[method] != b' ' {
        return Some(b"");
    }
    let rest = &prefix[method + 1..];
    if *rest.first()? != b'/' {
        return Some(b"");
    }
    let end = rest
        .iter()
        .position(|b| matches!(b, b' ' | b'?' | b'\r' | b'\n'))?;
    if matches!(rest[end], b'\r' | b'\n') {
        Some(b"")
    } else {
        Some(&rest[..end])
    }
}

async fn fallback(
    rule: &FallbackConfig,
    mut stream: BoxedStream,
    source: SocketAddr,
    prefix: &[u8],
) -> Result<()> {
    let mut backend: BoxedStream = match rule.transport() {
        "tcp" => Box::new(TcpStream::connect(&rule.Dest).await?),
        #[cfg(unix)]
        "unix" => Box::new(tokio::net::UnixStream::connect(&rule.Dest).await?),
        _ => unreachable!("fallback transport checked at construction"),
    };
    if rule.Xver != 0 {
        backend
            .write_all(&proxy_header(rule.Xver, source, stream.local_addr()))
            .await?;
    }
    backend.write_all(prefix).await?;
    xray_common::copy_bidirectional_adaptive(&mut stream, &mut backend).await?;
    Ok(())
}

fn proxy_header(version: u8, src: SocketAddr, dst: Option<SocketAddr>) -> Vec<u8> {
    let src = SocketAddr::new(src.ip().to_canonical(), src.port());
    let dst = dst
        .map(|addr| SocketAddr::new(addr.ip().to_canonical(), addr.port()))
        .filter(|addr| src.is_ipv4() == addr.is_ipv4());
    if version == 1 {
        let Some(dst) = dst else {
            return b"PROXY UNKNOWN\r\n".to_vec();
        };
        let family = if src.is_ipv4() { "TCP4" } else { "TCP6" };
        return format!(
            "PROXY {family} {} {} {} {}\r\n",
            src.ip(),
            dst.ip(),
            src.port(),
            dst.port()
        )
        .into_bytes();
    }
    let mut header = Vec::with_capacity(52);
    header.extend_from_slice(b"\r\n\r\n\0\r\nQUIT\n");
    let Some(dst) = dst else {
        header.extend_from_slice(&[0x20, 0, 0, 0]);
        return header;
    };
    match (src.ip(), dst.ip()) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            header.extend_from_slice(&[0x21, 0x11, 0, 12]);
            header.extend_from_slice(&a.octets());
            header.extend_from_slice(&b.octets());
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            header.extend_from_slice(&[0x21, 0x21, 0, 36]);
            header.extend_from_slice(&a.octets());
            header.extend_from_slice(&b.octets());
        }
        _ => unreachable!("address families already matched"),
    }
    header.extend_from_slice(&src.port().to_be_bytes());
    header.extend_from_slice(&dst.port().to_be_bytes());
    header
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::socks::test_log;
    use serde_json::json;
    use tokio::{io::duplex, net::TcpListener};

    fn user(email: &str) -> MemoryUser {
        MemoryUser {
            Email: email.into(),
            Level: 7,
            Account: UserAccount::Trojan {
                password: "password".into(),
            },
        }
    }

    #[tokio::test]
    async fn fragmented_handshake_and_live_user_removal() -> Result<()> {
        let inbound = Inbound::new(&InboundDetourConfig::default())?;
        inbound.AddUser(user("love@example.com")).await?;
        assert!(inbound.AddUser(user("LOVE@example.com")).await.is_err());
        assert_eq!(inbound.GetUsers().await?[0].Email, "love@example.com");
        let target = "example.org:443".parse()?;
        let (mut client, server) = duplex(1);
        let mut server: BoxedStream = Box::new(server);
        let writer = async {
            protocol::write_request(
                &mut client,
                &protocol::key("password")?,
                Network::TCP,
                &target,
            )
            .await?;
            client.write_all(b"payload").await?;
            Ok::<_, XrayError>(())
        };
        let reader = async {
            let session = inbound
                .server
                .handshake(&mut server, &mut [0; 64], "127.0.0.1:1234".parse().unwrap())
                .await?;
            let Handshake::Request(account, dest) = session else {
                panic!("unexpected fallback")
            };
            assert_eq!(account.user.Level, 7);
            assert_eq!(dest, target);
            let mut payload = [0; 7];
            server.read_exact(&mut payload).await?;
            assert_eq!(&payload, b"payload");
            Ok::<_, XrayError>(account)
        };
        let (_, account) = tokio::try_join!(writer, reader)?;
        inbound.RemoveUser("LOVE@example.com").await?;
        assert!(account.cancel.is_cancelled());
        assert!(inbound.GetUsers().await?.is_empty());
        assert!(inbound.RemoveUser("love@example.com").await.is_err());
        let (mut client, server) = duplex(128);
        protocol::write_request(
            &mut client,
            &protocol::key("password")?,
            Network::TCP,
            &target,
        )
        .await?;
        let mut server: BoxedStream = Box::new(server);
        assert!(matches!(
            inbound
                .server
                .handshake(&mut server, &mut [0; 64], "127.0.0.1:1234".parse().unwrap())
                .await,
            Err(XrayError::Auth(_))
        ));
        Ok(())
    }

    #[test]
    fn fallback_inheritance_and_longest_sni_match() -> Result<()> {
        let inbound = Inbound::new(&InboundDetourConfig {
            Settings: json!({"fallbacks":[
                {"dest":8000},
                {"name":"example.org","dest":8001},
                {"name":"www.example.org","dest":8002},
                {"name":"www.example.org","alpn":"h2","dest":8003},
                {"alpn":"http/1.1","path":"/web","dest":8004}
            ]}),
            ..Default::default()
        })?;
        let rules = &inbound.server.fallbacks;
        for (name, alpn, path, expected) in [
            ("unknown", "h2", "", "localhost:8000"),
            ("cdn.example.org", "h2", "", "localhost:8001"),
            ("www.example.org", "http/1.1", "/other", "localhost:8002"),
            ("www.example.org", "h2", "", "localhost:8003"),
            ("www.example.org", "http/1.1", "/web", "localhost:8004"),
            ("unmatched.org", "http/1.1", "/web", "localhost:8004"),
        ] {
            let selected = fallback_name(rules, name);
            let alpn = effective_alpn(rules, selected, alpn.as_bytes());
            let layers = fallback_layers(selected, alpn);
            assert_eq!(
                match_fallback(rules, &layers, path.as_bytes())?.Dest,
                expected
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn fallback_replays_short_http_and_invalid_logins_exactly_once() -> Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?.to_string();
        let inbound = Inbound::new(&InboundDetourConfig {
            Settings: json!({
                "clients":[{"email":"love@example.com","password":"right"}],
                "fallbacks":[{"dest":address},{"path":"/web","dest":address}]
            }),
            ..Default::default()
        })?;
        let mut wrong = Vec::new();
        protocol::write_request(
            &mut wrong,
            &protocol::key("wrong")?,
            Network::TCP,
            &"127.0.0.1:443".parse()?,
        )
        .await?;
        wrong.extend_from_slice(b"trailing payload");
        for (request, path) in [
            (&b"GET /web?q=1 HTTP/1.0\r\n\r\n"[..], "/web"),
            (wrong.as_slice(), ""),
        ] {
            let (mut client, server) = duplex(3);
            let mut server: BoxedStream = Box::new(server);
            let forward = async {
                let mut prefix = [0; 64];
                let Handshake::Fallback(rule, n) = inbound
                    .server
                    .handshake(&mut server, &mut prefix, "127.0.0.1:1234".parse().unwrap())
                    .await?
                else {
                    panic!("invalid login accepted")
                };
                assert_eq!(rule.Path, path);
                fallback(
                    rule,
                    server,
                    "127.0.0.1:1111".parse().unwrap(),
                    &prefix[..n],
                )
                .await
            };
            let backend = async {
                let (mut conn, _) = listener.accept().await?;
                let mut got = Vec::new();
                conn.read_to_end(&mut got).await?;
                assert_eq!(got, request);
                conn.write_all(b"response").await?;
                Ok::<_, XrayError>(())
            };
            let request_response = async {
                client.write_all(request).await?;
                client.shutdown().await?;
                let mut got = Vec::new();
                client.read_to_end(&mut got).await?;
                assert_eq!(got, b"response");
                Ok::<_, XrayError>(())
            };
            timeout(Duration::from_secs(2), async {
                tokio::try_join!(forward, backend, request_response)
            })
            .await
            .map_err(|_| XrayError::Timeout)??;
        }
        Ok(())
    }

    #[test]
    fn proxy_protocol_source_and_destination() {
        let src = "127.0.0.1:1234".parse().unwrap();
        let dst = Some("127.0.0.2:443".parse().unwrap());
        assert_eq!(
            proxy_header(1, src, dst),
            b"PROXY TCP4 127.0.0.1 127.0.0.2 1234 443\r\n"
        );
        assert_eq!(
            proxy_header(2, src, dst),
            b"\r\n\r\n\0\r\nQUIT\n\x21\x11\0\x0c\x7f\0\0\x01\x7f\0\0\x02\x04\xd2\x01\xbb"
        );
        assert_eq!(
            proxy_header(2, src, None),
            b"\r\n\r\n\0\r\nQUIT\n\x20\0\0\0"
        );
    }

    #[tokio::test]
    async fn invalid_login_logs_rejection_and_general_message() -> Result<()> {
        let source: SocketAddr = "127.0.0.1:1234".parse().unwrap();
        let inbound = Inbound::new(&InboundDetourConfig {
            Settings: json!({
                "clients": [{"email": "love@example.com", "password": "right"}]
            }),
            ..Default::default()
        })?;
        let (mut client, server_side) = duplex(4096);
        let writer = tokio::spawn(async move {
            let target: Destination = "example.org:443".parse()?;
            protocol::write_request(&mut client, &protocol::key("wrong")?, Network::TCP, &target)
                .await?;
            client.shutdown().await?;
            Ok::<_, XrayError>(())
        });
        let (result, captured) = test_log::capture(inbound.server.handle(
            Box::new(server_side),
            source,
            Arc::new(test_log::NoDispatcher),
        ))
        .await;
        assert!(matches!(result, Err(XrayError::Auth(_))));
        writer.await.expect("writer task")?;
        assert!(
            captured.access.iter().any(|message| {
                message.Status == xray_common::log::AccessStatus::Rejected
                    && message.Reason == "not a valid user"
                    && message.From == source.to_string()
            }),
            "missing rejected access message: {:?}",
            captured.access
        );
        assert!(
            captured.general.iter().any(|message| {
                message
                    .Content
                    .contains("connection ends: invalid protocol or invalid user")
            }),
            "missing general rejection log: {:?}",
            captured.general
        );
        Ok(())
    }
}
