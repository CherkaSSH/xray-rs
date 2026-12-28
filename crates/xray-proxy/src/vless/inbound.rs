//! VLESS inbound: authentication, fallbacks, Vision and multiplex carriers.
use super::{
    VISION, VISION_UDP443,
    encoding::{Addons, Request},
    encryption::ServerInstance,
};
use crate::{
    Dispatcher, InboundHandler, ProxyBuildContext, SessionContext,
    serve::{mux, serve_tcp},
};
use async_trait::async_trait;
use bytes::Bytes;
use prost::Message;
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{Arc, RwLock},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};
use tokio_util::sync::CancellationToken;
use xray_common::{
    AddressFamily, BoxedStream, Destination, MemoryUser, Network, Result, UserAccount, XrayError,
    log::{AccessMessage, AccessStatus, RecordAccess, RecordGeneral, Severity},
};
use xray_config::{FallbackConfig, InboundDetourConfig, VLessInboundConfig, VLessUser};

struct Account {
    user: MemoryUser,
    id: [u8; 16],
    flow: String,
    padding: super::vision::Padding,
    reverse_tag: Option<String>,
    cancel: CancellationToken,
}

impl Account {
    fn from_config(user: &VLessUser, default_flow: &str, default_seed: &[u32]) -> Result<Self> {
        if !user.Encryption.is_empty() {
            return Err(XrayError::Config(
                "VLESS users: encryption should not be in inbound settings".into(),
            ));
        }
        if user
            .Reverse
            .as_ref()
            .is_some_and(|reverse| reverse.Sniffing.is_some())
        {
            return Err(XrayError::Config(
                "inbound VLESS reverse cannot have sniffing".into(),
            ));
        }
        let mut normalized = user.clone();
        if normalized.Flow.is_empty() {
            normalized.Flow = default_flow.to_string();
        }
        match normalized.Flow.as_str() {
            "" | VISION => {}
            VISION_UDP443 => {
                return Err(XrayError::Config(
                    "VLESS inbound users do not support xtls-rprx-vision-udp443".into(),
                ));
            }
            _ => return Err(XrayError::Config("unsupported inbound VLESS flow".into())),
        }
        let seed = if normalized.Testseed.len() >= 4 {
            normalized.Testseed.as_slice()
        } else {
            default_seed
        };
        let user = super::account(&normalized)?;
        let UserAccount::Vless {
            id,
            flow,
            reverse_tag,
            ..
        } = &user.Account
        else {
            unreachable!("VLESS account builder")
        };
        Ok(Self {
            id: id.into_bytes(),
            flow: flow.clone(),
            padding: super::vision::Padding::new(seed)?,
            reverse_tag: reverse_tag.clone(),
            cancel: CancellationToken::new(),
            user,
        })
    }

    fn from_memory(user: MemoryUser) -> Result<Self> {
        let UserAccount::Vless {
            id,
            flow,
            reverse_tag,
            ..
        } = &user.Account
        else {
            return Err(XrayError::Config("expected a VLESS account".into()));
        };
        if reverse_tag.as_ref().is_some_and(|tag| tag.is_empty()) {
            return Err(XrayError::Config("VLESS reverse requires a tag".into()));
        }
        Ok(Self {
            user: user.clone(),
            id: id.into_bytes(),
            flow: flow.clone(),
            padding: super::vision::Padding::new(&[])?,
            reverse_tag: reverse_tag.clone(),
            cancel: CancellationToken::new(),
        })
    }
}

fn process_uuid(id: [u8; 16]) -> [u8; 16] {
    let mut key = id;
    key[6] = 0;
    key[7] = 0;
    key
}

#[derive(Default)]
struct Users {
    by_key: HashMap<[u8; 16], Arc<Account>>,
    by_email: HashMap<String, Arc<Account>>,
}

impl Users {
    fn add(&mut self, account: Account) -> Result<()> {
        let email = account.user.Email.to_lowercase();
        if !email.is_empty() && self.by_email.contains_key(&email) {
            return Err(XrayError::Config("VLESS user already exists".into()));
        }
        let account = Arc::new(account);
        if !email.is_empty() {
            self.by_email.insert(email, account.clone());
        }
        self.by_key.insert(process_uuid(account.id), account);
        Ok(())
    }

    fn remove(&mut self, email: &str) -> Result<()> {
        if email.is_empty() {
            return Err(XrayError::Config("email must not be empty".into()));
        }
        let account = self
            .by_email
            .remove(&email.to_lowercase())
            .ok_or_else(|| XrayError::Config("VLESS user not found".into()))?;
        let key = process_uuid(account.id);
        if self
            .by_key
            .get(&key)
            .is_some_and(|current| Arc::ptr_eq(current, &account))
        {
            self.by_key.remove(&key);
        }
        account.cancel.cancel();
        Ok(())
    }

    fn list(&self) -> Vec<MemoryUser> {
        self.by_email.values().map(|a| a.user.clone()).collect()
    }
}

type FallbackMap = HashMap<String, HashMap<String, HashMap<String, FallbackConfig>>>;

struct Fallbacks {
    map: FallbackMap,
}

impl Fallbacks {
    fn new(rules: Vec<FallbackConfig>) -> Result<Self> {
        let mut map = FallbackMap::new();
        for mut rule in rules {
            normalize_fallback(&mut rule)?;
            map.entry(rule.Name.clone())
                .or_default()
                .entry(rule.Alpn.clone())
                .or_default()
                .insert(rule.Path.clone(), rule);
        }
        if let Some(default_alpns) = map.get("").cloned() {
            let names: Vec<String> = map.keys().filter(|n| !n.is_empty()).cloned().collect();
            for name in names {
                let alpns = map.get_mut(&name).expect("existing name");
                for alpn in default_alpns.keys() {
                    alpns.entry(alpn.clone()).or_default();
                }
            }
        }
        for alpns in map.values_mut() {
            if let Some(default_paths) = alpns.get("").cloned() {
                let keys: Vec<String> = alpns.keys().filter(|a| !a.is_empty()).cloned().collect();
                for alpn in keys {
                    let paths = alpns.get_mut(&alpn).expect("existing alpn");
                    for (path, rule) in &default_paths {
                        paths.entry(path.clone()).or_insert_with(|| rule.clone());
                    }
                }
            }
        }
        if let Some(global) = map.get("").cloned() {
            let names: Vec<String> = map.keys().filter(|n| !n.is_empty()).cloned().collect();
            for name in names {
                let alpns = map.get_mut(&name).expect("existing name");
                for (alpn, default_paths) in &global {
                    let paths = alpns.entry(alpn.clone()).or_default();
                    for (path, rule) in default_paths {
                        paths.entry(path.clone()).or_insert_with(|| rule.clone());
                    }
                }
            }
        }
        Ok(Self { map })
    }

    fn select(&self, name: &str, alpn: &str, first: &[u8]) -> Result<&FallbackConfig> {
        if self.map.is_empty() {
            return Err(XrayError::Auth("no VLESS fallback configured".into()));
        }
        let mut name = name.to_ascii_lowercase();
        let mut alpn = alpn.to_ascii_lowercase();
        if (self.map.len() > 1 || !self.map.contains_key(""))
            && !name.is_empty()
            && !self.map.contains_key(&name)
        {
            let mut best = "";
            for candidate in self.map.keys() {
                if !candidate.is_empty()
                    && name.contains(candidate.as_str())
                    && candidate.len() > best.len()
                {
                    best = candidate;
                }
            }
            name = best.to_string();
        }
        if !self.map.contains_key(&name) {
            name.clear();
        }
        let alpns = self
            .map
            .get(&name)
            .ok_or_else(|| XrayError::Protocol("failed to find the default name config".into()))?;
        if !alpns.contains_key(&alpn) {
            alpn.clear();
        }
        let paths = alpns
            .get(&alpn)
            .ok_or_else(|| XrayError::Protocol("failed to find the default alpn config".into()))?;
        let mut path = "";
        if (paths.len() > 1 || !paths.contains_key("")) && first.len() >= 18 && first[4] != b'*' {
            'outer: for i in 4..=8 {
                if i < first.len() && first[i] == b'/' && first[i - 1] == b' ' {
                    let search = first.len().min(64);
                    for j in (i + 1)..search {
                        let byte = first[j];
                        if byte == b'\r' || byte == b'\n' {
                            break;
                        }
                        if byte == b'?' || byte == b' ' {
                            if let Ok(candidate) = std::str::from_utf8(&first[i..j])
                                && paths.contains_key(candidate)
                            {
                                path = candidate;
                            }
                            break 'outer;
                        }
                    }
                    break;
                }
            }
        }
        paths
            .get(path)
            .ok_or_else(|| XrayError::Protocol("failed to find the default path config".into()))
    }
}

fn normalize_fallback(rule: &mut FallbackConfig) -> Result<()> {
    if rule.Dest.is_empty()
        || rule.Xver > 2
        || (!rule.Path.is_empty() && !rule.Path.starts_with('/'))
    {
        return Err(XrayError::Config("invalid VLESS fallback".into()));
    }
    let kind = rule.transport().to_ascii_lowercase();
    match kind.as_str() {
        "tcp" => {
            let _: Destination = rule.Dest.parse()?;
            rule.Type = "tcp".into();
        }
        "unix" => {
            if !cfg!(unix) {
                return Err(XrayError::Unsupported("VLESS unix fallback".into()));
            }
            rule.Type = "unix".into();
            if cfg!(any(target_os = "linux", target_os = "android"))
                && let Some(name) = rule.Dest.strip_prefix('@')
            {
                rule.Dest = if let Some(name) = name.strip_prefix('@') {
                    let padding = 107usize.checked_sub(name.len()).ok_or_else(|| {
                        XrayError::Config("VLESS fallback socket name too long".into())
                    })?;
                    format!("\0{name}{}", "\0".repeat(padding))
                } else {
                    format!("\0{name}")
                };
            }
        }
        "serve" => rule.Type = "serve".into(),
        _ => {
            return Err(XrayError::Unsupported(format!(
                "VLESS fallback transport {kind}"
            )));
        }
    }
    Ok(())
}

pub fn New(cfg: &InboundDetourConfig, _ctx: &ProxyBuildContext) -> Result<Arc<dyn InboundHandler>> {
    Ok(Arc::new(Inbound::new(cfg)?))
}

pub(super) struct Inbound {
    cfg: InboundDetourConfig,
    server: Arc<Server>,
}

struct Server {
    tag: String,
    users: RwLock<Users>,
    fallbacks: Option<Fallbacks>,
    decryption: Option<Arc<ServerInstance>>,
    mux: mux::Server,
    xdrive: bool,
}

impl Inbound {
    pub(super) fn new(cfg: &InboundDetourConfig) -> Result<Self> {
        let settings: VLessInboundConfig = cfg.settings_as()?;
        let parsed_encryption = super::parse_encryption(&settings.Decryption, false)?;
        let decryption = if parsed_encryption.key == "none" {
            None
        } else {
            if !settings.Fallbacks.is_empty() {
                return Err(XrayError::Config(
                    "VLESS settings: \"fallbacks\" can not be used together with \"decryption\""
                        .into(),
                ));
            }
            let keys = super::decode_key_segments(&parsed_encryption.key)?;
            let mut decryption = ServerInstance::default();
            decryption.Init(
                keys,
                parsed_encryption.xor_mode,
                parsed_encryption.seconds_from,
                parsed_encryption.seconds_to,
                &parsed_encryption.padding,
            )?;
            Some(Arc::new(decryption))
        };
        if !matches!(settings.Flow.as_str(), "" | VISION) {
            return Err(XrayError::Config("invalid inbound VLESS flow".into()));
        }
        let mut users = Users::default();
        for user in &settings.Users {
            users.add(Account::from_config(
                user,
                &settings.Flow,
                &settings.Testseed,
            )?)?;
        }
        let fallbacks = if settings.Fallbacks.is_empty() {
            None
        } else {
            Some(Fallbacks::new(settings.Fallbacks)?)
        };
        Ok(Self {
            cfg: cfg.clone(),
            server: Arc::new(Server {
                tag: cfg.Tag.clone(),
                users: RwLock::new(users),
                fallbacks,
                decryption,
                mux: mux::Server::default(),
                xdrive: cfg
                    .StreamSetting
                    .as_ref()
                    .is_some_and(|stream| stream.Network == "xdrive"),
            }),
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
        let server = self.server.clone();
        serve_tcp(&self.cfg, cancel, move |stream, source| {
            let server = server.clone();
            let dispatcher = dispatcher.clone();
            async move { server.handle(stream, source, dispatcher).await }
        })
        .await
    }

    async fn AddUser(&self, user: MemoryUser) -> Result<()> {
        let account = Account::from_memory(user)?;
        self.server
            .users
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .add(account)
    }

    async fn RemoveUser(&self, email: &str) -> Result<()> {
        self.server
            .users
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(email)
    }

    async fn GetUsers(&self) -> Result<Vec<MemoryUser>> {
        Ok(self
            .server
            .users
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .list())
    }
}

struct Input {
    stream: BoxedStream,
    buf: Vec<u8>,
    pos: usize,
}

impl Input {
    fn new(stream: BoxedStream) -> Self {
        Self {
            stream,
            buf: Vec::with_capacity(256),
            pos: 0,
        }
    }

    async fn initial(&mut self) -> Result<()> {
        if self.buf.capacity() < 512 {
            self.buf.reserve(512 - self.buf.len());
        }
        let n = self.stream.read_buf(&mut self.buf).await?;
        if n == 0 {
            return Err(XrayError::Closed);
        }
        Ok(())
    }

    async fn ensure(&mut self, additional: usize) -> Result<()> {
        let needed = self.pos + additional;
        while self.buf.len() < needed {
            let want = (needed - self.buf.len()).max(256);
            self.buf.reserve(want);
            let n = self.stream.read_buf(&mut self.buf).await?;
            if n == 0 {
                return Err(XrayError::Protocol(
                    "unexpected EOF in VLESS request".into(),
                ));
            }
        }
        Ok(())
    }

    fn replay_all(self) -> BoxedStream {
        let replay = if self.pos >= self.buf.len() {
            Bytes::new()
        } else {
            Bytes::copy_from_slice(&self.buf[self.pos..])
        };
        xray_common::prefixed(self.stream, replay)
    }

    fn into_stream(self) -> BoxedStream {
        let leftover = if self.pos >= self.buf.len() {
            Bytes::new()
        } else {
            Bytes::copy_from_slice(&self.buf[self.pos..])
        };
        xray_common::prefixed(self.stream, leftover)
    }
}

async fn read_destination(input: &mut Input, network: Network) -> Result<Destination> {
    input.ensure(3).await?;
    let kind = input.buf[input.pos + 2];
    let address_len = match kind {
        1 => 5,
        2 => {
            input.ensure(4).await?;
            2 + usize::from(input.buf[input.pos + 3])
        }
        3 => 17,
        _ => {
            return Err(XrayError::Protocol(format!(
                "unknown VLESS address type {kind}"
            )));
        }
    };
    input.ensure(2 + address_len).await?;
    let end = input.pos + 2 + address_len;
    let mut slice = &input.buf[input.pos..end];
    let destination =
        Destination::read_from(&mut slice, AddressFamily::VlessStyle, network).await?;
    input.pos = end;
    Ok(destination)
}

async fn read_request(input: &mut Input) -> Result<(Request, Addons)> {
    input.ensure(1).await?;
    let addons_len = usize::from(input.buf[input.pos]);
    input.pos += 1;
    input.ensure(addons_len).await?;
    let addons = Addons::decode(&input.buf[input.pos..input.pos + addons_len])
        .map_err(|e| XrayError::Protocol(format!("VLESS addons: {e}")))?;
    input.pos += addons_len;
    input.ensure(1).await?;
    let command = input.buf[input.pos];
    input.pos += 1;
    let request = match command {
        1 | 2 => {
            let network = if command == 1 {
                Network::TCP
            } else {
                Network::UDP
            };
            Request::Forward(read_destination(input, network).await?)
        }
        3 => Request::Mux,
        4 => Request::Reverse,
        _ => return Err(XrayError::Protocol("unknown VLESS command".into())),
    };
    Ok((request, addons))
}

fn log_general(severity: Severity, caller: &str, content: &str) {
    RecordGeneral(
        severity,
        xray_common::log::CurrentSessionID(),
        caller,
        content,
    );
}

fn log_info(content: &str) {
    log_general(Severity::Info, "proxy/vless/inbound", content);
}

fn record_rejected(source: SocketAddr, reason: &str) {
    RecordAccess(AccessMessage {
        From: source.to_string(),
        To: String::new(),
        Status: AccessStatus::Rejected,
        Reason: reason.to_string(),
        Email: String::new(),
        Detour: String::new(),
    });
}

fn invalid_user_reason(raw_id: [u8; 16]) -> String {
    format!(
        "proxy/vless/encoding: invalid request user id: {}",
        uuid::Uuid::from_bytes(raw_id)
    )
}

impl Server {
    async fn run_fallback(
        &self,
        input: Input,
        name: &str,
        alpn: &str,
        tls: bool,
        source: SocketAddr,
        reason: &str,
    ) -> Result<()> {
        let Some(fallbacks) = &self.fallbacks else {
            return Err(XrayError::Auth("invalid VLESS login".into()));
        };
        log_info(&format!("fallback starts > {reason}"));
        if tls {
            log_info(&format!("realName = {name}"));
            log_info(&format!("realAlpn = {alpn}"));
        }
        let rule = fallbacks.select(name, alpn, &input.buf)?.clone();
        if !rule.Path.is_empty() {
            log_info(&format!("realPath = {}", rule.Path));
        }
        crate::serve::handshake_complete();
        fallback(&rule, input.replay_all(), source).await
    }

    async fn handle(
        &self,
        mut stream: BoxedStream,
        source: SocketAddr,
        dispatcher: Arc<dyn Dispatcher>,
    ) -> Result<()> {
        if let Some(decryption) = &self.decryption {
            let common = decryption
                .Handshake(stream, None)
                .await
                .map_err(|e| XrayError::Protocol(format!("ML-KEM-768 handshake failed > {e}")))?;
            stream = Box::new(common);
        }
        let local = stream.local_addr();
        let raw_name = stream.server_name().map(str::to_owned);
        let raw_alpn = stream.alpn().map(<[u8]>::to_vec);
        let is_tls = raw_name.is_some() || raw_alpn.is_some();
        let name = raw_name.unwrap_or_default().to_ascii_lowercase();
        let alpn =
            String::from_utf8_lossy(raw_alpn.as_deref().unwrap_or_default()).to_ascii_lowercase();
        let mut input = Input::new(stream);
        input.initial().await?;
        let first_len = input.buf.len();
        log_info(&format!("firstLen = {first_len}"));
        let has_fallbacks = self.fallbacks.is_some();
        if has_fallbacks && input.buf.len() < 18 {
            return self
                .run_fallback(
                    input,
                    &name,
                    &alpn,
                    is_tls,
                    source,
                    "proxy/vless/inbound: fallback directly",
                )
                .await;
        }
        if input.buf.len() < 18 {
            input.ensure(18).await?;
        }
        if input.buf[0] != 0 {
            let reason = "proxy/vless/encoding: invalid request version";
            if has_fallbacks {
                return self
                    .run_fallback(input, &name, &alpn, is_tls, source, reason)
                    .await;
            }
            record_rejected(source, reason);
            return Err(XrayError::Protocol("invalid VLESS request version".into()));
        }
        let mut raw_id = [0u8; 16];
        raw_id.copy_from_slice(&input.buf[1..17]);
        let key = process_uuid(raw_id);
        let account = {
            self.users
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .by_key
                .get(&key)
                .cloned()
        };
        let Some(account) = account else {
            let reason = invalid_user_reason(raw_id);
            if has_fallbacks {
                return self
                    .run_fallback(input, &name, &alpn, is_tls, source, &reason)
                    .await;
            }
            record_rejected(source, &reason);
            return Err(XrayError::Auth("invalid VLESS user".into()));
        };
        input.pos = 17;
        let (request, addons) = match read_request(&mut input).await {
            Ok(parsed) => parsed,
            Err(e) => {
                let reason = format!("proxy/vless/encoding: {e}");
                if has_fallbacks {
                    return self
                        .run_fallback(input, &name, &alpn, is_tls, source, &reason)
                        .await;
                }
                record_rejected(source, &reason);
                return Err(e);
            }
        };
        let destination = request.destination();
        log_info(&format!("received request for {destination}"));
        let vision = match addons.flow.as_str() {
            "" => {
                if account.flow == VISION {
                    let reject = match &request {
                        Request::Forward(dest) if dest.Network == Network::TCP => true,
                        Request::Mux => {
                            let body = &input.buf[input.pos..];
                            if body.len() < 7 {
                                true
                            } else {
                                !(body[2] == 0 && body[3] == 0 && body[6] == 2)
                            }
                        }
                        _ => false,
                    };
                    if reject {
                        return Err(XrayError::Auth(
                            "VLESS client flow is empty while the account requires vision".into(),
                        ));
                    }
                }
                false
            }
            VISION => {
                if account.flow != VISION {
                    return Err(XrayError::Auth(
                        "VLESS account cannot use the requested flow".into(),
                    ));
                }
                if matches!(&request, Request::Forward(dest) if dest.Network == Network::UDP) {
                    return Err(XrayError::Protocol(
                        "xtls-rprx-vision does not support VLESS UDP".into(),
                    ));
                }
                true
            }
            other => {
                return Err(XrayError::Protocol(format!(
                    "unknown VLESS request flow {other}"
                )));
            }
        };
        if self.xdrive && !matches!(request, Request::Mux | Request::Reverse) {
            return Err(XrayError::Protocol(
                "VLESS over XDRIVE received a non-Mux/Rvs request".into(),
            ));
        }
        if account.reverse_tag.is_some() && !matches!(request, Request::Reverse) {
            return Err(XrayError::Auth(
                "VLESS reverse user is not allowed to use the forward proxy".into(),
            ));
        }
        if matches!(request, Request::Reverse) && account.reverse_tag.is_none() {
            return Err(XrayError::Auth(
                "VLESS account is not allowed to create a reverse proxy".into(),
            ));
        }
        let bypass = if vision {
            Some(super::vision::handle(&input.stream)?)
        } else {
            None
        };
        crate::serve::handshake_complete();
        let mut stream = input.into_stream();
        stream.write_all(&[0, 0]).await?;
        stream.flush().await?;
        if let Some(bypass) = bypass.clone() {
            stream = super::vision::wrap(stream, bypass, raw_id, account.padding, false);
        }
        let mut ctx = SessionContext::new(&self.tag, source, destination).with_user(&account.user);
        ctx.local = local;
        ctx.vless_route = u16::from_be_bytes([raw_id[6], raw_id[7]]);
        ctx.raw_bypass = bypass;
        if ctx.inbound_protocol.is_empty() {
            ctx.inbound_protocol = "vless".into();
        }
        match request {
            Request::Reverse => {
                let tag = account.reverse_tag.clone().ok_or_else(|| {
                    XrayError::Auth("VLESS account is not allowed to create a reverse proxy".into())
                })?;
                super::reverse::serve_portal(&tag, stream, dispatcher, account.cancel.clone()).await
            }
            Request::Mux => {
                let mux = self.mux.clone();
                tokio::select! {
                    _ = account.cancel.cancelled() => Ok(()),
                    result = async move {
                        if vision {
                            mux.serve_udp_only(stream, dispatcher, ctx).await
                        } else {
                            mux.serve(stream, dispatcher, ctx).await
                        }
                    } => result,
                }
            }
            Request::Forward(destination) => {
                if destination.Network == Network::UDP {
                    let packets = super::encoding::packets(stream, destination, None);
                    tokio::select! {
                        _ = account.cancel.cancelled() => Ok(()),
                        result = dispatcher.dispatch_udp(ctx, packets) => result,
                    }
                } else {
                    tokio::select! {
                        _ = account.cancel.cancelled() => Ok(()),
                        result = dispatcher.dispatch_tcp(ctx, stream) => result,
                    }
                }
            }
        }
    }
}

async fn fallback(
    rule: &FallbackConfig,
    mut stream: BoxedStream,
    source: SocketAddr,
) -> Result<()> {
    let mut backend: BoxedStream = match rule.transport() {
        "tcp" => Box::new(TcpStream::connect(&rule.Dest).await?),
        #[cfg(unix)]
        "unix" => Box::new(tokio::net::UnixStream::connect(&rule.Dest).await?),
        "serve" => return serve_ws_none(stream).await,
        kind => {
            return Err(XrayError::Unsupported(format!(
                "VLESS fallback transport {kind}"
            )));
        }
    };
    if rule.Xver != 0 {
        backend
            .write_all(&proxy_header(rule.Xver, source, stream.local_addr()))
            .await?;
    }
    xray_common::copy_bidirectional_adaptive(&mut stream, &mut backend).await?;
    Ok(())
}

async fn serve_ws_none(mut stream: BoxedStream) -> Result<()> {
    use base64::{Engine, engine::general_purpose::STANDARD};
    use sha1::{Digest, Sha1};

    let mut head = Vec::with_capacity(1024);
    let mut chunk = [0u8; 2048];
    let header_end = loop {
        if let Some(pos) = head.windows(4).position(|window| window == b"\r\n\r\n") {
            break pos + 4;
        }
        if head.len() > 64 * 1024 {
            return Err(XrayError::Protocol(
                "WebSocket upgrade request too large".into(),
            ));
        }
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Err(XrayError::Protocol(
                "incomplete WebSocket upgrade request".into(),
            ));
        }
        head.extend_from_slice(&chunk[..n]);
    };
    let head_text = std::str::from_utf8(&head[..header_end])
        .map_err(|_| XrayError::Protocol("invalid WebSocket upgrade request".into()))?;
    let mut lines = head_text.split("\r\n");
    let request_line = lines.next().unwrap_or_default();
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or_default();
    let _target = parts.next().unwrap_or_default();
    let version = parts.next().unwrap_or_default();
    let mut key = None;
    let mut upgrade = false;
    let mut connection_upgrade = false;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            let name = name.trim();
            let value = value.trim();
            if name.eq_ignore_ascii_case("sec-websocket-key") {
                key = Some(value.to_string());
            } else if name.eq_ignore_ascii_case("upgrade") {
                upgrade = value.eq_ignore_ascii_case("websocket");
            } else if name.eq_ignore_ascii_case("connection") {
                connection_upgrade = value
                    .split(',')
                    .any(|token| token.trim().eq_ignore_ascii_case("upgrade"));
            }
        }
    }
    let Some(key) = key.filter(|_| {
        method == "GET" && version.eq_ignore_ascii_case("HTTP/1.1") && upgrade && connection_upgrade
    }) else {
        stream
            .write_all(
                b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await?;
        stream.flush().await?;
        return Ok(());
    };
    let mut sha = Sha1::new();
    sha.update(key.as_bytes());
    sha.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    let accept = STANDARD.encode(sha.finalize());
    let response = format!(
        "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    stream.write_all(response.as_bytes()).await?;
    stream.flush().await?;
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
    use crate::{DnsLookup, ReverseRegistry};
    use serde_json::json;
    use std::{sync::Mutex, time::Duration};
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
    use xray_common::{PacketConn, UdpPacket, crypto::ParseString};

    #[test]
    fn fallback_inheritance_and_longest_name() -> Result<()> {
        let fallbacks = Fallbacks::new(vec![
            FallbackConfig {
                Dest: "localhost:8000".into(),
                ..Default::default()
            },
            FallbackConfig {
                Name: "example.org".into(),
                Dest: "localhost:8001".into(),
                ..Default::default()
            },
            FallbackConfig {
                Name: "www.example.org".into(),
                Dest: "localhost:8002".into(),
                ..Default::default()
            },
            FallbackConfig {
                Name: "www.example.org".into(),
                Alpn: "h2".into(),
                Dest: "localhost:8003".into(),
                ..Default::default()
            },
            FallbackConfig {
                Alpn: "http/1.1".into(),
                Path: "/web".into(),
                Dest: "localhost:8004".into(),
                ..Default::default()
            },
        ])?;
        let request = b"GET /web?q=1 HTTP/1.1\r\nHost: x\r\n\r\n";
        for (name, alpn, path, expected) in [
            ("unknown", "h2", "/web", "localhost:8000"),
            ("cdn.example.org", "h2", "/web", "localhost:8001"),
            ("www.example.org", "http/1.1", "/web", "localhost:8004"),
            ("www.example.org", "h2", "/web", "localhost:8003"),
        ] {
            let first = if path == "/web" {
                request.as_slice()
            } else {
                &b"GET /other HTTP/1.1\r\nHost: x\r\n\r\n"[..]
            };
            assert_eq!(
                fallbacks.select(name, alpn, first)?.Dest,
                expected,
                "{name} {alpn} {path}"
            );
        }
        Ok(())
    }

    struct MockDispatcher {
        registry: Arc<DummyReverse>,
        seen: Arc<Mutex<Option<SessionContext>>>,
    }

    struct DummyReverse;

    #[async_trait]
    impl ReverseRegistry for DummyReverse {
        async fn register_portal_session(
            &self,
            _: &str,
            _: mpsc::Sender<(Destination, BoxedStream)>,
        ) -> Result<()> {
            Err(XrayError::Unsupported("reverse".into()))
        }

        async fn dial_portal(&self, _: &str, _: Destination) -> Result<BoxedStream> {
            Err(XrayError::Unsupported("reverse".into()))
        }
    }

    use tokio::sync::mpsc;

    #[async_trait]
    impl Dispatcher for MockDispatcher {
        async fn dispatch_tcp(&self, ctx: SessionContext, mut stream: BoxedStream) -> Result<()> {
            *self.seen.lock().unwrap() = Some(ctx);
            let mut payload = Vec::new();
            stream.read_to_end(&mut payload).await?;
            stream.write_all(&payload).await?;
            stream.shutdown().await?;
            Ok(())
        }

        async fn dispatch_udp(
            &self,
            ctx: SessionContext,
            mut conn: Box<dyn PacketConn>,
        ) -> Result<()> {
            *self.seen.lock().unwrap() = Some(ctx);
            let packet = conn.read_packet().await?;
            conn.write_packet(UdpPacket {
                payload: packet.payload,
                source: Some("127.0.0.1:53".parse().unwrap()),
                destination: packet.destination,
            })
            .await
        }

        async fn dial_outbound_tcp(&self, _: &str, _: &Destination) -> Result<BoxedStream> {
            Err(XrayError::Unsupported("dial_outbound_tcp".into()))
        }

        async fn dial_outbound_udp(&self, _: &str, _: &Destination) -> Result<Box<dyn PacketConn>> {
            Err(XrayError::Unsupported("dial_outbound_udp".into()))
        }

        fn dns(&self) -> Option<Arc<dyn DnsLookup>> {
            None
        }

        fn reverse(&self) -> Arc<dyn ReverseRegistry> {
            self.registry.clone()
        }
    }

    #[tokio::test]
    async fn tcp_handshake_route_and_dynamic_users() -> Result<()> {
        let id = "27848739-7e62-4138-9fd3-098a63964b6b";
        let inbound = Inbound::new(&InboundDetourConfig {
            Tag: "test".into(),
            Settings: json!({
                "users": [{"id": id, "email": "user@example.com"}],
                "decryption": "none"
            }),
            ..Default::default()
        })?;
        assert_eq!(inbound.GetUsers().await?.len(), 1);
        let registry = Arc::new(DummyReverse);
        let seen = Arc::new(Mutex::new(None));
        let dispatcher = Arc::new(MockDispatcher {
            registry,
            seen: seen.clone(),
        });
        let mut raw_id = ParseString(id)?.into_bytes();
        raw_id[6] = 0x12;
        raw_id[7] = 0x34;
        let target: Destination = "tcp:example.com:80".parse()?;
        let request = Request::Forward(target.clone()).header(&raw_id, false)?;
        let (mut client, server) = duplex(4096);
        let task_dispatcher = dispatcher.clone();
        let server_task = inbound.server.clone();
        let server_future = async move {
            server_task
                .handle(
                    Box::new(server),
                    "127.0.0.1:4321".parse().unwrap(),
                    task_dispatcher,
                )
                .await
        };
        let client_future = async {
            client.write_all(&request).await?;
            client.write_all(b"hello vless").await?;
            client.shutdown().await?;
            let mut header = [0u8; 2];
            client.read_exact(&mut header).await?;
            assert_eq!(header, [0, 0]);
            let mut reply = Vec::new();
            client.read_to_end(&mut reply).await?;
            assert_eq!(reply, b"hello vless");
            Ok::<_, XrayError>(())
        };
        tokio::time::timeout(Duration::from_secs(2), async {
            tokio::try_join!(server_future, client_future)?;
            Ok::<_, XrayError>(())
        })
        .await
        .map_err(|_| XrayError::Timeout)??;
        let ctx = seen.lock().unwrap().clone().unwrap();
        assert_eq!(ctx.destination, target);
        assert_eq!(ctx.vless_route, 0x1234);
        assert_eq!(ctx.user_email.as_deref(), Some("user@example.com"));
        assert_eq!(ctx.inbound_tag, "test");

        inbound.RemoveUser("USER@example.com").await?;
        assert!(inbound.GetUsers().await?.is_empty());
        assert!(inbound.RemoveUser("user@example.com").await.is_err());
        Ok(())
    }

    #[tokio::test]
    async fn udp_fixed_destination_roundtrip() -> Result<()> {
        let id = "27848739-7e62-4138-9fd3-098a63964b6b";
        let inbound = Inbound::new(&InboundDetourConfig {
            Tag: "test".into(),
            Settings: json!({
                "users": [{"id": id}],
                "decryption": "none"
            }),
            ..Default::default()
        })?;
        let registry = Arc::new(DummyReverse);
        let seen = Arc::new(Mutex::new(None));
        let dispatcher = Arc::new(MockDispatcher {
            registry,
            seen: seen.clone(),
        });
        let raw_id = ParseString(id)?.into_bytes();
        let target: Destination = "udp:127.0.0.1:53".parse()?;
        let request = Request::Forward(target.clone()).header(&raw_id, false)?;
        let (mut client, server) = duplex(4096);
        let server_task = inbound.server.clone();
        let server_future = async move {
            server_task
                .handle(
                    Box::new(server),
                    "127.0.0.1:4321".parse().unwrap(),
                    dispatcher,
                )
                .await
        };
        let client_future = async {
            let mut packet = request;
            packet.extend_from_slice(&[0, 4]);
            packet.extend_from_slice(b"ping");
            client.write_all(&packet).await?;
            client.shutdown().await?;
            let mut header = [0u8; 2];
            client.read_exact(&mut header).await?;
            assert_eq!(header, [0, 0]);
            let mut length = [0u8; 2];
            client.read_exact(&mut length).await?;
            let mut reply = vec![0; usize::from(u16::from_be_bytes(length))];
            client.read_exact(&mut reply).await?;
            assert_eq!(reply, b"ping");
            Ok::<_, XrayError>(())
        };
        tokio::time::timeout(Duration::from_secs(2), async {
            tokio::try_join!(server_future, client_future)?;
            Ok::<_, XrayError>(())
        })
        .await
        .map_err(|_| XrayError::Timeout)??;
        assert_eq!(seen.lock().unwrap().as_ref().unwrap().destination, target);
        Ok(())
    }

    #[tokio::test]
    async fn fallback_replays_request_with_path_and_proxy_header() -> Result<()> {
        let default_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let path_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let default_addr = default_listener.local_addr()?.to_string();
        let path_addr = path_listener.local_addr()?.to_string();
        let inbound = Inbound::new(&InboundDetourConfig {
            Tag: "fallback".into(),
            Settings: json!({
                "users": [],
                "decryption": "none",
                "fallbacks": [
                    {"dest": default_addr},
                    {"path": "/web", "dest": path_addr, "xver": 1}
                ]
            }),
            ..Default::default()
        })?;
        let backend = tokio::spawn(async move {
            let (mut conn, _) = path_listener.accept().await?;
            let mut received = Vec::new();
            conn.read_to_end(&mut received).await?;
            conn.write_all(b"ok").await?;
            Ok::<_, XrayError>(received)
        });
        let dispatcher = Arc::new(MockDispatcher {
            registry: Arc::new(DummyReverse),
            seen: Arc::new(Mutex::new(None)),
        });
        let (mut client, server) = duplex(4096);
        let server_task = inbound.server.clone();
        let server_future = async move {
            server_task
                .handle(
                    Box::new(server),
                    "127.0.0.1:4321".parse().unwrap(),
                    dispatcher,
                )
                .await
        };
        let request = b"GET /web HTTP/1.1\r\nHost: example\r\n\r\n";
        let client_future = async move {
            client.write_all(request).await?;
            client.shutdown().await?;
            let mut reply = Vec::new();
            client.read_to_end(&mut reply).await?;
            assert_eq!(reply, b"ok");
            Ok::<_, XrayError>(())
        };
        tokio::time::timeout(Duration::from_secs(2), async {
            tokio::try_join!(server_future, client_future)?;
            Ok::<_, XrayError>(())
        })
        .await
        .map_err(|_| XrayError::Timeout)??;
        let received = backend
            .await
            .map_err(|e| XrayError::Protocol(e.to_string()))??;
        let mut expected = b"PROXY UNKNOWN\r\n".to_vec();
        expected.extend_from_slice(request);
        assert_eq!(received, expected);
        Ok(())
    }

    #[tokio::test]
    async fn serve_ws_none_fallback_performs_websocket_upgrade() -> Result<()> {
        let inbound = Inbound::new(&InboundDetourConfig {
            Tag: "ws-none".into(),
            Settings: json!({
                "users": [],
                "decryption": "none",
                "fallbacks": [
                    {"dest": "127.0.0.1:1"},
                    {"path": "/innerws", "dest": "serve-ws-none"}
                ]
            }),
            ..Default::default()
        })?;
        let dispatcher = Arc::new(MockDispatcher {
            registry: Arc::new(DummyReverse),
            seen: Arc::new(Mutex::new(None)),
        });
        let (mut client, server) = duplex(4096);
        let server_task = inbound.server.clone();
        let server_future = async move {
            server_task
                .handle(
                    Box::new(server),
                    "127.0.0.1:4321".parse().unwrap(),
                    dispatcher,
                )
                .await
        };
        let request = "GET /innerws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";
        let client_future = async {
            client.write_all(request.as_bytes()).await?;
            let mut response = Vec::new();
            let mut chunk = [0u8; 256];
            loop {
                let n = client.read(&mut chunk).await?;
                if n == 0 {
                    break;
                }
                response.extend_from_slice(&chunk[..n]);
                if response.windows(4).any(|window| window == b"\r\n\r\n") {
                    break;
                }
            }
            Ok::<_, XrayError>(response)
        };
        let (_, client_result) = tokio::time::timeout(Duration::from_secs(2), async {
            tokio::try_join!(server_future, client_future)
        })
        .await
        .map_err(|_| XrayError::Timeout)??;
        let response = String::from_utf8_lossy(&client_result);
        assert!(response.starts_with("HTTP/1.1 101 Switching Protocols\r\n"));
        assert!(response.contains("Upgrade: websocket\r\n"));
        assert!(response.contains("Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n"));
        Ok(())
    }

    #[tokio::test]
    async fn vless_encryption_roundtrip_with_inbound() -> Result<()> {
        use super::super::encryption::ClientInstance;
        use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
        use rand::RngCore;
        use x25519_dalek::{PublicKey, StaticSecret};

        let id = "27848739-7e62-4138-9fd3-098a63964b6b";
        let mut server_private = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut server_private);
        let client_public = PublicKey::from(&StaticSecret::from(server_private)).to_bytes();
        let server_key = URL_SAFE_NO_PAD.encode(server_private);
        let client_key = URL_SAFE_NO_PAD.encode(client_public);
        let padding = "100-35-35.100-0-0.100-0-0";
        let decryption = format!("mlkem768x25519plus.native.0s.{padding}.{server_key}");
        let inbound = Inbound::new(&InboundDetourConfig {
            Tag: "enc".into(),
            Settings: json!({
                "users": [{"id": id, "email": "enc@example.com"}],
                "decryption": decryption
            }),
            ..Default::default()
        })?;
        let mut client_instance = ClientInstance::default();
        client_instance.Init(
            vec![
                URL_SAFE_NO_PAD
                    .decode(client_key)
                    .map_err(|e| XrayError::Config(e.to_string()))?,
            ],
            0,
            0,
            padding,
        )?;
        let client_instance = Arc::new(client_instance);
        let registry = Arc::new(DummyReverse);
        let seen = Arc::new(Mutex::new(None));
        let dispatcher = Arc::new(MockDispatcher {
            registry,
            seen: seen.clone(),
        });
        let (client_wire, server_wire) = duplex(16 * 1024);
        let server_task = inbound.server.clone();
        let server_future = async move {
            server_task
                .handle(
                    Box::new(server_wire),
                    "127.0.0.1:4321".parse().unwrap(),
                    dispatcher,
                )
                .await
        };
        let raw_id = ParseString(id)?.into_bytes();
        let target: Destination = "tcp:example.com:80".parse()?;
        let request = Request::Forward(target.clone()).header(&raw_id, false)?;
        let client_future = async move {
            let mut common = client_instance.Handshake(Box::new(client_wire)).await?;
            common.write_all(&request).await?;
            common.write_all(b"hello encrypted").await?;
            common.flush().await?;
            common.shutdown().await?;
            let mut header = [0u8; 2];
            common.read_exact(&mut header).await?;
            assert_eq!(header, [0, 0]);
            let mut reply = [0u8; 15];
            common.read_exact(&mut reply).await?;
            assert_eq!(&reply, b"hello encrypted");
            Ok::<_, XrayError>(())
        };
        tokio::time::timeout(Duration::from_secs(2), async {
            tokio::try_join!(server_future, client_future)?;
            Ok::<_, XrayError>(())
        })
        .await
        .map_err(|_| XrayError::Timeout)??;
        let ctx = seen.lock().unwrap().clone().unwrap();
        assert_eq!(ctx.destination, target);
        assert_eq!(ctx.user_email.as_deref(), Some("enc@example.com"));

        let with_fallback = InboundDetourConfig {
            Tag: "bad".into(),
            Settings: json!({
                "users": [],
                "decryption": "mlkem768x25519plus.native.0s.100-35-35.100-0-0.100-0-0.UKfUEMDdjlEnycTMBP0a08acky8vRRKSrM1MRnaYk3s",
                "fallbacks": [{"dest": "127.0.0.1:80"}]
            }),
            ..Default::default()
        };
        assert!(Inbound::new(&with_fallback).is_err());
        Ok(())
    }
}
