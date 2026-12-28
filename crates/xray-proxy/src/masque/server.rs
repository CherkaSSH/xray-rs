#![allow(non_snake_case, non_camel_case_types, non_upper_case_globals)]
//! MASQUE inbound server. Ported from `proxy/masque/server.go`.

use super::account::{Validator, ValidatorUser, password_from_user};
use super::netstack::{self, Accepted, Role, ServerRole, StackConfig};
use super::pool::AddressPool;
use crate::{Dispatcher, InboundHandler, ProxyBuildContext, SessionContext, serve};
use async_trait::async_trait;
use base64::{Engine, engine::general_purpose::STANDARD};
use http::{HeaderMap, HeaderValue, header::AUTHORIZATION};
use ipnet::IpNet;
use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::{Arc, RwLock},
};
use tokio::{sync::mpsc, task::JoinSet};
use tokio_util::sync::CancellationToken;
use xray_common::log::{AccessMessage, AccessStatus, RecordAccess, RecordGeneral, Severity};
use xray_common::{MemoryUser, Result, XrayError};
use xray_config::{InboundDetourConfig, MasqueServerConfig};
use xray_transport::masque::{
    self, MinPacketSize, ServerConn,
    connectip::{Conn as IpConn, IPRoute},
};

const authenticateHeader: &str = "Basic realm=\"masque\", charset=\"UTF-8\"";

fn config_error(message: impl Into<String>) -> XrayError {
    XrayError::Config(message.into())
}

fn format_addrs(addrs: &[IpAddr]) -> String {
    format!(
        "[{}]",
        addrs
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(" ")
    )
}

fn full_routes(addrs: &[IpAddr]) -> Vec<IPRoute> {
    let mut routes = Vec::new();
    if addrs.iter().any(|a| a.is_ipv4()) {
        routes.push(IPRoute {
            StartIP: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            EndIP: IpAddr::V4(Ipv4Addr::BROADCAST),
            IPProtocol: 0,
        });
    }
    if addrs.iter().any(|a| a.is_ipv6()) {
        routes.push(IPRoute {
            StartIP: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            EndIP: IpAddr::V6(Ipv6Addr::from([0xff; 16])),
            IPProtocol: 0,
        });
    }
    routes
}

fn packet_destination(packet: &[u8]) -> Option<IpAddr> {
    let version = packet.first()? >> 4;
    match version {
        4 if packet.len() >= 20 => Some(IpAddr::V4(Ipv4Addr::new(
            packet[16], packet[17], packet[18], packet[19],
        ))),
        6 if packet.len() >= 40 => {
            let bytes: [u8; 16] = packet[24..40].try_into().ok()?;
            Some(IpAddr::V6(Ipv6Addr::from(bytes)))
        }
        _ => None,
    }
}

fn basic_auth(headers: &HeaderMap) -> (String, String) {
    let Some(value) = headers.get(AUTHORIZATION).and_then(|v| v.to_str().ok()) else {
        return (String::new(), String::new());
    };
    let value = value.trim();
    if value.len() < 6 || !value[..6].eq_ignore_ascii_case("basic ") {
        return (String::new(), String::new());
    }
    let Ok(decoded) = STANDARD.decode(value[6..].trim()) else {
        return (String::new(), String::new());
    };
    let Ok(decoded) = String::from_utf8(decoded) else {
        return (String::new(), String::new());
    };
    let Some((name, pass)) = decoded.split_once(':') else {
        return (String::new(), String::new());
    };
    (name.to_string(), pass.to_string())
}

struct TunnelEntry {
    user: ValidatorUser,
    packet_tx: mpsc::Sender<Vec<u8>>,
    ip: IpConn,
}

#[derive(Default)]
struct Registry {
    tunnels: RwLock<HashMap<IpAddr, Arc<TunnelEntry>>>,
}

impl Registry {
    fn register(&self, addrs: &[IpAddr], entry: Arc<TunnelEntry>) -> bool {
        let mut tunnels = self.tunnels.write().expect("masque tunnels");
        for addr in addrs {
            tunnels.insert(*addr, entry.clone());
        }
        true
    }

    fn unregister(&self, addrs: &[IpAddr], entry: &Arc<TunnelEntry>) {
        let mut tunnels = self.tunnels.write().expect("masque tunnels");
        for addr in addrs {
            if tunnels
                .get(addr)
                .is_some_and(|current| Arc::ptr_eq(current, entry))
            {
                tunnels.remove(addr);
            }
        }
    }

    fn lookup(&self, addr: &IpAddr) -> Option<Arc<TunnelEntry>> {
        self.tunnels
            .read()
            .expect("masque tunnels")
            .get(addr)
            .cloned()
    }

    fn user_for(&self, addr: &IpAddr) -> Option<(String, u32)> {
        self.lookup(addr)
            .map(|entry| (entry.user.email.clone(), entry.user.level))
    }

    fn close_user(&self, email: &str) {
        let entries: Vec<Arc<TunnelEntry>> = self
            .tunnels
            .read()
            .expect("masque tunnels")
            .values()
            .filter(|entry| entry.user.email.eq_ignore_ascii_case(email))
            .cloned()
            .collect();
        for entry in entries {
            let _ = entry.ip.Close();
        }
    }
}

struct Shared {
    validator: Arc<Validator>,
    pools: Vec<Arc<AddressPool>>,
    registry: Arc<Registry>,
}

struct TunnelGuard {
    shared: Arc<Shared>,
    addrs: Vec<IpAddr>,
    entry: Option<Arc<TunnelEntry>>,
}

impl Drop for TunnelGuard {
    fn drop(&mut self) {
        if let Some(entry) = &self.entry {
            self.shared.registry.unregister(&self.addrs, entry);
        }
        for addr in &self.addrs {
            for pool in &self.shared.pools {
                if pool.contains(addr) {
                    pool.release(*addr);
                }
            }
        }
    }
}

pub(super) struct Inbound {
    cfg: InboundDetourConfig,
    validator: Arc<Validator>,
    pools: Vec<Arc<AddressPool>>,
    local: Vec<IpAddr>,
    mtu: usize,
    registry: Arc<Registry>,
}

pub(super) fn new(cfg: &InboundDetourConfig, _ctx: &ProxyBuildContext) -> Result<Inbound> {
    let stream = cfg
        .StreamSetting
        .as_ref()
        .ok_or_else(|| config_error("not masque transport"))?;
    if stream.MASQUESettings.is_none() {
        return Err(config_error("not masque transport"));
    }
    if stream.TLSSettings.is_none() {
        return Err(config_error("MASQUE requires \"security\": \"tls\""));
    }
    let settings: MasqueServerConfig = cfg.settings_as()?;
    let validator = Arc::new(Validator::new());
    for account in &settings.Users {
        validator
            .add(ValidatorUser::from_config(account))
            .map_err(|error| config_error(format!("failed to add user: {error}")))?;
    }
    let mut pools = Vec::new();
    let mut local = Vec::new();
    for value in &settings.Address {
        let prefix: IpNet = value
            .parse()
            .map_err(|_| config_error(format!("invalid address {value}")))?;
        if local
            .iter()
            .any(|addr: &IpAddr| addr.is_ipv4() == prefix.addr().is_ipv4())
        {
            return Err(config_error("only one address per IP family is supported"));
        }
        let pool = AddressPool::new(prefix)?;
        pools.push(Arc::new(pool));
        local.push(prefix.addr());
    }
    if pools.is_empty() {
        return Err(config_error("no address to assign"));
    }
    let mtu = if settings.MTU == 0 {
        MinPacketSize
    } else {
        settings.MTU as usize
    };
    Ok(Inbound {
        cfg: cfg.clone(),
        validator,
        pools,
        local,
        mtu,
        registry: Arc::new(Registry::default()),
    })
}

async fn handle_tunnel(
    conn: ServerConn,
    shared: Arc<Shared>,
    stack_in: mpsc::Sender<Vec<u8>>,
) -> Result<()> {
    let (name, pass) = basic_auth(conn.Request().headers());
    let Some(user) = shared.validator.get(&name, &pass) else {
        let mut headers = HeaderMap::new();
        headers.insert(
            "WWW-Authenticate",
            HeaderValue::from_static(authenticateHeader),
        );
        let _ = conn.Reject(401, headers).await;
        RecordAccess(AccessMessage {
            From: conn.RemoteAddr().to_string(),
            To: String::new(),
            Status: AccessStatus::Rejected,
            Reason: "invalid credentials".into(),
            Email: String::new(),
            Detour: String::new(),
        });
        return Err(XrayError::Auth(format!(
            "MASQUE: authentication failed for {name}"
        )));
    };

    let mut addrs = Vec::new();
    for pool in &shared.pools {
        if let Some(addr) = pool.allocate() {
            addrs.push(addr);
        }
    }
    let mut guard = TunnelGuard {
        shared: shared.clone(),
        addrs,
        entry: None,
    };
    if guard.addrs.is_empty() {
        let _ = conn.Reject(503, HeaderMap::new()).await;
        return Err(XrayError::Auth("MASQUE: no address left to assign".into()));
    }

    let ip = conn.Accept().await.map_err(|error| {
        XrayError::Protocol(format!("MASQUE: failed to accept the tunnel: {error}"))
    })?;
    if !shared.validator.contains(&user) {
        return Err(XrayError::Auth(format!("MASQUE: user {name} was removed")));
    }

    let (packet_tx, mut packet_rx) = mpsc::channel::<Vec<u8>>(512);
    let entry = Arc::new(TunnelEntry {
        user: user.clone(),
        packet_tx,
        ip: ip.clone(),
    });
    if !shared.registry.register(&guard.addrs, entry.clone()) {
        return Err(XrayError::Auth("MASQUE: server closed".into()));
    }
    guard.entry = Some(entry);

    let mut tasks = JoinSet::new();
    let request_ip = ip.clone();
    let request_addrs = guard.addrs.clone();
    tasks.spawn(async move {
        loop {
            let request = match request_ip.ReceiveAddressRequest().await {
                Ok(request) => request,
                Err(_) => return,
            };
            let mut assignments = vec![None; request.Prefixes.len()];
            let mut used = HashSet::new();
            for (i, requested) in request.Prefixes.iter().enumerate() {
                for addr in &request_addrs {
                    if addr.is_ipv4() == requested.addr().is_ipv4() && !used.contains(addr) {
                        used.insert(*addr);
                        let bits = if addr.is_ipv4() { 32 } else { 128 };
                        assignments[i] = IpNet::new(*addr, bits).ok();
                        break;
                    }
                }
            }
            let additional: Vec<IpNet> = request_addrs
                .iter()
                .filter(|addr| !used.contains(*addr))
                .filter_map(|addr| {
                    let bits = if addr.is_ipv4() { 32 } else { 128 };
                    IpNet::new(*addr, bits).ok()
                })
                .collect();
            if request.Respond(&assignments, &additional).is_err() {
                return;
            }
        }
    });

    let prefixes: Vec<IpNet> = guard
        .addrs
        .iter()
        .map(|addr| {
            let bits = if addr.is_ipv4() { 32 } else { 128 };
            IpNet::new(*addr, bits).expect("host prefix")
        })
        .collect();
    ip.AssignAddresses(&prefixes)?;
    ip.AdvertiseRoute(&full_routes(&guard.addrs))?;

    let write_ip = ip.clone();
    let write_in = stack_in.clone();
    tasks.spawn(async move {
        while let Some(packet) = packet_rx.recv().await {
            match write_ip.WritePacket(&packet) {
                Ok(Some(icmp)) => {
                    if write_in.send(icmp).await.is_err() {
                        return;
                    }
                }
                Ok(None) => {}
                Err(_) => return,
            }
        }
    });

    RecordAccess(AccessMessage {
        From: conn.RemoteAddr().to_string(),
        To: String::new(),
        Status: AccessStatus::Accepted,
        Reason: String::new(),
        Email: user.email.clone(),
        Detour: String::new(),
    });
    RecordGeneral(
        Severity::Info,
        None,
        "masque",
        &format!(
            "MASQUE: tunnel from {} assigned {}",
            conn.RemoteAddr(),
            format_addrs(&guard.addrs)
        ),
    );

    let mut buf = vec![0u8; 65536];
    while let Ok(n) = ip.ReadPacket(&mut buf).await {
        if stack_in.send(buf[..n].to_vec()).await.is_err() {
            break;
        }
    }
    let _ = ip.Close();
    tasks.abort_all();
    Ok(())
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
        let stream = self
            .cfg
            .StreamSetting
            .as_ref()
            .ok_or_else(|| config_error("not masque transport"))?
            .clone();
        let listen = serve::listen_addrs(&self.cfg).await?;
        let mut listeners = Vec::new();
        for addr in listen {
            listeners.push(masque::Listen(addr, &stream).await?);
        }

        let shared = Arc::new(Shared {
            validator: self.validator.clone(),
            pools: self.pools.clone(),
            registry: self.registry.clone(),
        });
        let (stack_in_tx, stack_in_rx) = mpsc::channel::<Vec<u8>>(1024);
        let (stack_out_tx, mut stack_out_rx) = mpsc::channel::<Vec<u8>>(1024);
        let (flow_tx, mut flow_rx) = mpsc::channel::<(SessionContext, Accepted)>(128);

        let config = Arc::new(StackConfig {
            locals: self.local.clone(),
            mtu: self.mtu,
        });
        let tag = self.cfg.Tag.clone();
        let users_reg = shared.registry.clone();
        let users = Arc::new(move |addr: IpAddr| users_reg.user_for(&addr));
        let stack_cancel = cancel.clone();
        serve::spawn_listener(async move {
            let role = Role::Server(ServerRole {
                tag,
                tx: flow_tx,
                users,
            });
            tokio::select! {
                _ = stack_cancel.cancelled() => (),
                _ = netstack::serve(config, role, stack_in_rx, stack_out_tx) => (),
            }
        });

        let flow_cancel = cancel.clone();
        serve::spawn_listener(async move {
            let mut tasks = JoinSet::new();
            loop {
                tokio::select! {
                    _ = flow_cancel.cancelled() => break,
                    Some((ctx, flow)) = flow_rx.recv() => {
                        let dispatcher = dispatcher.clone();
                        tasks.spawn(async move {
                            serve::handshake_complete();
                            match flow {
                                Accepted::Tcp(stream) => dispatcher.dispatch_tcp(ctx, stream).await,
                                Accepted::Udp(conn) => dispatcher.dispatch_udp(ctx, conn).await,
                            }
                        });
                    }
                    Some(result) = tasks.join_next(), if !tasks.is_empty() => match result {
                        Ok(Ok(())) => (),
                        Ok(Err(error)) => tracing::debug!(error = %error, "MASQUE flow ended"),
                        Err(error) => tracing::error!(error = %error, "MASQUE dispatch failed"),
                    }
                }
            }
        });

        let router_registry = shared.registry.clone();
        serve::spawn_listener(async move {
            while let Some(packet) = stack_out_rx.recv().await {
                let Some(dst) = packet_destination(&packet) else {
                    continue;
                };
                if let Some(entry) = router_registry.lookup(&dst) {
                    let _ = entry.packet_tx.send(packet).await;
                }
            }
        });

        for listener in listeners {
            let shared = shared.clone();
            let stack_in = stack_in_tx.clone();
            let accept_cancel = cancel.clone();
            serve::spawn_listener(async move {
                let mut tasks = JoinSet::new();
                loop {
                    tokio::select! {
                        _ = accept_cancel.cancelled() => break,
                        Some(result) = tasks.join_next(), if !tasks.is_empty() => match result {
                            Ok(()) => (),
                            Err(error) => tracing::debug!(error = %error, "MASQUE tunnel task failed"),
                        },
                        result = listener.accept() => match result {
                            Ok(conn) => {
                                let shared = shared.clone();
                                let stack_in = stack_in.clone();
                                tasks.spawn(async move {
                                    let _ = handle_tunnel(conn, shared, stack_in).await;
                                });
                            }
                            Err(XrayError::Closed) => break,
                            Err(error) => {
                                tracing::debug!(error = %error, "MASQUE accept failed");
                                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                            }
                        },
                    }
                }
            });
        }
        Ok(())
    }

    async fn AddUser(&self, user: MemoryUser) -> Result<()> {
        let password =
            password_from_user(&user).ok_or_else(|| config_error("not a MASQUE account"))?;
        self.validator.add(ValidatorUser {
            email: user.Email,
            level: user.Level,
            password,
        })
    }

    async fn RemoveUser(&self, email: &str) -> Result<()> {
        self.validator.del_by_email(email)?;
        self.registry.close_user(email);
        Ok(())
    }

    async fn GetUsers(&self) -> Result<Vec<MemoryUser>> {
        Ok(self
            .validator
            .get_all()
            .into_iter()
            .map(|user| user.to_memory_user())
            .collect())
    }
}
