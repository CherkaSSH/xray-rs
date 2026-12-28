#![allow(non_snake_case, non_camel_case_types, non_upper_case_globals)]
//! Hysteria v2 proxy: authenticated QUIC/HTTP3 transport with reliable TCP
//! streams and unreliable UDP sessions.

mod client;
pub mod protocol;
mod server;

use std::{
    collections::HashMap,
    sync::{Arc, RwLock},
};

use uuid::Uuid;
use xray_common::{MemoryUser, Result, UserAccount, XrayError};
use xray_config::{
    HysteriaClientConfig, HysteriaServerConfig, HysteriaUserConfig, InboundDetourConfig,
    OutboundDetourConfig,
};
use xray_transport::hysteria::{AuthUser, AuthValidator, build_dialer};

pub use client::Client;
pub use protocol::{
    Defragger, FragUDPMessage, MaxAddressLength, MaxMessageLength, MaxPaddingLength,
    ParseUDPMessage, ReadTCPRequest, ReadTCPResponse, UDPMessage, UDPReader, UDPWriter,
    UdpTunnelConn, WriteTCPRequest, WriteTCPResponse,
};
pub use server::Server;

use crate::{InboundHandler, OutboundHandler, ProxyBuildContext};

pub fn NewServer(
    cfg: &InboundDetourConfig,
    _ctx: &ProxyBuildContext,
) -> Result<Arc<dyn InboundHandler>> {
    let settings: HysteriaServerConfig = cfg.settings_as()?;
    if settings.Version != 2 {
        return Err(XrayError::Config("version != 2".into()));
    }
    let stream = cfg
        .StreamSetting
        .as_ref()
        .ok_or_else(|| XrayError::Config("not hysteria transport".into()))?;
    if stream.HysteriaSettings.is_none() {
        return Err(XrayError::Config("not hysteria transport".into()));
    }
    let validator = Arc::new(Validator::default());
    let users = settings.Clients.as_ref().unwrap_or(&settings.Users).clone();
    for user in &users {
        validator.Add(hysteria_user_to_memory(user)?)?;
    }
    Ok(Arc::new(Server::new(cfg.clone(), validator)))
}

pub fn NewClient(
    cfg: &OutboundDetourConfig,
    ctx: &ProxyBuildContext,
) -> Result<Arc<dyn OutboundHandler>> {
    let settings: HysteriaClientConfig = cfg.settings_as()?;
    if settings.Version != 2 {
        return Err(XrayError::Config("version != 2".into()));
    }
    let stream = cfg
        .StreamSetting
        .as_ref()
        .ok_or_else(|| XrayError::Config("not hysteria transport".into()))?;
    let address = settings.Address.parse()?;
    if settings.Port == 0 {
        return Err(XrayError::Config("no target server found".into()));
    }
    let transport = build_dialer(stream, ctx.base_dialer.clone())?;
    Ok(Arc::new(Client::new(
        cfg.Tag.clone(),
        address,
        settings.Port,
        transport,
    )))
}

fn hysteria_user_to_memory(user: &HysteriaUserConfig) -> Result<MemoryUser> {
    Ok(MemoryUser {
        Email: user.Email.clone(),
        Level: user.Level,
        Account: UserAccount::Trojan {
            password: user.Auth.clone(),
        },
    })
}

fn auth_from_memory(user: &MemoryUser) -> String {
    match &user.Account {
        UserAccount::Trojan { password } => password.clone(),
        UserAccount::Shadowsocks { password, .. } => password.clone(),
        UserAccount::Vless { id, .. } | UserAccount::Vmess { id, .. } => id.to_string(),
    }
}

fn normalize_uuid(auth: &str) -> Option<([u8; 16], u16)> {
    let uuid = Uuid::parse_str(auth).ok()?;
    let bytes = *uuid.as_bytes();
    let vr = u16::from_be_bytes([bytes[6], bytes[7]]);
    let mut id = bytes;
    id[6] = 0;
    id[7] = 0;
    Some((id, vr))
}

#[derive(Clone)]
struct Entry {
    auth_user: AuthUser,
    memory: MemoryUser,
}

#[derive(Default)]
struct ValidatorState {
    by_auth: HashMap<String, Entry>,
    by_id: HashMap<[u8; 16], String>,
}

#[derive(Default)]
pub(crate) struct Validator {
    state: RwLock<ValidatorState>,
}

impl Validator {
    pub fn Add(&self, user: MemoryUser) -> Result<()> {
        let auth = auth_from_memory(&user);
        if auth.is_empty() && user.Email.is_empty() {
            return Err(XrayError::Config("empty hysteria user auth".into()));
        }
        let (id, stored_vr) = match normalize_uuid(&auth) {
            Some((id, vr)) => (Some(id), vr),
            None => (None, 0),
        };
        let auth_user = AuthUser {
            Auth: auth.clone(),
            Email: user.Email.clone(),
            Level: user.Level,
            VR: stored_vr,
        };
        let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
        state.by_auth.insert(
            auth.clone(),
            Entry {
                auth_user,
                memory: user,
            },
        );
        if let Some(id) = id {
            state.by_id.insert(id, auth);
        }
        Ok(())
    }

    pub fn DelByEmail(&self, email: &str) -> Result<()> {
        let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
        let auths: Vec<String> = state
            .by_auth
            .iter()
            .filter(|(_, entry)| entry.memory.Email == email)
            .map(|(auth, _)| auth.clone())
            .collect();
        for auth in auths {
            state.by_auth.remove(&auth);
            if let Some((id, _)) = normalize_uuid(&auth) {
                state.by_id.remove(&id);
            }
        }
        Ok(())
    }

    pub fn GetAll(&self) -> Vec<MemoryUser> {
        let state = self.state.read().unwrap_or_else(|e| e.into_inner());
        state
            .by_auth
            .values()
            .map(|entry| entry.memory.clone())
            .collect()
    }
}

impl AuthValidator for Validator {
    fn validate(&self, auth: &str) -> Option<AuthUser> {
        let state = self.state.read().unwrap_or_else(|e| e.into_inner());
        if let Some((id, vr)) = normalize_uuid(auth)
            && let Some(key) = state.by_id.get(&id)
            && let Some(entry) = state.by_auth.get(key)
        {
            return Some(AuthUser {
                Auth: auth.to_owned(),
                Email: entry.auth_user.Email.clone(),
                Level: entry.auth_user.Level,
                VR: vr,
            });
        }
        state.by_auth.get(auth).map(|entry| entry.auth_user.clone())
    }

    fn not_empty(&self) -> bool {
        let state = self.state.read().unwrap_or_else(|e| e.into_inner());
        !state.by_auth.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use std::{
        net::{IpAddr, Ipv4Addr, SocketAddr},
        sync::Arc,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_util::sync::CancellationToken;
    use xray_common::{
        BoxedStream, Destination, PacketConn, PortList, PortRange, UdpPacket, XrayError,
    };
    use xray_config::{
        HysteriaClientConfig, HysteriaConfig, InboundDetourConfig, OutboundDetourConfig,
        StreamConfig, TLSConfig,
    };
    use xray_transport::DefaultSystemDialer;

    use crate::{Dispatcher, DnsLookup, ReverseRegistry, SessionContext};

    struct DummyReverse;

    #[async_trait]
    impl ReverseRegistry for DummyReverse {
        async fn register_portal_session(
            &self,
            _tag: &str,
            _sender: tokio::sync::mpsc::Sender<(Destination, BoxedStream)>,
        ) -> Result<()> {
            Err(XrayError::Unsupported("test".into()))
        }
        async fn dial_portal(&self, _tag: &str, _dest: Destination) -> Result<BoxedStream> {
            Err(XrayError::Unsupported("test".into()))
        }
    }

    struct EchoDispatcher;

    #[async_trait]
    impl Dispatcher for EchoDispatcher {
        async fn dispatch_tcp(&self, _ctx: SessionContext, mut stream: BoxedStream) -> Result<()> {
            let mut buf = [0u8; 1024];
            loop {
                let n = stream.read(&mut buf).await?;
                if n == 0 {
                    return Ok(());
                }
                stream.write_all(&buf[..n]).await?;
                stream.flush().await?;
            }
        }
        async fn dispatch_udp(
            &self,
            _ctx: SessionContext,
            mut conn: Box<dyn PacketConn>,
        ) -> Result<()> {
            loop {
                match conn.read_packet().await {
                    Ok(packet) => {
                        let reply = UdpPacket {
                            payload: packet.payload.clone(),
                            source: packet.source,
                            destination: packet.destination,
                        };
                        conn.write_packet(reply).await?;
                    }
                    Err(XrayError::Closed) => return Ok(()),
                    Err(error) => return Err(error),
                }
            }
        }
        async fn dial_outbound_tcp(&self, _tag: &str, _dest: &Destination) -> Result<BoxedStream> {
            Err(XrayError::Unsupported("test".into()))
        }
        async fn dial_outbound_udp(
            &self,
            _tag: &str,
            _dest: &Destination,
        ) -> Result<Box<dyn PacketConn>> {
            Err(XrayError::Unsupported("test".into()))
        }
        fn dns(&self) -> Option<Arc<dyn DnsLookup>> {
            None
        }
        fn reverse(&self) -> Arc<dyn ReverseRegistry> {
            Arc::new(DummyReverse)
        }
    }

    fn stream_settings(auth: &str) -> StreamConfig {
        StreamConfig {
            Network: "hysteria".into(),
            Security: "tls".into(),
            TLSSettings: Some(TLSConfig {
                AllowInsecure: true,
                ServerName: "localhost".into(),
                ..Default::default()
            }),
            HysteriaSettings: Some(Box::new(HysteriaConfig {
                Version: 2,
                Auth: auth.into(),
                UdpIdleTimeout: 60,
                Masquerade: Default::default(),
            })),
            ..Default::default()
        }
    }

    fn free_udp_port() -> u16 {
        let socket = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        socket.local_addr().unwrap().port()
    }

    #[tokio::test]
    async fn loopback_client_server_tcp_and_udp_echo() -> Result<()> {
        let port = free_udp_port();
        let stream = stream_settings("secret");
        let inbound_cfg = InboundDetourConfig {
            Tag: "hysteria-in".into(),
            ListenOn: "127.0.0.1".into(),
            PortList: PortList(vec![PortRange {
                From: port,
                To: port,
            }]),
            Protocol: "hysteria".into(),
            Settings: serde_json::json!({
                "version": 2,
                "users": [{"auth": "secret", "email": "user@example.com", "level": 0}]
            }),
            StreamSetting: Some(stream.clone()),
            ..Default::default()
        };
        let outbound_cfg = OutboundDetourConfig {
            Tag: "hysteria-out".into(),
            Protocol: "hysteria".into(),
            Settings: serde_json::to_value(HysteriaClientConfig {
                Version: 2,
                Address: "127.0.0.1".into(),
                Port: port,
            })
            .unwrap(),
            StreamSetting: Some(stream),
            ..Default::default()
        };
        let ctx = ProxyBuildContext {
            base_dialer: Arc::new(DefaultSystemDialer::default()),
            dns: None,
            reverse: Arc::new(DummyReverse),
        };
        let inbound = NewServer(&inbound_cfg, &ctx)?;
        let outbound = NewClient(&outbound_cfg, &ctx)?;
        let cancel = CancellationToken::new();
        inbound
            .start(Arc::new(EchoDispatcher), cancel.clone())
            .await?;

        let dest: Destination = "tcp:127.0.0.1:8080".parse()?;
        let mut stream = outbound.dial_tcp(&dest).await?;
        stream.write_all(b"hysteria tcp").await?;
        stream.flush().await?;
        let mut buf = [0u8; 12];
        stream.read_exact(&mut buf).await?;
        assert_eq!(&buf, b"hysteria tcp");

        let udp_dest: Destination = "udp:127.0.0.1:5353".parse()?;
        let mut conn = outbound.dial_udp(&udp_dest).await?;
        conn.write_packet(UdpPacket {
            payload: bytes::Bytes::from_static(b"hysteria udp"),
            source: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40000)),
            destination: udp_dest.clone(),
        })
        .await?;
        let reply = tokio::time::timeout(std::time::Duration::from_secs(5), conn.read_packet())
            .await
            .map_err(|_| XrayError::Timeout)??;
        assert_eq!(&reply.payload[..], b"hysteria udp");
        assert_eq!(reply.destination, udp_dest);
        cancel.cancel();
        Ok(())
    }
}
