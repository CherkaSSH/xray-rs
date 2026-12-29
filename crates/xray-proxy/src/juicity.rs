//! Juicity QUIC proxy protocol (inbound & outbound, TCP + UDP).
//!
//! Wire-compatible with `juicity/juicity` and `ttrroyy/Rawline`:
//! - QUIC transport with ALPN `["h3"]`.
//! - Authentication unidirectional stream (50 bytes):
//!   `[version: 0x00][cmd: 0x00][uuid: 16B][tls_ekm(label=uuid_bytes, context=password_bytes, 32B)]`
//! - Bidirectional stream request header:
//!   `[network: 0x01=TCP | 0x03=UDP][SocksAddr]`
//! - UDP packets on a UDP bidirectional stream:
//!   `[SocksAddr][payload_len: u16 BE][payload]`

use crate::{
    Dispatcher, InboundHandler, OutboundHandler, ProxyBuildContext, SessionContext,
    quic_common::{
        QuicBiStream, build_quic_client_config, build_quic_server_config, effective_tls,
        encode_socks_addr, read_socks_addr, resolve_socket_addr, server_name_for,
    },
    serve,
};
use bytes::Bytes;
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::Mutex,
};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;
use xray_common::{
    BoxedStream, Destination, Network, PacketConn, Result, UdpPacket, XrayError,
};
use xray_config::{
    InboundDetourConfig, JuicityClientConfig, JuicityServerConfig, OutboundDetourConfig,
    ProtocolTlsConfig,
};

const JUICITY_VERSION: u8 = 0x00;
const CMD_AUTHENTICATE: u8 = 0x00;
const NET_TCP: u8 = 0x01;
const NET_UDP: u8 = 0x03;

fn parse_uuid(s: &str) -> Result<[u8; 16]> {
    let u = Uuid::parse_str(s.trim()).map_err(|e| XrayError::Config(format!("juicity uuid: {e}")))?;
    Ok(*u.as_bytes())
}

fn derive_ekm_token(conn: &quinn::Connection, uuid: &[u8; 16], password: &str) -> Result<[u8; 32]> {
    let mut out = [0u8; 32];
    conn.export_keying_material(&mut out, uuid, password.as_bytes())
        .map_err(|_| XrayError::Protocol("juicity: export_keying_material failed".into()))?;
    Ok(out)
}

async fn write_udp_frame<W: tokio::io::AsyncWrite + Unpin>(
    w: &mut W,
    dest: &Destination,
    payload: &[u8],
) -> Result<()> {
    if payload.len() > u16::MAX as usize {
        return Err(XrayError::Protocol("juicity: udp payload too large".into()));
    }
    let mut buf = Vec::with_capacity(32 + payload.len());
    encode_socks_addr(dest, &mut buf)?;
    buf.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    buf.extend_from_slice(payload);
    w.write_all(&buf).await?;
    Ok(())
}

async fn read_udp_frame<R: tokio::io::AsyncRead + Unpin>(
    r: &mut R,
) -> Result<(Destination, Vec<u8>)> {
    let dest = read_socks_addr(r, Network::UDP).await?;
    let mut len_buf = [0u8; 2];
    r.read_exact(&mut len_buf).await?;
    let len = u16::from_be_bytes(len_buf) as usize;
    let mut payload = vec![0u8; len];
    r.read_exact(&mut payload).await?;
    Ok((dest, payload))
}

struct JuicityUdpConn {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
}

#[async_trait::async_trait]
impl PacketConn for JuicityUdpConn {
    async fn read_packet(&mut self) -> Result<UdpPacket> {
        let (destination, payload) = read_udp_frame(&mut self.recv).await?;
        Ok(UdpPacket {
            payload: Bytes::from(payload),
            source: None,
            destination,
        })
    }

    async fn write_packet(&mut self, packet: UdpPacket) -> Result<()> {
        write_udp_frame(&mut self.send, &packet.destination, &packet.payload).await
    }

    async fn close(&mut self) -> Result<()> {
        let _ = self.send.finish();
        Ok(())
    }
}

pub struct JuicityOutbound {
    tag: String,
    cfg: JuicityClientConfig,
    uuid: [u8; 16],
    tls: ProtocolTlsConfig,
    conn: Mutex<Option<(quinn::Endpoint, quinn::Connection)>>,
}

impl JuicityOutbound {
    async fn get_connection(&self) -> Result<quinn::Connection> {
        let mut guard = self.conn.lock().await;
        if let Some((_, existing)) = guard.as_ref()
            && existing.close_reason().is_none()
        {
            return Ok(existing.clone());
        }

        let addr = resolve_socket_addr(&self.cfg.Address, self.cfg.Port).await?;
        let mut tls = self.tls.clone();
        if !self.cfg.PinnedCertchainSha256.is_empty() {
            tls.Insecure = true;
        }
        let client_cfg = build_quic_client_config(&tls, &["h3"])?;
        let bind_addr: SocketAddr = if addr.is_ipv6() {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
        } else {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        };
        let mut endpoint = quinn::Endpoint::client(bind_addr)?;
        endpoint.set_default_client_config(client_cfg);
        let server_name = server_name_for(&tls, &self.cfg.Address);
        let connection = endpoint
            .connect(addr, &server_name)
            .map_err(|e| XrayError::Tls(format!("juicity connect: {e}")))?
            .await
            .map_err(|e| XrayError::Tls(format!("juicity handshake: {e}")))?;

        let token = derive_ekm_token(&connection, &self.uuid, &self.cfg.Password)?;
        let mut auth_uni = connection
            .open_uni()
            .await
            .map_err(|e| XrayError::Protocol(format!("juicity auth stream: {e}")))?;
        let mut auth_buf = Vec::with_capacity(50);
        auth_buf.push(JUICITY_VERSION);
        auth_buf.push(CMD_AUTHENTICATE);
        auth_buf.extend_from_slice(&self.uuid);
        auth_buf.extend_from_slice(&token);
        auth_uni
            .write_all(&auth_buf)
            .await
            .map_err(|e| XrayError::Protocol(format!("juicity auth write: {e}")))?;
        let _ = auth_uni.finish();

        *guard = Some((endpoint, connection.clone()));
        Ok(connection)
    }
}

#[async_trait::async_trait]
impl OutboundHandler for JuicityOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    async fn dial_tcp(&self, dest: &Destination) -> Result<BoxedStream> {
        let conn = self.get_connection().await?;
        let (mut send, recv) = conn
            .open_bi()
            .await
            .map_err(|e| XrayError::Protocol(format!("juicity open_bi: {e}")))?;
        let mut hdr = Vec::with_capacity(32);
        hdr.push(NET_TCP);
        encode_socks_addr(dest, &mut hdr)?;
        send.write_all(&hdr)
            .await
            .map_err(|e| XrayError::Protocol(format!("juicity tcp header: {e}")))?;
        Ok(Box::new(QuicBiStream { send, recv }))
    }

    async fn dial_udp(&self, dest: &Destination) -> Result<Box<dyn PacketConn>> {
        let conn = self.get_connection().await?;
        let (mut send, recv) = conn
            .open_bi()
            .await
            .map_err(|e| XrayError::Protocol(format!("juicity open_bi udp: {e}")))?;
        let mut hdr = Vec::with_capacity(32);
        hdr.push(NET_UDP);
        encode_socks_addr(dest, &mut hdr)?;
        send.write_all(&hdr)
            .await
            .map_err(|e| XrayError::Protocol(format!("juicity udp header: {e}")))?;
        Ok(Box::new(JuicityUdpConn { send, recv }))
    }
}

#[derive(Clone)]
struct JuicityUser {
    password: String,
    email: String,
    level: u32,
}

pub struct JuicityInbound {
    cfg: InboundDetourConfig,
    users: Arc<HashMap<[u8; 16], JuicityUser>>,
    tls: ProtocolTlsConfig,
}

#[async_trait::async_trait]
impl InboundHandler for JuicityInbound {
    fn tag(&self) -> &str {
        &self.cfg.Tag
    }

    async fn start(
        &self,
        dispatcher: Arc<dyn Dispatcher>,
        cancel: CancellationToken,
    ) -> Result<()> {
        let server_cfg = build_quic_server_config(&self.tls, &["h3"], "localhost")?;
        for addr in serve::listen_addrs(&self.cfg).await? {
            let endpoint = quinn::Endpoint::server(server_cfg.clone(), addr)?;
            let tag = self.cfg.Tag.clone();
            let users = self.users.clone();
            let dispatcher = dispatcher.clone();
            let cancel = cancel.clone();
            serve::spawn_listener(async move {
                loop {
                    tokio::select! {
                        _ = cancel.cancelled() => {
                            endpoint.close(0u32.into(), b"shutdown");
                            break;
                        }
                        incoming = endpoint.accept() => {
                            let Some(incoming) = incoming else { break };
                            let dispatcher = dispatcher.clone();
                            let users = users.clone();
                            let tag = tag.clone();
                            let cancel = cancel.clone();
                            tokio::spawn(async move {
                                if let Ok(conn) = incoming.await {
                                    let _ = handle_juicity_conn(conn, tag, users, dispatcher, cancel).await;
                                }
                            });
                        }
                    }
                }
            });
        }
        Ok(())
    }
}

async fn handle_juicity_conn(
    conn: quinn::Connection,
    tag: String,
    users: Arc<HashMap<[u8; 16], JuicityUser>>,
    dispatcher: Arc<dyn Dispatcher>,
    cancel: CancellationToken,
) -> Result<()> {
    let mut auth_stream = conn
        .accept_uni()
        .await
        .map_err(|e| XrayError::Protocol(format!("juicity accept auth: {e}")))?;
    let mut auth_buf = [0u8; 50];
    auth_stream
        .read_exact(&mut auth_buf)
        .await
        .map_err(|e| XrayError::Protocol(format!("juicity read auth: {e}")))?;
    if auth_buf[0] != JUICITY_VERSION || auth_buf[1] != CMD_AUTHENTICATE {
        conn.close(1u32.into(), b"bad auth frame");
        return Err(XrayError::Auth("juicity invalid auth header".into()));
    }
    let mut uuid = [0u8; 16];
    uuid.copy_from_slice(&auth_buf[2..18]);
    let Some(user) = users.get(&uuid).cloned() else {
        conn.close(1u32.into(), b"unknown uuid");
        return Err(XrayError::Auth("juicity unknown uuid".into()));
    };
    let expected = derive_ekm_token(&conn, &uuid, &user.password)?;
    if expected != auth_buf[18..50] {
        conn.close(1u32.into(), b"bad token");
        return Err(XrayError::Auth("juicity bad ekm token".into()));
    }

    let peer = conn.remote_address();
    let user_email = if user.email.is_empty() {
        None
    } else {
        Some(user.email.clone())
    };
    let user_level = user.level;

    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            bi = conn.accept_bi() => {
                let (send, mut recv) = match bi {
                    Ok(pair) => pair,
                    Err(_) => break,
                };
                let dispatcher = dispatcher.clone();
                let tag = tag.clone();
                let user_email = user_email.clone();
                tokio::spawn(async move {
                    let mut net_b = [0u8; 1];
                    if recv.read_exact(&mut net_b).await.is_err() {
                        return;
                    }
                    match net_b[0] {
                        NET_TCP => {
                            let Ok(dest) = read_socks_addr(&mut recv, Network::TCP).await else {
                                return;
                            };
                            let mut ctx = SessionContext::new(tag, peer, dest);
                            ctx.user_email = user_email;
                            ctx.user_level = user_level;
                            let _ = dispatcher.dispatch_tcp(ctx, Box::new(QuicBiStream { send, recv })).await;
                        }
                        NET_UDP => {
                            let Ok(dest) = read_socks_addr(&mut recv, Network::UDP).await else {
                                return;
                            };
                            let mut ctx = SessionContext::new(tag, peer, dest);
                            ctx.user_email = user_email;
                            ctx.user_level = user_level;
                            let conn = Box::new(JuicityUdpConn { send, recv });
                            let _ = dispatcher.dispatch_udp(ctx, conn).await;
                        }
                        _ => {}
                    }
                });
            }
        }
    }
    Ok(())
}

pub fn NewClient(
    cfg: &OutboundDetourConfig,
    _ctx: &ProxyBuildContext,
) -> Result<Arc<dyn OutboundHandler>> {
    let settings: JuicityClientConfig = cfg.settings_as()?;
    let uuid = parse_uuid(&settings.UUID)?;
    let tls = effective_tls(settings.Tls.as_ref(), cfg.StreamSetting.as_ref());
    Ok(Arc::new(JuicityOutbound {
        tag: cfg.Tag.clone(),
        cfg: settings,
        uuid,
        tls,
        conn: Mutex::new(None),
    }))
}

pub fn NewServer(
    cfg: &InboundDetourConfig,
    _ctx: &ProxyBuildContext,
) -> Result<Arc<dyn InboundHandler>> {
    let settings: JuicityServerConfig = cfg.settings_as()?;
    let mut users = HashMap::new();
    for u in &settings.Users {
        let uuid = parse_uuid(&u.UUID)?;
        users.insert(
            uuid,
            JuicityUser {
                password: u.Password.clone(),
                email: u.Name.clone(),
                level: if u.Level > 0 { u.Level } else { settings.UserLevel },
            },
        );
    }
    let tls = effective_tls(settings.Tls.as_ref(), cfg.StreamSetting.as_ref());
    Ok(Arc::new(JuicityInbound {
        cfg: cfg.clone(),
        users: Arc::new(users),
        tls,
    }))
}
