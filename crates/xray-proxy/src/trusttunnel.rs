//! TrustTunnel inbound and outbound handler over HTTP/2 (`h2` + TLS) and
//! HTTP/3 (`h3` + `quinn`) with automatic QUIC-vs-HTTP/2 fallback racing.
//!
//! Wire-compatible with `TrustTunnel` / `sing-box/transport/trusttunnel`:
//! - TCP: `CONNECT <host:port>` with `Proxy-Authorization: Basic ...`
//! - UDP: `CONNECT _udp2` carrying length-prefixed padded-IP packet frames:
//!   - Client -> Server (41-byte header): `[len: u32 BE][src_ip: 16B][src_port: 2B][dst_ip: 16B][dst_port: 2B][app_name_len: 1B = 0][payload]`
//!   - Server -> Client (40-byte header): `[len: u32 BE][src_ip: 16B][src_port: 2B][dst_ip: 16B][dst_port: 2B][payload]`
//! - Health check: `CONNECT _check` -> `200 OK`

use crate::naive::{
    H2TunnelStream, basic_auth_header, parse_authority, spawn_h3_client_bridge,
    spawn_h3_server_bridge, verify_basic_auth,
};
use crate::quic_common::{
    build_quic_client_config, build_quic_server_config, build_rustls_client, build_rustls_server,
    effective_tls, format_host_port, resolve_socket_addr, server_name_for,
};
use crate::{Dispatcher, InboundHandler, OutboundHandler, ProxyBuildContext, SessionContext, serve};
use async_trait::async_trait;
use bytes::Bytes;
use http::{Method, Request, Response, StatusCode, header};
use rustls::pki_types::ServerName;
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::Arc,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::Mutex,
};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_util::sync::CancellationToken;
use xray_common::{
    Address, BoxedStream, Destination, Network, PacketConn, Result, UdpPacket, XrayError,
    log::{RecordGeneral, Severity},
};
use xray_config::{
    InboundDetourConfig, OutboundDetourConfig, PasswordAccount, ProtocolTlsConfig,
    TrustTunnelClientConfig, TrustTunnelServerConfig,
};

const UDP_AUTHORITY: &str = "_udp2";
const HEALTH_CHECK_AUTHORITY: &str = "_check";
const SERVER_PKT_HDR_LEN: usize = 40; // 4 + 2*(16+2)
const CLIENT_PKT_HDR_LEN: usize = 41; // 40 + 1

fn put_padded_ip(buf: &mut [u8], ip: IpAddr) {
    match ip {
        IpAddr::V4(v4) => {
            buf[..12].fill(0);
            buf[12..16].copy_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            buf[..16].copy_from_slice(&v6.octets());
        }
    }
}

fn read_padded_ip(buf: &[u8]) -> IpAddr {
    let raw: [u8; 16] = buf[..16].try_into().unwrap();
    let v6 = Ipv6Addr::from(raw);
    if raw[..12] == [0u8; 12] && v6 != Ipv6Addr::LOCALHOST {
        IpAddr::V4(Ipv4Addr::new(raw[12], raw[13], raw[14], raw[15]))
    } else {
        IpAddr::V6(v6)
    }
}

fn dest_ip_port(dest: &Destination) -> Result<(IpAddr, u16)> {
    let ip = match &dest.Address {
        Address::IPv4(v4) => IpAddr::V4(*v4),
        Address::IPv6(v6) => IpAddr::V6(*v6),
        Address::Domain(d) => d.parse::<IpAddr>().map_err(|_| {
            XrayError::Protocol(format!("TrustTunnel UDP requires IP destination, got {d}"))
        })?,
    };
    Ok((ip, dest.Port))
}

struct TrustTunnelUdpConn {
    stream: Mutex<BoxedStream>,
    is_server: bool,
}

#[async_trait]
impl PacketConn for TrustTunnelUdpConn {
    async fn read_packet(&mut self) -> Result<UdpPacket> {
        let mut stream = self.stream.lock().await;
        let mut len_buf = [0u8; 4];
        stream.read_exact(&mut len_buf).await?;
        let total = u32::from_be_bytes(len_buf) as usize;
        let min_hdr = if self.is_server {
            CLIENT_PKT_HDR_LEN - 4
        } else {
            SERVER_PKT_HDR_LEN - 4
        };
        if total < min_hdr || total > 65535 + 64 {
            return Err(XrayError::Protocol(format!(
                "TrustTunnel invalid UDP frame len {total}"
            )));
        }
        let mut body = vec![0u8; total];
        stream.read_exact(&mut body).await?;
        let src_ip = read_padded_ip(&body[0..16]);
        let src_port = u16::from_be_bytes([body[16], body[17]]);
        let dst_ip = read_padded_ip(&body[18..34]);
        let dst_port = u16::from_be_bytes([body[34], body[35]]);
        let payload_off = if self.is_server {
            let app_len = usize::from(body[36]);
            if 37 + app_len > total {
                return Err(XrayError::Protocol("TrustTunnel truncated app name".into()));
            }
            37 + app_len
        } else {
            36
        };
        let payload = Bytes::copy_from_slice(&body[payload_off..]);
        let target = if self.is_server {
            Destination::from_socket(Network::UDP, std::net::SocketAddr::new(dst_ip, dst_port))
        } else {
            Destination::from_socket(Network::UDP, std::net::SocketAddr::new(src_ip, src_port))
        };
        Ok(UdpPacket {
            payload,
            source: Some(std::net::SocketAddr::new(src_ip, src_port)),
            destination: target,
        })
    }

    async fn write_packet(&mut self, packet: UdpPacket) -> Result<()> {
        let (ip, port) = dest_ip_port(&packet.destination)?;
        let (hdr_len, payload_len) = (
            if self.is_server {
                SERVER_PKT_HDR_LEN
            } else {
                CLIENT_PKT_HDR_LEN
            },
            packet.payload.len(),
        );
        let mut frame = vec![0u8; hdr_len + payload_len];
        frame[0..4].copy_from_slice(&((hdr_len - 4 + payload_len) as u32).to_be_bytes());
        if self.is_server {
            // Server writes peer source in [4..22] and client addr in [22..40]
            put_padded_ip(&mut frame[4..20], ip);
            frame[20..22].copy_from_slice(&port.to_be_bytes());
        } else {
            // Client writes destination in [22..40] and app_name_len=0 at [40]
            put_padded_ip(&mut frame[22..38], ip);
            frame[38..40].copy_from_slice(&port.to_be_bytes());
            frame[40] = 0;
        }
        frame[hdr_len..].copy_from_slice(&packet.payload);
        let mut stream = self.stream.lock().await;
        stream.write_all(&frame).await?;
        stream.flush().await?;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Outbound (Client: QUIC/H3 + H2 fallback racing)
// ---------------------------------------------------------------------------

struct Outbound {
    tag: String,
    host: String,
    port: u16,
    username: String,
    password: String,
    quic: bool,
    tls: ProtocolTlsConfig,
    h2_pool: Mutex<Option<h2::client::SendRequest<Bytes>>>,
    h3_pool: Mutex<Option<(h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>, quinn::Endpoint)>>,
}

impl Outbound {
    fn build_request(&self, authority: &str, is_udp: bool) -> Result<Request<()>> {
        let ua = if is_udp {
            "Linux _udp2"
        } else {
            "Linux unknown"
        };
        let mut builder = Request::builder()
            .method(Method::CONNECT)
            .uri(authority)
            .header(header::USER_AGENT, ua);
        if !self.username.is_empty() || !self.password.is_empty() {
            builder = builder.header(
                header::PROXY_AUTHORIZATION,
                basic_auth_header(&self.username, &self.password),
            );
        }
        builder
            .body(())
            .map_err(|e| XrayError::Protocol(format!("TrustTunnel request build error: {e}")))
    }

    async fn open_h2_conn(&self) -> Result<h2::client::SendRequest<Bytes>> {
        let addr = resolve_socket_addr(&self.host, self.port).await?;
        let tcp = TcpStream::connect(addr).await?;
        let _ = tcp.set_nodelay(true);
        let tls_cfg = build_rustls_client(&self.tls, &["h2"])?;
        let connector = TlsConnector::from(Arc::new(tls_cfg));
        let sni = ServerName::try_from(server_name_for(&self.tls, &self.host))
            .map_err(|e| XrayError::Tls(format!("invalid TrustTunnel SNI: {e}")))?;
        let tls_stream = connector
            .connect(sni, tcp)
            .await
            .map_err(|e| XrayError::Tls(format!("TrustTunnel H2 TLS failed: {e}")))?;
        let (send_req, conn) = h2::client::Builder::new()
            .initial_window_size(4 * 1024 * 1024)
            .initial_connection_window_size(8 * 1024 * 1024)
            .handshake(tls_stream)
            .await
            .map_err(|e| XrayError::Protocol(format!("TrustTunnel H2 handshake failed: {e}")))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        send_req
            .ready()
            .await
            .map_err(|e| XrayError::Protocol(format!("TrustTunnel H2 not ready: {e}")))
    }

    async fn open_stream_h2(&self, authority: &str, is_udp: bool) -> Result<BoxedStream> {
        let mut sr = {
            let mut guard = self.h2_pool.lock().await;
            if let Some(existing) = guard.as_ref().cloned() {
                if existing.clone().ready().await.is_ok() {
                    existing
                } else {
                    *guard = None;
                    let fresh = self.open_h2_conn().await?;
                    *guard = Some(fresh.clone());
                    fresh
                }
            } else {
                let fresh = self.open_h2_conn().await?;
                *guard = Some(fresh.clone());
                fresh
            }
        };
        let req = self.build_request(authority, is_udp)?;
        let (resp_fut, send) = sr
            .send_request(req, false)
            .map_err(|e| XrayError::Protocol(format!("TrustTunnel H2 send failed: {e}")))?;
        let resp = resp_fut
            .await
            .map_err(|e| XrayError::Protocol(format!("TrustTunnel H2 response failed: {e}")))?;
        if resp.status() != StatusCode::OK {
            return Err(XrayError::Auth(format!(
                "TrustTunnel H2 rejected CONNECT: {}",
                resp.status()
            )));
        }
        Ok(Box::new(H2TunnelStream::new(resp.into_body(), send)))
    }

    async fn open_stream_h3(&self, authority: &str, is_udp: bool) -> Result<BoxedStream> {
        let mut sr = {
            let mut guard = self.h3_pool.lock().await;
            if let Some((existing, _)) = guard.as_ref() {
                existing.clone()
            } else {
                let remote = resolve_socket_addr(&self.host, self.port).await?;
                let bind: std::net::SocketAddr = if remote.is_ipv4() {
                    "0.0.0.0:0".parse().unwrap()
                } else {
                    "[::]:0".parse().unwrap()
                };
                let mut endpoint = quinn::Endpoint::client(bind)?;
                endpoint.set_default_client_config(build_quic_client_config(&self.tls, &["h3"])?);
                let sni = server_name_for(&self.tls, &self.host);
                let conn = endpoint
                    .connect(remote, &sni)
                    .map_err(|e| XrayError::Tls(format!("TrustTunnel H3 connect failed: {e}")))?
                    .await
                    .map_err(|e| XrayError::Tls(format!("TrustTunnel H3 handshake failed: {e}")))?;
                let (mut driver, sr) = h3::client::new(h3_quinn::Connection::new(conn))
                    .await
                    .map_err(|e| XrayError::Protocol(format!("TrustTunnel H3 init failed: {e}")))?;
                tokio::spawn(async move {
                    let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
                });
                *guard = Some((sr.clone(), endpoint));
                sr
            }
        };
        let req = self.build_request(authority, is_udp)?;
        let mut stream = sr
            .send_request(req)
            .await
            .map_err(|e| XrayError::Protocol(format!("TrustTunnel H3 send failed: {e}")))?;
        let resp = stream
            .recv_response()
            .await
            .map_err(|e| XrayError::Protocol(format!("TrustTunnel H3 response failed: {e}")))?;
        if resp.status() != StatusCode::OK {
            return Err(XrayError::Auth(format!(
                "TrustTunnel H3 rejected CONNECT: {}",
                resp.status()
            )));
        }
        Ok(spawn_h3_client_bridge(stream))
    }

    /// Open a TrustTunnel stream, racing QUIC (HTTP/3) against HTTP/2 fallback
    /// when `quic` is enabled (matching Rawline & sing-box TrustTunnel behavior).
    async fn open_stream(&self, authority: &str, is_udp: bool) -> Result<BoxedStream> {
        if !self.quic {
            return self.open_stream_h2(authority, is_udp).await;
        }
        match tokio::time::timeout(
            std::time::Duration::from_secs(3),
            self.open_stream_h3(authority, is_udp),
        )
        .await
        {
            Ok(Ok(stream)) => Ok(stream),
            _ => self.open_stream_h2(authority, is_udp).await,
        }
    }
}

#[async_trait]
impl OutboundHandler for Outbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    async fn dial_tcp(&self, dest: &Destination) -> Result<BoxedStream> {
        self.open_stream(&format_host_port(dest), false).await
    }

    async fn dial_udp(&self, _dest: &Destination) -> Result<Box<dyn PacketConn>> {
        let stream = self.open_stream(UDP_AUTHORITY, true).await?;
        Ok(Box::new(TrustTunnelUdpConn {
            stream: Mutex::new(stream),
            is_server: false,
        }))
    }
}

// ---------------------------------------------------------------------------
// Inbound (Server: HTTP/2 + optional HTTP/3)
// ---------------------------------------------------------------------------

struct Inbound {
    cfg: InboundDetourConfig,
    accounts: Arc<Vec<PasswordAccount>>,
    quic: bool,
    tls: ProtocolTlsConfig,
    user_level: u32,
}

async fn handle_server_stream(
    tag: String,
    source: std::net::SocketAddr,
    authority: String,
    email: Option<String>,
    user_level: u32,
    stream: BoxedStream,
    dispatcher: Arc<dyn Dispatcher>,
) {
    serve::handshake_complete();
    if authority == UDP_AUTHORITY {
        let dest = Destination::from_socket(
            Network::UDP,
            std::net::SocketAddr::from(([0, 0, 0, 0], 0)),
        );
        let mut ctx = SessionContext::new(&tag, source, dest);
        ctx.inbound_protocol = "trusttunnel".into();
        ctx.user_email = email;
        ctx.user_level = user_level;
        if let Err(e) = dispatcher
            .dispatch_udp(
                ctx,
                Box::new(TrustTunnelUdpConn {
                    stream: Mutex::new(stream),
                    is_server: true,
                }),
            )
            .await
        {
            RecordGeneral(
                Severity::Debug,
                None,
                "proxy/trusttunnel",
                &format!("UDP session closed: {e}"),
            );
        }
        return;
    }
    let Ok(dest) = parse_authority(&authority, Network::TCP) else {
        return;
    };
    let mut ctx = SessionContext::new(&tag, source, dest);
    ctx.inbound_protocol = "trusttunnel".into();
    ctx.user_email = email;
    ctx.user_level = user_level;
    if let Err(e) = dispatcher.dispatch_tcp(ctx, stream).await {
        RecordGeneral(
            Severity::Debug,
            None,
            "proxy/trusttunnel",
            &format!("TCP session closed: {e}"),
        );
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
        let addrs = serve::listen_addrs(&self.cfg).await?;
        let tls_cfg = build_rustls_server(&self.tls, &["h2"], "localhost")?;
        let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));

        for addr in addrs.iter().copied() {
            // HTTP/2 TLS listener
            let listener = TcpListener::bind(addr).await?;
            let acceptor = acceptor.clone();
            let tag = self.cfg.Tag.clone();
            let accounts = Arc::clone(&self.accounts);
            let disp_h2 = Arc::clone(&dispatcher);
            let cancel_h2 = cancel.clone();
            let default_level = self.user_level;
            serve::spawn_listener(async move {
                loop {
                    let (tcp, source) = tokio::select! {
                        _ = cancel_h2.cancelled() => break,
                        res = listener.accept() => match res {
                            Ok(pair) => pair,
                            Err(_) => break,
                        }
                    };
                    let _ = tcp.set_nodelay(true);
                    let acceptor = acceptor.clone();
                    let tag = tag.clone();
                    let accounts = Arc::clone(&accounts);
                    let disp = Arc::clone(&disp_h2);
                    tokio::spawn(async move {
                        let Ok(tls_stream) = acceptor.accept(tcp).await else {
                            return;
                        };
                        let Ok(mut conn) = h2::server::Builder::new()
                            .initial_window_size(4 * 1024 * 1024)
                            .initial_connection_window_size(8 * 1024 * 1024)
                            .handshake(tls_stream)
                            .await
                        else {
                            return;
                        };
                        while let Some(Ok((req, mut respond))) = conn.accept().await {
                            let disp = Arc::clone(&disp);
                            let tag = tag.clone();
                            let accounts = Arc::clone(&accounts);
                            tokio::spawn(async move {
                                let Some(email) = verify_basic_auth(req.headers(), &accounts)
                                else {
                                    let resp = Response::builder()
                                        .status(StatusCode::PROXY_AUTHENTICATION_REQUIRED)
                                        .body(())
                                        .unwrap();
                                    let _ = respond.send_response(resp, true);
                                    return;
                                };
                                let authority = req
                                    .uri()
                                    .authority()
                                    .map(|a| a.as_str().to_owned())
                                    .unwrap_or_else(|| req.uri().to_string());
                                if authority == HEALTH_CHECK_AUTHORITY {
                                    let resp = Response::builder()
                                        .status(StatusCode::OK)
                                        .body(())
                                        .unwrap();
                                    let _ = respond.send_response(resp, true);
                                    return;
                                }
                                let resp = Response::builder()
                                    .status(StatusCode::OK)
                                    .body(())
                                    .unwrap();
                                let Ok(send) = respond.send_response(resp, false) else {
                                    return;
                                };
                                handle_server_stream(
                                    tag,
                                    source,
                                    authority,
                                    email,
                                    default_level,
                                    Box::new(H2TunnelStream::new(req.into_body(), send)),
                                    disp,
                                )
                                .await;
                            });
                        }
                    });
                }
            });

            // Optional HTTP/3 QUIC listener
            if self.quic {
                let quic_cfg = build_quic_server_config(&self.tls, &["h3"], "localhost")?;
                let endpoint = quinn::Endpoint::server(quic_cfg, addr)?;
                let tag = self.cfg.Tag.clone();
                let accounts = Arc::clone(&self.accounts);
                let disp_h3 = Arc::clone(&dispatcher);
                let cancel_h3 = cancel.clone();
                let default_level = self.user_level;
                serve::spawn_listener(async move {
                    loop {
                        let incoming = tokio::select! {
                            _ = cancel_h3.cancelled() => break,
                            inc = endpoint.accept() => match inc {
                                Some(i) => i,
                                None => break,
                            }
                        };
                        let tag = tag.clone();
                        let accounts = Arc::clone(&accounts);
                        let disp = Arc::clone(&disp_h3);
                        tokio::spawn(async move {
                            let Ok(conn) = incoming.await else { return };
                            let source = conn.remote_address();
                            let Ok(mut h3_conn) =
                                h3::server::Connection::new(h3_quinn::Connection::new(conn)).await
                            else {
                                return;
                            };
                            while let Ok(Some(resolver)) = h3_conn.accept().await {
                                let disp = Arc::clone(&disp);
                                let tag = tag.clone();
                                let accounts = Arc::clone(&accounts);
                                tokio::spawn(async move {
                                    let Ok((req, mut stream)) = resolver.resolve_request().await
                                    else {
                                        return;
                                    };
                                    let Some(email) = verify_basic_auth(req.headers(), &accounts)
                                    else {
                                        let resp = Response::builder()
                                            .status(StatusCode::PROXY_AUTHENTICATION_REQUIRED)
                                            .body(())
                                            .unwrap();
                                        let _ = stream.send_response(resp).await;
                                        let _ = stream.finish().await;
                                        return;
                                    };
                                    let authority = req
                                        .uri()
                                        .authority()
                                        .map(|a| a.as_str().to_owned())
                                        .unwrap_or_else(|| req.uri().to_string());
                                    if authority == HEALTH_CHECK_AUTHORITY {
                                        let resp = Response::builder()
                                            .status(StatusCode::OK)
                                            .body(())
                                            .unwrap();
                                        let _ = stream.send_response(resp).await;
                                        let _ = stream.finish().await;
                                        return;
                                    }
                                    let resp = Response::builder()
                                        .status(StatusCode::OK)
                                        .body(())
                                        .unwrap();
                                    if stream.send_response(resp).await.is_err() {
                                        return;
                                    }
                                    handle_server_stream(
                                        tag,
                                        source,
                                        authority,
                                        email,
                                        default_level,
                                        spawn_h3_server_bridge(stream),
                                        disp,
                                    )
                                    .await;
                                });
                            }
                        });
                    }
                });
            }
        }
        Ok(())
    }
}

pub fn NewClient(
    cfg: &OutboundDetourConfig,
    _ctx: &ProxyBuildContext,
) -> Result<Arc<dyn OutboundHandler>> {
    let settings: TrustTunnelClientConfig = cfg.settings_as()?;
    let tls = effective_tls(settings.Tls.as_ref(), cfg.StreamSetting.as_ref());
    Ok(Arc::new(Outbound {
        tag: cfg.Tag.clone(),
        host: settings.Address,
        port: settings.Port,
        username: settings.Username,
        password: settings.Password,
        quic: settings.Quic,
        tls,
        h2_pool: Mutex::new(None),
        h3_pool: Mutex::new(None),
    }))
}

pub fn NewServer(
    cfg: &InboundDetourConfig,
    _ctx: &ProxyBuildContext,
) -> Result<Arc<dyn InboundHandler>> {
    let settings: TrustTunnelServerConfig = cfg.settings_as()?;
    let mut accounts = settings.Users;
    if !settings.Username.is_empty() || !settings.Password.is_empty() {
        accounts.push(PasswordAccount {
            Level: settings.UserLevel,
            Email: settings.Username.clone(),
            Username: settings.Username,
            Password: settings.Password,
        });
    }
    let tls = effective_tls(settings.Tls.as_ref(), cfg.StreamSetting.as_ref());
    Ok(Arc::new(Inbound {
        cfg: cfg.clone(),
        accounts: Arc::new(accounts),
        quic: settings.Quic,
        tls,
        user_level: settings.UserLevel,
    }))
}
