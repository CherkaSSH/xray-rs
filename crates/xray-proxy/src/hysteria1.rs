//! Hysteria v1 inbound and outbound handler over QUIC (`quinn`).
//!
//! Wire-compatible with `apernet/hysteria` v1 (`ProtocolVersion = 3`) and
//! `SagerNet/sing-quic/hysteria`:
//! - Optional XPlus UDP obfuscator (`SHA256(salt || obfs_key)` XOR stream)
//! - Control bi-stream: `ClientHello` (`[3][send_bps: u64][recv_bps: u64][auth_len: u16][auth]`)
//!   -> `ServerHello` (`[ok: u8][send_bps: u64][recv_bps: u64][msg_len: u16][msg]`)
//! - Per-request bi-stream: `ClientRequest` (`[udp: u8][host_len: u16][host][port: u16]`)
//!   -> `ServerResponse` (`[ok: u8][udp_session_id: u32][msg_len: u16][msg]`)
//! - UDP datagrams: `[session_id: u32][host_len: u16][host][port: u16][msg_id: u16][frag_id: u8][frag_cnt: u8][data_len: u16][data]`

use crate::quic_common::{
    QuicBiStream, build_quic_client_config, build_quic_server_config, effective_tls,
    resolve_socket_addr, server_name_for,
};
use crate::{Dispatcher, InboundHandler, OutboundHandler, ProxyBuildContext, SessionContext, serve};
use async_trait::async_trait;
use bytes::Bytes;
use quinn::{AsyncUdpSocket, EndpointConfig, UdpPoller};
use rand::RngCore;
use rand::rngs::OsRng;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fmt,
    io::{self, IoSliceMut},
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU16, AtomicU32, Ordering},
    },
    task::{Context, Poll},
};
use tokio::sync::{Mutex, mpsc};
use tokio_util::sync::CancellationToken;
use xray_common::{
    Address, BoxedStream, Destination, Network, PacketConn, Result, UdpPacket, XrayError,
    log::{RecordGeneral, Severity},
};
use xray_config::{
    Hysteria1ClientConfig, Hysteria1ServerConfig, InboundDetourConfig, OutboundDetourConfig,
    ProtocolTlsConfig,
};

const HY1_PROTOCOL_VERSION: u8 = 3;
const MBPS_TO_BPS: u64 = 125_000;
const XPLUS_SALT_LEN: usize = 16;

// ---------------------------------------------------------------------------
// XPlus UDP obfuscator (`obfs` in Hysteria v1)
// ---------------------------------------------------------------------------

fn xplus_xor(key: &[u8], salt: &[u8; XPLUS_SALT_LEN], data: &mut [u8]) {
    let mut h = Sha256::new();
    h.update(key);
    h.update(salt);
    let mask: [u8; 32] = h.finalize().into();
    for (i, b) in data.iter_mut().enumerate() {
        *b ^= mask[i % 32];
    }
}

struct XPlusUdpSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    key: Vec<u8>,
}

impl fmt::Debug for XPlusUdpSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("XPlusUdpSocket").finish()
    }
}

impl AsyncUdpSocket for XPlusUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &quinn::udp::Transmit) -> io::Result<()> {
        let mut salt = [0u8; XPLUS_SALT_LEN];
        OsRng.fill_bytes(&mut salt);
        let mut out = Vec::with_capacity(XPLUS_SALT_LEN + transmit.contents.len());
        out.extend_from_slice(&salt);
        out.extend_from_slice(transmit.contents);
        xplus_xor(&self.key, &salt, &mut out[XPLUS_SALT_LEN..]);
        let masked = quinn::udp::Transmit {
            destination: transmit.destination,
            ecn: transmit.ecn,
            contents: &out,
            segment_size: None,
            src_ip: transmit.src_ip,
        };
        self.inner.try_send(&masked)
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        match self.inner.poll_recv(cx, bufs, meta) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Ready(Ok(count)) => {
                for i in 0..count {
                    let len = meta[i].len;
                    if len <= XPLUS_SALT_LEN {
                        meta[i].len = 0;
                        continue;
                    }
                    let slice = &mut bufs[i][..len];
                    let salt: [u8; XPLUS_SALT_LEN] = slice[..XPLUS_SALT_LEN].try_into().unwrap();
                    let payload_len = len - XPLUS_SALT_LEN;
                    slice.copy_within(XPLUS_SALT_LEN..len, 0);
                    xplus_xor(&self.key, &salt, &mut slice[..payload_len]);
                    meta[i].len = payload_len;
                    meta[i].stride = payload_len;
                }
                Poll::Ready(Ok(count))
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }
}

fn make_quinn_endpoint(
    bind_addr: SocketAddr,
    server_cfg: Option<quinn::ServerConfig>,
    obfs: &str,
) -> Result<quinn::Endpoint> {
    let std_sock = std::net::UdpSocket::bind(bind_addr)?;
    std_sock.set_nonblocking(true)?;
    let runtime = quinn::default_runtime()
        .ok_or_else(|| XrayError::Config("no async runtime for QUIC".into()))?;
    let mut raw: Arc<dyn AsyncUdpSocket> = runtime.wrap_udp_socket(std_sock)?;
    if !obfs.is_empty() {
        raw = Arc::new(XPlusUdpSocket {
            inner: raw,
            key: obfs.as_bytes().to_vec(),
        });
    }
    Ok(quinn::Endpoint::new_with_abstract_socket(
        EndpointConfig::default(),
        server_cfg,
        raw,
        runtime,
    )?)
}

// ---------------------------------------------------------------------------
// Hysteria v1 wire framing
// ---------------------------------------------------------------------------

fn encode_udp_datagram(session_id: u32, msg_id: u16, dest: &Destination, payload: &[u8]) -> Vec<u8> {
    let host = dest.Address.to_string();
    let hb = host.as_bytes();
    let mut out = Vec::with_capacity(14 + hb.len() + payload.len());
    out.extend_from_slice(&session_id.to_be_bytes());
    out.extend_from_slice(&(hb.len() as u16).to_be_bytes());
    out.extend_from_slice(hb);
    out.extend_from_slice(&dest.Port.to_be_bytes());
    out.extend_from_slice(&msg_id.to_be_bytes());
    out.push(0); // frag_id
    out.push(1); // frag_count
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn decode_udp_datagram(raw: &[u8]) -> Option<(u32, Destination, Bytes)> {
    if raw.len() < 14 {
        return None;
    }
    let session_id = u32::from_be_bytes(raw[0..4].try_into().ok()?);
    let host_len = usize::from(u16::from_be_bytes([raw[4], raw[5]]));
    if raw.len() < 6 + host_len + 8 {
        return None;
    }
    let host = std::str::from_utf8(&raw[6..6 + host_len]).ok()?;
    let addr: Address = host.parse().ok()?;
    let off = 6 + host_len;
    let port = u16::from_be_bytes([raw[off], raw[off + 1]]);
    let data_len = usize::from(u16::from_be_bytes([raw[off + 6], raw[off + 7]]));
    if raw.len() < off + 8 + data_len {
        return None;
    }
    let payload = Bytes::copy_from_slice(&raw[off + 8..off + 8 + data_len]);
    Some((
        session_id,
        Destination {
            Network: Network::UDP,
            Address: addr,
            Port: port,
        },
        payload,
    ))
}

// ---------------------------------------------------------------------------
// Outbound (Client)
// ---------------------------------------------------------------------------

struct ClientConn {
    conn: quinn::Connection,
    _endpoint: quinn::Endpoint,
    _control: (quinn::SendStream, quinn::RecvStream),
    udp_sessions: Arc<Mutex<HashMap<u32, mpsc::Sender<UdpPacket>>>>,
}

struct Outbound {
    tag: String,
    host: String,
    port: u16,
    send_bps: u64,
    recv_bps: u64,
    auth: String,
    obfs: String,
    tls: ProtocolTlsConfig,
    state: Mutex<Option<Arc<ClientConn>>>,
}

impl Outbound {
    async fn connect(&self) -> Result<Arc<ClientConn>> {
        let mut guard = self.state.lock().await;
        if let Some(st) = guard.as_ref()
            && st.conn.close_reason().is_none()
        {
            return Ok(Arc::clone(st));
        }

        let remote = resolve_socket_addr(&self.host, self.port).await?;
        let bind_addr: SocketAddr = if remote.is_ipv4() {
            "0.0.0.0:0".parse().unwrap()
        } else {
            "[::]:0".parse().unwrap()
        };
        let mut endpoint = make_quinn_endpoint(bind_addr, None, &self.obfs)?;
        endpoint.set_default_client_config(build_quic_client_config(&self.tls, &["hysteria"])?);
        let sni = server_name_for(&self.tls, &self.host);
        let conn = endpoint
            .connect(remote, &sni)
            .map_err(|e| XrayError::Tls(format!("Hysteria v1 connect failed: {e}")))?
            .await
            .map_err(|e| XrayError::Tls(format!("Hysteria v1 handshake failed: {e}")))?;

        let (mut ctrl_send, mut ctrl_recv) = conn
            .open_bi()
            .await
            .map_err(|e| XrayError::Protocol(format!("Hysteria v1 control open failed: {e}")))?;
        let ab = self.auth.as_bytes();
        let mut hello = Vec::with_capacity(19 + ab.len());
        hello.push(HY1_PROTOCOL_VERSION);
        hello.extend_from_slice(&self.send_bps.to_be_bytes());
        hello.extend_from_slice(&self.recv_bps.to_be_bytes());
        hello.extend_from_slice(&(ab.len() as u16).to_be_bytes());
        hello.extend_from_slice(ab);
        ctrl_send
            .write_all(&hello)
            .await
            .map_err(|e| XrayError::Protocol(format!("Hysteria v1 hello write failed: {e}")))?;

        let mut resp_hdr = [0u8; 19];
        ctrl_recv
            .read_exact(&mut resp_hdr)
            .await
            .map_err(|e| XrayError::Protocol(format!("Hysteria v1 hello read failed: {e}")))?;
        let ok = resp_hdr[0] != 0;
        let msg_len = usize::from(u16::from_be_bytes([resp_hdr[17], resp_hdr[18]]));
        let mut msg = vec![0u8; msg_len];
        if msg_len > 0 {
            ctrl_recv
                .read_exact(&mut msg)
                .await
                .map_err(|e| XrayError::Protocol(format!("Hysteria v1 msg read failed: {e}")))?;
        }
        if !ok {
            return Err(XrayError::Auth(format!(
                "Hysteria v1 auth rejected: {}",
                String::from_utf8_lossy(&msg)
            )));
        }

        let udp_sessions: Arc<Mutex<HashMap<u32, mpsc::Sender<UdpPacket>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let conn_dg = conn.clone();
        let sess_dg = Arc::clone(&udp_sessions);
        tokio::spawn(async move {
            while let Ok(dg) = conn_dg.read_datagram().await {
                if let Some((sid, dest, payload)) = decode_udp_datagram(&dg) {
                    let tx = sess_dg.lock().await.get(&sid).cloned();
                    if let Some(tx) = tx {
                        let _ = tx
                            .send(UdpPacket {
                                payload,
                                source: None,
                                destination: dest,
                            })
                            .await;
                    }
                }
            }
        });

        let st = Arc::new(ClientConn {
            conn,
            _endpoint: endpoint,
            _control: (ctrl_send, ctrl_recv),
            udp_sessions,
        });
        *guard = Some(Arc::clone(&st));
        Ok(st)
    }

    async fn open_request(
        &self,
        udp: bool,
        dest: &Destination,
    ) -> Result<(Arc<ClientConn>, quinn::SendStream, quinn::RecvStream, u32)> {
        let st = self.connect().await?;
        let (mut send, mut recv) = st
            .conn
            .open_bi()
            .await
            .map_err(|e| XrayError::Protocol(format!("Hysteria v1 open_bi failed: {e}")))?;
        let host = dest.Address.to_string();
        let hb = host.as_bytes();
        let mut req = Vec::with_capacity(5 + hb.len());
        req.push(u8::from(udp));
        req.extend_from_slice(&(hb.len() as u16).to_be_bytes());
        req.extend_from_slice(hb);
        req.extend_from_slice(&dest.Port.to_be_bytes());
        send.write_all(&req)
            .await
            .map_err(|e| XrayError::Protocol(format!("Hysteria v1 req write failed: {e}")))?;

        let mut hdr = [0u8; 7];
        recv.read_exact(&mut hdr)
            .await
            .map_err(|e| XrayError::Protocol(format!("Hysteria v1 resp read failed: {e}")))?;
        let ok = hdr[0] != 0;
        let udp_sid = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]);
        let msg_len = usize::from(u16::from_be_bytes([hdr[5], hdr[6]]));
        let mut msg = vec![0u8; msg_len];
        if msg_len > 0 {
            recv.read_exact(&mut msg)
                .await
                .map_err(|e| XrayError::Protocol(format!("Hysteria v1 resp msg read failed: {e}")))?;
        }
        if !ok {
            return Err(XrayError::Protocol(format!(
                "Hysteria v1 request rejected: {}",
                String::from_utf8_lossy(&msg)
            )));
        }
        Ok((st, send, recv, udp_sid))
    }
}

struct Hy1UdpConn {
    conn: quinn::Connection,
    _hold: (quinn::SendStream, quinn::RecvStream),
    session_id: u32,
    next_msg_id: AtomicU16,
    rx: mpsc::Receiver<UdpPacket>,
    sessions: Arc<Mutex<HashMap<u32, mpsc::Sender<UdpPacket>>>>,
}

#[async_trait]
impl PacketConn for Hy1UdpConn {
    async fn read_packet(&mut self) -> Result<UdpPacket> {
        self.rx.recv().await.ok_or(XrayError::Closed)
    }

    async fn write_packet(&mut self, packet: UdpPacket) -> Result<()> {
        let mid = self.next_msg_id.fetch_add(1, Ordering::Relaxed);
        let wire = encode_udp_datagram(self.session_id, mid, &packet.destination, &packet.payload);
        self.conn
            .send_datagram(Bytes::from(wire))
            .map_err(|e| XrayError::Protocol(format!("Hysteria v1 UDP send failed: {e}")))
    }
}

impl Drop for Hy1UdpConn {
    fn drop(&mut self) {
        let sid = self.session_id;
        let sessions = Arc::clone(&self.sessions);
        tokio::spawn(async move {
            sessions.lock().await.remove(&sid);
        });
    }
}

#[async_trait]
impl OutboundHandler for Outbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    async fn dial_tcp(&self, dest: &Destination) -> Result<BoxedStream> {
        let (_st, send, recv, _) = self.open_request(false, dest).await?;
        Ok(Box::new(QuicBiStream { send, recv }))
    }

    async fn dial_udp(&self, dest: &Destination) -> Result<Box<dyn PacketConn>> {
        let (st, send, recv, sid) = self.open_request(true, dest).await?;
        let (tx, rx) = mpsc::channel(128);
        st.udp_sessions.lock().await.insert(sid, tx);
        Ok(Box::new(Hy1UdpConn {
            conn: st.conn.clone(),
            _hold: (send, recv),
            session_id: sid,
            next_msg_id: AtomicU16::new(1),
            rx,
            sessions: Arc::clone(&st.udp_sessions),
        }))
    }
}

// ---------------------------------------------------------------------------
// Inbound (Server)
// ---------------------------------------------------------------------------

struct Hy1ServerUdp {
    conn: quinn::Connection,
    session_id: u32,
    next_msg_id: AtomicU16,
    rx: mpsc::Receiver<UdpPacket>,
}

#[async_trait]
impl PacketConn for Hy1ServerUdp {
    async fn read_packet(&mut self) -> Result<UdpPacket> {
        self.rx.recv().await.ok_or(XrayError::Closed)
    }

    async fn write_packet(&mut self, packet: UdpPacket) -> Result<()> {
        let mid = self.next_msg_id.fetch_add(1, Ordering::Relaxed);
        let wire = encode_udp_datagram(self.session_id, mid, &packet.destination, &packet.payload);
        self.conn
            .send_datagram(Bytes::from(wire))
            .map_err(|e| XrayError::Protocol(format!("Hysteria v1 server UDP send failed: {e}")))
    }
}

struct Inbound {
    cfg: InboundDetourConfig,
    send_bps: u64,
    recv_bps: u64,
    allowed_auths: Arc<Vec<(String, String, u32)>>,
    obfs: String,
    tls: ProtocolTlsConfig,
    user_level: u32,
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
        let server_cfg = build_quic_server_config(&self.tls, &["hysteria"], "localhost")?;
        for addr in serve::listen_addrs(&self.cfg).await? {
            let endpoint = make_quinn_endpoint(addr, Some(server_cfg.clone()), &self.obfs)?;
            let tag = self.cfg.Tag.clone();
            let send_bps = self.send_bps;
            let recv_bps = self.recv_bps;
            let auths = Arc::clone(&self.allowed_auths);
            let dispatcher = Arc::clone(&dispatcher);
            let cancel = cancel.clone();
            let default_level = self.user_level;
            serve::spawn_listener(async move {
                let next_udp_sid = Arc::new(AtomicU32::new(1));
                loop {
                    let incoming = tokio::select! {
                        _ = cancel.cancelled() => break,
                        inc = endpoint.accept() => match inc {
                            Some(i) => i,
                            None => break,
                        }
                    };
                    let tag = tag.clone();
                    let auths = Arc::clone(&auths);
                    let dispatcher = Arc::clone(&dispatcher);
                    let cancel_conn = cancel.clone();
                    let next_udp_sid = Arc::clone(&next_udp_sid);
                    tokio::spawn(async move {
                        let Ok(conn) = incoming.await else { return };
                        let source = conn.remote_address();
                        let Ok((mut ctrl_send, mut ctrl_recv)) = conn.accept_bi().await else {
                            return;
                        };
                        let mut hdr = [0u8; 19];
                        if ctrl_recv.read_exact(&mut hdr).await.is_err()
                            || hdr[0] != HY1_PROTOCOL_VERSION
                        {
                            return;
                        }
                        let auth_len = usize::from(u16::from_be_bytes([hdr[17], hdr[18]]));
                        let mut auth_bytes = vec![0u8; auth_len];
                        if auth_len > 0 && ctrl_recv.read_exact(&mut auth_bytes).await.is_err() {
                            return;
                        }
                        let auth_str = String::from_utf8_lossy(&auth_bytes);
                        let matched = if auths.is_empty() {
                            Some((String::new(), default_level))
                        } else {
                            auths
                                .iter()
                                .find(|(secret, _, _)| secret == &*auth_str)
                                .map(|(_, name, lvl)| (name.clone(), *lvl))
                        };
                        let mut resp = [0u8; 19];
                        let Some((user_name, user_lvl)) = matched else {
                            resp[0] = 0;
                            let _ = ctrl_send.write_all(&resp).await;
                            return;
                        };
                        resp[0] = 1;
                        resp[1..9].copy_from_slice(&send_bps.to_be_bytes());
                        resp[9..17].copy_from_slice(&recv_bps.to_be_bytes());
                        if ctrl_send.write_all(&resp).await.is_err() {
                            return;
                        }
                        serve::handshake_complete();

                        let udp_sessions: Arc<Mutex<HashMap<u32, mpsc::Sender<UdpPacket>>>> =
                            Arc::new(Mutex::new(HashMap::new()));
                        let conn_dg = conn.clone();
                        let sess_dg = Arc::clone(&udp_sessions);
                        let cancel_dg = cancel_conn.clone();
                        tokio::spawn(async move {
                            loop {
                                let dg = tokio::select! {
                                    _ = cancel_dg.cancelled() => break,
                                    res = conn_dg.read_datagram() => match res {
                                        Ok(d) => d,
                                        Err(_) => break,
                                    }
                                };
                                if let Some((sid, dest, payload)) = decode_udp_datagram(&dg) {
                                    let tx = sess_dg.lock().await.get(&sid).cloned();
                                    if let Some(tx) = tx {
                                        let _ = tx
                                            .send(UdpPacket {
                                                payload,
                                                source: Some(source),
                                                destination: dest,
                                            })
                                            .await;
                                    }
                                }
                            }
                        });

                        loop {
                            let (mut send, mut recv) = tokio::select! {
                                _ = cancel_conn.cancelled() => break,
                                res = conn.accept_bi() => match res {
                                    Ok(pair) => pair,
                                    Err(_) => break,
                                }
                            };
                            let conn_req = conn.clone();
                            let disp = Arc::clone(&dispatcher);
                            let tag = tag.clone();
                            let user_name = user_name.clone();
                            let udp_sessions = Arc::clone(&udp_sessions);
                            let next_udp_sid = Arc::clone(&next_udp_sid);
                            tokio::spawn(async move {
                                let mut hdr = [0u8; 3];
                                if recv.read_exact(&mut hdr).await.is_err() {
                                    return;
                                }
                                let is_udp = hdr[0] != 0;
                                let host_len = usize::from(u16::from_be_bytes([hdr[1], hdr[2]]));
                                let mut host_b = vec![0u8; host_len];
                                if recv.read_exact(&mut host_b).await.is_err() {
                                    return;
                                }
                                let mut port_b = [0u8; 2];
                                if recv.read_exact(&mut port_b).await.is_err() {
                                    return;
                                }
                                let Ok(host) = String::from_utf8(host_b) else {
                                    return;
                                };
                                let Ok(address) = host.parse::<Address>() else {
                                    return;
                                };
                                let dest = Destination {
                                    Network: if is_udp { Network::UDP } else { Network::TCP },
                                    Address: address,
                                    Port: u16::from_be_bytes(port_b),
                                };
                                let mut ctx = SessionContext::new(&tag, source, dest);
                                ctx.inbound_protocol = "hysteria1".into();
                                if !user_name.is_empty() {
                                    ctx.user_email = Some(user_name);
                                }
                                ctx.user_level = user_lvl;

                                if is_udp {
                                    let sid = next_udp_sid.fetch_add(1, Ordering::Relaxed);
                                    let (tx, rx) = mpsc::channel(128);
                                    udp_sessions.lock().await.insert(sid, tx);
                                    let mut rep = [0u8; 7];
                                    rep[0] = 1;
                                    rep[1..5].copy_from_slice(&sid.to_be_bytes());
                                    if send.write_all(&rep).await.is_err() {
                                        udp_sessions.lock().await.remove(&sid);
                                        return;
                                    }
                                    let pkt_conn = Hy1ServerUdp {
                                        conn: conn_req,
                                        session_id: sid,
                                        next_msg_id: AtomicU16::new(1),
                                        rx,
                                    };
                                    if let Err(e) = disp.dispatch_udp(ctx, Box::new(pkt_conn)).await
                                    {
                                        RecordGeneral(
                                            Severity::Debug,
                                            None,
                                            "proxy/hysteria1",
                                            &format!("UDP session closed: {e}"),
                                        );
                                    }
                                    udp_sessions.lock().await.remove(&sid);
                                } else {
                                    let rep = [1u8, 0, 0, 0, 0, 0, 0];
                                    if send.write_all(&rep).await.is_err() {
                                        return;
                                    }
                                    let _ = disp
                                        .dispatch_tcp(ctx, Box::new(QuicBiStream { send, recv }))
                                        .await;
                                }
                            });
                        }
                        let _ = (ctrl_send, ctrl_recv);
                    });
                }
            });
        }
        Ok(())
    }
}

pub fn NewClient(
    cfg: &OutboundDetourConfig,
    _ctx: &ProxyBuildContext,
) -> Result<Arc<dyn OutboundHandler>> {
    let settings: Hysteria1ClientConfig = cfg.settings_as()?;
    let tls = effective_tls(settings.Tls.as_ref(), cfg.StreamSetting.as_ref());
    Ok(Arc::new(Outbound {
        tag: cfg.Tag.clone(),
        host: settings.Address,
        port: settings.Port,
        send_bps: settings.UpMbps.max(1) * MBPS_TO_BPS,
        recv_bps: settings.DownMbps.max(1) * MBPS_TO_BPS,
        auth: settings.Auth,
        obfs: settings.Obfs,
        tls,
        state: Mutex::new(None),
    }))
}

pub fn NewServer(
    cfg: &InboundDetourConfig,
    _ctx: &ProxyBuildContext,
) -> Result<Arc<dyn InboundHandler>> {
    let settings: Hysteria1ServerConfig = cfg.settings_as()?;
    let mut allowed = Vec::new();
    for u in settings.Users {
        allowed.push((
            u.Password,
            u.Name,
            if u.Level != 0 {
                u.Level
            } else {
                settings.UserLevel
            },
        ));
    }
    if !settings.Auth.is_empty() {
        allowed.push((settings.Auth, String::new(), settings.UserLevel));
    }
    let tls = effective_tls(settings.Tls.as_ref(), cfg.StreamSetting.as_ref());
    Ok(Arc::new(Inbound {
        cfg: cfg.clone(),
        send_bps: settings.UpMbps.max(10) * MBPS_TO_BPS,
        recv_bps: settings.DownMbps.max(10) * MBPS_TO_BPS,
        allowed_auths: Arc::new(allowed),
        obfs: settings.Obfs,
        tls,
        user_level: settings.UserLevel,
    }))
}
