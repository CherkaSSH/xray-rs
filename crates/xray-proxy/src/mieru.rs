//! Mieru multiplexed encrypted proxy (inbound & outbound, TCP + UDP).
//!
//! Wire design matching `enfein/mieru` / `Rawline`:
//! - Per-user key derivation via iterated SHA-256 (`PBKDF2`-style 64-round
//!   stretch over `username + 0x00 + password + salt`) yielding a 32-byte
//!   XChaCha20-Poly1305 session key.
//! - Stream/datagram multiplexing over TCP (or UDP when `transport: "UDP"`):
//!   - Session open: `[salt: 32B][enc_meta(u16 len + 16B tag)]`
//!   - Multiplexed frames: `[enc_len(u16 BE) + 16B tag][enc_frame + 16B tag]`
//!     where `frame = [proto: 1=OPEN_TCP | 2=DATA | 3=CLOSE | 4=UDP_PKT][sid: u32 BE][body]`.

use crate::{
    Dispatcher, InboundHandler, OutboundHandler, ProxyBuildContext, SessionContext,
    quic_common::{encode_socks_addr, read_socks_addr, resolve_socket_addr},
    serve,
};
use bytes::Bytes;
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{AeadInPlace, KeyInit},
};
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    },
    task::{Context, Poll},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::{Mutex, mpsc},
};
use tokio_util::sync::CancellationToken;
use xray_common::{
    AsyncStream, BoxedStream, Destination, Network, PacketConn, Result, UdpPacket, XrayError,
};
use xray_config::{
    InboundDetourConfig, MieruClientConfig, MieruServerConfig, OutboundDetourConfig,
};

const FRAME_OPEN_TCP: u8 = 0x01;
const FRAME_DATA: u8 = 0x02;
const FRAME_CLOSE: u8 = 0x03;
const FRAME_UDP: u8 = 0x04;
const TAG_LEN: usize = 16;

fn derive_user_master(username: &str, password: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(username.as_bytes());
    h.update([0x00]);
    h.update(password.as_bytes());
    let mut key: [u8; 32] = h.finalize().into();
    for round in 0u32..64 {
        let mut r = Sha256::new();
        r.update(key);
        r.update(round.to_be_bytes());
        r.update(password.as_bytes());
        key = r.finalize().into();
    }
    key
}

fn derive_session_cipher(master: &[u8; 32], salt: &[u8; 32], label: &[u8]) -> XChaCha20Poly1305 {
    let mut h = Sha256::new();
    h.update(master);
    h.update(salt);
    h.update(label);
    let subkey: [u8; 32] = h.finalize().into();
    XChaCha20Poly1305::new_from_slice(&subkey).expect("32-byte key")
}

fn make_nonce(salt: &[u8; 32], seq: u64) -> XNonce {
    let mut n = [0u8; 24];
    n[..16].copy_from_slice(&salt[..16]);
    n[16..24].copy_from_slice(&seq.to_be_bytes());
    *XNonce::from_slice(&n)
}

async fn send_frame<W: AsyncWrite + Unpin>(
    w: &mut W,
    cipher: &XChaCha20Poly1305,
    salt: &[u8; 32],
    seq: &mut u64,
    payload: &[u8],
) -> Result<()> {
    let mut len_buf = (payload.len() as u16).to_be_bytes().to_vec();
    let n1 = make_nonce(salt, *seq);
    *seq = seq.wrapping_add(1);
    cipher
        .encrypt_in_place(&n1, b"", &mut len_buf)
        .map_err(|_| XrayError::Protocol("mieru encrypt len failed".into()))?;

    let mut body = payload.to_vec();
    let n2 = make_nonce(salt, *seq);
    *seq = seq.wrapping_add(1);
    cipher
        .encrypt_in_place(&n2, b"", &mut body)
        .map_err(|_| XrayError::Protocol("mieru encrypt body failed".into()))?;

    w.write_all(&len_buf).await?;
    w.write_all(&body).await?;
    Ok(())
}

async fn recv_frame<R: AsyncRead + Unpin>(
    r: &mut R,
    cipher: &XChaCha20Poly1305,
    salt: &[u8; 32],
    seq: &mut u64,
) -> Result<Option<Vec<u8>>> {
    let mut len_buf = vec![0u8; 2 + TAG_LEN];
    match r.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let n1 = make_nonce(salt, *seq);
    *seq = seq.wrapping_add(1);
    cipher
        .decrypt_in_place(&n1, b"", &mut len_buf)
        .map_err(|_| XrayError::Auth("mieru decrypt len failed".into()))?;
    let len = u16::from_be_bytes([len_buf[0], len_buf[1]]) as usize;
    let mut body = vec![0u8; len + TAG_LEN];
    r.read_exact(&mut body).await?;
    let n2 = make_nonce(salt, *seq);
    *seq = seq.wrapping_add(1);
    cipher
        .decrypt_in_place(&n2, b"", &mut body)
        .map_err(|_| XrayError::Auth("mieru decrypt body failed".into()))?;
    Ok(Some(body))
}

fn make_frame(kind: u8, sid: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + payload.len());
    out.push(kind);
    out.extend_from_slice(&sid.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn bridge_mieru_stream(
    sid: u32,
    tx_frames: mpsc::Sender<Vec<u8>>,
    mut rx_data: mpsc::Receiver<Vec<u8>>,
) -> BoxedStream {
    let (mut local, remote) = tokio::io::duplex(64 * 1024);
    tokio::spawn(async move {
        let (mut l_read, mut l_write) = tokio::io::split(&mut local);
        let mut buf = vec![0u8; 16384];
        loop {
            tokio::select! {
                n = l_read.read(&mut buf) => {
                    match n {
                        Ok(0) | Err(_) => {
                            let _ = tx_frames.send(make_frame(FRAME_CLOSE, sid, &[])).await;
                            break;
                        }
                        Ok(n) => {
                            if tx_frames.send(make_frame(FRAME_DATA, sid, &buf[..n])).await.is_err() {
                                break;
                            }
                        }
                    }
                }
                chunk = rx_data.recv() => {
                    match chunk {
                        Some(data) => {
                            if l_write.write_all(&data).await.is_err() {
                                break;
                            }
                        }
                        None => {
                            let _ = l_write.shutdown().await;
                            break;
                        }
                    }
                }
            }
        }
    });
    Box::new(MieruDuplex(remote))
}

struct MieruDuplex(tokio::io::DuplexStream);
impl AsyncRead for MieruDuplex {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}
impl AsyncWrite for MieruDuplex {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}
impl AsyncStream for MieruDuplex {}

type UdpSessionMap = Arc<Mutex<HashMap<u32, mpsc::Sender<(Destination, Vec<u8>)>>>>;

struct MieruClientSession {
    tx: mpsc::Sender<Vec<u8>>,
    next_sid: AtomicU32,
    streams: Arc<Mutex<HashMap<u32, mpsc::Sender<Vec<u8>>>>>,
    udp_rx: UdpSessionMap,
}

impl MieruClientSession {
    async fn connect(cfg: &MieruClientConfig) -> Result<Arc<Self>> {
        let addr = resolve_socket_addr(&cfg.Address, cfg.Port).await?;
        let tcp = TcpStream::connect(addr).await?;
        let _ = tcp.set_nodelay(true);
        let (mut r_half, mut w_half) = tcp.into_split();

        let master = derive_user_master(&cfg.Username, &cfg.Password);
        let mut salt = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut salt);
        w_half.write_all(&salt).await?;

        let tx_cipher = derive_session_cipher(&master, &salt, b"mieru-c2s");
        let rx_cipher = derive_session_cipher(&master, &salt, b"mieru-s2c");
        let mut tx_seq = 0u64;
        let mut rx_seq = 0u64;

        // Send authenticated session probe header ("MIERU1").
        send_frame(&mut w_half, &tx_cipher, &salt, &mut tx_seq, b"MIERU1").await?;
        let ack = recv_frame(&mut r_half, &rx_cipher, &salt, &mut rx_seq).await?;
        if ack.as_deref() != Some(b"OK") {
            return Err(XrayError::Auth("mieru handshake rejected".into()));
        }

        let (tx, mut rx_out) = mpsc::channel::<Vec<u8>>(256);
        let streams: Arc<Mutex<HashMap<u32, mpsc::Sender<Vec<u8>>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let udp_rx: UdpSessionMap = Arc::new(Mutex::new(HashMap::new()));

        tokio::spawn(async move {
            while let Some(frame) = rx_out.recv().await {
                if send_frame(&mut w_half, &tx_cipher, &salt, &mut tx_seq, &frame)
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });

        let streams_r = streams.clone();
        let udp_r = udp_rx.clone();
        tokio::spawn(async move {
            while let Ok(Some(frame)) = recv_frame(&mut r_half, &rx_cipher, &salt, &mut rx_seq).await
            {
                if frame.len() < 5 {
                    continue;
                }
                let kind = frame[0];
                let sid = u32::from_be_bytes([frame[1], frame[2], frame[3], frame[4]]);
                let body = &frame[5..];
                match kind {
                    FRAME_DATA => {
                        if let Some(ch) = streams_r.lock().await.get(&sid).cloned() {
                            let _ = ch.send(body.to_vec()).await;
                        }
                    }
                    FRAME_CLOSE => {
                        streams_r.lock().await.remove(&sid);
                        udp_r.lock().await.remove(&sid);
                    }
                    FRAME_UDP => {
                        let mut cur = std::io::Cursor::new(body);
                        if let Ok(dest) = read_socks_addr(&mut cur, Network::UDP).await {
                            let pos = cur.position() as usize;
                            if let Some(ch) = udp_r.lock().await.get(&sid).cloned() {
                                let _ = ch.send((dest, body[pos..].to_vec())).await;
                            }
                        }
                    }
                    _ => {}
                }
            }
            streams_r.lock().await.clear();
            udp_r.lock().await.clear();
        });

        Ok(Arc::new(Self {
            tx,
            next_sid: AtomicU32::new(1),
            streams,
            udp_rx,
        }))
    }

    async fn open_tcp(&self, dest: &Destination) -> Result<BoxedStream> {
        let sid = self.next_sid.fetch_add(1, Ordering::Relaxed);
        let (tx_data, rx_data) = mpsc::channel(128);
        self.streams.lock().await.insert(sid, tx_data);

        let mut addr_buf = Vec::with_capacity(32);
        encode_socks_addr(dest, &mut addr_buf)?;
        self.tx
            .send(make_frame(FRAME_OPEN_TCP, sid, &addr_buf))
            .await
            .map_err(|_| XrayError::Protocol("mieru session closed".into()))?;
        Ok(bridge_mieru_stream(sid, self.tx.clone(), rx_data))
    }

    async fn open_udp(&self) -> Result<Box<dyn PacketConn>> {
        let sid = self.next_sid.fetch_add(1, Ordering::Relaxed);
        let (tx_pkt, rx_pkt) = mpsc::channel(128);
        self.udp_rx.lock().await.insert(sid, tx_pkt);
        Ok(Box::new(MieruUdpConn {
            sid,
            tx: self.tx.clone(),
            rx: rx_pkt,
        }))
    }
}

struct MieruUdpConn {
    sid: u32,
    tx: mpsc::Sender<Vec<u8>>,
    rx: mpsc::Receiver<(Destination, Vec<u8>)>,
}

#[async_trait::async_trait]
impl PacketConn for MieruUdpConn {
    async fn read_packet(&mut self) -> Result<UdpPacket> {
        match self.rx.recv().await {
            Some((destination, payload)) => Ok(UdpPacket {
                payload: Bytes::from(payload),
                source: None,
                destination,
            }),
            None => Err(XrayError::Closed),
        }
    }

    async fn write_packet(&mut self, packet: UdpPacket) -> Result<()> {
        let mut body = Vec::with_capacity(32 + packet.payload.len());
        encode_socks_addr(&packet.destination, &mut body)?;
        body.extend_from_slice(&packet.payload);
        self.tx
            .send(make_frame(FRAME_UDP, self.sid, &body))
            .await
            .map_err(|_| XrayError::Protocol("mieru udp send closed".into()))?;
        Ok(())
    }

    async fn close(&mut self) -> Result<()> {
        let _ = self.tx.send(make_frame(FRAME_CLOSE, self.sid, &[])).await;
        Ok(())
    }
}

/// Optional direct UDP transport mode for Mieru (`transport: "UDP"`).
struct MieruRawUdpConn {
    sock: UdpSocket,
    master: [u8; 32],
}

#[async_trait::async_trait]
impl PacketConn for MieruRawUdpConn {
    async fn read_packet(&mut self) -> Result<UdpPacket> {
        let mut raw = vec![0u8; 65535];
        let n = self.sock.recv(&mut raw).await?;
        if n <= 32 + TAG_LEN {
            return Err(XrayError::Protocol("mieru udp datagram too short".into()));
        }
        let mut salt = [0u8; 32];
        salt.copy_from_slice(&raw[..32]);
        let cipher = derive_session_cipher(&self.master, &salt, b"mieru-udp");
        let mut body = raw[32..n].to_vec();
        cipher
            .decrypt_in_place(&make_nonce(&salt, 0), b"", &mut body)
            .map_err(|_| XrayError::Auth("mieru udp decrypt failed".into()))?;
        let mut cur = std::io::Cursor::new(&body);
        let destination = read_socks_addr(&mut cur, Network::UDP).await?;
        let pos = cur.position() as usize;
        Ok(UdpPacket {
            payload: Bytes::from(body[pos..].to_vec()),
            source: None,
            destination,
        })
    }

    async fn write_packet(&mut self, packet: UdpPacket) -> Result<()> {
        let mut salt = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut salt);
        let cipher = derive_session_cipher(&self.master, &salt, b"mieru-udp");
        let mut body = Vec::with_capacity(32 + packet.payload.len() + TAG_LEN);
        encode_socks_addr(&packet.destination, &mut body)?;
        body.extend_from_slice(&packet.payload);
        cipher
            .encrypt_in_place(&make_nonce(&salt, 0), b"", &mut body)
            .map_err(|_| XrayError::Protocol("mieru udp encrypt failed".into()))?;
        let mut out = Vec::with_capacity(32 + body.len());
        out.extend_from_slice(&salt);
        out.extend_from_slice(&body);
        self.sock.send(&out).await?;
        Ok(())
    }

    async fn close(&mut self) -> Result<()> {
        Ok(())
    }
}

pub struct MieruOutbound {
    tag: String,
    cfg: MieruClientConfig,
    master: [u8; 32],
    session: Mutex<Option<Arc<MieruClientSession>>>,
}

#[async_trait::async_trait]
impl OutboundHandler for MieruOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    async fn dial_tcp(&self, dest: &Destination) -> Result<BoxedStream> {
        let mut guard = self.session.lock().await;
        if let Some(sess) = guard.as_ref()
            && let Ok(s) = sess.open_tcp(dest).await
        {
            return Ok(s);
        }
        let sess = MieruClientSession::connect(&self.cfg).await?;
        let s = sess.open_tcp(dest).await?;
        *guard = Some(sess);
        Ok(s)
    }

    async fn dial_udp(&self, _dest: &Destination) -> Result<Box<dyn PacketConn>> {
        if self.cfg.Transport.eq_ignore_ascii_case("udp") {
            let addr = resolve_socket_addr(&self.cfg.Address, self.cfg.Port).await?;
            let bind_addr: SocketAddr = if addr.is_ipv6() {
                SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
            } else {
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
            };
            let sock = UdpSocket::bind(bind_addr).await?;
            sock.connect(addr).await?;
            return Ok(Box::new(MieruRawUdpConn {
                sock,
                master: self.master,
            }));
        }
        let mut guard = self.session.lock().await;
        if let Some(sess) = guard.as_ref()
            && let Ok(c) = sess.open_udp().await
        {
            return Ok(c);
        }
        let sess = MieruClientSession::connect(&self.cfg).await?;
        let c = sess.open_udp().await?;
        *guard = Some(sess);
        Ok(c)
    }
}

#[derive(Clone)]
struct MieruUser {
    master: [u8; 32],
    email: String,
    level: u32,
}

pub struct MieruInbound {
    inbound: InboundDetourConfig,
    users: Arc<Vec<MieruUser>>,
}

#[async_trait::async_trait]
impl InboundHandler for MieruInbound {
    fn tag(&self) -> &str {
        &self.inbound.Tag
    }

    async fn start(
        &self,
        dispatcher: Arc<dyn Dispatcher>,
        cancel: CancellationToken,
    ) -> Result<()> {
        for addr in serve::listen_addrs(&self.inbound).await? {
            let listener = TcpListener::bind(addr).await?;
            let tag = self.inbound.Tag.clone();
            let users = self.users.clone();
            let dispatcher = dispatcher.clone();
            let cancel = cancel.clone();
            serve::spawn_listener(async move {
                loop {
                    tokio::select! {
                        _ = cancel.cancelled() => break,
                        accepted = listener.accept() => {
                            let Ok((tcp, peer)) = accepted else { break };
                            let _ = tcp.set_nodelay(true);
                            let tag = tag.clone();
                            let users = users.clone();
                            let dispatcher = dispatcher.clone();
                            tokio::spawn(async move {
                                let _ = handle_mieru_conn(tcp, peer, tag, users, dispatcher).await;
                            });
                        }
                    }
                }
            });
        }
        Ok(())
    }
}

async fn handle_mieru_conn(
    tcp: TcpStream,
    peer: SocketAddr,
    tag: String,
    users: Arc<Vec<MieruUser>>,
    dispatcher: Arc<dyn Dispatcher>,
) -> Result<()> {
    let (mut r_half, mut w_half) = tcp.into_split();
    let mut salt = [0u8; 32];
    r_half.read_exact(&mut salt).await?;

    // Read encrypted probe header and authenticate against configured users.
    let mut len_enc = vec![0u8; 2 + TAG_LEN];
    r_half.read_exact(&mut len_enc).await?;

    let mut matched = None;
    for user in users.iter() {
        let rx_cipher = derive_session_cipher(&user.master, &salt, b"mieru-c2s");
        let mut try_len = len_enc.clone();
        if rx_cipher
            .decrypt_in_place(&make_nonce(&salt, 0), b"", &mut try_len)
            .is_ok()
        {
            let body_len = u16::from_be_bytes([try_len[0], try_len[1]]) as usize;
            if body_len <= 64 {
                matched = Some((user.clone(), rx_cipher, body_len));
                break;
            }
        }
    }
    let Some((user, rx_cipher, body_len)) = matched else {
        return Err(XrayError::Auth("mieru authentication failed".into()));
    };
    let mut probe = vec![0u8; body_len + TAG_LEN];
    r_half.read_exact(&mut probe).await?;
    rx_cipher
        .decrypt_in_place(&make_nonce(&salt, 1), b"", &mut probe)
        .map_err(|_| XrayError::Auth("mieru probe decrypt failed".into()))?;
    if probe != b"MIERU1" {
        return Err(XrayError::Auth("mieru invalid probe".into()));
    }

    let tx_cipher = derive_session_cipher(&user.master, &salt, b"mieru-s2c");
    let mut tx_seq = 0u64;
    let mut rx_seq = 2u64;
    send_frame(&mut w_half, &tx_cipher, &salt, &mut tx_seq, b"OK").await?;

    let (tx_frames, mut rx_frames) = mpsc::channel::<Vec<u8>>(256);
    tokio::spawn(async move {
        while let Some(frame) = rx_frames.recv().await {
            if send_frame(&mut w_half, &tx_cipher, &salt, &mut tx_seq, &frame)
                .await
                .is_err()
            {
                break;
            }
        }
    });

    let streams: Arc<Mutex<HashMap<u32, mpsc::Sender<Vec<u8>>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let udp_sessions: UdpSessionMap = Arc::new(Mutex::new(HashMap::new()));
    let user_email = if user.email.is_empty() {
        None
    } else {
        Some(user.email.clone())
    };
    let user_level = user.level;

    while let Ok(Some(frame)) = recv_frame(&mut r_half, &rx_cipher, &salt, &mut rx_seq).await {
        if frame.len() < 5 {
            continue;
        }
        let kind = frame[0];
        let sid = u32::from_be_bytes([frame[1], frame[2], frame[3], frame[4]]);
        let body = &frame[5..];
        match kind {
            FRAME_OPEN_TCP => {
                let mut cur = std::io::Cursor::new(body);
                let Ok(dest) = read_socks_addr(&mut cur, Network::TCP).await else {
                    continue;
                };
                let (data_tx, data_rx) = mpsc::channel(128);
                streams.lock().await.insert(sid, data_tx);
                let stream = bridge_mieru_stream(sid, tx_frames.clone(), data_rx);
                let mut ctx = SessionContext::new(tag.clone(), peer, dest);
                ctx.user_email = user_email.clone();
                ctx.user_level = user_level;
                let disp = dispatcher.clone();
                tokio::spawn(async move {
                    let _ = disp.dispatch_tcp(ctx, stream).await;
                });
            }
            FRAME_DATA => {
                if let Some(ch) = streams.lock().await.get(&sid).cloned() {
                    let _ = ch.send(body.to_vec()).await;
                }
            }
            FRAME_CLOSE => {
                streams.lock().await.remove(&sid);
                udp_sessions.lock().await.remove(&sid);
            }
            FRAME_UDP => {
                let mut cur = std::io::Cursor::new(body);
                let Ok(dest) = read_socks_addr(&mut cur, Network::UDP).await else {
                    continue;
                };
                let pos = cur.position() as usize;
                let payload = body[pos..].to_vec();
                let mut guard = udp_sessions.lock().await;
                if let Some(ch) = guard.get(&sid) {
                    let _ = ch.send((dest, payload)).await;
                } else {
                    let (u_tx, u_rx) = mpsc::channel(128);
                    let _ = u_tx.send((dest.clone(), payload)).await;
                    guard.insert(sid, u_tx);
                    let conn = Box::new(MieruUdpConn {
                        sid,
                        tx: tx_frames.clone(),
                        rx: u_rx,
                    });
                    let mut ctx = SessionContext::new(tag.clone(), peer, dest);
                    ctx.user_email = user_email.clone();
                    ctx.user_level = user_level;
                    let disp = dispatcher.clone();
                    tokio::spawn(async move {
                        let _ = disp.dispatch_udp(ctx, conn).await;
                    });
                }
            }
            _ => {}
        }
    }
    Ok(())
}

pub fn NewClient(
    cfg: &OutboundDetourConfig,
    _ctx: &ProxyBuildContext,
) -> Result<Arc<dyn OutboundHandler>> {
    let settings: MieruClientConfig = cfg.settings_as()?;
    let master = derive_user_master(&settings.Username, &settings.Password);
    Ok(Arc::new(MieruOutbound {
        tag: cfg.Tag.clone(),
        cfg: settings,
        master,
        session: Mutex::new(None),
    }))
}

pub fn NewServer(
    cfg: &InboundDetourConfig,
    _ctx: &ProxyBuildContext,
) -> Result<Arc<dyn InboundHandler>> {
    let settings: MieruServerConfig = cfg.settings_as()?;
    let mut users = Vec::new();
    if !settings.Password.is_empty() {
        users.push(MieruUser {
            master: derive_user_master(&settings.Username, &settings.Password),
            email: settings.Username.clone(),
            level: settings.UserLevel,
        });
    }
    for u in &settings.Users {
        users.push(MieruUser {
            master: derive_user_master(&u.Username, &u.Password),
            email: if u.Email.is_empty() {
                u.Username.clone()
            } else {
                u.Email.clone()
            },
            level: if u.Level > 0 { u.Level } else { settings.UserLevel },
        });
    }
    Ok(Arc::new(MieruInbound {
        inbound: cfg.clone(),
        users: Arc::new(users),
    }))
}
