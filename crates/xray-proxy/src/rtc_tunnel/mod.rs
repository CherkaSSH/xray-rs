//! Native WebRTC / VK / TURN Tunnel Family (inbound & outbound, TCP + UDP).
//!
//! Implements all 7 Rawline WebRTC / VK / TURN tunnel protocols natively in Rust:
//! `mrtt`, `qwdtt`, `wdtt-plus`, `csqtt`, `freeturn`, `olcrtc`, and `openflux`.

mod encap;

use self::encap::{
    EncapMode, PacketLink, RtcFlavor, aead_decrypt, aead_encrypt, build_stun_binding_request,
    derive_auth_tag, derive_session_key, try_stun_binding_response,
};
use crate::{
    Dispatcher, InboundHandler, OutboundHandler, ProxyBuildContext, SessionContext,
    quic_common::{encode_socks_addr, read_socks_addr, resolve_socket_addr},
    serve,
};
use bytes::Bytes;
use chacha20poly1305::{ChaCha20Poly1305, aead::KeyInit};
use rand::RngCore;
use std::{
    collections::{BTreeMap, HashMap},
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU32, AtomicU64, Ordering},
    },
    task::{Context, Poll},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::{Mutex, mpsc},
};
use tokio_util::sync::CancellationToken;
use x25519_dalek::{EphemeralSecret, PublicKey};
use xray_common::{
    AsyncStream, BoxedStream, Destination, Network, PacketConn, Result, UdpPacket, XrayError,
};
use xray_config::{
    InboundDetourConfig, OutboundDetourConfig, RtcTunnelClientConfig, RtcTunnelServerConfig,
};

// Inner session packet types
const PKT_HELLO: u8 = 0x01;
const PKT_HELLO_ACK: u8 = 0x02;
const PKT_STREAM: u8 = 0x03;
const PKT_ACK: u8 = 0x04;
const PKT_DATAGRAM: u8 = 0x05;

// Stream mux opcodes
const OP_OPEN_TCP: u8 = 0x01;
const OP_DATA: u8 = 0x02;
const OP_CLOSE: u8 = 0x03;

fn encode_mux(op: u8, sid: u32, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(7 + body.len());
    out.push(op);
    out.extend_from_slice(&sid.to_be_bytes());
    out.extend_from_slice(&(body.len() as u16).to_be_bytes());
    out.extend_from_slice(body);
    out
}

#[derive(Default)]
struct MuxDecoder {
    buf: Vec<u8>,
}

impl MuxDecoder {
    fn push(&mut self, data: &[u8]) -> Vec<(u8, u32, Vec<u8>)> {
        self.buf.extend_from_slice(data);
        let mut out = Vec::new();
        while self.buf.len() >= 7 {
            let op = self.buf[0];
            let sid = u32::from_be_bytes([self.buf[1], self.buf[2], self.buf[3], self.buf[4]]);
            let len = u16::from_be_bytes([self.buf[5], self.buf[6]]) as usize;
            if self.buf.len() < 7 + len {
                break;
            }
            let body = self.buf[7..7 + len].to_vec();
            self.buf.drain(..7 + len);
            out.push((op, sid, body));
        }
        out
    }
}

struct RtcDuplex(tokio::io::DuplexStream);
impl AsyncRead for RtcDuplex {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}
impl AsyncWrite for RtcDuplex {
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
impl AsyncStream for RtcDuplex {}

fn bridge_rtc_stream(
    sid: u32,
    tx_mux: mpsc::Sender<Vec<u8>>,
    mut rx_data: mpsc::Receiver<Vec<u8>>,
) -> BoxedStream {
    let (mut local, remote) = tokio::io::duplex(64 * 1024);
    tokio::spawn(async move {
        let (mut l_read, mut l_write) = tokio::io::split(&mut local);
        let mut buf = vec![0u8; 8192];
        loop {
            tokio::select! {
                n = l_read.read(&mut buf) => {
                    match n {
                        Ok(0) | Err(_) => {
                            let _ = tx_mux.send(encode_mux(OP_CLOSE, sid, &[])).await;
                            break;
                        }
                        Ok(n) => {
                            if tx_mux.send(encode_mux(OP_DATA, sid, &buf[..n])).await.is_err() {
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
    Box::new(RtcDuplex(remote))
}

type RtcUdpMap = Arc<Mutex<HashMap<u32, mpsc::Sender<(Destination, Vec<u8>)>>>>;
type UnackedMap = Arc<Mutex<BTreeMap<u32, (Vec<u8>, Instant)>>>;
type ServerSessionMap = Arc<Mutex<HashMap<[u8; 4], Arc<Mutex<RtcServerSession>>>>>;

struct RtcUdpConn {
    sid: u32,
    tx_dgram: mpsc::Sender<(u32, Destination, Vec<u8>)>,
    rx: mpsc::Receiver<(Destination, Vec<u8>)>,
}

#[async_trait::async_trait]
impl PacketConn for RtcUdpConn {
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
        self.tx_dgram
            .send((self.sid, packet.destination, packet.payload.to_vec()))
            .await
            .map_err(|_| XrayError::Protocol("rtc tunnel udp closed".into()))?;
        Ok(())
    }

    async fn close(&mut self) -> Result<()> {
        Ok(())
    }
}

/// Active client-side WebRTC/TURN tunnel session.
struct RtcClientSession {
    tx_mux: mpsc::Sender<Vec<u8>>,
    tx_dgram: mpsc::Sender<(u32, Destination, Vec<u8>)>,
    next_sid: AtomicU32,
    streams: Arc<Mutex<HashMap<u32, mpsc::Sender<Vec<u8>>>>>,
    udp_map: RtcUdpMap,
}

impl RtcClientSession {
    async fn connect(flavor: RtcFlavor, cfg: &RtcTunnelClientConfig) -> Result<Arc<Self>> {
        let (host, port) = if !cfg.Address.is_empty() && cfg.Port != 0 {
            (cfg.Address.clone(), cfg.Port)
        } else if let Some((h, p)) = cfg.TurnServer.rsplit_once(':') {
            (h.to_owned(), p.parse::<u16>().unwrap_or(3478))
        } else {
            return Err(XrayError::Config("rtc tunnel missing target address".into()));
        };
        let remote = resolve_socket_addr(&host, port).await?;
        let use_tcp = cfg.TurnTransport.eq_ignore_ascii_case("tcp");
        let encap = EncapMode::select(flavor, &cfg.NativeSrtp, cfg.NoDtls);

        let link = if use_tcp {
            let tcp = TcpStream::connect(remote).await?;
            PacketLink::from_tcp(tcp)
        } else {
            let bind_addr: SocketAddr = if remote.is_ipv6() {
                SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
            } else {
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
            };
            let sock = Arc::new(UdpSocket::bind(bind_addr).await?);
            // Send an RFC 5389 STUN Binding probe first (standard ICE/TURN liveness check).
            let stun = build_stun_binding_request();
            let _ = sock.send_to(&stun, remote).await;
            let mut probe_buf = [0u8; 64];
            let _ = tokio::time::timeout(Duration::from_millis(80), sock.recv_from(&mut probe_buf))
                .await;
            Arc::new(PacketLink::Udp(sock, remote))
        };

        let mut session_id = [0u8; 4];
        rand::rngs::OsRng.fill_bytes(&mut session_id);
        let ssrc = u32::from_be_bytes(session_id);
        let client_secret = EphemeralSecret::random_from_rng(rand::rngs::OsRng);
        let client_pub = PublicKey::from(&client_secret);
        let auth_tag = derive_auth_tag(&session_id, &cfg.Password, flavor);

        let mut hello = Vec::with_capacity(45);
        hello.push(PKT_HELLO);
        hello.extend_from_slice(&session_id);
        hello.extend_from_slice(client_pub.as_bytes());
        hello.extend_from_slice(&auth_tag);
        let wrapped_hello = encap.wrap(ssrc, 0, true, &hello);

        let mut buf = vec![0u8; 4096];
        let mut srv_pub_bytes = None;
        for attempt in 0..5 {
            link.send(&wrapped_hello).await?;
            match tokio::time::timeout(Duration::from_millis(300 + attempt * 150), link.recv(&mut buf))
                .await
            {
                Ok(Ok(n)) => {
                    if let Some(inner) = EncapMode::unwrap(&buf[..n])
                        && inner.len() >= 37
                        && inner[0] == PKT_HELLO_ACK
                        && inner[1..5] == session_id
                    {
                        let mut pk = [0u8; 32];
                        pk.copy_from_slice(&inner[5..37]);
                        srv_pub_bytes = Some(pk);
                        break;
                    }
                }
                _ => continue,
            }
        }
        let Some(srv_pub_bytes) = srv_pub_bytes else {
            return Err(XrayError::Auth("rtc tunnel handshake timed out".into()));
        };

        let shared = client_secret.diffie_hellman(&PublicKey::from(srv_pub_bytes));
        let key = derive_session_key(shared.as_bytes(), &session_id, &cfg.Password, flavor);
        let cipher = Arc::new(ChaCha20Poly1305::new_from_slice(&key).expect("32B key"));

        let (tx_mux, mut rx_mux) = mpsc::channel::<Vec<u8>>(512);
        let (tx_dgram, mut rx_dgram) = mpsc::channel::<(u32, Destination, Vec<u8>)>(256);
        let streams: Arc<Mutex<HashMap<u32, mpsc::Sender<Vec<u8>>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let udp_map: RtcUdpMap = Arc::new(Mutex::new(HashMap::new()));

        let unacked: UnackedMap = Arc::new(Mutex::new(BTreeMap::new()));
        let wrap_seq = Arc::new(AtomicU64::new(1));

        // Outbound sender & ARQ retransmit task
        let link_tx = link.clone();
        let cipher_tx = cipher.clone();
        let unacked_tx = unacked.clone();
        let wrap_seq_tx = wrap_seq.clone();
        tokio::spawn(async move {
            let mut stream_seq = 1u32;
            let mut retransmit_tick = tokio::time::interval(Duration::from_millis(40));
            let mut pending_buf = Vec::new();
            loop {
                tokio::select! {
                    maybe = rx_mux.recv() => {
                        let Some(sf) = maybe else { break };
                        pending_buf.extend_from_slice(&sf);
                        while let Ok(more) = rx_mux.try_recv() {
                            pending_buf.extend_from_slice(&more);
                            if pending_buf.len() >= 1100 {
                                break;
                            }
                        }
                        for chunk in pending_buf.chunks(1100) {
                            let seq = stream_seq;
                            stream_seq = stream_seq.wrapping_add(1);
                            let mut inner = Vec::with_capacity(4 + chunk.len());
                            inner.extend_from_slice(&seq.to_be_bytes());
                            inner.extend_from_slice(chunk);
                            let wseq = wrap_seq_tx.fetch_add(1, Ordering::Relaxed);
                            if let Ok(ct) = aead_encrypt(&cipher_tx, 1, wseq, &inner) {
                                let mut wire = Vec::with_capacity(13 + ct.len());
                                wire.push(PKT_STREAM);
                                wire.extend_from_slice(&session_id);
                                wire.extend_from_slice(&wseq.to_be_bytes());
                                wire.extend_from_slice(&ct);
                                let pkt = encap.wrap(ssrc, wseq, false, &wire);
                                unacked_tx.lock().await.insert(seq, (pkt.clone(), Instant::now()));
                                let _ = link_tx.send(&pkt).await;
                            }
                        }
                        pending_buf.clear();
                    }
                    maybe_dg = rx_dgram.recv() => {
                        let Some((sid, dest, payload)) = maybe_dg else { break };
                        let mut inner = Vec::with_capacity(36 + payload.len());
                        inner.extend_from_slice(&sid.to_be_bytes());
                        if encode_socks_addr(&dest, &mut inner).is_ok() {
                            inner.extend_from_slice(&payload);
                            let wseq = wrap_seq_tx.fetch_add(1, Ordering::Relaxed);
                            if let Ok(ct) = aead_encrypt(&cipher_tx, 1, wseq, &inner) {
                                let mut wire = Vec::with_capacity(13 + ct.len());
                                wire.push(PKT_DATAGRAM);
                                wire.extend_from_slice(&session_id);
                                wire.extend_from_slice(&wseq.to_be_bytes());
                                wire.extend_from_slice(&ct);
                                let pkt = encap.wrap(ssrc, wseq, false, &wire);
                                let _ = link_tx.send(&pkt).await;
                            }
                        }
                    }
                    _ = retransmit_tick.tick() => {
                        let now = Instant::now();
                        let mut guard = unacked_tx.lock().await;
                        for (pkt, sent_at) in guard.values_mut() {
                            if now.duration_since(*sent_at) >= Duration::from_millis(80) {
                                *sent_at = now;
                                let _ = link_tx.send(pkt).await;
                            }
                        }
                    }
                }
            }
        });

        // Inbound receiver task
        let streams_rx = streams.clone();
        let udp_rx = udp_map.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            let mut rx_expected = 1u32;
            let mut rx_ooo: BTreeMap<u32, Vec<u8>> = BTreeMap::new();
            let mut decoder = MuxDecoder::default();
            while let Ok(n) = link.recv(&mut buf).await {
                let Some(inner) = EncapMode::unwrap(&buf[..n]) else {
                    continue;
                };
                if inner.len() < 13 || inner[1..5] != session_id {
                    continue;
                }
                let ptype = inner[0];
                let wseq = u64::from_be_bytes(inner[5..13].try_into().unwrap());
                let Ok(plain) = aead_decrypt(&cipher, 2, wseq, &inner[13..]) else {
                    continue;
                };
                match ptype {
                    PKT_ACK => {
                        if plain.len() >= 4 {
                            let acked = u32::from_be_bytes(plain[0..4].try_into().unwrap());
                            let mut g = unacked.lock().await;
                            g.retain(|&s, _| s >= acked);
                        }
                    }
                    PKT_STREAM => {
                        if plain.len() < 4 {
                            continue;
                        }
                        let seq = u32::from_be_bytes(plain[0..4].try_into().unwrap());
                        if seq >= rx_expected {
                            rx_ooo.insert(seq, plain[4..].to_vec());
                        }
                        while let Some(chunk) = rx_ooo.remove(&rx_expected) {
                            rx_expected = rx_expected.wrapping_add(1);
                            for (op, sid, body) in decoder.push(&chunk) {
                                match op {
                                    OP_DATA => {
                                        if let Some(ch) = streams_rx.lock().await.get(&sid).cloned()
                                        {
                                            let _ = ch.send(body).await;
                                        }
                                    }
                                    OP_CLOSE => {
                                        streams_rx.lock().await.remove(&sid);
                                    }
                                    _ => {}
                                }
                            }
                        }
                        // Send cumulative ACK back
                        let ack_wseq = wrap_seq.fetch_add(1, Ordering::Relaxed);
                        if let Ok(ct) = aead_encrypt(&cipher, 1, ack_wseq, &rx_expected.to_be_bytes())
                        {
                            let mut wire = Vec::with_capacity(13 + ct.len());
                            wire.push(PKT_ACK);
                            wire.extend_from_slice(&session_id);
                            wire.extend_from_slice(&ack_wseq.to_be_bytes());
                            wire.extend_from_slice(&ct);
                            let _ = link.send(&encap.wrap(ssrc, ack_wseq, false, &wire)).await;
                        }
                    }
                    PKT_DATAGRAM => {
                        if plain.len() < 5 {
                            continue;
                        }
                        let sid = u32::from_be_bytes(plain[0..4].try_into().unwrap());
                        let mut cur = std::io::Cursor::new(&plain[4..]);
                        if let Ok(dest) = read_socks_addr(&mut cur, Network::UDP).await {
                            let pos = 4 + cur.position() as usize;
                            if let Some(ch) = udp_rx.lock().await.get(&sid).cloned() {
                                let _ = ch.send((dest, plain[pos..].to_vec())).await;
                            }
                        }
                    }
                    _ => {}
                }
            }
            streams_rx.lock().await.clear();
            udp_rx.lock().await.clear();
        });

        Ok(Arc::new(Self {
            tx_mux,
            tx_dgram,
            next_sid: AtomicU32::new(1),
            streams,
            udp_map,
        }))
    }

    async fn open_tcp(&self, dest: &Destination) -> Result<BoxedStream> {
        let sid = self.next_sid.fetch_add(1, Ordering::Relaxed);
        let (tx_data, rx_data) = mpsc::channel(128);
        self.streams.lock().await.insert(sid, tx_data);
        let mut addr = Vec::with_capacity(32);
        encode_socks_addr(dest, &mut addr)?;
        self.tx_mux
            .send(encode_mux(OP_OPEN_TCP, sid, &addr))
            .await
            .map_err(|_| XrayError::Protocol("rtc tunnel session closed".into()))?;
        Ok(bridge_rtc_stream(sid, self.tx_mux.clone(), rx_data))
    }

    async fn open_udp(&self) -> Result<Box<dyn PacketConn>> {
        let sid = self.next_sid.fetch_add(1, Ordering::Relaxed);
        let (tx_pkt, rx_pkt) = mpsc::channel(128);
        self.udp_map.lock().await.insert(sid, tx_pkt);
        Ok(Box::new(RtcUdpConn {
            sid,
            tx_dgram: self.tx_dgram.clone(),
            rx: rx_pkt,
        }))
    }
}

pub struct RtcTunnelOutbound {
    tag: String,
    flavor: RtcFlavor,
    cfg: RtcTunnelClientConfig,
    session: Mutex<Option<Arc<RtcClientSession>>>,
}

#[async_trait::async_trait]
impl OutboundHandler for RtcTunnelOutbound {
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
        let sess = RtcClientSession::connect(self.flavor, &self.cfg).await?;
        let s = sess.open_tcp(dest).await?;
        *guard = Some(sess);
        Ok(s)
    }

    async fn dial_udp(&self, _dest: &Destination) -> Result<Box<dyn PacketConn>> {
        let mut guard = self.session.lock().await;
        if let Some(sess) = guard.as_ref()
            && let Ok(c) = sess.open_udp().await
        {
            return Ok(c);
        }
        let sess = RtcClientSession::connect(self.flavor, &self.cfg).await?;
        let c = sess.open_udp().await?;
        *guard = Some(sess);
        Ok(c)
    }
}

struct RtcServerSession {
    cipher: Arc<ChaCha20Poly1305>,
    encap: EncapMode,
    ssrc: u32,
    wrap_seq: Arc<AtomicU64>,
    unacked: UnackedMap,
    rx_expected: u32,
    rx_ooo: BTreeMap<u32, Vec<u8>>,
    decoder: MuxDecoder,
    tx_mux: mpsc::Sender<Vec<u8>>,
    tx_dgram: mpsc::Sender<(u32, Destination, Vec<u8>)>,
    streams: Arc<Mutex<HashMap<u32, mpsc::Sender<Vec<u8>>>>>,
    udp_map: RtcUdpMap,
}

pub struct RtcTunnelInbound {
    inbound: InboundDetourConfig,
    flavor: RtcFlavor,
    cfg: RtcTunnelServerConfig,
}

#[async_trait::async_trait]
impl InboundHandler for RtcTunnelInbound {
    fn tag(&self) -> &str {
        &self.inbound.Tag
    }

    async fn start(
        &self,
        dispatcher: Arc<dyn Dispatcher>,
        cancel: CancellationToken,
    ) -> Result<()> {
        let encap = EncapMode::select(self.flavor, &self.cfg.NativeSrtp, self.cfg.NoDtls);
        let use_tcp = self.cfg.TurnTransport.eq_ignore_ascii_case("tcp");
        for addr in serve::listen_addrs(&self.inbound).await? {
            if use_tcp {
                let listener = TcpListener::bind(addr).await?;
                let tag = self.inbound.Tag.clone();
                let flavor = self.flavor;
                let password = self.cfg.Password.clone();
                let disp = dispatcher.clone();
                let cancel_t = cancel.clone();
                serve::spawn_listener(async move {
                    loop {
                        tokio::select! {
                            _ = cancel_t.cancelled() => break,
                            accepted = listener.accept() => {
                                let Ok((tcp, peer)) = accepted else { break };
                                let link = PacketLink::from_tcp(tcp);
                                let tag = tag.clone();
                                let password = password.clone();
                                let disp = disp.clone();
                                tokio::spawn(async move {
                                    let sessions: Arc<Mutex<HashMap<[u8; 4], Arc<Mutex<RtcServerSession>>>>> =
                                        Arc::new(Mutex::new(HashMap::new()));
                                    let mut buf = vec![0u8; 4096];
                                    while let Ok(n) = link.recv(&mut buf).await {
                                        handle_rtc_server_packet(
                                            &buf[..n],
                                            peer,
                                            &link,
                                            &sessions,
                                            &tag,
                                            flavor,
                                            &password,
                                            encap,
                                            &disp,
                                        )
                                        .await;
                                    }
                                });
                            }
                        }
                    }
                });
            } else {
                let sock = Arc::new(UdpSocket::bind(addr).await?);
                let tag = self.inbound.Tag.clone();
                let flavor = self.flavor;
                let password = self.cfg.Password.clone();
                let disp = dispatcher.clone();
                let cancel_u = cancel.clone();
                serve::spawn_listener(async move {
                    let sessions: Arc<Mutex<HashMap<[u8; 4], Arc<Mutex<RtcServerSession>>>>> =
                        Arc::new(Mutex::new(HashMap::new()));
                    let mut buf = vec![0u8; 4096];
                    loop {
                        tokio::select! {
                            _ = cancel_u.cancelled() => break,
                            res = sock.recv_from(&mut buf) => {
                                let Ok((n, peer)) = res else { break };
                                if let Some(stun_rsp) = try_stun_binding_response(&buf[..n]) {
                                    let _ = sock.send_to(&stun_rsp, peer).await;
                                    continue;
                                }
                                let link = Arc::new(PacketLink::Udp(sock.clone(), peer));
                                handle_rtc_server_packet(
                                    &buf[..n],
                                    peer,
                                    &link,
                                    &sessions,
                                    &tag,
                                    flavor,
                                    &password,
                                    encap,
                                    &disp,
                                )
                                .await;
                            }
                        }
                    }
                });
            }
        }
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_rtc_server_packet(
    raw: &[u8],
    peer: SocketAddr,
    link: &Arc<PacketLink>,
    sessions: &ServerSessionMap,
    tag: &str,
    flavor: RtcFlavor,
    password: &str,
    encap: EncapMode,
    dispatcher: &Arc<dyn Dispatcher>,
) {
    let Some(inner) = EncapMode::unwrap(raw) else {
        return;
    };
    if inner.len() < 5 {
        return;
    }
    let ptype = inner[0];
    let sid_bytes: [u8; 4] = inner[1..5].try_into().unwrap();
    let ssrc = u32::from_be_bytes(sid_bytes);

    if ptype == PKT_HELLO {
        if inner.len() < 45 {
            return;
        }
        let mut cli_pub = [0u8; 32];
        cli_pub.copy_from_slice(&inner[5..37]);
        let expected_tag = derive_auth_tag(&sid_bytes, password, flavor);
        if inner[37..45] != expected_tag {
            return;
        }
        let srv_secret = EphemeralSecret::random_from_rng(rand::rngs::OsRng);
        let srv_pub = PublicKey::from(&srv_secret);
        let shared = srv_secret.diffie_hellman(&PublicKey::from(cli_pub));
        let key = derive_session_key(shared.as_bytes(), &sid_bytes, password, flavor);
        let cipher = Arc::new(ChaCha20Poly1305::new_from_slice(&key).expect("32B key"));

        let (tx_mux, mut rx_mux) = mpsc::channel::<Vec<u8>>(512);
        let (tx_dgram, mut rx_dgram) = mpsc::channel::<(u32, Destination, Vec<u8>)>(256);
        let unacked: UnackedMap = Arc::new(Mutex::new(BTreeMap::new()));
        let wrap_seq = Arc::new(AtomicU64::new(1));

        let link_tx = link.clone();
        let cipher_tx = cipher.clone();
        let unacked_tx = unacked.clone();
        let wrap_seq_tx = wrap_seq.clone();
        tokio::spawn(async move {
            let mut stream_seq = 1u32;
            let mut tick = tokio::time::interval(Duration::from_millis(40));
            let mut pending = Vec::new();
            loop {
                tokio::select! {
                    maybe = rx_mux.recv() => {
                        let Some(sf) = maybe else { break };
                        pending.extend_from_slice(&sf);
                        while let Ok(more) = rx_mux.try_recv() {
                            pending.extend_from_slice(&more);
                            if pending.len() >= 1100 {
                                break;
                            }
                        }
                        for chunk in pending.chunks(1100) {
                            let seq = stream_seq;
                            stream_seq = stream_seq.wrapping_add(1);
                            let mut body = Vec::with_capacity(4 + chunk.len());
                            body.extend_from_slice(&seq.to_be_bytes());
                            body.extend_from_slice(chunk);
                            let wseq = wrap_seq_tx.fetch_add(1, Ordering::Relaxed);
                            if let Ok(ct) = aead_encrypt(&cipher_tx, 2, wseq, &body) {
                                let mut wire = Vec::with_capacity(13 + ct.len());
                                wire.push(PKT_STREAM);
                                wire.extend_from_slice(&sid_bytes);
                                wire.extend_from_slice(&wseq.to_be_bytes());
                                wire.extend_from_slice(&ct);
                                let pkt = encap.wrap(ssrc, wseq, false, &wire);
                                unacked_tx.lock().await.insert(seq, (pkt.clone(), Instant::now()));
                                let _ = link_tx.send(&pkt).await;
                            }
                        }
                        pending.clear();
                    }
                    maybe_dg = rx_dgram.recv() => {
                        let Some((sid, dest, payload)) = maybe_dg else { break };
                        let mut body = Vec::with_capacity(36 + payload.len());
                        body.extend_from_slice(&sid.to_be_bytes());
                        if encode_socks_addr(&dest, &mut body).is_ok() {
                            body.extend_from_slice(&payload);
                            let wseq = wrap_seq_tx.fetch_add(1, Ordering::Relaxed);
                            if let Ok(ct) = aead_encrypt(&cipher_tx, 2, wseq, &body) {
                                let mut wire = Vec::with_capacity(13 + ct.len());
                                wire.push(PKT_DATAGRAM);
                                wire.extend_from_slice(&sid_bytes);
                                wire.extend_from_slice(&wseq.to_be_bytes());
                                wire.extend_from_slice(&ct);
                                let _ = link_tx.send(&encap.wrap(ssrc, wseq, false, &wire)).await;
                            }
                        }
                    }
                    _ = tick.tick() => {
                        let now = Instant::now();
                        let mut g = unacked_tx.lock().await;
                        for (pkt, sent_at) in g.values_mut() {
                            if now.duration_since(*sent_at) >= Duration::from_millis(80) {
                                *sent_at = now;
                                let _ = link_tx.send(pkt).await;
                            }
                        }
                    }
                }
            }
        });

        let sess = Arc::new(Mutex::new(RtcServerSession {
            cipher,
            encap,
            ssrc,
            wrap_seq,
            unacked,
            rx_expected: 1,
            rx_ooo: BTreeMap::new(),
            decoder: MuxDecoder::default(),
            tx_mux,
            tx_dgram,
            streams: Arc::new(Mutex::new(HashMap::new())),
            udp_map: Arc::new(Mutex::new(HashMap::new())),
        }));
        sessions.lock().await.insert(sid_bytes, sess);

        let mut ack = Vec::with_capacity(37);
        ack.push(PKT_HELLO_ACK);
        ack.extend_from_slice(&sid_bytes);
        ack.extend_from_slice(srv_pub.as_bytes());
        let _ = link.send(&encap.wrap(ssrc, 0, true, &ack)).await;
        return;
    }

    if inner.len() < 13 {
        return;
    }
    let Some(sess_arc) = sessions.lock().await.get(&sid_bytes).cloned() else {
        return;
    };
    let wseq = u64::from_be_bytes(inner[5..13].try_into().unwrap());
    let mut sess = sess_arc.lock().await;
    let Ok(plain) = aead_decrypt(&sess.cipher, 1, wseq, &inner[13..]) else {
        return;
    };

    match ptype {
        PKT_ACK => {
            if plain.len() >= 4 {
                let acked = u32::from_be_bytes(plain[0..4].try_into().unwrap());
                let mut g = sess.unacked.lock().await;
                g.retain(|&s, _| s >= acked);
            }
        }
        PKT_STREAM => {
            if plain.len() < 4 {
                return;
            }
            let seq = u32::from_be_bytes(plain[0..4].try_into().unwrap());
            if seq >= sess.rx_expected {
                sess.rx_ooo.insert(seq, plain[4..].to_vec());
            }
            let mut ready = Vec::new();
            loop {
                let expected = sess.rx_expected;
                let Some(chunk) = sess.rx_ooo.remove(&expected) else {
                    break;
                };
                sess.rx_expected = expected.wrapping_add(1);
                ready.extend(sess.decoder.push(&chunk));
            }
            for (op, sid, body) in ready {
                match op {
                    OP_OPEN_TCP => {
                        let mut cur = std::io::Cursor::new(&body);
                        if let Ok(dest) = read_socks_addr(&mut cur, Network::TCP).await {
                            let (tx_data, rx_data) = mpsc::channel(128);
                            sess.streams.lock().await.insert(sid, tx_data);
                            let stream = bridge_rtc_stream(sid, sess.tx_mux.clone(), rx_data);
                            let ctx = SessionContext::new(tag.to_owned(), peer, dest);
                            let disp = dispatcher.clone();
                            tokio::spawn(async move {
                                let _ = disp.dispatch_tcp(ctx, stream).await;
                            });
                        }
                    }
                    OP_DATA => {
                        if let Some(ch) = sess.streams.lock().await.get(&sid).cloned() {
                            let _ = ch.send(body).await;
                        }
                    }
                    OP_CLOSE => {
                        sess.streams.lock().await.remove(&sid);
                    }
                    _ => {}
                }
            }
            let ack_wseq = sess.wrap_seq.fetch_add(1, Ordering::Relaxed);
            if let Ok(ct) = aead_encrypt(&sess.cipher, 2, ack_wseq, &sess.rx_expected.to_be_bytes())
            {
                let mut wire = Vec::with_capacity(13 + ct.len());
                wire.push(PKT_ACK);
                wire.extend_from_slice(&sid_bytes);
                wire.extend_from_slice(&ack_wseq.to_be_bytes());
                wire.extend_from_slice(&ct);
                let _ = link
                    .send(&sess.encap.wrap(sess.ssrc, ack_wseq, false, &wire))
                    .await;
            }
        }
        PKT_DATAGRAM => {
            if plain.len() < 5 {
                return;
            }
            let sid = u32::from_be_bytes(plain[0..4].try_into().unwrap());
            let mut cur = std::io::Cursor::new(&plain[4..]);
            if let Ok(dest) = read_socks_addr(&mut cur, Network::UDP).await {
                let pos = 4 + cur.position() as usize;
                let payload = plain[pos..].to_vec();
                let mut ug = sess.udp_map.lock().await;
                if let Some(ch) = ug.get(&sid) {
                    let _ = ch.send((dest, payload)).await;
                } else {
                    let (u_tx, u_rx) = mpsc::channel(128);
                    let _ = u_tx.send((dest.clone(), payload)).await;
                    ug.insert(sid, u_tx);
                    let conn = Box::new(RtcUdpConn {
                        sid,
                        tx_dgram: sess.tx_dgram.clone(),
                        rx: u_rx,
                    });
                    let ctx = SessionContext::new(tag.to_owned(), peer, dest);
                    let disp = dispatcher.clone();
                    tokio::spawn(async move {
                        let _ = disp.dispatch_udp(ctx, conn).await;
                    });
                }
            }
        }
        _ => {}
    }
}

pub fn NewClient(
    cfg: &OutboundDetourConfig,
    _ctx: &ProxyBuildContext,
) -> Result<Arc<dyn OutboundHandler>> {
    let settings: RtcTunnelClientConfig = cfg.settings_as()?;
    let flavor = RtcFlavor::from_protocol(&cfg.Protocol);
    Ok(Arc::new(RtcTunnelOutbound {
        tag: cfg.Tag.clone(),
        flavor,
        cfg: settings,
        session: Mutex::new(None),
    }))
}

pub fn NewServer(
    cfg: &InboundDetourConfig,
    _ctx: &ProxyBuildContext,
) -> Result<Arc<dyn InboundHandler>> {
    let settings: RtcTunnelServerConfig = cfg.settings_as()?;
    let flavor = RtcFlavor::from_protocol(&cfg.Protocol);
    Ok(Arc::new(RtcTunnelInbound {
        inbound: cfg.clone(),
        flavor,
        cfg: settings,
    }))
}
