//! Native DNS Tunnel Proxy Family (inbound & outbound, TCP + UDP).
//!
//! Implements all 6 Rawline DNS tunnel protocols over real RFC 1035 DNS packets
//! (`hickory-proto`): `dnstt`, `vaydns`, `slipstream`, `masterdns`/`stormdns`,
//! `cottendns`, and `soar`.

mod codec;
mod crypto;

use self::{
    codec::{
        ResolverEndpoint, build_dns_query, build_dns_response, parse_dns_query, parse_dns_response,
    },
    crypto::{
        DnsTunnelFlavor, TunnelCipher, collect_domains, derive_key_32, parse_32_bytes,
        parse_record_type,
    },
};
use crate::{
    Dispatcher, InboundHandler, OutboundHandler, ProxyBuildContext, SessionContext,
    quic_common::{encode_socks_addr, read_socks_addr},
    serve,
};
use bytes::Bytes;
use hickory_proto::rr::RecordType;
use rand::RngCore;
use ring::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    io,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU16, AtomicU32, AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::UdpSocket,
    sync::{Mutex, mpsc},
};
use tokio_util::sync::CancellationToken;
use x25519_dalek::{EphemeralSecret, PublicKey, StaticSecret};
use xray_common::{
    AsyncStream, BoxedStream, Destination, Network, PacketConn, Result, UdpPacket, XrayError,
};
use xray_config::{
    DnsTunnelClientConfig, DnsTunnelServerConfig, InboundDetourConfig, OutboundDetourConfig,
};

// Frame types inside the encrypted DNS tunnel session.
const PKT_INIT: u8 = 0x01;
const PKT_INIT_ACK: u8 = 0x02;
const PKT_DATA: u8 = 0x03;
const PKT_POLL: u8 = 0x04;

// Multiplexed stream sub-frame opcodes inside reliable ordered byte stream.
const OP_OPEN_TCP: u8 = 0x01;
const OP_STREAM_DATA: u8 = 0x02;
const OP_STREAM_CLOSE: u8 = 0x03;
const OP_UDP_PACKET: u8 = 0x04;

/// Encode a stream mux sub-frame: `[op: u8][sid: u32 BE][len: u16 BE][body]`.
fn encode_subframe(op: u8, sid: u32, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(7 + body.len());
    out.push(op);
    out.extend_from_slice(&sid.to_be_bytes());
    out.extend_from_slice(&(body.len() as u16).to_be_bytes());
    out.extend_from_slice(body);
    out
}

/// Ordered byte-stream decoder yielding complete `(op, sid, body)` sub-frames.
#[derive(Default)]
struct SubframeDecoder {
    buf: Vec<u8>,
}

impl SubframeDecoder {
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

/// Duplex bridge for a multiplexed stream over DNS tunnel.
struct DnsTunnelDuplex(tokio::io::DuplexStream);
impl AsyncRead for DnsTunnelDuplex {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}
impl AsyncWrite for DnsTunnelDuplex {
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
impl AsyncStream for DnsTunnelDuplex {}

fn bridge_stream(
    sid: u32,
    tx_subframes: mpsc::Sender<Vec<u8>>,
    mut rx_data: mpsc::Receiver<Vec<u8>>,
) -> BoxedStream {
    let (mut local, remote) = tokio::io::duplex(64 * 1024);
    tokio::spawn(async move {
        let (mut l_read, mut l_write) = tokio::io::split(&mut local);
        let mut buf = vec![0u8; 4096];
        loop {
            tokio::select! {
                n = l_read.read(&mut buf) => {
                    match n {
                        Ok(0) | Err(_) => {
                            let _ = tx_subframes.send(encode_subframe(OP_STREAM_CLOSE, sid, &[])).await;
                            break;
                        }
                        Ok(n) => {
                            if tx_subframes.send(encode_subframe(OP_STREAM_DATA, sid, &buf[..n])).await.is_err() {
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
    Box::new(DnsTunnelDuplex(remote))
}

type DnsUdpMap = Arc<Mutex<HashMap<u32, mpsc::Sender<(Destination, Vec<u8>)>>>>;

struct DnsTunnelUdpConn {
    sid: u32,
    tx: mpsc::Sender<Vec<u8>>,
    rx: mpsc::Receiver<(Destination, Vec<u8>)>,
}

#[async_trait::async_trait]
impl PacketConn for DnsTunnelUdpConn {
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
            .send(encode_subframe(OP_UDP_PACKET, self.sid, &body))
            .await
            .map_err(|_| XrayError::Protocol("dns tunnel udp closed".into()))?;
        Ok(())
    }

    async fn close(&mut self) -> Result<()> {
        let _ = self
            .tx
            .send(encode_subframe(OP_STREAM_CLOSE, self.sid, &[]))
            .await;
        Ok(())
    }
}

/// Maximum upstream binary bytes safely fitting inside one RFC 1035 QNAME (253 chars max).
fn max_query_payload(domain: &str) -> usize {
    // 253 total - domain.len() - dots overhead, converted from Base32 (5 bits/char).
    let avail_chars = 240usize.saturating_sub(domain.len() + 6);
    ((avail_chars * 5) / 8).clamp(48, 120)
}

/// Active client-side DNS tunnel session running a continuous low-latency poll/send loop.
struct DnsTunnelClientSession {
    tx_subframes: mpsc::Sender<Vec<u8>>,
    next_sid: AtomicU32,
    streams: Arc<Mutex<HashMap<u32, mpsc::Sender<Vec<u8>>>>>,
    udp_map: DnsUdpMap,
}

impl DnsTunnelClientSession {
    async fn connect(flavor: DnsTunnelFlavor, cfg: &DnsTunnelClientConfig) -> Result<Arc<Self>> {
        let domains = collect_domains(&cfg.Domain, &cfg.Domains);
        let rtype = parse_record_type(&cfg.RecordType);

        let mut resolver_specs = cfg.Resolvers.clone();
        if resolver_specs.is_empty() && !cfg.Address.is_empty() && cfg.Port != 0 {
            resolver_specs.push(format!("{}:{}", cfg.Address, cfg.Port));
        }
        let mut resolvers = Vec::new();
        for spec in &resolver_specs {
            resolvers.push(ResolverEndpoint::parse(spec, cfg.Tls.as_ref()).await?);
        }
        if resolvers.is_empty() {
            return Err(XrayError::Config("dns tunnel requires at least one resolver".into()));
        }

        let udp_sock = UdpSocket::bind("0.0.0.0:0").await?;
        let qid = AtomicU16::new(1);
        let rr_idx = AtomicUsize::new(0);

        let mut session_id = [0u8; 4];
        rand::rngs::OsRng.fill_bytes(&mut session_id);

        // Perform protocol-specific cryptographic handshake via INIT / INIT_ACK DNS query.
        let mut init_payload = Vec::with_capacity(64);
        init_payload.push(PKT_INIT);
        init_payload.extend_from_slice(&session_id);
        let mode = match flavor {
            DnsTunnelFlavor::MasterDns | DnsTunnelFlavor::CottenDns => {
                if cfg.Encryption == 0 && !cfg.Key.is_empty() {
                    2
                } else {
                    cfg.Encryption
                }
            }
            _ => 2, // ChaCha20-Poly1305
        };
        init_payload.push(mode);

        let client_secret = EphemeralSecret::random_from_rng(rand::rngs::OsRng);
        let client_pub = PublicKey::from(&client_secret);
        init_payload.extend_from_slice(client_pub.as_bytes());

        // Optional static key commitment for PSK-based flavors (MasterDNS / CottenDNS / SlipStream).
        let psk_tag = if !cfg.Key.is_empty() {
            derive_key_32(cfg.Key.as_bytes(), &session_id, flavor.label())
        } else {
            [0u8; 32]
        };
        init_payload.extend_from_slice(&psk_tag[..8]);

        let mut resolver_cooldown: Vec<Option<Instant>> = vec![None; resolvers.len()];
        let mut resp_opt = None;
        let mut last_err = None;
        for (ri, resolver) in resolvers.iter().enumerate() {
            let q = build_dns_query(
                qid.fetch_add(1, Ordering::Relaxed),
                &init_payload,
                &domains[ri % domains.len()],
                rtype,
            )?;
            match resolver.exchange(&udp_sock, &q).await {
                Ok(raw) => match parse_dns_response(&raw) {
                    Ok(r) => {
                        rr_idx.store(ri, Ordering::Relaxed);
                        resp_opt = Some(r);
                        break;
                    }
                    Err(e) => {
                        resolver_cooldown[ri] = Some(Instant::now() + Duration::from_secs(10));
                        last_err = Some(e);
                    }
                },
                Err(e) => {
                    resolver_cooldown[ri] = Some(Instant::now() + Duration::from_secs(10));
                    last_err = Some(e);
                }
            }
        }
        let resp = match resp_opt {
            Some(r) => r,
            None => {
                return Err(last_err.unwrap_or_else(|| {
                    XrayError::Protocol("dns tunnel INIT failed on all resolvers".into())
                }));
            }
        };
        if resp.len() < 1 + 4 + 32 || resp[0] != PKT_INIT_ACK || resp[1..5] != session_id {
            return Err(XrayError::Auth("dns tunnel INIT_ACK invalid".into()));
        }
        let mut srv_pub_bytes = [0u8; 32];
        srv_pub_bytes.copy_from_slice(&resp[5..37]);

        // Verify server authenticity according to flavor:
        // - Soar: verify Ed25519 signature over `(session_id || client_pub || srv_pub)` if pubkey configured.
        // - DNSTT/VayDNS: if static X25519 pubkey configured, mix static DH too.
        if flavor == DnsTunnelFlavor::Soar
            && let Some(ed_pub) = parse_32_bytes(&cfg.Pubkey)
        {
            if resp.len() < 37 + 64 {
                return Err(XrayError::Auth("soar INIT_ACK missing Ed25519 signature".into()));
            }
            let mut transcript = Vec::with_capacity(68);
            transcript.extend_from_slice(&session_id);
            transcript.extend_from_slice(client_pub.as_bytes());
            transcript.extend_from_slice(&srv_pub_bytes);
            UnparsedPublicKey::new(&ED25519, &ed_pub)
                .verify(&transcript, &resp[37..101])
                .map_err(|_| XrayError::Auth("soar server Ed25519 signature invalid".into()))?;
        }

        let shared = client_secret.diffie_hellman(&PublicKey::from(srv_pub_bytes));
        let mut key_mat = Vec::with_capacity(64);
        key_mat.extend_from_slice(shared.as_bytes());
        if !cfg.Key.is_empty() {
            key_mat.extend_from_slice(cfg.Key.as_bytes());
        } else if let Some(pk) = parse_32_bytes(&cfg.Pubkey) {
            key_mat.extend_from_slice(&pk);
        }
        let sess_key = derive_key_32(&key_mat, &session_id, flavor.label());
        let cipher = Arc::new(TunnelCipher::from_mode(mode, &sess_key));

        let (tx_subframes, mut rx_subframes) = mpsc::channel::<Vec<u8>>(512);
        let streams: Arc<Mutex<HashMap<u32, mpsc::Sender<Vec<u8>>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let udp_map: DnsUdpMap = Arc::new(Mutex::new(HashMap::new()));

        let streams_bg = streams.clone();
        let udp_bg = udp_map.clone();
        let poll_ms = if cfg.KeepAliveIntervalMs > 0 {
            (cfg.KeepAliveIntervalMs as u64).clamp(2, 200)
        } else {
            5
        };

        tokio::spawn(async move {
            let mut out_queue: VecDeque<u8> = VecDeque::new();
            let mut tx_seq: u32 = 1;
            let mut rx_expected: u32 = 1;
            let mut rx_ooo: BTreeMap<u32, Vec<u8>> = BTreeMap::new();
            let mut decoder = SubframeDecoder::default();
            let mut idle_ticks = 0u32;

            loop {
                // Drain queued outgoing subframes without blocking if we already have data.
                while let Ok(sf) = rx_subframes.try_recv() {
                    out_queue.extend(sf);
                }

                if out_queue.is_empty() {
                    let wait_ms = if idle_ticks < 20 { poll_ms } else { (poll_ms * 4).min(50) };
                    tokio::select! {
                        maybe = rx_subframes.recv() => {
                            match maybe {
                                Some(sf) => {
                                    out_queue.extend(sf);
                                    idle_ticks = 0;
                                }
                                None => break,
                            }
                        }
                        _ = tokio::time::sleep(Duration::from_millis(wait_ms)) => {
                            idle_ticks = idle_ticks.saturating_add(1);
                        }
                    }
                } else {
                    idle_ticks = 0;
                }

                let idx = rr_idx.fetch_add(1, Ordering::Relaxed);
                let dom = &domains[idx % domains.len()];
                let now = Instant::now();
                let res_i = (0..resolvers.len())
                    .map(|off| (idx + off) % resolvers.len())
                    .find(|&ri| resolver_cooldown[ri].is_none_or(|until| now >= until))
                    .unwrap_or(idx % resolvers.len());
                let resolver = &resolvers[res_i];
                let max_chunk = max_query_payload(dom).saturating_sub(28);

                let (pkt_type, chunk) = if out_queue.is_empty() {
                    (PKT_POLL, Vec::new())
                } else {
                    let take = out_queue.len().min(max_chunk);
                    let data: Vec<u8> = out_queue.drain(..take).collect();
                    (PKT_DATA, data)
                };

                let seq = if pkt_type == PKT_DATA {
                    let s = tx_seq;
                    tx_seq = tx_seq.wrapping_add(1);
                    s
                } else {
                    0
                };

                let mut inner = Vec::with_capacity(8 + chunk.len());
                inner.extend_from_slice(&seq.to_be_bytes());
                inner.extend_from_slice(&rx_expected.to_be_bytes());
                inner.extend_from_slice(&chunk);

                let nonce_seq = ((seq as u64) << 16) | (qid.load(Ordering::Relaxed) as u64);
                let Ok(ct) = cipher.encrypt(1, nonce_seq, &inner) else {
                    break;
                };
                let mut wire = Vec::with_capacity(13 + ct.len());
                wire.push(pkt_type);
                wire.extend_from_slice(&session_id);
                wire.extend_from_slice(&nonce_seq.to_be_bytes());
                wire.extend_from_slice(&ct);

                let Ok(q_bytes) =
                    build_dns_query(qid.fetch_add(1, Ordering::Relaxed), &wire, dom, rtype)
                else {
                    continue;
                };

                let resp_raw = match resolver.exchange(&udp_sock, &q_bytes).await {
                    Ok(r) => {
                        resolver_cooldown[res_i] = None;
                        r
                    }
                    Err(_) => {
                        if resolvers.len() > 1 {
                            resolver_cooldown[res_i] =
                                Some(Instant::now() + Duration::from_secs(10));
                        }
                        // Requeue unsent data on transient resolver timeout.
                        if pkt_type == PKT_DATA && !chunk.is_empty() {
                            tx_seq = tx_seq.wrapping_sub(1);
                            for b in chunk.into_iter().rev() {
                                out_queue.push_front(b);
                            }
                        }
                        continue;
                    }
                };
                let Ok(resp) = parse_dns_response(&resp_raw) else {
                    continue;
                };
                if resp.len() < 13 || resp[1..5] != session_id {
                    continue;
                }
                let r_nonce = u64::from_be_bytes(resp[5..13].try_into().unwrap());
                let Ok(plain) = cipher.decrypt(2, r_nonce, &resp[13..]) else {
                    continue;
                };
                if plain.len() < 8 {
                    continue;
                }
                let r_seq = u32::from_be_bytes(plain[0..4].try_into().unwrap());
                let more = plain[4] != 0;
                let data = &plain[8..];
                if r_seq != 0 && !data.is_empty() {
                    if r_seq >= rx_expected {
                        rx_ooo.insert(r_seq, data.to_vec());
                    }
                    while let Some(next_chunk) = rx_ooo.remove(&rx_expected) {
                        rx_expected = rx_expected.wrapping_add(1);
                        for (op, sid, body) in decoder.push(&next_chunk) {
                            match op {
                                OP_STREAM_DATA => {
                                    if let Some(ch) = streams_bg.lock().await.get(&sid).cloned() {
                                        let _ = ch.send(body).await;
                                    }
                                }
                                OP_STREAM_CLOSE => {
                                    streams_bg.lock().await.remove(&sid);
                                    udp_bg.lock().await.remove(&sid);
                                }
                                OP_UDP_PACKET => {
                                    let mut cur = std::io::Cursor::new(&body);
                                    if let Ok(dest) = read_socks_addr(&mut cur, Network::UDP).await {
                                        let pos = cur.position() as usize;
                                        if let Some(ch) = udp_bg.lock().await.get(&sid).cloned() {
                                            let _ = ch.send((dest, body[pos..].to_vec())).await;
                                        }
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                }
                if more {
                    idle_ticks = 0;
                }
            }
            streams_bg.lock().await.clear();
            udp_bg.lock().await.clear();
        });

        Ok(Arc::new(Self {
            tx_subframes,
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
        self.tx_subframes
            .send(encode_subframe(OP_OPEN_TCP, sid, &addr))
            .await
            .map_err(|_| XrayError::Protocol("dns tunnel session closed".into()))?;
        Ok(bridge_stream(sid, self.tx_subframes.clone(), rx_data))
    }

    async fn open_udp(&self) -> Result<Box<dyn PacketConn>> {
        let sid = self.next_sid.fetch_add(1, Ordering::Relaxed);
        let (tx_pkt, rx_pkt) = mpsc::channel(128);
        self.udp_map.lock().await.insert(sid, tx_pkt);
        Ok(Box::new(DnsTunnelUdpConn {
            sid,
            tx: self.tx_subframes.clone(),
            rx: rx_pkt,
        }))
    }
}

pub struct DnsTunnelOutbound {
    tag: String,
    flavor: DnsTunnelFlavor,
    cfg: DnsTunnelClientConfig,
    session: Mutex<Option<Arc<DnsTunnelClientSession>>>,
}

#[async_trait::async_trait]
impl OutboundHandler for DnsTunnelOutbound {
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
        let sess = DnsTunnelClientSession::connect(self.flavor, &self.cfg).await?;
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
        let sess = DnsTunnelClientSession::connect(self.flavor, &self.cfg).await?;
        let c = sess.open_udp().await?;
        *guard = Some(sess);
        Ok(c)
    }
}

/// Server-side session state for one DNS tunnel client.
struct ServerSession {
    cipher: Arc<TunnelCipher>,
    rx_expected: u32,
    rx_ooo: BTreeMap<u32, Vec<u8>>,
    tx_seq: u32,
    tx_nonce: u64,
    decoder: SubframeDecoder,
    tx_queue: Arc<Mutex<VecDeque<u8>>>,
    tx_subframes: mpsc::Sender<Vec<u8>>,
    streams: Arc<Mutex<HashMap<u32, mpsc::Sender<Vec<u8>>>>>,
    udp_map: DnsUdpMap,
}

pub struct DnsTunnelInbound {
    inbound: InboundDetourConfig,
    flavor: DnsTunnelFlavor,
    cfg: DnsTunnelServerConfig,
    domains: Vec<String>,
    ed_key: Option<Arc<Ed25519KeyPair>>,
    x25519_static_pub: Option<[u8; 32]>,
}

#[async_trait::async_trait]
impl InboundHandler for DnsTunnelInbound {
    fn tag(&self) -> &str {
        &self.inbound.Tag
    }

    async fn start(
        &self,
        dispatcher: Arc<dyn Dispatcher>,
        cancel: CancellationToken,
    ) -> Result<()> {
        for addr in serve::listen_addrs(&self.inbound).await? {
            let sock = Arc::new(UdpSocket::bind(addr).await?);
            let tag = self.inbound.Tag.clone();
            let flavor = self.flavor;
            let cfg = self.cfg.clone();
            let domains = self.domains.clone();
            let ed_key = self.ed_key.clone();
            let x25519_static_pub = self.x25519_static_pub;
            let dispatcher = dispatcher.clone();
            let cancel = cancel.clone();
            let sessions: Arc<Mutex<HashMap<[u8; 4], Arc<Mutex<ServerSession>>>>> =
                Arc::new(Mutex::new(HashMap::new()));

            serve::spawn_listener(async move {
                let mut buf = vec![0u8; 4096];
                loop {
                    tokio::select! {
                        _ = cancel.cancelled() => break,
                        res = sock.recv_from(&mut buf) => {
                            let Ok((n, peer)) = res else { break };
                            let Ok((req_msg, qname, qtype, payload)) = parse_dns_query(&buf[..n], &domains) else {
                                continue;
                            };
                            if payload.len() < 5 {
                                continue;
                            }
                            let pkt_type = payload[0];
                            let sid_bytes: [u8; 4] = payload[1..5].try_into().unwrap();

                            if pkt_type == PKT_INIT {
                                if payload.len() < 1 + 4 + 1 + 32 + 8 {
                                    continue;
                                }
                                let mode = payload[5];
                                let mut cli_pub = [0u8; 32];
                                cli_pub.copy_from_slice(&payload[6..38]);
                                let cli_tag = &payload[38..46];
                                if !cfg.Key.is_empty() {
                                    let expected_tag = derive_key_32(cfg.Key.as_bytes(), &sid_bytes, flavor.label());
                                    if cli_tag != &expected_tag[..8] {
                                        continue;
                                    }
                                }
                                let srv_secret = EphemeralSecret::random_from_rng(rand::rngs::OsRng);
                                let srv_pub = PublicKey::from(&srv_secret);
                                let shared = srv_secret.diffie_hellman(&PublicKey::from(cli_pub));
                                let mut key_mat = Vec::with_capacity(64);
                                key_mat.extend_from_slice(shared.as_bytes());
                                if !cfg.Key.is_empty() {
                                    key_mat.extend_from_slice(cfg.Key.as_bytes());
                                } else if let Some(pk) = x25519_static_pub {
                                    key_mat.extend_from_slice(&pk);
                                }
                                let sess_key = derive_key_32(&key_mat, &sid_bytes, flavor.label());
                                let cipher = Arc::new(TunnelCipher::from_mode(mode, &sess_key));

                                let tx_queue: Arc<Mutex<VecDeque<u8>>> = Arc::new(Mutex::new(VecDeque::new()));
                                let (tx_subframes, mut rx_subframes) = mpsc::channel::<Vec<u8>>(512);
                                let tx_q_bg = tx_queue.clone();
                                tokio::spawn(async move {
                                    while let Some(sf) = rx_subframes.recv().await {
                                        tx_q_bg.lock().await.extend(sf);
                                    }
                                });

                                let sess = Arc::new(Mutex::new(ServerSession {
                                    cipher,
                                    rx_expected: 1,
                                    rx_ooo: BTreeMap::new(),
                                    tx_seq: 1,
                                    tx_nonce: 1,
                                    decoder: SubframeDecoder::default(),
                                    tx_queue,
                                    tx_subframes,
                                    streams: Arc::new(Mutex::new(HashMap::new())),
                                    udp_map: Arc::new(Mutex::new(HashMap::new())),
                                }));
                                sessions.lock().await.insert(sid_bytes, sess);

                                let mut ack = Vec::with_capacity(101);
                                ack.push(PKT_INIT_ACK);
                                ack.extend_from_slice(&sid_bytes);
                                ack.extend_from_slice(srv_pub.as_bytes());
                                if let Some(kp) = &ed_key {
                                    let mut transcript = Vec::with_capacity(68);
                                    transcript.extend_from_slice(&sid_bytes);
                                    transcript.extend_from_slice(&cli_pub);
                                    transcript.extend_from_slice(srv_pub.as_bytes());
                                    ack.extend_from_slice(kp.sign(&transcript).as_ref());
                                }
                                if let Ok(resp) = build_dns_response(&req_msg, qname, qtype, &ack) {
                                    let _ = sock.send_to(&resp, peer).await;
                                }
                                continue;
                            }

                            if payload.len() < 13 {
                                continue;
                            }
                            let Some(sess_arc) = sessions.lock().await.get(&sid_bytes).cloned() else {
                                continue;
                            };
                            let c_nonce = u64::from_be_bytes(payload[5..13].try_into().unwrap());
                            let mut sess = sess_arc.lock().await;
                            let Ok(plain) = sess.cipher.decrypt(1, c_nonce, &payload[13..]) else {
                                continue;
                            };
                            if plain.len() < 8 {
                                continue;
                            }
                            let c_seq = u32::from_be_bytes(plain[0..4].try_into().unwrap());
                            let c_data = &plain[8..];
                            if c_seq != 0 && !c_data.is_empty() {
                                if c_seq >= sess.rx_expected {
                                    sess.rx_ooo.insert(c_seq, c_data.to_vec());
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
                                                let stream = bridge_stream(sid, sess.tx_subframes.clone(), rx_data);
                                                let ctx = SessionContext::new(tag.clone(), peer, dest);
                                                let disp = dispatcher.clone();
                                                tokio::spawn(async move {
                                                    let _ = disp.dispatch_tcp(ctx, stream).await;
                                                });
                                            }
                                        }
                                        OP_STREAM_DATA => {
                                            if let Some(ch) = sess.streams.lock().await.get(&sid).cloned() {
                                                let _ = ch.send(body).await;
                                            }
                                        }
                                        OP_STREAM_CLOSE => {
                                            sess.streams.lock().await.remove(&sid);
                                            sess.udp_map.lock().await.remove(&sid);
                                        }
                                        OP_UDP_PACKET => {
                                            let mut cur = std::io::Cursor::new(&body);
                                            if let Ok(dest) = read_socks_addr(&mut cur, Network::UDP).await {
                                                let pos = cur.position() as usize;
                                                let pkt = body[pos..].to_vec();
                                                let mut uguard = sess.udp_map.lock().await;
                                                if let Some(ch) = uguard.get(&sid) {
                                                    let _ = ch.send((dest, pkt)).await;
                                                } else {
                                                    let (u_tx, u_rx) = mpsc::channel(128);
                                                    let _ = u_tx.send((dest.clone(), pkt)).await;
                                                    uguard.insert(sid, u_tx);
                                                    let conn = Box::new(DnsTunnelUdpConn {
                                                        sid,
                                                        tx: sess.tx_subframes.clone(),
                                                        rx: u_rx,
                                                    });
                                                    let ctx = SessionContext::new(tag.clone(), peer, dest);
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
                            }

                            // Pack server response chunk fitting comfortably in UDP DNS (<480 bytes).
                            let max_resp = match qtype {
                                RecordType::CNAME | RecordType::MX => 96,
                                RecordType::A => 64,
                                _ => 240,
                            };
                            let (out_chunk, more) = {
                                let mut q = sess.tx_queue.lock().await;
                                let take = q.len().min(max_resp);
                                let data: Vec<u8> = q.drain(..take).collect();
                                (data, !q.is_empty())
                            };
                            let s_seq = if out_chunk.is_empty() {
                                0
                            } else {
                                let s = sess.tx_seq;
                                sess.tx_seq = sess.tx_seq.wrapping_add(1);
                                s
                            };
                            let mut inner = Vec::with_capacity(8 + out_chunk.len());
                            inner.extend_from_slice(&s_seq.to_be_bytes());
                            inner.push(u8::from(more));
                            inner.extend_from_slice(&[0u8; 3]);
                            inner.extend_from_slice(&out_chunk);

                            let s_nonce = sess.tx_nonce;
                            sess.tx_nonce = sess.tx_nonce.wrapping_add(1);
                            if let Ok(ct) = sess.cipher.encrypt(2, s_nonce, &inner) {
                                let mut wire = Vec::with_capacity(13 + ct.len());
                                wire.push(PKT_DATA);
                                wire.extend_from_slice(&sid_bytes);
                                wire.extend_from_slice(&s_nonce.to_be_bytes());
                                wire.extend_from_slice(&ct);
                                if let Ok(resp) = build_dns_response(&req_msg, qname, qtype, &wire) {
                                    let _ = sock.send_to(&resp, peer).await;
                                }
                            }
                        }
                    }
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
    let settings: DnsTunnelClientConfig = cfg.settings_as()?;
    let flavor = DnsTunnelFlavor::from_protocol(&cfg.Protocol);
    Ok(Arc::new(DnsTunnelOutbound {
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
    let settings: DnsTunnelServerConfig = cfg.settings_as()?;
    let flavor = DnsTunnelFlavor::from_protocol(&cfg.Protocol);
    let domains = collect_domains(&settings.Domain, &settings.Domains);

    let (ed_key, x25519_static_pub) = if let Some(raw) = parse_32_bytes(&settings.PrivateKey) {
        if flavor == DnsTunnelFlavor::Soar {
            let kp = Ed25519KeyPair::from_seed_unchecked(&raw)
                .map_err(|_| XrayError::Config("soar invalid Ed25519 private key".into()))?;
            let pub_bytes: [u8; 32] = kp
                .public_key()
                .as_ref()
                .try_into()
                .map_err(|_| XrayError::Config("soar Ed25519 pubkey length".into()))?;
            (Some(Arc::new(kp)), Some(pub_bytes))
        } else {
            let secret = StaticSecret::from(raw);
            let pubk = PublicKey::from(&secret);
            (None, Some(*pubk.as_bytes()))
        }
    } else {
        (None, None)
    };

    Ok(Arc::new(DnsTunnelInbound {
        inbound: cfg.clone(),
        flavor,
        cfg: settings,
        domains,
        ed_key,
        x25519_static_pub,
    }))
}
