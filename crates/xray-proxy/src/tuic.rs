//! TUIC v5 inbound and outbound handler over QUIC (`quinn`).
//!
//! Wire-compatible with `EAimTY/tuic` v5 and `SagerNet/sing-quic/tuic`:
//! - Auth uni-stream: `[0x05][0x00][uuid: 16B][export_keying_material(uuid, password, 32)]`
//! - Connect bi-stream: `[0x05][0x01][TuicAddr]` followed by raw TCP stream
//! - Packet (UDP): `[0x05][0x02][assoc_id: u16][pkt_id: u16][frag_total: u8][frag_id: u8][size: u16][TuicAddr][payload]`
//!   over QUIC datagrams (`udp_relay_mode = "native"`) or uni-streams (`"quic"`),
//!   with fragmentation/reassembly
//! - Dissociate uni-stream: `[0x05][0x03][assoc_id: u16]`
//! - Heartbeat datagram: `[0x05][0x04]`

use crate::quic_common::{
    QuicBiStream, build_quic_client_config, build_quic_server_config, effective_tls,
    resolve_socket_addr, server_name_for,
};
use crate::{Dispatcher, InboundHandler, OutboundHandler, ProxyBuildContext, SessionContext, serve};
use async_trait::async_trait;
use bytes::Bytes;
use std::{
    collections::HashMap,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicU16, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt},
    sync::{Mutex, mpsc},
};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;
use xray_common::{
    Address, BoxedStream, Destination, Network, PacketConn, Result, UdpPacket, XrayError,
    log::{RecordGeneral, Severity},
};
use xray_config::{
    InboundDetourConfig, OutboundDetourConfig, ProtocolTlsConfig, TuicClientConfig,
    TuicServerConfig,
};

const TUIC_VERSION: u8 = 0x05;
const CMD_AUTHENTICATE: u8 = 0x00;
const CMD_CONNECT: u8 = 0x01;
const CMD_PACKET: u8 = 0x02;
const CMD_DISSOCIATE: u8 = 0x03;
const CMD_HEARTBEAT: u8 = 0x04;

const ADDR_NONE: u8 = 0xFF;
const ADDR_DOMAIN: u8 = 0x00;
const ADDR_IPV4: u8 = 0x01;
const ADDR_IPV6: u8 = 0x02;

fn encode_tuic_addr(dest: Option<&Destination>, out: &mut Vec<u8>) -> Result<()> {
    let Some(dest) = dest else {
        out.push(ADDR_NONE);
        return Ok(());
    };
    match &dest.Address {
        Address::Domain(d) => {
            let b = d.as_bytes();
            if b.len() > 255 {
                return Err(XrayError::Protocol("TUIC domain exceeds 255 bytes".into()));
            }
            out.push(ADDR_DOMAIN);
            out.push(b.len() as u8);
            out.extend_from_slice(b);
        }
        Address::IPv4(v4) => {
            out.push(ADDR_IPV4);
            out.extend_from_slice(&v4.octets());
        }
        Address::IPv6(v6) => {
            out.push(ADDR_IPV6);
            out.extend_from_slice(&v6.octets());
        }
    }
    out.extend_from_slice(&dest.Port.to_be_bytes());
    Ok(())
}

async fn read_tuic_addr<R: AsyncRead + Unpin>(
    reader: &mut R,
    network: Network,
) -> Result<Option<Destination>> {
    let mut typ = [0u8; 1];
    reader.read_exact(&mut typ).await?;
    let addr = match typ[0] {
        ADDR_NONE => return Ok(None),
        ADDR_DOMAIN => {
            let mut len = [0u8; 1];
            reader.read_exact(&mut len).await?;
            let mut host = vec![0u8; usize::from(len[0])];
            reader.read_exact(&mut host).await?;
            Address::Domain(
                String::from_utf8(host)
                    .map_err(|_| XrayError::Protocol("TUIC non-UTF8 domain".into()))?,
            )
        }
        ADDR_IPV4 => {
            let mut ip = [0u8; 4];
            reader.read_exact(&mut ip).await?;
            Address::IPv4(Ipv4Addr::from(ip))
        }
        ADDR_IPV6 => {
            let mut ip = [0u8; 16];
            reader.read_exact(&mut ip).await?;
            Address::IPv6(Ipv6Addr::from(ip))
        }
        other => {
            return Err(XrayError::Protocol(format!(
                "TUIC unknown address type {other}"
            )));
        }
    };
    let mut port = [0u8; 2];
    reader.read_exact(&mut port).await?;
    Ok(Some(Destination {
        Network: network,
        Address: addr,
        Port: u16::from_be_bytes(port),
    }))
}

fn parse_tuic_addr_slice(buf: &[u8], network: Network) -> Result<(Option<Destination>, usize)> {
    let Some(&typ) = buf.first() else {
        return Err(XrayError::Protocol("TUIC truncated address".into()));
    };
    match typ {
        ADDR_NONE => Ok((None, 1)),
        ADDR_DOMAIN => {
            if buf.len() < 2 {
                return Err(XrayError::Protocol("TUIC truncated domain len".into()));
            }
            let len = usize::from(buf[1]);
            if buf.len() < 2 + len + 2 {
                return Err(XrayError::Protocol("TUIC truncated domain".into()));
            }
            let host = std::str::from_utf8(&buf[2..2 + len])
                .map_err(|_| XrayError::Protocol("TUIC invalid domain UTF-8".into()))?;
            let port = u16::from_be_bytes([buf[2 + len], buf[3 + len]]);
            Ok((
                Some(Destination {
                    Network: network,
                    Address: Address::Domain(host.to_owned()),
                    Port: port,
                }),
                4 + len,
            ))
        }
        ADDR_IPV4 => {
            if buf.len() < 7 {
                return Err(XrayError::Protocol("TUIC truncated IPv4".into()));
            }
            let ip: [u8; 4] = buf[1..5].try_into().unwrap();
            let port = u16::from_be_bytes([buf[5], buf[6]]);
            Ok((
                Some(Destination {
                    Network: network,
                    Address: Address::IPv4(Ipv4Addr::from(ip)),
                    Port: port,
                }),
                7,
            ))
        }
        ADDR_IPV6 => {
            if buf.len() < 19 {
                return Err(XrayError::Protocol("TUIC truncated IPv6".into()));
            }
            let ip: [u8; 16] = buf[1..17].try_into().unwrap();
            let port = u16::from_be_bytes([buf[17], buf[18]]);
            Ok((
                Some(Destination {
                    Network: network,
                    Address: Address::IPv6(Ipv6Addr::from(ip)),
                    Port: port,
                }),
                19,
            ))
        }
        other => Err(XrayError::Protocol(format!(
            "TUIC unknown address type {other}"
        ))),
    }
}

fn export_tuic_token(conn: &quinn::Connection, uuid: &[u8; 16], password: &str) -> Result<[u8; 32]> {
    let mut token = [0u8; 32];
    conn.export_keying_material(&mut token, uuid, password.as_bytes())
        .map_err(|_| XrayError::Tls("TUIC export_keying_material failed".into()))?;
    Ok(token)
}

type FragEntry = (u8, Option<Destination>, Vec<Option<Vec<u8>>>);

#[derive(Default)]
struct FragAssembler {
    pending: HashMap<(u16, u16), FragEntry>,
}

impl FragAssembler {
    fn push(
        &mut self,
        assoc_id: u16,
        pkt_id: u16,
        frag_total: u8,
        frag_id: u8,
        addr: Option<Destination>,
        data: Vec<u8>,
    ) -> Option<(Destination, Bytes)> {
        if frag_total <= 1 {
            return addr.map(|d| (d, Bytes::from(data)));
        }
        if frag_id >= frag_total {
            return None;
        }
        if self.pending.len() > 512 {
            self.pending.clear();
        }
        let entry = self
            .pending
            .entry((assoc_id, pkt_id))
            .or_insert_with(|| (frag_total, None, vec![None; usize::from(frag_total)]));
        if entry.0 != frag_total {
            return None;
        }
        if frag_id == 0 && addr.is_some() {
            entry.1 = addr;
        }
        entry.2[usize::from(frag_id)] = Some(data);
        if entry.2.iter().all(Option::is_some) {
            let (_, dest, parts) = self.pending.remove(&(assoc_id, pkt_id))?;
            let dest = dest?;
            let mut full = Vec::new();
            for p in parts.into_iter().flatten() {
                full.extend_from_slice(&p);
            }
            Some((dest, Bytes::from(full)))
        } else {
            None
        }
    }
}

async fn send_tuic_udp_packet(
    conn: &quinn::Connection,
    assoc_id: u16,
    pkt_id: u16,
    dest: &Destination,
    payload: &[u8],
    use_quic_stream: bool,
) -> Result<()> {
    let mut addr_buf = Vec::with_capacity(32);
    encode_tuic_addr(Some(dest), &mut addr_buf)?;
    let max_chunk = if use_quic_stream {
        60000usize
    } else {
        conn.max_datagram_size()
            .unwrap_or(1200)
            .saturating_sub(10 + addr_buf.len())
            .max(256)
    };
    let chunks: Vec<&[u8]> = if payload.is_empty() {
        vec![&[]]
    } else {
        payload.chunks(max_chunk).collect()
    };
    if chunks.len() > 255 {
        return Err(XrayError::Protocol("TUIC UDP packet too large".into()));
    }
    let total = chunks.len() as u8;
    for (idx, chunk) in chunks.into_iter().enumerate() {
        let mut frame = Vec::with_capacity(10 + addr_buf.len() + chunk.len());
        frame.push(TUIC_VERSION);
        frame.push(CMD_PACKET);
        frame.extend_from_slice(&assoc_id.to_be_bytes());
        frame.extend_from_slice(&pkt_id.to_be_bytes());
        frame.push(total);
        frame.push(idx as u8);
        frame.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
        if idx == 0 {
            frame.extend_from_slice(&addr_buf);
        } else {
            frame.push(ADDR_NONE);
        }
        frame.extend_from_slice(chunk);

        if use_quic_stream {
            let mut uni = conn
                .open_uni()
                .await
                .map_err(|e| XrayError::Protocol(format!("TUIC open_uni failed: {e}")))?;
            uni.write_all(&frame)
                .await
                .map_err(|e| XrayError::Protocol(format!("TUIC uni write failed: {e}")))?;
            let _ = uni.finish();
        } else {
            conn.send_datagram(Bytes::from(frame))
                .map_err(|e| XrayError::Protocol(format!("TUIC datagram send failed: {e}")))?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Outbound (Client)
// ---------------------------------------------------------------------------

struct ClientState {
    conn: quinn::Connection,
    _endpoint: quinn::Endpoint,
    udp_sessions: Arc<Mutex<HashMap<u16, mpsc::Sender<UdpPacket>>>>,
}

struct Outbound {
    tag: String,
    host: String,
    port: u16,
    uuid: [u8; 16],
    password: String,
    tls: ProtocolTlsConfig,
    use_quic_udp: bool,
    next_assoc: AtomicU16,
    next_pkt: AtomicU16,
    state: Mutex<Option<Arc<ClientState>>>,
}

impl Outbound {
    async fn connect(&self) -> Result<Arc<ClientState>> {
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
        let mut endpoint = quinn::Endpoint::client(bind_addr)?;
        endpoint.set_default_client_config(build_quic_client_config(&self.tls, &["h3"])?);
        let sni = server_name_for(&self.tls, &self.host);
        let conn = endpoint
            .connect(remote, &sni)
            .map_err(|e| XrayError::Tls(format!("TUIC connect error: {e}")))?
            .await
            .map_err(|e| XrayError::Tls(format!("TUIC handshake error: {e}")))?;

        // Send TUIC v5 authenticate uni-stream.
        let token = export_tuic_token(&conn, &self.uuid, &self.password)?;
        let mut auth = [0u8; 50];
        auth[0] = TUIC_VERSION;
        auth[1] = CMD_AUTHENTICATE;
        auth[2..18].copy_from_slice(&self.uuid);
        auth[18..50].copy_from_slice(&token);
        let mut uni = conn
            .open_uni()
            .await
            .map_err(|e| XrayError::Protocol(format!("TUIC auth uni-stream failed: {e}")))?;
        uni.write_all(&auth)
            .await
            .map_err(|e| XrayError::Protocol(format!("TUIC auth write failed: {e}")))?;
        let _ = uni.finish();

        let udp_sessions: Arc<Mutex<HashMap<u16, mpsc::Sender<UdpPacket>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        spawn_client_udp_receivers(conn.clone(), Arc::clone(&udp_sessions));

        let st = Arc::new(ClientState {
            conn,
            _endpoint: endpoint,
            udp_sessions,
        });
        *guard = Some(Arc::clone(&st));
        Ok(st)
    }
}

fn spawn_client_udp_receivers(
    conn: quinn::Connection,
    sessions: Arc<Mutex<HashMap<u16, mpsc::Sender<UdpPacket>>>>,
) {
    let assembler = Arc::new(Mutex::new(FragAssembler::default()));
    // Datagram receiver
    {
        let conn = conn.clone();
        let sessions = Arc::clone(&sessions);
        let assembler = Arc::clone(&assembler);
        tokio::spawn(async move {
            while let Ok(dgram) = conn.read_datagram().await {
                if dgram.len() < 10 || dgram[0] != TUIC_VERSION || dgram[1] != CMD_PACKET {
                    continue;
                }
                let assoc_id = u16::from_be_bytes([dgram[2], dgram[3]]);
                let pkt_id = u16::from_be_bytes([dgram[4], dgram[5]]);
                let frag_total = dgram[6];
                let frag_id = dgram[7];
                let size = usize::from(u16::from_be_bytes([dgram[8], dgram[9]]));
                let Ok((addr, consumed)) = parse_tuic_addr_slice(&dgram[10..], Network::UDP) else {
                    continue;
                };
                if 10 + consumed + size > dgram.len() {
                    continue;
                }
                let data = dgram[10 + consumed..10 + consumed + size].to_vec();
                let ready = assembler
                    .lock()
                    .await
                    .push(assoc_id, pkt_id, frag_total, frag_id, addr, data);
                if let Some((dest, payload)) = ready {
                    let tx = sessions.lock().await.get(&assoc_id).cloned();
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
    }
    // Uni-stream receiver (`udp_relay_mode = "quic"`)
    {
        let conn = conn.clone();
        tokio::spawn(async move {
            while let Ok(mut recv) = conn.accept_uni().await {
                let sessions = Arc::clone(&sessions);
                let assembler = Arc::clone(&assembler);
                tokio::spawn(async move {
                    let mut hdr = [0u8; 10];
                    if recv.read_exact(&mut hdr).await.is_err() {
                        return;
                    }
                    if hdr[0] != TUIC_VERSION || hdr[1] != CMD_PACKET {
                        return;
                    }
                    let assoc_id = u16::from_be_bytes([hdr[2], hdr[3]]);
                    let pkt_id = u16::from_be_bytes([hdr[4], hdr[5]]);
                    let frag_total = hdr[6];
                    let frag_id = hdr[7];
                    let size = usize::from(u16::from_be_bytes([hdr[8], hdr[9]]));
                    let Ok(addr) = read_tuic_addr(&mut recv, Network::UDP).await else {
                        return;
                    };
                    let mut data = vec![0u8; size];
                    if recv.read_exact(&mut data).await.is_err() {
                        return;
                    }
                    let ready = assembler
                        .lock()
                        .await
                        .push(assoc_id, pkt_id, frag_total, frag_id, addr, data);
                    if let Some((dest, payload)) = ready {
                        let tx = sessions.lock().await.get(&assoc_id).cloned();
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
                });
            }
        });
    }
}

struct TuicClientUdp {
    conn: quinn::Connection,
    assoc_id: u16,
    use_quic_udp: bool,
    next_pkt: AtomicU16,
    rx: mpsc::Receiver<UdpPacket>,
    sessions: Arc<Mutex<HashMap<u16, mpsc::Sender<UdpPacket>>>>,
}

#[async_trait]
impl PacketConn for TuicClientUdp {
    async fn read_packet(&mut self) -> Result<UdpPacket> {
        self.rx.recv().await.ok_or(XrayError::Closed)
    }

    async fn write_packet(&mut self, packet: UdpPacket) -> Result<()> {
        let pkt_id = self.next_pkt.fetch_add(1, Ordering::Relaxed);
        send_tuic_udp_packet(
            &self.conn,
            self.assoc_id,
            pkt_id,
            &packet.destination,
            &packet.payload,
            self.use_quic_udp,
        )
        .await
    }
}

impl Drop for TuicClientUdp {
    fn drop(&mut self) {
        let conn = self.conn.clone();
        let assoc_id = self.assoc_id;
        let sessions = Arc::clone(&self.sessions);
        tokio::spawn(async move {
            sessions.lock().await.remove(&assoc_id);
            if let Ok(mut uni) = conn.open_uni().await {
                let mut msg = [0u8; 4];
                msg[0] = TUIC_VERSION;
                msg[1] = CMD_DISSOCIATE;
                msg[2..4].copy_from_slice(&assoc_id.to_be_bytes());
                let _ = uni.write_all(&msg).await;
                let _ = uni.finish();
            }
        });
    }
}

#[async_trait]
impl OutboundHandler for Outbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    async fn dial_tcp(&self, dest: &Destination) -> Result<BoxedStream> {
        let st = self.connect().await?;
        let (mut send, recv) = st
            .conn
            .open_bi()
            .await
            .map_err(|e| XrayError::Protocol(format!("TUIC open_bi failed: {e}")))?;
        let mut hdr = Vec::with_capacity(32);
        hdr.push(TUIC_VERSION);
        hdr.push(CMD_CONNECT);
        encode_tuic_addr(Some(dest), &mut hdr)?;
        send.write_all(&hdr)
            .await
            .map_err(|e| XrayError::Protocol(format!("TUIC connect header write failed: {e}")))?;
        Ok(Box::new(QuicBiStream { send, recv }))
    }

    async fn dial_udp(&self, _dest: &Destination) -> Result<Box<dyn PacketConn>> {
        let st = self.connect().await?;
        let assoc_id = self.next_assoc.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel(128);
        st.udp_sessions.lock().await.insert(assoc_id, tx);
        let pkt_seed = self.next_pkt.fetch_add(1, Ordering::Relaxed);
        Ok(Box::new(TuicClientUdp {
            conn: st.conn.clone(),
            assoc_id,
            use_quic_udp: self.use_quic_udp,
            next_pkt: AtomicU16::new(pkt_seed),
            rx,
            sessions: Arc::clone(&st.udp_sessions),
        }))
    }
}

// ---------------------------------------------------------------------------
// Inbound (Server)
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct ServerUser {
    name: String,
    password: String,
    level: u32,
}

struct ServerUdpSession {
    rx: mpsc::Receiver<UdpPacket>,
    conn: quinn::Connection,
    assoc_id: u16,
    use_quic_udp: bool,
    next_pkt: AtomicU16,
}

#[async_trait]
impl PacketConn for ServerUdpSession {
    async fn read_packet(&mut self) -> Result<UdpPacket> {
        self.rx.recv().await.ok_or(XrayError::Closed)
    }

    async fn write_packet(&mut self, packet: UdpPacket) -> Result<()> {
        let pkt_id = self.next_pkt.fetch_add(1, Ordering::Relaxed);
        send_tuic_udp_packet(
            &self.conn,
            self.assoc_id,
            pkt_id,
            &packet.destination,
            &packet.payload,
            self.use_quic_udp,
        )
        .await
    }
}

struct Inbound {
    cfg: InboundDetourConfig,
    users: Arc<HashMap<[u8; 16], ServerUser>>,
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
        let server_cfg = build_quic_server_config(&self.tls, &["h3"], "localhost")?;
        for addr in serve::listen_addrs(&self.cfg).await? {
            let endpoint = quinn::Endpoint::server(server_cfg.clone(), addr)?;
            let tag = self.cfg.Tag.clone();
            let users = Arc::clone(&self.users);
            let dispatcher = Arc::clone(&dispatcher);
            let cancel = cancel.clone();
            let default_level = self.user_level;
            serve::spawn_listener(async move {
                loop {
                    let incoming = tokio::select! {
                        _ = cancel.cancelled() => break,
                        inc = endpoint.accept() => match inc {
                            Some(i) => i,
                            None => break,
                        },
                    };
                    let tag = tag.clone();
                    let users = Arc::clone(&users);
                    let dispatcher = Arc::clone(&dispatcher);
                    let cancel_conn = cancel.clone();
                    tokio::spawn(async move {
                        let Ok(conn) = incoming.await else { return };
                        let source = conn.remote_address();
                        // Wait for auth uni-stream (timeout 10s).
                        let authed_user = tokio::time::timeout(Duration::from_secs(10), async {
                            loop {
                                let mut uni = conn.accept_uni().await.ok()?;
                                let mut hdr = [0u8; 2];
                                uni.read_exact(&mut hdr).await.ok()?;
                                if hdr[0] != TUIC_VERSION || hdr[1] != CMD_AUTHENTICATE {
                                    continue;
                                }
                                let mut payload = [0u8; 48];
                                uni.read_exact(&mut payload).await.ok()?;
                                let uuid: [u8; 16] = payload[..16].try_into().ok()?;
                                let user = users.get(&uuid)?.clone();
                                let expected =
                                    export_tuic_token(&conn, &uuid, &user.password).ok()?;
                                if expected == payload[16..48] {
                                    return Some(user);
                                }
                                return None;
                            }
                        })
                        .await
                        .ok()
                        .flatten();

                        let Some(user) = authed_user else {
                            conn.close(1u32.into(), b"auth failed");
                            return;
                        };
                        serve::handshake_complete();

                        let udp_sessions: Arc<Mutex<HashMap<u16, mpsc::Sender<UdpPacket>>>> =
                            Arc::new(Mutex::new(HashMap::new()));
                        let assembler = Arc::new(Mutex::new(FragAssembler::default()));

                        // Accept bi-streams (TCP Connect)
                        let conn_bi = conn.clone();
                        let disp_bi = Arc::clone(&dispatcher);
                        let tag_bi = tag.clone();
                        let user_bi = user.clone();
                        let cancel_bi = cancel_conn.clone();
                        tokio::spawn(async move {
                            loop {
                                let bi = tokio::select! {
                                    _ = cancel_bi.cancelled() => break,
                                    res = conn_bi.accept_bi() => match res {
                                        Ok(pair) => pair,
                                        Err(_) => break,
                                    }
                                };
                                let (send, mut recv) = bi;
                                let disp = Arc::clone(&disp_bi);
                                let tag = tag_bi.clone();
                                let user = user_bi.clone();
                                tokio::spawn(async move {
                                    let mut hdr = [0u8; 2];
                                    if recv.read_exact(&mut hdr).await.is_err()
                                        || hdr[0] != TUIC_VERSION
                                        || hdr[1] != CMD_CONNECT
                                    {
                                        return;
                                    }
                                    let Ok(Some(dest)) =
                                        read_tuic_addr(&mut recv, Network::TCP).await
                                    else {
                                        return;
                                    };
                                    let mut ctx = SessionContext::new(&tag, source, dest);
                                    ctx.inbound_protocol = "tuic".into();
                                    if !user.name.is_empty() {
                                        ctx.user_email = Some(user.name);
                                    }
                                    ctx.user_level = if user.level != 0 {
                                        user.level
                                    } else {
                                        default_level
                                    };
                                    let _ = disp
                                        .dispatch_tcp(ctx, Box::new(QuicBiStream { send, recv }))
                                        .await;
                                });
                            }
                        });

                        // Handle incoming UDP datagrams (`native` mode) and Heartbeats
                        let conn_dg = conn.clone();
                        let disp_dg = Arc::clone(&dispatcher);
                        let tag_dg = tag.clone();
                        let user_dg = user.clone();
                        let sess_dg = Arc::clone(&udp_sessions);
                        let asm_dg = Arc::clone(&assembler);
                        let cancel_dg = cancel_conn.clone();
                        tokio::spawn(async move {
                            loop {
                                let dgram = tokio::select! {
                                    _ = cancel_dg.cancelled() => break,
                                    res = conn_dg.read_datagram() => match res {
                                        Ok(d) => d,
                                        Err(_) => break,
                                    }
                                };
                                if dgram.len() < 2 || dgram[0] != TUIC_VERSION {
                                    continue;
                                }
                                if dgram[1] == CMD_HEARTBEAT {
                                    continue;
                                }
                                if dgram[1] != CMD_PACKET || dgram.len() < 10 {
                                    continue;
                                }
                                let assoc_id = u16::from_be_bytes([dgram[2], dgram[3]]);
                                let pkt_id = u16::from_be_bytes([dgram[4], dgram[5]]);
                                let frag_total = dgram[6];
                                let frag_id = dgram[7];
                                let size = usize::from(u16::from_be_bytes([dgram[8], dgram[9]]));
                                let Ok((addr, consumed)) =
                                    parse_tuic_addr_slice(&dgram[10..], Network::UDP)
                                else {
                                    continue;
                                };
                                if 10 + consumed + size > dgram.len() {
                                    continue;
                                }
                                let data = dgram[10 + consumed..10 + consumed + size].to_vec();
                                if let Some((dest, payload)) = asm_dg.lock().await.push(
                                    assoc_id, pkt_id, frag_total, frag_id, addr, data,
                                ) {
                                    dispatch_server_udp(
                                        &conn_dg,
                                        &disp_dg,
                                        &tag_dg,
                                        source,
                                        &user_dg,
                                        default_level,
                                        &sess_dg,
                                        assoc_id,
                                        false,
                                        dest,
                                        payload,
                                    )
                                    .await;
                                }
                            }
                        });

                        // Handle remaining uni-streams (UDP `quic` mode + Dissociate)
                        loop {
                            let mut recv = tokio::select! {
                                _ = cancel_conn.cancelled() => break,
                                res = conn.accept_uni() => match res {
                                    Ok(r) => r,
                                    Err(_) => break,
                                }
                            };
                            let conn_u = conn.clone();
                            let disp_u = Arc::clone(&dispatcher);
                            let tag_u = tag.clone();
                            let user_u = user.clone();
                            let sess_u = Arc::clone(&udp_sessions);
                            let asm_u = Arc::clone(&assembler);
                            tokio::spawn(async move {
                                let mut hdr = [0u8; 2];
                                if recv.read_exact(&mut hdr).await.is_err()
                                    || hdr[0] != TUIC_VERSION
                                {
                                    return;
                                }
                                match hdr[1] {
                                    CMD_DISSOCIATE => {
                                        let mut id = [0u8; 2];
                                        if recv.read_exact(&mut id).await.is_ok() {
                                            sess_u
                                                .lock()
                                                .await
                                                .remove(&u16::from_be_bytes(id));
                                        }
                                    }
                                    CMD_PACKET => {
                                        let mut rest = [0u8; 8];
                                        if recv.read_exact(&mut rest).await.is_err() {
                                            return;
                                        }
                                        let assoc_id = u16::from_be_bytes([rest[0], rest[1]]);
                                        let pkt_id = u16::from_be_bytes([rest[2], rest[3]]);
                                        let frag_total = rest[4];
                                        let frag_id = rest[5];
                                        let size = usize::from(u16::from_be_bytes([rest[6], rest[7]]));
                                        let Ok(addr) =
                                            read_tuic_addr(&mut recv, Network::UDP).await
                                        else {
                                            return;
                                        };
                                        let mut data = vec![0u8; size];
                                        if recv.read_exact(&mut data).await.is_err() {
                                            return;
                                        }
                                        if let Some((dest, payload)) = asm_u.lock().await.push(
                                            assoc_id, pkt_id, frag_total, frag_id, addr, data,
                                        ) {
                                            dispatch_server_udp(
                                                &conn_u,
                                                &disp_u,
                                                &tag_u,
                                                source,
                                                &user_u,
                                                default_level,
                                                &sess_u,
                                                assoc_id,
                                                true,
                                                dest,
                                                payload,
                                            )
                                            .await;
                                        }
                                    }
                                    _ => {}
                                }
                            });
                        }
                    });
                }
            });
        }
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
async fn dispatch_server_udp(
    conn: &quinn::Connection,
    dispatcher: &Arc<dyn Dispatcher>,
    tag: &str,
    source: SocketAddr,
    user: &ServerUser,
    default_level: u32,
    sessions: &Arc<Mutex<HashMap<u16, mpsc::Sender<UdpPacket>>>>,
    assoc_id: u16,
    use_quic_udp: bool,
    dest: Destination,
    payload: Bytes,
) {
    let tx = {
        let mut guard = sessions.lock().await;
        if let Some(existing) = guard.get(&assoc_id) {
            existing.clone()
        } else {
            let (tx, rx) = mpsc::channel(128);
            guard.insert(assoc_id, tx.clone());
            let mut ctx = SessionContext::new(tag, source, dest.clone());
            ctx.inbound_protocol = "tuic".into();
            if !user.name.is_empty() {
                ctx.user_email = Some(user.name.clone());
            }
            ctx.user_level = if user.level != 0 {
                user.level
            } else {
                default_level
            };
            let sess = ServerUdpSession {
                rx,
                conn: conn.clone(),
                assoc_id,
                use_quic_udp,
                next_pkt: AtomicU16::new(0),
            };
            let disp = Arc::clone(dispatcher);
            let sessions_drop = Arc::clone(sessions);
            tokio::spawn(async move {
                if let Err(e) = disp.dispatch_udp(ctx, Box::new(sess)).await {
                    RecordGeneral(
                        Severity::Debug,
                        None,
                        "proxy/tuic",
                        &format!("UDP assoc {assoc_id} closed: {e}"),
                    );
                }
                sessions_drop.lock().await.remove(&assoc_id);
            });
            tx
        }
    };
    let _ = tx
        .send(UdpPacket {
            payload,
            source: Some(source),
            destination: dest,
        })
        .await;
}

pub fn NewClient(
    cfg: &OutboundDetourConfig,
    _ctx: &ProxyBuildContext,
) -> Result<Arc<dyn OutboundHandler>> {
    let settings: TuicClientConfig = cfg.settings_as()?;
    let uuid = Uuid::parse_str(&settings.UUID)
        .map_err(|_| XrayError::Config("invalid TUIC UUID".into()))?;
    let tls = effective_tls(settings.Tls.as_ref(), cfg.StreamSetting.as_ref());
    let use_quic_udp = settings.UdpRelayMode.eq_ignore_ascii_case("quic");
    Ok(Arc::new(Outbound {
        tag: cfg.Tag.clone(),
        host: settings.Address,
        port: settings.Port,
        uuid: *uuid.as_bytes(),
        password: settings.Password,
        tls,
        use_quic_udp,
        next_assoc: AtomicU16::new(1),
        next_pkt: AtomicU16::new(1),
        state: Mutex::new(None),
    }))
}

pub fn NewServer(
    cfg: &InboundDetourConfig,
    _ctx: &ProxyBuildContext,
) -> Result<Arc<dyn InboundHandler>> {
    let settings: TuicServerConfig = cfg.settings_as()?;
    let mut users = HashMap::new();
    for u in settings.Users {
        let uuid = Uuid::parse_str(&u.UUID)
            .map_err(|_| XrayError::Config("invalid TUIC user UUID".into()))?;
        users.insert(
            *uuid.as_bytes(),
            ServerUser {
                name: u.Name,
                password: u.Password,
                level: u.Level,
            },
        );
    }
    let tls = effective_tls(settings.Tls.as_ref(), cfg.StreamSetting.as_ref());
    Ok(Arc::new(Inbound {
        cfg: cfg.clone(),
        users: Arc::new(users),
        tls,
        user_level: settings.UserLevel,
    }))
}
