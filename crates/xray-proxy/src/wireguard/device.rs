use super::{
    Config,
    awg::{DEFAULT_UDP_WINDOW, PacketKind, pick_range},
    log_inner,
    noise::{
        CookieChecker, DecapsulateResult, OutboundPacket, PeerTunnel, RateLimiter, TunnelContext,
        addr_bytes, parse_handshake_initiation,
    },
    obfs::stun_binding_request_packet,
};
use rand::rngs::OsRng;
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    net::UdpSocket,
    sync::mpsc,
    time::{self, MissedTickBehavior},
};
use x25519_dalek::PublicKey;
use xray_common::log::Severity;

pub(super) type Frame = (usize, Vec<u8>);

struct Session {
    tunnel: PeerTunnel,
    endpoint: Option<SocketAddr>,
}

/// The server shares a socket across peers. Each outbound socket is dialed by
/// SystemDialer and connected to its own endpoint, which may be IPv4 or IPv6.
pub(super) struct Device {
    config: Arc<Config>,
    socket: UdpSocket,
    connected: bool,
    sessions: HashMap<usize, Session>,
    keys: HashMap<[u8; 32], usize>,
    index_table: HashMap<u32, usize>,
    public: PublicKey,
    cookie_checker: CookieChecker,
    limiter: RateLimiter,
    reserved: [u8; 3],
    use_reserved: bool,
}

impl Device {
    pub(super) fn new(
        config: Arc<Config>,
        socket: UdpSocket,
        remote: Option<(usize, SocketAddr)>,
    ) -> Self {
        let public = PublicKey::from(&config.private);
        let connected = remote.is_some();
        let mut sessions = HashMap::new();
        let mut keys = HashMap::new();
        let mut rng = OsRng;
        for (index, peer) in config.peers.iter().enumerate() {
            if remote.is_some_and(|(i, _)| i != index) {
                continue;
            }
            let tunnel = PeerTunnel::new(
                &config.private,
                peer.public,
                peer.psk.as_deref().copied(),
                peer.keepalive,
                peer.relay.clone(),
                &config.awg,
                &mut rng,
            );
            keys.insert(peer.public.to_bytes(), index);
            sessions.insert(
                index,
                Session {
                    tunnel,
                    endpoint: remote.map(|(_, addr)| addr),
                },
            );
        }
        let standard_headers = config.awg.uses_standard_headers();
        // The server leaves reserved bytes unset, matching Xray's server bind.
        let reserved = if connected && standard_headers {
            config.reserved
        } else {
            [0; 3]
        };
        Self {
            config,
            socket,
            connected,
            sessions,
            keys,
            index_table: HashMap::new(),
            public,
            cookie_checker: CookieChecker::new(&public),
            limiter: RateLimiter::new(),
            reserved,
            use_reserved: standard_headers,
        }
    }

    pub(super) async fn run(
        mut self,
        mut outgoing: mpsc::Receiver<Frame>,
        incoming: mpsc::Sender<Vec<u8>>,
    ) {
        let mut tick = time::interval(Duration::from_millis(250));
        tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let obfs_keepalive_secs = self
            .config
            .obfs
            .as_ref()
            .map_or(0, |o| o.timer_interval_secs());
        let mut last_obfs_keepalive = Instant::now();
        let mut buf = vec![0u8; 65536];
        let mut scratch = Vec::with_capacity(2048);
        let mut cookie_buf = Vec::with_capacity(256);
        let mut rng = OsRng;
        loop {
            tokio::select! {
                _ = tick.tick() => {
                    let now = Instant::now();
                    self.limiter.reset_tick(now);
                    let send_stun_ka = obfs_keepalive_secs > 0
                        && now.saturating_duration_since(last_obfs_keepalive)
                            >= Duration::from_secs(obfs_keepalive_secs);
                    if send_stun_ka {
                        last_obfs_keepalive = now;
                    }
                    let indices: Vec<usize> = self.sessions.keys().copied().collect();
                    for index in indices {
                        let Some(session) = self.sessions.get_mut(&index) else {
                            continue;
                        };
                        let Some(addr) = session.endpoint else { continue };
                        if send_stun_ka {
                            let req = stun_binding_request_packet();
                            send_raw(&self.socket, self.connected, addr, &req).await;
                        }
                        let ctx = TunnelContext {
                            local_private: &self.config.private,
                            local_public: &self.public,
                            awg: &self.config.awg,
                            mtu: self.config.mtu,
                        };
                        let packets = session.tunnel.update_timers(
                            ctx,
                            index,
                            &mut self.index_table,
                            now,
                            &mut rng,
                        );
                        self.send_outbound(addr, packets).await;
                    }
                }
                next = outgoing.recv() => {
                    let Some((index, ip)) = next else { break };
                    let now = Instant::now();
                    if let Some(session) = self.sessions.get_mut(&index)
                        && let Some(addr) = session.endpoint
                    {
                        let ctx = TunnelContext {
                            local_private: &self.config.private,
                            local_public: &self.public,
                            awg: &self.config.awg,
                            mtu: self.config.mtu,
                        };
                        let packets = session.tunnel.encapsulate(
                            ctx,
                            ip,
                            index,
                            &mut self.index_table,
                            now,
                            &mut rng,
                        );
                        self.send_outbound(addr, packets).await;
                    }
                }
                recv = self.socket.recv_from(&mut buf) => match recv {
                    Ok((n, addr)) if n >= 4 => {
                        if let Some(obfs) = self.config.obfs.as_ref() {
                            let (decoded, reply) = obfs.decode(&buf[..n], addr);
                            if let Some(reply) = reply {
                                send_raw(&self.socket, self.connected, addr, &reply).await;
                            }
                            if let Some(mut packet) = decoded
                                && packet.len() >= 4
                            {
                                if self.use_reserved {
                                    packet[1..4].fill(0);
                                }
                                self.receive(
                                    &mut packet,
                                    addr,
                                    &mut scratch,
                                    &mut cookie_buf,
                                    &incoming,
                                    &mut rng,
                                )
                                .await;
                            }
                        } else {
                            if self.use_reserved {
                                buf[1..4].fill(0);
                            }
                            self.receive(
                                &mut buf[..n],
                                addr,
                                &mut scratch,
                                &mut cookie_buf,
                                &incoming,
                                &mut rng,
                            )
                            .await;
                        }
                    }
                    Ok(_) => (),
                    Err(e) if matches!(e.kind(), std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::ConnectionReset) => {
                        tracing::debug!(error = %e, "WireGuard peer unavailable");
                    }
                    Err(e) => {
                        log_inner(Severity::Error, "bind recv err", e);
                        break;
                    }
                }
            }
        }
    }

    async fn receive(
        &mut self,
        packet: &mut [u8],
        addr: SocketAddr,
        scratch: &mut Vec<u8>,
        cookie_buf: &mut Vec<u8>,
        incoming: &mpsc::Sender<Vec<u8>>,
        rng: &mut OsRng,
    ) {
        let Some((kind, padding, end)) = self.config.awg.unwrap_incoming(packet) else {
            return;
        };
        let body = &packet[padding..end];
        let now = Instant::now();

        match kind {
            PacketKind::Initiation => {
                if !self.cookie_checker.check_mac1(body) {
                    return;
                }
                if !self.config.awg.disable_cookies {
                    self.limiter.note_handshake(now);
                    if self.limiter.is_under_load(now) {
                        let (src, src_len) = addr_bytes(addr);
                        if !self.cookie_checker.check_mac2(body, &src[..src_len], now) {
                            self.send_cookie_reply(body, addr, cookie_buf, now, rng)
                                .await;
                            return;
                        }
                        if !self.limiter.allow(addr.ip(), now) {
                            return;
                        }
                    }
                }
                let Some(parsed) =
                    parse_handshake_initiation(&self.config.private, &self.public, body)
                else {
                    return;
                };
                let Some(&index) = self.keys.get(&parsed.peer_static_public) else {
                    return;
                };
                let Some(session) = self.sessions.get_mut(&index) else {
                    return;
                };
                if let Some(resp) = session.tunnel.consume_initiation_and_respond(
                    parsed,
                    index,
                    &mut self.index_table,
                    &self.config.awg,
                    now,
                    rng,
                ) {
                    if !self.connected && session.endpoint != Some(addr) {
                        session.tunnel.reset_udp_window();
                        session.endpoint = Some(addr);
                    }
                    self.send_outbound(addr, vec![resp]).await;
                }
            }
            PacketKind::Response => {
                if !self.cookie_checker.check_mac1(body) {
                    return;
                }
                if !self.config.awg.disable_cookies {
                    self.limiter.note_handshake(now);
                    if self.limiter.is_under_load(now) {
                        let (src, src_len) = addr_bytes(addr);
                        if !self.cookie_checker.check_mac2(body, &src[..src_len], now) {
                            self.send_cookie_reply(body, addr, cookie_buf, now, rng)
                                .await;
                            return;
                        }
                        if !self.limiter.allow(addr.ip(), now) {
                            return;
                        }
                    }
                }
                let receiver_idx = u32::from_le_bytes(body[8..12].try_into().unwrap());
                let Some(&index) = self.index_table.get(&receiver_idx) else {
                    return;
                };
                let Some(session) = self.sessions.get_mut(&index) else {
                    return;
                };
                let ctx = TunnelContext {
                    local_private: &self.config.private,
                    local_public: &self.public,
                    awg: &self.config.awg,
                    mtu: self.config.mtu,
                };
                if let Some(packets) =
                    session
                        .tunnel
                        .consume_response(ctx, body, &mut self.index_table, now, rng)
                {
                    if !self.connected && session.endpoint != Some(addr) {
                        session.tunnel.reset_udp_window();
                        session.endpoint = Some(addr);
                    }
                    self.send_outbound(addr, packets).await;
                }
            }
            PacketKind::CookieReply => {
                let receiver_idx = u32::from_le_bytes(body[4..8].try_into().unwrap());
                let Some(&index) = self.index_table.get(&receiver_idx) else {
                    return;
                };
                if let Some(session) = self.sessions.get_mut(&index) {
                    session.tunnel.consume_cookie_reply(body, now);
                }
            }
            PacketKind::Transport => {
                let receiver_idx = u32::from_le_bytes(body[4..8].try_into().unwrap());
                let Some(&index) = self.index_table.get(&receiver_idx) else {
                    return;
                };
                let Some(session) = self.sessions.get_mut(&index) else {
                    return;
                };
                let ctx = TunnelContext {
                    local_private: &self.config.private,
                    local_public: &self.public,
                    awg: &self.config.awg,
                    mtu: self.config.mtu,
                };
                let Some(result) = session.tunnel.decapsulate_transport(
                    ctx,
                    body,
                    padding,
                    scratch,
                    index,
                    &mut self.index_table,
                    now,
                    rng,
                ) else {
                    return;
                };
                match result {
                    DecapsulateResult::Done => {
                        if !self.connected && session.endpoint != Some(addr) {
                            session.tunnel.reset_udp_window();
                            session.endpoint = Some(addr);
                        }
                    }
                    DecapsulateResult::Send(outbound) => {
                        if !self.connected && session.endpoint != Some(addr) {
                            session.tunnel.reset_udp_window();
                            session.endpoint = Some(addr);
                        }
                        self.send_outbound(addr, outbound).await;
                    }
                    DecapsulateResult::IpPacket { ip, src, outbound } => {
                        // Using the same longest-prefix lookup for transmission and admission
                        // prevents a catch-all peer from claiming a more specific peer's source.
                        if self.config.route(src) == Some(index) {
                            if !self.connected && session.endpoint != Some(addr) {
                                session.tunnel.reset_udp_window();
                                session.endpoint = Some(addr);
                            }
                            // Never wait on the stack here. Its own output may be waiting for us.
                            if let Ok(permit) = incoming.try_reserve() {
                                permit.send(ip.to_vec());
                            }
                        }
                        if !outbound.is_empty() {
                            self.send_outbound(addr, outbound).await;
                        }
                    }
                }
            }
        }
    }

    async fn send_cookie_reply(
        &mut self,
        initiating_msg: &[u8],
        addr: SocketAddr,
        cookie_buf: &mut Vec<u8>,
        now: Instant,
        rng: &mut OsRng,
    ) {
        let sender_idx = u32::from_le_bytes(initiating_msg[4..8].try_into().unwrap());
        let (src, src_len) = addr_bytes(addr);
        let msg_type = pick_range(self.config.awg.h3, rng);
        let reply = self.cookie_checker.create_reply(
            initiating_msg,
            sender_idx,
            &src[..src_len],
            msg_type,
            now,
            rng,
        );
        self.config.awg.wrap_handshake_message(
            PacketKind::CookieReply,
            &reply,
            DEFAULT_UDP_WINDOW,
            None,
            cookie_buf,
            rng,
        );
        self.send_frame(addr, cookie_buf).await;
    }

    async fn send_frame(&self, addr: SocketAddr, frame: &mut [u8]) {
        if frame.len() < 4 {
            return;
        }
        if let Some(obfs) = self.config.obfs.as_ref() {
            if obfs.starts_handshake(frame) {
                let req = stun_binding_request_packet();
                send_raw(&self.socket, self.connected, addr, &req).await;
            }
            if let Some(encoded) = obfs.encode(frame) {
                send_raw(&self.socket, self.connected, addr, &encoded).await;
            }
            return;
        }
        if self.use_reserved {
            frame[1..4].copy_from_slice(&self.reserved);
        }
        send_raw(&self.socket, self.connected, addr, frame).await;
    }

    async fn send_outbound(&self, addr: SocketAddr, packets: Vec<OutboundPacket>) {
        for pkt in packets {
            match pkt {
                OutboundPacket::HandshakeInitiation { prefix, mut packet } => {
                    for junk in prefix {
                        // I1-I5 and junk packets are transmitted verbatim without reserved rewriting.
                        send_raw(&self.socket, self.connected, addr, &junk).await;
                    }
                    self.send_frame(addr, &mut packet).await;
                }
                OutboundPacket::Packet(mut packet) => {
                    self.send_frame(addr, &mut packet).await;
                }
            }
        }
    }
}

async fn send_raw(socket: &UdpSocket, connected: bool, addr: SocketAddr, frame: &[u8]) {
    let result = if connected {
        socket.send(frame).await
    } else {
        socket.send_to(frame, addr).await
    };
    if let Err(e) = result {
        log_inner(Severity::Error, "bind send err", e);
    }
}
