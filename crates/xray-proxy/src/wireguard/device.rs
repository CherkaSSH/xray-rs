use super::{Config, log_inner};
use boringtun::{
    noise::{Packet, Tunn, TunnResult, handshake::parse_handshake_anon, rate_limiter::RateLimiter},
    x25519::PublicKey,
};
use std::{collections::HashMap, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    net::UdpSocket,
    sync::mpsc,
    time::{self, MissedTickBehavior},
};
use xray_common::log::Severity;

pub(super) type Frame = (usize, Vec<u8>);

struct Session {
    tunnel: Tunn,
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
    public: PublicKey,
    limiter: RateLimiter,
    reserved: [u8; 3],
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
        for (index, peer) in config.peers.iter().enumerate() {
            if remote.is_some_and(|(i, _)| i != index) {
                continue;
            }
            let tunnel = Tunn::new(
                config.private.clone(),
                peer.public,
                peer.psk.as_deref().copied(),
                peer.keepalive,
                index as u32,
                None,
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
        // The server leaves reserved bytes unset, matching Xray's server bind.
        let reserved = if connected { config.reserved } else { [0; 3] };
        Self {
            config,
            socket,
            connected,
            sessions,
            keys,
            public,
            limiter: RateLimiter::new(&public, 100),
            reserved,
        }
    }

    pub(super) async fn run(
        mut self,
        mut outgoing: mpsc::Receiver<Frame>,
        incoming: mpsc::Sender<Vec<u8>>,
    ) {
        let mut tick = time::interval(Duration::from_millis(250));
        tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let mut buf = vec![0; 65536];
        let mut scratch = vec![0; 65536];
        loop {
            tokio::select! {
                _ = tick.tick() => {
                    self.limiter.reset_count();
                    for session in self.sessions.values_mut() {
                        let Some(addr) = session.endpoint else { continue };
                        loop {
                            match session.tunnel.update_timers(&mut scratch) {
                                TunnResult::WriteToNetwork(frame) => {
                                    send(&self.socket, self.reserved, self.connected, addr, frame).await;
                                }
                                TunnResult::Err(e) => {
                                    tracing::debug!(error = ?e, "WireGuard timer failed");
                                    break;
                                }
                                _ => break,
                            }
                        }
                    }
                }
                next = outgoing.recv() => {
                    let Some((index, ip)) = next else { break };
                    if let Some(session) = self.sessions.get_mut(&index) && let Some(addr) = session.endpoint
                        && let TunnResult::WriteToNetwork(frame) = session.tunnel.encapsulate(&ip, &mut scratch) {
                        send(&self.socket, self.reserved, self.connected, addr, frame).await;
                    }
                }
                recv = self.socket.recv_from(&mut buf) => match recv {
                    Ok((n, addr)) if n >= 4 => {
                        buf[1..4].fill(0);
                        self.receive(&buf[..n], addr, &mut scratch, &incoming).await;
                    }
                    Ok(_) => (),
                    Err(e) if matches!(e.kind(), std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::ConnectionReset) => tracing::debug!(error=%e, "WireGuard peer unavailable"),
                    Err(e) => { log_inner(Severity::Error, "bind recv err", e); break; }
                }
            }
        }
    }

    async fn receive(
        &mut self,
        data: &[u8],
        addr: SocketAddr,
        scratch: &mut [u8],
        incoming: &mpsc::Sender<Vec<u8>>,
    ) {
        // Check the MAC and rate limit *before* doing DH to look up an initiator.
        let index = match self.limiter.verify_packet(Some(addr.ip()), data, scratch) {
            Ok(Packet::HandshakeInit(packet)) => {
                let Ok(init) = parse_handshake_anon(&self.config.private, &self.public, &packet)
                else {
                    return;
                };
                let Some(&index) = self.keys.get(&init.peer_static_public) else {
                    return;
                };
                index
            }
            Ok(Packet::HandshakeResponse(p)) => (p.receiver_idx >> 8) as usize,
            Ok(Packet::PacketCookieReply(p)) => (p.receiver_idx >> 8) as usize,
            Ok(Packet::PacketData(p)) => (p.receiver_idx >> 8) as usize,
            Err(TunnResult::WriteToNetwork(cookie)) => {
                send(&self.socket, self.reserved, self.connected, addr, cookie).await;
                return;
            }
            Err(_) => return,
        };
        let Some(session) = self.sessions.get_mut(&index) else {
            return;
        };
        let (ip, source) = match session.tunnel.decapsulate(Some(addr.ip()), data, scratch) {
            TunnResult::Err(_) => return,
            TunnResult::WriteToNetwork(packet) => {
                let cookie = packet.first() == Some(&3);
                send(&self.socket, self.reserved, self.connected, addr, packet).await;
                if cookie {
                    return;
                }
                session.endpoint = Some(addr);
                // The initial SYN or UDP datagram was queued pending the handshake.
                while let TunnResult::WriteToNetwork(packet) =
                    session.tunnel.decapsulate(None, &[], scratch)
                {
                    send(&self.socket, self.reserved, self.connected, addr, packet).await;
                }
                return;
            }
            TunnResult::Done => {
                if data[0] == 4 {
                    session.endpoint = Some(addr);
                }
                return;
            }
            TunnResult::WriteToTunnelV4(packet, source) => (packet, source.into()),
            TunnResult::WriteToTunnelV6(packet, source) => (packet, source.into()),
        };
        // Using the same longest-prefix lookup for transmission and admission
        // prevents a catch-all peer from claiming a more specific peer's source.
        if self.config.route(source) == Some(index) {
            session.endpoint = Some(addr);
            // Never wait on the stack here. Its own output may be waiting for us.
            if let Ok(permit) = incoming.try_reserve() {
                permit.send(ip.to_vec());
            }
        }
    }
}

async fn send(
    socket: &UdpSocket,
    reserved: [u8; 3],
    connected: bool,
    addr: SocketAddr,
    frame: &mut [u8],
) {
    if frame.len() < 4 {
        return;
    }
    frame[1..4].copy_from_slice(&reserved);
    let result = if connected {
        socket.send(frame).await
    } else {
        socket.send_to(frame, addr).await
    };
    if let Err(e) = result {
        log_inner(Severity::Error, "bind send err", e);
    }
}
