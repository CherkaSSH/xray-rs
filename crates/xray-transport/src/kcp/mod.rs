//! Xray mKCP, a reliable byte stream over UDP. The wire format is distinct
//! from the little-endian protocol used by general-purpose KCP libraries.
mod conn;
mod crypto;
mod dialer;
mod header;
mod listener;
mod segment;

use crate::{Dialer, Listener, SystemDialer, hysteria::socket::UdpSocketPacketConn};
use bytes::Bytes;
use crypto::Masks;
use serde::Deserialize;
use serde_json::Value;
use std::{net::SocketAddr, sync::Arc};
use tokio::{net::UdpSocket, sync::mpsc};
use tokio_util::task::AbortOnDropHandle;
use xray_common::{Destination, Network, PacketConn, Result, UdpPacket, XrayError};
use xray_config::{KCPConfig, Mask, SocketConfig};

#[derive(Clone)]
pub(super) enum KcpSocket {
    Raw {
        socket: Arc<UdpSocket>,
        connected: bool,
        local: Option<SocketAddr>,
    },
    Masked {
        local: SocketAddr,
        out: mpsc::UnboundedSender<UdpPacket>,
        _task: Arc<AbortOnDropHandle<()>>,
    },
}

impl KcpSocket {
    pub fn raw(socket: Arc<UdpSocket>) -> Self {
        let connected = socket.peer_addr().is_ok();
        let local = socket.local_addr().ok();
        Self::Raw {
            socket,
            connected,
            local,
        }
    }

    pub fn wrap_masked(
        mut conn: Box<dyn PacketConn>,
        local: SocketAddr,
    ) -> (Self, mpsc::Receiver<(Bytes, Option<SocketAddr>)>) {
        let (out_tx, mut out_rx) = mpsc::unbounded_channel::<UdpPacket>();
        let (in_tx, in_rx) = mpsc::channel::<(Bytes, Option<SocketAddr>)>(1024);
        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    cmd = out_rx.recv() => match cmd {
                        Some(packet) => {
                            if conn.write_packet(packet).await.is_err() {
                                break;
                            }
                        }
                        None => break,
                    },
                    res = conn.read_packet() => match res {
                        Ok(packet) => {
                            if in_tx.try_send((packet.payload, packet.source)).is_err()
                                && in_tx.is_closed()
                            {
                                break;
                            }
                        }
                        Err(XrayError::Closed) => break,
                        Err(_) => continue,
                    },
                }
            }
            let _ = conn.close().await;
        });
        (
            Self::Masked {
                local,
                out: out_tx,
                _task: Arc::new(AbortOnDropHandle::new(task)),
            },
            in_rx,
        )
    }

    pub fn local_addr(&self) -> Option<SocketAddr> {
        match self {
            Self::Raw { local, .. } => *local,
            Self::Masked { local, .. } => Some(*local),
        }
    }

    pub async fn send_to_peer(&self, payload: &[u8], peer: SocketAddr) {
        match self {
            Self::Raw {
                socket,
                connected: true,
                ..
            } => {
                let _ = socket.send(payload).await;
            }
            Self::Raw {
                socket,
                connected: false,
                ..
            } => {
                let _ = socket.send_to(payload, peer).await;
            }
            Self::Masked { local, out, .. } => {
                let _ = out.send(UdpPacket {
                    payload: Bytes::copy_from_slice(payload),
                    source: Some(*local),
                    destination: Destination::from_socket(Network::UDP, peer),
                });
            }
        }
    }

    pub async fn recv_raw(&self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Raw { socket, .. } => socket.recv(buf).await,
            Self::Masked { .. } => std::future::pending().await,
        }
    }
}

/// Project streamSettings.finalmask onto a transport-local copy of kcpSettings.
/// Array order matters: the first mask is the outermost layer on the wire.
pub fn apply_masks(cfg: &mut KCPConfig, finalmask: &Value) -> Result<()> {
    cfg.udp_masks = match finalmask.get("udp") {
        None | Some(Value::Null) => Vec::new(),
        Some(value) => Vec::deserialize(value)
            .map_err(|_| XrayError::Config("invalid mKCP finalmask.udp".into()))?,
    };
    Ok(())
}

struct Settings {
    masks: Masks,
    outer_masks: Vec<Mask>,
    mtu: usize,
    tti: u32,
    send_window: u32,
    recv_window: u32,
    burst: u32,
    multiplier: u32,
}

impl Settings {
    fn new(cfg: &KCPConfig) -> Result<Arc<Self>> {
        if !(21..=65507).contains(&cfg.Mtu)
            || !(10..=1000).contains(&cfg.Tti)
            || cfg.CwndMultiplier == 0
            || cfg.MaxSendingWindow < cfg.Mtu
        {
            return Err(XrayError::Config(
                "invalid mKCP mtu, tti, cwndMultiplier or maxSendingWindow".into(),
            ));
        }
        crate::finalmask::udp::ValidateUdpMasks(&cfg.udp_masks)?;
        let outer_masks: Vec<Mask> = cfg
            .udp_masks
            .iter()
            .filter(|m| !m.Type.eq_ignore_ascii_case("mkcp-legacy"))
            .cloned()
            .collect();
        let masks = Masks::new(cfg)?;
        let mtu = cfg.Mtu;
        let in_flight = |capacity: u32| {
            (u64::from(capacity) * 1024 * 1024 / u64::from(mtu) / u64::from(1000 / cfg.Tti))
                .clamp(8, i32::MAX as u64) as u32
        };
        let buffer = |mb: Option<u32>, default: u32| {
            mb.filter(|&v| v != 0)
                .map_or(default, |v| v.saturating_mul(1024 * 1024) / mtu)
        };
        let send_window = buffer(cfg.write_buffer_size, cfg.MaxSendingWindow / mtu);
        let recv_window = in_flight(cfg.DownCap).min(buffer(cfg.read_buffer_size, u32::MAX));
        Ok(Arc::new(Self {
            masks,
            outer_masks,
            mtu: mtu as usize,
            tti: cfg.Tti,
            send_window,
            recv_window,
            burst: in_flight(cfg.UpCap),
            multiplier: cfg.CwndMultiplier,
        }))
    }

    fn mss(&self) -> usize {
        self.mtu - segment::DATA_HEADER
    }
}

/// Build a UDP-based dialer with a fresh conversation per dial.
pub fn DialKCP(
    base: Arc<dyn SystemDialer>,
    cfg: &KCPConfig,
    sockopt: Option<SocketConfig>,
) -> Result<Arc<dyn Dialer>> {
    Ok(Arc::new(dialer::Dialer::new(
        base,
        Settings::new(cfg)?,
        sockopt,
    )))
}

/// Bind an mKCP listener and demultiplex conversations by address and ID.
pub async fn ListenKCP(addr: SocketAddr, cfg: &KCPConfig) -> Result<Box<dyn Listener>> {
    listener::bind(addr, Settings::new(cfg)?).await
}
