//! STUN / TURN ChannelData / RTP / DTLS 1.2 encapsulation, AEAD crypto, and UDP/TCP packet link.

use blake2::{Blake2s256, Digest as Blake2Digest};
use chacha20poly1305::{
    ChaCha20Poly1305,
    aead::AeadInPlace,
};
use rand::RngCore;
use std::{net::SocketAddr, sync::Arc};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    sync::{Mutex, mpsc},
};
use xray_common::{Result, XrayError};

// STUN / TURN constants (RFC 5389 / RFC 5766)
const STUN_MAGIC_COOKIE: u32 = 0x2112_A442;
const STUN_BINDING_REQUEST: u16 = 0x0001;
const STUN_BINDING_RESPONSE: u16 = 0x0101;
const TURN_CHANNEL_DATA: u16 = 0x4001;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RtcFlavor {
    Mrtt,
    Qwdtt,
    WdttPlus,
    Csqtt,
    FreeTurn,
    OlcRtc,
    OpenFlux,
}

impl RtcFlavor {
    pub(super) fn from_protocol(name: &str) -> Self {
        match name.trim().to_ascii_lowercase().as_str() {
            "qwdtt" => Self::Qwdtt,
            "wdtt-plus" | "wdttplus" => Self::WdttPlus,
            "csqtt" => Self::Csqtt,
            "freeturn" => Self::FreeTurn,
            "olcrtc" => Self::OlcRtc,
            "openflux" => Self::OpenFlux,
            _ => Self::Mrtt,
        }
    }

    pub(super) fn label(self) -> &'static [u8] {
        match self {
            Self::Mrtt => b"mrtt-v1",
            Self::Qwdtt => b"qwdtt-v1",
            Self::WdttPlus => b"wdttplus-v1",
            Self::Csqtt => b"csqtt-v2.6",
            Self::FreeTurn => b"freeturn-v1",
            Self::OlcRtc => b"olcrtc-v1",
            Self::OpenFlux => b"openflux-v1",
        }
    }

    pub(super) fn default_encap(self) -> EncapMode {
        match self {
            Self::Qwdtt | Self::WdttPlus => EncapMode::Rtp,
            Self::Csqtt | Self::OlcRtc | Self::OpenFlux => EncapMode::Dtls,
            Self::FreeTurn => EncapMode::TurnChannel,
            Self::Mrtt => EncapMode::Rtp,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum EncapMode {
    Rtp,
    Dtls,
    TurnChannel,
}

impl EncapMode {
    pub(super) fn select(flavor: RtcFlavor, explicit: &str, no_dtls: bool) -> Self {
        match explicit.trim().to_ascii_lowercase().as_str() {
            "dtls" => Self::Dtls,
            "wrap" | "rtp" | "srtp" => Self::Rtp,
            "turn" | "channel" => Self::TurnChannel,
            _ => {
                if no_dtls {
                    Self::Rtp
                } else {
                    flavor.default_encap()
                }
            }
        }
    }

    pub(super) fn wrap(self, ssrc: u32, seq: u64, is_handshake: bool, payload: &[u8]) -> Vec<u8> {
        match self {
            Self::Rtp => {
                // RFC 3550 RTP header (12 bytes): V=2, PT=111 (Opus/WebRTC), seq16, ts32, ssrc32.
                let mut out = Vec::with_capacity(12 + payload.len());
                out.push(0x80);
                out.push(if is_handshake { 96 } else { 111 });
                out.extend_from_slice(&(seq as u16).to_be_bytes());
                out.extend_from_slice(&((seq as u32).wrapping_mul(960)).to_be_bytes());
                out.extend_from_slice(&ssrc.to_be_bytes());
                out.extend_from_slice(payload);
                out
            }
            Self::Dtls => {
                // RFC 6347 DTLS 1.2 record header (13 bytes).
                let mut out = Vec::with_capacity(13 + payload.len());
                out.push(if is_handshake { 0x16 } else { 0x17 });
                out.extend_from_slice(&[0xFE, 0xFD]); // DTLS 1.2
                out.extend_from_slice(&(if is_handshake { 0u16 } else { 1u16 }).to_be_bytes());
                let seq_b = seq.to_be_bytes();
                out.extend_from_slice(&seq_b[2..8]); // 48-bit sequence number
                out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
                out.extend_from_slice(payload);
                out
            }
            Self::TurnChannel => {
                // RFC 5766 TURN ChannelData header (4 bytes): [channel: u16 BE][len: u16 BE][data]
                let mut out = Vec::with_capacity(4 + payload.len());
                out.extend_from_slice(&TURN_CHANNEL_DATA.to_be_bytes());
                out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
                out.extend_from_slice(payload);
                out
            }
        }
    }

    pub(super) fn unwrap(raw: &[u8]) -> Option<&[u8]> {
        if raw.len() < 4 {
            return None;
        }
        // RFC 6347 DTLS 1.2 record
        if (raw[0] == 0x16 || raw[0] == 0x17) && raw.len() >= 13 && raw[1] == 0xFE && raw[2] == 0xFD
        {
            let len = u16::from_be_bytes([raw[11], raw[12]]) as usize;
            if 13 + len <= raw.len() {
                return Some(&raw[13..13 + len]);
            }
            return None;
        }
        // RFC 5766 TURN ChannelData (0x4000..=0x7FFF)
        let ch = u16::from_be_bytes([raw[0], raw[1]]);
        if (0x4000..=0x7FFF).contains(&ch) {
            let len = u16::from_be_bytes([raw[2], raw[3]]) as usize;
            if 4 + len <= raw.len() {
                return Some(&raw[4..4 + len]);
            }
            return None;
        }
        // RFC 3550 RTP header (V=2 -> top 2 bits == 0b10)
        if (raw[0] & 0xC0) == 0x80 && raw.len() >= 12 {
            return Some(&raw[12..]);
        }
        None
    }
}

/// Build an RFC 5389 STUN Binding Response if the packet is a STUN Binding Request.
pub(super) fn try_stun_binding_response(pkt: &[u8]) -> Option<Vec<u8>> {
    if pkt.len() < 20 {
        return None;
    }
    let msg_type = u16::from_be_bytes([pkt[0], pkt[1]]);
    let cookie = u32::from_be_bytes([pkt[4], pkt[5], pkt[6], pkt[7]]);
    if msg_type != STUN_BINDING_REQUEST || cookie != STUN_MAGIC_COOKIE {
        return None;
    }
    let mut rsp = vec![0u8; 20];
    rsp[0..2].copy_from_slice(&STUN_BINDING_RESPONSE.to_be_bytes());
    rsp[2..4].copy_from_slice(&0u16.to_be_bytes());
    rsp[4..8].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    rsp[8..20].copy_from_slice(&pkt[8..20]);
    Some(rsp)
}

pub(super) fn build_stun_binding_request() -> [u8; 20] {
    let mut req = [0u8; 20];
    req[0..2].copy_from_slice(&STUN_BINDING_REQUEST.to_be_bytes());
    req[4..8].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    rand::rngs::OsRng.fill_bytes(&mut req[8..20]);
    req
}

pub(super) fn derive_session_key(
    shared: &[u8; 32],
    session_id: &[u8; 4],
    password: &str,
    flavor: RtcFlavor,
) -> [u8; 32] {
    let mut h = Blake2s256::new();
    h.update(shared);
    h.update(session_id);
    h.update(password.as_bytes());
    h.update(flavor.label());
    h.finalize().into()
}

pub(super) fn derive_auth_tag(session_id: &[u8; 4], password: &str, flavor: RtcFlavor) -> [u8; 8] {
    let mut h = Blake2s256::new();
    h.update(b"rtc-auth:");
    h.update(session_id);
    h.update(password.as_bytes());
    h.update(flavor.label());
    let d = h.finalize();
    let mut out = [0u8; 8];
    out.copy_from_slice(&d[..8]);
    out
}

pub(super) fn aead_encrypt(cipher: &ChaCha20Poly1305, dir: u8, seq: u64, plain: &[u8]) -> Result<Vec<u8>> {
    let mut nonce = [0u8; 12];
    nonce[0] = dir;
    nonce[4..12].copy_from_slice(&seq.to_be_bytes());
    let mut buf = plain.to_vec();
    cipher
        .encrypt_in_place((&nonce).into(), b"", &mut buf)
        .map_err(|_| XrayError::Protocol("rtc tunnel encrypt failed".into()))?;
    Ok(buf)
}

pub(super) fn aead_decrypt(cipher: &ChaCha20Poly1305, dir: u8, seq: u64, ct: &[u8]) -> Result<Vec<u8>> {
    let mut nonce = [0u8; 12];
    nonce[0] = dir;
    nonce[4..12].copy_from_slice(&seq.to_be_bytes());
    let mut buf = ct.to_vec();
    cipher
        .decrypt_in_place((&nonce).into(), b"", &mut buf)
        .map_err(|_| XrayError::Auth("rtc tunnel decrypt failed".into()))?;
    Ok(buf)
}

/// Abstract packet transport supporting UDP and TCP TURN framing (`turnTransport: "tcp"`).
pub(super) enum PacketLink {
    Udp(Arc<UdpSocket>, SocketAddr),
    Tcp {
        tx: mpsc::Sender<Vec<u8>>,
        rx: Mutex<mpsc::Receiver<Vec<u8>>>,
    },
}

impl PacketLink {
    pub(super) async fn send(&self, pkt: &[u8]) -> Result<()> {
        match self {
            Self::Udp(sock, peer) => {
                sock.send_to(pkt, *peer).await?;
                Ok(())
            }
            Self::Tcp { tx, .. } => tx
                .send(pkt.to_vec())
                .await
                .map_err(|_| XrayError::Protocol("rtc tcp transport closed".into())),
        }
    }

    pub(super) async fn recv(&self, buf: &mut [u8]) -> Result<usize> {
        match self {
            Self::Udp(sock, _) => {
                let (n, _) = sock.recv_from(buf).await?;
                Ok(n)
            }
            Self::Tcp { rx, .. } => {
                let mut g = rx.lock().await;
                let Some(pkt) = g.recv().await else {
                    return Err(XrayError::Closed);
                };
                let n = pkt.len().min(buf.len());
                buf[..n].copy_from_slice(&pkt[..n]);
                Ok(n)
            }
        }
    }

    pub(super) fn from_tcp(tcp: TcpStream) -> Arc<Self> {
        let _ = tcp.set_nodelay(true);
        let (mut r_half, mut w_half) = tcp.into_split();
        let (tx_out, mut rx_out) = mpsc::channel::<Vec<u8>>(256);
        let (tx_in, rx_in) = mpsc::channel::<Vec<u8>>(256);

        tokio::spawn(async move {
            while let Some(pkt) = rx_out.recv().await {
                let mut frame = Vec::with_capacity(2 + pkt.len());
                frame.extend_from_slice(&(pkt.len() as u16).to_be_bytes());
                frame.extend_from_slice(&pkt);
                if w_half.write_all(&frame).await.is_err() {
                    break;
                }
            }
        });
        tokio::spawn(async move {
            let mut len_b = [0u8; 2];
            while r_half.read_exact(&mut len_b).await.is_ok() {
                let len = u16::from_be_bytes(len_b) as usize;
                let mut pkt = vec![0u8; len];
                if r_half.read_exact(&mut pkt).await.is_err() {
                    break;
                }
                if tx_in.send(pkt).await.is_err() {
                    break;
                }
            }
        });

        Arc::new(Self::Tcp {
            tx: tx_out,
            rx: Mutex::new(rx_in),
        })
    }
}

