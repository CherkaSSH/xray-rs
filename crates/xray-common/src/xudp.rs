//! XUDP uses mux session zero. The first request may carry a stable association
//! ID. Later requests and responses carry an optional per-packet UDP endpoint.

use std::{env, io::Write, sync::LazyLock};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use bytes::Bytes;
use rand::{RngCore, rngs::OsRng};
use tokio::io::AsyncRead;

use crate::{
    Destination, Network, Result, UdpPacket, XrayError,
    mux::{FrameMetadata, MAX_PACKET_SIZE, SessionStatus},
};

pub type GlobalID = [u8; 8];
const MAX_PAYLOAD: usize = MAX_PACKET_SIZE - 666;

fn base_key(raw: &str) -> Option<[u8; 32]> {
    if raw.is_empty() {
        let mut key = [0; 32];
        OsRng.fill_bytes(&mut key);
        Some(key)
    } else {
        URL_SAFE_NO_PAD.decode(raw).ok()?.try_into().ok()
    }
}

static BASE_KEY: LazyLock<Option<[u8; 32]>> = LazyLock::new(|| {
    let raw = env::var("xray.xudp.basekey")
        .or_else(|_| env::var("XRAY_XUDP_BASEKEY"))
        .unwrap_or_default();
    base_key(&raw)
});
static SHOW: LazyLock<bool> = LazyLock::new(|| {
    env::var("xray.xudp.show")
        .or_else(|_| env::var("XRAY_XUDP_SHOW"))
        .is_ok_and(|s| s.eq_ignore_ascii_case("true"))
});

fn keyed_id(key: &[u8; 32], source: &Destination) -> GlobalID {
    let mut hasher = blake3::Hasher::new_keyed(key);
    write!(hasher, "{source}").expect("BLAKE3 hasher writes are infallible");
    let mut id = [0; 8];
    hasher.finalize_xof().fill(&mut id);
    id
}

/// The all-zero ID denotes an association scoped to the current carrier only.
pub fn GetGlobalID(inbound: &str, source: &Destination) -> Result<GlobalID> {
    if source.Network != Network::UDP
        || !matches!(inbound, "dokodemo-door" | "socks" | "shadowsocks" | "tun")
    {
        return Ok([0; 8]);
    }
    let key = BASE_KEY.as_ref().ok_or_else(|| {
        XrayError::Config("xray.xudp.basekey must encode 32 unpadded base64url bytes".into())
    })?;
    let id = keyed_id(key, source);
    if *SHOW {
        tracing::info!(%source, ?id, "XUDP association");
    }
    Ok(id)
}

pub struct PacketWriter {
    first: Option<Destination>,
    global_id: GlobalID,
}

impl PacketWriter {
    /// A non-UDP target starts in response mode, sending only KEEP frames.
    pub fn NewPacketWriter(dest: Destination, global_id: GlobalID) -> Self {
        Self {
            first: (dest.Network == Network::UDP).then_some(dest),
            global_id,
        }
    }

    /// Empty and oversized datagrams are discarded without consuming the NEW frame.
    /// A tagged first datagram includes the global ID even when it is all zeros.
    pub fn frame(
        &mut self,
        payload: Bytes,
        destination: Option<Destination>,
    ) -> Option<FrameMetadata> {
        if payload.is_empty() || payload.len() > MAX_PAYLOAD {
            return None;
        }
        let mut frame = if let Some(first) = self.first.take() {
            let mut f = FrameMetadata::new(0, SessionStatus::New);
            f.Target = Some(first);
            f.GlobalID = destination.map(|_| self.global_id);
            f
        } else {
            let mut f = FrameMetadata::new(0, SessionStatus::Keep);
            f.Target = destination.map(|mut dest| {
                dest.Network = Network::UDP;
                dest
            });
            f
        };
        frame.data = Some(payload);
        Some(frame)
    }
}

/// Read a reply, consuming heartbeats and empty frames before returning a datagram.
/// Run this in the stream's reader task, not in a cancellable `select!` branch.
pub async fn read_packet(
    r: &mut (impl AsyncRead + Unpin + ?Sized),
    fallback: &Destination,
) -> Result<UdpPacket> {
    loop {
        let frame = FrameMetadata::Unmarshal(r, false).await?;
        match frame.SessionStatus {
            SessionStatus::KeepAlive => continue,
            SessionStatus::Keep if !frame.error => {}
            _ => return Err(XrayError::Closed),
        }
        let Some(payload) = frame.data else { continue };
        if payload.is_empty() {
            continue;
        }
        if payload.len() > MAX_PACKET_SIZE {
            return Err(XrayError::Protocol("oversized XUDP packet".into()));
        }
        let mut destination = frame.Target.unwrap_or_else(|| fallback.clone());
        destination.Network = Network::UDP;
        return Ok(UdpPacket {
            payload,
            source: None,
            destination,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn association_source_format_and_eligibility() -> Result<()> {
        let source = "udp:[::1]:1345".parse()?;
        let key = [0xff; 32];
        assert_eq!(base_key(&URL_SAFE_NO_PAD.encode(key)), Some(key));
        assert_eq!(base_key("YQ"), None);
        let expected = blake3::keyed_hash(&key, b"udp:[::1]:1345");
        assert_eq!(keyed_id(&key, &source), expected.as_bytes()[..8]);
        assert_eq!(GetGlobalID("vless", &source)?, [0; 8]);
        assert_eq!(
            GetGlobalID("socks", &"tcp:127.0.0.1:1345".parse()?)?,
            [0; 8]
        );
        Ok(())
    }

    #[tokio::test]
    async fn xudp_read_write() -> Result<()> {
        // common/xudp/xudp_test.go: TestXudpReadWrite.
        let addr: Destination = "tcp:127.0.0.1:1345".parse()?;
        let mut writer = PacketWriter::NewPacketWriter(addr.clone(), [0; 8]);
        let frame = writer.frame(Bytes::from_static(b"a"), Some(addr)).unwrap();
        let mut wire = vec![];
        frame.WriteTo(&mut wire)?;
        assert_eq!(hex::encode(&wire), "000c00000201020541017f000001000161");
        let pkt = read_packet(&mut &wire[..], &"udp:0.0.0.0:0".parse()?).await?;
        assert_eq!(pkt.payload, b"a"[..]);
        assert_eq!(pkt.destination.to_string(), "udp:127.0.0.1:1345");
        Ok(())
    }

    #[tokio::test]
    async fn association_then_addressed_and_untagged_datagrams() -> Result<()> {
        let dest: Destination = "udp:127.0.0.1:53".parse()?;
        let mut writer = PacketWriter::NewPacketWriter(dest.clone(), *b"12345678");
        assert!(writer.frame(Bytes::new(), None).is_none());
        assert!(
            writer
                .frame(vec![0; MAX_PAYLOAD + 1].into(), None)
                .is_none()
        );
        let first = writer
            .frame(Bytes::from_static(b"q"), Some(dest.clone()))
            .unwrap();
        let mut wire = vec![];
        first.WriteTo(&mut wire)?;
        assert_eq!(
            hex::encode(&wire),
            "001400000101020035017f0000013132333435363738000171"
        );
        assert_eq!(
            FrameMetadata::Unmarshal(&mut &wire[..], false).await?,
            first
        );
        wire.clear();
        let other: Destination = "udp:example.org:443".parse()?;
        for target in [Some(other.clone()), None] {
            writer
                .frame(Bytes::from_static(b"r"), target)
                .unwrap()
                .WriteTo(&mut wire)?;
        }
        let mut reader = &wire[..];
        assert_eq!(read_packet(&mut reader, &dest).await?.destination, other);
        assert_eq!(read_packet(&mut reader, &dest).await?.destination, dest);
        assert!(reader.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn padding_heartbeat_and_end() -> Result<()> {
        let mut reader =
            &b"\0\x04\0\0\x04\x01\0\x01X\0\x06\0\0\x02\x01\0\0\0\x01Y\0\x04\0\0\x03\0"[..];
        let fallback = "udp:example.com:123".parse()?;
        let p = read_packet(&mut reader, &fallback).await?;
        assert_eq!(p.payload, b"Y"[..]);
        assert_eq!(p.destination, fallback);
        assert!(matches!(
            read_packet(&mut reader, &fallback).await,
            Err(XrayError::Closed)
        ));
        Ok(())
    }
}
