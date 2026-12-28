#![allow(non_snake_case, non_camel_case_types, non_upper_case_globals)]
//! Hysteria v2 proxy framing: TCP request/response headers and UDP datagram
//! fragmentation/reassembly.

use bytes::Bytes;
use rand::Rng;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use xray_common::{Destination, Result, XrayError};

use xray_transport::hysteria::{MaxDatagramFrameSize, TcpRequestPadding, TcpResponsePadding};

pub const MaxAddressLength: usize = 2048;
pub const MaxMessageLength: usize = 2048;
pub const MaxPaddingLength: usize = 4096;

const MAX_VARINT_1: u64 = 63;
const MAX_VARINT_2: u64 = 16383;
const MAX_VARINT_4: u64 = 1_073_741_823;

/// Maximum serialized UDP message size we emit in one QUIC datagram. It
/// includes the 4-byte leading session id slot populated by the transport.
const MAX_UDP_MESSAGE_SIZE: usize = MaxDatagramFrameSize - 100;

fn varint_len(value: u64) -> usize {
    if value <= MAX_VARINT_1 {
        1
    } else if value <= MAX_VARINT_2 {
        2
    } else if value <= MAX_VARINT_4 {
        4
    } else {
        8
    }
}

fn varint_put(buf: &mut [u8], value: u64) -> usize {
    if value <= MAX_VARINT_1 {
        buf[0] = value as u8;
        1
    } else if value <= MAX_VARINT_2 {
        buf[0] = ((value >> 8) as u8) | 0x40;
        buf[1] = value as u8;
        2
    } else if value <= MAX_VARINT_4 {
        buf[0] = ((value >> 24) as u8) | 0x80;
        buf[1] = (value >> 16) as u8;
        buf[2] = (value >> 8) as u8;
        buf[3] = value as u8;
        4
    } else {
        buf[0] = ((value >> 56) as u8) | 0xc0;
        buf[1] = (value >> 48) as u8;
        buf[2] = (value >> 40) as u8;
        buf[3] = (value >> 32) as u8;
        buf[4] = (value >> 24) as u8;
        buf[5] = (value >> 16) as u8;
        buf[6] = (value >> 8) as u8;
        buf[7] = value as u8;
        8
    }
}

fn varint_parse(input: &[u8]) -> Result<(u64, usize)> {
    if input.is_empty() {
        return Err(XrayError::Protocol("invalid varint: empty".into()));
    }
    let first = input[0];
    let len = match first >> 6 {
        0 => 1,
        1 => 2,
        2 => 4,
        _ => 8,
    };
    if input.len() < len {
        return Err(XrayError::Protocol("invalid varint: truncated".into()));
    }
    let mut value = u64::from(first & 0x3f);
    for byte in &input[1..len] {
        value = (value << 8) | u64::from(*byte);
    }
    Ok((value, len))
}

async fn read_varint(r: &mut (impl AsyncRead + Unpin + ?Sized)) -> Result<u64> {
    let first = r.read_u8().await.map_err(XrayError::Io)?;
    let len = match first >> 6 {
        0 => 1,
        1 => 2,
        2 => 4,
        _ => 8,
    };
    let mut value = u64::from(first & 0x3f);
    let mut rest = [0u8; 8];
    if len > 1 {
        r.read_exact(&mut rest[..len - 1])
            .await
            .map_err(XrayError::Io)?;
        for byte in &rest[..len - 1] {
            value = (value << 8) | u64::from(*byte);
        }
    }
    Ok(value)
}

// TCPRequest format:
// Address length (QUIC varint)
// Address (bytes)
// Padding length (QUIC varint)
// Padding (bytes)

pub async fn ReadTCPRequest(r: &mut (impl AsyncRead + Unpin + ?Sized)) -> Result<String> {
    let addr_len = read_varint(r).await?;
    if addr_len == 0 || addr_len > MaxAddressLength as u64 {
        return Err(XrayError::Protocol("invalid address length".into()));
    }
    let mut addr_buf = vec![0u8; addr_len as usize];
    r.read_exact(&mut addr_buf).await.map_err(XrayError::Io)?;
    let padding_len = read_varint(r).await?;
    if padding_len > MaxPaddingLength as u64 {
        return Err(XrayError::Protocol("invalid padding length".into()));
    }
    if padding_len > 0 {
        let mut discard = vec![0u8; padding_len as usize];
        r.read_exact(&mut discard).await.map_err(XrayError::Io)?;
    }
    String::from_utf8(addr_buf).map_err(|_| XrayError::Protocol("invalid address encoding".into()))
}

pub async fn WriteTCPRequest(w: &mut (impl AsyncWrite + Unpin + ?Sized), addr: &str) -> Result<()> {
    let padding = TcpRequestPadding.r#gen();
    let padding_len = padding.len();
    let addr_len = addr.len();
    let size =
        varint_len(addr_len as u64) + addr_len + varint_len(padding_len as u64) + padding_len;
    let mut buf = vec![0u8; size];
    let mut i = varint_put(&mut buf, addr_len as u64);
    buf[i..i + addr_len].copy_from_slice(addr.as_bytes());
    i += addr_len;
    i += varint_put(&mut buf[i..], padding_len as u64);
    buf[i..i + padding_len].copy_from_slice(padding.as_bytes());
    w.write_all(&buf).await.map_err(XrayError::Io)?;
    Ok(())
}

// TCPResponse format:
// Status (byte, 0=ok, 1=error)
// Message length (QUIC varint)
// Message (bytes)
// Padding length (QUIC varint)
// Padding (bytes)

pub async fn ReadTCPResponse(r: &mut (impl AsyncRead + Unpin + ?Sized)) -> Result<(bool, String)> {
    let status = r.read_u8().await.map_err(XrayError::Io)?;
    let msg_len = read_varint(r).await?;
    if msg_len > MaxMessageLength as u64 {
        return Err(XrayError::Protocol("invalid message length".into()));
    }
    let mut msg_buf = vec![0u8; msg_len as usize];
    if msg_len > 0 {
        r.read_exact(&mut msg_buf).await.map_err(XrayError::Io)?;
    }
    let padding_len = read_varint(r).await?;
    if padding_len > MaxPaddingLength as u64 {
        return Err(XrayError::Protocol("invalid padding length".into()));
    }
    if padding_len > 0 {
        let mut discard = vec![0u8; padding_len as usize];
        r.read_exact(&mut discard).await.map_err(XrayError::Io)?;
    }
    let msg = String::from_utf8(msg_buf).unwrap_or_default();
    Ok((status == 0, msg))
}

pub async fn WriteTCPResponse(
    w: &mut (impl AsyncWrite + Unpin + ?Sized),
    ok: bool,
    msg: &str,
) -> Result<()> {
    let padding = TcpResponsePadding.r#gen();
    let padding_len = padding.len();
    let msg_len = msg.len();
    let size =
        1 + varint_len(msg_len as u64) + msg_len + varint_len(padding_len as u64) + padding_len;
    let mut buf = vec![0u8; size];
    buf[0] = if ok { 0 } else { 1 };
    let mut i = varint_put(&mut buf[1..], msg_len as u64);
    buf[1 + i..1 + i + msg_len].copy_from_slice(msg.as_bytes());
    i += msg_len;
    i += varint_put(&mut buf[1 + i..], padding_len as u64);
    buf[1 + i..1 + i + padding_len].copy_from_slice(padding.as_bytes());
    w.write_all(&buf).await.map_err(XrayError::Io)?;
    Ok(())
}

// UDPMessage format:
// Session ID (uint32 BE)
// Packet ID (uint16 BE)
// Fragment ID (uint8)
// Fragment count (uint8)
// Address length (QUIC varint)
// Address (bytes)
// Data...

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UDPMessage {
    pub SessionID: u32,
    pub PacketID: u16,
    pub FragID: u8,
    pub FragCount: u8,
    pub Addr: String,
    pub Data: Vec<u8>,
}

impl UDPMessage {
    pub fn HeaderSize(&self) -> usize {
        let addr_len = self.Addr.len();
        4 + 2 + 1 + 1 + varint_len(addr_len as u64) + addr_len
    }

    pub fn Size(&self) -> usize {
        self.HeaderSize() + self.Data.len()
    }

    pub fn Serialize(&self, buf: &mut [u8]) -> isize {
        if buf.len() < self.Size() {
            return -1;
        }
        buf[4..6].copy_from_slice(&self.PacketID.to_be_bytes());
        buf[6] = self.FragID;
        buf[7] = self.FragCount;
        let mut i = varint_put(&mut buf[8..], self.Addr.len() as u64);
        buf[8 + i..8 + i + self.Addr.len()].copy_from_slice(self.Addr.as_bytes());
        i += self.Addr.len();
        buf[8 + i..8 + i + self.Data.len()].copy_from_slice(&self.Data);
        (8 + i + self.Data.len()) as isize
    }
}

pub fn ParseUDPMessage(msg: &[u8]) -> Result<UDPMessage> {
    if msg.len() < 8 {
        return Err(XrayError::Protocol("unexpected EOF".into()));
    }
    let (addr_len, n) = varint_parse(&msg[8..])?;
    if addr_len == 0 || addr_len > MaxMessageLength as u64 {
        return Err(XrayError::Protocol("invalid address length".into()));
    }
    let bs = &msg[8 + n..];
    if bs.len() <= addr_len as usize {
        return Err(XrayError::Protocol("invalid message length".into()));
    }
    let addr_len = addr_len as usize;
    let addr = String::from_utf8(bs[..addr_len].to_vec())
        .map_err(|_| XrayError::Protocol("invalid address encoding".into()))?;
    Ok(UDPMessage {
        SessionID: u32::from_be_bytes([msg[0], msg[1], msg[2], msg[3]]),
        PacketID: u16::from_be_bytes([msg[4], msg[5]]),
        FragID: msg[6],
        FragCount: msg[7],
        Addr: addr,
        Data: bs[addr_len..].to_vec(),
    })
}

pub fn FragUDPMessage(m: &UDPMessage, max_size: usize) -> Vec<UDPMessage> {
    if m.Size() <= max_size {
        return vec![m.clone()];
    }
    let max_payload_size = max_size.saturating_sub(m.HeaderSize());
    if max_payload_size == 0 {
        return Vec::new();
    }
    let frag_count = m.Data.len().div_ceil(max_payload_size);
    if frag_count > 255 {
        return Vec::new();
    }
    let mut frags = Vec::with_capacity(frag_count);
    let mut off = 0;
    for frag_id in 0..frag_count {
        let remaining = m.Data.len() - off;
        let payload_size = remaining.min(max_payload_size);
        let mut frag = m.clone();
        frag.FragID = frag_id as u8;
        frag.FragCount = frag_count as u8;
        frag.Data = m.Data[off..off + payload_size].to_vec();
        frags.push(frag);
        off += payload_size;
    }
    frags
}

/// Handles defragmentation of UDP messages. Like upstream, only one packet ID
/// is tracked at a time; a new packet ID discards incomplete state.
#[derive(Debug, Default)]
pub struct Defragger {
    pktID: u16,
    frags: Vec<Option<UDPMessage>>,
    count: u8,
    size: usize,
}

impl Defragger {
    pub fn Feed(&mut self, m: UDPMessage) -> Option<UDPMessage> {
        if m.FragCount <= 1 {
            return Some(m);
        }
        if m.FragID >= m.FragCount {
            return None;
        }
        if m.PacketID != self.pktID || m.FragCount as usize != self.frags.len() {
            self.pktID = m.PacketID;
            self.frags = vec![None; m.FragCount as usize];
            self.count = 0;
            self.size = 0;
        }
        let slot = &mut self.frags[m.FragID as usize];
        if slot.is_none() {
            self.size += m.Data.len();
            self.count += 1;
            *slot = Some(m.clone());
            if self.count == self.frags.len() as u8 {
                let mut data = Vec::with_capacity(self.size);
                for frag in self.frags.iter().flatten() {
                    data.extend_from_slice(&frag.Data);
                }
                let mut assembled = m;
                assembled.Data = data;
                assembled.FragID = 0;
                assembled.FragCount = 1;
                self.frags.clear();
                self.count = 0;
                self.size = 0;
                return Some(assembled);
            }
        }
        None
    }
}

/// Writes UDPMessage datagrams to a QUIC datagram stream. Not safe for
/// concurrent writes.
pub struct UDPWriter<W: AsyncWrite + Unpin> {
    writer: W,
    addr: String,
    max_size: usize,
}

impl<W: AsyncWrite + Unpin> UDPWriter<W> {
    pub fn new(writer: W, addr: impl Into<String>) -> Self {
        Self {
            writer,
            addr: addr.into(),
            max_size: MAX_UDP_MESSAGE_SIZE,
        }
    }

    pub fn with_max_size(writer: W, addr: impl Into<String>, max_size: usize) -> Self {
        Self {
            writer,
            addr: addr.into(),
            max_size,
        }
    }

    pub async fn SendMessage(&mut self, msg: &UDPMessage) -> Result<()> {
        let mut buf = vec![0u8; msg.Size()];
        let n = msg.Serialize(&mut buf);
        if n < 0 {
            return Ok(());
        }
        self.writer
            .write_all(&buf[..n as usize])
            .await
            .map_err(XrayError::Io)?;
        Ok(())
    }

    pub async fn write_packet(&mut self, data: &[u8], addr: &str) -> Result<()> {
        let addr = if addr.is_empty() { &self.addr } else { addr };
        let mut msg = UDPMessage {
            PacketID: 0,
            FragCount: 1,
            FragID: 0,
            Addr: addr.to_owned(),
            Data: data.to_vec(),
            ..Default::default()
        };
        if msg.Size() <= self.max_size {
            self.SendMessage(&msg).await?;
            return Ok(());
        }
        let packet_id = rand::thread_rng().gen_range(1..=u16::MAX);
        msg.PacketID = packet_id;
        let frags = FragUDPMessage(&msg, self.max_size);
        for frag in &frags {
            self.SendMessage(frag).await?;
        }
        let _ = packet_id;
        Ok(())
    }
}

/// Reads UDPMessage datagrams from a QUIC datagram stream. Not safe for
/// concurrent reads.
pub struct UDPReader<R: AsyncRead + Unpin> {
    reader: R,
    df: Defragger,
    last_addr: String,
    last_dest: Option<Destination>,
    packet: Vec<u8>,
}

impl<R: AsyncRead + Unpin> UDPReader<R> {
    pub fn new(reader: R) -> Self {
        Self {
            reader,
            df: Defragger::default(),
            last_addr: String::new(),
            last_dest: None,
            packet: vec![0u8; 65535],
        }
    }

    pub async fn ReadFrom(&mut self, p: &mut [u8]) -> Result<(usize, Destination)> {
        loop {
            let n = self
                .reader
                .read(&mut self.packet)
                .await
                .map_err(XrayError::Io)?;
            if n == 0 {
                return Err(XrayError::Closed);
            }
            let Ok(msg) = ParseUDPMessage(&self.packet[..n]) else {
                continue;
            };
            let df_msg = match self.df.Feed(msg.clone()) {
                Some(m) => m,
                None => continue,
            };
            if df_msg.Addr != self.last_addr || self.last_dest.is_none() {
                let dest: Destination = match format!("udp:{}", df_msg.Addr).parse() {
                    Ok(dest) => dest,
                    Err(_) => continue,
                };
                self.last_addr = df_msg.Addr.clone();
                self.last_dest = Some(dest);
            }
            let Some(dest) = self.last_dest.clone() else {
                continue;
            };
            if p.len() < df_msg.Data.len() {
                continue;
            }
            let n = df_msg.Data.len();
            p[..n].copy_from_slice(&df_msg.Data);
            return Ok((n, dest));
        }
    }
}

/// PacketConn adapter over a Hysteria UDP stream pair. The reader and writer
/// are guarded by mutexes so the adapter is `Sync` despite non-`Sync` stream
/// halves; `PacketConn` only ever accesses them through `&mut self`.
pub struct UdpTunnelConn<R: AsyncRead + Unpin, W: AsyncWrite + Unpin> {
    reader: std::sync::Mutex<UDPReader<R>>,
    writer: std::sync::Mutex<UDPWriter<W>>,
    pending: Option<xray_common::UdpPacket>,
}

impl<R: AsyncRead + Unpin, W: AsyncWrite + Unpin> UdpTunnelConn<R, W> {
    pub fn new(
        reader: UDPReader<R>,
        writer: UDPWriter<W>,
        pending: Option<xray_common::UdpPacket>,
    ) -> Self {
        Self {
            reader: std::sync::Mutex::new(reader),
            writer: std::sync::Mutex::new(writer),
            pending,
        }
    }
}

#[async_trait::async_trait]
impl<R, W> xray_common::PacketConn for UdpTunnelConn<R, W>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    async fn read_packet(&mut self) -> Result<xray_common::UdpPacket> {
        if let Some(packet) = self.pending.take() {
            return Ok(packet);
        }
        let mut buf = vec![0u8; 65535];
        let reader = self.reader.get_mut().unwrap_or_else(|e| e.into_inner());
        let (n, dest) = reader.ReadFrom(&mut buf).await?;
        buf.truncate(n);
        Ok(xray_common::UdpPacket {
            payload: Bytes::from(buf),
            source: None,
            destination: dest,
        })
    }

    async fn write_packet(&mut self, packet: xray_common::UdpPacket) -> Result<()> {
        let addr = packet.destination.NetAddr();
        let writer = self.writer.get_mut().unwrap_or_else(|e| e.into_inner());
        writer.write_packet(&packet.payload, &addr).await
    }

    async fn close(&mut self) -> Result<()> {
        let writer = self.writer.get_mut().unwrap_or_else(|e| e.into_inner());
        let _ = writer.writer.shutdown().await;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;

    #[tokio::test]
    async fn tcp_request_response_roundtrip() -> Result<()> {
        let (mut client, mut server) = tokio::io::duplex(4096);
        let writer = tokio::spawn(async move {
            WriteTCPRequest(&mut client, "example.com:443").await?;
            WriteTCPRequest(&mut client, "[2001:db8::1]:8443").await?;
            let ok = WriteTCPResponse(&mut client, true, "").await;
            let err = WriteTCPResponse(&mut client, false, "boom").await;
            ok?;
            err
        });
        let a = ReadTCPRequest(&mut server).await?;
        let b = ReadTCPRequest(&mut server).await?;
        assert_eq!(a, "example.com:443");
        assert_eq!(b, "[2001:db8::1]:8443");
        let (ok, _) = ReadTCPResponse(&mut server).await?;
        assert!(ok);
        let (ok, msg) = ReadTCPResponse(&mut server).await?;
        assert!(!ok);
        assert_eq!(msg, "boom");
        writer.await.unwrap()?;
        Ok(())
    }

    #[test]
    fn udp_message_roundtrip_and_invalid() -> Result<()> {
        let want = UDPMessage {
            PacketID: 1,
            FragID: 2,
            FragCount: 3,
            Addr: "example.com:443".into(),
            Data: b"hello".to_vec(),
            ..Default::default()
        };
        let mut buf = vec![0u8; want.Size()];
        assert_eq!(want.Serialize(&mut buf), want.Size() as isize);
        let got = ParseUDPMessage(&buf)?;
        assert_eq!(got, want);

        assert!(ParseUDPMessage(&buf[..7]).is_err());
        let mut zero_len = buf.clone();
        zero_len[8] = 0;
        assert!(ParseUDPMessage(&zero_len).is_err());
        let no_data = UDPMessage {
            Addr: want.Addr.clone(),
            ..Default::default()
        };
        let mut no_data_buf = vec![0u8; no_data.Size()];
        no_data.Serialize(&mut no_data_buf);
        assert!(ParseUDPMessage(&no_data_buf).is_err());
        Ok(())
    }

    #[test]
    fn udp_fragment_boundaries_and_defrag() {
        let msg = UDPMessage {
            PacketID: 7,
            FragCount: 1,
            Addr: "a.example:443".into(),
            Data: vec![0xab; 255 * 10],
            ..Default::default()
        };
        let frags = FragUDPMessage(&msg, 10 + msg.HeaderSize());
        assert_eq!(frags.len(), 255);
        for (i, frag) in frags.iter().enumerate() {
            assert_eq!(frag.FragID, i as u8);
            assert_eq!(frag.FragCount, 255);
        }
        assert_eq!(frags[254].Data.len(), 10);

        let too_many = UDPMessage {
            Data: vec![0; 256 * 10],
            ..msg.clone()
        };
        assert!(FragUDPMessage(&too_many, 10 + too_many.HeaderSize()).is_empty());

        let mut df = Defragger::default();
        let mut assembled = None;
        for frag in frags {
            if let Some(m) = df.Feed(frag.clone()) {
                assembled = Some(m);
            }
        }
        let assembled = assembled.expect("assembled");
        assert_eq!(assembled.Data, msg.Data);
        assert_eq!(assembled.FragID, 0);
        assert_eq!(assembled.FragCount, 1);
    }

    #[tokio::test]
    async fn udp_writer_reader_roundtrip_with_fragmentation() -> Result<()> {
        use std::sync::Arc;

        #[derive(Clone)]
        struct DatagramPipe {
            rx: Arc<tokio::sync::Mutex<tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>>>,
            tx: tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
        }

        impl tokio::io::AsyncRead for DatagramPipe {
            fn poll_read(
                self: std::pin::Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
                buf: &mut tokio::io::ReadBuf<'_>,
            ) -> std::task::Poll<io::Result<()>> {
                let mut rx = match self.rx.try_lock() {
                    Ok(rx) => rx,
                    Err(_) => return std::task::Poll::Pending,
                };
                match rx.poll_recv(cx) {
                    std::task::Poll::Ready(Some(data)) => {
                        let n = data.len().min(buf.remaining());
                        buf.put_slice(&data[..n]);
                        std::task::Poll::Ready(Ok(()))
                    }
                    std::task::Poll::Ready(None) => std::task::Poll::Ready(Ok(())),
                    std::task::Poll::Pending => std::task::Poll::Pending,
                }
            }
        }

        impl tokio::io::AsyncWrite for DatagramPipe {
            fn poll_write(
                self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
                buf: &[u8],
            ) -> std::task::Poll<io::Result<usize>> {
                self.tx
                    .send(buf.to_vec())
                    .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "closed"))?;
                std::task::Poll::Ready(Ok(buf.len()))
            }
            fn poll_flush(
                self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<io::Result<()>> {
                std::task::Poll::Ready(Ok(()))
            }
            fn poll_shutdown(
                self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<io::Result<()>> {
                std::task::Poll::Ready(Ok(()))
            }
        }

        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let (read_tx, read_rx) = tokio::sync::mpsc::unbounded_channel();
        let writer_side = DatagramPipe {
            rx: Arc::new(tokio::sync::Mutex::new(read_rx)),
            tx: tx.clone(),
        };
        let reader_side = DatagramPipe {
            rx: Arc::new(tokio::sync::Mutex::new(rx)),
            tx: read_tx,
        };
        let mut writer = UDPWriter::with_max_size(writer_side, "example.com:443", 100);
        let data = vec![b'x'; 200];
        writer.write_packet(&data, "example.com:443").await?;
        drop(tx);
        let mut reader = UDPReader::new(reader_side);
        let mut out = vec![0u8; 1024];
        let (n, dest) = reader.ReadFrom(&mut out).await?;
        assert_eq!(&out[..n], &data[..]);
        assert_eq!(dest.NetAddr(), "example.com:443");
        let _ = UdpTunnelConn::<DatagramPipe, DatagramPipe>::new(reader, writer, None);
        Ok(())
    }
}
