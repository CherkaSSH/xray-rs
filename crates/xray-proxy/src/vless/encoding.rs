use super::VISION;
use bytes::BufMut;
use prost::Message;
use std::{
    io,
    net::SocketAddr,
    pin::Pin,
    task::{Context, Poll, ready},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, WriteHalf},
    sync::{Mutex, mpsc},
};
use xray_common::{
    Address, AddressFamily, AsyncStream, BoxedStream, Destination, Network, PacketConn,
    RawBypassHandle, Result, UdpPacket, XrayError, xudp,
};

#[derive(PartialEq, Message)]
pub(super) struct Addons {
    #[prost(string, tag = "1")]
    pub flow: String,
    #[prost(bytes = "vec", tag = "2")]
    pub seed: Vec<u8>,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Request {
    Forward(Destination),
    Mux,
    Reverse,
}

impl Request {
    pub fn destination(&self) -> Destination {
        let name = match self {
            Self::Forward(dest) => return dest.clone(),
            Self::Mux => "v1.mux.cool",
            Self::Reverse => "v1.rvs.cool",
        };
        Destination {
            Network: Network::TCP,
            Address: Address::Domain(name.into()),
            Port: 0,
        }
    }

    pub fn header(&self, id: &[u8; 16], vision: bool) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(if vision { 1450 } else { 64 });
        out.push(0);
        out.extend_from_slice(id);
        if vision {
            let addons = Addons {
                flow: VISION.into(),
                seed: Vec::new(),
            };
            out.push(addons.encoded_len() as u8);
            addons
                .encode(&mut out)
                .map_err(|e| XrayError::Protocol(e.to_string()))?;
        } else {
            out.push(0);
        }
        match self {
            Self::Forward(dest) => {
                out.push(if dest.Network == Network::UDP { 2 } else { 1 });
                dest.encode(AddressFamily::VlessStyle, &mut out)?;
            }
            Self::Mux => out.push(3),
            Self::Reverse => out.push(4),
        }
        Ok(out)
    }

    // Called only after the version + 16-byte identity have authenticated.
    #[allow(dead_code)]
    pub async fn read(r: &mut (impl AsyncRead + Unpin + ?Sized)) -> Result<(Self, Addons)> {
        let size = usize::from(r.read_u8().await?);
        let mut data = [0; 255];
        r.read_exact(&mut data[..size]).await?;
        let addons = Addons::decode(&data[..size])
            .map_err(|e| XrayError::Protocol(format!("VLESS addons: {e}")))?;
        let request = match r.read_u8().await? {
            cmd @ (1 | 2) => {
                let net = if cmd == 1 { Network::TCP } else { Network::UDP };
                Self::Forward(Destination::read_from(r, AddressFamily::VlessStyle, net).await?)
            }
            3 => Self::Mux,
            4 => Self::Reverse,
            _ => return Err(XrayError::Protocol("unknown VLESS command".into())),
        };
        Ok((request, addons))
    }
}

/// The peer can wait for application bytes before it sends its response header.
/// Keep partial header reads across polls, without consuming any body bytes.
pub(super) struct Response {
    stream: BoxedStream,
    header: [u8; 257],
    pos: usize,
}
impl Response {
    pub fn wrap(stream: BoxedStream) -> BoxedStream {
        Box::new(Self {
            stream,
            header: [0; 257],
            pos: 0,
        })
    }
}

pub(super) fn poll_fill(
    stream: &mut BoxedStream,
    cx: &mut Context<'_>,
    buf: &mut [u8],
    pos: &mut usize,
) -> Poll<io::Result<()>> {
    while *pos < buf.len() {
        let mut part = ReadBuf::new(&mut buf[*pos..]);
        ready!(Pin::new(&mut *stream).poll_read(cx, &mut part))?;
        let n = part.filled().len();
        if n == 0 {
            return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
        }
        *pos += n;
    }
    Poll::Ready(Ok(()))
}

impl AsyncRead for Response {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if this.pos <= this.header.len() {
            ready!(poll_fill(
                &mut this.stream,
                cx,
                &mut this.header[..2],
                &mut this.pos
            ))?;
            if this.header[0] != 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid VLESS response version",
                )));
            }
            let end = 2 + usize::from(this.header[1]);
            if end > 2 {
                ready!(poll_fill(
                    &mut this.stream,
                    cx,
                    &mut this.header[..end],
                    &mut this.pos
                ))?;
                Addons::decode(&this.header[2..end])
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            }
            this.pos = this.header.len() + 1;
        }
        Pin::new(&mut this.stream).poll_read(cx, buf)
    }
}
impl AsyncWrite for Response {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}
impl AsyncStream for Response {
    fn local_addr(&self) -> Option<SocketAddr> {
        self.stream.local_addr()
    }
    fn peer_addr(&self) -> Option<SocketAddr> {
        self.stream.peer_addr()
    }
    fn raw_bypass_handle(&self) -> Option<RawBypassHandle> {
        self.stream.raw_bypass_handle()
    }
}

/// VLESS's fixed-destination UDP framing, also used over local registry streams.
pub fn udp_stream(stream: BoxedStream, dest: Destination) -> Box<dyn PacketConn> {
    packets(stream, dest, None)
}

pub(super) fn packets(
    stream: BoxedStream,
    dest: Destination,
    id: Option<xudp::GlobalID>,
) -> Box<dyn PacketConn> {
    let (mut reader, writer) = tokio::io::split(stream);
    let (tx, rx) = mpsc::channel(8);
    let xudp = id.map(|id| xudp::PacketWriter::NewPacketWriter(dest.clone(), id));
    tokio::spawn(async move {
        // Only drop an incomplete frame when the entire connection goes away.
        loop {
            let result = tokio::select! {
                _ = tx.closed() => break,
                packet = async {
                    if id.is_some() { return xudp::read_packet(&mut reader, &dest).await; }
                    let mut data = vec![0; usize::from(reader.read_u16().await?)];
                    reader.read_exact(&mut data).await?;
                    Ok(UdpPacket { payload:data.into(), source:dest.socket_addr(), destination:dest.clone() })
                } => packet,
            };
            let failed = result.is_err();
            if tx.send(result).await.is_err() || failed {
                break;
            }
        }
    });
    Box::new(Packets {
        rx,
        writer: Mutex::new(writer),
        xudp,
        buf: Vec::new(),
    })
}

struct Packets {
    rx: mpsc::Receiver<Result<UdpPacket>>,
    writer: Mutex<WriteHalf<BoxedStream>>,
    xudp: Option<xudp::PacketWriter>,
    buf: Vec<u8>,
}
#[async_trait::async_trait]
impl PacketConn for Packets {
    async fn read_packet(&mut self) -> Result<UdpPacket> {
        self.rx.recv().await.ok_or(XrayError::Closed)?
    }
    async fn write_packet(&mut self, packet: UdpPacket) -> Result<()> {
        self.buf.clear();
        if let Some(writer) = &mut self.xudp {
            let Some(frame) = writer.frame(packet.payload, Some(packet.destination)) else {
                return Ok(());
            };
            frame.WriteTo(&mut self.buf)?;
        } else {
            let size = u16::try_from(packet.payload.len())
                .map_err(|_| XrayError::Protocol("VLESS UDP packet too large".into()))?;
            if size == 0 {
                return Ok(());
            }
            self.buf.reserve(usize::from(size) + 2);
            self.buf.put_u16(size);
            self.buf.extend_from_slice(&packet.payload);
        }
        let w = self.writer.get_mut();
        w.write_all(&self.buf).await?;
        w.flush().await?;
        Ok(())
    }
    async fn close(&mut self) -> Result<()> {
        self.rx.close();
        self.writer.get_mut().shutdown().await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use tokio::io::duplex;

    #[tokio::test]
    async fn request_serialization_and_fragmented_body() -> Result<()> {
        for (request, wire) in [
            (
                Request::Forward("www.example.com:443".parse()?),
                &b"\x01\x01\xbb\x02\x0fwww.example.com"[..],
            ),
            (
                Request::Forward("udp:127.0.0.1:53".parse()?),
                &b"\x02\x00\x35\x01\x7f\x00\x00\x01"[..],
            ),
            (Request::Mux, &[3][..]),
            (Request::Reverse, &[4][..]),
        ] {
            for vision in [false, true] {
                let mut header = request.header(&[7; 16], vision)?;
                assert_eq!(header[0], 0);
                assert_eq!(&header[1..17], &[7; 16]);
                assert_eq!(&header[18 + usize::from(header[17])..], wire);
                if vision {
                    assert_eq!(&header[17..36], b"\x12\x0a\x10xtls-rprx-vision");
                }
                header.extend_from_slice(b"data");
                let (mut tx, mut rx) = duplex(1);
                let (written, read) = tokio::join!(tx.write_all(&header[17..]), async {
                    let (parsed, addons) = Request::read(&mut rx).await?;
                    assert_eq!(parsed, request);
                    assert_eq!(addons.flow, if vision { VISION } else { "" });
                    assert!(addons.seed.is_empty());
                    let mut body = [0; 4];
                    rx.read_exact(&mut body).await?;
                    assert_eq!(&body, b"data");
                    Ok::<_, XrayError>(())
                });
                written?;
                read?;
            }
        }
        assert!(Request::read(&mut &[0, 100][..]).await.is_err());
        assert!(Request::read(&mut &[1, 0xff, 3][..]).await.is_err());
        Ok(())
    }

    #[tokio::test]
    async fn response_is_lazy_and_fragment_safe() -> Result<()> {
        let (client, mut peer) = duplex(1);
        let mut response = Response::wrap(Box::new(client));
        let (server, client) = tokio::join!(
            async {
                assert_eq!(peer.read_u8().await?, 9);
                peer.write_all(b"\x00\x03\x12\x01ahello").await
            },
            async {
                response.write_all(&[9]).await?;
                let mut answer = [0; 5];
                response.read_exact(&mut answer).await?;
                assert_eq!(&answer, b"hello");
                Ok::<_, io::Error>(())
            }
        );
        server?;
        client?;
        Ok(())
    }

    #[tokio::test]
    async fn length_packets_and_single_xudp_keep_boundaries() -> Result<()> {
        let target: Destination = "udp:example.com:9000".parse()?;
        for id in [None, Some([3; 8])] {
            let (a, mut b) = duplex(256);
            let mut client = packets(Box::new(a), target.clone(), id);
            client
                .write_packet(UdpPacket {
                    payload: Bytes::from_static(b"hello"),
                    source: None,
                    destination: target.clone(),
                })
                .await?;
            if id.is_some() {
                let frame = xray_common::mux::FrameMetadata::Unmarshal(&mut b, false).await?;
                assert_eq!(frame.SessionID, 0);
                assert_eq!(frame.GlobalID, id);
                assert_eq!(frame.data.as_deref(), Some(&b"hello"[..]));
                b.write_all(b"\0\x04\0\0\x02\x01\0").await?;
            } else {
                let mut buf = [0; 7];
                b.read_exact(&mut buf).await?;
                assert_eq!(&buf, b"\0\x05hello");
                b.write_all(&[0]).await?;
            }
            assert!(futures_util::poll!(client.read_packet()).is_pending());
            b.write_all(b"\x05reply").await?;
            let reply = client.read_packet().await?;
            assert_eq!(reply.destination, target);
            assert_eq!(reply.payload, &b"reply"[..]);
        }
        Ok(())
    }
}
