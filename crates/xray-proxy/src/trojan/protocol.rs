use bytes::Bytes;
use sha2::{Digest, Sha224};
use std::net::SocketAddr;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, WriteHalf},
    sync::{Mutex, mpsc},
};
use tokio_util::task::AbortOnDropHandle;
use xray_common::{
    AddressFamily::SocksStyle, BoxedStream, Destination, Network, PacketConn, Result, UdpPacket,
    XrayError,
};

pub(super) type Key = [u8; 56];
const CRLF: &[u8; 2] = b"\r\n";
const MAX_PAYLOAD: usize = 8192;
const TCP: u8 = 1;
const UDP: u8 = 3;

pub(super) fn key(password: &str) -> Result<Key> {
    if password.is_empty() {
        return Err(XrayError::Config("missing Trojan password".into()));
    }
    let mut key = [0; 56];
    hex::encode_to_slice(Sha224::digest(password), &mut key).expect("fixed SHA-224 hex length");
    Ok(key)
}

pub(super) async fn write_request(
    stream: &mut (impl AsyncWrite + Unpin),
    key: &Key,
    network: Network,
    target: &Destination,
) -> Result<()> {
    // 56 bytes of authentication, two CRLFs, command, and at most 259 address bytes.
    const MAX_HEADER: usize = 320;
    let mut storage = [0; MAX_HEADER];
    storage[..56].copy_from_slice(key);
    storage[56..58].copy_from_slice(CRLF);
    storage[58] = match network {
        Network::TCP => TCP,
        Network::UDP => UDP,
    };
    let mut rest = &mut storage[59..];
    target.encode(SocksStyle, &mut rest)?;
    let len = MAX_HEADER - rest.len();
    storage[len..len + 2].copy_from_slice(CRLF);
    stream.write_all(&storage[..len + 2]).await?;
    stream.flush().await?;
    Ok(())
}

/// Stop as soon as the bytes cannot be a Trojan login. A short HTTP request
/// can wait for a response without sending all 58 bytes of a login.
pub(super) async fn read_login(
    stream: &mut (impl AsyncRead + Unpin),
    prefix: &mut [u8; 64],
) -> Result<usize> {
    let mut n = 0;
    while n < 58 {
        let count = stream.read(&mut prefix[n..58]).await?;
        if count == 0 {
            if n == 0 {
                return Err(XrayError::Closed);
            }
            break;
        }
        let start = n;
        n += count;
        if prefix[start..n]
            .iter()
            .enumerate()
            .any(|(i, b)| match start + i {
                56 => *b != b'\r',
                57 => *b != b'\n',
                _ => !matches!(*b, b'0'..=b'9' | b'a'..=b'f'),
            })
        {
            break;
        }
    }
    Ok(n)
}

async fn read_crlf(stream: &mut (impl AsyncRead + Unpin)) -> Result<()> {
    if stream.read_u16().await? != u16::from_be_bytes(*CRLF) {
        return Err(XrayError::Protocol("invalid Trojan delimiter".into()));
    }
    Ok(())
}

pub(super) async fn read_target(stream: &mut (impl AsyncRead + Unpin)) -> Result<Destination> {
    let network = match stream.read_u8().await? {
        TCP => Network::TCP,
        UDP => Network::UDP,
        _ => return Err(XrayError::Protocol("invalid Trojan command".into())),
    };
    let dest = Destination::read_from(stream, SocksStyle, network).await?;
    read_crlf(stream).await?;
    Ok(dest)
}

fn packet_size(size: usize) -> Result<u16> {
    u16::try_from(size)
        .ok()
        .filter(|_| size <= MAX_PAYLOAD)
        .ok_or_else(|| XrayError::Protocol("oversize Trojan UDP payload".into()))
}

async fn read_packet(
    reader: &mut (impl AsyncRead + Unpin),
    client: Option<SocketAddr>,
) -> Result<UdpPacket> {
    let destination = Destination::read_from(reader, SocksStyle, Network::UDP).await?;
    let length = usize::from(reader.read_u16().await?);
    packet_size(length)?;
    read_crlf(reader).await?;
    let mut payload = vec![0; length];
    reader.read_exact(&mut payload).await?;
    Ok(UdpPacket {
        source: client.or_else(|| destination.socket_addr()),
        destination,
        payload: Bytes::from(payload),
    })
}

fn encode_packet(packet: &UdpPacket, buf: &mut Vec<u8>) -> Result<()> {
    let length = packet_size(packet.payload.len())?;
    buf.clear();
    packet.destination.encode(SocksStyle, buf)?;
    buf.extend_from_slice(&length.to_be_bytes());
    buf.extend_from_slice(CRLF);
    buf.extend_from_slice(&packet.payload);
    Ok(())
}

struct Packets {
    first: Option<UdpPacket>,
    rx: mpsc::Receiver<Result<UdpPacket>>,
    reader: AbortOnDropHandle<()>,
    writer: Mutex<WriteHalf<BoxedStream>>,
    buf: Vec<u8>,
}

/// The relay may cancel a read at any byte boundary to write a reply. Only
/// complete frames cross the channel; dropping the connection stops the reader.
pub(super) fn packets(stream: BoxedStream, first: Option<UdpPacket>) -> Box<dyn PacketConn> {
    let client = first.as_ref().and_then(|packet| packet.source);
    let (reader, writer) = tokio::io::split(stream);
    let (tx, rx) = mpsc::channel(16);
    let reader = AbortOnDropHandle::new(tokio::spawn(async move {
        let mut reader = BufReader::new(reader);
        loop {
            let packet = read_packet(&mut reader, client).await;
            let failed = packet.is_err();
            if tx.send(packet).await.is_err() || failed {
                break;
            }
        }
    }));
    Box::new(Packets {
        first,
        rx,
        reader,
        writer: Mutex::new(writer),
        buf: Vec::with_capacity(1500),
    })
}

/// Like Xray, route the association by its first datagram, not by the
/// potentially unspecified address of the UDP command.
pub(super) async fn incoming_packets(
    mut stream: BoxedStream,
    client: SocketAddr,
) -> Result<(Destination, Box<dyn PacketConn>)> {
    let first = read_packet(&mut stream, Some(client)).await?;
    let destination = first.destination.clone();
    Ok((destination, packets(stream, Some(first))))
}

#[async_trait::async_trait]
impl PacketConn for Packets {
    async fn read_packet(&mut self) -> Result<UdpPacket> {
        if let Some(first) = self.first.take() {
            return Ok(first);
        }
        self.rx.recv().await.ok_or(XrayError::Closed)?
    }
    async fn write_packet(&mut self, packet: UdpPacket) -> Result<()> {
        encode_packet(&packet, &mut self.buf)?;
        let mut writer = self.writer.lock().await;
        writer.write_all(&self.buf).await?;
        writer.flush().await?;
        Ok(())
    }
    async fn close(&mut self) -> Result<()> {
        self.reader.abort();
        self.rx.close();
        self.writer.lock().await.shutdown().await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HASH: &[u8; 56] = b"d63dc919e201d7bc4c825630d2cf25fdc93d4b2f0d46706d29038d01";
    const DATA: &[u8] = b"test string";

    #[tokio::test]
    async fn tcp_request() -> Result<()> {
        let dest = "127.0.0.1:1234".parse()?;
        let mut data = Vec::new();
        write_request(&mut data, &key("password")?, Network::TCP, &dest).await?;
        data.extend_from_slice(DATA);
        let mut reader = data.as_slice();
        let mut prefix = [0; 64];
        assert_eq!(read_login(&mut reader, &mut prefix).await?, 58);
        assert_eq!(&prefix[..56], HASH);
        assert_eq!(&prefix[56..58], CRLF);
        assert_eq!(&reader[..10], b"\x01\x01\x7f\0\0\x01\x04\xd2\r\n");
        assert_eq!(read_target(&mut reader).await?, dest);
        assert_eq!(reader, DATA);
        Ok(())
    }

    fn packet(destination: Destination) -> UdpPacket {
        UdpPacket {
            destination,
            source: None,
            payload: Bytes::from_static(DATA),
        }
    }

    #[tokio::test]
    async fn udp_request() -> Result<()> {
        let dest: Destination = "udp:127.0.0.1:1234".parse()?;
        let mut data = Vec::new();
        write_request(&mut data, &key("password")?, Network::UDP, &dest).await?;
        let mut frame = Vec::new();
        encode_packet(&packet(dest.clone()), &mut frame)?;
        assert_eq!(frame, b"\x01\x7f\0\0\x01\x04\xd2\0\x0b\r\ntest string");
        data.extend_from_slice(&frame);
        assert_eq!(&data[56..59], b"\r\n\x03");
        let mut reader = &data[58..];
        assert_eq!(read_target(&mut reader).await?, dest);
        let decoded = read_packet(&mut reader, None).await?;
        assert_eq!(decoded.destination, dest);
        assert_eq!(decoded.payload, DATA);
        assert!(reader.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn udp_association_preserves_addresses_and_replies() -> Result<()> {
        let (client, server) = tokio::io::duplex(128);
        let mut client = packets(Box::new(client), None);
        let first: Destination = "udp:example.org:53".parse()?;
        let next: Destination = "udp:[::1]:4000".parse()?;
        let peer = "127.0.0.1:5000".parse().unwrap();
        client.write_packet(packet(first.clone())).await?;
        let (target, mut server) = incoming_packets(Box::new(server), peer).await?;
        assert_eq!(target, first);
        let received = server.read_packet().await?;
        assert_eq!(received.source, Some(peer));
        assert_eq!(received.destination, first);
        assert_eq!(received.payload, DATA);
        client.write_packet(packet(next.clone())).await?;
        let received = server.read_packet().await?;
        assert_eq!(received.destination, next);
        server.write_packet(received).await?;
        let response = client.read_packet().await?;
        assert_eq!(response.source, next.socket_addr());
        assert_eq!(response.destination, next);
        assert_eq!(response.payload, DATA);
        Ok(())
    }

    #[tokio::test]
    async fn rejects_invalid_command_delimiters_and_oversize_payloads() {
        let mut bad_command = &b"\x02\x01\x7f\0\0\x01\x04\xd2\r\n"[..];
        assert!(matches!(
            read_target(&mut bad_command).await,
            Err(XrayError::Protocol(_))
        ));
        let mut bad_delimiter = &b"\x01\x7f\0\0\x01\x04\xd2\0\0\n\r"[..];
        assert!(matches!(
            read_packet(&mut bad_delimiter, None).await,
            Err(XrayError::Protocol(_))
        ));
        let mut oversized = &b"\x01\x7f\0\0\x01\x04\xd2\x20\x01"[..];
        assert!(matches!(
            read_packet(&mut oversized, None).await,
            Err(XrayError::Protocol(_))
        ));
    }
}
