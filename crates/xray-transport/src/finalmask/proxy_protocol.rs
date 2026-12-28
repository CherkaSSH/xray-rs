//! PROXY protocol v1/v2 TCP mask.

#![allow(non_snake_case)]
//!
//! Client connections prepend a HAProxy PROXY header describing the local and
//! remote endpoints. Server connections require a header and report the
//! addresses it carries through `local_addr`/`peer_addr` for outer masks and
//! for the rest of the pipeline.

use serde_json::Value;
use std::{
    future::Future,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use xray_common::{AsyncStream, BoxedStream, RawBypassHandle, Result, XrayError};

const V2_SIGNATURE: &[u8; 12] = b"\r\n\r\n\0\r\nQUIT\n";
const MAX_V1_LINE: usize = 107;
const MAX_V2_HEADER: usize = 4096;

fn parse_version(settings: &Value) -> Result<u8> {
    let version = match settings.get("version") {
        None | Some(Value::Null) => 0,
        Some(Value::Number(n)) => n
            .as_u64()
            .and_then(|v| u8::try_from(v).ok())
            .ok_or_else(|| XrayError::Config("PROXY protocol version must be 1 or 2".into()))?,
        Some(_) => {
            return Err(XrayError::Config(
                "PROXY protocol version must be 1 or 2".into(),
            ));
        }
    };
    let version = if version == 0 { 2 } else { version };
    if version != 1 && version != 2 {
        return Err(XrayError::Config(
            "PROXY protocol version must be 1 or 2".into(),
        ));
    }
    Ok(version)
}

pub fn Validate(settings: &Value) -> Result<()> {
    parse_version(settings).map(|_| ())
}

struct ProxyInfo {
    source: Option<SocketAddr>,
    destination: Option<SocketAddr>,
}

enum Family {
    Unspec,
    Tcp4(SocketAddr, SocketAddr),
    Tcp6(SocketAddr, SocketAddr),
}

fn header_family(source: Option<SocketAddr>, dest: Option<SocketAddr>) -> Family {
    let (Some(source), Some(dest)) = (source, dest) else {
        return Family::Unspec;
    };
    if source.is_ipv4() && dest.is_ipv4() {
        Family::Tcp4(source, dest)
    } else {
        let v6 = |addr: SocketAddr| -> Option<Ipv6Addr> {
            match addr.ip() {
                IpAddr::V4(v4) => Some(v4.to_ipv6_mapped()),
                IpAddr::V6(v6) => Some(v6),
            }
        };
        match (v6(source), v6(dest)) {
            (Some(s), Some(d)) => Family::Tcp6(
                SocketAddr::new(IpAddr::V6(s), source.port()),
                SocketAddr::new(IpAddr::V6(d), dest.port()),
            ),
            _ => Family::Unspec,
        }
    }
}

fn encode_header(version: u8, source: Option<SocketAddr>, dest: Option<SocketAddr>) -> Vec<u8> {
    let family = header_family(source, dest);
    if version == 1 {
        match family {
            Family::Unspec => b"PROXY UNKNOWN\r\n".to_vec(),
            Family::Tcp4(s, d) => format!(
                "PROXY TCP4 {} {} {} {}\r\n",
                s.ip(),
                d.ip(),
                s.port(),
                d.port()
            )
            .into_bytes(),
            Family::Tcp6(s, d) => format!(
                "PROXY TCP6 {} {} {} {}\r\n",
                s.ip(),
                d.ip(),
                s.port(),
                d.port()
            )
            .into_bytes(),
        }
    } else {
        let mut out = Vec::with_capacity(52);
        out.extend_from_slice(V2_SIGNATURE);
        match family {
            Family::Unspec => {
                out.push(0x20); // version 2, LOCAL
                out.push(0x00);
                out.extend_from_slice(&0u16.to_be_bytes());
            }
            Family::Tcp4(s, d) => {
                let (IpAddr::V4(sip), IpAddr::V4(dip)) = (s.ip(), d.ip()) else {
                    unreachable!()
                };
                out.push(0x21); // PROXY
                out.push(0x11); // TCP over IPv4
                out.extend_from_slice(&12u16.to_be_bytes());
                out.extend_from_slice(&sip.octets());
                out.extend_from_slice(&dip.octets());
                out.extend_from_slice(&s.port().to_be_bytes());
                out.extend_from_slice(&d.port().to_be_bytes());
            }
            Family::Tcp6(s, d) => {
                let (IpAddr::V6(sip), IpAddr::V6(dip)) = (s.ip(), d.ip()) else {
                    unreachable!()
                };
                out.push(0x21);
                out.push(0x21); // TCP over IPv6
                out.extend_from_slice(&36u16.to_be_bytes());
                out.extend_from_slice(&sip.octets());
                out.extend_from_slice(&dip.octets());
                out.extend_from_slice(&s.port().to_be_bytes());
                out.extend_from_slice(&d.port().to_be_bytes());
            }
        }
        out
    }
}

fn bad_header() -> XrayError {
    XrayError::Protocol("invalid PROXY header".into())
}

fn parse_port(raw: &str) -> Result<u16> {
    if raw.is_empty() || raw.len() > 5 || (raw.len() > 1 && raw.starts_with('0')) {
        return Err(bad_header());
    }
    raw.parse::<u16>().map_err(|_| bad_header())
}

fn parse_v1_line(line: &str) -> Result<ProxyInfo> {
    let line = line.strip_suffix("\r\n").ok_or_else(bad_header)?;
    let mut fields = line.split(' ');
    if fields.next() != Some("PROXY") {
        return Err(bad_header());
    }
    let family = fields.next().ok_or_else(bad_header)?;
    if family == "UNKNOWN" {
        return Ok(ProxyInfo {
            source: None,
            destination: None,
        });
    }
    let source_ip: IpAddr = fields
        .next()
        .ok_or_else(bad_header)?
        .parse()
        .map_err(|_| bad_header())?;
    let dest_ip: IpAddr = fields
        .next()
        .ok_or_else(bad_header)?
        .parse()
        .map_err(|_| bad_header())?;
    let source_port = parse_port(fields.next().ok_or_else(bad_header)?)?;
    let dest_port = parse_port(fields.next().ok_or_else(bad_header)?)?;
    if fields.next().is_some() {
        return Err(bad_header());
    }
    let wanted = match family {
        "TCP4" => source_ip.is_ipv4() && dest_ip.is_ipv4(),
        "TCP6" => {
            let ok = |ip: IpAddr| ip.is_ipv6() || ip.is_ipv4();
            ok(source_ip) && ok(dest_ip)
        }
        _ => false,
    };
    if !wanted {
        return Err(bad_header());
    }
    Ok(ProxyInfo {
        source: Some(SocketAddr::new(source_ip, source_port)),
        destination: Some(SocketAddr::new(dest_ip, dest_port)),
    })
}

async fn read_v1_header(stream: &mut BoxedStream) -> Result<ProxyInfo> {
    let mut line = Vec::with_capacity(MAX_V1_LINE);
    // The caller consumed "PROXY " (6 bytes).
    line.extend_from_slice(b"PROXY ");
    let mut byte = [0u8; 1];
    while line.len() < MAX_V1_LINE {
        stream.read_exact(&mut byte).await?;
        line.push(byte[0]);
        if byte[0] == b'\n' {
            let text = std::str::from_utf8(&line).map_err(|_| bad_header())?;
            return parse_v1_line(text);
        }
    }
    Err(bad_header())
}

async fn read_v2_header(stream: &mut BoxedStream, signature: [u8; 12]) -> Result<ProxyInfo> {
    if &signature != V2_SIGNATURE {
        return Err(bad_header());
    }
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await?;
    let ver_cmd = head[0];
    let fam_proto = head[1];
    let length = u16::from_be_bytes([head[2], head[3]]) as usize;
    let version = ver_cmd >> 4;
    let command = ver_cmd & 0x0f;
    if version != 2 || (command != 0 && command != 1) || length > MAX_V2_HEADER {
        return Err(bad_header());
    }
    if !matches!(fam_proto, 0x00 | 0x11 | 0x12 | 0x21 | 0x22 | 0x31 | 0x32) {
        return Err(bad_header());
    }
    let mut payload = vec![0u8; length];
    stream.read_exact(&mut payload).await?;
    if command == 0 {
        // LOCAL uses the real connection endpoints.
        return Ok(ProxyInfo {
            source: None,
            destination: None,
        });
    }
    match fam_proto {
        0x11 | 0x12 => {
            if length < 12 {
                return Err(bad_header());
            }
            let source = SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(
                    payload[0], payload[1], payload[2], payload[3],
                )),
                u16::from_be_bytes([payload[8], payload[9]]),
            );
            let dest = SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(
                    payload[4], payload[5], payload[6], payload[7],
                )),
                u16::from_be_bytes([payload[10], payload[11]]),
            );
            Ok(ProxyInfo {
                source: Some(source),
                destination: Some(dest),
            })
        }
        0x21 | 0x22 => {
            if length < 36 {
                return Err(bad_header());
            }
            let mut s = [0u8; 16];
            let mut d = [0u8; 16];
            s.copy_from_slice(&payload[0..16]);
            d.copy_from_slice(&payload[16..32]);
            let source = SocketAddr::new(
                IpAddr::V6(Ipv6Addr::from(s)),
                u16::from_be_bytes([payload[32], payload[33]]),
            );
            let dest = SocketAddr::new(
                IpAddr::V6(Ipv6Addr::from(d)),
                u16::from_be_bytes([payload[34], payload[35]]),
            );
            Ok(ProxyInfo {
                source: Some(source),
                destination: Some(dest),
            })
        }
        0x31 | 0x32 => {
            if length < 216 {
                return Err(bad_header());
            }
            Ok(ProxyInfo {
                source: None,
                destination: None,
            })
        }
        _ => Err(bad_header()),
    }
}

async fn read_header(stream: &mut BoxedStream) -> Result<ProxyInfo> {
    let mut signature = [0u8; 12];
    stream.read_exact(&mut signature[..6]).await?;
    if &signature[..6] == b"PROXY " {
        return read_v1_header(stream).await;
    }
    if signature[..6] != V2_SIGNATURE[..6] {
        return Err(bad_header());
    }
    stream.read_exact(&mut signature[6..]).await?;
    read_v2_header(stream, signature).await
}

type BoxFuture = Pin<Box<dyn Future<Output = Result<BoxedStream>> + Send>>;

struct LazyStream {
    inner: Option<BoxedStream>,
    future: Option<BoxFuture>,
    ready: Option<BoxedStream>,
    shared: Arc<Mutex<(Option<SocketAddr>, Option<SocketAddr>)>>,
    original_local: Option<SocketAddr>,
    original_peer: Option<SocketAddr>,
    original_dst: Option<SocketAddr>,
    alpn: Option<Vec<u8>>,
    server_name: Option<String>,
    started: bool,
}

impl LazyStream {
    fn new(
        inner: BoxedStream,
        shared: Arc<Mutex<(Option<SocketAddr>, Option<SocketAddr>)>>,
    ) -> Self {
        let original_local = inner.local_addr();
        let original_peer = inner.peer_addr();
        let original_dst = inner.original_dst();
        let alpn = inner.alpn().map(<[u8]>::to_vec);
        let server_name = inner.server_name().map(str::to_owned);
        Self {
            inner: Some(inner),
            future: None,
            ready: None,
            shared,
            original_local,
            original_peer,
            original_dst,
            alpn,
            server_name,
            started: false,
        }
    }

    fn start(&mut self) -> io::Result<()> {
        if self.started {
            return Ok(());
        }
        self.started = true;
        let Some(mut inner) = self.inner.take() else {
            return Err(io::Error::other("PROXY mask stream already consumed"));
        };
        let shared = Arc::clone(&self.shared);
        self.future = Some(Box::pin(async move {
            let info = read_header(&mut inner).await?;
            if let Ok(mut guard) = shared.lock()
                && (info.source.is_some() || info.destination.is_some())
            {
                let source = info.source.or_else(|| inner.peer_addr()).or(guard.1);
                let dest = info.destination.or_else(|| inner.local_addr()).or(guard.0);
                *guard = (dest, source);
            }
            Ok(inner)
        }));
        Ok(())
    }

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<&mut BoxedStream>> {
        if self.ready.is_none() {
            self.start()?;
            let Some(future) = self.future.as_mut() else {
                return Poll::Ready(Err(io::Error::other("PROXY mask start failed")));
            };
            match future.as_mut().poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(stream)) => {
                    self.future = None;
                    self.ready = Some(stream);
                }
                Poll::Ready(Err(e)) => {
                    self.future = None;
                    return Poll::Ready(Err(io::Error::other(e.to_string())));
                }
            }
        }
        Poll::Ready(Ok(self.ready.as_mut().expect("ready stream")))
    }
}

impl AsyncStream for LazyStream {
    fn original_dst(&self) -> Option<SocketAddr> {
        self.original_dst
    }
    fn raw_bypass_handle(&self) -> Option<RawBypassHandle> {
        None
    }
    fn local_addr(&self) -> Option<SocketAddr> {
        if let Ok(guard) = self.shared.lock()
            && guard.0.is_some()
        {
            return guard.0;
        }
        self.ready
            .as_ref()
            .and_then(|s| s.local_addr())
            .or(self.original_local)
    }
    fn peer_addr(&self) -> Option<SocketAddr> {
        if let Ok(guard) = self.shared.lock()
            && guard.1.is_some()
        {
            return guard.1;
        }
        self.ready
            .as_ref()
            .and_then(|s| s.peer_addr())
            .or(self.original_peer)
    }
    fn alpn(&self) -> Option<&[u8]> {
        self.alpn.as_deref()
    }
    fn server_name(&self) -> Option<&str> {
        self.server_name.as_deref()
    }
}

impl AsyncRead for LazyStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let stream = match self.poll_ready(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Ok(stream)) => stream,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
        };
        Pin::new(stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for LazyStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let stream = match self.poll_ready(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Ok(stream)) => stream,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
        };
        Pin::new(stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let stream = match self.poll_ready(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Ok(stream)) => stream,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
        };
        Pin::new(stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.ready.is_none() && !self.started {
            // Never started: nothing was written or read.
            return Poll::Ready(Ok(()));
        }
        let stream = match self.poll_ready(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Ok(stream)) => stream,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
        };
        Pin::new(stream).poll_shutdown(cx)
    }
}

pub fn WrapClient(stream: BoxedStream, settings: &Value) -> Result<BoxedStream> {
    let version = parse_version(settings)?;
    let source = stream.local_addr();
    let dest = stream.peer_addr();
    let header = encode_header(version, source, dest);
    let shared = Arc::new(Mutex::new((source, dest)));
    let original_dst = stream.original_dst();
    let alpn = stream.alpn().map(<[u8]>::to_vec);
    let server_name = stream.server_name().map(str::to_owned);
    let future: BoxFuture = Box::pin(async move {
        let mut stream = stream;
        stream.write_all(&header).await?;
        stream.flush().await?;
        Ok(stream)
    });
    let mut lazy = LazyStream::new_no_inner(shared, future);
    lazy.original_local = source;
    lazy.original_peer = dest;
    lazy.original_dst = original_dst;
    lazy.alpn = alpn;
    lazy.server_name = server_name;
    Ok(Box::new(lazy))
}

impl LazyStream {
    fn new_no_inner(
        shared: Arc<Mutex<(Option<SocketAddr>, Option<SocketAddr>)>>,
        future: BoxFuture,
    ) -> Self {
        Self {
            inner: None,
            future: Some(future),
            ready: None,
            shared,
            original_local: None,
            original_peer: None,
            original_dst: None,
            alpn: None,
            server_name: None,
            started: true,
        }
    }
}

pub fn WrapServer(stream: BoxedStream, settings: &Value) -> Result<BoxedStream> {
    let _ = parse_version(settings)?;
    let shared = Arc::new(Mutex::new((None, None)));
    let lazy = LazyStream::new(stream, shared);
    Ok(Box::new(lazy))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    struct Addressed<T> {
        inner: T,
        local: SocketAddr,
        peer: SocketAddr,
    }
    impl<T: AsyncRead + Unpin> AsyncRead for Addressed<T> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }
    impl<T: AsyncWrite + Unpin> AsyncWrite for Addressed<T> {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.inner).poll_write(cx, buf)
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }
        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }
    impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> AsyncStream for Addressed<T> {
        fn local_addr(&self) -> Option<SocketAddr> {
            Some(self.local)
        }
        fn peer_addr(&self) -> Option<SocketAddr> {
            Some(self.peer)
        }
    }

    #[test]
    fn validates_versions() {
        Validate(&Value::Null).unwrap();
        Validate(&json!({})).unwrap();
        Validate(&json!({"version": 1})).unwrap();
        Validate(&json!({"version": 2})).unwrap();
        assert!(Validate(&json!({"version": 3})).is_err());
        assert!(Validate(&json!({"version": -1})).is_err());
    }

    #[test]
    fn encodes_v1_and_v2_headers() {
        let source: SocketAddr = "198.51.100.7:12345".parse().unwrap();
        let dest: SocketAddr = "203.0.113.1:443".parse().unwrap();
        assert_eq!(
            encode_header(1, Some(source), Some(dest)),
            b"PROXY TCP4 198.51.100.7 203.0.113.1 12345 443\r\n"
        );
        let v2 = encode_header(2, Some(source), Some(dest));
        assert_eq!(&v2[..12], V2_SIGNATURE);
        assert_eq!(&v2[12..16], &[0x21, 0x11, 0x00, 12]);
        assert_eq!(v2.len(), 16 + 12);
        let unknown = encode_header(1, None, None);
        assert_eq!(unknown, b"PROXY UNKNOWN\r\n");
        let local = encode_header(2, None, None);
        assert_eq!(&local[12..], &[0x20, 0x00, 0x00, 0x00]);
    }

    #[tokio::test]
    async fn roundtrip_v1_and_v2_and_follow_addresses() {
        for version in [1u32, 2] {
            let (a, b) = tokio::io::duplex(1024);
            let source: SocketAddr = "198.51.100.7:12345".parse().unwrap();
            let dest: SocketAddr = "203.0.113.1:443".parse().unwrap();
            let client_raw: BoxedStream = Box::new(Addressed {
                inner: a,
                local: source,
                peer: dest,
            });
            let server_raw: BoxedStream = Box::new(Addressed {
                inner: b,
                local: dest,
                peer: "203.0.113.9:1".parse().unwrap(),
            });
            let settings = json!({"version": version});
            let mut client = WrapClient(client_raw, &settings).unwrap();
            let mut server = WrapServer(server_raw, &settings).unwrap();
            client.write_all(b"application payload").await.unwrap();
            let mut buf = vec![0u8; 19];
            server.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"application payload");
            assert_eq!(server.peer_addr(), Some(source));
            assert_eq!(server.local_addr(), Some(dest));
        }
    }
}
