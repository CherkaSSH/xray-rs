//! HTTP/1.1 upgrade handshake shared with WebSocket. HTTPUpgrade carries raw
//! bytes after the headers, even when it sends a WebSocket key and version.

use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use http::{HeaderName, HeaderValue};
use std::{
    collections::BTreeMap,
    fmt::Write,
    future::poll_fn,
    io,
    net::SocketAddr,
    pin::Pin,
    task::{Context, Poll, ready},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf},
    time::{Sleep, sleep, timeout},
};
use tokio_tungstenite::tungstenite::handshake::{client::generate_key, derive_accept_key};
use xray_common::{AsyncStream, BoxedStream, RawBypassHandle, Result, XrayError, prefixed};
use xray_config::HttpUpgradeConfig;

const HEADER_LIMIT: usize = 12_288;
const CLIENT_TIMEOUT: Duration = Duration::from_secs(8);
const SERVER_TIMEOUT: Duration = Duration::from_secs(4);

#[derive(Clone, Copy, PartialEq)]
pub(super) enum Mode {
    Raw,
    WebSocket,
}

type Headers = BTreeMap<String, String>;

pub(super) fn find_header<'a>(headers: &'a Headers, name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

// The config builder consumes ed, not the HTTP handler. Preserve the remaining
// pairs in Go's url.Values.Encode order, including repeated values.
fn normalize(path: &str) -> (String, usize) {
    let mut path = if path.starts_with('/') {
        path.to_owned()
    } else {
        format!("/{path}")
    };
    let Some((base, query)) = path.split_once('?') else {
        return (path, 0);
    };
    let mut pairs: Vec<_> = url::form_urlencoded::parse(query.as_bytes()).collect();
    let Some((_, value)) = pairs.iter().find(|(name, _)| name == "ed") else {
        return (path, 0);
    };
    if value.is_empty() {
        return (path, 0);
    }
    let limit = value.parse::<i64>().unwrap_or_default() as u32 as usize;
    pairs.retain(|(name, _)| name != "ed");
    pairs.sort_by(|a, b| a.0.cmp(&b.0));
    let query = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish();
    path.truncate(base.len());
    if !query.is_empty() {
        path.push('?');
        path.push_str(&query.replace('*', "%2A").replace("%7E", "~"));
    }
    (path, limit)
}

fn request_target(path: &str, mode: Mode) -> Result<String> {
    // HTTPUpgrade assigns URL.Path; WebSocket parses the path as part of a URL.
    let (path, query) = if mode == Mode::WebSocket {
        path.split_once('?')
            .map_or((path, None), |(p, q)| (p, Some(q)))
    } else {
        (path, None)
    };
    let mut target = String::with_capacity(path.len());
    for b in path.bytes() {
        if b.is_ascii_alphanumeric()
            || b"-._~$&+,/:;=@".contains(&b)
            || (mode == Mode::WebSocket && b"%!()*'[]".contains(&b))
        {
            target.push(char::from(b));
        } else {
            write!(target, "%{b:02X}").unwrap();
        }
    }
    if let Some(query) = query {
        if query.bytes().any(|b| b.is_ascii_control() || b == b' ') {
            return Err(XrayError::Config("invalid WebSocket query".into()));
        }
        target.push('?');
        target.push_str(query);
    }
    Ok(target)
}

fn path_matches(target: &str, expected: &str) -> bool {
    let path = target.split('?').next().unwrap_or_default();
    if !path.contains('%') {
        return path == expected;
    }
    let mut bytes = path.bytes();
    for want in expected.bytes() {
        let actual = match bytes.next() {
            Some(b'%') => {
                let mut digit = || bytes.next().and_then(|b| char::from(b).to_digit(16));
                let (Some(a), Some(b)) = (digit(), digit()) else {
                    return false;
                };
                (a * 16 + b) as u8
            }
            Some(b) => b,
            None => return false,
        };
        if actual != want {
            return false;
        }
    }
    bytes.next().is_none()
}

fn host_matches(request: &str, expected: &str) -> bool {
    if expected.is_empty() {
        return true;
    }
    let host = match request.rsplit_once(':') {
        Some((host, _)) if host.starts_with('[') && host.ends_with(']') => &host[1..host.len() - 1],
        Some((host, _)) if !host.contains(':') => host,
        Some(_) => return false,
        None => request,
    };
    host.eq_ignore_ascii_case(expected)
}

#[derive(Clone, Copy, PartialEq)]
enum Browser {
    Chrome,
    Edge,
    Firefox,
    Safari,
    Curl,
    Golang,
    Custom,
}

fn selected_browser(headers: &Headers) -> Browser {
    match find_header(headers, "User-Agent") {
        None | Some("chrome") => Browser::Chrome,
        Some("edge") => Browser::Edge,
        Some("firefox") => Browser::Firefox,
        Some("safari") => Browser::Safari,
        Some("curl") => Browser::Curl,
        Some("golang") => Browser::Golang,
        Some(_) => Browser::Custom,
    }
}

fn default_headers(head: &mut String, headers: &Headers, browser: Browser) {
    match browser {
        Browser::Chrome | Browser::Edge => {
            let brand = if browser == Browser::Chrome {
                "Google Chrome"
            } else {
                "Microsoft Edge"
            };
            let edge = if browser == Browser::Edge {
                " Edg/157.0.0.0"
            } else {
                ""
            };
            write!(head, "Sec-CH-UA: \"Not-A.Brand\";v=\"99\", \"{brand}\";v=\"157\", \"Chromium\";v=\"157\"\r\nSec-CH-UA-Mobile: ?0\r\nSec-CH-UA-Platform: \"Windows\"\r\nDNT: 1\r\n").unwrap();
            write!(head, "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36{edge}\r\nAccept-Language: en-US,en;q=0.9\r\n").unwrap();
        }
        Browser::Firefox => {
            head.push_str("DNT: 1\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:160.0) Gecko/20100101 Firefox/160.0\r\nAccept-Language: en-US,en;q=0.5\r\n");
        }
        Browser::Safari => {
            head.push_str("User-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.1 Safari/605.1.15\r\nAccept-Language: en-US,en;q=0.9\r\n");
        }
        Browser::Curl => {
            head.push_str("User-Agent: curl/8.21.0\r\n");
            return;
        }
        Browser::Golang => {
            head.push_str("User-Agent: Go-http-client/1.1\r\n");
            return;
        }
        Browser::Custom => return,
    }
    for (name, value) in [
        ("Accept", "*/*"),
        ("Cache-Control", "no-cache"),
        ("Pragma", "no-cache"),
    ] {
        if find_header(headers, name).is_none() {
            write!(head, "{name}: {value}\r\n").unwrap();
        }
    }
    head.push_str("Sec-Fetch-Mode: websocket\r\n");
    head.push_str(if browser == Browser::Safari {
        "Sec-Fetch-Dest: websocket\r\n"
    } else {
        "Sec-Fetch-Dest: empty\r\n"
    });
    head.push_str("Sec-Fetch-Site: same-origin\r\n");
}

pub(super) struct Request {
    head: String,
    accept: Option<String>,
    protocol: Option<String>,
    pub(super) ed: usize,
}

impl Request {
    pub(super) fn new(mode: Mode, host: &str, path: &str, headers: &Headers) -> Result<Self> {
        if host.is_empty() || host.bytes().any(|b| b <= b' ' || b == 127) {
            return Err(XrayError::Config("invalid upgrade host".into()));
        }
        let (path, ed) = normalize(path);
        let target = request_target(&path, mode)?;
        let mut head = format!(
            "GET {target} HTTP/1.1\r\nHost: {host}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
        );
        let mut protocol = None;
        let browser = selected_browser(headers);
        for (name, value) in headers {
            let field = HeaderName::from_bytes(name.as_bytes())
                .map_err(|_| XrayError::Config("invalid upgrade header name".into()))?;
            HeaderValue::from_str(value)
                .map_err(|_| XrayError::Config(format!("invalid upgrade header {name}")))?;
            match field.as_str() {
                "host" if mode == Mode::Raw => {
                    return Err(XrayError::Config(
                        "httpupgrade headers cannot contain Host".into(),
                    ));
                }
                "host" | "connection" | "upgrade" => continue,
                "sec-websocket-protocol" if mode == Mode::WebSocket => {
                    protocol = Some(value.clone());
                    continue;
                }
                "sec-websocket-key" | "sec-websocket-version" | "sec-websocket-extensions"
                    if mode == Mode::WebSocket =>
                {
                    return Err(XrayError::Config(format!(
                        "reserved WebSocket header {name}"
                    )));
                }
                _ => {}
            }
            let replaced = match browser {
                Browser::Chrome | Browser::Edge => matches!(
                    field.as_str(),
                    "sec-ch-ua"
                        | "sec-ch-ua-mobile"
                        | "sec-ch-ua-platform"
                        | "dnt"
                        | "user-agent"
                        | "accept-language"
                        | "sec-fetch-mode"
                        | "sec-fetch-dest"
                        | "sec-fetch-site"
                ),
                Browser::Firefox => matches!(
                    field.as_str(),
                    "dnt"
                        | "user-agent"
                        | "accept-language"
                        | "sec-fetch-mode"
                        | "sec-fetch-dest"
                        | "sec-fetch-site"
                ),
                Browser::Safari => matches!(
                    field.as_str(),
                    "user-agent"
                        | "accept-language"
                        | "sec-fetch-mode"
                        | "sec-fetch-dest"
                        | "sec-fetch-site"
                ),
                Browser::Curl | Browser::Golang => field.as_str() == "user-agent",
                Browser::Custom => false,
            };
            if replaced {
                continue;
            }
            write!(head, "{name}: {value}\r\n").unwrap();
        }
        default_headers(&mut head, headers, browser);
        let mut accept = None;
        if find_header(headers, "Sec-WebSocket-Key").is_none() {
            let key = generate_key();
            write!(head, "Sec-WebSocket-Key: {key}\r\n").unwrap();
            if mode == Mode::WebSocket {
                accept = Some(derive_accept_key(key.as_bytes()));
            }
        }
        if find_header(headers, "Sec-WebSocket-Version").is_none() {
            head.push_str("Sec-WebSocket-Version: 13\r\n");
        }
        Ok(Self {
            head,
            accept,
            protocol,
            ed,
        })
    }

    pub(super) async fn send(
        mut self,
        mut stream: BoxedStream,
        early: Option<&[u8]>,
    ) -> io::Result<BoxedStream> {
        if let Some(early) = early {
            self.head.push_str("Sec-WebSocket-Protocol: ");
            URL_SAFE_NO_PAD.encode_string(early, &mut self.head);
            self.head.push_str("\r\n");
        } else if let Some(protocol) = self.protocol {
            write!(self.head, "Sec-WebSocket-Protocol: {protocol}\r\n").unwrap();
        }
        self.head.push_str("\r\n");
        timeout(CLIENT_TIMEOUT, async {
            stream.write_all(self.head.as_bytes()).await?;
            stream.flush().await?;
            if self.ed != 0 && self.accept.is_none() {
                // HTTPUpgrade ed is a switch: send raw payload before reading 101.
                return Ok(Box::new(Upgraded {
                    stream,
                    response: Some(Head::new()),
                    peer: None,
                    deadline: None,
                    buffered: Bytes::new(),
                }) as BoxedStream);
            }
            let mut response = Head::new();
            let end = poll_fn(|cx| response.poll(cx, &mut stream)).await?;
            check_response(&response.0[..end], self.accept.as_deref())?;
            Ok(prefixed(stream, response.tail(end)))
        })
        .await
        .map_err(|_| io::ErrorKind::TimedOut)?
    }
}

struct Head(BytesMut);

impl Head {
    fn new() -> Self {
        Self(BytesMut::with_capacity(1024))
    }

    fn poll(&mut self, cx: &mut Context<'_>, stream: &mut BoxedStream) -> Poll<io::Result<usize>> {
        loop {
            let len = self.0.len();
            if len == HEADER_LIMIT {
                return Poll::Ready(Err(invalid("HTTP upgrade headers too large")));
            }
            let mut buf = (&mut self.0).limit(HEADER_LIMIT - len);
            let count = ready!(tokio_util::io::poll_read_buf(
                Pin::new(&mut *stream),
                cx,
                &mut buf
            ))?;
            if count == 0 {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            let start = len.saturating_sub(3);
            if let Some(i) = self.0[start..].windows(4).position(|w| w == b"\r\n\r\n") {
                return Poll::Ready(Ok(start + i + 4));
            }
        }
    }

    fn tail(mut self, end: usize) -> Bytes {
        self.0.advance(end);
        self.0.freeze()
    }
}

fn invalid(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

fn header<'a>(headers: &[httparse::Header<'a>], name: &str) -> &'a str {
    headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case(name))
        .and_then(|h| std::str::from_utf8(h.value).ok())
        .unwrap_or_default()
}

fn upgrade_fields(headers: &[httparse::Header<'_>], mode: Mode) -> bool {
    let matches = |name, value| {
        let actual = header(headers, name);
        if mode == Mode::Raw {
            actual.eq_ignore_ascii_case(value)
        } else {
            actual
                .split(',')
                .any(|s| s.trim().eq_ignore_ascii_case(value))
        }
    };
    matches("Connection", "upgrade") && matches("Upgrade", "websocket")
}

fn check_response(raw: &[u8], accept: Option<&str>) -> io::Result<()> {
    let mut headers = [httparse::EMPTY_HEADER; 128];
    let mut response = httparse::Response::new(&mut headers);
    let mode = if accept.is_some() {
        Mode::WebSocket
    } else {
        Mode::Raw
    };
    if !response.parse(raw).is_ok_and(|s| s.is_complete())
        || response.code != Some(101)
        || (mode == Mode::Raw && response.reason != Some("Switching Protocols"))
        || !upgrade_fields(response.headers, mode)
        || accept.is_some_and(|key| header(response.headers, "Sec-WebSocket-Accept") != key)
    {
        return Err(invalid("invalid HTTP upgrade response"));
    }
    Ok(())
}

fn forwarded(headers: &[httparse::Header<'_>], trusted: &[String]) -> Option<SocketAddr> {
    if !trusted
        .iter()
        .any(|name| headers.iter().any(|h| h.name.eq_ignore_ascii_case(name)))
    {
        return None;
    }
    let addr = header(headers, "X-Forwarded-For")
        .split(',')
        .next()?
        .trim()
        .parse()
        .ok()?;
    Some(SocketAddr::new(addr, 0))
}

fn early_data(protocol: &str) -> Option<Bytes> {
    if !protocol.contains(['=', '/', '+']) {
        return URL_SAFE_NO_PAD.decode(protocol).ok().map(Bytes::from);
    }
    let mut input = protocol.as_bytes().to_vec();
    input.retain(|&b| b != b'=');
    for b in &mut input {
        match *b {
            b'+' => *b = b'-',
            b'/' => *b = b'_',
            _ => {}
        }
    }
    URL_SAFE_NO_PAD
        .decode(input)
        .ok()
        .filter(|v| !v.is_empty())
        .map(Bytes::from)
}

pub(super) async fn accept_upgrade(
    mut stream: BoxedStream,
    mode: Mode,
    host: &str,
    path: &str,
    trusted: &[String],
) -> Result<(BoxedStream, Bytes)> {
    timeout(SERVER_TIMEOUT, async {
        let mut head = Head::new();
        let end = poll_fn(|cx| head.poll(cx, &mut stream)).await?;
        let mut headers = [httparse::EMPTY_HEADER; 128];
        let mut request = httparse::Request::new(&mut headers);
        if !request.parse(&head.0[..end]).is_ok_and(|s| s.is_complete()) {
            return Err(XrayError::Protocol("invalid HTTP upgrade request".into()));
        }
        let headers = request.headers;
        let authority = header(headers, "Host");
        let key = header(headers, "Sec-WebSocket-Key");
        let websocket = mode == Mode::WebSocket;
        let version = request.version;
        let host_count = headers
            .iter()
            .filter(|h| h.name.eq_ignore_ascii_case("Host"))
            .count();
        let host_ok = match host_count {
            1 => !authority.is_empty(),
            0 => version == Some(0),
            _ => false,
        };
        let matched = host_matches(authority, host)
            && path_matches(request.path.unwrap_or_default(), &normalize(path).0);
        let valid = (!websocket || request.method == Some("GET"))
            && matches!(version, Some(0 | 1))
            && upgrade_fields(headers, mode)
            && host_ok
            && (!websocket
                || (header(headers, "Sec-WebSocket-Version") == "13"
                    && STANDARD.decode(key).is_ok_and(|k| k.len() == 16)));
        if !matched || !valid {
            if websocket {
                let status = if matched {
                    "400 Bad Request"
                } else {
                    "404 Not Found"
                };
                stream
                    .write_all(
                        format!(
                            "HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        )
                        .as_bytes(),
                    )
                    .await?;
                stream.flush().await?;
            }
            return Err(XrayError::Protocol("rejected HTTP upgrade request".into()));
        }
        let mut response = String::from(
            "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n",
        );
        if !key.is_empty() {
            write!(
                response,
                "Sec-WebSocket-Accept: {}\r\n",
                derive_accept_key(key.as_bytes())
            )
            .unwrap();
        }
        let protocol = header(headers, "Sec-WebSocket-Protocol");
        let early = if websocket && !protocol.is_empty() {
            early_data(protocol)
        } else {
            None
        };
        if early.is_some() {
            write!(response, "Sec-WebSocket-Protocol: {protocol}\r\n").unwrap();
        }
        response.push_str("\r\n");
        let peer = forwarded(headers, trusted);
        stream.write_all(response.as_bytes()).await?;
        stream.flush().await?;
        let mut stream = prefixed(stream, head.tail(end));
        if peer.is_some() {
            stream = Box::new(Upgraded {
                stream,
                peer,
                response: None,
                deadline: None,
                buffered: Bytes::new(),
            });
        }
        Ok((stream, early.unwrap_or_default()))
    })
    .await
    .map_err(|_| XrayError::Timeout)?
}

struct Upgraded {
    stream: BoxedStream,
    peer: Option<SocketAddr>,
    response: Option<Head>,
    deadline: Option<Pin<Box<Sleep>>>,
    buffered: Bytes,
}

impl AsyncStream for Upgraded {
    fn original_dst(&self) -> Option<SocketAddr> {
        self.stream.original_dst()
    }
    fn raw_bypass_handle(&self) -> Option<RawBypassHandle> {
        self.stream.raw_bypass_handle()
    }
    fn local_addr(&self) -> Option<SocketAddr> {
        self.stream.local_addr()
    }
    fn peer_addr(&self) -> Option<SocketAddr> {
        self.peer.or_else(|| self.stream.peer_addr())
    }
    fn alpn(&self) -> Option<&[u8]> {
        self.stream.alpn()
    }
    fn server_name(&self) -> Option<&str> {
        self.stream.server_name()
    }
}

impl AsyncRead for Upgraded {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if this.response.is_some() {
            if this.deadline.is_none() {
                this.deadline = Some(Box::pin(sleep(CLIENT_TIMEOUT)));
            }
            if this
                .deadline
                .as_mut()
                .expect("deadline")
                .as_mut()
                .poll(cx)
                .is_ready()
            {
                this.response = None;
                this.deadline = None;
                return Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
            }
            let poll = this
                .response
                .as_mut()
                .expect("pending response")
                .poll(cx, &mut this.stream);
            let end = match poll {
                Poll::Ready(Ok(end)) => end,
                Poll::Ready(Err(err)) => {
                    this.response = None;
                    this.deadline = None;
                    return Poll::Ready(Err(err));
                }
                Poll::Pending => return Poll::Pending,
            };
            let checked = check_response(
                &this.response.as_ref().expect("pending response").0[..end],
                None,
            );
            if let Err(err) = checked {
                this.response = None;
                this.deadline = None;
                return Poll::Ready(Err(err));
            }
            this.buffered = this.response.take().expect("pending response").tail(end);
            this.deadline = None;
        }
        if !this.buffered.is_empty() {
            let count = this.buffered.len().min(buf.remaining());
            buf.put_slice(&this.buffered[..count]);
            this.buffered.advance(count);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for Upgraded {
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

pub async fn Dial(stream: BoxedStream, host: &str, cfg: &HttpUpgradeConfig) -> Result<BoxedStream> {
    let host = if cfg.Host.is_empty() {
        stream
            .server_name()
            .filter(|s| !s.is_empty())
            .unwrap_or(host)
    } else {
        &cfg.Host
    };
    let request = Request::new(Mode::Raw, host, &cfg.Path, &cfg.Headers)?;
    Ok(request.send(stream, None).await?)
}

pub async fn ListenHTTPUpgrade(
    stream: BoxedStream,
    cfg: &HttpUpgradeConfig,
) -> Result<BoxedStream> {
    accept_httpupgrade_with_trusted_headers(stream, cfg, &[]).await
}

pub async fn accept_httpupgrade_with_trusted_headers(
    stream: BoxedStream,
    cfg: &HttpUpgradeConfig,
    trusted: &[String],
) -> Result<BoxedStream> {
    Ok(
        accept_upgrade(stream, Mode::Raw, &cfg.Host, &cfg.Path, trusted)
            .await?
            .0,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
    use tokio_tungstenite::tungstenite::handshake::derive_accept_key;

    fn config(path: &str) -> HttpUpgradeConfig {
        HttpUpgradeConfig {
            Path: path.into(),
            ..Default::default()
        }
    }

    fn header_value<'a>(head: &'a str, name: &str) -> Option<&'a str> {
        head.lines().find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.eq_ignore_ascii_case(name).then(|| value.trim())
        })
    }

    fn header_count(head: &str, name: &str) -> usize {
        head.lines()
            .filter(|line| {
                line.split_once(':')
                    .is_some_and(|(key, _)| key.eq_ignore_ascii_case(name))
            })
            .count()
    }

    async fn read_head(mut stream: BoxedStream) -> io::Result<(String, BoxedStream)> {
        let mut bytes = Vec::new();
        let mut chunk = [0u8; 1024];
        loop {
            let count = stream.read(&mut chunk).await?;
            if count == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            let start = bytes.len().saturating_sub(3);
            bytes.extend_from_slice(&chunk[..count]);
            if let Some(pos) = bytes[start..].windows(4).position(|w| w == b"\r\n\r\n") {
                let end = start + pos + 4;
                let head = String::from_utf8(bytes[..end].to_vec()).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "non-UTF8 upgrade head")
                })?;
                return Ok((
                    head,
                    prefixed(stream, Bytes::copy_from_slice(&bytes[end..])),
                ));
            }
        }
    }

    #[tokio::test]
    async fn httpupgrade_roundtrip_and_default_headers() -> Result<()> {
        let (client_wire, server_wire) = duplex(16 * 1024);
        let server = tokio::spawn(async move {
            let (head, mut wire) = read_head(Box::new(server_wire)).await?;
            assert!(head.starts_with("GET /upgrade HTTP/1.1\r\n"), "{head}");
            assert_eq!(header_value(&head, "Host"), Some("example.com"));
            assert_eq!(header_value(&head, "X-Custom"), Some("abc"));
            assert_eq!(header_value(&head, "Accept"), Some("application/json"));
            assert_eq!(header_count(&head, "Accept"), 1);
            assert_eq!(header_count(&head, "User-Agent"), 1);
            assert_eq!(
                header_value(&head, "User-Agent")
                    .unwrap()
                    .matches("Firefox/160.0")
                    .count(),
                1
            );
            assert_eq!(header_count(&head, "DNT"), 1);
            assert_eq!(header_value(&head, "DNT"), Some("1"));
            assert_eq!(header_value(&head, "Sec-Fetch-Mode"), Some("websocket"));
            assert!(header_value(&head, "Sec-WebSocket-Key").is_some());
            assert_eq!(header_value(&head, "Sec-WebSocket-Version"), Some("13"));
            wire.write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n").await?;
            wire.flush().await?;
            let mut payload = [0u8; 5];
            wire.read_exact(&mut payload).await?;
            assert_eq!(&payload, b"hello");
            wire.write_all(b"world").await?;
            wire.flush().await?;
            Ok::<_, io::Error>(())
        });
        let mut cfg = config("upgrade");
        cfg.Host = "example.com".into();
        cfg.Headers.insert("X-Custom".into(), "abc".into());
        cfg.Headers.insert("User-Agent".into(), "firefox".into());
        cfg.Headers.insert("DNT".into(), "0".into());
        cfg.Headers
            .insert("Accept".into(), "application/json".into());
        let mut stream = Dial(Box::new(client_wire), "ignored", &cfg).await?;
        stream.write_all(b"hello").await?;
        stream.flush().await?;
        let mut response = [0u8; 5];
        stream.read_exact(&mut response).await?;
        assert_eq!(&response, b"world");
        server.await.unwrap()?;
        Ok(())
    }

    #[tokio::test]
    async fn httpupgrade_ed_defers_response_until_first_read() -> Result<()> {
        let (client_wire, server_wire) = duplex(16 * 1024);
        let server = tokio::spawn(async move {
            let (head, mut wire) = read_head(Box::new(server_wire)).await?;
            assert!(head.starts_with("GET /upgrade HTTP/1.1\r\n"), "{head}");
            let mut payload = [0u8; 7];
            wire.read_exact(&mut payload).await?;
            assert_eq!(&payload, b"payload");
            wire.write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n").await?;
            wire.write_all(b"reply").await?;
            wire.flush().await?;
            Ok::<_, io::Error>(())
        });
        let cfg = HttpUpgradeConfig {
            Host: "example.com".into(),
            Path: "upgrade?ed=1".into(),
            ..Default::default()
        };
        let mut stream = Dial(Box::new(client_wire), "ignored", &cfg).await?;
        stream.write_all(b"payload").await?;
        stream.flush().await?;
        let mut response = [0u8; 5];
        stream.read_exact(&mut response).await?;
        assert_eq!(&response, b"reply");
        server.await.unwrap()?;
        Ok(())
    }

    #[tokio::test]
    async fn httpupgrade_server_response_accept_and_trusted_peer() -> Result<()> {
        let (client_wire, server_wire) = duplex(16 * 1024);
        let trusted = vec!["X-Forwarded-For".to_string()];
        let cfg = config("upgrade");
        let server = tokio::spawn(async move {
            accept_httpupgrade_with_trusted_headers(Box::new(server_wire), &cfg, &trusted).await
        });
        let key = "dGhlIHNhbXBsZSBub25jZQ==";
        let request = format!(
            "GET /upgrade HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nX-Forwarded-For: 2.2.2.2\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
        );
        let mut client = Box::new(client_wire);
        client.write_all(request.as_bytes()).await?;
        client.flush().await?;
        let (head, mut client) = read_head(client).await?;
        assert!(
            head.starts_with("HTTP/1.1 101 Switching Protocols\r\n"),
            "{head}"
        );
        assert_eq!(header_value(&head, "Connection"), Some("Upgrade"));
        assert_eq!(header_value(&head, "Upgrade"), Some("websocket"));
        assert_eq!(
            header_value(&head, "Sec-WebSocket-Accept"),
            Some("s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")
        );
        let mut server_stream = server.await.unwrap()?;
        assert_eq!(
            server_stream.peer_addr(),
            Some("2.2.2.2:0".parse().unwrap())
        );
        client.write_all(b"ping").await?;
        client.flush().await?;
        let mut payload = [0u8; 4];
        server_stream.read_exact(&mut payload).await?;
        assert_eq!(&payload, b"ping");
        server_stream.write_all(b"pong").await?;
        server_stream.flush().await?;
        client.read_exact(&mut payload).await?;
        assert_eq!(&payload, b"pong");
        Ok(())
    }

    #[tokio::test]
    async fn httpupgrade_rejects_bad_host_and_path() -> Result<()> {
        let mut cfg = config("upgrade");
        cfg.Host = "example.com".into();
        let request = b"GET /wrong HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n";
        for request in [
            &request[..],
            b"GET /upgrade HTTP/1.1\r\nHost: other.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
        ] {
            let (client_wire, server_wire) = duplex(4096);
            let cfg = cfg.clone();
            let server = tokio::spawn(async move {
                ListenHTTPUpgrade(Box::new(server_wire), &cfg).await
            });
            let mut client = Box::new(client_wire);
            client.write_all(request).await?;
            client.flush().await?;
            assert!(matches!(server.await.unwrap(), Err(XrayError::Protocol(_))));
        }
        Ok(())
    }

    #[tokio::test]
    async fn httpupgrade_rejects_host_config_and_bad_response() -> Result<()> {
        let (client_wire, _server_wire) = duplex(1024);
        let mut cfg = config("upgrade");
        cfg.Headers.insert("Host".into(), "example.com".into());
        assert!(matches!(
            Dial(Box::new(client_wire), "localhost", &cfg).await,
            Err(XrayError::Config(_))
        ));

        let (client_wire, server_wire) = duplex(4096);
        let server = tokio::spawn(async move {
            let (_head, mut wire) = read_head(Box::new(server_wire)).await?;
            wire.write_all(b"HTTP/1.1 200 OK\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
                .await?;
            wire.flush().await?;
            Ok::<_, io::Error>(())
        });
        let result = Dial(Box::new(client_wire), "localhost", &config("upgrade")).await;
        assert!(result.is_err());
        server.await.unwrap()?;

        let (client_wire, server_wire) = duplex(4096);
        let server = tokio::spawn(async move {
            let (head, mut wire) = read_head(Box::new(server_wire)).await?;
            let key = header_value(&head, "Sec-WebSocket-Key").expect("key");
            let accept = derive_accept_key(key.as_bytes());
            let response = format!(
                "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
            );
            wire.write_all(response.as_bytes()).await?;
            wire.flush().await?;
            Ok::<_, io::Error>(())
        });
        let stream = Dial(Box::new(client_wire), "localhost", &config("upgrade")).await?;
        assert_eq!(stream.peer_addr(), None);
        server.await.unwrap()?;
        Ok(())
    }
}
