//! Xray's raw HTTP header is a one-time prefix in each direction. The bytes
//! following the empty line are the proxy stream, even with Transfer-Encoding.

use bytes::{Buf, Bytes};
use http::StatusCode;
use rand::seq::SliceRandom;
use std::{
    fmt::Write,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::LazyLock,
    task::{Context, Poll, ready},
};
use time::OffsetDateTime;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use xray_common::{AsyncStream, BoxedStream, RawBypassHandle, Result, XrayError};
use xray_config::{HttpHeaderConfig, TCPConfig};

const MAX_HEADER: usize = 8192;
const END: &[u8] = b"\r\n\r\n";

/// Prefix the first write with a request; strip one response on first read.
pub fn wrap_http_header_client(stream: BoxedStream, cfg: &TCPConfig) -> Result<BoxedStream> {
    wrap(stream, cfg, false)
}

/// Check the request path and prefix the first write with the configured response.
pub fn wrap_http_header_server(stream: BoxedStream, cfg: &TCPConfig) -> Result<BoxedStream> {
    wrap(stream, cfg, true)
}

fn wrap(stream: BoxedStream, cfg: &TCPConfig, server: bool) -> Result<BoxedStream> {
    let Some(header) = &cfg.HeaderConfig else {
        return Ok(stream);
    };
    if header.Type.eq_ignore_ascii_case("none") {
        return Ok(stream);
    }
    if !header.Type.eq_ignore_ascii_case("http") {
        return Err(XrayError::Config(format!(
            "unknown raw header type: {}",
            header.Type
        )));
    }
    let defaults = HttpHeaderConfig::default();
    let request = header.Request.as_deref().unwrap_or(&defaults);
    let response = header.Response.as_deref().unwrap_or(&defaults);
    let output = if server {
        response_header(response)?
    } else {
        request_header(request)?
    };
    if output.len() > MAX_HEADER {
        return Err(XrayError::Config("HTTP header exceeds 8192 bytes".into()));
    }
    Ok(Box::new(HeaderStream {
        stream,
        server,
        input: Some(Input {
            bytes: Vec::new(),
            paths: if server {
                request.Path.clone()
            } else {
                Vec::new()
            },
        }),
        output: output.into(),
        started: false,
        failure: None,
        payload: Bytes::new(),
    }))
}

fn fallback<'a>(s: &'a str, default: &'a str) -> &'a str {
    if s.is_empty() { default } else { s }
}

fn pick<T: AsRef<str>>(items: &[T]) -> &str {
    match items {
        [] => "",
        [one] => one.as_ref(),
        _ => items
            .choose(&mut rand::thread_rng())
            .map_or("", AsRef::as_ref),
    }
}

fn check_line(s: &str) -> Result<()> {
    if s.contains(['\r', '\n', '\0']) {
        return Err(XrayError::Config("invalid raw HTTP header line".into()));
    }
    Ok(())
}

fn configured_headers(out: &mut String, cfg: &HttpHeaderConfig) -> Result<()> {
    for (name, values) in &cfg.Headers {
        if http::HeaderName::from_bytes(name.as_bytes()).is_err() {
            return Err(XrayError::Config("invalid raw HTTP header name".into()));
        }
        for value in values {
            check_line(value)?;
        }
        write!(out, "{name}: {}\r\n", pick(values)).expect("writing to String");
    }
    Ok(())
}

// Keep Sec-CH-UA consistent with the UA, including the version-dependent brand
// order used by common/utils/browser.go. Anchor it once for this process.
static BROWSER: LazyLock<String> = LazyLock::new(|| {
    let start =
        time::Date::from_calendar_date(2026, time::Month::September, 8).expect("valid date");
    let days = (OffsetDateTime::now_utc().date() - start).whole_days();
    let late = (rand::random::<f64>().powi(2) * 42.0) as i64;
    let version = 153 + (days - 7 - late).max(0) as usize / 16;
    let separators = [' ', '(', ':', '-', '.', '/', ')', ';', '=', '?', '_'];
    let grease = format!(
        "\"Not{}A{}Brand\";v=\"{}\"",
        separators[version % 11],
        separators[(version + 1) % 11],
        [8, 99, 24][version % 3]
    );
    let chromium = format!("\"Chromium\";v=\"{version}\"");
    let chrome = format!("\"Google Chrome\";v=\"{version}\"");
    let order = [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ][version % 6];
    let mut hints = [""; 3];
    for (index, brand) in order.into_iter().zip([&grease, &chromium, &chrome]) {
        hints[index] = brand;
    }
    format!(
        "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{version}.0.0.0 Safari/537.36\r\nSec-CH-UA: {}\r\n",
        hints.join(", ")
    )
});

fn request_header(cfg: &HttpHeaderConfig) -> Result<String> {
    let method = fallback(&cfg.Method, "GET");
    let version = fallback(&cfg.Version, "1.1");
    check_line(method)?;
    check_line(version)?;
    for path in &cfg.Path {
        check_line(path)?;
    }
    let path = if cfg.Path.is_empty() {
        "/"
    } else {
        pick(&cfg.Path)
    };
    let mut out = format!("{method} {path} HTTP/{version}\r\n");
    if cfg.Headers.is_empty() {
        let host = pick(&["www.baidu.com", "www.bing.com"]);
        let mode = pick(&["no-cors", "cors", "same-origin"]);
        write!(out, "Host: {host}\r\n{}Sec-CH-UA-Mobile: ?0\r\nSec-CH-UA-Platform: Windows\r\nSec-Fetch-Mode: {mode}\r\nSec-Fetch-Dest: empty\r\nSec-Fetch-Site: none\r\nSec-Fetch-User: ?1\r\nAccept-Encoding: gzip, deflate\r\nConnection: keep-alive\r\nPragma: no-cache\r\n", *BROWSER).expect("writing to String");
    } else {
        configured_headers(&mut out, cfg)?;
    }
    out.push_str("\r\n");
    Ok(out)
}

fn append_date(out: &mut String) {
    let now = OffsetDateTime::now_utc();
    let day = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]
        [now.weekday().number_days_from_monday() as usize];
    let month = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ][now.month() as usize - 1];
    write!(
        out,
        "Date: {day}, {:02} {month} {:04} {:02}:{:02}:{:02} GMT\r\n",
        now.day(),
        now.year(),
        now.hour(),
        now.minute(),
        now.second()
    )
    .expect("writing to String");
}

fn response_header(cfg: &HttpHeaderConfig) -> Result<String> {
    let version = fallback(&cfg.Version, "1.1");
    let status = fallback(&cfg.Status, "200");
    let reason = fallback(&cfg.Reason, "OK");
    check_line(version)?;
    check_line(status)?;
    check_line(reason)?;
    let mut out = format!("HTTP/{version} {status} {reason}\r\n");
    if cfg.Headers.is_empty() {
        let content = pick(&["application/octet-stream", "video/mpeg"]);
        let cache = pick(&["private", "no-cache"]);
        write!(out, "Content-Type: {content}\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\nPragma: no-cache\r\nCache-Control: {cache}\r\n").expect("writing to String");
    } else {
        configured_headers(&mut out, cfg)?;
    }
    if !cfg.Headers.keys().any(|k| k.eq_ignore_ascii_case("date")) {
        append_date(&mut out);
    }
    out.push_str("\r\n");
    Ok(out)
}

fn error_header(status: StatusCode) -> Bytes {
    let mut out = format!(
        "HTTP/1.1 {status}\r\nConnection: close\r\nCache-Control: private\r\nContent-Length: 0\r\n"
    );
    append_date(&mut out);
    out.push_str("\r\n");
    out.into()
}

fn decoded_path(path: &str) -> Option<std::borrow::Cow<'_, str>> {
    if !path.contains('%') {
        return Some(path.into());
    }
    let mut bytes = path.bytes();
    let mut decoded = Vec::with_capacity(path.len());
    while let Some(c) = bytes.next() {
        if c == b'%' {
            let high = char::from(bytes.next()?).to_digit(16)?;
            let low = char::from(bytes.next()?).to_digit(16)?;
            decoded.push((high * 16 + low) as u8);
        } else {
            decoded.push(c);
        }
    }
    String::from_utf8(decoded).ok().map(Into::into)
}

fn check_request(bytes: &[u8], paths: &[String]) -> std::result::Result<(), StatusCode> {
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut extra;
    let mut request = httparse::Request::new(&mut headers);
    let mut parsed = request.parse(bytes);
    if matches!(parsed, Err(httparse::Error::TooManyHeaders)) {
        extra = vec![httparse::EMPTY_HEADER; bytes.len() / 3];
        request = httparse::Request::new(&mut extra);
        parsed = request.parse(bytes);
    }
    if !matches!(parsed, Ok(httparse::Status::Complete(_)))
        || request
            .headers
            .iter()
            .filter(|h| h.name.eq_ignore_ascii_case("host"))
            .count()
            > 1
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let target = request.path.ok_or(StatusCode::BAD_REQUEST)?;
    let uri = target
        .parse::<http::Uri>()
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    if !target.starts_with('/')
        && target != "*"
        && uri.scheme().is_none()
        && request.method != Some("CONNECT")
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let path = decoded_path(uri.path()).ok_or(StatusCode::BAD_REQUEST)?;
    if (paths.is_empty() && path == "/") || paths.iter().any(|s| s == &path) {
        Ok(())
    } else {
        Err(StatusCode::NOT_FOUND)
    }
}

struct Input {
    bytes: Vec<u8>,
    paths: Vec<String>,
}

impl Input {
    fn poll_header(
        &mut self,
        stream: &mut BoxedStream,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<usize>> {
        loop {
            let start = self.bytes.len();
            if start == MAX_HEADER {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "raw HTTP header too long",
                )));
            }
            self.bytes.resize((start + 1024).min(MAX_HEADER), 0);
            let mut buf = ReadBuf::new(&mut self.bytes[start..]);
            let poll = Pin::new(&mut **stream).poll_read(cx, &mut buf);
            let count = buf.filled().len();
            self.bytes.truncate(start + count);
            ready!(poll)?;
            if count == 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "incomplete raw HTTP header",
                )));
            }
            let offset = start.saturating_sub(END.len() - 1);
            if let Some(end) = self.bytes[offset..]
                .windows(END.len())
                .position(|s| s == END)
            {
                return Poll::Ready(Ok(offset + end + END.len()));
            }
        }
    }
}

struct HeaderStream {
    stream: BoxedStream,
    server: bool,
    input: Option<Input>,
    output: Bytes,
    started: bool,
    failure: Option<StatusCode>,
    payload: Bytes,
}

impl HeaderStream {
    fn write_header(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.output.is_empty() {
            let n = ready!(Pin::new(&mut *self.stream).poll_write(cx, &self.output))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.started = true;
            self.output.advance(n);
        }
        Poll::Ready(Ok(()))
    }

    fn reject(&mut self, status: StatusCode) {
        self.input = None;
        self.failure = Some(status);
        if !self.started {
            self.output = if self.server {
                error_header(status)
            } else {
                Bytes::new()
            };
        }
    }
}

impl AsyncRead for HeaderStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if let Some(input) = &mut this.input {
            match ready!(input.poll_header(&mut this.stream, cx)) {
                Ok(end) => {
                    let input = this.input.take().expect("header just read");
                    if this.server
                        && let Err(status) = check_request(&input.bytes[..end], &input.paths)
                    {
                        this.reject(status);
                    } else if end < input.bytes.len() {
                        this.payload = Bytes::from(input.bytes).slice(end..);
                    }
                }
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof
                    ) =>
                {
                    this.reject(StatusCode::BAD_REQUEST);
                    if !this.server {
                        return Poll::Ready(Err(err));
                    }
                }
                Err(err) => return Poll::Ready(Err(err)),
            }
        }
        if let Some(status) = this.failure {
            ready!(this.write_header(cx))?;
            ready!(Pin::new(&mut *this.stream).poll_flush(cx))?;
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("raw HTTP header rejected: {status}"),
            )));
        }
        if !this.payload.is_empty() {
            let n = buf.remaining().min(this.payload.len());
            buf.put_slice(&this.payload[..n]);
            this.payload.advance(n);
            if this.payload.is_empty() {
                this.payload = Bytes::new();
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut *this.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for HeaderStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.failure.is_some() {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        ready!(self.write_header(cx))?;
        Pin::new(&mut *self.stream).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.started {
            ready!(self.write_header(cx))?;
        }
        Pin::new(&mut *self.stream).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.started && self.server && self.failure.is_none() {
            self.reject(StatusCode::BAD_REQUEST);
        }
        if self.started || self.failure.is_some() {
            ready!(self.write_header(cx))?;
        }
        Pin::new(&mut *self.stream).poll_shutdown(cx)
    }
}

impl AsyncStream for HeaderStream {
    fn original_dst(&self) -> Option<SocketAddr> {
        self.stream.original_dst()
    }
    fn local_addr(&self) -> Option<SocketAddr> {
        self.stream.local_addr()
    }
    fn peer_addr(&self) -> Option<SocketAddr> {
        self.stream.peer_addr()
    }
    fn raw_bypass_handle(&self) -> Option<RawBypassHandle> {
        self.stream.raw_bypass_handle()
    }
    fn alpn(&self) -> Option<&[u8]> {
        self.stream.alpn()
    }
    fn server_name(&self) -> Option<&str> {
        self.stream.server_name()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    fn config() -> TCPConfig {
        serde_json::from_value(json!({"header": {"type": "http",
            "request": {"method":"Post", "path":["/testpath"], "headers":{"Host":["www.example.com", "www.google.com"], "User-Agent":["Test-Agent"]}},
            "response": {"version":"1.1", "status":"404", "reason":"Not Found"}
        }})).unwrap()
    }

    #[tokio::test]
    async fn reader_writer_preserves_coalesced_bytes() -> Result<()> {
        let (a, mut b) = duplex(128);
        let mut client = wrap_http_header_client(Box::new(a), &config())?;
        b.write_all(b"abcd\r\n\r\nefg").await?;
        let mut bytes = [0; 3];
        client.read_exact(&mut bytes).await?;
        assert_eq!(&bytes, b"efg");
        Ok(())
    }

    #[tokio::test]
    async fn request_header_exact_and_only_once() -> Result<()> {
        let cfg = serde_json::from_value(
            json!({"header":{"type":"http","request":{"headers":{"Test":["Value"]}}}}),
        )
        .unwrap();
        let (a, mut wire) = duplex(256);
        let mut client = wrap_http_header_client(Box::new(a), &cfg)?;
        client.write_all(b"first").await?;
        client.write_all(b"second").await?;
        client.shutdown().await?;
        let mut data = Vec::new();
        wire.read_to_end(&mut data).await?;
        assert_eq!(&data, b"GET / HTTP/1.1\r\nTest: Value\r\n\r\nfirstsecond");
        Ok(())
    }

    #[tokio::test]
    async fn connection_handles_fragmented_headers_and_partial_writes() -> Result<()> {
        let cfg = config();
        let (a, b) = duplex(3);
        let mut client = wrap_http_header_client(Box::new(a), &cfg)?;
        let mut server = wrap_http_header_server(Box::new(b), &cfg)?;
        let ((), ()) = tokio::try_join!(
            async {
                client.write_all(b"Test payload").await?;
                client.write_all(b"Test payload 2").await?;
                let mut reply = [0; 26];
                client.read_exact(&mut reply).await?;
                assert_eq!(&reply, b"Test payloadTest payload 2");
                Ok::<_, io::Error>(())
            },
            async {
                let mut payload = [0; 26];
                server.read_exact(&mut payload).await?;
                server.write_all(&payload).await
            }
        )?;
        Ok(())
    }

    #[tokio::test]
    async fn invalid_path_request_and_long_header() -> Result<()> {
        for (request, response) in [
            (
                b"Post /testpathErr HTTP/1.1\r\n\r\nTest payload".to_vec(),
                "HTTP/1.1 404 Not Found",
            ),
            (
                b"ABCDEFGHIJKMLN\r\n\r\n".to_vec(),
                "HTTP/1.1 400 Bad Request",
            ),
            (vec![b'x'; MAX_HEADER + 2], "HTTP/1.1 400 Bad Request"),
        ] {
            let (mut client, b) = duplex(MAX_HEADER + 32);
            let mut server = wrap_http_header_server(Box::new(b), &config())?;
            client.write_all(&request).await?;
            assert_eq!(
                server.read_u8().await.unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
            server.shutdown().await?;
            let mut data = String::new();
            client.read_to_string(&mut data).await?;
            assert!(data.starts_with(response));
            assert!(data.ends_with("\r\n\r\n"));
        }
        Ok(())
    }

    #[tokio::test]
    async fn request_checks_decoded_path_not_method_host_or_query() -> Result<()> {
        let (mut client, b) = duplex(256);
        let mut server = wrap_http_header_server(Box::new(b), &config())?;
        client
            .write_all(b"GET /t%65stpath?arg=x HTTP/1.1\r\nHost: local\r\n\r\n\0\xff")
            .await?;
        assert_eq!(server.read_u16().await?, 255);
        Ok(())
    }

    struct Located {
        inner: tokio::io::DuplexStream,
        local: SocketAddr,
        peer: SocketAddr,
        original: SocketAddr,
    }

    impl AsyncStream for Located {
        fn original_dst(&self) -> Option<SocketAddr> {
            Some(self.original)
        }
        fn local_addr(&self) -> Option<SocketAddr> {
            Some(self.local)
        }
        fn peer_addr(&self) -> Option<SocketAddr> {
            Some(self.peer)
        }
    }

    impl AsyncRead for Located {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for Located {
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

    #[tokio::test]
    async fn wrapper_delegates_addresses_and_original_dst() -> Result<()> {
        let (a, _b) = duplex(8);
        let stream = Located {
            inner: a,
            local: "127.0.0.1:1000".parse().unwrap(),
            peer: "127.0.0.1:2000".parse().unwrap(),
            original: "192.0.2.9:443".parse().unwrap(),
        };
        let wrapped = wrap_http_header_client(Box::new(stream), &config())?;
        assert_eq!(
            wrapped.original_dst(),
            Some("192.0.2.9:443".parse().unwrap())
        );
        assert_eq!(
            wrapped.local_addr(),
            Some("127.0.0.1:1000".parse().unwrap())
        );
        assert_eq!(wrapped.peer_addr(), Some("127.0.0.1:2000".parse().unwrap()));
        Ok(())
    }

    #[test]
    fn response_respects_custom_date_and_sorted_fields() -> Result<()> {
        let cfg = serde_json::from_value(json!({"status":"404", "reason":"Not Found", "headers":{"date":"custom", "Connection":"close"}})).unwrap();
        assert_eq!(
            response_header(&cfg)?,
            "HTTP/1.1 404 Not Found\r\nConnection: close\r\ndate: custom\r\n\r\n"
        );
        Ok(())
    }
}
