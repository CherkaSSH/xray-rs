//! Xray WebSocket transport. The optional `ed` limit applies to the whole
//! first write. A larger write starts in the first binary frame instead.

use crate::httpupgrade::{Mode, Request, accept_upgrade, find_header};
use bytes::{Buf, Bytes};
use futures_util::{SinkExt, Stream, StreamExt, stream::SplitStream};
use std::{
    io,
    net::SocketAddr,
    pin::Pin,
    task::{Context, Poll, ready},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf},
    sync::{mpsc, oneshot},
    task::JoinHandle,
    time::{MissedTickBehavior, interval},
};
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{
        Error, Message,
        protocol::{
            CloseFrame, Role, WebSocketConfig as TungsteniteConfig, frame::coding::CloseCode,
        },
    },
};
use tokio_util::sync::PollSender;
use xray_common::{AsyncStream, BoxedStream, RawBypassHandle, Result, XrayError, prefixed};
use xray_config::WebSocketConfig;

const WRITE_CHUNK: usize = 64 * 1024;

type Reader = SplitStream<WebSocketStream<BoxedStream>>;

enum Write {
    Data(Vec<u8>),
    Flush(oneshot::Sender<()>),
}

fn map_error(err: Error) -> io::Error {
    match err {
        Error::Io(err) => err,
        Error::ConnectionClosed | Error::AlreadyClosed => io::ErrorKind::BrokenPipe.into(),
        Error::Protocol(_) | Error::Utf8 | Error::Capacity(_) => {
            io::Error::new(io::ErrorKind::InvalidData, err)
        }
        _ => io::Error::other(err),
    }
}

// A single owner drives the sink through each flush, including when a caller
// cancels write_all or starts reading without calling flush. The queue holds
// at most one more bounded frame while the previous frame is on the wire.
async fn writer(
    mut stream: BoxedStream,
    role: Role,
    deferred: Option<Request>,
    heartbeat: u32,
    opened: oneshot::Sender<Reader>,
    mut queue: mpsc::Receiver<Write>,
) -> io::Result<()> {
    let mut first_frame = None;
    if let Some(request) = deferred {
        let Some(Write::Data(first)) = queue.recv().await else {
            return Ok(());
        };
        if first.len() <= request.ed {
            stream = request.send(stream, Some(&first)).await?;
        } else {
            stream = request.send(stream, None).await?;
            first_frame = Some(Message::Binary(first));
        }
    }
    let config = TungsteniteConfig {
        write_buffer_size: 0,
        max_write_buffer_size: 2 * WRITE_CHUNK,
        ..Default::default()
    };
    let socket = WebSocketStream::from_raw_socket(stream, role, Some(config)).await;
    let (mut sink, reader) = socket.split();
    if opened.send(reader).is_err() {
        return Ok(());
    }
    if let Some(first) = first_frame {
        sink.send(first).await.map_err(map_error)?;
    }
    let mut timer = (heartbeat != 0).then(|| {
        let mut timer = interval(Duration::from_secs(u64::from(heartbeat)));
        timer.set_missed_tick_behavior(MissedTickBehavior::Skip);
        timer
    });
    loop {
        let command = if let Some(timer) = timer.as_mut() {
            tokio::select! {
                item = queue.recv() => item,
                _ = timer.tick() => {
                    sink.send(Message::Ping(Vec::new())).await.map_err(map_error)?;
                    continue;
                }
            }
        } else {
            queue.recv().await
        };
        match command {
            Some(Write::Data(data)) => sink.send(Message::Binary(data)).await.map_err(map_error)?,
            Some(Write::Flush(ack)) => {
                sink.flush().await.map_err(map_error)?;
                let _ = ack.send(());
            }
            None => {
                let frame = CloseFrame {
                    code: CloseCode::Normal,
                    reason: "".into(),
                };
                return match sink.send(Message::Close(Some(frame))).await {
                    Ok(()) | Err(Error::ConnectionClosed | Error::AlreadyClosed) => Ok(()),
                    Err(err) => Err(map_error(err)),
                };
            }
        }
    }
}

enum ReadState {
    Opening(oneshot::Receiver<Reader>),
    Open(Reader),
    Closing,
    Closed,
}

struct WsStream {
    reader: ReadState,
    pending: Bytes,
    sender: PollSender<Write>,
    worker: Option<JoinHandle<io::Result<()>>>,
    dirty: bool,
    flushing: Option<oneshot::Receiver<()>>,
    local: Option<SocketAddr>,
    peer: Option<SocketAddr>,
    original_dst: Option<SocketAddr>,
    raw_bypass: Option<RawBypassHandle>,
    alpn: Option<Vec<u8>>,
    server_name: Option<String>,
}

impl WsStream {
    fn open(
        stream: BoxedStream,
        role: Role,
        deferred: Option<Request>,
        heartbeat: u32,
    ) -> BoxedStream {
        let local = stream.local_addr();
        let peer = stream.peer_addr();
        let original_dst = stream.original_dst();
        let raw_bypass = stream.raw_bypass_handle();
        let alpn = stream.alpn().map(<[u8]>::to_vec);
        let server_name = stream.server_name().map(str::to_owned);
        let (sender, queue) = mpsc::channel(2);
        let (opened, reader) = oneshot::channel();
        let worker = tokio::spawn(writer(stream, role, deferred, heartbeat, opened, queue));
        Box::new(Self {
            reader: ReadState::Opening(reader),
            pending: Bytes::new(),
            sender: PollSender::new(sender),
            worker: Some(worker),
            dirty: false,
            flushing: None,
            local,
            peer,
            original_dst,
            raw_bypass,
            alpn,
            server_name,
        })
    }

    fn poll_finished(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let Some(worker) = &mut self.worker else {
            return Poll::Ready(Ok(()));
        };
        let result = ready!(Pin::new(worker).poll(cx));
        self.worker = None;
        Poll::Ready(result.map_err(io::Error::other)?)
    }

    fn reserve(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if ready!(self.sender.poll_reserve(cx)).is_err() {
            ready!(self.poll_finished(cx))?;
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        Poll::Ready(Ok(()))
    }
}

impl Drop for WsStream {
    fn drop(&mut self) {
        if let Some(worker) = self.worker.take() {
            worker.abort();
        }
    }
}

impl AsyncStream for WsStream {
    fn original_dst(&self) -> Option<SocketAddr> {
        self.original_dst
    }
    fn raw_bypass_handle(&self) -> Option<RawBypassHandle> {
        self.raw_bypass.clone()
    }
    fn local_addr(&self) -> Option<SocketAddr> {
        self.local
    }
    fn peer_addr(&self) -> Option<SocketAddr> {
        self.peer
    }
    fn alpn(&self) -> Option<&[u8]> {
        self.alpn.as_deref()
    }
    fn server_name(&self) -> Option<&str> {
        self.server_name.as_deref()
    }
}

impl AsyncRead for WsStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        while this.pending.is_empty() {
            match &mut this.reader {
                ReadState::Opening(opened) => match ready!(Pin::new(opened).poll(cx)) {
                    Ok(reader) => this.reader = ReadState::Open(reader),
                    Err(_) => this.reader = ReadState::Closing,
                },
                ReadState::Closing => match ready!(this.poll_finished(cx)) {
                    Ok(()) => this.reader = ReadState::Closed,
                    Err(err) => {
                        this.reader = ReadState::Closed;
                        return Poll::Ready(Err(err));
                    }
                },
                ReadState::Closed => return Poll::Ready(Ok(())),
                ReadState::Open(reader) => match ready!(Pin::new(reader).poll_next(cx)) {
                    Some(Ok(Message::Binary(data))) => this.pending = Bytes::from(data),
                    Some(Ok(Message::Text(text))) => this.pending = Bytes::from(text),
                    Some(Ok(Message::Close(Some(close)))) if close.code != CloseCode::Normal => {
                        this.reader = ReadState::Closed;
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::ConnectionReset,
                            format!("WebSocket closed with code {}", u16::from(close.code)),
                        )));
                    }
                    Some(Ok(Message::Close(_))) | None => this.reader = ReadState::Closed,
                    Some(Ok(Message::Ping(_) | Message::Pong(_) | Message::Frame(_))) => continue,
                    Some(Err(err)) => {
                        this.reader = ReadState::Closed;
                        return Poll::Ready(Err(map_error(err)));
                    }
                },
            }
        }
        let count = buf.remaining().min(this.pending.len());
        buf.put_slice(&this.pending[..count]);
        this.pending.advance(count);
        if this.pending.is_empty() {
            this.pending = Bytes::new();
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for WsStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        ready!(self.reserve(cx))?;
        let count = buf.len().min(WRITE_CHUNK);
        self.sender
            .send_item(Write::Data(buf[..count].to_vec()))
            .map_err(|_| io::ErrorKind::BrokenPipe)?;
        self.dirty = true;
        Poll::Ready(Ok(count))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            if let Some(ack) = &mut self.flushing {
                let result = ready!(Pin::new(ack).poll(cx));
                self.flushing = None;
                if result.is_err() {
                    ready!(self.poll_finished(cx))?;
                    return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
                }
            }
            if !self.dirty {
                return Poll::Ready(Ok(()));
            }
            ready!(self.reserve(cx))?;
            let (ack, done) = oneshot::channel();
            self.sender
                .send_item(Write::Flush(ack))
                .map_err(|_| io::ErrorKind::BrokenPipe)?;
            self.flushing = Some(done);
            self.dirty = false;
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.sender.close();
        self.poll_finished(cx)
    }
}

fn configured_host(cfg: &WebSocketConfig) -> &str {
    if cfg.Host.is_empty() {
        find_header(&cfg.Headers, "Host").unwrap_or_default()
    } else {
        &cfg.Host
    }
}

pub async fn Dial(
    mut stream: BoxedStream,
    host: &str,
    cfg: &WebSocketConfig,
) -> Result<BoxedStream> {
    let configured = configured_host(cfg);
    let host = if configured.is_empty() {
        stream
            .server_name()
            .filter(|s| !s.is_empty())
            .unwrap_or(host)
    } else {
        configured
    };
    let request = Request::new(Mode::WebSocket, host, &cfg.Path, &cfg.Headers)?;
    let deferred = if request.ed == 0 {
        stream = request.send(stream, None).await?;
        None
    } else {
        Some(request)
    };
    Ok(WsStream::open(
        stream,
        Role::Client,
        deferred,
        cfg.HeartbeatPeriod,
    ))
}

fn browser_path(path: &str) -> (String, usize) {
    let raw = if path.is_empty() {
        "/".to_owned()
    } else if path.starts_with('/') {
        path.to_owned()
    } else {
        format!("/{path}")
    };
    let Some((base, query)) = raw.split_once('?') else {
        return (raw, 0);
    };
    let mut pairs: Vec<_> = url::form_urlencoded::parse(query.as_bytes()).collect();
    let Some((_, value)) = pairs
        .iter()
        .find(|(name, value)| name == "ed" && !value.is_empty())
    else {
        return (raw, 0);
    };
    let limit = value.parse::<i64>().unwrap_or_default() as u32 as usize;
    pairs.retain(|(name, _)| name != "ed");
    pairs.sort_by(|a, b| a.0.cmp(&b.0));
    let query = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish();
    let mut out = base.to_owned();
    if !query.is_empty() {
        out.push('?');
        out.push_str(&query);
    }
    (out, limit)
}

/// Connect through the browser dialer bridge (`DialWS`).
pub(crate) async fn DialBrowser(
    scheme: &str,
    authority: &str,
    cfg: &WebSocketConfig,
) -> Result<BoxedStream> {
    if !crate::browser_dialer::HasBrowserDialer() {
        return Err(XrayError::Config("browser dialer is not enabled".into()));
    }
    let (path, ed_limit) = browser_path(&cfg.Path);
    let uri = format!("{scheme}://{authority}{path}");
    if ed_limit == 0 {
        let conn = crate::browser_dialer::DialWS(&uri, &[]).await?;
        return Ok(Box::new(conn));
    }
    Ok(Box::new(BrowserDelayed::open(uri, ed_limit)))
}

enum BrowserRead {
    Opening(oneshot::Receiver<tokio::io::ReadHalf<crate::browser_dialer::BrowserWebSocket>>),
    Open(tokio::io::ReadHalf<crate::browser_dialer::BrowserWebSocket>),
    Closing,
    Closed,
}

struct BrowserDelayed {
    reader: BrowserRead,
    sender: PollSender<Write>,
    worker: Option<JoinHandle<io::Result<()>>>,
    dirty: bool,
    flushing: Option<oneshot::Receiver<()>>,
}

async fn browser_writer(
    uri: String,
    limit: usize,
    mut queue: mpsc::Receiver<Write>,
    opened: oneshot::Sender<tokio::io::ReadHalf<crate::browser_dialer::BrowserWebSocket>>,
) -> io::Result<()> {
    let first = loop {
        match queue.recv().await {
            Some(Write::Data(data)) => break data,
            Some(Write::Flush(ack)) => {
                let _ = ack.send(());
            }
            None => return Ok(()),
        }
    };
    let use_early = limit > 0 && first.len() <= limit;
    let early: &[u8] = if use_early { &first } else { &[] };
    let conn = crate::browser_dialer::DialWS(&uri, early)
        .await
        .map_err(io::Error::other)?;
    let (read, mut write) = tokio::io::split(conn);
    if opened.send(read).is_err() {
        return Ok(());
    }
    if !use_early {
        write.write_all(&first).await?;
    }
    loop {
        match queue.recv().await {
            Some(Write::Data(data)) => write.write_all(&data).await?,
            Some(Write::Flush(ack)) => {
                write.flush().await?;
                let _ = ack.send(());
            }
            None => {
                let _ = write.shutdown().await;
                return Ok(());
            }
        }
    }
}

impl BrowserDelayed {
    fn open(uri: String, limit: usize) -> Self {
        let (sender, queue) = mpsc::channel(1);
        let (opened, reader) = oneshot::channel();
        let worker = tokio::spawn(browser_writer(uri, limit, queue, opened));
        Self {
            reader: BrowserRead::Opening(reader),
            sender: PollSender::new(sender),
            worker: Some(worker),
            dirty: false,
            flushing: None,
        }
    }

    fn poll_finished(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let Some(worker) = &mut self.worker else {
            return Poll::Ready(Ok(()));
        };
        let result = ready!(Pin::new(worker).poll(cx));
        self.worker = None;
        Poll::Ready(result.map_err(io::Error::other)?)
    }

    fn reserve(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if ready!(self.sender.poll_reserve(cx)).is_err() {
            ready!(self.poll_finished(cx))?;
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        Poll::Ready(Ok(()))
    }
}

impl Drop for BrowserDelayed {
    fn drop(&mut self) {
        if let Some(worker) = self.worker.take() {
            worker.abort();
        }
    }
}

impl AsyncStream for BrowserDelayed {}

impl AsyncRead for BrowserDelayed {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            match &mut self.reader {
                BrowserRead::Opening(opened) => match ready!(Pin::new(opened).poll(cx)) {
                    Ok(reader) => self.reader = BrowserRead::Open(reader),
                    Err(_) => self.reader = BrowserRead::Closing,
                },
                BrowserRead::Closing => match ready!(self.poll_finished(cx)) {
                    Ok(()) => self.reader = BrowserRead::Closed,
                    Err(err) => {
                        self.reader = BrowserRead::Closed;
                        return Poll::Ready(Err(err));
                    }
                },
                BrowserRead::Closed => return Poll::Ready(Ok(())),
                BrowserRead::Open(reader) => return Pin::new(reader).poll_read(cx, buf),
            }
        }
    }
}

impl AsyncWrite for BrowserDelayed {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        ready!(self.reserve(cx))?;
        let count = buf.len().min(WRITE_CHUNK);
        self.sender
            .send_item(Write::Data(buf[..count].to_vec()))
            .map_err(|_| io::ErrorKind::BrokenPipe)?;
        self.dirty = true;
        Poll::Ready(Ok(count))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            if let Some(ack) = &mut self.flushing {
                let result = ready!(Pin::new(ack).poll(cx));
                self.flushing = None;
                if result.is_err() {
                    ready!(self.poll_finished(cx))?;
                    return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
                }
            }
            if !self.dirty {
                return Poll::Ready(Ok(()));
            }
            ready!(self.reserve(cx))?;
            let (ack, done) = oneshot::channel();
            self.sender
                .send_item(Write::Flush(ack))
                .map_err(|_| io::ErrorKind::BrokenPipe)?;
            self.flushing = Some(done);
            self.dirty = false;
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.sender.close();
        self.poll_finished(cx)
    }
}

pub async fn ListenWS(stream: BoxedStream, cfg: &WebSocketConfig) -> Result<BoxedStream> {
    accept_ws_with_trusted_headers(stream, cfg, &[]).await
}

pub async fn accept_ws_with_trusted_headers(
    stream: BoxedStream,
    cfg: &WebSocketConfig,
    trusted: &[String],
) -> Result<BoxedStream> {
    let (stream, early) = accept_upgrade(
        stream,
        Mode::WebSocket,
        configured_host(cfg),
        &cfg.Path,
        trusted,
    )
    .await?;
    Ok(prefixed(
        WsStream::open(stream, Role::Server, None, cfg.HeartbeatPeriod),
        early,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
    use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
    use xray_common::XrayError;

    fn config(path: &str) -> WebSocketConfig {
        WebSocketConfig {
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

    async fn read_client_frame(mut stream: BoxedStream) -> io::Result<Vec<u8>> {
        let mut header = [0u8; 2];
        stream.read_exact(&mut header).await?;
        assert_eq!(header[0] & 0x0f, 2, "expected binary frame");
        assert_ne!(header[1] & 0x80, 0, "client frames must be masked");
        let mut len = usize::from(header[1] & 0x7f);
        if len == 126 {
            let mut raw = [0u8; 2];
            stream.read_exact(&mut raw).await?;
            len = usize::from(u16::from_be_bytes(raw));
        } else if len == 127 {
            let mut raw = [0u8; 8];
            stream.read_exact(&mut raw).await?;
            len = u64::from_be_bytes(raw) as usize;
        }
        let mut mask = [0u8; 4];
        stream.read_exact(&mut mask).await?;
        let mut data = vec![0u8; len];
        stream.read_exact(&mut data).await?;
        for (i, byte) in data.iter_mut().enumerate() {
            *byte ^= mask[i % 4]
        }
        Ok(data)
    }

    #[tokio::test]
    async fn ws_roundtrip_and_close() -> Result<()> {
        let (client_wire, server_wire) = duplex(16 * 1024);
        let server = tokio::spawn(async move {
            let mut stream = ListenWS(Box::new(server_wire), &config("ws")).await?;
            let mut request = [0u8; 5];
            stream.read_exact(&mut request).await?;
            assert_eq!(&request, b"hello");
            stream.write_all(b"world").await?;
            stream.flush().await?;
            let mut eof = [0u8; 1];
            assert_eq!(stream.read(&mut eof).await?, 0);
            Ok::<_, XrayError>(())
        });
        let mut client = Dial(Box::new(client_wire), "127.0.0.1", &config("ws")).await?;
        client.write_all(b"hello").await?;
        client.flush().await?;
        let mut response = [0u8; 5];
        client.read_exact(&mut response).await?;
        assert_eq!(&response, b"world");
        client.shutdown().await?;
        server.await.unwrap()?;
        Ok(())
    }

    #[tokio::test]
    async fn ws_early_data_header_and_first_write_limit() -> Result<()> {
        let (client_wire, server_wire) = duplex(8192);
        let server = tokio::spawn(async move {
            let (head, mut wire) = read_head(Box::new(server_wire)).await?;
            assert_eq!(header_value(&head, "Host"), Some("example.com"));
            assert_eq!(
                header_value(&head, "Sec-WebSocket-Protocol"),
                Some("aGVsbG8")
            );
            let key = header_value(&head, "Sec-WebSocket-Key").expect("key");
            let accept = derive_accept_key(key.as_bytes());
            let response = format!(
                "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: {accept}\r\nSec-WebSocket-Protocol: aGVsbG8\r\n\r\n"
            );
            wire.write_all(response.as_bytes()).await?;
            wire.write_all(&[0x82, 5]).await?;
            wire.write_all(b"world").await?;
            wire.flush().await?;
            Ok::<_, io::Error>(())
        });
        let mut client = Dial(Box::new(client_wire), "example.com", &config("ws?ed=64")).await?;
        client.write_all(b"hello").await?;
        client.flush().await?;
        let mut response = [0u8; 5];
        client.read_exact(&mut response).await?;
        assert_eq!(&response, b"world");
        server.await.unwrap()?;
        Ok(())
    }

    #[tokio::test]
    async fn ws_large_first_write_bypasses_early_data() -> Result<()> {
        let (client_wire, server_wire) = duplex(8192);
        let server = tokio::spawn(async move {
            let (head, wire) = read_head(Box::new(server_wire)).await?;
            assert_eq!(header_value(&head, "Sec-WebSocket-Protocol"), None);
            let key = header_value(&head, "Sec-WebSocket-Key").expect("key");
            let accept = derive_accept_key(key.as_bytes());
            let response = format!(
                "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
            );
            let mut wire = wire;
            wire.write_all(response.as_bytes()).await?;
            wire.flush().await?;
            let frame = read_client_frame(wire).await?;
            assert_eq!(frame, b"12345");
            Ok::<_, io::Error>(())
        });
        let mut client = Dial(Box::new(client_wire), "example.com", &config("ws?ed=4")).await?;
        client.write_all(b"12345").await?;
        client.flush().await?;
        server.await.unwrap()?;
        Ok(())
    }

    #[tokio::test]
    async fn ws_trusted_forwarded_for_is_conditional() -> Result<()> {
        let mut dial_cfg = config("ws");
        dial_cfg
            .Headers
            .insert("X-Forwarded-For".into(), "1.1.1.1".into());
        let (client_wire, server_wire) = duplex(4096);
        let trusted = vec!["X-Forwarded-For".to_string()];
        let server = tokio::spawn(async move {
            accept_ws_with_trusted_headers(Box::new(server_wire), &config("ws"), &trusted).await
        });
        let client = Dial(Box::new(client_wire), "localhost", &dial_cfg).await?;
        let stream = server.await.unwrap()?;
        assert_eq!(stream.peer_addr(), Some("1.1.1.1:0".parse().unwrap()));
        drop(client);

        let (client_wire, server_wire) = duplex(4096);
        let server =
            tokio::spawn(async move { ListenWS(Box::new(server_wire), &config("ws")).await });
        let client = Dial(Box::new(client_wire), "localhost", &dial_cfg).await?;
        let stream = server.await.unwrap()?;
        assert_eq!(stream.peer_addr(), None);
        drop((client, stream));
        Ok(())
    }

    #[test]
    fn browser_path_normalizes_and_strips_ed() {
        assert_eq!(browser_path(""), ("/".into(), 0));
        assert_eq!(browser_path("ws"), ("/ws".into(), 0));
        assert_eq!(browser_path("ws?ed=2048"), ("/ws".into(), 2048));
        assert_eq!(
            browser_path("/ws?b=2&ed=10&a=1"),
            ("/ws?a=1&b=2".into(), 10)
        );
        assert_eq!(browser_path("/ws?ed=&a=1"), ("/ws?ed=&a=1".into(), 0));
    }

    #[tokio::test]
    async fn ws_rejects_mismatched_path() -> Result<()> {
        let (client_wire, server_wire) = duplex(4096);
        let server =
            tokio::spawn(async move { ListenWS(Box::new(server_wire), &config("other")).await });
        let result = Dial(Box::new(client_wire), "localhost", &config("ws")).await;
        assert!(result.is_err());
        assert!(matches!(server.await.unwrap(), Err(XrayError::Protocol(_))));
        Ok(())
    }
}
