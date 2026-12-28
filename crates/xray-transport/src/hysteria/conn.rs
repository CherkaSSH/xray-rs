#![allow(non_snake_case, non_camel_case_types, non_upper_case_globals)]
use std::{
    collections::HashMap,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering},
    },
    task::{Context, Poll},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use bytes::{Buf, Bytes};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::mpsc,
};
use tokio_util::task::AbortOnDropHandle;
use xray_common::{AsyncStream, BoxedStream, Result, XrayError};

use super::{IdleCleanupInterval, ServerEvent, UdpMessageChanSize};

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Reliable QUIC bidirectional stream used as a `BoxedStream`.
///
/// For the client side, the first write is framed with the Hysteria TCP
/// request stream frame type (`0x401` QUIC varint).
pub(crate) struct QuicStream {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    local: SocketAddr,
    remote: SocketAddr,
    prefix: Bytes,
}

impl QuicStream {
    pub fn new(
        send: quinn::SendStream,
        recv: quinn::RecvStream,
        local: SocketAddr,
        remote: SocketAddr,
        client: bool,
    ) -> Self {
        let prefix = if client {
            Bytes::from_static(&[0x44, 0x01])
        } else {
            Bytes::new()
        };
        Self {
            send,
            recv,
            local,
            remote,
            prefix,
        }
    }
}

impl AsyncStream for QuicStream {
    fn local_addr(&self) -> Option<SocketAddr> {
        Some(self.local)
    }
    fn peer_addr(&self) -> Option<SocketAddr> {
        Some(self.remote)
    }
}

impl AsyncRead for QuicStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        tokio::io::AsyncRead::poll_read(Pin::new(&mut self.recv), cx, buf)
    }
}

impl AsyncWrite for QuicStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        while !this.prefix.is_empty() {
            match tokio::io::AsyncWrite::poll_write(Pin::new(&mut this.send), cx, &this.prefix[..])
            {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "failed to write hysteria stream frame type",
                    )));
                }
                Poll::Ready(Ok(n)) => this.prefix.advance(n),
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        tokio::io::AsyncWrite::poll_write(Pin::new(&mut this.send), cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        tokio::io::AsyncWrite::poll_flush(Pin::new(&mut self.send), cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        tokio::io::AsyncWrite::poll_shutdown(Pin::new(&mut self.send), cx)
    }
}

/// UDP session connection: each read/write is one QUIC datagram prefixed by
/// the 4-byte big-endian session id.
pub struct InterConn {
    local: SocketAddr,
    remote: SocketAddr,
    id: u32,
    conn: quinn::Connection,
    rx: mpsc::Receiver<Bytes>,
    current: Option<(Bytes, usize)>,
    last: Arc<AtomicU64>,
    closed: AtomicBool,
    on_drop: Option<Box<dyn FnOnce(u32) + Send>>,
}

impl InterConn {
    pub(crate) fn new(
        local: SocketAddr,
        remote: SocketAddr,
        id: u32,
        conn: quinn::Connection,
        rx: mpsc::Receiver<Bytes>,
        last: Arc<AtomicU64>,
        on_drop: Option<Box<dyn FnOnce(u32) + Send>>,
    ) -> Self {
        Self {
            local,
            remote,
            id,
            conn,
            rx,
            current: None,
            last,
            closed: AtomicBool::new(false),
            on_drop,
        }
    }

    pub fn session_id(&self) -> u32 {
        self.id
    }

    fn touch(&self) {
        self.last.store(now_ms(), Ordering::Relaxed);
    }
}

impl Drop for InterConn {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Relaxed);
        if let Some(f) = self.on_drop.take() {
            f(self.id);
        }
    }
}

impl AsyncStream for InterConn {
    fn local_addr(&self) -> Option<SocketAddr> {
        Some(self.local)
    }
    fn peer_addr(&self) -> Option<SocketAddr> {
        Some(self.remote)
    }
}

impl AsyncRead for InterConn {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if let Some((bytes, pos)) = self.current.as_mut() {
                let remaining = bytes.len() - *pos;
                if remaining == 0 {
                    self.current = None;
                    continue;
                }
                let n = remaining.min(buf.remaining());
                buf.put_slice(&bytes[*pos..*pos + n]);
                *pos += n;
                if *pos >= bytes.len() {
                    self.current = None;
                }
                self.touch();
                return Poll::Ready(Ok(()));
            }
            match self.rx.poll_recv(cx) {
                Poll::Ready(Some(bytes)) => {
                    self.current = Some((bytes, 0));
                }
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for InterConn {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.closed.load(Ordering::Relaxed) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "hysteria UDP session closed",
            )));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut data = buf.to_vec();
        if data.len() >= 4 {
            data[..4].copy_from_slice(&self.id.to_be_bytes());
        }
        match self.conn.send_datagram(Bytes::from(data)) {
            Ok(()) => {
                self.touch();
                Poll::Ready(Ok(buf.len()))
            }
            Err(quinn::SendDatagramError::TooLarge) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "datagram too large",
            ))),
            Err(quinn::SendDatagramError::ConnectionLost(_)) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "hysteria QUIC connection lost",
            ))),
            Err(quinn::SendDatagramError::UnsupportedByPeer)
            | Err(quinn::SendDatagramError::Disabled) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "QUIC datagrams disabled",
            ))),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

struct SessionEntry {
    tx: mpsc::Sender<Bytes>,
    last: Arc<AtomicU64>,
}

struct ServerSide {
    source: SocketAddr,
    local: SocketAddr,
    user: Option<super::AuthUser>,
    events: mpsc::Sender<ServerEvent>,
    idle_timeout: Duration,
}

pub(crate) struct UdpSessionManager {
    conn: quinn::Connection,
    local: SocketAddr,
    remote: SocketAddr,
    sessions: Mutex<HashMap<u32, SessionEntry>>,
    next: AtomicU32,
    closed: AtomicBool,
    server: Option<ServerSide>,
}

impl UdpSessionManager {
    pub fn client(conn: quinn::Connection, local: SocketAddr, remote: SocketAddr) -> Arc<Self> {
        Arc::new(Self {
            conn,
            local,
            remote,
            sessions: Mutex::new(HashMap::new()),
            next: AtomicU32::new(1),
            closed: AtomicBool::new(false),
            server: None,
        })
    }

    pub fn server(
        conn: quinn::Connection,
        local: SocketAddr,
        remote: SocketAddr,
        user: Option<super::AuthUser>,
        events: mpsc::Sender<ServerEvent>,
        idle_timeout: Duration,
    ) -> Arc<Self> {
        Arc::new(Self {
            conn,
            local,
            remote,
            sessions: Mutex::new(HashMap::new()),
            next: AtomicU32::new(1),
            closed: AtomicBool::new(false),
            server: Some(ServerSide {
                source: remote,
                local,
                user,
                events,
                idle_timeout,
            }),
        })
    }

    pub fn spawn(self: &Arc<Self>) -> Vec<AbortOnDropHandle<()>> {
        let mut tasks = Vec::new();
        let reader = Arc::clone(self);
        tasks.push(AbortOnDropHandle::new(tokio::spawn(async move {
            reader.run().await;
        })));
        if self.server.is_some() {
            let cleaner = Arc::clone(self);
            tasks.push(AbortOnDropHandle::new(tokio::spawn(async move {
                cleaner.clean_loop().await;
            })));
        }
        tasks
    }

    pub fn udp(self: &Arc<Self>) -> Result<BoxedStream> {
        if self.closed.load(Ordering::Relaxed) {
            return Err(XrayError::Closed);
        }
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel(UdpMessageChanSize);
        let last = Arc::new(AtomicU64::new(now_ms()));
        {
            let mut map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            map.insert(
                id,
                SessionEntry {
                    tx,
                    last: Arc::clone(&last),
                },
            );
        }
        let weak = Arc::downgrade(self);
        let conn = InterConn::new(
            self.local,
            self.remote,
            id,
            self.conn.clone(),
            rx,
            last,
            Some(Box::new(move |id| {
                if let Some(manager) = weak.upgrade() {
                    manager.remove(id);
                }
            })),
        );
        Ok(Box::new(conn))
    }

    fn remove(&self, id: u32) {
        let mut map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        map.remove(&id);
    }

    async fn run(self: Arc<Self>) {
        while let Ok(data) = self.conn.read_datagram().await {
            self.feed(data);
        }
        self.close_all();
    }

    fn close_all(&self) {
        self.closed.store(true, Ordering::Relaxed);
        let mut map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        map.clear();
    }

    fn feed(self: &Arc<Self>, data: Bytes) {
        if data.len() < 4 {
            return;
        }
        let id = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
        {
            let map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = map.get(&id) {
                entry.last.store(now_ms(), Ordering::Relaxed);
                let _ = entry.tx.try_send(data);
                return;
            }
        }
        let Some(server) = &self.server else {
            return;
        };
        if self.closed.load(Ordering::Relaxed) {
            return;
        }
        let (tx, rx) = mpsc::channel(UdpMessageChanSize);
        let last = Arc::new(AtomicU64::new(now_ms()));
        {
            let mut map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            if map.contains_key(&id) {
                return;
            }
            map.insert(
                id,
                SessionEntry {
                    tx: tx.clone(),
                    last: Arc::clone(&last),
                },
            );
        }
        let weak: Weak<UdpSessionManager> = Arc::downgrade(self);
        let conn = InterConn::new(
            server.local,
            server.source,
            id,
            self.conn.clone(),
            rx,
            last,
            Some(Box::new(move |id| {
                if let Some(manager) = weak.upgrade() {
                    manager.remove(id);
                }
            })),
        );
        let event = ServerEvent::Udp {
            stream: Box::new(conn),
            source: server.source,
            local: server.local,
            user: server.user.clone(),
        };
        if server.events.try_send(event).is_err() {
            self.remove(id);
            return;
        }
        let _ = tx.try_send(data);
    }

    async fn clean_loop(self: Arc<Self>) {
        let Some(server) = &self.server else {
            return;
        };
        let idle_ms = server.idle_timeout.as_millis() as u64;
        let mut ticker = tokio::time::interval(IdleCleanupInterval);
        loop {
            ticker.tick().await;
            if self.closed.load(Ordering::Relaxed) {
                return;
            }
            let now = now_ms();
            let mut map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            map.retain(|_, entry| {
                now.saturating_sub(entry.last.load(Ordering::Relaxed)) <= idle_ms
            });
        }
    }
}
