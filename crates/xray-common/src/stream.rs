use crate::{Destination, Result, XrayError};
use bytes::{Buf, Bytes};
use std::{
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, atomic::AtomicBool},
    task::{Context, Poll},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::mpsc,
};

pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send + 'static {
    fn original_dst(&self) -> Option<SocketAddr> {
        None
    }
    fn raw_bypass_handle(&self) -> Option<RawBypassHandle> {
        None
    }
    fn local_addr(&self) -> Option<SocketAddr> {
        None
    }
    fn peer_addr(&self) -> Option<SocketAddr> {
        None
    }
    fn alpn(&self) -> Option<&[u8]> {
        None
    }
    fn server_name(&self) -> Option<&str> {
        None
    }
}
pub type BoxedStream = Box<dyn AsyncStream>;
impl AsyncStream for tokio::net::TcpStream {
    #[cfg(target_os = "linux")]
    fn original_dst(&self) -> Option<SocketAddr> {
        use nix::sys::socket::{getsockopt, sockopt};
        if self.local_addr().ok()?.is_ipv4() {
            let addr = getsockopt(self, sockopt::OriginalDst).ok()?;
            Some(SocketAddr::from((
                addr.sin_addr.s_addr.to_ne_bytes(),
                u16::from_be(addr.sin_port),
            )))
        } else {
            let addr = getsockopt(self, sockopt::Ip6tOriginalDst).ok()?;
            Some(SocketAddr::from((
                addr.sin6_addr.s6_addr,
                u16::from_be(addr.sin6_port),
            )))
        }
    }
    fn local_addr(&self) -> Option<SocketAddr> {
        self.local_addr().ok()
    }
    fn peer_addr(&self) -> Option<SocketAddr> {
        self.peer_addr().ok()
    }
}
impl AsyncStream for tokio::io::DuplexStream {}
#[cfg(unix)]
impl AsyncStream for tokio::net::UnixStream {}

/// Vision switches each direction independently, only at a flushed record boundary.
#[derive(Debug, Clone, Default)]
pub struct RawBypassHandle {
    pub read_bypass: Arc<AtomicBool>,
    pub write_bypass: Arc<AtomicBool>,
    pub is_tls13: bool,
}

/// Replay bytes consumed by a sniffer or by a rejected protocol handshake.
pub fn prefixed(stream: BoxedStream, bytes: Bytes) -> BoxedStream {
    if bytes.is_empty() {
        stream
    } else {
        Box::new(Prefixed { stream, bytes })
    }
}
struct Prefixed {
    stream: BoxedStream,
    bytes: Bytes,
}
impl AsyncStream for Prefixed {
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
        self.stream.peer_addr()
    }
    fn alpn(&self) -> Option<&[u8]> {
        self.stream.alpn()
    }
    fn server_name(&self) -> Option<&str> {
        self.stream.server_name()
    }
}
impl AsyncRead for Prefixed {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.bytes.is_empty() {
            return Pin::new(&mut self.stream).poll_read(cx, buf);
        }
        let n = buf.remaining().min(self.bytes.len());
        buf.put_slice(&self.bytes[..n]);
        self.bytes.advance(n);
        Poll::Ready(Ok(()))
    }
}
impl AsyncWrite for Prefixed {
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

#[derive(Debug, Clone)]
pub struct UdpPacket {
    pub payload: Bytes,
    pub source: Option<SocketAddr>,
    /// Remote endpoint: target on uplink and originating peer on downlink.
    pub destination: Destination,
}

/// Reads must be cancellation-safe. Stream codecs should frame in a separate
/// reader task and hand off complete datagrams through a bounded packet pair.
#[async_trait::async_trait]
pub trait PacketConn: Send + Sync + 'static {
    async fn read_packet(&mut self) -> Result<UdpPacket>;
    async fn write_packet(&mut self, pkt: UdpPacket) -> Result<()>;
    async fn close(&mut self) -> Result<()> {
        Ok(())
    }
}

pub struct PacketPipe {
    pub tx: mpsc::Sender<UdpPacket>,
    pub rx: mpsc::Receiver<UdpPacket>,
}
impl PacketPipe {
    pub fn pair(capacity: usize) -> (Self, Self) {
        let (a, b) = mpsc::channel(capacity);
        let (c, d) = mpsc::channel(capacity);
        (Self { tx: a, rx: d }, Self { tx: c, rx: b })
    }
}
#[async_trait::async_trait]
impl PacketConn for PacketPipe {
    async fn read_packet(&mut self) -> Result<UdpPacket> {
        self.rx.recv().await.ok_or(XrayError::Closed)
    }
    async fn write_packet(&mut self, pkt: UdpPacket) -> Result<()> {
        self.tx.send(pkt).await.map_err(|_| XrayError::Closed)
    }
    async fn close(&mut self) -> Result<()> {
        self.rx.close();
        Ok(())
    }
}

pub async fn relay_packets(
    mut local: Box<dyn PacketConn>,
    mut remote: Box<dyn PacketConn>,
) -> Result<()> {
    loop {
        tokio::select! {
            p=local.read_packet()=>remote.write_packet(p?).await?,
            p=remote.read_packet()=>local.write_packet(p?).await?,
        }
    }
}

#[cfg(not(feature = "low-mem"))]
const RELAY_BUF_SIZE: usize = 64 * 1024;
#[cfg(feature = "low-mem")]
const RELAY_BUF_SIZE: usize = 16 * 1024;

#[cfg(not(feature = "low-mem"))]
const BUF_POOL_MAX: usize = 2;
#[cfg(feature = "low-mem")]
const BUF_POOL_MAX: usize = 1;

struct PooledBuf {
    buf: Box<[std::mem::MaybeUninit<u8>]>,
    init: usize,
}

impl PooledBuf {
    fn new() -> Self {
        Self {
            buf: Box::new_uninit_slice(RELAY_BUF_SIZE),
            init: 0,
        }
    }
}

thread_local! {
    static BUF_POOL: std::cell::RefCell<Vec<PooledBuf>> = const {
        std::cell::RefCell::new(Vec::new())
    };
}

#[inline]
fn checkout_buf() -> PooledBuf {
    BUF_POOL
        .try_with(|pool| pool.try_borrow_mut().ok().and_then(|mut p| p.pop()))
        .ok()
        .flatten()
        .unwrap_or_else(PooledBuf::new)
}

#[inline]
fn checkin_buf(buf: PooledBuf) {
    let _ = BUF_POOL.try_with(|pool| {
        if let Ok(mut p) = pool.try_borrow_mut()
            && p.len() < BUF_POOL_MAX
        {
            p.push(buf);
        }
    });
}

#[derive(Default)]
struct AdaptiveCopy {
    /// Checked out from `BUF_POOL` only while data is in-flight; returned to
    /// the pool immediately when idle (`poll_read` returns `Pending`), on EOF,
    /// or on drop. Avoids both idle memory retention and backpressure copies.
    buf: Option<PooledBuf>,
    pos: usize,
    cap: usize,
    read_done: bool,
    need_flush: bool,
    amt: u64,
    shutting_down: bool,
    done: bool,
}

impl Drop for AdaptiveCopy {
    fn drop(&mut self) {
        self.release_buf();
    }
}

impl AdaptiveCopy {
    #[inline]
    fn release_buf(&mut self) {
        if let Some(buf) = self.buf.take() {
            checkin_buf(buf);
            self.pos = 0;
            self.cap = 0;
        }
    }

    fn poll_transfer<R, W>(
        &mut self,
        cx: &mut std::task::Context<'_>,
        reader: &mut R,
        writer: &mut W,
    ) -> std::task::Poll<std::io::Result<u64>>
    where
        R: AsyncRead + Unpin + ?Sized,
        W: AsyncWrite + Unpin + ?Sized,
    {
        use std::task::{Poll, ready};

        if self.done {
            return Poll::Ready(Ok(self.amt));
        }

        loop {
            if self.shutting_down {
                ready!(Pin::new(&mut *writer).poll_shutdown(cx))?;
                self.release_buf();
                self.done = true;
                return Poll::Ready(Ok(self.amt));
            }

            // Read into a pooled 64 KiB buffer whenever drained.
            if self.pos == self.cap && !self.read_done {
                let slot = self.buf.get_or_insert_with(checkout_buf);
                let prev_init = slot.init;
                let mut read_buf = ReadBuf::uninit(&mut slot.buf);
                if prev_init > 0 {
                    // SAFETY: bytes [..prev_init] were initialized by prior reads.
                    unsafe { read_buf.assume_init(prev_init) };
                }
                match Pin::new(&mut *reader).poll_read(cx, &mut read_buf) {
                    Poll::Ready(Ok(())) => {
                        let n = read_buf.filled().len();
                        let new_init = read_buf.initialized().len();
                        if new_init > slot.init {
                            slot.init = new_init;
                        }
                        if n == 0 {
                            self.read_done = true;
                            self.release_buf();
                        } else {
                            self.pos = 0;
                            self.cap = n;
                        }
                    }
                    Poll::Ready(Err(e)) => {
                        self.release_buf();
                        return Poll::Ready(Err(e));
                    }
                    Poll::Pending => {
                        self.release_buf();
                        if self.need_flush {
                            ready!(Pin::new(&mut *writer).poll_flush(cx))?;
                            self.need_flush = false;
                        }
                        return Poll::Pending;
                    }
                }
            }

            // Drain buffered bytes directly to writer without copying on backpressure.
            while self.pos < self.cap {
                let slot = self.buf.as_ref().expect("buffer present while pos < cap");
                let len = self.cap - self.pos;
                // SAFETY: bytes [self.pos..self.cap] were filled by poll_read above.
                let slice = unsafe {
                    std::slice::from_raw_parts(
                        slot.buf[self.pos..self.cap].as_ptr().cast::<u8>(),
                        len,
                    )
                };
                match Pin::new(&mut *writer).poll_write(cx, slice) {
                    Poll::Ready(Ok(0)) => {
                        self.release_buf();
                        return Poll::Ready(Err(std::io::ErrorKind::WriteZero.into()));
                    }
                    Poll::Ready(Ok(n)) => {
                        self.pos += n;
                        self.amt += n as u64;
                        self.need_flush = true;
                    }
                    Poll::Ready(Err(e)) => {
                        self.release_buf();
                        return Poll::Ready(Err(e));
                    }
                    Poll::Pending => return Poll::Pending,
                }
            }

            if self.read_done {
                if self.need_flush {
                    ready!(Pin::new(&mut *writer).poll_flush(cx))?;
                    self.need_flush = false;
                }
                self.release_buf();
                self.shutting_down = true;
            }
        }
    }
}

/// Bidirectional stream relay backed by a thread-local pool of 64 KiB buffers
/// (0 B per-connection buffer at idle, zero extra copy on backpressure, and
/// zero per-transfer heap allocations during steady-state streaming).
pub async fn copy_bidirectional_adaptive<A, B>(a: &mut A, b: &mut B) -> std::io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    let mut a_to_b = AdaptiveCopy::default();
    let mut b_to_a = AdaptiveCopy::default();
    std::future::poll_fn(|cx| {
        let ab = a_to_b.poll_transfer(cx, a, b)?;
        let ba = b_to_a.poll_transfer(cx, b, a)?;
        match (ab, ba) {
            (std::task::Poll::Ready(ab), std::task::Poll::Ready(ba)) => {
                std::task::Poll::Ready(Ok((ab, ba)))
            }
            _ => std::task::Poll::Pending,
        }
    })
    .await
}
