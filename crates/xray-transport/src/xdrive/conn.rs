//! Reliable framed stream multiplexed over storage objects.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex as StdMutex};
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use xray_common::AsyncStream;

/// How a connection finishes when the application closes its write side.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CloseMode {
    /// WAL: flush segments, write END and stop polling.
    Wal,
    /// Slots: write END, then drain the peer END before stopping.
    Slot,
}

pub(crate) const SLOT_STALL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

/// Store-side ends of the two unidirectional duplex pipes plus cancellation
/// and completion plumbing.
pub(crate) struct TaskEnd {
    pub stream: DuplexStream,
    pub cancel: CancellationToken,
    pub error: Arc<StdMutex<Option<String>>>,
    pub done: watch::Sender<bool>,
}

pub(crate) struct SpawnedConn {
    pub conn: Conn,
    pub reader: TaskEnd,
    pub writer: TaskEnd,
}

/// Conn carries one XDrive session over WAL segments or Drive slots.
pub struct Conn {
    read_stream: DuplexStream,
    write_stream: Option<DuplexStream>,
    reader_cancel: CancellationToken,
    writer_cancel: CancellationToken,
    reader_err: Arc<StdMutex<Option<String>>>,
    writer_err: Arc<StdMutex<Option<String>>>,
    reader_done: watch::Receiver<bool>,
    writer_done: watch::Receiver<bool>,
    mode: CloseMode,
    shutdown_fut: Option<Pin<Box<dyn Future<Output = ()> + Send>>>,
}

pub(crate) fn split_conn(capacity: usize, mode: CloseMode) -> SpawnedConn {
    let (app_read, store_write) = tokio::io::duplex(capacity);
    let (store_read, app_write) = tokio::io::duplex(capacity);
    let reader_cancel = CancellationToken::new();
    let writer_cancel = CancellationToken::new();
    let reader_err = Arc::new(StdMutex::new(None));
    let writer_err = Arc::new(StdMutex::new(None));
    let (reader_done_tx, reader_done) = watch::channel(false);
    let (writer_done_tx, writer_done) = watch::channel(false);
    let reader = TaskEnd {
        stream: store_write,
        cancel: reader_cancel.clone(),
        error: reader_err.clone(),
        done: reader_done_tx,
    };
    let writer = TaskEnd {
        stream: store_read,
        cancel: writer_cancel.clone(),
        error: writer_err.clone(),
        done: writer_done_tx,
    };
    let conn = Conn {
        read_stream: app_read,
        write_stream: Some(app_write),
        reader_cancel,
        writer_cancel,
        reader_err,
        writer_err,
        reader_done,
        writer_done,
        mode,
        shutdown_fut: None,
    };
    SpawnedConn {
        conn,
        reader,
        writer,
    }
}

fn io_error(message: String) -> io::Error {
    io::Error::other(message)
}

impl AsyncRead for Conn {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        match Pin::new(&mut this.read_stream).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                if buf.filled().len() == before {
                    let error = this
                        .reader_err
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .take();
                    if let Some(message) = error {
                        return Poll::Ready(Err(io_error(message)));
                    }
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for Conn {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if let Some(message) = this
            .writer_err
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
        {
            return Poll::Ready(Err(io_error(message)));
        }
        let Some(stream) = this.write_stream.as_mut() else {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed")));
        };
        match Pin::new(stream).poll_write(cx, buf) {
            Poll::Ready(Err(e)) => {
                let stored = this
                    .writer_err
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone();
                Poll::Ready(Err(stored.map(io_error).unwrap_or(e)))
            }
            other => other,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let Some(stream) = this.write_stream.as_mut() else {
            return Poll::Ready(Ok(()));
        };
        Pin::new(stream).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.shutdown_fut.is_none() {
            let Some(mut stream) = this.write_stream.take() else {
                return Poll::Ready(Ok(()));
            };
            let reader_cancel = this.reader_cancel.clone();
            let mut reader_done = this.reader_done.clone();
            let mut writer_done = this.writer_done.clone();
            let mode = this.mode;
            let fut = Box::pin(async move {
                use tokio::io::AsyncWriteExt;
                let _ = stream.shutdown().await;
                while !*writer_done.borrow() {
                    if writer_done.changed().await.is_err() {
                        break;
                    }
                }
                match mode {
                    CloseMode::Wal => {
                        reader_cancel.cancel();
                        while !*reader_done.borrow() {
                            if reader_done.changed().await.is_err() {
                                break;
                            }
                        }
                    }
                    CloseMode::Slot => {
                        let drain = async {
                            while !*reader_done.borrow() {
                                if reader_done.changed().await.is_err() {
                                    break;
                                }
                            }
                        };
                        let _ = tokio::time::timeout(SLOT_STALL_TIMEOUT, drain).await;
                        reader_cancel.cancel();
                    }
                }
                drop(stream);
            });
            this.shutdown_fut = Some(fut);
        }
        let fut = this.shutdown_fut.as_mut().expect("shutdown future");
        match fut.as_mut().poll(cx) {
            Poll::Ready(()) => Poll::Ready(Ok(())),
            Poll::Pending => Poll::Pending,
        }
    }

    fn is_write_vectored(&self) -> bool {
        false
    }
}

impl Drop for Conn {
    fn drop(&mut self) {
        self.reader_cancel.cancel();
        self.writer_cancel.cancel();
    }
}

impl AsyncStream for Conn {}

impl Conn {
    /// Placeholder local address matching upstream XDrive's placeholder TCP address.
    pub(crate) fn placeholder_addr() -> std::net::SocketAddr {
        std::net::SocketAddr::from(([127, 0, 0, 1], 0))
    }

    pub(crate) fn failure_handle(&self) -> ConnFailure {
        ConnFailure {
            reader_cancel: self.reader_cancel.clone(),
            writer_cancel: self.writer_cancel.clone(),
            reader_err: self.reader_err.clone(),
            writer_err: self.writer_err.clone(),
        }
    }
}

/// Cloneable handle used by asynchronous tasks (announcement publication) to
/// abort a connection with a transport error.
#[derive(Clone)]
pub(crate) struct ConnFailure {
    reader_cancel: CancellationToken,
    writer_cancel: CancellationToken,
    reader_err: Arc<StdMutex<Option<String>>>,
    writer_err: Arc<StdMutex<Option<String>>>,
}

impl ConnFailure {
    pub fn fail(&self, message: impl Into<String>) {
        let message = message.into();
        for slot in [&self.reader_err, &self.writer_err] {
            let mut guard = slot.lock().unwrap_or_else(|e| e.into_inner());
            if guard.is_none() {
                *guard = Some(message.clone());
            }
        }
        self.reader_cancel.cancel();
        self.writer_cancel.cancel();
    }
}
