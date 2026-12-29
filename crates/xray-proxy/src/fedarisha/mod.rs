//! Fedarisha / Rawline S3 Bypass inbound and outbound handler.
//!
//! Wire-compatible with `Fedarisha/Xray-core-fedarisha` and Rawline's S3 Bypass:
//! - Storage backends: AWS S3 / S3-compatible (SigV4 `PUT`/`GET`/`DELETE`/`ListObjectsV2`)
//!   and local directory (`local`).
//! - Transport: `{sessionsDir}/{sessionID}` with `c_hello`/`s_ack` X25519 key
//!   exchange, HKDF-SHA256 (`"fedarisha-e2e-v1"`) -> AES-256-GCM (`c_`/`s_` +
//!   8-byte BE sequence nonce, `sessionID` AAD), raw-deflate (`0x01`) / raw (`0x00`)
//!   chunk files `c_%08x` / `s_%08x`.
//! - Multiplexing: HashiCorp yamux v0 binary framing.
//! - Proxy framing: target header (`[host_len | 0x8000 if UDP][host][port]`) +
//!   raw TCP or Xray-compatible UDP frames (`[meta_len][meta][payload_len][payload]`).

mod crypto;
mod storage;

use self::crypto::*;
use self::storage::{Storage, build_storage};
use crate::{Dispatcher, InboundHandler, OutboundHandler, ProxyBuildContext, SessionContext, serve};
use aes_gcm::{
    Aes256Gcm,
    aead::{Aead, Payload},
};
use async_trait::async_trait;
use bytes::Bytes;
use rand::rngs::OsRng;
use std::{
    collections::{HashMap, HashSet},
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU32, Ordering},
    },
    task::{Context, Poll},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    sync::{Mutex, Notify, mpsc},
    time as tokio_time,
};
use tokio_util::sync::CancellationToken;
use x25519_dalek::{PublicKey, StaticSecret};
use xray_common::{
    Address, AsyncStream, BoxedStream, Destination, Network, PacketConn, Result, UdpPacket,
    XrayError,
    log::{RecordGeneral, Severity},
};
use xray_config::{
    FedarishaClientConfig, FedarishaServerConfig, FedarishaStorageConfig, FedarishaTuningConfig,
    InboundDetourConfig, OutboundDetourConfig,
};

const HELLO_FILE: &str = "c_hello";
const ACK_FILE: &str = "s_ack";
const PREFIX_CLIENT: &str = "c_";
const PREFIX_SERVER: &str = "s_";
const TARGET_HEADER_UDP_FLAG: u16 = 0x8000;

const DEFAULT_POLL_INTERVAL: Duration = Duration::from_millis(100);
const DEFAULT_WRITE_INTERVAL: Duration = Duration::from_millis(20);
const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(300);
const DEFAULT_MAX_FILE_SIZE: usize = 2 * 1024 * 1024;

// HashiCorp yamux v0 constants
const YAMUX_VERSION: u8 = 0;
const YAMUX_TYPE_DATA: u8 = 0;
const YAMUX_TYPE_WINDOW_UPDATE: u8 = 1;
const YAMUX_TYPE_PING: u8 = 2;
const YAMUX_TYPE_GO_AWAY: u8 = 3;
const YAMUX_FLAG_SYN: u16 = 0x1;
const YAMUX_FLAG_ACK: u16 = 0x2;
const YAMUX_FLAG_FIN: u16 = 0x4;
const YAMUX_FLAG_RST: u16 = 0x8;
const YAMUX_INIT_WINDOW: u32 = 256 * 1024;

#[derive(Clone, Copy)]
struct Tuning {
    poll_interval: Duration,
    write_interval: Duration,
    idle_timeout: Duration,
    max_file_size: usize,
}

impl Tuning {
    fn from_opt(opt: Option<&FedarishaTuningConfig>) -> Self {
        let Some(t) = opt else {
            return Self {
                poll_interval: DEFAULT_POLL_INTERVAL,
                write_interval: DEFAULT_WRITE_INTERVAL,
                idle_timeout: DEFAULT_IDLE_TIMEOUT,
                max_file_size: DEFAULT_MAX_FILE_SIZE,
            };
        };
        Self {
            poll_interval: if t.PollIntervalMs > 0 {
                Duration::from_millis(u64::from(t.PollIntervalMs))
            } else {
                DEFAULT_POLL_INTERVAL
            },
            write_interval: if t.WriteIntervalMs > 0 {
                Duration::from_millis(u64::from(t.WriteIntervalMs))
            } else {
                DEFAULT_WRITE_INTERVAL
            },
            idle_timeout: if t.IdleTimeoutSec > 0 {
                Duration::from_secs(u64::from(t.IdleTimeoutSec))
            } else {
                DEFAULT_IDLE_TIMEOUT
            },
            max_file_size: if t.MaxFileSizeBytes > 0 {
                t.MaxFileSizeBytes as usize
            } else {
                DEFAULT_MAX_FILE_SIZE
            },
        }
    }
}

// ---------------------------------------------------------------------------
// Storage-backed full-duplex byte connection (`StorageConn`)
// ---------------------------------------------------------------------------

struct StorageConn {
    rx: mpsc::Receiver<Vec<u8>>,
    tx: mpsc::Sender<Vec<u8>>,
    read_buf: Vec<u8>,
    read_pos: usize,
    cancel: CancellationToken,
}

impl StorageConn {
    fn spawn(
        store: Arc<dyn Storage>,
        session_id: String,
        sess_dir: String,
        is_client: bool,
        cipher: Aes256Gcm,
        tuning: Tuning,
    ) -> Self {
        let cancel = CancellationToken::new();
        let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(128);
        let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(128);
        let write_prefix = if is_client { PREFIX_CLIENT } else { PREFIX_SERVER };
        let read_prefix = if is_client { PREFIX_SERVER } else { PREFIX_CLIENT };

        // Writer loop: coalesces writes and uploads encrypted/deflated chunks sequentially.
        {
            let store = Arc::clone(&store);
            let sess_dir = sess_dir.clone();
            let session_id = session_id.clone();
            let cipher = cipher.clone();
            let cancel = cancel.clone();
            tokio::spawn(async move {
                let mut seq = 0u64;
                let mut pending = Vec::new();
                let mut ticker = tokio_time::interval(tuning.write_interval);
                ticker.set_missed_tick_behavior(tokio_time::MissedTickBehavior::Skip);
                loop {
                    tokio::select! {
                        _ = cancel.cancelled() => break,
                        maybe = out_rx.recv() => match maybe {
                            Some(chunk) => {
                                pending.extend_from_slice(&chunk);
                                while let Ok(more) = out_rx.try_recv() {
                                    pending.extend_from_slice(&more);
                                    if pending.len() >= tuning.max_file_size {
                                        break;
                                    }
                                }
                                if pending.len() >= tuning.max_file_size {
                                    if upload_chunk(&store, &sess_dir, &session_id, write_prefix, seq, &cipher, &pending).await.is_err() {
                                        cancel.cancel();
                                        break;
                                    }
                                    seq += 1;
                                    pending.clear();
                                }
                            }
                            None => {
                                if !pending.is_empty() {
                                    let _ = upload_chunk(&store, &sess_dir, &session_id, write_prefix, seq, &cipher, &pending).await;
                                }
                                break;
                            }
                        },
                        _ = ticker.tick(), if !pending.is_empty() => {
                            if upload_chunk(&store, &sess_dir, &session_id, write_prefix, seq, &cipher, &pending).await.is_err() {
                                cancel.cancel();
                                break;
                            }
                            seq += 1;
                            pending.clear();
                        }
                    }
                }
            });
        }

        // Reader loop: polls next expected sequence file, decrypts, inflates, deletes.
        {
            let store = Arc::clone(&store);
            let cancel = cancel.clone();
            tokio::spawn(async move {
                let mut seq = 0u64;
                let mut last_activity = Instant::now();
                let mut backoff = tuning.poll_interval;
                let max_backoff = (tuning.poll_interval * 5).min(Duration::from_secs(1));
                loop {
                    if cancel.is_cancelled() || last_activity.elapsed() >= tuning.idle_timeout {
                        cancel.cancel();
                        break;
                    }
                    let path = format!("{sess_dir}/{}", seq_file_name(read_prefix, seq));
                    match store.download(&path).await {
                        Ok(Some(ct)) => {
                            last_activity = Instant::now();
                            backoff = tuning.poll_interval;
                            let nonce = make_nonce(read_prefix, seq);
                            let plain = match cipher.decrypt(
                                (&nonce).into(),
                                Payload {
                                    msg: &ct,
                                    aad: session_id.as_bytes(),
                                },
                            ) {
                                Ok(p) => p,
                                Err(_) => {
                                    cancel.cancel();
                                    break;
                                }
                            };
                            let decoded = match decode_payload(&plain) {
                                Ok(d) => d,
                                Err(_) => {
                                    cancel.cancel();
                                    break;
                                }
                            };
                            let store_del = Arc::clone(&store);
                            let path_del = path;
                            tokio::spawn(async move {
                                let _ = store_del.delete(&path_del).await;
                            });
                            seq += 1;
                            if !decoded.is_empty() && in_tx.send(decoded).await.is_err() {
                                cancel.cancel();
                                break;
                            }
                        }
                        Ok(None) => {
                            tokio::select! {
                                _ = cancel.cancelled() => break,
                                _ = tokio_time::sleep(backoff) => {}
                            }
                            backoff = (backoff + Duration::from_millis(10)).min(max_backoff);
                        }
                        Err(_) => {
                            tokio::select! {
                                _ = cancel.cancelled() => break,
                                _ = tokio_time::sleep(max_backoff) => {}
                            }
                        }
                    }
                }
            });
        }

        Self {
            rx: in_rx,
            tx: out_tx,
            read_buf: Vec::new(),
            read_pos: 0,
            cancel,
        }
    }

    async fn read_bytes(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        while self.read_pos >= self.read_buf.len() {
            match self.rx.recv().await {
                Some(next) => {
                    self.read_buf = next;
                    self.read_pos = 0;
                }
                None => return Ok(0),
            }
        }
        let avail = &self.read_buf[self.read_pos..];
        let n = avail.len().min(dst.len());
        dst[..n].copy_from_slice(&avail[..n]);
        self.read_pos += n;
        Ok(n)
    }

    async fn read_exact_bytes(&mut self, dst: &mut [u8]) -> io::Result<()> {
        let mut off = 0;
        while off < dst.len() {
            let n = self.read_bytes(&mut dst[off..]).await?;
            if n == 0 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "fedarisha EOF"));
            }
            off += n;
        }
        Ok(())
    }

}

impl Drop for StorageConn {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

async fn upload_chunk(
    store: &Arc<dyn Storage>,
    sess_dir: &str,
    session_id: &str,
    prefix: &str,
    seq: u64,
    cipher: &Aes256Gcm,
    raw: &[u8],
) -> Result<()> {
    let encoded = encode_payload(raw);
    let nonce = make_nonce(prefix, seq);
    let ct = cipher
        .encrypt(
            (&nonce).into(),
            Payload {
                msg: &encoded,
                aad: session_id.as_bytes(),
            },
        )
        .map_err(|_| XrayError::Protocol("Fedarisha AES-GCM encrypt failed".into()))?;
    let path = format!("{sess_dir}/{}", seq_file_name(prefix, seq));
    store.upload(&path, &ct).await
}

// ---------------------------------------------------------------------------
// HashiCorp yamux v0 multiplexer (100% wire-compatible with hashicorp/yamux)
// ---------------------------------------------------------------------------

struct YamuxHeader {
    msg_type: u8,
    flags: u16,
    stream_id: u32,
    length: u32,
}

impl YamuxHeader {
    fn encode(&self) -> [u8; 12] {
        let mut h = [0u8; 12];
        h[0] = YAMUX_VERSION;
        h[1] = self.msg_type;
        h[2..4].copy_from_slice(&self.flags.to_be_bytes());
        h[4..8].copy_from_slice(&self.stream_id.to_be_bytes());
        h[8..12].copy_from_slice(&self.length.to_be_bytes());
        h
    }

    fn decode(h: &[u8; 12]) -> io::Result<Self> {
        if h[0] != YAMUX_VERSION {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported yamux version {}", h[0]),
            ));
        }
        Ok(Self {
            msg_type: h[1],
            flags: u16::from_be_bytes([h[2], h[3]]),
            stream_id: u32::from_be_bytes([h[4], h[5], h[6], h[7]]),
            length: u32::from_be_bytes([h[8], h[9], h[10], h[11]]),
        })
    }
}

struct YamuxStreamState {
    in_tx: mpsc::Sender<Vec<u8>>,
    send_window: Arc<AtomicU32>,
    send_notify: Arc<Notify>,
}

struct YamuxSession {
    frame_tx: mpsc::Sender<Vec<u8>>,
    streams: Arc<Mutex<HashMap<u32, YamuxStreamState>>>,
    next_id: AtomicU32,
    closed: Arc<AtomicBool>,
    cancel: CancellationToken,
}

impl YamuxSession {
    fn start(
        mut conn: StorageConn,
        is_client: bool,
    ) -> (Arc<Self>, Option<mpsc::Receiver<YamuxStream>>) {
        let (frame_tx, mut frame_rx) = mpsc::channel::<Vec<u8>>(256);
        let (accept_tx, accept_rx) = if is_client {
            (None, None)
        } else {
            let (tx, rx) = mpsc::channel::<YamuxStream>(64);
            (Some(tx), Some(rx))
        };
        let streams: Arc<Mutex<HashMap<u32, YamuxStreamState>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let closed = Arc::new(AtomicBool::new(false));
        let cancel = conn.cancel.clone();

        let session = Arc::new(Self {
            frame_tx: frame_tx.clone(),
            streams: Arc::clone(&streams),
            next_id: AtomicU32::new(if is_client { 1 } else { 2 }),
            closed: Arc::clone(&closed),
            cancel: cancel.clone(),
        });

        let out_tx_conn = conn.tx.clone();
        let closed_w = Arc::clone(&closed);
        let cancel_w = cancel.clone();
        tokio::spawn(async move {
            while let Some(frame) = frame_rx.recv().await {
                if out_tx_conn.send(frame).await.is_err() {
                    break;
                }
            }
            closed_w.store(true, Ordering::Release);
            cancel_w.cancel();
        });

        let sess_r = Arc::clone(&session);
        tokio::spawn(async move {
            let mut hdr_buf = [0u8; 12];
            loop {
                if conn.read_exact_bytes(&mut hdr_buf).await.is_err() {
                    break;
                }
                let Ok(hdr) = YamuxHeader::decode(&hdr_buf) else {
                    break;
                };
                match hdr.msg_type {
                    YAMUX_TYPE_PING => {
                        if hdr.flags & YAMUX_FLAG_SYN != 0 {
                            let pong = YamuxHeader {
                                msg_type: YAMUX_TYPE_PING,
                                flags: YAMUX_FLAG_ACK,
                                stream_id: 0,
                                length: hdr.length,
                            }
                            .encode()
                            .to_vec();
                            let _ = sess_r.frame_tx.send(pong).await;
                        }
                    }
                    YAMUX_TYPE_GO_AWAY => break,
                    YAMUX_TYPE_DATA | YAMUX_TYPE_WINDOW_UPDATE => {
                        let data = if hdr.msg_type == YAMUX_TYPE_DATA && hdr.length > 0 {
                            let mut buf = vec![0u8; hdr.length as usize];
                            if conn.read_exact_bytes(&mut buf).await.is_err() {
                                break;
                            }
                            buf
                        } else {
                            Vec::new()
                        };

                        if hdr.flags & YAMUX_FLAG_SYN != 0
                            && let Some(accept) = &accept_tx
                        {
                            let (st_tx, st_rx) = mpsc::channel(128);
                            let send_window = Arc::new(AtomicU32::new(YAMUX_INIT_WINDOW));
                            let send_notify = Arc::new(Notify::new());
                            sess_r.streams.lock().await.insert(
                                hdr.stream_id,
                                YamuxStreamState {
                                    in_tx: st_tx,
                                    send_window: Arc::clone(&send_window),
                                    send_notify: Arc::clone(&send_notify),
                                },
                            );
                            let ack = YamuxHeader {
                                msg_type: YAMUX_TYPE_WINDOW_UPDATE,
                                flags: YAMUX_FLAG_ACK,
                                stream_id: hdr.stream_id,
                                length: 0,
                            }
                            .encode()
                            .to_vec();
                            let _ = sess_r.frame_tx.send(ack).await;
                            let stream = YamuxStream::new(
                                hdr.stream_id,
                                Arc::clone(&sess_r),
                                st_rx,
                                send_window,
                                send_notify,
                            );
                            let _ = accept.send(stream).await;
                        }

                        if hdr.msg_type == YAMUX_TYPE_WINDOW_UPDATE && hdr.length > 0 {
                            let guard = sess_r.streams.lock().await;
                            if let Some(st) = guard.get(&hdr.stream_id) {
                                st.send_window.fetch_add(hdr.length, Ordering::AcqRel);
                                st.send_notify.notify_waiters();
                            }
                        }

                        if !data.is_empty() {
                            let tx_opt = sess_r
                                .streams
                                .lock()
                                .await
                                .get(&hdr.stream_id)
                                .map(|st| st.in_tx.clone());
                            if let Some(tx) = tx_opt {
                                let len = data.len() as u32;
                                let _ = tx.send(data).await;
                                // Replenish receive window immediately.
                                let win = YamuxHeader {
                                    msg_type: YAMUX_TYPE_WINDOW_UPDATE,
                                    flags: 0,
                                    stream_id: hdr.stream_id,
                                    length: len,
                                }
                                .encode()
                                .to_vec();
                                let _ = sess_r.frame_tx.send(win).await;
                            }
                        }

                        if hdr.flags & (YAMUX_FLAG_FIN | YAMUX_FLAG_RST) != 0 {
                            sess_r.streams.lock().await.remove(&hdr.stream_id);
                        }
                    }
                    _ => break,
                }
            }
            sess_r.closed.store(true, Ordering::Release);
            sess_r.streams.lock().await.clear();
            sess_r.cancel.cancel();
        });

        (session, accept_rx)
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire) || self.cancel.is_cancelled()
    }

    async fn open_stream(self: &Arc<Self>) -> Result<YamuxStream> {
        if self.is_closed() {
            return Err(XrayError::Closed);
        }
        let id = self.next_id.fetch_add(2, Ordering::Relaxed);
        let (in_tx, in_rx) = mpsc::channel(128);
        let send_window = Arc::new(AtomicU32::new(YAMUX_INIT_WINDOW));
        let send_notify = Arc::new(Notify::new());
        self.streams.lock().await.insert(
            id,
            YamuxStreamState {
                in_tx,
                send_window: Arc::clone(&send_window),
                send_notify: Arc::clone(&send_notify),
            },
        );
        let syn = YamuxHeader {
            msg_type: YAMUX_TYPE_WINDOW_UPDATE,
            flags: YAMUX_FLAG_SYN,
            stream_id: id,
            length: 0,
        }
        .encode()
        .to_vec();
        self.frame_tx
            .send(syn)
            .await
            .map_err(|_| XrayError::Closed)?;
        Ok(YamuxStream::new(
            id,
            Arc::clone(self),
            in_rx,
            send_window,
            send_notify,
        ))
    }
}

struct YamuxStream {
    id: u32,
    session: Arc<YamuxSession>,
    in_rx: mpsc::Receiver<Vec<u8>>,
    read_buf: Vec<u8>,
    read_pos: usize,
    send_window: Arc<AtomicU32>,
    _send_notify: Arc<Notify>,
    fin_sent: bool,
}

impl YamuxStream {
    fn new(
        id: u32,
        session: Arc<YamuxSession>,
        in_rx: mpsc::Receiver<Vec<u8>>,
        send_window: Arc<AtomicU32>,
        send_notify: Arc<Notify>,
    ) -> Self {
        Self {
            id,
            session,
            in_rx,
            read_buf: Vec::new(),
            read_pos: 0,
            send_window,
            _send_notify: send_notify,
            fin_sent: false,
        }
    }
}

impl AsyncRead for YamuxStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.read_pos < this.read_buf.len() {
                let avail = &this.read_buf[this.read_pos..];
                let n = avail.len().min(buf.remaining());
                buf.put_slice(&avail[..n]);
                this.read_pos += n;
                if this.read_pos == this.read_buf.len() {
                    this.read_buf.clear();
                    this.read_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            match Pin::new(&mut this.in_rx).poll_recv(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Ready(Some(chunk)) => {
                    this.read_buf = chunk;
                    this.read_pos = 0;
                }
            }
        }
    }
}

impl AsyncWrite for YamuxStream {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.session.is_closed() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "yamux session closed",
            )));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let n = buf.len().min(65536);
        let mut frame = Vec::with_capacity(12 + n);
        frame.extend_from_slice(
            &YamuxHeader {
                msg_type: YAMUX_TYPE_DATA,
                flags: 0,
                stream_id: this.id,
                length: n as u32,
            }
            .encode(),
        );
        frame.extend_from_slice(&buf[..n]);
        match this.session.frame_tx.try_send(frame) {
            Ok(()) => {
                this.send_window.fetch_sub(
                    this.send_window.load(Ordering::Acquire).min(n as u32),
                    Ordering::AcqRel,
                );
                Poll::Ready(Ok(n))
            }
            Err(mpsc::error::TrySendError::Full(_)) => Poll::Pending,
            Err(mpsc::error::TrySendError::Closed(_)) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "yamux session closed",
            ))),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.fin_sent {
            this.fin_sent = true;
            let fin = YamuxHeader {
                msg_type: YAMUX_TYPE_WINDOW_UPDATE,
                flags: YAMUX_FLAG_FIN,
                stream_id: this.id,
                length: 0,
            }
            .encode()
            .to_vec();
            let _ = this.session.frame_tx.try_send(fin);
        }
        Poll::Ready(Ok(()))
    }
}

impl Drop for YamuxStream {
    fn drop(&mut self) {
        if !self.fin_sent {
            let fin = YamuxHeader {
                msg_type: YAMUX_TYPE_WINDOW_UPDATE,
                flags: YAMUX_FLAG_FIN,
                stream_id: self.id,
                length: 0,
            }
            .encode()
            .to_vec();
            let _ = self.session.frame_tx.try_send(fin);
        }
    }
}

impl AsyncStream for YamuxStream {}

// ---------------------------------------------------------------------------
// Fedarisha target header & UDP packet framing
// ---------------------------------------------------------------------------

async fn write_target_header(stream: &mut YamuxStream, dest: &Destination) -> Result<()> {
    let host = dest.Address.to_string();
    if host.is_empty() || host.len() > 32767 {
        return Err(XrayError::Protocol("Fedarisha: invalid target host".into()));
    }
    let mut host_len = host.len() as u16;
    if dest.Network == Network::UDP {
        host_len |= TARGET_HEADER_UDP_FLAG;
    }
    let mut hdr = Vec::with_capacity(4 + host.len());
    hdr.extend_from_slice(&host_len.to_be_bytes());
    hdr.extend_from_slice(host.as_bytes());
    hdr.extend_from_slice(&dest.Port.to_be_bytes());
    stream.write_all(&hdr).await?;
    Ok(())
}

async fn read_target_header(stream: &mut YamuxStream) -> Result<Destination> {
    let mut len_buf = [0u8; 2];
    stream.read_exact(&mut len_buf).await?;
    let mut raw_len = u16::from_be_bytes(len_buf);
    let network = if raw_len & TARGET_HEADER_UDP_FLAG != 0 {
        raw_len &= !TARGET_HEADER_UDP_FLAG;
        Network::UDP
    } else {
        Network::TCP
    };
    if raw_len == 0 || raw_len > 512 {
        return Err(XrayError::Protocol(format!(
            "Fedarisha: invalid target host length {raw_len}"
        )));
    }
    let mut host = vec![0u8; usize::from(raw_len)];
    stream.read_exact(&mut host).await?;
    let mut port_buf = [0u8; 2];
    stream.read_exact(&mut port_buf).await?;
    let host_str = String::from_utf8(host)
        .map_err(|_| XrayError::Protocol("Fedarisha: non-UTF8 target host".into()))?;
    let addr: Address = host_str
        .parse()
        .map_err(|_| XrayError::Protocol(format!("Fedarisha: invalid target host {host_str}")))?;
    Ok(Destination {
        Network: network,
        Address: addr,
        Port: u16::from_be_bytes(port_buf),
    })
}

fn encode_udp_meta(dest: &Destination) -> Vec<u8> {
    let mut meta = Vec::with_capacity(24);
    meta.push(2u8); // Network_UDP
    meta.extend_from_slice(&dest.Port.to_be_bytes());
    match &dest.Address {
        Address::IPv4(v4) => {
            meta.push(1u8);
            meta.extend_from_slice(&v4.octets());
        }
        Address::Domain(d) => {
            let b = d.as_bytes();
            meta.push(2u8);
            meta.push(b.len().min(255) as u8);
            meta.extend_from_slice(&b[..b.len().min(255)]);
        }
        Address::IPv6(v6) => {
            meta.push(3u8);
            meta.extend_from_slice(&v6.octets());
        }
    }
    meta
}

fn decode_udp_meta(meta: &[u8]) -> Option<Destination> {
    if meta.len() < 4 || meta[0] != 2 {
        return None;
    }
    let port = u16::from_be_bytes([meta[1], meta[2]]);
    let addr = match meta[3] {
        1 if meta.len() >= 8 => {
            let ip: [u8; 4] = meta[4..8].try_into().ok()?;
            Address::IPv4(Ipv4Addr::from(ip))
        }
        2 if meta.len() >= 5 => {
            let len = usize::from(meta[4]);
            if meta.len() < 5 + len {
                return None;
            }
            let host = std::str::from_utf8(&meta[5..5 + len]).ok()?;
            Address::Domain(host.to_owned())
        }
        3 if meta.len() >= 20 => {
            let ip: [u8; 16] = meta[4..20].try_into().ok()?;
            Address::IPv6(Ipv6Addr::from(ip))
        }
        _ => return None,
    };
    Some(Destination {
        Network: Network::UDP,
        Address: addr,
        Port: port,
    })
}

struct FedarishaPacketConn {
    stream: YamuxStream,
    default_dest: Destination,
}

#[async_trait]
impl PacketConn for FedarishaPacketConn {
    async fn read_packet(&mut self) -> Result<UdpPacket> {
        let mut len_buf = [0u8; 2];
        self.stream.read_exact(&mut len_buf).await?;
        let meta_len = usize::from(u16::from_be_bytes(len_buf));
        let dest = if meta_len > 0 {
            let mut meta = vec![0u8; meta_len];
            self.stream.read_exact(&mut meta).await?;
            decode_udp_meta(&meta).unwrap_or_else(|| self.default_dest.clone())
        } else {
            self.default_dest.clone()
        };
        self.stream.read_exact(&mut len_buf).await?;
        let payload_len = usize::from(u16::from_be_bytes(len_buf));
        let mut payload = vec![0u8; payload_len];
        self.stream.read_exact(&mut payload).await?;
        Ok(UdpPacket {
            payload: Bytes::from(payload),
            source: None,
            destination: dest,
        })
    }

    async fn write_packet(&mut self, packet: UdpPacket) -> Result<()> {
        let meta = encode_udp_meta(&packet.destination);
        let mut frame = Vec::with_capacity(4 + meta.len() + packet.payload.len());
        frame.extend_from_slice(&(meta.len() as u16).to_be_bytes());
        frame.extend_from_slice(&meta);
        frame.extend_from_slice(&(packet.payload.len() as u16).to_be_bytes());
        frame.extend_from_slice(&packet.payload);
        self.stream.write_all(&frame).await?;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Outbound (Client) & Inbound (Server)
// ---------------------------------------------------------------------------

struct Outbound {
    tag: String,
    store: Arc<dyn Storage>,
    sessions_dir: String,
    tuning: Tuning,
    session: Mutex<Option<Arc<YamuxSession>>>,
}

impl Outbound {
    async fn get_session(&self) -> Result<Arc<YamuxSession>> {
        let mut guard = self.session.lock().await;
        if let Some(sess) = guard.as_ref()
            && !sess.is_closed()
        {
            return Ok(Arc::clone(sess));
        }

        let sess_id = generate_session_id();
        let sess_dir = format!("{}/{sess_id}", self.sessions_dir.trim_end_matches('/'));
        let priv_key = StaticSecret::random_from_rng(OsRng);
        let pub_key = PublicKey::from(&priv_key);

        self.store.ensure_dir(&sess_dir).await?;
        let mut hello = Vec::with_capacity(sess_id.len() + 32);
        hello.extend_from_slice(sess_id.as_bytes());
        hello.extend_from_slice(pub_key.as_bytes());
        let hello_path = format!("{sess_dir}/{HELLO_FILE}");
        self.store.upload(&hello_path, &hello).await?;

        let ack_path = format!("{sess_dir}/{ACK_FILE}");
        let deadline = Instant::now() + Duration::from_secs(60);
        let server_pub: [u8; 32] = loop {
            if let Ok(Some(data)) = self.store.download(&ack_path).await
                && data.len() >= 32
            {
                let _ = self.store.delete(&ack_path).await;
                break data[..32].try_into().unwrap();
            }
            if Instant::now() >= deadline {
                let _ = self.store.delete(&hello_path).await;
                return Err(XrayError::Timeout);
            }
            tokio_time::sleep(self.tuning.poll_interval.min(Duration::from_millis(100))).await;
        };

        let cipher = derive_aead(&priv_key, &server_pub, &sess_id)?;
        let conn = StorageConn::spawn(
            Arc::clone(&self.store),
            sess_id,
            sess_dir,
            true,
            cipher,
            self.tuning,
        );
        let (sess, _) = YamuxSession::start(conn, true);
        *guard = Some(Arc::clone(&sess));
        Ok(sess)
    }
}

#[async_trait]
impl OutboundHandler for Outbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    async fn dial_tcp(&self, dest: &Destination) -> Result<BoxedStream> {
        let sess = self.get_session().await?;
        let mut stream = sess.open_stream().await?;
        write_target_header(&mut stream, dest).await?;
        Ok(Box::new(stream))
    }

    async fn dial_udp(&self, dest: &Destination) -> Result<Box<dyn PacketConn>> {
        let sess = self.get_session().await?;
        let mut stream = sess.open_stream().await?;
        let mut udp_dest = dest.clone();
        udp_dest.Network = Network::UDP;
        write_target_header(&mut stream, &udp_dest).await?;
        Ok(Box::new(FedarishaPacketConn {
            stream,
            default_dest: udp_dest,
        }))
    }
}

struct Inbound {
    tag: String,
    store: Arc<dyn Storage>,
    sessions_dir: String,
    tuning: Tuning,
    allowed_users: Arc<HashMap<String, (String, u32)>>,
    user_level: u32,
}

#[async_trait]
impl InboundHandler for Inbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    async fn start(
        &self,
        dispatcher: Arc<dyn Dispatcher>,
        cancel: CancellationToken,
    ) -> Result<()> {
        let tag = self.tag.clone();
        let store = Arc::clone(&self.store);
        let sessions_dir = self.sessions_dir.clone();
        let tuning = self.tuning;
        let allowed_users = Arc::clone(&self.allowed_users);
        let user_level = self.user_level;
        serve::spawn_listener(async move {
            let mut known: HashSet<String> = HashSet::new();
            let poll = tuning.poll_interval.min(Duration::from_millis(200));
            loop {
                if cancel.is_cancelled() {
                    break;
                }
                if let Ok(dirs) = store.list_subdirs(&sessions_dir).await {
                    for sess_dir in dirs {
                        if !known.insert(sess_dir.clone()) {
                            continue;
                        }
                        let sess_id = sess_dir
                            .rsplit('/')
                            .next()
                            .unwrap_or_default()
                            .to_owned();
                        let hello_path = format!("{sess_dir}/{HELLO_FILE}");
                        let Ok(Some(hello)) = store.download(&hello_path).await else {
                            known.remove(&sess_dir);
                            continue;
                        };
                        if hello.len() < sess_id.len() + 32 {
                            continue;
                        }
                        let client_pub: [u8; 32] =
                            match hello[sess_id.len()..sess_id.len() + 32].try_into() {
                                Ok(k) => k,
                                Err(_) => continue,
                            };
                        let priv_key = StaticSecret::random_from_rng(OsRng);
                        let pub_key = PublicKey::from(&priv_key);
                        let Ok(cipher) = derive_aead(&priv_key, &client_pub, &sess_id) else {
                            continue;
                        };
                        let ack_path = format!("{sess_dir}/{ACK_FILE}");
                        if store.upload(&ack_path, pub_key.as_bytes()).await.is_err() {
                            continue;
                        }
                        let _ = store.delete(&hello_path).await;

                        let conn = StorageConn::spawn(
                            Arc::clone(&store),
                            sess_id.clone(),
                            sess_dir.clone(),
                            false,
                            cipher,
                            tuning,
                        );
                        let (_sess, Some(mut accept_rx)) = YamuxSession::start(conn, false) else {
                            continue;
                        };
                        let dispatcher = Arc::clone(&dispatcher);
                        let tag = tag.clone();
                        let allowed_users = Arc::clone(&allowed_users);
                        let cancel_sess = cancel.clone();
                        tokio::spawn(async move {
                            while let Some(mut stream) = tokio::select! {
                                _ = cancel_sess.cancelled() => None,
                                st = accept_rx.recv() => st,
                            } {
                                let dispatcher = Arc::clone(&dispatcher);
                                let tag = tag.clone();
                                let allowed_users = Arc::clone(&allowed_users);
                                tokio::spawn(async move {
                                    let dest = match read_target_header(&mut stream).await {
                                        Ok(d) => d,
                                        Err(e) => {
                                            RecordGeneral(
                                                Severity::Debug,
                                                None,
                                                "proxy/fedarisha",
                                                &format!("invalid target header: {e}"),
                                            );
                                            return;
                                        }
                                    };
                                    serve::handshake_complete();
                                    let source = SocketAddr::from(([127, 0, 0, 1], 0));
                                    let mut ctx = SessionContext::new(&tag, source, dest.clone());
                                    ctx.inbound_protocol = "fedarisha".into();
                                    ctx.user_level = user_level;
                                    if let Some((email, lvl)) = allowed_users.values().next() {
                                        ctx.user_email = Some(email.clone());
                                        ctx.user_level = *lvl;
                                    }
                                    let res = if dest.Network == Network::UDP {
                                        dispatcher
                                            .dispatch_udp(
                                                ctx,
                                                Box::new(FedarishaPacketConn {
                                                    stream,
                                                    default_dest: dest,
                                                }),
                                            )
                                            .await
                                    } else {
                                        dispatcher.dispatch_tcp(ctx, Box::new(stream)).await
                                    };
                                    if let Err(e) = res {
                                        RecordGeneral(
                                            Severity::Debug,
                                            None,
                                            "proxy/fedarisha",
                                            &format!("stream closed: {e}"),
                                        );
                                    }
                                });
                            }
                        });
                    }
                }
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    _ = tokio_time::sleep(poll) => {}
                }
            }
        });
        Ok(())
    }
}

fn effective_sessions_dir(cfg: &FedarishaStorageConfig) -> String {
    let s = cfg.SessionsDir.trim().trim_matches('/');
    if s.is_empty() {
        "sessions".to_owned()
    } else {
        s.to_owned()
    }
}

pub fn NewClient(
    cfg: &OutboundDetourConfig,
    _ctx: &ProxyBuildContext,
) -> Result<Arc<dyn OutboundHandler>> {
    let settings: FedarishaClientConfig = cfg.settings_as()?;
    let store = build_storage(&settings.Storage)?;
    Ok(Arc::new(Outbound {
        tag: cfg.Tag.clone(),
        store,
        sessions_dir: effective_sessions_dir(&settings.Storage),
        tuning: Tuning::from_opt(settings.Tuning.as_ref()),
        session: Mutex::new(None),
    }))
}

pub fn NewServer(
    cfg: &InboundDetourConfig,
    _ctx: &ProxyBuildContext,
) -> Result<Arc<dyn InboundHandler>> {
    let settings: FedarishaServerConfig = cfg.settings_as()?;
    let store = build_storage(&settings.Storage)?;
    let mut allowed = HashMap::new();
    for u in settings.Clients {
        let key = if !u.ID.is_empty() {
            u.ID
        } else {
            u.Email.clone()
        };
        let email = if !u.Email.is_empty() {
            u.Email
        } else {
            key.clone()
        };
        let level = if u.Level != 0 {
            u.Level
        } else {
            settings.UserLevel
        };
        if !key.is_empty() {
            allowed.insert(key, (email, level));
        }
    }
    Ok(Arc::new(Inbound {
        tag: cfg.Tag.clone(),
        store,
        sessions_dir: effective_sessions_dir(&settings.Storage),
        tuning: Tuning::from_opt(settings.Tuning.as_ref()),
        allowed_users: Arc::new(allowed),
        user_level: settings.UserLevel,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payload_codec_crypto_and_udp_meta_roundtrip() {
        // Compressible payload uses deflate (0x01)
        let repeated = vec![b'A'; 4096];
        let enc = encode_payload(&repeated);
        assert_eq!(enc[0], HEADER_COMPRESSED);
        assert!(enc.len() < repeated.len());
        assert_eq!(decode_payload(&enc).unwrap(), repeated);

        // Incompressible tiny payload uses raw (0x00)
        let small = b"hi";
        let enc_small = encode_payload(small);
        assert_eq!(enc_small[0], HEADER_RAW);
        assert_eq!(decode_payload(&enc_small).unwrap(), small);

        // X25519 + HKDF-SHA256 + AES-256-GCM symmetric derivation
        let c_priv = StaticSecret::random_from_rng(OsRng);
        let c_pub = PublicKey::from(&c_priv);
        let s_priv = StaticSecret::random_from_rng(OsRng);
        let s_pub = PublicKey::from(&s_priv);
        let sess = generate_session_id();
        let c_aead = derive_aead(&c_priv, s_pub.as_bytes(), &sess).unwrap();
        let s_aead = derive_aead(&s_priv, c_pub.as_bytes(), &sess).unwrap();
        let nonce = make_nonce(PREFIX_CLIENT, 7);
        let ct = c_aead
            .encrypt((&nonce).into(), Payload { msg: b"secret-chunk", aad: sess.as_bytes() })
            .unwrap();
        let pt = s_aead
            .decrypt((&nonce).into(), Payload { msg: &ct, aad: sess.as_bytes() })
            .unwrap();
        assert_eq!(pt, b"secret-chunk");

        // UDP meta roundtrip for IPv4, Domain, IPv6
        for dest in [
            Destination { Network: Network::UDP, Address: Address::IPv4(Ipv4Addr::new(8, 8, 8, 8)), Port: 53 },
            Destination { Network: Network::UDP, Address: Address::Domain("dns.google".into()), Port: 5353 },
            Destination { Network: Network::UDP, Address: Address::IPv6(Ipv6Addr::LOCALHOST), Port: 443 },
        ] {
            let meta = encode_udp_meta(&dest);
            assert_eq!(decode_udp_meta(&meta), Some(dest));
        }
    }
}
