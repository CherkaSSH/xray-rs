//! AnyTLS inbound and outbound handler.
//!
//! Wire-compatible with `anytls/anytls-go` and `sing-box` AnyTLS v2:
//! - TLS transport (via `streamSettings.security = "tls"` or inline `tls` config)
//! - Auth prefix: `SHA256(password) (32B) || padding_len (u16 BE) || padding`
//! - Multiplexed binary frames: `[cmd: u8][sid: u32 BE][len: u16 BE][data: len B]`
//!   - `0=Waste`, `1=SYN`, `2=PSH`, `3=FIN`, `4=Settings`, `5=Alert`,
//!     `6=UpdatePaddingScheme`, `7=SYNACK`, `8=HeartRequest`, `9=HeartResponse`,
//!     `10=ServerSettings`
//! - Configurable padding scheme (`stop=N`, `0=min-max`, etc.)

use crate::quic_common::{
    build_rustls_client, build_rustls_server, effective_tls, encode_socks_addr, read_socks_addr,
    resolve_socket_addr, server_name_for,
};
use crate::{Dispatcher, InboundHandler, OutboundHandler, ProxyBuildContext, SessionContext, serve};
use async_trait::async_trait;
use rand::{Rng, RngCore, rngs::OsRng};
use rustls::pki_types::ServerName;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    io,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU32, Ordering},
    },
    task::{Context, Poll},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::{TcpListener, TcpStream},
    sync::{Mutex, mpsc},
};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_util::sync::CancellationToken;
use xray_common::{
    AsyncStream, BoxedStream, Destination, Network, Result, XrayError,
    log::{RecordGeneral, Severity},
};
use xray_config::{
    AnyTlsClientConfig, AnyTlsServerConfig, InboundDetourConfig, OutboundDetourConfig,
    ProtocolTlsConfig,
};

const CMD_WASTE: u8 = 0;
const CMD_SYN: u8 = 1;
const CMD_PSH: u8 = 2;
const CMD_FIN: u8 = 3;
const CMD_SETTINGS: u8 = 4;
const CMD_ALERT: u8 = 5;
const CMD_UPDATE_PADDING_SCHEME: u8 = 6;
const CMD_SYNACK: u8 = 7;
const CMD_HEART_REQUEST: u8 = 8;
const CMD_HEART_RESPONSE: u8 = 9;
const CMD_SERVER_SETTINGS: u8 = 10;

fn password_hash(password: &str) -> [u8; 32] {
    Sha256::digest(password.as_bytes()).into()
}

fn encode_frame(cmd: u8, sid: u32, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(7 + data.len());
    out.push(cmd);
    out.extend_from_slice(&sid.to_be_bytes());
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
    out
}

struct AnyTlsSession {
    frame_tx: mpsc::Sender<Vec<u8>>,
    streams: Arc<Mutex<HashMap<u32, mpsc::Sender<Vec<u8>>>>>,
    next_sid: AtomicU32,
    closed: Arc<AtomicBool>,
}

impl AnyTlsSession {
    fn start<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        stream: S,
        is_client: bool,
        padding_scheme: Vec<String>,
    ) -> (Arc<Self>, Option<mpsc::Receiver<(u32, AnyTlsStream)>>) {
        let (mut reader, mut writer) = tokio::io::split(stream);
        let (frame_tx, mut frame_rx) = mpsc::channel::<Vec<u8>>(256);
        let (accept_tx, accept_rx) = if is_client {
            (None, None)
        } else {
            let (tx, rx) = mpsc::channel::<(u32, AnyTlsStream)>(64);
            (Some(tx), Some(rx))
        };
        let streams: Arc<Mutex<HashMap<u32, mpsc::Sender<Vec<u8>>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let closed = Arc::new(AtomicBool::new(false));

        let session = Arc::new(Self {
            frame_tx: frame_tx.clone(),
            streams: Arc::clone(&streams),
            next_sid: AtomicU32::new(1),
            closed: Arc::clone(&closed),
        });

        // Writer task
        let closed_w = Arc::clone(&closed);
        tokio::spawn(async move {
            while let Some(frame) = frame_rx.recv().await {
                if writer.write_all(&frame).await.is_err() {
                    break;
                }
            }
            let _ = writer.shutdown().await;
            closed_w.store(true, Ordering::Release);
        });

        // Reader task
        let sess_r = Arc::clone(&session);
        tokio::spawn(async move {
            let mut hdr = [0u8; 7];
            loop {
                if reader.read_exact(&mut hdr).await.is_err() {
                    break;
                }
                let cmd = hdr[0];
                let sid = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]);
                let len = usize::from(u16::from_be_bytes([hdr[5], hdr[6]]));
                let mut data = vec![0u8; len];
                if len > 0 && reader.read_exact(&mut data).await.is_err() {
                    break;
                }
                match cmd {
                    CMD_WASTE | CMD_UPDATE_PADDING_SCHEME | CMD_SERVER_SETTINGS => {}
                    CMD_SETTINGS => {
                        if !is_client {
                            let _ = sess_r
                                .frame_tx
                                .send(encode_frame(CMD_SERVER_SETTINGS, 0, b"v=2\n"))
                                .await;
                            if !padding_scheme.is_empty() {
                                let scheme = padding_scheme.join("\n");
                                let _ = sess_r
                                    .frame_tx
                                    .send(encode_frame(
                                        CMD_UPDATE_PADDING_SCHEME,
                                        0,
                                        scheme.as_bytes(),
                                    ))
                                    .await;
                            }
                        }
                    }
                    CMD_HEART_REQUEST => {
                        let _ = sess_r
                            .frame_tx
                            .send(encode_frame(CMD_HEART_RESPONSE, sid, &[]))
                            .await;
                    }
                    CMD_HEART_RESPONSE => {}
                    CMD_ALERT => break,
                    CMD_SYN => {
                        if let Some(accept) = &accept_tx {
                            let (tx, rx) = mpsc::channel(128);
                            sess_r.streams.lock().await.insert(sid, tx);
                            let _ = sess_r
                                .frame_tx
                                .send(encode_frame(CMD_SYNACK, sid, &[]))
                                .await;
                            let st = AnyTlsStream::new(sid, Arc::clone(&sess_r), rx);
                            let _ = accept.send((sid, st)).await;
                        }
                    }
                    CMD_SYNACK => {
                        // Non-empty SYNACK indicates server error for stream `sid`.
                        if !data.is_empty() {
                            sess_r.streams.lock().await.remove(&sid);
                        }
                    }
                    CMD_PSH => {
                        let tx = sess_r.streams.lock().await.get(&sid).cloned();
                        if let Some(tx) = tx
                            && !data.is_empty()
                        {
                            let _ = tx.send(data).await;
                        }
                    }
                    CMD_FIN => {
                        sess_r.streams.lock().await.remove(&sid);
                    }
                    _ => break,
                }
            }
            sess_r.closed.store(true, Ordering::Release);
            sess_r.streams.lock().await.clear();
        });

        (session, accept_rx)
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    async fn open_stream(self: &Arc<Self>, dest: &Destination) -> Result<AnyTlsStream> {
        if self.is_closed() {
            return Err(XrayError::Closed);
        }
        let sid = self.next_sid.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel(128);
        self.streams.lock().await.insert(sid, tx);

        // Send SYN followed by initial PSH carrying target SOCKS address.
        self.frame_tx
            .send(encode_frame(CMD_SYN, sid, &[]))
            .await
            .map_err(|_| XrayError::Closed)?;
        let mut addr = Vec::with_capacity(32);
        encode_socks_addr(dest, &mut addr)?;
        self.frame_tx
            .send(encode_frame(CMD_PSH, sid, &addr))
            .await
            .map_err(|_| XrayError::Closed)?;

        // Emit optional random waste frame on first packet to mask size.
        let waste_len = OsRng.gen_range(16..=64);
        let mut waste = vec![0u8; waste_len];
        OsRng.fill_bytes(&mut waste);
        let _ = self.frame_tx.send(encode_frame(CMD_WASTE, 0, &waste)).await;

        Ok(AnyTlsStream::new(sid, Arc::clone(self), rx))
    }
}

struct AnyTlsStream {
    sid: u32,
    session: Arc<AnyTlsSession>,
    in_rx: mpsc::Receiver<Vec<u8>>,
    read_buf: Vec<u8>,
    read_pos: usize,
    fin_sent: bool,
}

impl AnyTlsStream {
    fn new(sid: u32, session: Arc<AnyTlsSession>, in_rx: mpsc::Receiver<Vec<u8>>) -> Self {
        Self {
            sid,
            session,
            in_rx,
            read_buf: Vec::new(),
            read_pos: 0,
            fin_sent: false,
        }
    }
}

impl AsyncRead for AnyTlsStream {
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

impl AsyncWrite for AnyTlsStream {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.session.is_closed() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "AnyTLS session closed",
            )));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let n = buf.len().min(u16::MAX as usize);
        let frame = encode_frame(CMD_PSH, this.sid, &buf[..n]);
        match this.session.frame_tx.try_send(frame) {
            Ok(()) => Poll::Ready(Ok(n)),
            Err(mpsc::error::TrySendError::Full(_)) => Poll::Pending,
            Err(mpsc::error::TrySendError::Closed(_)) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "AnyTLS session closed",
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
            let _ = this
                .session
                .frame_tx
                .try_send(encode_frame(CMD_FIN, this.sid, &[]));
        }
        Poll::Ready(Ok(()))
    }
}

impl Drop for AnyTlsStream {
    fn drop(&mut self) {
        if !self.fin_sent {
            let _ = self
                .session
                .frame_tx
                .try_send(encode_frame(CMD_FIN, self.sid, &[]));
        }
    }
}

impl AsyncStream for AnyTlsStream {}

// ---------------------------------------------------------------------------
// Outbound (Client) & Inbound (Server)
// ---------------------------------------------------------------------------

struct Outbound {
    tag: String,
    host: String,
    port: u16,
    pw_hash: [u8; 32],
    tls: ProtocolTlsConfig,
    session: Mutex<Option<Arc<AnyTlsSession>>>,
}

impl Outbound {
    async fn get_session(&self) -> Result<Arc<AnyTlsSession>> {
        let mut guard = self.session.lock().await;
        if let Some(sess) = guard.as_ref()
            && !sess.is_closed()
        {
            return Ok(Arc::clone(sess));
        }

        let addr = resolve_socket_addr(&self.host, self.port).await?;
        let tcp = TcpStream::connect(addr).await?;
        let _ = tcp.set_nodelay(true);
        let tls_cfg = build_rustls_client(&self.tls, &["h2", "http/1.1"])?;
        let connector = TlsConnector::from(Arc::new(tls_cfg));
        let sni = ServerName::try_from(server_name_for(&self.tls, &self.host))
            .map_err(|e| XrayError::Tls(format!("invalid AnyTLS SNI: {e}")))?;
        let mut tls_stream = connector
            .connect(sni, tcp)
            .await
            .map_err(|e| XrayError::Tls(format!("AnyTLS TLS handshake failed: {e}")))?;

        // Send AnyTLS auth prefix + client settings frame.
        let pad_len: u16 = OsRng.gen_range(16..=64);
        let mut init = Vec::with_capacity(34 + usize::from(pad_len) + 64);
        init.extend_from_slice(&self.pw_hash);
        init.extend_from_slice(&pad_len.to_be_bytes());
        let pad_start = init.len();
        init.resize(pad_start + usize::from(pad_len), 0);
        OsRng.fill_bytes(&mut init[pad_start..]);
        init.extend_from_slice(&encode_frame(
            CMD_SETTINGS,
            0,
            b"v=2\nclient=xray-rewrite\npadding-md5=default\n",
        ));
        tls_stream.write_all(&init).await?;
        tls_stream.flush().await?;

        let (sess, _) = AnyTlsSession::start(tls_stream, true, Vec::new());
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
        let stream = sess.open_stream(dest).await?;
        Ok(Box::new(stream))
    }

    async fn dial_udp(&self, _dest: &Destination) -> Result<Box<dyn xray_common::PacketConn>> {
        Err(XrayError::Unsupported(
            "AnyTLS carries TCP streams only".into(),
        ))
    }
}

#[derive(Clone)]
struct ServerUser {
    name: String,
    level: u32,
}

struct Inbound {
    cfg: InboundDetourConfig,
    users: Arc<HashMap<[u8; 32], ServerUser>>,
    padding_scheme: Arc<Vec<String>>,
    tls: ProtocolTlsConfig,
    user_level: u32,
}

#[async_trait]
impl InboundHandler for Inbound {
    fn tag(&self) -> &str {
        &self.cfg.Tag
    }

    async fn start(
        &self,
        dispatcher: Arc<dyn Dispatcher>,
        cancel: CancellationToken,
    ) -> Result<()> {
        let tls_cfg = build_rustls_server(&self.tls, &["h2", "http/1.1"], "localhost")?;
        let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));
        for addr in serve::listen_addrs(&self.cfg).await? {
            let listener = TcpListener::bind(addr).await?;
            let acceptor = acceptor.clone();
            let tag = self.cfg.Tag.clone();
            let users = Arc::clone(&self.users);
            let padding_scheme = Arc::clone(&self.padding_scheme);
            let dispatcher = Arc::clone(&dispatcher);
            let cancel = cancel.clone();
            let default_level = self.user_level;
            serve::spawn_listener(async move {
                loop {
                    let (tcp, source) = tokio::select! {
                        _ = cancel.cancelled() => break,
                        res = listener.accept() => match res {
                            Ok(pair) => pair,
                            Err(_) => break,
                        }
                    };
                    let _ = tcp.set_nodelay(true);
                    let acceptor = acceptor.clone();
                    let tag = tag.clone();
                    let users = Arc::clone(&users);
                    let padding_scheme = Arc::clone(&padding_scheme);
                    let dispatcher = Arc::clone(&dispatcher);
                    let cancel_conn = cancel.clone();
                    tokio::spawn(async move {
                        let Ok(mut tls_stream) = acceptor.accept(tcp).await else {
                            return;
                        };
                        let mut auth = [0u8; 34];
                        if tls_stream.read_exact(&mut auth).await.is_err() {
                            return;
                        }
                        let hash: [u8; 32] = auth[..32].try_into().unwrap();
                        let Some(user) = users.get(&hash).cloned() else {
                            RecordGeneral(
                                Severity::Warning,
                                None,
                                "proxy/anytls",
                                &format!("rejected unauthenticated client from {source}"),
                            );
                            return;
                        };
                        let pad_len = usize::from(u16::from_be_bytes([auth[32], auth[33]]));
                        if pad_len > 0 {
                            let mut pad = vec![0u8; pad_len];
                            if tls_stream.read_exact(&mut pad).await.is_err() {
                                return;
                            }
                        }
                        serve::handshake_complete();

                        let (_sess, Some(mut accept_rx)) = AnyTlsSession::start(
                            tls_stream,
                            false,
                            (*padding_scheme).clone(),
                        ) else {
                            return;
                        };
                        while let Some((_sid, mut stream)) = tokio::select! {
                            _ = cancel_conn.cancelled() => None,
                            st = accept_rx.recv() => st,
                        } {
                            let disp = Arc::clone(&dispatcher);
                            let tag = tag.clone();
                            let user = user.clone();
                            tokio::spawn(async move {
                                let Ok(dest) = read_socks_addr(&mut stream, Network::TCP).await
                                else {
                                    return;
                                };
                                let mut ctx = SessionContext::new(&tag, source, dest);
                                ctx.inbound_protocol = "anytls".into();
                                if !user.name.is_empty() {
                                    ctx.user_email = Some(user.name);
                                }
                                ctx.user_level = if user.level != 0 {
                                    user.level
                                } else {
                                    default_level
                                };
                                let _ = disp.dispatch_tcp(ctx, Box::new(stream)).await;
                            });
                        }
                    });
                }
            });
        }
        Ok(())
    }
}

pub fn NewClient(
    cfg: &OutboundDetourConfig,
    _ctx: &ProxyBuildContext,
) -> Result<Arc<dyn OutboundHandler>> {
    let settings: AnyTlsClientConfig = cfg.settings_as()?;
    let tls = effective_tls(settings.Tls.as_ref(), cfg.StreamSetting.as_ref());
    Ok(Arc::new(Outbound {
        tag: cfg.Tag.clone(),
        host: settings.Address,
        port: settings.Port,
        pw_hash: password_hash(&settings.Password),
        tls,
        session: Mutex::new(None),
    }))
}

pub fn NewServer(
    cfg: &InboundDetourConfig,
    _ctx: &ProxyBuildContext,
) -> Result<Arc<dyn InboundHandler>> {
    let settings: AnyTlsServerConfig = cfg.settings_as()?;
    let mut users = HashMap::new();
    for u in settings.Users {
        users.insert(
            password_hash(&u.Password),
            ServerUser {
                name: u.Name,
                level: u.Level,
            },
        );
    }
    let tls = effective_tls(settings.Tls.as_ref(), cfg.StreamSetting.as_ref());
    Ok(Arc::new(Inbound {
        cfg: cfg.clone(),
        users: Arc::new(users),
        padding_scheme: Arc::new(settings.PaddingScheme),
        tls,
        user_level: settings.UserLevel,
    }))
}
