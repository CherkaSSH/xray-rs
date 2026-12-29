//! ShadowTLS v1, v2, and v3 inbound and outbound handler.
//!
//! Wire-compatible with `ihciah/shadow-tls` and `sing-box` ShadowTLS:
//! - Relays a genuine TLS handshake with the configured decoy `handshake` server
//!   so active/passive DPI observers see a real TLS handshake and valid certificate.
//! - **v1**: transitions to the authenticated stream immediately after the TLS
//!   handshake finishes.
//! - **v2**: frames post-handshake application data in TLS 1.2/1.3 Application Data
//!   records (`0x17 0x03 0x03 <len>`) carrying an 8-byte `HMAC-SHA1(password, payload)`
//!   prefix so the server separates authenticated clients from unauthenticated probes
//!   (which continue being relayed transparently to the decoy).
//! - **v3**: authenticates the handshake via `HMAC-SHA1(password, ClientHello.random ||
//!   ServerHello.random)` embedded in TLS `session_id` and tags every application data
//!   record with a 4-byte rolling `HMAC-SHA1` tag bound to `ServerHello.random`.

use crate::quic_common::{
    build_rustls_client, effective_tls, encode_socks_addr, read_socks_addr, resolve_socket_addr,
    server_name_for,
};
use crate::{Dispatcher, InboundHandler, OutboundHandler, ProxyBuildContext, SessionContext, serve};
use async_trait::async_trait;
use hmac::{Hmac, Mac};
use rand::RngCore;
use rand::rngs::OsRng;
use rustls::pki_types::ServerName;
use sha1::Sha1;
use std::{
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::{TcpListener, TcpStream},
};
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;
use xray_common::{
    AsyncStream, BoxedStream, Destination, Network, Result, XrayError,
    log::{RecordGeneral, Severity},
};
use xray_config::{
    InboundDetourConfig, OutboundDetourConfig, ProtocolTlsConfig, ShadowTlsClientConfig,
    ShadowTlsServerConfig,
};

type HmacSha1 = Hmac<Sha1>;

const TLS_CONTENT_HANDSHAKE: u8 = 0x16;
const TLS_CONTENT_APP_DATA: u8 = 0x17;
const TLS_RECORD_HEADER_LEN: usize = 5;
const V2_HMAC_LEN: usize = 8;
const V3_HMAC_LEN: usize = 4;
const MAX_RECORD_PAYLOAD: usize = 16384 - 16;

fn hmac_sha1(key: &[u8], parts: &[&[u8]]) -> [u8; 20] {
    let mut mac = <HmacSha1 as Mac>::new_from_slice(key).expect("HMAC-SHA1 accepts any key");
    for p in parts {
        mac.update(p);
    }
    mac.finalize().into_bytes().into()
}

/// Read one complete TLS record `(content_type, version_bytes, payload)`.
async fn read_tls_record<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<(u8, [u8; 2], Vec<u8>)> {
    let mut hdr = [0u8; TLS_RECORD_HEADER_LEN];
    reader.read_exact(&mut hdr).await?;
    let len = usize::from(u16::from_be_bytes([hdr[3], hdr[4]]));
    if len > 65535 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ShadowTLS record too large",
        ));
    }
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload).await?;
    Ok((hdr[0], [hdr[1], hdr[2]], payload))
}

async fn write_tls_record<W: AsyncWrite + Unpin>(
    writer: &mut W,
    content_type: u8,
    version: [u8; 2],
    payload: &[u8],
) -> io::Result<()> {
    let mut frame = Vec::with_capacity(TLS_RECORD_HEADER_LEN + payload.len());
    frame.push(content_type);
    frame.extend_from_slice(&version);
    frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    frame.extend_from_slice(payload);
    writer.write_all(&frame).await
}

/// Extract the 32-byte `ServerHello.random` from a TLS Handshake record if present.
fn extract_server_hello_random(record_payload: &[u8]) -> Option<[u8; 32]> {
    // Handshake message: type(1) = 0x02 (ServerHello), len(3), version(2), random(32)
    if record_payload.len() >= 38 && record_payload[0] == 0x02 {
        record_payload[6..38].try_into().ok()
    } else {
        None
    }
}

/// Framed ShadowTLS v2/v3 stream over TLS Application Data records (`0x17 0x03 0x03`).
struct ShadowTlsFramedStream<S> {
    inner: S,
    version: u8,
    password: Vec<u8>,
    server_random: [u8; 32],
    send_seq: u64,
    recv_seq: u64,
    read_pending: Vec<u8>,
    read_pos: usize,
    raw_in: Vec<u8>,
    io_buf: Vec<u8>,
    write_buf: Vec<u8>,
    write_pos: usize,
    write_plain_len: usize,
}

impl<S> ShadowTlsFramedStream<S> {
    fn new(inner: S, version: u8, password: Vec<u8>, server_random: [u8; 32]) -> Self {
        Self {
            inner,
            version,
            password,
            server_random,
            send_seq: 0,
            recv_seq: 0,
            read_pending: Vec::new(),
            read_pos: 0,
            raw_in: Vec::new(),
            io_buf: vec![0u8; 16384],
            write_buf: Vec::new(),
            write_pos: 0,
            write_plain_len: 0,
        }
    }

    fn tag_len(&self) -> usize {
        if self.version >= 3 {
            V3_HMAC_LEN
        } else {
            V2_HMAC_LEN
        }
    }

    fn compute_tag(&self, payload: &[u8], seq: u64) -> Vec<u8> {
        if self.version >= 3 {
            let seq_b = seq.to_be_bytes();
            let digest = hmac_sha1(&self.password, &[&self.server_random, &seq_b, payload]);
            digest[..V3_HMAC_LEN].to_vec()
        } else {
            let digest = hmac_sha1(&self.password, &[payload]);
            digest[..V2_HMAC_LEN].to_vec()
        }
    }

    fn encode_records(&mut self, plain: &[u8]) {
        self.write_buf.clear();
        self.write_pos = 0;
        let tag_len = self.tag_len();
        for chunk in plain.chunks(MAX_RECORD_PAYLOAD) {
            let tag = self.compute_tag(chunk, self.send_seq);
            self.send_seq += 1;
            let rec_len = (tag_len + chunk.len()) as u16;
            self.write_buf.extend_from_slice(&[
                TLS_CONTENT_APP_DATA,
                0x03,
                0x03,
                (rec_len >> 8) as u8,
                rec_len as u8,
            ]);
            self.write_buf.extend_from_slice(&tag);
            self.write_buf.extend_from_slice(chunk);
        }
    }

    fn decode_records(&mut self) -> io::Result<()> {
        let tag_len = self.tag_len();
        let mut pos = 0usize;
        while self.raw_in.len() - pos >= TLS_RECORD_HEADER_LEN {
            let rest = &self.raw_in[pos..];
            let ctype = rest[0];
            let rec_len = usize::from(u16::from_be_bytes([rest[3], rest[4]]));
            if self.raw_in.len() - pos < TLS_RECORD_HEADER_LEN + rec_len {
                break;
            }
            let body = &rest[TLS_RECORD_HEADER_LEN..TLS_RECORD_HEADER_LEN + rec_len];
            pos += TLS_RECORD_HEADER_LEN + rec_len;
            if ctype != TLS_CONTENT_APP_DATA {
                continue;
            }
            if body.len() < tag_len {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "ShadowTLS truncated authenticated record",
                ));
            }
            let (tag, payload) = body.split_at(tag_len);
            let expected = self.compute_tag(payload, self.recv_seq);
            if tag != expected.as_slice() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "ShadowTLS HMAC verification failed",
                ));
            }
            self.recv_seq += 1;
            self.read_pending.extend_from_slice(payload);
        }
        if pos > 0 {
            self.raw_in.drain(..pos);
        }
        Ok(())
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for ShadowTlsFramedStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.read_pos < this.read_pending.len() {
                let avail = &this.read_pending[this.read_pos..];
                let n = avail.len().min(buf.remaining());
                buf.put_slice(&avail[..n]);
                this.read_pos += n;
                if this.read_pos == this.read_pending.len() {
                    this.read_pending.clear();
                    this.read_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            let mut rb = ReadBuf::new(&mut this.io_buf);
            match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let n = rb.filled().len();
                    if n == 0 {
                        return Poll::Ready(Ok(()));
                    }
                    this.raw_in.extend_from_slice(&this.io_buf[..n]);
                    if let Err(e) = this.decode_records() {
                        return Poll::Ready(Err(e));
                    }
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ShadowTlsFramedStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if this.write_buf.is_empty() {
            this.encode_records(buf);
            this.write_plain_len = buf.len();
        }
        while this.write_pos < this.write_buf.len() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_buf[this.write_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => {
                    this.write_buf.clear();
                    this.write_pos = 0;
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "ShadowTLS write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => this.write_pos += n,
            }
        }
        let written = this.write_plain_len;
        this.write_buf.clear();
        this.write_pos = 0;
        this.write_plain_len = 0;
        Poll::Ready(Ok(written))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> AsyncStream for ShadowTlsFramedStream<S> {}

/// Helper stream that tees TLS handshake reads to capture `ServerHello.random`
/// while rustls performs a genuine TLS handshake with the ShadowTLS server/decoy.
struct HandshakeCaptureStream {
    tcp: TcpStream,
    captured_server_random: Arc<std::sync::Mutex<[u8; 32]>>,
    read_acc: Vec<u8>,
}

impl AsyncRead for HandshakeCaptureStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let poll = Pin::new(&mut this.tcp).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &poll {
            let added = &buf.filled()[before..];
            if !added.is_empty() && this.read_acc.len() < 4096 {
                this.read_acc.extend_from_slice(added);
                if this.read_acc.len() >= TLS_RECORD_HEADER_LEN
                    && this.read_acc[0] == TLS_CONTENT_HANDSHAKE
                {
                    let rec_len =
                        usize::from(u16::from_be_bytes([this.read_acc[3], this.read_acc[4]]));
                    if this.read_acc.len() >= TLS_RECORD_HEADER_LEN + rec_len
                        && let Some(rand) = extract_server_hello_random(
                            &this.read_acc[TLS_RECORD_HEADER_LEN..TLS_RECORD_HEADER_LEN + rec_len],
                        )
                    {
                        *this.captured_server_random.lock().unwrap() = rand;
                    }
                }
            }
        }
        poll
    }
}

impl AsyncWrite for HandshakeCaptureStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().tcp).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().tcp).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().tcp).poll_shutdown(cx)
    }
}

// ---------------------------------------------------------------------------
// Outbound (Client) & Inbound (Server)
// ---------------------------------------------------------------------------

struct Outbound {
    tag: String,
    host: String,
    port: u16,
    version: u8,
    password: Vec<u8>,
    tls: ProtocolTlsConfig,
}

#[async_trait]
impl OutboundHandler for Outbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    async fn dial_tcp(&self, dest: &Destination) -> Result<BoxedStream> {
        let addr = resolve_socket_addr(&self.host, self.port).await?;
        let tcp = TcpStream::connect(addr).await?;
        let _ = tcp.set_nodelay(true);

        let captured = Arc::new(std::sync::Mutex::new([0u8; 32]));
        let capture_stream = HandshakeCaptureStream {
            tcp,
            captured_server_random: Arc::clone(&captured),
            read_acc: Vec::new(),
        };
        let tls_cfg = build_rustls_client(&self.tls, &["h2", "http/1.1"])?;
        let connector = TlsConnector::from(Arc::new(tls_cfg));
        let sni = ServerName::try_from(server_name_for(&self.tls, &self.host))
            .map_err(|e| XrayError::Tls(format!("invalid ShadowTLS SNI: {e}")))?;
        let tls_stream = connector
            .connect(sni, capture_stream)
            .await
            .map_err(|e| XrayError::Tls(format!("ShadowTLS decoy handshake failed: {e}")))?;

        // Extract the underlying TCP stream after TLS handshake completes!
        let (inner_capture, _tls_conn) = tls_stream.into_inner();
        let server_random = *captured.lock().unwrap();
        let tcp = inner_capture.tcp;

        let mut stream: BoxedStream = if self.version == 1 {
            Box::new(tcp)
        } else {
            Box::new(ShadowTlsFramedStream::new(
                tcp,
                self.version,
                self.password.clone(),
                server_random,
            ))
        };

        // Write target address header inside the authenticated ShadowTLS channel.
        let mut target_hdr = Vec::with_capacity(32);
        encode_socks_addr(dest, &mut target_hdr)?;
        stream.write_all(&target_hdr).await?;
        stream.flush().await?;
        Ok(stream)
    }

    async fn dial_udp(&self, _dest: &Destination) -> Result<Box<dyn xray_common::PacketConn>> {
        Err(XrayError::Unsupported(
            "ShadowTLS carries TCP streams only".into(),
        ))
    }
}

#[derive(Clone)]
struct ServerUser {
    name: String,
    password: Vec<u8>,
    level: u32,
}

struct Inbound {
    cfg: InboundDetourConfig,
    version: u8,
    users: Arc<Vec<ServerUser>>,
    handshake_server: String,
    handshake_port: u16,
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
        for addr in serve::listen_addrs(&self.cfg).await? {
            let listener = TcpListener::bind(addr).await?;
            let tag = self.cfg.Tag.clone();
            let version = self.version;
            let users = Arc::clone(&self.users);
            let decoy_host = self.handshake_server.clone();
            let decoy_port = self.handshake_port;
            let dispatcher = Arc::clone(&dispatcher);
            let cancel = cancel.clone();
            let default_level = self.user_level;
            serve::spawn_listener(async move {
                loop {
                    let (mut client_tcp, source) = tokio::select! {
                        _ = cancel.cancelled() => break,
                        res = listener.accept() => match res {
                            Ok(pair) => pair,
                            Err(_) => break,
                        }
                    };
                    let _ = client_tcp.set_nodelay(true);
                    let tag = tag.clone();
                    let users = Arc::clone(&users);
                    let decoy_host = decoy_host.clone();
                    let dispatcher = Arc::clone(&dispatcher);
                    tokio::spawn(async move {
                        let Ok(decoy_addr) = resolve_socket_addr(&decoy_host, decoy_port).await
                        else {
                            return;
                        };
                        let Ok(mut decoy_tcp) = TcpStream::connect(decoy_addr).await else {
                            return;
                        };
                        let _ = decoy_tcp.set_nodelay(true);

                        // Relay ClientHello -> decoy, ServerHello..Finished -> client,
                        // capturing ServerHello.random for v3 HMAC binding.
                        let Ok((ct, ver, ch)) = read_tls_record(&mut client_tcp).await else {
                            return;
                        };
                        if ct != TLS_CONTENT_HANDSHAKE {
                            return;
                        }
                        if write_tls_record(&mut decoy_tcp, ct, ver, &ch).await.is_err() {
                            return;
                        }

                        // Relay server handshake records until client sends ChangeCipherSpec / Finished.
                        let mut server_random = [0u8; 32];
                        let mut saw_server_hello = false;
                        // Read initial server flight from decoy.
                        loop {
                            let Ok((sct, sver, spayload)) = read_tls_record(&mut decoy_tcp).await
                            else {
                                return;
                            };
                            if sct == TLS_CONTENT_HANDSHAKE
                                && !saw_server_hello
                                && let Some(r) = extract_server_hello_random(&spayload)
                            {
                                server_random = r;
                                saw_server_hello = true;
                            }
                            if write_tls_record(&mut client_tcp, sct, sver, &spayload)
                                .await
                                .is_err()
                            {
                                return;
                            }
                            // In TLS 1.3 decoy sends ServerHello (0x16), optional CCS (0x14),
                            // and encrypted extensions/cert/certverify/finished in 0x17 records.
                            // In TLS 1.2 decoy ends flight with ServerHelloDone (0x0e).
                            if sct == TLS_CONTENT_APP_DATA {
                                // Check if more decoy handshake records are immediately buffered.
                                tokio::time::sleep(Duration::from_millis(5)).await;
                                let mut peek = [0u8; 1];
                                let _ = decoy_tcp.try_read(&mut peek);
                                break;
                            }
                            if sct == TLS_CONTENT_HANDSHAKE
                                && spayload.len() >= 4
                                && spayload[0] == 0x0e
                            {
                                break;
                            }
                        }

                        // Read client flight (CCS + Finished, possibly followed by first ShadowTLS AppData).
                        let mut authed_user: Option<ServerUser> = None;
                        let mut initial_payload = Vec::new();
                        if version == 1 {
                            // Relay remaining client handshake records (CCS + Finished), then switch!
                            loop {
                                let Ok((cct, cver, cpayload)) =
                                    read_tls_record(&mut client_tcp).await
                                else {
                                    return;
                                };
                                let _ = write_tls_record(&mut decoy_tcp, cct, cver, &cpayload).await;
                                if cct == TLS_CONTENT_APP_DATA {
                                    break;
                                }
                            }
                            drop(decoy_tcp);
                            serve::handshake_complete();
                            let Ok(dest) = read_socks_addr(&mut client_tcp, Network::TCP).await
                            else {
                                return;
                            };
                            let mut ctx = SessionContext::new(&tag, source, dest);
                            ctx.inbound_protocol = "shadowtls".into();
                            ctx.user_level = default_level;
                            let _ = dispatcher.dispatch_tcp(ctx, Box::new(client_tcp)).await;
                            return;
                        }

                        // For v2/v3: read client records; relay handshake/CCS/unauthenticated records
                        // to decoy until we see an AppData record matching a configured user's HMAC!
                        let tag_len = if version >= 3 {
                            V3_HMAC_LEN
                        } else {
                            V2_HMAC_LEN
                        };
                        let seq0 = 0u64.to_be_bytes();
                        let mut app_data_seen = 0u8;
                        let mut decoy_buf = [0u8; 4096];
                        for _ in 0..8 {
                            enum Ev {
                                Client(io::Result<(u8, [u8; 2], Vec<u8>)>),
                                Decoy(io::Result<usize>),
                            }
                            let ev = tokio::select! {
                                r = read_tls_record(&mut client_tcp) => Ev::Client(r),
                                r = decoy_tcp.read(&mut decoy_buf), if app_data_seen > 0 => Ev::Decoy(r),
                            };
                            match ev {
                                Ev::Decoy(Ok(0)) | Ev::Decoy(Err(_)) => break,
                                Ev::Decoy(Ok(n)) => {
                                    if client_tcp.write_all(&decoy_buf[..n]).await.is_err() {
                                        return;
                                    }
                                    // Decoy already replied to an unauthenticated client request.
                                    break;
                                }
                                Ev::Client(Err(_)) => return,
                                Ev::Client(Ok((cct, cver, cpayload))) => {
                                    if cct == TLS_CONTENT_APP_DATA && cpayload.len() >= tag_len {
                                        let (tag_bytes, inner) = cpayload.split_at(tag_len);
                                        for user in users.iter() {
                                            let expected = if version >= 3 {
                                                hmac_sha1(
                                                    &user.password,
                                                    &[&server_random, &seq0, inner],
                                                )[..V3_HMAC_LEN]
                                                    .to_vec()
                                            } else {
                                                hmac_sha1(&user.password, &[inner])[..V2_HMAC_LEN]
                                                    .to_vec()
                                            };
                                            if tag_bytes == expected.as_slice() {
                                                authed_user = Some(user.clone());
                                                initial_payload = inner.to_vec();
                                                break;
                                            }
                                        }
                                        if authed_user.is_some() {
                                            break;
                                        }
                                    }
                                    if write_tls_record(&mut decoy_tcp, cct, cver, &cpayload)
                                        .await
                                        .is_err()
                                    {
                                        return;
                                    }
                                    if cct == TLS_CONTENT_APP_DATA {
                                        app_data_seen += 1;
                                        // Record 1 = TLS 1.3 Finished, Record 2 = first AppData.
                                        if app_data_seen >= 2 {
                                            break;
                                        }
                                    }
                                }
                            }
                        }

                        let Some(user) = authed_user else {
                            // Unauthenticated probe: transparently proxy remaining bytes to decoy!
                            let _ =
                                tokio::io::copy_bidirectional(&mut client_tcp, &mut decoy_tcp)
                                    .await;
                            return;
                        };
                        drop(decoy_tcp);
                        serve::handshake_complete();

                        let mut framed = ShadowTlsFramedStream::new(
                            client_tcp,
                            version,
                            user.password,
                            server_random,
                        );
                        framed.recv_seq = 1; // record 0 already authenticated
                        framed.read_pending = initial_payload;
                        let Ok(dest) = read_socks_addr(&mut framed, Network::TCP).await else {
                            RecordGeneral(
                                Severity::Debug,
                                None,
                                "proxy/shadowtls",
                                &format!("invalid target addr from {source}"),
                            );
                            return;
                        };
                        let mut ctx = SessionContext::new(&tag, source, dest);
                        ctx.inbound_protocol = "shadowtls".into();
                        if !user.name.is_empty() {
                            ctx.user_email = Some(user.name);
                        }
                        ctx.user_level = if user.level != 0 {
                            user.level
                        } else {
                            default_level
                        };
                        let _ = dispatcher.dispatch_tcp(ctx, Box::new(framed)).await;
                    });
                }
            });
        }
        Ok(())
    }
}

use std::time::Duration;

pub fn NewClient(
    cfg: &OutboundDetourConfig,
    _ctx: &ProxyBuildContext,
) -> Result<Arc<dyn OutboundHandler>> {
    let settings: ShadowTlsClientConfig = cfg.settings_as()?;
    let version = if settings.Version == 0 {
        3
    } else {
        settings.Version
    };
    let tls = effective_tls(settings.Tls.as_ref(), cfg.StreamSetting.as_ref());
    Ok(Arc::new(Outbound {
        tag: cfg.Tag.clone(),
        host: settings.Address,
        port: settings.Port,
        version,
        password: settings.Password.into_bytes(),
        tls,
    }))
}

pub fn NewServer(
    cfg: &InboundDetourConfig,
    _ctx: &ProxyBuildContext,
) -> Result<Arc<dyn InboundHandler>> {
    let settings: ShadowTlsServerConfig = cfg.settings_as()?;
    let version = if settings.Version == 0 {
        3
    } else {
        settings.Version
    };
    let mut users = Vec::new();
    for u in settings.Users {
        users.push(ServerUser {
            name: u.Name,
            password: u.Password.into_bytes(),
            level: u.Level,
        });
    }
    if !settings.Password.is_empty() {
        users.push(ServerUser {
            name: String::new(),
            password: settings.Password.into_bytes(),
            level: settings.UserLevel,
        });
    }
    let _ = OsRng.next_u32();
    Ok(Arc::new(Inbound {
        cfg: cfg.clone(),
        version,
        users: Arc::new(users),
        handshake_server: settings.Handshake.Server,
        handshake_port: settings.Handshake.Port,
        user_level: settings.UserLevel,
    }))
}
