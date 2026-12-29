//! Snell v1–v5 proxy protocol (inbound & outbound, TCP + UDP).
//!
//! Wire format (matching `Surge` / `mihomo` / `Rawline` Snell):
//! - Outer AEAD stream (ShadowAEAD with HKDF-SHA1 `"snell"` subkey):
//!   `[salt: 16B or 32B][enc_len(u16 BE) + 16B tag][enc_payload + 16B tag]...`
//!   Supports `chacha20-poly1305` (default), `aes-128-gcm`, and `aes-256-gcm`.
//! - Optional `obfs`: `http` (HTTP/1.1 GET/101 upgrade wrapper) or `tls` (TLS 1.2 fake record wrapper).
//! - Inner Snell request header:
//!   `[version: 0x01][cmd: 0x00=PING | 0x01=CONNECT | 0x05=CONNECT_V2 | 0x06=UDP][cid_len: u8][cid]`
//!   followed for CONNECT by `[host_len: u8][host][port: u16 BE]`.
//! - Server response: `[0x00=TUNNEL]` (or `[0x01=PONG]` / `[0x02=ERROR]`).
//! - UDP packets on `cmd=0x06`:
//!   `[cmd=0x01][host_len: u8][host][port: u16 BE][len: u16 BE][payload]`

use crate::{
    Dispatcher, InboundHandler, OutboundHandler, ProxyBuildContext, SessionContext,
    quic_common::resolve_socket_addr,
    serve,
};
use aes_gcm::{Aes128Gcm, Aes256Gcm, aead::{AeadInPlace, KeyInit}};
use bytes::Bytes;
use chacha20poly1305::ChaCha20Poly1305;
use hkdf::Hkdf;
use rand::RngCore;
use sha1::Sha1;
use std::{
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::{TcpListener, TcpStream},
};
use tokio_util::sync::CancellationToken;
use xray_common::{
    Address, AsyncStream, BoxedStream, Destination, Network, PacketConn, Result, UdpPacket,
    XrayError,
};
use xray_config::{InboundDetourConfig, OutboundDetourConfig, SnellClientConfig, SnellServerConfig};

const SNELL_PROTO_VERSION: u8 = 0x01;
const CMD_PING: u8 = 0x00;
const CMD_CONNECT: u8 = 0x01;
const CMD_CONNECT_V2: u8 = 0x05;
const CMD_UDP: u8 = 0x06;
const RSP_TUNNEL: u8 = 0x00;
const RSP_PONG: u8 = 0x01;
const MAX_CHUNK: usize = 0x3FFF;
const TAG_LEN: usize = 16;

#[derive(Debug, Clone, Copy)]
enum SnellCipherKind {
    ChaCha20Poly1305,
    Aes128Gcm,
    Aes256Gcm,
}

impl SnellCipherKind {
    fn from_name(name: &str) -> Self {
        match name.to_ascii_lowercase().as_str() {
            "aes-128-gcm" => Self::Aes128Gcm,
            "aes-256-gcm" => Self::Aes256Gcm,
            _ => Self::ChaCha20Poly1305,
        }
    }

    fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::ChaCha20Poly1305 | Self::Aes256Gcm => 32,
        }
    }

    fn derive_subkey(self, psk: &[u8], salt: &[u8]) -> Result<SnellAead> {
        let hk = Hkdf::<Sha1>::new(Some(salt), psk);
        let mut okm = vec![0u8; self.key_len()];
        hk.expand(b"snell", &mut okm)
            .map_err(|_| XrayError::Protocol("snell hkdf failed".into()))?;
        match self {
            Self::ChaCha20Poly1305 => Ok(SnellAead::ChaCha(
                ChaCha20Poly1305::new_from_slice(&okm)
                    .map_err(|_| XrayError::Protocol("snell key".into()))?,
            )),
            Self::Aes128Gcm => Ok(SnellAead::Aes128(Box::new(
                Aes128Gcm::new_from_slice(&okm)
                    .map_err(|_| XrayError::Protocol("snell key".into()))?,
            ))),
            Self::Aes256Gcm => Ok(SnellAead::Aes256(Box::new(
                Aes256Gcm::new_from_slice(&okm)
                    .map_err(|_| XrayError::Protocol("snell key".into()))?,
            ))),
        }
    }
}

enum SnellAead {
    ChaCha(ChaCha20Poly1305),
    Aes128(Box<Aes128Gcm>),
    Aes256(Box<Aes256Gcm>),
}

impl SnellAead {
    fn encrypt(&self, nonce: &[u8; 12], buf: &mut Vec<u8>) -> Result<()> {
        match self {
            Self::ChaCha(c) => c
                .encrypt_in_place(nonce.into(), b"", buf)
                .map_err(|_| XrayError::Protocol("snell encrypt failed".into())),
            Self::Aes128(c) => c
                .encrypt_in_place(nonce.into(), b"", buf)
                .map_err(|_| XrayError::Protocol("snell encrypt failed".into())),
            Self::Aes256(c) => c
                .encrypt_in_place(nonce.into(), b"", buf)
                .map_err(|_| XrayError::Protocol("snell encrypt failed".into())),
        }
    }

    fn decrypt(&self, nonce: &[u8; 12], buf: &mut Vec<u8>) -> Result<()> {
        match self {
            Self::ChaCha(c) => c
                .decrypt_in_place(nonce.into(), b"", buf)
                .map_err(|_| XrayError::Auth("snell decrypt/auth failed".into())),
            Self::Aes128(c) => c
                .decrypt_in_place(nonce.into(), b"", buf)
                .map_err(|_| XrayError::Auth("snell decrypt/auth failed".into())),
            Self::Aes256(c) => c
                .decrypt_in_place(nonce.into(), b"", buf)
                .map_err(|_| XrayError::Auth("snell decrypt/auth failed".into())),
        }
    }
}

fn inc_nonce(n: &mut [u8; 12]) {
    for b in n.iter_mut() {
        let (v, carry) = b.overflowing_add(1);
        *b = v;
        if !carry {
            break;
        }
    }
}

/// Framed Snell AEAD bidirectional stream backed by async channels for ergonomic `AsyncStream`.
struct SnellStream {
    inner: BoxedStream,
    kind: SnellCipherKind,
    psk: Vec<u8>,
    enc: Option<SnellAead>,
    dec: Option<SnellAead>,
    enc_nonce: [u8; 12],
    dec_nonce: [u8; 12],
    read_plain: Vec<u8>,
    read_pos: usize,
}

impl SnellStream {
    fn new(inner: BoxedStream, kind: SnellCipherKind, psk: String) -> Self {
        Self {
            inner,
            kind,
            psk: psk.into_bytes(),
            enc: None,
            dec: None,
            enc_nonce: [0u8; 12],
            dec_nonce: [0u8; 12],
            read_plain: Vec::new(),
            read_pos: 0,
        }
    }

    async fn write_chunk(&mut self, data: &[u8]) -> Result<()> {
        if self.enc.is_none() {
            let mut salt = vec![0u8; self.kind.key_len()];
            rand::rngs::OsRng.fill_bytes(&mut salt);
            let aead = self.kind.derive_subkey(&self.psk, &salt)?;
            self.inner.write_all(&salt).await?;
            self.enc = Some(aead);
        }
        let aead = self
            .enc
            .as_ref()
            .ok_or_else(|| XrayError::Protocol("snell encoder missing".into()))?;
        for slice in data.chunks(MAX_CHUNK) {
            let mut len_buf = (slice.len() as u16).to_be_bytes().to_vec();
            aead.encrypt(&self.enc_nonce, &mut len_buf)?;
            inc_nonce(&mut self.enc_nonce);

            let mut body = slice.to_vec();
            aead.encrypt(&self.enc_nonce, &mut body)?;
            inc_nonce(&mut self.enc_nonce);

            self.inner.write_all(&len_buf).await?;
            self.inner.write_all(&body).await?;
        }
        Ok(())
    }

    async fn read_next_chunk(&mut self) -> Result<usize> {
        if self.dec.is_none() {
            let mut salt = vec![0u8; self.kind.key_len()];
            self.inner.read_exact(&mut salt).await?;
            let aead = self.kind.derive_subkey(&self.psk, &salt)?;
            self.dec = Some(aead);
        }
        let aead = self
            .dec
            .as_ref()
            .ok_or_else(|| XrayError::Protocol("snell decoder missing".into()))?;
        let mut len_enc = vec![0u8; 2 + TAG_LEN];
        match self.inner.read_exact(&mut len_enc).await {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(0),
            Err(e) => return Err(e.into()),
        }
        aead.decrypt(&self.dec_nonce, &mut len_enc)?;
        inc_nonce(&mut self.dec_nonce);
        let len = u16::from_be_bytes([len_enc[0], len_enc[1]]) as usize;
        if len > MAX_CHUNK {
            return Err(XrayError::Protocol("snell chunk length exceeded".into()));
        }
        let mut body = vec![0u8; len + TAG_LEN];
        self.inner.read_exact(&mut body).await?;
        aead.decrypt(&self.dec_nonce, &mut body)?;
        inc_nonce(&mut self.dec_nonce);
        self.read_plain = body;
        self.read_pos = 0;
        Ok(self.read_plain.len())
    }

    async fn read_exact_plain(&mut self, out: &mut [u8]) -> Result<()> {
        let mut filled = 0;
        while filled < out.len() {
            if self.read_pos >= self.read_plain.len() {
                let n = self.read_next_chunk().await?;
                if n == 0 {
                    return Err(XrayError::Protocol("snell unexpected EOF".into()));
                }
            }
            let avail = (self.read_plain.len() - self.read_pos).min(out.len() - filled);
            out[filled..filled + avail]
                .copy_from_slice(&self.read_plain[self.read_pos..self.read_pos + avail]);
            self.read_pos += avail;
            filled += avail;
        }
        Ok(())
    }

    fn into_boxed_stream(self) -> BoxedStream {
        let (mut local, remote) = tokio::io::duplex(64 * 1024);
        let mut snell = self;
        tokio::spawn(async move {
            let (mut l_read, mut l_write) = tokio::io::split(&mut local);
            if snell.read_pos < snell.read_plain.len()
                && l_write.write_all(&snell.read_plain[snell.read_pos..]).await.is_err()
            {
                return;
            }
            snell.read_plain.clear();
            snell.read_pos = 0;
            let mut up_buf = vec![0u8; 8192];
            loop {
                tokio::select! {
                    n = l_read.read(&mut up_buf) => {
                        match n {
                            Ok(0) | Err(_) => {
                                let _ = snell.inner.shutdown().await;
                                break;
                            }
                            Ok(n) => {
                                if snell.write_chunk(&up_buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                    r = snell.read_next_chunk() => {
                        match r {
                            Ok(0) | Err(_) => {
                                let _ = l_write.shutdown().await;
                                break;
                            }
                            Ok(_) => {
                                if l_write.write_all(&snell.read_plain).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        });
        Box::new(DuplexAsyncStream(remote))
    }
}

struct DuplexAsyncStream(tokio::io::DuplexStream);
impl AsyncRead for DuplexAsyncStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}
impl AsyncWrite for DuplexAsyncStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}
impl AsyncStream for DuplexAsyncStream {}

async fn client_obfs_handshake(stream: &mut BoxedStream, obfs: &str, host: &str) -> Result<()> {
    match obfs.to_ascii_lowercase().as_str() {
        "http" => {
            let host_hdr = if host.is_empty() { "www.bing.com" } else { host };
            let req = format!(
                "GET / HTTP/1.1\r\nHost: {host_hdr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"
            );
            stream.write_all(req.as_bytes()).await?;
            let mut hdr = Vec::with_capacity(256);
            let mut b = [0u8; 1];
            while !hdr.ends_with(b"\r\n\r\n") && hdr.len() < 4096 {
                stream.read_exact(&mut b).await?;
                hdr.push(b[0]);
            }
            Ok(())
        }
        "tls" => {
            // Simple-obfs TLS ClientHello / ServerHello framing prelude.
            let mut client_hello = vec![0x16, 0x03, 0x01, 0x00, 0x05, 0x01, 0x00, 0x00, 0x01, 0x00];
            let sni = if host.is_empty() { "www.bing.com" } else { host };
            let sni_b = sni.as_bytes();
            client_hello.extend_from_slice(&(sni_b.len() as u16).to_be_bytes());
            client_hello.extend_from_slice(sni_b);
            let payload_len = (client_hello.len() - 5) as u16;
            client_hello[3..5].copy_from_slice(&payload_len.to_be_bytes());
            stream.write_all(&client_hello).await?;
            let mut rsp = [0u8; 5];
            stream.read_exact(&mut rsp).await?;
            let rlen = u16::from_be_bytes([rsp[3], rsp[4]]) as usize;
            let mut skip = vec![0u8; rlen];
            stream.read_exact(&mut skip).await?;
            Ok(())
        }
        _ => Ok(()),
    }
}

async fn server_obfs_handshake(stream: &mut BoxedStream, obfs: &str) -> Result<()> {
    match obfs.to_ascii_lowercase().as_str() {
        "http" => {
            let mut hdr = Vec::with_capacity(256);
            let mut b = [0u8; 1];
            while !hdr.ends_with(b"\r\n\r\n") && hdr.len() < 4096 {
                stream.read_exact(&mut b).await?;
                hdr.push(b[0]);
            }
            stream
                .write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
                .await?;
            Ok(())
        }
        "tls" => {
            let mut hdr = [0u8; 5];
            stream.read_exact(&mut hdr).await?;
            let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
            let mut skip = vec![0u8; len];
            stream.read_exact(&mut skip).await?;
            stream
                .write_all(&[0x16, 0x03, 0x03, 0x00, 0x04, 0x02, 0x00, 0x00, 0x00])
                .await?;
            Ok(())
        }
        _ => Ok(()),
    }
}

fn encode_snell_host(dest: &Destination, out: &mut Vec<u8>) -> Result<()> {
    let host = match &dest.Address {
        Address::Domain(d) => d.clone(),
        Address::IPv4(v4) => v4.to_string(),
        Address::IPv6(v6) => v6.to_string(),
    };
    let b = host.as_bytes();
    if b.len() > u8::MAX as usize {
        return Err(XrayError::Protocol("snell host too long".into()));
    }
    out.push(b.len() as u8);
    out.extend_from_slice(b);
    out.extend_from_slice(&dest.Port.to_be_bytes());
    Ok(())
}

async fn read_snell_host(snell: &mut SnellStream, network: Network) -> Result<Destination> {
    let mut hlen = [0u8; 1];
    snell.read_exact_plain(&mut hlen).await?;
    let mut host = vec![0u8; hlen[0] as usize];
    snell.read_exact_plain(&mut host).await?;
    let mut port = [0u8; 2];
    snell.read_exact_plain(&mut port).await?;
    let host_s = String::from_utf8(host).map_err(|_| XrayError::Protocol("snell host utf8".into()))?;
    let addr = match host_s.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => Address::IPv4(v4),
        Ok(IpAddr::V6(v6)) => Address::IPv6(v6),
        Err(_) => Address::Domain(host_s),
    };
    Ok(Destination {
        Network: network,
        Address: addr,
        Port: u16::from_be_bytes(port),
    })
}

struct SnellUdpConn {
    stream: tokio::sync::Mutex<SnellStream>,
}

#[async_trait::async_trait]
impl PacketConn for SnellUdpConn {
    async fn read_packet(&mut self) -> Result<UdpPacket> {
        let s = self.stream.get_mut();
        let mut cmd = [0u8; 1];
        s.read_exact_plain(&mut cmd).await?;
        let destination = read_snell_host(s, Network::UDP).await?;
        let mut len_b = [0u8; 2];
        s.read_exact_plain(&mut len_b).await?;
        let len = u16::from_be_bytes(len_b) as usize;
        let mut payload = vec![0u8; len];
        s.read_exact_plain(&mut payload).await?;
        Ok(UdpPacket {
            payload: Bytes::from(payload),
            source: None,
            destination,
        })
    }

    async fn write_packet(&mut self, packet: UdpPacket) -> Result<()> {
        let s = self.stream.get_mut();
        let mut frame = Vec::with_capacity(64 + packet.payload.len());
        frame.push(0x01);
        encode_snell_host(&packet.destination, &mut frame)?;
        frame.extend_from_slice(&(packet.payload.len() as u16).to_be_bytes());
        frame.extend_from_slice(&packet.payload);
        s.write_chunk(&frame).await
    }

    async fn close(&mut self) -> Result<()> {
        let _ = self.stream.get_mut().inner.shutdown().await;
        Ok(())
    }
}

pub struct SnellOutbound {
    tag: String,
    cfg: SnellClientConfig,
    cipher: SnellCipherKind,
}

impl SnellOutbound {
    async fn connect_snell(&self) -> Result<SnellStream> {
        let addr = resolve_socket_addr(&self.cfg.Address, self.cfg.Port).await?;
        let tcp = TcpStream::connect(addr).await?;
        let _ = tcp.set_nodelay(true);
        let mut raw: BoxedStream = Box::new(tcp);
        client_obfs_handshake(&mut raw, &self.cfg.Obfs, &self.cfg.ObfsHost).await?;
        Ok(SnellStream::new(raw, self.cipher, self.cfg.PSK.clone()))
    }
}

#[async_trait::async_trait]
impl OutboundHandler for SnellOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    async fn dial_tcp(&self, dest: &Destination) -> Result<BoxedStream> {
        let mut snell = self.connect_snell().await?;
        let mut req = Vec::with_capacity(64);
        req.push(SNELL_PROTO_VERSION);
        req.push(if self.cfg.Version >= 2 { CMD_CONNECT_V2 } else { CMD_CONNECT });
        req.push(0); // empty client_id
        encode_snell_host(dest, &mut req)?;
        snell.write_chunk(&req).await?;

        let mut rsp = [0u8; 1];
        snell.read_exact_plain(&mut rsp).await?;
        if rsp[0] != RSP_TUNNEL {
            return Err(XrayError::Protocol(format!("snell unexpected response {}", rsp[0])));
        }
        Ok(snell.into_boxed_stream())
    }

    async fn dial_udp(&self, _dest: &Destination) -> Result<Box<dyn PacketConn>> {
        let mut snell = self.connect_snell().await?;
        let req = [SNELL_PROTO_VERSION, CMD_UDP, 0];
        snell.write_chunk(&req).await?;
        let mut rsp = [0u8; 1];
        snell.read_exact_plain(&mut rsp).await?;
        if rsp[0] != RSP_TUNNEL {
            return Err(XrayError::Protocol(format!("snell udp response {}", rsp[0])));
        }
        Ok(Box::new(SnellUdpConn {
            stream: tokio::sync::Mutex::new(snell),
        }))
    }
}

pub struct SnellInbound {
    inbound: InboundDetourConfig,
    cfg: SnellServerConfig,
    cipher: SnellCipherKind,
}

#[async_trait::async_trait]
impl InboundHandler for SnellInbound {
    fn tag(&self) -> &str {
        &self.inbound.Tag
    }

    async fn start(
        &self,
        dispatcher: Arc<dyn Dispatcher>,
        cancel: CancellationToken,
    ) -> Result<()> {
        for addr in serve::listen_addrs(&self.inbound).await? {
            let listener = TcpListener::bind(addr).await?;
            let tag = self.inbound.Tag.clone();
            let cfg = self.cfg.clone();
            let cipher = self.cipher;
            let dispatcher = dispatcher.clone();
            let cancel = cancel.clone();
            serve::spawn_listener(async move {
                loop {
                    tokio::select! {
                        _ = cancel.cancelled() => break,
                        accepted = listener.accept() => {
                            let Ok((tcp, peer)) = accepted else { break };
                            let _ = tcp.set_nodelay(true);
                            let dispatcher = dispatcher.clone();
                            let tag = tag.clone();
                            let cfg = cfg.clone();
                            tokio::spawn(async move {
                                let _ = handle_snell_client(Box::new(tcp), peer, tag, cfg, cipher, dispatcher).await;
                            });
                        }
                    }
                }
            });
        }
        Ok(())
    }
}

async fn handle_snell_client(
    mut raw: BoxedStream,
    peer: SocketAddr,
    tag: String,
    cfg: SnellServerConfig,
    cipher: SnellCipherKind,
    dispatcher: Arc<dyn Dispatcher>,
) -> Result<()> {
    server_obfs_handshake(&mut raw, &cfg.Obfs).await?;
    let mut snell = SnellStream::new(raw, cipher, cfg.PSK.clone());

    let mut hdr = [0u8; 3];
    snell.read_exact_plain(&mut hdr).await?;
    if hdr[0] != SNELL_PROTO_VERSION {
        return Err(XrayError::Protocol("snell bad version".into()));
    }
    let cid_len = hdr[2] as usize;
    if cid_len > 0 {
        let mut cid = vec![0u8; cid_len];
        snell.read_exact_plain(&mut cid).await?;
    }
    match hdr[1] {
        CMD_PING => {
            snell.write_chunk(&[RSP_PONG]).await?;
            Ok(())
        }
        CMD_CONNECT | CMD_CONNECT_V2 => {
            let dest = read_snell_host(&mut snell, Network::TCP).await?;
            snell.write_chunk(&[RSP_TUNNEL]).await?;
            let ctx = SessionContext::new(tag, peer, dest);
            dispatcher
                .dispatch_tcp(ctx, snell.into_boxed_stream())
                .await
        }
        CMD_UDP => {
            snell.write_chunk(&[RSP_TUNNEL]).await?;
            let dummy_dest = Destination {
                Network: Network::UDP,
                Address: Address::IPv4(Ipv4Addr::UNSPECIFIED),
                Port: 0,
            };
            let ctx = SessionContext::new(tag, peer, dummy_dest);
            dispatcher
                .dispatch_udp(
                    ctx,
                    Box::new(SnellUdpConn {
                        stream: tokio::sync::Mutex::new(snell),
                    }),
                )
                .await
        }
        other => Err(XrayError::Protocol(format!("snell unknown cmd {other}"))),
    }
}

pub fn NewClient(
    cfg: &OutboundDetourConfig,
    _ctx: &ProxyBuildContext,
) -> Result<Arc<dyn OutboundHandler>> {
    let settings: SnellClientConfig = cfg.settings_as()?;
    let cipher = SnellCipherKind::from_name(&settings.Cipher);
    Ok(Arc::new(SnellOutbound {
        tag: cfg.Tag.clone(),
        cfg: settings,
        cipher,
    }))
}

pub fn NewServer(
    cfg: &InboundDetourConfig,
    _ctx: &ProxyBuildContext,
) -> Result<Arc<dyn InboundHandler>> {
    let settings: SnellServerConfig = cfg.settings_as()?;
    let cipher = SnellCipherKind::from_name(&settings.Cipher);
    Ok(Arc::new(SnellInbound {
        inbound: cfg.clone(),
        cfg: settings,
        cipher,
    }))
}
