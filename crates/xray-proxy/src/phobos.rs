//! Phobos SOCKS5-over-obfuscated-TCP inbound and outbound handler.
//!
//! Wire-compatible with `Ground-Zerro/Phobos` and Rawline's `phobos` protocol:
//! continuous reflected-CRC8 keystream per direction wrapped in optional
//! `stun` (STUN Data Indication with 4-byte padding), `media` (2-byte length +
//! 12-byte RTP header), or `tls` (`0x17 0x03 0x03` record) framing, carrying
//! standard SOCKS5 TCP CONNECT.

use crate::wireguard::obfs::{
    CRC8_TABLE, MAX_KEY_LENGTH, Masking, MediaConfig, RTP_HEADER, RtpState, STUN_ATTR_DATA,
    STUN_COOKIE, STUN_DATA_HEADER, STUN_DATA_INDICATION, STUN_HEADER,
};
use crate::{Dispatcher, InboundHandler, OutboundHandler, ProxyBuildContext, SessionContext, serve};
use async_trait::async_trait;
use rand::RngCore;
use rand::rngs::OsRng;
use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio_util::sync::CancellationToken;
use xray_common::{
    Address, BoxedStream, Destination, Network, Result, XrayError,
    log::{RecordGeneral, Severity},
};
use xray_config::{
    InboundDetourConfig, OutboundDetourConfig, PasswordAccount, PhobosClientConfig,
    PhobosServerConfig,
};

const PHOBOS_FRAME_PAYLOAD: usize = 1024;
const PHOBOS_FRAME_MAX: usize = 2048;
const TLS_RECORD_HEADER: usize = 5;
const RTP_TCP_HEADER: usize = 2 + RTP_HEADER;

const SOCKS5_VER: u8 = 0x05;
const SOCKS5_AUTH_NONE: u8 = 0x00;
const SOCKS5_AUTH_USERPASS: u8 = 0x02;
const SOCKS5_CMD_CONNECT: u8 = 0x01;

struct StreamCipher {
    key: Vec<u8>,
    crc: u8,
    ki: usize,
}

impl StreamCipher {
    fn new(key: &[u8]) -> Self {
        let len_b = key.len() as u8;
        let adjusted = key.iter().map(|b| b.wrapping_add(len_b)).collect();
        Self {
            key: adjusted,
            crc: 0,
            ki: 0,
        }
    }

    fn apply(&mut self, buf: &mut [u8]) {
        for byte in buf.iter_mut() {
            self.crc = CRC8_TABLE[usize::from(self.crc ^ self.key[self.ki])];
            *byte ^= self.crc;
            self.ki += 1;
            if self.ki == self.key.len() {
                self.ki = 0;
            }
        }
    }
}

#[derive(Clone)]
struct PhobosParams {
    key: Vec<u8>,
    masking: Masking,
    media: MediaConfig,
}

impl PhobosParams {
    fn new(key_str: &str, masking_str: &str, pt: Option<u8>, ssrc: Option<u32>, clock: Option<u16>) -> Result<Self> {
        if key_str.is_empty() {
            return Err(XrayError::Config("Phobos: key required".into()));
        }
        let masking = Masking::parse(masking_str, true)?;
        let media = MediaConfig::new(pt.unwrap_or(0), ssrc.unwrap_or(0), clock.unwrap_or(0))?;
        let mut key = key_str.as_bytes().to_vec();
        if key.len() > MAX_KEY_LENGTH {
            key.truncate(MAX_KEY_LENGTH);
        }
        Ok(Self { key, masking, media })
    }
}

/// Async stream applying Phobos CRC8 stream cipher and STUN/MEDIA/TLS framing.
pub(crate) struct PhobosStream<S> {
    inner: S,
    params: PhobosParams,
    up: StreamCipher,
    down: StreamCipher,
    rtp: RtpState,
    // Read state
    pending: Vec<u8>,
    pending_pos: usize,
    acc: Vec<u8>,
    read_buf: Vec<u8>,
    // Write state
    write_buf: Vec<u8>,
    write_pos: usize,
    pending_plain_len: usize,
}

impl<S> PhobosStream<S> {
    fn new(inner: S, params: PhobosParams) -> Self {
        let up = StreamCipher::new(&params.key);
        let down = StreamCipher::new(&params.key);
        Self {
            inner,
            params,
            up,
            down,
            rtp: RtpState::default(),
            pending: Vec::new(),
            pending_pos: 0,
            acc: Vec::new(),
            read_buf: vec![0u8; 16384],
            write_buf: Vec::new(),
            write_pos: 0,
            pending_plain_len: 0,
        }
    }

    fn encode_frames(&mut self, plain: &[u8]) {
        self.write_buf.clear();
        self.write_pos = 0;
        let mut encrypted = plain.to_vec();
        self.up.apply(&mut encrypted);
        if self.params.masking == Masking::None {
            self.write_buf = encrypted;
            return;
        }
        for chunk in encrypted.chunks(PHOBOS_FRAME_PAYLOAD) {
            let n = chunk.len();
            match self.params.masking {
                Masking::Stun => {
                    let pad = (4 - (n & 3)) & 3;
                    let mut hdr = [0u8; STUN_DATA_HEADER];
                    hdr[0..2].copy_from_slice(&STUN_DATA_INDICATION.to_be_bytes());
                    hdr[2..4].copy_from_slice(&((4 + n + pad) as u16).to_be_bytes());
                    hdr[4..8].copy_from_slice(&STUN_COOKIE);
                    OsRng.fill_bytes(&mut hdr[8..20]);
                    hdr[20..22].copy_from_slice(&STUN_ATTR_DATA.to_be_bytes());
                    hdr[22..24].copy_from_slice(&(n as u16).to_be_bytes());
                    self.write_buf.extend_from_slice(&hdr);
                    self.write_buf.extend_from_slice(chunk);
                    self.write_buf.resize(self.write_buf.len() + pad, 0);
                }
                Masking::Tls => {
                    self.write_buf.extend_from_slice(&[
                        0x17,
                        0x03,
                        0x03,
                        (n >> 8) as u8,
                        n as u8,
                    ]);
                    self.write_buf.extend_from_slice(chunk);
                }
                Masking::Media => {
                    let mut hdr = [0u8; RTP_TCP_HEADER];
                    hdr[0..2].copy_from_slice(&((RTP_HEADER + n) as u16).to_be_bytes());
                    self.rtp.write_header(self.params.media, &mut hdr[2..]);
                    self.write_buf.extend_from_slice(&hdr);
                    self.write_buf.extend_from_slice(chunk);
                }
                Masking::None => unreachable!(),
            }
        }
    }

    fn unframe(&mut self, incoming: &[u8]) -> io::Result<()> {
        self.acc.extend_from_slice(incoming);
        let mut pos = 0usize;
        let bad = || io::Error::new(io::ErrorKind::InvalidData, "Phobos: unexpected frame");
        loop {
            let rest = &self.acc[pos..];
            let (header, size) = match self.params.masking {
                Masking::Stun => {
                    if rest.len() < STUN_DATA_HEADER {
                        break;
                    }
                    if rest[4..8] != STUN_COOKIE
                        || u16::from_be_bytes([rest[0], rest[1]]) != STUN_DATA_INDICATION
                        || u16::from_be_bytes([rest[20], rest[21]]) != STUN_ATTR_DATA
                    {
                        return Err(bad());
                    }
                    let total = STUN_HEADER + usize::from(u16::from_be_bytes([rest[2], rest[3]]));
                    if !(STUN_DATA_HEADER..=PHOBOS_FRAME_MAX).contains(&total) {
                        return Err(bad());
                    }
                    if rest.len() < total {
                        break;
                    }
                    let size = usize::from(u16::from_be_bytes([rest[22], rest[23]]));
                    if STUN_DATA_HEADER + size > total {
                        return Err(bad());
                    }
                    self.pending
                        .extend_from_slice(&rest[STUN_DATA_HEADER..STUN_DATA_HEADER + size]);
                    pos += total;
                    continue;
                }
                Masking::Tls => {
                    if rest.len() < TLS_RECORD_HEADER {
                        break;
                    }
                    if rest[0] != 0x17 || rest[1] != 0x03 || rest[2] != 0x03 {
                        return Err(bad());
                    }
                    let size = usize::from(u16::from_be_bytes([rest[3], rest[4]]));
                    if !(1..=PHOBOS_FRAME_MAX).contains(&size) {
                        return Err(bad());
                    }
                    (TLS_RECORD_HEADER, size)
                }
                Masking::Media => {
                    if rest.len() < 2 {
                        break;
                    }
                    let length = usize::from(u16::from_be_bytes([rest[0], rest[1]]));
                    if !(RTP_HEADER..=PHOBOS_FRAME_MAX).contains(&length) {
                        return Err(bad());
                    }
                    if rest.len() >= 4
                        && ((rest[2] & 0xC0) != 0x80
                            || (self.params.media.pt != 0
                                && (rest[3] & 0x7F) != self.params.media.pt))
                    {
                        return Err(bad());
                    }
                    (RTP_TCP_HEADER, length - RTP_HEADER)
                }
                Masking::None => unreachable!(),
            };
            if rest.len() < header + size {
                break;
            }
            self.pending
                .extend_from_slice(&rest[header..header + size]);
            pos += header + size;
        }
        if pos > 0 {
            self.acc.drain(..pos);
        }
        Ok(())
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PhobosStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.pending_pos < this.pending.len() {
                let avail = &this.pending[this.pending_pos..];
                let n = avail.len().min(buf.remaining());
                buf.put_slice(&avail[..n]);
                this.pending_pos += n;
                if this.pending_pos == this.pending.len() {
                    this.pending.clear();
                    this.pending_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            this.pending.clear();
            this.pending_pos = 0;

            let mut read_buf = ReadBuf::new(&mut this.read_buf);
            match Pin::new(&mut this.inner).poll_read(cx, &mut read_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let n = read_buf.filled().len();
                    if n == 0 {
                        return Poll::Ready(Ok(()));
                    }
                    let start = this.pending.len();
                    if this.params.masking == Masking::None {
                        this.pending.extend_from_slice(&this.read_buf[..n]);
                    } else {
                        let slice = this.read_buf[..n].to_vec();
                        if let Err(e) = this.unframe(&slice) {
                            return Poll::Ready(Err(e));
                        }
                    }
                    if this.pending.len() > start {
                        this.down.apply(&mut this.pending[start..]);
                    }
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PhobosStream<S> {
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
            this.encode_frames(buf);
            this.pending_plain_len = buf.len();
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
                    this.write_buf.clear();
                    this.write_pos = 0;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "Phobos underlying write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => this.write_pos += n,
            }
        }
        let written = this.pending_plain_len;
        this.write_buf.clear();
        this.write_pos = 0;
        this.pending_plain_len = 0;
        Poll::Ready(Ok(written))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        while this.write_pos < this.write_buf.len() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_buf[this.write_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "Phobos underlying flush zero",
                    )));
                }
                Poll::Ready(Ok(n)) => this.write_pos += n,
            }
        }
        this.write_buf.clear();
        this.write_pos = 0;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> xray_common::AsyncStream
    for PhobosStream<S>
{
}

async fn socks5_client_connect(
    stream: &mut BoxedStream,
    dest: &Destination,
    username: &str,
    password: &str,
) -> Result<()> {
    let use_auth = !username.is_empty() || !password.is_empty();
    if use_auth {
        stream
            .write_all(&[SOCKS5_VER, 2, SOCKS5_AUTH_NONE, SOCKS5_AUTH_USERPASS])
            .await?;
    } else {
        stream.write_all(&[SOCKS5_VER, 1, SOCKS5_AUTH_NONE]).await?;
    }
    let mut method_reply = [0u8; 2];
    stream.read_exact(&mut method_reply).await?;
    if method_reply[0] != SOCKS5_VER {
        return Err(XrayError::Protocol("Phobos: invalid SOCKS5 version".into()));
    }
    match method_reply[1] {
        SOCKS5_AUTH_NONE => {}
        SOCKS5_AUTH_USERPASS if use_auth => {
            let u = username.as_bytes();
            let p = password.as_bytes();
            if u.len() > 255 || p.len() > 255 {
                return Err(XrayError::Config("Phobos: SOCKS5 credentials too long".into()));
            }
            let mut req = Vec::with_capacity(3 + u.len() + p.len());
            req.push(0x01);
            req.push(u.len() as u8);
            req.extend_from_slice(u);
            req.push(p.len() as u8);
            req.extend_from_slice(p);
            stream.write_all(&req).await?;
            let mut status = [0u8; 2];
            stream.read_exact(&mut status).await?;
            if status[1] != 0 {
                return Err(XrayError::Auth("Phobos: SOCKS5 authentication failed".into()));
            }
        }
        _ => {
            return Err(XrayError::Auth(
                "Phobos: server rejected SOCKS5 authentication method".into(),
            ));
        }
    }

    let mut req = Vec::with_capacity(32);
    req.extend_from_slice(&[SOCKS5_VER, SOCKS5_CMD_CONNECT, 0x00]);
    match &dest.Address {
        Address::IPv4(v4) => {
            req.push(0x01);
            req.extend_from_slice(&v4.octets());
        }
        Address::Domain(host) => {
            let b = host.as_bytes();
            if b.len() > 255 {
                return Err(XrayError::Protocol("Phobos: domain too long".into()));
            }
            req.push(0x03);
            req.push(b.len() as u8);
            req.extend_from_slice(b);
        }
        Address::IPv6(v6) => {
            req.push(0x04);
            req.extend_from_slice(&v6.octets());
        }
    }
    req.extend_from_slice(&dest.Port.to_be_bytes());
    stream.write_all(&req).await?;

    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr).await?;
    if hdr[0] != SOCKS5_VER || hdr[1] != 0x00 {
        return Err(XrayError::Protocol(format!(
            "Phobos: SOCKS5 connect failed (rep={})",
            hdr[1]
        )));
    }
    let skip = match hdr[3] {
        0x01 => 4 + 2,
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            usize::from(len[0]) + 2
        }
        0x04 => 16 + 2,
        other => {
            return Err(XrayError::Protocol(format!(
                "Phobos: invalid SOCKS5 reply atyp {other}"
            )));
        }
    };
    let mut discard = vec![0u8; skip];
    stream.read_exact(&mut discard).await?;
    Ok(())
}

async fn socks5_server_handshake(
    stream: &mut BoxedStream,
    accounts: &[PasswordAccount],
) -> Result<(Destination, Option<String>)> {
    let mut hdr = [0u8; 2];
    stream.read_exact(&mut hdr).await?;
    if hdr[0] != SOCKS5_VER {
        return Err(XrayError::Protocol("Phobos: invalid SOCKS5 version".into()));
    }
    let mut methods = vec![0u8; usize::from(hdr[1])];
    stream.read_exact(&mut methods).await?;

    let mut user_email = None;
    if accounts.is_empty() {
        if !methods.contains(&SOCKS5_AUTH_NONE) {
            stream.write_all(&[SOCKS5_VER, 0xFF]).await?;
            return Err(XrayError::Auth("Phobos: client offered no supported auth".into()));
        }
        stream.write_all(&[SOCKS5_VER, SOCKS5_AUTH_NONE]).await?;
    } else {
        if !methods.contains(&SOCKS5_AUTH_USERPASS) {
            stream.write_all(&[SOCKS5_VER, 0xFF]).await?;
            return Err(XrayError::Auth("Phobos: username/password auth required".into()));
        }
        stream.write_all(&[SOCKS5_VER, SOCKS5_AUTH_USERPASS]).await?;
        let mut ver_ulen = [0u8; 2];
        stream.read_exact(&mut ver_ulen).await?;
        let mut user = vec![0u8; usize::from(ver_ulen[1])];
        stream.read_exact(&mut user).await?;
        let mut plen = [0u8; 1];
        stream.read_exact(&mut plen).await?;
        let mut pass = vec![0u8; usize::from(plen[0])];
        stream.read_exact(&mut pass).await?;
        let user_str = String::from_utf8_lossy(&user);
        let pass_str = String::from_utf8_lossy(&pass);
        if !accounts
            .iter()
            .any(|a| a.Username == user_str && a.Password == pass_str)
        {
            stream.write_all(&[0x01, 0x01]).await?;
            return Err(XrayError::Auth("Phobos: invalid credentials".into()));
        }
        user_email = Some(user_str.into_owned());
        stream.write_all(&[0x01, 0x00]).await?;
    }

    let mut req = [0u8; 4];
    stream.read_exact(&mut req).await?;
    if req[0] != SOCKS5_VER || req[1] != SOCKS5_CMD_CONNECT {
        stream
            .write_all(&[SOCKS5_VER, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await?;
        return Err(XrayError::Unsupported("Phobos SOCKS5 supports CONNECT only".into()));
    }
    let address = match req[3] {
        0x01 => {
            let mut ip = [0u8; 4];
            stream.read_exact(&mut ip).await?;
            Address::IPv4(Ipv4Addr::from(ip))
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut host = vec![0u8; usize::from(len[0])];
            stream.read_exact(&mut host).await?;
            Address::Domain(String::from_utf8(host).map_err(|_| {
                XrayError::Protocol("Phobos: non-UTF8 domain in SOCKS5 CONNECT".into())
            })?)
        }
        0x04 => {
            let mut ip = [0u8; 16];
            stream.read_exact(&mut ip).await?;
            Address::IPv6(Ipv6Addr::from(ip))
        }
        other => {
            return Err(XrayError::Protocol(format!(
                "Phobos: unsupported SOCKS5 atyp {other}"
            )));
        }
    };
    let mut port_bytes = [0u8; 2];
    stream.read_exact(&mut port_bytes).await?;
    let port = u16::from_be_bytes(port_bytes);
    stream
        .write_all(&[SOCKS5_VER, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await?;
    Ok((
        Destination {
            Network: Network::TCP,
            Address: address,
            Port: port,
        },
        user_email,
    ))
}

struct Outbound {
    tag: String,
    server: Destination,
    username: String,
    password: String,
    params: PhobosParams,
    ctx: ProxyBuildContext,
}

#[async_trait]
impl OutboundHandler for Outbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    async fn dial_tcp(&self, dest: &Destination) -> Result<BoxedStream> {
        let raw = self.ctx.base_dialer.DialTCP(&self.server, None).await?;
        let mut stream: BoxedStream = Box::new(PhobosStream::new(raw, self.params.clone()));
        socks5_client_connect(&mut stream, dest, &self.username, &self.password).await?;
        Ok(stream)
    }

    async fn dial_udp(&self, _dest: &Destination) -> Result<Box<dyn xray_common::PacketConn>> {
        Err(XrayError::Unsupported(
            "Phobos SOCKS5 carries TCP only".into(),
        ))
    }
}

struct Inbound {
    cfg: InboundDetourConfig,
    params: PhobosParams,
    accounts: Arc<Vec<PasswordAccount>>,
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
        let tag = self.cfg.Tag.clone();
        let params = self.params.clone();
        let accounts = Arc::clone(&self.accounts);
        let user_level = self.user_level;
        serve::serve_tcp(&self.cfg, cancel, move |raw, source| {
            let tag = tag.clone();
            let params = params.clone();
            let accounts = Arc::clone(&accounts);
            let dispatcher = Arc::clone(&dispatcher);
            async move {
                let mut stream: BoxedStream = Box::new(PhobosStream::new(raw, params));
                match socks5_server_handshake(&mut stream, &accounts).await {
                    Ok((dest, email)) => {
                        serve::handshake_complete();
                        let mut ctx = SessionContext::new(&tag, source, dest);
                        ctx.inbound_protocol = "phobos".into();
                        ctx.user_email = email;
                        ctx.user_level = user_level;
                        if let Err(err) = dispatcher.dispatch_tcp(ctx, stream).await {
                            RecordGeneral(
                                Severity::Debug,
                                None,
                                "proxy/phobos",
                                &format!("session closed: {err}"),
                            );
                        }
                    }
                    Err(err) => {
                        RecordGeneral(
                            Severity::Warning,
                            None,
                            "proxy/phobos",
                            &format!("handshake failed from {source}: {err}"),
                        );
                    }
                }
                Ok(())
            }
        })
        .await
    }
}

pub fn NewClient(
    cfg: &OutboundDetourConfig,
    ctx: &ProxyBuildContext,
) -> Result<Arc<dyn OutboundHandler>> {
    let settings: PhobosClientConfig = cfg.settings_as()?;
    let params = PhobosParams::new(
        &settings.Key,
        &settings.Masking,
        settings.MediaPT,
        settings.MediaSSRC,
        settings.MediaClock,
    )?;
    let addr: Address = settings
        .Address
        .parse()
        .map_err(|_| XrayError::Config(format!("invalid Phobos address: {}", settings.Address)))?;
    if settings.Port == 0 {
        return Err(XrayError::Config("Phobos port must be non-zero".into()));
    }
    Ok(Arc::new(Outbound {
        tag: cfg.Tag.clone(),
        server: Destination {
            Network: Network::TCP,
            Address: addr,
            Port: settings.Port,
        },
        username: settings.Username,
        password: settings.Password,
        params,
        ctx: ctx.clone(),
    }))
}

pub fn NewServer(
    cfg: &InboundDetourConfig,
    _ctx: &ProxyBuildContext,
) -> Result<Arc<dyn InboundHandler>> {
    let settings: PhobosServerConfig = cfg.settings_as()?;
    let params = PhobosParams::new(
        &settings.Key,
        &settings.Masking,
        settings.MediaPT,
        settings.MediaSSRC,
        settings.MediaClock,
    )?;
    let mut accounts = settings.Accounts;
    if !settings.Username.is_empty() || !settings.Password.is_empty() {
        accounts.push(PasswordAccount {
            Level: settings.UserLevel,
            Email: settings.Username.clone(),
            Username: settings.Username,
            Password: settings.Password,
        });
    }
    Ok(Arc::new(Inbound {
        cfg: cfg.clone(),
        params,
        accounts: Arc::new(accounts),
        user_level: settings.UserLevel,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    #[tokio::test]
    async fn phobos_stream_and_socks5_roundtrip_all_maskings() {
        for masking in ["none", "stun", "media", "tls"] {
            let params = PhobosParams::new("phobos-test-key", masking, Some(96), Some(0x11223344), Some(30)).unwrap();
            let (client_raw, server_raw) = duplex(64 * 1024);
            let mut client: BoxedStream = Box::new(PhobosStream::new(client_raw, params.clone()));
            let mut server: BoxedStream = Box::new(PhobosStream::new(server_raw, params));
            let accounts = vec![PasswordAccount {
                Level: 0,
                Email: "alice".into(),
                Username: "alice".into(),
                Password: "secret".into(),
            }];
            let target = Destination {
                Network: Network::TCP,
                Address: Address::Domain("example.com".into()),
                Port: 443,
            };

            let (c_res, s_res) = tokio::join!(
                socks5_client_connect(&mut client, &target, "alice", "secret"),
                socks5_server_handshake(&mut server, &accounts)
            );
            c_res.unwrap();
            let (got_dest, got_user) = s_res.unwrap();
            assert_eq!(got_dest, target);
            assert_eq!(got_user.as_deref(), Some("alice"));

            let payload: Vec<u8> = (0..5000).map(|i| (i * 31) as u8).collect();
            let payload_clone = payload.clone();
            let write_task = tokio::spawn(async move {
                client.write_all(&payload_clone).await.unwrap();
                client.flush().await.unwrap();
                let mut reply = vec![0u8; 5000];
                client.read_exact(&mut reply).await.unwrap();
                reply
            });
            let mut recv = vec![0u8; 5000];
            server.read_exact(&mut recv).await.unwrap();
            assert_eq!(recv, payload, "masking={masking}");
            let reversed: Vec<u8> = recv.iter().rev().copied().collect();
            server.write_all(&reversed).await.unwrap();
            server.flush().await.unwrap();
            let got_reply = write_task.await.unwrap();
            assert_eq!(got_reply, reversed, "masking={masking}");
        }
    }
}
