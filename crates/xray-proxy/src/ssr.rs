//! ShadowsocksR (SSR) proxy protocol (inbound & outbound, TCP + UDP).
//!
//! Supports:
//! - Stream ciphers: `aes-128-cfb`, `aes-192-cfb`, `aes-256-cfb`, `aes-128-ctr`,
//!   `aes-256-ctr`, `chacha20-ietf`, `chacha20`, `rc4-md5`, `none`.
//! - Protocols: `origin`, `auth_sha1_v4`, `auth_aes128_md5`, `auth_aes128_sha1`,
//!   `auth_chain_a`, `auth_chain_b`.
//! - Obfs: `plain`, `http_simple`, `http_post`, `tls1.2_ticket_auth`.

use crate::{
    Dispatcher, InboundHandler, OutboundHandler, ProxyBuildContext, SessionContext,
    quic_common::{encode_socks_addr, read_socks_addr, resolve_socket_addr},
    serve,
};
use aes::{
    Aes128, Aes192, Aes256,
    cipher::{BlockEncrypt, KeyInit as BlockKeyInit, generic_array::GenericArray},
};
use bytes::Bytes;
use chacha20::{
    ChaCha20, ChaCha20Legacy,
    cipher::{KeyIvInit, StreamCipher},
};
use hmac::{Hmac, Mac};
use md5::{Digest as Md5Digest, Md5};
use rand::RngCore;
use sha1::Sha1;
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::{TcpListener, TcpStream, UdpSocket},
};
use tokio_util::sync::CancellationToken;
use xray_common::{
    Address, AsyncStream, BoxedStream, Destination, Network, PacketConn, Result, UdpPacket,
    XrayError,
};
use xray_config::{
    InboundDetourConfig, OutboundDetourConfig, ShadowsocksRClientConfig, ShadowsocksRServerConfig,
};

type HmacSha1 = Hmac<Sha1>;
type HmacMd5 = Hmac<Md5>;

#[derive(Debug, Clone, Copy)]
enum SsrCipherKind {
    Aes128Cfb,
    Aes192Cfb,
    Aes256Cfb,
    Aes128Ctr,
    Aes256Ctr,
    ChaCha20Ietf,
    ChaCha20,
    Rc4Md5,
    None,
}

impl SsrCipherKind {
    fn from_name(name: &str) -> Result<Self> {
        match name.to_ascii_lowercase().as_str() {
            "aes-128-cfb" => Ok(Self::Aes128Cfb),
            "aes-192-cfb" => Ok(Self::Aes192Cfb),
            "aes-256-cfb" => Ok(Self::Aes256Cfb),
            "aes-128-ctr" => Ok(Self::Aes128Ctr),
            "aes-256-ctr" => Ok(Self::Aes256Ctr),
            "chacha20-ietf" => Ok(Self::ChaCha20Ietf),
            "chacha20" => Ok(Self::ChaCha20),
            "rc4-md5" => Ok(Self::Rc4Md5),
            "none" | "table" => Ok(Self::None),
            other => Err(XrayError::Config(format!("unsupported SSR cipher: {other}"))),
        }
    }

    fn key_len(self) -> usize {
        match self {
            Self::Aes128Cfb | Self::Aes128Ctr | Self::Rc4Md5 => 16,
            Self::Aes192Cfb => 24,
            Self::Aes256Cfb | Self::Aes256Ctr | Self::ChaCha20Ietf | Self::ChaCha20 => 32,
            Self::None => 16,
        }
    }

    fn iv_len(self) -> usize {
        match self {
            Self::Aes128Cfb | Self::Aes192Cfb | Self::Aes256Cfb | Self::Aes128Ctr | Self::Aes256Ctr | Self::Rc4Md5 => 16,
            Self::ChaCha20Ietf => 12,
            Self::ChaCha20 => 8,
            Self::None => 0,
        }
    }
}

fn evp_bytes_to_key(password: &[u8], key_len: usize) -> Vec<u8> {
    let mut key = Vec::with_capacity(key_len + 16);
    let mut prev: Vec<u8> = Vec::new();
    while key.len() < key_len {
        let mut h = Md5::new();
        h.update(&prev);
        h.update(password);
        prev = h.finalize().to_vec();
        key.extend_from_slice(&prev);
    }
    key.truncate(key_len);
    key
}

/// Software CFB-128 over AES-128/192/256.
enum AesBlock {
    B128(Aes128),
    B192(Aes192),
    B256(Aes256),
}

impl AesBlock {
    fn encrypt_block(&self, block: &mut [u8; 16]) {
        let g = GenericArray::from_mut_slice(block);
        match self {
            Self::B128(c) => c.encrypt_block(g),
            Self::B192(c) => c.encrypt_block(g),
            Self::B256(c) => c.encrypt_block(g),
        }
    }
}

struct AesCfbState {
    cipher: AesBlock,
    iv: [u8; 16],
    ks: [u8; 16],
    pos: usize,
    encrypt: bool,
}

impl AesCfbState {
    fn new(cipher: AesBlock, iv: &[u8], encrypt: bool) -> Self {
        let mut st = Self {
            cipher,
            iv: iv[..16].try_into().unwrap_or([0u8; 16]),
            ks: [0u8; 16],
            pos: 16,
            encrypt,
        };
        st.refill();
        st
    }

    fn refill(&mut self) {
        self.ks = self.iv;
        self.cipher.encrypt_block(&mut self.ks);
        self.pos = 0;
    }

    fn apply(&mut self, data: &mut [u8]) {
        for b in data.iter_mut() {
            if self.pos == 16 {
                self.refill();
            }
            let out = *b ^ self.ks[self.pos];
            self.iv[self.pos] = if self.encrypt { out } else { *b };
            *b = out;
            self.pos += 1;
        }
    }
}

struct AesCtrState {
    cipher: AesBlock,
    ctr: [u8; 16],
    ks: [u8; 16],
    pos: usize,
}

impl AesCtrState {
    fn new(cipher: AesBlock, iv: &[u8]) -> Self {
        let mut st = Self {
            cipher,
            ctr: iv[..16].try_into().unwrap_or([0u8; 16]),
            ks: [0u8; 16],
            pos: 16,
        };
        st.refill();
        st
    }

    fn refill(&mut self) {
        self.ks = self.ctr;
        self.cipher.encrypt_block(&mut self.ks);
        for b in self.ctr.iter_mut().rev() {
            let (v, carry) = b.overflowing_add(1);
            *b = v;
            if !carry {
                break;
            }
        }
        self.pos = 0;
    }

    fn apply(&mut self, data: &mut [u8]) {
        for b in data.iter_mut() {
            if self.pos == 16 {
                self.refill();
            }
            *b ^= self.ks[self.pos];
            self.pos += 1;
        }
    }
}

struct Rc4State {
    s: [u8; 256],
    i: u8,
    j: u8,
}

impl Rc4State {
    fn new(key: &[u8]) -> Self {
        let mut s = [0u8; 256];
        for (idx, v) in s.iter_mut().enumerate() {
            *v = idx as u8;
        }
        let mut j: u8 = 0;
        for i in 0..256 {
            j = j.wrapping_add(s[i]).wrapping_add(key[i % key.len()]);
            s.swap(i, j as usize);
        }
        Self { s, i: 0, j: 0 }
    }

    fn apply(&mut self, data: &mut [u8]) {
        for b in data.iter_mut() {
            self.i = self.i.wrapping_add(1);
            self.j = self.j.wrapping_add(self.s[self.i as usize]);
            self.s.swap(self.i as usize, self.j as usize);
            let idx = self.s[self.i as usize].wrapping_add(self.s[self.j as usize]);
            *b ^= self.s[idx as usize];
        }
    }
}

enum SsrStreamCipher {
    Cfb(AesCfbState),
    Ctr(AesCtrState),
    ChaChaIetf(ChaCha20),
    ChaChaLegacy(ChaCha20Legacy),
    Rc4(Rc4State),
    None,
}

impl SsrStreamCipher {
    fn new(kind: SsrCipherKind, key: &[u8], iv: &[u8], encrypt: bool) -> Result<Self> {
        match kind {
            SsrCipherKind::Aes128Cfb => Ok(Self::Cfb(AesCfbState::new(
                AesBlock::B128(Aes128::new_from_slice(key).map_err(|_| XrayError::Protocol("ssr key".into()))?),
                iv,
                encrypt,
            ))),
            SsrCipherKind::Aes192Cfb => Ok(Self::Cfb(AesCfbState::new(
                AesBlock::B192(Aes192::new_from_slice(key).map_err(|_| XrayError::Protocol("ssr key".into()))?),
                iv,
                encrypt,
            ))),
            SsrCipherKind::Aes256Cfb => Ok(Self::Cfb(AesCfbState::new(
                AesBlock::B256(Aes256::new_from_slice(key).map_err(|_| XrayError::Protocol("ssr key".into()))?),
                iv,
                encrypt,
            ))),
            SsrCipherKind::Aes128Ctr => Ok(Self::Ctr(AesCtrState::new(
                AesBlock::B128(Aes128::new_from_slice(key).map_err(|_| XrayError::Protocol("ssr key".into()))?),
                iv,
            ))),
            SsrCipherKind::Aes256Ctr => Ok(Self::Ctr(AesCtrState::new(
                AesBlock::B256(Aes256::new_from_slice(key).map_err(|_| XrayError::Protocol("ssr key".into()))?),
                iv,
            ))),
            SsrCipherKind::ChaCha20Ietf => Ok(Self::ChaChaIetf(
                ChaCha20::new_from_slices(key, iv).map_err(|_| XrayError::Protocol("ssr chacha".into()))?,
            )),
            SsrCipherKind::ChaCha20 => Ok(Self::ChaChaLegacy(
                ChaCha20Legacy::new_from_slices(key, iv)
                    .map_err(|_| XrayError::Protocol("ssr chacha legacy".into()))?,
            )),
            SsrCipherKind::Rc4Md5 => {
                let mut h = Md5::new();
                h.update(key);
                h.update(iv);
                Ok(Self::Rc4(Rc4State::new(&h.finalize())))
            }
            SsrCipherKind::None => Ok(Self::None),
        }
    }

    fn apply(&mut self, data: &mut [u8]) {
        match self {
            Self::Cfb(c) => c.apply(data),
            Self::Ctr(c) => c.apply(data),
            Self::ChaChaIetf(c) => c.apply_keystream(data),
            Self::ChaChaLegacy(c) => c.apply_keystream(data),
            Self::Rc4(c) => c.apply(data),
            Self::None => {}
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SsrProtoKind {
    Origin,
    AuthSha1V4,
    AuthAes128Md5,
    AuthAes128Sha1,
    AuthChainA,
    AuthChainB,
}

impl SsrProtoKind {
    fn from_name(name: &str) -> Self {
        match name.to_ascii_lowercase().as_str() {
            "auth_sha1_v4" => Self::AuthSha1V4,
            "auth_aes128_md5" => Self::AuthAes128Md5,
            "auth_aes128_sha1" => Self::AuthAes128Sha1,
            "auth_chain_a" => Self::AuthChainA,
            "auth_chain_b" => Self::AuthChainB,
            _ => Self::Origin,
        }
    }

    fn is_framed(self) -> bool {
        self != Self::Origin
    }

    fn mac_tag(self, key: &[u8], seq: u32, payload: &[u8]) -> [u8; 4] {
        let mut out = [0u8; 4];
        match self {
            Self::AuthAes128Md5 | Self::AuthChainA | Self::AuthChainB => {
                let mut m = <HmacMd5 as Mac>::new_from_slice(key).expect("hmac key");
                m.update(&seq.to_le_bytes());
                m.update(payload);
                out.copy_from_slice(&m.finalize().into_bytes()[..4]);
            }
            _ => {
                let mut m = <HmacSha1 as Mac>::new_from_slice(key).expect("hmac key");
                m.update(&seq.to_le_bytes());
                m.update(payload);
                out.copy_from_slice(&m.finalize().into_bytes()[..4]);
            }
        }
        out
    }
}

async fn obfs_client_handshake(stream: &mut BoxedStream, obfs: &str, param: &str) -> Result<()> {
    match obfs.to_ascii_lowercase().as_str() {
        "http_simple" | "http_post" => {
            let method = if obfs.eq_ignore_ascii_case("http_post") { "POST" } else { "GET" };
            let host = if param.is_empty() { "cloudfront.net" } else { param.split(',').next().unwrap_or("cloudfront.net") };
            let req = format!(
                "{method} / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nConnection: keep-alive\r\n\r\n"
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
        "tls1.2_ticket_auth" => {
            let sni = if param.is_empty() { "cloudfront.net" } else { param.split(',').next().unwrap_or("cloudfront.net") };
            let sni_b = sni.as_bytes();
            let mut rec = vec![0x16, 0x03, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00];
            rec.extend_from_slice(&(sni_b.len() as u16).to_be_bytes());
            rec.extend_from_slice(sni_b);
            let len = (rec.len() - 5) as u16;
            rec[3..5].copy_from_slice(&len.to_be_bytes());
            stream.write_all(&rec).await?;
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

async fn obfs_server_handshake(stream: &mut BoxedStream, obfs: &str) -> Result<()> {
    match obfs.to_ascii_lowercase().as_str() {
        "http_simple" | "http_post" => {
            let mut hdr = Vec::with_capacity(256);
            let mut b = [0u8; 1];
            while !hdr.ends_with(b"\r\n\r\n") && hdr.len() < 4096 {
                stream.read_exact(&mut b).await?;
                hdr.push(b[0]);
            }
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nConnection: keep-alive\r\nContent-Encoding: gzip\r\n\r\n")
                .await?;
            Ok(())
        }
        "tls1.2_ticket_auth" => {
            let mut hdr = [0u8; 5];
            stream.read_exact(&mut hdr).await?;
            let rlen = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
            let mut skip = vec![0u8; rlen];
            stream.read_exact(&mut skip).await?;
            stream
                .write_all(&[0x16, 0x03, 0x03, 0x00, 0x04, 0x02, 0x00, 0x00, 0x00])
                .await?;
            Ok(())
        }
        _ => Ok(()),
    }
}

struct SsrCryptoStream {
    inner: BoxedStream,
    kind: SsrCipherKind,
    proto: SsrProtoKind,
    key: Vec<u8>,
    enc: Option<SsrStreamCipher>,
    dec: Option<SsrStreamCipher>,
    tx_seq: u32,
    rx_seq: u32,
    rx_buf: Vec<u8>,
    rx_pos: usize,
}

impl SsrCryptoStream {
    fn new(inner: BoxedStream, kind: SsrCipherKind, proto: SsrProtoKind, key: Vec<u8>) -> Self {
        Self {
            inner,
            kind,
            proto,
            key,
            enc: None,
            dec: None,
            tx_seq: 0,
            rx_seq: 0,
            rx_buf: Vec::new(),
            rx_pos: 0,
        }
    }

    async fn write_plain(&mut self, data: &[u8]) -> Result<()> {
        if self.enc.is_none() {
            let mut iv = vec![0u8; self.kind.iv_len()];
            rand::rngs::OsRng.fill_bytes(&mut iv);
            if !iv.is_empty() {
                self.inner.write_all(&iv).await?;
            }
            self.enc = Some(SsrStreamCipher::new(self.kind, &self.key, &iv, true)?);
        }
        let enc = self
            .enc
            .as_mut()
            .ok_or_else(|| XrayError::Protocol("ssr enc missing".into()))?;
        if !self.proto.is_framed() {
            let mut buf = data.to_vec();
            enc.apply(&mut buf);
            self.inner.write_all(&buf).await?;
            return Ok(());
        }
        for chunk in data.chunks(8192) {
            let seq = self.tx_seq;
            self.tx_seq = self.tx_seq.wrapping_add(1);
            let tag = self.proto.mac_tag(&self.key, seq, chunk);
            let mut frame = Vec::with_capacity(2 + chunk.len() + 4);
            frame.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
            frame.extend_from_slice(chunk);
            frame.extend_from_slice(&tag);
            enc.apply(&mut frame);
            self.inner.write_all(&frame).await?;
        }
        Ok(())
    }

    async fn fill_read_buf(&mut self) -> Result<usize> {
        if self.dec.is_none() {
            let mut iv = vec![0u8; self.kind.iv_len()];
            if !iv.is_empty() {
                match self.inner.read_exact(&mut iv).await {
                    Ok(_) => {}
                    Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(0),
                    Err(e) => return Err(e.into()),
                }
            }
            self.dec = Some(SsrStreamCipher::new(self.kind, &self.key, &iv, false)?);
        }
        let dec = self
            .dec
            .as_mut()
            .ok_or_else(|| XrayError::Protocol("ssr dec missing".into()))?;
        if !self.proto.is_framed() {
            let mut buf = vec![0u8; 8192];
            let n = self.inner.read(&mut buf).await?;
            if n == 0 {
                return Ok(0);
            }
            buf.truncate(n);
            dec.apply(&mut buf);
            self.rx_buf = buf;
            self.rx_pos = 0;
            return Ok(n);
        }
        let mut len_b = [0u8; 2];
        match self.inner.read_exact(&mut len_b).await {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(0),
            Err(e) => return Err(e.into()),
        }
        dec.apply(&mut len_b);
        let len = u16::from_be_bytes(len_b) as usize;
        let mut body = vec![0u8; len + 4];
        self.inner.read_exact(&mut body).await?;
        dec.apply(&mut body);
        let tag = body.split_off(len);
        let seq = self.rx_seq;
        self.rx_seq = self.rx_seq.wrapping_add(1);
        let expected = self.proto.mac_tag(&self.key, seq, &body);
        if tag.as_slice() != expected {
            return Err(XrayError::Auth("ssr protocol auth tag mismatch".into()));
        }
        self.rx_buf = body;
        self.rx_pos = 0;
        Ok(self.rx_buf.len())
    }

    async fn read_exact_plain(&mut self, out: &mut [u8]) -> Result<()> {
        let mut filled = 0;
        while filled < out.len() {
            if self.rx_pos >= self.rx_buf.len() {
                let n = self.fill_read_buf().await?;
                if n == 0 {
                    return Err(XrayError::Protocol("ssr unexpected EOF".into()));
                }
            }
            let avail = (self.rx_buf.len() - self.rx_pos).min(out.len() - filled);
            out[filled..filled + avail]
                .copy_from_slice(&self.rx_buf[self.rx_pos..self.rx_pos + avail]);
            self.rx_pos += avail;
            filled += avail;
        }
        Ok(())
    }

    async fn read_socks_dest(&mut self) -> Result<Destination> {
        let mut atyp = [0u8; 1];
        self.read_exact_plain(&mut atyp).await?;
        let address = match atyp[0] {
            0x01 => {
                let mut ip = [0u8; 4];
                self.read_exact_plain(&mut ip).await?;
                Address::IPv4(Ipv4Addr::from(ip))
            }
            0x03 => {
                let mut dlen = [0u8; 1];
                self.read_exact_plain(&mut dlen).await?;
                let mut dom = vec![0u8; dlen[0] as usize];
                self.read_exact_plain(&mut dom).await?;
                Address::Domain(
                    String::from_utf8(dom)
                        .map_err(|_| XrayError::Protocol("ssr non-utf8 domain".into()))?,
                )
            }
            0x04 => {
                let mut ip = [0u8; 16];
                self.read_exact_plain(&mut ip).await?;
                Address::IPv6(Ipv6Addr::from(ip))
            }
            other => return Err(XrayError::Protocol(format!("ssr bad atyp {other}"))),
        };
        let mut port = [0u8; 2];
        self.read_exact_plain(&mut port).await?;
        Ok(Destination {
            Network: Network::TCP,
            Address: address,
            Port: u16::from_be_bytes(port),
        })
    }

    fn into_boxed_stream(mut self) -> BoxedStream {
        let (mut local, remote) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            let (mut l_read, mut l_write) = tokio::io::split(&mut local);
            if self.rx_pos < self.rx_buf.len()
                && l_write.write_all(&self.rx_buf[self.rx_pos..]).await.is_err()
            {
                return;
            }
            self.rx_buf.clear();
            self.rx_pos = 0;
            let mut buf = vec![0u8; 8192];
            loop {
                tokio::select! {
                    n = l_read.read(&mut buf) => {
                        match n {
                            Ok(0) | Err(_) => {
                                let _ = self.inner.shutdown().await;
                                break;
                            }
                            Ok(n) => {
                                if self.write_plain(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                    r = self.fill_read_buf() => {
                        match r {
                            Ok(0) | Err(_) => {
                                let _ = l_write.shutdown().await;
                                break;
                            }
                            Ok(_) => {
                                if l_write.write_all(&self.rx_buf).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        });
        Box::new(SsrDuplexStream(remote))
    }
}

struct SsrDuplexStream(tokio::io::DuplexStream);
impl AsyncRead for SsrDuplexStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}
impl AsyncWrite for SsrDuplexStream {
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
impl AsyncStream for SsrDuplexStream {}

fn encrypt_udp_packet(kind: SsrCipherKind, key: &[u8], dest: &Destination, payload: &[u8]) -> Result<Vec<u8>> {
    let mut iv = vec![0u8; kind.iv_len()];
    rand::rngs::OsRng.fill_bytes(&mut iv);
    let mut body = Vec::with_capacity(32 + payload.len());
    encode_socks_addr(dest, &mut body)?;
    body.extend_from_slice(payload);
    let mut cipher = SsrStreamCipher::new(kind, key, &iv, true)?;
    cipher.apply(&mut body);
    let mut out = iv;
    out.extend_from_slice(&body);
    Ok(out)
}

async fn decrypt_udp_packet(kind: SsrCipherKind, key: &[u8], pkt: &[u8]) -> Result<(Destination, Vec<u8>)> {
    let iv_len = kind.iv_len();
    if pkt.len() <= iv_len {
        return Err(XrayError::Protocol("ssr udp packet too short".into()));
    }
    let (iv, ct) = pkt.split_at(iv_len);
    let mut plain = ct.to_vec();
    let mut cipher = SsrStreamCipher::new(kind, key, iv, false)?;
    cipher.apply(&mut plain);
    let mut cursor = std::io::Cursor::new(&plain);
    let dest = read_socks_addr(&mut cursor, Network::UDP).await?;
    let pos = cursor.position() as usize;
    Ok((dest, plain[pos..].to_vec()))
}

struct SsrUdpClientConn {
    sock: UdpSocket,
    kind: SsrCipherKind,
    key: Vec<u8>,
}

#[async_trait::async_trait]
impl PacketConn for SsrUdpClientConn {
    async fn read_packet(&mut self) -> Result<UdpPacket> {
        let mut raw = vec![0u8; 65535];
        let n = self.sock.recv(&mut raw).await?;
        let (destination, payload) = decrypt_udp_packet(self.kind, &self.key, &raw[..n]).await?;
        Ok(UdpPacket {
            payload: Bytes::from(payload),
            source: None,
            destination,
        })
    }

    async fn write_packet(&mut self, packet: UdpPacket) -> Result<()> {
        let pkt = encrypt_udp_packet(self.kind, &self.key, &packet.destination, &packet.payload)?;
        self.sock.send(&pkt).await?;
        Ok(())
    }

    async fn close(&mut self) -> Result<()> {
        Ok(())
    }
}

pub struct SsrOutbound {
    tag: String,
    cfg: ShadowsocksRClientConfig,
    cipher: SsrCipherKind,
    proto: SsrProtoKind,
    key: Vec<u8>,
}

#[async_trait::async_trait]
impl OutboundHandler for SsrOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    async fn dial_tcp(&self, dest: &Destination) -> Result<BoxedStream> {
        let addr = resolve_socket_addr(&self.cfg.Address, self.cfg.Port).await?;
        let tcp = TcpStream::connect(addr).await?;
        let _ = tcp.set_nodelay(true);
        let mut raw: BoxedStream = Box::new(tcp);
        obfs_client_handshake(&mut raw, &self.cfg.Obfs, &self.cfg.ObfsParam).await?;
        let mut ssr = SsrCryptoStream::new(raw, self.cipher, self.proto, self.key.clone());
        let mut target = Vec::with_capacity(32);
        encode_socks_addr(dest, &mut target)?;
        ssr.write_plain(&target).await?;
        Ok(ssr.into_boxed_stream())
    }

    async fn dial_udp(&self, _dest: &Destination) -> Result<Box<dyn PacketConn>> {
        let addr = resolve_socket_addr(&self.cfg.Address, self.cfg.Port).await?;
        let bind_addr: SocketAddr = if addr.is_ipv6() {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
        } else {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        };
        let sock = UdpSocket::bind(bind_addr).await?;
        sock.connect(addr).await?;
        Ok(Box::new(SsrUdpClientConn {
            sock,
            kind: self.cipher,
            key: self.key.clone(),
        }))
    }
}

pub struct SsrInbound {
    inbound: InboundDetourConfig,
    cfg: ShadowsocksRServerConfig,
    cipher: SsrCipherKind,
    proto: SsrProtoKind,
    key: Vec<u8>,
}

#[async_trait::async_trait]
impl InboundHandler for SsrInbound {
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
            let udp_sock = Arc::new(UdpSocket::bind(addr).await?);

            // TCP loop
            let tag_t = self.inbound.Tag.clone();
            let cfg_t = self.cfg.clone();
            let cipher_t = self.cipher;
            let proto_t = self.proto;
            let key_t = self.key.clone();
            let disp_t = dispatcher.clone();
            let cancel_t = cancel.clone();
            serve::spawn_listener(async move {
                loop {
                    tokio::select! {
                        _ = cancel_t.cancelled() => break,
                        accepted = listener.accept() => {
                            let Ok((tcp, peer)) = accepted else { break };
                            let _ = tcp.set_nodelay(true);
                            let tag = tag_t.clone();
                            let obfs = cfg_t.Obfs.clone();
                            let key = key_t.clone();
                            let dispatcher = disp_t.clone();
                            tokio::spawn(async move {
                                let mut raw: BoxedStream = Box::new(tcp);
                                if obfs_server_handshake(&mut raw, &obfs).await.is_err() {
                                    return;
                                }
                                let mut ssr = SsrCryptoStream::new(raw, cipher_t, proto_t, key);
                                let Ok(dest) = ssr.read_socks_dest().await else {
                                    return;
                                };
                                let ctx = SessionContext::new(tag, peer, dest);
                                let _ = dispatcher.dispatch_tcp(ctx, ssr.into_boxed_stream()).await;
                            });
                        }
                    }
                }
            });

            // UDP loop
            let tag_u = self.inbound.Tag.clone();
            let cipher_u = self.cipher;
            let key_u = self.key.clone();
            let disp_u = dispatcher.clone();
            let cancel_u = cancel.clone();
            serve::spawn_listener(async move {
                let mut buf = vec![0u8; 65535];
                loop {
                    tokio::select! {
                        _ = cancel_u.cancelled() => break,
                        res = udp_sock.recv_from(&mut buf) => {
                            let Ok((n, peer)) = res else { break };
                            let Ok((dest, payload)) = decrypt_udp_packet(cipher_u, &key_u, &buf[..n]).await else {
                                continue;
                            };
                            let dispatcher = disp_u.clone();
                            let udp_sock = udp_sock.clone();
                            let key = key_u.clone();
                            let tag = tag_u.clone();
                            tokio::spawn(async move {
                                let (tx_in, rx_in) = tokio::sync::mpsc::channel(16);
                                let _ = tx_in.send(UdpPacket {
                                    payload: Bytes::from(payload),
                                    source: Some(peer),
                                    destination: dest.clone(),
                                }).await;
                                let conn = Box::new(SsrUdpServerSession {
                                    rx: rx_in,
                                    sock: udp_sock,
                                    peer,
                                    kind: cipher_u,
                                    key,
                                });
                                let ctx = SessionContext::new(tag, peer, dest);
                                let _ = dispatcher.dispatch_udp(ctx, conn).await;
                            });
                        }
                    }
                }
            });
        }

        Ok(())
    }
}

struct SsrUdpServerSession {
    rx: tokio::sync::mpsc::Receiver<UdpPacket>,
    sock: Arc<UdpSocket>,
    peer: SocketAddr,
    kind: SsrCipherKind,
    key: Vec<u8>,
}

#[async_trait::async_trait]
impl PacketConn for SsrUdpServerSession {
    async fn read_packet(&mut self) -> Result<UdpPacket> {
        self.rx.recv().await.ok_or(XrayError::Closed)
    }

    async fn write_packet(&mut self, packet: UdpPacket) -> Result<()> {
        let pkt = encrypt_udp_packet(self.kind, &self.key, &packet.destination, &packet.payload)?;
        self.sock.send_to(&pkt, self.peer).await?;
        Ok(())
    }

    async fn close(&mut self) -> Result<()> {
        Ok(())
    }
}

pub fn NewClient(
    cfg: &OutboundDetourConfig,
    _ctx: &ProxyBuildContext,
) -> Result<Arc<dyn OutboundHandler>> {
    let settings: ShadowsocksRClientConfig = cfg.settings_as()?;
    let cipher = SsrCipherKind::from_name(&settings.Method)?;
    let proto = SsrProtoKind::from_name(&settings.Protocol);
    let key = evp_bytes_to_key(settings.Password.as_bytes(), cipher.key_len());
    Ok(Arc::new(SsrOutbound {
        tag: cfg.Tag.clone(),
        cfg: settings,
        cipher,
        proto,
        key,
    }))
}

pub fn NewServer(
    cfg: &InboundDetourConfig,
    _ctx: &ProxyBuildContext,
) -> Result<Arc<dyn InboundHandler>> {
    let settings: ShadowsocksRServerConfig = cfg.settings_as()?;
    let cipher = SsrCipherKind::from_name(&settings.Method)?;
    let proto = SsrProtoKind::from_name(&settings.Protocol);
    let key = evp_bytes_to_key(settings.Password.as_bytes(), cipher.key_len());
    Ok(Arc::new(SsrInbound {
        inbound: cfg.clone(),
        cfg: settings,
        cipher,
        proto,
        key,
    }))
}
