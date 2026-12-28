//! TLS 1.3 record boundaries, handshake traffic secrets and Vision's independent
//! read/write switches. Neither layer reads ahead into the next record.
use super::KeyLog;
use bytes::{Buf, BytesMut};
use ring::{aead, digest, hkdf, hmac};
use std::{
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, atomic::Ordering},
    task::{Context, Poll, ready},
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio_rustls::TlsStream;
use xray_common::{AsyncStream, BoxedStream, RawBypassHandle, Result, XrayError};
use zeroize::Zeroizing;

const MAX_PLAIN: usize = 1 << 14;
const MAX_CIPHER: usize = MAX_PLAIN + 256;
const MAX_HANDSHAKE: usize = 1 << 16;
const HEADER: usize = 5;
const HANDSHAKE: u8 = 22;
const APPLICATION: u8 = 23;
const ALERT: u8 = 21;
pub(super) const CCS: &[u8] = &[20, 3, 3, 0, 1, 1];

pub(super) fn invalid(msg: &'static str) -> XrayError {
    XrayError::Tls(msg.into())
}
fn bad_record(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

/// The TLS adapter below rustls limits each read to the current record and
/// shares these flags, so switching never loses prefetched socket bytes.
pub fn switchable(stream: TlsStream<BoxedStream>) -> BoxedStream {
    let (io, session) = stream.get_ref();
    let mut handle = io.raw_bypass_handle().unwrap_or_default();
    handle.is_tls13 = session.protocol_version() == Some(rustls::ProtocolVersion::TLSv1_3);
    Box::new(Switchable {
        layer: stream,
        handle,
        raw_write: false,
    })
}

trait Layer: AsyncRead + AsyncWrite + Send + Unpin + 'static {
    fn io(&self) -> &BoxedStream;
    fn io_mut(&mut self) -> &mut BoxedStream;
    fn alpn(&self) -> Option<&[u8]>;
    fn name(&self) -> Option<&str>;
}
impl Layer for TlsStream<BoxedStream> {
    fn io(&self) -> &BoxedStream {
        self.get_ref().0
    }
    fn io_mut(&mut self) -> &mut BoxedStream {
        self.get_mut().0
    }
    fn alpn(&self) -> Option<&[u8]> {
        self.get_ref().1.alpn_protocol()
    }
    fn name(&self) -> Option<&str> {
        match self {
            Self::Server(stream) => stream.get_ref().1.server_name(),
            Self::Client(stream) => stream.get_ref().0.server_name(),
        }
    }
}
struct Switchable<T> {
    layer: T,
    handle: RawBypassHandle,
    raw_write: bool,
}
impl<T: Layer> AsyncStream for Switchable<T> {
    fn raw_bypass_handle(&self) -> Option<RawBypassHandle> {
        Some(self.handle.clone())
    }
    fn original_dst(&self) -> Option<SocketAddr> {
        self.layer.io().original_dst()
    }
    fn local_addr(&self) -> Option<SocketAddr> {
        self.layer.io().local_addr()
    }
    fn peer_addr(&self) -> Option<SocketAddr> {
        self.layer.io().peer_addr()
    }
    fn alpn(&self) -> Option<&[u8]> {
        self.layer.alpn()
    }
    fn server_name(&self) -> Option<&str> {
        self.layer.name()
    }
}
impl<T: Layer> AsyncRead for Switchable<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.handle.is_tls13 && self.handle.read_bypass.load(Ordering::Acquire) {
            Pin::new(self.layer.io_mut()).poll_read(cx, buf)
        } else {
            Pin::new(&mut self.layer).poll_read(cx, buf)
        }
    }
}
impl<T: Layer> Switchable<T> {
    fn ready_writer(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.raw_write
            && self.handle.is_tls13
            && self.handle.write_bypass.load(Ordering::Acquire)
        {
            ready!(Pin::new(&mut self.layer).poll_flush(cx))?;
            self.raw_write = true;
        }
        Poll::Ready(Ok(()))
    }
}
impl<T: Layer> AsyncWrite for Switchable<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        ready!(this.ready_writer(cx))?;
        if this.raw_write {
            Pin::new(this.layer.io_mut()).poll_write(cx, data)
        } else {
            Pin::new(&mut this.layer).poll_write(cx, data)
        }
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.ready_writer(cx))?;
        if this.raw_write {
            Pin::new(this.layer.io_mut()).poll_flush(cx)
        } else {
            Pin::new(&mut this.layer).poll_flush(cx)
        }
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.ready_writer(cx))?;
        if this.raw_write {
            Pin::new(this.layer.io_mut()).poll_shutdown(cx)
        } else {
            Pin::new(&mut this.layer).poll_shutdown(cx)
        }
    }
}

// TLS handshake vectors use 1, 2 or 3 big-endian length bytes.
pub(super) struct Reader<'a>(pub &'a [u8]);
impl<'a> Reader<'a> {
    pub fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let (part, rest) = self
            .0
            .split_at_checked(n)
            .ok_or_else(|| invalid("truncated TLS message"))?;
        self.0 = rest;
        Ok(part)
    }
    pub fn byte(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    pub fn word(&mut self) -> Result<u16> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }
    pub fn vector(&mut self, width: usize) -> Result<&'a [u8]> {
        let len = length(self.take(width)?);
        self.take(len)
    }
    pub fn finish(self) -> Result<()> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(invalid("trailing TLS message data"))
        }
    }
}
fn length(bytes: &[u8]) -> usize {
    bytes.iter().fold(0, |n, &b| (n << 8) | usize::from(b))
}
pub(super) fn vector(dst: &mut Vec<u8>, width: usize, value: &[u8]) {
    assert!(value.len() < (1 << (width * 8)));
    dst.extend_from_slice(&value.len().to_be_bytes()[size_of::<usize>() - width..]);
    dst.extend_from_slice(value);
}
pub(super) fn extension(dst: &mut Vec<u8>, id: u16, data: &[u8]) {
    dst.extend_from_slice(&id.to_be_bytes());
    vector(dst, 2, data);
}
pub(super) fn message(kind: u8, data: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(data.len() + 4);
    m.push(kind);
    vector(&mut m, 3, data);
    m
}
pub(super) async fn write_hello(io: &mut BoxedStream, hello: &[u8], client: bool) -> Result<()> {
    let mut record = Vec::with_capacity(hello.len() + 5);
    record.extend_from_slice(&[HANDSHAKE, 3, if client { 1 } else { 3 }]);
    vector(&mut record, 2, hello);
    io.write_all(&record).await?;
    Ok(())
}

// Keep all input, including a partial record, for transparent fallback.
async fn append(io: &mut BoxedStream, wire: &mut Vec<u8>, n: usize) -> Result<()> {
    if io.take(n as u64).read_to_end(wire).await? != n as u64 as usize {
        return Err(invalid("incomplete TLS record"));
    }
    Ok(())
}
pub(super) async fn read_hello(
    io: &mut BoxedStream,
    wire: &mut Vec<u8>,
    kind: u8,
) -> Result<Vec<u8>> {
    let mut hello = Vec::new();
    for _ in 0..64 {
        append(io, wire, 1).await?;
        if wire.last() != Some(&HANDSHAKE) {
            return Err(invalid("expected TLS handshake"));
        }
        append(io, wire, 4).await?;
        let start = wire.len();
        let n = length(&wire[start - 2..]);
        if wire[start - 4] != 3
            || !(1..=3).contains(&wire[start - 3])
            || !(1..=MAX_PLAIN).contains(&n)
        {
            return Err(invalid("invalid TLS hello record"));
        }
        append(io, wire, n).await?;
        hello.extend_from_slice(&wire[start..]);
        if hello[0] != kind {
            return Err(invalid("unexpected TLS hello message"));
        }
        if hello.len() >= 4 {
            let needed = 4 + length(&hello[1..4]);
            if needed > MAX_HANDSHAKE || hello.len() > needed {
                return Err(invalid("bad TLS hello length"));
            }
            if hello.len() == needed {
                return Ok(hello);
            }
        }
    }
    Err(invalid("too many fragmented TLS hello records"))
}

#[derive(Clone, Copy)]
pub(super) enum Suite {
    Aes128,
    Aes256,
    ChaCha,
}
impl Suite {
    pub fn from_id(id: u16) -> Option<Self> {
        match id {
            0x1301 => Some(Self::Aes128),
            0x1302 => Some(Self::Aes256),
            0x1303 => Some(Self::ChaCha),
            _ => None,
        }
    }
    pub fn id(self) -> u16 {
        match self {
            Self::Aes128 => 0x1301,
            Self::Aes256 => 0x1302,
            Self::ChaCha => 0x1303,
        }
    }
    fn hash(self) -> &'static digest::Algorithm {
        match self {
            Self::Aes256 => &digest::SHA384,
            _ => &digest::SHA256,
        }
    }
    fn hmac(self) -> hmac::Algorithm {
        match self {
            Self::Aes256 => hmac::HMAC_SHA384,
            _ => hmac::HMAC_SHA256,
        }
    }
    fn aead(self) -> &'static aead::Algorithm {
        match self {
            Self::Aes128 => &aead::AES_128_GCM,
            Self::Aes256 => &aead::AES_256_GCM,
            Self::ChaCha => &aead::CHACHA20_POLY1305,
        }
    }
    fn extract(self, salt: &[u8], ikm: &[u8]) -> Secret {
        Zeroizing::new(
            hmac::sign(&hmac::Key::new(self.hmac(), salt), ikm)
                .as_ref()
                .to_vec(),
        )
    }
    fn expand(self, secret: &[u8], label: &[u8], context: &[u8], n: usize) -> Secret {
        struct Len(usize);
        impl hkdf::KeyType for Len {
            fn len(&self) -> usize {
                self.0
            }
        }
        let alg = match self {
            Self::Aes256 => hkdf::HKDF_SHA384,
            _ => hkdf::HKDF_SHA256,
        };
        let mut out = Zeroizing::new(vec![0; n]);
        let info: &[&[u8]] = &[
            &(n as u16).to_be_bytes(),
            &[(6 + label.len()) as u8],
            b"tls13 ",
            label,
            &[context.len() as u8],
            context,
        ];
        hkdf::Prk::new_less_safe(alg, secret)
            .expand(info, Len(n))
            .and_then(|okm| okm.fill(&mut out))
            .expect("TLS key lengths are at most 48 bytes");
        out
    }
    fn derive(self, secret: &[u8], label: &[u8], context: &[u8]) -> Secret {
        self.expand(secret, label, context, self.hash().output_len())
    }
}
type Secret = Zeroizing<Vec<u8>>;
struct Traffic {
    suite: Suite,
    secret: Secret,
    key: aead::LessSafeKey,
    iv: [u8; 12],
    seq: u64,
}
impl Traffic {
    fn new(suite: Suite, secret: Secret) -> Self {
        let alg = suite.aead();
        let key = suite.expand(&secret, b"key", &[], alg.key_len());
        let key = aead::UnboundKey::new(alg, &key).expect("AEAD algorithm key length");
        let mut iv = [0; 12];
        iv.copy_from_slice(&suite.expand(&secret, b"iv", &[], 12));
        Self {
            suite,
            secret,
            key: aead::LessSafeKey::new(key),
            iv,
            seq: 0,
        }
    }
    fn update(&mut self) {
        *self = Self::new(
            self.suite,
            self.suite.derive(&self.secret, b"traffic upd", &[]),
        );
    }
    fn nonce(&mut self) -> io::Result<aead::Nonce> {
        let mut nonce = self.iv;
        for (byte, seq) in nonce[4..].iter_mut().zip(self.seq.to_be_bytes()) {
            *byte ^= seq;
        }
        self.seq = self
            .seq
            .checked_add(1)
            .ok_or_else(|| bad_record("TLS sequence exhausted"))?;
        Ok(aead::Nonce::assume_unique_for_key(nonce))
    }
    fn seal(&mut self, kind: u8, data: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
        let size = data.len() + 1 + self.suite.aead().tag_len();
        let header = [APPLICATION, 3, 3, (size >> 8) as u8, size as u8];
        out.reserve(HEADER + size);
        out.extend_from_slice(&header);
        let start = out.len();
        out.extend_from_slice(data);
        out.push(kind);
        let nonce = self.nonce()?;
        let tag = self
            .key
            .seal_in_place_separate_tag(nonce, aead::Aad::from(header), &mut out[start..])
            .map_err(|_| bad_record("TLS encryption failed"))?;
        out.extend_from_slice(tag.as_ref());
        Ok(())
    }
    fn open(&mut self, record: &mut Vec<u8>) -> io::Result<u8> {
        let nonce = self.nonce()?;
        let (header, body) = record.split_at_mut(HEADER);
        let plain = self
            .key
            .open_in_place(nonce, aead::Aad::from(header), body)
            .map_err(|_| bad_record("invalid TLS record tag"))?;
        let len = plain
            .iter()
            .rposition(|b| *b != 0)
            .filter(|n| *n <= MAX_PLAIN)
            .ok_or_else(|| bad_record("invalid TLS inner plaintext"))?;
        let kind = plain[len];
        record.truncate(HEADER + len);
        Ok(kind)
    }
    fn finished(&self, hash: &[u8]) -> Secret {
        let key = self.suite.derive(&self.secret, b"finished", &[]);
        self.suite.extract(&key, hash)
    }
}
fn record_size(header: &[u8]) -> io::Result<usize> {
    let n = length(&header[3..5]);
    if header[..3] != [APPLICATION, 3, 3] || !(17..=MAX_CIPHER).contains(&n) {
        return Err(bad_record("invalid encrypted TLS record header"));
    }
    Ok(n + HEADER)
}

pub(super) struct Handshake {
    transcript: digest::Context,
    master: Secret,
    client: Traffic,
    server: Traffic,
    pending: BytesMut,
    client_random: [u8; 32],
    keylog: Option<Arc<KeyLog>>,
}
impl Handshake {
    pub fn new(
        suite: Suite,
        shared: &[u8],
        ch: &[u8],
        sh: &[u8],
        keylog: Option<Arc<KeyLog>>,
    ) -> Self {
        let mut transcript = digest::Context::new(suite.hash());
        let empty = transcript.clone().finish();
        transcript.update(ch);
        transcript.update(sh);
        let hash = transcript.clone().finish();
        let zeros = &[0u8; 48][..suite.hash().output_len()];
        let early = suite.extract(zeros, zeros);
        let hs = suite.extract(&suite.derive(&early, b"derived", empty.as_ref()), shared);
        let master = suite.extract(&suite.derive(&hs, b"derived", empty.as_ref()), zeros);
        let traffic = |label: &[u8]| Traffic::new(suite, suite.derive(&hs, label, hash.as_ref()));
        let client = traffic(b"c hs traffic");
        let server = traffic(b"s hs traffic");
        let mut client_random = [0; 32];
        if ch.len() >= 38 {
            client_random.copy_from_slice(&ch[6..38]);
        }
        if let Some(log) = &keylog {
            log.log(
                "CLIENT_HANDSHAKE_TRAFFIC_SECRET",
                &client_random,
                &client.secret,
            );
            log.log(
                "SERVER_HANDSHAKE_TRAFFIC_SECRET",
                &client_random,
                &server.secret,
            );
        }
        Self {
            transcript,
            master,
            client,
            server,
            pending: BytesMut::new(),
            client_random,
            keylog,
        }
    }
    pub fn commit(&mut self, msg: &[u8]) {
        self.transcript.update(msg);
    }
    pub fn verify_input(&self) -> Vec<u8> {
        let mut input = vec![0x20; 64];
        input.extend_from_slice(b"TLS 1.3, server CertificateVerify\0");
        input.extend_from_slice(self.transcript.clone().finish().as_ref());
        input
    }
    pub fn finished(&self, server: bool) -> Vec<u8> {
        let traffic = if server { &self.server } else { &self.client };
        message(
            20,
            &traffic.finished(self.transcript.clone().finish().as_ref()),
        )
    }
    pub fn send(&mut self, server: bool, msg: &[u8], out: &mut Vec<u8>) -> Result<()> {
        self.commit(msg);
        let traffic = if server {
            &mut self.server
        } else {
            &mut self.client
        };
        for chunk in msg.chunks(MAX_PLAIN) {
            traffic.seal(HANDSHAKE, chunk, out)?;
        }
        Ok(())
    }
    pub async fn receive(
        &mut self,
        io: &mut BoxedStream,
        kind: u8,
        from_server: bool,
    ) -> Result<bytes::BytesMut> {
        let mut record = vec![0; HEADER];
        for _ in 0..128 {
            if self.pending.len() >= 4 {
                let size = 4 + length(&self.pending[1..4]);
                if self.pending[0] != kind || size > MAX_HANDSHAKE {
                    return Err(invalid("unexpected TLS handshake message"));
                }
                if self.pending.len() >= size {
                    if kind == 20 && self.pending.len() != size {
                        return Err(invalid("trailing TLS Finished data"));
                    }
                    return Ok(self.pending.split_to(size));
                }
            }
            io.read_exact(&mut record[..HEADER]).await?;
            if record[..HEADER] == CCS[..HEADER]
                && self.pending.is_empty()
                && io.read_u8().await? == 1
            {
                continue;
            }
            record.resize(record_size(&record)?, 0);
            io.read_exact(&mut record[HEADER..]).await?;
            let traffic = if from_server {
                &mut self.server
            } else {
                &mut self.client
            };
            if traffic.open(&mut record)? != HANDSHAKE || record.len() == HEADER {
                return Err(invalid("expected encrypted handshake"));
            }
            self.pending.extend_from_slice(&record[HEADER..]);
        }
        Err(invalid("too many TLS handshake fragments"))
    }
    // Application keys are bound to the transcript through the server Finished,
    // not through the client's Finished.
    pub fn application(&self) -> Application {
        let suite = self.client.suite;
        let hash = self.transcript.clone().finish();
        let traffic =
            |label: &[u8]| Traffic::new(suite, suite.derive(&self.master, label, hash.as_ref()));
        let client = traffic(b"c ap traffic");
        let server = traffic(b"s ap traffic");
        if let Some(log) = &self.keylog {
            log.log(
                "CLIENT_TRAFFIC_SECRET_0",
                &self.client_random,
                &client.secret,
            );
            log.log(
                "SERVER_TRAFFIC_SECRET_0",
                &self.client_random,
                &server.secret,
            );
            log.log(
                "EXPORTER_SECRET",
                &self.client_random,
                &suite.derive(&self.master, b"exp master", hash.as_ref()),
            );
        }
        Application { client, server }
    }
}
pub(super) struct Application {
    client: Traffic,
    server: Traffic,
}
impl Application {
    pub fn stream(
        self,
        io: BoxedStream,
        server: bool,
        name: String,
        alpn: Option<Vec<u8>>,
    ) -> BoxedStream {
        let (rx, tx) = if server {
            (self.client, self.server)
        } else {
            (self.server, self.client)
        };
        let layer = Records {
            io,
            name,
            alpn,
            rx,
            tx,
            input: Vec::new(),
            read: 0,
            plain: false,
            output: Vec::new(),
            sent: 0,
            post: BytesMut::new(),
            eof: false,
            shutdown: false,
        };
        Box::new(Switchable {
            layer,
            handle: RawBypassHandle {
                is_tls13: true,
                ..Default::default()
            },
            raw_write: false,
        })
    }
}
struct Records {
    io: BoxedStream,
    name: String,
    alpn: Option<Vec<u8>>,
    rx: Traffic,
    tx: Traffic,
    input: Vec<u8>,
    read: usize,
    plain: bool,
    output: Vec<u8>,
    sent: usize,
    post: BytesMut,
    eof: bool,
    shutdown: bool,
}
impl Layer for Records {
    fn io(&self) -> &BoxedStream {
        &self.io
    }
    fn io_mut(&mut self) -> &mut BoxedStream {
        &mut self.io
    }
    fn alpn(&self) -> Option<&[u8]> {
        self.alpn.as_deref()
    }
    fn name(&self) -> Option<&str> {
        (!self.name.is_empty()).then_some(&self.name)
    }
}
impl Records {
    fn drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.sent < self.output.len() {
            let n = ready!(Pin::new(&mut self.io).poll_write(cx, &self.output[self.sent..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.sent += n;
        }
        self.output.clear();
        self.sent = 0;
        Poll::Ready(Ok(()))
    }
    fn update_keys(&mut self) -> io::Result<()> {
        self.tx
            .seal(HANDSHAKE, &[24, 0, 0, 1, 0], &mut self.output)?;
        self.tx.update();
        Ok(())
    }
    fn post_handshake(&mut self) -> io::Result<()> {
        self.post.extend_from_slice(&self.input[HEADER..]);
        while self.post.len() >= 4 {
            let total = 4 + length(&self.post[1..4]);
            if total > MAX_HANDSHAKE {
                return Err(bad_record("oversized TLS post-handshake message"));
            }
            if self.post.len() < total {
                break;
            }
            match self.post[0] {
                4 => {} // NewSessionTicket: REALITY does not resume sessions.
                24 if total == 5 && self.post.len() == total && self.post[4] <= 1 => {
                    self.rx.update();
                    if self.post[4] == 1 && !self.shutdown {
                        self.update_keys()?;
                    }
                }
                _ => return Err(bad_record("unexpected TLS post-handshake message")),
            }
            self.post.advance(total);
        }
        Ok(())
    }
}
impl AsyncRead for Records {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if this.eof {
                return Poll::Ready(Ok(()));
            }
            if this.plain {
                let n = buf.remaining().min(this.input.len() - this.read);
                buf.put_slice(&this.input[this.read..this.read + n]);
                this.read += n;
                if this.read == this.input.len() {
                    this.input.clear();
                    this.plain = false;
                    this.read = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if !this.output.is_empty()
                && let Poll::Ready(result) = this.drain(cx)
            {
                result?;
            }
            if this.input.is_empty() {
                this.input.resize(HEADER, 0);
            }
            while this.read < this.input.len() {
                let mut dst = ReadBuf::new(&mut this.input[this.read..]);
                ready!(Pin::new(&mut this.io).poll_read(cx, &mut dst))?;
                if dst.filled().is_empty() {
                    if this.read == 0 && this.post.is_empty() {
                        this.eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                }
                this.read += dst.filled().len();
                if this.read == HEADER {
                    this.input.resize(record_size(&this.input)?, 0);
                }
            }
            let kind = this.rx.open(&mut this.input)?;
            if !this.post.is_empty() && kind != HANDSHAKE {
                return Poll::Ready(Err(bad_record("interleaved TLS handshake")));
            }
            match kind {
                APPLICATION if this.input.len() > HEADER => {
                    this.plain = true;
                    this.read = HEADER;
                    continue;
                }
                APPLICATION => {}
                ALERT if matches!(&this.input[HEADER..], [_, 0]) => this.eof = true,
                HANDSHAKE => this.post_handshake()?,
                _ => return Poll::Ready(Err(bad_record("unexpected TLS content or fatal alert"))),
            }
            this.read = 0;
            this.input.clear();
        }
    }
}
impl AsyncWrite for Records {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.shutdown {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        ready!(this.drain(cx))?;
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        // Refresh before reaching the AES-GCM usage limit in RFC 8446 §5.5.
        if this.tx.seq >= 1 << 24 {
            this.update_keys()?;
        }
        let n = buf.len().min(MAX_PLAIN);
        this.tx.seal(APPLICATION, &buf[..n], &mut this.output)?;
        if let Poll::Ready(result) = this.drain(cx) {
            result?;
        }
        Poll::Ready(Ok(n))
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.drain(cx))?;
        Pin::new(&mut this.io).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.shutdown {
            this.tx.seal(ALERT, &[1, 0], &mut this.output)?;
            this.shutdown = true;
        }
        ready!(this.drain(cx))?;
        Pin::new(&mut this.io).poll_shutdown(cx)
    }
}
