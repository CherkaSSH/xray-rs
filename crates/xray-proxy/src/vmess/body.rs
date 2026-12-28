//! Directional VMess record protection. Stream reads can span records; plain
//! CmdUDP instead exposes each complete record as exactly one datagram.

use bytes::Bytes;
use md5::{Digest, Md5};
use rand::{RngCore, rngs::OsRng};
use ring::aead::{AES_128_GCM, Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use xray_common::{
    AsyncStream, BoxedStream, Destination, PacketConn, Result, UdpPacket, XrayError,
    crypto::{KDF16, ShakeSizeParser},
};

use super::{
    aead::{self, Key, LEN, TAG},
    encoding::{AUTH_LENGTH, CHUNK, MASK, Material, PADDING, Security, Session},
};

const BUFFER: usize = 16384;
#[cfg(not(feature = "low-mem"))]
const IO_BATCH_CAP: usize = 64 * 1024;
#[cfg(feature = "low-mem")]
const IO_BATCH_CAP: usize = 16 * 1024;
#[cfg(not(feature = "low-mem"))]
const READ_BUF_CAP: usize = 80 * 1024;
#[cfg(feature = "low-mem")]
const READ_BUF_CAP: usize = 20 * 1024;

enum Cipher {
    Ring(Box<LessSafeKey>),
    Plain,
}

impl Cipher {
    fn new(security: Security, key: &Key) -> Self {
        match security {
            Security::Aes => {
                let unbound =
                    UnboundKey::new(&AES_128_GCM, key).expect("validated 16-byte VMess AES key");
                Self::Ring(Box::new(LessSafeKey::new(unbound)))
            }
            Security::ChaCha => {
                let mut expanded = [0; 32];
                let first = Md5::digest(key);
                expanded[..16].copy_from_slice(&first);
                expanded[16..].copy_from_slice(&Md5::digest(first));
                let unbound = UnboundKey::new(&CHACHA20_POLY1305, &expanded)
                    .expect("validated 32-byte VMess ChaCha key");
                Self::Ring(Box::new(LessSafeKey::new(unbound)))
            }
            Security::None | Security::Zero => Self::Plain,
        }
    }

    fn overhead(&self) -> usize {
        if matches!(self, Self::Plain) { 0 } else { TAG }
    }

    #[inline(always)]
    fn seal(&self, nonce: &[u8; 12], data: &mut [u8]) -> io::Result<()> {
        let Self::Ring(cipher) = self else {
            return Ok(());
        };
        let split = data.len() - TAG;
        let (body, tag_slot) = data.split_at_mut(split);
        let tag = cipher
            .seal_in_place_separate_tag(Nonce::assume_unique_for_key(*nonce), Aad::empty(), body)
            .map_err(|_| io::Error::other("failed to seal VMess record"))?;
        tag_slot.copy_from_slice(tag.as_ref());
        Ok(())
    }

    #[inline(always)]
    fn open(&self, nonce: &[u8; 12], data: &mut [u8]) -> io::Result<()> {
        let Self::Ring(cipher) = self else {
            return Ok(());
        };
        cipher
            .open_in_place(Nonce::assume_unique_for_key(*nonce), Aad::empty(), data)
            .map(|_| ())
            .map_err(|_| invalid("invalid VMess record tag"))
    }
}

fn invalid(error: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}

struct Direction {
    cipher: Cipher,
    length: Option<Cipher>,
    mask: Option<ShakeSizeParser>,
    padding: bool,
    raw: bool,
    nonce: [u8; 12],
    length_nonce: [u8; 12],
    count: u16,
    pad_rng: u64,
}

#[inline(always)]
fn fill_fast_pad(state: &mut u64, mut dst: &mut [u8]) {
    let mut x = *state;
    while dst.len() >= 8 {
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        let word = x.wrapping_mul(0x2545_F491_4F6C_DD1D);
        dst[..8].copy_from_slice(&word.to_le_bytes());
        dst = &mut dst[8..];
    }
    if !dst.is_empty() {
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        let bytes = x.wrapping_mul(0x2545_F491_4F6C_DD1D).to_le_bytes();
        dst.copy_from_slice(&bytes[..dst.len()]);
    }
    *state = x;
}

impl Direction {
    fn new(session: &Session, material: &Material) -> Self {
        // Both directions use the *request* material for authenticated lengths.
        let length = (session.options & AUTH_LENGTH != 0).then(|| {
            Cipher::new(
                session.security,
                &KDF16(&session.request.key, &[b"auth_len"]),
            )
        });
        let padding = session.options & PADDING != 0;
        let mask = (session.options & MASK != 0 && (length.is_none() || padding))
            .then(|| ShakeSizeParser::NewShakeSizeParser(&material.iv));
        let seed = if padding {
            let s = OsRng.next_u64();
            if s == 0 { 0x9E37_79B9_7F4A_7C15 } else { s }
        } else {
            1
        };
        Self {
            cipher: Cipher::new(session.security, &material.key),
            length,
            mask,
            padding,
            raw: session.security == Security::Zero && session.options & CHUNK == 0,
            nonce: material.iv[..12].try_into().expect("nonce prefix"),
            length_nonce: session.request.iv[..12].try_into().expect("nonce prefix"),
            count: 0,
            pad_rng: seed,
        }
    }

    #[inline(always)]
    fn prefix(&self) -> usize {
        if self.length.is_some() { LEN } else { 2 }
    }

    #[inline(always)]
    fn max_payload(&self) -> usize {
        BUFFER - self.prefix() - self.cipher.overhead() - if self.padding { 64 } else { 0 }
    }

    #[inline(always)]
    fn start_record(&mut self) -> (usize, u16) {
        self.nonce[..2].copy_from_slice(&self.count.to_be_bytes());
        self.length_nonce[..2].copy_from_slice(&self.count.to_be_bytes());
        self.count = self.count.wrapping_add(1);
        // GlobalPadding consumes the SHAKE word *before* the length mask.
        let Some(mask) = &mut self.mask else {
            return (0, 0);
        };
        if self.padding && self.length.is_none() {
            return mask.NextPaddingAndSize();
        }
        let padding = if self.padding {
            usize::from(mask.NextPaddingLen())
        } else {
            0
        };
        let xor = if self.length.is_none() {
            mask.NextSize()
        } else {
            0
        };
        (padding, xor)
    }

    #[inline(always)]
    fn encode_append(&mut self, data: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
        let prefix = self.prefix();
        let overhead = self.cipher.overhead();
        let (padding, mask) = self.start_record();
        let size = data.len() + padding + overhead;
        let length = if self.length.is_some() {
            size - TAG
        } else {
            size
        };
        let len = u16::try_from(length).map_err(|_| invalid("oversized VMess record"))?;
        let total = prefix + size;
        let start = out.len();
        out.reserve(total);
        out.extend_from_slice(&(len ^ mask).to_be_bytes());
        if let Some(cipher) = &self.length {
            out.resize(start + prefix, 0);
            cipher.seal(&self.length_nonce, &mut out[start..start + prefix])?;
        }
        out.extend_from_slice(data);
        // SAFETY: body tag bytes and random padding bytes are fully overwritten below.
        unsafe { out.set_len(start + total) };
        let (body, pad) = out[start + prefix..start + total].split_at_mut(size - padding);
        self.cipher.seal(&self.nonce, body)?;
        if !pad.is_empty() {
            fill_fast_pad(&mut self.pad_rng, pad);
        }
        Ok(())
    }

    #[inline(always)]
    fn decode_size(&mut self, prefix: &mut [u8]) -> io::Result<(usize, usize)> {
        let (padding, mask) = self.start_record();
        if let Some(cipher) = &self.length {
            cipher.open(&self.length_nonce, prefix)?;
        }
        let mut size = usize::from(u16::from_be_bytes([prefix[0], prefix[1]]) ^ mask);
        if self.length.is_some() {
            size += TAG;
        }
        if size < padding + self.cipher.overhead() || size > usize::from(u16::MAX) {
            return Err(invalid("invalid VMess record size"));
        }
        Ok((size, padding))
    }
}

enum Phase {
    ResponseLength(Material, u8),
    Response(Material, u8, usize),
    Length,
    Data(usize, usize),
    Done,
}

enum DecodeStep {
    /// Complete plaintext decrypted in-place at `read_buf[start..end]`.
    Plain(usize, usize),
    /// Need at least `usize` buffered bytes in `read_buf[read_pos..read_end]`.
    Need(usize),
    /// Clean stream termination (empty AEAD record).
    Eof,
}

pub(super) struct Body {
    stream: BoxedStream,
    reader: Direction,
    phase: Phase,
    read_buf: Vec<u8>,
    read_pos: usize,
    read_end: usize,
    plain_start: usize,
    plain_end: usize,
    writer: Direction,
    pending: Vec<u8>,
    offset: usize,
    terminate: bool,
}

impl Body {
    pub fn client(stream: BoxedStream, session: Session, no_termination: bool) -> Self {
        let writer = Direction::new(&session, &session.request);
        let reader = Direction::new(&session, &session.response);
        let phase = Phase::ResponseLength(session.response, session.check);
        Self::new(stream, reader, phase, writer, !no_termination)
    }

    pub fn server(stream: BoxedStream, session: Session) -> Self {
        let writer = Direction::new(&session, &session.response);
        let reader = Direction::new(&session, &session.request);
        Self::new(stream, reader, Phase::Length, writer, false)
    }

    fn new(
        stream: BoxedStream,
        reader: Direction,
        phase: Phase,
        writer: Direction,
        terminate: bool,
    ) -> Self {
        Self {
            stream,
            reader,
            phase,
            read_buf: Vec::new(),
            read_pos: 0,
            read_end: 0,
            plain_start: 0,
            plain_end: 0,
            terminate: terminate && !writer.raw,
            writer,
            pending: Vec::new(),
            offset: 0,
        }
    }

    #[inline(always)]
    fn decode_one(&mut self) -> io::Result<DecodeStep> {
        loop {
            let avail = self.read_end - self.read_pos;
            match &self.phase {
                Phase::ResponseLength(material, check) => {
                    if avail < LEN {
                        return Ok(DecodeStep::Need(LEN));
                    }
                    let len = aead::response_length(
                        &material.key,
                        &material.iv,
                        &mut self.read_buf[self.read_pos..self.read_pos + LEN],
                    )
                    .map_err(invalid)?;
                    self.read_pos += LEN;
                    self.phase = Phase::Response(
                        Material {
                            key: material.key,
                            iv: material.iv,
                        },
                        *check,
                        len,
                    );
                }
                Phase::Response(material, check, len) => {
                    let len = *len;
                    if avail < len {
                        return Ok(DecodeStep::Need(len));
                    }
                    aead::check_response(
                        &material.key,
                        &material.iv,
                        *check,
                        &mut self.read_buf[self.read_pos..self.read_pos + len],
                    )
                    .map_err(invalid)?;
                    self.read_pos += len;
                    self.phase = Phase::Length;
                }
                Phase::Length if self.reader.raw => {
                    if avail == 0 {
                        return Ok(DecodeStep::Need(1));
                    }
                    let start = self.read_pos;
                    let end = self.read_end;
                    self.read_pos = end;
                    return Ok(DecodeStep::Plain(start, end));
                }
                Phase::Length => {
                    let n = self.reader.prefix();
                    if avail < n {
                        return Ok(DecodeStep::Need(n));
                    }
                    let (size, padding) = self
                        .reader
                        .decode_size(&mut self.read_buf[self.read_pos..self.read_pos + n])?;
                    self.read_pos += n;
                    self.phase = Phase::Data(size, padding);
                }
                Phase::Data(size, padding) => {
                    let size = *size;
                    let padding = *padding;
                    if avail < size {
                        return Ok(DecodeStep::Need(size));
                    }
                    let start = self.read_pos;
                    let body_end = start + size - padding;
                    self.reader
                        .cipher
                        .open(&self.reader.nonce, &mut self.read_buf[start..body_end])?;
                    self.read_pos = start + size;
                    let plain_end = body_end - self.reader.cipher.overhead();
                    if plain_end == start {
                        self.phase = Phase::Done;
                        return Ok(DecodeStep::Eof);
                    }
                    self.phase = Phase::Length;
                    return Ok(DecodeStep::Plain(start, plain_end));
                }
                Phase::Done => return Ok(DecodeStep::Eof),
            }
        }
    }

    fn poll_fill(&mut self, cx: &mut Context<'_>, need: usize) -> Poll<io::Result<usize>> {
        debug_assert!(self.plain_start == self.plain_end);
        let avail = self.read_end - self.read_pos;
        if avail == 0 {
            self.read_pos = 0;
            self.read_end = 0;
        } else if self.read_pos > 0 {
            let cap = self.read_buf.capacity();
            if cap - self.read_pos < need || cap - self.read_end < 4096 {
                self.read_buf.copy_within(self.read_pos..self.read_end, 0);
                self.read_pos = 0;
                self.read_end = avail;
            }
        }
        self.read_buf.truncate(self.read_end);
        let target_cap = READ_BUF_CAP.max(need + 18);
        if self.read_buf.capacity() < target_cap {
            self.read_buf.reserve(target_cap - self.read_end);
        }
        let spare = self.read_buf.spare_capacity_mut();
        let mut rb = ReadBuf::uninit(spare);
        ready!(Pin::new(&mut self.stream).poll_read(cx, &mut rb))?;
        let n = rb.filled().len();
        self.read_end += n;
        // SAFETY: `poll_read` initialized `n` additional bytes in `spare`.
        unsafe { self.read_buf.set_len(self.read_end) };
        Poll::Ready(Ok(n))
    }

    fn poll_next_record(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Option<Bytes>>> {
        if self.plain_start < self.plain_end {
            let out = Bytes::copy_from_slice(&self.read_buf[self.plain_start..self.plain_end]);
            self.plain_start = 0;
            self.plain_end = 0;
            return Poll::Ready(Ok(Some(out)));
        }
        loop {
            match self.decode_one()? {
                DecodeStep::Plain(start, end) => {
                    return Poll::Ready(Ok(Some(Bytes::copy_from_slice(
                        &self.read_buf[start..end],
                    ))));
                }
                DecodeStep::Eof => return Poll::Ready(Ok(None)),
                DecodeStep::Need(need) => {
                    let n = ready!(self.poll_fill(cx, need))?;
                    if n == 0 {
                        if self.read_pos == self.read_end
                            && matches!(self.phase, Phase::Length | Phase::Done)
                        {
                            return Poll::Ready(Ok(None));
                        }
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "truncated VMess record",
                        )));
                    }
                }
            }
        }
    }

    fn drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.offset < self.pending.len() {
            let written =
                ready!(Pin::new(&mut self.stream).poll_write(cx, &self.pending[self.offset..]))?;
            if written == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.offset += written;
        }
        Poll::Ready(Ok(()))
    }

    pub fn datagrams(self, dest: Destination) -> Box<dyn PacketConn> {
        // PacketConn requires Sync, while BoxedStream is only Send. Packet
        // operations have &mut self, so the lock is never acquired.
        Box::new(Datagrams {
            stream: tokio::sync::Mutex::new(self),
            dest,
        })
    }
}

impl AsyncStream for Body {}

impl AsyncRead for Body {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let start_filled = out.filled().len();
        if this.plain_start < this.plain_end {
            let avail = this.plain_end - this.plain_start;
            let n = out.remaining().min(avail);
            out.put_slice(&this.read_buf[this.plain_start..this.plain_start + n]);
            this.plain_start += n;
            if this.plain_start == this.plain_end {
                this.plain_start = 0;
                this.plain_end = 0;
            }
            if out.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
        }

        loop {
            match this.decode_one()? {
                DecodeStep::Plain(start, end) => {
                    let len = end - start;
                    let n = out.remaining().min(len);
                    out.put_slice(&this.read_buf[start..start + n]);
                    if n < len {
                        this.plain_start = start + n;
                        this.plain_end = end;
                        return Poll::Ready(Ok(()));
                    }
                    if out.remaining() == 0 {
                        return Poll::Ready(Ok(()));
                    }
                }
                DecodeStep::Eof => return Poll::Ready(Ok(())),
                DecodeStep::Need(need) => {
                    if out.filled().len() > start_filled {
                        return Poll::Ready(Ok(()));
                    }
                    let n = ready!(this.poll_fill(cx, need))?;
                    if n == 0 {
                        if this.read_pos == this.read_end
                            && matches!(this.phase, Phase::Length | Phase::Done)
                        {
                            return Poll::Ready(Ok(()));
                        }
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "truncated VMess record",
                        )));
                    }
                }
            }
        }
    }
}

impl AsyncWrite for Body {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.writer.raw {
            return Pin::new(&mut this.stream).poll_write(cx, buf);
        }
        ready!(this.drain(cx))?;
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let max_payload = this.writer.max_payload();
        let batch_end = buf.len().min(IO_BATCH_CAP);
        this.pending.clear();
        let est = batch_end + (batch_end / max_payload + 1) * 98;
        if this.pending.capacity() < est {
            this.pending.reserve(est);
        }
        let mut consumed = 0;
        while consumed < batch_end {
            let chunk = (batch_end - consumed).min(max_payload);
            this.writer
                .encode_append(&buf[consumed..consumed + chunk], &mut this.pending)?;
            consumed += chunk;
        }
        this.offset = 0;
        // Accepted records may still be in flight under backpressure. A
        // cancelled next write cannot consume another nonce or lose this tail.
        if let Poll::Ready(result) = this.drain(cx) {
            result?;
        }
        Poll::Ready(Ok(consumed))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.drain(cx))?;
        Pin::new(&mut this.stream).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.drain(cx))?;
        if this.terminate {
            this.terminate = false;
            this.pending.clear();
            this.writer.encode_append(&[], &mut this.pending)?;
            this.offset = 0;
            ready!(this.drain(cx))?;
        }
        Pin::new(&mut this.stream).poll_shutdown(cx)
    }
}

struct Datagrams {
    stream: tokio::sync::Mutex<Body>,
    dest: Destination,
}

#[async_trait::async_trait]
impl PacketConn for Datagrams {
    async fn read_packet(&mut self) -> Result<UdpPacket> {
        let body = self.stream.get_mut();
        if matches!(body.phase, Phase::Done) {
            return Err(XrayError::Closed);
        }
        let payload = std::future::poll_fn(|cx| body.poll_next_record(cx))
            .await?
            .ok_or(XrayError::Closed)?;
        if payload.is_empty() {
            return Err(XrayError::Closed);
        }
        Ok(UdpPacket {
            payload,
            destination: self.dest.clone(),
            source: None,
        })
    }

    async fn write_packet(&mut self, pkt: UdpPacket) -> Result<()> {
        let stream = self.stream.get_mut();
        if pkt.payload.is_empty() {
            return Ok(());
        }
        if pkt.payload.len() > stream.writer.max_payload() {
            return Err(XrayError::Protocol("oversized VMess datagram".into()));
        }
        stream.write_all(&pkt.payload).await?;
        stream.flush().await?;
        Ok(())
    }

    async fn close(&mut self) -> Result<()> {
        self.stream.get_mut().shutdown().await?;
        Ok(())
    }
}
