use std::{
    io::{self, ErrorKind},
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
};

use aes_gcm::{Aes128Gcm, Aes256Gcm, KeyInit, aead::AeadInPlace};
use bytes::{Buf, BytesMut};
use chacha20poly1305::{ChaCha20Poly1305, XChaCha20Poly1305};
use hkdf::Hkdf;
use md5::{Digest, Md5};
use rand::{RngCore, rngs::OsRng};
use sha1::Sha1;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio_util::codec::{Decoder, FramedRead};
use xray_common::{
    AddressFamily, AsyncStream, BoxedStream, Destination, Network, Result, XrayError,
};
use zeroize::Zeroizing;

use super::User;

pub(super) const TAG: usize = 16;
const SIZE_FRAME: usize = 2 + TAG;
const MAX_CHUNK: usize = 0x3fff;

#[derive(Clone, Copy)]
enum Method {
    Aes128,
    Aes256,
    ChaCha,
    XChaCha,
    Plain,
}

pub(super) struct Key {
    method: Method,
    master: Zeroizing<[u8; 32]>,
}

impl Key {
    pub(super) fn new(method: &str, password: &str) -> Result<Self> {
        let method = match method.to_ascii_lowercase().as_str() {
            "aes-128-gcm" | "aead_aes_128_gcm" => Method::Aes128,
            "aes-256-gcm" | "aead_aes_256_gcm" => Method::Aes256,
            "chacha20-poly1305" | "chacha20-ietf-poly1305" | "aead_chacha20_poly1305" => {
                Method::ChaCha
            }
            "xchacha20-poly1305" | "xchacha20-ietf-poly1305" | "aead_xchacha20_poly1305" => {
                Method::XChaCha
            }
            "none" | "plain" => Method::Plain,
            _ => {
                return Err(XrayError::Config(
                    "unsupported classic Shadowsocks method".into(),
                ));
            }
        };
        let mut key = Self {
            method,
            master: Zeroizing::new([0; 32]),
        };
        if key.salt_len() == 0 {
            return Ok(key);
        }
        if password.is_empty() {
            return Err(XrayError::Config("missing Shadowsocks password".into()));
        }
        // EVP_BytesToKey with no salt and one MD5 iteration per block.
        let (first, second) = key.master.split_at_mut(16);
        first.copy_from_slice(&Md5::digest(password.as_bytes()));
        if !matches!(method, Method::Aes128) {
            second.copy_from_slice(
                &Md5::new()
                    .chain_update(first)
                    .chain_update(password.as_bytes())
                    .finalize(),
            );
        }
        Ok(key)
    }

    pub(super) fn salt_len(&self) -> usize {
        match self.method {
            Method::Plain => 0,
            Method::Aes128 => 16,
            _ => 32,
        }
    }

    pub(super) fn session(&self, salt: &[u8]) -> Session {
        let n = self.salt_len();
        let mut subkey = Zeroizing::new([0; 32]);
        Hkdf::<Sha1>::new(Some(salt), &self.master[..n])
            .expand(b"ss-subkey", &mut subkey[..n])
            .expect("a Shadowsocks key fits in HKDF-SHA1 output");
        let cipher = match self.method {
            Method::Aes128 => Cipher::Aes128(Box::new(Aes128Gcm::new((&subkey[..16]).into()))),
            Method::Aes256 => Cipher::Aes256(Box::new(Aes256Gcm::new((&*subkey).into()))),
            Method::ChaCha => Cipher::ChaCha(ChaCha20Poly1305::new((&*subkey).into())),
            Method::XChaCha => Cipher::XChaCha(XChaCha20Poly1305::new((&*subkey).into())),
            Method::Plain => unreachable!("plaintext bypasses the AEAD codec"),
        };
        Session {
            cipher,
            nonce: [0; 24],
        }
    }
}

impl User {
    pub(super) fn write_salt(&self, wire: &mut Vec<u8>) -> io::Result<()> {
        let n = self.key.salt_len();
        if n == 0 {
            return Ok(());
        }
        wire.resize(n, 0);
        OsRng.try_fill_bytes(wire).map_err(io::Error::other)?;
        // Track transmitted salts as well, so reflected records are not accepted.
        self.check_salt(wire)
    }
}

enum Cipher {
    Aes128(Box<Aes128Gcm>),
    Aes256(Box<Aes256Gcm>),
    ChaCha(ChaCha20Poly1305),
    XChaCha(XChaCha20Poly1305),
}

pub(super) struct Session {
    cipher: Cipher,
    nonce: [u8; 24],
}

fn invalid() -> io::Error {
    io::Error::new(ErrorKind::InvalidData, "invalid Shadowsocks record")
}

impl Session {
    fn advance(&mut self) {
        for b in &mut self.nonce {
            *b = b.wrapping_add(1);
            if *b != 0 {
                break;
            }
        }
    }

    pub(super) fn seal(&mut self, buf: &mut Vec<u8>, start: usize) -> io::Result<()> {
        let data = &mut buf[start..];
        let n = &self.nonce;
        let tag = match &self.cipher {
            Cipher::Aes128(c) => c.encrypt_in_place_detached((&n[..12]).into(), &[], data),
            Cipher::Aes256(c) => c.encrypt_in_place_detached((&n[..12]).into(), &[], data),
            Cipher::ChaCha(c) => c.encrypt_in_place_detached((&n[..12]).into(), &[], data),
            Cipher::XChaCha(c) => c.encrypt_in_place_detached(n.into(), &[], data),
        }
        .map_err(|_| invalid())?;
        buf.extend_from_slice(&tag);
        self.advance();
        Ok(())
    }

    pub(super) fn open(&mut self, buf: &mut [u8]) -> io::Result<()> {
        let (data, tag) = buf.split_at_mut(buf.len().checked_sub(TAG).ok_or_else(invalid)?);
        let tag = (&*tag).into();
        let n = &self.nonce;
        match &self.cipher {
            Cipher::Aes128(c) => c.decrypt_in_place_detached((&n[..12]).into(), &[], data, tag),
            Cipher::Aes256(c) => c.decrypt_in_place_detached((&n[..12]).into(), &[], data, tag),
            Cipher::ChaCha(c) => c.decrypt_in_place_detached((&n[..12]).into(), &[], data, tag),
            Cipher::XChaCha(c) => c.decrypt_in_place_detached(n.into(), &[], data, tag),
        }
        .map_err(|_| invalid())?;
        self.advance();
        Ok(())
    }

    fn length(&mut self, frame: &mut [u8]) -> io::Result<usize> {
        self.open(frame)?;
        let size = usize::from(u16::from_be_bytes([frame[0], frame[1]]));
        if size > MAX_CHUNK {
            return Err(invalid());
        }
        Ok(size)
    }
}

enum Receiver {
    Initial(Arc<[Arc<User>]>),
    Active {
        user: Arc<User>,
        session: Box<Session>,
        length: Option<usize>,
    },
    End,
}

impl Decoder for Receiver {
    type Item = BytesMut;
    type Error = io::Error;

    fn decode(&mut self, src: &mut BytesMut) -> io::Result<Option<Self::Item>> {
        if let Self::Initial(users) = self {
            let mut incomplete = false;
            for user in users.iter() {
                let n = user.key.salt_len();
                if n == 0 {
                    continue;
                }
                if src.len() < n + SIZE_FRAME {
                    incomplete = true;
                    continue;
                }
                let salt = &src[..n];
                let mut session = user.key.session(salt);
                let mut frame = [0; SIZE_FRAME];
                frame.copy_from_slice(&src[n..n + SIZE_FRAME]);
                if let Ok(size) = session.length(&mut frame) {
                    user.check_salt(salt)?;
                    src.advance(n + SIZE_FRAME);
                    *self = Self::Active {
                        user: user.clone(),
                        session: Box::new(session),
                        length: Some(size),
                    };
                    break;
                }
            }
            if matches!(self, Self::Initial(_)) {
                return if incomplete { Ok(None) } else { Err(invalid()) };
            }
        }
        let Self::Active {
            session, length, ..
        } = self
        else {
            return Ok(None);
        };
        if length.is_none() {
            if src.len() < SIZE_FRAME {
                return Ok(None);
            }
            *length = Some(session.length(&mut src[..SIZE_FRAME])?);
            src.advance(SIZE_FRAME);
        }
        let size = length.expect("length frame was consumed");
        if src.len() < size + TAG {
            src.reserve(size + TAG - src.len());
            return Ok(None);
        }
        session.open(&mut src[..size + TAG])?;
        let chunk = src.split_to(size);
        src.advance(TAG);
        *length = None;
        if size == 0 {
            *self = Self::End;
        }
        Ok(Some(chunk))
    }

    fn decode_eof(&mut self, src: &mut BytesMut) -> io::Result<Option<Self::Item>> {
        let chunk = self.decode(src)?;
        if chunk.is_none()
            && (!src.is_empty()
                || matches!(
                    self,
                    Self::Active {
                        length: Some(_),
                        ..
                    }
                ))
        {
            return Err(io::Error::new(
                ErrorKind::UnexpectedEof,
                "truncated Shadowsocks record",
            ));
        }
        Ok(chunk)
    }
}

struct Reader {
    frames: FramedRead<BoxedStream, Receiver>,
    data: BytesMut,
}

impl Reader {
    fn new(stream: BoxedStream, users: Arc<[Arc<User>]>) -> Self {
        Self {
            frames: FramedRead::new(stream, Receiver::Initial(users)),
            data: BytesMut::new(),
        }
    }
}

impl AsyncRead for Reader {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 || matches!(this.frames.decoder(), Receiver::End) {
            return Poll::Ready(Ok(()));
        }
        if this.data.is_empty() {
            let frame = futures_util::Stream::poll_next(Pin::new(&mut this.frames), cx);
            let Some(frame) = ready!(frame) else {
                return Poll::Ready(Ok(()));
            };
            this.data = frame?;
        }
        let n = this.data.len().min(buf.remaining());
        buf.put_slice(&this.data[..n]);
        this.data.advance(n);
        Poll::Ready(Ok(()))
    }
}

struct Stream {
    reader: Reader,
    sender: Session,
    wire: Vec<u8>,
    sent: usize,
    queued: bool,
}

impl Stream {
    fn wrap(reader: Reader, user: &User) -> io::Result<BoxedStream> {
        let mut wire = Vec::with_capacity(user.key.salt_len() + SIZE_FRAME + TAG + 259);
        user.write_salt(&mut wire)?;
        let sender = user.key.session(&wire);
        Ok(Box::new(Self {
            reader,
            sender,
            wire,
            sent: 0,
            queued: false,
        }))
    }

    fn socket(&mut self) -> &mut BoxedStream {
        self.reader.frames.get_mut()
    }

    fn drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.queued {
            return Poll::Ready(Ok(()));
        }
        let mut socket = Pin::new(self.reader.frames.get_mut());
        while self.sent < self.wire.len() {
            let n = ready!(socket.as_mut().poll_write(cx, &self.wire[self.sent..]))?;
            if n == 0 {
                return Poll::Ready(Err(ErrorKind::WriteZero.into()));
            }
            self.sent += n;
        }
        self.wire.clear();
        self.sent = 0;
        self.queued = false;
        Poll::Ready(Ok(()))
    }
}

impl AsyncStream for Stream {
    fn local_addr(&self) -> Option<SocketAddr> {
        self.reader.frames.get_ref().local_addr()
    }
    fn peer_addr(&self) -> Option<SocketAddr> {
        self.reader.frames.get_ref().peer_addr()
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        // Keep the write side moving for a caller switching from write_all to read.
        // Never block a simultaneous read on the peer draining its receive buffer.
        if let Poll::Ready(result) = self.drain(cx) {
            result?;
        }
        Pin::new(&mut self.reader).poll_read(cx, buf)
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        // The initial salt goes in the same write as the first record.
        ready!(this.drain(cx))?;
        let size = data.len().min(MAX_CHUNK);
        this.wire.reserve(SIZE_FRAME + size + TAG);
        let start = this.wire.len();
        this.wire.extend_from_slice(&(size as u16).to_be_bytes());
        this.sender.seal(&mut this.wire, start)?;
        this.wire.extend_from_slice(&data[..size]);
        this.sender.seal(&mut this.wire, start + SIZE_FRAME)?;
        // One frame may remain queued if the transport applies backpressure.
        this.queued = true;
        if let Poll::Ready(result) = this.drain(cx) {
            result?;
        }
        Poll::Ready(Ok(size))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.drain(cx))?;
        Pin::new(self.socket()).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.drain(cx))?;
        Pin::new(self.socket()).poll_shutdown(cx)
    }
}

pub(super) async fn request(
    stream: BoxedStream,
    user: Arc<User>,
    dest: &Destination,
) -> Result<BoxedStream> {
    let mut stream = if user.key.salt_len() == 0 {
        stream
    } else {
        Stream::wrap(Reader::new(stream, Arc::from([user.clone()])), &user)?
    };
    let mut header = Vec::with_capacity(259);
    dest.encode(AddressFamily::SocksStyle, &mut header)?;
    stream.write_all(&header).await?;
    stream.flush().await?;
    Ok(stream)
}

async fn read_destination(r: &mut (impl AsyncRead + Unpin)) -> Result<Destination> {
    let ty = [r.read_u8().await? & 0x0f];
    Destination::read_from(
        &mut AsyncReadExt::chain(ty.as_slice(), r),
        AddressFamily::SocksStyle,
        Network::TCP,
    )
    .await
}

pub(super) async fn accept(
    mut stream: BoxedStream,
    users: Arc<[Arc<User>]>,
) -> Result<(Arc<User>, Destination, BoxedStream)> {
    let first = users
        .first()
        .ok_or_else(|| XrayError::Auth("no Shadowsocks users".into()))?;
    if first.key.salt_len() == 0 {
        let dest = read_destination(&mut stream).await?;
        return Ok((first.clone(), dest, stream));
    }
    let mut reader = Reader::new(stream, users);
    let dest = read_destination(&mut reader).await?;
    let Receiver::Active { user, .. } = reader.frames.decoder() else {
        return Err(invalid().into());
    };
    let user = user.clone();
    let stream = Stream::wrap(reader, &user)?;
    Ok((user, dest, stream))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shadowsocks::tests::account;

    async fn roundtrip(method: &str, password: &str, dest: &str, len: usize) -> Result<()> {
        let sender = account(method, password);
        let receiver = account(method, password);
        let dest: Destination = dest.parse()?;
        let (client_io, server_io) = tokio::io::duplex(131072);
        let mut client = request(Box::new(client_io), sender, &dest).await?;
        let users: Arc<[Arc<User>]> = Arc::from([receiver]);
        let (user, parsed, mut server) = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            accept(Box::new(server_io), users),
        )
        .await
        .map_err(|_| XrayError::Timeout)??;
        assert_eq!(user.info.Email, "love@example.com");
        assert_eq!(parsed, dest);
        let payload: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
        let expected = payload.clone();
        let upload = async {
            client.write_all(&payload).await?;
            client.flush().await?;
            Ok::<(), XrayError>(())
        };
        let download = async {
            let mut got = vec![0; expected.len()];
            server.read_exact(&mut got).await?;
            assert_eq!(got, expected);
            Ok::<(), XrayError>(())
        };
        tokio::try_join!(upload, download)?;
        let reply = b"response payload";
        let upload = async {
            server.write_all(reply).await?;
            server.flush().await?;
            Ok::<(), XrayError>(())
        };
        let download = async {
            let mut got = vec![0; reply.len()];
            client.read_exact(&mut got).await?;
            assert_eq!(&got[..], &reply[..]);
            Ok::<(), XrayError>(())
        };
        tokio::try_join!(upload, download)?;
        Ok(())
    }

    #[tokio::test]
    async fn tcp_request_response() -> Result<()> {
        roundtrip("aes-128-gcm", "tcp-password", "tcp:127.0.0.1:1234", 11).await?;
        roundtrip(
            "aes-256-gcm",
            "password",
            "tcp:[2001:4860:4860::8888]:1234",
            11,
        )
        .await?;
        roundtrip(
            "chacha20-ietf-poly1305",
            "password",
            "tcp:example.com:1234",
            11,
        )
        .await?;
        roundtrip(
            "xchacha20-ietf-poly1305",
            "password",
            "tcp:example.com:1234",
            40000,
        )
        .await?;
        roundtrip("none", "", "tcp:127.0.0.1:1234", 11).await?;
        Ok(())
    }

    #[tokio::test]
    async fn multi_user_short_header() -> Result<()> {
        let sender = account("aes-128-gcm", "second");
        let wrong = account("aes-128-gcm", "first");
        let receiver = account("aes-128-gcm", "second");
        let dest: Destination = "tcp:127.0.0.1:53".parse()?;
        let (client_io, server_io) = tokio::io::duplex(4096);
        let mut client = request(Box::new(client_io), sender, &dest).await?;
        let users: Arc<[Arc<User>]> = Arc::from([wrong, receiver.clone()]);
        let (user, parsed, mut server) = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            accept(Box::new(server_io), users),
        )
        .await
        .map_err(|_| XrayError::Timeout)??;
        assert!(Arc::ptr_eq(&user, &receiver));
        assert_eq!(parsed, dest);
        client.write_all(b"after header").await?;
        let mut got = [0; 12];
        server.read_exact(&mut got).await?;
        assert_eq!(&got[..], &b"after header"[..]);
        Ok(())
    }
}
