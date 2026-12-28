use super::{
    inbound::{Server, User},
    protocol::*,
};
use bytes::Bytes;
use rand::{Rng, RngCore, rngs::OsRng};
use std::{
    io,
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use xray_common::{
    AddressFamily, AsyncStream, BoxedStream, Destination, Network, Result, XrayError, prefixed,
};

const FIXED: usize = 11 + TAG;
const MAX_CHUNK: usize = u16::MAX as usize;

struct Chunks {
    cipher: Cipher,
    counter: u128,
}

impl Chunks {
    fn new(key: &Key, salt: &[u8]) -> Self {
        Self {
            cipher: key.session(salt),
            counter: 0,
        }
    }

    fn nonce(&mut self) -> Result<[u8; 12]> {
        if self.counter >= 1u128 << 96 {
            return Err(invalid());
        }
        let mut nonce = [0; 12];
        nonce.copy_from_slice(&self.counter.to_le_bytes()[..12]);
        self.counter += 1;
        Ok(nonce)
    }

    fn encrypt(&mut self, data: &mut Vec<u8>, start: usize) -> Result<()> {
        let nonce = self.nonce()?;
        seal(self.cipher.as_ref(), &nonce, data, start)
    }

    fn decrypt<'a>(&mut self, data: &'a mut [u8]) -> Result<&'a [u8]> {
        let nonce = self.nonce()?;
        Ok(open(self.cipher.as_ref(), &nonce, data)?)
    }
}

struct Response {
    key: Arc<Key>,
    request_salt: Vec<u8>,
}

impl Response {
    fn header_len(&self) -> usize {
        self.request_salt.len() * 2 + FIXED
    }

    fn read(&self, buf: &mut [u8]) -> Result<(Chunks, usize)> {
        let (salt, fixed) = buf.split_at_mut(self.request_salt.len());
        let mut chunks = Chunks::new(&self.key, salt);
        let mut header = chunks.decrypt(fixed)?;
        verify(&mut header, SERVER, now())?;
        if !header.starts_with(&self.request_salt) {
            return Err(XrayError::Auth(
                "incorrect Shadowsocks 2022 request salt".into(),
            ));
        }
        let len = u16::from_be_bytes(
            header[self.request_salt.len()..]
                .try_into()
                .map_err(|_| invalid())?,
        );
        Ok((chunks, usize::from(len)))
    }

    fn write(&self, buf: &mut Vec<u8>, len: u16) -> Result<Chunks> {
        let n = self.request_salt.len();
        buf.resize(n, 0);
        OsRng.fill_bytes(buf);
        let mut chunks = Chunks::new(&self.key, buf);
        buf.push(SERVER);
        buf.extend_from_slice(&now().to_be_bytes());
        buf.extend_from_slice(&self.request_salt);
        buf.extend_from_slice(&len.to_be_bytes());
        chunks.encrypt(buf, n)?;
        Ok(chunks)
    }
}

enum Direction {
    Response(Response),
    Body(Chunks),
}

pub(super) async fn connect(
    mut stream: BoxedStream,
    keys: &Keys,
    dest: &Destination,
    early: &[u8],
) -> Result<BoxedStream> {
    let mut salt = vec![0; keys.user.method.size()];
    OsRng.fill_bytes(&mut salt);
    let mut chunks = Chunks::new(&keys.user, &salt);
    let pad = if early.len() < MAX_PADDING {
        rand::thread_rng().gen_range(1..=MAX_PADDING)
    } else {
        0
    };
    let fixed = salt.len() + keys.identities.len() * 16;
    let variable = fixed + FIXED;
    let mut frame = Vec::with_capacity(variable + 32 + pad + early.len() + TAG);
    frame.extend_from_slice(&salt);
    for (key, next) in keys.hops() {
        frame.extend_from_slice(&key.identity(&salt)?.encrypt(next)?);
    }
    // Build the variable chunk first, so its exact length is known before sealing.
    frame.resize(variable, 0);
    dest.encode(AddressFamily::SocksStyle, &mut frame)?;
    frame.extend_from_slice(&(pad as u16).to_be_bytes());
    frame.resize(frame.len() + pad, 0);
    frame.extend_from_slice(early);
    let len = u16::try_from(frame.len() - variable).map_err(|_| invalid())?;
    frame[fixed] = CLIENT;
    frame[fixed + 1..fixed + 9].copy_from_slice(&now().to_be_bytes());
    frame[fixed + 9..fixed + 11].copy_from_slice(&len.to_be_bytes());
    let nonce = chunks.nonce()?;
    let tag = chunks
        .cipher
        .seal_detached(&nonce, &mut frame[fixed..fixed + 11])?;
    frame[fixed + 11..variable].copy_from_slice(&tag);
    chunks.encrypt(&mut frame, variable)?;
    stream.write_all(&frame).await?;
    stream.flush().await?;
    let response = Response {
        key: keys.user.clone(),
        request_salt: salt,
    };
    Ok(Box::new(Stream::new(
        stream,
        Direction::Response(response),
        Direction::Body(chunks),
    )))
}

pub(super) async fn accept(
    mut stream: BoxedStream,
    server: &Server,
) -> Result<(BoxedStream, Destination, Arc<User>)> {
    let n = server.master.method.size();
    let fixed = n + if server.single.is_none() { 16 } else { 0 };
    let mut header = vec![0; if server.relay { 8192 } else { fixed + FIXED }];
    // SIP022 requires the complete fixed header in the first read. A relay
    // consumes one identity only and forwards the remaining bytes together.
    let read = stream.read(&mut header).await?;
    if read < fixed || (!server.relay && read != header.len()) {
        return Err(invalid());
    }
    header.truncate(read);
    let salt = &header[..n];
    let user = if let Some(user) = &server.single {
        user.clone()
    } else {
        let hash = server
            .master
            .identity(salt)?
            .decrypt(header[n..fixed].try_into().map_err(|_| invalid())?)?;
        server.lookup(hash)?
    };
    if let Some(target) = &user.relay {
        header.copy_within(..n, 16);
        return Ok((
            prefixed(stream, Bytes::from(header).slice(16..)),
            target.clone(),
            user,
        ));
    }
    let mut chunks = Chunks::new(&user.key, salt);
    let (salt, rest) = header.split_at_mut(n);
    let mut plain = chunks.decrypt(&mut rest[fixed - n..])?;
    verify(&mut plain, CLIENT, now())?;
    let len = usize::from(u16::from_be_bytes(take(&mut plain)?));
    if len == 0 {
        return Err(invalid());
    }
    let mut variable = vec![0; len + TAG];
    stream.read_exact(&mut variable).await?;
    let mut body = chunks.decrypt(&mut variable)?;
    let target = Destination::read_from(&mut body, AddressFamily::SocksStyle, Network::TCP).await?;
    if skip_padding(&mut body)? == 0 && body.is_empty() {
        return Err(invalid());
    }
    if !server.salts.Check(salt) {
        return Err(XrayError::Auth("replayed Shadowsocks 2022 salt".into()));
    }
    let offset = len - body.len();
    header.truncate(n);
    let response = Response {
        key: user.key.clone(),
        request_salt: header,
    };
    let mut stream = Stream::new(
        stream,
        Direction::Body(chunks),
        Direction::Response(response),
    );
    if offset < len {
        variable.truncate(len);
        stream.input = variable;
        stream.read_state = ReadState::Plain(offset);
    }
    Ok((Box::new(stream), target, user))
}

enum ReadState {
    Length,
    Payload(usize),
    Plain(usize),
}

struct Stream {
    inner: BoxedStream,
    rx: Direction,
    input: Vec<u8>,
    filled: usize,
    read_state: ReadState,
    tx: Direction,
    output: Vec<u8>,
    sent: usize,
    writing: usize,
}

fn malformed(e: XrayError) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e)
}

impl Stream {
    fn new(inner: BoxedStream, rx: Direction, tx: Direction) -> Self {
        Self {
            inner,
            rx,
            input: Vec::new(),
            filled: 0,
            read_state: ReadState::Length,
            tx,
            output: Vec::new(),
            sent: 0,
            writing: 0,
        }
    }

    fn decode(&mut self) -> Result<()> {
        let len = match &mut self.rx {
            Direction::Response(response) => {
                let (chunks, len) = response.read(&mut self.input)?;
                self.rx = Direction::Body(chunks);
                len
            }
            Direction::Body(chunks) => {
                let mut data = chunks.decrypt(&mut self.input)?;
                if matches!(self.read_state, ReadState::Payload(_)) {
                    let len = data.len();
                    self.input.truncate(len);
                    self.read_state = ReadState::Plain(0);
                    return Ok(());
                }
                let len = usize::from(u16::from_be_bytes(take(&mut data)?));
                if len == 0 {
                    return Err(invalid());
                }
                len
            }
        };
        self.read_state = if len == 0 {
            ReadState::Length
        } else {
            ReadState::Payload(len)
        };
        Ok(())
    }

    fn encode(&mut self, data: &[u8]) -> Result<()> {
        let len = u16::try_from(data.len()).map_err(|_| invalid())?;
        self.output.clear();
        self.output.reserve(96 + data.len() + TAG);
        match &mut self.tx {
            Direction::Response(response) => {
                self.tx = Direction::Body(response.write(&mut self.output, len)?);
            }
            Direction::Body(chunks) => {
                self.output.extend_from_slice(&len.to_be_bytes());
                chunks.encrypt(&mut self.output, 0)?;
            }
        }
        if !data.is_empty() {
            let start = self.output.len();
            self.output.extend_from_slice(data);
            let Direction::Body(chunks) = &mut self.tx else {
                unreachable!()
            };
            chunks.encrypt(&mut self.output, start)?;
        }
        self.writing = data.len();
        Ok(())
    }

    fn drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.sent < self.output.len() {
            let n = ready!(Pin::new(&mut self.inner).poll_write(cx, &self.output[self.sent..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.sent += n;
        }
        self.output.clear();
        self.sent = 0;
        Poll::Ready(Ok(()))
    }
}

impl AsyncStream for Stream {
    fn local_addr(&self) -> Option<SocketAddr> {
        self.inner.local_addr()
    }
    fn peer_addr(&self) -> Option<SocketAddr> {
        self.inner.peer_addr()
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            let size = match s.read_state {
                ReadState::Plain(offset) => {
                    let n = (s.input.len() - offset).min(buf.remaining());
                    buf.put_slice(&s.input[offset..offset + n]);
                    s.read_state = if offset + n == s.input.len() {
                        s.input.clear();
                        ReadState::Length
                    } else {
                        ReadState::Plain(offset + n)
                    };
                    return Poll::Ready(Ok(()));
                }
                ReadState::Length => match &s.rx {
                    Direction::Response(response) => response.header_len(),
                    Direction::Body(_) => 2 + TAG,
                },
                ReadState::Payload(len) => len + TAG,
            };
            if s.filled == 0 {
                s.input.clear();
            }
            // Vec::reserve guarantees len + additional (not raw capacity).
            s.input.reserve(size - s.filled);
            while s.filled < size {
                let rem = size - s.filled;
                let spare = &mut s.input.spare_capacity_mut()[..rem];
                let mut read = ReadBuf::uninit(spare);
                ready!(Pin::new(&mut s.inner).poll_read(cx, &mut read))?;
                let n = read.filled().len();
                if n == 0
                    && s.filled == 0
                    && matches!(s.read_state, ReadState::Length)
                    && matches!(s.rx, Direction::Body(_))
                {
                    return Poll::Ready(Ok(()));
                }
                if n == 0 || (matches!(s.rx, Direction::Response(_)) && n < size) {
                    return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                }
                // SAFETY: poll_read initialized exactly `n` bytes at s.filled..s.filled + n.
                unsafe { s.input.set_len(s.filled + n) };
                s.filled += n;
            }
            s.filled = 0;
            s.decode().map_err(malformed)?;
        }
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let s = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if s.output.is_empty() {
            s.encode(&buf[..buf.len().min(MAX_CHUNK)])
                .map_err(malformed)?;
        }
        ready!(s.drain(cx))?;
        Poll::Ready(Ok(s.writing))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        ready!(s.drain(cx))?;
        Pin::new(&mut s.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        if matches!(s.tx, Direction::Response(_)) {
            s.encode(&[]).map_err(malformed)?;
        }
        ready!(s.drain(cx))?;
        Pin::new(&mut s.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine, engine::general_purpose::STANDARD};

    #[tokio::test]
    async fn growing_multichunk_stream_roundtrips_without_buffer_panic() {
        let key_b64 = STANDARD.encode(b"0123456789abcdef");
        let keys = Keys::parse(Method::Aes128, &key_b64).unwrap();
        let (client_io, server_io) = tokio::io::duplex(256 * 1024);
        let dest: Destination = "tcp:127.0.0.1:443".parse().unwrap();
        let cfg: xray_config::ShadowsocksServerConfig = serde_json::from_value(serde_json::json!({
            "method": "2022-blake3-aes-128-gcm",
            "password": key_b64,
            "network": "tcp"
        }))
        .unwrap();
        let server = Server::new(cfg).unwrap();
        let srv_task = tokio::spawn(async move {
            let (mut stream, _, _) = accept(Box::new(server_io), &server).await.unwrap();
            let mut got = Vec::new();
            stream.read_to_end(&mut got).await.unwrap();
            got
        });
        let mut client = connect(Box::new(client_io), &keys, &dest, b"")
            .await
            .unwrap();
        let mut expected = Vec::new();
        for (i, len) in [1024usize, 4096, 24567, 32784, 65535, 131072]
            .into_iter()
            .enumerate()
        {
            let chunk = vec![(i as u8).wrapping_mul(37).wrapping_add(11); len];
            client.write_all(&chunk).await.unwrap();
            expected.extend_from_slice(&chunk);
        }
        client.shutdown().await.unwrap();
        let got = srv_task.await.unwrap();
        assert_eq!(got.len(), expected.len());
        assert_eq!(got, expected);
    }
}
