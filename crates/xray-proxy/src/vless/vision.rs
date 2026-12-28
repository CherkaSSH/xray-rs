use super::encoding::poll_fill;
use bytes::BufMut;
use rand::Rng;
use std::{
    io,
    net::SocketAddr,
    pin::Pin,
    sync::atomic::Ordering,
    task::{Context, Poll, ready},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use xray_common::{AsyncStream, BoxedStream, RawBypassHandle, Result, XrayError};

const CONTINUE: u8 = 0;
const END: u8 = 1;
const DIRECT: u8 = 2;
const BLOCK: usize = 8192 - 21;

#[derive(Clone, Copy)]
pub(super) struct Padding([u32; 4]);
impl Padding {
    pub fn new(seed: &[u32]) -> Result<Self> {
        let values = seed.first_chunk().copied().unwrap_or([900, 500, 900, 256]);
        if values[1] == 0 || values[3] == 0 {
            return Err(XrayError::Config("invalid VLESS padding range".into()));
        }
        Ok(Self(values))
    }

    fn append(self, out: &mut Vec<u8>, cmd: u8, payload: &[u8], long: bool) {
        let [threshold, span, base, short] = self.0;
        let n = payload.len();
        let padding = if long && n < threshold as usize {
            base.saturating_add(rand::thread_rng().gen_range(0..span))
                .saturating_sub(n as u32)
        } else {
            rand::thread_rng().gen_range(0..short)
        };
        let padding = (padding as usize).min(BLOCK - n);
        out.push(cmd);
        out.put_u16(n as u16);
        out.put_u16(padding as u16);
        out.extend_from_slice(payload);
        out.resize(out.len() + padding, 0);
    }

    // Reverse and server-first requests must not wait on an application write.
    pub fn start(self, header: &mut Vec<u8>, id: &[u8; 16]) {
        header.extend_from_slice(id);
        self.append(header, CONTINUE, &[], true);
    }
}

pub(super) fn handle(stream: &BoxedStream) -> Result<RawBypassHandle> {
    stream
        .raw_bypass_handle()
        .filter(|h| h.is_tls13)
        .ok_or_else(|| {
            XrayError::Protocol("Vision requires a direct TLS 1.3 or REALITY connection".into())
        })
}

#[derive(Default)]
struct Traffic {
    packets: u8,
    tls: bool,
    server_hello: bool,
    direct: bool,
}

// Probe the first TLS handshake record separately in each direction. Reads can
// stop anywhere, even in the middle of the supported_versions extension.
#[derive(Default)]
struct Probe {
    bytes: Vec<u8>,
    done: bool,
}
impl Probe {
    fn observe(&mut self, data: &[u8], state: &mut Traffic) {
        if self.done || data.is_empty() || state.direct {
            return;
        }
        if self.bytes.is_empty() && data[0] != 0x16 {
            self.done = true;
            return;
        }
        let n = data.len().min(16645 - self.bytes.len());
        self.bytes.extend_from_slice(&data[..n]);
        let b = &self.bytes;
        if b.len() < 6 {
            return;
        }
        let end = usize::from(u16::from_be_bytes([b[3], b[4]])) + 5;
        self.done = true;
        if b[1] == 3 && b[5] == 1 {
            state.tls = true;
        } else if b[1..3] == [3, 3] && b[5] == 2 && (6..=16645).contains(&end) {
            state.tls = true;
            state.server_hello = true;
            if b.len() < end {
                self.done = false;
                return;
            }
            if let Some(&size) = b[..end].get(43) {
                let offset = 44 + usize::from(size);
                if let Some(tail) = b[..end].get(offset..)
                    && matches!(tail, [0x13, 1..=4, ..])
                    && tail.windows(6).any(|s| s == [0, 43, 0, 2, 3, 4])
                {
                    state.direct = true;
                }
            }
        }
        self.bytes = Vec::new();
    }
}

/// Track partial record headers as well as payloads. A write containing a
/// handshake is never itself a safe place to stop wrapping the connection.
#[derive(Default)]
struct Records {
    header: [u8; 5],
    have: usize,
    remaining: usize,
    invalid: bool,
}
impl Records {
    fn application_end(&mut self, data: &[u8]) -> usize {
        if self.invalid {
            return 0;
        }
        let (mut i, mut end, mut handshake) = (0, 0, false);
        while i < data.len() {
            if self.remaining == 0 {
                let n = (5 - self.have).min(data.len() - i);
                self.header[self.have..self.have + n].copy_from_slice(&data[i..i + n]);
                self.have += n;
                i += n;
                if self.have < 5 {
                    break;
                }
                self.have = 0;
                if !(0x14..=0x17).contains(&self.header[0]) || self.header[1] != 3 {
                    self.invalid = true;
                    return 0;
                }
                self.remaining = usize::from(u16::from_be_bytes([self.header[3], self.header[4]]));
            }
            handshake |= self.header[0] == 0x16;
            let n = self.remaining.min(data.len() - i);
            self.remaining -= n;
            i += n;
            if self.remaining == 0 && self.header[0] == 0x17 {
                end = i;
            }
        }
        if handshake { 0 } else { end }
    }
}

struct Decoder {
    header: [u8; 21],
    pos: usize,
    first: bool,
    content: usize,
    padding: usize,
    command: Option<u8>,
    finished: bool,
    probe: Probe,
}
impl Decoder {
    fn new() -> Self {
        Self {
            header: [0; 21],
            pos: 0,
            first: true,
            content: 0,
            padding: 0,
            command: None,
            finished: false,
            probe: Probe::default(),
        }
    }
}

struct Vision {
    stream: BoxedStream,
    bypass: RawBypassHandle,
    id: [u8; 16],
    traffic: Traffic,
    reader: Decoder,
    writer: Encoder,
}
impl AsyncStream for Vision {
    fn raw_bypass_handle(&self) -> Option<RawBypassHandle> {
        Some(self.bypass.clone())
    }
    fn local_addr(&self) -> Option<SocketAddr> {
        self.stream.local_addr()
    }
    fn peer_addr(&self) -> Option<SocketAddr> {
        self.stream.peer_addr()
    }
    fn alpn(&self) -> Option<&[u8]> {
        self.stream.alpn()
    }
    fn server_name(&self) -> Option<&str> {
        self.stream.server_name()
    }
}

pub(super) fn wrap(
    stream: BoxedStream,
    bypass: RawBypassHandle,
    id: [u8; 16],
    padding: Padding,
    sent_initial: bool,
) -> BoxedStream {
    Box::new(Vision {
        stream,
        bypass,
        id,
        traffic: Traffic::default(),
        reader: Decoder::new(),
        writer: Encoder::new(padding, sent_initial),
    })
}

impl AsyncRead for Vision {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        // A caller can write a request and immediately read, without an explicit
        // flush. Do not steal a waker from an already waiting write half.
        if s.writer.buffered
            && let Poll::Ready(result) = s.drain(cx)
        {
            result?;
        }
        let d = &mut s.reader;
        loop {
            if d.finished {
                return Pin::new(&mut s.stream).poll_read(cx, out);
            }
            if d.command.is_none() {
                let skip = if d.first { 16 } else { 0 };
                match ready!(poll_fill(
                    &mut s.stream,
                    cx,
                    &mut d.header[..skip + 5],
                    &mut d.pos
                )) {
                    Err(e) if e.kind() == io::ErrorKind::UnexpectedEof && d.pos == 0 => {
                        return Poll::Ready(Ok(()));
                    }
                    result => result?,
                }
                if d.first && d.header[..16] != s.id {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid Vision identity",
                    )));
                }
                d.first = false;
                d.pos = 0;
                let h = &d.header[skip..];
                if h[0] > DIRECT {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid Vision command",
                    )));
                }
                d.command = Some(h[0]);
                d.content = usize::from(u16::from_be_bytes([h[1], h[2]]));
                d.padding = usize::from(u16::from_be_bytes([h[3], h[4]]));
                if d.content != 0 {
                    s.traffic.packets = s.traffic.packets.saturating_add(1);
                }
            }
            if d.content != 0 {
                let limit = d.content.min(out.remaining());
                let mut part = ReadBuf::new(out.initialize_unfilled_to(limit));
                ready!(Pin::new(&mut s.stream).poll_read(cx, &mut part))?;
                let n = part.filled().len();
                if n == 0 {
                    return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                }
                d.probe.observe(part.filled(), &mut s.traffic);
                d.content -= n;
                out.advance(n);
                if d.content != 0 || d.padding != 0 {
                    return Poll::Ready(Ok(()));
                }
            }
            while d.padding != 0 {
                let mut scratch = [0; 1024];
                let cap = d.padding.min(scratch.len());
                let mut part = ReadBuf::new(&mut scratch[..cap]);
                ready!(Pin::new(&mut s.stream).poll_read(cx, &mut part))?;
                let n = part.filled().len();
                if n == 0 {
                    return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                }
                d.padding -= n;
            }
            match d.command.take() {
                Some(DIRECT) => {
                    s.bypass.read_bypass.store(true, Ordering::Release);
                    d.finished = true;
                }
                Some(END) => d.finished = true,
                _ => (),
            }
            if !out.filled().is_empty() {
                return Poll::Ready(Ok(()));
            }
        }
    }
}

struct Encoder {
    padding: Padding,
    first: bool,
    probe: Probe,
    records: Records,
    pending: Vec<u8>,
    pos: usize,
    buffered: bool,
    finished: bool,
    switch: bool,
}
impl Encoder {
    fn new(padding: Padding, sent_initial: bool) -> Self {
        Self {
            padding,
            first: !sent_initial,
            probe: Probe::default(),
            records: Records::default(),
            pending: Vec::new(),
            pos: 0,
            buffered: false,
            finished: false,
            switch: false,
        }
    }
    fn encode(&mut self, bytes: &[u8], id: &[u8; 16], state: &mut Traffic) -> usize {
        let bytes = &bytes[..bytes.len().min(65536)];
        self.probe.observe(bytes, state);
        let end = self.records.application_end(bytes);
        let complete = state.tls && end > 0;
        let len = if complete { end } else { bytes.len() };
        if self.first {
            self.pending.extend_from_slice(id);
            self.first = false;
        }
        let mut used = 0;
        for chunk in bytes[..len].chunks(BLOCK) {
            used += chunk.len();
            state.packets = state.packets.saturating_add(1);
            let cmd = if complete && used == len {
                if state.direct { DIRECT } else { END }
            } else if !complete && !state.server_hello && state.packets >= 7 && self.probe.done {
                END
            } else {
                CONTINUE
            };
            self.padding
                .append(&mut self.pending, cmd, chunk, state.tls);
            if cmd != CONTINUE {
                self.finished = true;
                self.switch = cmd == DIRECT;
                break;
            }
        }
        used
    }
}
impl Vision {
    fn drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let w = &mut self.writer;
        while w.pos < w.pending.len() {
            let n = ready!(Pin::new(&mut self.stream).poll_write(cx, &w.pending[w.pos..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            w.pos += n;
        }
        if w.switch {
            // No ciphertext or pending rustls output may cross the Direct boundary.
            ready!(Pin::new(&mut self.stream).poll_flush(cx))?;
            self.bypass.write_bypass.store(true, Ordering::Release);
            w.switch = false;
        }
        if w.finished {
            w.pending = Vec::new();
        } else {
            w.pending.clear();
        }
        w.pos = 0;
        w.buffered = false;
        Poll::Ready(Ok(()))
    }
}
impl AsyncWrite for Vision {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let s = self.get_mut();
        s.writer.buffered = false;
        ready!(s.drain(cx))?;
        if s.writer.finished {
            return Pin::new(&mut s.stream).poll_write(cx, bytes);
        }
        if bytes.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let used = s.writer.encode(bytes, &s.id, &mut s.traffic);
        match s.drain(cx) {
            Poll::Ready(result) => result?,
            Poll::Pending => s.writer.buffered = true,
        }
        Poll::Ready(Ok(used))
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        s.writer.buffered = false;
        ready!(s.drain(cx))?;
        Pin::new(&mut s.stream).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        s.writer.buffered = false;
        ready!(s.drain(cx))?;
        Pin::new(&mut s.stream).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::Ordering;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    fn client_hello() -> Vec<u8> {
        let mut record = vec![0u8; 10];
        record[0] = 0x16;
        record[1] = 3;
        record[2] = 1;
        record[3..5].copy_from_slice(&5u16.to_be_bytes());
        record[5] = 1;
        record[6..].fill(0xaa);
        record
    }

    fn server_hello() -> Vec<u8> {
        let mut record = vec![0u8; 55];
        record[0] = 0x16;
        record[1] = 3;
        record[2] = 3;
        record[3..5].copy_from_slice(&50u16.to_be_bytes());
        record[5] = 2;
        record[43] = 0;
        record[44] = 0x13;
        record[45] = 1;
        record[46..52].copy_from_slice(&[0, 43, 0, 2, 3, 4]);
        record
    }

    fn application_record(payload: &[u8]) -> Vec<u8> {
        let mut record = vec![0u8; 5];
        record[0] = 0x17;
        record[1] = 3;
        record[2] = 3;
        record[3..5].copy_from_slice(&(payload.len() as u16).to_be_bytes());
        record.extend_from_slice(payload);
        record
    }

    #[tokio::test]
    async fn switches_to_direct_after_tls13_server_hello() -> Result<()> {
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            let (client_wire, server_wire) = duplex(1 << 20);
            let id = [7u8; 16];
            let padding = Padding::new(&[])?;
            let client_handle = RawBypassHandle {
                is_tls13: true,
                ..Default::default()
            };
            let server_handle = RawBypassHandle {
                is_tls13: true,
                ..Default::default()
            };
            let mut client = wrap(
                Box::new(client_wire),
                client_handle.clone(),
                id,
                padding,
                false,
            );
            let mut server = wrap(
                Box::new(server_wire),
                server_handle.clone(),
                id,
                padding,
                false,
            );

            let hello = client_hello();
            client.write_all(&hello).await?;
            client.flush().await?;
            let mut received = vec![0; hello.len()];
            server.read_exact(&mut received).await?;
            assert_eq!(received, hello);
            assert!(!client_handle.write_bypass.load(Ordering::Acquire));

            let hello = server_hello();
            server.write_all(&hello).await?;
            server.flush().await?;
            let mut received = vec![0; hello.len()];
            client.read_exact(&mut received).await?;
            assert_eq!(received, hello);

            let data = application_record(b"client application data");
            client.write_all(&data).await?;
            client.flush().await?;
            assert!(client_handle.write_bypass.load(Ordering::Acquire));
            let mut received = vec![0; data.len()];
            server.read_exact(&mut received).await?;
            assert_eq!(received, data);
            let extra = b"raw client bytes";
            client.write_all(extra).await?;
            client.flush().await?;
            let mut received = vec![0; extra.len()];
            server.read_exact(&mut received).await?;
            assert_eq!(received, extra);
            assert!(server_handle.read_bypass.load(Ordering::Acquire));

            let data = application_record(b"server application data");
            server.write_all(&data).await?;
            server.flush().await?;
            assert!(server_handle.write_bypass.load(Ordering::Acquire));
            let mut received = vec![0; data.len()];
            client.read_exact(&mut received).await?;
            assert_eq!(received, data);
            let extra = b"raw server bytes";
            server.write_all(extra).await?;
            server.flush().await?;
            let mut received = vec![0; extra.len()];
            client.read_exact(&mut received).await?;
            assert_eq!(received, extra);
            assert!(client_handle.read_bypass.load(Ordering::Acquire));
            Ok::<_, XrayError>(())
        })
        .await
        .map_err(|_| XrayError::Timeout)??;
        Ok(())
    }

    #[test]
    fn padding_end_tracks_complete_records_across_writes() {
        let mut records = Records::default();
        let handshake = [0x16, 3, 3, 0, 2, 1, 2];
        assert_eq!(records.application_end(&handshake), 0);
        let app = [0x17, 3, 3, 0, 4, 1, 2, 3, 4];
        assert_eq!(records.application_end(&app), app.len());
        // Split a record header and payload across calls; only complete
        // application records may end the padding.
        let first = [0x17, 3];
        let second = [3, 0, 3, 9, 8];
        assert_eq!(records.application_end(&first), 0);
        assert_eq!(records.application_end(&second), 0);
        let third = [7];
        assert_eq!(records.application_end(&third), 1);
        assert_eq!(records.application_end(&[0x17, 3, 3, 0, 1, 1]), 6);
    }
}
