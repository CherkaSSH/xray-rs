//! Header/length XOR stream wrapper for the `xorpub` / `random` compaction modes.
use aes::{
    Aes256,
    cipher::{BlockEncrypt, KeyInit},
};
use std::{
    io,
    net::SocketAddr,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use xray_common::{AsyncStream, BoxedStream, RawBypassHandle, Result, XrayError};

use super::common::{DecodeHeader, derive_key_raw};

/// AES-256-CTR stream matching Go's `cipher.NewCTR` (including partial-block
/// keystream continuation between calls).
pub struct Ctr {
    cipher: Aes256,
    counter: [u8; 16],
    output: [u8; 16],
    used: usize,
}

impl Ctr {
    fn new(key: &[u8], iv: &[u8]) -> Result<Self> {
        if iv.len() != 16 {
            return Err(XrayError::Config("invalid CTR IV length".into()));
        }
        let k = derive_key_raw(b"VLESS", key);
        let mut counter = [0u8; 16];
        counter.copy_from_slice(iv);
        Ok(Self {
            cipher: Aes256::new_from_slice(&k)
                .map_err(|_| XrayError::Config("invalid AES-256 key".into()))?,
            counter,
            output: [0u8; 16],
            used: 16,
        })
    }

    fn refill(&mut self) {
        let mut block = aes::Block::clone_from_slice(&self.counter);
        self.cipher.encrypt_block(&mut block);
        self.output.copy_from_slice(&block);
        self.used = 0;
        for i in (0..16).rev() {
            self.counter[i] = self.counter[i].wrapping_add(1);
            if self.counter[i] != 0 {
                break;
            }
        }
    }

    /// In-place stream XOR. Continuous keystream across calls matches Go's
    /// `cipher.Stream` behavior.
    pub fn XORKeyStream(&mut self, data: &mut [u8]) {
        let mut offset = 0;
        while offset < data.len() {
            if self.used == 16 {
                self.refill();
            }
            let take = (16 - self.used).min(data.len() - offset);
            for j in 0..take {
                data[offset + j] ^= self.output[self.used + j];
            }
            self.used += take;
            offset += take;
        }
    }
}

/// Create an AES-256-CTR stream keyed with `blake3::DeriveKey("VLESS", key)`.
pub fn NewCTR(key: &[u8], iv: &[u8]) -> Result<Ctr> {
    Ctr::new(key, iv)
}

pub struct XorConn {
    inner: BoxedStream,
    pub CTR: Option<Ctr>,
    pub PeerCTR: Option<Ctr>,
    pub OutSkip: usize,
    pub OutHeader: Vec<u8>,
    pub InSkip: usize,
    pub InHeader: Vec<u8>,
    write_buf: Vec<u8>,
    write_pos: usize,
    write_inflight: usize,
}

impl XorConn {
    fn new(
        conn: BoxedStream,
        ctr: Option<Ctr>,
        peer_ctr: Option<Ctr>,
        out_skip: usize,
        in_skip: usize,
    ) -> Self {
        Self {
            inner: conn,
            CTR: ctr,
            PeerCTR: peer_ctr,
            OutSkip: out_skip,
            OutHeader: Vec::with_capacity(5),
            InSkip: in_skip,
            InHeader: Vec::with_capacity(5),
            write_buf: Vec::new(),
            write_pos: 0,
            write_inflight: 0,
        }
    }

    fn transform_out(&mut self, data: &mut [u8]) -> io::Result<()> {
        let mut offset = 0;
        while offset < data.len() {
            if data.len() - offset <= self.OutSkip {
                self.OutSkip -= data.len() - offset;
                break;
            }
            offset += self.OutSkip;
            self.OutSkip = 0;
            let need = 5 - self.OutHeader.len();
            if data.len() - offset < need {
                let ctr = self.CTR.as_mut().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "XorConn CTR not set")
                })?;
                let p = &mut data[offset..];
                self.OutHeader.extend_from_slice(p);
                ctr.XORKeyStream(p);
                break;
            }
            let have = self.OutHeader.len();
            if have > 0 {
                // Complete a header split across writes. Decode from plaintext.
                let mut full = [0u8; 5];
                full[..have].copy_from_slice(&self.OutHeader);
                full[have..5].copy_from_slice(&data[offset..offset + need]);
                self.OutSkip = DecodeHeader(&full).unwrap_or(0);
                self.OutHeader.clear();
                let ctr = self.CTR.as_mut().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "XorConn CTR not set")
                })?;
                ctr.XORKeyStream(&mut data[offset..offset + need]);
                offset += need;
                continue;
            }
            let mut full = [0u8; 5];
            full.copy_from_slice(&data[offset..offset + 5]);
            self.OutSkip = DecodeHeader(&full).unwrap_or(0);
            self.OutHeader.clear();
            let ctr = self
                .CTR
                .as_mut()
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "XorConn CTR not set"))?;
            ctr.XORKeyStream(&mut data[offset..offset + 5]);
            offset += 5;
        }
        Ok(())
    }

    fn transform_in(&mut self, data: &mut [u8]) -> io::Result<()> {
        let mut offset = 0;
        while offset < data.len() {
            if data.len() - offset <= self.InSkip {
                self.InSkip -= data.len() - offset;
                break;
            }
            offset += self.InSkip;
            self.InSkip = 0;
            let need = 5 - self.InHeader.len();
            if data.len() - offset < need {
                let peer = self.PeerCTR.as_mut().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "XorConn peer CTR not set")
                })?;
                let p = &mut data[offset..];
                peer.XORKeyStream(p);
                self.InHeader.extend_from_slice(p);
                break;
            }
            if !self.InHeader.is_empty() {
                let peer = self.PeerCTR.as_mut().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "XorConn peer CTR not set")
                })?;
                peer.XORKeyStream(&mut data[offset..offset + need]);
                self.InHeader
                    .extend_from_slice(&data[offset..offset + need]);
                let mut full = [0u8; 5];
                full.copy_from_slice(&self.InHeader[..5]);
                self.InSkip = DecodeHeader(&full).unwrap_or(0);
                self.InHeader.clear();
                offset += need;
                continue;
            }
            let peer = self.PeerCTR.as_mut().ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "XorConn peer CTR not set")
            })?;
            peer.XORKeyStream(&mut data[offset..offset + 5]);
            let mut full = [0u8; 5];
            full.copy_from_slice(&data[offset..offset + 5]);
            self.InSkip = DecodeHeader(&full).unwrap_or(0);
            self.InHeader.clear();
            offset += 5;
        }
        Ok(())
    }

    fn poll_flush_buf(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.write_pos < self.write_buf.len() {
            let slice = &self.write_buf[self.write_pos..];
            match Pin::new(&mut self.inner).poll_write(cx, slice) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                Poll::Ready(Ok(n)) => self.write_pos += n,
            }
        }
        self.write_buf.clear();
        self.write_pos = 0;
        Poll::Ready(Ok(()))
    }
}

pub fn NewXorConn(
    conn: BoxedStream,
    ctr: Option<Ctr>,
    peer_ctr: Option<Ctr>,
    out_skip: usize,
    in_skip: usize,
) -> XorConn {
    XorConn::new(conn, ctr, peer_ctr, out_skip, in_skip)
}

impl AsyncRead for XorConn {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let n = {
            let mut part = ReadBuf::new(buf.initialize_unfilled());
            match Pin::new(&mut this.inner).poll_read(cx, &mut part) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => part.filled().len(),
            }
        };
        if n > 0 {
            // Re-borrow the newly initialized bytes at the front of the slice.
            let started = buf.filled().len();
            let data = buf.initialize_unfilled();
            let slice = &mut data[..n];
            if let Err(e) = this.transform_in(slice) {
                return Poll::Ready(Err(e));
            }
            let _ = started;
            buf.advance(n);
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for XorConn {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if !this.write_buf.is_empty() || this.write_pos < this.write_buf.len() {
            match this.poll_flush_buf(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let n = this.write_inflight;
                    this.write_inflight = 0;
                    return Poll::Ready(Ok(n));
                }
            }
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let n = buf.len().min(16 * 1024);
        this.write_buf.clear();
        this.write_pos = 0;
        this.write_buf.extend_from_slice(&buf[..n]);
        let mut write_buf = std::mem::take(&mut this.write_buf);
        let transformed = this.transform_out(&mut write_buf);
        this.write_buf = write_buf;
        if let Err(e) = transformed {
            this.write_buf.clear();
            return Poll::Ready(Err(e));
        }
        this.write_inflight = n;
        match this.poll_flush_buf(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => {
                this.write_inflight = 0;
                Poll::Ready(Err(e))
            }
            Poll::Ready(Ok(())) => {
                let n = this.write_inflight;
                this.write_inflight = 0;
                Poll::Ready(Ok(n))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.write_buf.is_empty() {
            match this.poll_flush_buf(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.write_buf.is_empty() {
            match this.poll_flush_buf(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

impl AsyncStream for XorConn {
    fn original_dst(&self) -> Option<SocketAddr> {
        self.inner.original_dst()
    }
    fn raw_bypass_handle(&self) -> Option<RawBypassHandle> {
        self.inner.raw_bypass_handle()
    }
    fn local_addr(&self) -> Option<SocketAddr> {
        self.inner.local_addr()
    }
    fn peer_addr(&self) -> Option<SocketAddr> {
        self.inner.peer_addr()
    }
    fn alpn(&self) -> Option<&[u8]> {
        self.inner.alpn()
    }
    fn server_name(&self) -> Option<&str> {
        self.inner.server_name()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
    use xray_common::BoxedStream;

    #[test]
    fn ctr_matches_go_stateful_stream_semantics() -> Result<()> {
        let mut whole = NewCTR(b"01234567890123456789012345678901", b"0123456789abcdef")?;
        let mut data = [0u8; 37];
        whole.XORKeyStream(&mut data);
        let mut split = NewCTR(b"01234567890123456789012345678901", b"0123456789abcdef")?;
        let mut out = [0u8; 37];
        let mut pos = 0;
        for n in [1usize, 4, 5, 11, 16] {
            split.XORKeyStream(&mut out[pos..pos + n]);
            pos += n;
        }
        assert_eq!(pos, 37);
        assert_eq!(data, out);
        assert_ne!(data, [0u8; 37]);
        Ok(())
    }

    #[tokio::test]
    async fn xor_conn_obfuscates_only_headers_on_wire() -> Result<()> {
        let (client_wire, mut raw_wire) = duplex(4096);
        let mut client = Box::new(XorConn::new(
            Box::new(client_wire) as BoxedStream,
            Some(NewCTR(b"client-key", b"0123456789abcdef")?),
            None,
            3,
            0,
        )) as BoxedStream;
        let header = [23u8, 3, 3, 0, 20];
        let payload = [7u8; 20];
        let mut input = vec![b'A', b'B', b'C'];
        input.extend_from_slice(&header);
        input.extend_from_slice(&payload);
        input.extend_from_slice(&header);
        input.extend_from_slice(&payload);
        let writer = async {
            client.write_all(&input[..1]).await?;
            client.write_all(&input[1..6]).await?;
            client.write_all(&input[6..]).await?;
            client.flush().await?;
            Ok::<_, xray_common::XrayError>(())
        };
        let reader = async {
            let mut wire = vec![0u8; input.len()];
            raw_wire.read_exact(&mut wire).await?;
            Ok::<_, xray_common::XrayError>(wire)
        };
        let (w, r) = tokio::join!(writer, reader);
        w?;
        let wire = r?;
        let mut plain_headers = Vec::new();
        plain_headers.extend_from_slice(&header);
        plain_headers.extend_from_slice(&header);
        let mut ctr = NewCTR(b"client-key", b"0123456789abcdef")?;
        ctr.XORKeyStream(&mut plain_headers);
        assert_eq!(&wire[..3], b"ABC");
        assert_eq!(&wire[3..8], &plain_headers[..5]);
        assert_ne!(&wire[3..8], &header);
        assert_eq!(&wire[8..28], &payload);
        assert_eq!(&wire[28..33], &plain_headers[5..]);
        assert_eq!(&wire[33..53], &payload);
        Ok(())
    }

    #[tokio::test]
    async fn xor_conn_roundtrip_handles_partial_header_reads_and_writes() -> Result<()> {
        let (client_wire, server_wire) = duplex(4096);
        let mut client = Box::new(XorConn::new(
            Box::new(client_wire) as BoxedStream,
            Some(NewCTR(b"client-key", b"0123456789abcdef")?),
            Some(NewCTR(b"server-key", b"0123456789abcdef")?),
            3,
            0,
        )) as BoxedStream;
        let mut server = Box::new(XorConn::new(
            Box::new(server_wire) as BoxedStream,
            Some(NewCTR(b"server-key", b"0123456789abcdef")?),
            Some(NewCTR(b"client-key", b"0123456789abcdef")?),
            0,
            3,
        )) as BoxedStream;
        let header = [23u8, 3, 3, 0, 20];
        let payload = [7u8; 20];
        let mut input = b"pre".to_vec();
        input.extend_from_slice(&header);
        input.extend_from_slice(&payload);
        input.extend_from_slice(&header);
        input.extend_from_slice(&payload);
        let expected = input.clone();
        let writer = async {
            client.write_all(&input[..1]).await?;
            client.write_all(&input[1..6]).await?;
            client.write_all(&input[6..]).await?;
            client.flush().await?;
            Ok::<_, xray_common::XrayError>(())
        };
        let reader = async {
            let mut got = Vec::new();
            let mut chunk = [0u8; 7];
            while got.len() < expected.len() {
                let n = server.read(&mut chunk).await?;
                assert!(n > 0);
                got.extend_from_slice(&chunk[..n]);
            }
            Ok::<_, xray_common::XrayError>(got)
        };
        let (w, r) = tokio::join!(writer, reader);
        w?;
        assert_eq!(r?, expected);
        Ok(())
    }
}
