#![allow(non_snake_case, non_camel_case_types, non_upper_case_globals)]
//! HTTP/2 and HTTP/3 tunnel stream adapters for CONNECT-IP.

use super::connectip::{
    DatagramError, DatagramIo, TunnelRead, TunnelWrite, append_varint, parse_varint, varint_len,
};
use bytes::{Buf, Bytes};
use quinn::SendDatagramError;
use std::future::poll_fn;
use std::io;
use xray_common::{Result, XrayError};

fn stream_error(error: impl std::fmt::Display) -> io::Error {
    io::Error::other(error.to_string())
}

/// HTTP/2 receive half reading response/request body chunks.
pub(crate) struct H2Recv {
    recv: h2::RecvStream,
    pending: Bytes,
}

impl H2Recv {
    pub(crate) fn new(recv: h2::RecvStream) -> Self {
        Self {
            recv,
            pending: Bytes::new(),
        }
    }
}

#[async_trait::async_trait]
impl TunnelRead for H2Recv {
    async fn read_bytes(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pending.is_empty() {
            match self.recv.data().await {
                Some(Ok(data)) => self.pending = data,
                Some(Err(error)) => return Err(stream_error(error)),
                None => return Ok(0),
            }
        }
        if self.pending.is_empty() {
            return Ok(0);
        }
        let n = self.pending.len().min(buf.len());
        buf[..n].copy_from_slice(&self.pending[..n]);
        self.pending.advance(n);
        Ok(n)
    }
}

/// HTTP/2 send half writing request/response body chunks with flow control.
pub(crate) struct H2Send {
    send: h2::SendStream<Bytes>,
}

impl H2Send {
    pub(crate) fn new(send: h2::SendStream<Bytes>) -> Self {
        Self { send }
    }
}

#[async_trait::async_trait]
impl TunnelWrite for H2Send {
    async fn write_bytes(&mut self, data: &[u8]) -> io::Result<()> {
        let mut chunk = Bytes::copy_from_slice(data);
        while !chunk.is_empty() {
            self.send.reserve_capacity(chunk.len());
            while self.send.capacity() == 0 {
                match poll_fn(|cx| self.send.poll_capacity(cx)).await {
                    Some(Ok(_)) => {}
                    Some(Err(error)) => return Err(stream_error(error)),
                    None => return Err(io::ErrorKind::BrokenPipe.into()),
                }
            }
            let n = self.send.capacity().min(chunk.len()).max(1);
            let part = chunk.split_to(n);
            self.send.send_data(part, false).map_err(stream_error)?;
            self.send.reserve_capacity(0);
        }
        Ok(())
    }

    async fn shutdown(&mut self) -> io::Result<()> {
        let _ = self.send.send_data(Bytes::new(), true);
        Ok(())
    }
}

/// HTTP/3 client receive half.
pub(crate) struct H3ClientRecv<S> {
    stream: h3::client::RequestStream<S, Bytes>,
    pending: Bytes,
}

impl<S> H3ClientRecv<S> {
    pub(crate) fn new(stream: h3::client::RequestStream<S, Bytes>) -> Self {
        Self {
            stream,
            pending: Bytes::new(),
        }
    }
}

#[async_trait::async_trait]
impl<S: h3::quic::RecvStream + Send> TunnelRead for H3ClientRecv<S> {
    async fn read_bytes(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pending.is_empty() {
            match self.stream.recv_data().await {
                Ok(Some(mut data)) => self.pending = data.copy_to_bytes(data.remaining()),
                Ok(None) => return Ok(0),
                Err(error) => return Err(stream_error(error)),
            }
        }
        if self.pending.is_empty() {
            return Ok(0);
        }
        let n = self.pending.len().min(buf.len());
        buf[..n].copy_from_slice(&self.pending[..n]);
        self.pending.advance(n);
        Ok(n)
    }
}

/// HTTP/3 client send half.
pub(crate) struct H3ClientSend<S> {
    stream: h3::client::RequestStream<S, Bytes>,
}

impl<S> H3ClientSend<S> {
    pub(crate) fn new(stream: h3::client::RequestStream<S, Bytes>) -> Self {
        Self { stream }
    }
}

#[async_trait::async_trait]
impl<S: h3::quic::SendStream<Bytes> + Send> TunnelWrite for H3ClientSend<S> {
    async fn write_bytes(&mut self, data: &[u8]) -> io::Result<()> {
        self.stream
            .send_data(Bytes::copy_from_slice(data))
            .await
            .map_err(stream_error)
    }

    async fn shutdown(&mut self) -> io::Result<()> {
        let _ = self.stream.finish().await;
        Ok(())
    }
}

/// HTTP/3 server receive half.
pub(crate) struct H3ServerRecv {
    stream: h3::server::RequestStream<h3_quinn::RecvStream, Bytes>,
    pending: Bytes,
}

impl H3ServerRecv {
    pub(crate) fn new(stream: h3::server::RequestStream<h3_quinn::RecvStream, Bytes>) -> Self {
        Self {
            stream,
            pending: Bytes::new(),
        }
    }
}

#[async_trait::async_trait]
impl TunnelRead for H3ServerRecv {
    async fn read_bytes(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pending.is_empty() {
            match self.stream.recv_data().await {
                Ok(Some(mut data)) => self.pending = data.copy_to_bytes(data.remaining()),
                Ok(None) => return Ok(0),
                Err(error) => return Err(stream_error(error)),
            }
        }
        if self.pending.is_empty() {
            return Ok(0);
        }
        let n = self.pending.len().min(buf.len());
        buf[..n].copy_from_slice(&self.pending[..n]);
        self.pending.advance(n);
        Ok(n)
    }
}

/// HTTP/3 server send half.
pub(crate) struct H3ServerSend {
    stream: h3::server::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>,
}

impl H3ServerSend {
    pub(crate) fn new(
        stream: h3::server::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>,
    ) -> Self {
        Self { stream }
    }
}

#[async_trait::async_trait]
impl TunnelWrite for H3ServerSend {
    async fn write_bytes(&mut self, data: &[u8]) -> io::Result<()> {
        self.stream
            .send_data(Bytes::copy_from_slice(data))
            .await
            .map_err(stream_error)
    }

    async fn shutdown(&mut self) -> io::Result<()> {
        let _ = self.stream.finish().await;
        Ok(())
    }
}

/// HTTP/3 QUIC datagram transport.
pub(crate) struct H3Datagrams {
    conn: quinn::Connection,
    stream_id: u64,
}

impl H3Datagrams {
    pub(crate) fn new(conn: quinn::Connection, stream_id: u64) -> Self {
        Self { conn, stream_id }
    }
}

#[async_trait::async_trait]
impl DatagramIo for H3Datagrams {
    fn quarter_stream_id(&self) -> u64 {
        self.stream_id / 4
    }

    fn max_size(&self) -> Option<usize> {
        self.conn.max_datagram_size()
    }

    fn send(&self, data: Vec<u8>) -> std::result::Result<(), DatagramError> {
        let quarter = self.stream_id / 4;
        let mut buf = Vec::with_capacity(varint_len(quarter) + data.len());
        append_varint(&mut buf, quarter);
        buf.extend_from_slice(&data);
        self.conn
            .send_datagram(Bytes::from(buf))
            .map_err(|error| match error {
                SendDatagramError::TooLarge => DatagramError::TooLarge,
                SendDatagramError::UnsupportedByPeer | SendDatagramError::Disabled => {
                    DatagramError::Closed
                }
                SendDatagramError::ConnectionLost(_) => DatagramError::Closed,
            })
    }

    async fn recv(&self) -> Result<Vec<u8>> {
        let quarter = self.stream_id / 4;
        loop {
            let data = self
                .conn
                .read_datagram()
                .await
                .map_err(|_| XrayError::Closed)?;
            let Some((qid, n)) = parse_varint(&data) else {
                continue;
            };
            if qid != quarter {
                continue;
            }
            return Ok(data[n..].to_vec());
        }
    }
}
