#![allow(non_snake_case, non_camel_case_types, non_upper_case_globals)]
//! Cloudflare/WARP HTTP/3 client transport wrapper.
//!
//! `h3` 0.0.9 cannot advertise arbitrary HTTP/3 settings or protocols other
//! than its fixed enum, so this module wraps its QUIC transport and patches
//! the initial SETTINGS frame (`0x276 = 1` draft datagrams) and the request
//! HEADERS frame (`:protocol` -> `cf-connect-ip`).

use bytes::{Buf, Bytes};
use futures_util::stream::{self, Stream, StreamExt};
use h3::{
    error::Code,
    quic::{self, ConnectionErrorIncoming, StreamErrorIncoming, StreamId, WriteBuf},
};
use std::{
    convert::TryInto,
    future::Future,
    io,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{self, Poll, ready},
};
use tokio_util::sync::ReusableBoxFuture;

use super::connectip::SettingDatagramDraft00;

/// Huffman-encoded QPACK literal value field for `connect-ip` (7 bytes).
const CONNECT_IP_VALUE_FIELD: &[u8] = &[0x87, 0x21, 0xea, 0xa8, 0xa4, 0x4a, 0xc6, 0xaf];
/// Huffman-encoded QPACK literal value field for `cf-connect-ip` (9 bytes).
const CLOUDFLARE_PROTOCOL_VALUE_FIELD: &[u8] =
    &[0x89, 0x24, 0xab, 0x10, 0xf5, 0x54, 0x52, 0x25, 0x63, 0x57];
/// Non-Huffman fallback QPACK literal value fields.
const CONNECT_IP_VALUE_PLAIN: &[u8] = &[
    0x0a, b'c', b'o', b'n', b'n', b'e', b'c', b't', b'-', b'i', b'p',
];
const CLOUDFLARE_PROTOCOL_VALUE_PLAIN: &[u8] = &[
    0x0d, b'c', b'f', b'-', b'c', b'o', b'n', b'n', b'e', b'c', b't', b'-', b'i', b'p',
];

fn read_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let first = *buf.first()?;
    let len = 1usize << (first >> 6);
    if buf.len() < len {
        return None;
    }
    let mut value = u64::from(first & 0x3f);
    for byte in &buf[1..len] {
        value = (value << 8) | u64::from(*byte);
    }
    Some((value, len))
}

fn append_varint(out: &mut Vec<u8>, value: u64) {
    if value < 64 {
        out.push(value as u8);
    } else if value < 16_384 {
        out.extend_from_slice(&[0x40 | (value >> 8) as u8, value as u8]);
    } else if value < 1_073_741_824 {
        let bytes = (value as u32).to_be_bytes();
        out.push(0x80 | bytes[0]);
        out.extend_from_slice(&bytes[1..]);
    } else {
        out.push(0xc0 | (value >> 56) as u8);
        out.extend_from_slice(&value.to_be_bytes()[1..]);
    }
}

/// Append `0x276 = 1` to an HTTP/3 control SETTINGS frame if absent.
pub(crate) fn patch_settings_frame(bytes: &[u8]) -> Vec<u8> {
    let Some(result) = patch_settings_frame_inner(bytes) else {
        return bytes.to_vec();
    };
    result
}

fn patch_settings_frame_inner(bytes: &[u8]) -> Option<Vec<u8>> {
    let (stream_type, n) = read_varint(bytes)?;
    if stream_type != 0 {
        return None;
    }
    let (frame_type, n2) = read_varint(&bytes[n..])?;
    if frame_type != 4 {
        return None;
    }
    let length_offset = n + n2;
    let (length, n3) = read_varint(&bytes[length_offset..])?;
    let payload_start = length_offset + n3;
    let payload_end = payload_start.checked_add(length as usize)?;
    let payload = bytes.get(payload_start..payload_end)?;
    let mut rest = payload;
    while !rest.is_empty() {
        let (id, n1) = read_varint(rest)?;
        let (_, n2) = read_varint(&rest[n1..])?;
        if id == SettingDatagramDraft00 {
            return Some(bytes.to_vec());
        }
        rest = &rest[n1 + n2..];
    }
    let mut new_payload = Vec::with_capacity(payload.len() + 4);
    new_payload.extend_from_slice(payload);
    append_varint(&mut new_payload, SettingDatagramDraft00);
    append_varint(&mut new_payload, 1);
    let mut out = Vec::with_capacity(bytes.len() + 4);
    out.extend_from_slice(&bytes[..length_offset]);
    append_varint(&mut out, new_payload.len() as u64);
    out.extend_from_slice(&new_payload);
    out.extend_from_slice(&bytes[payload_end..]);
    Some(out)
}

/// Rewrite the QPACK `:protocol: connect-ip` value in a HEADERS frame to
/// `cf-connect-ip`, updating the QPACK field and frame lengths.
pub(crate) fn patch_request_headers_frame(bytes: &[u8]) -> Vec<u8> {
    let Some(result) = patch_request_headers_inner(bytes) else {
        return bytes.to_vec();
    };
    result
}

fn patch_request_headers_inner(bytes: &[u8]) -> Option<Vec<u8>> {
    let (frame_type, n) = read_varint(bytes)?;
    if frame_type != 1 {
        return None;
    }
    let length_offset = n;
    let (length, n2) = read_varint(&bytes[length_offset..])?;
    let payload_start = length_offset + n2;
    let payload_end = payload_start.checked_add(length as usize)?;
    let block = bytes.get(payload_start..payload_end)?;
    let (position, old, new) = find_subslice(block, CONNECT_IP_VALUE_FIELD)
        .map(|position| {
            (
                position,
                CONNECT_IP_VALUE_FIELD,
                CLOUDFLARE_PROTOCOL_VALUE_FIELD,
            )
        })
        .or_else(|| {
            find_subslice(block, CONNECT_IP_VALUE_PLAIN).map(|position| {
                (
                    position,
                    CONNECT_IP_VALUE_PLAIN,
                    CLOUDFLARE_PROTOCOL_VALUE_PLAIN,
                )
            })
        })?;
    let mut new_block = Vec::with_capacity(block.len() - old.len() + new.len());
    new_block.extend_from_slice(&block[..position]);
    new_block.extend_from_slice(new);
    new_block.extend_from_slice(&block[position + old.len()..]);
    let mut out = Vec::with_capacity(bytes.len() - old.len() + new.len());
    out.extend_from_slice(&bytes[..length_offset]);
    append_varint(&mut out, new_block.len() as u64);
    out.extend_from_slice(&new_block);
    out.extend_from_slice(&bytes[payload_end..]);
    Some(out)
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PatchMode {
    None,
    ControlSettings,
    RequestHeaders,
}

struct PatchState {
    control_stream_opened: AtomicBool,
}

impl PatchState {
    fn new() -> Self {
        Self {
            control_stream_opened: AtomicBool::new(false),
        }
    }
}

type BoxStreamSync<'a, T> = Pin<Box<dyn Stream<Item = T> + Send + Sync + 'a>>;

/// Quinn-backed connection that patches HTTP/3 client handshake frames.
pub(crate) struct Connection {
    conn: quinn::Connection,
    open: OpenStreams,
    incoming_bi: BoxStreamSync<'static, <quinn::AcceptBi<'static> as Future>::Output>,
    incoming_uni: BoxStreamSync<'static, <quinn::AcceptUni<'static> as Future>::Output>,
}

impl Connection {
    pub(crate) fn new(conn: quinn::Connection) -> Self {
        let state = Arc::new(PatchState::new());
        let open = OpenStreams {
            conn: conn.clone(),
            state,
            opening_bi: None,
            opening_uni: None,
        };
        let incoming_bi_conn = conn.clone();
        let incoming_uni_conn = conn.clone();
        Self {
            conn,
            open,
            incoming_bi: Box::pin(stream::unfold(incoming_bi_conn, |conn| async {
                Some((conn.accept_bi().await, conn))
            })),
            incoming_uni: Box::pin(stream::unfold(incoming_uni_conn, |conn| async {
                Some((conn.accept_uni().await, conn))
            })),
        }
    }
}

impl quic::OpenStreams<Bytes> for Connection {
    type SendStream = SendStream;
    type BidiStream = BidiStream;

    fn poll_open_bidi(
        &mut self,
        cx: &mut task::Context<'_>,
    ) -> Poll<Result<Self::BidiStream, StreamErrorIncoming>> {
        self.open.poll_open_bidi(cx)
    }

    fn poll_open_send(
        &mut self,
        cx: &mut task::Context<'_>,
    ) -> Poll<Result<Self::SendStream, StreamErrorIncoming>> {
        self.open.poll_open_send(cx)
    }

    fn close(&mut self, code: Code, reason: &[u8]) {
        self.conn.close(
            quinn::VarInt::from_u64(code.value()).expect("error code VarInt"),
            reason,
        );
    }
}

impl quic::Connection<Bytes> for Connection {
    type RecvStream = RecvStream;
    type OpenStreams = OpenStreams;

    fn poll_accept_recv(
        &mut self,
        cx: &mut task::Context<'_>,
    ) -> Poll<Result<Self::RecvStream, ConnectionErrorIncoming>> {
        let recv = ready!(self.incoming_uni.poll_next_unpin(cx))
            .expect("incoming uni stream never ends")
            .map_err(convert_connection_error)?;
        Poll::Ready(Ok(RecvStream::new(recv)))
    }

    fn poll_accept_bidi(
        &mut self,
        cx: &mut task::Context<'_>,
    ) -> Poll<Result<Self::BidiStream, ConnectionErrorIncoming>> {
        let (send, recv) = ready!(self.incoming_bi.poll_next_unpin(cx))
            .expect("incoming bidi stream never ends")
            .map_err(convert_connection_error)?;
        Poll::Ready(Ok(BidiStream {
            send: SendStream::new(send, PatchMode::None),
            recv: RecvStream::new(recv),
        }))
    }

    fn opener(&self) -> Self::OpenStreams {
        self.open.clone()
    }
}

/// Opener for client-initiated streams with the shared control-stream flag.
pub(crate) struct OpenStreams {
    conn: quinn::Connection,
    state: Arc<PatchState>,
    opening_bi: Option<BoxStreamSync<'static, <quinn::OpenBi<'static> as Future>::Output>>,
    opening_uni: Option<BoxStreamSync<'static, <quinn::OpenUni<'static> as Future>::Output>>,
}

impl Clone for OpenStreams {
    fn clone(&self) -> Self {
        Self {
            conn: self.conn.clone(),
            state: self.state.clone(),
            opening_bi: None,
            opening_uni: None,
        }
    }
}

impl quic::OpenStreams<Bytes> for OpenStreams {
    type SendStream = SendStream;
    type BidiStream = BidiStream;

    fn poll_open_bidi(
        &mut self,
        cx: &mut task::Context<'_>,
    ) -> Poll<Result<Self::BidiStream, StreamErrorIncoming>> {
        let bi = self.opening_bi.get_or_insert_with(|| {
            Box::pin(stream::unfold(self.conn.clone(), |conn| async move {
                Some((conn.open_bi().await, conn))
            }))
        });
        let (send, recv) = ready!(bi.poll_next_unpin(cx))
            .expect("open bidi stream never ends")
            .map_err(convert_connection_error_to_stream)?;
        Poll::Ready(Ok(BidiStream {
            send: SendStream::new(send, PatchMode::RequestHeaders),
            recv: RecvStream::new(recv),
        }))
    }

    fn poll_open_send(
        &mut self,
        cx: &mut task::Context<'_>,
    ) -> Poll<Result<Self::SendStream, StreamErrorIncoming>> {
        let uni = self.opening_uni.get_or_insert_with(|| {
            Box::pin(stream::unfold(self.conn.clone(), |conn| async move {
                Some((conn.open_uni().await, conn))
            }))
        });
        let send = ready!(uni.poll_next_unpin(cx))
            .expect("open uni stream never ends")
            .map_err(convert_connection_error_to_stream)?;
        let mode = if self
            .state
            .control_stream_opened
            .swap(true, Ordering::SeqCst)
        {
            PatchMode::None
        } else {
            PatchMode::ControlSettings
        };
        Poll::Ready(Ok(SendStream::new(send, mode)))
    }

    fn close(&mut self, code: Code, reason: &[u8]) {
        self.conn.close(
            quinn::VarInt::from_u64(code.value()).expect("error code VarInt"),
            reason,
        );
    }
}

/// Quinn-backed send stream that patches the first HTTP/3 frame if needed.
pub(crate) struct SendStream {
    stream: quinn::SendStream,
    patch: PatchMode,
    patched: bool,
    pending: Option<Bytes>,
}

impl SendStream {
    fn new(stream: quinn::SendStream, patch: PatchMode) -> Self {
        Self {
            stream,
            patch,
            patched: false,
            pending: None,
        }
    }
}

impl quic::SendStream<Bytes> for SendStream {
    fn poll_ready(&mut self, cx: &mut task::Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        if let Some(mut data) = self.pending.take() {
            while !data.is_empty() {
                let stream = Pin::new(&mut self.stream);
                match stream.poll_write(cx, &data) {
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(StreamErrorIncoming::Unknown(Box::new(
                            io::Error::new(io::ErrorKind::WriteZero, "failed to write to stream"),
                        ))));
                    }
                    Poll::Ready(Ok(written)) => {
                        let _ = data.split_to(written);
                    }
                    Poll::Ready(Err(error)) => {
                        return Poll::Ready(Err(convert_write_error_to_stream_error(error)));
                    }
                    Poll::Pending => {
                        self.pending = Some(data);
                        return Poll::Pending;
                    }
                }
            }
        }
        Poll::Ready(Ok(()))
    }

    fn send_data<D: Into<WriteBuf<Bytes>>>(&mut self, data: D) -> Result<(), StreamErrorIncoming> {
        if self.pending.is_some() {
            return Err(StreamErrorIncoming::ConnectionErrorIncoming {
                connection_error: ConnectionErrorIncoming::InternalError(
                    "send_data called while send stream is not ready".into(),
                ),
            });
        }
        let mut buf = data.into();
        let mut bytes = Vec::with_capacity(buf.remaining());
        while buf.has_remaining() {
            let chunk = buf.chunk();
            if chunk.is_empty() {
                break;
            }
            bytes.extend_from_slice(chunk);
            let len = chunk.len();
            buf.advance(len);
        }
        if !self.patched {
            self.patched = true;
            bytes = match self.patch {
                PatchMode::ControlSettings => patch_settings_frame(&bytes),
                PatchMode::RequestHeaders => patch_request_headers_frame(&bytes),
                PatchMode::None => bytes,
            };
        }
        self.pending = Some(Bytes::from(bytes));
        Ok(())
    }

    fn poll_finish(&mut self, cx: &mut task::Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        ready!(self.poll_ready(cx))?;
        Poll::Ready(
            self.stream
                .finish()
                .map_err(|error| StreamErrorIncoming::Unknown(Box::new(error))),
        )
    }

    fn reset(&mut self, reset_code: u64) {
        let _ = self
            .stream
            .reset(quinn::VarInt::from_u64(reset_code).unwrap_or(quinn::VarInt::MAX));
    }

    fn send_id(&self) -> StreamId {
        let num: u64 = self.stream.id().into();
        num.try_into().expect("invalid stream id")
    }
}

/// Quinn-backed receive stream.
pub(crate) struct RecvStream {
    stream: Option<quinn::RecvStream>,
    read_chunk_fut: ReusableBoxFuture<
        'static,
        (
            quinn::RecvStream,
            std::result::Result<Option<quinn::Chunk>, quinn::ReadError>,
        ),
    >,
    id: StreamId,
    is_0rtt: bool,
    pending_stop: Option<quinn::VarInt>,
}

impl RecvStream {
    fn new(stream: quinn::RecvStream) -> Self {
        let id = u64::from(stream.id())
            .try_into()
            .expect("invalid stream id");
        let is_0rtt = stream.is_0rtt();
        Self {
            stream: Some(stream),
            read_chunk_fut: ReusableBoxFuture::new(async { unreachable!() }),
            id,
            is_0rtt,
            pending_stop: None,
        }
    }
}

impl quic::RecvStream for RecvStream {
    type Buf = Bytes;

    fn poll_data(
        &mut self,
        cx: &mut task::Context<'_>,
    ) -> Poll<Result<Option<Self::Buf>, StreamErrorIncoming>> {
        if let Some(mut stream) = self.stream.take() {
            self.read_chunk_fut.set(async move {
                let chunk = stream.read_chunk(usize::MAX, true).await;
                (stream, chunk)
            });
        }
        let (mut stream, chunk) = ready!(self.read_chunk_fut.poll(cx));
        if let Some(error_code) = self.pending_stop.take() {
            let _ = stream.stop(error_code);
        }
        self.stream = Some(stream);
        Poll::Ready(Ok(chunk
            .map_err(convert_read_error_to_stream_error)?
            .map(|chunk| chunk.bytes)))
    }

    fn stop_sending(&mut self, error_code: u64) {
        let error_code = quinn::VarInt::from_u64(error_code).expect("invalid error_code");
        if let Some(stream) = self.stream.as_mut() {
            let _ = stream.stop(error_code);
        } else {
            self.pending_stop = Some(error_code);
        }
    }

    fn recv_id(&self) -> StreamId {
        self.id
    }
}

impl quic::Is0rtt for RecvStream {
    fn is_0rtt(&self) -> bool {
        self.is_0rtt
    }
}

/// Quinn-backed bidirectional stream.
pub(crate) struct BidiStream {
    send: SendStream,
    recv: RecvStream,
}

impl quic::BidiStream<Bytes> for BidiStream {
    type SendStream = SendStream;
    type RecvStream = RecvStream;

    fn split(self) -> (Self::SendStream, Self::RecvStream) {
        (self.send, self.recv)
    }
}

impl quic::SendStream<Bytes> for BidiStream {
    fn poll_ready(&mut self, cx: &mut task::Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        self.send.poll_ready(cx)
    }

    fn send_data<D: Into<WriteBuf<Bytes>>>(&mut self, data: D) -> Result<(), StreamErrorIncoming> {
        self.send.send_data(data)
    }

    fn poll_finish(&mut self, cx: &mut task::Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        self.send.poll_finish(cx)
    }

    fn reset(&mut self, reset_code: u64) {
        self.send.reset(reset_code)
    }

    fn send_id(&self) -> StreamId {
        self.send.send_id()
    }
}

impl quic::RecvStream for BidiStream {
    type Buf = Bytes;

    fn poll_data(
        &mut self,
        cx: &mut task::Context<'_>,
    ) -> Poll<Result<Option<Self::Buf>, StreamErrorIncoming>> {
        self.recv.poll_data(cx)
    }

    fn stop_sending(&mut self, error_code: u64) {
        self.recv.stop_sending(error_code)
    }

    fn recv_id(&self) -> StreamId {
        self.recv.recv_id()
    }
}

impl quic::Is0rtt for BidiStream {
    fn is_0rtt(&self) -> bool {
        self.recv.is_0rtt()
    }
}

fn convert_connection_error(error: quinn::ConnectionError) -> ConnectionErrorIncoming {
    match error {
        quinn::ConnectionError::ApplicationClosed(close) => {
            ConnectionErrorIncoming::ApplicationClose {
                error_code: close.error_code.into(),
            }
        }
        quinn::ConnectionError::ConnectionClosed(close) => {
            ConnectionErrorIncoming::ConnectionClosed {
                error_code: close.error_code.into(),
            }
        }
        quinn::ConnectionError::TimedOut => ConnectionErrorIncoming::Timeout,
        error => ConnectionErrorIncoming::Undefined(Arc::new(error)),
    }
}

fn convert_connection_error_to_stream(error: quinn::ConnectionError) -> StreamErrorIncoming {
    StreamErrorIncoming::ConnectionErrorIncoming {
        connection_error: convert_connection_error(error),
    }
}

fn convert_read_error_to_stream_error(error: quinn::ReadError) -> StreamErrorIncoming {
    match error {
        quinn::ReadError::Reset(var_int) => StreamErrorIncoming::StreamTerminated {
            error_code: var_int.into_inner(),
        },
        quinn::ReadError::ConnectionLost(connection_error) => {
            convert_connection_error_to_stream(connection_error)
        }
        error => StreamErrorIncoming::Unknown(Box::new(error)),
    }
}

fn convert_write_error_to_stream_error(error: quinn::WriteError) -> StreamErrorIncoming {
    match error {
        quinn::WriteError::Stopped(var_int) => StreamErrorIncoming::StreamTerminated {
            error_code: var_int.into_inner(),
        },
        quinn::WriteError::ConnectionLost(connection_error) => {
            convert_connection_error_to_stream(connection_error)
        }
        error => StreamErrorIncoming::Unknown(Box::new(error)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patches_control_settings_with_draft_datagram() {
        // control stream type 0, SETTINGS frame (0x4), payload len 2:
        // H3_DATAGRAM (0x33) = 1.
        let frame = [0x00, 0x04, 0x02, 0x33, 0x01];
        let patched = patch_settings_frame(&frame);
        assert_eq!(
            patched,
            vec![0x00, 0x04, 0x05, 0x33, 0x01, 0x42, 0x76, 0x01]
        );
        // Idempotent once 0x276 is present.
        assert_eq!(patch_settings_frame(&patched), patched);
        // Non-settings frames pass through untouched.
        let data = [0x00, 0x00, 0x01, b'x'];
        assert_eq!(patch_settings_frame(&data), data);
    }

    #[test]
    fn patches_request_protocol_to_cloudflare() {
        let mut block = vec![0x00, 0x00, 0xcf, 0xd7];
        block.extend_from_slice(&[0x2f, 0x00]);
        block.extend_from_slice(&[0xb9, 0x5d, 0x87, 0x49, 0xc8, 0x7a, 0x3f]);
        block.extend_from_slice(CONNECT_IP_VALUE_FIELD);
        let mut frame = Vec::new();
        append_varint(&mut frame, 1);
        append_varint(&mut frame, block.len() as u64);
        frame.extend_from_slice(&block);

        let patched = patch_request_headers_frame(&frame);
        assert!(find_subslice(&patched, CLOUDFLARE_PROTOCOL_VALUE_FIELD).is_some());
        assert!(find_subslice(&patched, CONNECT_IP_VALUE_FIELD).is_none());
        let (typ, n) = read_varint(&patched).unwrap();
        assert_eq!(typ, 1);
        let (len, n2) = read_varint(&patched[n..]).unwrap();
        assert_eq!(len as usize, block.len() + 2);
        assert_eq!(patched.len(), n + n2 + len as usize);

        let plain_block = CONNECT_IP_VALUE_PLAIN;
        let mut plain_frame = Vec::new();
        append_varint(&mut plain_frame, 1);
        append_varint(&mut plain_frame, plain_block.len() as u64);
        plain_frame.extend_from_slice(plain_block);
        let patched = patch_request_headers_frame(&plain_frame);
        assert!(find_subslice(&patched, CLOUDFLARE_PROTOCOL_VALUE_PLAIN).is_some());
    }
}
