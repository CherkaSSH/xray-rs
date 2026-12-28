//! AEAD record framing, padding configuration and stream wrapper shared by
//! the VLESS encryption client and server.
use aes_gcm::{
    Aes256Gcm, Nonce, Tag,
    aead::{AeadInPlace, KeyInit},
};
use chacha20poly1305::ChaCha20Poly1305;
use rand::Rng;
use std::{
    io,
    net::SocketAddr,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use xray_common::{AsyncStream, BoxedStream, RawBypassHandle, Result, XrayError};

use super::client::ClientInstance;
use super::xor::{NewCTR, XorConn};

/// `MaxNonce` triggers a re-key using the full frame as the BLAKE3 context.
pub const MaxNonce: [u8; 12] = [0xff; 12];

/// Increment a 96-bit big-endian nonce in place (Go `IncreaseNonce`).
pub fn IncreaseNonce(nonce: &mut [u8; 12]) -> [u8; 12] {
    for i in 0..12 {
        let index = 11 - i;
        nonce[index] = nonce[index].wrapping_add(1);
        if nonce[index] != 0 {
            break;
        }
    }
    *nonce
}

pub fn EncodeLength(l: usize) -> [u8; 2] {
    [byte(l >> 8), byte(l)]
}

fn byte(v: usize) -> u8 {
    v as u8
}

pub fn DecodeLength(b: &[u8]) -> usize {
    (usize::from(b[0]) << 8) | usize::from(b[1])
}

pub fn EncodeHeader(h: &mut [u8], l: usize) {
    h[0] = 23;
    h[1] = 3;
    h[2] = 3;
    h[3] = byte(l >> 8);
    h[4] = byte(l);
}

/// Decode the 5-byte TLS-shaped record header. The error string is relied on by
/// the client 0-RTT expired-ticket detection path.
pub fn DecodeHeader(h: &[u8]) -> Result<usize> {
    let mut l = (usize::from(h[3]) << 8) | usize::from(h[4]);
    if h[0] != 23 || h[1] != 3 || h[2] != 3 {
        l = 0;
    }
    if !(17..=16640).contains(&l) {
        let bytes = h[..5]
            .iter()
            .map(|b| b.to_string())
            .collect::<Vec<_>>()
            .join(" ");
        return Err(XrayError::Protocol(format!("invalid header: [{bytes}]")));
    }
    Ok(l)
}

pub fn ParsePadding(
    padding: &str,
    padding_lens: &mut Vec<[i64; 3]>,
    padding_gaps: &mut Vec<[i64; 3]>,
) -> Result<()> {
    if padding.is_empty() {
        return Ok(());
    }
    let mut max_len: i64 = 0;
    for (i, s) in padding.split('.').enumerate() {
        let x: Vec<&str> = s.split('-').collect();
        if x.len() < 3 || x[0].is_empty() || x[1].is_empty() || x[2].is_empty() {
            return Err(XrayError::Config(format!(
                "invalid padding lenth/gap parameter: {s}"
            )));
        }
        let mut y = [0i64; 3];
        for j in 0..3 {
            y[j] = x[j]
                .parse::<i64>()
                .map_err(|e| XrayError::Config(e.to_string()))?;
        }
        if i == 0 && (y[0] < 100 || y[1] < 18 + 17 || y[2] < 18 + 17) {
            return Err(XrayError::Config(
                "first padding length must not be smaller than 35".into(),
            ));
        }
        if i % 2 == 0 {
            padding_lens.push(y);
            max_len += y[1].max(y[2]);
        } else {
            padding_gaps.push(y);
        }
    }
    if max_len > 18 + 65535 {
        return Err(XrayError::Config(
            "total padding length must not be larger than 65553".into(),
        ));
    }
    Ok(())
}

fn rand_between(from: i64, to: i64) -> i64 {
    let (from, to) = if from > to { (to, from) } else { (from, to) };
    let d = to - from;
    if d == 0 || d == 1 {
        return from;
    }
    from + rand::thread_rng().gen_range(0..d)
}

/// Generate padding lengths and inter-fragment gaps. Defaults match upstream
/// when no custom padding was configured.
pub fn CreatPadding(
    padding_lens: &[[i64; 3]],
    padding_gaps: &[[i64; 3]],
) -> (usize, Vec<usize>, Vec<Duration>) {
    let (lens_spec, gaps_spec): (Vec<[i64; 3]>, Vec<[i64; 3]>) = if padding_lens.is_empty() {
        (vec![[100, 111, 1111], [50, 0, 3333]], vec![[75, 0, 111]])
    } else {
        (padding_lens.to_vec(), padding_gaps.to_vec())
    };
    let mut length = 0usize;
    let mut lens = Vec::with_capacity(lens_spec.len());
    for y in &lens_spec {
        let mut l = 0i64;
        if y[0] >= rand_between(0, 100) {
            l = rand_between(y[1], y[2]);
        }
        let l = l.max(0) as usize;
        lens.push(l);
        length += l;
    }
    let mut gaps = Vec::with_capacity(gaps_spec.len());
    for y in &gaps_spec {
        let mut g = 0i64;
        if y[0] >= rand_between(0, 100) {
            g = rand_between(y[1], y[2]);
        }
        gaps.push(Duration::from_millis(g.max(0) as u64));
    }
    (length, lens, gaps)
}

// ---------------------------------------------------------------------------
// Raw-byte BLAKE3 `derive_key`.
//
// `blake3::derive_key` only accepts `&str` contexts, but Xray uses random
// binary and frame bytes as the derive-key context. We hash the context with
// the DERIVE_KEY_CONTEXT flag ourselves, then reuse the crate's keyed-mode
// hasher for the (possibly large) key material.
// ---------------------------------------------------------------------------

mod raw_blake3 {
    const IV: [u32; 8] = [
        0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB,
        0x5BE0CD19,
    ];
    const MSG_SCHEDULE: [[usize; 16]; 7] = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8],
        [3, 4, 10, 12, 13, 2, 7, 14, 6, 5, 9, 0, 11, 15, 8, 1],
        [10, 7, 12, 9, 14, 3, 13, 15, 4, 0, 11, 2, 5, 8, 1, 6],
        [12, 13, 9, 11, 15, 10, 14, 8, 7, 2, 5, 3, 0, 1, 6, 4],
        [9, 14, 11, 5, 8, 12, 15, 1, 13, 3, 0, 10, 2, 6, 4, 7],
        [11, 15, 5, 0, 1, 9, 8, 6, 14, 10, 2, 12, 3, 4, 7, 13],
    ];
    const BLOCK_LEN: usize = 64;
    const CHUNK_LEN: usize = 1024;
    const CHUNK_START: u8 = 1 << 0;
    const CHUNK_END: u8 = 1 << 1;
    const PARENT: u8 = 1 << 2;
    const ROOT: u8 = 1 << 3;
    const DERIVE_KEY_CONTEXT: u8 = 1 << 5;

    fn g(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, x: u32, y: u32) {
        state[a] = state[a].wrapping_add(state[b]).wrapping_add(x);
        state[d] = (state[d] ^ state[a]).rotate_right(16);
        state[c] = state[c].wrapping_add(state[d]);
        state[b] = (state[b] ^ state[c]).rotate_right(12);
        state[a] = state[a].wrapping_add(state[b]).wrapping_add(y);
        state[d] = (state[d] ^ state[a]).rotate_right(8);
        state[c] = state[c].wrapping_add(state[d]);
        state[b] = (state[b] ^ state[c]).rotate_right(7);
    }

    fn round(state: &mut [u32; 16], msg: &[u32; 16], round: usize) {
        let s = MSG_SCHEDULE[round];
        g(state, 0, 4, 8, 12, msg[s[0]], msg[s[1]]);
        g(state, 1, 5, 9, 13, msg[s[2]], msg[s[3]]);
        g(state, 2, 6, 10, 14, msg[s[4]], msg[s[5]]);
        g(state, 3, 7, 11, 15, msg[s[6]], msg[s[7]]);
        g(state, 0, 5, 10, 15, msg[s[8]], msg[s[9]]);
        g(state, 1, 6, 11, 12, msg[s[10]], msg[s[11]]);
        g(state, 2, 7, 8, 13, msg[s[12]], msg[s[13]]);
        g(state, 3, 4, 9, 14, msg[s[14]], msg[s[15]]);
    }

    fn compress(
        cv: &[u32; 8],
        block: &[u8; BLOCK_LEN],
        block_len: u8,
        counter: u64,
        flags: u8,
    ) -> [u32; 8] {
        let mut msg = [0u32; 16];
        for (i, word) in msg.iter_mut().enumerate() {
            *word = u32::from_le_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        let mut state = [
            cv[0],
            cv[1],
            cv[2],
            cv[3],
            cv[4],
            cv[5],
            cv[6],
            cv[7],
            IV[0],
            IV[1],
            IV[2],
            IV[3],
            counter as u32,
            (counter >> 32) as u32,
            block_len as u32,
            flags as u32,
        ];
        for r in 0..7 {
            round(&mut state, &msg, r);
        }
        let mut out = [0u32; 8];
        for i in 0..8 {
            out[i] = state[i] ^ state[i + 8];
        }
        out
    }

    fn words_to_bytes(words: &[u32; 8]) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, word) in words.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
        }
        out
    }

    #[derive(Clone)]
    struct Output {
        input_cv: [u32; 8],
        block: [u8; BLOCK_LEN],
        block_len: u8,
        counter: u64,
        flags: u8,
    }

    impl Output {
        fn chaining_value(&self) -> [u32; 8] {
            compress(
                &self.input_cv,
                &self.block,
                self.block_len,
                self.counter,
                self.flags,
            )
        }

        fn root_hash(&self) -> [u8; 32] {
            words_to_bytes(&compress(
                &self.input_cv,
                &self.block,
                self.block_len,
                0,
                self.flags | ROOT,
            ))
        }
    }

    fn chunk_output(chunk: &[u8], chunk_counter: u64, flags: u8) -> Output {
        let mut cv = IV;
        let full_blocks = if chunk.is_empty() {
            0
        } else {
            (chunk.len() - 1) / BLOCK_LEN
        };
        for i in 0..full_blocks {
            let block: &[u8; BLOCK_LEN] = chunk[i * BLOCK_LEN..(i + 1) * BLOCK_LEN]
                .try_into()
                .expect("64-byte chunk");
            let block_flags = flags | if i == 0 { CHUNK_START } else { 0 };
            cv = compress(&cv, block, BLOCK_LEN as u8, chunk_counter, block_flags);
        }
        let last_start = full_blocks * BLOCK_LEN;
        let last_len = chunk.len() - last_start;
        let mut block = [0u8; BLOCK_LEN];
        block[..last_len].copy_from_slice(&chunk[last_start..]);
        let block_flags = flags | if full_blocks == 0 { CHUNK_START } else { 0 } | CHUNK_END;
        Output {
            input_cv: cv,
            block,
            block_len: last_len as u8,
            counter: chunk_counter,
            flags: block_flags,
        }
    }

    fn parent_output(left: &[u8; 32], right: &[u8; 32], flags: u8) -> Output {
        let mut block = [0u8; BLOCK_LEN];
        block[..32].copy_from_slice(left);
        block[32..].copy_from_slice(right);
        Output {
            input_cv: IV,
            block,
            block_len: BLOCK_LEN as u8,
            counter: 0,
            flags: flags | PARENT,
        }
    }

    fn merge_stack(stack: &mut Vec<[u8; 32]>, counter: u64, flags: u8) {
        let post_merge = counter.count_ones() as usize;
        while stack.len() > post_merge {
            let right = stack.pop().expect("paired stack");
            let left = stack.pop().expect("paired stack");
            let parent = parent_output(&left, &right, flags);
            stack.push(words_to_bytes(&parent.chaining_value()));
        }
    }

    pub(super) fn hash_context(context: &[u8]) -> [u8; 32] {
        let num_chunks = if context.is_empty() {
            1
        } else {
            context.len().div_ceil(CHUNK_LEN)
        };
        let mut stack: Vec<[u8; 32]> = Vec::new();
        for i in 0..num_chunks.saturating_sub(1) {
            let chunk = &context[i * CHUNK_LEN..(i + 1) * CHUNK_LEN];
            let output = chunk_output(chunk, i as u64, DERIVE_KEY_CONTEXT);
            merge_stack(&mut stack, i as u64, DERIVE_KEY_CONTEXT);
            stack.push(words_to_bytes(&output.chaining_value()));
        }
        let last_index = num_chunks - 1;
        let last_chunk = if context.is_empty() {
            &[][..]
        } else {
            &context[last_index * CHUNK_LEN..]
        };
        merge_stack(&mut stack, last_index as u64, DERIVE_KEY_CONTEXT);
        let mut output = chunk_output(last_chunk, last_index as u64, DERIVE_KEY_CONTEXT);
        while let Some(left) = stack.pop() {
            let right = words_to_bytes(&output.chaining_value());
            output = parent_output(&left, &right, DERIVE_KEY_CONTEXT);
        }
        output.root_hash()
    }
}

/// `blake3::DeriveKey(key, string(ctx))` with arbitrary binary contexts.
pub(crate) fn derive_key_raw(context: &[u8], key: &[u8]) -> [u8; 32] {
    use blake3::hazmat::HasherExt;
    let context_key = raw_blake3::hash_context(context);
    let mut hasher = blake3::Hasher::new_from_context_key(&context_key);
    hasher.update(key);
    *hasher.finalize().as_bytes()
}

/// Mirror Xray's `protocol.HasAESGCMHardwareSupport` so the client selects the
/// same primary AEAD as the Go server (which retries with ChaCha on mismatch).
pub(crate) fn has_aes_gcm_hardware_support() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        std::arch::is_x86_feature_detected!("aes")
            && std::arch::is_x86_feature_detected!("pclmulqdq")
            && std::arch::is_x86_feature_detected!("sse4.1")
            && std::arch::is_x86_feature_detected!("ssse3")
    }
    #[cfg(target_arch = "aarch64")]
    {
        std::arch::is_aarch64_feature_detected!("aes")
            && std::arch::is_aarch64_feature_detected!("pmull")
    }
    #[cfg(any(target_arch = "powerpc64", target_arch = "s390x"))]
    {
        true
    }
    #[cfg(not(any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "powerpc64",
        target_arch = "s390x"
    )))]
    {
        false
    }
}

enum AeadCipher {
    Aes(Box<Aes256Gcm>),
    ChaCha(ChaCha20Poly1305),
}

pub struct AEAD {
    cipher: AeadCipher,
    pub Nonce: [u8; 12],
}

pub fn NewAEAD(ctx: &[u8], key: &[u8], useAES: bool) -> AEAD {
    let k = derive_key_raw(ctx, key);
    let cipher = if useAES {
        AeadCipher::Aes(Box::new(
            Aes256Gcm::new_from_slice(&k).expect("32-byte AES key"),
        ))
    } else {
        AeadCipher::ChaCha(ChaCha20Poly1305::new_from_slice(&k).expect("32-byte ChaCha key"))
    };
    AEAD {
        cipher,
        Nonce: [0u8; 12],
    }
}

impl AEAD {
    pub(crate) fn resolve_nonce(&mut self, nonce: Option<[u8; 12]>) -> [u8; 12] {
        match nonce {
            Some(nonce) => nonce,
            None => {
                IncreaseNonce(&mut self.Nonce);
                self.Nonce
            }
        }
    }

    pub(crate) fn seal_append(
        &self,
        nonce: [u8; 12],
        plaintext: &[u8],
        additional_data: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<()> {
        let start = out.len();
        out.extend_from_slice(plaintext);
        let n = Nonce::from_slice(&nonce);
        let tag = match &self.cipher {
            AeadCipher::Aes(c) => {
                c.encrypt_in_place_detached(n, additional_data, &mut out[start..])
            }
            AeadCipher::ChaCha(c) => {
                c.encrypt_in_place_detached(n, additional_data, &mut out[start..])
            }
        }
        .map_err(|_| XrayError::Protocol("AEAD seal failed".into()))?;
        out.extend_from_slice(&tag);
        Ok(())
    }

    pub(crate) fn open_vec(
        &self,
        nonce: [u8; 12],
        ciphertext: &mut Vec<u8>,
        additional_data: &[u8],
    ) -> Result<()> {
        let len = ciphertext
            .len()
            .checked_sub(16)
            .ok_or_else(|| XrayError::Protocol("AEAD ciphertext too short".into()))?;
        let (body, tag) = ciphertext.split_at_mut(len);
        let n = Nonce::from_slice(&nonce);
        let tag = Tag::from_slice(tag);
        match &self.cipher {
            AeadCipher::Aes(c) => c.decrypt_in_place_detached(n, additional_data, body, tag),
            AeadCipher::ChaCha(c) => c.decrypt_in_place_detached(n, additional_data, body, tag),
        }
        .map_err(|_| XrayError::Protocol("cipher: message authentication failed".into()))?;
        ciphertext.truncate(len);
        Ok(())
    }

    pub fn Seal(
        &mut self,
        nonce: Option<[u8; 12]>,
        plaintext: &[u8],
        additional_data: &[u8],
    ) -> Vec<u8> {
        let nonce = self.resolve_nonce(nonce);
        let mut out = Vec::with_capacity(plaintext.len() + 16);
        self.seal_append(nonce, plaintext, additional_data, &mut out)
            .expect("AEAD seal cannot fail for valid sizes");
        out
    }

    pub fn Open(
        &mut self,
        nonce: Option<[u8; 12]>,
        ciphertext: &[u8],
        additional_data: &[u8],
    ) -> Result<Vec<u8>> {
        let nonce = self.resolve_nonce(nonce);
        let mut out = ciphertext.to_vec();
        self.open_vec(nonce, &mut out, additional_data)?;
        Ok(out)
    }
}

/// The underlying stream of a `CommonConn`, optionally wrapped in `XorConn`.
pub(crate) enum CommonStream {
    Plain(BoxedStream),
    Xor(Box<XorConn>),
}

impl CommonStream {
    fn poll_read(&mut self, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        match self {
            Self::Plain(stream) => Pin::new(&mut **stream).poll_read(cx, buf),
            Self::Xor(xor) => Pin::new(&mut **xor).poll_read(cx, buf),
        }
    }

    fn poll_write(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        match self {
            Self::Plain(stream) => Pin::new(&mut **stream).poll_write(cx, buf),
            Self::Xor(xor) => Pin::new(&mut **xor).poll_write(cx, buf),
        }
    }

    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self {
            Self::Plain(stream) => Pin::new(&mut **stream).poll_flush(cx),
            Self::Xor(xor) => Pin::new(&mut **xor).poll_flush(cx),
        }
    }

    fn poll_shutdown(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self {
            Self::Plain(stream) => Pin::new(&mut **stream).poll_shutdown(cx),
            Self::Xor(xor) => Pin::new(&mut **xor).poll_shutdown(cx),
        }
    }

    fn original_dst(&self) -> Option<SocketAddr> {
        match self {
            Self::Plain(stream) => stream.original_dst(),
            Self::Xor(xor) => xor.original_dst(),
        }
    }

    fn raw_bypass_handle(&self) -> Option<RawBypassHandle> {
        match self {
            Self::Plain(stream) => stream.raw_bypass_handle(),
            Self::Xor(xor) => xor.raw_bypass_handle(),
        }
    }

    fn local_addr(&self) -> Option<SocketAddr> {
        match self {
            Self::Plain(stream) => stream.local_addr(),
            Self::Xor(xor) => xor.local_addr(),
        }
    }

    fn peer_addr(&self) -> Option<SocketAddr> {
        match self {
            Self::Plain(stream) => stream.peer_addr(),
            Self::Xor(xor) => xor.peer_addr(),
        }
    }

    fn alpn(&self) -> Option<&[u8]> {
        match self {
            Self::Plain(stream) => stream.alpn(),
            Self::Xor(xor) => xor.alpn(),
        }
    }

    fn server_name(&self) -> Option<&str> {
        match self {
            Self::Plain(stream) => stream.server_name(),
            Self::Xor(xor) => xor.server_name(),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ReadPhase {
    Start,
    Padding,
    Header,
    Payload,
}

pub struct CommonConn {
    stream: CommonStream,
    pub UseAES: bool,
    pub Client: Option<std::sync::Arc<ClientInstance>>,
    pub UnitedKey: Vec<u8>,
    pub PreWrite: Vec<u8>,
    pub AEAD: Option<AEAD>,
    pub PeerAEAD: Option<AEAD>,
    pub PeerPadding: Option<Vec<u8>>,
    raw_input: Vec<u8>,
    input: Vec<u8>,
    input_pos: usize,
    read_phase: ReadPhase,
    header: [u8; 5],
    payload_len: usize,
    write_buf: Vec<u8>,
    write_pos: usize,
    write_inflight: usize,
}

pub fn NewCommonConn(conn: BoxedStream, useAES: bool) -> CommonConn {
    CommonConn::new_with_stream(CommonStream::Plain(conn), useAES)
}

impl CommonConn {
    pub(crate) fn new_with_stream(stream: CommonStream, use_aes: bool) -> Self {
        Self {
            stream,
            UseAES: use_aes,
            Client: None,
            UnitedKey: Vec::new(),
            PreWrite: Vec::new(),
            AEAD: None,
            PeerAEAD: None,
            PeerPadding: None,
            raw_input: Vec::new(),
            input: Vec::new(),
            input_pos: 0,
            read_phase: ReadPhase::Start,
            header: [0u8; 5],
            payload_len: 0,
            write_buf: Vec::new(),
            write_pos: 0,
            write_inflight: 0,
        }
    }

    fn poll_flush_buf(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.write_pos < self.write_buf.len() {
            let slice = &self.write_buf[self.write_pos..];
            match self.stream.poll_write(cx, slice) {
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

fn poll_read_to(
    stream: &mut CommonStream,
    cx: &mut Context<'_>,
    buf: &mut Vec<u8>,
    want: usize,
    allow_eof: bool,
) -> Poll<io::Result<bool>> {
    while buf.len() < want {
        let start = buf.len();
        buf.resize(want, 0);
        let n = {
            let mut rb = ReadBuf::new(&mut buf[start..want]);
            match stream.poll_read(cx, &mut rb) {
                Poll::Pending => {
                    buf.truncate(start);
                    return Poll::Pending;
                }
                Poll::Ready(Err(e)) => {
                    buf.truncate(start);
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(())) => rb.filled().len(),
            }
        };
        buf.truncate(start + n);
        if n == 0 {
            if allow_eof && start == 0 {
                return Poll::Ready(Ok(false));
            }
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "unexpected EOF",
            )));
        }
    }
    Poll::Ready(Ok(true))
}

impl AsyncRead for CommonConn {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.input_pos < this.input.len() {
                if buf.remaining() == 0 {
                    return Poll::Ready(Ok(()));
                }
                let n = (this.input.len() - this.input_pos).min(buf.remaining());
                buf.put_slice(&this.input[this.input_pos..this.input_pos + n]);
                this.input_pos += n;
                if this.input_pos == this.input.len() {
                    this.input.clear();
                    this.input_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            match this.read_phase {
                ReadPhase::Start => {
                    if this.PeerAEAD.is_none() {
                        if let Err(e) = std::task::ready!(poll_read_to(
                            &mut this.stream,
                            cx,
                            &mut this.raw_input,
                            16,
                            false
                        )) {
                            return Poll::Ready(Err(e));
                        }
                        let mut server_random = [0u8; 16];
                        server_random.copy_from_slice(&this.raw_input[..16]);
                        this.raw_input.clear();
                        this.PeerAEAD = Some(NewAEAD(&server_random, &this.UnitedKey, this.UseAES));
                        if let CommonStream::Xor(xor) = &mut this.stream {
                            match NewCTR(&this.UnitedKey, &server_random) {
                                Ok(ctr) => xor.PeerCTR = Some(ctr),
                                Err(e) => {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        e.to_string(),
                                    )));
                                }
                            }
                        }
                    }
                    this.read_phase = ReadPhase::Padding;
                }
                ReadPhase::Padding => {
                    if let Some(padding) = &this.PeerPadding {
                        let want = padding.len();
                        if let Err(e) = std::task::ready!(poll_read_to(
                            &mut this.stream,
                            cx,
                            &mut this.raw_input,
                            want,
                            false
                        )) {
                            return Poll::Ready(Err(e));
                        }
                        let nonce = this
                            .PeerAEAD
                            .as_mut()
                            .expect("peer AEAD")
                            .resolve_nonce(None);
                        let aead = this.PeerAEAD.as_ref().expect("peer AEAD");
                        if let Err(e) = aead.open_vec(nonce, &mut this.raw_input, &[]) {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                e.to_string(),
                            )));
                        }
                        this.raw_input.clear();
                        this.PeerPadding = None;
                    }
                    this.read_phase = ReadPhase::Header;
                }
                ReadPhase::Header => {
                    this.raw_input.clear();
                    match std::task::ready!(poll_read_to(
                        &mut this.stream,
                        cx,
                        &mut this.raw_input,
                        5,
                        true
                    )) {
                        Ok(true) => {}
                        Ok(false) => return Poll::Ready(Ok(())),
                        Err(e) => return Poll::Ready(Err(e)),
                    }
                    this.header.copy_from_slice(&this.raw_input[..5]);
                    let len = match DecodeHeader(&this.header) {
                        Ok(len) => len,
                        Err(e) => {
                            let message = e.to_string();
                            if let Some(client) = &this.Client
                                && message.contains("invalid header: ")
                            {
                                let mut lock = client.RWLock.lock().unwrap();
                                if this.UnitedKey.starts_with(&lock.PfsKey) {
                                    lock.Expire = std::time::SystemTime::now();
                                }
                                drop(lock);
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "new handshake needed",
                                )));
                            }
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                message,
                            )));
                        }
                    };
                    this.Client = None;
                    this.payload_len = len;
                    this.raw_input.clear();
                    this.raw_input.reserve(len);
                    this.read_phase = ReadPhase::Payload;
                }
                ReadPhase::Payload => {
                    let len = this.payload_len;
                    if let Err(e) = std::task::ready!(poll_read_to(
                        &mut this.stream,
                        cx,
                        &mut this.raw_input,
                        len,
                        false
                    )) {
                        return Poll::Ready(Err(e));
                    }
                    let max = this
                        .PeerAEAD
                        .as_ref()
                        .is_some_and(|aead| aead.Nonce == MaxNonce);
                    let ctx = if max {
                        let mut ctx = Vec::with_capacity(5 + len);
                        ctx.extend_from_slice(&this.header);
                        ctx.extend_from_slice(&this.raw_input);
                        Some(ctx)
                    } else {
                        None
                    };
                    let nonce = this
                        .PeerAEAD
                        .as_mut()
                        .expect("peer AEAD")
                        .resolve_nonce(None);
                    let header = this.header;
                    let opened = {
                        let aead = this.PeerAEAD.as_ref().expect("peer AEAD");
                        aead.open_vec(nonce, &mut this.raw_input, &header)
                    };
                    if let Err(e) = opened {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            e.to_string(),
                        )));
                    }
                    if let Some(ctx) = ctx {
                        this.PeerAEAD = Some(NewAEAD(&ctx, &this.UnitedKey, this.UseAES));
                    }
                    std::mem::swap(&mut this.raw_input, &mut this.input);
                    this.input_pos = 0;
                    this.read_phase = ReadPhase::Header;
                }
            }
        }
    }
}

impl AsyncWrite for CommonConn {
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
        let n = buf.len().min(8192);
        let mut header = [0u8; 5];
        EncodeHeader(&mut header, n + 16);
        let prewrite = std::mem::take(&mut this.PreWrite);
        this.write_buf.clear();
        this.write_pos = 0;
        this.write_buf.extend_from_slice(&prewrite);
        let frame_start = this.write_buf.len();
        this.write_buf.extend_from_slice(&header);
        let Some(aead) = this.AEAD.as_mut() else {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "VLESS AEAD not initialized",
            )));
        };
        let max = aead.Nonce == MaxNonce;
        let nonce = aead.resolve_nonce(None);
        let aead_ref = this.AEAD.as_ref().expect("AEAD");
        if let Err(e) = aead_ref.seal_append(nonce, &buf[..n], &header, &mut this.write_buf) {
            this.write_buf.clear();
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                e.to_string(),
            )));
        }
        if max {
            let new_aead = NewAEAD(&this.write_buf[frame_start..], &this.UnitedKey, this.UseAES);
            this.AEAD = Some(new_aead);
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
        this.stream.poll_flush(cx)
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
        this.stream.poll_shutdown(cx)
    }
}

impl AsyncStream for CommonConn {
    fn original_dst(&self) -> Option<SocketAddr> {
        self.stream.original_dst()
    }
    fn raw_bypass_handle(&self) -> Option<RawBypassHandle> {
        self.stream.raw_bypass_handle()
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_blake3_context_matches_crate_across_tree_sizes() {
        let material = b"key material for derive key";
        for len in [0usize, 1, 63, 64, 65, 1023, 1024, 1025, 2048, 4097] {
            let context: String = (0..len)
                .map(|i| char::from(b'a' + (i % 26) as u8))
                .collect();
            let expected = blake3::derive_key(&context, material);
            let actual = derive_key_raw(context.as_bytes(), material);
            assert_eq!(actual, expected, "context len {len}");
        }
    }

    #[test]
    fn header_length_and_padding_validation() {
        let mut h = [0u8; 5];
        EncodeHeader(&mut h, 17);
        assert_eq!(h, [23, 3, 3, 0, 17]);
        assert_eq!(DecodeHeader(&h).unwrap(), 17);
        assert_eq!(DecodeLength(&EncodeLength(1234)), 1234);
        assert!(
            DecodeHeader(&[23, 3, 3, 0, 16])
                .unwrap_err()
                .to_string()
                .contains("invalid header: ")
        );
        assert!(DecodeHeader(&[22, 3, 3, 0, 17]).is_err());

        let mut lens = Vec::new();
        let mut gaps = Vec::new();
        ParsePadding("100-111-1111.75-0-111", &mut lens, &mut gaps).unwrap();
        assert_eq!(lens, vec![[100, 111, 1111]]);
        assert_eq!(gaps, vec![[75, 0, 111]]);
        assert!(ParsePadding("bad", &mut Vec::new(), &mut Vec::new()).is_err());
        assert!(ParsePadding("100-30-40", &mut Vec::new(), &mut Vec::new()).is_err());
        assert!(
            ParsePadding(
                "100-35-35.0-0-0.100-65535-65535",
                &mut Vec::new(),
                &mut Vec::new()
            )
            .is_err()
        );
    }

    #[test]
    fn aead_nonce_increment_and_max_nonce_wrap() {
        let mut nonce = [0u8; 12];
        IncreaseNonce(&mut nonce);
        assert_eq!(nonce, [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        nonce = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255];
        IncreaseNonce(&mut nonce);
        assert_eq!(nonce, [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0]);
        nonce = MaxNonce;
        IncreaseNonce(&mut nonce);
        assert_eq!(nonce, [0u8; 12]);

        for use_aes in [true, false] {
            let mut a = NewAEAD(b"ctx", b"key", use_aes);
            let mut b = NewAEAD(b"ctx", b"key", use_aes);
            let c = a.Seal(None, b"hello", b"aad");
            assert_eq!(b.Open(None, &c, b"aad").unwrap(), b"hello");
            assert!(b.Open(None, &c, b"aad").is_err());
            let c2 = a.Seal(Some(MaxNonce), b"x", b"");
            assert_eq!(a.Nonce, [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
            assert_eq!(
                NewAEAD(b"ctx", b"key", use_aes)
                    .Open(Some(MaxNonce), &c2, b"")
                    .unwrap(),
                b"x"
            );
        }
    }
}
