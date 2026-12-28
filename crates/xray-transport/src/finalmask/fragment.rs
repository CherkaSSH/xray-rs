//! TCP fragmentation mask (`fragment`).

#![allow(non_snake_case)]
//!
//! Splits writes (either every write or the first TLS ClientHello record) into
//! several smaller TCP writes, optionally separated by delays while keeping the
//! TLS record length headers consistent.

use rand::Rng;
use serde_json::Value;
use std::{
    collections::VecDeque,
    io,
    net::SocketAddr,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    time::{Sleep, sleep},
};
use xray_common::{AsyncStream, BoxedStream, RawBypassHandle, Result, XrayError};

#[derive(Clone, Copy, Debug, Default)]
struct Range {
    from: i64,
    to: i64,
}

fn split_from_second_dash(s: &str) -> Vec<String> {
    let parts: Vec<&str> = s.splitn(3, '-').collect();
    if parts.len() < 3 {
        vec![s.to_owned()]
    } else {
        vec![format!("{}-{}", parts[0], parts[1]), parts[2].to_owned()]
    }
}

fn parse_range_string(s: &str) -> Result<(i64, i64)> {
    if let Ok(value) = s.parse::<i64>() {
        return Ok((value, value));
    }
    if s.is_empty() {
        return Ok((0, 0));
    }
    let pair = if s.starts_with('-') {
        split_from_second_dash(s)
    } else {
        s.splitn(2, '-').map(str::to_owned).collect()
    };
    if pair.len() == 2
        && let (Ok(left), Ok(right)) = (pair[0].parse::<i64>(), pair[1].parse::<i64>())
    {
        return Ok((left, right));
    }
    Err(XrayError::Config(format!("invalid range string: {s}")))
}

fn parse_range(value: Option<&Value>) -> Result<Range> {
    let (mut from, mut to) = match value {
        None | Some(Value::Null) => (0, 0),
        Some(Value::Number(n)) => {
            let v = n
                .as_i64()
                .or_else(|| n.as_f64().map(|f| f as i64))
                .ok_or_else(|| XrayError::Config("invalid integer range".into()))?;
            (v, v)
        }
        Some(Value::String(s)) => parse_range_string(s)?,
        Some(_) => return Err(XrayError::Config("invalid integer range".into())),
    };
    if from > to {
        std::mem::swap(&mut from, &mut to);
    }
    Ok(Range { from, to })
}

#[derive(Clone, Debug)]
struct FragmentConfig {
    packets_from: i64,
    packets_to: i64,
    max_split_min: i64,
    max_split_max: i64,
    lengths_min: Vec<i64>,
    lengths_max: Vec<i64>,
    delays_min: Vec<i64>,
    delays_max: Vec<i64>,
}

fn parse_config(settings: &Value) -> Result<FragmentConfig> {
    let empty = Value::Object(Default::default());
    let settings = if settings.is_null() { &empty } else { settings };
    if !settings.is_object() {
        return Err(XrayError::Config(
            "invalid finalmask fragment settings".into(),
        ));
    }
    let mut cfg = FragmentConfig {
        packets_from: 0,
        packets_to: 0,
        max_split_min: 0,
        max_split_max: 0,
        lengths_min: Vec::new(),
        lengths_max: Vec::new(),
        delays_min: Vec::new(),
        delays_max: Vec::new(),
    };
    let packets = match settings.get("packets") {
        None | Some(Value::Null) => "",
        Some(Value::String(s)) => s.as_str(),
        Some(_) => return Err(XrayError::Config("invalid fragment packets".into())),
    };
    match packets.to_ascii_lowercase().as_str() {
        "tlshello" => {
            cfg.packets_from = 0;
            cfg.packets_to = 1;
        }
        "" => {
            cfg.packets_from = 0;
            cfg.packets_to = 0;
        }
        _ => {
            let (from, to) = parse_range_string(packets)
                .map_err(|e| XrayError::Config(format!("Invalid PacketsFrom: {e}")))?;
            cfg.packets_from = from;
            cfg.packets_to = to;
            if cfg.packets_from == 0 {
                return Err(XrayError::Config("PacketsFrom can't be 0".into()));
            }
        }
    }

    let lengths = parse_range_list(settings.get("lengths"), settings.get("length"), "length")?;
    for r in lengths {
        cfg.lengths_min.push(r.from);
        cfg.lengths_max.push(r.to);
    }
    if *cfg
        .lengths_min
        .last()
        .ok_or_else(|| XrayError::Config("missing lengths".into()))?
        == 0
    {
        return Err(XrayError::Config(
            "last lengths entry min can't be 0".into(),
        ));
    }

    let delays = parse_range_list(settings.get("delays"), settings.get("delay"), "delay")?;
    for r in delays {
        cfg.delays_min.push(r.from);
        cfg.delays_max.push(r.to);
    }

    let max_split = parse_range(settings.get("maxSplit"))?;
    cfg.max_split_min = max_split.from;
    cfg.max_split_max = max_split.to;
    Ok(cfg)
}

fn parse_range_list(
    list: Option<&Value>,
    single: Option<&Value>,
    name: &str,
) -> Result<Vec<Range>> {
    match list {
        None | Some(Value::Null) => Ok(vec![parse_range(single)?]),
        Some(Value::Array(items)) if !items.is_empty() => {
            items.iter().map(|v| parse_range(Some(v))).collect()
        }
        Some(Value::Array(_)) => Ok(vec![parse_range(single)?]),
        Some(_) => Err(XrayError::Config(format!("invalid fragment {name}"))),
    }
}

fn rand_between(from: i64, to: i64) -> i64 {
    let (mut from, mut to) = (from, to);
    if from > to {
        std::mem::swap(&mut from, &mut to);
    }
    let d = to - from;
    if d == 0 || d == 1 {
        return from;
    }
    rand::thread_rng().gen_range(from..to)
}

impl FragmentConfig {
    fn length_for_segment(&self, idx: usize) -> (i64, i64) {
        let idx = if idx >= self.lengths_min.len() {
            self.lengths_min.len() - 1
        } else {
            idx
        };
        (self.lengths_min[idx], self.lengths_max[idx])
    }

    fn delay_for_segment(&self, idx: usize) -> (i64, i64) {
        let idx = if idx >= self.delays_min.len() {
            self.delays_min.len() - 1
        } else {
            idx
        };
        (self.delays_min[idx], self.delays_max[idx])
    }

    fn merge_tls_hello_segments(&self) -> bool {
        self.delays_max.len() == 1 && self.delays_max[0] == 0
    }
}

#[derive(Clone, Debug)]
struct Chunk {
    data: Vec<u8>,
    delay_ms: i64,
}

fn build_chunks(cfg: &FragmentConfig, count: u64, p: &[u8]) -> Option<Vec<Chunk>> {
    let mut chunks = Vec::new();
    if cfg.packets_from == 0 && cfg.packets_to == 1 {
        if count != 1 || p.len() <= 5 || p[0] != 22 {
            return None;
        }
        let record_len = 5 + (((p[3] as usize) << 8) | p[4] as usize);
        if p.len() < record_len {
            return None;
        }
        let data = &p[5..record_len];
        let merge_hello = cfg.merge_tls_hello_segments();
        let max_split = rand_between(cfg.max_split_min, cfg.max_split_max);
        let mut split_num: i64 = 0;
        let mut merged = Vec::new();
        let mut from = 0usize;
        loop {
            let (length_min, length_max) = cfg.length_for_segment(split_num as usize);
            let mut to = from as i64 + rand_between(length_min, length_max);
            if to > data.len() as i64 || (max_split > 0 && split_num + 1 >= max_split) {
                to = data.len() as i64;
            }
            let to = to.max(from as i64) as usize;
            let l = to - from;
            let mut buff = Vec::with_capacity(5 + l);
            buff.extend_from_slice(&p[..3]);
            buff.extend_from_slice(&[(l >> 8) as u8, l as u8]);
            buff.extend_from_slice(&data[from..to]);
            from = to;
            if merge_hello {
                merged.extend_from_slice(&buff);
            } else {
                let (delay_min, delay_max) = cfg.delay_for_segment(split_num as usize);
                let delay = if delay_max > 0 {
                    rand_between(delay_min, delay_max).max(0)
                } else {
                    0
                };
                chunks.push(Chunk {
                    data: buff,
                    delay_ms: delay,
                });
            }
            split_num += 1;
            if from >= data.len() {
                if !merged.is_empty() {
                    chunks.push(Chunk {
                        data: merged,
                        delay_ms: 0,
                    });
                }
                if p.len() > record_len {
                    chunks.push(Chunk {
                        data: p[record_len..].to_vec(),
                        delay_ms: 0,
                    });
                }
                return Some(chunks);
            }
        }
    }

    if cfg.packets_from != 0 && (count < cfg.packets_from as u64 || count > cfg.packets_to as u64) {
        return None;
    }
    let max_split = rand_between(cfg.max_split_min, cfg.max_split_max);
    let mut split_num: i64 = 0;
    let mut from = 0usize;
    loop {
        let (length_min, length_max) = cfg.length_for_segment(split_num as usize);
        let mut to = from as i64 + rand_between(length_min, length_max);
        if to > p.len() as i64 || (max_split > 0 && split_num + 1 >= max_split) {
            to = p.len() as i64;
        }
        let to = to.max(from as i64) as usize;
        let (delay_min, delay_max) = cfg.delay_for_segment(split_num as usize);
        let delay = if delay_max > 0 {
            rand_between(delay_min, delay_max).max(0)
        } else {
            0
        };
        chunks.push(Chunk {
            data: p[from..to].to_vec(),
            delay_ms: delay,
        });
        from = to;
        split_num += 1;
        if from >= p.len() {
            return Some(chunks);
        }
        if to == from && chunks.len() > 1 << 20 {
            // Guard against a pathological zero-length range loop.
            return Some(chunks);
        }
    }
}

pub fn Validate(settings: &Value) -> Result<()> {
    parse_config(settings).map(|_| ())
}

pub fn WrapClient(stream: BoxedStream, settings: &Value) -> Result<BoxedStream> {
    let cfg = parse_config(settings)?;
    Ok(Box::new(FragmentStream::new(stream, cfg)))
}

pub fn WrapServer(stream: BoxedStream, settings: &Value) -> Result<BoxedStream> {
    let cfg = parse_config(settings)?;
    Ok(Box::new(FragmentStream::new(stream, cfg)))
}

struct WriteState {
    chunks: VecDeque<Chunk>,
    active: Vec<u8>,
    active_pos: usize,
    active_delay: i64,
    accept_len: usize,
    sleep: Option<Pin<Box<Sleep>>>,
}

struct FragmentStream {
    inner: BoxedStream,
    cfg: FragmentConfig,
    count: u64,
    write_state: Option<WriteState>,
}

impl FragmentStream {
    fn new(inner: BoxedStream, cfg: FragmentConfig) -> Self {
        Self {
            inner,
            cfg,
            count: 0,
            write_state: None,
        }
    }

    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            let Some(state) = self.write_state.as_mut() else {
                return Poll::Ready(Ok(()));
            };
            if let Some(sleep) = state.sleep.as_mut() {
                match sleep.as_mut().poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(()) => state.sleep = None,
                }
            }
            if state.active.is_empty() {
                let Some(mut chunk) = state.chunks.pop_front() else {
                    self.write_state = None;
                    return Poll::Ready(Ok(()));
                };
                state.active = std::mem::take(&mut chunk.data);
                state.active_pos = 0;
                state.active_delay = chunk.delay_ms;
            }
            if state.active.is_empty() {
                if state.active_delay > 0 {
                    state.sleep = Some(Box::pin(sleep(Duration::from_millis(
                        state.active_delay as u64,
                    ))));
                }
                continue;
            }
            match Pin::new(&mut self.inner).poll_write(cx, &state.active[state.active_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => {
                    self.write_state = None;
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(0)) => {
                    self.write_state = None;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "fragment mask write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    state.active_pos += n;
                    if state.active_pos >= state.active.len() {
                        state.active.clear();
                        state.active_pos = 0;
                        if state.active_delay > 0 {
                            state.sleep = Some(Box::pin(sleep(Duration::from_millis(
                                state.active_delay as u64,
                            ))));
                        }
                    }
                }
            }
        }
    }
}

impl AsyncStream for FragmentStream {
    fn original_dst(&self) -> Option<SocketAddr> {
        self.inner.original_dst()
    }
    fn raw_bypass_handle(&self) -> Option<RawBypassHandle> {
        None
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

impl AsyncRead for FragmentStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for FragmentStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.write_state.is_none() {
            self.count += 1;
            match build_chunks(&self.cfg, self.count, buf) {
                None => return Pin::new(&mut self.inner).poll_write(cx, buf),
                Some(chunks) => {
                    self.write_state = Some(WriteState {
                        chunks: chunks.into(),
                        active: Vec::new(),
                        active_pos: 0,
                        active_delay: 0,
                        accept_len: buf.len(),
                        sleep: None,
                    });
                }
            }
        }
        let accept_len = self
            .write_state
            .as_ref()
            .map_or(buf.len(), |s| s.accept_len);
        match self.poll_drain(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => Poll::Ready(Ok(accept_len)),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.poll_drain(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.poll_drain(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_shutdown(cx),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn range(n: i64) -> Range {
        Range { from: n, to: n }
    }

    #[test]
    fn parses_ranges_like_go() {
        assert_eq!(parse_range_string("114").unwrap(), (114, 114));
        assert_eq!(parse_range_string("").unwrap(), (0, 0));
        assert_eq!(parse_range_string("10-20").unwrap(), (10, 20));
        assert_eq!(parse_range_string("-114-514").unwrap(), (-114, 514));
        assert_eq!(parse_range_string("-1919--810").unwrap(), (-1919, -810));
        assert_eq!(parse_range(Some(&json!("20-10"))).unwrap().from, 10);
        assert_eq!(range(3).to, 3);
    }

    #[test]
    fn validates_settings() {
        Validate(&Value::Null).unwrap_err();
        Validate(&json!({"length": 5})).unwrap();
        Validate(&json!({"packets": "tlshello", "length": "1-10", "delay": "0-5"})).unwrap();
        assert!(Validate(&json!({"packets": "1-3", "length": 5})).is_ok());
        assert!(Validate(&json!({"packets": "0-3", "length": 5})).is_err());
        assert!(Validate(&json!({"length": 0})).is_err());
        assert!(Validate(&json!({"lengths": [1, 0]})).is_err());
    }

    fn split_chunks(chunks: &[Chunk]) -> Vec<u8> {
        chunks.iter().flat_map(|c| c.data.clone()).collect()
    }

    #[test]
    fn splits_plain_payload_when_configured() {
        let cfg = parse_config(&json!({
            "length": 3,
            "delay": 0,
            "maxSplit": 0
        }))
        .unwrap();
        let payload = b"hello world";
        let chunks = build_chunks(&cfg, 1, payload).unwrap();
        assert!(chunks.len() >= 4);
        assert_eq!(split_chunks(&chunks), payload);
        assert!(chunks.iter().all(|c| c.data.len() <= 3));
    }

    #[test]
    fn splits_tls_hello_record_and_keeps_headers() {
        let cfg = parse_config(&json!({
            "packets": "tlshello",
            "length": 2,
            "delay": "0-0"
        }))
        .unwrap();
        let mut record = vec![22, 3, 1, 0, 10];
        record.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
        record.extend_from_slice(b"tail");
        let chunks = build_chunks(&cfg, 1, &record).unwrap();
        let wire = split_chunks(&chunks);
        let mut decoded = Vec::new();
        let mut offset = 0;
        while offset < wire.len() && decoded.len() < 10 {
            assert_eq!(wire[offset], 22);
            let len = ((wire[offset + 3] as usize) << 8) | wire[offset + 4] as usize;
            decoded.extend_from_slice(&wire[offset + 5..offset + 5 + len]);
            offset += 5 + len;
        }
        assert_eq!(&decoded, &record[5..15]);
        assert_eq!(&wire[offset..], b"tail");
        // Non-first writes pass through untouched.
        assert!(build_chunks(&cfg, 2, &record).is_none());
    }

    #[tokio::test]
    async fn wrapper_preserves_payload() {
        let (a, b) = tokio::io::duplex(1024);
        let raw: BoxedStream = Box::new(a);
        let settings = json!({"length": 2, "delay": "0-0", "maxSplit": 0});
        let mut client = WrapClient(raw, &settings).unwrap();
        let mut server = b;
        let payload = b"abcdefghij".to_vec();
        let write = tokio::spawn({
            let payload = payload.clone();
            async move {
                client.write_all(&payload).await.unwrap();
                client.flush().await.unwrap();
                client.shutdown().await.unwrap();
            }
        });
        let mut got = Vec::new();
        server.read_to_end(&mut got).await.unwrap();
        write.await.unwrap();
        assert_eq!(got, payload);
    }
}
