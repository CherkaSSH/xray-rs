//! Drive slot framing, ring allocation and slot-backed reliable streams.

use async_trait::async_trait;
use base64::Engine;
use std::collections::HashMap;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;

use super::conn::{CloseMode, Conn, split_conn};
use super::params::{MAX_CONCURRENCY, MAX_SEGMENT_BYTES, Params};
use super::storage::DriveFile;
use super::template::flatten;
use super::{Error, Result};

pub(crate) const SLOT_MAGIC: &[u8; 8] = b"XDRVSL07";
pub(crate) const SLOT_WIDE_MAGIC: &[u8; 8] = b"XDRVSL08";
pub(crate) const SLOT_DESCRIPTOR_LEN: usize = 8 + 1 + 4;
pub(crate) const SLOT_ACK_OFFSET: usize = 8 + SLOT_DESCRIPTOR_LEN;
pub(crate) const SLOT_HEADER_LEN: usize = SLOT_ACK_OFFSET + 20;
pub(crate) const SLOT_INLINE_LIMIT: usize = 16 << 10;
pub(crate) const SLOT_INLINE: u8 = 1;
pub(crate) const SLOT_END: u8 = 3;
pub(crate) const SLOT_ERR: u8 = 4;
pub(crate) const SLOT_STREAM: u8 = 5;
pub(crate) const SLOT_BODY_HEADER: usize = 8;
pub(crate) const SLOT_TAG_BLOCK: usize = 256 << 10;
pub(crate) const SLOT_MAX_FRAME: usize = 4 << 20;
pub(crate) const SLOT_MAX_MEDIA_BODY: usize = 6 * (1 << 20) / 5;
pub(crate) const SLOT_MAX_UPLOAD_FRAME: usize =
    SLOT_MAX_MEDIA_BODY - SLOT_MAX_MEDIA_BODY.div_ceil(SLOT_TAG_BLOCK) * SLOT_BODY_HEADER;
pub(crate) const SLOT_HINT_W1: u8 = 1 << 7;
const SLOT_MASK_WORDS: usize = MAX_CONCURRENCY / 32;

pub(crate) fn slot_blocks(size: usize) -> usize {
    size.div_ceil(SLOT_TAG_BLOCK)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct slotMask(pub [u32; SLOT_MASK_WORDS]);

impl slotMask {
    pub fn bounded(&self, width: i64) -> slotMask {
        let mut out = *self;
        for (i, word) in out.0.iter_mut().enumerate() {
            let n = (width - 32 * i as i64).clamp(0, 32) as u32;
            let mask = if n >= 32 {
                u32::MAX
            } else if n == 0 {
                0
            } else {
                (1u32 << n) - 1
            };
            *word &= mask;
        }
        out.0[0] &= !1;
        out
    }

    pub fn extra(&self) -> usize {
        for i in (1..SLOT_MASK_WORDS).rev() {
            if self.0[i] != 0 {
                return i;
            }
        }
        0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct slotCredit {
    pub mask: slotMask,
    pub seq: i64,
    pub rate: i64,
}

impl Default for slotCredit {
    fn default() -> Self {
        Self {
            mask: slotMask::default(),
            seq: -1,
            rate: 0,
        }
    }
}

impl slotCredit {
    pub fn watermark(&self) -> slotWatermark {
        let extra = self.mask.extra();
        slotWatermark {
            m: self.mask.0[0],
            s: self.seq,
            r: self.rate,
            x: self.mask.0[1..1 + extra].to_vec(),
        }
    }

    pub fn bound_and_validate(&mut self, last: i64, depth: usize) -> bool {
        self.mask = self.bounded(last, depth);
        if self.seq == -1 {
            return self.rate == 0 && self.mask != slotMask::default();
        }
        self.seq >= 0
            && self.seq <= last
            && self.rate >= 0
            && self.rate <= (SLOT_MAX_FRAME as i64) * (MAX_CONCURRENCY as i64)
    }

    pub fn bounded(&self, last: i64, depth: usize) -> slotMask {
        if self.seq < -1 || last <= self.seq {
            return slotMask::default();
        }
        let width = (last - self.seq).min(depth as i64);
        self.mask.bounded(width)
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub(crate) struct slotWatermark {
    #[serde(rename = "m")]
    pub m: u32,
    #[serde(rename = "s")]
    pub s: i64,
    #[serde(rename = "r")]
    pub r: i64,
    #[serde(rename = "x", default, skip_serializing_if = "Vec::is_empty")]
    pub x: Vec<u32>,
}

impl slotWatermark {
    pub fn credit(self) -> slotCredit {
        let mut mask = slotMask::default();
        mask.0[0] = self.m;
        for (i, word) in self.x.iter().enumerate() {
            if i + 1 < SLOT_MASK_WORDS {
                mask.0[i + 1] = *word;
            }
        }
        slotCredit {
            mask,
            seq: self.s,
            rate: self.r,
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct slotFrame {
    pub request_w1: bool,
    pub seq: i64,
    pub mode: u8,
    pub size: usize,
    pub ack: slotCredit,
    pub data: Vec<u8>,
}

impl Default for slotFrame {
    fn default() -> Self {
        Self {
            request_w1: false,
            seq: 0,
            mode: SLOT_INLINE,
            size: 0,
            ack: slotCredit::default(),
            data: Vec::new(),
        }
    }
}

impl slotFrame {
    pub fn append_descriptor(&self, dst: &mut Vec<u8>) {
        dst.extend_from_slice(&(self.seq as u64).to_be_bytes());
        dst.push(self.mode);
        dst.extend_from_slice(&(self.size as u32).to_be_bytes());
    }

    pub fn hint(&self) -> String {
        let mut copy = self.clone();
        if copy.request_w1 {
            copy.mode |= SLOT_HINT_W1;
        }
        let mut b = Vec::with_capacity(SLOT_DESCRIPTOR_LEN);
        copy.append_descriptor(&mut b);
        base64::engine::general_purpose::STANDARD.encode(b)
    }

    pub fn wire_bytes(&self) -> Vec<u8> {
        let words = self.ack.mask.extra();
        let wide = words > 0;
        let mut b = Vec::with_capacity(
            SLOT_HEADER_LEN + if wide { 1 + 4 * words } else { 0 } + self.data.len(),
        );
        b.extend_from_slice(if wide { SLOT_WIDE_MAGIC } else { SLOT_MAGIC });
        self.append_descriptor(&mut b);
        b.extend_from_slice(&(self.ack.seq as u64).to_be_bytes());
        b.extend_from_slice(&(self.ack.rate as u64).to_be_bytes());
        let mut mask = self.ack.mask.0[0] & !1;
        if self.request_w1 {
            mask |= 1;
        }
        b.extend_from_slice(&mask.to_be_bytes());
        if wide {
            b.push(words as u8);
            for word in &self.ack.mask.0[1..1 + words] {
                b.extend_from_slice(&word.to_be_bytes());
            }
        }
        b.extend_from_slice(&self.data);
        b
    }
}

fn decode_descriptor(b: &[u8]) -> slotFrame {
    slotFrame {
        seq: i64::from_be_bytes(b[0..8].try_into().unwrap()),
        mode: b[8],
        size: u32::from_be_bytes(b[9..13].try_into().unwrap()) as usize,
        ..Default::default()
    }
}

pub(crate) fn decode_slot(description: &str) -> Option<slotFrame> {
    let b = base64::engine::general_purpose::STANDARD
        .decode(description)
        .ok()?;
    if b.len() < SLOT_HEADER_LEN {
        return None;
    }
    let magic = &b[..8];
    if magic != SLOT_MAGIC.as_slice() && magic != SLOT_WIDE_MAGIC.as_slice() {
        return None;
    }
    let mut f = decode_descriptor(&b[8..SLOT_ACK_OFFSET]);
    let ack_seq = i64::from_be_bytes(b[SLOT_ACK_OFFSET..SLOT_ACK_OFFSET + 8].try_into().ok()?);
    let ack_rate = i64::from_be_bytes(
        b[SLOT_ACK_OFFSET + 8..SLOT_ACK_OFFSET + 16]
            .try_into()
            .ok()?,
    );
    let mut mask = slotMask::default();
    mask.0[0] = u32::from_be_bytes(
        b[SLOT_ACK_OFFSET + 16..SLOT_ACK_OFFSET + 20]
            .try_into()
            .ok()?,
    );
    f.request_w1 = mask.0[0] & 1 != 0;
    mask.0[0] &= !1;
    let mut header = SLOT_HEADER_LEN;
    if magic == SLOT_WIDE_MAGIC.as_slice() {
        if b.len() <= header {
            return None;
        }
        let words = b[header] as usize;
        header += 1;
        if words == 0 || words >= SLOT_MASK_WORDS || b.len() < header + 4 * words {
            return None;
        }
        for slot in &mut mask.0[1..=words] {
            *slot = u32::from_be_bytes(b[header..header + 4].try_into().ok()?);
            header += 4;
        }
    }
    f.ack = slotCredit {
        mask,
        seq: ack_seq,
        rate: ack_rate,
    };
    f.data = b[header..].to_vec();
    let n = f.data.len();
    let inline = f.mode == SLOT_INLINE && n > 0 && n == f.size;
    let stream = f.mode == SLOT_STREAM && n == 0 && f.size > 0;
    let terminal = (f.mode == SLOT_END || f.mode == SLOT_ERR) && n == 0 && f.size == 0;
    (f.seq >= 0
        && f.size <= MAX_SEGMENT_BYTES
        && n <= SLOT_INLINE_LIMIT
        && (inline || stream || terminal))
        .then_some(f)
}

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub(crate) struct slotTable {
    #[serde(rename = "s")]
    pub slots: Vec<String>,
    #[serde(rename = "w")]
    pub watermark: String,
    #[serde(skip)]
    pub name: String,
    #[serde(skip)]
    pub claimed: bool,
}

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub(crate) struct ring {
    #[serde(rename = "u")]
    pub up: slotTable,
    #[serde(rename = "d")]
    pub down: slotTable,
    #[serde(rename = "first", default, skip_serializing_if = "Option::is_none")]
    pub first: Option<String>,
    #[serde(rename = "lazy", default)]
    pub lazy: bool,
}

impl ring {
    pub fn first_bytes(&self) -> Option<Vec<u8>> {
        let encoded = self.first.as_ref()?;
        if encoded.is_empty() {
            return Some(Vec::new());
        }
        base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .ok()
    }

    pub fn set_first_bytes(&mut self, data: &[u8]) {
        self.first = Some(base64::engine::general_purpose::STANDARD.encode(data));
    }

    pub fn encode(&self) -> Vec<u8> {
        serde_json::to_vec(self).unwrap_or_default()
    }
}

pub(crate) fn lazy_ring(session: &str, depth: usize, ids: &[String]) -> Option<ring> {
    if ids.len() < 2 * (depth + 1) + 1 {
        return None;
    }
    let table = |name: String, batch: &[String]| slotTable {
        slots: batch[..depth].to_vec(),
        watermark: batch[depth].clone(),
        name,
        claimed: false,
    };
    Some(ring {
        up: table(super::uplink_prefix(session), ids),
        down: table(super::downlink_prefix(session), &ids[depth + 1..]),
        first: None,
        lazy: true,
    })
}

/// Validate and decode an announcement ring, binding peer-selected IDs.
pub(crate) fn decode_ring(
    b: &[u8],
    session: &str,
    unchecked: &StdMutex<HashMap<String, String>>,
    pattern: &regex::Regex,
) -> Option<ring> {
    let mut r: ring = serde_json::from_slice(b).ok()?;
    if !r.lazy {
        return None;
    }
    let first_len = if let Some(encoded) = &r.first {
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .ok()?;
        if decoded.len() > SLOT_INLINE_LIMIT {
            return None;
        }
        decoded.len()
    } else {
        0
    };
    let _ = first_len;
    let bind = |id: &str, name: &str| -> bool {
        if !pattern.is_match(id) {
            return false;
        }
        let mut guard = unchecked.lock().unwrap_or_else(|e| e.into_inner());
        if guard.contains_key(id) {
            return false;
        }
        guard.insert(id.to_string(), flatten(name));
        true
    };
    r.up.name = super::uplink_prefix(session);
    r.down.name = super::downlink_prefix(session);
    for table in [&r.up, &r.down] {
        if table.slots.is_empty() || table.slots.len() > MAX_CONCURRENCY {
            return None;
        }
        let watermark_name = format!("{}/w", table.name);
        if !bind(&table.watermark, &watermark_name) {
            return None;
        }
        for (i, id) in table.slots.iter().enumerate() {
            let name = format!("{}/s{i}", table.name);
            if !bind(id, &name) {
                return None;
            }
        }
    }
    Some(r)
}

pub(crate) fn need_credit(used: i64, depth: i64, queued: i64, window: i64) -> bool {
    used >= (depth * 5 / 8).max(1) || queued * 2 >= window
}

/// Object operations used by slot streams. Drive implements this over HTTP.
#[async_trait]
pub(crate) trait SlotStore: Send + Sync + 'static {
    async fn generate_ids(&self, ctx: &CancellationToken, count: usize) -> Result<Vec<String>>;
    async fn put_slot(
        &self,
        ctx: &CancellationToken,
        id: &str,
        name: &str,
        file: DriveFile,
        payload: Option<&[u8]>,
        seq_tag: Option<u64>,
    ) -> Result<()>;
    async fn get_meta(&self, ctx: &CancellationToken, id: &str) -> Result<DriveFile>;
    async fn get_payload(
        &self,
        ctx: &CancellationToken,
        id: &str,
        frame: &slotFrame,
    ) -> Result<Vec<u8>>;
}

fn slot_poll_delay(params: &Params) -> Duration {
    params
        .min_poll_interval
        .min(Duration::from_millis(40))
        .max(Duration::from_millis(1))
}

async fn read_watermark(
    store: &Arc<dyn SlotStore>,
    cancel: &CancellationToken,
    table: &slotTable,
    last: i64,
) -> Result<Option<slotCredit>> {
    match store.get_meta(cancel, &table.watermark).await {
        Ok(meta) => {
            if meta.description.is_empty() {
                return Ok(None);
            }
            let Ok(m) = serde_json::from_str::<slotWatermark>(&meta.description) else {
                return Ok(None);
            };
            let extra_ok = m.x.len() < SLOT_MASK_WORDS;
            if !extra_ok {
                return Err(Error::Message("invalid receiver watermark".into()));
            }
            let mut credit = m.credit();
            if !credit.bound_and_validate(last, table.slots.len()) {
                return Err(Error::Message("invalid receiver watermark".into()));
            }
            Ok(Some(credit))
        }
        Err(Error::NotFound) => Ok(None),
        Err(e) => Err(e),
    }
}

async fn wait_for_slot(
    store: &Arc<dyn SlotStore>,
    cancel: &CancellationToken,
    table: &slotTable,
    seq: i64,
    acked: &mut i64,
    params: &Params,
) -> std::result::Result<(), String> {
    let depth = table.slots.len() as i64;
    if seq < depth {
        return Ok(());
    }
    let deadline = Instant::now() + super::conn::SLOT_STALL_TIMEOUT;
    loop {
        if cancel.is_cancelled() {
            return Ok(());
        }
        if *acked >= seq - depth {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err("timed out waiting for receiver watermark".into());
        }
        match read_watermark(store, cancel, table, seq - 1).await {
            Ok(Some(credit)) if credit.seq > *acked => {
                *acked = credit.seq;
                continue;
            }
            _ => {}
        }
        tokio::select! {
            biased;
            _ = cancel.cancelled() => return Ok(()),
            _ = tokio::time::sleep(slot_poll_delay(params)) => {}
        }
    }
}

async fn slot_writer_task(
    mut stream: tokio::io::DuplexStream,
    store: Arc<dyn SlotStore>,
    table: slotTable,
    params: Params,
    local_credit: Arc<StdMutex<slotCredit>>,
    mut first_tx: Option<oneshot::Sender<Vec<u8>>>,
    cancel: CancellationToken,
) -> std::result::Result<(), String> {
    let depth = table.slots.len() as i64;
    let frame_limit = params.segment_bytes.clamp(1, SLOT_MAX_UPLOAD_FRAME);
    let mut seq: i64 = 0;
    let mut acked: i64 = -1;
    let mut previous = String::new();
    let mut tmp = vec![0u8; frame_limit.clamp(1, 64 * 1024)];

    loop {
        let n = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Ok(()),
            r = stream.read(&mut tmp) => r.map_err(|e| format!("write stream: {e}"))?,
        };
        if n == 0 {
            break;
        }
        let chunk = &tmp[..n];
        let mut offset = 0;
        while offset < chunk.len() {
            if cancel.is_cancelled() {
                return Ok(());
            }
            let end = (offset + frame_limit).min(chunk.len());
            let data = &chunk[offset..end];
            offset = end;
            write_exchange_frame(
                &store,
                &cancel,
                &table,
                &params,
                &local_credit,
                &mut seq,
                &mut acked,
                &mut previous,
                &mut first_tx,
                data,
                depth,
            )
            .await?;
        }
    }
    if cancel.is_cancelled() {
        return Ok(());
    }
    // Ordered END frame.
    wait_for_slot(&store, &cancel, &table, seq, &mut acked, &params).await?;
    if cancel.is_cancelled() {
        return Ok(());
    }
    let ack = *local_credit.lock().unwrap_or_else(|e| e.into_inner());
    let frame = slotFrame {
        request_w1: false,
        seq,
        mode: SLOT_END,
        size: 0,
        ack,
        data: Vec::new(),
    };
    let wire = frame.wire_bytes();
    let mut file = DriveFile {
        description: base64::engine::general_purpose::STANDARD.encode(&wire),
        ..DriveFile::default()
    };
    if !previous.is_empty() {
        file.properties.insert("xdrivePrev".into(), previous);
    }
    let name = if seq < depth && !(table.claimed && seq == depth - 1) {
        format!("{}/s{seq}", table.name)
    } else {
        String::new()
    };
    store
        .put_slot(
            &cancel,
            &table.slots[(seq % depth) as usize],
            &name,
            file,
            None,
            None,
        )
        .await
        .map_err(|e| format!("failed to store END frame: {e}"))?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn write_exchange_frame(
    store: &Arc<dyn SlotStore>,
    cancel: &CancellationToken,
    table: &slotTable,
    params: &Params,
    local_credit: &Arc<StdMutex<slotCredit>>,
    seq: &mut i64,
    acked: &mut i64,
    previous: &mut String,
    first_tx: &mut Option<oneshot::Sender<Vec<u8>>>,
    data: &[u8],
    depth: i64,
) -> std::result::Result<(), String> {
    wait_for_slot(store, cancel, table, *seq, acked, params).await?;
    if cancel.is_cancelled() {
        return Ok(());
    }
    let inline = data.len() <= SLOT_INLINE_LIMIT;
    let ack = *local_credit.lock().unwrap_or_else(|e| e.into_inner());
    let frame = slotFrame {
        request_w1: need_credit(*seq - *acked, depth, 0, 8 << 20),
        seq: *seq,
        mode: if inline { SLOT_INLINE } else { SLOT_STREAM },
        size: data.len(),
        ack,
        data: if inline { data.to_vec() } else { Vec::new() },
    };
    if *seq == 0
        && inline
        && let Some(tx) = first_tx.take()
    {
        let _ = tx.send(data.to_vec());
    }
    let wire = frame.wire_bytes();
    let mut file = DriveFile {
        description: base64::engine::general_purpose::STANDARD.encode(&wire),
        ..DriveFile::default()
    };
    if !previous.is_empty() {
        file.properties
            .insert("xdrivePrev".into(), previous.clone());
    }
    let name = if *seq < depth && !(table.claimed && *seq == depth - 1) {
        format!("{}/s{}", table.name, *seq)
    } else {
        String::new()
    };
    let id = &table.slots[(*seq % depth) as usize];
    let payload = if inline { None } else { Some(data) };
    let seq_tag = (!inline).then_some(*seq as u64);
    store
        .put_slot(cancel, id, &name, file, payload, seq_tag)
        .await
        .map_err(|e| format!("failed to store slot frame {seq}: {e}"))?;
    *previous = frame.hint();
    *seq += 1;
    Ok(())
}

async fn slot_reader_task(
    mut stream: tokio::io::DuplexStream,
    store: Arc<dyn SlotStore>,
    table: slotTable,
    params: Params,
    local_credit: Arc<StdMutex<slotCredit>>,
    first: Option<Vec<u8>>,
    cancel: CancellationToken,
) -> std::result::Result<(), String> {
    let depth = table.slots.len() as i64;
    let mut watermark_created = false;
    let mut seq: i64 = 0;
    if let Some(data) = first
        && !data.is_empty()
    {
        stream
            .write_all(&data)
            .await
            .map_err(|e| format!("read stream: {e}"))?;
        let credit = slotCredit {
            mask: slotMask::default(),
            seq: 0,
            rate: 0,
        };
        *local_credit.lock().unwrap_or_else(|e| e.into_inner()) = credit;
        publish_watermark(&store, &cancel, &table, &mut watermark_created, credit).await?;
        seq = 1;
    }
    let mut gap_since: Option<Instant> = None;
    loop {
        if cancel.is_cancelled() {
            return Ok(());
        }
        let id = &table.slots[(seq % depth) as usize];
        match store.get_meta(&cancel, id).await {
            Ok(meta) => {
                if meta.description.is_empty() {
                    // stale or not yet published
                } else if let Some(frame) = decode_slot(&meta.description) {
                    if frame.seq > seq {
                        return Err(format!(
                            "Drive slot {seq} was overwritten by sequence {}",
                            frame.seq
                        ));
                    }
                    if frame.seq == seq && frame.seq % depth == seq % depth {
                        match frame.mode {
                            SLOT_END => return Ok(()),
                            SLOT_ERR => {
                                return Err(format!("peer could not store segment {seq}"));
                            }
                            SLOT_INLINE => {
                                stream
                                    .write_all(&frame.data)
                                    .await
                                    .map_err(|e| format!("read stream: {e}"))?;
                            }
                            SLOT_STREAM => {
                                let data = store
                                    .get_payload(&cancel, id, &frame)
                                    .await
                                    .map_err(|e| format!("failed to read slot body: {e}"))?;
                                if data.len() != frame.size {
                                    return Err("unexpected slot body length".into());
                                }
                                stream
                                    .write_all(&data)
                                    .await
                                    .map_err(|e| format!("read stream: {e}"))?;
                            }
                            other => return Err(format!("unknown slot mode {other}")),
                        }
                        let credit = slotCredit {
                            mask: slotMask::default(),
                            seq,
                            rate: 0,
                        };
                        *local_credit.lock().unwrap_or_else(|e| e.into_inner()) = credit;
                        publish_watermark(&store, &cancel, &table, &mut watermark_created, credit)
                            .await?;
                        seq += 1;
                        gap_since = None;
                        continue;
                    }
                }
            }
            Err(Error::NotFound) => {}
            Err(e) => return Err(format!("failed to read slot metadata: {e}")),
        }
        let since = *gap_since.get_or_insert_with(Instant::now);
        if since.elapsed() >= super::conn::SLOT_STALL_TIMEOUT {
            return Err(format!("Drive slot {seq} did not become readable"));
        }
        tokio::select! {
            biased;
            _ = cancel.cancelled() => return Ok(()),
            _ = tokio::time::sleep(slot_poll_delay(&params)) => {}
        }
    }
}

async fn publish_watermark(
    store: &Arc<dyn SlotStore>,
    cancel: &CancellationToken,
    table: &slotTable,
    created: &mut bool,
    credit: slotCredit,
) -> std::result::Result<(), String> {
    let description = serde_json::to_string(&credit.watermark()).unwrap_or_default();
    let file = DriveFile {
        description,
        ..DriveFile::default()
    };
    let name = if *created {
        String::new()
    } else {
        format!("{}/w", table.name)
    };
    store
        .put_slot(cancel, &table.watermark, &name, file, None, None)
        .await
        .map_err(|e| format!("cannot publish Drive watermark: {e}"))?;
    *created = true;
    Ok(())
}

/// Open a slot-backed connection over `store`.
pub(crate) fn new_slot_conn(
    store: Arc<dyn SlotStore>,
    write: slotTable,
    read: slotTable,
    params: Params,
    first: Option<Vec<u8>>,
    first_tx: Option<oneshot::Sender<Vec<u8>>>,
) -> Conn {
    let parts = split_conn(256 * 1024, CloseMode::Slot);
    let local_credit = Arc::new(StdMutex::new(slotCredit::default()));
    let writer_end = parts.writer;
    let writer_store = store.clone();
    let writer_credit = local_credit.clone();
    let writer_cancel = writer_end.cancel.clone();
    let writer_stream = writer_end.stream;
    let writer_error = writer_end.error.clone();
    let writer_done = writer_end.done.clone();
    let writer_params = params.clone();
    tokio::spawn(async move {
        let result = slot_writer_task(
            writer_stream,
            writer_store,
            write,
            writer_params,
            writer_credit,
            first_tx,
            writer_cancel.clone(),
        )
        .await;
        if let Err(message) = result
            && !writer_cancel.is_cancelled()
        {
            let mut slot = writer_error.lock().unwrap_or_else(|e| e.into_inner());
            if slot.is_none() {
                *slot = Some(message);
            }
        }
        let _ = writer_done.send(true);
    });
    let reader_end = parts.reader;
    let reader_cancel = reader_end.cancel.clone();
    let reader_stream = reader_end.stream;
    let reader_error = reader_end.error.clone();
    let reader_done = reader_end.done.clone();
    tokio::spawn(async move {
        let result = slot_reader_task(
            reader_stream,
            store,
            read,
            params,
            local_credit,
            first,
            reader_cancel.clone(),
        )
        .await;
        if let Err(message) = result
            && !reader_cancel.is_cancelled()
        {
            let mut slot = reader_error.lock().unwrap_or_else(|e| e.into_inner());
            if slot.is_none() {
                *slot = Some(message);
            }
        }
        let _ = reader_done.send(true);
    });
    parts.conn
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::xdrive::local::LocalStorage;
    use crate::xdrive::storage::Storage;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::Mutex;

    #[test]
    fn mask_operations() {
        let wide = slotMask([0, 1, 0, 0, 0, 0, 0, 0]);
        assert_eq!(wide.extra(), 1);
        assert_eq!(slotMask::default().extra(), 0);
        let bounded = slotMask([u32::MAX; SLOT_MASK_WORDS]).bounded(5);
        assert_eq!(bounded.0[0], 0b11110);
        assert_eq!(bounded.0[1..], [0; SLOT_MASK_WORDS - 1]);
    }

    #[test]
    fn watermark_json_roundtrip() {
        let mut mask = slotMask([0, 0, 0, 0, 0, 0, 0, 0]);
        mask.0[0] = 2;
        mask.0[1] = 0x8000_0000;
        let credit = slotCredit {
            mask,
            seq: 9,
            rate: 1234,
        };
        let wm = credit.watermark();
        let json = serde_json::to_string(&wm).unwrap();
        assert!(json.contains("\"m\":2"));
        assert!(json.contains("\"s\":9"));
        assert!(json.contains("\"r\":1234"));
        assert!(json.contains("\"x\":[2147483648]"));
        let parsed: slotWatermark = serde_json::from_str(&json).unwrap();
        let back = parsed.credit();
        assert_eq!(back.seq, 9);
        assert_eq!(back.rate, 1234);
        assert_eq!(back.mask.0[1], 0x8000_0000);
        let mut initial = slotCredit::default();
        assert!(!initial.bound_and_validate(10, 8));
        let mut invalid = slotCredit {
            mask: slotMask::default(),
            seq: 20,
            rate: 0,
        };
        assert!(!invalid.bound_and_validate(10, 8));
    }

    #[test]
    fn frame_wire_roundtrip() {
        let mut ack = slotCredit::default();
        ack.mask.0[0] = 2;
        ack.mask.0[1] = 7;
        ack.seq = 3;
        ack.rate = 99;
        let frame = slotFrame {
            request_w1: true,
            seq: 5,
            mode: SLOT_INLINE,
            size: 4,
            ack,
            data: b"test".to_vec(),
        };
        let wire = frame.wire_bytes();
        assert_eq!(&wire[..8], SLOT_WIDE_MAGIC);
        let encoded = base64::engine::general_purpose::STANDARD.encode(&wire);
        let decoded = decode_slot(&encoded).unwrap();
        assert!(decoded.request_w1);
        assert_eq!(decoded.seq, 5);
        assert_eq!(decoded.mode, SLOT_INLINE);
        assert_eq!(decoded.size, 4);
        assert_eq!(decoded.data, b"test");
        assert_eq!(decoded.ack.seq, 3);
        assert_eq!(decoded.ack.rate, 99);
        assert_eq!(decoded.ack.mask.0[1], 7);
        assert_eq!(decoded.ack.mask.0[0], 2);
        let hint = decoded.hint();
        assert_eq!(
            base64::engine::general_purpose::STANDARD
                .decode(hint)
                .unwrap()
                .len(),
            SLOT_DESCRIPTOR_LEN
        );

        let stream_frame = slotFrame {
            seq: 0,
            mode: SLOT_STREAM,
            size: 100,
            ack: slotCredit::default(),
            ..slotFrame::default()
        };
        let decoded = decode_slot(
            &base64::engine::general_purpose::STANDARD.encode(stream_frame.wire_bytes()),
        )
        .unwrap();
        assert_eq!(decoded.mode, SLOT_STREAM);
        assert_eq!(decoded.size, 100);
        assert!(decoded.data.is_empty());
        let end = slotFrame {
            seq: 1,
            mode: SLOT_END,
            size: 0,
            ack: slotCredit::default(),
            ..slotFrame::default()
        };
        assert_eq!(
            decode_slot(&base64::engine::general_purpose::STANDARD.encode(end.wire_bytes()))
                .unwrap()
                .mode,
            SLOT_END
        );
        assert!(decode_slot("not-base64").is_none());
        assert!(decode_slot(&base64::engine::general_purpose::STANDARD.encode(b"abc")).is_none());
    }

    #[test]
    fn ring_allocation_and_decode() {
        let ids: Vec<String> = (0..32).map(|i| format!("id_{i}")).collect();
        let mut r = lazy_ring("sess", 4, &ids).unwrap();
        assert!(r.lazy);
        assert_eq!(r.up.slots, ids[..4]);
        assert_eq!(r.up.watermark, ids[4]);
        assert_eq!(r.down.slots, ids[5..9]);
        assert_eq!(r.down.watermark, ids[9]);
        r.set_first_bytes(b"hello");
        let encoded = r.encode();
        let unchecked = StdMutex::new(HashMap::new());
        let pattern = regex::Regex::new(r"^[A-Za-z0-9_-]{1,128}$").unwrap();
        let decoded = decode_ring(&encoded, "sess", &unchecked, &pattern).unwrap();
        assert_eq!(decoded.first_bytes().unwrap(), b"hello");
        assert_eq!(decoded.up.slots, ids[..4]);
        assert_eq!(decoded.down.watermark, ids[9]);
        assert!(!decoded.up.claimed);
        // Duplicate IDs are rejected by the unchecked map.
        assert!(decode_ring(&encoded, "sess", &unchecked, &pattern).is_none());

        let mut bad = r.clone();
        bad.lazy = false;
        assert!(
            decode_ring(&bad.encode(), "x", &StdMutex::new(HashMap::new()), &pattern).is_none()
        );
        let mut bad = r.clone();
        bad.up.slots[0] = "../evil".into();
        assert!(
            decode_ring(&bad.encode(), "x", &StdMutex::new(HashMap::new()), &pattern).is_none()
        );
        assert!(decode_ring(b"not json", "x", &StdMutex::new(HashMap::new()), &pattern).is_none());
    }

    #[derive(Clone)]
    struct MemSlot {
        file: DriveFile,
        payload: Option<Vec<u8>>,
    }

    #[derive(Default)]
    struct MemStore {
        objects: Mutex<HashMap<String, MemSlot>>,
        counter: std::sync::atomic::AtomicUsize,
    }

    #[async_trait]
    impl SlotStore for MemStore {
        async fn generate_ids(
            &self,
            _ctx: &CancellationToken,
            count: usize,
        ) -> Result<Vec<String>> {
            let mut out = Vec::with_capacity(count);
            for _ in 0..count {
                let n = self
                    .counter
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                out.push(format!("slot_{n}"));
            }
            Ok(out)
        }

        async fn put_slot(
            &self,
            _ctx: &CancellationToken,
            id: &str,
            name: &str,
            file: DriveFile,
            payload: Option<&[u8]>,
            _seq_tag: Option<u64>,
        ) -> Result<()> {
            let mut guard = self.objects.lock().await;
            let previous = guard.get(id).cloned();
            if !name.is_empty() && previous.is_some() {
                return Err(Error::Message("duplicate object".into()));
            }
            guard.insert(
                id.to_string(),
                MemSlot {
                    file,
                    payload: payload.map(|p| p.to_vec()),
                },
            );
            Ok(())
        }

        async fn get_meta(&self, _ctx: &CancellationToken, id: &str) -> Result<DriveFile> {
            let guard = self.objects.lock().await;
            guard.get(id).map(|o| o.file.clone()).ok_or(Error::NotFound)
        }

        async fn get_payload(
            &self,
            _ctx: &CancellationToken,
            id: &str,
            frame: &slotFrame,
        ) -> Result<Vec<u8>> {
            let guard = self.objects.lock().await;
            let obj = guard.get(id).ok_or(Error::NotFound)?;
            let data = obj.payload.clone().unwrap_or_default();
            let _ = frame;
            Ok(data)
        }
    }

    #[tokio::test]
    async fn slot_loopback_roundtrip() {
        let store: Arc<dyn SlotStore> = Arc::new(MemStore::default());
        let depth = 4;
        let ids = store
            .generate_ids(&CancellationToken::new(), 2 * (depth + 1) + 1)
            .await
            .unwrap();
        let r = lazy_ring("sess", depth, &ids).unwrap();
        let params = Params {
            segment_bytes: 1024,
            flush_interval: Duration::from_millis(5),
            min_poll_interval: Duration::from_millis(2),
            max_poll_interval: Duration::from_millis(10),
            eager_window: Duration::from_secs(1),
            hole_timeout: Duration::from_secs(5),
            session_ttl: Duration::from_secs(60),
            concurrency: 4,
        };
        let mut client = new_slot_conn(
            store.clone(),
            r.up.clone(),
            r.down.clone(),
            params.clone(),
            None,
            None,
        );
        let mut server = new_slot_conn(store.clone(), r.down, r.up, params, None, None);
        let up = tokio::spawn(async move {
            for i in 0..24u8 {
                client.write_all(&vec![i; 900]).await.unwrap();
            }
            client.shutdown().await.unwrap();
            client
        });
        let down = tokio::spawn(async move {
            let mut expected = Vec::new();
            for i in 0..24u8 {
                expected.extend_from_slice(&vec![i; 900]);
            }
            let mut out = Vec::new();
            server.read_to_end(&mut out).await.unwrap();
            assert_eq!(out.len(), expected.len());
            assert!(out == expected);
            server.write_all(b"reply-from-server").await.unwrap();
            server.shutdown().await.unwrap();
            server
        });
        let (client, server) = tokio::join!(up, down);
        let mut client = client.unwrap();
        let mut reply = Vec::new();
        client.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, b"reply-from-server");
        drop(client);
        drop(server.unwrap());

        // Local backend sanity remains covered by local tests.
        let dir = tempfile::tempdir().unwrap();
        let local = LocalStorage::new(&dir.path().to_string_lossy())
            .await
            .unwrap();
        let ctx = CancellationToken::new();
        local.Put(&ctx, "a/b", b"c").await.unwrap();
        assert!(local.Delete(&ctx, "a").await.is_ok());
    }
}
