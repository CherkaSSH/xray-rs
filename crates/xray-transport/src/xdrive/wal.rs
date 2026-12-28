//! Write-ahead-log transport for the object-storage backends.

use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

use super::conn::{CloseMode, Conn, split_conn};
use super::params::{MAX_SEGMENT_BYTES, Params};
use super::storage::{Entry, Storage};

const MAX_COALESCED_TICKS: u32 = 8;
const SEG_SUFFIX: &str = ".seg";
const END_SUFFIX: &str = ".end";
const ERR_SUFFIX: &str = ".err";
const COMMIT_SUFFIX: &str = ".commit";
const WAL_COMMIT_MAGIC: &[u8; 8] = b"XDWALC01";
const WAL_COMMIT_BYTES: usize = 8 + 8 + 32;

pub(crate) fn encode_wal_commit(data: &[u8]) -> Vec<u8> {
    let mut commit = Vec::with_capacity(WAL_COMMIT_BYTES);
    commit.extend_from_slice(WAL_COMMIT_MAGIC);
    commit.extend_from_slice(&(data.len() as u64).to_be_bytes());
    commit.extend_from_slice(&Sha256::digest(data));
    commit
}

pub(crate) fn valid_wal_commit(commit: &[u8], data: &[u8]) -> bool {
    if commit.len() != WAL_COMMIT_BYTES
        || &commit[..8] != WAL_COMMIT_MAGIC
        || data.is_empty()
        || data.len() > MAX_SEGMENT_BYTES
    {
        return false;
    }
    let len = u64::from_be_bytes(commit[8..16].try_into().unwrap());
    if len != data.len() as u64 {
        return false;
    }
    Sha256::digest(data).as_slice() == &commit[16..]
}

pub(crate) fn object_name(prefix: &str, seq: i64, suffix: &str) -> String {
    format!("{prefix}/{seq:09}{suffix}")
}

pub(crate) fn parse_entry(name: &str) -> Option<i64> {
    let dot = name.rfind('.')?;
    match &name[dot..] {
        SEG_SUFFIX | END_SUFFIX | ERR_SUFFIX => {}
        _ => return None,
    }
    let seq: i64 = name[..dot].parse().ok()?;
    (seq >= 0).then_some(seq)
}

fn parse_commit(name: &str) -> Option<i64> {
    let base = name.strip_suffix(COMMIT_SUFFIX)?;
    parse_entry(&format!("{base}{SEG_SUFFIX}"))
}

struct WriterState<'a> {
    storage: &'a Arc<dyn Storage>,
    prefix: &'a str,
    wake: &'a Notify,
}

impl WriterState<'_> {
    async fn upload(
        &self,
        cancel: &CancellationToken,
        seq: i64,
        chunk: &[u8],
    ) -> std::result::Result<(), String> {
        let name = object_name(self.prefix, seq, SEG_SUFFIX);
        if let Err(e) = self.storage.Put(cancel, &name, chunk).await {
            if !cancel.is_cancelled() {
                let _ = self
                    .storage
                    .Put(cancel, &object_name(self.prefix, seq, ERR_SUFFIX), &[])
                    .await;
                return Err(format!("failed to store segment: {e}"));
            }
            return Err("closed".into());
        }
        if self.storage.requires_commit()
            && let Err(e) = self
                .storage
                .Put(
                    cancel,
                    &object_name(self.prefix, seq, COMMIT_SUFFIX),
                    &encode_wal_commit(chunk),
                )
                .await
        {
            if !cancel.is_cancelled() {
                let _ = self
                    .storage
                    .Put(cancel, &object_name(self.prefix, seq, ERR_SUFFIX), &[])
                    .await;
                return Err(format!("failed to store commit: {e}"));
            }
            return Err("closed".into());
        }
        self.wake.notify_one();
        Ok(())
    }
}

async fn wal_writer_loop(
    mut stream: tokio::io::DuplexStream,
    storage: Arc<dyn Storage>,
    prefix: String,
    params: Params,
    cancel: CancellationToken,
    wake: Arc<Notify>,
) -> std::result::Result<(), String> {
    let state = WriterState {
        storage: &storage,
        prefix: &prefix,
        wake: &wake,
    };
    let seg = params.segment_bytes.max(1);
    let mut buf: Vec<u8> = Vec::with_capacity(seg);
    let mut seq: i64 = 0;
    let mut last_size = 0usize;
    let mut held: u32 = 0;
    let mut ticker = tokio::time::interval(params.flush_interval.max(Duration::from_millis(1)));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    ticker.tick().await;
    let mut tmp = vec![0u8; 64 * 1024];

    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => return Ok(()),
            read = stream.read(&mut tmp) => {
                let n = read.map_err(|e| format!("write stream: {e}"))?;
                if n == 0 {
                    break;
                }
                let mut incoming = &tmp[..n];
                while !incoming.is_empty() {
                    let take = (seg - buf.len()).min(incoming.len());
                    buf.extend_from_slice(&incoming[..take]);
                    incoming = &incoming[take..];
                    if buf.len() == seg {
                        let chunk = std::mem::take(&mut buf);
                        state.upload(&cancel, seq, &chunk).await?;
                        seq += 1;
                        last_size = 0;
                        held = 0;
                        buf = Vec::with_capacity(seg);
                    }
                }
            }
            _ = ticker.tick() => {
                if buf.is_empty() {
                    last_size = 0;
                    held = 0;
                    continue;
                }
                let grew = buf.len() > last_size;
                last_size = buf.len();
                if grew && held < MAX_COALESCED_TICKS {
                    held += 1;
                    continue;
                }
                last_size = 0;
                held = 0;
                let chunk = std::mem::take(&mut buf);
                state.upload(&cancel, seq, &chunk).await?;
                seq += 1;
                buf = Vec::with_capacity(seg);
            }
        }
    }
    if cancel.is_cancelled() {
        return Ok(());
    }
    if !buf.is_empty() {
        state.upload(&cancel, seq, &buf).await?;
        seq += 1;
    }
    storage
        .Put(&cancel, &object_name(&prefix, seq, END_SUFFIX), &[])
        .await
        .map_err(|e| format!("failed to store END: {e}"))?;
    wake.notify_one();
    Ok(())
}

struct ReaderState<'a> {
    storage: &'a Arc<dyn Storage>,
    prefix: &'a str,
    params: &'a Params,
    discard: bool,
}

impl ReaderState<'_> {
    fn queue_discard(&self, cancel: &CancellationToken, name: String) {
        if !self.discard {
            return;
        }
        let storage = self.storage.clone();
        let cancel = cancel.clone();
        tokio::spawn(async move {
            let _ = storage.Delete(&cancel, &name).await;
        });
    }
}

async fn pending_error(
    hole_since: &mut Option<Instant>,
    observed: bool,
    params: &Params,
) -> Option<String> {
    if hole_since.is_none() {
        if observed {
            *hole_since = Some(Instant::now());
        }
        return None;
    }
    if hole_since.is_some_and(|t| t.elapsed() >= params.hole_timeout) {
        Some("segment did not complete before the stream progress timeout".into())
    } else {
        None
    }
}

async fn poll_reader(
    state: &ReaderState<'_>,
    stream: &mut tokio::io::DuplexStream,
    cancel: &CancellationToken,
    seq: &mut i64,
    hole_since: &mut Option<Instant>,
) -> std::result::Result<(bool, bool), String> {
    let listed = state
        .storage
        .List(cancel, state.prefix)
        .await
        .map_err(|e| format!("failed to list WAL segments: {e}"))?;
    if listed.is_empty() {
        if let Some(err) = pending_error(hole_since, false, state.params).await {
            return Err(err);
        }
        return Ok((false, false));
    }
    let mut observed: i64 = -1;
    let mut current: Option<Entry> = None;
    let mut has_err = false;
    for entry in listed {
        let parsed = parse_entry(&entry.Name).or_else(|| {
            if state.storage.requires_commit() {
                parse_commit(&entry.Name)
            } else {
                None
            }
        });
        let Some(entry_seq) = parsed else {
            continue;
        };
        observed = observed.max(entry_seq);
        if entry_seq != *seq {
            continue;
        }
        if entry.Name.ends_with(ERR_SUFFIX) {
            has_err = true;
            continue;
        }
        if state.storage.requires_commit() && entry.Name.ends_with(COMMIT_SUFFIX) {
            continue;
        }
        current = Some(entry);
    }
    let needs_commit = state.storage.requires_commit();
    if has_err {
        let name = object_name(state.prefix, *seq, ERR_SUFFIX);
        state.queue_discard(cancel, name);
        return Err(format!("the peer could not store segment {}", *seq));
    }
    let Some(entry) = current else {
        if let Some(err) = pending_error(hole_since, observed >= *seq, state.params).await {
            return Err(err);
        }
        return Ok((false, false));
    };
    if entry.Name.ends_with(END_SUFFIX) {
        let name = object_name(state.prefix, *seq, END_SUFFIX);
        state.queue_discard(cancel, name);
        return Ok((true, true));
    }
    if !entry.Name.ends_with(SEG_SUFFIX) {
        if let Some(err) = pending_error(hole_since, observed >= *seq, state.params).await {
            return Err(err);
        }
        return Ok((false, false));
    }
    let name = format!("{}/{}", state.prefix, entry.Name);
    let chunk = match state.storage.Get(cancel, &name).await {
        Ok(chunk) => chunk,
        Err(super::Error::NotFound) => {
            if let Some(err) = pending_error(hole_since, true, state.params).await {
                return Err(err);
            }
            return Ok((false, false));
        }
        Err(e) => return Err(format!("failed to read segment: {e}")),
    };
    if chunk.is_empty() {
        if let Some(err) = pending_error(hole_since, true, state.params).await {
            return Err(err);
        }
        return Ok((false, false));
    }
    if chunk.len() > MAX_SEGMENT_BYTES {
        return Err("segment exceeds the maximum size".into());
    }
    if needs_commit {
        let commit_name = object_name(state.prefix, *seq, COMMIT_SUFFIX);
        let commit = match state
            .storage
            .Get(cancel, &format!("{}/{}", state.prefix, commit_name))
            .await
        {
            Ok(c) => Some(c),
            Err(super::Error::NotFound) => None,
            Err(e) => return Err(format!("failed to read commit: {e}")),
        };
        let valid = commit
            .as_deref()
            .is_some_and(|commit| valid_wal_commit(commit, &chunk));
        if !valid {
            if let Some(err) = pending_error(hole_since, true, state.params).await {
                return Err(err);
            }
            return Ok((false, false));
        }
    }
    stream
        .write_all(&chunk)
        .await
        .map_err(|e| format!("read stream: {e}"))?;
    state.queue_discard(cancel, name);
    if needs_commit {
        state.queue_discard(cancel, object_name(state.prefix, *seq, COMMIT_SUFFIX));
    }
    *seq += 1;
    *hole_since = None;
    Ok((true, false))
}

async fn wal_reader_loop(
    mut stream: tokio::io::DuplexStream,
    storage: Arc<dyn Storage>,
    prefix: String,
    params: Params,
    discard: bool,
    cancel: CancellationToken,
    wake: Arc<Notify>,
) -> std::result::Result<(), String> {
    let state = ReaderState {
        storage: &storage,
        prefix: &prefix,
        params: &params,
        discard,
    };
    let mut delay = params.min_poll_interval;
    let mut active = Instant::now();
    let mut seq: i64 = 0;
    let mut hole_since: Option<Instant> = None;
    loop {
        if cancel.is_cancelled() {
            return Ok(());
        }
        let polled = Instant::now();
        let (advanced, eof) =
            poll_reader(&state, &mut stream, &cancel, &mut seq, &mut hole_since).await?;
        if eof {
            return Ok(());
        }
        if advanced {
            active = Instant::now();
            delay = params.min_poll_interval;
            continue;
        }
        if active.elapsed() < params.eager_window {
            delay = params.min_poll_interval;
        } else {
            delay = (delay * 2).min(params.max_poll_interval);
        }
        tokio::select! {
            biased;
            _ = cancel.cancelled() => return Ok(()),
            _ = tokio::time::sleep(delay) => {}
            _ = wake.notified() => {
                active = Instant::now();
                delay = params.min_poll_interval;
                let elapsed = polled.elapsed();
                if elapsed < params.min_poll_interval {
                    tokio::time::sleep(params.min_poll_interval - elapsed).await;
                }
            }
        }
    }
}

/// Open a WAL-backed connection over `storage`.
///
/// `write_prefix` receives this side's segments; `read_prefix` is polled for the peer.
pub(crate) fn new_wal_conn(
    storage: Arc<dyn Storage>,
    write_prefix: String,
    read_prefix: String,
    params: Params,
    discard: bool,
) -> Conn {
    let parts = split_conn(256 * 1024, CloseMode::Wal);
    let wake = Arc::new(Notify::new());
    let writer_end = parts.writer;
    let writer_wake = wake.clone();
    let writer_cancel = writer_end.cancel.clone();
    let writer_stream = writer_end.stream;
    let writer_error = writer_end.error.clone();
    let writer_done = writer_end.done.clone();
    let writer_storage = storage.clone();
    let writer_params = params.clone();
    tokio::spawn(async move {
        let result = wal_writer_loop(
            writer_stream,
            writer_storage,
            write_prefix,
            writer_params,
            writer_cancel.clone(),
            writer_wake,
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
        let result = wal_reader_loop(
            reader_stream,
            storage,
            read_prefix,
            params,
            discard,
            reader_cancel.clone(),
            wake,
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

    #[test]
    fn commit_codec_roundtrip() {
        let data = b"segment-payload";
        let commit = encode_wal_commit(data);
        assert_eq!(commit.len(), WAL_COMMIT_BYTES);
        assert!(valid_wal_commit(&commit, data));
        assert!(!valid_wal_commit(&commit, b"other"));
        assert!(!valid_wal_commit(&commit[..10], data));
        assert!(!valid_wal_commit(&encode_wal_commit(b""), b""));
    }

    #[test]
    fn entry_names_parse() {
        assert_eq!(parse_entry("000000001.seg"), Some(1));
        assert_eq!(parse_entry("000000000.end"), Some(0));
        assert_eq!(parse_entry("42.err"), Some(42));
        assert_eq!(parse_entry("000000001.commit"), None);
        assert_eq!(parse_commit("000000001.commit"), Some(1));
        assert_eq!(parse_entry("x.seg"), None);
        assert_eq!(
            object_name("streams/s/c2s", 4, ".seg"),
            "streams/s/c2s/000000004.seg"
        );
    }

    #[tokio::test]
    async fn wal_loopback_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let storage: Arc<dyn Storage> = Arc::new(
            LocalStorage::new(&dir.path().to_string_lossy())
                .await
                .unwrap(),
        );
        let params = Params {
            segment_bytes: 1024,
            flush_interval: Duration::from_millis(5),
            min_poll_interval: Duration::from_millis(5),
            max_poll_interval: Duration::from_millis(20),
            eager_window: Duration::from_secs(1),
            hole_timeout: Duration::from_secs(5),
            session_ttl: Duration::from_secs(60),
            concurrency: 4,
        };
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut server = new_wal_conn(
            storage.clone(),
            "streams/s/down".into(),
            "streams/s/up".into(),
            params.clone(),
            true,
        );
        let mut client = new_wal_conn(
            storage.clone(),
            "streams/s/up".into(),
            "streams/s/down".into(),
            params,
            false,
        );
        let writer = tokio::spawn(async move {
            for i in 0..8u8 {
                client.write_all(&vec![i; 700]).await.unwrap();
            }
            client.shutdown().await.unwrap();
        });
        let reader = tokio::spawn(async move {
            let mut out = Vec::new();
            server.read_to_end(&mut out).await.unwrap();
            out
        });
        writer.await.unwrap();
        let data = tokio::time::timeout(Duration::from_secs(10), reader)
            .await
            .expect("roundtrip timed out")
            .unwrap();
        assert_eq!(data.len(), 8 * 700);
        for i in 0..8u8 {
            assert!(
                data[i as usize * 700..(i as usize + 1) * 700]
                    .iter()
                    .all(|b| *b == i)
            );
        }
    }
}
