//! XDrive transport: a stream carried over cloud/file storage objects.
//!
//! Mirrors `XTLS/Xray-core` v26.12.22 `transport/internet/xdrive` with the
//! `local`, `template`, `s3` and `google-drive` backends.
#![allow(non_snake_case, non_camel_case_types)]

pub(crate) mod conn;
pub(crate) mod drive;
mod http;
pub(crate) mod jsonpath;
pub(crate) mod local;
pub(crate) mod params;
pub(crate) mod s3;
pub(crate) mod slots;
pub(crate) mod storage;
pub(crate) mod template;
pub(crate) mod wal;
mod xmux;

use base64::Engine;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{Mutex, mpsc, oneshot};
use tokio_util::sync::CancellationToken;
use tokio_util::task::AbortOnDropHandle;

use crate::SystemDialer;
use conn::Conn;
use drive::DriveStorage;
use local::LocalStorage;
use params::{Params, params_for_storage};
use s3::{S3Storage, validate_s3_config};
use slots::{SlotStore, lazy_ring, new_slot_conn};
use storage::{DriveFile, Entry, RootStorage, Storage};
use template::TemplateStorage;
use xray_common::{
    BoxedStream, Destination, XrayError,
    log::{RecordGeneral, Severity},
};
use xray_config::{StreamConfig, XDriveConfig};

/// Internal error type for the XDrive modules.
#[derive(Debug)]
pub(crate) enum Error {
    NotFound,
    Closed,
    Permanent(String),
    Message(String),
    Io(std::io::Error),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::NotFound => f.write_str("object not found"),
            Error::Closed => f.write_str("closed"),
            Error::Permanent(message) | Error::Message(message) => f.write_str(message),
            Error::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(value: std::io::Error) -> Self {
        Error::Io(value)
    }
}

impl From<reqwest::Error> for Error {
    fn from(value: reqwest::Error) -> Self {
        Error::Message(value.to_string())
    }
}

pub(crate) type Result<T, E = Error> = std::result::Result<T, E>;

impl From<Error> for XrayError {
    fn from(value: Error) -> Self {
        match value {
            Error::NotFound => XrayError::Protocol("object not found".into()),
            Error::Closed => XrayError::Closed,
            Error::Permanent(msg) | Error::Message(msg) => XrayError::Protocol(msg),
            Error::Io(e) => XrayError::Io(e),
        }
    }
}

const SESSIONS_DIR: &str = "sessions";
const STREAMS_DIR: &str = "streams";
const UPLINK_DIR: &str = "c2s";
const DOWNLINK_DIR: &str = "s2c";
const DRIVE_INLINE_LIMIT: usize = 12 << 10;
const DRIVE_ANNOUNCEMENT_TIMEOUT: Duration = Duration::from_secs(105);

fn new_session_id() -> String {
    let id: [u8; 16] = rand::random();
    hex::encode(id)
}

fn announce_name(session: &str, at: SystemTime) -> String {
    let nanos = at
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos()
        .min(i64::MAX as u128) as i64;
    format!("{SESSIONS_DIR}/{nanos}-{session}")
}

fn announce_parts(entry: &str) -> Option<String> {
    let (stamp, session) = entry.split_once('-')?;
    if stamp.parse::<i64>().is_err() || session.is_empty() {
        return None;
    }
    Some(session.to_string())
}

fn safe_session_id(session: &str) -> bool {
    safe_name_chars(session) && !reserved_name(session)
}

fn safe_name_chars(name: &str) -> bool {
    if name.is_empty() || name.len() > 255 {
        return false;
    }
    for b in name.bytes() {
        if !(b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')) {
            return false;
        }
    }
    !name.starts_with('.') && !name.ends_with('.')
}

fn reserved_name(name: &str) -> bool {
    let base = name.split('.').next().unwrap_or(name);
    let upper = base.to_ascii_uppercase();
    if matches!(upper.as_str(), "CON" | "PRN" | "AUX" | "NUL") {
        return true;
    }
    if base.len() == 4 && base.as_bytes()[3].is_ascii_digit() && base.as_bytes()[3] != b'0' {
        let prefix = &upper[..3];
        return prefix == "COM" || prefix == "LPT";
    }
    false
}

fn session_prefix(session: &str) -> String {
    format!("{STREAMS_DIR}/{session}")
}

fn uplink_prefix(session: &str) -> String {
    format!("{}/{UPLINK_DIR}", session_prefix(session))
}

fn downlink_prefix(session: &str) -> String {
    format!("{}/{DOWNLINK_DIR}", session_prefix(session))
}

async fn new_storage(
    stream: &StreamConfig,
    config: &XDriveConfig,
    front: Option<&Destination>,
) -> Result<RootStorage> {
    match config.Service.as_str() {
        "local" => {
            let storage = LocalStorage::new(&config.RemoteFolder).await?;
            Ok(RootStorage {
                generic: Arc::new(storage),
                drive: None,
            })
        }
        "template" => {
            let tmpl = TemplateStorage::parse_template(config)?;
            let storage = TemplateStorage::from_template(stream, config, tmpl, front).await?;
            Ok(RootStorage {
                generic: Arc::new(storage),
                drive: None,
            })
        }
        "s3" => {
            let storage = S3Storage::new(stream, config, front).await?;
            Ok(RootStorage {
                generic: Arc::new(storage),
                drive: None,
            })
        }
        "google-drive" | "Google Drive" => {
            let storage = Arc::new(DriveStorage::new(stream, config, front).await?);
            let generic: Arc<dyn Storage> = storage.clone();
            Ok(RootStorage {
                generic,
                drive: Some(storage),
            })
        }
        other => Err(Error::Message(format!("unsupported service: {other}"))),
    }
}

fn compile_storage_config(config: &XDriveConfig) -> Result<()> {
    match config.Service.as_str() {
        "local" => LocalStorage::validate_root(&config.RemoteFolder),
        "template" => TemplateStorage::parse_template(config).map(|_| ()),
        "s3" => validate_s3_config(config),
        "google-drive" | "Google Drive" => drive::validate_drive_config(config),
        other => Err(Error::Message(format!("unsupported service: {other}"))),
    }
}

struct XDriveDialer {
    config: XDriveConfig,
    stream: StreamConfig,
    _base: Arc<dyn SystemDialer>,
}

impl XDriveDialer {
    async fn dial_inner(&self, dest: &Destination) -> Result<BoxedStream> {
        let config = &self.config;
        let front = (config.Service != "template").then(|| dest.clone());
        let root = new_storage(&self.stream, config, front.as_ref()).await?;
        let params = params_for_storage(config, root.drive.is_some());
        let session = new_session_id();
        if let Some(drive) = root.drive.clone() {
            let depth = params.concurrency.max(2);
            let cancel = CancellationToken::new();
            let ids = drive.generate_ids(&cancel, 2 * (depth + 1) + 1).await?;
            let r = lazy_ring(&session, depth, &ids)
                .ok_or_else(|| Error::Message("invalid Drive ID batch".into()))?;
            let (first_tx, first_rx) = oneshot::channel();
            let conn = new_slot_conn(
                drive.clone() as Arc<dyn SlotStore>,
                r.up.clone(),
                r.down.clone(),
                params.clone(),
                None,
                Some(first_tx),
            );
            let failure = conn.failure_handle();
            RecordGeneral(
                Severity::Info,
                None,
                "",
                &format!("opened session {session} in {depth} slots"),
            );
            let last_id = ids.last().cloned().unwrap_or_default();
            let announce = announce_name(&session, SystemTime::now());
            tokio::spawn(async move {
                let publish = r.clone();
                let mut announce_bytes = publish.encode();
                let mut file = DriveFile::default();
                let mut body: Option<Vec<u8>> = None;
                if announce_bytes.len() <= DRIVE_INLINE_LIMIT {
                    let first = tokio::select! {
                        v = first_rx => v.ok(),
                        _ = tokio::time::sleep(Duration::from_millis(25)) => None,
                    };
                    if let Some(first) = first {
                        let mut with_first = publish.clone();
                        with_first.set_first_bytes(&first);
                        let encoded = with_first.encode();
                        if encoded.len() <= DRIVE_INLINE_LIMIT {
                            announce_bytes = encoded;
                        }
                    }
                    file.description =
                        base64::engine::general_purpose::STANDARD.encode(&announce_bytes);
                } else {
                    body = Some(announce_bytes);
                }
                let publish_ctx = CancellationToken::new();
                let result = tokio::time::timeout(
                    DRIVE_ANNOUNCEMENT_TIMEOUT,
                    drive.put_slot(
                        &publish_ctx,
                        &last_id,
                        &announce,
                        file,
                        body.as_deref(),
                        None,
                    ),
                )
                .await;
                let failed = match result {
                    Ok(Ok(())) => None,
                    Ok(Err(e)) => Some(e.to_string()),
                    Err(_) => Some("announcement timed out".to_string()),
                };
                if let Some(message) = failed {
                    RecordGeneral(
                        Severity::Warning,
                        None,
                        "",
                        &format!("failed to announce session {session}: {message}"),
                    );
                    failure.fail(format!("failed to announce session {session}: {message}"));
                }
            });
            return Ok(Box::new(conn));
        }

        let storage = root.generic;
        let cancel = CancellationToken::new();
        let announce = announce_name(&session, SystemTime::now());
        storage.Put(&cancel, &announce, &[]).await?;
        RecordGeneral(
            Severity::Info,
            None,
            "",
            &format!("opened session {session}"),
        );
        let conn = wal::new_wal_conn(
            storage,
            uplink_prefix(&session),
            downlink_prefix(&session),
            params,
            false,
        );
        Ok(Box::new(conn))
    }
}

#[async_trait::async_trait]
impl crate::Dialer for XDriveDialer {
    async fn Dial(&self, dest: &Destination) -> xray_common::Result<BoxedStream> {
        self.dial_inner(dest).await.map_err(Into::into)
    }
}

/// Build an XDrive dialer from the stream configuration.
pub fn build_dialer(
    stream: &StreamConfig,
    base: Arc<dyn SystemDialer>,
) -> xray_common::Result<Arc<dyn crate::Dialer>> {
    let config = stream
        .XDRIVESettings
        .as_deref()
        .ok_or_else(|| XrayError::Config("invalid protocol settings".into()))?;
    compile_storage_config(config)?;
    Ok(Arc::new(XDriveDialer {
        config: config.clone(),
        stream: stream.clone(),
        _base: base,
    }))
}

struct Announced {
    first: Instant,
    last: Instant,
    warned: bool,
}

struct ListenerState {
    storage: RootStorage,
    params: Params,
    claimant: String,
    handled: Mutex<HashMap<String, Instant>>,
    announcements: Mutex<HashMap<String, Announced>>,
    active: Mutex<HashSet<String>>,
    next_prune: Mutex<Instant>,
}

pub struct Listener {
    local: SocketAddr,
    rx: Mutex<mpsc::Receiver<(BoxedStream, SocketAddr)>>,
    cancel: CancellationToken,
    state: Arc<ListenerState>,
    _tasks: Vec<AbortOnDropHandle<()>>,
}

impl Listener {
    fn from_channel(
        state: Arc<ListenerState>,
        rx: mpsc::Receiver<(BoxedStream, SocketAddr)>,
        tx: mpsc::Sender<(BoxedStream, SocketAddr)>,
    ) -> Self {
        let cancel = CancellationToken::new();
        let accept_task = tokio::spawn(accept_loop(state.clone(), tx, cancel.clone()));
        let collect_task = tokio::spawn(collect_loop(state.clone(), cancel.clone()));
        Self {
            local: Conn::placeholder_addr(),
            rx: Mutex::new(rx),
            cancel,
            state,
            _tasks: vec![
                AbortOnDropHandle::new(accept_task),
                AbortOnDropHandle::new(collect_task),
            ],
        }
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        self.cancel.cancel();
        let _ = self.state.storage.generic.Close();
    }
}

#[async_trait::async_trait]
impl crate::Listener for Listener {
    async fn Accept(&self) -> xray_common::Result<(BoxedStream, SocketAddr)> {
        let mut rx = self.rx.lock().await;
        rx.recv().await.ok_or(XrayError::Closed)
    }

    fn Addr(&self) -> xray_common::Result<SocketAddr> {
        Ok(self.local)
    }
}

/// Create an XDrive listener backed by the configured storage service.
pub async fn build_listener(
    _addr: SocketAddr,
    stream: &StreamConfig,
) -> xray_common::Result<Box<dyn crate::Listener>> {
    let config = stream
        .XDRIVESettings
        .as_deref()
        .ok_or_else(|| XrayError::Config("invalid protocol settings".into()))?;
    let storage = new_storage(stream, config, None).await?;
    let params = params_for_storage(config, storage.drive.is_some());
    let state = Arc::new(ListenerState {
        storage,
        params,
        claimant: new_session_id(),
        handled: Mutex::new(HashMap::new()),
        announcements: Mutex::new(HashMap::new()),
        active: Mutex::new(HashSet::new()),
        next_prune: Mutex::new(Instant::now()),
    });
    let (tx, rx) = mpsc::channel(64);
    let listener = Listener::from_channel(state, rx, tx);
    Ok(Box::new(listener))
}

async fn accept_loop(
    state: Arc<ListenerState>,
    tx: mpsc::Sender<(BoxedStream, SocketAddr)>,
    cancel: CancellationToken,
) {
    let mut delay = state.params.min_poll_interval;
    let mut active_at = Instant::now();
    loop {
        match accept_pending(&state, &tx, &cancel).await {
            Ok(accepted) => {
                if accepted {
                    active_at = Instant::now();
                }
            }
            Err(message) => {
                RecordGeneral(
                    Severity::Warning,
                    None,
                    "",
                    &format!("failed to list sessions: {message}"),
                );
            }
        }
        if active_at.elapsed() < state.params.eager_window {
            delay = state.params.min_poll_interval;
        } else {
            delay = (delay * 2).min(state.params.max_poll_interval);
        }
        tokio::select! {
            biased;
            _ = cancel.cancelled() => return,
            _ = tokio::time::sleep(delay) => {}
        }
    }
}

async fn accept_pending(
    state: &Arc<ListenerState>,
    tx: &mpsc::Sender<(BoxedStream, SocketAddr)>,
    cancel: &CancellationToken,
) -> std::result::Result<bool, String> {
    let sessions = state
        .storage
        .generic
        .List(cancel, SESSIONS_DIR)
        .await
        .map_err(|e| e.to_string())?;
    let now = Instant::now();
    let mut accepted = false;
    let mut discard: Vec<String> = Vec::new();
    let is_drive = state.storage.drive.is_some();
    for listed in sessions {
        let Some(id) = announce_parts(&listed.Name) else {
            if safe_session_id(&listed.Name) {
                discard.push(listed.Name);
            }
            continue;
        };
        if !safe_session_id(&id) {
            continue;
        }
        let created_at = listed
            .created
            .and_then(|created| SystemTime::now().duration_since(created).ok())
            .map(|age| now.checked_sub(age).unwrap_or(now));
        let (first, was_handled, warned) = {
            let mut announcements = state.announcements.lock().await;
            let entry = announcements
                .entry(listed.Name.clone())
                .or_insert(Announced {
                    first: created_at.unwrap_or(now),
                    last: now,
                    warned: false,
                });
            entry.last = now;
            let handled = state.handled.lock().await.contains_key(&id);
            (entry.first, handled, entry.warned)
        };
        let expires = first + state.params.session_ttl;
        let expired = now >= expires;
        let keep_drive = is_drive && now.duration_since(first) < DRIVE_ANNOUNCEMENT_TIMEOUT;
        if !was_handled && !expired {
            let conn = accept_session(state, &id, &listed, cancel).await;
            match conn {
                Ok(Some(conn)) => {
                    accepted = true;
                    state.handled.lock().await.insert(id.clone(), now);
                    state.active.lock().await.insert(id.clone());
                    tokio::select! {
                        biased;
                        _ = cancel.cancelled() => return Ok(accepted),
                        sent = tx.send((Box::new(conn), Conn::placeholder_addr())) => {
                            if sent.is_err() {
                                return Ok(accepted);
                            }
                        }
                    }
                    if !keep_drive {
                        discard.push(listed.Name.clone());
                    }
                }
                Ok(None) => {
                    state.handled.lock().await.insert(id.clone(), now);
                    if !keep_drive {
                        discard.push(listed.Name.clone());
                    }
                }
                Err(message) => {
                    if !warned {
                        RecordGeneral(
                            Severity::Warning,
                            None,
                            "",
                            &format!(
                                "failed to accept the announcement of session {id}: {message}"
                            ),
                        );
                        if let Some(entry) = state.announcements.lock().await.get_mut(&listed.Name)
                        {
                            entry.warned = true;
                        }
                    }
                }
            }
        } else if !keep_drive {
            discard.push(listed.Name.clone());
        }
    }
    for name in discard {
        let full = format!("{SESSIONS_DIR}/{name}");
        if let Err(e) = state.storage.generic.Delete(cancel, &full).await {
            RecordGeneral(
                Severity::Debug,
                None,
                "",
                &format!("failed to drop {full}: {e}"),
            );
        }
        state.announcements.lock().await.remove(&name);
    }
    {
        let mut next_prune = state.next_prune.lock().await;
        if now >= *next_prune {
            *next_prune = now + state.params.session_ttl;
            let cutoff = now.checked_sub(state.params.session_ttl * 2).unwrap_or(now);
            state
                .announcements
                .lock()
                .await
                .retain(|_, a| a.last >= cutoff);
            state.handled.lock().await.retain(|_, at| *at >= cutoff);
        }
    }
    Ok(accepted)
}

async fn accept_session(
    state: &Arc<ListenerState>,
    id: &str,
    listed: &Entry,
    cancel: &CancellationToken,
) -> std::result::Result<Option<Conn>, String> {
    if let Some(drive) = state.storage.drive.clone() {
        let r = match drive.read_ring(cancel, id, listed).await {
            Ok(Some(r)) => r,
            Ok(None) => return Ok(None),
            Err(e) => return Err(e.to_string()),
        };
        let first = r.first_bytes().filter(|b| !b.is_empty());
        let mut down = r.down;
        if let Err(e) = drive
            .claim_announcement(cancel, &mut down, &state.claimant)
            .await
        {
            return Err(format!("failed to claim Drive announcement: {e}"));
        }
        let slots = r.up.slots.len();
        let conn = new_slot_conn(
            drive as Arc<dyn SlotStore>,
            down,
            r.up,
            state.params.clone(),
            first,
            None,
        );
        RecordGeneral(
            Severity::Info,
            None,
            "",
            &format!("accepted session {id} in {slots} slots"),
        );
        return Ok(Some(conn));
    }
    let storage = state.storage.generic.clone();
    RecordGeneral(Severity::Info, None, "", &format!("accepted session {id}"));
    Ok(Some(wal::new_wal_conn(
        storage,
        downlink_prefix(id),
        uplink_prefix(id),
        state.params.clone(),
        true,
    )))
}

async fn collect_loop(state: Arc<ListenerState>, cancel: CancellationToken) {
    let mut idle: HashMap<String, Instant> = HashMap::new();
    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => return,
            _ = tokio::time::sleep(state.params.session_ttl) => {}
        }
        let sessions = match state.storage.generic.List(&cancel, STREAMS_DIR).await {
            Ok(list) => list,
            Err(e) => {
                RecordGeneral(
                    Severity::Warning,
                    None,
                    "",
                    &format!("failed to collect abandoned sessions: {e}"),
                );
                continue;
            }
        };
        let sweep = Instant::now();
        let mut seen = BTreeSet::new();
        for listed in sessions {
            let id = listed.Name;
            if !safe_session_id(&id) {
                continue;
            }
            seen.insert(id.clone());
            if state.active.lock().await.contains(&id) {
                idle.remove(&id);
                continue;
            }
            let expired = idle.get(&id).is_some_and(|last| *last != sweep);
            if expired {
                let full = session_prefix(&id);
                if let Err(e) = state.storage.generic.Delete(&cancel, &full).await {
                    RecordGeneral(
                        Severity::Warning,
                        None,
                        "",
                        &format!("failed to collect {id}: {e}"),
                    );
                } else {
                    idle.remove(&id);
                }
            } else {
                idle.insert(id, sweep);
            }
        }
        idle.retain(|id, _| seen.contains(id));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_ids_and_announcements() {
        let id = new_session_id();
        assert_eq!(id.len(), 32);
        assert!(safe_session_id(&id));
        assert!(!safe_session_id("../evil"));
        assert!(!safe_session_id("CON"));
        assert!(!safe_session_id("com1.txt"));
        assert!(safe_session_id("com0"));
        assert!(!safe_session_id(".hidden"));
        assert!(!safe_session_id("trailing."));
        let name = announce_name("abc", UNIX_EPOCH + Duration::from_secs(5));
        assert_eq!(name, "sessions/5000000000-abc");
        assert_eq!(announce_parts("5000000000-abc").unwrap(), "abc");
        assert!(announce_parts("bad-abc").is_none());
        assert!(announce_parts("5-").is_none());
        assert_eq!(session_prefix("s"), "streams/s");
        assert_eq!(uplink_prefix("s"), "streams/s/c2s");
        assert_eq!(downlink_prefix("s"), "streams/s/s2c");
    }

    #[tokio::test]
    async fn local_loopback_roundtrip() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let dir = tempfile::tempdir().unwrap();
        let stream: StreamConfig = serde_json::from_value(serde_json::json!({
            "network": "xdrive",
            "xdriveSettings": {
                "service": "local",
                "remoteFolder": dir.path().to_string_lossy(),
                "segmentBytes": 2048,
                "flushIntervalMs": 5,
                "pollIntervalMs": 5,
                "maxPollIntervalMs": 20
            }
        }))
        .unwrap();
        let listener = build_listener(SocketAddr::from(([127, 0, 0, 1], 0)), &stream)
            .await
            .unwrap();
        let dialer = build_dialer(
            &stream,
            Arc::new(crate::raw::DefaultSystemDialer::default()),
        )
        .unwrap();
        let dest = Destination {
            Network: xray_common::Network::TCP,
            Address: xray_common::Address::IPv4(std::net::Ipv4Addr::LOCALHOST),
            Port: 443,
        };
        let client = tokio::spawn(async move {
            let conn = dialer.Dial(&dest).await.unwrap();
            let payload: Vec<u8> = (0..16_384).map(|i| (i % 251) as u8).collect();
            let send = payload.clone();
            let (mut reader, mut writer) = tokio::io::split(conn);
            let writer_task = tokio::spawn(async move {
                writer.write_all(&send).await.unwrap();
                writer
            });
            let mut reply = vec![0u8; 1024];
            reader.read_exact(&mut reply).await.unwrap();
            let mut writer = writer_task.await.unwrap();
            writer.shutdown().await.unwrap();
            reply
        });
        let (stream, _peer) = tokio::time::timeout(Duration::from_secs(10), listener.Accept())
            .await
            .expect("accept timed out")
            .unwrap();
        let mut server = stream;
        let mut received = Vec::new();
        let mut buf = vec![0u8; 1024];
        let payload: Vec<u8> = (0..16_384).map(|i| (i % 251) as u8).collect();
        while received.len() < payload.len() {
            let n = server.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            received.extend_from_slice(&buf[..n]);
        }
        assert_eq!(received, payload);
        server.write_all(&vec![0x5Au8; 1024]).await.unwrap();
        let server_shutdown = tokio::spawn(async move {
            server.shutdown().await.unwrap();
        });
        let reply = client.await.unwrap();
        assert_eq!(reply, vec![0x5Au8; 1024]);
        server_shutdown.await.unwrap();
    }
}
