//! Google Drive backend and its slot-store implementation.

use async_trait::async_trait;
use base64::Engine;
use std::collections::BTreeMap;
use std::collections::HashMap;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{Mutex, Semaphore};
use tokio_util::sync::CancellationToken;
use xray_common::Destination;
use xray_config::{StreamConfig, XDriveConfig};

use super::http::{
    DRIVE_INITIAL_BACKOFF, DRIVE_MAX_ATTEMPTS, DRIVE_MAX_BACKOFF, HttpConn, build_http_pool,
    jitter, parse_retry_after, read_limited, retryable_status, sleep_ctx,
};
use super::jsonpath::{jsonNumber, jsonString};
use super::params::MAX_SEGMENT_BYTES;
use super::s3::s3_escape_path;
use super::slots::{
    SLOT_BODY_HEADER, SLOT_TAG_BLOCK, SlotStore, slot_blocks, slotFrame, slotTable,
};
use super::storage::{DriveFile, Entry, Storage};
use super::template::{flatten, query_escape};
use super::xmux::XmuxPool;
use super::{Error, Result};

const FILES_URL: &str = "https://www.googleapis.com/drive/v3/files";
const UPLOAD_URL: &str = "https://www.googleapis.com/upload/drive/v3/files";
const TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
const DRIVE_MAX_ANNOUNCE: usize = 1 << 20;
const DRIVE_MAX_INFLIGHT: usize = 64;
const DRIVE_ADMISSION_PROPERTY: &str = "xdriveAccepted";
const FLAT_SEPARATOR: &str = "~";
const ADAPTER_MAX_LIST_RESPONSE: usize = 32 << 20;
const ADAPTER_MAX_METADATA_BODY: usize = 1 << 20;
const ADAPTER_MAX_ERROR_BODY: usize = 64 << 10;

pub(crate) fn validate_drive_config(config: &XDriveConfig) -> Result<()> {
    if config.RemoteFolder.is_empty()
        || config.Secrets.len() != 3
        || config.Secrets.iter().any(|s| s.is_empty())
    {
        return Err(Error::Message(
            "Drive requires a folder ID, client ID, client secret and refresh token".into(),
        ));
    }
    Ok(())
}

#[derive(Debug, Clone)]
struct DriveToken {
    token: String,
    expires: Instant,
}

struct DriveShared {
    folder: String,
    space: String,
    token_form: String,
    token: Mutex<Option<DriveToken>>,
}

#[derive(Clone)]
pub(crate) struct DriveStorage {
    shared: Arc<DriveShared>,
    client: XmuxPool<HttpConn>,
    unchecked: Arc<StdMutex<HashMap<String, String>>>,
    bound_folder: Arc<StdMutex<String>>,
    inflight: Arc<Semaphore>,
    pattern: Arc<regex::Regex>,
}

/// Drive redirects only safe GETs; mutations must never be replayed blindly.
fn is_rate_limited(payload: &[u8]) -> bool {
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(payload) else {
        return false;
    };
    let error = value.get("error");
    let Some(error) = error else {
        return false;
    };
    if error.get("status").and_then(|v| v.as_str()) == Some("RESOURCE_EXHAUSTED") {
        return true;
    }
    error
        .get("errors")
        .and_then(|v| v.as_array())
        .is_some_and(|items| {
            items.iter().any(|item| {
                matches!(
                    item.get("reason").and_then(|v| v.as_str()),
                    Some(
                        "rateLimitExceeded" | "userRateLimitExceeded" | "sharingRateLimitExceeded"
                    )
                )
            })
        })
}

fn multipart_body(metadata: &[u8], data: &[u8], tag: Option<u64>) -> (Vec<u8>, String) {
    loop {
        let boundary = format!("xdrive{:032x}", rand::random::<u128>());
        let mut body = Vec::with_capacity(metadata.len() + data.len() + 256);
        body.extend_from_slice(
            format!("--{boundary}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n")
                .as_bytes(),
        );
        body.extend_from_slice(metadata);
        body.extend_from_slice(
            format!("\r\n--{boundary}\r\nContent-Type: application/octet-stream\r\n\r\n")
                .as_bytes(),
        );
        if data.is_empty() {
            // No media blocks for metadata-only files.
        } else {
            let tag_bytes = tag.map(|seq| seq.to_be_bytes());
            for block in data.chunks(SLOT_TAG_BLOCK) {
                if let Some(tag_bytes) = tag_bytes {
                    body.extend_from_slice(&tag_bytes);
                }
                body.extend_from_slice(block);
            }
        }
        body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
        let count = body
            .windows(boundary.len())
            .filter(|w| *w == boundary.as_bytes())
            .count();
        if count == 3 {
            return (body, format!("multipart/related; boundary={boundary}"));
        }
    }
}

fn parse_tagged_payload(raw: &[u8], frame: &slotFrame) -> Result<Vec<u8>> {
    let blocks = slot_blocks(frame.size);
    let mut pos = 0usize;
    let mut out = Vec::with_capacity(frame.size);
    for block in 0..blocks {
        if pos + SLOT_BODY_HEADER > raw.len() {
            return Err(Error::Message("unexpected Drive media length".into()));
        }
        let seq = u64::from_be_bytes(raw[pos..pos + SLOT_BODY_HEADER].try_into().unwrap());
        pos += SLOT_BODY_HEADER;
        if seq as i64 != frame.seq {
            return Err(Error::Message("Drive media tag mismatch".into()));
        }
        let remaining = frame.size - out.len();
        let take = remaining.min(SLOT_TAG_BLOCK);
        if pos + take > raw.len() {
            return Err(Error::Message("unexpected Drive media length".into()));
        }
        out.extend_from_slice(&raw[pos..pos + take]);
        pos += take;
        let _ = block;
    }
    if pos != raw.len() {
        return Err(Error::Message(
            "Drive media did not end at the declared length".into(),
        ));
    }
    Ok(out)
}

impl DriveStorage {
    pub async fn new(
        stream: &StreamConfig,
        config: &XDriveConfig,
        front: Option<&Destination>,
    ) -> Result<Self> {
        validate_drive_config(config)?;
        let mut pairs = vec![
            ("client_id", config.Secrets[0].as_str()),
            ("client_secret", config.Secrets[1].as_str()),
            ("refresh_token", config.Secrets[2].as_str()),
            ("grant_type", "refresh_token"),
        ];
        pairs.sort_by_key(|(k, _)| *k);
        let token_form = pairs
            .into_iter()
            .map(|(k, v)| format!("{}={}", query_escape(k), query_escape(v)))
            .collect::<Vec<_>>()
            .join("&");
        let hosts = vec![
            "www.googleapis.com".to_string(),
            "oauth2.googleapis.com".to_string(),
        ];
        let client = build_http_pool(stream, front, &hosts, false, &config.Xmux, 1).await?;
        let folder = config.RemoteFolder.clone();
        let space = if folder == "appDataFolder" {
            folder.clone()
        } else {
            "drive".to_string()
        };
        Ok(Self {
            shared: Arc::new(DriveShared {
                folder,
                space,
                token_form,
                token: Mutex::new(None),
            }),
            client,
            unchecked: Arc::new(StdMutex::new(HashMap::new())),
            bound_folder: Arc::new(StdMutex::new(config.RemoteFolder.clone())),
            inflight: Arc::new(Semaphore::new(DRIVE_MAX_INFLIGHT)),
            pattern: Arc::new(regex::Regex::new(r"^[A-Za-z0-9_-]{1,128}$").unwrap()),
        })
    }

    fn bound_folder(&self) -> String {
        self.bound_folder
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn set_bound_folder(&self, folder: String) {
        *self.bound_folder.lock().unwrap_or_else(|e| e.into_inner()) = folder;
    }

    async fn access_token(&self, ctx: &CancellationToken) -> Result<String> {
        let mut guard = self.shared.token.lock().await;
        if ctx.is_cancelled() {
            return Err(Error::Closed);
        }
        if let Some(cached) = guard.as_ref()
            && Instant::now() < cached.expires
        {
            return Ok(cached.token.clone());
        }
        let lease = self.client.acquire();
        let client = lease.conn().client().clone();
        let req = client
            .post(TOKEN_URL)
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body(self.shared.token_form.clone());
        let send = req.send();
        let resp = tokio::select! {
            biased;
            _ = ctx.cancelled() => return Err(Error::Closed),
            r = tokio::time::timeout(Duration::from_secs(30), send) => match r {
                Ok(Ok(resp)) => resp,
                Ok(Err(e)) => return Err(Error::Message(format!("failed to refresh the access token: {e}"))),
                Err(_) => return Err(Error::Message("the token endpoint timed out".into())),
            },
        };
        let status = resp.status().as_u16();
        let body = read_limited(resp, ADAPTER_MAX_METADATA_BODY).await?;
        if status == 200 {
            let token = jsonString(&body, "access_token");
            let expires_in = jsonNumber(&body, "expires_in");
            if token.is_empty() || expires_in <= 0 {
                return Err(Error::Message(
                    "the token endpoint returned an invalid access token or lifetime".into(),
                ));
            }
            let life = Duration::from_secs(expires_in as u64);
            let margin = Duration::from_secs(60).min(life / 5);
            *guard = Some(DriveToken {
                token: token.clone(),
                expires: Instant::now() + life.saturating_sub(margin),
            });
            return Ok(token);
        }
        if matches!(status, 400 | 401 | 403)
            && let Ok(error) = serde_json::from_slice::<serde_json::Value>(&body)
            && let Some(code) = error.get("error").and_then(|v| v.as_str())
            && matches!(
                code,
                "invalid_grant" | "invalid_client" | "unauthorized_client"
            )
        {
            return Err(Error::Permanent(format!(
                "Google rejected the OAuth credentials ({code}); create a new refresh token, see the XDRIVE setup guide"
            )));
        }
        Err(Error::Message(format!(
            "the token endpoint answered {status}"
        )))
    }

    async fn invalidate_token(&self) {
        *self.shared.token.lock().await = None;
    }

    #[allow(clippy::too_many_arguments)]
    async fn request(
        &self,
        ctx: &CancellationToken,
        method: &str,
        target: &str,
        content_type: Option<&str>,
        body: Option<Vec<u8>>,
        range: Option<&str>,
        limit: usize,
    ) -> Result<(u16, Vec<u8>)> {
        let method_obj = reqwest::Method::from_bytes(method.as_bytes())
            .map_err(|e| Error::Message(format!("failed to build Drive request: {e}")))?;
        let mut backoff = DRIVE_INITIAL_BACKOFF;
        let mut last_err: Option<Error> = None;
        for attempt in 0..DRIVE_MAX_ATTEMPTS {
            if ctx.is_cancelled() {
                return Err(Error::Closed);
            }
            if attempt > 0 {
                sleep_ctx(ctx, jitter(backoff)).await?;
                backoff = (backoff * 2).min(DRIVE_MAX_BACKOFF);
            }
            let token = match self.access_token(ctx).await {
                Ok(t) => t,
                Err(Error::Permanent(msg)) => return Err(Error::Permanent(msg)),
                Err(Error::Closed) => return Err(Error::Closed),
                Err(e) => {
                    last_err = Some(e);
                    continue;
                }
            };
            let permit = tokio::select! {
                biased;
                _ = ctx.cancelled() => return Err(Error::Closed),
                p = self.inflight.acquire() => p.map_err(|_| Error::Closed)?,
            };
            let lease = self.client.acquire();
            let client = lease.conn().client().clone();
            let mut builder = client
                .request(method_obj.clone(), target)
                .header("Authorization", format!("Bearer {token}"));
            if let Some(ct) = content_type {
                builder = builder.header("Content-Type", ct);
            }
            if let Some(range) = range {
                builder = builder.header("Range", range);
                builder = builder.header("Accept-Encoding", "identity");
            }
            if let Some(body) = body.clone() {
                builder = builder.body(body);
            }
            let send = async {
                let resp = builder.send().await?;
                let status = resp.status().as_u16();
                let retry_after = resp
                    .headers()
                    .get("retry-after")
                    .and_then(|v| v.to_str().ok())
                    .and_then(parse_retry_after);
                let effective_limit = if (200..300).contains(&status) {
                    limit
                } else {
                    limit.min(ADAPTER_MAX_ERROR_BODY)
                };
                let payload = read_limited(resp, effective_limit).await?;
                Ok::<_, Error>((status, payload, retry_after))
            };
            let result = tokio::select! {
                biased;
                _ = ctx.cancelled() => return Err(Error::Closed),
                r = tokio::time::timeout(super::http::DRIVE_TIMEOUT, send) => match r {
                    Ok(r) => r,
                    Err(_) => Err(Error::Message("Drive request timed out".into())),
                },
            };
            drop(permit);
            match result {
                Ok((status, payload, retry_after)) => {
                    if status == 401 {
                        self.invalidate_token().await;
                        last_err = Some(Error::Message(
                            "Drive rejected the current access token (HTTP 401)".into(),
                        ));
                        continue;
                    }
                    if status == 403 && is_rate_limited(&payload) {
                        last_err = Some(Error::Message(
                            "Drive DELETE/POST: quota rate limit (HTTP 403)".into(),
                        ));
                        if let Some(delay) = retry_after {
                            sleep_ctx(ctx, delay.min(DRIVE_MAX_BACKOFF)).await?;
                        }
                        continue;
                    }
                    if retryable_status(status) {
                        last_err = Some(Error::Message(format!("the service answered {status}")));
                        if let Some(delay) = retry_after {
                            sleep_ctx(ctx, delay.min(DRIVE_MAX_BACKOFF)).await?;
                        }
                        continue;
                    }
                    return Ok((status, payload));
                }
                Err(Error::Permanent(msg)) => return Err(Error::Permanent(msg)),
                Err(Error::Closed) => return Err(Error::Closed),
                Err(e) => {
                    last_err = Some(e);
                    continue;
                }
            }
        }
        Err(last_err.unwrap_or_else(|| Error::Message("Drive request failed".into())))
    }

    async fn get_json_value(
        &self,
        ctx: &CancellationToken,
        target: &str,
        limit: usize,
    ) -> Result<serde_json::Value> {
        let (status, payload) = self
            .request(ctx, "GET", target, None, None, None, limit)
            .await?;
        if status == 404 {
            return Err(Error::NotFound);
        }
        if !(200..300).contains(&status) {
            return Err(Error::Message(format!(
                "Drive GET: HTTP {status}: {}",
                String::from_utf8_lossy(&payload[..payload.len().min(512)])
            )));
        }
        serde_json::from_slice(&payload)
            .map_err(|e| Error::Message(format!("invalid Drive JSON response: {e}")))
    }

    async fn read_file(
        &self,
        ctx: &CancellationToken,
        id: &str,
        fields: &str,
    ) -> Result<DriveFile> {
        let pending = self
            .unchecked
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(id)
            .cloned();
        let mut fields = fields.to_string();
        if pending.is_some() {
            fields.push_str(",name,parents,trashed,mimeType");
        }
        let target = format!(
            "{FILES_URL}/{}?fields={}&supportsAllDrives=true",
            s3_escape_path(id),
            query_escape(&fields)
        );
        let value = self.get_json_value(ctx, &target, 64 << 10).await?;
        let f: DriveFile = serde_json::from_value(value)
            .map_err(|e| Error::Message(format!("invalid Drive file JSON: {e}")))?;
        if let Some(expected) = pending {
            let bound = self.bound_folder();
            if !f.regular()
                || f.trashed
                || f.name != expected
                || !f.parents.iter().any(|p| p == &bound)
            {
                return Err(Error::Permanent(
                    "Drive file does not belong to the announced session".into(),
                ));
            }
            self.unchecked
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(id);
        }
        Ok(f)
    }

    async fn get_media_raw(
        &self,
        ctx: &CancellationToken,
        id: &str,
        range: Option<&str>,
        limit: usize,
    ) -> Result<Vec<u8>> {
        let target = format!(
            "{FILES_URL}/{}?alt=media&supportsAllDrives=true",
            s3_escape_path(id)
        );
        let (status, payload) = self
            .request(ctx, "GET", &target, None, None, range, limit)
            .await?;
        if status == 404 {
            return Err(Error::NotFound);
        }
        if status != 200 && status != 206 {
            return Err(Error::Message(format!("Drive GET media: HTTP {status}")));
        }
        Ok(payload)
    }

    async fn delete_file(&self, ctx: &CancellationToken, id: &str) -> Result<()> {
        let target = format!("{FILES_URL}/{}?supportsAllDrives=true", s3_escape_path(id));
        let (status, payload) = self
            .request(ctx, "DELETE", &target, None, None, None, 4096)
            .await?;
        if status == 404 {
            return Ok(());
        }
        if status != 204 && status != 200 {
            return Err(Error::Message(format!(
                "Drive DELETE: HTTP {status}: {}",
                String::from_utf8_lossy(&payload[..payload.len().min(512)])
            )));
        }
        Ok(())
    }

    async fn write_file(
        &self,
        ctx: &CancellationToken,
        id: &str,
        name: &str,
        mut file: DriveFile,
        payload: Option<&[u8]>,
        tag: Option<u64>,
    ) -> Result<()> {
        let (method, mut path) = if !name.is_empty() {
            file.id = id.to_string();
            file.name = flatten(name);
            file.mime_type = "application/octet-stream".into();
            file.parents = vec![self.shared.folder.clone()];
            ("POST", String::new())
        } else {
            ("PATCH", format!("/{}", s3_escape_path(id)))
        };
        let metadata = serde_json::to_vec(&file)
            .map_err(|e| Error::Message(format!("failed to encode Drive metadata: {e}")))?;
        path.push_str("?fields=id&supportsAllDrives=true");
        let (target, content_type, body) = if let Some(payload) = payload {
            path.push_str("&uploadType=multipart");
            let (body, ct) = multipart_body(&metadata, payload, tag);
            (format!("{UPLOAD_URL}{path}"), ct, body)
        } else {
            (
                format!("{FILES_URL}{path}"),
                "application/json".to_string(),
                metadata,
            )
        };
        let (status, response) = self
            .request(
                ctx,
                method,
                &target,
                Some(&content_type),
                Some(body),
                None,
                4096,
            )
            .await?;
        if !(200..300).contains(&status) {
            return Err(Error::Message(format!(
                "Drive {method}: HTTP {status}: {}",
                String::from_utf8_lossy(&response[..response.len().min(512)])
            )));
        }
        let reply: DriveFile = serde_json::from_slice(&response).unwrap_or_default();
        if reply.id != id {
            return Err(Error::Message(
                "unexpected Drive file ID in write response".into(),
            ));
        }
        self.unchecked
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(id);
        Ok(())
    }

    async fn lookup(
        &self,
        ctx: &CancellationToken,
        path: &str,
        cleanup: bool,
    ) -> Result<HashMap<String, Entry>> {
        let (dir, leaf) = match path.split_once('/') {
            Some((dir, leaf)) => (dir, Some(leaf)),
            None => (path, None),
        };
        let valid_dir = dir == "sessions" || dir == "streams";
        let has_leaf = leaf.is_some();
        if !valid_dir
            || has_leaf != cleanup
            || (cleanup
                && leaf
                    .is_none_or(|l| l.is_empty() || l.contains('/') || l.contains(FLAT_SEPARATOR)))
        {
            return Err(Error::Permanent(
                "Drive file does not belong to the announced session".into(),
            ));
        }
        let flat = flatten(path);
        let quoted_flat = quote_drive(&flat);
        let prefix = format!("{flat}{FLAT_SEPARATOR}");
        let quoted_prefix = quote_drive(&prefix);
        let children = format!("name contains '{quoted_prefix}'");
        let query = match (cleanup, dir) {
            (false, _) => children.clone(),
            (true, "streams") => format!("name = '{quoted_flat}' or {children}"),
            (true, _) => format!("name = '{quoted_flat}'"),
        };
        let folder = quote_drive(&self.shared.folder);
        let q = format!(
            "'{folder}' in parents and trashed = false and mimeType != 'application/vnd.google-apps.folder' and ({query})"
        );
        let listed_parents = path == "sessions" && self.shared.space == "appDataFolder";
        let mut fields = "id,name,mimeType".to_string();
        if path == "sessions" {
            fields.push_str(",description,createdTime");
        }
        if listed_parents {
            fields.push_str(",parents");
        }
        let mut entries: HashMap<String, Entry> = HashMap::new();
        let mut seen_tokens = std::collections::BTreeSet::new();
        let mut page_token = String::new();
        loop {
            let mut params: Vec<(&str, String)> = vec![
                ("q", q.clone()),
                (
                    "fields",
                    format!("nextPageToken,incompleteSearch,files({fields})"),
                ),
                ("pageSize", "1000".to_string()),
                ("spaces", self.shared.space.clone()),
                ("supportsAllDrives", "true".to_string()),
                ("includeItemsFromAllDrives", "true".to_string()),
            ];
            if !page_token.is_empty() {
                params.push(("pageToken", page_token.clone()));
            }
            let target = format!("{FILES_URL}?{}", encode_params(&params));
            let value = self
                .get_json_value(ctx, &target, ADAPTER_MAX_LIST_RESPONSE)
                .await?;
            let files = value
                .get("files")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            let incomplete = value
                .get("incompleteSearch")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let next_token = value
                .get("nextPageToken")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            if incomplete || (!next_token.is_empty() && seen_tokens.contains(&next_token)) {
                return Err(Error::Message(
                    "incomplete or repeated Drive listing page".into(),
                ));
            }
            for item in files {
                let f: DriveFile = serde_json::from_value(item)
                    .map_err(|e| Error::Message(format!("invalid Drive file JSON: {e}")))?;
                let rest = f.name.strip_prefix(&prefix);
                if !f.regular() || f.trashed {
                    continue;
                }
                if cleanup && (f.name == flat || (dir == "streams" && rest.is_some())) {
                    if dir == "sessions" && !entries.is_empty() {
                        return Err(Error::Message(
                            "multiple Drive files have the requested name".into(),
                        ));
                    }
                    entries.insert(f.id.clone(), Entry::default());
                    continue;
                }
                if path == "streams" {
                    if let Some(rest) = rest
                        && !f.id.is_empty()
                    {
                        let name = rest.split(FLAT_SEPARATOR).next().unwrap_or("");
                        entries.insert(
                            name.to_string(),
                            Entry {
                                Name: name.to_string(),
                                ..Entry::default()
                            },
                        );
                    }
                    continue;
                }
                if path == "sessions" {
                    let Some(rest) = rest else { continue };
                    if rest.contains(FLAT_SEPARATOR) {
                        continue;
                    }
                    let created = parse_rfc3339_nano(&f.created_time).ok();
                    if entries.contains_key(rest) || created.is_none() || f.id.is_empty() {
                        entries.insert(rest.to_string(), Entry::default());
                        continue;
                    }
                    let mut entry = Entry {
                        Name: rest.to_string(),
                        created,
                        drive_id: f.id.clone(),
                        drive_description: f.description.clone(),
                        drive_parent_id: String::new(),
                    };
                    if listed_parents && f.parents.len() == 1 {
                        let id = &f.parents[0];
                        if id != "appDataFolder" && id != "root" && self.pattern.is_match(id) {
                            entry.drive_parent_id = id.clone();
                        }
                    }
                    entries.insert(rest.to_string(), entry);
                }
            }
            if next_token.is_empty() {
                return Ok(entries);
            }
            seen_tokens.insert(next_token.clone());
            page_token = next_token;
        }
    }

    pub async fn read_ring(
        &self,
        ctx: &CancellationToken,
        session: &str,
        entry: &Entry,
    ) -> Result<Option<super::slots::ring>> {
        let data = if entry.drive_description.is_empty() {
            self.get_media_raw(ctx, &entry.drive_id, None, DRIVE_MAX_ANNOUNCE)
                .await?
        } else {
            match base64::engine::general_purpose::STANDARD.decode(&entry.drive_description) {
                Ok(data) => data,
                Err(_) => return Ok(None),
            }
        };
        let Some(r) =
            super::slots::decode_ring(data.as_slice(), session, &self.unchecked, &self.pattern)
        else {
            return Ok(None);
        };
        let folder = self.shared.folder.clone();
        if folder == "root" || folder == "appDataFolder" {
            if self.shared.space == "appDataFolder" && !entry.drive_parent_id.is_empty() {
                self.set_bound_folder(entry.drive_parent_id.clone());
            } else {
                let value = self
                    .get_json_value(
                        ctx,
                        &format!(
                            "{FILES_URL}/{}?fields=id&supportsAllDrives=true",
                            s3_escape_path(&folder)
                        ),
                        64 << 10,
                    )
                    .await?;
                let id = value
                    .get("id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                if id.is_empty() {
                    return Ok(None);
                }
                self.set_bound_folder(id);
            }
        }
        Ok(Some(r))
    }

    pub async fn claim_announcement(
        &self,
        ctx: &CancellationToken,
        table: &mut slotTable,
        owner: &str,
    ) -> Result<()> {
        let last = table.slots.len().saturating_sub(1);
        let mut properties = BTreeMap::new();
        properties.insert(DRIVE_ADMISSION_PROPERTY.to_string(), owner.to_string());
        let file = DriveFile {
            properties,
            ..DriveFile::default()
        };
        self.write_file(
            ctx,
            &table.slots[last],
            &format!("{}/s{last}", table.name),
            file,
            None,
            None,
        )
        .await?;
        table.claimed = true;
        Ok(())
    }
}

fn quote_drive(value: &str) -> String {
    value.replace('\\', "\\\\").replace('\'', "\\'")
}

fn encode_params(params: &[(&str, String)]) -> String {
    params
        .iter()
        .map(|(k, v)| format!("{}={}", query_escape(k), query_escape(v)))
        .collect::<Vec<_>>()
        .join("&")
}

fn parse_rfc3339_nano(value: &str) -> std::result::Result<SystemTime, ()> {
    let parsed = time::OffsetDateTime::parse(value, &time::format_description::well_known::Rfc3339)
        .map_err(|_| ())?;
    let unix = parsed.unix_timestamp();
    if unix < 0 {
        return Err(());
    }
    let nanos = parsed.nanosecond() as u64;
    Ok(UNIX_EPOCH + Duration::from_secs(unix as u64) + Duration::from_nanos(nanos))
}

#[async_trait]
impl SlotStore for DriveStorage {
    async fn generate_ids(&self, ctx: &CancellationToken, count: usize) -> Result<Vec<String>> {
        let target = format!(
            "{FILES_URL}/generateIds?count={count}&space={}&fields=ids",
            query_escape(&self.shared.space)
        );
        let value = self.get_json_value(ctx, &target, 256 << 10).await?;
        let ids: Vec<String> = value
            .get("ids")
            .and_then(|v| v.as_array())
            .map(|items| {
                items
                    .iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();
        let mut seen = std::collections::BTreeSet::new();
        for id in &ids {
            if !self.pattern.is_match(id) {
                return Err(Error::Message("invalid Drive ID batch".into()));
            }
            seen.insert(id.clone());
        }
        if ids.len() != count || seen.len() != count {
            return Err(Error::Message("invalid Drive ID batch".into()));
        }
        Ok(ids)
    }

    async fn put_slot(
        &self,
        ctx: &CancellationToken,
        id: &str,
        name: &str,
        file: DriveFile,
        payload: Option<&[u8]>,
        seq_tag: Option<u64>,
    ) -> Result<()> {
        self.write_file(ctx, id, name, file, payload, seq_tag).await
    }

    async fn get_meta(&self, ctx: &CancellationToken, id: &str) -> Result<DriveFile> {
        self.read_file(ctx, id, "description,properties(xdrivePrev)")
            .await
    }

    async fn get_payload(
        &self,
        ctx: &CancellationToken,
        id: &str,
        frame: &slotFrame,
    ) -> Result<Vec<u8>> {
        let raw = self.get_media_raw(ctx, id, None, MAX_SEGMENT_BYTES).await?;
        parse_tagged_payload(&raw, frame)
    }
}

#[async_trait]
impl Storage for DriveStorage {
    async fn Put(&self, _ctx: &CancellationToken, _name: &str, _data: &[u8]) -> Result<()> {
        Err(Error::Message(
            "Drive storage uses slot sessions, not WAL objects".into(),
        ))
    }

    async fn Get(&self, _ctx: &CancellationToken, _name: &str) -> Result<Vec<u8>> {
        Err(Error::Message(
            "Drive storage uses slot sessions, not WAL objects".into(),
        ))
    }

    async fn Delete(&self, ctx: &CancellationToken, name: &str) -> Result<()> {
        let ids = self.lookup(ctx, name, true).await?;
        for (id, _) in ids {
            if id.is_empty() {
                continue;
            }
            self.delete_file(ctx, &id).await?;
        }
        Ok(())
    }

    async fn List(&self, ctx: &CancellationToken, prefix: &str) -> Result<Vec<Entry>> {
        let entries = self.lookup(ctx, prefix, false).await?;
        Ok(entries
            .into_values()
            .filter(|e| !e.Name.is_empty())
            .collect())
    }

    fn Close(&self) -> Result<()> {
        self.client.close();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::xdrive::slots::{SLOT_STREAM, slotFrame};

    #[test]
    fn multipart_tags_each_block() {
        let frame = slotFrame {
            seq: 7,
            mode: SLOT_STREAM,
            size: SLOT_TAG_BLOCK + 10,
            ..slotFrame::default()
        };
        let data: Vec<u8> = (0..frame.size).map(|i| (i % 251) as u8).collect();
        let (body, ct) = multipart_body(b"{}", &data, Some(7));
        assert!(ct.starts_with("multipart/related; boundary="));
        let boundary = ct.split("boundary=").nth(1).unwrap();
        let header_end = body
            .windows(b"\r\n\r\n".len())
            .position(|w| w == b"\r\n\r\n")
            .unwrap()
            + 4;
        let media_marker =
            format!("\r\n--{boundary}\r\nContent-Type: application/octet-stream\r\n\r\n");
        let media_start = body
            .windows(media_marker.len())
            .position(|w| w == media_marker.as_bytes())
            .unwrap()
            + media_marker.len();
        let end_marker = format!("\r\n--{boundary}--\r\n");
        let media_end = body
            .windows(end_marker.len())
            .rposition(|w| w == end_marker.as_bytes())
            .unwrap();
        assert!(header_end <= media_start);
        let raw = &body[media_start..media_end];
        let parsed = parse_tagged_payload(raw, &frame).unwrap();
        assert_eq!(parsed, data);
        let mut bad = raw.to_vec();
        bad[0] = 1;
        assert!(parse_tagged_payload(&bad, &frame).is_err());
    }

    #[test]
    fn parses_rfc3339_and_quotes() {
        let t = parse_rfc3339_nano("2024-01-02T03:04:05.123456789Z").unwrap();
        assert_eq!(t.duration_since(UNIX_EPOCH).unwrap().as_secs(), 1704164645);
        assert_eq!(quote_drive("a'b\\c"), "a\\'b\\\\c");
    }
}
