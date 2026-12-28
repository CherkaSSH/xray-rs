//! Generic HTTP template backend (the upstream `template` adapter).

use async_trait::async_trait;
use base64::Engine;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{Mutex, Semaphore};
use tokio_util::sync::CancellationToken;
use xray_common::Destination;
use xray_config::{StreamConfig, XDriveConfig};

use super::http::{
    DRIVE_INITIAL_BACKOFF, DRIVE_MAX_ATTEMPTS, DRIVE_MAX_BACKOFF, DRIVE_TIMEOUT, HttpConn,
    build_http_pool, jitter, read_limited, sleep_ctx,
};
use super::jsonpath::{jsonNumber, jsonString, jsonWalk};
use super::params::MAX_SEGMENT_BYTES;
use super::storage::{Entry, Storage};
use super::xmux::XmuxPool;
use super::{Error, Result};

const FLAT_SEPARATOR: char = '~';
const MAX_TEMPLATE_CONCURRENCY: usize = 256;
const ADAPTER_MAX_LIST_RESPONSE: usize = 32 << 20;
const ADAPTER_MAX_METADATA_BODY: usize = 1 << 20;
const ADAPTER_MAX_ERROR_BODY: usize = 64 << 10;

#[derive(Debug, Clone, Default, serde::Deserialize, serde::Serialize)]
#[serde(default)]
pub(crate) struct AuthTemplate {
    #[serde(rename = "type")]
    pub kind: String,
    pub header: BTreeMap<String, String>,
    pub username: String,
    pub password: String,
    #[serde(rename = "tokenUrl")]
    pub token_url: String,
    pub form: BTreeMap<String, String>,
    #[serde(rename = "tokenPath")]
    pub token_path: String,
    #[serde(rename = "expiryPath")]
    pub expiry_path: String,
}

#[derive(Debug, Clone, Default, serde::Deserialize, serde::Serialize)]
#[serde(default)]
pub(crate) struct OpTemplate {
    pub method: String,
    pub url: String,
    pub headers: BTreeMap<String, String>,
    pub body: String,
    #[serde(rename = "namesRegex")]
    pub names_regex: String,
    #[serde(rename = "nextPagePath")]
    pub next_page_path: String,
    #[serde(rename = "hrefPath")]
    pub href_path: String,
    #[serde(rename = "hrefMethod")]
    pub href_method: String,
    #[serde(skip)]
    pub response_limit: usize,
}

#[derive(Debug, Clone, Default, serde::Deserialize, serde::Serialize)]
#[serde(default)]
pub(crate) struct RetryTemplate {
    pub status: Vec<u16>,
    #[serde(rename = "rateReason")]
    pub rate_reason: String,
}

#[derive(Debug, Clone, Default, serde::Deserialize, serde::Serialize)]
#[serde(default)]
pub(crate) struct StorageTemplate {
    pub flatten: bool,
    pub concurrency: usize,
    pub auth: AuthTemplate,
    pub put: OpTemplate,
    pub get: OpTemplate,
    #[serde(rename = "delete")]
    pub delete: OpTemplate,
    pub list: OpTemplate,
    pub retry: RetryTemplate,
    #[serde(skip)]
    pub names: Option<regex::Regex>,
}

impl StorageTemplate {
    pub fn compile(mut self) -> Result<Self> {
        if self.put.url.is_empty()
            || self.get.url.is_empty()
            || self.list.url.is_empty()
            || self.delete.url.is_empty()
        {
            return Err(Error::Message(
                "template needs put, get, list and delete operations".into(),
            ));
        }
        if self.list.names_regex.is_empty() {
            return Err(Error::Message("template list needs a namesRegex".into()));
        }
        if !self.list.next_page_path.is_empty() && !self.list.url.contains("{pageToken}") {
            return Err(Error::Message(
                "paginated template list URL needs {pageToken}".into(),
            ));
        }
        let re = regex::Regex::new(&self.list.names_regex)
            .map_err(|e| Error::Message(format!("bad namesRegex: {e}")))?;
        if re.captures_len() < 2 {
            return Err(Error::Message("namesRegex needs one capture group".into()));
        }
        self.names = Some(re);
        self.put.response_limit = ADAPTER_MAX_METADATA_BODY;
        self.delete.response_limit = ADAPTER_MAX_METADATA_BODY;
        self.get.response_limit = MAX_SEGMENT_BYTES;
        self.list.response_limit = ADAPTER_MAX_LIST_RESPONSE;
        Ok(self)
    }

    pub fn hosts(&self) -> Vec<String> {
        let mut out = Vec::new();
        for u in [
            &self.auth.token_url,
            &self.put.url,
            &self.get.url,
            &self.delete.url,
            &self.list.url,
        ] {
            if let Some(host) = url_host(u) {
                out.push(host);
            }
        }
        out
    }
}

pub(crate) fn url_host(raw: &str) -> Option<String> {
    let (_, rest) = raw.split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let authority = authority.rsplit('@').next()?;
    let host = if authority.starts_with('[') {
        let end = authority.find(']')?;
        &authority[1..end]
    } else {
        authority.split(':').next()?
    };
    (!host.is_empty()).then(|| host.to_ascii_lowercase())
}

#[derive(Debug, Clone)]
struct CachedToken {
    token: String,
    expires: Instant,
}

struct TemplateShared {
    tmpl: StorageTemplate,
    client: XmuxPool<HttpConn>,
    folder: String,
    secrets: Vec<String>,
    token: Mutex<Option<CachedToken>>,
}

pub(crate) struct TemplateStorage {
    shared: Arc<TemplateShared>,
    inflight: Arc<Semaphore>,
}

impl TemplateStorage {
    pub async fn from_template(
        stream: &StreamConfig,
        config: &XDriveConfig,
        template: StorageTemplate,
        front: Option<&Destination>,
    ) -> Result<Self> {
        let template = template.clone().compile()?;
        let hosts = template.hosts();
        let client = build_http_pool(stream, front, &hosts, true, &config.Xmux, 1).await?;
        let conc = if template.concurrency == 0 {
            64
        } else {
            template.concurrency.min(MAX_TEMPLATE_CONCURRENCY)
        };
        Ok(Self {
            shared: Arc::new(TemplateShared {
                tmpl: template,
                client,
                folder: config.RemoteFolder.clone(),
                secrets: config.Secrets.clone(),
                token: Mutex::new(None),
            }),
            inflight: Arc::new(Semaphore::new(conc)),
        })
    }

    pub fn parse_template(config: &XDriveConfig) -> Result<StorageTemplate> {
        let value = config
            .Template
            .as_ref()
            .ok_or_else(|| Error::Message("invalid template".into()))?;
        let tmpl: StorageTemplate = serde_json::from_value(value.clone())
            .map_err(|e| Error::Message(format!("invalid template: {e}")))?;
        tmpl.compile()
    }

    fn base_vars(&self) -> BTreeMap<String, String> {
        let mut vars = BTreeMap::new();
        vars.insert("folder".into(), self.shared.folder.clone());
        for (i, secret) in self.shared.secrets.iter().enumerate() {
            vars.insert(format!("secret{i}"), secret.clone());
        }
        vars
    }

    fn stored_name(&self, name: &str) -> String {
        if self.shared.tmpl.flatten {
            flatten(name)
        } else {
            name.to_string()
        }
    }

    fn retryable(&self, status: u16, payload: &[u8]) -> bool {
        let r = &self.shared.tmpl.retry;
        r.status.contains(&status)
            || (status == 403
                && !r.rate_reason.is_empty()
                && !jsonString(payload, &r.rate_reason).is_empty())
    }

    async fn auth_headers(
        &self,
        cancel: &CancellationToken,
        vars: &mut BTreeMap<String, String>,
    ) -> Result<BTreeMap<String, String>> {
        let auth = &self.shared.tmpl.auth;
        match auth.kind.as_str() {
            "" | "none" => Ok(BTreeMap::new()),
            "static" | "oauth2" => {
                if auth.kind == "oauth2" {
                    let token = self.access_token(cancel).await?;
                    vars.insert("token".into(), token);
                }
                Ok(auth
                    .header
                    .iter()
                    .map(|(k, v)| (k.clone(), subst(v, vars)))
                    .collect())
            }
            "basic" => {
                let user = subst(&auth.username, vars);
                let pass = subst(&auth.password, vars);
                let enc =
                    base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
                let mut headers = BTreeMap::new();
                headers.insert("Authorization".into(), format!("Basic {enc}"));
                Ok(headers)
            }
            other => Err(Error::Permanent(format!("unsupported auth type: {other}"))),
        }
    }

    async fn access_token(&self, cancel: &CancellationToken) -> Result<String> {
        let mut guard = self.shared.token.lock().await;
        if cancel.is_cancelled() {
            return Err(Error::Closed);
        }
        if let Some(cached) = guard.as_ref()
            && Instant::now() < cached.expires
        {
            return Ok(cached.token.clone());
        }
        let fetch_cancel = cancel.child_token();
        let timeout = tokio::time::timeout(DRIVE_TIMEOUT, async {
            self.fetch_token(&fetch_cancel).await
        });
        let result = tokio::select! {
            biased;
            _ = cancel.cancelled() => Err(Error::Closed),
            r = timeout => match r {
                Ok(r) => r,
                Err(_) => Err(Error::Message("failed to fetch the token".into())),
            },
        };
        match result {
            Ok((token, lifetime)) => {
                *guard = Some(CachedToken {
                    token: token.clone(),
                    expires: Instant::now() + lifetime,
                });
                Ok(token)
            }
            Err(e) => Err(e),
        }
    }

    async fn invalidate_token(&self) {
        *self.shared.token.lock().await = None;
    }

    async fn fetch_token(&self, cancel: &CancellationToken) -> Result<(String, Duration)> {
        let auth = &self.shared.tmpl.auth;
        let vars = self.base_vars();
        let mut form = String::new();
        for (k, v) in &auth.form {
            if !form.is_empty() {
                form.push('&');
            }
            form.push_str(&query_escape(k));
            form.push('=');
            form.push_str(&query_escape(&subst(v, &vars)));
        }
        let parsed = url::Url::parse(&auth.token_url)
            .map_err(|e| Error::Permanent(format!("failed to build the token request: {e}")))?;
        if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
            return Err(Error::Permanent(
                "token URL must be an http(s) URL with an authority".into(),
            ));
        }
        let lease = self.shared.client.acquire();
        let client = lease.conn().client().clone();
        let req = client
            .post(&auth.token_url)
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body(form);
        let resp = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err(Error::Closed),
            r = req.send() => r.map_err(|e| Error::Message(format!("failed to fetch the token: {e}")))?,
        };
        let status = resp.status().as_u16();
        let permanent = (400..500).contains(&status) && status != 408 && status != 429;
        let limit = if status == 200 {
            ADAPTER_MAX_METADATA_BODY
        } else {
            ADAPTER_MAX_ERROR_BODY
        };
        let payload = match read_limited(resp, limit).await {
            Ok(p) => p,
            Err(e) => {
                let read_err = Error::Message(format!(
                    "failed to read the token response: {}",
                    display_err(&e)
                ));
                return if permanent {
                    Err(Error::Permanent(read_err.to_string()))
                } else {
                    Err(read_err)
                };
            }
        };
        if status != 200 {
            let msg = format!("the token endpoint answered {status}");
            return if permanent {
                Err(Error::Permanent(msg))
            } else {
                Err(Error::Message(msg))
            };
        }
        let path = if auth.token_path.is_empty() {
            "access_token"
        } else {
            &auth.token_path
        };
        let token = jsonString(&payload, path);
        if token.is_empty() {
            return Err(Error::Permanent(format!(
                "the token response has no token at {path}"
            )));
        }
        let mut lifetime: i64 = 3600;
        if !auth.expiry_path.is_empty() {
            let n = jsonNumber(&payload, &auth.expiry_path);
            if n > 0 {
                lifetime = n;
            }
        }
        lifetime = lifetime.min(365 * 24 * 60 * 60);
        if lifetime > 60 {
            lifetime -= 60;
        }
        Ok((token, Duration::from_secs(lifetime.max(1) as u64)))
    }

    async fn do_op(
        &self,
        cancel: &CancellationToken,
        op: &OpTemplate,
        vars: &mut BTreeMap<String, String>,
        body: Option<&[u8]>,
        presigned: bool,
    ) -> Result<(u16, Vec<u8>)> {
        let mut backoff = DRIVE_INITIAL_BACKOFF;
        let mut last_err: Option<Error> = None;
        let url = if presigned {
            op.url.clone()
        } else {
            subst(&op.url, vars)
        };
        let mut method_str = op.method.clone();
        if method_str.is_empty() {
            method_str = "GET".into();
        }
        let method = reqwest::Method::from_bytes(method_str.as_bytes())
            .map_err(|e| Error::Message(format!("failed to build request: {e}")))?;

        for attempt in 0..DRIVE_MAX_ATTEMPTS {
            if cancel.is_cancelled() {
                return Err(Error::Closed);
            }
            if attempt > 0 {
                sleep_ctx(cancel, jitter(backoff)).await?;
                backoff = (backoff * 2).min(DRIVE_MAX_BACKOFF);
            }
            let auth_headers = if presigned {
                BTreeMap::new()
            } else {
                match self.auth_headers(cancel, vars).await {
                    Ok(h) => h,
                    Err(Error::Permanent(msg)) => return Err(Error::Permanent(msg)),
                    Err(Error::Closed) => return Err(Error::Closed),
                    Err(e) => {
                        last_err = Some(e);
                        continue;
                    }
                }
            };

            let permit = tokio::select! {
                biased;
                _ = cancel.cancelled() => return Err(Error::Closed),
                p = self.inflight.acquire() => p.map_err(|_| Error::Closed)?,
            };
            if cancel.is_cancelled() {
                drop(permit);
                return Err(Error::Closed);
            }

            let lease = self.shared.client.acquire();
            let client = lease.conn().client().clone();
            let mut req = client.request(method.clone(), &url);
            for (k, v) in &auth_headers {
                req = req.header(k, v);
            }
            for (k, v) in &op.headers {
                req = req.header(k, subst(v, vars));
            }
            if let Some(body) = body {
                req = req.body(body.to_vec());
            }
            let send = req.send();
            let resp = tokio::select! {
                biased;
                _ = cancel.cancelled() => return Err(Error::Closed),
                r = tokio::time::timeout(super::http::DRIVE_TIMEOUT, send) => match r {
                    Ok(Ok(resp)) => resp,
                    Ok(Err(e)) => {
                        drop(permit);
                        last_err = Some(Error::Message(format!("request failed: {e}")));
                        continue;
                    }
                    Err(_) => {
                        drop(permit);
                        last_err = Some(Error::Message("request timed out".into()));
                        continue;
                    }
                },
            };
            let status = resp.status().as_u16();
            let limit = if !(200..300).contains(&status) {
                ADAPTER_MAX_ERROR_BODY
            } else if !op.href_path.is_empty() {
                ADAPTER_MAX_METADATA_BODY
            } else if op.response_limit > 0 {
                op.response_limit
            } else {
                ADAPTER_MAX_METADATA_BODY
            };
            let payload = read_limited(resp, limit).await;
            drop(permit);
            let payload = match payload {
                Ok(p) => p,
                Err(Error::Permanent(msg)) => return Err(Error::Permanent(msg)),
                Err(Error::Closed) => return Err(Error::Closed),
                Err(e) => {
                    last_err = Some(e);
                    continue;
                }
            };
            if status == 401 && self.shared.tmpl.auth.kind == "oauth2" && !presigned {
                self.invalidate_token().await;
                last_err = Some(Error::Message("the service rejected the token".into()));
                continue;
            }
            if self.retryable(status, &payload) {
                last_err = Some(Error::Message(format!("the service answered {status}")));
                continue;
            }
            return Ok((status, payload));
        }
        Err(last_err.unwrap_or_else(|| Error::Message("request failed".into())))
    }

    async fn run_op(
        &self,
        cancel: &CancellationToken,
        op: &OpTemplate,
        vars: &mut BTreeMap<String, String>,
        body: Option<&[u8]>,
    ) -> Result<(u16, Vec<u8>)> {
        if op.href_path.is_empty() {
            return self.do_op(cancel, op, vars, body, false).await;
        }
        let (status, payload) = self.do_op(cancel, op, vars, None, false).await?;
        if !(200..300).contains(&status) {
            return Ok((status, payload));
        }
        let href = jsonString(&payload, &op.href_path);
        if href.is_empty() {
            return Err(Error::Message(format!(
                "the response has no href at {}",
                op.href_path
            )));
        }
        let second = OpTemplate {
            method: op.href_method.clone(),
            url: href,
            response_limit: op.response_limit,
            ..OpTemplate::default()
        };
        self.do_op(cancel, &second, vars, body, true).await
    }

    async fn delete_stored_object(&self, cancel: &CancellationToken, name: &str) -> Result<()> {
        let mut vars = self.base_vars();
        vars.insert("name".into(), name.to_string());
        let op = self.shared.tmpl.delete.clone();
        let (status, payload) = self.run_op(cancel, &op, &mut vars, None).await?;
        if status == 404 || (200..300).contains(&status) {
            return Ok(());
        }
        Err(Error::Message(format!(
            "delete of {name} answered {status}: {}",
            String::from_utf8_lossy(&payload)
        )))
    }

    async fn list_stored_names(
        &self,
        cancel: &CancellationToken,
        prefix: &str,
    ) -> Result<Vec<String>> {
        let mut vars = self.base_vars();
        vars.insert("prefix".into(), prefix.to_string());
        vars.insert("pageToken".into(), String::new());
        let mut seen = std::collections::BTreeSet::new();
        let mut found = Vec::new();
        let list = self.shared.tmpl.list.clone();
        let re = self
            .shared
            .tmpl
            .names
            .as_ref()
            .expect("compiled template has names regex");
        loop {
            let (status, payload) = self.run_op(cancel, &list, &mut vars, None).await?;
            if status == 404 && vars.get("pageToken").is_some_and(String::is_empty) {
                return Ok(found);
            }
            if !(200..300).contains(&status) {
                return Err(Error::Message(format!(
                    "list of {prefix} answered {status}: {}",
                    String::from_utf8_lossy(&payload)
                )));
            }
            let mut token = String::new();
            if !list.next_page_path.is_empty() {
                if serde_json::from_slice::<serde_json::Value>(&payload).is_err() {
                    return Err(Error::Permanent(
                        "invalid JSON in paginated template list response".into(),
                    ));
                }
                if let Some(node) = jsonWalk(&payload, &list.next_page_path) {
                    match node {
                        serde_json::Value::String(s) => token = s,
                        _ => {
                            return Err(Error::Permanent(
                                "template list continuation token must be a string".into(),
                            ));
                        }
                    }
                }
                if !token.is_empty() && seen.contains(&token) {
                    return Err(Error::Permanent(
                        "template list pagination did not advance".into(),
                    ));
                }
            }
            let text = String::from_utf8_lossy(&payload);
            for captures in re.captures_iter(&text) {
                if let Some(m) = captures.get(1) {
                    found.push(m.as_str().to_string());
                }
            }
            if token.is_empty() {
                return Ok(found);
            }
            seen.insert(token.clone());
            vars.insert("pageToken".into(), query_escape(&token));
        }
    }
}

fn display_err(e: &Error) -> String {
    e.to_string()
}

pub(crate) fn subst(tmpl: &str, vars: &BTreeMap<String, String>) -> String {
    if tmpl.is_empty() || !tmpl.contains('{') {
        return tmpl.to_string();
    }
    let mut out = tmpl.to_string();
    for (k, v) in vars {
        let needle = format!("{{{k}}}");
        if out.contains(&needle) {
            out = out.replace(&needle, v);
        }
    }
    out
}

pub(crate) fn flatten(name: &str) -> String {
    name.replace('/', &FLAT_SEPARATOR.to_string())
}

fn is_unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~')
}

/// Percent-encode like Go's `url.QueryEscape` (space becomes `+`).
pub(crate) fn query_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for &b in value.as_bytes() {
        if is_unreserved(b) {
            out.push(b as char);
        } else if b == b' ' {
            out.push('+');
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[async_trait]
impl Storage for TemplateStorage {
    async fn Put(&self, ctx: &CancellationToken, name: &str, data: &[u8]) -> Result<()> {
        let mut vars = self.base_vars();
        vars.insert("name".into(), self.stored_name(name));
        let mut body = data.to_vec();
        let put = self.shared.tmpl.put.clone();
        if !put.body.is_empty() {
            vars.insert(
                "data".into(),
                base64::engine::general_purpose::STANDARD.encode(data),
            );
            body = subst(&put.body, &vars).into_bytes();
        }
        let (status, payload) = self.run_op(ctx, &put, &mut vars, Some(&body)).await?;
        if !(200..300).contains(&status) {
            return Err(Error::Message(format!(
                "put of {name} answered {status}: {}",
                String::from_utf8_lossy(&payload)
            )));
        }
        Ok(())
    }

    async fn Get(&self, ctx: &CancellationToken, name: &str) -> Result<Vec<u8>> {
        let mut vars = self.base_vars();
        vars.insert("name".into(), self.stored_name(name));
        let op = self.shared.tmpl.get.clone();
        let (status, payload) = self.run_op(ctx, &op, &mut vars, None).await?;
        match status {
            200..=299 => Ok(payload),
            404 => Err(Error::NotFound),
            _ => Err(Error::Message(format!(
                "get of {name} answered {status}: {}",
                String::from_utf8_lossy(&payload)
            ))),
        }
    }

    async fn Delete(&self, ctx: &CancellationToken, name: &str) -> Result<()> {
        let flat = self.stored_name(name);
        if !self.shared.tmpl.flatten {
            return self.delete_stored_object(ctx, &flat).await;
        }
        let want = format!("{flat}{FLAT_SEPARATOR}");
        let mut seen = std::collections::BTreeSet::new();
        let mut descendants = Vec::new();
        for found in self.list_stored_names(ctx, &want).await? {
            if found.starts_with(&want) && found.len() > want.len() && seen.insert(found.clone()) {
                descendants.push(found);
            }
        }
        for child in descendants {
            self.delete_stored_object(ctx, &child).await?;
        }
        self.delete_stored_object(ctx, &flat).await
    }

    async fn List(&self, ctx: &CancellationToken, prefix: &str) -> Result<Vec<Entry>> {
        let flat = self.stored_name(prefix);
        let want = format!("{flat}{FLAT_SEPARATOR}");
        let names = self.list_stored_names(ctx, &flat).await?;
        let mut seen = std::collections::BTreeSet::new();
        let mut entries = Vec::new();
        for found in names {
            if !self.shared.tmpl.flatten {
                entries.push(Entry {
                    Name: found,
                    ..Entry::default()
                });
                continue;
            }
            let Some(rest) = found.strip_prefix(&want) else {
                continue;
            };
            if rest.is_empty() {
                continue;
            }
            let name = rest.split(FLAT_SEPARATOR).next().unwrap_or("");
            if !name.is_empty() && seen.insert(name.to_string()) {
                entries.push(Entry {
                    Name: name.to_string(),
                    ..Entry::default()
                });
            }
        }
        Ok(entries)
    }

    fn Close(&self) -> Result<()> {
        self.shared.client.close();
        Ok(())
    }

    fn requires_commit(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn percent_decode(value: &str) -> String {
        let bytes = value.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'%'
                && i + 2 < bytes.len()
                && let Ok(v) = u8::from_str_radix(&value[i + 1..i + 3], 16)
            {
                out.push(v);
                i += 3;
                continue;
            }
            out.push(if bytes[i] == b'+' { b' ' } else { bytes[i] });
            i += 1;
        }
        String::from_utf8_lossy(&out).into_owned()
    }

    async fn spawn_object_server() -> (std::net::SocketAddr, Arc<Mutex<HashMap<String, Vec<u8>>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let objects: Arc<Mutex<HashMap<String, Vec<u8>>>> = Arc::new(Mutex::new(HashMap::new()));
        let store = objects.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    return;
                };
                let store = store.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    let header_end;
                    loop {
                        let n = match socket.read(&mut tmp).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => n,
                        };
                        buf.extend_from_slice(&tmp[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            header_end = pos + 4;
                            break;
                        }
                        if buf.len() > 64 * 1024 {
                            return;
                        }
                    }
                    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
                    let mut lines = head.split("\r\n");
                    let request_line = lines.next().unwrap_or("");
                    let mut parts = request_line.split_whitespace();
                    let method = parts.next().unwrap_or("").to_string();
                    let target = parts.next().unwrap_or("").to_string();
                    let mut content_length = 0usize;
                    let mut token = String::new();
                    for line in lines {
                        if let Some((k, v)) = line.split_once(':') {
                            let k = k.trim().to_ascii_lowercase();
                            let v = v.trim().to_string();
                            if k == "content-length" {
                                content_length = v.parse().unwrap_or(0);
                            } else if k == "x-token" {
                                token = v;
                            }
                        }
                    }
                    while buf.len() < header_end + content_length {
                        let n = match socket.read(&mut tmp).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => n,
                        };
                        buf.extend_from_slice(&tmp[..n]);
                    }
                    let body = buf[header_end..header_end + content_length].to_vec();
                    let (status, payload): (u16, Vec<u8>) = if token != "secret-value" {
                        (401, b"bad token".to_vec())
                    } else {
                        let (path, query) = target.split_once('?').unwrap_or((&target, ""));
                        if let Some(key) = path.strip_prefix("/obj/") {
                            let key = percent_decode(key);
                            match method.as_str() {
                                "PUT" => {
                                    store.lock().await.insert(key, body);
                                    (200, Vec::new())
                                }
                                "GET" => match store.lock().await.get(&key).cloned() {
                                    Some(data) => (200, data),
                                    None => (404, b"missing".to_vec()),
                                },
                                "DELETE" => {
                                    store.lock().await.remove(&key);
                                    (200, Vec::new())
                                }
                                _ => (405, Vec::new()),
                            }
                        } else if path == "/list" && method == "GET" {
                            let mut prefix = String::new();
                            for pair in query.split('&') {
                                if let Some(v) = pair.strip_prefix("prefix=") {
                                    prefix = percent_decode(v);
                                }
                            }
                            let guard = store.lock().await;
                            let mut items = Vec::new();
                            for key in guard.keys() {
                                if key.starts_with(&prefix) {
                                    items.push(format!("{{\"n\":\"{key}\"}}"));
                                }
                            }
                            (
                                200,
                                format!("{{\"items\":[{}]}}", items.join(",")).into_bytes(),
                            )
                        } else {
                            (404, b"missing".to_vec())
                        }
                    };
                    let reason = match status {
                        200 => "OK",
                        401 => "Unauthorized",
                        404 => "Not Found",
                        405 => "Method Not Allowed",
                        _ => "Error",
                    };
                    let response = format!(
                        "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        payload.len()
                    );
                    let _ = socket.write_all(response.as_bytes()).await;
                    let _ = socket.write_all(&payload).await;
                });
            }
        });
        (addr, objects)
    }

    #[tokio::test]
    async fn template_roundtrip_with_flatten_and_auth() {
        let (addr, _objects) = spawn_object_server().await;
        let template = serde_json::json!({
            "flatten": true,
            "concurrency": 4,
            "auth": {"type": "static", "header": {"X-Token": "{secret0}"}},
            "put": {"method": "PUT", "url": format!("http://{addr}/obj/{{name}}")},
            "get": {"method": "GET", "url": format!("http://{addr}/obj/{{name}}")},
            "delete": {"method": "DELETE", "url": format!("http://{addr}/obj/{{name}}")},
            "list": {
                "method": "GET",
                "url": format!("http://{addr}/list?prefix={{prefix}}"),
                "namesRegex": "\"n\":\"([^\"]+)\""
            }
        });
        let config: XDriveConfig = serde_json::from_value(serde_json::json!({
            "service": "template",
            "secrets": ["secret-value"],
            "template": template
        }))
        .unwrap();
        let stream = StreamConfig::default();
        let tmpl = TemplateStorage::parse_template(&config).unwrap();
        let storage = TemplateStorage::from_template(&stream, &config, tmpl, None)
            .await
            .unwrap();
        let ctx = CancellationToken::new();
        storage
            .Put(&ctx, "dir/file", b"hello template")
            .await
            .unwrap();
        assert_eq!(
            storage.Get(&ctx, "dir/file").await.unwrap(),
            b"hello template"
        );
        let entries = storage.List(&ctx, "dir").await.unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].Name, "file");
        storage.Put(&ctx, "dir/sub/other", b"second").await.unwrap();
        let entries = storage.List(&ctx, "dir/sub").await.unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].Name, "other");
        storage.Delete(&ctx, "dir").await.unwrap();
        assert!(matches!(
            storage.Get(&ctx, "dir/file").await,
            Err(Error::NotFound)
        ));
        assert!(matches!(
            storage.Get(&ctx, "dir/sub/other").await,
            Err(Error::NotFound)
        ));
    }

    #[test]
    fn subst_and_query_escape() {
        let mut vars = BTreeMap::new();
        vars.insert("folder".to_string(), "f".to_string());
        vars.insert("pageToken".to_string(), query_escape("a b/c"));
        assert_eq!(
            subst("x/{folder}/{pageToken}/{{ignore}}", &vars),
            "x/f/a+b%2Fc/{{ignore}}"
        );
        assert_eq!(flatten("a/b/c"), "a~b~c");
        assert_eq!(
            url_host("https://user@host.example:8443/path?x=1").as_deref(),
            Some("host.example")
        );
        let bad = StorageTemplate {
            list: OpTemplate {
                names_regex: "x".into(),
                ..OpTemplate::default()
            },
            ..StorageTemplate::default()
        };
        assert!(bad.compile().is_err());
    }
}
