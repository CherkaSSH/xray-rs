//! S3-compatible HTTP storage with AWS Signature Version 4.

use async_trait::async_trait;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;
use xray_common::Destination;
use xray_config::{StreamConfig, XDriveConfig};

use super::http::{
    DRIVE_INITIAL_BACKOFF, DRIVE_MAX_ATTEMPTS, DRIVE_MAX_BACKOFF, HttpConn, build_http_pool,
    jitter, parse_retry_after, read_limited, retryable_status, sleep_ctx,
};
use super::params::MAX_SEGMENT_BYTES;
use super::storage::{Entry, Storage};
use super::xmux::XmuxPool;
use super::{Error, Result};

const ADAPTER_MAX_LIST_RESPONSE: usize = 32 << 20;
const ADAPTER_MAX_METADATA_BODY: usize = 1 << 20;
const ADAPTER_MAX_ERROR_BODY: usize = 64 << 10;

pub(crate) fn s3_region(region: &str) -> String {
    if region.is_empty() {
        "us-east-1".to_string()
    } else {
        region.to_string()
    }
}

fn valid_header_value(value: &str) -> bool {
    value
        .bytes()
        .all(|b| b == b'\t' || (0x20..0x7f).contains(&b))
}

pub(crate) fn valid_s3_name(name: &str) -> bool {
    for ch in name.chars() {
        let c = ch as u32;
        if c < 0x20 || c == 0x7f || ch == '\\' {
            return false;
        }
    }
    for part in name.split('/') {
        if part.is_empty() || part == "." || part == ".." {
            return false;
        }
    }
    true
}

/// Validate `XDriveConfig` for the S3 backend (mirrors upstream `ValidateS3Config`).
pub(crate) fn validate_s3_config(c: &XDriveConfig) -> Result<()> {
    let Some(s3) = c.S3.as_ref() else {
        return Err(Error::Message(
            "service \"s3\" needs an \"s3\" object".into(),
        ));
    };
    let endpoint = s3.Endpoint.trim();
    if endpoint.is_empty()
        || endpoint.contains('?')
        || endpoint.contains('#')
        || endpoint.contains('@')
    {
        return Err(Error::Message(
            "S3 endpoint must be an http(s) URL without credentials, query or fragment".into(),
        ));
    }
    let parsed = url::Url::parse(endpoint).map_err(|_| {
        Error::Message(
            "S3 endpoint must be an http(s) URL without credentials, query or fragment".into(),
        )
    })?;
    if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
        return Err(Error::Message(
            "S3 endpoint must be an http(s) URL without credentials, query or fragment".into(),
        ));
    }
    if parsed.username() != "" || parsed.password().is_some() {
        return Err(Error::Message(
            "S3 endpoint must be an http(s) URL without credentials, query or fragment".into(),
        ));
    }
    let host = parsed.host_str().unwrap_or("");
    if host.is_empty()
        || host
            .chars()
            .any(|c| c.is_whitespace() || c == '/' || c == '\\')
    {
        return Err(Error::Message("invalid S3 endpoint authority".into()));
    }
    if !valid_header_value(&s3.Region) || s3.Region.contains(['/', ',', ' ', '\t']) {
        return Err(Error::Message("invalid S3 signing region".into()));
    }
    let bucket = &s3.Bucket;
    if !valid_s3_name(bucket) || bucket.contains('/') {
        return Err(Error::Message(
            "S3 needs a bucket name without path separators".into(),
        ));
    }
    let path_style = s3.PathStyle.unwrap_or(true);
    if !path_style {
        if host.parse::<std::net::IpAddr>().is_ok() {
            return Err(Error::Message(
                "S3 virtual-hosted addressing requires a DNS endpoint".into(),
            ));
        }
        if !bucket
            .trim_matches(|c: char| {
                c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '.'
            })
            .is_empty()
            || bucket.contains("..")
            || bucket.starts_with('.')
            || bucket.ends_with('.')
        {
            return Err(Error::Message(
                "S3 virtual-hosted addressing requires a DNS-compatible bucket name".into(),
            ));
        }
    }
    if !valid_s3_name(c.RemoteFolder.trim_end_matches('/')) {
        return Err(Error::Message(
            "S3 remoteFolder must be a nonempty relative prefix without empty, '.' or '..' components".into(),
        ));
    }
    if c.Secrets.len() < 2
        || c.Secrets.len() > 3
        || c.Secrets[0].is_empty()
        || c.Secrets[1].is_empty()
    {
        return Err(Error::Message(
            "S3 needs AccessKeyID, SecretAccessKey and optionally SessionToken in secrets".into(),
        ));
    }
    for secret in &c.Secrets {
        if !valid_header_value(secret) {
            return Err(Error::Message("invalid S3 secret".into()));
        }
    }
    if c.Secrets[0].contains(['/', ',', ' ', '\t']) {
        return Err(Error::Message("invalid S3 AccessKeyID".into()));
    }
    Ok(())
}

/// SigV4 path escaping: spaces as `%20`, uppercase escapes, `/` preserved.
pub(crate) fn s3_escape_path(value: &str) -> String {
    const DIGITS: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(value.len());
    for &ch in value.as_bytes() {
        if ch.is_ascii_alphanumeric() || matches!(ch, b'-' | b'_' | b'.' | b'~' | b'/') {
            out.push(ch as char);
        } else {
            out.push('%');
            out.push(DIGITS[(ch >> 4) as usize] as char);
            out.push(DIGITS[(ch & 15) as usize] as char);
        }
    }
    out
}

fn aws_query_escape(value: &str) -> String {
    const DIGITS: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(value.len());
    for &ch in value.as_bytes() {
        if ch.is_ascii_alphanumeric() || matches!(ch, b'-' | b'_' | b'.' | b'~') {
            out.push(ch as char);
        } else {
            out.push('%');
            out.push(DIGITS[(ch >> 4) as usize] as char);
            out.push(DIGITS[(ch & 15) as usize] as char);
        }
    }
    out
}

fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn encode_query(params: &[(&str, &str)]) -> String {
    let mut pairs: Vec<(String, String)> = params
        .iter()
        .map(|(k, v)| (aws_query_escape(k), aws_query_escape(v)))
        .collect();
    pairs.sort();
    pairs
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

pub(crate) fn s3_hash(body: &[u8]) -> String {
    let sum = Sha256::digest(body);
    hex::encode(sum)
}

fn hmac_sha256(key: &[u8], value: &[u8]) -> Vec<u8> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(value);
    mac.finalize().into_bytes().to_vec()
}

fn utc_stamps(now: SystemTime) -> (String, String) {
    let secs = now.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs() as i64;
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let hour = rem / 3600;
    let minute = rem % 3600 / 60;
    let second = rem % 60;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let mut year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    if month <= 2 {
        year += 1;
    }
    let stamp = format!("{year:04}{month:02}{day:02}T{hour:02}{minute:02}{second:02}Z");
    (stamp.clone(), stamp[..8].to_string())
}

#[derive(Debug)]
pub(crate) struct S3Storage {
    client: XmuxPool<HttpConn>,
    scheme: String,
    host: String,
    base_path: String,
    prefix: String,
    region: String,
    access_key: String,
    secret_key: String,
    token: Option<String>,
    inflight: Arc<Semaphore>,
}

impl S3Storage {
    pub async fn new(
        stream: &StreamConfig,
        config: &XDriveConfig,
        front: Option<&Destination>,
    ) -> Result<Self> {
        validate_s3_config(config)?;
        let s3 = config.S3.as_ref().expect("validated s3 config");
        let endpoint = url::Url::parse(s3.Endpoint.trim())
            .map_err(|_| Error::Message("invalid S3 endpoint".into()))?;
        let scheme = endpoint.scheme().to_string();
        let hostname = endpoint.host_str().unwrap_or("").to_string();
        let port = endpoint.port();
        let mut segments = Vec::new();
        for segment in endpoint.path().split('/') {
            let decoded = percent_decode(segment);
            segments.push(s3_escape_path(&decoded).replace('/', "%2F"));
        }
        let mut base_path = segments.join("/");
        if !base_path.ends_with('/') {
            base_path.push('/');
        }
        let path_style = s3.PathStyle.unwrap_or(true);
        let host = if path_style {
            base_path.push_str(&s3_escape_path(&s3.Bucket));
            base_path.push('/');
            match port {
                Some(p) => format!("{hostname}:{p}"),
                None => hostname.clone(),
            }
        } else {
            let bucket_host = format!("{}.{}", s3.Bucket, hostname);
            match port {
                Some(p) => format!("{bucket_host}:{p}"),
                None => bucket_host,
            }
        };
        let hosts = vec![hostname];
        let client = build_http_pool(stream, front, &hosts, false, &config.Xmux, 1).await?;
        let token = if config.Secrets.len() == 3 {
            Some(config.Secrets[2].clone())
        } else {
            None
        };
        Ok(Self {
            client,
            scheme,
            host,
            base_path,
            prefix: format!("{}/", config.RemoteFolder.trim_end_matches('/')),
            region: s3_region(&s3.Region),
            access_key: config.Secrets[0].clone(),
            secret_key: config.Secrets[1].clone(),
            token,
            inflight: Arc::new(Semaphore::new(64)),
        })
    }

    fn object_key(&self, name: &str) -> Result<String> {
        if !valid_s3_name(name) {
            return Err(Error::Message("invalid relative S3 object name".into()));
        }
        let key = format!("{}{}", self.prefix, name);
        if key.len() > 1024 {
            return Err(Error::Message("S3 object key exceeds 1024 bytes".into()));
        }
        Ok(key)
    }

    /// Build the SigV4 headers for one request. Kept separate for vector testing.
    pub(crate) fn signed_headers(
        &self,
        method: &str,
        escaped_path: &str,
        canonical_query: &str,
        content_type: Option<&str>,
        payload_hash: &str,
        now: SystemTime,
    ) -> Vec<(&'static str, String)> {
        let (stamp, date) = utc_stamps(now);
        let mut headers = format!(
            "host:{}\nx-amz-content-sha256:{}\nx-amz-date:{}\n",
            self.host, payload_hash, stamp
        );
        let mut signed = "host;x-amz-content-sha256;x-amz-date".to_string();
        if let Some(ct) = content_type {
            headers = format!("content-type:{ct}\n{headers}");
            signed = format!("content-type;{signed}");
        }
        if let Some(token) = &self.token {
            let collapsed = token.split_whitespace().collect::<Vec<_>>().join(" ");
            headers.push_str(&format!("x-amz-security-token:{collapsed}\n"));
            signed.push_str(";x-amz-security-token");
        }
        let canonical = format!(
            "{method}\n{escaped_path}\n{canonical_query}\n{headers}\n{signed}\n{payload_hash}"
        );
        let scope = format!("{date}/{}/s3/aws4_request", self.region);
        let to_sign = format!(
            "AWS4-HMAC-SHA256\n{stamp}\n{scope}\n{}",
            s3_hash(canonical.as_bytes())
        );
        let key = hmac_sha256(
            format!("AWS4{}", self.secret_key).as_bytes(),
            date.as_bytes(),
        );
        let key = hmac_sha256(&key, self.region.as_bytes());
        let key = hmac_sha256(&key, b"s3");
        let key = hmac_sha256(&key, b"aws4_request");
        let signature = hex::encode(hmac_sha256(&key, to_sign.as_bytes()));
        let authorization = format!(
            "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed}, Signature={signature}",
            self.access_key
        );
        let mut out = vec![
            ("x-amz-date", stamp),
            ("x-amz-content-sha256", payload_hash.to_string()),
            ("authorization", authorization),
        ];
        if let Some(token) = &self.token {
            out.push(("x-amz-security-token", token.clone()));
        }
        out
    }

    fn target_url(&self, key: &str, canonical_query: &str) -> (String, String) {
        let escaped_path = format!("{}{}", self.base_path, s3_escape_path(key));
        let mut url = format!("{}://{}{}", self.scheme, self.host, escaped_path);
        if !canonical_query.is_empty() {
            url.push('?');
            url.push_str(canonical_query);
        }
        (url, escaped_path)
    }

    async fn do_request(
        &self,
        ctx: &CancellationToken,
        method: &str,
        key: &str,
        params: &[(&str, &str)],
        body: &[u8],
    ) -> Result<(u16, Vec<u8>)> {
        let payload_hash = s3_hash(body);
        let canonical_query = encode_query(params);
        let (url, escaped_path) = self.target_url(key, &canonical_query);
        let method_obj = reqwest::Method::from_bytes(method.as_bytes())
            .map_err(|e| Error::Message(format!("failed to build S3 request: {e}")))?;
        let content_type = (method == "PUT").then_some("application/octet-stream");
        let is_list = params.iter().any(|(k, _)| *k == "list-type");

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
            let permit = tokio::select! {
                biased;
                _ = ctx.cancelled() => return Err(Error::Closed),
                p = self.inflight.acquire() => p.map_err(|_| Error::Closed)?,
            };
            let headers = self.signed_headers(
                method,
                &escaped_path,
                &canonical_query,
                content_type,
                &payload_hash,
                SystemTime::now(),
            );
            let lease = self.client.acquire();
            let client = lease.conn().client().clone();
            let mut builder = client.request(method_obj.clone(), &url);
            for (name, value) in &headers {
                builder = builder.header(*name, value);
            }
            if let Some(ct) = content_type {
                builder = builder.header("content-type", ct);
            }
            if !body.is_empty() || method == "PUT" {
                builder = builder.body(body.to_vec());
            }
            let send = builder.send();
            let resp = tokio::select! {
                biased;
                _ = ctx.cancelled() => return Err(Error::Closed),
                r = tokio::time::timeout(super::http::DRIVE_TIMEOUT, send) => match r {
                    Ok(Ok(resp)) => resp,
                    Ok(Err(e)) => {
                        drop(permit);
                        last_err = Some(Error::Message(format!("S3 request failed: {e}")));
                        continue;
                    }
                    Err(_) => {
                        drop(permit);
                        last_err = Some(Error::Message("S3 request timed out".into()));
                        continue;
                    }
                },
            };
            let status = resp.status().as_u16();
            let retry_after = resp
                .headers()
                .get("retry-after")
                .and_then(|v| v.to_str().ok())
                .and_then(parse_retry_after);
            let limit = if !(200..300).contains(&status) {
                ADAPTER_MAX_ERROR_BODY
            } else if method == "GET" {
                if is_list {
                    ADAPTER_MAX_LIST_RESPONSE
                } else {
                    MAX_SEGMENT_BYTES
                }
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
            if retryable_status(status) {
                last_err = Some(Error::Message(format!("the service answered {status}")));
                if let Some(delay) = retry_after {
                    sleep_ctx(ctx, delay.min(DRIVE_MAX_BACKOFF)).await?;
                }
                continue;
            }
            return Ok((status, payload));
        }
        Err(last_err.unwrap_or_else(|| Error::Message("S3 request failed".into())))
    }

    fn response_error(method: &str, status: u16, payload: &[u8]) -> Error {
        match s3_error_code(payload) {
            Some(code) if !code.is_empty() => {
                Error::Message(format!("S3 {method} answered {status} ({code})"))
            }
            _ => Error::Message(format!("S3 {method} answered {status}")),
        }
    }
}

fn xml_blocks(xml: &str, tag: &str) -> Vec<String> {
    let mut out = Vec::new();
    let open = format!("<{tag}");
    let close = format!("</{tag}>");
    let mut rest = xml;
    while let Some(start) = rest.find(&open) {
        let after = &rest[start + open.len()..];
        let Some(tag_end) = after.find('>') else {
            break;
        };
        let body_start = start + open.len() + tag_end + 1;
        let Some(end_rel) = rest[body_start..].find(&close) else {
            break;
        };
        out.push(rest[body_start..body_start + end_rel].to_string());
        rest = &rest[body_start + end_rel + close.len()..];
    }
    out
}

fn xml_text(xml: &str, tag: &str) -> String {
    xml_blocks(xml, tag).into_iter().next().unwrap_or_default()
}

fn s3_error_code(payload: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(payload).ok()?;
    let error = xml_blocks(text, "Error")
        .into_iter()
        .next()
        .unwrap_or_else(|| text.to_string());
    let code = xml_text(&error, "Code");
    (!code.is_empty()).then_some(code)
}

fn s3_missing(status: u16, payload: &[u8]) -> bool {
    if status != 404 {
        return false;
    }
    matches!(
        s3_error_code(payload).as_deref(),
        Some("NoSuchKey" | "NotFound")
    )
}

struct ListPage {
    is_truncated: bool,
    next_token: String,
    keys: Vec<String>,
    prefixes: Vec<String>,
}

fn parse_list_page(payload: &[u8]) -> Result<ListPage> {
    let text = std::str::from_utf8(payload)
        .map_err(|_| Error::Message("invalid S3 list response".into()))?;
    if !text.contains("ListBucketResult") {
        return Err(Error::Message("invalid S3 list response".into()));
    }
    let is_truncated = xml_text(text, "IsTruncated")
        .trim()
        .eq_ignore_ascii_case("true");
    let next_token = xml_text(text, "NextContinuationToken");
    let keys = xml_blocks(text, "Contents")
        .into_iter()
        .map(|block| xml_text(&block, "Key"))
        .collect();
    let prefixes = xml_blocks(text, "CommonPrefixes")
        .into_iter()
        .map(|block| xml_text(&block, "Prefix"))
        .collect();
    Ok(ListPage {
        is_truncated,
        next_token,
        keys,
        prefixes,
    })
}

#[async_trait]
impl Storage for S3Storage {
    async fn Put(&self, ctx: &CancellationToken, name: &str, data: &[u8]) -> Result<()> {
        let key = self.object_key(name)?;
        let (status, payload) = self.do_request(ctx, "PUT", &key, &[], data).await?;
        if status != 200 {
            return Err(Self::response_error("PUT", status, &payload));
        }
        Ok(())
    }

    async fn Get(&self, ctx: &CancellationToken, name: &str) -> Result<Vec<u8>> {
        let key = self.object_key(name)?;
        let (status, payload) = self.do_request(ctx, "GET", &key, &[], &[]).await?;
        if s3_missing(status, &payload) {
            return Err(Error::NotFound);
        }
        if status != 200 {
            return Err(Self::response_error("GET", status, &payload));
        }
        Ok(payload)
    }

    async fn Delete(&self, ctx: &CancellationToken, name: &str) -> Result<()> {
        let key = self.object_key(name)?;
        if let Some(session) = name.strip_prefix("streams/")
            && !session.contains('/')
        {
            let mut keys = vec![key.clone()];
            let prefix = format!("{key}/");
            let mut seen = std::collections::BTreeSet::new();
            let mut token = String::new();
            loop {
                let mut params: Vec<(&str, &str)> = vec![
                    ("list-type", "2"),
                    ("prefix", &prefix),
                    ("max-keys", "1000"),
                ];
                if !token.is_empty() {
                    params.push(("continuation-token", &token));
                }
                let (status, payload) = self.do_request(ctx, "GET", "", &params, &[]).await?;
                if status != 200 {
                    return Err(Self::response_error("LIST", status, &payload));
                }
                let page = parse_list_page(&payload)?;
                for item in &page.keys {
                    if !item.starts_with(&prefix) {
                        return Err(Error::Message(
                            "S3 returned an object outside the requested prefix".into(),
                        ));
                    }
                    keys.push(item.clone());
                }
                if !page.is_truncated {
                    break;
                }
                if page.next_token.is_empty() || !seen.insert(page.next_token.clone()) {
                    return Err(Error::Message("S3 list pagination did not advance".into()));
                }
                token = page.next_token;
            }
            keys.sort();
            for key in keys.into_iter().rev() {
                self.delete_object(ctx, &key).await?;
            }
            return Ok(());
        }
        self.delete_object(ctx, &key).await
    }

    async fn List(&self, ctx: &CancellationToken, prefix: &str) -> Result<Vec<Entry>> {
        let mut key = self.object_key(prefix)?;
        key.push('/');
        let mut seen_names = std::collections::BTreeSet::new();
        let mut entries = Vec::new();
        let mut seen_tokens = std::collections::BTreeSet::new();
        let mut token = String::new();
        loop {
            let mut params: Vec<(&str, &str)> = vec![
                ("list-type", "2"),
                ("prefix", &key),
                ("max-keys", "1000"),
                ("delimiter", "/"),
            ];
            if !token.is_empty() {
                params.push(("continuation-token", &token));
            }
            let (status, payload) = self.do_request(ctx, "GET", "", &params, &[]).await?;
            if status != 200 {
                return Err(Self::response_error("LIST", status, &payload));
            }
            let page = parse_list_page(&payload)?;
            for item in page.keys.iter().chain(page.prefixes.iter()) {
                if !item.starts_with(&key) {
                    return Err(Error::Message(
                        "S3 returned an entry outside the requested prefix".into(),
                    ));
                }
            }
            let mut add = |full: &str| {
                let rest = full.strip_prefix(&key).unwrap_or("");
                let name = rest.split('/').next().unwrap_or("");
                if !name.is_empty()
                    && valid_s3_name(name)
                    && !name.contains('/')
                    && seen_names.insert(name.to_string())
                {
                    entries.push(Entry {
                        Name: name.to_string(),
                        ..Entry::default()
                    });
                }
            };
            for item in &page.keys {
                add(item);
            }
            for item in &page.prefixes {
                add(item);
            }
            if !page.is_truncated {
                break;
            }
            if page.next_token.is_empty() || !seen_tokens.insert(page.next_token.clone()) {
                return Err(Error::Message("S3 list pagination did not advance".into()));
            }
            token = page.next_token;
        }
        Ok(entries)
    }

    fn Close(&self) -> Result<()> {
        self.client.close();
        Ok(())
    }
}

impl S3Storage {
    async fn delete_object(&self, ctx: &CancellationToken, key: &str) -> Result<()> {
        let (status, payload) = self.do_request(ctx, "DELETE", key, &[], &[]).await?;
        if status == 204 || status == 200 || s3_missing(status, &payload) {
            return Ok(());
        }
        Err(Self::response_error("DELETE", status, &payload))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::sync::Semaphore;

    fn test_storage() -> S3Storage {
        S3Storage {
            client: XmuxPool::new(
                &Default::default(),
                || HttpConn::new(reqwest::Client::new()),
                1,
            ),
            scheme: "https".into(),
            host: "examplebucket.s3.amazonaws.com".into(),
            base_path: "/".into(),
            prefix: "prefix/".into(),
            region: "us-east-1".into(),
            access_key: "AKIAIOSFODNN7EXAMPLE".into(),
            secret_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".into(),
            token: None,
            inflight: Arc::new(Semaphore::new(1)),
        }
    }

    #[test]
    fn sigv4_put_vector() {
        let storage = test_storage();
        let body = b"Welcome to Amazon S3.";
        let headers = storage.signed_headers(
            "PUT",
            "/prefix/test%24file.txt",
            "",
            Some("application/octet-stream"),
            &s3_hash(body),
            UNIX_EPOCH + Duration::from_secs(1_369_353_600),
        );
        assert_eq!(headers[0].0, "x-amz-date");
        assert_eq!(headers[0].1, "20130524T000000Z");
        assert_eq!(
            headers[1].1,
            "44ce7dd67c959e0d3524ffac1771dfbba87d2b6b4b4e99e42034a8b803f8b072"
        );
        eq_authorization(&headers[2].1);
    }

    fn eq_authorization(actual: &str) {
        let expected = "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=content-type;host;x-amz-content-sha256;x-amz-date, Signature=4052fb63e7aab44ff74e72044e5b37f91f112692423f423c3f09a2e52172d0f6";
        assert_eq!(actual, expected);
    }

    #[test]
    fn signing_with_token_and_query_encoding() {
        let mut storage = test_storage();
        storage.token = Some("session token".into());
        let query = encode_query(&[
            ("list-type", "2"),
            ("prefix", "prefix/a b/"),
            ("continuation-token", "tok en/+"),
        ]);
        assert_eq!(
            query,
            "continuation-token=tok%20en%2F%2B&list-type=2&prefix=prefix%2Fa%20b%2F"
        );
        let headers = storage.signed_headers(
            "GET",
            "/",
            &query,
            None,
            &s3_hash(b""),
            UNIX_EPOCH + Duration::from_secs(1_369_353_600),
        );
        assert!(
            headers
                .iter()
                .any(|(k, v)| *k == "x-amz-security-token" && v == "session token")
        );
        assert!(
            headers[2].1.contains(
                "SignedHeaders=host;x-amz-content-sha256;x-amz-date;x-amz-security-token"
            )
        );
        assert_eq!(s3_escape_path("a b/c~d"), "a%20b/c~d");
        assert_eq!(decode_percent("a%20b"), "a b");
    }

    fn decode_percent(value: &str) -> String {
        percent_decode(value)
    }

    #[test]
    fn validates_s3_configs() {
        let good: XDriveConfig = serde_json::from_value(serde_json::json!({
            "service": "s3",
            "remoteFolder": "xdrive/root",
            "secrets": ["AKIA123", "secret-key"],
            "s3": {"endpoint": "https://s3.example.com", "region": "us-east-1", "bucket": "bucket", "pathStyle": true}
        }))
        .unwrap();
        assert!(validate_s3_config(&good).is_ok());
        let mut bad = good.clone();
        bad.Secrets.truncate(1);
        assert!(validate_s3_config(&bad).is_err());
        let mut bad = good.clone();
        bad.RemoteFolder = "/absolute".into();
        assert!(validate_s3_config(&bad).is_err());
        let mut bad = good.clone();
        bad.S3.as_mut().unwrap().Endpoint = "ftp://x".into();
        assert!(validate_s3_config(&bad).is_err());
        let mut bad = good.clone();
        bad.S3.as_mut().unwrap().Bucket = "a/b".into();
        assert!(validate_s3_config(&bad).is_err());
        assert!(valid_s3_name("a/b"));
        assert!(!valid_s3_name("a//b"));
        assert!(!valid_s3_name("a/../b"));
        assert!(!valid_s3_name("a\\b"));
    }
}
