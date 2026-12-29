//! Storage backends for Fedarisha / S3 Bypass (Local directory + AWS S3 SigV4).

use async_trait::async_trait;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use std::{
    io,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use time::OffsetDateTime;
use xray_common::{Result, XrayError};
use xray_config::FedarishaStorageConfig;

type HmacSha256 = Hmac<Sha256>;

#[async_trait]
pub(super) trait Storage: Send + Sync {
    async fn ensure_dir(&self, path: &str) -> Result<()>;
    async fn upload(&self, path: &str, data: &[u8]) -> Result<()>;
    async fn download(&self, path: &str) -> Result<Option<Vec<u8>>>;
    async fn delete(&self, path: &str) -> Result<()>;
    async fn list_subdirs(&self, prefix: &str) -> Result<Vec<String>>;
}

struct LocalStorage {
    root: PathBuf,
}

impl LocalStorage {
    fn new(dir: &str) -> Result<Self> {
        let root = PathBuf::from(dir);
        std::fs::create_dir_all(&root)?;
        Ok(Self { root })
    }

    fn resolve(&self, rel: &str) -> Result<PathBuf> {
        let mut p = self.root.clone();
        for comp in Path::new(rel).components() {
            match comp {
                std::path::Component::Normal(seg) => p.push(seg),
                std::path::Component::CurDir => {}
                _ => {
                    return Err(XrayError::Protocol(format!(
                        "Fedarisha: illegal path component in {rel}"
                    )));
                }
            }
        }
        Ok(p)
    }
}

#[async_trait]
impl Storage for LocalStorage {
    async fn ensure_dir(&self, path: &str) -> Result<()> {
        let full = self.resolve(path)?;
        tokio::fs::create_dir_all(full).await?;
        Ok(())
    }

    async fn upload(&self, path: &str, data: &[u8]) -> Result<()> {
        let full = self.resolve(path)?;
        if let Some(parent) = full.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        let tmp = full.with_extension(format!("tmp.{}", rand::random::<u32>()));
        tokio::fs::write(&tmp, data).await?;
        tokio::fs::rename(&tmp, &full).await?;
        Ok(())
    }

    async fn download(&self, path: &str) -> Result<Option<Vec<u8>>> {
        let full = self.resolve(path)?;
        match tokio::fs::read(full).await {
            Ok(bytes) => Ok(Some(bytes)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    async fn delete(&self, path: &str) -> Result<()> {
        let full = self.resolve(path)?;
        match tokio::fs::remove_file(&full).await {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(_) => {
                let _ = tokio::fs::remove_dir_all(&full).await;
                Ok(())
            }
        }
    }

    async fn list_subdirs(&self, prefix: &str) -> Result<Vec<String>> {
        let full = self.resolve(prefix)?;
        let mut out = Vec::new();
        let mut rd = match tokio::fs::read_dir(full).await {
            Ok(rd) => rd,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(out),
            Err(e) => return Err(e.into()),
        };
        while let Some(entry) = rd.next_entry().await? {
            if entry.file_type().await.is_ok_and(|t| t.is_dir())
                && let Some(name) = entry.file_name().to_str()
            {
                out.push(format!("{}/{name}", prefix.trim_end_matches('/')));
            }
        }
        Ok(out)
    }
}

struct S3Storage {
    client: reqwest::Client,
    endpoint_base: String,
    host: String,
    bucket: String,
    region: String,
    prefix: String,
    access_key: String,
    secret_key: String,
}

impl S3Storage {
    fn new(cfg: &FedarishaStorageConfig) -> Result<Self> {
        let region = if cfg.Region.trim().is_empty() {
            "us-east-1".to_owned()
        } else {
            cfg.Region.trim().to_owned()
        };
        let endpoint = if cfg.Endpoint.trim().is_empty() {
            format!("https://s3.{region}.amazonaws.com")
        } else {
            let ep = cfg.Endpoint.trim().trim_end_matches('/');
            if ep.starts_with("http://") || ep.starts_with("https://") {
                ep.to_owned()
            } else {
                format!("https://{ep}")
            }
        };
        let parsed = url::Url::parse(&endpoint)
            .map_err(|e| XrayError::Config(format!("invalid Fedarisha S3 endpoint: {e}")))?;
        let host = match parsed.port() {
            Some(p) => format!("{}:{p}", parsed.host_str().unwrap_or_default()),
            None => parsed.host_str().unwrap_or_default().to_owned(),
        };
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|e| XrayError::Config(format!("Fedarisha HTTP client init failed: {e}")))?;
        Ok(Self {
            client,
            endpoint_base: endpoint,
            host,
            bucket: cfg.Bucket.trim().to_owned(),
            region,
            prefix: cfg.Prefix.trim().trim_matches('/').to_owned(),
            access_key: cfg.AccessKey.trim().to_owned(),
            secret_key: cfg.SecretKey.trim().to_owned(),
        })
    }

    fn full_key(&self, rel: &str) -> String {
        let clean = rel.trim_start_matches('/');
        if self.prefix.is_empty() {
            clean.to_owned()
        } else if clean.is_empty() {
            self.prefix.clone()
        } else {
            format!("{}/{clean}", self.prefix)
        }
    }

    fn strip_prefix(&self, key: &str) -> String {
        if self.prefix.is_empty() {
            key.trim_start_matches('/').to_owned()
        } else {
            key.trim_start_matches('/')
                .strip_prefix(&format!("{}/", self.prefix))
                .unwrap_or(key)
                .to_owned()
        }
    }

    fn sign_request(
        &self,
        method: &str,
        canonical_uri: &str,
        canonical_query: &str,
        payload: &[u8],
    ) -> (String, String, String) {
        let now = OffsetDateTime::now_utc();
        let amz_date = format!(
            "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
            now.year(),
            now.month() as u8,
            now.day(),
            now.hour(),
            now.minute(),
            now.second()
        );
        let date_stamp = &amz_date[..8];
        let payload_hash = hex::encode(Sha256::digest(payload));
        let canonical_headers = format!(
            "host:{}\nx-amz-content-sha256:{}\nx-amz-date:{}\n",
            self.host, payload_hash, amz_date
        );
        let signed_headers = "host;x-amz-content-sha256;x-amz-date";
        let canonical_request = format!(
            "{method}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
        );
        let scope = format!("{date_stamp}/{}/s3/aws4_request", self.region);
        let string_to_sign = format!(
            "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
            hex::encode(Sha256::digest(canonical_request.as_bytes()))
        );
        let hmac = |key: &[u8], data: &[u8]| -> Vec<u8> {
            let mut m = <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC key");
            m.update(data);
            m.finalize().into_bytes().to_vec()
        };
        let k_date = hmac(
            format!("AWS4{}", self.secret_key).as_bytes(),
            date_stamp.as_bytes(),
        );
        let k_region = hmac(&k_date, self.region.as_bytes());
        let k_service = hmac(&k_region, b"s3");
        let k_signing = hmac(&k_service, b"aws4_request");
        let signature = hex::encode(hmac(&k_signing, string_to_sign.as_bytes()));
        let auth = format!(
            "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={signature}",
            self.access_key
        );
        (amz_date, payload_hash, auth)
    }

    fn encode_uri_segment(s: &str) -> String {
        let mut out = String::with_capacity(s.len());
        for b in s.bytes() {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b'/') {
                out.push(b as char);
            } else {
                out.push_str(&format!("%{b:02X}"));
            }
        }
        out
    }

    fn encode_query_val(s: &str) -> String {
        let mut out = String::with_capacity(s.len());
        for b in s.bytes() {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
                out.push(b as char);
            } else {
                out.push_str(&format!("%{b:02X}"));
            }
        }
        out
    }
}

#[async_trait]
impl Storage for S3Storage {
    async fn ensure_dir(&self, _path: &str) -> Result<()> {
        Ok(())
    }

    async fn upload(&self, path: &str, data: &[u8]) -> Result<()> {
        let key = self.full_key(path);
        let uri = format!("/{}/{}", self.bucket, Self::encode_uri_segment(&key));
        let (date, hash, auth) = self.sign_request("PUT", &uri, "", data);
        let url = format!("{}{uri}", self.endpoint_base);
        let resp = self
            .client
            .put(url)
            .header("Host", &self.host)
            .header("x-amz-date", date)
            .header("x-amz-content-sha256", hash)
            .header("Authorization", auth)
            .body(data.to_vec())
            .send()
            .await
            .map_err(|e| XrayError::Protocol(format!("Fedarisha S3 PUT error: {e}")))?;
        if !resp.status().is_success() {
            return Err(XrayError::Protocol(format!(
                "Fedarisha S3 PUT {key} failed: HTTP {}",
                resp.status()
            )));
        }
        Ok(())
    }

    async fn download(&self, path: &str) -> Result<Option<Vec<u8>>> {
        let key = self.full_key(path);
        let uri = format!("/{}/{}", self.bucket, Self::encode_uri_segment(&key));
        let (date, hash, auth) = self.sign_request("GET", &uri, "", &[]);
        let url = format!("{}{uri}", self.endpoint_base);
        let resp = self
            .client
            .get(url)
            .header("Host", &self.host)
            .header("x-amz-date", date)
            .header("x-amz-content-sha256", hash)
            .header("Authorization", auth)
            .send()
            .await
            .map_err(|e| XrayError::Protocol(format!("Fedarisha S3 GET error: {e}")))?;
        if resp.status().as_u16() == 404 {
            return Ok(None);
        }
        if !resp.status().is_success() {
            return Err(XrayError::Protocol(format!(
                "Fedarisha S3 GET {key} failed: HTTP {}",
                resp.status()
            )));
        }
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| XrayError::Protocol(format!("Fedarisha S3 body error: {e}")))?;
        Ok(Some(bytes.to_vec()))
    }

    async fn delete(&self, path: &str) -> Result<()> {
        let key = self.full_key(path);
        let uri = format!("/{}/{}", self.bucket, Self::encode_uri_segment(&key));
        let (date, hash, auth) = self.sign_request("DELETE", &uri, "", &[]);
        let url = format!("{}{uri}", self.endpoint_base);
        let _ = self
            .client
            .delete(url)
            .header("Host", &self.host)
            .header("x-amz-date", date)
            .header("x-amz-content-sha256", hash)
            .header("Authorization", auth)
            .send()
            .await;
        Ok(())
    }

    async fn list_subdirs(&self, prefix: &str) -> Result<Vec<String>> {
        let full_prefix = format!("{}/", self.full_key(prefix).trim_end_matches('/'));
        let uri = format!("/{}", self.bucket);
        let query = format!(
            "delimiter=%2F&list-type=2&prefix={}",
            Self::encode_query_val(&full_prefix)
        );
        let (date, hash, auth) = self.sign_request("GET", &uri, &query, &[]);
        let url = format!("{}{uri}?{query}", self.endpoint_base);
        let resp = self
            .client
            .get(url)
            .header("Host", &self.host)
            .header("x-amz-date", date)
            .header("x-amz-content-sha256", hash)
            .header("Authorization", auth)
            .send()
            .await
            .map_err(|e| XrayError::Protocol(format!("Fedarisha S3 LIST error: {e}")))?;
        if !resp.status().is_success() {
            return Err(XrayError::Protocol(format!(
                "Fedarisha S3 LIST failed: HTTP {}",
                resp.status()
            )));
        }
        let body = resp
            .text()
            .await
            .map_err(|e| XrayError::Protocol(format!("Fedarisha S3 LIST body: {e}")))?;
        let mut dirs = Vec::new();
        let mut rest = body.as_str();
        while let Some(start) = rest.find("<CommonPrefixes>") {
            rest = &rest[start + 16..];
            if let Some(p_start) = rest.find("<Prefix>")
                && let Some(p_end) = rest[p_start + 8..].find("</Prefix>")
            {
                let raw = &rest[p_start + 8..p_start + 8 + p_end];
                let rel = self.strip_prefix(raw).trim_end_matches('/').to_owned();
                if !rel.is_empty() {
                    dirs.push(rel);
                }
            }
        }
        Ok(dirs)
    }
}

pub(super) fn build_storage(cfg: &FedarishaStorageConfig) -> Result<Arc<dyn Storage>> {
    let kind = if !cfg.Type.is_empty() {
        cfg.Type.trim().to_ascii_lowercase()
    } else if !cfg.Bucket.is_empty() {
        "s3".into()
    } else if !cfg.LocalDir.is_empty() {
        "local".into()
    } else {
        String::new()
    };
    match kind.as_str() {
        "local" => Ok(Arc::new(LocalStorage::new(&cfg.LocalDir)?)),
        "s3" => Ok(Arc::new(S3Storage::new(cfg)?)),
        other => Err(XrayError::Config(format!(
            "unsupported Fedarisha storage type: {other}"
        ))),
    }
}

// ---------------------------------------------------------------------------
// Crypto & chunk framing (matching Fedarisha/Xray-core-fedarisha)
// ---------------------------------------------------------------------------
