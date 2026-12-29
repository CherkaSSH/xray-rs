//! Spec-recreated independent simulated network backends for end-to-end verification:
//!
//! - [`MockS3Server`]: AWS S3 REST API + full AWS Signature Version 4 (`AWS4-HMAC-SHA256`)
//!   cryptographic verification (`PUT`, `GET`, `HEAD`, `DELETE`, `ListObjectsV2` with `delimiter`).
//! - [`MockDnsForwarder`]: Recursive RFC 1035 DNS forwarder over UDP, DoT (RFC 7858), and
//!   DoH (RFC 8484 POST/GET) that validates wire queries via `hickory-proto`.
//! - [`MockStunTurnRelay`]: RFC 5389 STUN Binding + RFC 5766 TURN ChannelData + RFC 3550 RTP
//!   + RFC 6347 DTLS 1.2 wire-validating relay (UDP and TCP) with optional packet loss/reordering.
//! - [`BoringTunPeer`]: Independent `boringtun` Noise_IKpsk2_25519 + `smoltcp` userspace IP/TCP/UDP
//!   peer with pluggable outer packet hooks (for WireGuard, AmneziaWG 1.0–3.1, and WG obfuscators).
//! - TLS / QUIC independent test helpers (`sim_rustls_client`, `sim_rustls_server`, `sim_quic_client`,
//!   `sim_quic_server`).

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, VecDeque},
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use boringtun::noise::{Tunn, TunnResult};
use bytes::Bytes;
use hickory_proto::{
    op::Message,
    serialize::binary::{BinDecodable, BinEncodable},
};
use hmac::{Hmac, Mac};
use http::{Method, Request, Response, StatusCode, header::CONTENT_TYPE};
use http_body_util::{BodyExt, Full};
use hyper::{body::Incoming, server::conn::http1, service::service_fn};
use hyper_util::rt::TokioIo;
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use rustls::{
    ClientConfig, DigitallySignedStruct, ServerConfig, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime},
};
use sha2::{Digest, Sha256};
use smoltcp::{
    iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet},
    phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken},
    socket::{tcp, udp},
    time::Instant as SmolInstant,
    wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint, IpListenEndpoint, Ipv4Address},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::mpsc,
    task::JoinHandle,
};
use tokio_rustls::TlsAcceptor;
use x25519_dalek::{PublicKey, StaticSecret};

use crate::{config_builders::LocalCert, mock_servers::XOR_KEY};

type HmacSha256 = Hmac<Sha256>;

// ---------------------------------------------------------------------------
// Independent TLS / QUIC helpers
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct SimNoCertVerify;

impl ServerCertVerifier for SimNoCertVerify {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ED25519,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::RSA_PKCS1_SHA256,
        ]
    }
}

#[allow(deprecated)]
pub fn sim_ring_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

pub fn sim_rustls_client(alpn: &[&[u8]]) -> Result<Arc<ClientConfig>> {
    let mut cfg = ClientConfig::builder_with_provider(sim_ring_provider())
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(SimNoCertVerify))
        .with_no_client_auth();
    cfg.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
    Ok(Arc::new(cfg))
}

pub fn sim_rustls_server(cert: &LocalCert, alpn: &[&[u8]]) -> Result<Arc<ServerConfig>> {
    let mut cfg = ServerConfig::builder_with_provider(sim_ring_provider())
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(cert.der().to_owned())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_der())),
        )?;
    cfg.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
    Ok(Arc::new(cfg))
}

pub fn sim_quic_client(alpn: &[&[u8]]) -> Result<quinn::ClientConfig> {
    let tls = sim_rustls_client(alpn)?;
    let quic_tls = QuicClientConfig::try_from(tls)?;
    let mut cfg = quinn::ClientConfig::new(Arc::new(quic_tls));
    let mut transport = quinn::TransportConfig::default();
    transport.max_idle_timeout(Some(Duration::from_secs(15).try_into()?));
    transport.datagram_receive_buffer_size(Some(65536));
    transport.datagram_send_buffer_size(65536);
    cfg.transport_config(Arc::new(transport));
    Ok(cfg)
}

pub fn sim_quic_server(cert: &LocalCert, alpn: &[&[u8]]) -> Result<quinn::ServerConfig> {
    let tls = sim_rustls_server(cert, alpn)?;
    let quic_tls = QuicServerConfig::try_from(tls)?;
    let mut cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_tls));
    let mut transport = quinn::TransportConfig::default();
    transport.max_idle_timeout(Some(Duration::from_secs(15).try_into()?));
    transport.datagram_receive_buffer_size(Some(65536));
    transport.datagram_send_buffer_size(65536);
    cfg.transport_config(Arc::new(transport));
    Ok(cfg)
}

// ---------------------------------------------------------------------------
// 1. Simulated AWS S3 HTTP Server with Full SigV4 Verification
// ---------------------------------------------------------------------------

#[derive(Default)]
struct S3State {
    objects: RwLock<BTreeMap<String, Vec<u8>>>,
    verified_requests: AtomicUsize,
    rejected_requests: AtomicUsize,
}

/// Independent in-memory AWS S3 server enforcing AWS Signature Version 4 (`AWS4-HMAC-SHA256`).
pub struct MockS3Server {
    addr: SocketAddr,
    state: Arc<S3State>,
    task: JoinHandle<()>,
}

impl Drop for MockS3Server {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl MockS3Server {
    pub async fn start(access_key: &str, secret_key: &str, region: &str) -> Result<Self> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let addr = listener.local_addr()?;
        let state = Arc::new(S3State::default());
        let st = Arc::clone(&state);
        let ak = access_key.to_owned();
        let sk = secret_key.to_owned();
        let reg = region.to_owned();

        let task = tokio::spawn(async move {
            loop {
                let Ok((socket, _)) = listener.accept().await else {
                    break;
                };
                let st = Arc::clone(&st);
                let ak = ak.clone();
                let sk = sk.clone();
                let reg = reg.clone();
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let st = Arc::clone(&st);
                        let ak = ak.clone();
                        let sk = sk.clone();
                        let reg = reg.clone();
                        async move {
                            let (parts, body) = req.into_parts();
                            let bytes = body.collect().await?.to_bytes();
                            let resp = handle_s3_request(&st, &ak, &sk, &reg, &parts, &bytes);
                            Ok::<_, hyper::Error>(resp.map(Full::new))
                        }
                    });
                    let _ = http1::Builder::new()
                        .serve_connection(TokioIo::new(socket), svc)
                        .await;
                });
            }
        });

        Ok(Self { addr, state, task })
    }

    pub fn endpoint(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub fn verified_requests(&self) -> usize {
        self.state.verified_requests.load(Ordering::Relaxed)
    }

    pub fn rejected_requests(&self) -> usize {
        self.state.rejected_requests.load(Ordering::Relaxed)
    }

    pub fn list_keys(&self) -> Vec<String> {
        self.state
            .objects
            .read()
            .expect("s3 lock")
            .keys()
            .cloned()
            .collect()
    }
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key).expect("hmac key");
    mac.update(msg);
    mac.finalize().into_bytes().into()
}

fn verify_aws_sigv4(
    access_key: &str,
    secret_key: &str,
    expected_region: &str,
    parts: &http::request::Parts,
    body: &[u8],
) -> Result<(), &'static str> {
    let auth = parts
        .headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .ok_or("missing authorization header")?;
    let rest = auth
        .strip_prefix("AWS4-HMAC-SHA256 ")
        .ok_or("unsupported auth scheme")?;

    let mut credential = None;
    let mut signed_headers = None;
    let mut signature = None;
    for part in rest.split(',') {
        let part = part.trim();
        if let Some(v) = part.strip_prefix("Credential=") {
            credential = Some(v);
        } else if let Some(v) = part.strip_prefix("SignedHeaders=") {
            signed_headers = Some(v);
        } else if let Some(v) = part.strip_prefix("Signature=") {
            signature = Some(v);
        }
    }
    let credential = credential.ok_or("missing Credential")?;
    let signed_headers = signed_headers.ok_or("missing SignedHeaders")?;
    let signature = signature.ok_or("missing Signature")?;

    let cred_parts: Vec<&str> = credential.split('/').collect();
    if cred_parts.len() != 5 || cred_parts[0] != access_key || cred_parts[3] != "s3" || cred_parts[4] != "aws4_request" {
        return Err("invalid Credential scope");
    }
    let date_stamp = cred_parts[1];
    let region = cred_parts[2];
    if region != expected_region {
        return Err("wrong signing region");
    }

    let amz_date = parts
        .headers
        .get("x-amz-date")
        .and_then(|v| v.to_str().ok())
        .ok_or("missing x-amz-date")?;
    if !amz_date.starts_with(date_stamp) {
        return Err("x-amz-date mismatch");
    }

    let payload_hash_header = parts
        .headers
        .get("x-amz-content-sha256")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("UNSIGNED-PAYLOAD");
    let computed_body_hash = hex::encode(Sha256::digest(body));
    if payload_hash_header != "UNSIGNED-PAYLOAD" && payload_hash_header != computed_body_hash {
        return Err("x-amz-content-sha256 mismatch");
    }

    // Reconstruct canonical query sorted by key name (per AWS SigV4 spec).
    let raw_query = parts.uri.query().unwrap_or("");
    let canonical_query = if raw_query.is_empty() {
        String::new()
    } else {
        let mut pairs: Vec<(&str, &str)> = raw_query
            .split('&')
            .filter(|s| !s.is_empty())
            .map(|p| p.split_once('=').unwrap_or((p, "")))
            .collect();
        pairs.sort();
        pairs
            .into_iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join("&")
    };

    let mut canonical_headers = String::new();
    for hdr_name in signed_headers.split(';') {
        let vals: Vec<String> = parts
            .headers
            .get_all(hdr_name)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .map(|s| s.trim().to_owned())
            .collect();
        if vals.is_empty() {
            return Err("signed header absent");
        }
        canonical_headers.push_str(hdr_name);
        canonical_headers.push(':');
        canonical_headers.push_str(&vals.join(","));
        canonical_headers.push('\n');
    }

    let canonical_uri = parts.uri.path();
    let canonical_request = format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        parts.method.as_str(),
        canonical_uri,
        canonical_query,
        canonical_headers,
        signed_headers,
        payload_hash_header
    );

    let scope = format!("{date_stamp}/{region}/s3/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        hex::encode(Sha256::digest(canonical_request.as_bytes()))
    );

    let k_date = hmac_sha256(format!("AWS4{secret_key}").as_bytes(), date_stamp.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, b"s3");
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let expected_sig = hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes()));

    if expected_sig != signature {
        return Err("SignatureDoesNotMatch");
    }
    Ok(())
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len()
            && let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(val) = u8::from_str_radix(hex_str, 16)
        {
            out.push(val);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn handle_s3_request(
    state: &S3State,
    access_key: &str,
    secret_key: &str,
    region: &str,
    parts: &http::request::Parts,
    body: &[u8],
) -> Response<Bytes> {
    if let Err(reason) = verify_aws_sigv4(access_key, secret_key, region, parts, body) {
        state.rejected_requests.fetch_add(1, Ordering::Relaxed);
        let xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><Error><Code>SignatureDoesNotMatch</Code><Message>{reason}</Message></Error>"
        );
        return Response::builder()
            .status(StatusCode::FORBIDDEN)
            .header(CONTENT_TYPE, "application/xml")
            .body(Bytes::from(xml))
            .expect("response");
    }
    state.verified_requests.fetch_add(1, Ordering::Relaxed);

    let decoded_path = percent_decode(parts.uri.path());
    let trimmed = decoded_path.trim_start_matches('/');
    let (bucket, key) = match trimmed.split_once('/') {
        Some((b, k)) => (b, k),
        None => (trimmed, ""),
    };

    // Parse query parameters
    let mut qparams: HashMap<String, String> = HashMap::new();
    if let Some(q) = parts.uri.query() {
        for pair in q.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                qparams.insert(percent_decode(k), percent_decode(v));
            }
        }
    }

    match (&parts.method, key.is_empty()) {
        (&Method::GET, true) => {
            // ListObjectsV2 / ListObjects
            let prefix = qparams.get("prefix").cloned().unwrap_or_default();
            let delimiter = qparams.get("delimiter").cloned().unwrap_or_default();
            let objs = state.objects.read().expect("s3 lock");
            let bucket_prefix = format!("{bucket}/");
            let mut contents = Vec::new();
            let mut common_prefixes = BTreeSet::new();
            for (full_key, val) in objs.iter() {
                let Some(rel) = full_key.strip_prefix(&bucket_prefix) else {
                    continue;
                };
                if !rel.starts_with(&prefix) {
                    continue;
                }
                let after = &rel[prefix.len()..];
                if !delimiter.is_empty()
                    && let Some(pos) = after.find(&delimiter)
                {
                    let cp = format!("{prefix}{}{delimiter}", &after[..pos]);
                    common_prefixes.insert(cp);
                    continue;
                }
                contents.push((rel.to_owned(), val.len()));
            }
            let mut xml = String::from(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">",
            );
            xml.push_str(&format!("<Name>{}</Name>", xml_escape(bucket)));
            xml.push_str(&format!("<Prefix>{}</Prefix>", xml_escape(&prefix)));
            xml.push_str("<IsTruncated>false</IsTruncated>");
            for (k, sz) in contents {
                xml.push_str(&format!(
                    "<Contents><Key>{}</Key><Size>{sz}</Size><ETag>\"0\"</ETag></Contents>",
                    xml_escape(&k)
                ));
            }
            for cp in common_prefixes {
                xml.push_str(&format!(
                    "<CommonPrefixes><Prefix>{}</Prefix></CommonPrefixes>",
                    xml_escape(&cp)
                ));
            }
            xml.push_str("</ListBucketResult>");
            Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "application/xml")
                .body(Bytes::from(xml))
                .expect("response")
        }
        (&Method::PUT, false) => {
            let full_key = format!("{bucket}/{key}");
            let etag = hex::encode(md5::Md5::digest(body));
            state
                .objects
                .write()
                .expect("s3 lock")
                .insert(full_key, body.to_vec());
            Response::builder()
                .status(StatusCode::OK)
                .header("ETag", format!("\"{etag}\""))
                .body(Bytes::new())
                .expect("response")
        }
        (&Method::GET, false) => {
            let full_key = format!("{bucket}/{key}");
            if let Some(data) = state.objects.read().expect("s3 lock").get(&full_key).cloned() {
                Response::builder()
                    .status(StatusCode::OK)
                    .header(CONTENT_TYPE, "application/octet-stream")
                    .header("Content-Length", data.len().to_string())
                    .body(Bytes::from(data))
                    .expect("response")
            } else {
                Response::builder()
                    .status(StatusCode::NOT_FOUND)
                    .header(CONTENT_TYPE, "application/xml")
                    .body(Bytes::from_static(
                        b"<?xml version=\"1.0\"?><Error><Code>NoSuchKey</Code></Error>",
                    ))
                    .expect("response")
            }
        }
        (&Method::HEAD, false) => {
            let full_key = format!("{bucket}/{key}");
            if let Some(data) = state.objects.read().expect("s3 lock").get(&full_key) {
                Response::builder()
                    .status(StatusCode::OK)
                    .header("Content-Length", data.len().to_string())
                    .body(Bytes::new())
                    .expect("response")
            } else {
                Response::builder()
                    .status(StatusCode::NOT_FOUND)
                    .body(Bytes::new())
                    .expect("response")
            }
        }
        (&Method::DELETE, false) => {
            let full_key = format!("{bucket}/{key}");
            state.objects.write().expect("s3 lock").remove(&full_key);
            Response::builder()
                .status(StatusCode::NO_CONTENT)
                .body(Bytes::new())
                .expect("response")
        }
        (&Method::POST, true) if qparams.contains_key("delete") => {
            // S3 DeleteObjects batch XML
            let body_str = String::from_utf8_lossy(body);
            let mut objs = state.objects.write().expect("s3 lock");
            let mut rest = body_str.as_ref();
            while let Some(s) = rest.find("<Key>") {
                rest = &rest[s + 5..];
                if let Some(e) = rest.find("</Key>") {
                    let k = &rest[..e];
                    objs.remove(&format!("{bucket}/{k}"));
                    rest = &rest[e + 6..];
                }
            }
            Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "application/xml")
                .body(Bytes::from_static(b"<DeleteResult></DeleteResult>"))
                .expect("response")
        }
        _ => Response::builder()
            .status(StatusCode::METHOD_NOT_ALLOWED)
            .body(Bytes::new())
            .expect("response"),
    }
}

// ---------------------------------------------------------------------------
// 2. Simulated Recursive DNS Forwarder (UDP, DoT RFC 7858, DoH RFC 8484)
// ---------------------------------------------------------------------------

/// Independent RFC 1035 recursive DNS forwarder listening on UDP, DoT (TLS), and DoH (HTTPS).
/// Parses and validates every wire DNS packet via `hickory-proto` before forwarding upstream.
pub struct MockDnsForwarder {
    udp_addr: SocketAddr,
    dot_addr: SocketAddr,
    doh_addr: SocketAddr,
    udp_queries: Arc<AtomicUsize>,
    dot_queries: Arc<AtomicUsize>,
    doh_queries: Arc<AtomicUsize>,
    blackhole: Arc<AtomicBool>,
    tasks: Vec<JoinHandle<()>>,
}

impl Drop for MockDnsForwarder {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
    }
}

impl MockDnsForwarder {
    pub async fn start(upstream: SocketAddr, cert: &LocalCert) -> Result<Self> {
        let udp_sock = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?);
        let udp_addr = udp_sock.local_addr()?;
        let dot_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let dot_addr = dot_listener.local_addr()?;
        let doh_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let doh_addr = doh_listener.local_addr()?;

        let udp_queries = Arc::new(AtomicUsize::new(0));
        let dot_queries = Arc::new(AtomicUsize::new(0));
        let doh_queries = Arc::new(AtomicUsize::new(0));
        let blackhole = Arc::new(AtomicBool::new(false));
        let dot_acceptor = TlsAcceptor::from(sim_rustls_server(cert, &[b"dot"])?);
        let doh_acceptor = TlsAcceptor::from(sim_rustls_server(cert, &[b"http/1.1"])?);

        let mut tasks = Vec::new();

        // UDP forwarder
        {
            let sock = Arc::clone(&udp_sock);
            let cnt = Arc::clone(&udp_queries);
            let bh = Arc::clone(&blackhole);
            tasks.push(tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                loop {
                    let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                        break;
                    };
                    let raw = buf[..n].to_vec();
                    let sock2 = Arc::clone(&sock);
                    let cnt2 = Arc::clone(&cnt);
                    let bh2 = Arc::clone(&bh);
                    tokio::spawn(async move {
                        if bh2.load(Ordering::Relaxed) {
                            return;
                        }
                        if validate_dns_wire(&raw).is_err() {
                            return;
                        }
                        cnt2.fetch_add(1, Ordering::Relaxed);
                        if let Ok(resp) = forward_dns_udp(upstream, &raw).await {
                            let _ = sock2.send_to(&resp, peer).await;
                        }
                    });
                }
            }));
        }

        // DoT (RFC 7858) forwarder: TLS + 2-byte big-endian length prefix
        {
            let acceptor = dot_acceptor;
            let cnt = Arc::clone(&dot_queries);
            let bh = Arc::clone(&blackhole);
            tasks.push(tokio::spawn(async move {
                loop {
                    let Ok((stream, _)) = dot_listener.accept().await else {
                        break;
                    };
                    let acceptor = acceptor.clone();
                    let cnt = Arc::clone(&cnt);
                    let bh = Arc::clone(&bh);
                    tokio::spawn(async move {
                        let Ok(mut tls) = acceptor.accept(stream).await else {
                            return;
                        };
                        loop {
                            let mut len_buf = [0u8; 2];
                            if tls.read_exact(&mut len_buf).await.is_err() {
                                break;
                            }
                            let len = u16::from_be_bytes(len_buf) as usize;
                            let mut raw = vec![0u8; len];
                            if tls.read_exact(&mut raw).await.is_err() {
                                break;
                            }
                            if bh.load(Ordering::Relaxed) {
                                continue;
                            }
                            if validate_dns_wire(&raw).is_err() {
                                break;
                            }
                            cnt.fetch_add(1, Ordering::Relaxed);
                            if let Ok(resp) = forward_dns_udp(upstream, &raw).await {
                                let _ = tls.write_all(&(resp.len() as u16).to_be_bytes()).await;
                                let _ = tls.write_all(&resp).await;
                                let _ = tls.flush().await;
                            }
                        }
                    });
                }
            }));
        }

        // DoH (RFC 8484) forwarder: HTTPS POST /dns-query (application/dns-message) & GET ?dns=
        {
            let acceptor = doh_acceptor;
            let cnt = Arc::clone(&doh_queries);
            let bh = Arc::clone(&blackhole);
            tasks.push(tokio::spawn(async move {
                loop {
                    let Ok((stream, _)) = doh_listener.accept().await else {
                        break;
                    };
                    let acceptor = acceptor.clone();
                    let cnt = Arc::clone(&cnt);
                    let bh = Arc::clone(&bh);
                    tokio::spawn(async move {
                        let Ok(tls) = acceptor.accept(stream).await else {
                            return;
                        };
                        let svc = service_fn(move |req: Request<Incoming>| {
                            let cnt = Arc::clone(&cnt);
                            let bh = Arc::clone(&bh);
                            async move {
                                let (parts, body) = req.into_parts();
                                let raw = if parts.method == Method::POST {
                                    body.collect().await?.to_bytes().to_vec()
                                } else if let Some(q) = parts.uri.query() {
                                    let dns_val = q
                                        .split('&')
                                        .find_map(|p| p.strip_prefix("dns="))
                                        .unwrap_or("");
                                    URL_SAFE_NO_PAD.decode(dns_val).unwrap_or_default()
                                } else {
                                    Vec::new()
                                };
                                if bh.load(Ordering::Relaxed) || validate_dns_wire(&raw).is_err() {
                                    return Ok::<_, hyper::Error>(
                                        Response::builder()
                                            .status(StatusCode::BAD_REQUEST)
                                            .body(Full::new(Bytes::new()))
                                            .expect("resp"),
                                    );
                                }
                                cnt.fetch_add(1, Ordering::Relaxed);
                                match forward_dns_udp(upstream, &raw).await {
                                    Ok(resp) => Ok(Response::builder()
                                        .status(StatusCode::OK)
                                        .header(CONTENT_TYPE, "application/dns-message")
                                        .body(Full::new(Bytes::from(resp)))
                                        .expect("resp")),
                                    Err(_) => Ok(Response::builder()
                                        .status(StatusCode::BAD_GATEWAY)
                                        .body(Full::new(Bytes::new()))
                                        .expect("resp")),
                                }
                            }
                        });
                        let _ = http1::Builder::new()
                            .serve_connection(TokioIo::new(tls), svc)
                            .await;
                    });
                }
            }));
        }

        Ok(Self {
            udp_addr,
            dot_addr,
            doh_addr,
            udp_queries,
            dot_queries,
            doh_queries,
            blackhole,
            tasks,
        })
    }

    pub fn udp_addr(&self) -> SocketAddr {
        self.udp_addr
    }

    pub fn dot_url(&self) -> String {
        format!("tls://{}", self.dot_addr)
    }

    pub fn doh_url(&self) -> String {
        format!("https://{}/dns-query", self.doh_addr)
    }

    pub fn set_blackhole(&self, enabled: bool) {
        self.blackhole.store(enabled, Ordering::Relaxed);
    }

    pub fn udp_count(&self) -> usize {
        self.udp_queries.load(Ordering::Relaxed)
    }

    pub fn dot_count(&self) -> usize {
        self.dot_queries.load(Ordering::Relaxed)
    }

    pub fn doh_count(&self) -> usize {
        self.doh_queries.load(Ordering::Relaxed)
    }
}

fn validate_dns_wire(raw: &[u8]) -> Result<()> {
    let msg = Message::from_bytes(raw).context("invalid RFC 1035 DNS packet")?;
    ensure!(!msg.queries().is_empty(), "DNS query has zero questions");
    let qname = msg.queries()[0].name().to_ascii();
    ensure!(qname.len() <= 255, "DNS QNAME exceeds 255 bytes");
    for label in qname.trim_end_matches('.').split('.') {
        ensure!(label.len() <= 63, "DNS label exceeds 63 bytes");
    }
    Ok(())
}

async fn forward_dns_udp(upstream: SocketAddr, query: &[u8]) -> Result<Vec<u8>> {
    let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    sock.send_to(query, upstream).await?;
    let mut buf = vec![0u8; 4096];
    let (n, _) = tokio::time::timeout(Duration::from_secs(3), sock.recv_from(&mut buf)).await??;
    // Validate upstream response is valid RFC 1035 too.
    let resp = Message::from_bytes(&buf[..n])?;
    Ok(resp.to_bytes()?)
}

// ---------------------------------------------------------------------------
// 3. Simulated STUN / TURN / RTP / DTLS Wire-Validating Relay
// ---------------------------------------------------------------------------

#[derive(Default)]
pub struct StunTurnStats {
    pub stun_bindings_answered: AtomicUsize,
    pub turn_channel_packets: AtomicUsize,
    pub rtp_packets: AtomicUsize,
    pub dtls_packets: AtomicUsize,
    pub unknown_packets: AtomicUsize,
    pub dropped_packets: AtomicUsize,
    pub reordered_packets: AtomicUsize,
}

/// Independent STUN (RFC 5389) + TURN ChannelData (RFC 5766) + RTP (RFC 3550) + DTLS 1.2 (RFC 6347)
/// relay that validates outer packet headers and optionally simulates packet loss & reordering.
pub struct MockStunTurnRelay {
    udp_addr: SocketAddr,
    tcp_addr: SocketAddr,
    stats: Arc<StunTurnStats>,
    tasks: Vec<JoinHandle<()>>,
}

impl Drop for MockStunTurnRelay {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
    }
}

impl MockStunTurnRelay {
    pub async fn start(
        upstream_udp: Option<SocketAddr>,
        upstream_tcp: Option<SocketAddr>,
        drop_every_n: usize,
        reorder_every_n: usize,
    ) -> Result<Self> {
        let udp_sock = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?);
        let udp_addr = udp_sock.local_addr()?;
        let tcp_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let tcp_addr = tcp_listener.local_addr()?;
        let stats = Arc::new(StunTurnStats::default());
        let mut tasks = Vec::new();

        // UDP relay
        if let Some(target) = upstream_udp {
            let sock = Arc::clone(&udp_sock);
            let st = Arc::clone(&stats);
            tasks.push(tokio::spawn(async move {
                let up = match UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await {
                    Ok(s) => Arc::new(s),
                    Err(_) => return,
                };
                let client_peer: Arc<Mutex<Option<SocketAddr>>> = Arc::new(Mutex::new(None));

                // Upstream -> Client pump
                let sock_d = Arc::clone(&sock);
                let up_d = Arc::clone(&up);
                let peer_d = Arc::clone(&client_peer);
                let st_d = Arc::clone(&st);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 65536];
                    while let Ok((n, _)) = up_d.recv_from(&mut buf).await {
                        let pkt = &buf[..n];
                        classify_outer_packet(pkt, &st_d);
                        let maybe_peer = *peer_d.lock().expect("peer");
                        if let Some(peer) = maybe_peer {
                            let _ = sock_d.send_to(pkt, peer).await;
                        }
                    }
                });

                // Client -> Upstream pump with STUN Binding reply + optional drop/reorder
                let mut buf = vec![0u8; 65536];
                let mut pkt_idx = 0usize;
                let mut held: Option<Vec<u8>> = None;
                while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
                    *client_peer.lock().expect("peer") = Some(peer);
                    let pkt = &buf[..n];

                    // RFC 5389 STUN Binding Request -> answer directly with XOR-MAPPED-ADDRESS!
                    if pkt.len() >= 20
                        && u16::from_be_bytes([pkt[0], pkt[1]]) == 0x0001
                        && u32::from_be_bytes([pkt[4], pkt[5], pkt[6], pkt[7]]) == 0x2112_A442
                    {
                        st.stun_bindings_answered.fetch_add(1, Ordering::Relaxed);
                        let resp = build_stun_xor_mapped_response(&pkt[8..20], peer);
                        let _ = sock.send_to(&resp, peer).await;
                        continue;
                    }

                    classify_outer_packet(pkt, &st);
                    pkt_idx += 1;

                    // Don't drop early handshake packets; simulate transient loss on data traffic.
                    if drop_every_n > 0 && pkt_idx > 6 && pkt_idx.is_multiple_of(drop_every_n) {
                        st.dropped_packets.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    if reorder_every_n > 0 && pkt_idx > 6 && pkt_idx.is_multiple_of(reorder_every_n) {
                        if let Some(prev) = held.take() {
                            let _ = up.send_to(pkt, target).await;
                            let _ = up.send_to(&prev, target).await;
                            st.reordered_packets.fetch_add(1, Ordering::Relaxed);
                        } else {
                            held = Some(pkt.to_vec());
                        }
                        continue;
                    }
                    if let Some(prev) = held.take() {
                        let _ = up.send_to(pkt, target).await;
                        let _ = up.send_to(&prev, target).await;
                        st.reordered_packets.fetch_add(1, Ordering::Relaxed);
                    } else {
                        let _ = up.send_to(pkt, target).await;
                    }
                }
            }));
        }

        // TCP relay (2-byte BE length-framed TURN/DTLS/RTP packets, matching PacketLink::Tcp)
        if let Some(target) = upstream_tcp {
            let st = Arc::clone(&stats);
            tasks.push(tokio::spawn(async move {
                loop {
                    let Ok((mut cli, _)) = tcp_listener.accept().await else {
                        break;
                    };
                    let st = Arc::clone(&st);
                    tokio::spawn(async move {
                        let Ok(mut srv) = TcpStream::connect(target).await else {
                            return;
                        };
                        let (mut cr, mut cw) = cli.split();
                        let (mut sr, mut sw) = srv.split();
                        let st1 = Arc::clone(&st);
                        let st2 = Arc::clone(&st);
                        let c2s = async move {
                            let mut hdr = [0u8; 2];
                            while cr.read_exact(&mut hdr).await.is_ok() {
                                let len = u16::from_be_bytes(hdr) as usize;
                                let mut payload = vec![0u8; len];
                                if cr.read_exact(&mut payload).await.is_err() {
                                    break;
                                }
                                classify_outer_packet(&payload, &st1);
                                if sw.write_all(&hdr).await.is_err()
                                    || sw.write_all(&payload).await.is_err()
                                {
                                    break;
                                }
                            }
                        };
                        let s2c = async move {
                            let mut hdr = [0u8; 2];
                            while sr.read_exact(&mut hdr).await.is_ok() {
                                let len = u16::from_be_bytes(hdr) as usize;
                                let mut payload = vec![0u8; len];
                                if sr.read_exact(&mut payload).await.is_err() {
                                    break;
                                }
                                classify_outer_packet(&payload, &st2);
                                if cw.write_all(&hdr).await.is_err()
                                    || cw.write_all(&payload).await.is_err()
                                {
                                    break;
                                }
                            }
                        };
                        tokio::join!(c2s, s2c);
                    });
                }
            }));
        }

        Ok(Self {
            udp_addr,
            tcp_addr,
            stats,
            tasks,
        })
    }

    pub fn udp_addr(&self) -> SocketAddr {
        self.udp_addr
    }

    pub fn tcp_addr(&self) -> SocketAddr {
        self.tcp_addr
    }

    pub fn stats(&self) -> &StunTurnStats {
        &self.stats
    }
}

fn classify_outer_packet(pkt: &[u8], stats: &StunTurnStats) {
    if pkt.len() >= 4 && matches!(pkt[0] >> 6, 1) {
        // RFC 5766 TURN ChannelData (channel 0x4000..=0x7FFF)
        stats.turn_channel_packets.fetch_add(1, Ordering::Relaxed);
    } else if pkt.len() >= 13 && matches!(pkt[0], 0x16 | 0x17) && pkt[1] == 0xFE && pkt[2] == 0xFD {
        // RFC 6347 DTLS 1.2 Handshake (0x16) or Application Data (0x17)
        stats.dtls_packets.fetch_add(1, Ordering::Relaxed);
    } else if pkt.len() >= 12 && (pkt[0] & 0xC0) == 0x80 {
        // RFC 3550 RTP v2
        stats.rtp_packets.fetch_add(1, Ordering::Relaxed);
    } else {
        stats.unknown_packets.fetch_add(1, Ordering::Relaxed);
    }
}

fn build_stun_xor_mapped_response(txid: &[u8], peer: SocketAddr) -> Vec<u8> {
    let mut resp = Vec::with_capacity(32);
    resp.extend_from_slice(&0x0101u16.to_be_bytes()); // Binding Success Response
    resp.extend_from_slice(&12u16.to_be_bytes()); // attr len: 4 hdr + 8 val (IPv4)
    resp.extend_from_slice(&0x2112_A442u32.to_be_bytes());
    resp.extend_from_slice(&txid[..12]);
    // XOR-MAPPED-ADDRESS (0x0020)
    resp.extend_from_slice(&0x0020u16.to_be_bytes());
    resp.extend_from_slice(&8u16.to_be_bytes());
    resp.push(0x00);
    resp.push(0x01); // IPv4
    let xport = peer.port() ^ 0x2112;
    resp.extend_from_slice(&xport.to_be_bytes());
    let ip_bytes = match peer.ip() {
        IpAddr::V4(v4) => v4.octets(),
        IpAddr::V6(_) => [127, 0, 0, 1],
    };
    let cookie = 0x2112_A442u32.to_be_bytes();
    for i in 0..4 {
        resp.push(ip_bytes[i] ^ cookie[i]);
    }
    resp
}

// ---------------------------------------------------------------------------
// 4. Independent `boringtun` + `smoltcp` WireGuard Peer with Wire Transform Hook
// ---------------------------------------------------------------------------

/// Hook transforming outer WireGuard UDP packets (used to layer AmneziaWG 1.0-3.1,
/// `wg-obfuscator`, `phobos`, or `wgobfs` onto an independent `boringtun` peer).
pub trait WirePacketTransform: Send + Sync + 'static {
    /// Wrap an outgoing standard WireGuard packet into wire packets (may emit pre-handshake junk).
    fn wrap_outgoing(&self, wg_packet: &[u8]) -> Vec<Vec<u8>>;
    /// Unwrap an incoming wire packet into a standard WireGuard packet, or `None` if junk/control.
    /// Second tuple item is an optional immediate wire reply (e.g. STUN Binding Response).
    fn unwrap_incoming(&self, raw: &[u8], from: SocketAddr) -> (Option<Vec<u8>>, Option<Vec<u8>>);
}

pub struct IdentityTransform;

impl WirePacketTransform for IdentityTransform {
    fn wrap_outgoing(&self, wg_packet: &[u8]) -> Vec<Vec<u8>> {
        vec![wg_packet.to_vec()]
    }
    fn unwrap_incoming(&self, raw: &[u8], _from: SocketAddr) -> (Option<Vec<u8>>, Option<Vec<u8>>) {
        (Some(raw.to_vec()), None)
    }
}

struct VecDevice {
    rx: VecDeque<Vec<u8>>,
    tx: VecDeque<Vec<u8>>,
    mtu: usize,
}

struct VecRx(Vec<u8>);
impl RxToken for VecRx {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(mut self, f: F) -> R {
        f(&mut self.0)
    }
}

struct VecTx<'a>(&'a mut VecDeque<Vec<u8>>);
impl TxToken for VecTx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut buf = vec![0u8; len];
        let res = f(&mut buf);
        self.0.push_back(buf);
        res
    }
}

impl Device for VecDevice {
    type RxToken<'a> = VecRx where Self: 'a;
    type TxToken<'a> = VecTx<'a> where Self: 'a;

    fn receive(&mut self, _: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        Some((VecRx(self.rx.pop_front()?), VecTx(&mut self.tx)))
    }
    fn transmit(&mut self, _: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(VecTx(&mut self.tx))
    }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

/// Independent third-party WireGuard server built on `boringtun` + `smoltcp`.
/// Serves XOR TCP on `(tunnel_ip, tcp_port)` and XOR UDP on `(tunnel_ip, udp_port)`.
pub struct BoringTunServer {
    udp_addr: SocketAddr,
    task: JoinHandle<()>,
}

impl Drop for BoringTunServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl BoringTunServer {
    pub async fn start(
        server_secret: StaticSecret,
        peer_public: PublicKey,
        psk: Option<[u8; 32]>,
        tunnel_ip: Ipv4Addr,
        tcp_port: u16,
        udp_port: u16,
        transform: Arc<dyn WirePacketTransform>,
    ) -> Result<Self> {
        let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let udp_addr = sock.local_addr()?;

        let task = tokio::spawn(async move {
            let mut tunn = Tunn::new(
                boringtun::x25519::StaticSecret::from(server_secret.to_bytes()),
                boringtun::x25519::PublicKey::from(peer_public.to_bytes()),
                psk,
                None,
                1,
                None,
            );

            let mut dev = VecDevice {
                rx: VecDeque::new(),
                tx: VecDeque::new(),
                mtu: 1420,
            };
            let start = Instant::now();
            let now = || SmolInstant::from_millis(start.elapsed().as_millis() as i64);

            let mut iface = Interface::new(IfaceConfig::new(HardwareAddress::Ip), &mut dev, now());
            iface.update_ip_addrs(|addrs| {
                addrs
                    .push(IpCidr::new(IpAddress::Ipv4(Ipv4Address::from(tunnel_ip)), 24))
                    .ok();
            });
            iface.set_any_ip(true);

            let mut sockets = SocketSet::new(vec![]);
            let tcp_rx = tcp::SocketBuffer::new(vec![0; 65535]);
            let tcp_tx = tcp::SocketBuffer::new(vec![0; 65535]);
            let mut tcp_sock = tcp::Socket::new(tcp_rx, tcp_tx);
            tcp_sock.listen(IpListenEndpoint {
                addr: Some(IpAddress::Ipv4(Ipv4Address::from(tunnel_ip))),
                port: tcp_port,
            }).ok();
            let tcp_handle: SocketHandle = sockets.add(tcp_sock);

            let udp_rx = udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 32], vec![0; 65535]);
            let udp_tx = udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 32], vec![0; 65535]);
            let mut udp_sock = udp::Socket::new(udp_rx, udp_tx);
            udp_sock.bind(IpListenEndpoint {
                addr: Some(IpAddress::Ipv4(Ipv4Address::from(tunnel_ip))),
                port: udp_port,
            }).ok();
            let udp_handle: SocketHandle = sockets.add(udp_sock);

            let mut peer_addr: Option<SocketAddr> = None;
            let mut net_buf = vec![0u8; 65536];
            let mut dec_buf = vec![0u8; 65536];
            let mut enc_buf = vec![0u8; 65536];
            let mut tick = tokio::time::interval(Duration::from_millis(5));
            let mut pending_tcp_out: VecDeque<u8> = VecDeque::new();
            let mut peer_closed = false;

            loop {
                tokio::select! {
                    recv = sock.recv_from(&mut net_buf) => {
                        let Ok((n, from)) = recv else { break };
                        peer_addr = Some(from);
                        let (maybe_wg, maybe_reply) = transform.unwrap_incoming(&net_buf[..n], from);
                        if let Some(reply) = maybe_reply {
                            let _ = sock.send_to(&reply, from).await;
                        }
                        let Some(wg) = maybe_wg else { continue };
                        match tunn.decapsulate(None, &wg, &mut dec_buf) {
                            TunnResult::WriteToNetwork(resp) => {
                                for wire in transform.wrap_outgoing(resp) {
                                    let _ = sock.send_to(&wire, from).await;
                                }
                                // Drain any queued packets after handshake completion.
                                loop {
                                    match tunn.decapsulate(None, &[], &mut dec_buf) {
                                        TunnResult::WriteToNetwork(more) => {
                                            for wire in transform.wrap_outgoing(more) {
                                                let _ = sock.send_to(&wire, from).await;
                                            }
                                        }
                                        TunnResult::WriteToTunnelV4(ip, _) | TunnResult::WriteToTunnelV6(ip, _) => {
                                            dev.rx.push_back(ip.to_vec());
                                        }
                                        _ => break,
                                    }
                                }
                            }
                            TunnResult::WriteToTunnelV4(ip, _) | TunnResult::WriteToTunnelV6(ip, _) => {
                                dev.rx.push_back(ip.to_vec());
                            }
                            _ => {}
                        }
                    }
                    _ = tick.tick() => {
                        if let Some(from) = peer_addr
                            && let TunnResult::WriteToNetwork(pkt) = tunn.update_timers(&mut enc_buf)
                        {
                            for wire in transform.wrap_outgoing(pkt) {
                                let _ = sock.send_to(&wire, from).await;
                            }
                        }
                    }
                }

                // Drive smoltcp stack
                for _ in 0..4 {
                    iface.poll(now(), &mut dev, &mut sockets);

                    // XOR TCP echo service
                    {
                        let s = sockets.get_mut::<tcp::Socket>(tcp_handle);
                        if s.can_recv() {
                            let mut tmp = [0u8; 8192];
                            if let Ok(n) = s.recv_slice(&mut tmp) {
                                for b in &tmp[..n] {
                                    pending_tcp_out.push_back(*b ^ XOR_KEY);
                                }
                            }
                        }
                        if s.state() == tcp::State::CloseWait {
                            peer_closed = true;
                        }
                        while s.can_send() && !pending_tcp_out.is_empty() {
                            let (front, _) = pending_tcp_out.as_slices();
                            if let Ok(n) = s.send_slice(front) {
                                if n == 0 {
                                    break;
                                }
                                pending_tcp_out.drain(..n);
                            } else {
                                break;
                            }
                        }
                        if peer_closed && pending_tcp_out.is_empty() && s.may_send() {
                            s.close();
                        }
                        if s.state() == tcp::State::Closed {
                            pending_tcp_out.clear();
                            peer_closed = false;
                            s.listen(IpListenEndpoint {
                                addr: Some(IpAddress::Ipv4(Ipv4Address::from(tunnel_ip))),
                                port: tcp_port,
                            }).ok();
                        }
                    }

                    // XOR UDP echo service
                    {
                        let u = sockets.get_mut::<udp::Socket>(udp_handle);
                        if let Ok((data, meta)) = u.recv() {
                            let reply: Vec<u8> = data.iter().map(|b| b ^ XOR_KEY).collect();
                            let _ = u.send_slice(&reply, meta.endpoint);
                        }
                    }

                    iface.poll(now(), &mut dev, &mut sockets);
                }

                // Encapsulate outgoing IP packets via boringtun
                if let Some(from) = peer_addr {
                    while let Some(ip_pkt) = dev.tx.pop_front() {
                        if let TunnResult::WriteToNetwork(wg_pkt) = tunn.encapsulate(&ip_pkt, &mut enc_buf) {
                            for wire in transform.wrap_outgoing(wg_pkt) {
                                let _ = sock.send_to(&wire, from).await;
                            }
                        }
                    }
                }
            }
        });

        Ok(Self { udp_addr, task })
    }

    pub fn addr(&self) -> SocketAddr {
        self.udp_addr
    }
}

/// Independent third-party WireGuard client built on `boringtun` + `smoltcp`.
/// Connects to a remote WireGuard server (e.g., `xray-rs` WireGuard inbound) and executes
/// TCP XOR and UDP XOR roundtrips through the tunnel!
#[allow(clippy::too_many_arguments)]
pub async fn boringtun_client_roundtrip(
    server_addr: SocketAddr,
    client_secret: StaticSecret,
    server_public: PublicKey,
    psk: Option<[u8; 32]>,
    client_ip: Ipv4Addr,
    target_tcp: SocketAddr,
    tcp_payload: &[u8],
    target_udp: SocketAddr,
    udp_payload: &[u8],
    transform: Arc<dyn WirePacketTransform>,
) -> Result<()> {
    let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let mut tunn = Tunn::new(
        boringtun::x25519::StaticSecret::from(client_secret.to_bytes()),
        boringtun::x25519::PublicKey::from(server_public.to_bytes()),
        psk,
        None,
        2,
        None,
    );

    let mut enc_buf = vec![0u8; 65536];
    let mut dec_buf = vec![0u8; 65536];
    let mut net_buf = vec![0u8; 65536];

    // Initiate WireGuard Noise_IKpsk2 handshake!
    if let TunnResult::WriteToNetwork(init) = tunn.format_handshake_initiation(&mut enc_buf, false) {
        for wire in transform.wrap_outgoing(init) {
            sock.send_to(&wire, server_addr).await?;
        }
    }

    let mut dev = VecDevice {
        rx: VecDeque::new(),
        tx: VecDeque::new(),
        mtu: 1420,
    };
    let start = Instant::now();
    let now = || SmolInstant::from_millis(start.elapsed().as_millis() as i64);

    let mut iface = Interface::new(IfaceConfig::new(HardwareAddress::Ip), &mut dev, now());
    iface.update_ip_addrs(|addrs| {
        addrs
            .push(IpCidr::new(IpAddress::Ipv4(Ipv4Address::from(client_ip)), 24))
            .ok();
    });
    let oct = client_ip.octets();
    iface
        .routes_mut()
        .add_default_ipv4_route(Ipv4Address::new(oct[0], oct[1], oct[2], 1))
        .ok();

    let mut sockets = SocketSet::new(vec![]);
    let mut tcp_sock = tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0; 65535]),
        tcp::SocketBuffer::new(vec![0; 65535]),
    );
    let tcp_dst_ip = match target_tcp.ip() {
        IpAddr::V4(v4) => IpAddress::Ipv4(Ipv4Address::from(v4)),
        IpAddr::V6(_) => anyhow::bail!("expected IPv4 target"),
    };
    tcp_sock.connect(
        iface.context(),
        IpEndpoint::new(tcp_dst_ip, target_tcp.port()),
        40001u16,
    )?;
    let tcp_handle = sockets.add(tcp_sock);

    let mut udp_sock = udp::Socket::new(
        udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 16], vec![0; 16384]),
        udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 16], vec![0; 16384]),
    );
    udp_sock.bind(40002u16)?;
    let udp_handle = sockets.add(udp_sock);

    let udp_dst_ip = match target_udp.ip() {
        IpAddr::V4(v4) => IpAddress::Ipv4(Ipv4Address::from(v4)),
        IpAddr::V6(_) => anyhow::bail!("expected IPv4 target"),
    };

    let mut tcp_sent = 0usize;
    let mut tcp_closed_tx = false;
    let mut tcp_got = Vec::new();
    let mut udp_sent = false;
    let mut udp_got: Option<Vec<u8>> = None;
    let mut handshake_done = false;
    let mut tick = tokio::time::interval(Duration::from_millis(10));
    let deadline = Instant::now() + Duration::from_secs(12);

    while Instant::now() < deadline {
        if tcp_got.len() == tcp_payload.len() && udp_got.is_some() {
            break;
        }
        tokio::select! {
            recv = sock.recv_from(&mut net_buf) => {
                let (n, from) = recv?;
                let (maybe_wg, maybe_reply) = transform.unwrap_incoming(&net_buf[..n], from);
                if let Some(reply) = maybe_reply {
                    let _ = sock.send_to(&reply, from).await;
                }
                if let Some(wg) = maybe_wg {
                    match tunn.decapsulate(None, &wg, &mut dec_buf) {
                        TunnResult::WriteToNetwork(resp) => {
                            handshake_done = true;
                            for wire in transform.wrap_outgoing(resp) {
                                sock.send_to(&wire, server_addr).await?;
                            }
                            loop {
                                match tunn.decapsulate(None, &[], &mut dec_buf) {
                                    TunnResult::WriteToNetwork(more) => {
                                        for wire in transform.wrap_outgoing(more) {
                                            sock.send_to(&wire, server_addr).await?;
                                        }
                                    }
                                    TunnResult::WriteToTunnelV4(ip, _) => dev.rx.push_back(ip.to_vec()),
                                    _ => break,
                                }
                            }
                        }
                        TunnResult::WriteToTunnelV4(ip, _) => {
                            handshake_done = true;
                            dev.rx.push_back(ip.to_vec());
                        }
                        _ => {}
                    }
                }
            }
            _ = tick.tick() => {
                if let TunnResult::WriteToNetwork(pkt) = tunn.update_timers(&mut enc_buf) {
                    for wire in transform.wrap_outgoing(pkt) {
                        sock.send_to(&wire, server_addr).await?;
                    }
                }
            }
        }

        if handshake_done {
            iface.poll(now(), &mut dev, &mut sockets);
            {
                let s = sockets.get_mut::<tcp::Socket>(tcp_handle);
                if s.can_send() && tcp_sent < tcp_payload.len() {
                    if let Ok(n) = s.send_slice(&tcp_payload[tcp_sent..]) {
                        tcp_sent += n;
                    }
                } else if tcp_sent == tcp_payload.len() && !tcp_closed_tx && s.may_send() {
                    s.close();
                    tcp_closed_tx = true;
                }
                if s.can_recv() {
                    let mut tmp = [0u8; 8192];
                    if let Ok(n) = s.recv_slice(&mut tmp) {
                        tcp_got.extend_from_slice(&tmp[..n]);
                    }
                }
            }
            {
                let u = sockets.get_mut::<udp::Socket>(udp_handle);
                if !udp_sent && u.can_send() {
                    u.send_slice(udp_payload, IpEndpoint::new(udp_dst_ip, target_udp.port()))?;
                    udp_sent = true;
                }
                if let Ok((data, _)) = u.recv() {
                    udp_got = Some(data.to_vec());
                }
            }
            iface.poll(now(), &mut dev, &mut sockets);
            while let Some(ip_pkt) = dev.tx.pop_front() {
                if let TunnResult::WriteToNetwork(wg_pkt) = tunn.encapsulate(&ip_pkt, &mut enc_buf) {
                    for wire in transform.wrap_outgoing(wg_pkt) {
                        sock.send_to(&wire, server_addr).await?;
                    }
                }
            }
        }
    }

    let expected_tcp: Vec<u8> = tcp_payload.iter().map(|b| b ^ XOR_KEY).collect();
    let expected_udp: Vec<u8> = udp_payload.iter().map(|b| b ^ XOR_KEY).collect();
    ensure!(
        tcp_got == expected_tcp,
        "boringtun client TCP mismatch: got {} bytes, expected {}",
        tcp_got.len(),
        expected_tcp.len()
    );
    ensure!(
        udp_got.as_deref() == Some(expected_udp.as_slice()),
        "boringtun client UDP mismatch: got {:?}",
        udp_got.map(|v| v.len())
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Generic AsyncRead + AsyncWrite helper for bidirectional relay in sim servers
// ---------------------------------------------------------------------------

pub async fn relay_bidirectional<A, B>(mut a: A, mut b: B) -> io::Result<()>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let _ = tokio::io::copy_bidirectional(&mut a, &mut b).await;
    Ok(())
}

/// Helper to spawn an independent channel-backed duplex pipe cleanly.
pub fn spawn_channel_pump(
    mut rx: mpsc::Receiver<Vec<u8>>,
    mut stream: TcpStream,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        while let Some(chunk) = rx.recv().await {
            if stream.write_all(&chunk).await.is_err() {
                break;
            }
        }
    })
}
