use super::{
    Auth, CIPHERTEXT_LEN, HYBRID, KeyLog, SESSION, X25519, exchange, fingerprints, key, short_id,
    show,
    tls13::{CCS, Handshake, Reader, Suite, invalid, read_hello, write_hello},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use bytes::Bytes;
use h2::client::SendRequest;
use ml_dsa::{MlDsa65, Signature, Verifier, VerifyingKey};
use ml_kem::{
    MlKem768,
    kem::{Decapsulate, Kem, KeyExport},
    ml_kem_768::Ciphertext,
};
use rand::{Rng, RngCore, rngs::OsRng};
use regex::Regex;
use ring::signature;
use std::{
    collections::HashSet,
    sync::{Arc, LazyLock, Mutex},
    time::Duration,
};
use subtle::ConstantTimeEq;
use tokio::io::AsyncWriteExt;
use x509_parser::parse_x509_certificate;
use x25519_dalek::{PublicKey, StaticSecret};
use xray_common::{
    BoxedStream, Result, XrayError,
    log::{RecordGeneral, Severity},
};
use xray_config::REALITYConfig;
use zeroize::Zeroizing;

fn parse_server_hello<'a>(hello: &'a [u8], session: &[u8]) -> Result<(Suite, u16, &'a [u8])> {
    let mut r = Reader(&hello[4..]);
    if r.word()? != 0x303 {
        return Err(invalid("invalid TLS legacy version"));
    }
    r.take(32)?;
    if r.vector(1)? != session {
        return Err(invalid("REALITY session ID not echoed"));
    }
    let suite = Suite::from_id(r.word()?).ok_or_else(|| invalid("invalid TLS 1.3 cipher suite"))?;
    if r.byte()? != 0 {
        return Err(invalid("TLS compression unsupported"));
    }
    let mut extensions = Reader(r.vector(2)?);
    r.finish()?;
    let mut key_share = None;
    let mut tls13 = false;
    while !extensions.0.is_empty() {
        let kind = extensions.word()?;
        let mut value = Reader(extensions.vector(2)?);
        match kind {
            43 if !tls13 && value.word()? == 0x304 => tls13 = true,
            51 if key_share.is_none() => key_share = Some((value.word()?, value.vector(2)?)),
            _ => return Err(invalid("unexpected ServerHello extension")),
        }
        value.finish()?;
    }
    if !tls13 {
        return Err(invalid("REALITY requires TLS 1.3"));
    }
    let (group, data) = key_share.ok_or_else(|| invalid("missing server key share"))?;
    Ok((suite, group, data))
}

fn encrypted_extensions(data: &[u8]) -> Result<Option<Vec<u8>>> {
    let mut r = Reader(data);
    let mut ext = Reader(r.vector(2)?);
    r.finish()?;
    let mut alpn = None;
    let mut sni = false;
    while !ext.0.is_empty() {
        let kind = ext.word()?;
        let mut value = Reader(ext.vector(2)?);
        match kind {
            0 if !sni => sni = true,
            16 if alpn.is_none() => {
                let mut protocols = Reader(value.vector(2)?);
                let name = protocols.vector(1)?;
                if name != b"h2" && name != b"http/1.1" {
                    return Err(invalid("unoffered ALPN protocol"));
                }
                alpn = Some(name.to_vec());
                protocols.finish()?;
            }
            _ => return Err(invalid("unexpected encrypted extension")),
        }
        value.finish()?;
    }
    Ok(alpn)
}

enum CertKey {
    Ed25519([u8; 32]),
    EcdsaP256(Vec<u8>),
    EcdsaP384(Vec<u8>),
    Rsa { modulus: Vec<u8>, exponent: Vec<u8> },
}

struct CertInfo {
    key: CertKey,
    reality: bool,
}

fn trim_leading_zeros(bytes: &[u8]) -> Vec<u8> {
    let first = bytes.iter().position(|b| *b != 0).unwrap_or(bytes.len());
    bytes[first..].to_vec()
}

fn verify_cert(data: &[u8], auth: &Auth, verify: &str, ch: &[u8], sh: &[u8]) -> Result<CertInfo> {
    let mut r = Reader(data);
    if !r.vector(1)?.is_empty() {
        return Err(invalid("invalid certificate request context"));
    }
    let mut chain = Reader(r.vector(3)?);
    r.finish()?;
    let der = chain.vector(3)?;
    chain.vector(2)?;
    chain.finish()?;
    let (rest, cert) =
        parse_x509_certificate(der).map_err(|_| invalid("invalid REALITY certificate"))?;
    if !rest.is_empty() || cert.signature_value.unused_bits != 0 {
        return Err(invalid("invalid REALITY certificate"));
    }
    let spki = cert.public_key();
    if spki.subject_public_key.unused_bits != 0 {
        return Err(invalid("invalid peer public key"));
    }
    let algorithm = spki.algorithm.algorithm.as_bytes();
    let raw = spki.subject_public_key.data.as_ref();
    let key = if algorithm == [0x2b, 0x65, 0x70] {
        let public: [u8; 32] = raw.try_into().map_err(|_| invalid("invalid Ed25519 key"))?;
        CertKey::Ed25519(public)
    } else if algorithm == [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01] {
        let curve = match spki.algorithm.parameters.as_ref() {
            Some(parameters) => match parameters.as_oid() {
                Ok(oid) if oid.as_bytes() == [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07] => 1,
                Ok(oid) if oid.as_bytes() == [0x2b, 0x81, 0x04, 0x00, 0x22] => 2,
                _ => 0,
            },
            None => 0,
        };
        match curve {
            1 => CertKey::EcdsaP256(raw.to_vec()),
            2 => CertKey::EcdsaP384(raw.to_vec()),
            _ => return Err(invalid("unsupported peer certificate key curve")),
        }
    } else if algorithm == [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01] {
        match spki.parsed() {
            Ok(x509_parser::public_key::PublicKey::RSA(rsa)) => CertKey::Rsa {
                modulus: trim_leading_zeros(rsa.modulus),
                exponent: trim_leading_zeros(rsa.exponent),
            },
            _ => return Err(invalid("invalid RSA public key")),
        }
    } else {
        return Err(invalid("unsupported REALITY peer certificate"));
    };

    let reality = match &key {
        CertKey::Ed25519(public) => {
            let mut mac = auth.certificate_mac(public);
            let matched = bool::from(
                mac.clone()
                    .sign()
                    .as_ref()
                    .ct_eq(cert.signature_value.data.as_ref()),
            );
            if !matched {
                false
            } else {
                if !verify.is_empty() {
                    let bytes = URL_SAFE_NO_PAD
                        .decode(verify)
                        .map_err(|_| XrayError::Config("invalid mldsa65Verify".into()))?;
                    let vk =
                        VerifyingKey::<MlDsa65>::decode(bytes.as_slice().try_into().map_err(
                            |_| XrayError::Config("invalid mldsa65Verify length".into()),
                        )?);
                    let ext = cert
                        .extensions()
                        .first()
                        .ok_or_else(|| invalid("missing ML-DSA-65 extension"))?;
                    let sig = Signature::<MlDsa65>::try_from(ext.value)
                        .map_err(|_| invalid("invalid ML-DSA-65 signature"))?;
                    mac.update(ch);
                    mac.update(sh);
                    vk.verify(mac.sign().as_ref(), &sig).map_err(|_| {
                        XrayError::Auth("REALITY ML-DSA-65 verification failed".into())
                    })?;
                }
                true
            }
        }
        _ => false,
    };
    Ok(CertInfo { key, reality })
}

fn rsa_verify(
    params: &'static signature::RsaParameters,
    modulus: &[u8],
    exponent: &[u8],
    message: &[u8],
    signature: &[u8],
) -> bool {
    let key = signature::RsaPublicKeyComponents {
        n: modulus,
        e: exponent,
    };
    key.verify(params, message, signature).is_ok()
}

fn verify_certificate_verify(cv: &[u8], key: &CertKey, input: &[u8]) -> Result<()> {
    let mut r = Reader(&cv[4..]);
    let scheme = r.word()?;
    let sig = r.vector(2)?;
    r.finish()?;
    let valid = match (key, scheme) {
        (CertKey::Ed25519(public), 0x0807) => {
            signature::UnparsedPublicKey::new(&signature::ED25519, public)
                .verify(input, sig)
                .is_ok()
        }
        (CertKey::EcdsaP256(public), 0x0403) => {
            signature::UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_ASN1, public)
                .verify(input, sig)
                .is_ok()
        }
        (CertKey::EcdsaP384(public), 0x0503) => {
            signature::UnparsedPublicKey::new(&signature::ECDSA_P384_SHA384_ASN1, public)
                .verify(input, sig)
                .is_ok()
        }
        (CertKey::Rsa { modulus, exponent }, 0x0804) => rsa_verify(
            &signature::RSA_PSS_2048_8192_SHA256,
            modulus,
            exponent,
            input,
            sig,
        ),
        (CertKey::Rsa { modulus, exponent }, 0x0805) => rsa_verify(
            &signature::RSA_PSS_2048_8192_SHA384,
            modulus,
            exponent,
            input,
            sig,
        ),
        (CertKey::Rsa { modulus, exponent }, 0x0806) => rsa_verify(
            &signature::RSA_PSS_2048_8192_SHA512,
            modulus,
            exponent,
            input,
            sig,
        ),
        _ => false,
    };
    if !valid {
        return Err(invalid("invalid TLS CertificateVerify signature"));
    }
    Ok(())
}

fn rand_between(from: i64, to: i64) -> i64 {
    let (from, to) = if from > to { (to, from) } else { (from, to) };
    let span = to - from;
    if span <= 1 {
        from
    } else {
        rand::thread_rng().gen_range(from..to)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct SpiderSchedule {
    pub(super) path: String,
    pub(super) y: [i64; 10],
}

fn parse_spider_range(value: Option<&str>) -> (i64, i64) {
    let Some(value) = value.filter(|v| !v.is_empty()) else {
        return (0, 0);
    };
    let mut parts = value.split('-');
    let from = parts.next().unwrap_or_default().parse().unwrap_or(0);
    match parts.next() {
        Some(to) => (from, to.parse().unwrap_or(0)),
        None => (from, from),
    }
}

impl SpiderSchedule {
    pub(super) fn from_config(cfg: &REALITYConfig) -> Self {
        let raw = if cfg.SpiderX.is_empty() {
            "/"
        } else {
            cfg.SpiderX.as_str()
        };
        if !cfg.SpiderY.is_empty() {
            let mut y = [0i64; 10];
            for (slot, value) in y.iter_mut().zip(cfg.SpiderY.iter()) {
                *slot = *value;
            }
            return Self {
                path: raw.to_owned(),
                y,
            };
        }
        let (base, query) = raw.split_once('?').unwrap_or((raw, ""));
        let mut values: [Option<String>; 5] = [None, None, None, None, None];
        let mut rest: Vec<(String, String)> = Vec::new();
        if !query.is_empty() {
            for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
                let match_key = match key.as_ref() {
                    "p" => Some(0),
                    "c" => Some(1),
                    "t" => Some(2),
                    "i" => Some(3),
                    "r" => Some(4),
                    _ => None,
                };
                if let Some(index) = match_key {
                    if values[index].is_none() {
                        values[index] = Some(value.into_owned());
                    }
                } else {
                    rest.push((key.into_owned(), value.into_owned()));
                }
            }
        }
        let mut y = [0i64; 10];
        for (index, value) in values.iter().enumerate() {
            let pair = parse_spider_range(value.as_deref());
            y[index * 2] = pair.0;
            y[index * 2 + 1] = pair.1;
        }
        rest.sort_by(|a, b| a.0.cmp(&b.0));
        let path = if rest.is_empty() {
            if query.is_empty() {
                raw.to_owned()
            } else {
                base.to_owned()
            }
        } else {
            let mut serializer = url::form_urlencoded::Serializer::new(String::new());
            for (key, value) in &rest {
                serializer.append_pair(key, value);
            }
            format!("{base}?{}", serializer.finish())
        };
        Self { path, y }
    }

    pub(super) fn padding(&self) -> usize {
        rand_between(self.y[0], self.y[1]).max(0) as usize
    }

    pub(super) fn concurrency(&self) -> usize {
        rand_between(self.y[2], self.y[3]).max(0) as usize
    }

    pub(super) fn times(&self, first: bool) -> usize {
        if first {
            1
        } else {
            rand_between(self.y[4], self.y[5]).max(0) as usize
        }
    }

    pub(super) fn interval(&self) -> Duration {
        Duration::from_millis(rand_between(self.y[6], self.y[7]).max(0) as u64)
    }

    pub(super) fn ret(&self) -> Duration {
        Duration::from_millis(rand_between(self.y[8], self.y[9]).max(0) as u64)
    }

    pub(super) fn initial_url(&self, server: &str) -> String {
        format!("https://{server}{}", self.path)
    }
}

static HREF: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"href="([/h].*?)""#).unwrap());

fn random_path(paths: &mut HashSet<String>) -> String {
    if paths.is_empty() {
        return "/".into();
    }
    let stop_at = rand_between(0, paths.len() as i64 - 1).max(0) as usize;
    paths
        .iter()
        .nth(stop_at)
        .cloned()
        .unwrap_or_else(|| "/".into())
}

fn spider_request(url: &str, referer: Option<&str>, padding: usize) -> Result<http::Request<()>> {
    let mut builder = http::Request::builder().method("GET").uri(url);
    for (name, value) in [
        (
            "user-agent",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36",
        ),
        (
            "accept",
            "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
        ),
        ("accept-language", "en-US,en;q=0.9"),
        ("sec-fetch-mode", "navigate"),
        ("sec-fetch-site", "none"),
        ("sec-fetch-dest", "document"),
        ("sec-fetch-user", "?1"),
    ] {
        builder = builder.header(name, value);
    }
    if let Some(referer) = referer {
        builder = builder.header("referer", referer);
    }
    let cookie = format!("padding={}", "0".repeat(padding));
    builder = builder.header("cookie", cookie);
    builder
        .body(())
        .map_err(|_| XrayError::Protocol("invalid REALITY spider request".into()))
}

async fn spider_get(
    send: &mut SendRequest<Bytes>,
    server: &str,
    paths: &Arc<Mutex<HashSet<String>>>,
    first_url: &str,
    first: bool,
    schedule: &SpiderSchedule,
    show_enabled: bool,
) -> Result<()> {
    let mut url = if first {
        first_url.to_owned()
    } else {
        let mut guard = paths.lock().unwrap();
        let path = random_path(&mut guard);
        format!("https://{server}{path}")
    };
    let times = schedule.times(first);
    let mut previous_url: Option<String> = None;
    for j in 0..times {
        let referer = if !first && j == 0 {
            Some(first_url.to_owned())
        } else {
            previous_url.clone()
        };
        let requested_url = url.clone();
        let request = spider_request(&url, referer.as_deref(), schedule.padding())?;
        if show_enabled && first && j == 0 {
            show(true, || {
                format!(
                    "req.UserAgent(): {}",
                    request
                        .headers()
                        .get("user-agent")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or_default()
                )
            });
        }
        let (future, _send_stream) = send
            .send_request(request, true)
            .map_err(|error| XrayError::Protocol(error.to_string()))?;
        let response = future
            .await
            .map_err(|error| XrayError::Protocol(error.to_string()))?;
        let mut body = response.into_body();
        let mut data = Vec::new();
        while let Some(chunk) = body.data().await {
            let chunk = chunk.map_err(|error| XrayError::Protocol(error.to_string()))?;
            let _ = body.flow_control().release_capacity(chunk.len());
            data.extend_from_slice(&chunk);
        }
        let prefix = format!("https://{server}");
        {
            let mut guard = paths.lock().unwrap();
            let text = String::from_utf8_lossy(&data);
            for capture in HREF.captures_iter(&text) {
                let mut href = capture[1].as_bytes();
                if let Some(stripped) = href.strip_prefix(prefix.as_bytes()) {
                    href = stripped;
                }
                if !href.contains(&b'.')
                    && let Ok(path) = std::str::from_utf8(href)
                {
                    guard.insert(path.to_owned());
                }
            }
            if show_enabled {
                show(true, || {
                    format!(
                        "req.Referer(): {}\tlen(body): {}\tlen(paths): {}",
                        requested_url,
                        data.len(),
                        guard.len()
                    )
                });
            }
            previous_url = Some(requested_url);
            let path = random_path(&mut guard);
            url = format!("https://{server}{path}");
        }
        if !first {
            let interval = schedule.interval();
            if !interval.is_zero() {
                tokio::time::sleep(interval).await;
            }
        }
    }
    Ok(())
}

async fn spider_task(
    stream: BoxedStream,
    server: String,
    schedule: SpiderSchedule,
    show_enabled: bool,
) -> Result<()> {
    let (send, connection) = h2::client::handshake(stream)
        .await
        .map_err(|error| XrayError::Protocol(error.to_string()))?;
    let send: SendRequest<Bytes> = send;
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let paths = Arc::new(Mutex::new(HashSet::new()));
    paths.lock().unwrap().insert(schedule.path.clone());
    let first_url = schedule.initial_url(&server);
    let mut first_send = send.clone();
    spider_get(
        &mut first_send,
        &server,
        &paths,
        &first_url,
        true,
        &schedule,
        show_enabled,
    )
    .await?;
    let concurrency = schedule.concurrency();
    let mut tasks = Vec::with_capacity(concurrency);
    for _ in 0..concurrency {
        let mut send = send.clone();
        let server = server.clone();
        let paths = Arc::clone(&paths);
        let first_url = first_url.clone();
        let schedule = schedule.clone();
        tasks.push(tokio::spawn(async move {
            spider_get(
                &mut send,
                &server,
                &paths,
                &first_url,
                false,
                &schedule,
                show_enabled,
            )
            .await
        }));
    }
    for task in tasks {
        let _ = task.await;
    }
    Ok(())
}

async fn spider(
    stream: BoxedStream,
    server: &str,
    schedule: SpiderSchedule,
    show_enabled: bool,
) -> Result<BoxedStream> {
    let return_delay = schedule.ret();
    let server = server.to_owned();
    tokio::spawn(async move {
        let _ = spider_task(stream, server, schedule, show_enabled).await;
    });
    if !return_delay.is_zero() {
        tokio::time::sleep(return_delay).await;
    }
    Err(XrayError::Auth(
        "REALITY: processed invalid connection".into(),
    ))
}

pub(super) async fn connect(mut stream: BoxedStream, cfg: &REALITYConfig) -> Result<BoxedStream> {
    let local = stream
        .local_addr()
        .map(|addr| addr.to_string())
        .unwrap_or_default();
    let keylog = KeyLog::open(&cfg.MasterKeyLog);
    let short = short_id(&cfg.ShortId)?;
    let peer = key(&cfg.PublicKey)?;
    let mut random = [0; 32];
    OsRng.fill_bytes(&mut random);
    let classical = StaticSecret::random_from_rng(OsRng);
    let hybrid = StaticSecret::random_from_rng(OsRng);
    let auth = Auth::new(&classical, &peer, &random)?;
    let (dk, ek) = MlKem768::generate_keypair();
    let dk = Box::new(dk);
    let mut ch = fingerprints::hello(
        &cfg.Fingerprint,
        &cfg.ServerName,
        &random,
        &ek.to_bytes(),
        PublicKey::from(&hybrid).as_bytes(),
        PublicKey::from(&classical).as_bytes(),
    )?;
    show(cfg.Show, || {
        format!(
            "localAddr: {local}\tuConn.AuthKey[:16]: {}\tAEAD: AES-256-GCM",
            hex::encode(auth.prefix())
        )
    });
    let session_id = auth.seal(&mut ch, &short)?;
    show(cfg.Show, || {
        format!(
            "localAddr: {local}\thello.SessionId[:16]: {}",
            hex::encode(session_id)
        )
    });
    write_hello(&mut stream, &ch, true).await?;
    stream.flush().await?;
    let sh = read_hello(&mut stream, &mut Vec::new(), 2).await?;
    let (suite, group, share) = parse_server_hello(&sh, &ch[SESSION])?;
    let mut shared = Zeroizing::new(Vec::with_capacity(64));
    match group {
        X25519 => shared.extend_from_slice(exchange(&classical, share)?.as_bytes()),
        HYBRID if share.len() == CIPHERTEXT_LEN + 32 => {
            let (ct, public) = share.split_at(CIPHERTEXT_LEN);
            let ct: &Ciphertext = ct
                .try_into()
                .map_err(|_| invalid("invalid ML-KEM ciphertext length"))?;
            shared.extend_from_slice(&dk.decapsulate(ct));
            shared.extend_from_slice(exchange(&hybrid, public)?.as_bytes());
        }
        _ => return Err(invalid("unsupported REALITY server key share")),
    }
    let mut hs = Handshake::new(suite, &shared, &ch, &sh, keylog);
    let ee = hs.receive(&mut stream, 8, true).await?;
    let alpn = encrypted_extensions(&ee[4..])?;
    hs.commit(&ee);
    let cert_message = hs.receive(&mut stream, 11, true).await?;
    let cert = verify_cert(&cert_message[4..], &auth, &cfg.Mldsa65Verify, &ch, &sh)?;
    hs.commit(&cert_message);
    let cv = hs.receive(&mut stream, 15, true).await?;
    verify_certificate_verify(&cv, &cert.key, &hs.verify_input())?;
    hs.commit(&cv);
    let finished = hs.receive(&mut stream, 20, true).await?;
    if !bool::from(hs.finished(true).ct_eq(&finished)) {
        return Err(invalid("bad server Finished"));
    }
    hs.commit(&finished);
    let application = hs.application();
    let mut out = CCS.to_vec();
    hs.send(false, &hs.finished(false), &mut out)?;
    stream.write_all(&out).await?;
    stream.flush().await?;
    let stream = application.stream(stream, false, cfg.ServerName.clone(), alpn);
    if !cert.reality {
        RecordGeneral(
            Severity::Error,
            None,
            "REALITY",
            "received real certificate (potential MITM or redirection)",
        );
        let schedule = SpiderSchedule::from_config(cfg);
        return spider(stream, &cfg.ServerName, schedule, cfg.Show).await;
    }
    show(cfg.Show, || {
        format!("localAddr: {local}\tuConn.Verified: true")
    });
    Ok(stream)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spider_default_schedule() {
        let cfg = REALITYConfig::default();
        let schedule = SpiderSchedule::from_config(&cfg);
        assert_eq!(schedule.path, "/");
        assert_eq!(schedule.y, [0; 10]);
        assert_eq!(schedule.initial_url("example.com"), "https://example.com/");
        assert_eq!(schedule.concurrency(), 0);
        assert_eq!(schedule.times(true), 1);
        assert_eq!(schedule.times(false), 0);
        assert_eq!(schedule.interval(), Duration::ZERO);
        assert_eq!(schedule.ret(), Duration::ZERO);
        assert_eq!(schedule.padding(), 0);
    }

    #[test]
    fn spider_query_schedule() {
        let cfg = REALITYConfig {
            SpiderX: "/search?q=x&p=10-20&c=2-5&t=3-7&i=100-200&r=500-900".into(),
            ..REALITYConfig::default()
        };
        let schedule = SpiderSchedule::from_config(&cfg);
        assert_eq!(schedule.path, "/search?q=x");
        assert_eq!(schedule.y, [10, 20, 2, 5, 3, 7, 100, 200, 500, 900]);
        for _ in 0..64 {
            let padding = schedule.padding();
            assert!((10..20).contains(&padding));
            let concurrency = schedule.concurrency();
            assert!((2..5).contains(&concurrency));
            let times = schedule.times(false);
            assert!((3..7).contains(&times));
            let interval = schedule.interval();
            assert!(
                interval >= Duration::from_millis(100) && interval < Duration::from_millis(200)
            );
            let delay = schedule.ret();
            assert!(delay >= Duration::from_millis(500) && delay < Duration::from_millis(900));
        }
    }

    #[test]
    fn spider_single_value_and_explicit_y() {
        let cfg = REALITYConfig {
            SpiderX: "/p?p=42&c=3&t=2&i=7&r=9".into(),
            ..REALITYConfig::default()
        };
        let schedule = SpiderSchedule::from_config(&cfg);
        assert_eq!(schedule.path, "/p");
        assert_eq!(schedule.y, [42, 42, 3, 3, 2, 2, 7, 7, 9, 9]);
        assert_eq!(schedule.padding(), 42);
        assert_eq!(schedule.concurrency(), 3);
        assert_eq!(schedule.times(false), 2);
        assert_eq!(schedule.interval(), Duration::from_millis(7));
        assert_eq!(schedule.ret(), Duration::from_millis(9));

        let explicit = REALITYConfig {
            SpiderX: "/raw?p=1-2".into(),
            SpiderY: vec![5, 6, 7, 8, 9, 10, 11, 12, 13, 14],
            ..REALITYConfig::default()
        };
        let schedule = SpiderSchedule::from_config(&explicit);
        assert_eq!(schedule.path, "/raw?p=1-2");
        assert_eq!(schedule.y, [5, 6, 7, 8, 9, 10, 11, 12, 13, 14]);
    }

    #[test]
    fn rand_between_matches_go_semantics() {
        assert_eq!(rand_between(5, 5), 5);
        assert_eq!(rand_between(5, 6), 5);
        for _ in 0..32 {
            let value = rand_between(9, 4);
            assert!((4..9).contains(&value));
            let value = rand_between(4, 9);
            assert!((4..9).contains(&value));
        }
    }
}
