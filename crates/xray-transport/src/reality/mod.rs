//! REALITY binds the TLS 1.3 ClientHello to a static X25519 public key.
//! The session ID is authenticated separately from the ephemeral TLS exchange.
mod client;
mod fingerprints;
mod server;
pub mod tls13;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::{aead, hmac};
use std::{
    fmt::Write as _,
    fs,
    io::Write as _,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tls13::invalid;
use x25519_dalek::{PublicKey, StaticSecret};
use xray_common::{
    BoxedStream, Result, XrayError,
    log::{RecordGeneral, Severity},
};
use xray_config::REALITYConfig;
use zeroize::Zeroizing;

const X25519: u16 = 0x001d;
const HYBRID: u16 = 0x11ec;
const ENCAPSULATION_LEN: usize = 1184;
const CIPHERTEXT_LEN: usize = 1088;
const SESSION: std::ops::Range<usize> = 39..71;
const VERSION: [u8; 3] = [26, 12, 22];
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);

/// NSS key log writer (`masterKeyLog`). Mirrors Go's `KeyLogWriterFromConfig`.
pub(super) struct KeyLog(Mutex<fs::File>);

impl KeyLog {
    pub(super) fn open(path: &str) -> Option<Arc<Self>> {
        if path.is_empty() || path == "none" {
            return None;
        }
        let mut options = fs::OpenOptions::new();
        options.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(path) {
            Ok(file) => Some(Arc::new(Self(Mutex::new(file)))),
            Err(error) => {
                tracing::warn!(%error, path, "failed to open REALITY master key log");
                None
            }
        }
    }

    pub(super) fn log(&self, label: &str, client_random: &[u8], secret: &[u8]) {
        let mut line = Zeroizing::new(String::new());
        let _ = write!(line, "{label} ");
        for byte in client_random {
            let _ = write!(line, "{byte:02x}");
        }
        line.push(' ');
        for byte in secret {
            let _ = write!(line, "{byte:02x}");
        }
        line.push('\n');
        if let Ok(mut file) = self.0.lock()
            && let Err(error) = file.write_all(line.as_bytes())
        {
            tracing::warn!(%error, "cannot write REALITY master key log");
        }
    }
}

pub(super) fn show(enabled: bool, message: impl FnOnce() -> String) {
    if enabled {
        RecordGeneral(Severity::Debug, None, "REALITY", &message());
    }
}

/// Start a REALITY client, returning only after authenticating the peer.
pub async fn UClient(stream: BoxedStream, cfg: &REALITYConfig) -> Result<BoxedStream> {
    tokio::time::timeout(HANDSHAKE_TIMEOUT, client::connect(stream, cfg))
        .await
        .map_err(|_| XrayError::Timeout)?
}

/// Authenticate a REALITY client or transparently relay it to the target.
/// A relayed connection never reaches the proxy's inbound protocol.
pub async fn Server(stream: BoxedStream, cfg: &REALITYConfig) -> Result<BoxedStream> {
    server::accept(stream, cfg).await
}

fn now() -> Result<Duration> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| invalid("system time before UNIX epoch"))
}
fn key(text: &str) -> Result<[u8; 32]> {
    let mut key = [0; 32];
    if URL_SAFE_NO_PAD.decode_slice(text, &mut key) != Ok(32) {
        return Err(XrayError::Config(
            "invalid REALITY key: expected 32 unpadded base64url bytes".into(),
        ));
    }
    Ok(key)
}
fn short_id(text: &str) -> Result<[u8; 8]> {
    let mut id = [0; 8];
    if text.len() > 16 || hex::decode_to_slice(text, &mut id[..text.len() / 2]).is_err() {
        return Err(XrayError::Config("invalid REALITY short ID".into()));
    }
    Ok(id)
}
fn exchange(secret: &StaticSecret, public: &[u8]) -> Result<x25519_dalek::SharedSecret> {
    let public: [u8; 32] = public
        .try_into()
        .map_err(|_| invalid("invalid X25519 key share"))?;
    let shared = secret.diffie_hellman(&PublicKey::from(public));
    if !shared.was_contributory() {
        return Err(invalid("non-contributory X25519 share"));
    }
    Ok(shared)
}
struct Auth(Zeroizing<[u8; 32]>);
impl Auth {
    fn new(secret: &StaticSecret, peer: &[u8], random: &[u8]) -> Result<Self> {
        let shared = exchange(secret, peer)?;
        let mut auth = Zeroizing::new([0; 32]);
        hkdf::Hkdf::<sha2::Sha256>::new(Some(&random[..20]), shared.as_bytes())
            .expand(b"REALITY", &mut *auth)
            .expect("fixed-length REALITY HKDF");
        Ok(Self(auth))
    }
    fn cipher(&self, random: &[u8]) -> (aead::LessSafeKey, aead::Nonce) {
        let cipher = aead::UnboundKey::new(&aead::AES_256_GCM, &*self.0).expect("256-bit key");
        let nonce = aead::Nonce::try_assume_unique_for_key(&random[20..])
            .expect("12-byte client random suffix");
        (aead::LessSafeKey::new(cipher), nonce)
    }
    fn seal(&self, hello: &mut [u8], short: &[u8; 8]) -> Result<[u8; 16]> {
        let mut plain = [0; 16];
        plain[..3].copy_from_slice(&VERSION);
        plain[4..8].copy_from_slice(&(now()?.as_secs() as u32).to_be_bytes());
        plain[8..].copy_from_slice(short);
        let plaintext = plain;
        let (cipher, nonce) = self.cipher(&hello[6..38]);
        let tag = cipher
            .seal_in_place_separate_tag(nonce, aead::Aad::from(&*hello), &mut plain)
            .map_err(|_| invalid("REALITY session encryption failed"))?;
        hello[39..55].copy_from_slice(&plain);
        hello[55..71].copy_from_slice(tag.as_ref());
        Ok(plaintext)
    }
    fn open(&self, hello: &mut [u8]) -> Result<[u8; 16]> {
        let (cipher, nonce) = self.cipher(&hello[6..38]);
        let mut id = [0; 32];
        id.copy_from_slice(&hello[SESSION]);
        let mut ciphertext = id;
        hello[SESSION].fill(0);
        let result = cipher.open_in_place(nonce, aead::Aad::from(&*hello), &mut ciphertext);
        hello[SESSION].copy_from_slice(&id);
        let plain = result.map_err(|_| XrayError::Auth("invalid REALITY session".into()))?;
        Ok(plain.try_into().expect("16-byte session plaintext"))
    }
    fn certificate_mac(&self, public: &[u8]) -> hmac::Context {
        let mut mac = hmac::Context::with_key(&hmac::Key::new(hmac::HMAC_SHA512, &*self.0));
        mac.update(public);
        mac
    }
    fn prefix(&self) -> [u8; 16] {
        let mut out = [0; 16];
        out.copy_from_slice(&self.0[..16]);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ml_kem::{
        MlKem768,
        kem::{Kem, KeyExport},
    };
    use rand::{RngCore, rngs::OsRng};
    use std::sync::atomic::Ordering;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn configs() -> (REALITYConfig, REALITYConfig) {
        let secret = StaticSecret::random_from_rng(OsRng);
        let public = PublicKey::from(&secret);
        let server = REALITYConfig {
            PrivateKey: URL_SAFE_NO_PAD.encode(secret.to_bytes()),
            ServerNames: vec!["example.com".into()],
            ShortIds: vec!["0123456789abcdef".into()],
            Dest: "localhost:1".into(),
            ..REALITYConfig::default()
        };
        let client = REALITYConfig {
            PublicKey: URL_SAFE_NO_PAD.encode(public.as_bytes()),
            ServerName: "example.com".into(),
            ShortId: "0123456789abcdef".into(),
            Fingerprint: "chrome".into(),
            ..REALITYConfig::default()
        };
        (server, client)
    }

    async fn handshake() -> (BoxedStream, BoxedStream) {
        let (server_cfg, client_cfg) = configs();
        let (client_io, server_io) = tokio::io::duplex(1 << 16);
        let client = UClient(Box::new(client_io), &client_cfg);
        let server = Server(Box::new(server_io), &server_cfg);
        let (client, server) = tokio::join!(client, server);
        (client.unwrap(), server.unwrap())
    }

    #[tokio::test]
    async fn handshake_roundtrip() {
        let (mut client, mut server) = handshake().await;
        assert!(client.raw_bypass_handle().is_some_and(|h| h.is_tls13));
        assert!(server.raw_bypass_handle().is_some_and(|h| h.is_tls13));
        assert_eq!(client.server_name(), Some("example.com"));
        assert_eq!(server.server_name(), Some("example.com"));
        assert_eq!(client.alpn(), None);
        assert_eq!(server.alpn(), None);
        client.write_all(b"ping").await.unwrap();
        let mut buf = [0; 4];
        server.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
        server.write_all(b"pong").await.unwrap();
        client.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"pong");
    }

    #[tokio::test]
    async fn raw_bypass_switch() {
        let (mut client, mut server) = handshake().await;
        let client_handle = client.raw_bypass_handle().unwrap();
        let server_handle = server.raw_bypass_handle().unwrap();
        assert!(!client_handle.write_bypass.load(Ordering::Acquire));
        assert!(!server_handle.read_bypass.load(Ordering::Acquire));
        client_handle.write_bypass.store(true, Ordering::Release);
        server_handle.read_bypass.store(true, Ordering::Release);
        client.write_all(b"bypass").await.unwrap();
        let mut buf = [0; 6];
        server.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"bypass");
        server_handle.write_bypass.store(true, Ordering::Release);
        client_handle.read_bypass.store(true, Ordering::Release);
        server.write_all(b"back").await.unwrap();
        let mut buf = [0; 4];
        client.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"back");
    }

    async fn fallback_case(wrong_key: bool, wrong_short_id: bool) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dest = listener.local_addr().unwrap();
        let server_secret = StaticSecret::random_from_rng(OsRng);
        let server_public = PublicKey::from(&server_secret);
        let server_cfg = REALITYConfig {
            PrivateKey: URL_SAFE_NO_PAD.encode(server_secret.to_bytes()),
            ServerNames: vec!["example.com".into()],
            ShortIds: vec!["0123456789abcdef".into()],
            Dest: dest.to_string(),
            ..REALITYConfig::default()
        };
        let wrong_secret = StaticSecret::random_from_rng(OsRng);
        let wrong_public = PublicKey::from(&wrong_secret);
        let auth_peer: &[u8] = if wrong_key {
            wrong_public.as_bytes()
        } else {
            server_public.as_bytes()
        };
        let mut random = [0u8; 32];
        OsRng.fill_bytes(&mut random);
        let classical = StaticSecret::random_from_rng(OsRng);
        let hybrid = StaticSecret::random_from_rng(OsRng);
        let auth = Auth::new(&classical, auth_peer, &random).unwrap();
        let (_, encapsulation) = MlKem768::generate_keypair();
        let short = if wrong_short_id {
            [0xaa; 8]
        } else {
            [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef]
        };
        let mut hello = fingerprints::hello(
            "chrome",
            "example.com",
            &random,
            &encapsulation.to_bytes(),
            PublicKey::from(&hybrid).as_bytes(),
            PublicKey::from(&classical).as_bytes(),
        )
        .unwrap();
        auth.seal(&mut hello, &short).unwrap();
        let mut wire = Vec::with_capacity(hello.len() + 5);
        wire.extend_from_slice(&[22, 3, 1]);
        wire.extend_from_slice(&(hello.len() as u16).to_be_bytes());
        wire.extend_from_slice(&hello);
        let expected = wire.clone();
        let dest_task = tokio::spawn(async move {
            let (mut tcp, _) = listener.accept().await.unwrap();
            let mut got = vec![0u8; expected.len()];
            tcp.read_exact(&mut got).await.unwrap();
            assert_eq!(got, expected);
            tcp.write_all(b"DEST-REPLY").await.unwrap();
            tcp.shutdown().await.unwrap();
            got
        });

        let (client_io, server_io) = tokio::io::duplex(1 << 16);
        let mut client: BoxedStream = Box::new(client_io);
        let server_stream: BoxedStream = Box::new(server_io);
        let server_task = tokio::spawn(async move { Server(server_stream, &server_cfg).await });
        client.write_all(&wire).await.unwrap();
        let mut reply = [0u8; 10];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"DEST-REPLY");
        drop(client);
        let result = tokio::time::timeout(Duration::from_secs(5), server_task)
            .await
            .unwrap()
            .unwrap();
        assert!(result.is_err());
        let got = dest_task.await.unwrap();
        assert_eq!(got, wire);
    }

    #[tokio::test]
    async fn mldsa_handshake_roundtrip() {
        use ml_dsa::{Keypair, MlDsa65, SigningKey as MlSigningKey};
        let (mut server_cfg, mut client_cfg) = configs();
        let mut seed_bytes = [0u8; 32];
        OsRng.fill_bytes(&mut seed_bytes);
        let seed = ml_dsa::Seed::from(seed_bytes);
        let key = MlSigningKey::<MlDsa65>::from_seed(&seed);
        let verify = key.verifying_key().encode();
        server_cfg.Mldsa65Seed = URL_SAFE_NO_PAD.encode(seed_bytes);
        client_cfg.Mldsa65Verify = URL_SAFE_NO_PAD.encode(verify.as_slice());
        let (client_io, server_io) = tokio::io::duplex(1 << 16);
        let (client, server) = tokio::join!(
            UClient(Box::new(client_io), &client_cfg),
            Server(Box::new(server_io), &server_cfg)
        );
        let (mut client, mut server) = (client.unwrap(), server.unwrap());
        client.write_all(b"mldsa").await.unwrap();
        let mut buf = [0; 5];
        server.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"mldsa");
    }

    #[tokio::test]
    async fn wrong_key_falls_back() {
        fallback_case(true, false).await;
    }

    #[tokio::test]
    async fn wrong_short_id_falls_back() {
        fallback_case(false, true).await;
    }

    #[tokio::test]
    async fn master_key_log_writes_nss_secrets() {
        let dir = tempfile::tempdir().unwrap();
        let client_path = dir.path().join("client.keys");
        let server_path = dir.path().join("server.keys");
        let (mut server_cfg, mut client_cfg) = configs();
        client_cfg.MasterKeyLog = client_path.to_string_lossy().into_owned();
        server_cfg.MasterKeyLog = server_path.to_string_lossy().into_owned();
        let (client_io, server_io) = tokio::io::duplex(1 << 16);
        let (client, server) = tokio::join!(
            UClient(Box::new(client_io), &client_cfg),
            Server(Box::new(server_io), &server_cfg)
        );
        let (_client, _server) = (client.unwrap(), server.unwrap());
        let labels = [
            "CLIENT_HANDSHAKE_TRAFFIC_SECRET",
            "SERVER_HANDSHAKE_TRAFFIC_SECRET",
            "CLIENT_TRAFFIC_SECRET_0",
            "SERVER_TRAFFIC_SECRET_0",
            "EXPORTER_SECRET",
        ];
        let read = |path: &std::path::Path| {
            std::fs::read_to_string(path)
                .unwrap()
                .lines()
                .map(|line| {
                    let mut fields = line.split_whitespace();
                    (
                        fields.next().unwrap().to_owned(),
                        fields.next().unwrap().to_owned(),
                        fields.next().unwrap().to_owned(),
                        fields.next().is_none(),
                    )
                })
                .collect::<Vec<_>>()
        };
        let client_lines = read(&client_path);
        let server_lines = read(&server_path);
        for lines in [&client_lines, &server_lines] {
            assert_eq!(lines.len(), labels.len());
            for label in labels {
                let line = lines
                    .iter()
                    .find(|line| line.0 == label)
                    .unwrap_or_else(|| panic!("missing {label}"));
                assert!(line.3, "unexpected trailing field in {label}");
                assert_eq!(line.1.len(), 64, "client_random length in {label}");
                assert_eq!(line.2.len(), 64, "secret length in {label}");
                assert!(line.1.bytes().all(|b| b.is_ascii_hexdigit()));
                assert!(line.2.bytes().all(|b| b.is_ascii_hexdigit()));
            }
        }
        for label in labels {
            let client_random = &client_lines.iter().find(|l| l.0 == label).unwrap().1;
            let server_random = &server_lines.iter().find(|l| l.0 == label).unwrap().1;
            assert_eq!(client_random, server_random, "client random mismatch");
        }
        assert!(KeyLog::open("none").is_none());
        assert!(KeyLog::open("").is_none());
    }
}
