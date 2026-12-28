//! Standard TLS transport. The factory can keep one `TlsClient` or `TlsServer`
//! per endpoint, including its credentials and session cache.

use std::{
    collections::HashMap,
    fmt, fs,
    io::{self, Write},
    net::SocketAddr,
    path::{Path, PathBuf},
    pin::Pin,
    sync::{Arc, Mutex, RwLock, atomic::Ordering},
    task::{Context, Poll, ready},
    time::{Duration as StdDuration, Instant},
};

use crate::ech;
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD},
};
use ml_kem::{
    Ciphertext, DecapsulationKey, EncapsulationKey, Kem as MlKemTrait, MlKem768, TryKeyInit,
    kem::{Decapsulate, Encapsulate},
};
use rand::{rngs::OsRng, seq::SliceRandom};
use rcgen::{CertificateParams, DnType, KeyPair, KeyUsagePurpose};
use rustls::{
    ClientConfig, DigitallySignedStruct, NamedGroup, PeerMisbehaved, ProtocolVersion,
    RootCertStore, ServerConfig, SignatureScheme, SupportedCipherSuite, SupportedProtocolVersion,
    client::{
        EchConfig as RustlsEchConfig, EchMode,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
        verify_server_cert_signed_by_trust_anchor, verify_server_name,
    },
    crypto::{
        self, ActiveKeyExchange, CompletedKeyExchange, CryptoProvider, SharedSecret,
        SupportedKxGroup, WebPkiSupportedAlgorithms, ring,
    },
    ffdhe_groups::FfdheGroup,
    pki_types::{CertificateDer, EchConfigListBytes, PrivateKeyDer, ServerName, UnixTime},
    server::{ClientHello, NoServerSessionStorage, ParsedCertificate, ResolvesServerCert},
    sign::{CertifiedKey, Signer},
    version::{TLS12, TLS13},
};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use time::{Duration, OffsetDateTime};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_rustls::{TlsAcceptor, TlsConnector, TlsStream};
use x509_parser::{extensions::GeneralName, parse_x509_certificate};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use xray_common::{AsyncStream, BoxedStream, RawBypassHandle, Result, XrayError};
use xray_config::{TLSCertConfig, TLSConfig};
use zeroize::Zeroizing;

fn tls_error(err: impl fmt::Display) -> XrayError {
    XrayError::Tls(err.to_string())
}

static VERSIONS_BOTH: [&SupportedProtocolVersion; 2] = [&TLS13, &TLS12];
static VERSIONS_12: [&SupportedProtocolVersion; 1] = [&TLS12];
static VERSIONS_13: [&SupportedProtocolVersion; 1] = [&TLS13];

fn versions(cfg: &TLSConfig) -> Result<&'static [&'static SupportedProtocolVersion]> {
    match (cfg.MinVersion.as_str(), cfg.MaxVersion.as_str()) {
        ("" | "1.0" | "1.1" | "1.2", "" | "1.3") => Ok(&VERSIONS_BOTH),
        ("" | "1.0" | "1.1" | "1.2", "1.2") => Ok(&VERSIONS_12),
        ("1.3", "" | "1.3") => Ok(&VERSIONS_13),
        _ => Err(XrayError::Config(
            "invalid TLS version range; supported versions are 1.2 and 1.3".into(),
        )),
    }
}

const MLKEM768_ENCAP_LEN: usize = 1184;
const MLKEM768_CIPHERTEXT_LEN: usize = 1088;

#[derive(Debug)]
struct HybridX25519MlKem768;

/// `X25519MLKEM768` (0x11ec) implemented over `ml-kem` + `x25519-dalek`
/// so TLS 1.3 clients can negotiate post-quantum key exchange with *ring*.
pub static X25519MLKEM768: &'static dyn SupportedKxGroup = &HybridX25519MlKem768;

impl SupportedKxGroup for HybridX25519MlKem768 {
    fn start(&self) -> std::result::Result<Box<dyn ActiveKeyExchange>, rustls::Error> {
        use ml_kem::KeyExport;
        let (decap, encaps) = MlKem768::generate_keypair();
        let ek = encaps.to_bytes();
        let eph = X25519StaticSecret::random_from_rng(OsRng);
        let x_pub = X25519PublicKey::from(&eph);
        let mut pub_key = Vec::with_capacity(MLKEM768_ENCAP_LEN + 32);
        pub_key.extend_from_slice(ek.as_slice());
        pub_key.extend_from_slice(x_pub.as_bytes());
        Ok(Box::new(HybridActiveKx {
            decap: Some(decap),
            eph: Some(eph),
            pub_key,
        }))
    }

    fn start_and_complete(
        &self,
        peer: &[u8],
    ) -> std::result::Result<CompletedKeyExchange, rustls::Error> {
        if peer.len() != MLKEM768_ENCAP_LEN + 32 {
            return Err(PeerMisbehaved::InvalidKeyShare.into());
        }
        let ek = EncapsulationKey::<MlKem768>::new_from_slice(&peer[..MLKEM768_ENCAP_LEN])
            .map_err(|_| PeerMisbehaved::InvalidKeyShare)?;
        let (ct, pq_shared) = ek.encapsulate();
        let peer_x: [u8; 32] = peer[MLKEM768_ENCAP_LEN..]
            .try_into()
            .map_err(|_| PeerMisbehaved::InvalidKeyShare)?;
        let eph = X25519StaticSecret::random_from_rng(OsRng);
        let classical = eph.diffie_hellman(&X25519PublicKey::from(peer_x));
        if !classical.was_contributory() {
            return Err(PeerMisbehaved::InvalidKeyShare.into());
        }
        let mut pub_key = Vec::with_capacity(MLKEM768_CIPHERTEXT_LEN + 32);
        pub_key.extend_from_slice(ct.as_slice());
        pub_key.extend_from_slice(X25519PublicKey::from(&eph).as_bytes());
        let mut secret = Vec::with_capacity(64);
        secret.extend_from_slice(pq_shared.as_slice());
        secret.extend_from_slice(classical.as_bytes());
        Ok(CompletedKeyExchange {
            group: NamedGroup::X25519MLKEM768,
            pub_key,
            secret: SharedSecret::from(secret),
        })
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

struct HybridActiveKx {
    decap: Option<DecapsulationKey<MlKem768>>,
    eph: Option<X25519StaticSecret>,
    pub_key: Vec<u8>,
}

impl ActiveKeyExchange for HybridActiveKx {
    fn complete(self: Box<Self>, peer: &[u8]) -> std::result::Result<SharedSecret, rustls::Error> {
        if peer.len() != MLKEM768_CIPHERTEXT_LEN + 32 {
            return Err(PeerMisbehaved::InvalidKeyShare.into());
        }
        let ct = Ciphertext::<MlKem768>::try_from(&peer[..MLKEM768_CIPHERTEXT_LEN])
            .map_err(|_| PeerMisbehaved::InvalidKeyShare)?;
        let decap = self.decap.ok_or(PeerMisbehaved::InvalidKeyShare)?;
        let pq_shared = decap.decapsulate(&ct);
        let peer_x: [u8; 32] = peer[MLKEM768_CIPHERTEXT_LEN..]
            .try_into()
            .map_err(|_| PeerMisbehaved::InvalidKeyShare)?;
        let eph = self.eph.ok_or(PeerMisbehaved::InvalidKeyShare)?;
        let classical = eph.diffie_hellman(&X25519PublicKey::from(peer_x));
        if !classical.was_contributory() {
            return Err(PeerMisbehaved::InvalidKeyShare.into());
        }
        let mut secret = Vec::with_capacity(64);
        secret.extend_from_slice(pq_shared.as_slice());
        secret.extend_from_slice(classical.as_bytes());
        Ok(SharedSecret::from(secret))
    }

    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        Some((NamedGroup::X25519, &self.pub_key[MLKEM768_ENCAP_LEN..]))
    }

    fn complete_hybrid_component(
        self: Box<Self>,
        peer: &[u8],
    ) -> std::result::Result<SharedSecret, rustls::Error> {
        if peer.len() != 32 {
            return Err(PeerMisbehaved::InvalidKeyShare.into());
        }
        let peer_x: [u8; 32] = peer
            .try_into()
            .map_err(|_| PeerMisbehaved::InvalidKeyShare)?;
        let eph = self.eph.ok_or(PeerMisbehaved::InvalidKeyShare)?;
        let classical = eph.diffie_hellman(&X25519PublicKey::from(peer_x));
        if !classical.was_contributory() {
            return Err(PeerMisbehaved::InvalidKeyShare.into());
        }
        Ok(SharedSecret::from(classical.as_bytes().to_vec()))
    }

    fn pub_key(&self) -> &[u8] {
        &self.pub_key
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}

const VALID_FINGERPRINTS: &[&str] = &[
    "chrome",
    "firefox",
    "safari",
    "ios",
    "android",
    "edge",
    "360",
    "qq",
    "random",
    "randomized",
    "randomizednoalpn",
    "hellofirefox_148",
    "hellochrome_131",
    "hellochrome_133",
    "hellochrome_155",
    "hellosafari_26_3",
    "hellogolang",
    "hellorandomized",
    "hellorandomizedalpn",
    "hellorandomizednoalpn",
    "hellofirefox_auto",
    "hellofirefox_55",
    "hellofirefox_56",
    "hellofirefox_63",
    "hellofirefox_65",
    "hellofirefox_99",
    "hellofirefox_102",
    "hellofirefox_105",
    "hellofirefox_120",
    "hellochrome_auto",
    "hellochrome_58",
    "hellochrome_62",
    "hellochrome_70",
    "hellochrome_72",
    "hellochrome_83",
    "hellochrome_87",
    "hellochrome_96",
    "hellochrome_100",
    "hellochrome_102",
    "hellochrome_106_shuffle",
    "hellochrome_120",
    "helloios_auto",
    "helloios_11_1",
    "helloios_12_1",
    "helloios_13",
    "helloios_14",
    "helloandroid_11_okhttp",
    "helloedge_85",
    "helloedge_106",
    "helloedge_auto",
    "hellosafari_16_0",
    "hellosafari_auto",
    "hello360_auto",
    "hello360_7_5",
    "hello360_11_0",
    "helloqq_auto",
    "helloqq_11_1",
    "hellochrome_100_psk",
    "hellochrome_112_psk_shuf",
    "hellochrome_114_padding_psk_shuf",
    "hellochrome_115_pq",
    "hellochrome_115_pq_psk",
    "hellochrome_120_pq",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FingerprintKind {
    Chrome,
    Firefox,
    Safari,
    Ios,
    Android,
    Edge,
    Browser360,
    Qq,
    Go,
    Randomized,
    RandomizedNoAlpn,
}

fn resolve_fingerprint(name: &str) -> Result<(FingerprintKind, bool)> {
    let name = name.trim().to_ascii_lowercase();
    if name.is_empty() {
        return Ok((FingerprintKind::Chrome, true));
    }
    if name == "unsafe" || !VALID_FINGERPRINTS.contains(&name.as_str()) {
        return Err(XrayError::Config(format!(
            "unknown \"fingerprint\": {name}"
        )));
    }
    let kind = match name.as_str() {
        "chrome" | "random" => FingerprintKind::Chrome,
        "firefox" => FingerprintKind::Firefox,
        "safari" => FingerprintKind::Safari,
        "ios" => FingerprintKind::Ios,
        "android" => FingerprintKind::Android,
        "edge" => FingerprintKind::Edge,
        "360" => FingerprintKind::Browser360,
        "qq" => FingerprintKind::Qq,
        "randomized" | "hellorandomizedalpn" => FingerprintKind::Randomized,
        "randomizednoalpn" | "hellorandomized" | "hellorandomizednoalpn" => {
            FingerprintKind::RandomizedNoAlpn
        }
        "hellogolang" => FingerprintKind::Go,
        other if other.starts_with("hellofirefox") => FingerprintKind::Firefox,
        other if other.starts_with("hellochrome") => FingerprintKind::Chrome,
        other if other.starts_with("hellosafari") => FingerprintKind::Safari,
        other if other.starts_with("helloios") => FingerprintKind::Ios,
        other if other.starts_with("helloandroid") => FingerprintKind::Android,
        other if other.starts_with("helloedge") => FingerprintKind::Edge,
        other if other.starts_with("hello360") => FingerprintKind::Browser360,
        other if other.starts_with("helloqq") => FingerprintKind::Qq,
        _ => {
            return Err(XrayError::Config(format!(
                "unknown \"fingerprint\": {name}"
            )));
        }
    };
    let supports_pq = if name.starts_with("hello") {
        matches!(
            name.as_str(),
            "hellogolang"
                | "hellofirefox_148"
                | "hellochrome_131"
                | "hellochrome_133"
                | "hellochrome_155"
                | "hellosafari_26_3"
                | "hellochrome_120"
                | "hellochrome_120_pq"
                | "hellochrome_115_pq"
                | "hellochrome_115_pq_psk"
        )
    } else {
        true
    };
    Ok((kind, supports_pq))
}

const CHROME_SUITES: &[u16] = &[
    0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c,
    0x009d, 0x002f, 0x0035,
];
const FIREFOX_SUITES: &[u16] = &[
    0x1301, 0x1303, 0x1302, 0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030, 0xc00a, 0xc009, 0xc013,
    0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
];
const SAFARI_SUITES: &[u16] = &[
    0x1301, 0x1302, 0x1303, 0xc02c, 0xc02b, 0xcca9, 0xc030, 0xc02f, 0xcca8, 0xc00a, 0xc009, 0xc014,
    0xc013, 0x009d, 0x009c, 0x0035, 0x002f,
];

fn profile_suites(kind: FingerprintKind) -> &'static [u16] {
    match kind {
        FingerprintKind::Firefox => FIREFOX_SUITES,
        FingerprintKind::Safari | FingerprintKind::Ios => SAFARI_SUITES,
        _ => CHROME_SUITES,
    }
}

fn provider(cfg: &TLSConfig) -> Result<Arc<CryptoProvider>> {
    // The workspace enables only rustls's ring provider; rustls deprecates this
    // entry point in favour of its optional aws-lc-rs backend.
    #[allow(deprecated)]
    let mut provider = ring::default_provider();
    let (kind, supports_pq) = resolve_fingerprint(&cfg.Fingerprint)?;
    let suite_names: Vec<&str> = cfg
        .CipherSuites
        .split(':')
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .collect();
    if !suite_names.is_empty() {
        // Go's CipherSuites setting only selects TLS 1.2 suites; unknown names
        // are ignored and an all-unknown list falls back to the defaults.
        let matches = |suite: &SupportedCipherSuite| {
            suite.tls13().is_none()
                && suite
                    .suite()
                    .as_str()
                    .is_some_and(|name| suite_names.contains(&name))
        };
        if provider.cipher_suites.iter().any(matches) {
            provider
                .cipher_suites
                .retain(|suite| suite.tls13().is_some() || matches(suite));
        } else if !suite_names
            .iter()
            .any(|name| name.starts_with("TLS_AES_") || name.starts_with("TLS_CHACHA20_"))
        {
            tracing::warn!("no supported TLS 1.2 cipherSuites; using defaults");
        }
    }
    if !matches!(kind, FingerprintKind::Go) {
        let order = profile_suites(kind);
        let mut reordered: Vec<SupportedCipherSuite> = Vec::new();
        for id in order {
            if let Some(suite) = provider
                .cipher_suites
                .iter()
                .find(|s| u16::from(s.suite()) == *id)
                && !reordered.iter().any(|s| s.suite() == suite.suite())
            {
                reordered.push(*suite);
            }
        }
        for suite in &provider.cipher_suites {
            if !reordered.iter().any(|s| s.suite() == suite.suite()) {
                reordered.push(*suite);
            }
        }
        provider.cipher_suites = reordered;
        if matches!(
            kind,
            FingerprintKind::Randomized | FingerprintKind::RandomizedNoAlpn
        ) {
            provider.cipher_suites.shuffle(&mut rand::thread_rng());
        }
    }
    use ring::kx_group::{SECP256R1, SECP384R1, X25519};
    if !cfg.CurvePreferences.is_empty() {
        let mut groups: Vec<&'static dyn SupportedKxGroup> = Vec::new();
        for name in &cfg.CurvePreferences {
            let group: Option<&'static dyn SupportedKxGroup> =
                match name.to_ascii_lowercase().as_str() {
                    "x25519" => Some(X25519),
                    "x25519mlkem768" | "x25519_mlkem768" => Some(X25519MLKEM768),
                    "curvep256" | "p256" | "secp256r1" => Some(SECP256R1),
                    "curvep384" | "p384" | "secp384r1" => Some(SECP384R1),
                    other => {
                        tracing::warn!(curve = other, "unsupported TLS curve name");
                        None
                    }
                };
            if let Some(group) = group
                && !groups.iter().any(|g| g.name() == group.name())
            {
                groups.push(group);
            }
        }
        if !groups.is_empty() {
            provider.kx_groups = groups;
        }
    } else {
        let mut groups: Vec<&'static dyn SupportedKxGroup> = Vec::new();
        if supports_pq {
            groups.push(X25519MLKEM768);
        }
        groups.push(X25519);
        groups.push(SECP256R1);
        groups.push(SECP384R1);
        if matches!(
            kind,
            FingerprintKind::Randomized | FingerprintKind::RandomizedNoAlpn
        ) {
            groups.shuffle(&mut rand::thread_rng());
        }
        provider.kx_groups = groups;
    }
    Ok(Arc::new(provider))
}

fn parse_alpn_values(raw: &[String]) -> Result<Vec<Vec<u8>>> {
    let mut size = 0;
    raw.iter()
        .map(|name| {
            size += 1 + name.len();
            if name.is_empty() || name.len() > 255 || size > 65533 {
                return Err(XrayError::Config("invalid TLS ALPN list".into()));
            }
            Ok(name.as_bytes().to_vec())
        })
        .collect()
}

fn client_alpn(cfg: &TLSConfig) -> Result<Vec<Vec<u8>>> {
    let (kind, _) = resolve_fingerprint(&cfg.Fingerprint)?;
    if matches!(kind, FingerprintKind::RandomizedNoAlpn) {
        return Ok(Vec::new());
    }
    if matches!(kind, FingerprintKind::Randomized) && cfg.ALPN.is_empty() {
        return Ok(Vec::new());
    }
    if cfg.ALPN.is_empty() {
        return Ok(vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
    }
    parse_alpn_values(&cfg.ALPN)
}

fn alpn(cfg: &TLSConfig) -> Result<Vec<Vec<u8>>> {
    if cfg.ALPN.is_empty() {
        return Ok(vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
    }
    let mut size = 0;
    cfg.ALPN
        .iter()
        .map(|name| {
            size += 1 + name.len();
            if name.is_empty() || name.len() > 255 || size > 65533 {
                return Err(XrayError::Config("invalid TLS ALPN list".into()));
            }
            Ok(name.as_bytes().to_vec())
        })
        .collect()
}

#[derive(Debug)]
struct KeyLog(Mutex<fs::File>);

impl rustls::KeyLog for KeyLog {
    fn log(&self, label: &str, client_random: &[u8], secret: &[u8]) {
        let mut line = Zeroizing::new(format!("{label} {} ", hex::encode(client_random)));
        use fmt::Write as _;
        for byte in secret {
            let _ = write!(line, "{byte:02x}");
        }
        line.push('\n');
        if let Ok(mut file) = self.0.lock()
            && let Err(error) = file.write_all(line.as_bytes())
        {
            tracing::warn!(%error, "cannot write TLS key log");
        }
    }
}

fn set_key_log(log: &mut Arc<dyn rustls::KeyLog>, path: &str) {
    if path.is_empty() || path == "none" {
        return;
    }
    let mut opts = fs::OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    match opts.open(path) {
        Ok(file) => *log = Arc::new(KeyLog(Mutex::new(file))),
        Err(error) => tracing::warn!(%error, path, "cannot open TLS master key log"),
    }
}

fn cert_dir() -> Option<PathBuf> {
    std::env::var_os("xray.location.cert")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("XRAY_LOCATION_CERT").map(PathBuf::from))
        .or_else(|| {
            std::env::current_exe()
                .ok()?
                .parent()
                .map(Path::to_path_buf)
        })
}

fn pem(path: &str, lines: &[String]) -> Result<Vec<u8>> {
    if path.is_empty() {
        Ok(lines.join("\n").into_bytes())
    } else {
        let resolved = if Path::new(path).is_absolute() {
            PathBuf::from(path)
        } else {
            cert_dir().unwrap_or_default().join(path)
        };
        fs::read(&resolved).map_err(|e| {
            XrayError::Config(format!("cannot read TLS file {}: {e}", resolved.display()))
        })
    }
}

fn certificates(entry: &TLSCertConfig) -> Result<Vec<CertificateDer<'static>>> {
    let data = pem(&entry.CertFile, &entry.CertStr)?;
    let chain = rustls_pemfile::certs(&mut &data[..]).collect::<io::Result<Vec<_>>>()?;
    if chain.is_empty() {
        return Err(XrayError::Config("no TLS certificate in PEM".into()));
    }
    Ok(chain)
}

fn private_key(entry: &TLSCertConfig) -> Result<PrivateKeyDer<'static>> {
    let data = Zeroizing::new(pem(&entry.KeyFile, &entry.KeyStr)?);
    let key = rustls_pemfile::private_key(&mut &data[..])?
        .ok_or_else(|| XrayError::Config("no TLS private key in PEM".into()))?;
    // Xray's cert.ToPEM labels PKCS#8 keys as RSA PRIVATE KEY even for P-256.
    if matches!(key, PrivateKeyDer::Pkcs1(_)) {
        let detected = PrivateKeyDer::try_from(key.secret_der()).map_err(tls_error)?;
        if !matches!(detected, PrivateKeyDer::Pkcs1(_)) {
            return Ok(detected.clone_key());
        }
    }
    Ok(key)
}

fn roots(cfg: &TLSConfig) -> Result<RootCertStore> {
    let mut roots = RootCertStore::empty();
    if !cfg.DisableSystemRoot {
        if cfg.UseSystemCA {
            roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
        }
        if roots.is_empty() {
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        }
    }
    for entry in &cfg.Certs {
        for cert in certificates(entry)? {
            roots.add(cert).map_err(tls_error)?;
        }
    }
    Ok(roots)
}

fn values(raw: &[String]) -> impl Iterator<Item = &str> {
    raw.iter()
        .flat_map(|s| s.split(','))
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

type Hash = [u8; 32];

fn hex_pins(raw: &[String]) -> Result<Vec<Hash>> {
    values(raw)
        .map(|s| {
            let invalid = || XrayError::Config("invalid SHA-256 TLS certificate pin".into());
            let mut out = [0; 32];
            hex::decode_to_slice(s.replace(':', ""), &mut out).map_err(|_| invalid())?;
            Ok(out)
        })
        .collect()
}

fn pins(raw: &[String]) -> Result<Vec<Hash>> {
    values(raw)
        .map(|s| {
            let invalid = || XrayError::Config("invalid SHA-256 TLS certificate pin".into());
            if s.len() == 64 || s.contains(':') {
                let mut out = [0; 32];
                hex::decode_to_slice(s.replace(':', ""), &mut out).map_err(|_| invalid())?;
                Ok(out)
            } else {
                STANDARD
                    .decode(s)
                    .or_else(|_| STANDARD_NO_PAD.decode(s))
                    .map_err(|_| invalid())?
                    .try_into()
                    .map_err(|_| invalid())
            }
        })
        .collect()
}

fn matches_pin(pins: &[Hash], hash: &Hash) -> bool {
    pins.iter().any(|pin| pin.ct_eq(hash).into())
}

fn chain_hash(mut hash: Hash, rest: &[CertificateDer<'_>]) -> Hash {
    for cert in rest {
        hash = Sha256::new()
            .chain_update(hash)
            .chain_update(Sha256::digest(cert))
            .finalize()
            .into();
    }
    hash
}

fn valid_ca(der: &CertificateDer<'_>, now: UnixTime) -> bool {
    let Ok(([], cert)) = parse_x509_certificate(der) else {
        return false;
    };
    let Ok(seconds) = i64::try_from(now.as_secs()) else {
        return false;
    };
    cert.is_ca()
        && cert.validity().not_before.timestamp() <= seconds
        && seconds <= cert.validity().not_after.timestamp()
        && cert
            .key_usage()
            .is_ok_and(|usage| usage.is_none_or(|u| u.value.key_cert_sign()))
}

#[derive(Debug)]
struct Verifier {
    algorithms: WebPkiSupportedAlgorithms,
    roots: RootCertStore,
    cert_pins: Vec<Hash>,
    chain_pins: Vec<Hash>,
    names: Vec<ServerName<'static>>,
}

impl ServerCertVerifier for Verifier {
    fn verify_server_cert(
        &self,
        leaf: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        _ocsp: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        let cert = ParsedCertificate::try_from(leaf)?;
        let mut roots = &self.roots;
        let mut pinned_roots;
        if !self.cert_pins.is_empty() || !self.chain_pins.is_empty() {
            let hash = Sha256::digest(leaf).into();
            if !self.chain_pins.is_empty()
                && !matches_pin(&self.chain_pins, &chain_hash(hash, intermediates))
            {
                return Err(rustls::Error::General(
                    "TLS certificate chain pin mismatch".into(),
                ));
            }
            // A leaf pin authenticates the exact certificate regardless of its
            // name. A CA pin only restricts the trust anchor, never the leaf.
            if self.cert_pins.is_empty() || matches_pin(&self.cert_pins, &hash) {
                return Ok(ServerCertVerified::assertion());
            }
            let ca = intermediates
                .iter()
                .find(|ca| {
                    matches_pin(&self.cert_pins, &Sha256::digest(ca.as_ref()).into())
                        && valid_ca(ca, now)
                })
                .ok_or_else(|| rustls::Error::General("TLS certificate pin mismatch".into()))?;
            pinned_roots = RootCertStore::empty();
            pinned_roots.add(ca.clone())?;
            roots = &pinned_roots;
        }
        verify_server_cert_signed_by_trust_anchor(
            &cert,
            roots,
            intermediates,
            now,
            self.algorithms.all,
        )?;
        if self.names.is_empty() {
            verify_server_name(&cert, server_name)?;
        } else if !self
            .names
            .iter()
            .any(|name| verify_server_name(&cert, name).is_ok())
        {
            return Err(rustls::Error::General(
                "TLS verifyPeerCertByName mismatch".into(),
            ));
        }
        Ok(ServerCertVerified::assertion())
    }

    // Pinning changes trust, not proof of key possession.
    fn verify_tls12_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        crypto::verify_tls12_signature(msg, cert, sig, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        crypto::verify_tls13_signature(msg, cert, sig, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

fn parse_name(name: &str) -> Result<ServerName<'static>> {
    let name = name
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(name);
    ServerName::try_from(name)
        .map(|s| s.to_owned())
        .map_err(|_| XrayError::Config(format!("invalid TLS server name {name:?}")))
}

fn configured_server_name(cfg: &TLSConfig) -> Option<&str> {
    (!cfg.ServerName.is_empty() && !cfg.ServerName.eq_ignore_ascii_case("fromMitm"))
        .then_some(cfg.ServerName.as_str())
}

#[allow(clippy::too_many_arguments)]
fn build_client_config(
    cfg: &TLSConfig,
    provider: &Arc<CryptoProvider>,
    roots: RootCertStore,
    cert_pins: &[Hash],
    chain_pins: &[Hash],
    names: &[ServerName<'static>],
    alpn: &[Vec<u8>],
    ech_mode: Option<EchMode>,
) -> Result<ClientConfig> {
    let builder = ClientConfig::builder_with_provider(provider.clone());
    let builder = match ech_mode {
        Some(mode) => builder.with_ech(mode).map_err(tls_error)?,
        None => builder
            .with_protocol_versions(versions(cfg)?)
            .map_err(tls_error)?,
    };
    let algorithms = provider.signature_verification_algorithms;
    let mut config = if cert_pins.is_empty() && chain_pins.is_empty() && names.is_empty() {
        builder.with_root_certificates(roots)
    } else {
        let roots = if cert_pins.is_empty() && chain_pins.is_empty() && !names.is_empty() {
            roots
        } else {
            RootCertStore::empty()
        };
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(Verifier {
                algorithms,
                roots,
                cert_pins: cert_pins.to_vec(),
                chain_pins: chain_pins.to_vec(),
                names: names.to_vec(),
            }))
    }
    .with_no_client_auth();
    config.alpn_protocols = alpn.to_vec();
    if !cfg.EnableSessionResumption {
        config.resumption = rustls::client::Resumption::disabled();
    }
    set_key_log(&mut config.key_log, &cfg.MasterKeyLog);
    Ok(config)
}

struct EchClient {
    cfg: TLSConfig,
    provider: Arc<CryptoProvider>,
    roots: RootCertStore,
    cert_pins: Vec<Hash>,
    chain_pins: Vec<Hash>,
    names: Vec<ServerName<'static>>,
    alpn: Vec<Vec<u8>>,
    cache: Mutex<Option<(Vec<u8>, TlsConnector)>>,
}

impl EchClient {
    async fn connector(&self, name: &ServerName<'static>) -> Result<TlsConnector> {
        let server_name = match name {
            ServerName::DnsName(dns) => dns.as_ref(),
            _ => "",
        };
        let bytes = ech::resolve_config_list(
            &self.cfg.ECHConfigList,
            server_name,
            self.cfg.ECHSocketSettings.as_deref(),
        )
        .await?;
        if let Some((cached, connector)) = self.cache.lock().ok().and_then(|c| c.clone())
            && cached == bytes
        {
            return Ok(connector);
        }
        let ech_config =
            RustlsEchConfig::new(EchConfigListBytes::from(bytes.as_ref()), ech::HPKE_SUITES)
                .map_err(tls_error)?;
        let config = build_client_config(
            &self.cfg,
            &self.provider,
            self.roots.clone(),
            &self.cert_pins,
            &self.chain_pins,
            &self.names,
            &self.alpn,
            Some(EchMode::Enable(ech_config)),
        )?;
        let connector = TlsConnector::from(Arc::new(config));
        if let Ok(mut cache) = self.cache.lock() {
            *cache = Some((bytes, connector.clone()));
        }
        Ok(connector)
    }
}

/// Reusable client handshake configuration, including a per-endpoint session cache.
#[derive(Clone)]
pub struct TlsClient {
    connector: TlsConnector,
    name: Option<ServerName<'static>>,
    ech: Option<Arc<EchClient>>,
}

impl TlsClient {
    /// Load trust anchors, parse pins and validate TLS settings once at startup.
    pub fn new(cfg: &TLSConfig) -> Result<Self> {
        if cfg.AllowInsecure {
            return Err(XrayError::Config(
                "removed feature: \"allowInsecure\"; use \"pinnedPeerCertSha256\"(pcs) and \"verifyPeerCertByName\"(vcn)".into(),
            ));
        }
        let provider = provider(cfg)?;
        let cert_pins = hex_pins(&cfg.PinnedPeerCertSha256)?;
        let chain_pins = pins(&cfg.pinned_peer_certificate_chain_sha256)?;
        let names = values(&cfg.VerifyPeerCertByName)
            .map(parse_name)
            .collect::<Result<Vec<_>>>()?;
        let roots = roots(cfg)?;
        let alpn = client_alpn(cfg)?;
        let config = build_client_config(
            cfg,
            &provider,
            roots.clone(),
            &cert_pins,
            &chain_pins,
            &names,
            &alpn,
            None,
        )?;
        let name = configured_server_name(cfg).map(parse_name).transpose()?;
        let ech = if !cfg.ECHConfigList.is_empty() {
            Some(Arc::new(EchClient {
                cfg: cfg.clone(),
                provider,
                roots,
                cert_pins,
                chain_pins,
                names,
                alpn,
                cache: Mutex::new(None),
            }))
        } else {
            None
        };
        Ok(Self {
            connector: TlsConnector::from(Arc::new(config)),
            name,
            ech,
        })
    }

    /// Use the destination as the identity unless serverName overrides it.
    pub async fn connect(
        &self,
        stream: BoxedStream,
        server_name: &str,
        vision_compatible: bool,
    ) -> Result<BoxedStream> {
        let name = match &self.name {
            Some(name) => name.clone(),
            None => parse_name(server_name)?,
        };
        let connector = match &self.ech {
            Some(ech) => ech.connector(&name).await?,
            None => self.connector.clone(),
        };
        let mut sni = match &name {
            ServerName::DnsName(dns) => Some(dns.as_ref().to_owned()),
            _ => None,
        };
        let stream = if vision_compatible {
            record_limited(stream, sni.take())
        } else {
            stream
        };
        let stream = connector.connect(name, stream).await.map_err(tls_error)?;
        Ok(established(stream.into(), sni, vision_compatible))
    }
}

/// Connect with a one-off client configuration.
pub async fn UClient(
    stream: BoxedStream,
    server_name: &str,
    cfg: &TLSConfig,
    vision_compatible: bool,
) -> Result<BoxedStream> {
    TlsClient::new(cfg)?
        .connect(stream, server_name, vision_compatible)
        .await
}

// Use the same key loader as rustls for issuer keys. This supports SEC1 and
// PKCS#1 in addition to the PKCS#8 accepted directly by rcgen's ring backend.
struct CaSigner {
    signer: Box<dyn Signer>,
    public: Vec<u8>,
    algorithm: &'static rcgen::SignatureAlgorithm,
}

impl rcgen::RemoteKeyPair for CaSigner {
    fn public_key(&self) -> &[u8] {
        &self.public
    }
    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        self.algorithm
    }
    fn sign(&self, message: &[u8]) -> std::result::Result<Vec<u8>, rcgen::Error> {
        self.signer
            .sign(message)
            .map_err(|_| rcgen::Error::RemoteKeyError)
    }
}

struct Authority {
    issuer: rcgen::Certificate,
    key: KeyPair,
    chain: Vec<CertificateDer<'static>>,
}

impl Authority {
    fn new(pair: CertifiedKey, build_chain: bool) -> Result<Self> {
        let ca = &pair.cert[0];
        if !valid_ca(ca, UnixTime::now()) {
            return Err(XrayError::Config(
                "invalid or expired TLS issuing CA".into(),
            ));
        }
        let (_, cert) = parse_x509_certificate(ca).map_err(tls_error)?;
        let public = cert.public_key().subject_public_key.data.to_vec();
        let (signer, algorithm) = [
            (
                SignatureScheme::ECDSA_NISTP256_SHA256,
                &rcgen::PKCS_ECDSA_P256_SHA256,
            ),
            (
                SignatureScheme::ECDSA_NISTP384_SHA384,
                &rcgen::PKCS_ECDSA_P384_SHA384,
            ),
            (SignatureScheme::ED25519, &rcgen::PKCS_ED25519),
            (SignatureScheme::RSA_PKCS1_SHA256, &rcgen::PKCS_RSA_SHA256),
        ]
        .into_iter()
        .find_map(|(scheme, alg)| pair.key.choose_scheme(&[scheme]).map(|s| (s, alg)))
        .ok_or_else(|| XrayError::Config("unsupported TLS issuing key".into()))?;
        let key = KeyPair::from_remote(Box::new(CaSigner {
            signer,
            public,
            algorithm,
        }))
        .map_err(tls_error)?;
        let issuer = CertificateParams::from_ca_cert_der(ca)
            .map_err(tls_error)?
            .self_signed(&key)
            .map_err(tls_error)?;
        let chain = if build_chain { pair.cert } else { Vec::new() };
        Ok(Self { issuer, key, chain })
    }

    fn issue(&self, name: &str, now: OffsetDateTime, provider: &CryptoProvider) -> Result<Issued> {
        let mut params = CertificateParams::new(vec![name.to_owned()]).map_err(tls_error)?;
        params.distinguished_name.push(DnType::CommonName, name);
        params.not_before = (now - Duration::HOUR).max(self.issuer.params().not_before);
        params.not_after = (now + Duration::HOUR).min(self.issuer.params().not_after);
        let expires = params.not_after;
        if expires <= now {
            return Err(XrayError::Tls("expired TLS issuing CA".into()));
        }
        params.key_usages = vec![
            KeyUsagePurpose::KeyEncipherment,
            KeyUsagePurpose::DigitalSignature,
        ];
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        params.use_authority_key_identifier_extension = true;
        let key = KeyPair::generate().map_err(tls_error)?;
        let cert = params
            .signed_by(&key, &self.issuer, &self.key)
            .map_err(tls_error)?;
        let mut chain = Vec::with_capacity(1 + self.chain.len());
        chain.push(cert.into());
        chain.extend_from_slice(&self.chain);
        let pair = CertifiedKey::from_der(
            chain,
            key.serialize_der().try_into().map_err(tls_error)?,
            provider,
        )
        .map_err(tls_error)?;
        Ok(Issued {
            key: Arc::new(pair),
            expires,
        })
    }
}

struct Issued {
    key: Arc<CertifiedKey>,
    expires: OffsetDateTime,
}

struct IdentityState {
    names: Vec<String>,
    key: Arc<CertifiedKey>,
}

fn certificate_names(pair: &CertifiedKey) -> Result<Vec<String>> {
    let (_, cert) = parse_x509_certificate(&pair.cert[0]).map_err(tls_error)?;
    let mut names: Vec<_> = cert
        .subject()
        .iter_common_name()
        .filter_map(|s| s.as_str().ok())
        .map(str::to_ascii_lowercase)
        .collect();
    if let Some(san) = cert.subject_alternative_name().map_err(tls_error)? {
        for name in &san.value.general_names {
            if let GeneralName::DNSName(name) = name {
                names.push(name.to_ascii_lowercase());
            }
        }
    }
    Ok(names)
}

/// Resolve a certificate/key path the same way as `pem()`.
fn cert_file_path(path: &str) -> PathBuf {
    if Path::new(path).is_absolute() {
        PathBuf::from(path)
    } else {
        cert_dir().unwrap_or_default().join(path)
    }
}

fn pair_from_pem_bytes(
    cert_data: &[u8],
    key_data: &[u8],
    provider: &CryptoProvider,
) -> Result<Arc<CertifiedKey>> {
    let chain = rustls_pemfile::certs(&mut &cert_data[..]).collect::<io::Result<Vec<_>>>()?;
    if chain.is_empty() {
        return Err(XrayError::Config("no TLS certificate in PEM".into()));
    }
    let key_data = Zeroizing::new(key_data.to_vec());
    let mut key = rustls_pemfile::private_key(&mut &key_data[..])?
        .ok_or_else(|| XrayError::Config("no TLS private key in PEM".into()))?;
    if matches!(key, PrivateKeyDer::Pkcs1(_)) {
        let detected = PrivateKeyDer::try_from(key.secret_der()).map_err(tls_error)?;
        if !matches!(detected, PrivateKeyDer::Pkcs1(_)) {
            key = detected.clone_key();
        }
    }
    let pair = CertifiedKey::from_der(chain, key, provider).map_err(tls_error)?;
    Ok(Arc::new(pair))
}

struct ReloadFiles {
    entry: TLSCertConfig,
    provider: Arc<CryptoProvider>,
    interval: StdDuration,
    state: Arc<RwLock<IdentityState>>,
    last_check: Mutex<Instant>,
    last_raw: Mutex<Option<(Vec<u8>, Vec<u8>)>>,
}

impl ReloadFiles {
    fn read_raw_files(&self) -> Option<(Vec<u8>, Vec<u8>)> {
        if self.entry.CertFile.is_empty() || self.entry.KeyFile.is_empty() {
            return None;
        }
        let cert = fs::read(cert_file_path(&self.entry.CertFile)).ok()?;
        let key = fs::read(cert_file_path(&self.entry.KeyFile)).ok()?;
        Some((cert, key))
    }

    fn reload_sync(&self) -> Option<Arc<CertifiedKey>> {
        let raw = self.read_raw_files()?;
        let changed = {
            let mut last = self.last_raw.lock().ok()?;
            if last.as_ref() == Some(&raw) {
                false
            } else {
                *last = Some(raw.clone());
                true
            }
        };
        if !changed {
            return None;
        }
        match pair_from_pem_bytes(&raw.0, &raw.1, &self.provider) {
            Ok(key) => Some(key),
            Err(error) => {
                tracing::warn!(%error, "ignoring invalid reloaded TLS certificate");
                None
            }
        }
    }

    fn update_state(&self, key: Arc<CertifiedKey>) {
        let Ok(names) = certificate_names(&key) else {
            return;
        };
        if let Ok(mut state) = self.state.write() {
            *state = IdentityState { names, key };
        }
    }

    fn set_ocsp(&self, ocsp: Vec<u8>) {
        let Ok(state) = self.state.read() else {
            return;
        };
        let old = state.key.clone();
        drop(state);
        if old.ocsp.as_deref() == Some(ocsp.as_slice()) {
            return;
        }
        let updated = Arc::new(CertifiedKey {
            cert: old.cert.clone(),
            key: old.key.clone(),
            ocsp: Some(ocsp),
        });
        if let Ok(mut state) = self.state.write() {
            state.key = updated;
        }
    }

    async fn tick_async(&self) {
        if let Some(new_key) = self.reload_sync() {
            self.update_state(new_key);
        }
        if self.entry.OcspStapling != 0 {
            let current = self.state.read().ok().map(|state| state.key.clone());
            if let Some(current) = current {
                match fetch_ocsp(&current).await {
                    Ok(ocsp) => self.set_ocsp(ocsp),
                    Err(error) => tracing::warn!(%error, "ignoring invalid OCSP"),
                }
            }
        }
        if let Ok(mut last) = self.last_check.lock() {
            *last = Instant::now();
        }
    }
}

struct Identity {
    state: Arc<RwLock<IdentityState>>,
    reload: Option<Arc<ReloadFiles>>,
}

impl Identity {
    fn new(
        pair: CertifiedKey,
        entry: Option<&TLSCertConfig>,
        provider: Arc<CryptoProvider>,
    ) -> Result<Self> {
        let names = certificate_names(&pair)?;
        let state = Arc::new(RwLock::new(IdentityState {
            names,
            key: Arc::new(pair),
        }));
        let reload = match entry {
            Some(entry)
                if !entry.OneTimeLoading
                    && (entry.OcspStapling != 0
                        || (!entry.CertFile.is_empty() && !entry.KeyFile.is_empty())) =>
            {
                let interval_secs = if entry.OcspStapling != 0 {
                    entry.OcspStapling
                } else {
                    3600
                };
                let initial_raw = if !entry.CertFile.is_empty() && !entry.KeyFile.is_empty() {
                    let cert = fs::read(cert_file_path(&entry.CertFile)).ok();
                    let key = fs::read(cert_file_path(&entry.KeyFile)).ok();
                    cert.zip(key)
                } else {
                    None
                };
                Some(Arc::new(ReloadFiles {
                    entry: entry.clone(),
                    provider,
                    interval: StdDuration::from_secs(interval_secs),
                    state: state.clone(),
                    last_check: Mutex::new(Instant::now()),
                    last_raw: Mutex::new(initial_raw),
                }))
            }
            _ => None,
        };
        Ok(Self { state, reload })
    }

    fn refresh_if_due(&self) {
        let Some(reload) = &self.reload else {
            return;
        };
        let now = Instant::now();
        let due = reload
            .last_check
            .lock()
            .ok()
            .is_some_and(|last| now.duration_since(*last) >= reload.interval);
        if !due {
            return;
        }
        if let Ok(mut last) = reload.last_check.lock() {
            *last = now;
        }
        if let Some(new_key) = reload.reload_sync() {
            reload.update_state(new_key);
        }
    }

    fn key(&self) -> Option<Arc<CertifiedKey>> {
        self.state.read().ok().map(|state| state.key.clone())
    }

    fn matches(&self, sni: &str) -> bool {
        let Ok(state) = self.state.read() else {
            return false;
        };
        state.names.iter().any(|name| {
            name.eq_ignore_ascii_case(sni)
                || name.strip_prefix("*.").is_some_and(|suffix| {
                    sni.split_once('.')
                        .is_some_and(|(_, rest)| suffix.eq_ignore_ascii_case(rest))
                })
        })
    }
}

// ---- OCSP stapling ----

fn der_tlv<'a>(data: &'a [u8], at: &mut usize) -> Result<(u8, &'a [u8])> {
    let tag = *data
        .get(*at)
        .ok_or_else(|| XrayError::Tls("truncated DER".into()))?;
    *at += 1;
    let first = *data
        .get(*at)
        .ok_or_else(|| XrayError::Tls("truncated DER length".into()))?;
    *at += 1;
    let len = if first < 0x80 {
        usize::from(first)
    } else {
        let n = usize::from(first & 0x7f);
        if n == 0 || n > 4 {
            return Err(XrayError::Tls("invalid DER length".into()));
        }
        let mut value = 0usize;
        for _ in 0..n {
            let b = *data
                .get(*at)
                .ok_or_else(|| XrayError::Tls("truncated DER length".into()))?;
            *at += 1;
            value = (value << 8) | usize::from(b);
        }
        value
    };
    let end = at
        .checked_add(len)
        .ok_or_else(|| XrayError::Tls("DER length overflow".into()))?;
    let content = data
        .get(*at..end)
        .ok_or_else(|| XrayError::Tls("truncated DER value".into()))?;
    *at = end;
    Ok((tag, content))
}

fn der_push_len(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(len as u8);
        return;
    }
    let bytes = len.to_be_bytes();
    let start = bytes
        .iter()
        .position(|b| *b != 0)
        .unwrap_or(bytes.len() - 1);
    out.push(0x80 | (bytes.len() - start) as u8);
    out.extend_from_slice(&bytes[start..]);
}

fn der_tlv_bytes(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len() + 6);
    out.push(tag);
    der_push_len(&mut out, content.len());
    out.extend_from_slice(content);
    out
}

fn der_seq(items: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    for item in items {
        body.extend_from_slice(item);
    }
    der_tlv_bytes(0x30, &body)
}

fn der_integer(mut bytes: &[u8]) -> Vec<u8> {
    while bytes.len() > 1 && bytes[0] == 0 {
        bytes = &bytes[1..];
    }
    let mut content = Vec::new();
    if bytes.is_empty() || bytes[0] & 0x80 != 0 {
        content.push(0);
    }
    content.extend_from_slice(bytes);
    der_tlv_bytes(0x02, &content)
}

fn parse_aia_urls(der: &[u8]) -> Result<(Option<String>, Option<String>)> {
    let (_, cert) = parse_x509_certificate(der).map_err(tls_error)?;
    let mut ocsp = None;
    let mut ca_issuers = None;
    for ext in cert.extensions() {
        if ext.oid.to_id_string() != "1.3.6.1.5.5.7.1.1" {
            continue;
        }
        let mut outer_at = 0;
        let Ok((tag, seq)) = der_tlv(ext.value, &mut outer_at) else {
            continue;
        };
        if tag != 0x30 {
            continue;
        }
        let mut at = 0;
        while at < seq.len() {
            let Ok((tag, desc)) = der_tlv(seq, &mut at) else {
                break;
            };
            if tag != 0x30 {
                continue;
            }
            let mut inner = 0;
            let Ok((oid_tag, oid)) = der_tlv(desc, &mut inner) else {
                continue;
            };
            let Ok((name_tag, name)) = der_tlv(desc, &mut inner) else {
                continue;
            };
            if oid_tag != 0x06 || name_tag != 0x86 {
                continue;
            }
            let url = String::from_utf8_lossy(name).into_owned();
            if oid == [0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01] {
                ocsp = Some(url);
            } else if oid == [0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x02] {
                ca_issuers = Some(url);
            }
        }
    }
    Ok((ocsp, ca_issuers))
}

fn build_ocsp_request(leaf_der: &[u8], issuer_der: &[u8]) -> Result<Vec<u8>> {
    let (_, leaf) = parse_x509_certificate(leaf_der).map_err(tls_error)?;
    let (_, issuer) = parse_x509_certificate(issuer_der).map_err(tls_error)?;
    let name_hash = Sha1::digest(leaf.issuer().as_raw());
    let key_hash = Sha1::digest(issuer.public_key().subject_public_key.data.as_ref());
    let sha1_oid = der_tlv_bytes(0x06, &[0x2b, 0x0e, 0x03, 0x02, 0x1a]);
    let null = der_tlv_bytes(0x05, &[]);
    let alg = der_seq(&[sha1_oid, null]);
    let cert_id = der_seq(&[
        alg,
        der_tlv_bytes(0x04, &name_hash),
        der_tlv_bytes(0x04, &key_hash),
        der_integer(leaf.raw_serial()),
    ]);
    let request = der_seq(&[cert_id]);
    let request_list = der_seq(&[request]);
    let tbs_request = der_seq(&[request_list]);
    Ok(der_seq(&[tbs_request]))
}

async fn fetch_issuer_cert(url: &str) -> Result<Vec<u8>> {
    let client = reqwest::Client::builder()
        .timeout(StdDuration::from_secs(10))
        .no_proxy()
        .build()
        .map_err(tls_error)?;
    let response = client
        .get(url)
        .send()
        .await
        .map_err(|e| XrayError::Tls(format!("issuer fetch failed: {e}")))?;
    if !response.status().is_success() {
        return Err(XrayError::Tls("issuer fetch failed".into()));
    }
    let bytes = response
        .bytes()
        .await
        .map_err(|e| XrayError::Tls(format!("issuer fetch failed: {e}")))?;
    if bytes.starts_with(b"-----BEGIN") {
        let certs = rustls_pemfile::certs(&mut &bytes[..]).collect::<io::Result<Vec<_>>>()?;
        certs
            .first()
            .map(|cert| cert.as_ref().to_vec())
            .ok_or_else(|| XrayError::Tls("issuer certificate not found".into()))
    } else {
        Ok(bytes.to_vec())
    }
}

async fn fetch_ocsp(cert: &CertifiedKey) -> Result<Vec<u8>> {
    let leaf = cert
        .cert
        .first()
        .ok_or_else(|| XrayError::Tls("no certificate for OCSP".into()))?;
    let (ocsp_url, ca_url) = parse_aia_urls(leaf.as_ref())?;
    let ocsp_url =
        ocsp_url.ok_or_else(|| XrayError::Tls("no OCSP server specified in cert".into()))?;
    let issuer = if let Some(issuer) = cert.cert.get(1) {
        issuer.as_ref().to_vec()
    } else {
        let url = ca_url.ok_or_else(|| XrayError::Tls("no issuing certificate URL".into()))?;
        fetch_issuer_cert(&url).await?
    };
    let request = build_ocsp_request(leaf.as_ref(), &issuer)?;
    let client = reqwest::Client::builder()
        .timeout(StdDuration::from_secs(10))
        .no_proxy()
        .build()
        .map_err(tls_error)?;
    let response = client
        .post(&ocsp_url)
        .header("Content-Type", "application/ocsp-request")
        .body(request)
        .send()
        .await
        .map_err(|e| XrayError::Tls(format!("OCSP request failed: {e}")))?;
    if !response.status().is_success() {
        return Err(XrayError::Tls("OCSP request failed".into()));
    }
    let bytes = response
        .bytes()
        .await
        .map_err(|e| XrayError::Tls(format!("OCSP response failed: {e}")))?;
    Ok(bytes.to_vec())
}

pub(crate) struct Resolver {
    provider: Arc<CryptoProvider>,
    identities: Vec<Identity>,
    authorities: Vec<Authority>,
    issued: Mutex<HashMap<String, Issued>>,
    reject_unknown: bool,
}

impl fmt::Debug for Resolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Resolver")
            .field("identities", &self.identities.len())
            .field("authorities", &self.authorities.len())
            .finish_non_exhaustive()
    }
}

impl Resolver {
    fn new(cfg: &TLSConfig, provider: Arc<CryptoProvider>) -> Result<Self> {
        let mut identities = Vec::new();
        let mut authorities = Vec::new();
        for entry in &cfg.Certs {
            if entry.Usage.eq_ignore_ascii_case("verify") {
                continue;
            }
            let pair = CertifiedKey::from_der(certificates(entry)?, private_key(entry)?, &provider)
                .map_err(tls_error)?;
            if entry.Usage.eq_ignore_ascii_case("issue") {
                authorities.push(Authority::new(pair, entry.BuildChain)?);
            } else {
                identities.push(Identity::new(pair, Some(entry), provider.clone())?);
            }
        }
        if cfg.Certs.is_empty() {
            let name = configured_server_name(cfg).unwrap_or("localhost");
            let generated =
                rcgen::generate_simple_self_signed(vec![name.to_owned()]).map_err(tls_error)?;
            let key = generated
                .key_pair
                .serialize_der()
                .try_into()
                .map_err(tls_error)?;
            let pair = CertifiedKey::from_der(vec![generated.cert.into()], key, &provider)
                .map_err(tls_error)?;
            identities.push(Identity::new(pair, None, provider.clone())?);
        } else if identities.is_empty() && authorities.is_empty() {
            return Err(XrayError::Config(
                "TLS server needs an encipherment or issue certificate".into(),
            ));
        }
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            for identity in &identities {
                let Some(reload) = &identity.reload else {
                    continue;
                };
                let weak = Arc::downgrade(reload);
                let interval = reload.interval;
                handle.spawn(async move {
                    loop {
                        let Some(reload) = weak.upgrade() else {
                            break;
                        };
                        reload.tick_async().await;
                        drop(reload);
                        tokio::time::sleep(interval).await;
                    }
                });
            }
        }
        Ok(Self {
            provider,
            identities,
            authorities,
            issued: Mutex::default(),
            reject_unknown: cfg.RejectUnknownSNI,
        })
    }

    fn issue(&self, name: &str) -> Option<Arc<CertifiedKey>> {
        const CACHE_LIMIT: usize = 256;
        let now = OffsetDateTime::now_utc();
        let renew = now + Duration::minutes(2);
        if let Some(cached) = self.issued.lock().ok()?.get(name)
            && cached.expires > renew
        {
            return Some(cached.key.clone());
        }
        let issued = self
            .authorities
            .iter()
            .find_map(|ca| ca.issue(name, now, &self.provider).ok())?;
        let key = issued.key.clone();
        let mut cache = self.issued.lock().ok()?;
        if cache.len() >= CACHE_LIMIT {
            cache.retain(|_, entry| entry.expires > renew);
            if cache.len() >= CACHE_LIMIT {
                let oldest = cache
                    .iter()
                    .min_by_key(|(_, entry)| entry.expires)?
                    .0
                    .clone();
                cache.remove(&oldest);
            }
        }
        cache.insert(name.to_owned(), issued);
        Some(key)
    }

    pub(crate) fn resolve_sni(&self, name: &str) -> Option<Arc<CertifiedKey>> {
        for identity in &self.identities {
            identity.refresh_if_due();
        }
        if !self.authorities.is_empty() {
            return self.issue(name);
        }
        let selected = self.identities.iter().find(|id| id.matches(name));
        let selected = if self.reject_unknown {
            selected
        } else {
            selected.or_else(|| self.identities.first())
        };
        selected.and_then(Identity::key)
    }
}

impl ResolvesServerCert for Resolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.resolve_sni(hello.server_name().unwrap_or_default())
    }
}

/// Reusable server handshake configuration and SNI certificate resolver.
#[derive(Clone)]
pub struct TlsServer {
    acceptor: TlsAcceptor,
    resolver: Arc<Resolver>,
    alpn: Vec<Vec<u8>>,
    ech: Option<Arc<ech::ServerECH>>,
}

impl TlsServer {
    /// Load server identities and issuing authorities once at startup.
    pub fn new(cfg: &TLSConfig) -> Result<Self> {
        if cfg.AllowInsecure {
            return Err(XrayError::Config(
                "removed feature: \"allowInsecure\"; use \"pinnedPeerCertSha256\"(pcs) and \"verifyPeerCertByName\"(vcn)".into(),
            ));
        }
        let provider = provider(cfg)?;
        let resolver = Arc::new(Resolver::new(cfg, provider.clone())?);
        let mut config = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(versions(cfg)?)
            .map_err(tls_error)?
            .with_no_client_auth()
            .with_cert_resolver(Arc::clone(&resolver) as Arc<dyn ResolvesServerCert>);
        let alpn_protocols = alpn(cfg)?;
        config.alpn_protocols = alpn_protocols.clone();
        if !cfg.EnableSessionResumption {
            config.send_tls13_tickets = 0;
            config.session_storage = Arc::new(NoServerSessionStorage {});
        }
        set_key_log(&mut config.key_log, &cfg.MasterKeyLog);
        let ech = if cfg.ECHServerKeys.is_empty() {
            None
        } else {
            match ech::ServerECH::from_setting(&cfg.ECHServerKeys) {
                Ok(server) => Some(Arc::new(server)),
                Err(error) => {
                    tracing::warn!(%error, "invalid TLS echServerKeys; ECH server disabled");
                    None
                }
            }
        };
        Ok(Self {
            acceptor: TlsAcceptor::from(Arc::new(config)),
            resolver,
            alpn: alpn_protocols,
            ech,
        })
    }

    /// Negotiate TLS on an accepted transport connection.
    pub async fn accept(
        &self,
        mut stream: BoxedStream,
        vision_compatible: bool,
    ) -> Result<BoxedStream> {
        if let Some(ech) = &self.ech {
            match ech
                .accept_or_pass(stream, &self.resolver, &self.alpn, vision_compatible)
                .await?
            {
                ech::ServerEchOutcome::Accepted(stream) => return Ok(stream),
                ech::ServerEchOutcome::PassThrough(restored) => stream = restored,
            }
        }
        let stream = if vision_compatible {
            record_limited(stream, None)
        } else {
            stream
        };
        let stream = self.acceptor.accept(stream).await.map_err(tls_error)?;
        Ok(established(stream.into(), None, vision_compatible))
    }
}

/// Accept with a one-off server configuration.
pub async fn Server(
    stream: BoxedStream,
    cfg: &TLSConfig,
    vision_compatible: bool,
) -> Result<BoxedStream> {
    TlsServer::new(cfg)?.accept(stream, vision_compatible).await
}

fn established(stream: TlsStream<BoxedStream>, sni: Option<String>, vision: bool) -> BoxedStream {
    if vision {
        crate::reality::tls13::switchable(stream)
    } else {
        Box::new(StandardTls { stream, sni })
    }
}

struct StandardTls {
    stream: TlsStream<BoxedStream>,
    sni: Option<String>,
}

impl AsyncStream for StandardTls {
    fn original_dst(&self) -> Option<SocketAddr> {
        self.stream.get_ref().0.original_dst()
    }
    fn local_addr(&self) -> Option<SocketAddr> {
        self.stream.get_ref().0.local_addr()
    }
    fn peer_addr(&self) -> Option<SocketAddr> {
        self.stream.get_ref().0.peer_addr()
    }
    fn alpn(&self) -> Option<&[u8]> {
        self.stream.get_ref().1.alpn_protocol()
    }
    fn server_name(&self) -> Option<&str> {
        match &self.stream {
            TlsStream::Server(stream) => stream.get_ref().1.server_name(),
            TlsStream::Client(_) => self.sni.as_deref(),
        }
    }
}

impl AsyncRead for StandardTls {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

// Once a Direct block is decrypted, any bytes following its record belong
// to the raw stream. Never give rustls a read that crosses that boundary.
struct RecordReader {
    stream: BoxedStream,
    sni: Option<String>,
    bypass: RawBypassHandle,
    header: [u8; 5],
    header_read: usize,
    body_left: usize,
}

fn record_limited(stream: BoxedStream, sni: Option<String>) -> BoxedStream {
    Box::new(RecordReader {
        stream,
        sni,
        bypass: RawBypassHandle::default(),
        header: [0; 5],
        header_read: 0,
        body_left: 0,
    })
}

impl AsyncStream for RecordReader {
    fn original_dst(&self) -> Option<SocketAddr> {
        self.stream.original_dst()
    }
    fn local_addr(&self) -> Option<SocketAddr> {
        self.stream.local_addr()
    }
    fn peer_addr(&self) -> Option<SocketAddr> {
        self.stream.peer_addr()
    }
    fn server_name(&self) -> Option<&str> {
        self.sni.as_deref()
    }
    fn raw_bypass_handle(&self) -> Option<RawBypassHandle> {
        Some(self.bypass.clone())
    }
}

impl AsyncRead for RecordReader {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.bypass.read_bypass.load(Ordering::Acquire) {
            return Pin::new(&mut this.stream).poll_read(cx, buf);
        }
        let limit = if this.body_left == 0 {
            5 - this.header_read
        } else {
            this.body_left
        };
        let mut chunk = ReadBuf::new(buf.initialize_unfilled_to(limit.min(buf.remaining())));
        ready!(Pin::new(&mut this.stream).poll_read(cx, &mut chunk))?;
        let n = chunk.filled().len();
        if this.body_left == 0 {
            this.header[this.header_read..this.header_read + n].copy_from_slice(chunk.filled());
            this.header_read += n;
            if this.header_read == 5 {
                this.header_read = 0;
                this.body_left = usize::from(u16::from_be_bytes([this.header[3], this.header[4]]));
            }
        } else {
            this.body_left -= n;
        }
        buf.advance(n);
        Poll::Ready(Ok(()))
    }
}

macro_rules! forward_writes {
    ($ty:ty) => {
        impl AsyncWrite for $ty {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                Pin::new(&mut self.stream).poll_write(cx, buf)
            }
            fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Pin::new(&mut self.stream).poll_flush(cx)
            }
            fn poll_shutdown(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.stream).poll_shutdown(cx)
            }
            fn is_write_vectored(&self) -> bool {
                self.stream.is_write_vectored()
            }
            fn poll_write_vectored(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[io::IoSlice<'_>],
            ) -> Poll<io::Result<usize>> {
                Pin::new(&mut self.stream).poll_write_vectored(cx, buf)
            }
        }
    };
}
forward_writes!(RecordReader);
forward_writes!(StandardTls);

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    fn identity(name: &str) -> (TLSCertConfig, Hash) {
        let generated = rcgen::generate_simple_self_signed(vec![name.to_owned()]).unwrap();
        let hash = Sha256::digest(generated.cert.der()).into();
        let identity = TLSCertConfig {
            CertStr: generated.cert.pem().lines().map(str::to_owned).collect(),
            KeyStr: vec![generated.key_pair.serialize_pem()],
            ..Default::default()
        };
        (identity, hash)
    }

    fn authority() -> (TLSCertConfig, Hash) {
        let mut ca = CertificateParams::default();
        ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
        ca.distinguished_name
            .push(DnType::CommonName, "Xray Root CA");
        ca.distinguished_name
            .push(DnType::OrganizationName, "Xray Inc");
        let key = KeyPair::generate().unwrap();
        let cert = ca.self_signed(&key).unwrap();
        let hash = Sha256::digest(cert.der()).into();
        let identity = TLSCertConfig {
            CertStr: vec![cert.pem()],
            KeyStr: vec![
                key.serialize_pem()
                    .replace("PRIVATE KEY", "RSA PRIVATE KEY"),
            ],
            Usage: "issue".into(),
            BuildChain: true,
            ..Default::default()
        };
        (identity, hash)
    }

    async fn handshake(
        client: &TLSConfig,
        server: &TLSConfig,
    ) -> Result<(BoxedStream, BoxedStream)> {
        let (a, b) = duplex(65536);
        let (client, server) = tokio::join!(
            UClient(Box::new(a), "127.0.0.1", client, false),
            Server(Box::new(b), server, false),
        );
        Ok((client?, server?))
    }

    #[tokio::test]
    async fn leaf_pins_accept_openssl_and_comma_lists_but_reject_wrong_hash() {
        let (id, hash) = identity("leaf.example");
        let pin = hash
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect::<Vec<_>>()
            .join(":");
        let server = TLSConfig {
            Certs: vec![id],
            ..Default::default()
        };
        let mut client = TLSConfig {
            PinnedPeerCertSha256: vec![format!(" {}, {pin} ", "00".repeat(32))],
            ..Default::default()
        };
        let (mut client_stream, mut server_stream) = handshake(&client, &server).await.unwrap();
        server_stream.write_all(b"pinned").await.unwrap();
        server_stream.flush().await.unwrap();
        let mut bytes = [0; 6];
        client_stream.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"pinned");

        client.PinnedPeerCertSha256 = vec!["00".repeat(32)];
        assert!(
            matches!(handshake(&client, &server).await, Err(XrayError::Tls(e)) if e.contains("pin mismatch"))
        );
        client.PinnedPeerCertSha256 = vec!["ab".repeat(31)];
        assert!(matches!(TlsClient::new(&client), Err(XrayError::Config(_))));
        client.PinnedPeerCertSha256 = vec![STANDARD.encode(hash)];
        assert!(matches!(TlsClient::new(&client), Err(XrayError::Config(_))));
    }

    #[tokio::test]
    async fn legacy_chain_pin_covers_every_certificate() {
        let (mut leaf, hash) = identity("leaf.example");
        let (ca, ca_hash) = authority();
        leaf.CertStr.extend(ca.CertStr);
        let server = TLSConfig {
            Certs: vec![leaf],
            ..Default::default()
        };
        let mut client = TLSConfig {
            pinned_peer_certificate_chain_sha256: vec![
                STANDARD.encode(Sha256::digest([hash, ca_hash].concat())),
            ],
            ..Default::default()
        };
        let (client_stream, _) = handshake(&client, &server).await.unwrap();
        assert_eq!(client_stream.alpn(), Some(&b"h2"[..]));
        client.pinned_peer_certificate_chain_sha256 = vec![STANDARD.encode(hash)];
        assert!(
            matches!(handshake(&client, &server).await, Err(XrayError::Tls(e)) if e.contains("chain pin mismatch"))
        );
    }

    #[tokio::test]
    async fn pinned_leaf_does_not_bypass_certificate_verify() {
        let (id, hash) = identity("valid.example");
        for version in ["1.2", "1.3"] {
            let client = TLSConfig {
                PinnedPeerCertSha256: vec![hex::encode(hash)],
                MaxVersion: version.into(),
                ..Default::default()
            };
            // Use an unrelated key to sign the handshake for the pinned certificate.
            let provider = provider(&client).unwrap();
            let resolver = Resolver::new(&TLSConfig::default(), provider.clone()).unwrap();
            let original = resolver.identities[0].key().unwrap();
            let swapped = Arc::new(CertifiedKey {
                cert: certificates(&id).unwrap(),
                key: original.key.clone(),
                ocsp: original.ocsp.clone(),
            });
            resolver.identities[0].state.write().unwrap().key = swapped;
            let config = ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_cert_resolver(Arc::new(resolver));
            let (a, b) = duplex(65536);
            let acceptor = TlsAcceptor::from(Arc::new(config));
            let (client, _) = tokio::join!(
                UClient(Box::new(a), "valid.example", &client, false),
                acceptor.accept(b),
            );
            assert!(matches!(client, Err(XrayError::Tls(e)) if e.contains("BadSignature")));
        }
    }

    #[tokio::test]
    async fn auto_issue_negotiates_alpn_and_enforces_trust_and_sni() {
        let server_cfg = TLSConfig {
            ALPN: vec!["http/1.1".into(), "h2".into()],
            ServerName: "auto.example".into(),
            RejectUnknownSNI: true,
            ..Default::default()
        };
        let server = TlsServer::new(&server_cfg).unwrap();
        let cert = server.resolver.identities[0].key().unwrap();
        let hash: Hash = Sha256::digest(&cert.cert[0]).into();
        let untrusted = TLSConfig {
            ServerName: "auto.example".into(),
            ..Default::default()
        };
        let (a, b) = duplex(65536);
        let (client, _) = tokio::join!(
            UClient(Box::new(a), "auto.example", &untrusted, false),
            server.accept(Box::new(b), false),
        );
        assert!(client.is_err());
        let client_cfg = TLSConfig {
            ServerName: "auto.example".into(),
            PinnedPeerCertSha256: vec![hex::encode(hash)],
            ..Default::default()
        };
        let (a, b) = duplex(65536);
        let (client, server_stream) = tokio::join!(
            UClient(Box::new(a), "127.0.0.1", &client_cfg, false),
            server.accept(Box::new(b), false),
        );
        let (client, server_stream) = (client.unwrap(), server_stream.unwrap());
        for stream in [&client, &server_stream] {
            assert_eq!(stream.alpn(), Some(&b"http/1.1"[..]));
            assert_eq!(stream.server_name(), Some("auto.example"));
            assert!(stream.raw_bypass_handle().is_none());
        }
        let mut bad_client = client_cfg.clone();
        bad_client.ServerName = "unknown.example".into();
        let (a, b) = duplex(65536);
        let (client, _) = tokio::join!(
            UClient(Box::new(a), "127.0.0.1", &bad_client, false),
            server.accept(Box::new(b), false),
        );
        assert!(client.is_err());
    }

    #[tokio::test]
    async fn pinned_ca_requires_valid_chain_and_matching_name() {
        let (ca, hash) = authority();
        let mut server = TLSConfig {
            Certs: vec![ca.clone()],
            ..Default::default()
        };
        let mut client = TLSConfig {
            ServerName: "www.example.com".into(),
            PinnedPeerCertSha256: vec![hex::encode(hash)],
            ..Default::default()
        };
        let (_, stream) = handshake(&client, &server).await.unwrap();
        assert_eq!(stream.server_name(), Some("www.example.com"));
        client.VerifyPeerCertByName = vec!["wrong.example".into()];
        assert!(handshake(&client, &server).await.is_err());
        client.VerifyPeerCertByName.push("www.example.com".into());
        let (stream, _) = handshake(&client, &server).await.unwrap();
        assert_eq!(stream.server_name(), Some("www.example.com"));
        client.PinnedPeerCertSha256 = vec!["00".repeat(32)];
        assert!(handshake(&client, &server).await.is_err());

        // Attaching the pinned CA to a different self-signed leaf must fail.
        let (mut leaf, _) = identity("www.example.com");
        leaf.CertStr.extend(ca.CertStr);
        server.Certs = vec![leaf];
        client.PinnedPeerCertSha256 = vec![hex::encode(hash)];
        assert!(handshake(&client, &server).await.is_err());
    }

    #[tokio::test]
    async fn issue_from_local_ca_renews_expired_leaf_and_reuses_fresh_leaf() {
        let (mut ca, _) = authority();
        ca.BuildChain = false;
        let mut params = CertificateParams::new(vec!["www.example.com".into()]).unwrap();
        params.not_after = OffsetDateTime::now_utc() - Duration::minutes(2);
        let key = KeyPair::generate().unwrap();
        let expired = TLSCertConfig {
            CertStr: vec![params.self_signed(&key).unwrap().pem()],
            KeyStr: vec![key.serialize_pem()],
            ..Default::default()
        };
        let server = TlsServer::new(&TLSConfig {
            Certs: vec![ca.clone(), expired],
            ..Default::default()
        })
        .unwrap();
        let client = TlsClient::new(&TLSConfig {
            ServerName: "www.example.com".into(),
            Certs: vec![TLSCertConfig {
                CertStr: ca.CertStr,
                Usage: "verify".into(),
                ..Default::default()
            }],
            DisableSystemRoot: true,
            ..Default::default()
        })
        .unwrap();
        let mut previous = None;
        for _ in 0..2 {
            let (a, b) = duplex(65536);
            let (client, server) = tokio::join!(
                client
                    .connector
                    .connect(parse_name("www.example.com").unwrap(), a),
                server.accept(Box::new(b), false),
            );
            let client = client.unwrap();
            assert_eq!(server.unwrap().server_name(), Some("www.example.com"));
            let chain = client.get_ref().1.peer_certificates().unwrap();
            assert_eq!(chain.len(), 1);
            let (_, cert) = parse_x509_certificate(&chain[0]).unwrap();
            assert!(cert.validity().is_valid());
            if let Some(first) = previous.replace(chain[0].clone()) {
                assert_eq!(first, chain[0]);
            }
        }
    }

    #[tokio::test]
    async fn pem_files_and_wildcard_sni_selection_tls12() {
        let (first, _) = identity("first.example");
        let (second, hash) = identity("*.second.example");
        let dir = tempfile::tempdir().unwrap();
        let cert = dir.path().join("cert.pem");
        let key = dir.path().join("key.pem");
        fs::write(&cert, second.CertStr.join("\n")).unwrap();
        fs::write(&key, second.KeyStr.join("\n")).unwrap();
        let server = TLSConfig {
            Certs: vec![
                first,
                TLSCertConfig {
                    CertFile: cert.display().to_string(),
                    KeyFile: key.display().to_string(),
                    ..Default::default()
                },
            ],
            MinVersion: "1.2".into(),
            MaxVersion: "1.2".into(),
            RejectUnknownSNI: true,
            ..Default::default()
        };
        let mut client = TLSConfig {
            ServerName: "www.second.example".into(),
            CipherSuites: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256".into(),
            CurvePreferences: vec!["X25519".into()],
            PinnedPeerCertSha256: vec![hex::encode(hash)],
            ..Default::default()
        };
        let (_, stream) = handshake(&client, &server).await.unwrap();
        assert_eq!(stream.server_name(), Some("www.second.example"));
        client.ServerName = "nested.www.second.example".into();
        assert!(handshake(&client, &server).await.is_err());
        client.ServerName = "www.second.example".into();
        client.MinVersion = "1.3".into();
        assert!(handshake(&client, &server).await.is_err());
    }

    #[tokio::test]
    async fn record_reader_handles_partial_headers_and_stops_before_raw_bytes() {
        let (mut a, b) = duplex(128);
        let mut reader = record_limited(Box::new(b), None);
        let handle = reader.raw_bypass_handle().unwrap();
        a.write_all(b"\x17\x03\x03\x00\x02ab\x17\x03\x03\x00\x03xyzraw bytes")
            .await
            .unwrap();
        let mut buf = [0; 64];
        reader.read_exact(&mut buf[..2]).await.unwrap();
        reader.read_exact(&mut buf[2..7]).await.unwrap();
        assert_eq!(&buf[..7], b"\x17\x03\x03\x00\x02ab");
        reader.read_exact(&mut buf[..5]).await.unwrap();
        assert_eq!(reader.read(&mut buf).await.unwrap(), 3);
        assert_eq!(&buf[..3], b"xyz");
        handle.read_bypass.store(true, Ordering::Release);
        let n = reader.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"raw bytes");
    }

    struct Addressed {
        inner: tokio::io::DuplexStream,
        local: SocketAddr,
        peer: SocketAddr,
        original: SocketAddr,
    }

    impl AsyncStream for Addressed {
        fn original_dst(&self) -> Option<SocketAddr> {
            Some(self.original)
        }
        fn local_addr(&self) -> Option<SocketAddr> {
            Some(self.local)
        }
        fn peer_addr(&self) -> Option<SocketAddr> {
            Some(self.peer)
        }
    }

    impl AsyncRead for Addressed {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for Addressed {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.inner).poll_write(cx, buf)
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }
        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    #[tokio::test]
    async fn streams_delegate_metadata_and_vision_exposes_the_bypass_handle() {
        let (id, hash) = identity("vision.example");
        let server_cfg = TLSConfig {
            Certs: vec![id],
            ALPN: vec!["http/1.1".into()],
            MinVersion: "1.3".into(),
            ..Default::default()
        };
        let client_cfg = TLSConfig {
            ServerName: "vision.example".into(),
            PinnedPeerCertSha256: vec![hex::encode(hash)],
            MinVersion: "1.3".into(),
            ..Default::default()
        };
        for vision in [false, true] {
            let (a, b) = duplex(65536);
            let client_addrs: (SocketAddr, SocketAddr, SocketAddr) = (
                "127.0.0.1:40000".parse().unwrap(),
                "127.0.0.1:443".parse().unwrap(),
                "10.0.0.1:443".parse().unwrap(),
            );
            let server_addrs: (SocketAddr, SocketAddr, SocketAddr) = (
                "127.0.0.1:443".parse().unwrap(),
                "127.0.0.1:40000".parse().unwrap(),
                "10.0.0.1:443".parse().unwrap(),
            );
            let client_io = Box::new(Addressed {
                inner: a,
                local: client_addrs.0,
                peer: client_addrs.1,
                original: client_addrs.2,
            });
            let server_io = Box::new(Addressed {
                inner: b,
                local: server_addrs.0,
                peer: server_addrs.1,
                original: server_addrs.2,
            });
            let (client, server) = tokio::join!(
                UClient(client_io, "127.0.0.1", &client_cfg, vision),
                Server(server_io, &server_cfg, vision),
            );
            let (client, server) = (client.unwrap(), server.unwrap());
            for stream in [&client, &server] {
                assert_eq!(stream.alpn(), Some(&b"http/1.1"[..]));
                assert_eq!(stream.server_name(), Some("vision.example"));
                let handle = stream.raw_bypass_handle();
                assert_eq!(handle.is_some(), vision);
                if let Some(handle) = handle {
                    assert!(handle.is_tls13);
                }
            }
            assert_eq!(client.local_addr(), Some(client_addrs.0));
            assert_eq!(client.peer_addr(), Some(client_addrs.1));
            assert_eq!(client.original_dst(), Some(client_addrs.2));
            assert_eq!(server.local_addr(), Some(server_addrs.0));
            assert_eq!(server.peer_addr(), Some(server_addrs.1));
            assert_eq!(server.original_dst(), Some(server_addrs.2));
            let (mut client, mut server) = (client, server);
            client.write_all(b"vision").await.unwrap();
            client.flush().await.unwrap();
            let mut buf = [0; 6];
            server.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"vision");
        }
    }

    #[tokio::test]
    async fn verify_by_name_requires_a_trusted_chain_and_a_listed_name() {
        let (ca, _) = authority();
        let server = TLSConfig {
            Certs: vec![ca.clone()],
            ..Default::default()
        };
        let verify_ca = TLSCertConfig {
            CertStr: ca.CertStr,
            Usage: "verify".into(),
            ..Default::default()
        };
        let mut client = TLSConfig {
            ServerName: "www.example.com".into(),
            VerifyPeerCertByName: vec!["other.example".into(), "www.example.com".into()],
            Certs: vec![verify_ca],
            DisableSystemRoot: true,
            ..Default::default()
        };
        handshake(&client, &server).await.unwrap();
        client.VerifyPeerCertByName = vec!["missing.example".into()];
        assert!(handshake(&client, &server).await.is_err());
        client.VerifyPeerCertByName = vec!["www.example.com".into()];
        client.Certs.clear();
        assert!(handshake(&client, &server).await.is_err());
    }
    #[test]
    fn allow_insecure_and_bad_fingerprints_are_rejected() {
        let mut cfg = TLSConfig {
            AllowInsecure: true,
            ..Default::default()
        };
        assert!(
            matches!(TlsClient::new(&cfg), Err(XrayError::Config(e)) if e.contains("allowInsecure"))
        );
        assert!(
            matches!(TlsServer::new(&cfg), Err(XrayError::Config(e)) if e.contains("allowInsecure"))
        );
        cfg.AllowInsecure = false;
        for bad in ["unsafe", "bogus", "hellochrome"] {
            cfg.Fingerprint = bad.into();
            assert!(
                matches!(TlsClient::new(&cfg), Err(XrayError::Config(_))),
                "{bad}"
            );
            assert!(
                matches!(TlsServer::new(&cfg), Err(XrayError::Config(_))),
                "{bad}"
            );
        }
        for good in [
            "chrome",
            "firefox",
            "safari",
            "ios",
            "android",
            "edge",
            "360",
            "qq",
            "random",
            "randomized",
            "randomizednoalpn",
            "hellogolang",
            "hellochrome_131",
            "hellofirefox_148",
            "helloqq_11_1",
        ] {
            let c = TLSConfig {
                Fingerprint: good.into(),
                ..Default::default()
            };
            assert!(TlsClient::new(&c).is_ok(), "{good}");
            assert!(TlsServer::new(&c).is_ok(), "{good}");
        }
    }

    #[test]
    fn x25519mlkem768_key_exchange_roundtrips() {
        let client = X25519MLKEM768.start().unwrap();
        let client_pub = client.pub_key().to_vec();
        let server = X25519MLKEM768.start_and_complete(&client_pub).unwrap();
        assert_eq!(server.group, NamedGroup::X25519MLKEM768);
        assert_eq!(server.pub_key.len(), MLKEM768_CIPHERTEXT_LEN + 32);
        let client_secret = client.complete(&server.pub_key).unwrap();
        assert_eq!(client_secret.secret_bytes().len(), 64);
        assert_eq!(client_secret.secret_bytes(), server.secret.secret_bytes());
    }

    #[tokio::test]
    async fn tls13_negotiates_x25519mlkem768() {
        let (id, hash) = identity("pq.example");
        let server_cfg = TLSConfig {
            Certs: vec![id],
            ..Default::default()
        };
        let client_cfg = TLSConfig {
            ServerName: "pq.example".into(),
            PinnedPeerCertSha256: vec![hex::encode(hash)],
            ..Default::default()
        };
        let client = TlsClient::new(&client_cfg).unwrap();
        let server = TlsServer::new(&server_cfg).unwrap();
        let (a, b) = duplex(65536);
        let (client_stream, server_stream) = tokio::join!(
            client
                .connector
                .connect(parse_name("pq.example").unwrap(), a),
            server.acceptor.accept(b),
        );
        let client_stream = client_stream.unwrap();
        let server_stream = server_stream.unwrap();
        assert_eq!(
            client_stream
                .get_ref()
                .1
                .negotiated_key_exchange_group()
                .unwrap()
                .name(),
            NamedGroup::X25519MLKEM768
        );
        assert_eq!(
            server_stream
                .get_ref()
                .1
                .negotiated_key_exchange_group()
                .unwrap()
                .name(),
            NamedGroup::X25519MLKEM768
        );
    }

    fn parse_hello_wire(msg: &[u8]) -> (Vec<u16>, Vec<u16>, Vec<Vec<u8>>) {
        assert_eq!(msg[0], 1);
        let body = &msg[4..];
        let mut at = 2 + 32;
        let sid_len = body[at] as usize;
        at += 1 + sid_len;
        let cs_len = usize::from(u16::from_be_bytes([body[at], body[at + 1]]));
        at += 2;
        let ciphers = body[at..at + cs_len]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| u16::from_be_bytes(c))
            .collect();
        at += cs_len;
        let comp_len = body[at] as usize;
        at += 1 + comp_len;
        let mut groups = Vec::new();
        let mut alpns = Vec::new();
        if at + 2 <= body.len() {
            let ext_len = usize::from(u16::from_be_bytes([body[at], body[at + 1]]));
            at += 2;
            let end = at + ext_len;
            while at + 4 <= end {
                let typ = u16::from_be_bytes([body[at], body[at + 1]]);
                let len = usize::from(u16::from_be_bytes([body[at + 2], body[at + 3]]));
                let data = &body[at + 4..at + 4 + len];
                at += 4 + len;
                if typ == 0x000a && data.len() >= 2 {
                    let list = &data[2..];
                    groups = list
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .map(|&c| u16::from_be_bytes(c))
                        .collect();
                } else if typ == 0x0010 && data.len() >= 2 {
                    let list = &data[2..];
                    let mut a = 0;
                    while a < list.len() {
                        let l = list[a] as usize;
                        a += 1;
                        alpns.push(list[a..a + l].to_vec());
                        a += l;
                    }
                }
            }
        }
        (ciphers, groups, alpns)
    }

    async fn capture_client_hello(fingerprint: &str) -> (Vec<u16>, Vec<u16>, Vec<Vec<u8>>) {
        let cfg = TLSConfig {
            Fingerprint: fingerprint.into(),
            ServerName: "fp.example".into(),
            PinnedPeerCertSha256: vec!["00".repeat(32)],
            ..Default::default()
        };
        let client = TlsClient::new(&cfg).unwrap();
        let (a, mut b) = duplex(65536);
        let task = tokio::spawn(async move {
            let _ = client.connect(Box::new(a), "fp.example", false).await;
        });
        let mut header = [0u8; 5];
        b.read_exact(&mut header).await.unwrap();
        assert_eq!(header[0], 22);
        let len = usize::from(u16::from_be_bytes([header[3], header[4]]));
        let mut msg = vec![0u8; len];
        b.read_exact(&mut msg).await.unwrap();
        task.abort();
        parse_hello_wire(&msg)
    }

    #[tokio::test]
    async fn client_hello_shape_matches_fingerprints() {
        let (ciphers, groups, alpns) = capture_client_hello("chrome").await;
        assert_eq!(&ciphers[..3], &[0x1301, 0x1302, 0x1303]);
        assert_eq!(groups.first(), Some(&0x11ec));
        assert_eq!(alpns, vec![b"h2".to_vec(), b"http/1.1".to_vec()]);

        let (ciphers, groups, _) = capture_client_hello("firefox").await;
        assert_eq!(&ciphers[..3], &[0x1301, 0x1303, 0x1302]);
        assert_eq!(groups.first(), Some(&0x11ec));

        let (_, groups, alpns) = capture_client_hello("randomizednoalpn").await;
        assert!(groups.contains(&0x11ec));
        assert!(alpns.is_empty());

        let (_, groups, _) = capture_client_hello("hellogolang").await;
        assert_eq!(groups.first(), Some(&0x11ec));
    }

    #[tokio::test]
    async fn certificate_files_hot_reload_without_restart() {
        let (first, _) = identity("reload.example");
        let (second, second_hash) = identity("reload.example");
        let dir = tempfile::tempdir().unwrap();
        let cert_path = dir.path().join("cert.pem");
        let key_path = dir.path().join("key.pem");
        fs::write(&cert_path, first.CertStr.join("\n")).unwrap();
        fs::write(&key_path, first.KeyStr.join("\n")).unwrap();
        let server_cfg = TLSConfig {
            Certs: vec![TLSCertConfig {
                CertFile: cert_path.display().to_string(),
                KeyFile: key_path.display().to_string(),
                OcspStapling: 1,
                OneTimeLoading: false,
                ..Default::default()
            }],
            ..Default::default()
        };
        let server = TlsServer::new(&server_cfg).unwrap();
        let first_hash: Hash = {
            let key = server.resolver.resolve_sni("reload.example").unwrap();
            Sha256::digest(&key.cert[0]).into()
        };
        fs::write(&cert_path, second.CertStr.join("\n")).unwrap();
        fs::write(&key_path, second.KeyStr.join("\n")).unwrap();
        tokio::time::sleep(StdDuration::from_millis(1200)).await;
        let reloaded = server.resolver.resolve_sni("reload.example").unwrap();
        let reloaded_hash: Hash = Sha256::digest(&reloaded.cert[0]).into();
        assert_eq!(reloaded_hash, second_hash);
        assert_ne!(reloaded_hash, first_hash);

        let client_cfg = TLSConfig {
            ServerName: "reload.example".into(),
            PinnedPeerCertSha256: vec![hex::encode(second_hash)],
            ..Default::default()
        };
        let (a, b) = duplex(65536);
        let (client, server_stream) = tokio::join!(
            UClient(Box::new(a), "reload.example", &client_cfg, false),
            server.accept(Box::new(b), false),
        );
        assert!(client.is_ok());
        assert!(server_stream.is_ok());
    }

    fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
        haystack
            .windows(needle.len())
            .position(|window| window == needle)
    }

    #[tokio::test]
    async fn ocsp_stapling_fetches_and_caches_response() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let response_body = b"OCSP-RESPONSE-TEST".to_vec();
        let received = Arc::new(Mutex::new(Vec::new()));
        let received_task = Arc::clone(&received);
        let body_task = response_body.clone();
        let responder = tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let body = body_task.clone();
                let received = Arc::clone(&received_task);
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    loop {
                        let Ok(n) = socket.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                        let Some(pos) = find_subslice(&buf, b"\r\n\r\n") else {
                            continue;
                        };
                        let headers = String::from_utf8_lossy(&buf[..pos]).to_ascii_lowercase();
                        let content_length = headers
                            .lines()
                            .find_map(|line| {
                                line.strip_prefix("content-length:")
                                    .and_then(|value| value.trim().parse::<usize>().ok())
                            })
                            .unwrap_or(0);
                        if buf.len() < pos + 4 + content_length {
                            continue;
                        }
                        received
                            .lock()
                            .unwrap()
                            .extend_from_slice(&buf[pos + 4..pos + 4 + content_length]);
                        let head = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/ocsp-response\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = socket.write_all(head.as_bytes()).await;
                        let _ = socket.write_all(&body).await;
                        let _ = socket.flush().await;
                        return;
                    }
                });
            }
        });

        // Build a leaf certificate with an AIA OCSP responder URL, signed by a
        // test CA appended to the chain.
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "OCSP Test CA");
        let ca_key = KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();

        let ocsp_url = format!("http://{addr}/ocsp");
        let aia = der_seq(&[der_seq(&[
            der_tlv_bytes(0x06, &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01]),
            der_tlv_bytes(0x86, ocsp_url.as_bytes()),
        ])]);
        let mut leaf_params = CertificateParams::new(vec!["ocsp.example".to_owned()]).unwrap();
        leaf_params
            .distinguished_name
            .push(DnType::CommonName, "ocsp.example");
        leaf_params.use_authority_key_identifier_extension = true;
        leaf_params
            .custom_extensions
            .push(rcgen::CustomExtension::from_oid_content(
                &[1, 3, 6, 1, 5, 5, 7, 1, 1],
                aia,
            ));
        let leaf_key = KeyPair::generate().unwrap();
        let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_cert, &ca_key).unwrap();
        let cert_lines: Vec<String> = format!("{}\n{}", leaf_cert.pem(), ca_cert.pem())
            .lines()
            .map(str::to_owned)
            .collect();
        let server_cfg = TLSConfig {
            Certs: vec![TLSCertConfig {
                CertStr: cert_lines,
                KeyStr: vec![leaf_key.serialize_pem()],
                OcspStapling: 1,
                OneTimeLoading: false,
                ..Default::default()
            }],
            ..Default::default()
        };
        let server = TlsServer::new(&server_cfg).unwrap();
        let mut staple = None;
        for _ in 0..100 {
            if let Some(key) = server.resolver.resolve_sni("ocsp.example")
                && let Some(ocsp) = key.ocsp.clone()
            {
                staple = Some(ocsp);
                break;
            }
            tokio::time::sleep(StdDuration::from_millis(20)).await;
        }
        assert_eq!(staple.as_deref(), Some(response_body.as_slice()));
        let request = received.lock().unwrap().clone();
        assert!(request.first() == Some(&0x30));
        assert!(find_subslice(&request, &[0x2b, 0x0e, 0x03, 0x02, 0x1a]).is_some());
        responder.abort();
    }
}
