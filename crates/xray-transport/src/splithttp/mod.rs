//! XHTTP uses an HTTP response for the downlink. The uplink is either the
//! same request body, a second streaming body, or a sequence of short requests.
mod browser_client;
mod client;
mod ech_h3;
mod server;
mod upload_queue;
mod xpadding;

use crate::{Dialer, Listener, SystemDialer};
use base64::Engine;
use bytes::Bytes;
use futures_util::{Stream, StreamExt};
use http::{HeaderMap, HeaderValue, Method, header::HeaderName};
use http_body_util::{BodyExt, Empty, StreamBody, combinators::UnsyncBoxBody};
use hyper::body::Frame;
use rand::Rng;
use rustls::{
    DigitallySignedStruct, RootCertStore, SignatureScheme, SupportedCipherSuite,
    client::{
        EchConfig as RustlsEchConfig, EchMode,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
        verify_server_cert_signed_by_trust_anchor, verify_server_name,
    },
    crypto::{self, CryptoProvider, SupportedKxGroup, WebPkiSupportedAlgorithms, ring},
    pki_types::{CertificateDer, EchConfigListBytes, PrivateKeyDer, ServerName, UnixTime},
    server::{ClientHello, NoServerSessionStorage, ParsedCertificate, ResolvesServerCert},
    sign::CertifiedKey,
    version::TLS13,
};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    convert::Infallible,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
};
use subtle::ConstantTimeEq;
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::mpsc,
};
use tokio_util::{io::StreamReader, sync::PollSender};
use x509_parser::{extensions::GeneralName, parse_x509_certificate};
use xray_common::{AsyncStream, BoxedStream, Result, XrayError};
use xray_config::{
    Int32Range, QuicParamsConfig, SocketConfig, SplitHTTPConfig, StreamConfig, TLSCertConfig,
    TLSConfig, XmuxConfig,
};

/// Wrap an already secured TCP dialer. With ordinary TLS, `auto` is packet-up.
pub fn build_splithttp_dialer(
    base: Arc<dyn Dialer>,
    cfg: &SplitHTTPConfig,
    is_tls: bool,
) -> Result<Arc<dyn Dialer>> {
    client::build(base, cfg, is_tls, None)
}

/// Use a separately secured connection for the GET in a split configuration.
pub fn build_splithttp_dialer_with_download(
    base: Arc<dyn Dialer>,
    cfg: &SplitHTTPConfig,
    is_tls: bool,
    download: Arc<dyn Dialer>,
) -> Result<Arc<dyn Dialer>> {
    client::build(base, cfg, is_tls, Some(download))
}

/// Accept HTTP/1.1 and HTTP/2 on the same connection listener.
pub async fn build_splithttp_listener(
    inner: Box<dyn Listener>,
    cfg: &SplitHTTPConfig,
) -> Result<Box<dyn Listener>> {
    build_splithttp_listener_with_trusted_headers(inner, cfg, &[]).await
}

/// Only honor X-Forwarded-For when a configured trusted header is present.
pub async fn build_splithttp_listener_with_trusted_headers(
    inner: Box<dyn Listener>,
    cfg: &SplitHTTPConfig,
    trusted: &[String],
) -> Result<Box<dyn Listener>> {
    server::listen(inner, Settings::new(cfg)?, trusted)
}

/// Compile an XHTTP dialer from full stream settings, selecting QUIC/H3 when
/// the TLS ALPN list requests it and propagating `sockopt.penetrate` into
/// `downloadSettings`.
pub fn NewDialer(stream: &StreamConfig, base: Arc<dyn SystemDialer>) -> Result<Arc<dyn Dialer>> {
    client::build_from_stream(stream, base)
}

/// Build an XHTTP listener from full stream settings. HTTP/3 binds a QUIC UDP
/// socket directly at `addr`; HTTP/1.1 and HTTP/2 use `inner`.
pub async fn ListenXH(
    addr: SocketAddr,
    inner: Option<Box<dyn Listener>>,
    stream: &StreamConfig,
) -> Result<Box<dyn Listener>> {
    let cfg = stream.XHTTPSettings.clone().unwrap_or_default();
    let settings = Settings::new(&cfg)?;
    let trusted = stream
        .SocketSettings
        .as_ref()
        .map(|sockopt| sockopt.TrustedXForwardedFor.as_slice())
        .unwrap_or(&[]);
    if stream_requests_h3(stream) {
        let tls = stream
            .TLSSettings
            .as_ref()
            .ok_or_else(|| config_error("HTTP/3 requires tlsSettings"))?;
        let quic = quic_params(stream)?;
        let udp_masks = udp_masks(stream)?;
        return server::listen_h3(
            addr,
            settings,
            tls,
            quic.as_ref(),
            udp_masks,
            stream.SocketSettings.as_ref(),
            trusted,
        )
        .await;
    }
    let inner =
        inner.ok_or_else(|| config_error("HTTP listener requires an inner TCP listener"))?;
    server::listen(inner, settings, trusted)
}

pub(crate) fn stream_requests_h3(stream: &StreamConfig) -> bool {
    stream.Security.eq_ignore_ascii_case("tls") && tls_requests_h3(stream.TLSSettings.as_ref())
}

fn tls_requests_h3(tls: Option<&TLSConfig>) -> bool {
    tls.is_some_and(|tls| tls.ALPN.len() == 1 && tls.ALPN[0].eq_ignore_ascii_case("h3"))
}

pub(crate) fn quic_params(stream: &StreamConfig) -> Result<Option<QuicParamsConfig>> {
    let Some(value) = stream.FinalMask.as_ref().filter(|value| !value.is_null()) else {
        return Ok(None);
    };
    let Some(object) = value.as_object() else {
        return Ok(None);
    };
    let Some(value) = object
        .iter()
        .find(|(key, _)| key.to_ascii_lowercase().replace(['_', '-'], "") == "quicparams")
        .map(|(_, value)| value)
        .filter(|value| !value.is_null())
    else {
        return Ok(None);
    };
    serde_json::from_value(value.clone())
        .map(Some)
        .map_err(config_error)
}

#[derive(Debug, Deserialize)]
struct FinalMaskUdpOnly {
    #[serde(default)]
    udp: Vec<xray_config::Mask>,
}

/// Extract the `finalmask.udp` chain from stream settings.
pub(crate) fn udp_masks(stream: &StreamConfig) -> Result<Vec<xray_config::Mask>> {
    let Some(value) = stream.FinalMask.as_ref().filter(|value| !value.is_null()) else {
        return Ok(Vec::new());
    };
    let Some(object) = value.as_object() else {
        return Ok(Vec::new());
    };
    let udp = match object.get("udp").or_else(|| {
        object
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case("udp"))
            .map(|(_, value)| value)
    }) {
        None | Some(serde_json::Value::Null) => Vec::new(),
        Some(_) => {
            let parsed: FinalMaskUdpOnly = serde_json::from_value(value.clone())
                .map_err(|error| config_error(format!("invalid finalmask.udp: {error}")))?;
            parsed.udp
        }
    };
    if !udp.is_empty() {
        crate::finalmask::udp::ValidateUdpMasks(&udp)?;
    }
    Ok(udp)
}

type Body = UnsyncBoxBody<Bytes, Infallible>;
fn empty() -> Body {
    Empty::new().boxed_unsync()
}
fn streaming(data: impl Stream<Item = Bytes> + Send + 'static) -> Body {
    StreamBody::new(data.map(|bytes| Ok(Frame::data(bytes)))).boxed_unsync()
}

fn config_error(err: impl std::fmt::Display) -> XrayError {
    XrayError::Config(format!("xhttp: {err}"))
}

fn default_str<'a>(s: &'a str, default: &'a str) -> &'a str {
    if s.is_empty() { default } else { s }
}

fn tls_error(err: impl std::fmt::Display) -> XrayError {
    XrayError::Tls(err.to_string())
}

fn tls_provider(cfg: &TLSConfig) -> Result<Arc<CryptoProvider>> {
    #[allow(deprecated)]
    let mut provider = ring::default_provider();
    let suite_names: Vec<&str> = cfg
        .CipherSuites
        .split(':')
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .collect();
    if !suite_names.is_empty() {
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
        }
    }
    if !cfg.CurvePreferences.is_empty() {
        use ring::kx_group::{SECP256R1, SECP384R1, X25519};
        let mut groups: Vec<&'static dyn SupportedKxGroup> = Vec::new();
        for name in &cfg.CurvePreferences {
            let group = match name.to_ascii_lowercase().as_str() {
                "x25519mlkem768" | "x25519_mlkem768" => crate::tls::X25519MLKEM768,
                "x25519" => X25519,
                "curvep256" | "p256" | "secp256r1" => SECP256R1,
                "curvep384" | "p384" | "secp384r1" => SECP384R1,
                other => {
                    tracing::warn!(curve = other, "unsupported TLS curve name");
                    continue;
                }
            };
            if !groups
                .iter()
                .any(|selected| selected.name() == group.name())
            {
                groups.push(group);
            }
        }
        if !groups.is_empty() {
            provider.kx_groups = groups;
        }
    } else {
        provider.kx_groups.insert(0, crate::tls::X25519MLKEM768);
    }
    Ok(Arc::new(provider))
}

fn tls_cert_dir() -> Option<std::path::PathBuf> {
    std::env::var_os("xray.location.cert")
        .map(std::path::PathBuf::from)
        .or_else(|| std::env::var_os("XRAY_LOCATION_CERT").map(std::path::PathBuf::from))
        .or_else(|| {
            std::env::current_exe()
                .ok()?
                .parent()
                .map(std::path::Path::to_path_buf)
        })
}

fn tls_pem(path: &str, lines: &[String]) -> Result<Vec<u8>> {
    if path.is_empty() {
        Ok(lines.join("\n").into_bytes())
    } else {
        let resolved = if std::path::Path::new(path).is_absolute() {
            std::path::PathBuf::from(path)
        } else {
            tls_cert_dir().unwrap_or_default().join(path)
        };
        std::fs::read(&resolved).map_err(|err| {
            XrayError::Config(format!(
                "cannot read TLS file {}: {err}",
                resolved.display()
            ))
        })
    }
}

fn tls_certificates(entry: &TLSCertConfig) -> Result<Vec<CertificateDer<'static>>> {
    let data = tls_pem(&entry.CertFile, &entry.CertStr)?;
    let chain = rustls_pemfile::certs(&mut &data[..]).collect::<io::Result<Vec<_>>>()?;
    if chain.is_empty() {
        return Err(XrayError::Config("no TLS certificate in PEM".into()));
    }
    Ok(chain)
}

fn tls_private_key(entry: &TLSCertConfig) -> Result<PrivateKeyDer<'static>> {
    let data = zeroize::Zeroizing::new(tls_pem(&entry.KeyFile, &entry.KeyStr)?);
    let key = rustls_pemfile::private_key(&mut &data[..])?
        .ok_or_else(|| XrayError::Config("no TLS private key in PEM".into()))?;
    if matches!(key, PrivateKeyDer::Pkcs1(_)) {
        let detected = PrivateKeyDer::try_from(key.secret_der()).map_err(tls_error)?;
        if !matches!(detected, PrivateKeyDer::Pkcs1(_)) {
            return Ok(detected.clone_key());
        }
    }
    Ok(key)
}

fn tls_roots(cfg: &TLSConfig) -> Result<RootCertStore> {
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
        for cert in tls_certificates(entry)? {
            roots.add(cert).map_err(tls_error)?;
        }
    }
    Ok(roots)
}

fn tls_values(raw: &[String]) -> impl Iterator<Item = &str> {
    raw.iter()
        .flat_map(|s| s.split(','))
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

type TlsHash = [u8; 32];

fn tls_hex_pins(raw: &[String]) -> Result<Vec<TlsHash>> {
    tls_values(raw)
        .map(|value| {
            let invalid = || XrayError::Config("invalid SHA-256 TLS certificate pin".into());
            let mut out = [0u8; 32];
            hex::decode_to_slice(value.replace(':', ""), &mut out).map_err(|_| invalid())?;
            Ok(out)
        })
        .collect()
}

fn tls_pins(raw: &[String]) -> Result<Vec<TlsHash>> {
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
    tls_values(raw)
        .map(|value| {
            let invalid = || XrayError::Config("invalid SHA-256 TLS certificate pin".into());
            if value.len() == 64 || value.contains(':') {
                let mut out = [0u8; 32];
                hex::decode_to_slice(value.replace(':', ""), &mut out).map_err(|_| invalid())?;
                Ok(out)
            } else {
                STANDARD
                    .decode(value)
                    .or_else(|_| STANDARD_NO_PAD.decode(value))
                    .map_err(|_| invalid())?
                    .try_into()
                    .map_err(|_| invalid())
            }
        })
        .collect()
}

fn tls_matches_pin(pins: &[TlsHash], hash: &TlsHash) -> bool {
    pins.iter().any(|pin| pin.ct_eq(hash).into())
}

fn tls_chain_hash(mut hash: TlsHash, rest: &[CertificateDer<'_>]) -> TlsHash {
    for cert in rest {
        hash = Sha256::new()
            .chain_update(hash)
            .chain_update(Sha256::digest(cert))
            .finalize()
            .into();
    }
    hash
}

fn tls_valid_ca(der: &CertificateDer<'_>, now: UnixTime) -> bool {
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
            .is_ok_and(|usage| usage.is_none_or(|usage| usage.value.key_cert_sign()))
}

#[derive(Debug)]
struct H3Verifier {
    algorithms: WebPkiSupportedAlgorithms,
    roots: RootCertStore,
    cert_pins: Vec<TlsHash>,
    chain_pins: Vec<TlsHash>,
    names: Vec<ServerName<'static>>,
    allow_insecure: bool,
}

impl ServerCertVerifier for H3Verifier {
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
                && !tls_matches_pin(&self.chain_pins, &tls_chain_hash(hash, intermediates))
            {
                return Err(rustls::Error::General(
                    "TLS certificate chain pin mismatch".into(),
                ));
            }
            if self.cert_pins.is_empty() || tls_matches_pin(&self.cert_pins, &hash) {
                return Ok(ServerCertVerified::assertion());
            }
            let ca = intermediates
                .iter()
                .find(|ca| {
                    tls_matches_pin(&self.cert_pins, &Sha256::digest(ca.as_ref()).into())
                        && tls_valid_ca(ca, now)
                })
                .ok_or_else(|| rustls::Error::General("TLS certificate pin mismatch".into()))?;
            pinned_roots = RootCertStore::empty();
            pinned_roots.add(ca.clone())?;
            roots = &pinned_roots;
        } else if self.allow_insecure && self.names.is_empty() {
            return Ok(ServerCertVerified::assertion());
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

fn tls_parse_name(name: &str) -> Result<ServerName<'static>> {
    let name = name
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(name);
    ServerName::try_from(name)
        .map(|name| name.to_owned())
        .map_err(|_| XrayError::Config(format!("invalid TLS server name {name:?}")))
}

pub(super) struct H3Identity {
    names: Vec<String>,
    key: Arc<CertifiedKey>,
}

impl H3Identity {
    fn new(pair: CertifiedKey) -> Result<Self> {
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
        Ok(Self {
            names,
            key: Arc::new(pair),
        })
    }

    fn matches(&self, sni: &str) -> bool {
        self.names.iter().any(|name| {
            name.eq_ignore_ascii_case(sni)
                || name.strip_prefix("*.").is_some_and(|suffix| {
                    sni.split_once('.')
                        .is_some_and(|(_, rest)| suffix.eq_ignore_ascii_case(rest))
                })
        })
    }
}

pub(super) struct H3Resolver {
    identities: Vec<H3Identity>,
    reject_unknown: bool,
}

impl std::fmt::Debug for H3Resolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("H3Resolver")
            .field("identities", &self.identities.len())
            .finish_non_exhaustive()
    }
}

impl H3Resolver {
    pub(super) fn new(cfg: &TLSConfig, provider: &CryptoProvider) -> Result<Self> {
        let mut identities = Vec::new();
        for entry in &cfg.Certs {
            if entry.Usage.eq_ignore_ascii_case("verify")
                || entry.Usage.eq_ignore_ascii_case("issue")
            {
                continue;
            }
            let pair =
                CertifiedKey::from_der(tls_certificates(entry)?, tls_private_key(entry)?, provider)
                    .map_err(tls_error)?;
            identities.push(H3Identity::new(pair)?);
        }
        if cfg.Certs.is_empty() {
            let name =
                if cfg.ServerName.is_empty() || cfg.ServerName.eq_ignore_ascii_case("fromMitm") {
                    "localhost".to_owned()
                } else {
                    cfg.ServerName.clone()
                };
            let generated = rcgen::generate_simple_self_signed(vec![name]).map_err(tls_error)?;
            let key: PrivateKeyDer<'static> = generated
                .key_pair
                .serialize_der()
                .try_into()
                .map_err(tls_error)?;
            let pair = CertifiedKey::from_der(vec![generated.cert.into()], key, provider)
                .map_err(tls_error)?;
            identities.push(H3Identity::new(pair)?);
        } else if identities.is_empty() {
            return Err(XrayError::Config(
                "HTTP/3 TLS server needs an encipherment certificate".into(),
            ));
        }
        Ok(Self {
            identities,
            reject_unknown: cfg.RejectUnknownSNI,
        })
    }

    pub(super) fn resolve_sni(&self, name: &str) -> Option<Arc<CertifiedKey>> {
        let selected = self.identities.iter().find(|id| id.matches(name));
        let selected = if self.reject_unknown {
            selected
        } else {
            selected.or_else(|| self.identities.first())
        };
        selected.map(|id| id.key.clone())
    }
}

impl ResolvesServerCert for H3Resolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let name = hello.server_name().unwrap_or_default();
        let selected = self.identities.iter().find(|id| id.matches(name));
        let selected = if self.reject_unknown {
            selected
        } else {
            selected.or_else(|| self.identities.first())
        };
        selected.map(|id| id.key.clone())
    }
}

fn h3_transport_config(
    quic: Option<&QuicParamsConfig>,
    keep_alive_secs: i64,
    client: bool,
) -> Result<Arc<quinn::TransportConfig>> {
    let mut transport = quinn::TransportConfig::default();
    let varint = |value: u64, field: &str| {
        quinn::VarInt::from_u64(value)
            .map_err(|_| config_error(format!("quicParams.{field} is out of range")))
    };
    if let Some(quic) = quic {
        let stream_window = if quic.InitStreamReceiveWindow > 0 {
            quic.InitStreamReceiveWindow
        } else {
            quic.MaxStreamReceiveWindow
        };
        if stream_window > 0 {
            transport.stream_receive_window(varint(stream_window, "initStreamReceiveWindow")?);
        }
        let connection_window = if quic.InitConnectionReceiveWindow > 0 {
            quic.InitConnectionReceiveWindow
        } else {
            quic.MaxConnectionReceiveWindow
        };
        if connection_window > 0 {
            transport.receive_window(varint(connection_window, "initConnectionReceiveWindow")?);
        }
        if quic.MaxIdleTimeout > 0 {
            let timeout = quinn::IdleTimeout::try_from(std::time::Duration::from_secs(
                quic.MaxIdleTimeout as u64,
            ))
            .map_err(|_| config_error("quicParams.maxIdleTimeout is out of range"))?;
            transport.max_idle_timeout(Some(timeout));
        } else if quic.MaxIdleTimeout == 0 {
            let timeout = quinn::IdleTimeout::try_from(std::time::Duration::from_secs(300))
                .map_err(|_| config_error("invalid default idle timeout"))?;
            transport.max_idle_timeout(Some(timeout));
        }
        if quic.DisablePathMTUDiscovery {
            transport.mtu_discovery_config(None);
        }
        transport.enable_segmentation_offload(!quic.DisableGSO);
        if quic.MaxIncomingStreams > 0 {
            transport.max_concurrent_bidi_streams(varint(
                quic.MaxIncomingStreams as u64,
                "maxIncomingStreams",
            )?);
        } else if client {
            transport.max_concurrent_bidi_streams(varint(1_000_000, "maxIncomingStreams")?);
        }
        match quic.Congestion.to_ascii_lowercase().as_str() {
            "reno" => {
                transport.congestion_controller_factory(Arc::new(
                    quinn::congestion::NewRenoConfig::default(),
                ));
            }
            "" | "bbr" | "brutal" | "force-brutal" => {
                transport.congestion_controller_factory(Arc::new(
                    quinn::congestion::BbrConfig::default(),
                ));
            }
            other => {
                return Err(config_error(format!(
                    "unknown quic congestion control: {other}"
                )));
            }
        }
    } else {
        let timeout = quinn::IdleTimeout::try_from(std::time::Duration::from_secs(300))
            .map_err(|_| config_error("invalid default idle timeout"))?;
        transport.max_idle_timeout(Some(timeout));
        if client {
            transport.max_concurrent_bidi_streams(varint(1_000_000, "maxIncomingStreams")?);
        }
        transport.congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()));
    }
    let keep_alive = if let Some(seconds) = quic.map(|q| q.KeepAlivePeriod).filter(|s| *s != 0) {
        (seconds > 0).then(|| std::time::Duration::from_secs(seconds as u64))
    } else if client {
        if keep_alive_secs == 0 {
            Some(std::time::Duration::from_secs(10))
        } else if keep_alive_secs > 0 {
            Some(std::time::Duration::from_secs(keep_alive_secs as u64))
        } else {
            None
        }
    } else {
        None
    };
    transport.keep_alive_interval(keep_alive);
    Ok(Arc::new(transport))
}

fn configured_ech_server_name(tls: &TLSConfig) -> &str {
    if tls.ServerName.is_empty() || tls.ServerName.eq_ignore_ascii_case("fromMitm") {
        ""
    } else {
        &tls.ServerName
    }
}

fn resolve_ech_config_list_blocking(
    ech_config_list: &str,
    server_name: &str,
    sockopt: Option<&SocketConfig>,
) -> Result<Vec<u8>> {
    if !ech_config_list.contains("://") {
        return crate::ech::parse_ech_config_list_setting(ech_config_list)
            .map_err(|e| XrayError::Tls(format!("Failed to unmarshal ECHConfigList: {e}")));
    }
    let list = ech_config_list.to_owned();
    let name = server_name.to_owned();
    let sockopt = sockopt.cloned();
    let handle = std::thread::Builder::new()
        .name("xhttp-ech-resolve".into())
        .spawn(move || -> Result<Vec<u8>> {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| XrayError::Tls(e.to_string()))?;
            runtime.block_on(crate::ech::resolve_config_list(
                &list,
                &name,
                sockopt.as_ref(),
            ))
        })
        .map_err(|e| XrayError::Tls(e.to_string()))?;
    handle
        .join()
        .map_err(|_| XrayError::Tls("ECH config resolution panicked".into()))?
}

pub(crate) fn h3_client_config(
    tls: &TLSConfig,
    quic: Option<&QuicParamsConfig>,
    keep_alive_secs: i64,
) -> Result<quinn::ClientConfig> {
    let provider = tls_provider(tls)?;
    let algorithms = provider.signature_verification_algorithms;
    let builder = rustls::ClientConfig::builder_with_provider(provider);
    let builder = if tls.ECHConfigList.is_empty() {
        builder
            .with_protocol_versions(&[&TLS13])
            .map_err(tls_error)?
    } else {
        let bytes = resolve_ech_config_list_blocking(
            &tls.ECHConfigList,
            configured_ech_server_name(tls),
            tls.ECHSocketSettings.as_deref(),
        )?;
        let ech_config = RustlsEchConfig::new(
            EchConfigListBytes::from(bytes.as_ref()),
            crate::ech::HPKE_SUITES,
        )
        .map_err(tls_error)?;
        builder
            .with_ech(EchMode::Enable(ech_config))
            .map_err(tls_error)?
    };
    let cert_pins = tls_hex_pins(&tls.PinnedPeerCertSha256)?;
    let chain_pins = tls_pins(&tls.pinned_peer_certificate_chain_sha256)?;
    let names = tls_values(&tls.VerifyPeerCertByName)
        .map(tls_parse_name)
        .collect::<Result<Vec<_>>>()?;
    let mut config = if cert_pins.is_empty()
        && chain_pins.is_empty()
        && names.is_empty()
        && !tls.AllowInsecure
    {
        builder.with_root_certificates(tls_roots(tls)?)
    } else {
        let roots = if cert_pins.is_empty() && chain_pins.is_empty() && !names.is_empty() {
            tls_roots(tls)?
        } else {
            RootCertStore::empty()
        };
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(H3Verifier {
                algorithms,
                roots,
                cert_pins,
                chain_pins,
                names,
                allow_insecure: tls.AllowInsecure,
            }))
    }
    .with_no_client_auth();
    config.alpn_protocols = vec![b"h3".to_vec()];
    if !tls.EnableSessionResumption {
        config.resumption = rustls::client::Resumption::disabled();
    }
    let crypto =
        quinn::crypto::rustls::QuicClientConfig::try_from(Arc::new(config)).map_err(tls_error)?;
    let mut client = quinn::ClientConfig::new(Arc::new(crypto));
    client.transport_config(h3_transport_config(quic, keep_alive_secs, true)?);
    Ok(client)
}

pub(crate) fn h3_server_config(
    tls: &TLSConfig,
    quic: Option<&QuicParamsConfig>,
) -> Result<quinn::ServerConfig> {
    let provider = tls_provider(tls)?;
    let resolver = Arc::new(H3Resolver::new(tls, &provider)?);
    let mut config = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&TLS13])
        .map_err(tls_error)?
        .with_no_client_auth()
        .with_cert_resolver(resolver.clone());
    config.alpn_protocols = vec![b"h3".to_vec()];
    if !tls.EnableSessionResumption {
        config.send_tls13_tickets = 0;
        config.session_storage = Arc::new(NoServerSessionStorage {});
    }
    let quic_config = Arc::new(
        quinn::crypto::rustls::QuicServerConfig::try_from(Arc::new(config)).map_err(tls_error)?,
    );
    let crypto: Arc<dyn quinn::crypto::ServerConfig> = if tls.ECHServerKeys.is_empty() {
        quic_config
    } else {
        match ech_h3::EchQuicServerConfig::new(
            quic_config.clone(),
            &tls.ECHServerKeys,
            provider,
            resolver,
            vec![b"h3".to_vec()],
        ) {
            Ok(config) => Arc::new(config),
            Err(error) => {
                tracing::warn!(%error, "invalid TLS echServerKeys; ECH server disabled");
                quic_config
            }
        }
    };
    let mut server = quinn::ServerConfig::with_crypto(crypto);
    server.transport_config(h3_transport_config(quic, 0, false)?);
    Ok(server)
}

#[derive(Clone, Copy)]
struct Range {
    min: usize,
    max: usize,
}
impl Range {
    fn new(input: Int32Range, min: usize, max: usize) -> Result<Self> {
        if input == Int32Range::default() {
            return Ok(Self { min, max });
        }
        if input.From < 0 || input.From > input.To || (min > 0 && input.From == 0) {
            return Err(config_error("invalid range"));
        }
        Ok(Self {
            min: input.From as usize,
            max: input.To as usize,
        })
    }
    fn sample(self) -> usize {
        if self.min == self.max {
            self.min
        } else {
            rand::thread_rng().gen_range(self.min..=self.max)
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Auto,
    Packet,
    Stream,
    One,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Payload {
    Auto,
    Body,
    Header,
    Cookie,
}

enum Placement {
    Path,
    Query(String),
    Header(HeaderName),
    Cookie(String),
}
impl Placement {
    fn new(place: &str, key: &str, plain: &str, header: &str) -> Result<Self> {
        match place {
            "" | "path" => Ok(Self::Path),
            "query" => Ok(Self::Query(default_str(key, plain).to_owned())),
            "cookie" => Ok(Self::Cookie(default_str(key, plain).to_owned())),
            "header" => Ok(Self::Header(
                default_str(key, header).parse().map_err(config_error)?,
            )),
            _ => Err(config_error("invalid metadata placement")),
        }
    }
}

struct Settings {
    host: String,
    path: String,
    query: String,
    mode: Mode,
    method: Method,
    headers: HeaderMap,
    session: Placement,
    seq: Placement,
    session_table: String,
    session_length: Range,
    payload: Payload,
    payload_key: String,
    chunk: Range,
    padding: xpadding::Padding,
    grpc: bool,
    sse: bool,
    max_post: Range,
    interval_ms: Range,
    max_buffered: usize,
    heartbeat_secs: Range,
    max_headers: usize,
    keep_alive: i64,
    h2: H2Config,
    xmux: XmuxConfig,
}

impl Settings {
    fn new(cfg: &SplitHTTPConfig) -> Result<Self> {
        let extra = cfg.Extra.as_deref().unwrap_or(cfg);
        let mode = match cfg.Mode.as_str() {
            "" | "auto" => Mode::Auto,
            "packet-up" => Mode::Packet,
            "stream-up" => Mode::Stream,
            "stream-one" => Mode::One,
            _ => return Err(config_error("unknown mode")),
        };
        let session = Placement::new(
            &extra.SessionIDPlacement,
            &extra.SessionIDKey,
            "x_session",
            "x-session",
        )?;
        let seq = Placement::new(&extra.SeqPlacement, &extra.SeqKey, "x_seq", "x-seq")?;
        let (path, query) = cfg.Path.split_once('?').unwrap_or((&cfg.Path, ""));
        let mut path = path.to_owned();
        if !path.starts_with('/') {
            path.insert(0, '/');
        }
        if !path.ends_with('/')
            && (matches!(session, Placement::Path) || matches!(seq, Placement::Path))
        {
            path.push('/');
        }
        let mut headers = HeaderMap::with_capacity(extra.Headers.len());
        for (k, v) in &extra.Headers {
            let name = HeaderName::from_bytes(k.as_bytes()).map_err(config_error)?;
            if matches!(
                name,
                http::header::HOST | http::header::TRANSFER_ENCODING | http::header::CONTENT_LENGTH
            ) {
                return Err(config_error(format!("{name} cannot be overridden")));
            }
            headers.insert(name, HeaderValue::from_str(v).map_err(config_error)?);
        }
        let method: Method = default_str(&extra.UplinkHTTPMethod, "POST")
            .to_ascii_uppercase()
            .parse()
            .map_err(config_error)?;
        let payload = match extra.UplinkDataPlacement.as_str() {
            "" | "auto" => Payload::Auto,
            "body" => Payload::Body,
            "cookie" => Payload::Cookie,
            "header" => Payload::Header,
            _ => return Err(config_error("invalid uplink placement")),
        };
        if matches!(mode, Mode::Stream | Mode::One)
            && (method == Method::GET || matches!(payload, Payload::Header | Payload::Cookie))
        {
            return Err(config_error(
                "GET, cookie and header uplinks require packet-up",
            ));
        }
        let cookie = payload == Payload::Cookie;
        let payload_key = default_str(
            &extra.UplinkDataKey,
            if cookie { "x_data" } else { "X-Data" },
        )
        .to_owned();
        let (min, max) = if cookie { (2048, 3072) } else { (3000, 4000) };
        let mut chunk = Range::new(extra.UplinkChunkSize, min, max)?;
        chunk.min = chunk.min.max(64);
        chunk.max = chunk.max.max(64);
        let session_table = match extra.SessionIDTable.as_str() {
            "ALPHABET" => "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
            "Alphabet" => "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
            "BASE36" => "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ",
            "Base62" => "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
            "HEX" => "0123456789ABCDEF",
            "alphabet" => "abcdefghijklmnopqrstuvwxyz",
            "base36" => "0123456789abcdefghijklmnopqrstuvwxyz",
            "hex" => "0123456789abcdef",
            "number" => "0123456789",
            s => s,
        };
        let session_length = Range::new(extra.SessionIDLength, 0, 0)?;
        let max_headers = match extra.ServerMaxHeaderBytes {
            0 => 8192,
            n => usize::try_from(n).map_err(config_error)?,
        };
        if !session_table.is_empty()
            && (!session_table.is_ascii()
                || session_length.min == 0
                || session_length.max > max_headers
                || session_table.len() < 2
                || (session_length.min..=session_length.max.min(31))
                    .map(|n| (session_table.len() as u32).saturating_pow(n as u32))
                    .fold(0u32, u32::saturating_add)
                    < (1 << 31)
                    && session_length.min <= 31)
        {
            return Err(config_error("invalid session ID alphabet or length"));
        }
        let max_buffered = match extra.ScMaxBufferedPosts {
            0 => 30,
            n if (1..=tokio::sync::Semaphore::MAX_PERMITS as i64).contains(&n) => n as usize,
            _ => return Err(config_error("invalid scMaxBufferedPosts")),
        };
        let mut interval_ms = Range::new(extra.ScMinPostsIntervalMs, 0, 0)?;
        if interval_ms.max == 0 {
            interval_ms = Range { min: 30, max: 30 };
        }
        let heartbeat_secs = if extra.ScStreamUpServerSecs.To < 0 {
            Range { min: 0, max: 0 }
        } else {
            Range::new(extra.ScStreamUpServerSecs, 20, 80)?
        };
        Ok(Self {
            host: cfg.Host.clone(),
            path,
            query: query.to_owned(),
            mode,
            method,
            headers,
            session,
            seq,
            session_table: session_table.to_owned(),
            session_length,
            payload,
            payload_key,
            chunk,
            padding: xpadding::Padding::new(extra)?,
            grpc: !extra.NoGRPCHeader,
            sse: !extra.NoSSEHeader,
            max_post: Range::new(extra.ScMaxEachPostBytes, 1_000_000, 1_000_000)?,
            interval_ms,
            max_buffered,
            heartbeat_secs,
            max_headers,
            keep_alive: extra.Xmux.HKeepAlivePeriod,
            h2: H2Config::parse(extra.H2Params.as_ref())?,
            xmux: extra.Xmux.clone(),
        })
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct H2Config {
    pub(crate) max_concurrent_streams: Option<u32>,
    pub(crate) strict_max_concurrent_requests: bool,
    pub(crate) max_decoder_header_table_size: Option<u32>,
    pub(crate) max_encoder_header_table_size: Option<u32>,
    pub(crate) max_read_frame_size: Option<u32>,
    pub(crate) max_receive_buffer_per_connection: Option<u32>,
    pub(crate) max_receive_buffer_per_stream: Option<u32>,
    pub(crate) send_ping_timeout: Option<std::time::Duration>,
    pub(crate) ping_timeout: Option<std::time::Duration>,
    pub(crate) write_byte_timeout: Option<std::time::Duration>,
    pub(crate) permit_prohibited_cipher_suites: bool,
    pub(crate) initial_stream_window_size: Option<u32>,
    pub(crate) initial_connection_window_size: Option<u32>,
    pub(crate) max_header_list_size: Option<u32>,
    pub(crate) max_send_buffer_size: Option<u32>,
    pub(crate) adaptive_window: Option<bool>,
    pub(crate) keep_alive_while_idle: Option<bool>,
}

impl H2Config {
    fn parse(params: Option<&Value>) -> Result<Self> {
        let Some(value) = params.filter(|value| !value.is_null()) else {
            return Ok(Self::default());
        };
        let object = value
            .as_object()
            .ok_or_else(|| config_error("h2Params must be a JSON object"))?;
        let mut config = Self::default();
        for (name, value) in object {
            let normalized = name.to_ascii_lowercase().replace(['_', '-'], "");
            match normalized.as_str() {
                "maxconcurrentstreams" => {
                    config.max_concurrent_streams = uint_value(value, name)?;
                }
                "strictmaxconcurrentrequests" | "strictmaxconcurrentstreams" => {
                    config.strict_max_concurrent_requests = bool_value(value, name)?;
                }
                "maxdecoderheadertablesize" => {
                    config.max_decoder_header_table_size = uint_value(value, name)?;
                }
                "maxencoderheadertablesize" => {
                    config.max_encoder_header_table_size = uint_value(value, name)?;
                }
                "maxreadframesize" | "maxframesize" => {
                    config.max_read_frame_size = uint_value(value, name)?;
                }
                "maxreceivebufferperconnection" | "maxuploadbufferperconnection" => {
                    config.max_receive_buffer_per_connection = uint_value(value, name)?;
                }
                "maxreceivebufferperstream" | "maxuploadbufferperstream" => {
                    config.max_receive_buffer_per_stream = uint_value(value, name)?;
                }
                "sendpingtimeout" | "readidletimeout" | "keepaliveinterval" | "keepaliveperiod"
                | "h2keepaliveperiod" => {
                    config.send_ping_timeout = duration_value(value, name)?;
                }
                "pingtimeout" | "keepalivetimeout" => {
                    config.ping_timeout = duration_value(value, name)?;
                }
                "writebytetimeout" => {
                    config.write_byte_timeout = duration_value(value, name)?;
                }
                "permitprohibitedciphersuites" => {
                    config.permit_prohibited_cipher_suites = bool_value(value, name)?;
                }
                "initialstreamwindowsize" | "initialwindowsize" => {
                    config.initial_stream_window_size = uint_value(value, name)?;
                }
                "initialconnectionwindowsize" => {
                    config.initial_connection_window_size = uint_value(value, name)?;
                }
                "maxheaderlistsize" => {
                    config.max_header_list_size = uint_value(value, name)?;
                }
                "maxsendbuffersize" => {
                    config.max_send_buffer_size = uint_value(value, name)?;
                }
                "adaptivewindow" => {
                    config.adaptive_window = Some(bool_value(value, name)?);
                }
                "keepalivewhileidle" | "keepalive" => {
                    config.keep_alive_while_idle = Some(bool_value(value, name)?);
                }
                _ => {}
            }
        }
        Ok(config)
    }

    fn effective_initial_stream_window(&self) -> Option<u32> {
        self.initial_stream_window_size
            .or(self.max_receive_buffer_per_stream)
    }

    fn effective_initial_connection_window(&self) -> Option<u32> {
        self.initial_connection_window_size
            .or(self.max_receive_buffer_per_connection)
    }
}

fn uint_value(value: &Value, name: &str) -> Result<Option<u32>> {
    if value.is_null() {
        return Ok(None);
    }
    let number = value
        .as_u64()
        .ok_or_else(|| config_error(format!("h2Params.{name} must be a non-negative integer")))?;
    if number == 0 {
        return Ok(None);
    }
    u32::try_from(number)
        .map(Some)
        .map_err(|_| config_error(format!("h2Params.{name} is out of range")))
}

fn bool_value(value: &Value, name: &str) -> Result<bool> {
    if value.is_null() {
        return Ok(false);
    }
    value
        .as_bool()
        .ok_or_else(|| config_error(format!("h2Params.{name} must be a boolean")))
}

fn duration_value(value: &Value, name: &str) -> Result<Option<std::time::Duration>> {
    if value.is_null() {
        return Ok(None);
    }
    let nanos = if let Some(number) = value.as_i64() {
        number
    } else if let Some(number) = value.as_u64() {
        i64::try_from(number)
            .map_err(|_| config_error(format!("h2Params.{name} is out of range")))?
    } else if let Some(text) = value.as_str() {
        parse_go_duration(text)
            .map(|duration| i64::try_from(duration.as_nanos()).unwrap_or(i64::MAX))
            .ok_or_else(|| config_error(format!("h2Params.{name} has an invalid duration")))?
    } else {
        return Err(config_error(format!(
            "h2Params.{name} must be a nanosecond duration"
        )));
    };
    if nanos <= 0 {
        return Ok(None);
    }
    Ok(Some(std::time::Duration::from_nanos(nanos as u64)))
}

fn parse_go_duration(text: &str) -> Option<std::time::Duration> {
    let text = text.trim();
    if text.is_empty() {
        return None;
    }
    let mut total = std::time::Duration::ZERO;
    let mut rest = text;
    let mut sign = 1i64;
    if let Some(stripped) = rest.strip_prefix('-') {
        sign = -1;
        rest = stripped;
    } else if let Some(stripped) = rest.strip_prefix('+') {
        rest = stripped;
    }
    if rest == "0" {
        return Some(std::time::Duration::ZERO);
    }
    while !rest.is_empty() {
        let digits = rest
            .bytes()
            .take_while(|b| b.is_ascii_digit() || *b == b'.')
            .count();
        if digits == 0 {
            return None;
        }
        let number: f64 = rest[..digits].parse().ok()?;
        rest = &rest[digits..];
        let unit_len = rest
            .bytes()
            .take_while(|b| !b.is_ascii_digit() && *b != b'.')
            .count();
        if unit_len == 0 {
            return None;
        }
        let unit = &rest[..unit_len];
        rest = &rest[unit_len..];
        let scale = match unit {
            "ns" => 1e-9,
            "us" | "µs" | "μs" => 1e-6,
            "ms" => 1e-3,
            "s" => 1.0,
            "m" => 60.0,
            "h" => 3600.0,
            _ => return None,
        };
        let seconds = number * scale;
        if !seconds.is_finite() || seconds < 0.0 {
            return None;
        }
        let parsed = std::time::Duration::try_from_secs_f64(seconds).ok()?;
        total = total.checked_add(parsed)?;
    }
    if sign < 0 { None } else { Some(total) }
}

/// Client/server XHTTP connection pool client abstraction, matching Xray's
/// `XmuxConn` interface.
pub trait XmuxConn: Send + Sync + 'static {
    fn IsClosed(&self) -> bool;
    fn Close(&self) {}
}

impl XmuxConn for std::sync::Arc<dyn XmuxConn> {
    fn IsClosed(&self) -> bool {
        (**self).IsClosed()
    }
    fn Close(&self) {
        (**self).Close()
    }
}

/// One pooled XHTTP client, matching `splithttp.XmuxClient`.
pub struct XmuxClient<C: XmuxConn> {
    pub XmuxConn: C,
    pub Running: std::sync::atomic::AtomicI32,
    leftUsage: std::sync::atomic::AtomicI32,
    pub LeftRequests: std::sync::atomic::AtomicI32,
    pub UnreusableAt: std::sync::Mutex<Option<std::time::Instant>>,
    pub NotUsed: std::sync::atomic::AtomicBool,
}

impl<C: XmuxConn> XmuxClient<C> {
    pub fn AddRunning(&self) {
        self.Running
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
    pub fn DoneRunning(&self) {
        self.Running
            .fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        self.maybeClose();
    }
    fn maybeClose(&self) {
        if self.NotUsed.load(std::sync::atomic::Ordering::Acquire)
            && self.Running.load(std::sync::atomic::Ordering::Acquire) <= 0
        {
            self.XmuxConn.Close();
        }
    }
    pub fn DecrementLeftRequests(&self) -> i32 {
        self.LeftRequests
            .fetch_sub(1, std::sync::atomic::Ordering::SeqCst)
            - 1
    }
    fn is_unreusable(&self) -> bool {
        self.UnreusableAt
            .lock()
            .map(|at| at.is_some_and(|at| std::time::Instant::now() > at))
            .unwrap_or(false)
    }
    fn usable(&self) -> bool {
        !self.XmuxConn.IsClosed()
            && self.leftUsage.load(std::sync::atomic::Ordering::Acquire) != 0
            && self.LeftRequests.load(std::sync::atomic::Ordering::Acquire) > 0
            && !self.is_unreusable()
    }
}

/// Pool manager matching `splithttp.XmuxManager`.
pub struct XmuxManager<C: XmuxConn> {
    xmuxConfig: XmuxConfig,
    concurrency: i32,
    connections: i32,
    newConnFunc: Box<dyn Fn() -> C + Send + Sync>,
    xmuxClients: std::sync::Mutex<Vec<Arc<XmuxClient<C>>>>,
}

pub fn NewXmuxManager<C: XmuxConn>(
    xmuxConfig: &XmuxConfig,
    newConnFunc: impl Fn() -> C + Send + Sync + 'static,
) -> XmuxManager<C> {
    XmuxManager {
        xmuxConfig: xmuxConfig.clone(),
        concurrency: sample_range(&xmuxConfig.MaxConcurrency),
        connections: sample_range(&xmuxConfig.MaxConnections),
        newConnFunc: Box::new(newConnFunc),
        xmuxClients: std::sync::Mutex::new(Vec::new()),
    }
}

impl<C: XmuxConn> XmuxManager<C> {
    pub fn new(
        xmuxConfig: &XmuxConfig,
        newConnFunc: impl Fn() -> C + Send + Sync + 'static,
    ) -> Self {
        NewXmuxManager(xmuxConfig, newConnFunc)
    }

    pub fn detachClients(&self) -> Vec<Arc<XmuxClient<C>>> {
        std::mem::take(&mut *self.xmuxClients.lock().expect("xmux client list poisoned"))
    }

    pub fn GetXmuxClient(&self) -> Arc<XmuxClient<C>> {
        self.get(true).expect("xmux create always yields a client")
    }

    pub fn GetExistingXmuxClient(&self) -> Option<Arc<XmuxClient<C>>> {
        self.get(false)
    }

    fn get(&self, create: bool) -> Option<Arc<XmuxClient<C>>> {
        let mut clients = self.xmuxClients.lock().expect("xmux client list poisoned");
        clients.retain(|client| {
            if client.usable() {
                true
            } else {
                client
                    .NotUsed
                    .store(true, std::sync::atomic::Ordering::Release);
                client.maybeClose();
                false
            }
        });
        if clients.is_empty() {
            if !create {
                return None;
            }
            return Some(self.new_xmux_client(&mut clients));
        }
        if create && self.connections > 0 && clients.len() < self.connections as usize {
            return Some(self.new_xmux_client(&mut clients));
        }
        let candidates: Vec<Arc<XmuxClient<C>>> = if self.concurrency > 0 {
            clients
                .iter()
                .filter(|client| {
                    client.Running.load(std::sync::atomic::Ordering::Acquire) < self.concurrency
                })
                .cloned()
                .collect()
        } else {
            clients.clone()
        };
        if candidates.is_empty() {
            if !create {
                return None;
            }
            return Some(self.new_xmux_client(&mut clients));
        }
        let index = if candidates.len() == 1 {
            0
        } else {
            rand::thread_rng().gen_range(0..candidates.len())
        };
        let selected = candidates[index].clone();
        let usage = selected
            .leftUsage
            .load(std::sync::atomic::Ordering::Acquire);
        if usage > 0 {
            selected
                .leftUsage
                .fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        }
        Some(selected)
    }

    fn new_xmux_client(&self, clients: &mut Vec<Arc<XmuxClient<C>>>) -> Arc<XmuxClient<C>> {
        let left_usage = match sample_range(&self.xmuxConfig.CMaxReuseTimes) {
            value if value > 0 => value - 1,
            _ => -1,
        };
        let left_requests = match sample_range(&self.xmuxConfig.HMaxRequestTimes) {
            value if value > 0 => value,
            _ => i32::MAX,
        };
        let unreusable_at = match sample_range(&self.xmuxConfig.HMaxReusableSecs) {
            value if value > 0 => {
                Some(std::time::Instant::now() + std::time::Duration::from_secs(value as u64))
            }
            _ => None,
        };
        let client = Arc::new(XmuxClient {
            XmuxConn: (self.newConnFunc)(),
            Running: std::sync::atomic::AtomicI32::new(0),
            leftUsage: std::sync::atomic::AtomicI32::new(left_usage),
            LeftRequests: std::sync::atomic::AtomicI32::new(left_requests),
            UnreusableAt: std::sync::Mutex::new(unreusable_at),
            NotUsed: std::sync::atomic::AtomicBool::new(false),
        });
        clients.push(client.clone());
        client
    }
}

pub fn closeXmuxClients<C: XmuxConn>(clients: Vec<Arc<XmuxClient<C>>>) {
    for client in clients {
        client
            .NotUsed
            .store(true, std::sync::atomic::Ordering::Release);
        client.XmuxConn.Close();
    }
}

fn sample_range(range: &Int32Range) -> i32 {
    if range.From == 0 && range.To == 0 {
        return 0;
    }
    if range.From == range.To {
        return range.From;
    }
    let (low, high) = if range.From <= range.To {
        (range.From, range.To)
    } else {
        (range.To, range.From)
    };
    if high <= 0 {
        return high;
    }
    rand::thread_rng().gen_range(low..=high)
}

// Both HTTP bodies and packet uploads pull from a bounded channel. A slow
// Both HTTP bodies and packet uploads pull from a bounded channel. A slow
// peer must stop the proxy's writer, not grow an unbounded Vec of frames.
struct SplitStream<S> {
    read: StreamReader<S, Bytes>,
    write: PollSender<Bytes>,
    local: Option<SocketAddr>,
    peer: Option<SocketAddr>,
    original: Option<SocketAddr>,
    _driver: Option<tokio_util::task::AbortOnDropHandle<()>>,
    _guard: Option<Box<dyn Send>>,
}

fn split_stream<S>(
    read: S,
    write: mpsc::Sender<Bytes>,
    local: Option<SocketAddr>,
    peer: Option<SocketAddr>,
    original: Option<SocketAddr>,
    driver: Option<tokio::task::JoinHandle<()>>,
    guard: Option<Box<dyn Send>>,
) -> BoxedStream
where
    S: Stream<Item = io::Result<Bytes>> + Unpin + Send + 'static,
{
    Box::new(SplitStream {
        read: StreamReader::new(read),
        write: PollSender::new(write),
        local,
        peer,
        original,
        _driver: driver.map(tokio_util::task::AbortOnDropHandle::new),
        _guard: guard,
    })
}
impl<S> AsyncStream for SplitStream<S>
where
    S: Stream<Item = io::Result<Bytes>> + Unpin + Send + 'static,
{
    fn local_addr(&self) -> Option<SocketAddr> {
        self.local
    }
    fn peer_addr(&self) -> Option<SocketAddr> {
        self.peer
    }
    fn original_dst(&self) -> Option<SocketAddr> {
        self.original
    }
}
impl<S> AsyncRead for SplitStream<S>
where
    S: Stream<Item = io::Result<Bytes>> + Unpin,
{
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.read).poll_read(cx, buf)
    }
}
impl<S: Unpin> AsyncWrite for SplitStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let n = buf.len().min(64 * 1024);
        ready!(self.write.poll_reserve(cx)).map_err(|_| io::ErrorKind::BrokenPipe)?;
        self.write
            .send_item(Bytes::copy_from_slice(&buf[..n]))
            .map_err(|_| io::ErrorKind::BrokenPipe)?;
        Poll::Ready(Ok(n))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.write.close();
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Dialer, Listener};
    use async_trait::async_trait;
    use std::net::Ipv4Addr;
    use std::{
        pin::Pin,
        sync::Mutex,
        task::{Context, Poll},
    };
    use tokio::{
        io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
        net::{TcpListener, TcpStream},
    };
    use xray_common::{Address, Destination, Network};
    use xray_config::{SocketConfig, TLSCertConfig};

    struct TestDialer;

    #[async_trait]
    impl Dialer for TestDialer {
        async fn Dial(&self, dest: &Destination) -> Result<BoxedStream> {
            let addr = dest
                .socket_addr()
                .ok_or_else(|| XrayError::Config("missing socket address".into()))?;
            let stream = TcpStream::connect(addr).await?;
            stream.set_nodelay(true)?;
            Ok(Box::new(stream))
        }
    }

    struct H2Stream(TcpStream);

    impl AsyncStream for H2Stream {
        fn alpn(&self) -> Option<&[u8]> {
            Some(b"h2")
        }
    }

    impl AsyncRead for H2Stream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.0).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for H2Stream {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Pin::new(&mut self.0).poll_write(cx, buf)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.0).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.0).poll_shutdown(cx)
        }
    }

    struct H2Dialer;

    #[async_trait]
    impl Dialer for H2Dialer {
        async fn Dial(&self, dest: &Destination) -> Result<BoxedStream> {
            let addr = dest
                .socket_addr()
                .ok_or_else(|| XrayError::Config("missing socket address".into()))?;
            let stream = TcpStream::connect(addr).await?;
            stream.set_nodelay(true)?;
            Ok(Box::new(H2Stream(stream)))
        }
    }

    struct RealityStream(H2Stream);

    impl AsyncStream for RealityStream {
        fn alpn(&self) -> Option<&[u8]> {
            Some(b"h2")
        }

        fn raw_bypass_handle(&self) -> Option<xray_common::RawBypassHandle> {
            Some(xray_common::RawBypassHandle::default())
        }
    }

    impl AsyncRead for RealityStream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.0).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for RealityStream {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Pin::new(&mut self.0).poll_write(cx, buf)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.0).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.0).poll_shutdown(cx)
        }
    }

    struct RealityDialer;

    #[async_trait]
    impl Dialer for RealityDialer {
        async fn Dial(&self, dest: &Destination) -> Result<BoxedStream> {
            let addr = dest
                .socket_addr()
                .ok_or_else(|| XrayError::Config("missing socket address".into()))?;
            let stream = TcpStream::connect(addr).await?;
            stream.set_nodelay(true)?;
            Ok(Box::new(RealityStream(H2Stream(stream))))
        }
    }

    struct TestListener(TcpListener);

    #[async_trait]
    impl Listener for TestListener {
        fn Addr(&self) -> Result<SocketAddr> {
            Ok(self.0.local_addr()?)
        }

        async fn Accept(&self) -> Result<(BoxedStream, SocketAddr)> {
            let (stream, peer) = self.0.accept().await?;
            stream.set_nodelay(true)?;
            Ok((Box::new(stream), peer))
        }
    }

    fn destination(port: u16) -> Destination {
        Destination {
            Network: Network::TCP,
            Address: Address::IPv4(Ipv4Addr::LOCALHOST),
            Port: port,
        }
    }

    #[test]
    fn normalized_paths() {
        for (path, session, seq, expected) in [
            ("/sh", "", "", "/sh/"),
            ("/?world", "", "", "/"),
            ("/stream", "query", "query", "/stream"),
            (
                "/stream/filename.extension",
                "query",
                "header",
                "/stream/filename.extension",
            ),
            ("/stream", "query", "", "/stream/"),
            ("/stream", "", "cookie", "/stream/"),
            ("/stream/", "query", "query", "/stream/"),
            ("/", "query", "query", "/"),
        ] {
            let cfg = SplitHTTPConfig {
                Path: path.into(),
                SessionIDPlacement: session.into(),
                SeqPlacement: seq.into(),
                ..Default::default()
            };
            assert_eq!(Settings::new(&cfg).unwrap().path, expected, "{path}");
        }
    }

    async fn accept_loop(listener: Box<dyn Listener>) -> mpsc::Receiver<(BoxedStream, SocketAddr)> {
        let (tx, rx) = mpsc::channel(8);
        tokio::spawn(async move {
            while let Ok(connection) = listener.Accept().await {
                if tx.send(connection).await.is_err() {
                    break;
                }
            }
        });
        rx
    }

    async fn echo_roundtrip(
        server_cfg: SplitHTTPConfig,
        client_cfg: SplitHTTPConfig,
        trusted: &[String],
    ) -> Result<Vec<u8>> {
        echo_roundtrip_with(Arc::new(TestDialer), server_cfg, client_cfg, trusted).await
    }

    async fn echo_roundtrip_with(
        base: Arc<dyn Dialer>,
        server_cfg: SplitHTTPConfig,
        client_cfg: SplitHTTPConfig,
        trusted: &[String],
    ) -> Result<Vec<u8>> {
        let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let addr = tcp.local_addr()?;
        let listener = build_splithttp_listener_with_trusted_headers(
            Box::new(TestListener(tcp)),
            &server_cfg,
            trusted,
        )
        .await?;
        let mut connections = accept_loop(listener).await;
        let server = tokio::spawn(async move {
            let (mut stream, _peer) = connections.recv().await.ok_or(XrayError::Closed)?;
            let mut input = [0u8; 5];
            stream.read_exact(&mut input).await?;
            let mut out = b"echo:".to_vec();
            out.extend_from_slice(&input);
            stream.write_all(&out).await?;
            stream.shutdown().await?;
            Ok::<_, XrayError>(())
        });
        let dialer = build_splithttp_dialer(base, &client_cfg, false)?;
        let mut client = dialer.Dial(&destination(addr.port())).await?;
        client.write_all(b"hello").await?;
        client.flush().await?;
        let mut output = vec![0u8; 10];
        client.read_exact(&mut output).await?;
        let _ = client.shutdown().await;
        server.await.unwrap()?;
        Ok(output)
    }

    #[tokio::test]
    async fn modes_roundtrip() {
        for mode in ["packet-up", "stream-up", "stream-one", "auto"] {
            let cfg = SplitHTTPConfig {
                Path: "/sh".into(),
                Mode: mode.into(),
                ..Default::default()
            };
            let output = echo_roundtrip(cfg.clone(), cfg, &[]).await.unwrap();
            assert_eq!(output, b"echo:hello", "mode {mode}");
        }
    }

    #[tokio::test]
    async fn modes_roundtrip_h2() {
        for mode in ["packet-up", "stream-up", "stream-one", "auto"] {
            let cfg = SplitHTTPConfig {
                Path: "/sh".into(),
                Mode: mode.into(),
                ..Default::default()
            };
            let output = echo_roundtrip_with(Arc::new(H2Dialer), cfg.clone(), cfg, &[])
                .await
                .unwrap();
            assert_eq!(output, b"echo:hello", "mode {mode}");
        }
    }

    #[tokio::test]
    async fn auto_reality_uses_stream_one() {
        let cfg = SplitHTTPConfig {
            Path: "/sh".into(),
            Mode: "auto".into(),
            ..Default::default()
        };
        let output = echo_roundtrip_with(Arc::new(RealityDialer), cfg.clone(), cfg, &[])
            .await
            .unwrap();
        assert_eq!(output, b"echo:hello");
    }

    #[tokio::test]
    async fn options_uplink_roundtrip() {
        for mode in ["packet-up", "stream-up", "stream-one", "auto"] {
            let server_cfg = SplitHTTPConfig {
                Path: "/sh".into(),
                Mode: mode.into(),
                ..Default::default()
            };
            let client_cfg = SplitHTTPConfig {
                Path: "/sh".into(),
                Mode: mode.into(),
                UplinkHTTPMethod: "OPTIONS".into(),
                ..Default::default()
            };
            let output = echo_roundtrip(server_cfg, client_cfg, &[]).await.unwrap();
            assert_eq!(output, b"echo:hello", "mode {mode}");
        }
    }

    #[tokio::test]
    async fn header_and_cookie_payload_roundtrip() {
        for placement in ["header", "cookie"] {
            let cfg = SplitHTTPConfig {
                Path: "/sh".into(),
                Mode: "packet-up".into(),
                UplinkDataPlacement: placement.into(),
                ..Default::default()
            };
            let output = echo_roundtrip(cfg.clone(), cfg, &[]).await.unwrap();
            assert_eq!(output, b"echo:hello", "placement {placement}");
        }
    }

    #[tokio::test]
    async fn packet_upload_splits_at_max_each_post() {
        let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = tcp.local_addr().unwrap();
        let cfg = SplitHTTPConfig {
            Path: "/sh".into(),
            Mode: "packet-up".into(),
            ScMaxEachPostBytes: xray_config::Int32Range {
                From: 10000,
                To: 10000,
            },
            ..Default::default()
        };
        let listener = build_splithttp_listener(Box::new(TestListener(tcp)), &cfg)
            .await
            .unwrap();
        let mut connections = accept_loop(listener).await;
        let payload: Vec<u8> = (0..10001u32).map(|i| (i % 251) as u8).collect();
        let expected = payload.clone();
        let server = tokio::spawn(async move {
            let (mut stream, _) = connections.recv().await.unwrap();
            let mut got = vec![0u8; 10001];
            stream.read_exact(&mut got).await.unwrap();
            assert_eq!(got, expected);
            stream.write_all(b"ok").await.unwrap();
            stream.shutdown().await.unwrap();
        });
        let dialer = build_splithttp_dialer(Arc::new(TestDialer), &cfg, false).unwrap();
        let mut client = dialer.Dial(&destination(addr.port())).await.unwrap();
        client.write_all(&payload).await.unwrap();
        let mut ok = [0u8; 2];
        client.read_exact(&mut ok).await.unwrap();
        assert_eq!(&ok, b"ok");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn trusted_forwarded_peer() {
        let server_cfg = SplitHTTPConfig {
            Path: "/sh".into(),
            ..Default::default()
        };
        let mut headers = std::collections::BTreeMap::new();
        headers.insert("X-Forwarded-For".into(), "1.1.1.1".into());
        let client_cfg = SplitHTTPConfig {
            Path: "/sh".into(),
            Headers: headers,
            ..Default::default()
        };
        let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = tcp.local_addr().unwrap();
        let listener = build_splithttp_listener_with_trusted_headers(
            Box::new(TestListener(tcp)),
            &server_cfg,
            &["X-Forwarded-For".into()],
        )
        .await
        .unwrap();
        let mut connections = accept_loop(listener).await;
        let server = tokio::spawn(async move {
            let (mut stream, _) = connections.recv().await.unwrap();
            let mut input = [0u8; 5];
            stream.read_exact(&mut input).await.unwrap();
            let peer = stream.peer_addr().unwrap().to_string();
            stream.write_all(peer.as_bytes()).await.unwrap();
            stream.shutdown().await.unwrap();
        });
        let dialer = build_splithttp_dialer(Arc::new(TestDialer), &client_cfg, false).unwrap();
        let mut client = dialer.Dial(&destination(addr.port())).await.unwrap();
        client.write_all(b"hello").await.unwrap();
        let mut output = Vec::new();
        client.read_to_end(&mut output).await.unwrap();
        server.await.unwrap();
        assert_eq!(output, b"1.1.1.1:0");
    }

    #[tokio::test]
    async fn query_in_path_is_preserved() {
        let cfg = SplitHTTPConfig {
            Path: "/sh?ed=2048".into(),
            ..Default::default()
        };
        let output = echo_roundtrip(cfg.clone(), cfg, &[]).await.unwrap();
        assert_eq!(output, b"echo:hello");
    }

    #[tokio::test]
    async fn cors_preflight_is_answered() {
        let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = tcp.local_addr().unwrap();
        let cfg = SplitHTTPConfig {
            Path: "/sh".into(),
            Mode: "packet-up".into(),
            ..Default::default()
        };
        let listener = build_splithttp_listener(Box::new(TestListener(tcp)), &cfg)
            .await
            .unwrap();
        let accepting = tokio::spawn(async move {
            let _ = listener.Accept().await;
        });
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let request = "OPTIONS /sh/ HTTP/1.1\r\nHost: localhost\r\nOrigin: https://example.com\r\nAccess-Control-Request-Method: POST\r\nConnection: close\r\n\r\n";
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        stream.read_to_end(&mut response).await.unwrap();
        let text = String::from_utf8_lossy(&response);
        assert!(text.starts_with("HTTP/1.1 200"), "{text}");
        assert!(
            text.to_ascii_lowercase()
                .contains("access-control-allow-methods: post"),
            "{text}"
        );
        accepting.abort();
    }

    #[tokio::test]
    async fn oversized_headers_return_431() {
        let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = tcp.local_addr().unwrap();
        let cfg = SplitHTTPConfig {
            Path: "/sh".into(),
            Mode: "packet-up".into(),
            ServerMaxHeaderBytes: 2048,
            ..Default::default()
        };
        let listener = build_splithttp_listener(Box::new(TestListener(tcp)), &cfg)
            .await
            .unwrap();
        let accepting = tokio::spawn(async move {
            let _ = listener.Accept().await;
        });
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let big = "a".repeat(8192);
        let request = format!("GET /sh/ HTTP/1.1\r\nHost: localhost\r\nX-Big: {big}\r\n\r\n");
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        stream.read_to_end(&mut response).await.unwrap();
        assert!(
            response.starts_with(b"HTTP/1.1 431"),
            "{}",
            String::from_utf8_lossy(&response[..response.len().min(64)])
        );
        accepting.abort();
    }

    fn h3_stream(mode: &str, server: bool) -> StreamConfig {
        serde_json::from_value(serde_json::json!({
            "network": "xhttp",
            "security": "tls",
            "tlsSettings": {
                "serverName": "localhost",
                "alpn": ["h3"],
                "allowInsecure": !server
            },
            "xhttpSettings": {
                "path": "/sh",
                "mode": mode
            }
        }))
        .unwrap()
    }

    async fn echo_roundtrip_stream(
        base: Arc<dyn SystemDialer>,
        server_stream: &StreamConfig,
        client_stream: &StreamConfig,
    ) -> Result<Vec<u8>> {
        let h3 = stream_requests_h3(server_stream);
        let listener = if h3 {
            let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
            ListenXH(addr, None, server_stream).await?
        } else {
            let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
            let addr = tcp.local_addr()?;
            ListenXH(addr, Some(Box::new(TestListener(tcp))), server_stream).await?
        };
        let port = listener.Addr()?.port();
        let mut connections = accept_loop(listener).await;
        let server = tokio::spawn(async move {
            let (mut stream, _peer) = connections.recv().await.ok_or(XrayError::Closed)?;
            let mut input = [0u8; 5];
            stream.read_exact(&mut input).await?;
            let mut out = b"echo:".to_vec();
            out.extend_from_slice(&input);
            stream.write_all(&out).await?;
            stream.shutdown().await?;
            Ok::<_, XrayError>(())
        });
        let dialer = NewDialer(client_stream, base)?;
        let mut client = dialer.Dial(&destination(port)).await?;
        client.write_all(b"hello").await?;
        client.flush().await?;
        let mut output = vec![0u8; 10];
        client.read_exact(&mut output).await?;
        let _ = client.shutdown().await;
        server.await.unwrap()?;
        Ok(output)
    }

    #[tokio::test]
    async fn h3_modes_roundtrip() {
        for mode in ["packet-up", "stream-up", "stream-one", "auto"] {
            let server_stream = h3_stream(mode, true);
            let client_stream = h3_stream(mode, false);
            let output = echo_roundtrip_stream(
                Arc::new(crate::DefaultSystemDialer::default()),
                &server_stream,
                &client_stream,
            )
            .await
            .unwrap_or_else(|err| panic!("HTTP/3 mode {mode}: {err}"));
            assert_eq!(output, b"echo:hello", "HTTP/3 mode {mode}");
        }
    }

    fn h3_salamander_stream(mode: &str, server: bool) -> StreamConfig {
        serde_json::from_value(serde_json::json!({
            "network": "xhttp",
            "security": "tls",
            "tlsSettings": {
                "serverName": "localhost",
                "alpn": ["h3"],
                "allowInsecure": !server
            },
            "xhttpSettings": {
                "path": "/sh",
                "mode": mode
            },
            "finalmask": {
                "udp": [{
                    "type": "salamander",
                    "settings": {"password": "salamander-secret"}
                }]
            }
        }))
        .unwrap()
    }

    #[tokio::test]
    async fn h3_salamander_roundtrip() {
        for mode in ["packet-up", "stream-one"] {
            let server_stream = h3_salamander_stream(mode, true);
            let client_stream = h3_salamander_stream(mode, false);
            let output = echo_roundtrip_stream(
                Arc::new(crate::DefaultSystemDialer::default()),
                &server_stream,
                &client_stream,
            )
            .await
            .unwrap_or_else(|err| panic!("HTTP/3 salamander mode {mode}: {err}"));
            assert_eq!(output, b"echo:hello", "HTTP/3 salamander mode {mode}");
        }
    }

    fn test_ech_config_list() -> (Vec<u8>, Vec<u8>) {
        use crate::ech::{
            ECH_VERSION, ECHConfig, EncryptedClientHelloKey, HpkeKeyConfig,
            HpkeSymmetricCipherSuite, encode_ech_config_list, encode_ech_server_keys,
        };
        use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
        let sk = X25519StaticSecret::random_from_rng(rand::rngs::OsRng);
        let public_key = X25519PublicKey::from(&sk).to_bytes().to_vec();
        let config = ECHConfig {
            version: ECH_VERSION,
            key_config: HpkeKeyConfig {
                config_id: 0,
                kem_id: crate::ech::HPKE_KEM_X25519_SHA256,
                public_key,
                symmetric_cipher_suites: vec![
                    HpkeSymmetricCipherSuite {
                        kdf_id: crate::ech::HPKE_KDF_SHA256,
                        aead_id: crate::ech::HPKE_AEAD_AES128_GCM,
                    },
                    HpkeSymmetricCipherSuite {
                        kdf_id: crate::ech::HPKE_KDF_SHA256,
                        aead_id: crate::ech::HPKE_AEAD_AES256_GCM,
                    },
                    HpkeSymmetricCipherSuite {
                        kdf_id: crate::ech::HPKE_KDF_SHA256,
                        aead_id: crate::ech::HPKE_AEAD_CHACHA20,
                    },
                ],
            },
            maximum_name_length: 0,
            public_name: "public.example".into(),
            extensions: Vec::new(),
        };
        let config_bytes = config.encode().unwrap();
        let list = encode_ech_config_list(std::slice::from_ref(&config_bytes)).unwrap();
        let keyset = encode_ech_server_keys(&[EncryptedClientHelloKey {
            Config: config_bytes.clone(),
            PrivateKey: sk.to_bytes().to_vec(),
            SendAsRetry: false,
        }])
        .unwrap();
        let _ = config_bytes;
        (list, keyset)
    }

    #[tokio::test]
    async fn h3_ech_roundtrip() {
        use base64::{Engine, engine::general_purpose::STANDARD};
        use sha2::Sha256;
        let (list, keyset) = test_ech_config_list();
        let generated = rcgen::generate_simple_self_signed(vec!["ech.example".into()]).unwrap();
        let hash = hex::encode(Sha256::digest(generated.cert.der()));
        let cert = TLSCertConfig {
            CertStr: generated.cert.pem().lines().map(str::to_owned).collect(),
            KeyStr: vec![generated.key_pair.serialize_pem()],
            ..Default::default()
        };
        let server_tls = TLSConfig {
            ServerName: "ech.example".into(),
            ALPN: vec!["h3".into()],
            Certs: vec![cert],
            ECHServerKeys: STANDARD.encode(&keyset),
            ..Default::default()
        };
        let client_tls = TLSConfig {
            ServerName: "ech.example".into(),
            ALPN: vec!["h3".into()],
            PinnedPeerCertSha256: vec![hash],
            ECHConfigList: STANDARD.encode(&list),
            ..Default::default()
        };
        let server_stream = StreamConfig {
            Network: "xhttp".into(),
            Security: "tls".into(),
            TLSSettings: Some(server_tls),
            XHTTPSettings: Some(SplitHTTPConfig {
                Path: "/sh".into(),
                Mode: "packet-up".into(),
                ..Default::default()
            }),
            ..Default::default()
        };
        let client_stream = StreamConfig {
            Network: "xhttp".into(),
            Security: "tls".into(),
            TLSSettings: Some(client_tls),
            XHTTPSettings: Some(SplitHTTPConfig {
                Path: "/sh".into(),
                Mode: "packet-up".into(),
                ..Default::default()
            }),
            ..Default::default()
        };
        let output = echo_roundtrip_stream(
            Arc::new(crate::DefaultSystemDialer::default()),
            &server_stream,
            &client_stream,
        )
        .await
        .unwrap_or_else(|err| panic!("HTTP/3 ECH: {err}"));
        assert_eq!(output, b"echo:hello");

        // A plain client (no ECH config) must still pass through the ECH
        // server wrapper to the inner rustls configuration.
        let plain_client_stream = StreamConfig {
            Network: "xhttp".into(),
            Security: "tls".into(),
            TLSSettings: Some(TLSConfig {
                ServerName: "ech.example".into(),
                ALPN: vec!["h3".into()],
                AllowInsecure: true,
                ..Default::default()
            }),
            XHTTPSettings: Some(SplitHTTPConfig {
                Path: "/sh".into(),
                Mode: "packet-up".into(),
                ..Default::default()
            }),
            ..Default::default()
        };
        let output = echo_roundtrip_stream(
            Arc::new(crate::DefaultSystemDialer::default()),
            &server_stream,
            &plain_client_stream,
        )
        .await
        .unwrap_or_else(|err| panic!("HTTP/3 ECH pass-through: {err}"));
        assert_eq!(output, b"echo:hello");
    }

    #[tokio::test]
    async fn h3_pinned_certificate_roundtrip() {
        use sha2::{Digest, Sha256};
        let generated = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let certificate = generated.cert.pem();
        let key = generated.key_pair.serialize_pem();
        let hash = hex::encode(Sha256::digest(generated.cert.der()));
        let identity = TLSCertConfig {
            CertStr: certificate.lines().map(str::to_owned).collect(),
            KeyStr: vec![key],
            ..Default::default()
        };
        let tls = |pin: &str| TLSConfig {
            ServerName: "localhost".into(),
            ALPN: vec!["h3".into()],
            Certs: vec![identity.clone()],
            PinnedPeerCertSha256: vec![pin.to_owned()],
            ..Default::default()
        };
        let stream = |pin: &str| StreamConfig {
            Network: "xhttp".into(),
            Security: "tls".into(),
            TLSSettings: Some(tls(pin)),
            XHTTPSettings: Some(SplitHTTPConfig {
                Path: "/sh".into(),
                Mode: "packet-up".into(),
                ..Default::default()
            }),
            ..Default::default()
        };
        let server_stream = stream(&hash);
        let client_stream = stream(&hash);
        let output = echo_roundtrip_stream(
            Arc::new(crate::DefaultSystemDialer::default()),
            &server_stream,
            &client_stream,
        )
        .await
        .unwrap();
        assert_eq!(output, b"echo:hello");

        let wrong = "00".repeat(32);
        let bad_client = stream(&wrong);
        assert!(
            echo_roundtrip_stream(
                Arc::new(crate::DefaultSystemDialer::default()),
                &server_stream,
                &bad_client,
            )
            .await
            .is_err()
        );
    }

    struct FakeXmuxConn {
        closed: Arc<std::sync::atomic::AtomicBool>,
    }

    impl XmuxConn for FakeXmuxConn {
        fn IsClosed(&self) -> bool {
            self.closed.load(std::sync::atomic::Ordering::Acquire)
        }
    }

    fn build_manager(config: XrayXmuxConfig) -> XmuxManager<FakeXmuxConn> {
        NewXmuxManager(&config, || FakeXmuxConn {
            closed: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        })
    }

    use xray_config::XmuxConfig as XrayXmuxConfig;

    #[test]
    fn xmux_max_connections_and_defaults() {
        let manager = build_manager(XrayXmuxConfig {
            MaxConnections: Int32Range { From: 4, To: 4 },
            ..Default::default()
        });
        let mut clients = std::collections::HashSet::new();
        for _ in 0..8 {
            let client = manager.GetXmuxClient();
            clients.insert(Arc::as_ptr(&client) as usize);
        }
        assert_eq!(clients.len(), 4);

        let manager = build_manager(XrayXmuxConfig::default());
        let mut clients = std::collections::HashSet::new();
        for _ in 0..64 {
            let client = manager.GetXmuxClient();
            client.AddRunning();
            clients.insert(Arc::as_ptr(&client) as usize);
        }
        assert_eq!(clients.len(), 1);
    }

    #[test]
    fn xmux_c_max_reuse_times() {
        let manager = build_manager(XrayXmuxConfig {
            CMaxReuseTimes: Int32Range { From: 2, To: 2 },
            ..Default::default()
        });
        let held: Vec<_> = (0..64).map(|_| manager.GetXmuxClient()).collect();
        let clients: std::collections::HashSet<_> = held
            .iter()
            .map(|client| Arc::as_ptr(client) as usize)
            .collect();
        assert_eq!(clients.len(), 32);
    }

    #[test]
    fn xmux_max_concurrency() {
        let manager = build_manager(XrayXmuxConfig {
            MaxConcurrency: Int32Range { From: 2, To: 2 },
            ..Default::default()
        });
        let mut clients = std::collections::HashSet::new();
        for _ in 0..64 {
            let client = manager.GetXmuxClient();
            client.AddRunning();
            clients.insert(Arc::as_ptr(&client) as usize);
        }
        assert_eq!(clients.len(), 32);
    }

    #[test]
    fn xmux_existing_and_request_limit_expiry() {
        let manager = build_manager(XrayXmuxConfig {
            MaxConnections: Int32Range { From: 2, To: 2 },
            ..Default::default()
        });
        assert!(manager.GetExistingXmuxClient().is_none());
        let first = manager.GetXmuxClient();
        for _ in 0..4 {
            let existing = manager.GetExistingXmuxClient().unwrap();
            assert!(Arc::ptr_eq(&existing, &first));
        }

        let manager = build_manager(XrayXmuxConfig {
            HMaxRequestTimes: Int32Range { From: 2, To: 2 },
            ..Default::default()
        });
        let first = manager.GetXmuxClient();
        assert_eq!(first.DecrementLeftRequests(), 1);
        assert_eq!(first.DecrementLeftRequests(), 0);
        let second = manager.GetXmuxClient();
        assert!(!Arc::ptr_eq(&first, &second));

        let manager = build_manager(XrayXmuxConfig {
            HMaxReusableSecs: Int32Range { From: 1, To: 1 },
            ..Default::default()
        });
        let first = manager.GetXmuxClient();
        assert!(first.UnreusableAt.lock().unwrap().is_some());
        *first.UnreusableAt.lock().unwrap() =
            Some(std::time::Instant::now() - std::time::Duration::from_secs(1));
        let second = manager.GetXmuxClient();
        assert!(!Arc::ptr_eq(&first, &second));
    }

    #[test]
    fn xmux_closed_connection_rotates() {
        let closed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let closed_clone = closed.clone();
        let manager = NewXmuxManager(&XrayXmuxConfig::default(), move || FakeXmuxConn {
            closed: closed_clone.clone(),
        });
        let first = manager.GetXmuxClient();
        closed.store(true, std::sync::atomic::Ordering::Release);
        let second = manager.GetXmuxClient();
        assert!(!Arc::ptr_eq(&first, &second));
        let _ = closed_clone;
    }

    #[test]
    fn h2_params_parse_and_apply() {
        let cfg = SplitHTTPConfig {
            H2Params: Some(serde_json::json!({
                "maxConcurrentStreams": 123,
                "strictMaxConcurrentRequests": true,
                "maxDecoderHeaderTableSize": 4096,
                "maxEncoderHeaderTableSize": 2048,
                "maxReadFrameSize": 32768,
                "maxReceiveBufferPerConnection": 4_000_000,
                "maxReceiveBufferPerStream": 1_000_000,
                "sendPingTimeout": 15_000_000_000u64,
                "pingTimeout": "5s",
                "writeByteTimeout": 2_000_000_000u64,
                "permitProhibitedCipherSuites": true,
                "initialStreamWindowSize": 2_000_000,
                "initialConnectionWindowSize": 8_000_000,
                "maxHeaderListSize": 65536,
                "maxSendBufferSize": 262144,
                "adaptiveWindow": true,
                "keepAliveWhileIdle": true
            })),
            Xmux: XrayXmuxConfig {
                HKeepAlivePeriod: 12,
                ..Default::default()
            },
            ..Default::default()
        };
        let settings = Settings::new(&cfg).unwrap();
        assert_eq!(settings.h2.max_concurrent_streams, Some(123));
        assert!(settings.h2.strict_max_concurrent_requests);
        assert_eq!(settings.h2.max_decoder_header_table_size, Some(4096));
        assert_eq!(settings.h2.max_encoder_header_table_size, Some(2048));
        assert_eq!(settings.h2.max_read_frame_size, Some(32768));
        assert_eq!(
            settings.h2.max_receive_buffer_per_connection,
            Some(4_000_000)
        );
        assert_eq!(settings.h2.max_receive_buffer_per_stream, Some(1_000_000));
        assert_eq!(
            settings.h2.send_ping_timeout,
            Some(std::time::Duration::from_secs(15))
        );
        assert_eq!(
            settings.h2.ping_timeout,
            Some(std::time::Duration::from_secs(5))
        );
        assert_eq!(
            settings.h2.write_byte_timeout,
            Some(std::time::Duration::from_secs(2))
        );
        assert!(settings.h2.permit_prohibited_cipher_suites);
        assert_eq!(
            settings.h2.effective_initial_stream_window(),
            Some(2_000_000)
        );
        assert_eq!(
            settings.h2.effective_initial_connection_window(),
            Some(8_000_000)
        );
        assert_eq!(settings.h2.max_header_list_size, Some(65536));
        assert_eq!(settings.h2.max_send_buffer_size, Some(262144));
        assert_eq!(settings.h2.adaptive_window, Some(true));
        assert_eq!(settings.h2.keep_alive_while_idle, Some(true));
        assert_eq!(settings.keep_alive, 12);

        let alias = Settings::new(&SplitHTTPConfig {
            H2Params: Some(serde_json::json!({
                "maxFrameSize": 16384,
                "keepAliveInterval": "7s"
            })),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(alias.h2.max_read_frame_size, Some(16384));
        assert_eq!(
            alias.h2.send_ping_timeout,
            Some(std::time::Duration::from_secs(7))
        );
        assert!(
            Settings::new(&SplitHTTPConfig {
                H2Params: Some(serde_json::json!({"maxConcurrentStreams": "x"})),
                ..Default::default()
            })
            .is_err()
        );
    }

    struct RecordingDialer {
        inner: crate::DefaultSystemDialer,
        seen: Arc<Mutex<Vec<Option<SocketConfig>>>>,
    }

    #[async_trait]
    impl SystemDialer for RecordingDialer {
        async fn DialTCP(
            &self,
            dest: &Destination,
            sockopt: Option<&SocketConfig>,
        ) -> Result<BoxedStream> {
            self.seen.lock().unwrap().push(sockopt.cloned());
            self.inner.DialTCP(dest, sockopt).await
        }

        async fn DialUDP(
            &self,
            dest: &Destination,
            sockopt: Option<&SocketConfig>,
        ) -> Result<tokio::net::UdpSocket> {
            self.seen.lock().unwrap().push(sockopt.cloned());
            self.inner.DialUDP(dest, sockopt).await
        }
    }

    async fn penetrate_roundtrip(penetrate: bool) -> Vec<Option<SocketConfig>> {
        let server_stream: StreamConfig = serde_json::from_value(serde_json::json!({
            "network": "xhttp",
            "xhttpSettings": {"path": "/sh", "mode": "auto"}
        }))
        .unwrap();
        let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = tcp.local_addr().unwrap();
        let listener = ListenXH(addr, Some(Box::new(TestListener(tcp))), &server_stream)
            .await
            .unwrap();
        let mut connections = accept_loop(listener).await;
        let server = tokio::spawn(async move {
            let (mut stream, _peer) = connections.recv().await.unwrap();
            let mut input = [0u8; 5];
            stream.read_exact(&mut input).await.unwrap();
            let mut out = b"echo:".to_vec();
            out.extend_from_slice(&input);
            stream.write_all(&out).await.unwrap();
            stream.shutdown().await.unwrap();
        });
        let client_stream: StreamConfig = serde_json::from_value(serde_json::json!({
            "network": "xhttp",
            "sockopt": {"tcpNoDelay": false, "penetrate": penetrate},
            "xhttpSettings": {
                "path": "/sh",
                "mode": "stream-up",
                "downloadSettings": {
                    "address": "127.0.0.1",
                    "port": addr.port(),
                    "network": "xhttp",
                    "security": "none",
                    "sockopt": {"tcpNoDelay": true},
                    "xhttpSettings": {"path": "/sh", "mode": "stream-up"}
                }
            }
        }))
        .unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let dialer = NewDialer(
            &client_stream,
            Arc::new(RecordingDialer {
                inner: crate::DefaultSystemDialer::default(),
                seen: seen.clone(),
            }),
        )
        .unwrap();
        let mut client = dialer.Dial(&destination(addr.port())).await.unwrap();
        client.write_all(b"hello").await.unwrap();
        let mut output = vec![0u8; 10];
        client.read_exact(&mut output).await.unwrap();
        assert_eq!(output, b"echo:hello");
        let _ = client.shutdown().await;
        server.await.unwrap();
        seen.lock().unwrap().clone()
    }

    #[tokio::test]
    async fn h2_params_apply_to_server_settings() {
        let cfg = SplitHTTPConfig {
            Path: "/sh".into(),
            Mode: "packet-up".into(),
            H2Params: Some(serde_json::json!({
                "maxConcurrentStreams": 7,
                "initialStreamWindowSize": 123456,
                "maxFrameSize": 32768
            })),
            ..Default::default()
        };
        let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = tcp.local_addr().unwrap();
        let listener = build_splithttp_listener(Box::new(TestListener(tcp)), &cfg)
            .await
            .unwrap();
        let accepting = tokio::spawn(async move {
            let _ = listener.Accept().await;
        });
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
            .await
            .unwrap();
        stream
            .write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        let mut settings = std::collections::HashMap::new();
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            loop {
                let mut header = [0u8; 9];
                stream.read_exact(&mut header).await.unwrap();
                let len = ((usize::from(header[0])) << 16)
                    | ((usize::from(header[1])) << 8)
                    | usize::from(header[2]);
                let kind = header[3];
                let flags = header[4];
                let mut payload = vec![0u8; len];
                stream.read_exact(&mut payload).await.unwrap();
                if kind == 4 && flags & 1 == 0 {
                    for chunk in payload.as_chunks::<6>().0 {
                        let id = u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
                        let value = u32::from_be_bytes([chunk[2], chunk[3], chunk[4], chunk[5]]);
                        settings.insert(id, value);
                    }
                    if settings.contains_key(&3) {
                        break;
                    }
                }
            }
        })
        .await
        .expect("timed out waiting for HTTP/2 server SETTINGS");
        assert_eq!(settings.get(&3), Some(&7));
        accepting.abort();
    }

    #[tokio::test]
    async fn penetrate_propagates_socket_settings() {
        let seen = penetrate_roundtrip(true).await;
        assert!(!seen.is_empty());
        for option in &seen {
            assert_eq!(
                option.as_ref().and_then(|sockopt| sockopt.tcp_no_delay),
                Some(false),
                "penetrate must copy parent socket options: {seen:?}"
            );
        }
        let seen = penetrate_roundtrip(false).await;
        assert!(seen.iter().any(|option| {
            option.as_ref().and_then(|sockopt| sockopt.tcp_no_delay) == Some(true)
        }));
    }
}
