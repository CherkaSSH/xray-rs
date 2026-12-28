//! Encrypted Client Hello over QUIC/HTTP3.
//!
//! Rustls 0.23 provides client-side ECH but no server-side ECH support.  This
//! module implements a `quinn::crypto::ServerConfig` wrapper that inspects the
//! QUIC TLS ClientHello, decrypts the ECH payload with the configured server
//! keys, runs a TLS 1.3 handshake for the inner ClientHello, and produces QUIC
//! packet keys directly from the TLS traffic secrets.  Non-ECH connections are
//! delegated unchanged to the inner rustls configuration.

use super::H3Resolver;
use crate::ech::{self, ECHConfig};
use bytes::BytesMut;
use ml_kem::{EncapsulationKey, MlKem768, TryKeyInit, kem::Encapsulate};
use quinn::crypto::rustls::HandshakeData;
use quinn_proto::{
    ConnectionId, Side, TransportError, TransportErrorCode,
    crypto::{
        CryptoError, ExportKeyingMaterialError, HeaderKey, KeyPair, Keys, PacketKey, Session,
        UnsupportedVersion,
    },
    transport_parameters::{Error as TransportParametersError, TransportParameters},
};
use rand::{RngCore, rngs::OsRng};
use ring::{aead, digest, hkdf as ring_hkdf, hmac};
use rustls::{
    SignatureScheme,
    crypto::{
        CryptoProvider,
        hpke::{EncapsulatedSecret, Hpke, HpkePrivateKey},
    },
    sign::CertifiedKey,
};
use std::{io, sync::Arc};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use xray_common::{Result, XrayError};

const MAX_HANDSHAKE: usize = 1 << 18;

const EXT_SERVER_NAME: u16 = 0x0000;
const EXT_STATUS_REQUEST: u16 = 0x0005;
const EXT_SIGNATURE_ALGORITHMS: u16 = 0x000d;
const EXT_ALPN: u16 = 0x0010;
const EXT_SUPPORTED_VERSIONS: u16 = 0x002b;
const EXT_KEY_SHARE: u16 = 0x0033;
const EXT_QUIC_TRANSPORT_PARAMETERS: u16 = 0x0039;
const EXT_ECH: u16 = 0xfe0d;
const EXT_ECH_OUTER_EXTENSIONS: u16 = 0xfd00;

const GROUP_X25519: u16 = 0x001d;
const GROUP_X25519MLKEM768: u16 = 0x11ec;
const MLKEM768_ENCAP_LEN: usize = 1184;
const MLKEM768_CIPHERTEXT_LEN: usize = 1088;

const QUIC_V2: u32 = 0x6b33_43cf;

const ALERT_DECODE_ERROR: u8 = 50;
const ALERT_DECRYPT_ERROR: u8 = 51;
const ALERT_INTERNAL_ERROR: u8 = 80;

fn transport_error(alert: u8, reason: impl Into<String>) -> TransportError {
    TransportError {
        code: TransportErrorCode::crypto(alert),
        frame: None,
        reason: reason.into(),
    }
}

fn protocol_error(reason: impl Into<String>) -> TransportError {
    TransportError {
        code: TransportErrorCode::PROTOCOL_VIOLATION,
        frame: None,
        reason: reason.into(),
    }
}

fn internal_error(error: impl std::fmt::Display) -> TransportError {
    transport_error(ALERT_INTERNAL_ERROR, error.to_string())
}

#[derive(Clone, Debug)]
struct EchServerKey {
    config_bytes: Vec<u8>,
    config: ECHConfig,
    private_key: [u8; 32],
}

fn parse_ech_keys(setting: &str) -> Result<Vec<EchServerKey>> {
    let keys = ech::parse_ech_server_keys_setting(setting)?;
    let mut out = Vec::with_capacity(keys.len());
    for key in keys {
        let config = ECHConfig::parse(&key.Config)?;
        if config.key_config.kem_id != ech::HPKE_KEM_X25519_SHA256 {
            return Err(XrayError::Config(format!(
                "unsupported ECH KEM {:#06x}",
                config.key_config.kem_id
            )));
        }
        let private_key: [u8; 32] =
            key.PrivateKey.as_slice().try_into().map_err(|_| {
                XrayError::Config("invalid ECH private key: expected 32 bytes".into())
            })?;
        let public = X25519PublicKey::from(&X25519StaticSecret::from(private_key)).to_bytes();
        if public.as_slice() != config.key_config.public_key.as_slice() {
            return Err(XrayError::Config(
                "ECH private key does not match config public key".into(),
            ));
        }
        out.push(EchServerKey {
            config_bytes: key.Config,
            config,
            private_key,
        });
    }
    if out.is_empty() {
        return Err(XrayError::Config("empty ECH server key set".into()));
    }
    Ok(out)
}

/// Shared, immutable server-side ECH context.
pub(super) struct EchServerContext {
    keys: Vec<EchServerKey>,
    provider: Arc<CryptoProvider>,
    resolver: Arc<H3Resolver>,
    alpn: Vec<Vec<u8>>,
}

/// A QUIC `ServerConfig` that supports ECH while delegating everything else
/// to the inner rustls configuration.
pub(super) struct EchQuicServerConfig {
    inner: Arc<quinn::crypto::rustls::QuicServerConfig>,
    context: Arc<EchServerContext>,
}

impl EchQuicServerConfig {
    pub(super) fn new(
        inner: Arc<quinn::crypto::rustls::QuicServerConfig>,
        ech_server_keys: &str,
        provider: Arc<CryptoProvider>,
        resolver: Arc<H3Resolver>,
        alpn: Vec<Vec<u8>>,
    ) -> Result<Self> {
        let keys = parse_ech_keys(ech_server_keys)?;
        Ok(Self {
            inner,
            context: Arc::new(EchServerContext {
                keys,
                provider,
                resolver,
                alpn,
            }),
        })
    }
}

impl quinn_proto::crypto::ServerConfig for EchQuicServerConfig {
    fn initial_keys(
        &self,
        version: u32,
        dst_cid: &ConnectionId,
    ) -> std::result::Result<Keys, UnsupportedVersion> {
        self.inner.initial_keys(version, dst_cid)
    }

    fn retry_tag(&self, version: u32, orig_dst_cid: &ConnectionId, packet: &[u8]) -> [u8; 16] {
        self.inner.retry_tag(version, orig_dst_cid, packet)
    }

    fn start_session(
        self: Arc<Self>,
        version: u32,
        params: &TransportParameters,
    ) -> Box<dyn Session> {
        let mut server_params = Vec::new();
        params.write(&mut server_params);
        let inner = self.inner.clone().start_session(version, params);
        Box::new(EchSession {
            inner,
            context: self.context.clone(),
            server_params,
            version,
            input: Vec::new(),
            mode: Mode::Pending,
            handshake_data_ready: false,
        })
    }
}

enum Mode {
    Pending,
    Rustls,
    Ech(Box<EchState>),
}

struct EchState {
    suite: TlsSuite,
    pending_out: Vec<u8>,
    flight: Vec<u8>,
    handshake_keys: Option<Keys>,
    one_rtt_keys: Option<Keys>,
    client_app_secret: Vec<u8>,
    server_app_secret: Vec<u8>,
    exporter_master: Vec<u8>,
    expected_client_finished: Vec<u8>,
    client_transport_params: Option<Vec<u8>>,
    server_name: Option<String>,
    protocol: Option<Vec<u8>>,
    input: Vec<u8>,
    handshake_complete: bool,
}

struct EchSession {
    inner: Box<dyn Session>,
    context: Arc<EchServerContext>,
    server_params: Vec<u8>,
    version: u32,
    input: Vec<u8>,
    mode: Mode,
    handshake_data_ready: bool,
}

impl Session for EchSession {
    fn initial_keys(&self, dst_cid: &ConnectionId, side: Side) -> Keys {
        self.inner.initial_keys(dst_cid, side)
    }

    fn handshake_data(&self) -> Option<Box<dyn std::any::Any>> {
        match &self.mode {
            Mode::Rustls => self.inner.handshake_data(),
            Mode::Ech(state) if self.handshake_data_ready => Some(Box::new(HandshakeData {
                protocol: state.protocol.clone(),
                server_name: state.server_name.clone(),
            })),
            _ => None,
        }
    }

    fn peer_identity(&self) -> Option<Box<dyn std::any::Any>> {
        match &self.mode {
            Mode::Rustls => self.inner.peer_identity(),
            _ => None,
        }
    }

    fn early_crypto(&self) -> Option<(Box<dyn HeaderKey>, Box<dyn PacketKey>)> {
        match &self.mode {
            Mode::Rustls => self.inner.early_crypto(),
            _ => None,
        }
    }

    fn early_data_accepted(&self) -> Option<bool> {
        match &self.mode {
            Mode::Rustls => self.inner.early_data_accepted(),
            _ => None,
        }
    }

    fn is_handshaking(&self) -> bool {
        match &self.mode {
            Mode::Rustls => self.inner.is_handshaking(),
            Mode::Ech(state) => !state.handshake_complete,
            Mode::Pending => true,
        }
    }

    fn read_handshake(&mut self, buf: &[u8]) -> std::result::Result<bool, TransportError> {
        match &mut self.mode {
            Mode::Rustls => self.inner.read_handshake(buf),
            Mode::Ech(_) => self.ech_read_handshake(buf),
            Mode::Pending => self.pending_read_handshake(buf),
        }
    }

    fn transport_parameters(
        &self,
    ) -> std::result::Result<Option<TransportParameters>, TransportError> {
        match &self.mode {
            Mode::Rustls => self.inner.transport_parameters(),
            Mode::Ech(state) => {
                let bytes = state
                    .client_transport_params
                    .as_deref()
                    .ok_or_else(|| TransportError::from(TransportParametersError::IllegalValue))?;
                let params = TransportParameters::read(Side::Server, &mut io::Cursor::new(bytes))
                    .map_err(TransportError::from)?;
                Ok(Some(params))
            }
            Mode::Pending => Ok(None),
        }
    }

    fn write_handshake(&mut self, buf: &mut Vec<u8>) -> Option<Keys> {
        match &mut self.mode {
            Mode::Rustls => self.inner.write_handshake(buf),
            Mode::Pending => None,
            Mode::Ech(state) => {
                if let Some(keys) = state.handshake_keys.take() {
                    buf.extend_from_slice(&state.pending_out);
                    state.pending_out.clear();
                    return Some(keys);
                }
                if let Some(keys) = state.one_rtt_keys.take() {
                    buf.extend_from_slice(&state.flight);
                    state.flight.clear();
                    return Some(keys);
                }
                if !state.pending_out.is_empty() {
                    buf.extend_from_slice(&state.pending_out);
                    state.pending_out.clear();
                }
                if !state.flight.is_empty() {
                    buf.extend_from_slice(&state.flight);
                    state.flight.clear();
                }
                None
            }
        }
    }

    fn next_1rtt_keys(&mut self) -> Option<KeyPair<Box<dyn PacketKey>>> {
        match &mut self.mode {
            Mode::Rustls => self.inner.next_1rtt_keys(),
            Mode::Ech(state) => {
                let client =
                    quic_secret_to_packet_key(state.suite, &state.client_app_secret, self.version)
                        .ok()?;
                let server =
                    quic_secret_to_packet_key(state.suite, &state.server_app_secret, self.version)
                        .ok()?;
                let ku_label = quic_labels(self.version).3;
                if let Ok(next) = state.suite.expand_label(
                    &state.client_app_secret,
                    ku_label,
                    &[],
                    state.suite.hash_len(),
                ) {
                    state.client_app_secret = next;
                }
                if let Ok(next) = state.suite.expand_label(
                    &state.server_app_secret,
                    ku_label,
                    &[],
                    state.suite.hash_len(),
                ) {
                    state.server_app_secret = next;
                }
                Some(KeyPair {
                    local: Box::new(server),
                    remote: Box::new(client),
                })
            }
            Mode::Pending => None,
        }
    }

    fn is_valid_retry(&self, orig_dst_cid: &ConnectionId, header: &[u8], payload: &[u8]) -> bool {
        self.inner.is_valid_retry(orig_dst_cid, header, payload)
    }

    fn export_keying_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: &[u8],
    ) -> std::result::Result<(), ExportKeyingMaterialError> {
        match &self.mode {
            Mode::Rustls => self.inner.export_keying_material(output, label, context),
            Mode::Ech(state) => {
                let hash_len = state.suite.hash_len();
                let h_empty = state.suite.hash(&[]);
                let secret = state
                    .suite
                    .expand_label(&state.exporter_master, label, &h_empty, hash_len)
                    .map_err(|_| ExportKeyingMaterialError)?;
                let h_context = state.suite.hash(context);
                let out = state
                    .suite
                    .expand_label(&secret, b"exporter", &h_context, output.len())
                    .map_err(|_| ExportKeyingMaterialError)?;
                if out.len() != output.len() {
                    return Err(ExportKeyingMaterialError);
                }
                output.copy_from_slice(&out);
                Ok(())
            }
            Mode::Pending => Err(ExportKeyingMaterialError),
        }
    }
}

impl EchSession {
    fn pending_read_handshake(&mut self, buf: &[u8]) -> std::result::Result<bool, TransportError> {
        self.input.extend_from_slice(buf);
        if self.input.len() < 4 {
            return Ok(false);
        }
        if self.input[0] != 1 {
            self.mode = Mode::Rustls;
            let data = std::mem::take(&mut self.input);
            return self.inner.read_handshake(&data);
        }
        let total = 4 + u24(&self.input[1..4]);
        if total > MAX_HANDSHAKE {
            return Err(transport_error(
                ALERT_DECODE_ERROR,
                "ClientHello exceeds maximum handshake size",
            ));
        }
        if self.input.len() < total {
            return Ok(false);
        }
        let hello = self.input[..total].to_vec();
        let trailing = self.input[total..].to_vec();
        match self.try_start_ech(&hello) {
            Ok(Some(state)) => {
                self.mode = Mode::Ech(Box::new(state));
                self.input.clear();
                self.handshake_data_ready = true;
                if !trailing.is_empty() {
                    self.ech_read_handshake(&trailing)?;
                }
                Ok(true)
            }
            Ok(None) => {
                self.mode = Mode::Rustls;
                self.input.clear();
                let mut all = hello;
                all.extend_from_slice(&trailing);
                let ready = self.inner.read_handshake(&all)?;
                Ok(ready)
            }
            Err(error) => Err(internal_error(error)),
        }
    }

    fn try_start_ech(&self, hello: &[u8]) -> Result<Option<EchState>> {
        let outer_body = &hello[4..];
        let outer = parse_client_hello(outer_body, false)?;
        let Some(ech_ext) = find_extension(&outer.extensions, EXT_ECH) else {
            return Ok(None);
        };
        if ech_ext.data.first() != Some(&0) {
            return Ok(None);
        }
        let mut er = BytesReader::new(&ech_ext.data);
        let _outer_type = er.u8()?;
        let kdf_id = er.u16()?;
        let aead_id = er.u16()?;
        let config_id = er.u8()?;
        let enc = er.vec16()?.to_vec();
        let payload = er.vec16()?.to_vec();
        if er.remaining() != 0 || enc.is_empty() || payload.is_empty() {
            return Ok(None);
        }
        let Some(hpke_suite) = ech::hpke_suite_for(kdf_id, aead_id) else {
            return Ok(None);
        };
        // Locate the ECH extension payload span inside the ClientHello body.
        let mut payload_offset = None;
        let mut cursor = 2
            + 32
            + 1
            + outer.session_id.len()
            + outer.cipher_suites_raw.len()
            + outer.compression_raw.len()
            + 2;
        while cursor < outer_body.len() {
            if cursor + 4 > outer_body.len() {
                break;
            }
            let typ = u16::from_be_bytes([outer_body[cursor], outer_body[cursor + 1]]);
            let len = usize::from(u16::from_be_bytes([
                outer_body[cursor + 2],
                outer_body[cursor + 3],
            ]));
            let data_start = cursor + 4;
            if data_start + len > outer_body.len() {
                break;
            }
            if typ == EXT_ECH {
                let off = data_start + 1 + 4 + 1 + 2 + enc.len() + 2;
                if off + payload.len() <= outer_body.len() {
                    payload_offset = Some(off);
                }
                break;
            }
            cursor = data_start + len;
        }
        let Some(payload_offset) = payload_offset else {
            return Ok(None);
        };
        let mut aad = outer_body.to_vec();
        aad[payload_offset..payload_offset + payload.len()].fill(0);

        let mut decrypted = None;
        for key in &self.context.keys {
            if key.config.key_config.config_id != config_id {
                continue;
            }
            if !key
                .config
                .supports_suite(ech::HPKE_KEM_X25519_SHA256, kdf_id, aead_id)
            {
                continue;
            }
            let mut info = b"tls ech\0".to_vec();
            info.extend_from_slice(&key.config_bytes);
            let sk = HpkePrivateKey::from(key.private_key.to_vec());
            if let Ok(inner) =
                hpke_suite.open(&EncapsulatedSecret(enc.clone()), &info, &aad, &payload, &sk)
            {
                decrypted = Some(inner);
                break;
            }
        }
        let Some(inner_plain) = decrypted else {
            return Ok(None);
        };
        let inner = parse_client_hello(&inner_plain, true)?;
        if !inner.session_id.is_empty() {
            return Err(XrayError::Tls(
                "ECH ClientHelloInner has non-empty session_id".into(),
            ));
        }
        let inner_exts = inner_extensions_after_decompress(&inner, &outer)?;

        // Build the transcript ClientHelloInner handshake message.
        let mut inner_payload = Vec::new();
        inner_payload.extend_from_slice(&inner.version.to_be_bytes());
        inner_payload.extend_from_slice(&inner.random);
        push_vec8(&mut inner_payload, &outer.session_id)?;
        inner_payload.extend_from_slice(&inner.cipher_suites_raw);
        inner_payload.extend_from_slice(&inner.compression_raw);
        let mut inner_ext_raw = Vec::new();
        for ext in &inner_exts {
            inner_ext_raw.extend_from_slice(&ext.raw);
        }
        push_vec16(&mut inner_payload, &inner_ext_raw)?;
        let ch_inner_msg = handshake_message(1, &inner_payload)?;

        let Some(versions) = find_extension(&inner_exts, EXT_SUPPORTED_VERSIONS) else {
            return Err(XrayError::Tls(
                "ECH inner hello missing supported_versions".into(),
            ));
        };
        if !parse_supported_versions(&versions.data)?.contains(&0x0304) {
            return Err(XrayError::Tls("ECH requires TLS 1.3".into()));
        }
        let suite_id = self
            .context
            .provider
            .cipher_suites
            .iter()
            .filter_map(|supported| supported.tls13())
            .find_map(|supported| {
                let id = u16::from(supported.common.suite);
                (matches!(id, 0x1301..=0x1303) && inner.cipher_suites.contains(&id)).then_some(id)
            })
            .ok_or_else(|| XrayError::Tls("no mutually supported TLS 1.3 cipher suite".into()))?;
        let suite = TlsSuite::from_id(suite_id).expect("supported suite");
        let group_and_share = {
            let Some(ks) = find_extension(&inner_exts, EXT_KEY_SHARE) else {
                return Err(XrayError::Tls("ECH inner hello missing key_share".into()));
            };
            let shares = parse_key_shares(&ks.data)?;
            shares
                .iter()
                .find(|(g, data)| {
                    *g == GROUP_X25519MLKEM768 && data.len() == MLKEM768_ENCAP_LEN + 32
                })
                .or_else(|| {
                    shares
                        .iter()
                        .find(|(g, data)| *g == GROUP_X25519 && data.len() == 32)
                })
                .map(|(g, d)| (*g, d.clone()))
        };
        let Some((group, client_share)) = group_and_share else {
            return Err(XrayError::Tls(
                "no mutually supported TLS 1.3 key share".into(),
            ));
        };
        let (server_share, shared): (Vec<u8>, Vec<u8>) = match group {
            GROUP_X25519MLKEM768 => {
                let ek = EncapsulationKey::<MlKem768>::new_from_slice(
                    &client_share[..MLKEM768_ENCAP_LEN],
                )
                .map_err(|_| XrayError::Tls("invalid ML-KEM encapsulation key".into()))?;
                let (ciphertext, mlkem_shared) = ek.encapsulate();
                let eph = X25519StaticSecret::random_from_rng(OsRng);
                let peer = X25519PublicKey::from(
                    <[u8; 32]>::try_from(&client_share[MLKEM768_ENCAP_LEN..])
                        .map_err(|_| XrayError::Tls("invalid X25519 share".into()))?,
                );
                let classical = eph.diffie_hellman(&peer);
                if !classical.was_contributory() {
                    return Err(XrayError::Tls("invalid X25519 share".into()));
                }
                let mut server_share = Vec::with_capacity(MLKEM768_CIPHERTEXT_LEN + 32);
                server_share.extend_from_slice(ciphertext.as_slice());
                server_share.extend_from_slice(X25519PublicKey::from(&eph).as_bytes());
                let mut shared = Vec::with_capacity(64);
                shared.extend_from_slice(mlkem_shared.as_slice());
                shared.extend_from_slice(classical.as_bytes());
                (server_share, shared)
            }
            GROUP_X25519 => {
                let eph = X25519StaticSecret::random_from_rng(OsRng);
                let peer = X25519PublicKey::from(
                    <[u8; 32]>::try_from(client_share.as_slice())
                        .map_err(|_| XrayError::Tls("invalid X25519 share".into()))?,
                );
                let classical = eph.diffie_hellman(&peer);
                if !classical.was_contributory() {
                    return Err(XrayError::Tls("invalid X25519 share".into()));
                }
                (
                    X25519PublicKey::from(&eph).as_bytes().to_vec(),
                    classical.as_bytes().to_vec(),
                )
            }
            _ => return Err(XrayError::Tls("unsupported ECH key share".into())),
        };

        // ServerHello with ECH accept confirmation in the trailing 8 random bytes.
        let mut server_random = [0u8; 32];
        OsRng.fill_bytes(&mut server_random[..24]);
        let sh_prefix = build_server_hello_body(
            &outer.session_id,
            suite,
            group,
            &server_share,
            &server_random,
        )?;
        let sh_zero_msg = handshake_message(2, &sh_prefix)?;
        let confirmation = {
            let mut transcript = digest::Context::new(suite.hash_alg());
            transcript.update(&ch_inner_msg);
            transcript.update(&sh_zero_msg);
            let th = transcript.finish();
            let zeros = vec![0u8; suite.hash_len()];
            let prk = suite.extract(&zeros, &inner.random);
            suite.expand_label(&prk, b"ech accept confirmation", th.as_ref(), 8)?
        };
        server_random[24..].copy_from_slice(&confirmation);
        let sh_body = build_server_hello_body(
            &outer.session_id,
            suite,
            group,
            &server_share,
            &server_random,
        )?;
        let sh_msg = handshake_message(2, &sh_body)?;

        let mut schedule = ServerKeySchedule::new(suite, &shared, &ch_inner_msg, &sh_msg)?;

        let sni = find_extension(&inner_exts, EXT_SERVER_NAME)
            .map(|e| parse_sni(&e.data))
            .transpose()?
            .flatten()
            .unwrap_or_default();
        let cert: Arc<CertifiedKey> = self
            .context
            .resolver
            .resolve_sni(&sni)
            .ok_or_else(|| XrayError::Tls(format!("no TLS certificate for ECH SNI {sni:?}")))?;

        let negotiated_alpn = if let Some(ext) = find_extension(&inner_exts, EXT_ALPN) {
            let client_alpn = parse_alpn_list(&ext.data)?;
            self.context
                .alpn
                .iter()
                .find(|protocol| client_alpn.iter().any(|client| client == *protocol))
                .cloned()
        } else {
            None
        };
        if negotiated_alpn.is_none() && !self.context.alpn.is_empty() {
            return Err(XrayError::Tls(
                "no mutually supported ALPN protocol for ECH server".into(),
            ));
        }
        let status_request = find_extension(&inner_exts, EXT_STATUS_REQUEST).is_some();

        // EncryptedExtensions
        let mut ee_exts = Vec::new();
        if let Some(protocol) = &negotiated_alpn {
            let mut single = Vec::new();
            push_vec8(&mut single, protocol)?;
            let mut list = Vec::new();
            push_vec16(&mut list, &single)?;
            push_extension(&mut ee_exts, EXT_ALPN, &list)?;
        }
        push_extension(
            &mut ee_exts,
            EXT_QUIC_TRANSPORT_PARAMETERS,
            &self.server_params,
        )?;
        let mut ee_body = Vec::new();
        push_vec16(&mut ee_body, &ee_exts)?;
        let ee_msg = handshake_message(8, &ee_body)?;
        schedule.commit(&ee_msg);

        // Certificate message (TLS 1.3)
        let mut cert_entries = Vec::new();
        for (index, der) in cert.cert.iter().enumerate() {
            let mut entry = Vec::new();
            push_vec24(&mut entry, der.as_ref())?;
            let mut entry_exts = Vec::new();
            if index == 0
                && status_request
                && let Some(ocsp) = &cert.ocsp
            {
                let mut ocsp_data = Vec::new();
                ocsp_data.push(1u8);
                push_vec24(&mut ocsp_data, ocsp)?;
                push_extension(&mut entry_exts, EXT_STATUS_REQUEST, &ocsp_data)?;
            }
            push_vec16(&mut entry, &entry_exts)?;
            cert_entries.extend_from_slice(&entry);
        }
        let mut cert_body = Vec::new();
        cert_body.push(0u8);
        push_vec24(&mut cert_body, &cert_entries)?;
        let cert_msg = handshake_message(11, &cert_body)?;
        schedule.commit(&cert_msg);

        // CertificateVerify
        let sig_schemes = find_extension(&inner_exts, EXT_SIGNATURE_ALGORITHMS)
            .map(|e| parse_u16_list(&e.data))
            .transpose()?
            .unwrap_or_default();
        let offered: Vec<SignatureScheme> = sig_schemes
            .into_iter()
            .map(SignatureScheme::from)
            .filter(|scheme| !matches!(scheme, SignatureScheme::Unknown(_)))
            .collect();
        let signer = cert
            .key
            .choose_scheme(&offered)
            .ok_or_else(|| XrayError::Tls("no supported signature scheme for ECH server".into()))?;
        let verify_input = schedule.server_verify_input();
        let signature = signer.sign(&verify_input).map_err(|error| {
            XrayError::Tls(format!("CertificateVerify signing failed: {error}"))
        })?;
        let mut cv_body = Vec::new();
        cv_body.extend_from_slice(&u16::from(signer.scheme()).to_be_bytes());
        push_vec16(&mut cv_body, &signature)?;
        let cv_msg = handshake_message(15, &cv_body)?;
        schedule.commit(&cv_msg);

        // Server Finished
        let server_finished_msg = schedule.server_finished()?;
        schedule.commit(&server_finished_msg);
        let transcript_after_server_finished = schedule.transcript_hash();
        let client_app_secret = schedule.client_app_secret(&transcript_after_server_finished)?;
        let server_app_secret = schedule.server_app_secret(&transcript_after_server_finished)?;
        let exporter_master = schedule.exporter_master(&transcript_after_server_finished)?;
        let expected_client_finished =
            schedule.client_finished_expected(&transcript_after_server_finished)?;

        let handshake_keys = derive_quic_keys(
            suite,
            &schedule.client_hs_secret,
            &schedule.server_hs_secret,
            Side::Server,
            self.version,
        )?;
        let one_rtt_keys = derive_quic_keys(
            suite,
            &client_app_secret,
            &server_app_secret,
            Side::Server,
            self.version,
        )?;
        let ku_label = quic_labels(self.version).3;
        let next_client_app_secret =
            suite.expand_label(&client_app_secret, ku_label, &[], suite.hash_len())?;
        let next_server_app_secret =
            suite.expand_label(&server_app_secret, ku_label, &[], suite.hash_len())?;

        let mut flight = Vec::new();
        flight.extend_from_slice(&ee_msg);
        flight.extend_from_slice(&cert_msg);
        flight.extend_from_slice(&cv_msg);
        flight.extend_from_slice(&server_finished_msg);

        let client_transport_params =
            find_extension(&inner_exts, EXT_QUIC_TRANSPORT_PARAMETERS).map(|ext| ext.data.clone());

        Ok(Some(EchState {
            suite,
            pending_out: sh_msg,
            flight,
            handshake_keys: Some(handshake_keys),
            one_rtt_keys: Some(one_rtt_keys),
            client_app_secret: next_client_app_secret,
            server_app_secret: next_server_app_secret,
            exporter_master,
            expected_client_finished,
            client_transport_params,
            server_name: (!sni.is_empty()).then_some(sni),
            protocol: negotiated_alpn,
            input: Vec::new(),
            handshake_complete: false,
        }))
    }

    fn ech_read_handshake(&mut self, buf: &[u8]) -> std::result::Result<bool, TransportError> {
        let Mode::Ech(state) = &mut self.mode else {
            return Err(protocol_error("ECH handshake state lost"));
        };
        if state.handshake_complete {
            return Ok(false);
        }
        state.input.extend_from_slice(buf);
        loop {
            if state.input.len() < 4 {
                return Ok(false);
            }
            let total = 4 + u24(&state.input[1..4]);
            if total > MAX_HANDSHAKE {
                return Err(transport_error(
                    ALERT_DECODE_ERROR,
                    "TLS handshake message too large",
                ));
            }
            if state.input.len() < total {
                return Ok(false);
            }
            let message = state.input[..total].to_vec();
            state.input.drain(..total);
            match message[0] {
                20 => {
                    let actual = &message[4..];
                    let expected = &state.expected_client_finished;
                    if actual.len() != expected.len()
                        || !bool::from(actual.ct_eq(expected.as_slice()))
                    {
                        return Err(transport_error(
                            ALERT_DECRYPT_ERROR,
                            "invalid ECH client Finished",
                        ));
                    }
                    state.handshake_complete = true;
                    return Ok(false);
                }
                _ => {
                    // Ignore post-handshake or unexpected messages during ECH
                    // handshake; only the client Finished is required.
                    if state.input.is_empty() {
                        return Ok(false);
                    }
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// TLS message helpers (shared design with ech.rs, kept self-contained)
// ---------------------------------------------------------------------------

struct BytesReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> BytesReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }
    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| XrayError::Tls("TLS length overflow".into()))?;
        let out = self
            .data
            .get(self.pos..end)
            .ok_or_else(|| XrayError::Tls("truncated TLS message".into()))?;
        self.pos = end;
        Ok(out)
    }
    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16> {
        let bytes = self.take(2)?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
    }
    fn vec8(&mut self) -> Result<&'a [u8]> {
        let len = usize::from(self.u8()?);
        self.take(len)
    }
    fn vec16(&mut self) -> Result<&'a [u8]> {
        let len = usize::from(self.u16()?);
        self.take(len)
    }
}

fn push_vec8(out: &mut Vec<u8>, data: &[u8]) -> Result<()> {
    let len = u8::try_from(data.len())
        .map_err(|_| XrayError::Tls("TLS field exceeds 255 bytes".into()))?;
    out.push(len);
    out.extend_from_slice(data);
    Ok(())
}

fn push_vec16(out: &mut Vec<u8>, data: &[u8]) -> Result<()> {
    let len = u16::try_from(data.len())
        .map_err(|_| XrayError::Tls("TLS field exceeds 65535 bytes".into()))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(data);
    Ok(())
}

fn push_vec24(out: &mut Vec<u8>, data: &[u8]) -> Result<()> {
    let len =
        u32::try_from(data.len()).map_err(|_| XrayError::Tls("TLS field exceeds 16 MiB".into()))?;
    if len > 0xff_ffff {
        return Err(XrayError::Tls("TLS field exceeds 24-bit length".into()));
    }
    out.push((len >> 16) as u8);
    out.push((len >> 8) as u8);
    out.push(len as u8);
    out.extend_from_slice(data);
    Ok(())
}

fn push_extension(out: &mut Vec<u8>, typ: u16, data: &[u8]) -> Result<()> {
    out.extend_from_slice(&typ.to_be_bytes());
    push_vec16(out, data)
}

fn handshake_message(kind: u8, body: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(body.len() + 4);
    out.push(kind);
    push_vec24(&mut out, body)?;
    Ok(out)
}

fn u24(bytes: &[u8]) -> usize {
    (usize::from(bytes[0]) << 16) | (usize::from(bytes[1]) << 8) | usize::from(bytes[2])
}

#[derive(Clone)]
struct RawExtension {
    typ: u16,
    data: Vec<u8>,
    raw: Vec<u8>,
}

struct ParsedClientHello {
    version: u16,
    random: [u8; 32],
    session_id: Vec<u8>,
    cipher_suites_raw: Vec<u8>,
    cipher_suites: Vec<u16>,
    compression_raw: Vec<u8>,
    extensions: Vec<RawExtension>,
}

fn parse_client_hello(body: &[u8], allow_padding: bool) -> Result<ParsedClientHello> {
    let mut r = BytesReader::new(body);
    let version = r.u16()?;
    let random: [u8; 32] = r
        .take(32)?
        .try_into()
        .map_err(|_| XrayError::Tls("invalid ClientHello random".into()))?;
    let session_id = r.vec8()?.to_vec();
    let ciphers = r.vec16()?;
    let mut cipher_suites_raw = Vec::with_capacity(ciphers.len() + 2);
    push_vec16(&mut cipher_suites_raw, ciphers)?;
    if !ciphers.len().is_multiple_of(2) {
        return Err(XrayError::Tls("odd ClientHello cipher suite list".into()));
    }
    let cipher_suites = ciphers
        .as_chunks::<2>()
        .0
        .iter()
        .map(|chunk| u16::from_be_bytes(*chunk))
        .collect();
    let comp = r.vec8()?;
    let mut compression_raw = Vec::with_capacity(comp.len() + 1);
    compression_raw.push(comp.len() as u8);
    compression_raw.extend_from_slice(comp);
    let mut extensions = Vec::new();
    if r.remaining() > 0 {
        let exts_raw = r.vec16()?;
        let mut er = BytesReader::new(exts_raw);
        while er.remaining() > 0 {
            let start = er.pos;
            let typ = er.u16()?;
            let data = er.vec16()?.to_vec();
            let raw = exts_raw[start..er.pos].to_vec();
            extensions.push(RawExtension { typ, data, raw });
        }
    }
    if !allow_padding && r.remaining() != 0 {
        return Err(XrayError::Tls("trailing bytes in ClientHello".into()));
    }
    Ok(ParsedClientHello {
        version,
        random,
        session_id,
        cipher_suites_raw,
        cipher_suites,
        compression_raw,
        extensions,
    })
}

fn parse_extension_type_list(data: &[u8]) -> Result<Vec<u16>> {
    let entries = if data.len() >= 2
        && usize::from(u16::from_be_bytes([data[0], data[1]])) == data.len() - 2
    {
        &data[2..]
    } else if !data.is_empty() && usize::from(data[0]) == data.len() - 1 {
        &data[1..]
    } else if data.len().is_multiple_of(2) {
        data
    } else {
        return Err(XrayError::Tls("invalid ECH outer_extensions list".into()));
    };
    Ok(entries
        .as_chunks::<2>()
        .0
        .iter()
        .map(|chunk| u16::from_be_bytes(*chunk))
        .collect())
}

fn find_extension(exts: &[RawExtension], typ: u16) -> Option<&RawExtension> {
    exts.iter().find(|ext| ext.typ == typ)
}

fn inner_extensions_after_decompress(
    inner: &ParsedClientHello,
    outer: &ParsedClientHello,
) -> Result<Vec<RawExtension>> {
    let mut raw = Vec::new();
    for ext in &inner.extensions {
        if ext.typ == EXT_ECH_OUTER_EXTENSIONS {
            for typ in parse_extension_type_list(&ext.data)? {
                let outer_ext = find_extension(&outer.extensions, typ).ok_or_else(|| {
                    XrayError::Tls(format!(
                        "ECH outer_extensions references missing extension {typ:#06x}"
                    ))
                })?;
                raw.extend_from_slice(&outer_ext.raw);
            }
        } else {
            raw.extend_from_slice(&ext.raw);
        }
    }
    let mut out = Vec::new();
    let mut r = BytesReader::new(&raw);
    while r.remaining() > 0 {
        let start = r.pos;
        let typ = r.u16()?;
        let data = r.vec16()?.to_vec();
        let raw_ext = raw[start..r.pos].to_vec();
        out.push(RawExtension {
            typ,
            data,
            raw: raw_ext,
        });
    }
    Ok(out)
}

fn parse_u16_list(data: &[u8]) -> Result<Vec<u16>> {
    let mut r = BytesReader::new(data);
    let list = r.vec16()?;
    if !list.len().is_multiple_of(2) {
        return Err(XrayError::Tls("invalid TLS u16 list".into()));
    }
    Ok(list
        .as_chunks::<2>()
        .0
        .iter()
        .map(|chunk| u16::from_be_bytes(*chunk))
        .collect())
}

fn parse_sni(data: &[u8]) -> Result<Option<String>> {
    let mut r = BytesReader::new(data);
    let list = r.vec16()?;
    let mut lr = BytesReader::new(list);
    while lr.remaining() > 0 {
        let name_type = lr.u8()?;
        let name = lr.vec16()?;
        if name_type == 0 {
            let name = std::str::from_utf8(name)
                .map_err(|_| XrayError::Tls("invalid ECH SNI".into()))?
                .trim_end_matches('.')
                .to_owned();
            return Ok(Some(name));
        }
    }
    Ok(None)
}

fn parse_alpn_list(data: &[u8]) -> Result<Vec<Vec<u8>>> {
    let mut r = BytesReader::new(data);
    let list = r.vec16()?;
    let mut lr = BytesReader::new(list);
    let mut out = Vec::new();
    while lr.remaining() > 0 {
        out.push(lr.vec8()?.to_vec());
    }
    Ok(out)
}

fn parse_key_shares(data: &[u8]) -> Result<Vec<(u16, Vec<u8>)>> {
    let mut r = BytesReader::new(data);
    let list = r.vec16()?;
    let mut lr = BytesReader::new(list);
    let mut out = Vec::new();
    while lr.remaining() > 0 {
        let group = lr.u16()?;
        let key = lr.vec16()?.to_vec();
        out.push((group, key));
    }
    Ok(out)
}

fn parse_supported_versions(data: &[u8]) -> Result<Vec<u16>> {
    let mut r = BytesReader::new(data);
    let list = r.vec8()?;
    if !list.len().is_multiple_of(2) {
        return Err(XrayError::Tls("invalid supported_versions list".into()));
    }
    Ok(list
        .as_chunks::<2>()
        .0
        .iter()
        .map(|chunk| u16::from_be_bytes(*chunk))
        .collect())
}

fn build_server_hello_body(
    session_id: &[u8],
    suite: TlsSuite,
    group: u16,
    share: &[u8],
    random: &[u8; 32],
) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    body.extend_from_slice(&0x0303u16.to_be_bytes());
    body.extend_from_slice(random);
    push_vec8(&mut body, session_id)?;
    body.extend_from_slice(&suite.id().to_be_bytes());
    body.push(0u8);
    let mut exts = Vec::new();
    push_extension(&mut exts, EXT_SUPPORTED_VERSIONS, &0x0304u16.to_be_bytes())?;
    let mut key_share = Vec::new();
    key_share.extend_from_slice(&group.to_be_bytes());
    push_vec16(&mut key_share, share)?;
    push_extension(&mut exts, EXT_KEY_SHARE, &key_share)?;
    push_vec16(&mut body, &exts)?;
    Ok(body)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TlsSuite {
    Aes128Sha256,
    Aes256Sha384,
    ChaCha20Sha256,
}

impl TlsSuite {
    fn from_id(id: u16) -> Option<Self> {
        match id {
            0x1301 => Some(Self::Aes128Sha256),
            0x1302 => Some(Self::Aes256Sha384),
            0x1303 => Some(Self::ChaCha20Sha256),
            _ => None,
        }
    }

    fn id(self) -> u16 {
        match self {
            Self::Aes128Sha256 => 0x1301,
            Self::Aes256Sha384 => 0x1302,
            Self::ChaCha20Sha256 => 0x1303,
        }
    }

    fn hash_alg(self) -> &'static digest::Algorithm {
        match self {
            Self::Aes256Sha384 => &digest::SHA384,
            _ => &digest::SHA256,
        }
    }

    fn hash_len(self) -> usize {
        self.hash_alg().output_len()
    }

    fn hmac_alg(self) -> hmac::Algorithm {
        match self {
            Self::Aes256Sha384 => hmac::HMAC_SHA384,
            _ => hmac::HMAC_SHA256,
        }
    }

    fn hkdf_alg(self) -> ring_hkdf::Algorithm {
        match self {
            Self::Aes256Sha384 => ring_hkdf::HKDF_SHA384,
            _ => ring_hkdf::HKDF_SHA256,
        }
    }

    fn aead_alg(self) -> &'static aead::Algorithm {
        match self {
            Self::Aes128Sha256 => &aead::AES_128_GCM,
            Self::Aes256Sha384 => &aead::AES_256_GCM,
            Self::ChaCha20Sha256 => &aead::CHACHA20_POLY1305,
        }
    }

    fn aead_key_len(self) -> usize {
        match self {
            Self::Aes128Sha256 => 16,
            Self::Aes256Sha384 | Self::ChaCha20Sha256 => 32,
        }
    }

    fn header_alg(self) -> &'static aead::quic::Algorithm {
        match self {
            Self::Aes128Sha256 => &aead::quic::AES_128,
            Self::Aes256Sha384 => &aead::quic::AES_256,
            Self::ChaCha20Sha256 => &aead::quic::CHACHA20,
        }
    }

    fn hash(self, data: &[u8]) -> Vec<u8> {
        let mut ctx = digest::Context::new(self.hash_alg());
        ctx.update(data);
        ctx.finish().as_ref().to_vec()
    }

    fn extract(self, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
        hmac::sign(&hmac::Key::new(self.hmac_alg(), salt), ikm)
            .as_ref()
            .to_vec()
    }

    fn expand_label(
        self,
        secret: &[u8],
        label: &[u8],
        context: &[u8],
        len: usize,
    ) -> Result<Vec<u8>> {
        struct OkmLen(usize);
        impl ring_hkdf::KeyType for OkmLen {
            fn len(&self) -> usize {
                self.0
            }
        }
        let info: &[&[u8]] = &[
            &(len as u16).to_be_bytes(),
            &[(6 + label.len()) as u8],
            b"tls13 ",
            label,
            &[context.len() as u8],
            context,
        ];
        let mut out = vec![0u8; len];
        ring_hkdf::Prk::new_less_safe(self.hkdf_alg(), secret)
            .expand(info, OkmLen(len))
            .and_then(|okm| okm.fill(&mut out))
            .map_err(|_| XrayError::Tls("TLS HKDF expand failed".into()))?;
        Ok(out)
    }
}

fn tls_finished(suite: TlsSuite, traffic_secret: &[u8], transcript_hash: &[u8]) -> Result<Vec<u8>> {
    let key = suite.expand_label(traffic_secret, b"finished", &[], suite.hash_len())?;
    Ok(suite.extract(&key, transcript_hash))
}

struct ServerKeySchedule {
    suite: TlsSuite,
    transcript: digest::Context,
    master: Vec<u8>,
    client_hs_secret: Vec<u8>,
    server_hs_secret: Vec<u8>,
}

impl ServerKeySchedule {
    fn new(suite: TlsSuite, shared: &[u8], ch_inner_msg: &[u8], sh_msg: &[u8]) -> Result<Self> {
        let hash_len = suite.hash_len();
        let zeros = vec![0u8; hash_len];
        let empty_hash = suite.hash(&[]);
        let early = suite.extract(&zeros, &zeros);
        let derived = suite.expand_label(&early, b"derived", &empty_hash, hash_len)?;
        let hs = suite.extract(&derived, shared);
        let mut transcript = digest::Context::new(suite.hash_alg());
        transcript.update(ch_inner_msg);
        transcript.update(sh_msg);
        let th = transcript.clone().finish();
        let client_hs_secret = suite.expand_label(&hs, b"c hs traffic", th.as_ref(), hash_len)?;
        let server_hs_secret = suite.expand_label(&hs, b"s hs traffic", th.as_ref(), hash_len)?;
        let derived2 = suite.expand_label(&hs, b"derived", &empty_hash, hash_len)?;
        let master = suite.extract(&derived2, &zeros);
        Ok(Self {
            suite,
            transcript,
            master,
            client_hs_secret,
            server_hs_secret,
        })
    }

    fn commit(&mut self, msg: &[u8]) {
        self.transcript.update(msg);
    }

    fn transcript_hash(&self) -> Vec<u8> {
        self.transcript.clone().finish().as_ref().to_vec()
    }

    fn server_verify_input(&self) -> Vec<u8> {
        let mut input = vec![0x20; 64];
        input.extend_from_slice(b"TLS 1.3, server CertificateVerify\0");
        input.extend_from_slice(&self.transcript_hash());
        input
    }

    fn server_finished(&self) -> Result<Vec<u8>> {
        let data = tls_finished(self.suite, &self.server_hs_secret, &self.transcript_hash())?;
        handshake_message(20, &data)
    }

    fn client_finished_expected(&self, transcript_hash: &[u8]) -> Result<Vec<u8>> {
        tls_finished(self.suite, &self.client_hs_secret, transcript_hash)
    }

    fn client_app_secret(&self, transcript_hash: &[u8]) -> Result<Vec<u8>> {
        self.suite.expand_label(
            &self.master,
            b"c ap traffic",
            transcript_hash,
            self.suite.hash_len(),
        )
    }

    fn server_app_secret(&self, transcript_hash: &[u8]) -> Result<Vec<u8>> {
        self.suite.expand_label(
            &self.master,
            b"s ap traffic",
            transcript_hash,
            self.suite.hash_len(),
        )
    }

    fn exporter_master(&self, transcript_hash: &[u8]) -> Result<Vec<u8>> {
        self.suite.expand_label(
            &self.master,
            b"exp master",
            transcript_hash,
            self.suite.hash_len(),
        )
    }
}

// ---------------------------------------------------------------------------
// QUIC TLS packet protection keys
// ---------------------------------------------------------------------------

fn quic_labels(version: u32) -> (&'static [u8], &'static [u8], &'static [u8], &'static [u8]) {
    if version == QUIC_V2 {
        (b"quicv2 key", b"quicv2 iv", b"quicv2 hp", b"quicv2 ku")
    } else {
        (b"quic key", b"quic iv", b"quic hp", b"quic ku")
    }
}

fn quic_secret_to_packet_key(
    suite: TlsSuite,
    secret: &[u8],
    version: u32,
) -> Result<QuicPacketKey> {
    let (key_label, iv_label, _, _) = quic_labels(version);
    let key = suite.expand_label(secret, key_label, &[], suite.aead_key_len())?;
    let iv_bytes = suite.expand_label(secret, iv_label, &[], 12)?;
    let iv: [u8; 12] = iv_bytes
        .try_into()
        .map_err(|_| XrayError::Tls("invalid QUIC IV length".into()))?;
    let key = aead::UnboundKey::new(suite.aead_alg(), &key)
        .map_err(|_| XrayError::Tls("invalid QUIC packet key".into()))?;
    Ok(QuicPacketKey {
        key: aead::LessSafeKey::new(key),
        iv,
    })
}

fn quic_secret_to_header_key(
    suite: TlsSuite,
    secret: &[u8],
    version: u32,
) -> Result<QuicHeaderKey> {
    let (_, _, hp_label, _) = quic_labels(version);
    let key_len = match suite {
        TlsSuite::Aes128Sha256 => 16,
        TlsSuite::Aes256Sha384 | TlsSuite::ChaCha20Sha256 => 32,
    };
    let key = suite.expand_label(secret, hp_label, &[], key_len)?;
    let inner = aead::quic::HeaderProtectionKey::new(suite.header_alg(), &key)
        .map_err(|_| XrayError::Tls("invalid QUIC header protection key".into()))?;
    Ok(QuicHeaderKey { inner })
}

fn derive_quic_keys(
    suite: TlsSuite,
    client_secret: &[u8],
    server_secret: &[u8],
    side: Side,
    version: u32,
) -> Result<Keys> {
    let client_packet = quic_secret_to_packet_key(suite, client_secret, version)?;
    let server_packet = quic_secret_to_packet_key(suite, server_secret, version)?;
    let client_header = quic_secret_to_header_key(suite, client_secret, version)?;
    let server_header = quic_secret_to_header_key(suite, server_secret, version)?;
    let (local_packet, remote_packet, local_header, remote_header) = match side {
        Side::Server => (
            Box::new(server_packet) as Box<dyn PacketKey>,
            Box::new(client_packet) as Box<dyn PacketKey>,
            Box::new(server_header) as Box<dyn HeaderKey>,
            Box::new(client_header) as Box<dyn HeaderKey>,
        ),
        Side::Client => (
            Box::new(client_packet) as Box<dyn PacketKey>,
            Box::new(server_packet) as Box<dyn PacketKey>,
            Box::new(client_header) as Box<dyn HeaderKey>,
            Box::new(server_header) as Box<dyn HeaderKey>,
        ),
    };
    Ok(Keys {
        header: KeyPair {
            local: local_header,
            remote: remote_header,
        },
        packet: KeyPair {
            local: local_packet,
            remote: remote_packet,
        },
    })
}

struct QuicPacketKey {
    key: aead::LessSafeKey,
    iv: [u8; 12],
}

impl QuicPacketKey {
    fn nonce(&self, packet: u64) -> aead::Nonce {
        let mut nonce = self.iv;
        let packet = packet.to_be_bytes();
        for (dst, src) in nonce[4..].iter_mut().zip(packet) {
            *dst ^= src;
        }
        aead::Nonce::assume_unique_for_key(nonce)
    }
}

impl PacketKey for QuicPacketKey {
    fn encrypt(&self, packet: u64, buf: &mut [u8], header_len: usize) {
        let (header, payload_tag) = buf.split_at_mut(header_len);
        let tag_len = self.tag_len();
        let (payload, tag_storage) = payload_tag.split_at_mut(payload_tag.len() - tag_len);
        let tag = self
            .key
            .seal_in_place_separate_tag(self.nonce(packet), aead::Aad::from(&*header), payload)
            .expect("QUIC packet encryption");
        tag_storage.copy_from_slice(tag.as_ref());
    }

    fn decrypt(
        &self,
        packet: u64,
        header: &[u8],
        payload: &mut BytesMut,
    ) -> std::result::Result<(), CryptoError> {
        let tag_len = self.tag_len();
        if payload.len() < tag_len {
            return Err(CryptoError);
        }
        let plain_len = payload.len() - tag_len;
        self.key
            .open_in_place(
                self.nonce(packet),
                aead::Aad::from(header),
                payload.as_mut(),
            )
            .map_err(|_| CryptoError)?;
        payload.truncate(plain_len);
        Ok(())
    }

    fn tag_len(&self) -> usize {
        16
    }

    fn confidentiality_limit(&self) -> u64 {
        1 << 23
    }

    fn integrity_limit(&self) -> u64 {
        1 << 52
    }
}

struct QuicHeaderKey {
    inner: aead::quic::HeaderProtectionKey,
}

impl QuicHeaderKey {
    fn xor_in_place(&self, sample: &[u8], first: &mut u8, packet_number: &mut [u8], masked: bool) {
        let Ok(mask) = self.inner.new_mask(sample) else {
            return;
        };
        let (first_mask, pn_mask) = mask.split_first().expect("mask is non-empty");
        if packet_number.len() > pn_mask.len() {
            return;
        }
        const LONG_HEADER_FORM: u8 = 0x80;
        let bits = if *first & LONG_HEADER_FORM == LONG_HEADER_FORM {
            0x0f
        } else {
            0x1f
        };
        let first_plain = if masked {
            *first ^ (first_mask & bits)
        } else {
            *first
        };
        let pn_len = (first_plain & 0x03) as usize + 1;
        *first ^= first_mask & bits;
        for (dst, mask) in packet_number.iter_mut().zip(pn_mask).take(pn_len) {
            *dst ^= mask;
        }
    }

    fn apply(&self, pn_offset: usize, packet: &mut [u8], decrypt: bool) {
        let (header, sample) = packet.split_at_mut(pn_offset + 4);
        let (first, rest) = header.split_at_mut(1);
        let pn_end = Ord::min(pn_offset + 3, rest.len());
        self.xor_in_place(
            &sample[..16],
            &mut first[0],
            &mut rest[pn_offset - 1..pn_end],
            decrypt,
        );
    }
}

impl HeaderKey for QuicHeaderKey {
    fn decrypt(&self, pn_offset: usize, packet: &mut [u8]) {
        self.apply(pn_offset, packet, true);
    }

    fn encrypt(&self, pn_offset: usize, packet: &mut [u8]) {
        self.apply(pn_offset, packet, false);
    }

    fn sample_size(&self) -> usize {
        16
    }
}
