#![allow(non_snake_case, non_camel_case_types, non_upper_case_globals)]
//! WARP client credentials, SPKI pinning and QUIC connection ID configuration.
//! Ported from `transport/internet/masque/warp.go` and `dialer.go`.

use rand::{RngCore, thread_rng};
use rcgen::{CertificateParams, DistinguishedName, KeyPair, SerialNumber};
use rustls::{
    ClientConfig, DigitallySignedStruct, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{self, WebPkiSupportedAlgorithms},
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime},
};
use std::sync::Arc;
use std::time::Duration;
use time::OffsetDateTime;
use xray_common::{Result, XrayError};
use xray_config::TLSConfig;

use super::config::Warp;

pub(crate) const WARP_CID_LENGTH: usize = 20;

fn config_error(msg: impl Into<String>) -> XrayError {
    XrayError::Config(msg.into())
}

fn tls_error(err: impl std::fmt::Display) -> XrayError {
    XrayError::Tls(err.to_string())
}

struct WarpCredentials {
    cert_chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
}

/// Parse the WARP PKCS#8 ECDSA private key and build the self-signed client
/// certificate returned during TLS client authentication.
fn warp_credentials(private_key: &[u8]) -> Result<WarpCredentials> {
    let pkcs8 = PrivatePkcs8KeyDer::from(private_key.to_vec());
    let mut key_pair = None;
    for algorithm in [
        &rcgen::PKCS_ECDSA_P256_SHA256,
        &rcgen::PKCS_ECDSA_P384_SHA384,
    ] {
        if let Ok(pair) = KeyPair::from_pkcs8_der_and_sign_algo(&pkcs8, algorithm) {
            key_pair = Some(pair);
            break;
        }
    }
    let key_pair = key_pair.ok_or_else(|| {
        config_error("the WARP private key is not a valid PKCS#8 ECDSA P-256/P-384 key")
    })?;
    let mut serial = [0u8; 16];
    thread_rng().fill_bytes(&mut serial);
    if serial.iter().all(|byte| *byte == 0) {
        serial[15] = 1;
    }
    let now = OffsetDateTime::now_utc();
    let mut params = CertificateParams::default();
    params.distinguished_name = DistinguishedName::new();
    params.serial_number = Some(SerialNumber::from_slice(&serial));
    params.not_before = now - time::Duration::hours(1);
    params.not_after = now + time::Duration::hours(24);
    let cert = params.self_signed(&key_pair).map_err(|error| {
        config_error(format!("failed to create WARP client certificate: {error}"))
    })?;
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der()));
    Ok(WarpCredentials {
        cert_chain: vec![cert.der().clone()],
        key,
    })
}

/// Validate a PKIX `SubjectPublicKeyInfo` as stored in `warp.publicKey`.
pub(crate) fn validate_spki(spki: &[u8]) -> Result<()> {
    use x509_parser::prelude::FromDer;
    let (rest, parsed) = x509_parser::x509::SubjectPublicKeyInfo::from_der(spki)
        .map_err(|error| config_error(format!("invalid \"publicKey\" in \"warp\": {error}")))?;
    if !rest.is_empty() {
        return Err(config_error("invalid \"publicKey\" in \"warp\""));
    }
    parsed
        .parsed()
        .map_err(|error| config_error(format!("invalid \"publicKey\" in \"warp\": {error}")))?;
    Ok(())
}

/// Verify that the server leaf certificate carries the pinned WARP SPKI.
pub(crate) fn verify_warp_spki(expected: &[u8], leaf_der: &[u8]) -> Result<()> {
    if leaf_der.is_empty() {
        return Err(XrayError::Tls(
            "the WARP endpoint sent no certificate".into(),
        ));
    }
    let (rest, cert) = x509_parser::parse_x509_certificate(leaf_der)
        .map_err(|error| XrayError::Tls(format!("failed to parse WARP certificate: {error}")))?;
    if !rest.is_empty() {
        return Err(XrayError::Tls(
            "failed to parse WARP certificate: trailing data".into(),
        ));
    }
    if cert.public_key().raw != expected {
        return Err(XrayError::Tls(
            "the WARP endpoint's key doesn't match \"publicKey\"".into(),
        ));
    }
    Ok(())
}

#[derive(Debug)]
struct WarpVerifier {
    algorithms: WebPkiSupportedAlgorithms,
    spki: Vec<u8>,
}

impl ServerCertVerifier for WarpVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        verify_warp_spki(&self.spki, end_entity.as_ref())
            .map_err(|error| rustls::Error::General(error.to_string()))?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        crypto::verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

static VERSIONS_BOTH: [&rustls::SupportedProtocolVersion; 2] =
    [&rustls::version::TLS13, &rustls::version::TLS12];
static VERSIONS_12: [&rustls::SupportedProtocolVersion; 1] = [&rustls::version::TLS12];
static VERSIONS_13: [&rustls::SupportedProtocolVersion; 1] = [&rustls::version::TLS13];

fn tls_versions(
    tls: &TLSConfig,
    quic: bool,
) -> Result<&'static [&'static rustls::SupportedProtocolVersion]> {
    if quic {
        return Ok(&VERSIONS_13);
    }
    match (tls.MinVersion.as_str(), tls.MaxVersion.as_str()) {
        ("" | "1.0" | "1.1" | "1.2", "" | "1.3") => Ok(&VERSIONS_BOTH),
        ("" | "1.0" | "1.1" | "1.2", "1.2") => Ok(&VERSIONS_12),
        ("1.3", "" | "1.3") => Ok(&VERSIONS_13),
        _ => Err(config_error(
            "invalid TLS version range; supported versions are 1.2 and 1.3",
        )),
    }
}

/// Build the WARP rustls client configuration (client certificate + SPKI pin).
pub(crate) fn client_config(
    tls: &TLSConfig,
    warp: &Warp,
    alpn: &[String],
    quic: bool,
) -> Result<Arc<ClientConfig>> {
    validate_spki(&warp.public_key)?;
    let credentials = warp_credentials(&warp.private_key)?;
    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    let algorithms = provider.signature_verification_algorithms;
    let provider = Arc::new(provider);
    let versions = tls_versions(tls, quic)?;
    let builder = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .map_err(tls_error)?;
    let mut config = builder
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(WarpVerifier {
            algorithms,
            spki: warp.public_key.clone(),
        }))
        .with_client_auth_cert(credentials.cert_chain, credentials.key)
        .map_err(tls_error)?;
    config.alpn_protocols = alpn
        .iter()
        .filter(|value| !value.is_empty())
        .map(|value| value.as_bytes().to_vec())
        .collect();
    config.resumption = rustls::client::Resumption::disabled();
    Ok(Arc::new(config))
}

/// Connection ID generator with the fixed 20-byte length WARP requires.
#[derive(Debug, Default)]
pub(crate) struct WarpConnectionIdGenerator;

impl quinn::ConnectionIdGenerator for WarpConnectionIdGenerator {
    fn generate_cid(&mut self) -> quinn::ConnectionId {
        let mut bytes = [0u8; WARP_CID_LENGTH];
        thread_rng().fill_bytes(&mut bytes);
        quinn::ConnectionId::new(&bytes)
    }

    fn cid_len(&self) -> usize {
        WARP_CID_LENGTH
    }

    fn cid_lifetime(&self) -> Option<Duration> {
        None
    }
}

/// Build a QUIC endpoint configuration, using 20-byte CIDs when WARP is enabled.
pub(crate) fn endpoint_config(warp: bool) -> quinn::EndpointConfig {
    let mut config = quinn::EndpointConfig::default();
    if warp {
        config.cid_generator(|| Box::new(WarpConnectionIdGenerator));
    }
    config
}

#[cfg(test)]
mod tests {
    use super::*;
    use quinn::ConnectionIdGenerator;

    fn key_pair_der(algorithm: &'static rcgen::SignatureAlgorithm) -> Vec<u8> {
        KeyPair::generate_for(algorithm).unwrap().serialize_der()
    }

    #[test]
    fn warp_certificate_from_pkcs8() {
        for algorithm in [
            &rcgen::PKCS_ECDSA_P256_SHA256,
            &rcgen::PKCS_ECDSA_P384_SHA384,
        ] {
            let der = key_pair_der(algorithm);
            let credentials = warp_credentials(&der).unwrap();
            assert_eq!(credentials.cert_chain.len(), 1);
            let (rest, cert) =
                x509_parser::parse_x509_certificate(credentials.cert_chain[0].as_ref()).unwrap();
            assert!(rest.is_empty());
            let key = KeyPair::from_pkcs8_der_and_sign_algo(
                &PrivatePkcs8KeyDer::from(der.clone()),
                algorithm,
            )
            .unwrap();
            assert_eq!(cert.public_key().raw, key.public_key_der());
            assert!(!cert.raw_serial().is_empty());
            assert_eq!(cert.issuer(), cert.subject());
            let now = OffsetDateTime::now_utc();
            let not_before = cert.validity().not_before.to_datetime();
            let not_after = cert.validity().not_after.to_datetime();
            assert!(not_before <= now);
            assert!(now <= not_after);
        }
        assert!(warp_credentials(b"not a key").is_err());
    }

    #[test]
    fn spki_pin_match_and_mismatch() {
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let spki = key.public_key_der();
        validate_spki(&spki).unwrap();
        assert!(validate_spki(b"not spki").is_err());

        let cert = CertificateParams::default()
            .self_signed(&key)
            .unwrap()
            .der()
            .clone();
        verify_warp_spki(&spki, cert.as_ref()).unwrap();

        let other = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let error = verify_warp_spki(&other.public_key_der(), cert.as_ref()).unwrap_err();
        assert!(error.to_string().contains("doesn't match"));

        let verifier = WarpVerifier {
            algorithms: {
                #[allow(deprecated)]
                let provider = rustls::crypto::ring::default_provider();
                provider.signature_verification_algorithms
            },
            spki,
        };
        let name = ServerName::try_from("example.com").unwrap();
        verifier
            .verify_server_cert(
                &cert,
                &[],
                &name,
                &[],
                UnixTime::since_unix_epoch(Duration::from_secs(1)),
            )
            .unwrap();
        let mismatch = verifier.verify_server_cert(
            &other_cert(&other),
            &[],
            &name,
            &[],
            UnixTime::since_unix_epoch(Duration::from_secs(1)),
        );
        assert!(mismatch.is_err());
    }

    fn other_cert(key: &KeyPair) -> CertificateDer<'static> {
        CertificateParams::default()
            .self_signed(key)
            .unwrap()
            .der()
            .clone()
    }

    #[test]
    fn warp_tls_configs_use_client_certificate_and_pin() {
        for algorithm in [
            &rcgen::PKCS_ECDSA_P256_SHA256,
            &rcgen::PKCS_ECDSA_P384_SHA384,
        ] {
            let der = key_pair_der(algorithm);
            let key = KeyPair::from_pkcs8_der_and_sign_algo(
                &PrivatePkcs8KeyDer::from(der.clone()),
                algorithm,
            )
            .unwrap();
            let warp = Warp {
                private_key: der,
                public_key: key.public_key_der(),
                address: Vec::new(),
            };
            let tls = TLSConfig {
                ServerName: "consumer-masque.cloudflareclient.com".into(),
                ..Default::default()
            };
            let config = client_config(&tls, &warp, &["h2".to_string()], false).unwrap();
            assert_eq!(config.alpn_protocols, vec![b"h2".to_vec()]);
            let _ = crate::masque::config::h3_client_config(&tls, None, 0, Some(&warp)).unwrap();
        }
    }

    #[test]
    fn warp_cid_generator_is_20_bytes() {
        let mut generator = WarpConnectionIdGenerator;
        assert_eq!(generator.cid_len(), 20);
        assert_eq!(generator.cid_lifetime(), None);
        let first = generator.generate_cid();
        let second = generator.generate_cid();
        let first_bytes: &[u8] = first.as_ref();
        let second_bytes: &[u8] = second.as_ref();
        assert_eq!(first_bytes.len(), 20);
        assert_eq!(second_bytes.len(), 20);
        assert_ne!(first_bytes, second_bytes);
        let config = endpoint_config(true);
        assert!(format!("{config:?}").contains("EndpointConfig"));
        let _ = endpoint_config(false);
    }
}
