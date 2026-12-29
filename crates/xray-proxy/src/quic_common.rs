//! Shared TLS, QUIC (`quinn`), and stream/address helpers reused by TUIC v5,
//! Hysteria v1, Juicity, AnyTLS, NaiveProxy, TrustTunnel, and ShadowTLS.

#[cfg(feature = "proto-tls-quic")]
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
#[cfg(any(feature = "proto-tls-quic", feature = "proto-dns-tunnels"))]
use rustls::{
    ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    pki_types::{CertificateDer, ServerName, UnixTime},
};
#[cfg(feature = "proto-tls-quic")]
use rustls::{ServerConfig, pki_types::PrivateKeyDer};
#[cfg(any(feature = "proto-tls-quic", feature = "proto-dns-tunnels"))]
use std::{io::BufReader, sync::Arc};
#[cfg(feature = "proto-tls-quic")]
use std::time::Duration;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
#[cfg(feature = "proto-tls-quic")]
use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::io::AsyncRead;
#[cfg(feature = "proto-tls-quic")]
use tokio::io::{AsyncWrite, ReadBuf};
#[cfg(feature = "proto-tls-quic")]
use xray_common::AsyncStream;
use xray_common::{Address, Destination, Network, Result, XrayError};
#[cfg(any(feature = "proto-tls-quic", feature = "proto-dns-tunnels"))]
use xray_config::ProtocolTlsConfig;
#[cfg(feature = "proto-tls-quic")]
use xray_config::StreamConfig;

#[cfg(any(feature = "proto-tls-quic", feature = "proto-dns-tunnels"))]
#[derive(Debug)]
struct NoCertVerify;

#[cfg(any(feature = "proto-tls-quic", feature = "proto-dns-tunnels"))]
impl ServerCertVerifier for NoCertVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        ring_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(any(feature = "proto-tls-quic", feature = "proto-dns-tunnels"))]
#[allow(deprecated)]
fn ring_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

#[cfg(feature = "proto-tls-quic")]
pub(crate) fn format_host_port(dest: &Destination) -> String {
    match &dest.Address {
        Address::IPv6(v6) => format!("[{v6}]:{}", dest.Port),
        Address::IPv4(v4) => format!("{v4}:{}", dest.Port),
        Address::Domain(d) => format!("{d}:{}", dest.Port),
    }
}

#[cfg(feature = "proto-tls-quic")]
pub(crate) fn effective_tls(
    inline: Option<&ProtocolTlsConfig>,
    stream: Option<&StreamConfig>,
) -> ProtocolTlsConfig {
    if let Some(cfg) = inline {
        return cfg.clone();
    }
    let mut out = ProtocolTlsConfig::default();
    if let Some(st) = stream
        && let Some(t) = &st.TLSSettings
    {
        out.Enabled = st.Security.eq_ignore_ascii_case("tls");
        out.ServerName = t.ServerName.clone();
        out.Insecure = t.AllowInsecure;
        out.Alpn = t.ALPN.clone();
        if let Some(cert) = t.Certs.first() {
            out.CertificateFile = cert.CertFile.clone();
            out.KeyFile = cert.KeyFile.clone();
            out.Certificate = cert.CertStr.join("\n");
            out.Key = cert.KeyStr.join("\n");
        }
    }
    out
}

#[cfg(any(feature = "proto-tls-quic", feature = "proto-dns-tunnels"))]
pub(crate) fn build_rustls_client(
    tls: &ProtocolTlsConfig,
    default_alpn: &[&str],
) -> Result<ClientConfig> {
    let provider = Arc::new(ring_provider());
    let mut cfg = if tls.Insecure {
        ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| XrayError::Tls(e.to_string()))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoCertVerify))
            .with_no_client_auth()
    } else {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        if !tls.CaFile.is_empty() {
            let pem = std::fs::read(&tls.CaFile)?;
            let mut reader = BufReader::new(pem.as_slice());
            for cert in rustls_pemfile::certs(&mut reader) {
                let cert = cert.map_err(|e| XrayError::Tls(e.to_string()))?;
                roots
                    .add(cert)
                    .map_err(|e| XrayError::Tls(e.to_string()))?;
            }
        }
        ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| XrayError::Tls(e.to_string()))?
            .with_root_certificates(roots)
            .with_no_client_auth()
    };
    let alpn: Vec<Vec<u8>> = if tls.Alpn.is_empty() {
        default_alpn.iter().map(|s| s.as_bytes().to_vec()).collect()
    } else {
        tls.Alpn.iter().map(|s| s.as_bytes().to_vec()).collect()
    };
    cfg.alpn_protocols = alpn;
    Ok(cfg)
}

#[cfg(feature = "proto-tls-quic")]
pub(crate) fn load_server_cert_key(
    tls: &ProtocolTlsConfig,
    fallback_cn: &str,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    let cert_pem = if !tls.CertificateFile.is_empty() {
        std::fs::read(&tls.CertificateFile)?
    } else if !tls.Certificate.is_empty() {
        tls.Certificate.as_bytes().to_vec()
    } else {
        Vec::new()
    };
    let key_pem = if !tls.KeyFile.is_empty() {
        std::fs::read(&tls.KeyFile)?
    } else if !tls.Key.is_empty() {
        tls.Key.as_bytes().to_vec()
    } else {
        Vec::new()
    };

    if !cert_pem.is_empty() && !key_pem.is_empty() {
        let mut cert_reader = BufReader::new(cert_pem.as_slice());
        let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_reader)
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|e| XrayError::Tls(format!("invalid TLS certificate: {e}")))?;
        let mut key_reader = BufReader::new(key_pem.as_slice());
        let key = rustls_pemfile::private_key(&mut key_reader)
            .map_err(|e| XrayError::Tls(format!("invalid TLS key: {e}")))?
            .ok_or_else(|| XrayError::Tls("no private key found in PEM".into()))?;
        return Ok((certs, key));
    }

    // Generate an ephemeral self-signed certificate when none is explicitly provided.
    let cn = if !tls.ServerName.is_empty() {
        tls.ServerName.as_str()
    } else {
        fallback_cn
    };
    let certified = rcgen::generate_simple_self_signed(vec![cn.to_owned()])
        .map_err(|e| XrayError::Tls(format!("self-signed cert generation failed: {e}")))?;
    let cert = CertificateDer::from(certified.cert.der().to_vec());
    let key = PrivateKeyDer::try_from(certified.key_pair.serialize_der())
        .map_err(|e| XrayError::Tls(format!("self-signed key encode failed: {e}")))?;
    Ok((vec![cert], key))
}

#[cfg(feature = "proto-tls-quic")]
pub(crate) fn build_rustls_server(
    tls: &ProtocolTlsConfig,
    default_alpn: &[&str],
    fallback_cn: &str,
) -> Result<ServerConfig> {
    let (certs, key) = load_server_cert_key(tls, fallback_cn)?;
    let provider = Arc::new(ring_provider());
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| XrayError::Tls(e.to_string()))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| XrayError::Tls(e.to_string()))?;
    cfg.alpn_protocols = if tls.Alpn.is_empty() {
        default_alpn.iter().map(|s| s.as_bytes().to_vec()).collect()
    } else {
        tls.Alpn.iter().map(|s| s.as_bytes().to_vec()).collect()
    };
    Ok(cfg)
}

#[cfg(feature = "proto-tls-quic")]
pub(crate) fn build_quic_client_config(
    tls: &ProtocolTlsConfig,
    default_alpn: &[&str],
) -> Result<quinn::ClientConfig> {
    let rustls_cfg = build_rustls_client(tls, default_alpn)?;
    let quic_crypto = QuicClientConfig::try_from(rustls_cfg)
        .map_err(|e| XrayError::Tls(format!("QUIC client TLS init failed: {e}")))?;
    let mut transport = quinn::TransportConfig::default();
    transport.keep_alive_interval(Some(Duration::from_secs(15)));
    transport.max_idle_timeout(Some(
        Duration::from_secs(60)
            .try_into()
            .expect("valid idle timeout"),
    ));
    transport.datagram_receive_buffer_size(Some(1024 * 1024));
    transport.datagram_send_buffer_size(1024 * 1024);
    let mut cfg = quinn::ClientConfig::new(Arc::new(quic_crypto));
    cfg.transport_config(Arc::new(transport));
    Ok(cfg)
}

#[cfg(feature = "proto-tls-quic")]
pub(crate) fn build_quic_server_config(
    tls: &ProtocolTlsConfig,
    default_alpn: &[&str],
    fallback_cn: &str,
) -> Result<quinn::ServerConfig> {
    let rustls_cfg = build_rustls_server(tls, default_alpn, fallback_cn)?;
    let quic_crypto = QuicServerConfig::try_from(rustls_cfg)
        .map_err(|e| XrayError::Tls(format!("QUIC server TLS init failed: {e}")))?;
    let mut transport = quinn::TransportConfig::default();
    transport.max_idle_timeout(Some(
        Duration::from_secs(60)
            .try_into()
            .expect("valid idle timeout"),
    ));
    transport.datagram_receive_buffer_size(Some(1024 * 1024));
    transport.datagram_send_buffer_size(1024 * 1024);
    let mut cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_crypto));
    cfg.transport_config(Arc::new(transport));
    Ok(cfg)
}

pub(crate) async fn resolve_socket_addr(host: &str, port: u16) -> Result<SocketAddr> {
    if let Ok(ip) = host.trim_matches(['[', ']']).parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }
    tokio::net::lookup_host((host, port))
        .await?
        .next()
        .ok_or_else(|| XrayError::Dns(format!("cannot resolve {host}:{port}")))
}

#[cfg(feature = "proto-tls-quic")]
pub(crate) fn server_name_for(tls: &ProtocolTlsConfig, host: &str) -> String {
    if !tls.ServerName.is_empty() {
        tls.ServerName.clone()
    } else if host.trim_matches(['[', ']']).parse::<IpAddr>().is_ok() {
        "localhost".to_owned()
    } else {
        host.to_owned()
    }
}

/// Wrapper combining a `quinn::SendStream` and `quinn::RecvStream` into an `AsyncStream`.
#[cfg(feature = "proto-tls-quic")]
pub(crate) struct QuicBiStream {
    pub(crate) send: quinn::SendStream,
    pub(crate) recv: quinn::RecvStream,
}

#[cfg(feature = "proto-tls-quic")]
impl AsyncRead for QuicBiStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().recv).poll_read(cx, buf)
    }
}

#[cfg(feature = "proto-tls-quic")]
impl AsyncWrite for QuicBiStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match Pin::new(&mut self.get_mut().send).poll_write(cx, buf) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(n)) => Poll::Ready(Ok(n)),
            Poll::Ready(Err(e)) => Poll::Ready(Err(io::Error::other(e))),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().send).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().send).poll_shutdown(cx)
    }
}

#[cfg(feature = "proto-tls-quic")]
impl AsyncStream for QuicBiStream {}

/// Encode a SOCKS5-style address (`1=IPv4, 3=Domain, 4=IPv6`) + 2-byte BE port.
pub(crate) fn encode_socks_addr(dest: &Destination, out: &mut Vec<u8>) -> Result<()> {
    match &dest.Address {
        Address::IPv4(v4) => {
            out.push(0x01);
            out.extend_from_slice(&v4.octets());
        }
        Address::Domain(d) => {
            let b = d.as_bytes();
            if b.len() > 255 {
                return Err(XrayError::Protocol("domain exceeds 255 bytes".into()));
            }
            out.push(0x03);
            out.push(b.len() as u8);
            out.extend_from_slice(b);
        }
        Address::IPv6(v6) => {
            out.push(0x04);
            out.extend_from_slice(&v6.octets());
        }
    }
    out.extend_from_slice(&dest.Port.to_be_bytes());
    Ok(())
}

/// Read a SOCKS5-style address (`1=IPv4, 3=Domain, 4=IPv6`) + 2-byte BE port.
pub(crate) async fn read_socks_addr<R: AsyncRead + Unpin>(
    reader: &mut R,
    network: Network,
) -> Result<Destination> {
    use tokio::io::AsyncReadExt;
    let mut atyp = [0u8; 1];
    reader.read_exact(&mut atyp).await?;
    let address = match atyp[0] {
        0x01 => {
            let mut ip = [0u8; 4];
            reader.read_exact(&mut ip).await?;
            Address::IPv4(Ipv4Addr::from(ip))
        }
        0x03 => {
            let mut len = [0u8; 1];
            reader.read_exact(&mut len).await?;
            let mut host = vec![0u8; usize::from(len[0])];
            reader.read_exact(&mut host).await?;
            Address::Domain(
                String::from_utf8(host)
                    .map_err(|_| XrayError::Protocol("non-UTF8 domain".into()))?,
            )
        }
        0x04 => {
            let mut ip = [0u8; 16];
            reader.read_exact(&mut ip).await?;
            Address::IPv6(Ipv6Addr::from(ip))
        }
        other => {
            return Err(XrayError::Protocol(format!(
                "unsupported SOCKS address type {other}"
            )));
        }
    };
    let mut port = [0u8; 2];
    reader.read_exact(&mut port).await?;
    Ok(Destination {
        Network: network,
        Address: address,
        Port: u16::from_be_bytes(port),
    })
}
