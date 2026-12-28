#![allow(non_snake_case, non_camel_case_types, non_upper_case_globals)]
//! Configuration normalization and protocol helpers for MASQUE.

use base64::Engine;
use http::{HeaderMap, HeaderValue, Uri, header::USER_AGENT};
use ipnet::IpNet;
use serde::Deserialize;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use xray_common::{AsyncStream, BoxedStream, Result, XrayError};
use xray_config::{Mask, MasqueConfig, QuicParamsConfig, StreamConfig, TLSConfig};

use super::connectip::AssignedAddress;
use super::warp;

pub const MinPacketSize: usize = 1280;
pub const initialPacketSize: u16 = 1350;
pub const DefaultPath: &str = "/.well-known/masque/ip/*/*/";
pub const WarpHost: &str = "cloudflareaccess.com";
pub const WarpPath: &str = "/";
pub const QuicgoH3KeepAlivePeriod: i64 = 10;
pub const ChromeH2KeepAlivePeriod: i64 = 45;

const ChromeUA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36";
const FirefoxUA: &str =
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:159.0) Gecko/20100101 Firefox/159.0";
const SafariUA: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/28.0 Safari/605.1.15";
const CurlUA: &str = "curl/8.9.0";

#[derive(Debug, Clone)]
pub struct Warp {
    pub private_key: Vec<u8>,
    pub public_key: Vec<u8>,
    pub address: Vec<IpNet>,
}

#[derive(Debug, Clone)]
pub struct NormalizedConfig {
    pub host: String,
    pub path: String,
    pub headers: std::collections::BTreeMap<String, String>,
    pub warp: Option<Warp>,
    pub keep_alive_period: i64,
}

fn config_error(msg: impl Into<String>) -> XrayError {
    XrayError::Config(msg.into())
}

fn decode_warp_key(s: &str) -> Result<Vec<u8>> {
    let s = s.trim();
    if s.is_empty() {
        return Err(config_error("empty key"));
    }
    if let Some(rest) = s.strip_prefix("-----BEGIN") {
        // Minimal PEM decoder: find the first base64 body line bundle.
        let mut body = String::new();
        let mut in_body = false;
        for line in s.lines() {
            if line.starts_with("-----BEGIN") {
                in_body = true;
                continue;
            }
            if line.starts_with("-----END") {
                break;
            }
            if in_body {
                body.push_str(line.trim());
            }
        }
        let _ = rest;
        return base64::engine::general_purpose::STANDARD
            .decode(body)
            .map_err(|_| config_error("neither PEM nor base64"));
    }
    base64::engine::general_purpose::STANDARD
        .decode(s)
        .map_err(|_| config_error("neither PEM nor base64"))
}

fn parse_address_list(list: &[String]) -> Result<Vec<IpNet>> {
    if list.is_empty() {
        return Err(config_error("\"address\" in \"warp\" is not set"));
    }
    let mut v4 = false;
    let mut v6 = false;
    let mut result = Vec::with_capacity(list.len());
    for s in list {
        let prefix = match s.parse::<IpNet>() {
            Ok(prefix) => prefix,
            Err(_) => {
                let addr: IpAddr = s
                    .parse()
                    .map_err(|_| config_error(format!("invalid \"address\" in \"warp\": {s}")))?;
                let bits = if addr.is_ipv4() { 32 } else { 128 };
                IpNet::new(addr, bits).map_err(|e| config_error(e.to_string()))?
            }
        };
        let addr = prefix.addr();
        if (addr.is_ipv4() && v4) || (addr.is_ipv6() && v6) {
            return Err(config_error(
                "\"address\" in \"warp\" takes at most one IPv4 and one IPv6 address",
            ));
        }
        v4 |= addr.is_ipv4();
        v6 |= addr.is_ipv6();
        result.push(prefix.trunc());
    }
    Ok(result)
}

fn parse_warp(cfg: &xray_config::MasqueWarpConfig) -> Result<Warp> {
    let private_key = decode_warp_key(&cfg.PrivateKey)
        .map_err(|e| config_error(format!("invalid \"privateKey\" in \"warp\": {e}")))?;
    if private_key.is_empty() {
        return Err(config_error("invalid \"privateKey\" in \"warp\""));
    }
    let public_key = decode_warp_key(&cfg.PublicKey)
        .map_err(|e| config_error(format!("invalid \"publicKey\" in \"warp\": {e}")))?;
    if public_key.is_empty() {
        return Err(config_error("invalid \"publicKey\" in \"warp\""));
    }
    let address = parse_address_list(&cfg.Address)?;
    Ok(Warp {
        private_key,
        public_key,
        address,
    })
}

pub fn normalize_config(cfg: &MasqueConfig) -> Result<NormalizedConfig> {
    let mut host = cfg.Host.clone();
    let mut path = cfg.Path.clone();
    let warp = if let Some(warp) = &cfg.Warp {
        if !cfg.User.is_empty() || !cfg.Pass.is_empty() {
            return Err(config_error(
                "\"user\" and \"pass\" can't be used with \"warp\"",
            ));
        }
        let parsed = parse_warp(warp)?;
        if host.is_empty() {
            host = WarpHost.to_string();
        }
        if path.is_empty() {
            path = WarpPath.to_string();
        }
        Some(parsed)
    } else {
        None
    };
    if path.is_empty() {
        path = DefaultPath.to_string();
    }
    path = path
        .replace("{target}", "*")
        .replace("{ipproto}", "*")
        .replace("{?target,ipproto}", "?target=*&ipproto=*")
        .replace("{?ipproto,target}", "?ipproto=*&target=*")
        .replace("{&target,ipproto}", "&target=*&ipproto=*")
        .replace("{&ipproto,target}", "&ipproto=*&target=*");
    if !path.starts_with('/') || path.contains('{') || path.contains('}') {
        return Err(config_error(format!(
            "invalid \"path\": {path}, only the variables {{target}} and {{ipproto}} are supported"
        )));
    }
    if !host.is_empty() {
        let parsed = url::Url::parse(&format!("https://{host}"))
            .map_err(|_| config_error(format!("invalid \"host\": {host}")))?;
        if parsed.path() != "/" || parsed.query().is_some() || parsed.fragment().is_some() {
            return Err(config_error(format!("invalid \"host\": {host}")));
        }
    }
    for (k, v) in &cfg.Headers {
        http::HeaderName::from_bytes(k.as_bytes())
            .map_err(|_| config_error(format!("invalid header in \"headers\": {k:?}")))?;
        HeaderValue::from_str(v)
            .map_err(|_| config_error(format!("invalid header in \"headers\": {k:?}")))?;
        let lower = k.to_ascii_lowercase();
        match lower.as_str() {
            "host" | "capsule-protocol" => {
                return Err(config_error(format!(
                    "\"headers\" can't contain \"{lower}\""
                )));
            }
            "authorization" if !cfg.User.is_empty() || !cfg.Pass.is_empty() => {
                return Err(config_error(
                    "\"headers\" can't contain \"authorization\" when \"user\" or \"pass\" is set",
                ));
            }
            _ => {}
        }
    }
    let mut headers = cfg.Headers.clone();
    if !cfg.User.is_empty() || !cfg.Pass.is_empty() {
        if cfg.User.contains(':') {
            return Err(config_error(format!("invalid \"user\": {}", cfg.User)));
        }
        let encoded =
            base64::engine::general_purpose::STANDARD.encode(format!("{}:{}", cfg.User, cfg.Pass));
        headers.insert("Authorization".to_string(), format!("Basic {encoded}"));
    }
    Ok(NormalizedConfig {
        host,
        path,
        headers,
        warp,
        keep_alive_period: cfg.Xmux.HKeepAlivePeriod,
    })
}

pub fn uses_http2(alpn: &[String]) -> bool {
    alpn.iter().any(|p| p == "h2") && !alpn.iter().any(|p| p == "h3")
}

pub fn server_versions(alpn: &[String]) -> (bool, bool) {
    let h2 = alpn.iter().any(|p| p == "h2");
    let h3 = alpn.iter().any(|p| p == "h3") || !h2;
    (h2, h3)
}

pub fn authority(host: &str, server_name: &str, port: u16) -> String {
    if !host.is_empty() {
        return host.to_string();
    }
    let host = server_name.trim_start_matches('[').trim_end_matches(']');
    if port == 443 {
        if let Ok(ip) = host.parse::<IpAddr>()
            && ip.is_ipv6()
        {
            return format!("[{host}]");
        }
        return host.to_string();
    }
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

pub fn local_addrs(assigned: &[AssignedAddress]) -> Vec<IpAddr> {
    let mut local = Vec::new();
    let mut has4 = false;
    let mut has6 = false;
    for a in assigned {
        if a.Rejected() {
            continue;
        }
        let full = if a.IPPrefix.addr().is_ipv4() { 32 } else { 128 };
        let addr = if u16::from(a.IPPrefix.prefix_len()) != full {
            let Some(addr) = next_addr(a.IPPrefix.network()) else {
                continue;
            };
            addr
        } else {
            a.IPPrefix.addr()
        };
        if addr.is_ipv4() && !has4 {
            has4 = true;
            local.push(addr);
        } else if addr.is_ipv6() && !has6 {
            has6 = true;
            local.push(addr);
        }
    }
    local
}

fn next_addr(ip: IpAddr) -> Option<IpAddr> {
    match ip {
        IpAddr::V4(v) => v
            .octets()
            .checked_increment()
            .map(|o| IpAddr::V4(Ipv4Addr::from(o))),
        IpAddr::V6(v) => v
            .octets()
            .checked_increment()
            .map(|o| IpAddr::V6(Ipv6Addr::from(o))),
    }
}

trait OctetsExt: Sized {
    fn checked_increment(self) -> Option<Self>;
}

impl OctetsExt for [u8; 4] {
    fn checked_increment(mut self) -> Option<Self> {
        for byte in self.iter_mut().rev() {
            let (value, overflow) = byte.overflowing_add(1);
            *byte = value;
            if !overflow {
                return Some(self);
            }
        }
        None
    }
}

impl OctetsExt for [u8; 16] {
    fn checked_increment(mut self) -> Option<Self> {
        for byte in self.iter_mut().rev() {
            let (value, overflow) = byte.overflowing_add(1);
            *byte = value;
            if !overflow {
                return Some(self);
            }
        }
        None
    }
}

pub fn set_user_agent(headers: &mut HeaderMap) {
    if !headers.contains_key(USER_AGENT) {
        headers.insert(USER_AGENT, HeaderValue::from_static("chrome"));
    }
    let current = headers
        .get(USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    match current.as_str() {
        "" => {
            headers.remove(USER_AGENT);
        }
        "chrome" => {
            headers.insert(USER_AGENT, HeaderValue::from_static(ChromeUA));
        }
        "firefox" => {
            headers.insert(USER_AGENT, HeaderValue::from_static(FirefoxUA));
        }
        "safari" => {
            headers.insert(USER_AGENT, HeaderValue::from_static(SafariUA));
        }
        "edge" => {
            let ua = format!("{ChromeUA} Edg/157.0.0.0");
            if let Ok(value) = HeaderValue::from_str(&ua) {
                headers.insert(USER_AGENT, value);
            }
        }
        "curl" => {
            headers.insert(USER_AGENT, HeaderValue::from_static(CurlUA));
        }
        "golang" => {
            headers.remove(USER_AGENT);
        }
        _ => {}
    }
}

#[derive(Debug, Clone)]
pub struct PathMatcher {
    path: String,
    query: Vec<(String, String)>,
}

impl PathMatcher {
    pub fn new(input: &str) -> Result<Self> {
        if !input.starts_with('/') {
            return Err(config_error(format!("invalid path: {input}")));
        }
        let url = url::Url::parse(&format!("https://masque.invalid{input}"))
            .map_err(|_| config_error(format!("invalid path: {input}")))?;
        let mut query: Vec<(String, String)> =
            url::form_urlencoded::parse(url.query().unwrap_or("").as_bytes())
                .map(|(k, v)| (k.into_owned(), v.into_owned()))
                .collect();
        query.sort();
        Ok(Self {
            path: percent_decode(url.path()),
            query,
        })
    }

    pub fn matches(&self, uri: &Uri) -> bool {
        let Some(pq) = uri.path_and_query().map(|p| p.as_str()) else {
            return false;
        };
        let Ok(url) = url::Url::parse(&format!("https://masque.invalid{pq}")) else {
            return false;
        };
        if percent_decode(url.path()) != self.path {
            return false;
        }
        let mut query: Vec<(String, String)> =
            url::form_urlencoded::parse(url.query().unwrap_or("").as_bytes())
                .map(|(k, v)| (k.into_owned(), v.into_owned()))
                .collect();
        query.sort();
        query == self.query
    }
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (
                (bytes[i + 1] as char).to_digit(16),
                (bytes[i + 2] as char).to_digit(16),
            )
        {
            out.push((hi * 16 + lo) as u8);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn h2_client_tls(tls: &TLSConfig) -> Result<crate::tls::TlsClient> {
    let mut cfg = tls.clone();
    cfg.ALPN = vec!["h2".to_string()];
    crate::tls::TlsClient::new(&cfg)
}

fn parse_tls_server_name(name: &str) -> Result<rustls::pki_types::ServerName<'static>> {
    let name = name
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(name);
    rustls::pki_types::ServerName::try_from(name)
        .map(|name| name.to_owned())
        .map_err(|_| XrayError::Config(format!("invalid TLS server name {name:?}")))
}

struct WarpTlsStream {
    stream: tokio_rustls::client::TlsStream<BoxedStream>,
    sni: Option<String>,
}

impl AsyncRead for WarpTlsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for WarpTlsStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

impl AsyncStream for WarpTlsStream {
    fn original_dst(&self) -> Option<std::net::SocketAddr> {
        self.stream.get_ref().0.original_dst()
    }

    fn local_addr(&self) -> Option<std::net::SocketAddr> {
        self.stream.get_ref().0.local_addr()
    }

    fn peer_addr(&self) -> Option<std::net::SocketAddr> {
        self.stream.get_ref().0.peer_addr()
    }

    fn alpn(&self) -> Option<&[u8]> {
        self.stream.get_ref().1.alpn_protocol()
    }

    fn server_name(&self) -> Option<&str> {
        self.sni.as_deref()
    }
}

/// Connect a TLS stream for MASQUE over HTTP/2, applying WARP client auth and
/// SPKI pinning when configured.
pub(crate) async fn h2_connect(
    tls: &TLSConfig,
    warp: Option<&Warp>,
    io: BoxedStream,
    server_name: &str,
) -> Result<BoxedStream> {
    let Some(warp) = warp else {
        return h2_client_tls(tls)?.connect(io, server_name, false).await;
    };
    let config = warp::client_config(tls, warp, &tls.ALPN, false)?;
    let name = parse_tls_server_name(server_name)?;
    let sni = match &name {
        rustls::pki_types::ServerName::DnsName(dns) => Some(dns.as_ref().to_owned()),
        _ => None,
    };
    let connector = tokio_rustls::TlsConnector::from(config);
    let stream = connector
        .connect(name, io)
        .await
        .map_err(|error| XrayError::Tls(error.to_string()))?;
    if let Some(alpn) = stream.get_ref().1.alpn_protocol()
        && alpn != b"h2"
    {
        return Err(XrayError::Tls(format!(
            "the server negotiated {:?} instead of h2",
            String::from_utf8_lossy(alpn)
        )));
    }
    Ok(Box::new(WarpTlsStream { stream, sni }))
}

pub fn h2_server_tls(tls: &TLSConfig) -> Result<crate::tls::TlsServer> {
    let mut cfg = tls.clone();
    cfg.ALPN = vec!["h2".to_string()];
    crate::tls::TlsServer::new(&cfg)
}

pub fn masque_h3_transport_config(
    quic: Option<&QuicParamsConfig>,
    keep_alive_secs: i64,
    client: bool,
) -> Result<Arc<quinn::TransportConfig>> {
    let mut transport = quinn::TransportConfig::default();
    transport.initial_mtu(initialPacketSize);
    transport.congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()));
    let idle = match quic.map(|q| q.MaxIdleTimeout).unwrap_or(0) {
        0 => 30,
        other => other,
    };
    if idle > 0 {
        let timeout = quinn::IdleTimeout::try_from(Duration::from_secs(idle as u64))
            .map_err(|_| config_error("quicParams.maxIdleTimeout is out of range"))?;
        transport.max_idle_timeout(Some(timeout));
    }
    let streams = quic.map(|q| q.MaxIncomingStreams).unwrap_or(0);
    if streams > 0 {
        transport.max_concurrent_bidi_streams(
            quinn::VarInt::from_u64(streams as u64)
                .map_err(|_| config_error("quicParams.maxIncomingStreams is out of range"))?,
        );
    } else if client {
        transport.max_concurrent_bidi_streams(quinn::VarInt::from_u64(100_000).expect("varint"));
    } else {
        transport.max_concurrent_bidi_streams(quinn::VarInt::from_u64(100).expect("varint"));
    }
    let keep_alive = match quic.map(|q| q.KeepAlivePeriod).unwrap_or(0) {
        0 if client => {
            if keep_alive_secs == 0 {
                Some(Duration::from_secs(QuicgoH3KeepAlivePeriod as u64))
            } else if keep_alive_secs > 0 {
                Some(Duration::from_secs(keep_alive_secs as u64))
            } else {
                None
            }
        }
        n if n > 0 => Some(Duration::from_secs(n as u64)),
        _ => None,
    };
    transport.keep_alive_interval(keep_alive);
    if quic.is_some_and(|q| q.DisablePathMTUDiscovery) {
        transport.mtu_discovery_config(None);
    }
    if quic.is_some_and(|q| q.DisableGSO) {
        transport.enable_segmentation_offload(false);
    }
    Ok(Arc::new(transport))
}

pub fn h3_client_config(
    tls: &TLSConfig,
    quic: Option<&QuicParamsConfig>,
    keep_alive_secs: i64,
    warp: Option<&Warp>,
) -> Result<quinn::ClientConfig> {
    let mut cfg = tls.clone();
    cfg.ALPN = vec!["h3".to_string()];
    let mut client = if let Some(warp) = warp {
        let config = warp::client_config(&cfg, warp, &cfg.ALPN, true)?;
        let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(config)
            .map_err(|error| XrayError::Tls(error.to_string()))?;
        quinn::ClientConfig::new(Arc::new(crypto))
    } else {
        crate::splithttp::h3_client_config(&cfg, quic, keep_alive_secs)?
    };
    client.transport_config(masque_h3_transport_config(quic, keep_alive_secs, true)?);
    Ok(client)
}

pub fn h3_server_config(
    tls: &TLSConfig,
    quic: Option<&QuicParamsConfig>,
) -> Result<quinn::ServerConfig> {
    let mut cfg = tls.clone();
    cfg.ALPN = vec!["h3".to_string()];
    let mut server = crate::splithttp::h3_server_config(&cfg, quic)?;
    server.transport_config(masque_h3_transport_config(quic, 0, false)?);
    Ok(server)
}

#[derive(Debug, Deserialize)]
struct FinalMaskUdpOnly {
    #[serde(default)]
    udp: Vec<Mask>,
}

/// Extract and validate the configured UDP finalmask chain for MASQUE.
pub(crate) fn udp_masks(stream: &StreamConfig) -> Result<Vec<Mask>> {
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
                .map_err(|error| config_error(format!("masque invalid finalmask.udp: {error}")))?;
            parsed.udp
        }
    };
    if !udp.is_empty() {
        crate::finalmask::udp::ValidateUdpMasks(&udp)?;
    }
    Ok(udp)
}
