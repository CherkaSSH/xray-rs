#![allow(non_snake_case, non_camel_case_types, non_upper_case_globals)]
//! CONNECT-IP HTTP request validation. Ported from `connectip/request.go`.

use http::{HeaderMap, HeaderName, HeaderValue, Method, Uri};
use xray_common::{Result, XrayError};

pub const requestProtocol: &str = "connect-ip";
pub const capsuleProtocolHeaderValue: &str = "?1";
pub const capsuleProtocolHeader: &str = "capsule-protocol";
/// HTTP/3 draft-00 datagram setting identifier.
pub const SettingDatagramDraft00: u64 = 0x276;
pub(crate) const cloudflareProtocol: &str = "cf-connect-ip";
pub(crate) const cfConnectProtoHeader: &str = "cf-connect-proto";
pub(crate) const pqEnabledHeader: &str = "pq-enabled";

fn err(msg: impl Into<String>) -> XrayError {
    XrayError::Protocol(msg.into())
}

/// Build the extended CONNECT request for an absolute `https://` proxy URL.
pub fn NewRequest(raw_url: &str) -> Result<http::Request<()>> {
    if raw_url.contains('{') || raw_url.contains('}') {
        return Err(err(
            "connect-ip: IP flow forwarding not supported: URL contains a URI Template expression",
        ));
    }
    let url = url::Url::parse(raw_url)
        .map_err(|e| err(format!("connect-ip: failed to create request: {e}")))?;
    if url.scheme() != "https" || url.host_str().is_none() || !url.path().starts_with('/') {
        return Err(err(format!(
            "connect-ip: invalid proxy URL {raw_url:?}: expected an absolute https URL with a host and a path"
        )));
    }
    let uri: Uri = raw_url
        .parse()
        .map_err(|e| err(format!("connect-ip: failed to create request: {e}")))?;
    let mut request = http::Request::builder()
        .method(Method::CONNECT)
        .uri(uri)
        .body(())
        .map_err(|e| err(format!("connect-ip: failed to create request: {e}")))?;
    request.headers_mut().insert(
        capsuleProtocolHeader,
        capsuleProtocolHeaderValue.parse().expect("valid header"),
    );
    Ok(request)
}

/// Parsed CONNECT-IP proxy request.
#[derive(Debug, Clone, Default)]
pub struct ProxyRequest {
    /// HTTP/2 request body is read from the request stream itself; this marker
    /// keeps the Go type available to callers.
    pub _private: (),
}

#[derive(Debug)]
pub struct ProxyRequestParseError {
    pub HTTPStatus: u16,
    pub Err: String,
}

impl std::fmt::Display for ProxyRequestParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.Err)
    }
}

impl std::error::Error for ProxyRequestParseError {}

fn parse_error(status: u16, msg: impl Into<String>) -> ProxyRequestParseError {
    ProxyRequestParseError {
        HTTPStatus: status,
        Err: msg.into(),
    }
}

fn is_capsule_protocol_enabled(values: &[&str]) -> bool {
    let joined = values.join(",");
    let v = joined.trim();
    v == capsuleProtocolHeaderValue || v.starts_with("?1;")
}

/// Validate an incoming HTTP request as a CONNECT-IP extended CONNECT request.
pub fn ParseProxyRequest(
    method: &Method,
    protocol: Option<&str>,
    headers: &HeaderMap,
    proto_major: u8,
) -> std::result::Result<ProxyRequest, ProxyRequestParseError> {
    if *method != Method::CONNECT {
        return Err(parse_error(
            405,
            format!("expected CONNECT request, got {method}"),
        ));
    }
    let protocol = protocol.unwrap_or("");
    if protocol != requestProtocol {
        return Err(parse_error(501, format!("unexpected protocol: {protocol}")));
    }
    let values: Vec<&str> = headers
        .get_all(capsuleProtocolHeader)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    if values.is_empty() {
        return Err(parse_error(400, "missing Capsule-Protocol header"));
    }
    if !is_capsule_protocol_enabled(&values) {
        let rendered = format!(
            "[{}]",
            values
                .iter()
                .map(|v| format!("\"{v}\""))
                .collect::<Vec<_>>()
                .join(" ")
        );
        return Err(parse_error(
            400,
            format!("invalid capsule header value: {rendered}"),
        ));
    }
    let _ = proto_major;
    Ok(ProxyRequest { _private: () })
}

/// Convert a CONNECT-IP HTTP/2 request into Cloudflare's bare-connection
/// form: no `Capsule-Protocol`/`:protocol`, `Cf-Connect-Proto`, `Pq-Enabled`,
/// and an explicit `:443` authority when the host has no port.
pub(crate) fn applyCloudflareHTTP2(request: &mut http::Request<()>) -> Result<()> {
    let headers = request.headers_mut();
    headers.remove(capsuleProtocolHeader);
    headers.insert(
        HeaderName::from_static(cfConnectProtoHeader),
        HeaderValue::from_static(cloudflareProtocol),
    );
    headers.insert(
        HeaderName::from_static(pqEnabledHeader),
        HeaderValue::from_static("false"),
    );
    if let Some(authority) = request.uri().authority()
        && authority.port().is_none()
    {
        let host = authority.host().to_string();
        let authority = format!("{host}:443")
            .parse::<http::uri::Authority>()
            .map_err(|e| err(format!("connect-ip: invalid authority: {e}")))?;
        let mut parts = request.uri().clone().into_parts();
        parts.authority = Some(authority);
        *request.uri_mut() =
            Uri::from_parts(parts).map_err(|e| err(format!("connect-ip: invalid URI: {e}")))?;
    }
    Ok(())
}
