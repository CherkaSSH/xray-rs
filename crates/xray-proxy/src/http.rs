//! HTTP proxy requests and CONNECT tunnels, also used by mixed SOCKS listeners.

use crate::{
    Dispatcher, InboundHandler, OutboundHandler, ProxyBuildContext, SessionContext, serve,
};
use ::http::{
    HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode, Uri,
    header::{CONNECTION, CONTENT_LENGTH, HOST, PROXY_AUTHORIZATION, TRANSFER_ENCODING},
    uri::Authority,
};
use async_trait::async_trait;
use base64::{Engine, engine::general_purpose::STANDARD};
use bytes::Bytes;
use http_body_util::Empty;
use hyper::{client::conn::http2, upgrade::Upgraded};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rand::seq::SliceRandom;
use std::{
    collections::HashMap,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use subtle::ConstantTimeEq;
use tokio::{
    io::{
        AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt,
        BufReader, ReadBuf,
    },
    sync::Mutex,
    time::timeout,
};
use tokio_util::{sync::CancellationToken, task::AbortOnDropHandle};
use xray_common::{
    AsyncStream, BoxedStream, Destination, Network, Result, SniffProtocol, XrayError,
    log::{AccessMessage, AccessStatus, RecordAccess, RecordGeneral, Severity},
    prefixed,
};
use xray_config::{
    HTTPClientConfig, HTTPServerConfig, InboundDetourConfig, OutboundDetourConfig, PasswordAccount,
};
use xray_transport::{Dialer, build_dialer};

const HEADER_LIMIT: usize = 64 * 1024;
const HANDSHAKE: Duration = Duration::from_secs(60);
const BAD_REQUEST: &[u8] = b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\nProxy-Connection: close\r\nContent-Length: 0\r\n\r\n";
const AUTH_REQUIRED: &[u8] = b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"proxy\"\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
const BAD_GATEWAY: &[u8] =
    b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
const UNAVAILABLE: &[u8] = b"HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nProxy-Connection: close\r\nContent-Length: 0\r\n\r\n";

fn log_general(severity: Severity, content: &str) {
    RecordGeneral(
        severity,
        xray_common::log::CurrentSessionID(),
        "proxy/http",
        content,
    );
}

fn error_reason(error: &XrayError) -> String {
    match error {
        XrayError::Auth(message)
        | XrayError::Protocol(message)
        | XrayError::Config(message)
        | XrayError::Routing(message)
        | XrayError::Dns(message)
        | XrayError::Tls(message)
        | XrayError::Unsupported(message) => message.clone(),
        XrayError::Io(error) => error.to_string(),
        XrayError::Timeout => "timeout".into(),
        XrayError::Closed => "closed".into(),
    }
}

fn reject(source: SocketAddr, reason: &str, email: Option<&str>) {
    RecordAccess(AccessMessage {
        From: source.to_string(),
        To: String::new(),
        Status: AccessStatus::Rejected,
        Reason: reason.to_owned(),
        Email: email.unwrap_or_default().to_owned(),
        Detour: String::new(),
    });
}

struct Inbound {
    cfg: InboundDetourConfig,
    server: Arc<Server>,
}

pub(crate) struct Server {
    tag: String,
    level: u32,
    accounts: HashMap<String, String>,
    transparent: bool,
}

pub fn NewServer(
    cfg: &InboundDetourConfig,
    _ctx: &ProxyBuildContext,
) -> Result<Arc<dyn InboundHandler>> {
    let settings: HTTPServerConfig = cfg.settings_as()?;
    Ok(Arc::new(Inbound {
        cfg: cfg.clone(),
        server: Arc::new(Server::new(
            cfg.Tag.clone(),
            settings.UserLevel,
            settings.Accounts,
            settings.Transparent,
        )),
    }))
}

#[async_trait]
impl InboundHandler for Inbound {
    fn tag(&self) -> &str {
        &self.cfg.Tag
    }

    async fn start(
        &self,
        dispatcher: Arc<dyn Dispatcher>,
        cancel: CancellationToken,
    ) -> Result<()> {
        let server = self.server.clone();
        serve::serve_tcp(&self.cfg, cancel, move |stream, source| {
            let server = server.clone();
            let dispatcher = dispatcher.clone();
            async move { server.handle(stream, source, dispatcher).await }
        })
        .await
    }
}

impl Server {
    pub(crate) fn new(
        tag: String,
        level: u32,
        accounts: Vec<PasswordAccount>,
        transparent: bool,
    ) -> Self {
        Self {
            tag,
            level,
            accounts: accounts
                .into_iter()
                .map(|a| (a.Username, a.Password))
                .collect(),
            transparent,
        }
    }

    pub(crate) fn requires_auth(&self) -> bool {
        !self.accounts.is_empty()
    }

    pub(crate) fn valid_account(&self, user: &str, password: &[u8]) -> bool {
        self.accounts
            .get(user)
            .is_some_and(|p| p.as_bytes().ct_eq(password).into())
    }

    fn authenticate(&self, headers: &HeaderMap) -> Option<String> {
        let auth = headers.get(PROXY_AUTHORIZATION)?.to_str().ok()?;
        let (scheme, encoded) = auth.split_once(' ')?;
        if !scheme.eq_ignore_ascii_case("basic") {
            return None;
        }
        let decoded = STANDARD.decode(encoded.trim()).ok()?;
        let colon = decoded.iter().position(|&b| b == b':')?;
        let username = std::str::from_utf8(&decoded[..colon]).ok()?;
        self.valid_account(username, &decoded[colon + 1..])
            .then(|| username.to_owned())
    }

    pub(crate) fn context(
        &self,
        source: SocketAddr,
        dest: Destination,
        user: Option<String>,
    ) -> SessionContext {
        let mut ctx = SessionContext::new(&self.tag, source, dest);
        ctx.user_level = self.level;
        ctx.user_email = user;
        ctx
    }

    fn request(&self, input: &[u8], source: SocketAddr) -> Result<ProxyRequest> {
        let mut fields = [httparse::EMPTY_HEADER; 128];
        let mut parsed = httparse::Request::new(&mut fields);
        if parsed.parse(input).map_err(|_| malformed())?.is_partial() {
            return Err(malformed());
        }
        let method = Method::from_bytes(parsed.method.ok_or_else(malformed)?.as_bytes())
            .map_err(|_| malformed())?;
        let raw_url = parsed.path.ok_or_else(malformed)?.to_owned();
        let mut headers = parse_headers(parsed.headers)?;
        let user = if self.requires_auth() {
            Some(
                self.authenticate(&headers)
                    .ok_or_else(|| XrayError::Auth("invalid username or password".into()))?,
            )
        } else {
            None
        };
        let host = headers
            .get(HOST)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default();
        log_general(
            Severity::Info,
            &format!("request to Method [{method}] Host [{host}] with URL [{raw_url}]"),
        );
        let uri: Uri = raw_url.parse().map_err(|_| malformed())?;
        let connect = method.as_str().eq_ignore_ascii_case("CONNECT");
        let authority = match uri.authority() {
            Some(authority) if connect || uri.scheme().is_some() => authority.clone(),
            None if self.transparent && !connect => {
                Authority::try_from(headers.get(HOST).ok_or_else(malformed)?.as_bytes())
                    .map_err(|_| malformed())?
            }
            _ => return Err(malformed()),
        };
        if authority.as_str().contains('@') || headers.get_all(HOST).iter().count() > 1 {
            return Err(malformed());
        }
        let port = if let Some(port) = authority.port_u16() {
            port
        } else if authority.as_str() != authority.host() {
            return Err(malformed());
        } else if uri
            .scheme_str()
            .is_some_and(|s| s.eq_ignore_ascii_case("https"))
        {
            443
        } else {
            80
        };
        let destination = Destination {
            Network: Network::TCP,
            Address: authority.host().parse()?,
            Port: port,
        };
        let mut ctx = self.context(source, destination, user);
        ctx.inbound_protocol = "http".into();
        if connect {
            return Ok(ProxyRequest::Connect(ctx));
        }
        let keep_alive = headers
            .get("proxy-connection")
            .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"keep-alive"));
        let body = Body::from_headers(&headers, Body::Empty)?;
        strip_hop_headers(&mut headers);
        headers.remove(HOST);
        ctx.sniffed_protocol = Some(SniffProtocol::Http);
        ctx.attrs
            .insert(":method".into(), method.as_str().to_ascii_uppercase());
        ctx.attrs.insert(":path".into(), uri.path().to_owned());
        for name in headers.keys() {
            if let Ok(value) = headers[name].to_str() {
                ctx.attrs.insert(name.to_string(), value.to_owned());
            }
        }
        // Xray masks the outgoing User-Agent when the client omitted one;
        // routing still observes the empty attribute.
        if !headers.contains_key("user-agent") {
            ctx.attrs.insert("user-agent".into(), String::new());
        }
        let path = uri.path_and_query().map_or("/", |path| path.as_str());
        let mut head =
            format!("{method} {path} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n")
                .into_bytes();
        append_headers(&mut head, &headers, body);
        Ok(ProxyRequest::Plain(
            ctx,
            PlainRequest {
                head,
                body,
                keep_alive,
                is_head: method == Method::HEAD,
            },
        ))
    }

    pub(crate) async fn handle(
        &self,
        stream: BoxedStream,
        source: SocketAddr,
        dispatcher: Arc<dyn Dispatcher>,
    ) -> Result<()> {
        let (reader, mut writer) = tokio::io::split(stream);
        let mut reader = BufReader::new(reader);
        let mut header = Vec::new();
        loop {
            let request = match timeout(HANDSHAKE, read_header(&mut reader, &mut header)).await {
                Err(_) => return Err(XrayError::Timeout),
                Ok(Err(XrayError::Closed)) if header.is_empty() => return Ok(()),
                Ok(Err(e)) => Err(e),
                Ok(Ok(())) => self.request(&header, source),
            };
            match request {
                Err(error @ XrayError::Auth(_)) => {
                    let reason = error_reason(&error);
                    reject(source, &reason, None);
                    log_general(Severity::Info, &format!("connection ends: {reason}"));
                    return write_head(&mut writer, AUTH_REQUIRED).await;
                }
                Err(error) => {
                    let reason = error_reason(&error);
                    reject(source, &reason, None);
                    log_general(Severity::Info, &format!("connection ends: {reason}"));
                    return write_head(&mut writer, BAD_REQUEST).await;
                }
                Ok(ProxyRequest::Connect(ctx)) => {
                    serve::handshake_complete();
                    write_head(&mut writer, b"HTTP/1.1 200 Connection established\r\n\r\n").await?;
                    let prefix = Bytes::copy_from_slice(reader.buffer());
                    let stream = reader.into_inner().unsplit(writer);
                    return dispatcher.dispatch_tcp(ctx, prefixed(stream, prefix)).await;
                }
                Ok(ProxyRequest::Plain(ctx, req)) => {
                    serve::handshake_complete();
                    let response_host = ctx.destination.to_string();
                    let PlainRequest {
                        head: request_head,
                        body: request_body,
                        keep_alive: request_keep_alive,
                        is_head,
                    } = req;
                    // Each absolute-form request gets a new dispatch, even if the
                    // client reuses this connection for another host or account.
                    let (proxy, upstream) = tokio::io::duplex(64 * 1024);
                    let mut dispatch = Box::pin(dispatcher.dispatch_tcp(ctx, Box::new(upstream)));
                    let (up_read, mut up_write) = tokio::io::split(proxy);
                    let mut up_read = BufReader::new(up_read);
                    let mut upload = Box::pin(async {
                        write_head(&mut up_write, &request_head).await?;
                        request_body.copy(&mut reader, &mut up_write).await?;
                        up_write.flush().await?;
                        Ok::<_, XrayError>(())
                    });
                    let mut response = Box::pin(read_response(&mut up_read, &mut writer));
                    let mut sent = false;
                    let mut dispatch_done = false;
                    let mut failed = false;
                    // Drive all three sides until the final response. A server
                    // may send 100 Continue or reject the upload before its end.
                    let reply = loop {
                        tokio::select! {
                            biased;
                            result = &mut dispatch, if !dispatch_done => {
                                dispatch_done = true;
                                failed = result.is_err();
                            }
                            result = &mut response => break result,
                            result = &mut upload, if !sent => {
                                if let Err(e) = result {
                                    break Err(e);
                                }
                                sent = true;
                            }
                        }
                    };
                    // Release the request/response futures before reusing the
                    // client writer and upstream reader for the response body.
                    drop(upload);
                    drop(response);
                    let mut reply = match reply {
                        Err(error) => {
                            log_general(
                                Severity::Warning,
                                &format!(
                                    "failed to read response from {}: {}",
                                    response_host,
                                    error_reason(&error)
                                ),
                            );
                            return write_head(
                                &mut writer,
                                if failed { BAD_GATEWAY } else { UNAVAILABLE },
                            )
                            .await;
                        }
                        Ok(response) => response,
                    };
                    let known_length = matches!(reply.status.as_u16(), 204 | 304)
                        || matches!(reply.body, Body::Length(_));
                    let body = if is_head || matches!(reply.status.as_u16(), 204 | 304) {
                        Body::Empty
                    } else {
                        reply.body
                    };
                    let keep_alive = sent && request_keep_alive && known_length;
                    strip_hop_headers(&mut reply.headers);
                    let mut head =
                        format!("HTTP/1.1 {} {}\r\n", reply.status.as_u16(), reply.reason)
                            .into_bytes();
                    if keep_alive {
                        head.extend_from_slice(b"Connection: keep-alive\r\nProxy-Connection: keep-alive\r\nKeep-Alive: timeout=60\r\n");
                    } else {
                        head.extend_from_slice(b"Connection: close\r\nProxy-Connection: close\r\n");
                    }
                    append_headers(
                        &mut head,
                        &reply.headers,
                        if is_head { reply.body } else { body },
                    );
                    write_head(&mut writer, &head).await?;
                    let mut download = Box::pin(body.copy(&mut up_read, &mut writer));
                    tokio::select! {
                        result = &mut download => result?,
                        _ = &mut dispatch, if !dispatch_done => (&mut download).await?,
                    }
                    drop(download);
                    writer.flush().await?;
                    if !keep_alive {
                        return Ok(());
                    }
                }
            }
        }
    }
}

enum ProxyRequest {
    Connect(SessionContext),
    Plain(SessionContext, PlainRequest),
}

struct PlainRequest {
    head: Vec<u8>,
    body: Body,
    keep_alive: bool,
    is_head: bool,
}

fn malformed() -> XrayError {
    XrayError::Protocol("malformed HTTP message".into())
}

async fn write_head(w: &mut (impl AsyncWrite + Unpin), head: &[u8]) -> Result<()> {
    w.write_all(head).await?;
    w.flush().await?;
    Ok(())
}

async fn read_line(
    reader: &mut (impl AsyncBufRead + Unpin),
    buf: &mut Vec<u8>,
    limit: usize,
) -> Result<()> {
    let available = limit.checked_sub(buf.len()).ok_or_else(malformed)?;
    let n = reader.take(available as u64).read_until(b'\n', buf).await?;
    if n == 0 {
        return Err(XrayError::Closed);
    }
    if n < 2 || !buf.ends_with(b"\r\n") {
        return Err(malformed());
    }
    Ok(())
}

async fn read_header(reader: &mut (impl AsyncBufRead + Unpin), buf: &mut Vec<u8>) -> Result<()> {
    buf.clear();
    loop {
        read_line(reader, buf, HEADER_LIMIT).await?;
        if buf.ends_with(b"\r\n\r\n") {
            return Ok(());
        }
    }
}

fn parse_headers(fields: &[httparse::Header<'_>]) -> Result<HeaderMap> {
    let mut headers = HeaderMap::with_capacity(fields.len());
    for field in fields {
        let name = HeaderName::from_bytes(field.name.as_bytes()).map_err(|_| malformed())?;
        let value = HeaderValue::from_bytes(field.value).map_err(|_| malformed())?;
        headers.append(name, value);
    }
    Ok(headers)
}

fn strip_hop_headers(headers: &mut HeaderMap) {
    let named: Vec<_> = headers
        .get_all(CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .filter_map(|name| HeaderName::from_bytes(name.trim().as_bytes()).ok())
        .collect();
    for name in named {
        headers.remove(name);
    }
    for name in [
        "connection",
        "proxy-connection",
        "proxy-authenticate",
        "proxy-authorization",
        "keep-alive",
        "te",
        "trailer",
        "trailers",
        "transfer-encoding",
        "upgrade",
    ] {
        headers.remove(name);
    }
}

fn append_headers(buf: &mut Vec<u8>, headers: &HeaderMap, framing: Body) {
    for (name, value) in headers {
        if name == CONTENT_LENGTH || name == TRANSFER_ENCODING {
            continue;
        }
        buf.extend_from_slice(name.as_str().as_bytes());
        buf.extend_from_slice(b": ");
        buf.extend_from_slice(value.as_bytes());
        buf.extend_from_slice(b"\r\n");
    }
    match framing {
        Body::Chunked => buf.extend_from_slice(b"Transfer-Encoding: chunked\r\n"),
        Body::Length(n) => buf.extend_from_slice(format!("Content-Length: {n}\r\n").as_bytes()),
        Body::Empty | Body::UntilClose => {}
    }
    buf.extend_from_slice(b"\r\n");
}

#[derive(Clone, Copy)]
enum Body {
    Empty,
    Length(u64),
    Chunked,
    UntilClose,
}

impl Body {
    fn from_headers(headers: &HeaderMap, default: Self) -> Result<Self> {
        // Never forward ambiguous framing, including duplicate TE or CL.
        if headers.get_all(CONTENT_LENGTH).iter().count() > 1
            || headers.get_all(TRANSFER_ENCODING).iter().count() > 1
        {
            return Err(malformed());
        }
        match (headers.get(CONTENT_LENGTH), headers.get(TRANSFER_ENCODING)) {
            (None, None) => Ok(default),
            (None, Some(te)) if te.as_bytes().eq_ignore_ascii_case(b"chunked") => Ok(Self::Chunked),
            (Some(len), None) if len.as_bytes().iter().all(u8::is_ascii_digit) => Ok(Self::Length(
                len.to_str()
                    .map_err(|_| malformed())?
                    .parse()
                    .map_err(|_| malformed())?,
            )),
            _ => Err(malformed()),
        }
    }

    async fn copy(
        self,
        reader: &mut (impl AsyncBufRead + Unpin),
        writer: &mut (impl AsyncWrite + Unpin),
    ) -> Result<()> {
        match self {
            Self::Empty => Ok(()),
            Self::Length(n) => copy_exact(reader, writer, n).await,
            Self::UntilClose => {
                tokio::io::copy(reader, writer).await?;
                Ok(())
            }
            Self::Chunked => {
                let mut line = Vec::new();
                loop {
                    line.clear();
                    read_line(reader, &mut line, 8192).await?;
                    let digits = line[..line.len() - 2]
                        .split(|b| *b == b';')
                        .next()
                        .ok_or_else(malformed)?;
                    if !digits.iter().all(u8::is_ascii_hexdigit) {
                        return Err(malformed());
                    }
                    let n = u64::from_str_radix(
                        std::str::from_utf8(digits).map_err(|_| malformed())?,
                        16,
                    )
                    .map_err(|_| malformed())?;
                    if n == 0 {
                        // Trailer fields are hop-by-hop. Consume but don't relay them.
                        line.clear();
                        loop {
                            let start = line.len();
                            read_line(reader, &mut line, HEADER_LIMIT).await?;
                            if line.len() == start + 2 {
                                break;
                            }
                        }
                        writer.write_all(b"0\r\n\r\n").await?;
                        return Ok(());
                    }
                    writer.write_all(digits).await?;
                    writer.write_all(b"\r\n").await?;
                    copy_exact(reader, writer, n).await?;
                    if reader.read_u16().await? != 0x0d0a {
                        return Err(malformed());
                    }
                    writer.write_all(b"\r\n").await?;
                    writer.flush().await?;
                }
            }
        }
    }
}

async fn copy_exact(
    r: &mut (impl AsyncRead + Unpin),
    w: &mut (impl AsyncWrite + Unpin),
    n: u64,
) -> Result<()> {
    if tokio::io::copy(&mut r.take(n), w).await? != n {
        return Err(malformed());
    }
    Ok(())
}

struct Response {
    status: StatusCode,
    reason: String,
    headers: HeaderMap,
    body: Body,
}

async fn read_response(
    reader: &mut (impl AsyncBufRead + Unpin),
    writer: &mut (impl AsyncWrite + Unpin),
) -> Result<Response> {
    let mut buf = Vec::new();
    for _ in 0..16 {
        read_header(reader, &mut buf).await?;
        let mut fields = [httparse::EMPTY_HEADER; 128];
        let mut parsed = httparse::Response::new(&mut fields);
        if parsed.parse(&buf).map_err(|_| malformed())?.is_partial() {
            return Err(malformed());
        }
        let status =
            StatusCode::from_u16(parsed.code.ok_or_else(malformed)?).map_err(|_| malformed())?;
        if status.is_informational() {
            if status == StatusCode::SWITCHING_PROTOCOLS || buf.len() > 1024 {
                return Err(malformed());
            }
            write_head(writer, &buf).await?;
            continue;
        }
        let headers = parse_headers(parsed.headers)?;
        let body = Body::from_headers(&headers, Body::UntilClose)?;
        return Ok(Response {
            status,
            reason: parsed.reason.unwrap_or_default().into(),
            headers,
            body,
        });
    }
    Err(malformed())
}

struct Outbound {
    tag: String,
    transport: Arc<dyn Dialer>,
    servers: Vec<Remote>,
}

struct Remote {
    address: Destination,
    headers: HeaderMap,
    templates: Vec<(HeaderName, String)>,
    h2: Mutex<Option<Arc<H2Connection>>>,
}

pub fn NewClient(
    cfg: &OutboundDetourConfig,
    ctx: &ProxyBuildContext,
) -> Result<Arc<dyn OutboundHandler>> {
    let settings: HTTPClientConfig = cfg.settings_as()?;
    let mut servers = Vec::new();
    for endpoint in settings.endpoints() {
        let address = Destination {
            Network: Network::TCP,
            Address: endpoint.Address.parse()?,
            Port: endpoint.Port,
        };
        for account in endpoint.accounts() {
            let mut headers = HeaderMap::new();
            let mut templates = Vec::new();
            if !account.Username.is_empty() {
                let encoded = STANDARD.encode(format!("{}:{}", account.Username, account.Password));
                let mut value =
                    HeaderValue::from_str(&format!("Basic {encoded}")).map_err(|_| malformed())?;
                value.set_sensitive(true);
                headers.insert(PROXY_AUTHORIZATION, value);
            }
            for (name, value) in &endpoint.Headers {
                let name = HeaderName::from_bytes(name.as_bytes())
                    .map_err(|_| XrayError::Config("invalid HTTP proxy header name".into()))?;
                if value.contains("{{") {
                    templates.push((name, value.clone()));
                } else {
                    headers.insert(
                        name,
                        HeaderValue::from_str(value).map_err(|_| {
                            XrayError::Config("invalid HTTP proxy header value".into())
                        })?,
                    );
                }
            }
            servers.push(Remote {
                address: address.clone(),
                headers,
                templates,
                h2: Mutex::new(None),
            });
        }
    }
    Ok(Arc::new(Outbound {
        tag: cfg.Tag.clone(),
        servers,
        transport: build_dialer(cfg.StreamSetting.as_ref(), ctx.base_dialer.clone())?,
    }))
}

fn expand(template: &str, source: SocketAddr, target: &Destination) -> Result<HeaderValue> {
    let mut text = template;
    let mut value = String::new();
    let source = Destination::from_socket(Network::TCP, source);
    while let Some((before, rest)) = text.split_once("{{") {
        value.push_str(before);
        let (field, after) = rest
            .split_once("}}")
            .ok_or_else(|| XrayError::Config("unterminated HTTP header template".into()))?;
        let (dest, field) = if let Some(field) = field.trim().strip_prefix(".Source") {
            (&source, field)
        } else if let Some(field) = field.trim().strip_prefix(".Target") {
            (target, field)
        } else {
            return Err(XrayError::Config(
                "unknown HTTP header template variable".into(),
            ));
        };
        value.push_str(&match field {
            "" | ".String" => dest.to_string(),
            ".Address" | ".Address.String" => dest.Address.to_string(),
            ".Port" | ".Port.String" => dest.Port.to_string(),
            ".NetAddr" => dest.NetAddr(),
            ".Network" | ".Network.String" => "tcp".to_owned(),
            _ => {
                return Err(XrayError::Config(
                    "unknown HTTP header template field".into(),
                ));
            }
        });
        text = after;
    }
    value.push_str(text);
    HeaderValue::from_str(&value)
        .map_err(|_| XrayError::Config("invalid HTTP proxy header value".into()))
}

impl Outbound {
    async fn connect(&self, target: &Destination, source: SocketAddr) -> Result<BoxedStream> {
        let remote = self
            .servers
            .choose(&mut rand::thread_rng())
            .ok_or_else(|| XrayError::Config("missing HTTP proxy".into()))?;
        let mut headers = remote.headers.clone();
        for (name, template) in &remote.templates {
            headers.insert(name.clone(), expand(template, source, target)?);
        }
        headers.remove(HOST);
        let authority: Authority = target.NetAddr().parse().map_err(|_| malformed())?;
        let cached = remote.h2.lock().await.clone();
        if let Some(h2) = cached.filter(|h2| !h2.sender.is_closed()) {
            return h2.connect(authority, headers).await;
        }
        let stream = self.transport.Dial(&remote.address).await?;
        match stream.alpn() {
            None | Some(b"" | b"http/1.1") => connect_http1(stream, &authority, &headers).await,
            Some(b"h2") => {
                let h2 = H2Connection::new(stream).await?;
                let tunnel = h2.clone().connect(authority, headers).await?;
                *remote.h2.lock().await = Some(h2);
                Ok(tunnel)
            }
            Some(_) => Err(XrayError::Protocol("unexpected HTTP proxy ALPN".into())),
        }
    }
}

#[async_trait]
impl OutboundHandler for Outbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    async fn dial_tcp(&self, dest: &Destination) -> Result<BoxedStream> {
        timeout(HANDSHAKE, self.connect(dest, SocketAddr::from(([0; 4], 0))))
            .await
            .map_err(|_| XrayError::Timeout)?
    }

    async fn handle_tcp(&self, ctx: SessionContext, mut stream: BoxedStream) -> Result<()> {
        let mut remote = timeout(HANDSHAKE, self.connect(&ctx.destination, ctx.source))
            .await
            .map_err(|_| XrayError::Timeout)??;
        xray_common::copy_bidirectional_adaptive(&mut stream, &mut remote).await?;
        Ok(())
    }
}

fn check_status(status: StatusCode) -> Result<()> {
    match status {
        StatusCode::OK => Ok(()),
        StatusCode::PROXY_AUTHENTICATION_REQUIRED => Err(XrayError::Auth(
            "Proxy responded with non 200 code: 407 Proxy Authentication Required".into(),
        )),
        _ => Err(XrayError::Protocol(format!(
            "Proxy responded with non 200 code: {status}"
        ))),
    }
}

async fn connect_http1(
    mut stream: BoxedStream,
    authority: &Authority,
    headers: &HeaderMap,
) -> Result<BoxedStream> {
    let mut head = format!(
        "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Connection: Keep-Alive\r\n"
    )
    .into_bytes();
    append_headers(&mut head, headers, Body::Empty);
    write_head(&mut stream, &head).await?;
    let mut reader = BufReader::new(stream);
    let response = read_response(&mut reader, &mut tokio::io::sink()).await?;
    check_status(response.status)?;
    // The peer may coalesce the CONNECT response and an SMTP/FTP greeting.
    let early = Bytes::copy_from_slice(reader.buffer());
    Ok(prefixed(reader.into_inner(), early))
}

struct H2Connection {
    sender: http2::SendRequest<Empty<Bytes>>,
    _driver: AbortOnDropHandle<()>,
}

fn h2_error(e: hyper::Error) -> XrayError {
    XrayError::Protocol(format!("HTTP/2 CONNECT: {e}"))
}

impl H2Connection {
    async fn new(stream: BoxedStream) -> Result<Arc<Self>> {
        let (sender, connection) = http2::Builder::new(TokioExecutor::new())
            .initial_stream_window_size(6 << 20)
            .initial_connection_window_size(15 << 20)
            .handshake(TokioIo::new(stream))
            .await
            .map_err(h2_error)?;
        let driver = tokio::spawn(async move {
            if let Err(err) = connection.await {
                log_general(Severity::Debug, &format!("connection ends: {err}"));
            }
        });
        Ok(Arc::new(Self {
            sender,
            _driver: AbortOnDropHandle::new(driver),
        }))
    }

    async fn connect(
        self: Arc<Self>,
        authority: Authority,
        mut headers: HeaderMap,
    ) -> Result<BoxedStream> {
        let mut request = Request::builder()
            .method(Method::CONNECT)
            .uri(authority)
            .body(Empty::new())
            .map_err(|_| malformed())?;
        for name in [
            "connection",
            "proxy-connection",
            "upgrade",
            "keep-alive",
            "transfer-encoding",
            "content-length",
            "accept-encoding",
        ] {
            headers.remove(name);
        }
        *request.headers_mut() = headers;
        let mut sender = self.sender.clone();
        sender.ready().await.map_err(h2_error)?;
        let response = sender.send_request(request).await.map_err(h2_error)?;
        check_status(response.status())?;
        let stream = hyper::upgrade::on(response).await.map_err(h2_error)?;
        Ok(Box::new(H2Stream {
            inner: TokioIo::new(stream),
            _connection: self,
        }))
    }
}

struct H2Stream {
    inner: TokioIo<Upgraded>,
    _connection: Arc<H2Connection>,
}
impl AsyncStream for H2Stream {}
impl AsyncRead for H2Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}
impl AsyncWrite for H2Stream {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::socks::test_log;
    use async_trait::async_trait;
    use xray_common::{Address, PacketConn};

    #[derive(Default)]
    struct Collect(Vec<u8>);
    impl AsyncWrite for Collect {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.0.extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn read_response_forwards_continue_and_parses_final() -> Result<()> {
        let payload =
            b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
        let mut reader = BufReader::new(payload.as_slice());
        let mut forwarded = Collect::default();
        let response = read_response(&mut reader, &mut forwarded).await?;
        assert_eq!(response.status, StatusCode::OK);
        assert_eq!(response.reason, "OK");
        assert_eq!(forwarded.0.as_slice(), b"HTTP/1.1 100 Continue\r\n\r\n");
        let mut body = Collect::default();
        response.body.copy(&mut reader, &mut body).await?;
        assert_eq!(body.0.as_slice(), b"hello");
        Ok(())
    }

    #[tokio::test]
    async fn read_response_rejects_early_newline_without_panicking() {
        let payload = b"X\nHTTP/1.1 100 Continue\r\n\r\n".as_slice();
        let mut reader = BufReader::new(payload);
        let mut forwarded = Collect::default();
        assert!(read_response(&mut reader, &mut forwarded).await.is_err());
    }

    fn account() -> PasswordAccount {
        PasswordAccount {
            Username: "a".into(),
            Password: "b".into(),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn plain_request_attributes_and_authentication() -> Result<()> {
        let source = SocketAddr::from(([127, 0, 0, 1], 1000));
        let server = Server::new("http-in".into(), 7, vec![account()], false);
        let encoded = STANDARD.encode("a:b");
        let raw = format!(
            "GET http://example.com:8080/test?q=1 HTTP/1.1\r\nHost: example.com:8080\r\nProxy-Authorization: Basic {encoded}\r\nX-Test: value\r\nProxy-Connection: keep-alive\r\n\r\n"
        );
        let ProxyRequest::Plain(ctx, req) = server.request(raw.as_bytes(), source)? else {
            panic!("expected plain HTTP request");
        };
        assert_eq!(ctx.destination, "example.com:8080".parse::<Destination>()?);
        assert!(matches!(
            &ctx.destination.Address,
            Address::Domain(name) if name.as_str() == "example.com"
        ));
        assert_eq!(ctx.inbound_protocol, "http");
        assert_eq!(ctx.user_email.as_deref(), Some("a"));
        assert_eq!(ctx.user_level, 7);
        assert_eq!(ctx.sniffed_protocol, Some(SniffProtocol::Http));
        assert_eq!(ctx.attrs.get(":method").map(String::as_str), Some("GET"));
        assert_eq!(ctx.attrs.get(":path").map(String::as_str), Some("/test"));
        assert_eq!(ctx.attrs.get("x-test").map(String::as_str), Some("value"));
        assert_eq!(ctx.attrs.get("user-agent").map(String::as_str), Some(""));
        for hidden in ["host", "proxy-authorization", "proxy-connection"] {
            assert!(!ctx.attrs.contains_key(hidden));
        }
        let head =
            String::from_utf8(req.head).map_err(|_| XrayError::Protocol("invalid UTF-8".into()))?;
        assert!(head.starts_with(
            "GET /test?q=1 HTTP/1.1\r\nHost: example.com:8080\r\nConnection: close\r\n"
        ));
        assert!(head.ends_with("x-test: value\r\n\r\n"));
        assert!(req.keep_alive);
        assert!(matches!(req.body, Body::Empty));

        assert!(matches!(
            server.request(
                b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n",
                source
            ),
            Err(XrayError::Auth(_))
        ));
        Ok(())
    }

    #[tokio::test]
    async fn connect_request_strips_path_and_preserves_target() -> Result<()> {
        let source = SocketAddr::from(([127, 0, 0, 1], 1000));
        let server = Server::new("http-in".into(), 7, vec![], false);
        for raw in [
            "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n",
            "CONNECT [2001:db8::1]:8443 HTTP/1.1\r\nHost: [2001:db8::1]:8443\r\n\r\n",
        ] {
            let ProxyRequest::Connect(ctx) = server.request(raw.as_bytes(), source)? else {
                panic!("expected CONNECT");
            };
            assert_eq!(ctx.inbound_protocol, "http");
            assert!(ctx.attrs.is_empty());
            assert_eq!(ctx.destination.Network, Network::TCP);
        }
        Ok(())
    }

    struct NoReverse;
    #[async_trait]
    impl crate::ReverseRegistry for NoReverse {
        async fn register_portal_session(
            &self,
            _: &str,
            _: tokio::sync::mpsc::Sender<(Destination, BoxedStream)>,
        ) -> Result<()> {
            Err(XrayError::Unsupported("reverse".into()))
        }
        async fn dial_portal(&self, _: &str, _: Destination) -> Result<BoxedStream> {
            Err(XrayError::Unsupported("reverse".into()))
        }
    }

    enum Mode {
        Echo,
        Reply(&'static [u8]),
    }

    struct TestDispatcher {
        mode: Mode,
        received: std::sync::Mutex<Vec<Vec<u8>>>,
    }

    #[async_trait]
    impl Dispatcher for TestDispatcher {
        async fn dispatch_tcp(&self, _: SessionContext, mut stream: BoxedStream) -> Result<()> {
            match &self.mode {
                Mode::Echo => {
                    let mut buf = vec![0; 1024];
                    let n = timeout(HANDSHAKE, stream.read(&mut buf))
                        .await
                        .map_err(|_| XrayError::Timeout)??;
                    stream.write_all(&buf[..n]).await?;
                    stream.flush().await?;
                }
                Mode::Reply(reply) => {
                    let mut head = Vec::new();
                    while !head.ends_with(b"\r\n\r\n") {
                        head.push(stream.read_u8().await?);
                    }
                    self.received.lock().unwrap().push(head);
                    stream.write_all(reply).await?;
                    stream.flush().await?;
                }
            }
            Ok(())
        }
        async fn dispatch_udp(&self, _: SessionContext, _: Box<dyn PacketConn>) -> Result<()> {
            Err(XrayError::Unsupported("udp".into()))
        }
        async fn dial_outbound_tcp(&self, _: &str, _: &Destination) -> Result<BoxedStream> {
            Err(XrayError::Unsupported("dial".into()))
        }
        async fn dial_outbound_udp(&self, _: &str, _: &Destination) -> Result<Box<dyn PacketConn>> {
            Err(XrayError::Unsupported("dial".into()))
        }
        fn dns(&self) -> Option<Arc<dyn crate::DnsLookup>> {
            None
        }
        fn reverse(&self) -> Arc<dyn crate::ReverseRegistry> {
            Arc::new(NoReverse)
        }
    }

    async fn read_response_from<R: AsyncRead + Unpin>(stream: &mut R) -> Result<(String, Vec<u8>)> {
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(stream.read_u8().await?);
        }
        let head = String::from_utf8(head).map_err(|_| malformed())?;
        let length = head
            .lines()
            .find_map(|line| {
                line.strip_prefix("content-length: ")
                    .or_else(|| line.strip_prefix("Content-Length: "))
            })
            .and_then(|value| value.parse().ok())
            .unwrap_or(0);
        let mut body = vec![0; length];
        stream.read_exact(&mut body).await?;
        Ok((head, body))
    }

    #[tokio::test]
    async fn connect_handoff_preserves_early_bytes() -> Result<()> {
        let server = Arc::new(Server::new("http-in".into(), 7, vec![], false));
        let dispatcher = Arc::new(TestDispatcher {
            mode: Mode::Echo,
            received: std::sync::Mutex::new(Vec::new()),
        });
        let (mut client, server_side) = tokio::io::duplex(4096);
        let task = tokio::spawn({
            let server = server.clone();
            let dispatcher = dispatcher.clone();
            async move {
                server
                    .handle(
                        Box::new(server_side),
                        SocketAddr::from(([127, 0, 0, 1], 1)),
                        dispatcher,
                    )
                    .await
            }
        });
        client
            .write_all(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\nhello")
            .await?;
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(client.read_u8().await?);
        }
        assert_eq!(
            head.as_slice(),
            b"HTTP/1.1 200 Connection established\r\n\r\n"
        );
        let mut echoed = [0; 5];
        client.read_exact(&mut echoed).await?;
        assert_eq!(&echoed, b"hello");
        drop(client);
        task.await.map_err(|_| XrayError::Closed)??;
        Ok(())
    }

    #[tokio::test]
    async fn plain_http_roundtrip_and_keep_alive() -> Result<()> {
        let server = Arc::new(Server::new("http-in".into(), 7, vec![], false));
        let dispatcher = Arc::new(TestDispatcher {
            mode: Mode::Reply(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nworld"),
            received: std::sync::Mutex::new(Vec::new()),
        });
        let (mut client, server_side) = tokio::io::duplex(4096);
        let task = tokio::spawn({
            let server = server.clone();
            let dispatcher = dispatcher.clone();
            async move {
                server
                    .handle(
                        Box::new(server_side),
                        SocketAddr::from(([127, 0, 0, 1], 1)),
                        dispatcher,
                    )
                    .await
            }
        });
        for path in ["/one", "/two"] {
            client
                .write_all(
                    format!(
                        "GET http://example.com:8080{path} HTTP/1.1\r\nHost: example.com:8080\r\nProxy-Connection: keep-alive\r\n\r\n"
                    )
                    .as_bytes(),
                )
                .await?;
            let (head, body) = read_response_from(&mut client).await?;
            assert!(head.contains("200 OK"));
            assert!(head.contains("Connection: keep-alive"));
            assert_eq!(body.as_slice(), b"world");
        }
        let received = dispatcher.received.lock().unwrap().clone();
        assert_eq!(received.len(), 2);
        assert!(received[0].starts_with(b"GET /one HTTP/1.1\r\nHost: example.com:8080\r\n"));
        assert!(received[1].starts_with(b"GET /two HTTP/1.1\r\nHost: example.com:8080\r\n"));
        drop(client);
        task.await.map_err(|_| XrayError::Closed)??;
        Ok(())
    }

    #[tokio::test]
    async fn invalid_auth_logs_rejection_and_general_message() -> Result<()> {
        let source = SocketAddr::from(([127, 0, 0, 1], 1000));
        let server = Arc::new(Server::new("http-in".into(), 7, vec![account()], false));
        let (mut client, server_side) = tokio::io::duplex(4096);
        let writer = tokio::spawn(async move {
            client
                .write_all(b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n")
                .await?;
            client.shutdown().await?;
            let mut response = Vec::new();
            client.read_to_end(&mut response).await?;
            Ok::<_, XrayError>(response)
        });
        let (result, captured) = test_log::capture(server.handle(
            Box::new(server_side),
            source,
            Arc::new(test_log::NoDispatcher),
        ))
        .await;
        result?;
        let response = writer.await.expect("writer task")?;
        assert!(response.starts_with(b"HTTP/1.1 407 Proxy Authentication Required"));
        assert!(
            captured.access.iter().any(|message| {
                message.Status == AccessStatus::Rejected
                    && message.Reason == "invalid username or password"
                    && message.From == source.to_string()
            }),
            "missing rejected access message: {:?}",
            captured.access
        );
        assert!(
            captured.general.iter().any(|message| {
                message
                    .Content
                    .contains("connection ends: invalid username or password")
            }),
            "missing general rejection log: {:?}",
            captured.general
        );
        Ok(())
    }
}
