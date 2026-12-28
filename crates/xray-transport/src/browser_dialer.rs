//! Xray browser dialer bridge (`transport/internet/browser_dialer`).
//!
//! A local HTTP server serves a small browser page that keeps WebSocket
//! connections to the daemon.  Dialers hand JSON tasks to an idle browser
//! connection; the browser performs the actual GET/POST/WebSocket operation
//! and streams the response back over the same WebSocket.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use bytes::{Buf, Bytes};
use futures_util::{Sink, SinkExt, Stream, StreamExt};
use http::{HeaderMap, header::COOKIE};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, VecDeque},
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, LazyLock, Mutex},
    task::{Context, Poll, ready},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    sync::Notify,
};
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{Error as WsError, Message},
};
use xray_common::{AsyncStream, BoxedStream, Result, XrayError, prefixed};

const DIALER_HTML: &str = r#"<!DOCTYPE html>
<html>
<head>
	<title>Browser Dialer</title>
	<link rel="icon" href="data:">
</head>
<body>
	<script>
		"use strict";
		let url = "ws://" + window.location.host + "/websocket?token=csrfToken";
		let clientIdleCount = 0;
		let upstreamGetCount = 0;
		let upstreamWsCount = 0;
		let upstreamPostCount = 0;

		function prepareRequestInit(extra) {
			const requestInit = {};
			if (extra.referrer) {
				const referrer = URL.parse(extra.referrer);
				requestInit.referrer = referrer.pathname + referrer.search + referrer.hash;
				requestInit.referrerPolicy = "unsafe-url";
			}
			if (extra.headers) {
				requestInit.headers = extra.headers;
			}
			if (extra.cookies) {
				requestInit.credentials = 'include';
			}
			return requestInit;
		}

		function setCookiesFromTask(task) {
			if (!task.extra.cookies) {
				return;
			}
			const url = new URL(task.url);
			for (const [name, value] of Object.entries(task.extra.cookies)) {
				document.cookie = encodeURIComponent(name) + '=' + encodeURIComponent(value) + '; path=' + url.pathname;
			}
		}

		function clearCookiesFromTask(task) {
			if (!task.extra.cookies) {
				return;
			}
			const url = new URL(task.url);
			for (const [name, value] of Object.entries(task.extra.cookies)) {
				document.cookie = encodeURIComponent(name) + '=; path=' + url.pathname + '; Max-Age=0';
			}
		}

		let check = function () {
			if (clientIdleCount > 0) {
				return;
			}
			clientIdleCount += 1;
			console.log("Prepare", url);
			let ws = new WebSocket(url);
			ws.binaryType = "arraybuffer";
			ws.onmessage = function (event) {
				clientIdleCount -= 1;
				let task = JSON.parse(event.data);
				if (task.method == "WS") {
					upstreamWsCount += 1;
					console.log("Dial WS", task.url, task.extra.protocol);
					const wss = new WebSocket(task.url, task.extra.protocol);
					wss.binaryType = "arraybuffer";
					let opened = false;
					ws.onmessage = function (event) {
						wss.send(event.data)
					};
					wss.onopen = function (event) {
						opened = true;
						ws.send("ok")
					};
					wss.onmessage = function (event) {
						ws.send(event.data)
					};
					wss.onclose = function (event) {
						upstreamWsCount -= 1;
						console.log("Dial WS DONE, remaining: ", upstreamWsCount);
						ws.close()
					};
					wss.onerror = function (event) {
						!opened && ws.send("fail")
						wss.close()
					};
					ws.onclose = function (event) {
						wss.close()
					};
				}
				else if (task.method == "GET" && task.streamResponse) {
					(async () => {
						const requestInit = prepareRequestInit(task.extra);
						console.log("Dial GET", task.url);
						ws.send("ok");
						const controller = new AbortController();
						let reader = null;
						ws.onclose = (event) => {
							try {
								reader && reader.cancel();
							} catch(e) {}
							try {
								controller.abort();
							} catch(e) {}
						};
						try {
							upstreamGetCount += 1;
							requestInit.signal = controller.signal;
							setCookiesFromTask(task);
							const response = await fetch(task.url, requestInit);
							clearCookiesFromTask(task);
							const body = await response.body;
							reader = body.getReader();
							while (true) {
								const { done, value } = await reader.read();
								if (value) ws.send(value);
								if (done) break;
							}
						} finally {
							upstreamGetCount -= 1;
							console.log("Dial GET DONE, remaining: ", upstreamGetCount);
							ws.close();
						}
					})();
				}
				else if (!task.streamResponse) {
					upstreamPostCount += 1;
					const requestInit = prepareRequestInit(task.extra);
					requestInit.method = task.method;
					console.log("Dial", task.method, task.url);
					ws.send("ok");
					ws.onmessage = async (event) => {
						try {
							if (event.data.byteLength > 0) {
								requestInit.body = event.data;
							}
							setCookiesFromTask(task);
							const response = await fetch(task.url, requestInit);
							clearCookiesFromTask(task);
							if (response.ok) {
								ws.send("ok");
							} else {
								console.error("bad status code");
								ws.send("fail");
							}
						} finally {
							upstreamPostCount -= 1;
							console.log("Dial", task.method, "packet DONE, remaining: ", upstreamPostCount);
							ws.close();
						}
					};
				}
				else {
					console.error(`Incorrect task method=${task.method} streamResponse=${task.streamResponse}.`);
					ws.close();
				}
				check();
			};
			ws.onerror = function (event) {
				ws.close();
			};
		};
		let checkTask = setInterval(check, 1000);
	</script>
</body>
</html>
"#;

#[derive(Debug, Serialize, Deserialize, Clone)]
struct Task {
    method: String,
    url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    extra: Option<serde_json::Value>,
    #[serde(rename = "streamResponse")]
    stream_response: bool,
}

#[derive(Debug, Serialize, Default)]
struct WebSocketExtra {
    #[serde(skip_serializing_if = "String::is_empty")]
    protocol: String,
}

#[derive(Debug, Serialize, Default)]
struct HttpExtra {
    #[serde(skip_serializing_if = "Option::is_none")]
    referrer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    headers: Option<BTreeMap<String, String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cookies: Option<BTreeMap<String, String>>,
}

struct ConnPool {
    conns: Mutex<VecDeque<BrowserWebSocket>>,
    notify: Notify,
}

impl ConnPool {
    fn new() -> Self {
        Self {
            conns: Mutex::new(VecDeque::new()),
            notify: Notify::new(),
        }
    }

    fn push(&self, conn: BrowserWebSocket) {
        self.conns
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push_back(conn);
        self.notify.notify_one();
    }

    fn try_pop(&self) -> Option<BrowserWebSocket> {
        self.conns
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .pop_front()
    }

    async fn pop(&self) -> Option<BrowserWebSocket> {
        loop {
            let notified = self.notify.notified();
            if let Some(conn) = self.try_pop() {
                return Some(conn);
            }
            notified.await;
        }
    }

    fn close_all(&self) {
        self.conns.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }
}

struct State {
    current_addr: String,
    conns: Option<Arc<ConnPool>>,
    shutdown: Option<tokio::sync::oneshot::Sender<()>>,
    local_addr: Option<SocketAddr>,
}

static STATE: LazyLock<Mutex<State>> = LazyLock::new(|| {
    Mutex::new(State {
        current_addr: String::new(),
        conns: None,
        shutdown: None,
        local_addr: None,
    })
});

fn env_browser_dialer() -> String {
    std::env::var("xray.browser.dialer")
        .or_else(|_| std::env::var("XRAY_BROWSER_DIALER"))
        .unwrap_or_default()
}

fn ensure_initialized() {
    Reload();
}

/// Re-read `xray.browser.dialer` (`XRAY_BROWSER_DIALER`) and restart the
/// bridge server if the configured address changed.
pub fn Reload() {
    let addr = env_browser_dialer();
    let mut state = STATE.lock().unwrap_or_else(|e| e.into_inner());
    if addr == state.current_addr && (addr.is_empty() || state.shutdown.is_some()) {
        return;
    }
    if let Some(shutdown) = state.shutdown.take() {
        let _ = shutdown.send(());
    }
    if let Some(old) = state.conns.take() {
        old.close_all();
    }
    state.local_addr = None;
    state.current_addr = addr.clone();
    if addr.is_empty() {
        return;
    }
    let listener = match std::net::TcpListener::bind(&addr) {
        Ok(listener) => listener,
        Err(error) => {
            tracing::warn!(%error, %addr, "browser dialer failed to bind");
            return;
        }
    };
    if let Err(error) = listener.set_nonblocking(true) {
        tracing::warn!(%error, "browser dialer failed to set nonblocking");
        return;
    }
    let local_addr = listener.local_addr().ok();
    let token = uuid::Uuid::new_v4().to_string();
    let webpage = DIALER_HTML.replace("csrfToken", &token);
    let pool = Arc::new(ConnPool::new());
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    match spawn_bridge(listener, token, webpage, pool.clone(), shutdown_rx) {
        Ok(()) => {
            state.conns = Some(pool);
            state.shutdown = Some(shutdown_tx);
            state.local_addr = local_addr;
        }
        Err(error) => {
            tracing::warn!(%error, "browser dialer thread failed");
        }
    }
}

fn spawn_bridge(
    listener: std::net::TcpListener,
    token: String,
    webpage: String,
    pool: Arc<ConnPool>,
    shutdown_rx: tokio::sync::oneshot::Receiver<()>,
) -> io::Result<()> {
    std::thread::Builder::new()
        .name("xray-browser-dialer".into())
        .spawn(move || {
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(error) => {
                    tracing::warn!(%error, "browser dialer runtime failed");
                    return;
                }
            };
            runtime.block_on(async move {
                let listener = match tokio::net::TcpListener::from_std(listener) {
                    Ok(listener) => listener,
                    Err(_) => return,
                };
                let mut shutdown = Box::pin(shutdown_rx);
                loop {
                    tokio::select! {
                        _ = &mut shutdown => break,
                        accepted = listener.accept() => {
                            let (stream, _peer) = match accepted {
                                Ok(value) => value,
                                Err(_) => continue,
                            };
                            let token = token.clone();
                            let webpage = webpage.clone();
                            let pool = pool.clone();
                            tokio::spawn(async move {
                                let _ = serve_connection(stream, token, webpage, pool).await;
                            });
                        }
                    }
                }
            });
        })
        .map(|_| ())
}

/// Whether the browser dialer bridge is loaded (`HasBrowserDialer`).
pub fn HasBrowserDialer() -> bool {
    ensure_initialized();
    STATE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .conns
        .is_some()
}

/// Alias used by some callers for [`HasBrowserDialer`].
pub fn HasBrowserForwarder() -> bool {
    HasBrowserDialer()
}

/// Local address the bridge server is listening on, if enabled.
pub fn LocalAddr() -> Option<SocketAddr> {
    ensure_initialized();
    STATE.lock().unwrap_or_else(|e| e.into_inner()).local_addr
}

fn current_pool() -> Result<Arc<ConnPool>> {
    ensure_initialized();
    STATE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .conns
        .clone()
        .ok_or_else(|| XrayError::Protocol("browser dialer is not enabled".into()))
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|at| at + 4)
}

async fn serve_connection(
    stream: tokio::net::TcpStream,
    token: String,
    webpage: String,
    pool: Arc<ConnPool>,
) -> io::Result<()> {
    let mut stream = stream;
    let mut buf = Vec::with_capacity(1024);
    let head_end = loop {
        if let Some(end) = find_header_end(&buf) {
            break end;
        }
        if buf.len() > 16 * 1024 {
            return Ok(());
        }
        let mut chunk = [0u8; 1024];
        let n = match tokio::time::timeout(Duration::from_secs(4), stream.read(&mut chunk))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "browser dialer header timeout"))?
        {
            Ok(n) => n,
            Err(error) => return Err(error),
        };
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let head = String::from_utf8_lossy(&buf[..head_end]);
    let request_line = head.lines().next().unwrap_or_default();
    let mut parts = request_line.split_whitespace();
    let _method = parts.next().unwrap_or_default();
    let target = parts.next().unwrap_or_default();
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    if path == "/websocket" {
        let supplied = url::form_urlencoded::parse(query.as_bytes())
            .find_map(|(name, value)| (name == "token").then(|| value.into_owned()));
        if supplied.as_deref() != Some(token.as_str()) {
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await;
            return Ok(());
        }
        let local = stream.local_addr().ok();
        let peer = stream.peer_addr().ok();
        let boxed: BoxedStream = Box::new(stream);
        let boxed = prefixed(boxed, Bytes::from(buf));
        let ws = match tokio::time::timeout(
            Duration::from_secs(4),
            tokio_tungstenite::accept_async(boxed),
        )
        .await
        {
            Ok(Ok(ws)) => ws,
            Ok(Err(error)) => {
                tracing::debug!(%error, "browser dialer websocket upgrade failed");
                return Ok(());
            }
            Err(_) => {
                tracing::debug!("browser dialer websocket upgrade timed out");
                return Ok(());
            }
        };
        pool.push(BrowserWebSocket::new(ws, local, peer));
        return Ok(());
    }
    let body = webpage.as_bytes();
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nAccess-Control-Allow-Origin: *\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(response.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.flush().await?;
    Ok(())
}

/// A WebSocket connection to the browser bridge, usable as a byte stream.
pub struct BrowserWebSocket {
    inner: WebSocketStream<BoxedStream>,
    pending: Bytes,
    local: Option<SocketAddr>,
    peer: Option<SocketAddr>,
    closed: bool,
}

impl BrowserWebSocket {
    fn new(
        inner: WebSocketStream<BoxedStream>,
        local: Option<SocketAddr>,
        peer: Option<SocketAddr>,
    ) -> Self {
        Self {
            inner,
            pending: Bytes::new(),
            local,
            peer,
            closed: false,
        }
    }

    fn map_ws_error(error: WsError) -> io::Error {
        match error {
            WsError::Io(error) => error,
            other => io::Error::other(other),
        }
    }

    /// Read the next text/framing message as a string (used by `CheckOK`).
    async fn read_message_string(&mut self) -> Result<String> {
        loop {
            match Pin::new(&mut self.inner).next().await {
                Some(Ok(Message::Text(text))) => return Ok(text),
                Some(Ok(Message::Binary(data))) => {
                    return Ok(String::from_utf8_lossy(&data).into_owned());
                }
                Some(Ok(Message::Ping(payload))) => {
                    let _ = Pin::new(&mut self.inner).send(Message::Pong(payload)).await;
                }
                Some(Ok(Message::Pong(_) | Message::Frame(_))) => continue,
                Some(Ok(Message::Close(_))) | None => {
                    self.closed = true;
                    return Err(XrayError::Closed);
                }
                Some(Err(error)) => return Err(XrayError::Io(Self::map_ws_error(error))),
            }
        }
    }

    async fn send_binary(&mut self, payload: Vec<u8>) -> Result<()> {
        Pin::new(&mut self.inner)
            .send(Message::Binary(payload))
            .await
            .map_err(|error| XrayError::Io(Self::map_ws_error(error)))
    }

    async fn close(&mut self) {
        self.closed = true;
        let _ = Pin::new(&mut self.inner).close().await;
    }
}

impl AsyncStream for BrowserWebSocket {
    fn local_addr(&self) -> Option<SocketAddr> {
        self.local
    }
    fn peer_addr(&self) -> Option<SocketAddr> {
        self.peer
    }
}

impl AsyncRead for BrowserWebSocket {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        while this.pending.is_empty() {
            if this.closed {
                return Poll::Ready(Ok(()));
            }
            match ready!(Pin::new(&mut this.inner).poll_next(cx)) {
                Some(Ok(Message::Binary(data))) => this.pending = Bytes::from(data),
                Some(Ok(Message::Text(text))) => this.pending = Bytes::from(text),
                Some(Ok(Message::Close(_))) | None => {
                    this.closed = true;
                    return Poll::Ready(Ok(()));
                }
                Some(Ok(Message::Ping(_) | Message::Pong(_) | Message::Frame(_))) => continue,
                Some(Err(error)) => {
                    this.closed = true;
                    return Poll::Ready(Err(Self::map_ws_error(error)));
                }
            }
        }
        let count = buf.remaining().min(this.pending.len());
        buf.put_slice(&this.pending[..count]);
        this.pending.advance(count);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for BrowserWebSocket {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let this = self.get_mut();
        if this.closed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        ready!(Pin::new(&mut this.inner).poll_ready(cx)).map_err(Self::map_ws_error)?;
        Pin::new(&mut this.inner)
            .start_send(Message::Binary(buf.to_vec()))
            .map_err(Self::map_ws_error)?;
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(Pin::new(&mut this.inner).poll_flush(cx)).map_err(Self::map_ws_error)?;
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.closed = true;
        ready!(Pin::new(&mut this.inner).poll_close(cx)).map_err(Self::map_ws_error)?;
        Poll::Ready(Ok(()))
    }
}

/// Convert a response header map and parsed cookies into the browser task's
/// `extra` object (`httpExtraFromHeadersAndCookies`).
fn http_extra(
    headers: &HeaderMap,
    cookies: &BTreeMap<String, String>,
) -> Option<serde_json::Value> {
    if headers.is_empty() {
        return None;
    }
    let mut referrer = None;
    let mut map = BTreeMap::new();
    for (name, value) in headers.iter() {
        let Ok(value) = value.to_str() else {
            continue;
        };
        if name.as_str().eq_ignore_ascii_case("referer") {
            if !value.is_empty() {
                referrer = Some(value.to_owned());
            }
            continue;
        }
        map.insert(name.as_str().to_owned(), value.to_owned());
    }
    let extra = HttpExtra {
        referrer,
        headers: (!map.is_empty()).then_some(map),
        cookies: (!cookies.is_empty()).then(|| cookies.clone()),
    };
    Some(serde_json::to_value(extra).expect("http extra serializes"))
}

fn cookies_from_headers(headers: &HeaderMap) -> BTreeMap<String, String> {
    let mut cookies = BTreeMap::new();
    for value in headers.get_all(COOKIE) {
        let Ok(line) = value.to_str() else {
            continue;
        };
        for pair in line.split(';') {
            if let Some((name, value)) = pair.trim().split_once('=') {
                cookies.insert(
                    name.trim().to_owned(),
                    value.trim().trim_matches('"').to_owned(),
                );
            }
        }
    }
    cookies
}

fn ws_task(uri: &str, ed: &[u8]) -> Task {
    Task {
        method: "WS".into(),
        url: uri.to_owned(),
        extra: Some(
            serde_json::to_value(WebSocketExtra {
                protocol: URL_SAFE_NO_PAD.encode(ed),
            })
            .expect("websocket extra serializes"),
        ),
        stream_response: true,
    }
}

fn get_task(uri: &str, headers: &HeaderMap, cookies: &BTreeMap<String, String>) -> Task {
    Task {
        method: "GET".into(),
        url: uri.to_owned(),
        extra: http_extra(headers, cookies),
        stream_response: true,
    }
}

fn packet_task(
    method: &str,
    uri: &str,
    headers: &HeaderMap,
    cookies: &BTreeMap<String, String>,
) -> Task {
    Task {
        method: method.to_owned(),
        url: uri.to_owned(),
        extra: http_extra(headers, cookies),
        stream_response: false,
    }
}

async fn send_packet_task(task: Task, payload: &[u8], pool: &ConnPool) -> Result<()> {
    let mut conn = dial_task_with_pool(task, pool).await?;
    conn.send_binary(payload.to_vec()).await?;
    let result = CheckOK(&mut conn).await;
    conn.close().await;
    result
}

/// Dial a WebSocket through the browser (`DialWS`).
pub async fn DialWS(uri: &str, ed: &[u8]) -> Result<BrowserWebSocket> {
    dial_task(ws_task(uri, ed)).await
}

/// Open a streamed GET through the browser (`DialGet`).
pub async fn DialGet(
    uri: &str,
    headers: &HeaderMap,
    cookies: &BTreeMap<String, String>,
) -> Result<BrowserWebSocket> {
    dial_task(get_task(uri, headers, cookies)).await
}

/// Send one HTTP packet through the browser (`DialPacket`).
pub async fn DialPacket(
    method: &str,
    uri: &str,
    headers: &HeaderMap,
    cookies: &BTreeMap<String, String>,
    payload: &[u8],
) -> Result<()> {
    let pool = current_pool()?;
    send_packet_task(packet_task(method, uri, headers, cookies), payload, &pool).await
}

/// Send a pre-built browser task JSON object and wait for its `ok` reply.
pub async fn Dial(task: serde_json::Value) -> Result<BrowserWebSocket> {
    let task: Task = serde_json::from_value(task)
        .map_err(|error| XrayError::Config(format!("browser dialer task: {error}")))?;
    dial_task(task).await
}

async fn dial_task(task: Task) -> Result<BrowserWebSocket> {
    let pool = current_pool()?;
    dial_task_with_pool(task, &pool).await
}

async fn dial_task_with_pool(task: Task, pool: &ConnPool) -> Result<BrowserWebSocket> {
    let data = serde_json::to_string(&task)
        .map_err(|error| XrayError::Config(format!("browser dialer task: {error}")))?;
    loop {
        let mut conn = pool.pop().await.ok_or(XrayError::Closed)?;
        let sent = Pin::new(&mut conn.inner)
            .send(Message::Text(data.clone()))
            .await;
        if sent.is_err() {
            conn.close().await;
            continue;
        }
        match CheckOK(&mut conn).await {
            Ok(()) => return Ok(conn),
            Err(_) => {
                conn.close().await;
                continue;
            }
        }
    }
}

/// Verify the next bridge message is `ok` (`CheckOK`).
pub async fn CheckOK(conn: &mut BrowserWebSocket) -> Result<()> {
    let message = conn.read_message_string().await?;
    if message == "ok" {
        Ok(())
    } else {
        conn.close().await;
        Err(XrayError::Protocol(message))
    }
}

/// Convenience wrapper used by callers that only have raw request headers.
pub fn cookies_from_request_headers(headers: &HeaderMap) -> BTreeMap<String, String> {
    cookies_from_headers(headers)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestBridge {
        addr: SocketAddr,
        token: String,
        pool: Arc<ConnPool>,
        _shutdown: tokio::sync::oneshot::Sender<()>,
    }

    fn start_test_bridge() -> TestBridge {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let token = uuid::Uuid::new_v4().to_string();
        let webpage = DIALER_HTML.replace("csrfToken", &token);
        let pool = Arc::new(ConnPool::new());
        let (shutdown, shutdown_rx) = tokio::sync::oneshot::channel();
        spawn_bridge(listener, token.clone(), webpage, pool.clone(), shutdown_rx).unwrap();
        TestBridge {
            addr,
            token,
            pool,
            _shutdown: shutdown,
        }
    }

    async fn fetch_page_token(addr: SocketAddr) -> (String, String) {
        let mut http = tokio::net::TcpStream::connect(addr).await.unwrap();
        http.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut page = Vec::new();
        http.read_to_end(&mut page).await.unwrap();
        let page = String::from_utf8_lossy(&page).into_owned();
        let token = page
            .split("token=")
            .nth(1)
            .and_then(|rest| rest.split('"').next())
            .expect("csrf token in page")
            .to_owned();
        (page, token)
    }

    #[tokio::test]
    async fn bridge_get_packet_and_ws_roundtrip() {
        let bridge = start_test_bridge();
        let (page, served_token) = fetch_page_token(bridge.addr).await;
        assert_eq!(served_token, bridge.token);
        assert!(!page.contains("csrfToken"));
        let html_body = page.split("\r\n\r\n").nth(1).unwrap_or_default();
        assert!(html_body.contains("Browser Dialer"));

        let url = format!("ws://{}/websocket?token={}", bridge.addr, bridge.token);

        // GET stream task through the bridge.
        let (mut browser, _) = tokio_tungstenite::connect_async(&url).await.unwrap();
        let browser_task = tokio::spawn(async move {
            let task = browser.next().await.unwrap().unwrap();
            let value: serde_json::Value =
                serde_json::from_str(&task.into_text().unwrap()).unwrap();
            assert_eq!(value["method"], "GET");
            assert_eq!(value["streamResponse"], true);
            assert_eq!(value["url"], "https://example.test/sh/session");
            assert_eq!(value["extra"]["referrer"], "https://example.test/page");
            assert_eq!(value["extra"]["headers"]["x-test"], "1");
            assert_eq!(value["extra"]["cookies"]["x_session"], "abc");
            browser.send(Message::Text("ok".into())).await.unwrap();
            browser
                .send(Message::Binary(b"hello".to_vec()))
                .await
                .unwrap();
        });
        let mut headers = HeaderMap::new();
        headers.insert("referer", "https://example.test/page".parse().unwrap());
        headers.insert("x-test", "1".parse().unwrap());
        headers.insert("cookie", "x_session=abc".parse().unwrap());
        let mut cookies = BTreeMap::new();
        cookies.insert("x_session".to_owned(), "abc".to_owned());
        let stream = dial_task_with_pool(
            get_task("https://example.test/sh/session", &headers, &cookies),
            &bridge.pool,
        )
        .await
        .unwrap();
        let mut stream: BoxedStream = Box::new(stream);
        let mut out = vec![0u8; 5];
        stream.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"hello");
        browser_task.await.unwrap();

        // Packet upload task through the bridge.
        let (mut browser, _) = tokio_tungstenite::connect_async(&url).await.unwrap();
        let browser_task = tokio::spawn(async move {
            let task = browser.next().await.unwrap().unwrap().into_text().unwrap();
            let value: serde_json::Value = serde_json::from_str(&task).unwrap();
            assert_eq!(value["method"], "POST");
            assert_eq!(value["streamResponse"], false);
            browser.send(Message::Text("ok".into())).await.unwrap();
            let body = browser.next().await.unwrap().unwrap();
            assert_eq!(body.into_data(), b"payload");
            browser.send(Message::Text("ok".into())).await.unwrap();
        });
        send_packet_task(
            packet_task(
                "POST",
                "https://example.test/sh/session",
                &headers,
                &cookies,
            ),
            b"payload",
            &bridge.pool,
        )
        .await
        .unwrap();
        browser_task.await.unwrap();

        // WebSocket task through the bridge (ed protocol forwarding).
        let (mut browser, _) = tokio_tungstenite::connect_async(&url).await.unwrap();
        let browser_task = tokio::spawn(async move {
            let task = browser.next().await.unwrap().unwrap().into_text().unwrap();
            let value: serde_json::Value = serde_json::from_str(&task).unwrap();
            assert_eq!(value["method"], "WS");
            assert_eq!(value["streamResponse"], true);
            assert_eq!(value["extra"]["protocol"], URL_SAFE_NO_PAD.encode(b"ed-ed"));
            browser.send(Message::Text("ok".into())).await.unwrap();
            browser
                .send(Message::Binary(b"from-browser".to_vec()))
                .await
                .unwrap();
            let uplink = browser.next().await.unwrap().unwrap();
            assert_eq!(uplink.into_data(), b"from-client");
        });
        let ws = dial_task_with_pool(ws_task("wss://example.test/ws", b"ed-ed"), &bridge.pool)
            .await
            .unwrap();
        let mut ws: BoxedStream = Box::new(ws);
        let mut buf = vec![0u8; 12];
        ws.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"from-browser");
        ws.write_all(b"from-client").await.unwrap();
        ws.flush().await.unwrap();
        browser_task.await.unwrap();
        assert!(bridge.pool.try_pop().is_none());
        drop(bridge);
    }
}
