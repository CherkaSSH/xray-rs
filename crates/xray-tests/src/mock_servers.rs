//! Loopback targets used by both scenario and interoperability tests.

use std::{
    future::Future,
    io,
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
};

use anyhow::Result;
use bytes::Bytes;
use http::{HeaderValue, Request, Response, StatusCode, header::CONTENT_TYPE};
use http_body_util::{BodyExt, Full};
use hyper::{body::Incoming, server::conn::http1, service::service_fn};
use hyper_util::rt::TokioIo;
use rustls::{
    ServerConfig,
    pki_types::{CertificateDer, PrivatePkcs8KeyDer},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    task::{JoinHandle, JoinSet},
};
use tokio_rustls::TlsAcceptor;

use crate::config_builders::LocalCert;

/// Upstream testing/scenarios/common.go uses the ASCII byte 'c'.
pub const XOR_KEY: u8 = b'c';

pub fn xor(payload: &[u8]) -> Vec<u8> {
    payload.iter().map(|b| b ^ XOR_KEY).collect()
}

fn transform(data: &mut [u8], key: u8) {
    if key != 0 {
        for byte in data {
            *byte ^= key;
        }
    }
}

struct Server {
    addr: SocketAddr,
    task: JoinHandle<()>,
}

impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Server {
    async fn tcp<F, Fut>(handler: F) -> io::Result<Self>
    where
        F: Fn(TcpStream) -> Fut + Send + 'static,
        Fut: Future<Output = Result<()>> + Send + 'static,
    {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let addr = listener.local_addr()?;
        let task = tokio::spawn(async move {
            // Dropping the accept loop also cancels every live connection.
            let mut connections = JoinSet::new();
            loop {
                tokio::select! {
                    result = listener.accept() => match result {
                        Ok((socket, _)) => { connections.spawn(handler(socket)); }
                        Err(e) if e.kind() == io::ErrorKind::ConnectionAborted => continue,
                        Err(e) => {
                            tracing::error!(%addr, %e, "test listener failed");
                            break;
                        }
                    },
                    Some(result) = connections.join_next(), if !connections.is_empty() => {
                        match result {
                            Ok(Ok(())) => {}
                            Ok(Err(e)) => tracing::debug!(%addr, %e, "test peer disconnected"),
                            Err(e) => tracing::error!(%addr, %e, "test connection task failed"),
                        }
                    }
                }
            }
        });
        Ok(Self { addr, task })
    }
}

pub struct MockTcpServer(Server);

impl MockTcpServer {
    pub async fn xor() -> io::Result<Self> {
        Self::transform(XOR_KEY, Bytes::new()).await
    }

    pub async fn echo() -> io::Result<Self> {
        Self::transform(0, Bytes::new()).await
    }

    /// Send a greeting before the first read, as in the passive connection scenario.
    pub async fn send_first(greeting: impl Into<Bytes>) -> io::Result<Self> {
        Self::transform(XOR_KEY, greeting.into()).await
    }

    pub async fn serve<F, Fut>(handler: F) -> io::Result<Self>
    where
        F: Fn(TcpStream) -> Fut + Send + 'static,
        Fut: Future<Output = Result<()>> + Send + 'static,
    {
        Server::tcp(handler).await.map(Self)
    }

    async fn transform(key: u8, greeting: Bytes) -> io::Result<Self> {
        Self::serve(move |mut stream| {
            let greeting = greeting.clone();
            async move {
                stream.write_all(&greeting).await?;
                let mut buf = [0; 16 * 1024];
                loop {
                    let n = stream.read(&mut buf).await?;
                    if n == 0 {
                        return Ok(());
                    }
                    transform(&mut buf[..n], key);
                    stream.write_all(&buf[..n]).await?;
                }
            }
        })
        .await
    }

    pub fn addr(&self) -> SocketAddr {
        self.0.addr
    }
}

pub struct MockUdpServer(Server);

impl MockUdpServer {
    pub async fn xor() -> io::Result<Self> {
        Self::start(XOR_KEY).await
    }

    pub async fn echo() -> io::Result<Self> {
        Self::start(0).await
    }

    async fn start(key: u8) -> io::Result<Self> {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let addr = socket.local_addr()?;
        let task = tokio::spawn(async move {
            let mut buf = vec![0; 65536];
            loop {
                let (n, peer) = match socket.recv_from(&mut buf).await {
                    Ok(packet) => packet,
                    Err(e) => {
                        tracing::error!(%addr, %e, "test datagram receive failed");
                        break;
                    }
                };
                transform(&mut buf[..n], key);
                if let Err(e) = socket.send_to(&buf[..n], peer).await {
                    tracing::debug!(%peer, %e, "test datagram reply failed");
                }
            }
        });
        Ok(Self(Server { addr, task }))
    }

    pub fn addr(&self) -> SocketAddr {
        self.0.addr
    }
}

/// HTTP/1.1 fixture. `/` returns `Home`, `/testpost` applies the scenario XOR,
/// `/echo` returns the body and `/headers` reports the headers seen at the origin.
pub struct MockHttpServer {
    server: Server,
    cert: Option<LocalCert>,
}

impl MockHttpServer {
    pub async fn start() -> Result<Self> {
        Self::serve(None, default_response).await
    }

    pub async fn tls() -> Result<Self> {
        Self::serve(Some(LocalCert::generate()?), default_response).await
    }

    pub async fn serve<F>(cert: Option<LocalCert>, handler: F) -> Result<Self>
    where
        F: Fn(Request<Bytes>) -> Response<Bytes> + Send + Sync + 'static,
    {
        let acceptor = if let Some(cert) = &cert {
            #[allow(deprecated)]
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let cfg = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(cert.der().to_owned())],
                PrivatePkcs8KeyDer::from(cert.key_der()).into(),
            )?;
            Some(TlsAcceptor::from(Arc::new(cfg)))
        } else {
            None
        };
        let handler = Arc::new(handler);
        let server = Server::tcp(move |socket| {
            let acceptor = acceptor.clone();
            let handler = Arc::clone(&handler);
            async move {
                match acceptor {
                    Some(acceptor) => serve_http(acceptor.accept(socket).await?, handler).await,
                    None => serve_http(socket, handler).await,
                }
            }
        })
        .await?;
        Ok(Self { server, cert })
    }

    pub fn addr(&self) -> SocketAddr {
        self.server.addr
    }

    pub fn cert(&self) -> Option<&LocalCert> {
        self.cert.as_ref()
    }

    pub fn url(&self, path: &str) -> String {
        let scheme = if self.cert.is_some() { "https" } else { "http" };
        format!(
            "{scheme}://{}/{}",
            self.addr(),
            path.trim_start_matches('/')
        )
    }
}

async fn serve_http<S, F>(stream: S, handler: Arc<F>) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: Fn(Request<Bytes>) -> Response<Bytes>,
{
    let service = service_fn(move |request: Request<Incoming>| {
        let handler = Arc::clone(&handler);
        async move {
            let (parts, body) = request.into_parts();
            let request = Request::from_parts(parts, body.collect().await?.to_bytes());
            Ok::<_, hyper::Error>(handler(request).map(Full::new))
        }
    });
    http1::Builder::new()
        .serve_connection(TokioIo::new(stream), service)
        .await?;
    Ok(())
}

fn default_response(request: Request<Bytes>) -> Response<Bytes> {
    match request.uri().path() {
        "/" => {
            let mut response = Response::new(Bytes::from_static(b"Home"));
            response.headers_mut().insert(
                CONTENT_TYPE,
                HeaderValue::from_static("text/plain; charset=utf-8"),
            );
            response
        }
        "/testpost" => Response::new(xor(request.body()).into()),
        "/echo" => Response::new(request.into_body()),
        "/headers" => {
            let headers = request
                .headers()
                .iter()
                .map(|(key, value)| {
                    (
                        key.as_str().to_owned(),
                        serde_json::Value::from(String::from_utf8_lossy(value.as_bytes()).as_ref()),
                    )
                })
                .collect();
            let mut response =
                Response::new(Bytes::from(serde_json::Value::Object(headers).to_string()));
            response
                .headers_mut()
                .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
            response
        }
        _ => {
            let mut response = Response::new(Bytes::new());
            *response.status_mut() = StatusCode::NOT_FOUND;
            response
        }
    }
}
