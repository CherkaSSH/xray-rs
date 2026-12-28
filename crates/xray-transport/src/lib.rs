#[cfg(feature = "extra-transports")]
pub mod browser_dialer;
#[cfg(not(feature = "extra-transports"))]
pub mod browser_dialer {
    use http::HeaderMap;
    use std::{
        collections::BTreeMap,
        io,
        pin::Pin,
        task::{Context, Poll},
    };
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
    use xray_common::{AsyncStream, Result, XrayError};

    pub struct BrowserWebSocket;

    impl AsyncStream for BrowserWebSocket {}
    impl AsyncRead for BrowserWebSocket {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "browser dialer disabled in router build",
            )))
        }
    }
    impl AsyncWrite for BrowserWebSocket {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "browser dialer disabled in router build",
            )))
        }
        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    pub fn HasBrowserDialer() -> bool {
        false
    }

    pub fn HasBrowserForwarder() -> bool {
        false
    }

    pub async fn DialWS(_uri: &str, _ed: &[u8]) -> Result<BrowserWebSocket> {
        Err(XrayError::Unsupported("browser dialer disabled".into()))
    }

    pub async fn DialGet(
        _uri: &str,
        _headers: &HeaderMap,
        _cookies: &BTreeMap<String, String>,
    ) -> Result<BrowserWebSocket> {
        Err(XrayError::Unsupported("browser dialer disabled".into()))
    }

    pub async fn DialPacket(
        _method: &str,
        _uri: &str,
        _headers: &HeaderMap,
        _cookies: &BTreeMap<String, String>,
        _payload: &[u8],
    ) -> Result<()> {
        Err(XrayError::Unsupported("browser dialer disabled".into()))
    }

    pub fn cookies_from_request_headers(_headers: &HeaderMap) -> BTreeMap<String, String> {
        BTreeMap::new()
    }
}
pub mod ech;
pub mod factory;
pub mod finalmask;
pub mod grpc;
pub mod headers;
pub mod httpupgrade;
pub mod hysteria;
#[cfg(feature = "extra-transports")]
pub mod kcp;
pub mod masque;
pub mod raw;
pub mod reality;
pub mod sockopt;
pub mod splithttp;
pub mod tls;
pub mod ws;
#[cfg(feature = "extra-transports")]
pub mod xdrive;

pub use factory::{build_dialer, build_listener};
pub use raw::DefaultSystemDialer;
use std::net::SocketAddr;
use xray_common::{BoxedStream, Destination, Result};
use xray_config::SocketConfig;

#[async_trait::async_trait]
pub trait SystemDialer: Send + Sync + 'static {
    async fn DialTCP(
        &self,
        dest: &Destination,
        sockopt: Option<&SocketConfig>,
    ) -> Result<BoxedStream>;
    async fn DialUDP(
        &self,
        dest: &Destination,
        sockopt: Option<&SocketConfig>,
    ) -> Result<tokio::net::UdpSocket>;
}
#[async_trait::async_trait]
pub trait Dialer: Send + Sync + 'static {
    async fn Dial(&self, dest: &Destination) -> Result<BoxedStream>;
}
#[async_trait::async_trait]
pub trait Listener: Send + Sync + 'static {
    async fn Accept(&self) -> Result<(BoxedStream, SocketAddr)>;
    fn Addr(&self) -> Result<SocketAddr>;
}
