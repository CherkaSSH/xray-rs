//! Source-address filter TCP mask.

#![allow(non_snake_case)]
//!
//! The upstream implementation installs the filter on the listener before the
//! per-connection masks run. In this crate the listener is built from streams,
//! so the check runs as soon as the peer address is known: before the first
//! write or once the first read (including a leading PROXY protocol header)
//! has made the source address available.

use serde_json::Value;
use std::{
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{LazyLock, Mutex},
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use xray_common::{AsyncStream, BoxedStream, RawBypassHandle, Result, XrayError};
use xray_config::geodata::{GeoDataLoader, IPMatcher};

static LOADER: LazyLock<Mutex<GeoDataLoader>> =
    LazyLock::new(|| Mutex::new(GeoDataLoader::default()));

fn loader() -> &'static Mutex<GeoDataLoader> {
    &LOADER
}

struct FilterSettings {
    blocked: Option<IPMatcher>,
    allowed: Option<IPMatcher>,
}

fn string_list(value: &Value, key: &str) -> Result<Vec<String>> {
    match value.get(key) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) => items
            .iter()
            .map(|v| {
                v.as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| XrayError::Config(format!("invalid finalmask filter {key}")))
            })
            .collect(),
        Some(_) => Err(XrayError::Config(format!("invalid finalmask filter {key}"))),
    }
}

static EMPTY_SETTINGS: LazyLock<Value> = LazyLock::new(|| Value::Object(Default::default()));

fn suit(settings: &Value) -> &Value {
    if settings.is_null() {
        &EMPTY_SETTINGS
    } else {
        settings
    }
}

fn parse(settings: &Value) -> Result<Option<FilterSettings>> {
    let settings = suit(settings);
    if !settings.is_object() {
        return Err(XrayError::Config(
            "invalid finalmask filter settings".into(),
        ));
    }
    let blocked_rules = string_list(settings, "blockedSourceIPs")?;
    let allowed_rules = string_list(settings, "allowedSourceIPs")?;
    if blocked_rules.is_empty() && allowed_rules.is_empty() {
        return Ok(None);
    }
    let loader = loader()
        .lock()
        .map_err(|_| XrayError::Config("geodata loader poisoned".into()))?;
    let blocked = if blocked_rules.is_empty() {
        None
    } else {
        Some(
            loader
                .compile_ips(&blocked_rules)
                .map_err(|e| XrayError::Config(format!("invalid blockedSourceIPs: {e}")))?,
        )
    };
    let allowed = if allowed_rules.is_empty() {
        None
    } else {
        Some(
            loader
                .compile_ips(&allowed_rules)
                .map_err(|e| XrayError::Config(format!("invalid allowedSourceIPs: {e}")))?,
        )
    };
    Ok(Some(FilterSettings { blocked, allowed }))
}

impl FilterSettings {
    fn rejects(&self, addr: Option<SocketAddr>) -> bool {
        let Some(addr) = addr else {
            return self.allowed.is_some();
        };
        self.rejects_ip(addr.ip())
    }

    fn rejects_ip(&self, ip: IpAddr) -> bool {
        if let Some(blocked) = &self.blocked
            && blocked.Match(ip)
        {
            return true;
        }
        self.allowed
            .as_ref()
            .is_some_and(|allowed| !allowed.Match(ip))
    }
}

pub fn Validate(settings: &Value) -> Result<()> {
    parse(settings).map(|_| ())
}

pub fn WrapClient(stream: BoxedStream, settings: &Value) -> Result<BoxedStream> {
    parse(settings)?;
    Ok(stream)
}

pub fn WrapServer(stream: BoxedStream, settings: &Value) -> Result<BoxedStream> {
    let Some(filter) = parse(settings)? else {
        return Ok(stream);
    };
    Ok(Box::new(FilterStream {
        inner: stream,
        filter,
        checked: false,
        blocked: false,
    }))
}

struct FilterStream {
    inner: BoxedStream,
    filter: FilterSettings,
    checked: bool,
    blocked: bool,
}

impl FilterStream {
    fn verify(&mut self) -> io::Result<()> {
        if self.blocked {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "source address blocked by finalmask filter",
            ));
        }
        if !self.checked {
            self.checked = true;
            if self.filter.rejects(self.inner.peer_addr()) {
                self.blocked = true;
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "source address blocked by finalmask filter",
                ));
            }
        }
        Ok(())
    }
}

impl AsyncStream for FilterStream {
    fn original_dst(&self) -> Option<SocketAddr> {
        self.inner.original_dst()
    }
    fn raw_bypass_handle(&self) -> Option<RawBypassHandle> {
        self.inner.raw_bypass_handle()
    }
    fn local_addr(&self) -> Option<SocketAddr> {
        self.inner.local_addr()
    }
    fn peer_addr(&self) -> Option<SocketAddr> {
        self.inner.peer_addr()
    }
    fn alpn(&self) -> Option<&[u8]> {
        self.inner.alpn()
    }
    fn server_name(&self) -> Option<&str> {
        self.inner.server_name()
    }
}

impl AsyncRead for FilterStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.blocked {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "source address blocked by finalmask filter",
            )));
        }
        let before = buf.filled().len();
        match Pin::new(&mut self.inner).poll_read(cx, buf) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {
                if let Err(e) = self.verify() {
                    buf.set_filled(before);
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(()))
            }
        }
    }
}

impl AsyncWrite for FilterStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if let Err(e) = self.verify() {
            return Poll::Ready(Err(e));
        }
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Err(e) = self.verify() {
            return Poll::Ready(Err(e));
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// A stream with fixed addresses, enough for filter checks.
    struct Addressed {
        inner: BoxedStream,
        local: SocketAddr,
        peer: SocketAddr,
    }
    impl AsyncStream for Addressed {
        fn local_addr(&self) -> Option<SocketAddr> {
            Some(self.local)
        }
        fn peer_addr(&self) -> Option<SocketAddr> {
            Some(self.peer)
        }
    }
    impl AsyncRead for Addressed {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }
    impl AsyncWrite for Addressed {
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

    #[test]
    fn validates_rules_and_empty_settings() {
        Validate(&Value::Null).unwrap();
        Validate(&json!({})).unwrap();
        Validate(&json!({"blockedSourceIPs": ["192.0.2.0/24", "!198.51.100.1", "2001:db8::/32"]}))
            .unwrap();
        assert!(Validate(&json!({"allowedSourceIPs": ["not-an-ip"]})).is_err());
    }

    #[tokio::test]
    async fn blocks_and_allows_peers() {
        let (client, server) = tokio::io::duplex(64);
        let addr = |octet| SocketAddr::from(([192, 0, 2, octet], 1234));
        let raw: BoxedStream = Box::new(Addressed {
            inner: Box::new(server),
            local: addr(2),
            peer: addr(1),
        });
        let mut filtered = WrapServer(
            raw,
            &json!({"blockedSourceIPs": ["192.0.2.0/24"], "allowedSourceIPs": ["192.0.2.0/25"]}),
        )
        .unwrap();
        let mut client = client;
        client.write_all(b"hello").await.unwrap();
        let mut buf = [0u8; 5];
        let err = filtered.read_exact(&mut buf).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

        let (client, server) = tokio::io::duplex(64);
        let raw: BoxedStream = Box::new(Addressed {
            inner: Box::new(server),
            local: addr(2),
            peer: addr(9),
        });
        let mut filtered = WrapServer(raw, &json!({"allowedSourceIPs": ["192.0.2.0/24"]})).unwrap();
        let mut client = client;
        client.write_all(b"hello").await.unwrap();
        let mut buf = [0u8; 5];
        filtered.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello");
        let _ = Arc::new(());
    }
}
