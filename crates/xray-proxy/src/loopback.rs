//! Re-enter the router without opening a network connection.
use crate::{Dispatcher, OutboundHandler, ProxyBuildContext, SessionContext};
use async_trait::async_trait;
use std::{
    future::Future,
    io,
    net::{Ipv4Addr, SocketAddr},
    pin::Pin,
    sync::{Arc, OnceLock, Weak},
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};
use tokio_util::{sync::CancellationToken, task::AbortOnDropHandle};
use xray_common::{
    AsyncStream, BoxedStream, Destination, PacketConn, PacketPipe, Result, UdpPacket, XrayError,
    log::{RecordGeneral, Severity},
};
use xray_config::{LoopbackConfig, OutboundDetourConfig};

fn log_general(severity: Severity, content: &str) {
    RecordGeneral(
        severity,
        xray_common::log::CurrentSessionID(),
        "proxy/loopback",
        content,
    );
}

pub fn New(cfg: &OutboundDetourConfig, _: &ProxyBuildContext) -> Result<Arc<dyn OutboundHandler>> {
    let settings: LoopbackConfig = cfg.settings_as()?;
    Ok(Arc::new(Loopback {
        tag: cfg.Tag.clone(),
        inbound: settings.InboundTag,
        dispatcher: OnceLock::new(),
    }))
}

struct Loopback {
    tag: String,
    inbound: String,
    dispatcher: OnceLock<Weak<dyn Dispatcher>>,
}

impl Loopback {
    fn prepare(&self, ctx: &mut SessionContext) -> Result<()> {
        if ctx.hop_count >= 8 {
            return Err(XrayError::Routing("loopback hop limit exceeded".into()));
        }
        ctx.hop_count += 1;
        ctx.inbound_tag.clone_from(&self.inbound);
        // Preserve inbound_protocol; the dispatcher applies the virtual
        // inbound's own sniffing policy and must not reuse stale sniff data.
        ctx.sniffed_domain = None;
        ctx.sniffed_protocol = None;
        Ok(())
    }

    fn route(&self, ctx: &mut SessionContext) -> Result<Arc<dyn Dispatcher>> {
        self.prepare(ctx)?;
        log_general(
            Severity::Info,
            &format!("opening connection to {}", ctx.destination),
        );
        self.dispatcher
            .get()
            .and_then(Weak::upgrade)
            .ok_or(XrayError::Closed)
    }

    fn new_session(&self, dest: &Destination) -> Result<(Arc<dyn Dispatcher>, SessionContext)> {
        let mut ctx =
            SessionContext::new("", SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), dest.clone());
        Ok((self.route(&mut ctx)?, ctx))
    }
}

#[async_trait]
impl OutboundHandler for Loopback {
    fn tag(&self) -> &str {
        &self.tag
    }

    async fn start(&self, dispatcher: Arc<dyn Dispatcher>, _: CancellationToken) -> Result<()> {
        self.dispatcher
            .set(Arc::downgrade(&dispatcher))
            .map_err(|_| XrayError::Config("loopback already started".into()))
    }

    async fn handle_tcp(&self, mut ctx: SessionContext, stream: BoxedStream) -> Result<()> {
        self.route(&mut ctx)?.dispatch_tcp(ctx, stream).await
    }

    async fn handle_udp(&self, mut ctx: SessionContext, conn: Box<dyn PacketConn>) -> Result<()> {
        self.route(&mut ctx)?.dispatch_udp(ctx, conn).await
    }

    async fn dial_tcp(&self, dest: &Destination) -> Result<BoxedStream> {
        let (dispatcher, ctx) = self.new_session(dest)?;
        Ok(tcp_pipe(move |stream| async move {
            dispatcher.dispatch_tcp(ctx, stream).await
        }))
    }

    async fn dial_udp(&self, dest: &Destination) -> Result<Box<dyn PacketConn>> {
        let (dispatcher, ctx) = self.new_session(dest)?;
        Ok(udp_pipe(move |conn| async move {
            dispatcher.dispatch_udp(ctx, conn).await
        }))
    }
}

// Local outbounds can also be the next hop of another dialer. Keep the
// serving task tied to the returned endpoint, even while blocked on remote I/O.
struct Endpoint<T> {
    io: T,
    _task: AbortOnDropHandle<()>,
}

fn serve<T>(io: T, f: impl Future<Output = Result<()>> + Send + 'static) -> Endpoint<T> {
    let task = tokio::spawn(async move {
        if let Err(e) = f.await {
            log_general(
                Severity::Info,
                &format!("failed to process loopback connection: {e}"),
            );
        }
    });
    Endpoint {
        io,
        _task: AbortOnDropHandle::new(task),
    }
}

pub(super) fn tcp_pipe<F>(handle: impl FnOnce(BoxedStream) -> F) -> BoxedStream
where
    F: Future<Output = Result<()>> + Send + 'static,
{
    let (a, b) = tokio::io::duplex(64 * 1024);
    Box::new(serve(a, handle(Box::new(b))))
}

pub(super) fn udp_pipe<F>(handle: impl FnOnce(Box<dyn PacketConn>) -> F) -> Box<dyn PacketConn>
where
    F: Future<Output = Result<()>> + Send + 'static,
{
    let (a, b) = PacketPipe::pair(64);
    Box::new(serve(a, handle(Box::new(b))))
}

impl AsyncStream for Endpoint<DuplexStream> {}
impl AsyncRead for Endpoint<DuplexStream> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}
impl AsyncWrite for Endpoint<DuplexStream> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, data)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}
#[async_trait]
impl PacketConn for Endpoint<PacketPipe> {
    async fn read_packet(&mut self) -> Result<UdpPacket> {
        self.io.read_packet().await
    }
    async fn write_packet(&mut self, pkt: UdpPacket) -> Result<()> {
        self.io.write_packet(pkt).await
    }
    async fn close(&mut self) -> Result<()> {
        self._task.abort();
        self.io.close().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hop_limit_precedes_dispatch() {
        let handler = Loopback {
            tag: "out".into(),
            inbound: "next".into(),
            dispatcher: OnceLock::new(),
        };
        let mut ctx = SessionContext::new(
            "original",
            "127.0.0.1:42".parse().unwrap(),
            "tcp:example.com:443".parse().unwrap(),
        );
        ctx.hop_count = 8;
        assert!(matches!(
            handler.route(&mut ctx),
            Err(XrayError::Routing(_))
        ));
    }

    #[test]
    fn prepare_preserves_protocol_and_clears_sniffing() -> Result<()> {
        let handler = Loopback {
            tag: "out".into(),
            inbound: "next".into(),
            dispatcher: OnceLock::new(),
        };
        let mut ctx = SessionContext::new(
            "original",
            "127.0.0.1:42".parse().unwrap(),
            "tcp:example.com:443".parse().unwrap(),
        );
        ctx.inbound_protocol = "vless".into();
        ctx.sniffed_domain = Some("old.example".into());
        ctx.sniffed_protocol = Some(xray_common::SniffProtocol::Tls);
        ctx.hop_count = 2;
        handler.prepare(&mut ctx)?;
        assert_eq!(ctx.inbound_tag, "next");
        assert_eq!(ctx.inbound_protocol, "vless");
        assert_eq!(ctx.hop_count, 3);
        assert!(ctx.sniffed_domain.is_none());
        assert!(ctx.sniffed_protocol.is_none());
        Ok(())
    }
}
