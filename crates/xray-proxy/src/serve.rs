//! Shared listener lifetime and connection supervision for stream protocols.
pub mod mux;
mod supervision;
use std::{future::Future, net::SocketAddr, sync::Arc};
pub use supervision::{ListenerScope, handshake_complete, spawn_listener};
pub(crate) use supervision::{local_addr, protocol, wire_counted};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use xray_common::{BoxedStream, Result, XrayError};
use xray_config::InboundDetourConfig;

/// Whether an inbound `listen` value names a Unix domain socket path or abstract socket.
pub fn is_unix_listen(listen: &str) -> bool {
    listen.starts_with('/') || listen.starts_with('@')
}

pub async fn listen_addrs(cfg: &InboundDetourConfig) -> Result<Vec<SocketAddr>> {
    let host = if cfg.ListenOn.is_empty() {
        "0.0.0.0"
    } else {
        cfg.ListenOn.trim_matches(['[', ']'])
    };
    let ip = tokio::net::lookup_host((host, 0))
        .await?
        .next()
        .ok_or_else(|| XrayError::Config(format!("cannot resolve listen address {host}")))?
        .ip();
    let addrs: Vec<_> = cfg
        .PortList
        .Ports()
        .map(|p| SocketAddr::new(ip, p))
        .collect();
    if addrs.is_empty() {
        return Err(XrayError::Config(format!(
            "inbound {:?} needs a port",
            cfg.Tag
        )));
    }
    Ok(addrs)
}

/// Bind every port before spawning any accept loop. Dropping the JoinSet cancels
/// outstanding sessions on shutdown, including incomplete handshakes.
pub async fn serve_tcp<F, Fut>(
    cfg: &InboundDetourConfig,
    cancel: CancellationToken,
    handle: F,
) -> Result<()>
where
    F: Fn(BoxedStream, SocketAddr) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<()>> + Send + 'static,
{
    let mut listeners = Vec::new();
    if is_unix_listen(&cfg.ListenOn) {
        let defaults = xray_config::StreamConfig::default();
        let stream = cfg.StreamSetting.as_ref().unwrap_or(&defaults);
        listeners.push(xray_transport::factory::build_unix_listener(&cfg.ListenOn, stream).await?);
    } else {
        for addr in listen_addrs(cfg).await? {
            listeners.push(xray_transport::build_listener(addr, cfg.StreamSetting.as_ref()).await?);
        }
    }
    let handle = Arc::new(handle);
    for listener in listeners {
        let handle = handle.clone();
        let cancel = cancel.clone();
        let scope = ListenerScope::current();
        let protocol = cfg.Protocol.clone();
        spawn_listener(async move {
            let mut active = JoinSet::new();
            let mut completed_since_trim = 0usize;
            loop {
                tokio::select! {
                    biased;
                    _=cancel.cancelled()=>break,
                    Some(result)=active.join_next(),if !active.is_empty()=>{
                        match result {
                            Err(e)=>tracing::error!(error=%e,"connection task failed"),
                            Ok(Err(e))=>tracing::debug!(error=%e,"connection ended"),
                            Ok(Ok(()))=>{}
                        }
                        completed_since_trim += 1;
                        if active.is_empty() && completed_since_trim >= 16 {
                            completed_since_trim = 0;
                            #[cfg(all(target_os = "linux", target_env = "gnu"))]
                            unsafe {
                                libc::malloc_trim(0);
                            }
                        }
                    },
                    next=listener.Accept()=>match next {
                        Ok((stream,source))=>{
                            let handle=handle.clone();
                            let session=scope.session(&protocol,stream.local_addr());
                            let stream=scope.wrap(stream);
                            active.spawn(session.run(async move {handle(stream,source).await}));
                        },
                        Err(XrayError::Closed)=>break,
                        Err(e)=>{tracing::debug!(error=%e,"accept failed");tokio::time::sleep(std::time::Duration::from_millis(10)).await;}
                    }
                }
            }
        });
    }
    Ok(())
}
