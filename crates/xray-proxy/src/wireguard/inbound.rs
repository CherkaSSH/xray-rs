use super::{
    Config,
    device::Device,
    log_general,
    netstack::{self, Accepted},
};
use crate::{Dispatcher, InboundHandler, serve};
use std::sync::Arc;
use tokio::{net::UdpSocket, sync::mpsc, task::JoinSet};
use tokio_util::sync::CancellationToken;
use xray_common::{Destination, Result, log::Severity};
use xray_config::InboundDetourConfig;

pub(super) struct Inbound {
    listen: InboundDetourConfig,
    config: Arc<Config>,
}

impl Inbound {
    pub(super) fn new(cfg: &InboundDetourConfig, config: Arc<Config>) -> Self {
        let listen = InboundDetourConfig {
            Tag: cfg.Tag.clone(),
            ListenOn: cfg.ListenOn.clone(),
            PortList: cfg.PortList.clone(),
            ..Default::default()
        };
        Self { listen, config }
    }
}

#[async_trait::async_trait]
impl InboundHandler for Inbound {
    fn tag(&self) -> &str {
        &self.listen.Tag
    }

    async fn start(
        &self,
        dispatcher: Arc<dyn Dispatcher>,
        cancel: CancellationToken,
    ) -> Result<()> {
        let mut sockets = Vec::new();
        for addr in serve::listen_addrs(&self.listen).await? {
            sockets.push(UdpSocket::bind(addr).await?);
        }
        for socket in sockets {
            let device = Device::new(self.config.clone(), socket, None);
            let config = self.config.clone();
            let tag = self.listen.Tag.clone();
            let dispatcher = dispatcher.clone();
            let cancel = cancel.clone();
            serve::spawn_listener(async move {
                let (tx, mut rx) = mpsc::channel(128);
                let stack = netstack::serve(config, vec![device], netstack::Role::Server(tag, tx));
                tokio::pin!(stack);
                let mut tasks = JoinSet::new();
                loop {
                    tokio::select! {
                        _ = cancel.cancelled() => break,
                        _ = &mut stack => break,
                        Some((ctx, flow)) = rx.recv() => {
                            let dispatcher = dispatcher.clone();
                            tasks.spawn(async move {
                                serve::handshake_complete();
                                let source = Destination::from_socket(ctx.destination.Network, ctx.source);
                                let destination = ctx.destination.clone();
                                log_general(
                                    Severity::Info,
                                    &format!("processing from {source} to {destination}"),
                                );
                                let result = match flow {
                                    Accepted::Tcp(stream) => dispatcher.dispatch_tcp(ctx, stream).await,
                                    Accepted::Udp(conn) => dispatcher.dispatch_udp(ctx, conn).await,
                                };
                                if let Err(err) = result {
                                    log_general(
                                        Severity::Error,
                                        &format!("connection closed > {err}"),
                                    );
                                }
                            });
                        }
                        Some(result) = tasks.join_next(), if !tasks.is_empty() => {
                            if let Err(e) = result {
                                tracing::error!(error=%e, "WireGuard dispatch failed");
                            }
                        }
                    }
                }
            });
        }
        Ok(())
    }
}
