#![allow(non_snake_case, non_camel_case_types, non_upper_case_globals)]
use async_trait::async_trait;
use std::{net::SocketAddr, sync::Arc, time::Duration};

use bytes::Bytes;
use tokio::{io::AsyncWriteExt, time::timeout};
use tokio_util::sync::CancellationToken;
use xray_common::{
    BoxedStream, Destination, UdpPacket, XrayError,
    log::{AccessMessage, AccessStatus, CurrentSessionID, RecordAccess, RecordGeneral, Severity},
};
use xray_config::{InboundDetourConfig, StreamConfig};
use xray_transport::hysteria::{AuthUser, Server as TransportServer, ServerEvent};

use super::Validator;
use super::protocol::{ReadTCPRequest, UDPReader, UDPWriter, UdpTunnelConn, WriteTCPResponse};
use crate::{Dispatcher, InboundHandler, SessionContext, serve};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(60);

pub struct Server {
    cfg: InboundDetourConfig,
    validator: Arc<Validator>,
}

impl Server {
    pub(super) fn new(cfg: InboundDetourConfig, validator: Arc<Validator>) -> Self {
        Self { cfg, validator }
    }
}

fn log_general(severity: Severity, caller: &str, content: &str) {
    RecordGeneral(severity, CurrentSessionID(), caller, content);
}

fn record_rejected(source: SocketAddr, reason: &str) {
    RecordAccess(AccessMessage {
        From: source.to_string(),
        To: String::new(),
        Status: AccessStatus::Rejected,
        Reason: reason.to_owned(),
        Email: String::new(),
        Detour: String::new(),
    });
}

fn session_context(
    tag: &str,
    source: SocketAddr,
    local: SocketAddr,
    destination: Destination,
    user: Option<&AuthUser>,
) -> SessionContext {
    let mut ctx = SessionContext::new(tag, source, destination);
    ctx.local = Some(local);
    ctx.inbound_protocol = "hysteria".to_owned();
    if let Some(user) = user {
        if !user.Email.is_empty() {
            ctx.user_email = Some(user.Email.clone());
        }
        ctx.user_level = user.Level;
        ctx.vless_route = user.VR;
    }
    ctx
}

#[async_trait]
impl InboundHandler for Server {
    fn tag(&self) -> &str {
        &self.cfg.Tag
    }

    async fn start(
        &self,
        dispatcher: Arc<dyn Dispatcher>,
        cancel: CancellationToken,
    ) -> Result<(), XrayError> {
        let stream: &StreamConfig = self
            .cfg
            .StreamSetting
            .as_ref()
            .ok_or_else(|| XrayError::Config("not hysteria transport".into()))?;
        let addrs = serve::listen_addrs(&self.cfg).await?;
        let mut servers = Vec::with_capacity(addrs.len());
        for addr in addrs {
            let server = TransportServer::bind(addr, stream, self.validator.clone()).await?;
            servers.push(server);
        }
        let tag = self.cfg.Tag.clone();
        for server in servers {
            let dispatcher = dispatcher.clone();
            let tag = tag.clone();
            let cancel = cancel.clone();
            serve::spawn_listener(async move {
                let server = Arc::new(server);
                loop {
                    tokio::select! {
                        _ = cancel.cancelled() => break,
                        event = server.accept() => match event {
                            Ok(event) => {
                                let dispatcher = dispatcher.clone();
                                let tag = tag.clone();
                                tokio::spawn(async move {
                                    if let Err(error) = handle_event(event, &tag, dispatcher).await {
                                        tracing::debug!(%error, "hysteria session ended");
                                    }
                                });
                            }
                            Err(XrayError::Closed) => break,
                            Err(error) => {
                                tracing::debug!(%error, "hysteria accept failed");
                                tokio::time::sleep(Duration::from_millis(10)).await;
                            }
                        }
                    }
                }
            });
        }
        Ok(())
    }

    async fn AddUser(&self, user: xray_common::MemoryUser) -> Result<(), XrayError> {
        self.validator.Add(user)
    }

    async fn RemoveUser(&self, email: &str) -> Result<(), XrayError> {
        self.validator.DelByEmail(email)
    }

    async fn GetUsers(&self) -> Result<Vec<xray_common::MemoryUser>, XrayError> {
        Ok(self.validator.GetAll())
    }
}

async fn handle_event(
    event: ServerEvent,
    tag: &str,
    dispatcher: Arc<dyn Dispatcher>,
) -> Result<(), XrayError> {
    match event {
        ServerEvent::Tcp {
            stream,
            source,
            local,
            user,
        } => handle_tcp_session(stream, source, local, user, tag, dispatcher).await,
        ServerEvent::Udp {
            stream,
            source,
            local,
            user,
        } => handle_udp_session(stream, source, local, user, tag, dispatcher).await,
    }
}

async fn handle_tcp_session(
    mut stream: BoxedStream,
    source: SocketAddr,
    local: SocketAddr,
    user: Option<AuthUser>,
    tag: &str,
    dispatcher: Arc<dyn Dispatcher>,
) -> Result<(), XrayError> {
    let addr = match timeout(HANDSHAKE_TIMEOUT, ReadTCPRequest(&mut stream)).await {
        Ok(Ok(addr)) => addr,
        Ok(Err(error)) => {
            record_rejected(source, &error.to_string());
            return Err(XrayError::Protocol(format!(
                "failed to create request from: {source}"
            )));
        }
        Err(_) => {
            let error = XrayError::Timeout;
            record_rejected(source, &error.to_string());
            return Err(error);
        }
    };
    let dest: Destination = format!("tcp:{addr}")
        .parse()
        .map_err(|e: XrayError| XrayError::Protocol(e.to_string()))?;
    log_general(
        Severity::Info,
        "proxy/hysteria/server",
        &format!("tunnelling request to {dest}"),
    );
    WriteTCPResponse(&mut stream, true, "").await?;
    stream.flush().await?;
    let ctx = session_context(tag, source, local, dest, user.as_ref());
    dispatcher.dispatch_tcp(ctx, stream).await
}

async fn handle_udp_session(
    stream: BoxedStream,
    source: SocketAddr,
    local: SocketAddr,
    user: Option<AuthUser>,
    tag: &str,
    dispatcher: Arc<dyn Dispatcher>,
) -> Result<(), XrayError> {
    let (read_half, write_half) = tokio::io::split(stream);
    let mut reader = UDPReader::new(read_half);
    let mut buf = vec![0u8; 65535];
    let (n, dest) = timeout(HANDSHAKE_TIMEOUT, reader.ReadFrom(&mut buf))
        .await
        .map_err(|_| XrayError::Timeout)??;
    buf.truncate(n);
    let first = UdpPacket {
        payload: Bytes::from(buf),
        source: None,
        destination: dest.clone(),
    };
    let writer = UDPWriter::new(write_half, dest.NetAddr());
    let conn = UdpTunnelConn::new(reader, writer, Some(first));
    let ctx = session_context(tag, source, local, dest, user.as_ref());
    dispatcher.dispatch_udp(ctx, Box::new(conn)).await
}
