//! VMess AEAD inbound: authenticated request headers, TCP/UDP dispatch and
//! the shared native multiplex carrier.

use super::{
    body::Body,
    encoding::{self, Command, Request},
    validator::Validator,
};
use crate::{
    Dispatcher, InboundHandler, ProxyBuildContext, SessionContext,
    serve::{self, serve_tcp},
};
use std::{net::SocketAddr, sync::Arc};
use tokio::io::AsyncWriteExt;
use tokio_util::sync::CancellationToken;
use xray_common::{
    BoxedStream, MemoryUser, Result, UserAccount, XrayError,
    crypto::ParseString,
    log::{AccessMessage, AccessStatus, RecordAccess, RecordGeneral, Severity},
};
use xray_config::{InboundDetourConfig, VMessInboundConfig};

pub fn New(cfg: &InboundDetourConfig, _ctx: &ProxyBuildContext) -> Result<Arc<dyn InboundHandler>> {
    Ok(Arc::new(Inbound::new(cfg)?))
}

pub(super) struct Inbound {
    cfg: InboundDetourConfig,
    server: Arc<Server>,
}

struct Server {
    tag: String,
    users: Validator,
    disable_insecure: bool,
    mux: serve::mux::Server,
}

fn log_general(severity: Severity, content: &str) {
    RecordGeneral(
        severity,
        xray_common::log::CurrentSessionID(),
        "proxy/vmess/inbound",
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

fn reject(source: SocketAddr, reason: &str) {
    RecordAccess(AccessMessage {
        From: source.to_string(),
        To: String::new(),
        Status: AccessStatus::Rejected,
        Reason: reason.to_owned(),
        Email: String::new(),
        Detour: String::new(),
    });
}

impl Inbound {
    pub(super) fn new(cfg: &InboundDetourConfig) -> Result<Self> {
        let settings: VMessInboundConfig = cfg.settings_as()?;
        let users = Validator::new();
        for user in settings.Users {
            let id = ParseString(&user.ID)?;
            users.add(MemoryUser {
                Email: user.Email,
                Level: user.Level,
                Account: UserAccount::Vmess {
                    id,
                    alter_id: user.alter_id,
                    security: user.Security,
                },
            })?;
        }
        Ok(Self {
            cfg: cfg.clone(),
            server: Arc::new(Server {
                tag: cfg.Tag.clone(),
                users,
                disable_insecure: settings.disable_insecure_encryption,
                mux: serve::mux::Server::default(),
            }),
        })
    }
}

#[async_trait::async_trait]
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
        serve_tcp(&self.cfg, cancel, move |stream, source| {
            let server = server.clone();
            let dispatcher = dispatcher.clone();
            async move { server.handle(stream, source, dispatcher).await }
        })
        .await
    }

    async fn AddUser(&self, user: MemoryUser) -> Result<()> {
        self.server.users.add(user)
    }

    async fn RemoveUser(&self, email: &str) -> Result<()> {
        self.server.users.remove(email)
    }

    async fn GetUsers(&self) -> Result<Vec<MemoryUser>> {
        Ok(self.server.users.users())
    }
}

impl Server {
    async fn handle(
        &self,
        mut stream: BoxedStream,
        source: SocketAddr,
        dispatcher: Arc<dyn Dispatcher>,
    ) -> Result<()> {
        let request =
            match encoding::read_request(&mut stream, &self.users, self.disable_insecure).await {
                Ok(request) => request,
                Err(error) => {
                    let eof = matches!(error, XrayError::Closed)
                        || matches!(&error, XrayError::Io(error) if matches!(
                            error.kind(),
                            std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::ConnectionReset
                        ));
                    if !eof {
                        let reason = error_reason(&error);
                        reject(source, &reason);
                        log_general(
                            Severity::Info,
                            &format!("connection ends: invalid request from {source}: {reason}"),
                        );
                    }
                    return Err(error);
                }
            };
        // The request header is the only data protected by the listener's
        // pre-auth handshake timeout.
        serve::handshake_complete();
        let Request {
            account,
            session,
            command,
            dest,
        } = request;
        let response = session.response_header()?;
        stream.write_all(&response).await?;
        stream.flush().await?;
        log_general(Severity::Info, &format!("received request for {dest}"));
        let body = Body::server(stream, session);
        let ctx = SessionContext::new(&self.tag, source, dest.clone()).with_user(&account.user);
        let result = tokio::select! {
            biased;
            _ = account.revoked.cancelled() => Ok(()),
            result = self.dispatch(command, body, dest, ctx, dispatcher) => result,
        };
        if let Err(error) = &result {
            log_general(
                Severity::Info,
                &format!("connection ends: {}", error_reason(error)),
            );
        }
        result
    }

    async fn dispatch(
        &self,
        command: Command,
        body: Body,
        dest: xray_common::Destination,
        ctx: SessionContext,
        dispatcher: Arc<dyn Dispatcher>,
    ) -> Result<()> {
        match command {
            Command::Tcp => dispatcher.dispatch_tcp(ctx, Box::new(body)).await,
            Command::Udp => {
                let packets = body.datagrams(dest);
                dispatcher.dispatch_udp(ctx, packets).await
            }
            Command::Mux => self.mux.serve(Box::new(body), dispatcher, ctx).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::socks::test_log;
    use crate::{DnsLookup, ReverseRegistry};
    use async_trait::async_trait;
    use serde_json::json;
    use std::sync::Mutex;
    use tokio::io::{AsyncReadExt, duplex};
    use xray_common::{Destination, PacketConn, crypto::vmess_cmd_key};

    use super::super::encoding::{Security, Session};

    fn inbound_config(settings: serde_json::Value) -> InboundDetourConfig {
        InboundDetourConfig {
            Tag: "vmess-in".into(),
            Settings: settings,
            ..Default::default()
        }
    }

    struct DummyReverse;

    #[async_trait]
    impl ReverseRegistry for DummyReverse {
        async fn register_portal_session(
            &self,
            _: &str,
            _: tokio::sync::mpsc::Sender<(Destination, BoxedStream)>,
        ) -> Result<()> {
            Err(xray_common::XrayError::Unsupported("reverse".into()))
        }

        async fn dial_portal(&self, _: &str, _: Destination) -> Result<BoxedStream> {
            Err(xray_common::XrayError::Unsupported("reverse".into()))
        }
    }

    struct Echo {
        contexts: Mutex<Vec<SessionContext>>,
    }

    #[async_trait]
    impl Dispatcher for Echo {
        async fn dispatch_tcp(&self, ctx: SessionContext, mut stream: BoxedStream) -> Result<()> {
            self.contexts
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(ctx);
            let mut data = [0; 5];
            stream.read_exact(&mut data).await?;
            stream.write_all(&data).await?;
            stream.flush().await?;
            Ok(())
        }

        async fn dispatch_udp(&self, _: SessionContext, _: Box<dyn PacketConn>) -> Result<()> {
            Ok(())
        }

        async fn dial_outbound_tcp(&self, _: &str, _: &Destination) -> Result<BoxedStream> {
            Err(xray_common::XrayError::Unsupported("dial".into()))
        }

        async fn dial_outbound_udp(&self, _: &str, _: &Destination) -> Result<Box<dyn PacketConn>> {
            Err(xray_common::XrayError::Unsupported("dial".into()))
        }

        fn dns(&self) -> Option<Arc<dyn DnsLookup>> {
            None
        }

        fn reverse(&self) -> Arc<dyn ReverseRegistry> {
            Arc::new(DummyReverse)
        }
    }

    #[tokio::test]
    async fn tcp_request_dispatch_and_response_header() -> Result<()> {
        let id = ParseString("test-user")?;
        let inbound = Inbound::new(&inbound_config(json!({
            "users": [{"email":"u@example.com","level":3,"id":id.to_string(),"security":"aes-128-gcm"}]
        })))?;
        let dispatcher = Arc::new(Echo {
            contexts: Mutex::new(Vec::new()),
        });
        let dest: Destination = "tcp:example.com:443".parse()?;
        let key = vmess_cmd_key(&id);

        let (client, server_stream) = duplex(4096);
        let server = inbound.server.clone();
        let source: SocketAddr = "127.0.0.1:1234".parse().unwrap();
        let handle = tokio::spawn({
            let dispatcher = dispatcher.clone();
            async move {
                server
                    .handle(Box::new(server_stream), source, dispatcher)
                    .await
            }
        });

        let mut stream = client;
        let session = Session::client(Security::Aes, false, Command::Tcp);
        let header = session.encode(&key, Command::Tcp, &dest)?;
        stream.write_all(&header).await?;
        stream.flush().await?;
        let mut body = Body::client(Box::new(stream), session, false);
        body.write_all(b"hello").await?;
        body.flush().await?;
        let mut echoed = [0; 5];
        body.read_exact(&mut echoed).await?;
        assert_eq!(&echoed, b"hello");
        drop(body);
        handle.await.unwrap()?;

        let contexts = dispatcher.contexts.lock().unwrap();
        assert_eq!(contexts.len(), 1);
        assert_eq!(contexts[0].inbound_tag, "vmess-in");
        assert_eq!(contexts[0].destination, dest);
        assert_eq!(contexts[0].user_email.as_deref(), Some("u@example.com"));
        assert_eq!(contexts[0].user_level, 3);
        Ok(())
    }

    #[tokio::test]
    async fn legacy_security_is_rejected_unless_enabled_on_inbound() -> Result<()> {
        let id = ParseString("legacy-user")?;
        let dest: Destination = "tcp:example.com:80".parse()?;
        let key = vmess_cmd_key(&id);
        for (disable, accepted) in [(true, false), (false, true)] {
            let settings = json!({
                "users": [{"email":"legacy@example.com","id":id.to_string(),"security":"none"}],
                "disableInsecureEncryption": disable
            });
            let server = Inbound::new(&inbound_config(settings))?.server;
            let session = Session::client(Security::None, false, Command::Tcp);
            let data = session.encode(&key, Command::Tcp, &dest)?;
            let mut stream = &data[..];
            let parsed =
                encoding::read_request(&mut stream, &server.users, server.disable_insecure).await;
            assert_eq!(parsed.is_ok(), accepted);
            if !accepted {
                assert!(parsed.is_err());
            }
        }
        Ok(())
    }

    #[test]
    fn config_users_are_validated_and_listed() -> Result<()> {
        let id = ParseString("user-id")?;
        let inbound = Inbound::new(&inbound_config(json!({
            "clients": [{"email":"a@example.com","id":id.to_string(),"security":"auto"}]
        })))?;
        let users = inbound.server.users.users();
        assert_eq!(users.len(), 1);
        assert_eq!(users[0].Email, "a@example.com");
        let mut other = users[0].clone();
        other.Email = "b@example.com".into();
        assert!(inbound.server.users.add(other.clone()).is_err());
        other.Account = UserAccount::Vmess {
            id: ParseString("other-user")?,
            alter_id: 0,
            security: "auto".into(),
        };
        inbound.server.users.add(other)?;
        assert_eq!(inbound.server.users.users().len(), 2);
        Ok(())
    }

    #[tokio::test]
    async fn invalid_auth_logs_rejection_and_general_message() -> Result<()> {
        let source: SocketAddr = "127.0.0.1:1234".parse().unwrap();
        let id = ParseString("test-user")?;
        let inbound = Inbound::new(&inbound_config(json!({
            "users": [{"email":"u@example.com","id":id.to_string(),"security":"aes-128-gcm"}]
        })))?;
        let (mut client, server_side) = duplex(4096);
        let writer = tokio::spawn(async move {
            client.write_all(&[0u8; 16]).await?;
            client.shutdown().await?;
            Ok::<_, xray_common::XrayError>(())
        });
        let (result, captured) = test_log::capture(inbound.server.handle(
            Box::new(server_side),
            source,
            Arc::new(test_log::NoDispatcher),
        ))
        .await;
        assert!(matches!(result, Err(XrayError::Auth(_))));
        writer.await.expect("writer task")?;
        assert!(
            captured.access.iter().any(|message| {
                message.Status == xray_common::log::AccessStatus::Rejected
                    && message.Reason == "unknown or expired VMess AuthID"
                    && message.From == source.to_string()
            }),
            "missing rejected access message: {:?}",
            captured.access
        );
        assert!(
            captured.general.iter().any(|message| {
                message.Content.contains(&format!(
                    "connection ends: invalid request from {source}: unknown or expired VMess AuthID"
                ))
            }),
            "missing general rejection log: {:?}",
            captured.general
        );
        Ok(())
    }
}
