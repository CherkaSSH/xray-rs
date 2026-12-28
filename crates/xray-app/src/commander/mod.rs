//! Xray's control plane, shared by standalone listeners and routed streams.
mod handler_svc;
mod logger_svc;
mod observatory_svc;
pub mod proto;
mod reflection_svc;
mod router_svc;
mod stats_svc;

use std::{convert::Infallible, future::Future, pin::Pin, sync::Arc, time::Instant};

use hyper::{Request, Response, body::Incoming, server::conn::http2, service::service_fn};
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::{
    net::TcpListener,
    sync::{mpsc, oneshot},
    task::JoinSet,
};
use tokio_util::sync::CancellationToken;
use tonic::{Status, body::BoxBody, codec::ProstCodec, server::Grpc};
use xray_common::{BoxedStream, Destination, Result, XrayError};
use xray_config::APIConfig;
use xray_proxy::{OutboundHandler, SessionContext};

use crate::{CommanderControl, Observer, Router, stats::Instance};
use prost::Message as _;
use proto::*;

/// Single non-generic gRPC raw-bytes codec shared across all unary RPCs to
/// avoid monomorphizing `tonic::server::Grpc` / `tonic::client::Grpc` per RPC.
#[derive(Clone, Copy, Default)]
pub struct RawBytesCodec;

#[derive(Clone, Copy, Default)]
pub struct RawBytesEncoder;

#[derive(Clone, Copy, Default)]
pub struct RawBytesDecoder;

impl tonic::codec::Encoder for RawBytesEncoder {
    type Item = Vec<u8>;
    type Error = Status;

    fn encode(
        &mut self,
        item: Self::Item,
        dst: &mut tonic::codec::EncodeBuf<'_>,
    ) -> std::result::Result<(), Self::Error> {
        use bytes::BufMut;
        dst.put_slice(&item);
        Ok(())
    }
}

impl tonic::codec::Decoder for RawBytesDecoder {
    type Item = Vec<u8>;
    type Error = Status;

    fn decode(
        &mut self,
        src: &mut tonic::codec::DecodeBuf<'_>,
    ) -> std::result::Result<Option<Self::Item>, Self::Error> {
        use bytes::Buf;
        let len = src.remaining();
        let mut out = vec![0u8; len];
        src.copy_to_slice(&mut out);
        Ok(Some(out))
    }
}

impl tonic::codec::Codec for RawBytesCodec {
    type Encode = Vec<u8>;
    type Decode = Vec<u8>;
    type Encoder = RawBytesEncoder;
    type Decoder = RawBytesDecoder;

    fn encoder(&mut self) -> Self::Encoder {
        RawBytesEncoder
    }

    fn decoder(&mut self) -> Self::Decoder {
        RawBytesDecoder
    }
}

type UnaryHandler = Box<dyn FnOnce(Vec<u8>) -> Pin<Box<dyn Future<Output = Rpc<Vec<u8>>> + Send>> + Send>;

async fn grpc_unary_raw(req: Request<Incoming>, handler: UnaryHandler) -> Response<BoxBody> {
    let mut handler = Some(handler);
    let svc = tower::service_fn(move |request: tonic::Request<Vec<u8>>| {
        let f = handler.take().expect("unary called once");
        let bytes = request.into_inner();
        async move { f(bytes).await.map(tonic::Response::new).map_err(|s| *s) }
    });
    Grpc::new(RawBytesCodec).unary(svc, req).await
}

type Rpc<T> = std::result::Result<T, Box<Status>>;
fn invalid(reason: impl std::fmt::Display) -> Box<Status> {
    Box::new(Status::invalid_argument(reason.to_string()))
}
fn failure(err: XrayError) -> Box<Status> {
    match err {
        XrayError::Config(_) | XrayError::Protocol(_) => invalid(err),
        XrayError::Closed => Box::new(Status::unavailable("instance closed")),
        XrayError::Timeout => Box::new(Status::deadline_exceeded("operation timed out")),
        XrayError::Unsupported(_) => Box::new(Status::failed_precondition(err.to_string())),
        _ => Box::new(Status::unknown(err.to_string())),
    }
}

struct Services {
    control: Arc<dyn CommanderControl>,
    stats: Arc<Instance>,
    router: Arc<Router>,
    observatory: Option<Arc<Observer>>,
    started: Instant,
    handlers_enabled: bool,
    stats_enabled: bool,
    router_enabled: bool,
    logger_enabled: bool,
    observatory_enabled: bool,
    reflection_enabled: bool,
}

impl Services {
    pub(super) fn reflection_service_names(&self) -> Vec<String> {
        let mut services = Vec::new();
        if self.handlers_enabled {
            services.push("xray.app.proxyman.command.HandlerService".into());
        }
        if self.stats_enabled {
            services.push("xray.app.stats.command.StatsService".into());
        }
        if self.router_enabled {
            services.push("xray.app.router.command.RoutingService".into());
        }
        if self.logger_enabled {
            services.push("xray.app.log.command.LoggerService".into());
        }
        if self.observatory_enabled {
            services.push("xray.core.app.observatory.command.ObservatoryService".into());
        }
        if self.reflection_enabled {
            services.push("grpc.reflection.v1.ServerReflection".into());
            services.push("grpc.reflection.v1alpha.ServerReflection".into());
        }
        services.sort();
        services
    }

    async fn list_outbounds_with_metrics(
        &self,
        request: ListOutboundsRequest,
    ) -> Rpc<ListOutboundsResponse> {
        let configs = self.control.outbound_configs().await;
        if configs.iter().all(|config| config.Protocol != "metrics") {
            return Services::list_outbounds(self, request).await;
        }
        let outbounds = configs
            .iter()
            .map(|config| {
                if config.Protocol == "metrics" {
                    // Go's metrics outbound reports nil sender/proxy settings.
                    Ok(OutboundHandlerConfig {
                        tag: config.Tag.clone(),
                        ..Default::default()
                    })
                } else {
                    handler_svc::encode_outbound_handler(config)
                }
            })
            .collect::<Rpc<Vec<_>>>()?;
        Ok(ListOutboundsResponse { outbounds })
    }

    async fn dispatch(
        self: Arc<Self>,
        req: Request<Incoming>,
    ) -> std::result::Result<Response<BoxBody>, Infallible> {
        let full_path = req.uri().path();
        if self.reflection_enabled
            && (full_path == "/grpc.reflection.v1.ServerReflection/ServerReflectionInfo"
                || full_path == "/grpc.reflection.v1alpha.ServerReflection/ServerReflectionInfo")
        {
            return reflection_svc::handle(self, req).await;
        }
        let path = full_path
            .strip_prefix("/xray.app.")
            .or_else(|| full_path.strip_prefix("/v2ray.core.app."))
            .or_else(|| full_path.strip_prefix("/xray.core.app."));
        let Some((service, method)) = path.and_then(|s| s.split_once('/')) else {
            return Ok(Status::unimplemented("unknown service").into_http());
        };
        // Tonic's server codec handles framing, size limits, trailers and gRPC errors.
        macro_rules! unary {
            ($request:ty, $handler:ident) => {{
                let services = self.clone();
                grpc_unary_raw(
                    req,
                    Box::new(move |bytes| {
                        Box::pin(async move {
                            let decoded = <$request>::decode(bytes.as_slice()).map_err(invalid)?;
                            let resp = services.$handler(decoded).await?;
                            Ok(resp.encode_to_vec())
                        })
                    }),
                )
                .await
            }};
        }
        let unknown = || Status::unimplemented("unknown method").into_http();
        Ok(match service {
            "stats.command.StatsService" if self.stats_enabled => match method {
                "GetStats" => unary!(GetStatsRequest, get_stats),
                "GetStatsOnline" => unary!(GetStatsRequest, online),
                "GetStatsOnlineIpList" => unary!(GetStatsRequest, online_ips),
                "GetAllOnlineUsers" => unary!(GetAllOnlineUsersRequest, online_users),
                "GetUsersStats" => unary!(GetUsersStatsRequest, users_stats),
                "QueryStats" => unary!(QueryStatsRequest, query_stats),
                "GetSysStats" => unary!(SysStatsRequest, sys_stats),
                _ => unknown(),
            },
            "proxyman.command.HandlerService" if self.handlers_enabled => match method {
                "AddInbound" => unary!(AddInboundRequest, add_inbound),
                "RemoveInbound" => unary!(RemoveInboundRequest, remove_inbound),
                "ListInbounds" => unary!(ListInboundsRequest, list_inbounds),
                "AlterInbound" => unary!(AlterInboundRequest, alter_inbound),
                "GetInboundUsers" => unary!(GetInboundUserRequest, inbound_users),
                "GetInboundUsersCount" => unary!(GetInboundUserRequest, inbound_users_count),
                "AddOutbound" => unary!(AddOutboundRequest, add_outbound),
                "RemoveOutbound" => unary!(RemoveOutboundRequest, remove_outbound),
                "ListOutbounds" => unary!(ListOutboundsRequest, list_outbounds_with_metrics),
                "AlterOutbound" => unary!(AlterOutboundRequest, alter_outbound),
                _ => unknown(),
            },
            "router.command.RoutingService" if self.router_enabled => match method {
                "TestRoute" => unary!(TestRouteRequest, test_route),
                "GetBalancerInfo" => unary!(GetBalancerInfoRequest, balancer_info),
                "OverrideBalancerTarget" => {
                    unary!(OverrideBalancerTargetRequest, override_balancer)
                }
                "AddRule" => unary!(AddRuleRequest, add_rule),
                "RemoveRule" => unary!(RemoveRuleRequest, remove_rule),
                "ListRule" => unary!(ListRuleRequest, list_rules),
                "SubscribeRoutingStats" => {
                    use futures_util::StreamExt;
                    let svc = tower::service_fn(
                        #[allow(clippy::result_large_err)]
                        move |request: tonic::Request<SubscribeRoutingStatsRequest>| {
                            let stream = self
                                .subscribe(request.into_inner())
                                .map(|item| item.map_err(|s| *s));
                            std::future::ready(Ok::<_, Status>(tonic::Response::new(stream)))
                        },
                    );
                    Grpc::new(ProstCodec::default())
                        .server_streaming(svc, req)
                        .await
                }
                _ => unknown(),
            },
            "log.command.LoggerService" if self.logger_enabled && method == "RestartLogger" => {
                unary!(RestartLoggerRequest, restart_logger)
            }
            "observatory.command.ObservatoryService" if self.observatory_enabled => match method {
                "GetOutboundStatus" => unary!(GetOutboundStatusRequest, get_outbound_status),
                _ => unknown(),
            },
            _ => Status::unimplemented("unknown service").into_http(),
        })
    }

    async fn serve(self: Arc<Self>, stream: BoxedStream) -> Result<()> {
        let svc = service_fn(move |req| self.clone().dispatch(req));
        http2::Builder::new(TokioExecutor::new())
            .serve_connection(TokioIo::new(stream), svc)
            .await
            .map_err(|e| XrayError::Protocol(format!("commander HTTP/2: {e}")))
    }
}

type Connection = (BoxedStream, Option<oneshot::Sender<Result<()>>>);
enum Listener {
    Tcp(TcpListener),
    #[cfg(unix)]
    Unix(tokio::net::UnixListener, Option<std::path::PathBuf>),
    Routed(mpsc::Receiver<Connection>),
}

impl Listener {
    async fn accept(&mut self) -> Result<Connection> {
        match self {
            Self::Tcp(listener) => Ok((Box::new(listener.accept().await?.0), None)),
            #[cfg(unix)]
            Self::Unix(listener, _) => Ok((Box::new(listener.accept().await?.0), None)),
            Self::Routed(rx) => rx.recv().await.ok_or(XrayError::Closed),
        }
    }

    async fn run(mut self, services: Arc<Services>, cancel: CancellationToken) {
        let mut tasks = JoinSet::new();
        loop {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                Some(result) = tasks.join_next(), if !tasks.is_empty() => {
                    if let Err(e) = result { tracing::warn!(error = %e, "commander connection task failed"); }
                }
                incoming = self.accept() => match incoming {
                    Ok((stream, done)) => {
                        let svc = services.clone();
                        tasks.spawn(async move {
                            let result = svc.serve(stream).await;
                            if let Some(tx) = done { let _ = tx.send(result); }
                            else if let Err(e) = result { tracing::debug!(error = %e, "commander connection ended"); }
                        });
                    }
                    Err(XrayError::Closed) => break,
                    Err(e) => {
                        tracing::warn!(error = %e, "commander accept failed");
                        break;
                    }
                }
            }
        }
        #[cfg(unix)]
        if let Self::Unix(_, Some(path)) = self
            && let Err(e) = tokio::fs::remove_file(path).await
        {
            tracing::warn!(error = %e, "could not unlink commander socket");
        }
    }
}

struct Commander {
    tag: String,
    connections: Option<mpsc::Sender<Connection>>,
}
impl Commander {
    fn sender(&self) -> Result<&mpsc::Sender<Connection>> {
        self.connections.as_ref().ok_or_else(|| {
            XrayError::Routing("standalone commander does not accept routed traffic".into())
        })
    }
}
#[async_trait::async_trait]
impl OutboundHandler for Commander {
    fn tag(&self) -> &str {
        &self.tag
    }
    async fn handle_tcp(&self, _: SessionContext, stream: BoxedStream) -> Result<()> {
        let (tx, rx) = oneshot::channel();
        self.sender()?
            .send((stream, Some(tx)))
            .await
            .map_err(|_| XrayError::Closed)?;
        rx.await.map_err(|_| XrayError::Closed)?
    }
    async fn dial_tcp(&self, _: &Destination) -> Result<BoxedStream> {
        let (client, server) = tokio::io::duplex(64 * 1024);
        self.sender()?
            .send((Box::new(server), None))
            .await
            .map_err(|_| XrayError::Closed)?;
        Ok(Box::new(client))
    }
}

/// Bind before returning. Like Go, standalone mode never exposes the control plane via routing.
pub async fn start(
    cfg: &APIConfig,
    control: Arc<dyn CommanderControl>,
    stats: Arc<Instance>,
    router: Arc<Router>,
    cancel: CancellationToken,
) -> Result<Arc<dyn OutboundHandler>> {
    start_with_observatory(cfg, control, stats, router, None, cancel).await
}

/// Same as [`start`], also wiring the observatory service when configured.
pub async fn start_with_observatory(
    cfg: &APIConfig,
    control: Arc<dyn CommanderControl>,
    stats: Arc<Instance>,
    router: Arc<Router>,
    observatory: Option<Arc<Observer>>,
    cancel: CancellationToken,
) -> Result<Arc<dyn OutboundHandler>> {
    let enabled = |name| cfg.Services.iter().any(|s| s.eq_ignore_ascii_case(name));
    let observatory_enabled = enabled("ObservatoryService");
    if observatory_enabled && observatory.is_none() {
        return Err(XrayError::Config(
            "observatory service requires an observatory".into(),
        ));
    }
    let services = Arc::new(Services {
        control,
        stats,
        router,
        observatory,
        started: Instant::now(),
        handlers_enabled: enabled("HandlerService"),
        stats_enabled: enabled("StatsService"),
        router_enabled: enabled("RoutingService"),
        logger_enabled: enabled("LoggerService"),
        observatory_enabled,
        reflection_enabled: enabled("ReflectionService"),
    });
    let mut handler = Commander {
        tag: cfg.Tag.clone(),
        connections: None,
    };
    let listener = match cfg.Listen.as_str() {
        "" => {
            if cfg.Tag.is_empty() {
                return Err(XrayError::Config("routed API needs a tag".into()));
            }
            let (tx, rx) = mpsc::channel(4);
            handler.connections = Some(tx);
            Listener::Routed(rx)
        }
        #[cfg(unix)]
        s if s.starts_with('/') => {
            Listener::Unix(tokio::net::UnixListener::bind(s)?, Some(s.into()))
        }
        #[cfg(target_os = "linux")]
        s if s.starts_with('@') => {
            use std::os::{
                linux::net::SocketAddrExt,
                unix::net::{SocketAddr, UnixListener},
            };
            let address = SocketAddr::from_abstract_name(&s.as_bytes()[1..])?;
            let socket = UnixListener::bind_addr(&address)?;
            socket.set_nonblocking(true)?;
            Listener::Unix(tokio::net::UnixListener::from_std(socket)?, None)
        }
        s if s.starts_with(':') => Listener::Tcp(TcpListener::bind(format!("0.0.0.0{s}")).await?),
        s => Listener::Tcp(TcpListener::bind(s).await?),
    };
    tokio::spawn(listener.run(services, cancel));
    Ok(Arc::new(handler))
}

fn status_error(status: &Status) -> XrayError {
    XrayError::Config(status.message().to_owned())
}

/// Build the protobuf form of an inbound handler config used by `xray api adi`.
pub fn EncodeInboundConfig(
    config: &xray_config::InboundDetourConfig,
) -> Result<InboundHandlerConfig> {
    handler_svc::encode_inbound_config(config).map_err(|s| status_error(&s))
}

/// Build the protobuf form of an outbound handler config used by `xray api ado`.
pub fn EncodeOutboundConfig(
    config: &xray_config::OutboundDetourConfig,
) -> Result<OutboundHandlerConfig> {
    handler_svc::encode_outbound_handler(config).map_err(|s| status_error(&s))
}

/// Build the `xray.app.router.Config` typed message used by `xray api adrules`.
pub fn EncodeRouterConfig(config: &xray_config::RouterConfig) -> Result<TypedMessage> {
    router_svc::encode_router_config(config).map_err(|s| status_error(&s))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::time::Duration;
    use xray_common::{MemoryUser, Result as XResult};
    use xray_config::{GeoDataLoader, InboundDetourConfig, OutboundDetourConfig, RouterConfig};

    struct TestControl;

    #[async_trait::async_trait]
    impl CommanderControl for TestControl {
        async fn add_inbound(&self, _: InboundDetourConfig) -> XResult<()> {
            Ok(())
        }
        async fn remove_inbound(&self, _: &str) -> XResult<()> {
            Ok(())
        }
        async fn list_inbounds(&self, _: bool) -> Vec<crate::InboundSummary> {
            Vec::new()
        }
        async fn add_outbound(&self, _: OutboundDetourConfig) -> XResult<()> {
            Ok(())
        }
        async fn remove_outbound(&self, _: &str) -> XResult<()> {
            Ok(())
        }
        async fn list_outbounds(&self) -> Vec<String> {
            Vec::new()
        }
        async fn outbound_configs(&self) -> Vec<OutboundDetourConfig> {
            Vec::new()
        }
        async fn restart_logger(&self) -> XResult<()> {
            Ok(())
        }
        async fn alter_inbound_add_user(&self, _: &str, _: MemoryUser) -> XResult<()> {
            Ok(())
        }
        async fn alter_inbound_remove_user(&self, _: &str, _: &str) -> XResult<()> {
            Ok(())
        }
        async fn inbound_users(&self, _: &str) -> XResult<Vec<MemoryUser>> {
            Ok(Vec::new())
        }
    }

    struct MetricsControl;

    #[async_trait::async_trait]
    impl CommanderControl for MetricsControl {
        async fn add_inbound(&self, _: InboundDetourConfig) -> XResult<()> {
            Ok(())
        }
        async fn remove_inbound(&self, _: &str) -> XResult<()> {
            Ok(())
        }
        async fn list_inbounds(&self, _: bool) -> Vec<crate::InboundSummary> {
            Vec::new()
        }
        async fn add_outbound(&self, _: OutboundDetourConfig) -> XResult<()> {
            Ok(())
        }
        async fn remove_outbound(&self, _: &str) -> XResult<()> {
            Ok(())
        }
        async fn list_outbounds(&self) -> Vec<String> {
            Vec::new()
        }
        async fn outbound_configs(&self) -> Vec<OutboundDetourConfig> {
            vec![
                OutboundDetourConfig {
                    Tag: "direct".into(),
                    Protocol: "freedom".into(),
                    Settings: json!({}),
                    ..Default::default()
                },
                OutboundDetourConfig {
                    Tag: "metrics_out".into(),
                    Protocol: "metrics".into(),
                    ..Default::default()
                },
            ]
        }
        async fn restart_logger(&self) -> XResult<()> {
            Ok(())
        }
        async fn alter_inbound_add_user(&self, _: &str, _: MemoryUser) -> XResult<()> {
            Ok(())
        }
        async fn alter_inbound_remove_user(&self, _: &str, _: &str) -> XResult<()> {
            Ok(())
        }
        async fn inbound_users(&self, _: &str) -> XResult<Vec<MemoryUser>> {
            Ok(Vec::new())
        }
    }

    fn test_services(observatory: Option<Arc<Observer>>) -> Services {
        let router = Router::Init(
            &RouterConfig::default(),
            Arc::new(GeoDataLoader::default()),
            None,
            observatory.clone(),
        )
        .unwrap();
        Services {
            control: Arc::new(TestControl),
            stats: Arc::new(Instance::default()),
            router: Arc::new(router),
            observatory,
            started: Instant::now(),
            handlers_enabled: true,
            stats_enabled: true,
            router_enabled: true,
            logger_enabled: true,
            observatory_enabled: true,
            reflection_enabled: true,
        }
    }

    #[tokio::test]
    async fn observatory_service_returns_outbound_status() {
        let observatory = Arc::new(Observer::default());
        observatory.record("direct", Ok(Duration::from_millis(15)));
        observatory.record("blocked", Err(XrayError::Timeout));
        let services = test_services(Some(observatory));
        let response = services
            .get_outbound_status(GetOutboundStatusRequest {})
            .await
            .unwrap();
        let result = response.status.unwrap();
        assert_eq!(result.status.len(), 2);
        let direct = result
            .status
            .iter()
            .find(|status| status.outbound_tag == "direct")
            .unwrap();
        assert!(direct.alive);
        assert_eq!(direct.delay, 15);
        assert_eq!(direct.last_error_reason, "");
        let blocked = result
            .status
            .iter()
            .find(|status| status.outbound_tag == "blocked")
            .unwrap();
        assert!(!blocked.alive);
        assert!(!blocked.last_error_reason.is_empty());
        assert!(blocked.last_try_time > 0);

        let missing = test_services(None);
        let error = missing
            .get_outbound_status(GetOutboundStatusRequest {})
            .await
            .unwrap_err();
        assert_eq!(error.code(), tonic::Code::FailedPrecondition);
    }

    #[test]
    fn reflection_lists_enabled_services_and_reports_missing_files() {
        let services = test_services(None);
        let expected = vec![
            "grpc.reflection.v1.ServerReflection",
            "grpc.reflection.v1alpha.ServerReflection",
            "xray.app.log.command.LoggerService",
            "xray.app.proxyman.command.HandlerService",
            "xray.app.router.command.RoutingService",
            "xray.app.stats.command.StatsService",
            "xray.core.app.observatory.command.ObservatoryService",
        ];
        assert_eq!(services.reflection_service_names(), expected);
        let listed = ListServiceResponse {
            service: expected
                .into_iter()
                .map(|name| ServiceResponse { name: name.into() })
                .collect(),
        };
        let request = ServerReflectionRequest {
            host: "127.0.0.1:8080".into(),
            message_request: Some(ReflectionMessageRequest::ListServices(String::new())),
        };
        let response = reflection_svc::reflection_response(request.clone(), &listed);
        assert_eq!(response.valid_host, "127.0.0.1:8080");
        assert_eq!(response.original_request, Some(request));
        match response.message_response.unwrap() {
            ReflectionMessageResponse::ListServicesResponse(services) => {
                assert_eq!(services.service.len(), 7);
                assert_eq!(
                    services.service[0].name,
                    "grpc.reflection.v1.ServerReflection"
                );
            }
            _ => panic!("expected list services response"),
        }

        let response = reflection_svc::reflection_response(
            ServerReflectionRequest {
                host: String::new(),
                message_request: Some(ReflectionMessageRequest::FileByFilename(
                    "missing.proto".into(),
                )),
            },
            &listed,
        );
        match response.message_response.unwrap() {
            ReflectionMessageResponse::ErrorResponse(error) => {
                assert_eq!(error.error_code, 5);
                assert!(error.error_message.contains("missing.proto"));
            }
            _ => panic!("expected not found error"),
        }
    }

    #[test]
    fn public_config_encoders_match_upstream_typed_messages() {
        let inbound = InboundDetourConfig {
            Tag: "loop".into(),
            Protocol: "loopback".into(),
            PortList: "1234".parse().unwrap(),
            Settings: json!({"inboundTag": "other"}),
            ..Default::default()
        };
        let handler = EncodeInboundConfig(&inbound).unwrap();
        assert_eq!(handler.tag, "loop");
        assert!(handler.receiver_settings.is_some());
        let proxy = handler.proxy_settings.unwrap();
        assert_eq!(proxy.r#type, "xray.proxy.loopback.Config");

        let outbound = OutboundDetourConfig {
            Tag: "dns-out".into(),
            Protocol: "dns".into(),
            Settings: json!({
                "network": "udp",
                "address": "1.1.1.1",
                "port": 53,
                "nonIPQuery": "reject"
            }),
            ..Default::default()
        };
        let handler = EncodeOutboundConfig(&outbound).unwrap();
        assert_eq!(handler.tag, "dns-out");
        let proxy = handler.proxy_settings.unwrap();
        assert_eq!(proxy.r#type, "xray.proxy.dns.Config");
        let sender: SenderConfig = handler
            .sender_settings
            .as_ref()
            .unwrap()
            .unpack("xray.app.proxyman.SenderConfig")
            .unwrap();
        assert!(sender.stream_settings.is_none());

        let routing: RouterConfig = serde_json::from_value(json!({
            "rules": [{
                "outboundTag": "direct",
                "domain": ["domain:example.com"],
                "port": "80"
            }]
        }))
        .unwrap();
        let message = EncodeRouterConfig(&routing).unwrap();
        assert_eq!(message.r#type, "xray.app.router.Config");
        let decoded: proto::RouterConfig = message.unpack("xray.app.router.Config").unwrap();
        assert_eq!(decoded.rule.len(), 1);
        assert!(matches!(
            &decoded.rule[0].target_tag,
            Some(TargetTag::Tag(tag)) if tag.as_str() == "direct"
        ));
    }
    #[tokio::test]
    async fn list_outbounds_encodes_metrics_with_nil_settings() {
        let mut services = test_services(None);
        services.control = Arc::new(MetricsControl);
        let response = services
            .list_outbounds_with_metrics(ListOutboundsRequest {})
            .await
            .unwrap();
        let tags: Vec<&str> = response
            .outbounds
            .iter()
            .map(|outbound| outbound.tag.as_str())
            .collect();
        assert_eq!(tags, ["direct", "metrics_out"]);
        assert!(response.outbounds[1].sender_settings.is_none());
        assert!(response.outbounds[1].proxy_settings.is_none());
        assert!(response.outbounds[0].proxy_settings.is_some());
    }

    #[tokio::test]
    async fn observatory_service_startup_fails_without_observatory() {
        let router = Router::Init(
            &RouterConfig::default(),
            Arc::new(GeoDataLoader::default()),
            None,
            None,
        )
        .unwrap();
        let control: Arc<dyn CommanderControl> = Arc::new(TestControl);
        let cfg = APIConfig {
            Tag: "api".into(),
            Listen: String::new(),
            Services: vec!["ObservatoryService".into()],
        };
        let error = match start_with_observatory(
            &cfg,
            control,
            Arc::new(Instance::default()),
            Arc::new(router),
            None,
            CancellationToken::new(),
        )
        .await
        {
            Ok(_) => panic!("expected startup to fail without an observatory"),
            Err(error) => error,
        };
        assert!(
            error
                .to_string()
                .contains("observatory service requires an observatory"),
            "{error}"
        );
    }
}
