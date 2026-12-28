//! DNS outbound: intercept A/AAAA by default. A direct rule bypasses the
//! resolver and can change the upstream server and transport independently.
use crate::{
    Dispatcher, DnsLookup, OutboundHandler, ProxyBuildContext, SessionContext,
    freedom::{UdpDialer, transport_for},
    loopback::{tcp_pipe, udp_pipe},
};
use async_trait::async_trait;
use bytes::Bytes;
use hickory_proto::{
    op::{Message, MessageType, Query, ResponseCode},
    rr::{DNSClass, RecordType},
};
use std::{io::ErrorKind, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::timeout,
};
use tokio_util::sync::CancellationToken;
use xray_common::{
    Address, BoxedStream, Destination, Network, PacketConn, PortList, Result, UdpPacket, XrayError,
    log::{RecordGeneral, Severity},
};
use xray_config::{
    DNSOutboundConfig, GeoDataLoader, OutboundDetourConfig,
    geodata::{Domain_Type, DomainMatcher},
};
use xray_transport::Dialer;

fn log_general(severity: Severity, content: &str) {
    RecordGeneral(
        severity,
        xray_common::log::CurrentSessionID(),
        "proxy/dns",
        content,
    );
}

pub fn New(
    cfg: &OutboundDetourConfig,
    ctx: &ProxyBuildContext,
) -> Result<Arc<dyn OutboundHandler>> {
    Ok(Arc::new(Dns {
        tag: cfg.Tag.clone(),
        tunnel: Arc::new(Tunnel {
            policy: Policy::new(cfg.settings_as()?)?,
            resolver: ctx.dns.clone(),
            tcp: transport_for(cfg, ctx)?,
            udp: UdpDialer::new(cfg, ctx),
        }),
    }))
}

struct Dns {
    tag: String,
    tunnel: Arc<Tunnel>,
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Action {
    Drop,
    Return(u16),
    Hijack,
    Direct,
}

struct Rule {
    types: PortList,
    domains: Option<DomainMatcher>,
    action: Action,
}

struct Policy {
    network: Option<Network>,
    address: Option<Address>,
    port: u16,
    rules: Vec<Rule>,
    legacy: Option<(Vec<u16>, Action)>,
}

impl Policy {
    fn new(cfg: DNSOutboundConfig) -> Result<Self> {
        let network = match cfg.Network.to_ascii_lowercase().as_str() {
            "tcp" => Some(Network::TCP),
            "udp" => Some(Network::UDP),
            "" => None,
            _ => return Err(XrayError::Config("invalid DNS rewrite network".into())),
        };
        let address = (!cfg.Address.is_empty())
            .then(|| cfg.Address.parse())
            .transpose()?;
        let legacy = if cfg.NonIPQuery.is_some() || cfg.BlockTypes.is_some() {
            if cfg.Rules.is_some() {
                return Err(XrayError::Config(
                    "legacy DNS settings cannot be mixed with rules".into(),
                ));
            }
            let action = match cfg.NonIPQuery.as_deref().unwrap_or_default() {
                "" | "reject" => Action::Return(5),
                "drop" => Action::Drop,
                "skip" => Action::Direct,
                _ => return Err(XrayError::Config("invalid nonIPQuery".into())),
            };
            Some((cfg.BlockTypes.unwrap_or_default(), action))
        } else {
            None
        };
        let geo = GeoDataLoader::default();
        let mut rules = Vec::new();
        for rule in cfg.Rules.unwrap_or_default() {
            rules.push(Rule {
                types: rule.QType,
                domains: (!rule.Domain.is_empty())
                    .then(|| geo.compile_domains(&rule.Domain, Domain_Type::Domain_Substr))
                    .transpose()?,
                action: match rule.Action.to_ascii_lowercase().as_str() {
                    "direct" => Action::Direct,
                    "drop" => Action::Drop,
                    "return" => Action::Return(rule.RCode),
                    "hijack" => Action::Hijack,
                    _ => return Err(XrayError::Config("invalid DNS rule action".into())),
                },
            });
        }
        Ok(Self {
            network,
            address,
            port: cfg.Port,
            rules,
            legacy,
        })
    }

    fn target(&self, dest: &Destination) -> Destination {
        Destination {
            Network: self.network.unwrap_or(dest.Network),
            Address: self.address.as_ref().unwrap_or(&dest.Address).clone(),
            Port: if self.port == 0 { dest.Port } else { self.port },
        }
    }

    fn action(&self, qtype: u16, domain: &str) -> Action {
        let ip = matches!(qtype, 1 | 28);
        if let Some((blocked, mode)) = &self.legacy {
            if blocked.contains(&qtype) {
                return if *mode == Action::Return(5) {
                    *mode
                } else {
                    Action::Drop
                };
            }
            if !ip {
                return *mode;
            }
        }
        for rule in &self.rules {
            if (rule.types.0.is_empty() || rule.types.Contains(qtype))
                && rule.domains.as_ref().is_none_or(|m| m.MatchAny(domain))
            {
                return rule.action;
            }
        }
        if ip {
            Action::Hijack
        } else {
            Action::Return(0)
        }
    }
}

struct Tunnel {
    policy: Policy,
    resolver: Option<Arc<dyn DnsLookup>>,
    tcp: Arc<dyn Dialer>,
    udp: UdpDialer,
}

async fn read_frame(stream: &mut BoxedStream) -> Result<Vec<u8>> {
    let mut packet = vec![0; usize::from(stream.read_u16().await?)];
    stream.read_exact(&mut packet).await?;
    Ok(packet)
}

async fn write_frame(stream: &mut BoxedStream, payload: &[u8]) -> Result<()> {
    let len = u16::try_from(payload.len())
        .map_err(|_| XrayError::Protocol("DNS message exceeds 65535 bytes".into()))?;
    stream.write_u16(len).await?;
    stream.write_all(payload).await?;
    stream.flush().await?;
    Ok(())
}

fn reply_message(request: &Message, query: &Query, code: u16) -> Result<Bytes> {
    let mut question = query.clone();
    question.set_query_class(DNSClass::IN);
    let mut response = Message::new();
    response
        .set_id(request.id())
        .set_message_type(MessageType::Response)
        .set_authoritative(true)
        .set_recursion_desired(true)
        .set_recursion_available(true)
        .set_response_code(ResponseCode::from((code >> 4) as u8, (code & 0x0f) as u8))
        .add_query(question);
    Ok(response
        .to_vec()
        .map_err(|e| XrayError::Dns(e.to_string()))?
        .into())
}

impl Tunnel {
    async fn direct(&self, dest: Destination, packet: Bytes) -> Result<Bytes> {
        let id = &packet[..2]; // Complete DNS header checked by Message::from_vec.
        let reply = match dest.Network {
            Network::TCP => {
                let mut stream = match self.udp.dial_tcp_via_proxy(&dest).await? {
                    Some(stream) => stream,
                    None => self.tcp.Dial(&dest).await?,
                };
                write_frame(&mut stream, &packet).await?;
                Bytes::from(read_frame(&mut stream).await?)
            }
            Network::UDP => {
                let mut conn = self.udp.dial(&dest).await?;
                conn.write_packet(UdpPacket {
                    destination: dest,
                    payload: packet.clone(),
                    source: None,
                })
                .await?;
                conn.read_packet().await?.payload
            }
        };
        if reply.get(..2) != Some(id) {
            return Err(XrayError::Dns("DNS response ID mismatch".into()));
        }
        Ok(reply)
    }

    async fn exchange(&self, dest: &Destination, packet: Bytes) -> Result<Option<Bytes>> {
        let Ok(request) = Message::from_vec(&packet) else {
            return Ok(None);
        };
        let Some(query) = request.query() else {
            return Ok(None);
        };
        let name = query.name().to_ascii();
        let qtype = query.query_type();
        let action = self.policy.action(qtype.into(), name.trim_end_matches('.'));
        let domain = name.trim_end_matches('.');
        let response = match action {
            Action::Drop => {
                log_general(
                    Severity::Info,
                    &format!("blocked type {qtype} query for domain {domain}"),
                );
                return Ok(None);
            }
            Action::Direct => timeout(
                Duration::from_secs(10),
                self.direct(self.policy.target(dest), packet),
            )
            .await
            .map_err(|_| XrayError::Timeout)??,
            Action::Hijack if matches!(query.query_type(), RecordType::A | RecordType::AAAA) => {
                match &self.resolver {
                    Some(dns) => match dns.query_raw(&packet).await {
                        Ok(reply) => Bytes::from(reply),
                        Err(error) => {
                            log_general(Severity::Info, &format!("ip query: {error}"));
                            reply_message(&request, query, 2)?
                        }
                    },
                    None => reply_message(&request, query, 2)?,
                }
            }
            Action::Return(code) => {
                log_general(
                    Severity::Info,
                    &format!("rejected type {qtype} query for domain {domain}"),
                );
                reply_message(&request, query, code)?
            }
            Action::Hijack => {
                log_general(Severity::Error, "can only hijack A/AAAA records");
                reply_message(&request, query, 0)?
            }
        };
        Ok(Some(response))
    }

    async fn serve_tcp(&self, dest: Destination, mut stream: BoxedStream) -> Result<()> {
        log_general(Severity::Info, &format!("handling DNS traffic to {dest}"));
        loop {
            let packet = match read_frame(&mut stream).await {
                Err(XrayError::Io(e)) if e.kind() == ErrorKind::UnexpectedEof => return Ok(()),
                result => result?,
            };
            if let Some(response) = self.exchange(&dest, packet.into()).await? {
                write_frame(&mut stream, &response).await?;
            }
        }
    }

    async fn serve_udp(&self, mut conn: Box<dyn PacketConn>) -> Result<()> {
        loop {
            let packet = conn.read_packet().await?;
            log_general(
                Severity::Info,
                &format!("handling DNS traffic to {}", packet.destination),
            );
            if let Some(payload) = self.exchange(&packet.destination, packet.payload).await? {
                conn.write_packet(UdpPacket {
                    source: packet.destination.socket_addr(),
                    destination: packet.destination,
                    payload,
                })
                .await?;
            }
        }
    }
}

#[async_trait]
impl OutboundHandler for Dns {
    fn tag(&self) -> &str {
        &self.tag
    }
    async fn start(&self, dispatcher: Arc<dyn Dispatcher>, _: CancellationToken) -> Result<()> {
        self.tunnel.udp.start(&dispatcher)
    }
    async fn handle_tcp(&self, ctx: SessionContext, stream: BoxedStream) -> Result<()> {
        self.tunnel.serve_tcp(ctx.destination, stream).await
    }
    async fn handle_udp(&self, _: SessionContext, conn: Box<dyn PacketConn>) -> Result<()> {
        self.tunnel.serve_udp(conn).await
    }
    async fn dial_tcp(&self, dest: &Destination) -> Result<BoxedStream> {
        let tunnel = self.tunnel.clone();
        let dest = dest.clone();
        Ok(tcp_pipe(move |stream| async move {
            tunnel.serve_tcp(dest, stream).await
        }))
    }
    async fn dial_udp(&self, _: &Destination) -> Result<Box<dyn PacketConn>> {
        let tunnel = self.tunnel.clone();
        Ok(udp_pipe(
            move |conn| async move { tunnel.serve_udp(conn).await },
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ReverseRegistry;
    use hickory_proto::{
        op::Query,
        rr::{Name, RData, Record, rdata::A},
    };
    use serde_json::json;
    use std::sync::Arc;
    use tokio::sync::mpsc;
    use tokio::time::timeout;
    use xray_config::OutboundDetourConfig;
    use xray_transport::DefaultSystemDialer;

    struct NoReverse;

    #[async_trait::async_trait]
    impl ReverseRegistry for NoReverse {
        async fn register_portal_session(
            &self,
            _tag: &str,
            _sender: mpsc::Sender<(Destination, BoxedStream)>,
        ) -> Result<()> {
            Err(XrayError::Unsupported("test".into()))
        }

        async fn dial_portal(&self, _tag: &str, _dest: Destination) -> Result<BoxedStream> {
            Err(XrayError::Unsupported("test".into()))
        }
    }

    struct FakeResolver;

    #[async_trait::async_trait]
    impl DnsLookup for FakeResolver {
        async fn LookupIP(
            &self,
            _domain: &str,
            _ipv4: bool,
            _ipv6: bool,
        ) -> Result<Vec<std::net::IpAddr>> {
            Ok(vec!["203.0.113.7".parse().unwrap()])
        }

        async fn query_raw(&self, packet: &[u8]) -> Result<Vec<u8>> {
            let request = Message::from_vec(packet).map_err(|e| XrayError::Dns(e.to_string()))?;
            let mut response = Message::new();
            response
                .set_id(request.id())
                .set_message_type(MessageType::Response)
                .set_recursion_desired(true)
                .set_recursion_available(true)
                .set_authoritative(true)
                .set_response_code(ResponseCode::NoError);
            if let Some(question) = request.query().cloned() {
                response.add_query(question.clone());
                if question.query_type() == RecordType::A {
                    response.add_answer(Record::from_rdata(
                        question.name().clone(),
                        60,
                        RData::A(A("203.0.113.7".parse().unwrap())),
                    ));
                }
            }
            response.to_vec().map_err(|e| XrayError::Dns(e.to_string()))
        }

        fn reverse_fake_ip(&self, _ip: std::net::IpAddr) -> Option<String> {
            None
        }
    }

    fn outbound(settings: serde_json::Value) -> OutboundDetourConfig {
        OutboundDetourConfig {
            Tag: "dns-out".into(),
            Protocol: "dns".into(),
            Settings: settings,
            ..Default::default()
        }
    }

    fn context() -> ProxyBuildContext {
        ProxyBuildContext {
            base_dialer: Arc::new(DefaultSystemDialer::default()),
            dns: Some(Arc::new(FakeResolver)),
            reverse: Arc::new(NoReverse),
        }
    }

    fn request(id: u16, kind: RecordType) -> Result<Vec<u8>> {
        let mut message = Message::new();
        message
            .set_id(id)
            .set_message_type(MessageType::Query)
            .set_recursion_desired(true)
            .add_query(Query::query(
                Name::from_ascii("example.com.").map_err(|e| XrayError::Dns(e.to_string()))?,
                kind,
            ));
        message.to_vec().map_err(|e| XrayError::Dns(e.to_string()))
    }

    #[test]
    fn rules_and_legacy_policy() -> Result<()> {
        let cfg: DNSOutboundConfig = serde_json::from_value(json!({
            "rules": [
                {"action": "direct", "qType": "1", "domain": ["domain:example.com"]},
                {"action": "drop", "qType": "28"},
                {"action": "return", "qType": "16", "rCode": 3},
                {"action": "hijack", "qType": "1,28"}
            ]
        }))
        .map_err(|e| XrayError::Config(e.to_string()))?;
        let policy = Policy::new(cfg)?;
        assert_eq!(policy.action(1, "www.example.com"), Action::Direct);
        assert_eq!(policy.action(1, "example.org"), Action::Hijack);
        assert_eq!(policy.action(28, "example.com"), Action::Drop);
        assert_eq!(policy.action(16, "example.com"), Action::Return(3));
        assert_eq!(policy.action(255, "example.com"), Action::Return(0));

        let legacy: DNSOutboundConfig =
            serde_json::from_value(json!({"nonIPQuery": "reject", "blockTypes": [1, 16]}))
                .map_err(|e| XrayError::Config(e.to_string()))?;
        let policy = Policy::new(legacy)?;
        assert_eq!(policy.action(1, "example.com"), Action::Return(5));
        assert_eq!(policy.action(16, "example.com"), Action::Return(5));
        assert_eq!(policy.action(28, "example.com"), Action::Hijack);
        assert_eq!(policy.action(255, "example.com"), Action::Return(5));

        let skip: DNSOutboundConfig =
            serde_json::from_value(json!({"nonIPQuery": "skip", "blockTypes": [1]}))
                .map_err(|e| XrayError::Config(e.to_string()))?;
        let policy = Policy::new(skip)?;
        assert_eq!(policy.action(1, "example.com"), Action::Drop);
        assert_eq!(policy.action(28, "example.com"), Action::Hijack);
        assert_eq!(policy.action(16, "example.com"), Action::Direct);
        Ok(())
    }

    #[tokio::test]
    async fn hijack_return_and_drop_rules() -> Result<()> {
        let handler = New(&outbound(json!({})), &context())?;
        let (handler_side, mut client) = xray_common::PacketPipe::pair(8);
        let ctx = SessionContext::new(
            "dns-in",
            "127.0.0.1:12345".parse().unwrap(),
            "udp:8.8.8.8:53".parse()?,
        );
        let task = tokio::spawn(async move {
            let _ = handler.handle_udp(ctx, Box::new(handler_side)).await;
        });
        client
            .write_packet(UdpPacket {
                payload: Bytes::from(request(0x1234, RecordType::A)?),
                destination: "udp:8.8.8.8:53".parse()?,
                source: None,
            })
            .await?;
        let packet = timeout(Duration::from_secs(1), client.read_packet())
            .await
            .map_err(|_| XrayError::Timeout)??;
        let response =
            Message::from_vec(&packet.payload).map_err(|e| XrayError::Dns(e.to_string()))?;
        assert_eq!(response.id(), 0x1234);
        assert_eq!(response.message_type(), MessageType::Response);
        assert_eq!(response.response_code(), ResponseCode::NoError);
        assert_eq!(response.answers().len(), 1);
        task.abort();

        let handler = New(
            &outbound(json!({
                "rules": [
                    {"action": "drop", "qType": "16"},
                    {"action": "return", "qType": "1", "rCode": 5}
                ]
            })),
            &context(),
        )?;
        let (handler_side, mut client) = xray_common::PacketPipe::pair(8);
        let ctx = SessionContext::new(
            "dns-in",
            "127.0.0.1:12345".parse().unwrap(),
            "udp:8.8.8.8:53".parse()?,
        );
        let task = tokio::spawn(async move {
            let _ = handler.handle_udp(ctx, Box::new(handler_side)).await;
        });
        client
            .write_packet(UdpPacket {
                payload: Bytes::from(request(0x2222, RecordType::A)?),
                destination: "udp:8.8.8.8:53".parse()?,
                source: None,
            })
            .await?;
        let packet = timeout(Duration::from_secs(1), client.read_packet())
            .await
            .map_err(|_| XrayError::Timeout)??;
        let response =
            Message::from_vec(&packet.payload).map_err(|e| XrayError::Dns(e.to_string()))?;
        assert_eq!(response.response_code(), ResponseCode::Refused);

        client
            .write_packet(UdpPacket {
                payload: Bytes::from(request(0x3333, RecordType::TXT)?),
                destination: "udp:8.8.8.8:53".parse()?,
                source: None,
            })
            .await?;
        assert!(
            timeout(Duration::from_millis(150), client.read_packet())
                .await
                .is_err()
        );
        task.abort();
        Ok(())
    }

    #[tokio::test]
    async fn direct_rule_forwards_and_rewrites() -> Result<()> {
        let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let server_addr = server.local_addr()?;
        let upstream = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let (n, source) = server.recv_from(&mut buf).await?;
            let request =
                Message::from_vec(&buf[..n]).map_err(|e| XrayError::Dns(e.to_string()))?;
            let mut response = Message::new();
            response
                .set_id(request.id())
                .set_message_type(MessageType::Response)
                .set_response_code(ResponseCode::NoError);
            if let Some(question) = request.query().cloned() {
                response.add_query(question);
            }
            let bytes = response
                .to_vec()
                .map_err(|e| XrayError::Dns(e.to_string()))?;
            server.send_to(&bytes, source).await?;
            Result::<()>::Ok(())
        });
        let handler = New(
            &outbound(json!({
                "rules": [{"action": "direct"}],
                "rewriteAddress": "127.0.0.1",
                "rewritePort": server_addr.port()
            })),
            &context(),
        )?;
        let (handler_side, mut client) = xray_common::PacketPipe::pair(8);
        let ctx = SessionContext::new(
            "dns-in",
            "127.0.0.1:12345".parse().unwrap(),
            "udp:8.8.8.8:53".parse()?,
        );
        let task = tokio::spawn(async move {
            let _ = handler.handle_udp(ctx, Box::new(handler_side)).await;
        });
        client
            .write_packet(UdpPacket {
                payload: Bytes::from(request(0x4444, RecordType::A)?),
                destination: "udp:8.8.8.8:53".parse()?,
                source: None,
            })
            .await?;
        let packet = timeout(Duration::from_secs(2), client.read_packet())
            .await
            .map_err(|_| XrayError::Timeout)??;
        let response =
            Message::from_vec(&packet.payload).map_err(|e| XrayError::Dns(e.to_string()))?;
        assert_eq!(response.id(), 0x4444);
        assert_eq!(response.message_type(), MessageType::Response);
        let joined = timeout(Duration::from_secs(1), upstream)
            .await
            .map_err(|_| XrayError::Timeout)?;
        joined.map_err(|e| XrayError::Protocol(e.to_string()))??;
        task.abort();
        Ok(())
    }
}
