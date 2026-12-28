use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use futures_util::{Stream, stream};
use tokio::sync::broadcast::error::RecvError;
use tonic::Status;
use xray_common::{Address, Destination, Network, SniffProtocol};
use xray_config::{
    self as cfg,
    geodata::{CIDR, Domain},
};
use xray_proxy::SessionContext;

use super::{Rpc, Services, failure, invalid, proto::*};

pub(super) fn ip(bytes: &[u8]) -> Rpc<IpAddr> {
    match bytes.len() {
        4 => Ok(IpAddr::from(<[u8; 4]>::try_from(bytes).map_err(invalid)?)),
        16 => Ok(IpAddr::from(<[u8; 16]>::try_from(bytes).map_err(invalid)?)),
        _ => Err(invalid("expected a 4 or 16 byte IP")),
    }
}

pub(super) fn octets(ip: IpAddr) -> Vec<u8> {
    match ip {
        IpAddr::V4(v4) => v4.octets().to_vec(),
        IpAddr::V6(v6) => v6.octets().to_vec(),
    }
}

pub(super) fn networks(ids: Vec<i32>) -> Rpc<Vec<String>> {
    ids.into_iter()
        .map(|n| match n {
            2 => Ok("tcp".into()),
            3 => Ok("udp".into()),
            _ => Err(invalid("invalid network")),
        })
        .collect()
}

pub(super) fn ports(list: Option<PortList>) -> Rpc<xray_common::PortList> {
    let mut ranges = Vec::new();
    if let Some(list) = list {
        ranges.reserve(list.range.len());
        for p in list.range {
            if p.from > p.to {
                return Err(invalid("reversed port range"));
            }
            ranges.push(xray_common::PortRange {
                From: p.from.try_into().map_err(invalid)?,
                To: p.to.try_into().map_err(invalid)?,
            });
        }
    }
    Ok(xray_common::PortList(ranges))
}

pub(super) fn domains(rules: Vec<DomainRule>) -> Rpc<Vec<String>> {
    rules
        .into_iter()
        .map(|rule| match rule.value {
            Some(DomainValue::Geosite(geo)) => {
                let mut s = match geo.file.as_str() {
                    "" | "geosite.dat" => format!("geosite:{}", geo.code),
                    file => format!("ext:{file}:{}", geo.code),
                };
                if !geo.attrs.is_empty() {
                    if !geo.attrs.starts_with('@') {
                        s.push('@');
                    }
                    s.push_str(&geo.attrs);
                }
                Ok(s)
            }
            Some(DomainValue::Custom(d)) => {
                let prefix = match d.Type {
                    0 => "keyword",
                    1 => "regexp",
                    2 => "domain",
                    3 => "full",
                    _ => return Err(invalid("invalid domain rule type")),
                };
                Ok(format!("{prefix}:{}", d.Value))
            }
            None => Err(invalid("missing domain rule")),
        })
        .collect()
}

pub(super) fn domain_rule(s: &str) -> Rpc<DomainRule> {
    let value = if let Some(code) = s.strip_prefix("geosite:") {
        geo_site("geosite.dat", code)
    } else if let Some(ext) = s
        .strip_prefix("ext:")
        .or_else(|| s.strip_prefix("ext-domain:"))
    {
        let (file, code) = ext
            .split_once(':')
            .ok_or_else(|| invalid("missing geosite code"))?;
        geo_site(file, code)
    } else {
        let (kind, raw) = match s.split_once(':') {
            Some(("full", raw)) => (3, raw),
            Some(("domain", raw)) => (2, raw),
            Some(("regexp", raw)) => (1, raw),
            Some(("keyword" | "plain", raw)) => (0, raw),
            _ => (0, s),
        };
        DomainValue::Custom(Domain {
            Type: kind,
            Value: raw.into(),
            Attribute: Vec::new(),
        })
    };
    Ok(DomainRule { value: Some(value) })
}
fn geo_site(file: &str, code: &str) -> DomainValue {
    let (code, attrs) = code.split_once('@').unwrap_or((code, ""));
    DomainValue::Geosite(GeoSiteRule {
        file: file.into(),
        code: code.into(),
        attrs: attrs.into(),
    })
}

pub(super) fn ips(rules: Vec<IpRule>) -> Rpc<Vec<String>> {
    rules
        .into_iter()
        .map(|rule| match rule.value {
            Some(IpValue::Geoip(geo)) => {
                let inverse = if geo.reverse_match { "!" } else { "" };
                Ok(match geo.file.as_str() {
                    "" | "geoip.dat" => format!("geoip:{inverse}{}", geo.code),
                    file => format!("ext-ip:{file}:{inverse}{}", geo.code),
                })
            }
            Some(IpValue::Custom(c)) => {
                let cidr = c.cidr.ok_or_else(|| invalid("missing CIDR"))?;
                let addr = ip(&cidr.Ip)?;
                let inverse = if c.reverse_match { "!" } else { "" };
                Ok(format!("{inverse}{addr}/{}", cidr.Prefix))
            }
            None => Err(invalid("missing IP rule")),
        })
        .collect()
}

pub(super) fn ip_rule(raw: &str) -> Rpc<IpRule> {
    let s = raw.strip_prefix('!').unwrap_or(raw);
    let inverse = s != raw;
    let geo = if let Some(code) = s.strip_prefix("geoip:") {
        Some(("geoip.dat", code))
    } else if let Some(ext) = s.strip_prefix("ext:").or_else(|| s.strip_prefix("ext-ip:")) {
        Some(
            ext.split_once(':')
                .ok_or_else(|| invalid("missing geoip code"))?,
        )
    } else {
        None
    };
    let value = if let Some((file, code)) = geo {
        IpValue::Geoip(GeoIpRule {
            file: file.into(),
            code: code.trim_start_matches('!').into(),
            reverse_match: inverse ^ code.starts_with('!'),
        })
    } else {
        let (address, prefix) = s.split_once('/').unwrap_or((s, ""));
        let address: IpAddr = address.parse().map_err(invalid)?;
        let prefix = if prefix.is_empty() {
            if address.is_ipv4() { 32 } else { 128 }
        } else {
            prefix.parse().map_err(invalid)?
        };
        IpValue::Custom(CidrRule {
            cidr: Some(CIDR {
                Ip: octets(address),
                Prefix: prefix,
            }),
            reverse_match: inverse,
        })
    };
    Ok(IpRule { value: Some(value) })
}

fn routing_rule(rule: RoutingRule) -> Rpc<cfg::RouterRule> {
    let (outbound_tag, balancer_tag) = match rule.target_tag {
        Some(TargetTag::Tag(tag)) => (tag, String::new()),
        Some(TargetTag::BalancingTag(tag)) => (String::new(), tag),
        None => return Err(invalid("missing route target")),
    };
    Ok(cfg::RouterRule {
        kind: "field".into(),
        OutboundTag: outbound_tag,
        BalancerTag: balancer_tag,
        RuleTag: rule.rule_tag,
        Domain: domains(rule.domain)?,
        Domains: None,
        IP: ips(rule.ip)?,
        Source: ips(rule.source_ip)?,
        SourceIP: None,
        Port: ports(rule.port_list)?,
        SourcePort: ports(rule.source_port_list)?,
        LocalIP: ips(rule.local_ip)?,
        LocalPort: ports(rule.local_port_list)?,
        VlessRoute: ports(rule.vless_route_list)?,
        Network: networks(rule.networks)?,
        User: rule.user_email,
        InboundTag: rule.inbound_tag,
        Attributes: rule.attributes,
        Protocols: rule.protocol,
        Process: rule.process,
        LocalOS: rule.local_os,
        Webhook: rule.webhook.map(|w| cfg::WebhookRuleConfig {
            URL: w.url,
            Deduplication: w.deduplication,
            Headers: w.headers,
        }),
    })
}
fn balancer(rule: BalancingRule) -> Rpc<cfg::BalancingRule> {
    let settings = if let Some(settings) = rule.strategy_settings {
        let c: StrategyLeastLoadConfig =
            settings.unpack("xray.app.router.StrategyLeastLoadConfig")?;
        cfg::LeastLoadSettings {
            Costs: c
                .costs
                .into_iter()
                .map(|w| cfg::StrategyWeight {
                    Regexp: w.regexp,
                    Match: w.r#match,
                    Value: w.value,
                })
                .collect(),
            Baselines: c.baselines.into_iter().map(cfg::Duration).collect(),
            Expected: c.expected,
            MaxRTT: cfg::Duration(c.max_rtt),
            Tolerance: c.tolerance.into(),
            health_check: None,
        }
    } else {
        cfg::LeastLoadSettings::default()
    };
    Ok(cfg::BalancingRule {
        Tag: rule.tag,
        Selectors: rule.outbound_selector,
        FallbackTag: rule.fallback_tag,
        Strategy: cfg::StrategyConfig {
            Type: rule.strategy,
            Settings: settings,
        },
    })
}

fn first_ip(list: &[Vec<u8>]) -> Rpc<IpAddr> {
    Ok(list
        .first()
        .map(|v| ip(v))
        .transpose()?
        .unwrap_or(Ipv4Addr::UNSPECIFIED.into()))
}
impl RoutingContext {
    fn session(&self) -> Rpc<SessionContext> {
        let source = SocketAddr::new(
            first_ip(&self.source_ips)?,
            self.source_port.try_into().map_err(invalid)?,
        );
        let target = Destination {
            Network: match self.network {
                0 | 2 => Network::TCP,
                3 => Network::UDP,
                _ => return Err(invalid("invalid network")),
            },
            Address: if self.target_ips.is_empty() && !self.target_domain.is_empty() {
                Address::Domain(self.target_domain.clone())
            } else {
                first_ip(&self.target_ips)?.into()
            },
            Port: self.target_port.try_into().map_err(invalid)?,
        };
        let mut ctx = SessionContext::new(&self.inbound_tag, source, target);
        if !self.local_ips.is_empty() || self.local_port != 0 {
            ctx.local = Some(SocketAddr::new(
                first_ip(&self.local_ips)?,
                self.local_port.try_into().map_err(invalid)?,
            ));
        }
        if !self.target_domain.is_empty() {
            ctx.sniffed_domain = Some(self.target_domain.clone());
        }
        if !self.user.is_empty() {
            ctx.user_email = Some(self.user.clone());
        }
        ctx.sniffed_protocol = match self.protocol.as_str() {
            "http" => Some(SniffProtocol::Http),
            "tls" => Some(SniffProtocol::Tls),
            "quic" => Some(SniffProtocol::Quic),
            "bittorrent" => Some(SniffProtocol::BitTorrent),
            "fakedns" => Some(SniffProtocol::FakeDns),
            _ => None,
        };
        ctx.attrs.clone_from(&self.attributes);
        ctx.vless_route = self.vless_route.try_into().map_err(invalid)?;
        Ok(ctx)
    }
    fn from_session(ctx: SessionContext, outbound_tag: String) -> Self {
        let target_ips = ctx
            .destination
            .Address
            .IP()
            .map(octets)
            .into_iter()
            .collect();
        let domain = ctx
            .sniffed_domain
            .unwrap_or_else(|| match ctx.destination.Address {
                Address::Domain(name) => name,
                _ => String::new(),
            });
        Self {
            inbound_tag: ctx.inbound_tag,
            user: ctx.user_email.unwrap_or_default(),
            attributes: ctx.attrs,
            network: match ctx.destination.Network {
                Network::TCP => 2,
                Network::UDP => 3,
            },
            source_ips: vec![octets(ctx.source.ip())],
            source_port: ctx.source.port().into(),
            target_ips,
            target_port: ctx.destination.Port.into(),
            target_domain: domain,
            local_ips: ctx.local.map(|s| octets(s.ip())).into_iter().collect(),
            local_port: ctx.local.map_or(0, |s| s.port().into()),
            vless_route: ctx.vless_route.into(),
            protocol: match ctx.sniffed_protocol {
                Some(SniffProtocol::Http) => "http",
                Some(SniffProtocol::Tls) => "tls",
                Some(SniffProtocol::Quic) => "quic",
                Some(SniffProtocol::BitTorrent) => "bittorrent",
                Some(SniffProtocol::FakeDns) => "fakedns",
                None => "",
            }
            .into(),
            outbound_tag,
            outbound_group_tags: Vec::new(),
        }
    }
    fn select(mut self, selectors: &[String]) -> Self {
        if selectors.is_empty() {
            return self;
        }
        let wanted = |field: &str| selectors.iter().any(|prefix| field.starts_with(prefix));
        macro_rules! fields { ($($field:ident => $name:literal),*) => { $(if !wanted($name) { self.$field=Default::default(); })* }; }
        fields!(inbound_tag=>"inbound",network=>"network",source_ips=>"ip_source",target_ips=>"ip_target",local_ips=>"ip_local",source_port=>"port_source",target_port=>"port_target",local_port=>"port_local",target_domain=>"domain",protocol=>"protocol",user=>"user",attributes=>"attributes",outbound_tag=>"outbound",outbound_group_tags=>"outbound_group",vless_route=>"vless_route");
        self
    }
}
fn encode_router_rule(rule: &cfg::RouterRule) -> Rpc<RoutingRule> {
    let target_tag = if !rule.OutboundTag.is_empty() {
        Some(TargetTag::Tag(rule.OutboundTag.clone()))
    } else if !rule.BalancerTag.is_empty() {
        Some(TargetTag::BalancingTag(rule.BalancerTag.clone()))
    } else {
        return Err(invalid("missing route target"));
    };
    let port_list = (!rule.Port.0.is_empty()).then(|| encode_port_list_for_proto(&rule.Port));
    let source_port_list =
        (!rule.SourcePort.0.is_empty()).then(|| encode_port_list_for_proto(&rule.SourcePort));
    let local_port_list =
        (!rule.LocalPort.0.is_empty()).then(|| encode_port_list_for_proto(&rule.LocalPort));
    let vless_route_list =
        (!rule.VlessRoute.0.is_empty()).then(|| encode_port_list_for_proto(&rule.VlessRoute));
    Ok(RoutingRule {
        target_tag,
        domain: rule
            .Domain
            .iter()
            .map(|value| domain_rule(value))
            .collect::<Rpc<Vec<_>>>()?,
        user_email: rule.User.clone(),
        inbound_tag: rule.InboundTag.clone(),
        protocol: rule.Protocols.clone(),
        ip: rule
            .IP
            .iter()
            .map(|value| ip_rule(value))
            .collect::<Rpc<Vec<_>>>()?,
        source_ip: rule
            .Source
            .iter()
            .map(|value| ip_rule(value))
            .collect::<Rpc<Vec<_>>>()?,
        networks: rule
            .Network
            .iter()
            .map(|name| match name.to_ascii_lowercase().as_str() {
                "tcp" => Ok(2),
                "udp" => Ok(3),
                other => Err(invalid(format!("invalid network {other}"))),
            })
            .collect::<Rpc<Vec<_>>>()?,
        port_list,
        attributes: rule.Attributes.clone(),
        source_port_list,
        local_ip: rule
            .LocalIP
            .iter()
            .map(|value| ip_rule(value))
            .collect::<Rpc<Vec<_>>>()?,
        local_port_list,
        rule_tag: rule.RuleTag.clone(),
        vless_route_list,
        process: rule.Process.clone(),
        webhook: rule.Webhook.as_ref().map(|webhook| WebhookConfig {
            url: webhook.URL.clone(),
            deduplication: webhook.Deduplication,
            headers: webhook.Headers.clone(),
        }),
        local_os: rule.LocalOS.clone(),
    })
}

fn encode_port_list_for_proto(list: &xray_common::PortList) -> PortList {
    PortList {
        range: list
            .0
            .iter()
            .map(|range| PortRange {
                from: range.From.into(),
                to: range.To.into(),
            })
            .collect(),
    }
}

fn encode_balancer_rule(rule: &cfg::BalancingRule) -> Rpc<BalancingRule> {
    let strategy = {
        let kind = rule.Strategy.Type.to_ascii_lowercase();
        match kind.as_str() {
            "" => "random".to_owned(),
            "random" | "leastload" | "leastping" | "roundrobin" => kind,
            _ => {
                return Err(invalid(format!(
                    "unknown balancing strategy: {}",
                    rule.Strategy.Type
                )));
            }
        }
    };
    let strategy_settings = if strategy == "leastload" {
        let settings = &rule.Strategy.Settings;
        let tolerance = settings.Tolerance.clamp(0.0, 1.0) as f32;
        let expected = settings.Expected.max(0);
        let max_rtt = settings.MaxRTT.0.max(0);
        let baselines = settings
            .Baselines
            .iter()
            .map(|value| value.0)
            .filter(|value| *value > 0)
            .collect();
        Some(TypedMessage::pack(
            "xray.app.router.StrategyLeastLoadConfig",
            &StrategyLeastLoadConfig {
                costs: settings
                    .Costs
                    .iter()
                    .map(|weight| StrategyWeight {
                        regexp: weight.Regexp,
                        r#match: weight.Match.clone(),
                        value: weight.Value,
                    })
                    .collect(),
                baselines,
                expected,
                max_rtt,
                tolerance,
            },
        ))
    } else {
        None
    };
    Ok(BalancingRule {
        tag: rule.Tag.clone(),
        outbound_selector: rule.Selectors.clone(),
        strategy,
        strategy_settings,
        fallback_tag: rule.FallbackTag.clone(),
    })
}

pub(super) fn encode_router_config(config: &cfg::RouterConfig) -> Rpc<TypedMessage> {
    let domain_strategy = match config
        .DomainStrategy
        .as_deref()
        .unwrap_or("AsIs")
        .to_ascii_lowercase()
        .as_str()
    {
        "" | "asis" => 0,
        "ipifnonmatch" => 2,
        "ipondemand" => 3,
        other => return Err(invalid(format!("unknown domain strategy {other}"))),
    };
    let proto = RouterConfig {
        domain_strategy,
        rule: config
            .RuleList
            .iter()
            .map(encode_router_rule)
            .collect::<Rpc<Vec<_>>>()?,
        balancing_rule: config
            .Balancers
            .iter()
            .map(encode_balancer_rule)
            .collect::<Rpc<Vec<_>>>()?,
        script: config.Script.clone(),
    };
    Ok(TypedMessage::pack("xray.app.router.Config", &proto))
}

impl Services {
    pub(super) async fn add_rule(&self, req: AddRuleRequest) -> Rpc<AddRuleResponse> {
        let pb: RouterConfig = req
            .config
            .ok_or_else(|| invalid("missing router config"))?
            .unpack("xray.app.router.Config")?;
        let cfg = cfg::RouterConfig {
            DomainStrategy: Some(
                match pb.domain_strategy {
                    0 => "AsIs",
                    2 => "IPIfNonMatch",
                    3 => "IPOnDemand",
                    _ => return Err(invalid("unknown domain strategy")),
                }
                .into(),
            ),
            RuleList: pb.rule.into_iter().map(routing_rule).collect::<Rpc<_>>()?,
            Balancers: pb
                .balancing_rule
                .into_iter()
                .map(balancer)
                .collect::<Rpc<_>>()?,
            Script: pb.script,
            ..Default::default()
        };
        self.router
            .AddRule(
                serde_json::to_value(cfg).map_err(invalid)?,
                req.should_append,
            )
            .map_err(failure)?;
        Ok(AddRuleResponse {})
    }
    pub(super) async fn remove_rule(&self, req: RemoveRuleRequest) -> Rpc<RemoveRuleResponse> {
        self.router.RemoveRule(&req.rule_tag).map_err(failure)?;
        Ok(RemoveRuleResponse {})
    }
    pub(super) async fn list_rules(&self, _: ListRuleRequest) -> Rpc<ListRuleResponse> {
        Ok(ListRuleResponse {
            rules: self
                .router
                .ListRule()
                .into_iter()
                .map(|(tag, rule_tag)| ListRuleItem { tag, rule_tag })
                .collect(),
        })
    }
    pub(super) async fn balancer_info(
        &self,
        req: GetBalancerInfoRequest,
    ) -> Rpc<GetBalancerInfoResponse> {
        let (tag, target) = self.router.GetPrincipleTarget(&req.tag).map_err(failure)?;
        Ok(GetBalancerInfoResponse {
            balancer: Some(BalancerMsg {
                r#override: Some(OverrideInfo {
                    target: target.unwrap_or_default(),
                }),
                principle_target: Some(PrincipleTargetInfo { tag }),
            }),
        })
    }
    pub(super) async fn override_balancer(
        &self,
        req: OverrideBalancerTargetRequest,
    ) -> Rpc<OverrideBalancerTargetResponse> {
        self.router
            .SetOverrideTarget(&req.balancer_tag, &req.target)
            .map_err(failure)?;
        Ok(OverrideBalancerTargetResponse {})
    }
    pub(super) async fn test_route(&self, req: TestRouteRequest) -> Rpc<RoutingContext> {
        let mut route = req
            .routing_context
            .ok_or_else(|| invalid("missing routing context"))?;
        let ctx = route.session()?;
        route.outbound_tag = self
            .router
            .test_route(&ctx, req.publish_result)
            .await
            .map_err(failure)?
            .ok_or_else(|| Box::new(Status::not_found("no matching route")))?;
        route.outbound_group_tags.clear();
        Ok(route.select(&req.field_selectors))
    }
    pub(super) fn subscribe(
        &self,
        req: SubscribeRoutingStatsRequest,
    ) -> impl Stream<Item = Rpc<RoutingContext>> + Send + 'static + use<> {
        stream::unfold(
            (self.router.subscribe(), req.field_selectors),
            |(mut rx, fields)| async move {
                let item = match rx.recv().await {
                    Ok((ctx, tag)) => Ok(RoutingContext::from_session(ctx, tag).select(&fields)),
                    Err(RecvError::Lagged(_)) => Err(Box::new(Status::resource_exhausted(
                        "routing subscriber lagged",
                    ))),
                    Err(RecvError::Closed) => return None,
                };
                Some((item, (rx, fields)))
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn encode_router_config_matches_wire_shape() {
        let config: cfg::RouterConfig = serde_json::from_value(json!({
            "domainStrategy": "IPIfNonMatch",
            "rules": [
                {
                    "type": "field",
                    "ruleTag": "r1",
                    "outboundTag": "direct",
                    "domain": ["domain:example.com", "geosite:cn"],
                    "ip": ["10.0.0.0/8", "geoip:private"],
                    "port": "80,443",
                    "network": "tcp,udp",
                    "sourceIP": ["192.168.0.0/16"],
                    "user": ["a@example.com"],
                    "inboundTag": ["in"],
                    "protocol": ["tls"],
                    "attrs": {"x": "y"},
                    "localIP": ["127.0.0.1"],
                    "localPort": "1234",
                    "process": ["nginx"],
                    "localOS": ["linux"],
                    "webhook": {
                        "url": "https://example.com/hook",
                        "deduplication": 2,
                        "headers": {"H": "v"}
                    }
                },
                {"ruleTag": "r2", "balancerTag": "b1", "ip": ["1.1.1.1"]}
            ],
            "balancers": [{
                "tag": "b1",
                "selector": ["out1", "out2"],
                "strategy": {
                    "type": "leastLoad",
                    "settings": {
                        "costs": [{"regexp": true, "match": "\\d+", "value": 5.0}],
                        "baselines": ["400ms", "600ms"],
                        "expected": 6,
                        "maxRTT": "1000ms",
                        "tolerance": 0.5
                    }
                },
                "fallbackTag": "fall"
            }]
        }))
        .unwrap();
        let tm = encode_router_config(&config).unwrap();
        assert_eq!(tm.r#type, "xray.app.router.Config");
        let proto = tm.unpack::<RouterConfig>("xray.app.router.Config").unwrap();
        assert_eq!(proto.domain_strategy, 2);
        assert_eq!(proto.rule.len(), 2);
        assert_eq!(proto.rule[0].rule_tag, "r1");
        assert!(matches!(
            &proto.rule[0].target_tag,
            Some(TargetTag::Tag(tag)) if tag.as_str() == "direct"
        ));
        assert_eq!(proto.rule[0].networks, vec![2, 3]);
        assert_eq!(proto.rule[0].port_list.as_ref().unwrap().range.len(), 2);
        assert_eq!(proto.rule[0].ip.len(), 2);
        assert_eq!(proto.rule[0].source_ip.len(), 1);
        assert_eq!(proto.rule[0].local_ip.len(), 1);
        assert_eq!(
            proto.rule[0].attributes.get("x").map(String::as_str),
            Some("y")
        );
        let webhook = proto.rule[0].webhook.as_ref().unwrap();
        assert_eq!(webhook.url, "https://example.com/hook");
        assert_eq!(webhook.deduplication, 2);
        assert!(matches!(
            &proto.rule[1].target_tag,
            Some(TargetTag::BalancingTag(tag)) if tag.as_str() == "b1"
        ));
        let balancer = &proto.balancing_rule[0];
        assert_eq!(balancer.tag, "b1");
        assert_eq!(balancer.outbound_selector, vec!["out1", "out2"]);
        assert_eq!(balancer.strategy, "leastload");
        assert_eq!(balancer.fallback_tag, "fall");
        let settings = balancer
            .strategy_settings
            .as_ref()
            .unwrap()
            .unpack::<StrategyLeastLoadConfig>("xray.app.router.StrategyLeastLoadConfig")
            .unwrap();
        assert_eq!(settings.baselines, vec![400_000_000, 600_000_000]);
        assert_eq!(settings.expected, 6);
        assert_eq!(settings.max_rtt, 1_000_000_000);
        assert_eq!(settings.tolerance, 0.5);
        assert_eq!(settings.costs.len(), 1);
        assert_eq!(settings.costs[0].r#match, "\\d+");
        assert_eq!(settings.costs[0].value, 5.0);
    }
}
