//! HandlerService implementation and conversion between the JSON config model
//! and the protobuf settings used by the Xray gRPC API.

#[cfg(test)]
use std::collections::BTreeMap;

use prost::Message;
#[cfg(test)]
use serde_json::{Value, json};
use xray_common::{MemoryUser, UserAccount, crypto::ParseString};
use xray_config as cfg;

use super::{Rpc, Services, failure, invalid, proto::*};

fn canonical_type(name: &str) -> String {
    name.strip_prefix("v2ray.core.")
        .map_or_else(|| name.to_owned(), |rest| format!("xray.{rest}"))
}

fn decode_msg<M: Message + Default>(tm: &TypedMessage, expected: &str) -> Rpc<M> {
    if canonical_type(&tm.r#type) != expected {
        return Err(invalid(format!("expected {expected}, got {}", tm.r#type)));
    }
    M::decode(tm.value.as_slice()).map_err(invalid)
}

fn encode_msg(name: &str, message: &impl Message) -> TypedMessage {
    TypedMessage::pack(name, message)
}

fn security_from_proto(id: i32) -> &'static str {
    match id {
        3 => "aes-128-gcm",
        4 => "chacha20-poly1305",
        _ => "auto",
    }
}

fn security_to_proto(name: &str) -> i32 {
    match name.to_ascii_lowercase().as_str() {
        "aes-128-gcm" => 3,
        "chacha20-poly1305" => 4,
        _ => 2,
    }
}

fn cipher_from_proto(id: i32) -> Rpc<&'static str> {
    match id {
        5 => Ok("aes-128-gcm"),
        6 => Ok("aes-256-gcm"),
        7 => Ok("chacha20-ietf-poly1305"),
        8 => Ok("xchacha20-ietf-poly1305"),
        0 => Ok("none"),
        _ => Err(invalid("unknown Shadowsocks cipher")),
    }
}

fn cipher_to_proto(name: &str) -> Rpc<i32> {
    match name.to_ascii_lowercase().as_str() {
        "aes-128-gcm" | "aead_aes_128_gcm" => Ok(5),
        "aes-256-gcm" | "aead_aes_256_gcm" => Ok(6),
        "chacha20-poly1305" | "aead_chacha20_poly1305" | "chacha20-ietf-poly1305" => Ok(7),
        "xchacha20-poly1305" | "aead_xchacha20_poly1305" | "xchacha20-ietf-poly1305" => Ok(8),
        "none" | "plain" => Ok(0),
        _ => Err(invalid("unsupported Shadowsocks cipher")),
    }
}

fn proto_user_to_memory(user: &User) -> Rpc<MemoryUser> {
    let tm = user
        .account
        .as_ref()
        .ok_or_else(|| invalid("account is missing"))?;
    let account = match canonical_type(&tm.r#type).as_str() {
        "xray.proxy.vless.Account" => {
            let account: VlessAccountProto = decode_msg(tm, "xray.proxy.vless.Account")?;
            UserAccount::Vless {
                id: ParseString(&account.id).map_err(failure)?,
                flow: account.flow,
                encryption: account.encryption,
                reverse_tag: account.reverse.map(|r| r.tag),
            }
        }
        "xray.proxy.vmess.Account" => {
            let account: VmessAccountProto = decode_msg(tm, "xray.proxy.vmess.Account")?;
            UserAccount::Vmess {
                id: ParseString(&account.id).map_err(failure)?,
                alter_id: 0,
                security: security_from_proto(
                    account
                        .security_settings
                        .as_ref()
                        .map_or(0, |settings| settings.r#type),
                )
                .into(),
            }
        }
        "xray.proxy.trojan.Account" => {
            let account: TrojanAccountProto = decode_msg(tm, "xray.proxy.trojan.Account")?;
            UserAccount::Trojan {
                password: account.password,
            }
        }
        "xray.proxy.shadowsocks.Account" => {
            let account: ShadowsocksAccountProto =
                decode_msg(tm, "xray.proxy.shadowsocks.Account")?;
            UserAccount::Shadowsocks {
                method: cipher_from_proto(account.cipher_type)?.into(),
                password: account.password,
            }
        }
        "xray.proxy.shadowsocks_2022.Account" => {
            let account: Shadowsocks2022AccountProto =
                decode_msg(tm, "xray.proxy.shadowsocks_2022.Account")?;
            UserAccount::Shadowsocks {
                method: String::new(),
                password: account.key,
            }
        }
        _ => return Err(invalid(format!("unknown account type: {}", tm.r#type))),
    };
    Ok(MemoryUser {
        Email: user.email.clone(),
        Level: user.level,
        Account: account,
    })
}

fn memory_user_to_proto(user: &MemoryUser) -> Rpc<User> {
    let account = match &user.Account {
        UserAccount::Vless {
            id,
            flow,
            encryption,
            reverse_tag,
        } => encode_msg(
            "xray.proxy.vless.Account",
            &VlessAccountProto {
                id: id.to_string(),
                flow: flow.clone(),
                encryption: encryption.clone(),
                reverse: reverse_tag.as_ref().map(|tag| VlessReverseProto {
                    tag: tag.clone(),
                    sniffing: None,
                }),
                ..Default::default()
            },
        ),
        UserAccount::Vmess {
            id,
            alter_id: _,
            security,
        } => encode_msg(
            "xray.proxy.vmess.Account",
            &VmessAccountProto {
                id: id.to_string(),
                security_settings: Some(SecurityConfigProto {
                    r#type: security_to_proto(security),
                }),
                tests_enabled: String::new(),
            },
        ),
        UserAccount::Trojan { password } => encode_msg(
            "xray.proxy.trojan.Account",
            &TrojanAccountProto {
                password: password.clone(),
            },
        ),
        UserAccount::Shadowsocks { method, password } => {
            if method.starts_with("2022-") || method.is_empty() {
                encode_msg(
                    "xray.proxy.shadowsocks_2022.Account",
                    &Shadowsocks2022AccountProto {
                        key: password.clone(),
                    },
                )
            } else {
                encode_msg(
                    "xray.proxy.shadowsocks.Account",
                    &ShadowsocksAccountProto {
                        password: password.clone(),
                        cipher_type: cipher_to_proto(method)?,
                        iv_check: false,
                    },
                )
            }
        }
    };
    Ok(User {
        level: user.Level,
        email: user.Email.clone(),
        account: Some(account),
    })
}

fn encode_inbound_config_with(
    config: &cfg::InboundDetourConfig,
    protocol: &str,
    only_tags: bool,
) -> Rpc<InboundHandlerConfig> {
    let bytes =
        cfg::loader::encode_inbound_handler_pb(config, protocol, only_tags).map_err(invalid)?;
    InboundHandlerConfig::decode(bytes.as_slice()).map_err(invalid)
}

pub(super) fn encode_inbound_config(
    config: &cfg::InboundDetourConfig,
) -> Rpc<InboundHandlerConfig> {
    encode_inbound_config_with(config, &config.Protocol, false)
}

fn encode_inbound_handler(
    summary: crate::InboundSummary,
    only_tags: bool,
) -> Rpc<InboundHandlerConfig> {
    let protocol = if summary.protocol.is_empty() {
        summary.config.Protocol.as_str()
    } else {
        summary.protocol.as_str()
    };
    let mut handler = encode_inbound_config_with(&summary.config, protocol, only_tags)?;
    if !summary.tag.is_empty() {
        handler.tag = summary.tag;
    }
    Ok(handler)
}

pub(super) fn encode_outbound_handler(
    config: &cfg::OutboundDetourConfig,
) -> Rpc<OutboundHandlerConfig> {
    let bytes = cfg::loader::encode_outbound_handler_pb(config).map_err(invalid)?;
    OutboundHandlerConfig::decode(bytes.as_slice()).map_err(invalid)
}

fn decode_inbound_handler(handler: InboundHandlerConfig) -> Rpc<cfg::InboundDetourConfig> {
    let bytes = handler.encode_to_vec();
    cfg::loader::decode_inbound_handler_pb(&bytes).map_err(invalid)
}

fn decode_outbound_handler(handler: OutboundHandlerConfig) -> Rpc<cfg::OutboundDetourConfig> {
    let bytes = handler.encode_to_vec();
    cfg::loader::decode_outbound_handler_pb(&bytes).map_err(invalid)
}

#[cfg(test)]
fn encode_inbound_proxy(protocol: &str, settings: &Value) -> Rpc<TypedMessage> {
    let (r#type, value) = cfg::loader::encode_inbound_proxy_pb(protocol, settings).map_err(invalid)?;
    Ok(TypedMessage { r#type, value })
}

#[cfg(test)]
fn encode_outbound_proxy(protocol: &str, settings: &Value) -> Rpc<TypedMessage> {
    let (r#type, value) = cfg::loader::encode_outbound_proxy_pb(protocol, settings).map_err(invalid)?;
    Ok(TypedMessage { r#type, value })
}

#[cfg(test)]
fn decode_proxy_settings(tm: &TypedMessage) -> Rpc<(String, Value)> {
    cfg::loader::decode_proxy_settings_pb(&tm.r#type, &tm.value).map_err(invalid)
}

#[cfg(test)]
fn encode_stream_config(stream: &cfg::StreamConfig) -> Rpc<StreamConfig> {
    let bytes = cfg::loader::encode_stream_config_pb(stream).map_err(invalid)?;
    StreamConfig::decode(bytes.as_slice()).map_err(invalid)
}

#[cfg(test)]
fn decode_stream_config(stream: StreamConfig) -> Rpc<cfg::StreamConfig> {
    let bytes = stream.encode_to_vec();
    cfg::loader::decode_stream_config_pb(&bytes).map_err(invalid)
}

impl Services {
    pub(super) async fn add_inbound(&self, request: AddInboundRequest) -> Rpc<AddInboundResponse> {
        let config = decode_inbound_handler(
            request
                .inbound
                .ok_or_else(|| invalid("missing inbound config"))?,
        )?;
        self.control.add_inbound(config).await.map_err(failure)?;
        Ok(AddInboundResponse {})
    }

    pub(super) async fn remove_inbound(
        &self,
        request: RemoveInboundRequest,
    ) -> Rpc<RemoveInboundResponse> {
        self.control
            .remove_inbound(&request.tag)
            .await
            .map_err(failure)?;
        Ok(RemoveInboundResponse {})
    }

    pub(super) async fn list_inbounds(
        &self,
        request: ListInboundsRequest,
    ) -> Rpc<ListInboundsResponse> {
        let inbounds = self
            .control
            .list_inbounds(false)
            .await
            .into_iter()
            .map(|summary| encode_inbound_handler(summary, request.is_only_tags))
            .collect::<Rpc<Vec<_>>>()?;
        Ok(ListInboundsResponse { inbounds })
    }

    pub(super) async fn alter_inbound(
        &self,
        request: AlterInboundRequest,
    ) -> Rpc<AlterInboundResponse> {
        let operation = request
            .operation
            .ok_or_else(|| invalid("missing operation"))?;
        match canonical_type(&operation.r#type).as_str() {
            "xray.app.proxyman.command.AddUserOperation" => {
                let operation: AddUserOperation =
                    decode_msg(&operation, "xray.app.proxyman.command.AddUserOperation")?;
                let user = operation.user.ok_or_else(|| invalid("missing user"))?;
                self.control
                    .alter_inbound_add_user(&request.tag, proto_user_to_memory(&user)?)
                    .await
                    .map_err(failure)?;
            }
            "xray.app.proxyman.command.RemoveUserOperation" => {
                let operation: RemoveUserOperation =
                    decode_msg(&operation, "xray.app.proxyman.command.RemoveUserOperation")?;
                self.control
                    .alter_inbound_remove_user(&request.tag, &operation.email)
                    .await
                    .map_err(failure)?;
            }
            other => return Err(invalid(format!("not an inbound operation: {other}"))),
        }
        Ok(AlterInboundResponse {})
    }

    pub(super) async fn inbound_users(
        &self,
        request: GetInboundUserRequest,
    ) -> Rpc<GetInboundUserResponse> {
        let users = self
            .control
            .inbound_users(&request.tag)
            .await
            .map_err(failure)?;
        let mut result = Vec::new();
        for user in users {
            if !request.email.is_empty() && user.Email != request.email {
                continue;
            }
            result.push(memory_user_to_proto(&user)?);
        }
        Ok(GetInboundUserResponse { users: result })
    }

    pub(super) async fn inbound_users_count(
        &self,
        request: GetInboundUserRequest,
    ) -> Rpc<GetInboundUsersCountResponse> {
        let count = self
            .control
            .inbound_users(&request.tag)
            .await
            .map_err(failure)?
            .len();
        Ok(GetInboundUsersCountResponse {
            count: count.try_into().unwrap_or(i64::MAX),
        })
    }

    pub(super) async fn add_outbound(
        &self,
        request: AddOutboundRequest,
    ) -> Rpc<AddOutboundResponse> {
        let config = decode_outbound_handler(
            request
                .outbound
                .ok_or_else(|| invalid("missing outbound config"))?,
        )?;
        self.control.add_outbound(config).await.map_err(failure)?;
        Ok(AddOutboundResponse {})
    }

    pub(super) async fn remove_outbound(
        &self,
        request: RemoveOutboundRequest,
    ) -> Rpc<RemoveOutboundResponse> {
        self.control
            .remove_outbound(&request.tag)
            .await
            .map_err(failure)?;
        Ok(RemoveOutboundResponse {})
    }

    pub(super) async fn list_outbounds(
        &self,
        _: ListOutboundsRequest,
    ) -> Rpc<ListOutboundsResponse> {
        let outbounds = self
            .control
            .outbound_configs()
            .await
            .iter()
            .map(encode_outbound_handler)
            .collect::<Rpc<Vec<_>>>()?;
        Ok(ListOutboundsResponse { outbounds })
    }

    pub(super) async fn alter_outbound(
        &self,
        request: AlterOutboundRequest,
    ) -> Rpc<AlterOutboundResponse> {
        let operation = request
            .operation
            .ok_or_else(|| invalid("missing operation"))?;
        Err(invalid(format!(
            "not an outbound operation: {}",
            operation.r#type
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_outbound_rules_and_legacy_encode_decode() {
        let settings = json!({
            "network": "udp",
            "address": "1.1.1.1",
            "port": 5353,
            "userLevel": 2,
            "rules": [
                {
                    "action": "return",
                    "qType": "1,28",
                    "domain": ["domain:example.com", "geosite:cn"],
                    "rCode": 3
                },
                {"action": "direct"}
            ]
        });
        let encoded = encode_outbound_proxy("dns", &settings).unwrap();
        assert_eq!(encoded.r#type, "xray.proxy.dns.Config");
        let proto: DnsConfigProto = decode_msg(&encoded, "xray.proxy.dns.Config").unwrap();
        assert_eq!(proto.user_level, 2);
        assert_eq!(proto.rule.len(), 2);
        assert_eq!(proto.rule[0].action, 2);
        assert_eq!(proto.rule[0].q_type, vec![1, 28]);
        assert_eq!(proto.rule[0].r_code, 3);
        assert_eq!(proto.rule[0].domain.len(), 2);
        let server = proto.rewrite_server.as_ref().unwrap();
        assert_eq!(server.network, 3);
        assert_eq!(server.port, 5353);

        let (protocol, value) = decode_proxy_settings(&encoded).unwrap();
        assert_eq!(protocol, "dns");
        let decoded: cfg::DNSOutboundConfig = serde_json::from_value(value).unwrap();
        assert_eq!(decoded.Network, "udp");
        assert_eq!(decoded.Address, "1.1.1.1");
        assert_eq!(decoded.Port, 5353);
        assert_eq!(decoded.UserLevel, 2);
        let rules = decoded.Rules.unwrap();
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0].Action, "return");
        assert_eq!(rules[0].RCode, 3);
        assert_eq!(rules[0].Domain, vec!["domain:example.com", "geosite:CN"]);
        assert_eq!(rules[1].Action, "direct");

        let legacy = json!({
            "network": "tcp",
            "address": "8.8.8.8",
            "port": 53,
            "nonIPQuery": "drop",
            "blockTypes": [28]
        });
        let encoded = encode_outbound_proxy("dns", &legacy).unwrap();
        let proto: DnsConfigProto = decode_msg(&encoded, "xray.proxy.dns.Config").unwrap();
        assert_eq!(proto.rule.len(), 3);
        assert_eq!(proto.rule[0].action, 1);
        assert_eq!(proto.rule[0].q_type, vec![28]);
        assert_eq!(proto.rule[1].action, 3);
        assert_eq!(proto.rule[1].q_type, vec![1, 28]);
        assert_eq!(proto.rule[2].action, 1);
        let (protocol, value) = decode_proxy_settings(&encoded).unwrap();
        assert_eq!(protocol, "dns");
        assert!(value.get("rules").is_some());
    }

    #[test]
    fn finalmask_masks_and_quic_params_roundtrip() {
        let finalmask = json!({
            "tcp": [
                {"type": "proxy-protocol", "settings": {"version": 2}},
                {
                    "type": "filter",
                    "settings": {
                        "blockedSourceIPs": ["10.0.0.0/8"],
                        "allowedSourceIPs": ["2001:db8::/32"]
                    }
                },
                {
                    "type": "fragment",
                    "settings": {
                        "packets": "tlshello",
                        "length": "5-10",
                        "delay": "1-2",
                        "maxSplit": "2-4"
                    }
                },
                {
                    "type": "header-custom",
                    "settings": {
                        "clients": [[{"delay": "1-2", "capture": "c", "packet": [1, 2, 3]}]],
                        "servers": []
                    }
                },
                {
                    "type": "sudoku",
                    "settings": {
                        "password": "pw",
                        "ascii": "abc",
                        "padding_min": 1,
                        "padding_max": 2
                    }
                }
            ],
            "udp": [
                {
                    "type": "noise",
                    "settings": {
                        "reset": "1-2",
                        "noise": [
                            {"rand": "3-4", "delay": "1-2"},
                            {"packet": [7, 8]}
                        ]
                    }
                },
                {"type": "salamander", "settings": {"password": "pw"}},
                {"type": "mkcp-legacy", "settings": {"header": "", "value": "seed"}},
                {"type": "sudoku", "settings": {"password": "pw"}},
                {"type": "xicmp", "settings": {"dgram": true, "ips": ["127.0.0.1"]}},
                {
                    "type": "udphop",
                    "settings": {
                        "mode": "intervalLocal,intervalRemote",
                        "interval": "5-10",
                        "remoteIPs": ["1.2.3.4"],
                        "remotePorts": "1000-1002"
                    }
                },
                {
                    "type": "turn",
                    "settings": {
                        "servers": [{
                            "server": "turn:example.com:3478?transport=udp",
                            "username": "u",
                            "password": "p"
                        }],
                        "timeout": 5,
                        "lifetime": 6,
                        "idle": 7,
                        "noChannelBind": true
                    }
                },
                {"type": "filter", "settings": {"blockedSourceIPs": ["10.0.0.0/8"]}}
            ],
            "quicParams": {
                "bbrProfile": "standard",
                "brutalUp": "10 mbps",
                "brutalDown": 0,
                "initStreamReceiveWindow": 16384
            }
        });
        let stream = cfg::StreamConfig {
            Network: "raw".into(),
            FinalMask: Some(finalmask),
            ..Default::default()
        };
        let encoded = encode_stream_config(&stream).unwrap();
        assert_eq!(encoded.tcpmasks.len(), 5);
        assert_eq!(encoded.udpmasks.len(), 8);
        let quic = encoded.quic_params.as_ref().unwrap();
        assert_eq!(quic.brutal_up, 10_000_000 / 8);
        assert_eq!(quic.bbr_profile, "standard");
        assert_eq!(quic.init_stream_receive_window, 16384);
        assert_eq!(
            encoded.tcpmasks[0].r#type,
            "xray.transport.internet.finalmask.proxyprotocol.Config"
        );
        let proxy_protocol: ProxyProtocolConfigProto = decode_msg(
            &encoded.tcpmasks[0],
            "xray.transport.internet.finalmask.proxyprotocol.Config",
        )
        .unwrap();
        assert_eq!(proxy_protocol.version, 2);
        let noise: NoiseConfigProto = decode_msg(
            &encoded.udpmasks[0],
            "xray.transport.internet.finalmask.noise.Config",
        )
        .unwrap();
        assert_eq!(noise.items.len(), 2);
        assert_eq!(noise.items[0].rand_min, 3);
        assert_eq!(noise.items[0].rand_max, 4);
        assert_eq!(noise.items[1].packet, vec![7, 8]);

        let decoded = decode_stream_config(encoded.clone()).unwrap();
        assert!(decoded.FinalMask.is_some());
        let reencoded = encode_stream_config(&decoded).unwrap();
        assert_eq!(reencoded, encoded);
    }

    #[test]
    fn new_proxy_and_transport_roundtrips() {
        let hysteria = json!({
            "version": 2,
            "users": [{"auth": "secret", "level": 1, "email": "u@example.com"}]
        });
        let encoded = encode_inbound_proxy("hysteria", &hysteria).unwrap();
        assert_eq!(encoded.r#type, "xray.proxy.hysteria.ServerConfig");
        let (protocol, value) = decode_proxy_settings(&encoded).unwrap();
        assert_eq!(protocol, "hysteria");
        let decoded: cfg::HysteriaServerConfig = serde_json::from_value(value).unwrap();
        assert_eq!(decoded.Users[0].Auth, "secret");

        let masque = json!({
            "users": [{"pass": "pw", "level": 1, "email": "u@example.com"}],
            "address": ["10.0.0.0/24"],
            "mtu": 1400
        });
        let encoded = encode_inbound_proxy("masque", &masque).unwrap();
        assert_eq!(encoded.r#type, "xray.proxy.masque.ServerConfig");
        let (protocol, value) = decode_proxy_settings(&encoded).unwrap();
        assert_eq!(protocol, "masque");
        let decoded: cfg::MasqueServerConfig = serde_json::from_value(value).unwrap();
        assert_eq!(decoded.Users[0].Password, "pw");
        assert_eq!(decoded.Address, vec!["10.0.0.0/24"]);

        let tun = json!({
            "name": "utun10",
            "desc": "Wintun",
            "guid": "abc",
            "mtu": 1500,
            "gateway": ["10.0.0.1/24"],
            "dns": ["1.1.1.1"],
            "userLevel": 2,
            "autoSystemRoutingTable": ["0.0.0.0/0"],
            "autoOutboundsInterface": "auto",
            "autoSystemDnsToGateway": true,
            "autoSystemWfpBlockLeak": ["dns"]
        });
        let encoded = encode_inbound_proxy("tun", &tun).unwrap();
        assert_eq!(encoded.r#type, "xray.proxy.tun.Config");
        let proto: TunConfigProto = decode_msg(&encoded, "xray.proxy.tun.Config").unwrap();
        assert_eq!(proto.name, "utun10");
        assert_eq!(proto.user_level, 2);
        assert_eq!(proto.auto_outbounds_interface, "auto");
        let (protocol, value) = decode_proxy_settings(&encoded).unwrap();
        assert_eq!(protocol, "tun");
        let decoded: cfg::TunConfig = serde_json::from_value(value).unwrap();
        assert_eq!(decoded.Name, "utun10");
        assert_eq!(decoded.AutoOutboundsInterface.as_deref(), Some("auto"));

        let masque_out = json!({
            "address": "example.com",
            "port": 443,
            "remoteDNS": ["1.1.1.1", "2606:4700:4700::1111"]
        });
        let encoded = encode_outbound_proxy("masque", &masque_out).unwrap();
        assert_eq!(encoded.r#type, "xray.proxy.masque.ClientConfig");
        let (protocol, value) = decode_proxy_settings(&encoded).unwrap();
        assert_eq!(protocol, "masque");
        let decoded: cfg::MasqueClientConfig = serde_json::from_value(value).unwrap();
        assert_eq!(decoded.Address, "example.com");
        assert_eq!(decoded.Port, 443);
        assert_eq!(decoded.RemoteDNS.len(), 2);

        let hysteria_out = json!({"version": 2, "address": "1.2.3.4", "port": 443});
        let encoded = encode_outbound_proxy("hysteria", &hysteria_out).unwrap();
        let (protocol, value) = decode_proxy_settings(&encoded).unwrap();
        assert_eq!(protocol, "hysteria");
        let decoded: cfg::HysteriaClientConfig = serde_json::from_value(value).unwrap();
        assert_eq!(decoded.Address, "1.2.3.4");
    }

    #[test]
    fn new_transports_encode_decode() {
        let stream = cfg::StreamConfig {
            Network: "hysteria".into(),
            HysteriaSettings: Some(Box::new(cfg::HysteriaConfig {
                Version: 2,
                Auth: "pw".into(),
                UdpIdleTimeout: 0,
                Masquerade: cfg::Masquerade {
                    Type: "proxy".into(),
                    Dir: "/tmp".into(),
                    Url: "https://example.com".into(),
                    RewriteHost: true,
                    XForwarded: false,
                    Insecure: true,
                    Content: "hello".into(),
                    Headers: BTreeMap::from([("X-Test".into(), "1".into())]),
                    StatusCode: 200,
                },
            })),
            ..Default::default()
        };
        let encoded = encode_stream_config(&stream).unwrap();
        assert_eq!(encoded.protocol_name, "hysteria");
        assert_eq!(encoded.transport_settings[0].protocol_name, "hysteria");
        let decoded = decode_stream_config(encoded.clone()).unwrap();
        assert_eq!(decoded.Network, "hysteria");
        let hysteria = decoded.HysteriaSettings.as_ref().unwrap();
        assert_eq!(hysteria.Auth, "pw");
        assert_eq!(hysteria.UdpIdleTimeout, 60);
        assert_eq!(hysteria.Masquerade.Type, "proxy");
        assert_eq!(encode_stream_config(&decoded).unwrap(), encoded);

        let stream = cfg::StreamConfig {
            Network: "masque".into(),
            MASQUESettings: Some(Box::new(cfg::MasqueConfig {
                Host: "example.com".into(),
                Path: "/ip/{target}/{ipproto}".into(),
                User: "u".into(),
                Pass: "p".into(),
                Headers: BTreeMap::from([("X-Test".into(), "1".into())]),
                Warp: None,
                Xmux: cfg::XmuxConfig::default(),
            })),
            ..Default::default()
        };
        let encoded = encode_stream_config(&stream).unwrap();
        assert_eq!(encoded.protocol_name, "masque");
        assert_eq!(encoded.transport_settings[0].protocol_name, "masque");
        let decoded = decode_stream_config(encoded).unwrap();
        let masque = decoded.MASQUESettings.unwrap();
        assert_eq!(masque.Host, "example.com");
        assert_eq!(masque.Path, "/ip/*/*");
        assert_eq!(
            masque.Headers.get("Authorization").map(String::as_str),
            Some("Basic dTpw")
        );

        let stream = cfg::StreamConfig {
            Network: "xdrive".into(),
            XDRIVESettings: Some(Box::new(cfg::XDriveConfig {
                RemoteFolder: "folder".into(),
                Service: "s3".into(),
                Secrets: vec!["a".into()],
                SegmentBytes: 1024,
                FlushIntervalMs: 5,
                PollIntervalMs: 6,
                MaxPollIntervalMs: 7,
                SessionTTLSeconds: 8,
                Concurrency: 9,
                EagerWindowMs: 10,
                HoleTimeoutMs: 11,
                Template: Some(json!({"foo": "bar"})),
                S3: Some(cfg::XDriveS3Config {
                    Endpoint: "https://s3.example.com".into(),
                    Region: "us".into(),
                    Bucket: "b".into(),
                    PathStyle: None,
                }),
                Xmux: cfg::XmuxConfig::default(),
            })),
            ..Default::default()
        };
        let encoded = encode_stream_config(&stream).unwrap();
        assert_eq!(encoded.protocol_name, "xdrive");
        assert_eq!(encoded.transport_settings[0].protocol_name, "xdrive");
        let decoded = decode_stream_config(encoded).unwrap();
        let xdrive = decoded.XDRIVESettings.unwrap();
        assert_eq!(xdrive.RemoteFolder, "folder");
        assert_eq!(xdrive.Service, "s3");
        assert_eq!(xdrive.S3.as_ref().unwrap().PathStyle, Some(true));
        assert_eq!(xdrive.Template, Some(json!({"foo": "bar"})));
    }

    #[test]
    fn finalmask_realm_and_xdns_encode_decode() {
        let finalmask = json!({
            "udp": [
                {
                    "type": "realm",
                    "settings": {
                        "url": "realm://token@example.com:443/id1",
                        "stunServers": ["stun.example.com:3478"],
                        "ipMode": "v4",
                        "portMapping": {"enabled": true, "timeout": 3, "lifetime": 4}
                    }
                },
                {
                    "type": "xdns",
                    "settings": {
                        "domains": [{
                            "names": ["example.com"],
                            "lenLimit": 255,
                            "labelLimit": 63,
                            "types": [1, 28],
                            "edns0": 0,
                            "alphabet": ""
                        }],
                        "resolvers": [{
                            "addrs": ["udp://1.1.1.1:53", "https://dns.example.com/dns-query"],
                            "worker": 4
                        }],
                        "extraPoll": 1
                    }
                }
            ]
        });
        let stream = cfg::StreamConfig {
            Network: "raw".into(),
            FinalMask: Some(finalmask),
            ..Default::default()
        };
        let encoded = encode_stream_config(&stream).unwrap();
        assert_eq!(encoded.udpmasks.len(), 2);
        let realm: RealmConfigProto = decode_msg(
            &encoded.udpmasks[0],
            "xray.transport.internet.finalmask.realm.Config",
        )
        .unwrap();
        assert_eq!(realm.scheme, "https");
        assert_eq!(realm.host, "example.com");
        assert_eq!(realm.port, "443");
        assert_eq!(realm.token, "token");
        assert_eq!(realm.id, "id1");
        assert_eq!(realm.ip_mode, "v4");
        let xdns: XdnsConfigProto = decode_msg(
            &encoded.udpmasks[1],
            "xray.transport.internet.finalmask.xdns.Config",
        )
        .unwrap();
        assert_eq!(xdns.domains.len(), 1);
        assert_eq!(xdns.resolvers.len(), 2);
        assert_eq!(xdns.resolvers[0].r#type, "udp");
        assert_eq!(xdns.resolvers[0].addr, "1.1.1.1:53");
        assert_eq!(xdns.resolvers[1].r#type, "https");
        assert_eq!(xdns.extra_poll, 1);

        let decoded = decode_stream_config(encoded.clone()).unwrap();
        assert_eq!(encode_stream_config(&decoded).unwrap(), encoded);
    }

    #[test]
    fn stream_quic_and_update_fields_roundtrip() {
        let stream = cfg::StreamConfig {
            Network: "raw".into(),
            TLSSettings: Some(cfg::TLSConfig {
                ECHSocketSettings: Some(Box::new(cfg::SocketConfig {
                    Mark: 7,
                    ..Default::default()
                })),
                ..Default::default()
            }),
            REALITYSettings: None,
            Security: "tls".into(),
            ..Default::default()
        };
        let encoded = encode_stream_config(&stream).unwrap();
        let tls: TlsConfigProto = decode_msg(
            &encoded.security_settings[0],
            "xray.transport.internet.tls.Config",
        )
        .unwrap();
        assert_eq!(tls.ech_socket_settings.as_ref().unwrap().mark, 7);
        let decoded = decode_stream_config(encoded).unwrap();
        assert_eq!(
            decoded.TLSSettings.unwrap().ECHSocketSettings.unwrap().Mark,
            7
        );
    }

    #[test]
    fn reality_spider_y_roundtrip() {
        let stream = cfg::StreamConfig {
            Network: "raw".into(),
            Security: "reality".into(),
            REALITYSettings: Some(cfg::REALITYConfig {
                Dest: "example.com:443".into(),
                ServerNames: vec!["example.com".into()],
                SpiderY: vec![100, 200, -3],
                ..Default::default()
            }),
            ..Default::default()
        };
        let encoded = encode_stream_config(&stream).unwrap();
        let reality: RealityConfigProto = decode_msg(
            &encoded.security_settings[0],
            "xray.transport.internet.reality.Config",
        )
        .unwrap();
        assert_eq!(reality.spider_y, vec![100, 200, -3]);
        let decoded = decode_stream_config(encoded).unwrap();
        assert_eq!(decoded.REALITYSettings.unwrap().SpiderY, vec![100, 200, -3]);
    }
}
