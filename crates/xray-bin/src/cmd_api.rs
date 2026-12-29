//! `xray-rs api` gRPC client using the shared commander wire messages.

use anyhow::{Result, anyhow, bail};
use prost::Message;
use serde::Serialize;
use serde_json::{Map, Value, json};
use std::{
    collections::BTreeMap,
    io::Read,
    net::{Ipv4Addr, Ipv6Addr},
    time::Duration,
};
use tonic::transport::{Channel, Endpoint};
use xray_app::commander::proto::*;
use xray_app::commander::{EncodeInboundConfig, EncodeOutboundConfig, EncodeRouterConfig};
use xray_config::{
    InboundDetourConfig, OutboundDetourConfig, RouterConfig, ShadowsocksServerConfig,
    TrojanServerConfig, VLessInboundConfig, VMessInboundConfig,
};

use crate::cmd_utils::{
    CliExit, EXEC_NAME, FlagToken, GoFlagParser, bool_flag, io_error_text, unknown_command,
    usage_error,
};

#[derive(Debug, Default)]
struct ApiOptions {
    server: String,
    timeout: Duration,
    values: BTreeMap<String, String>,
    flags: BTreeMap<String, bool>,
    positionals: Vec<String>,
}

impl ApiOptions {
    fn flag(&self, name: &str) -> bool {
        self.flags.get(name).copied().unwrap_or(false)
    }
    fn value(&self, name: &str) -> Option<&str> {
        self.values.get(name).map(String::as_str)
    }
}

fn parse_api_args(
    args: &[String],
    usage_line: &str,
    long_name: &str,
    string_flags: &[&str],
    bool_flags: &[&str],
) -> Result<ApiOptions> {
    let mut options = ApiOptions {
        server: "127.0.0.1:8080".into(),
        timeout: Duration::from_secs(3),
        ..Default::default()
    };
    let mut parser = GoFlagParser::new(args);
    let fail = |message: String| -> anyhow::Error {
        usage_error(
            usage_line,
            long_name,
            if message.is_empty() {
                None
            } else {
                Some(message.as_str())
            },
        )
    };
    while let Some(token) = parser.next() {
        match token {
            FlagToken::Flag { name, inline } if matches!(name, "s" | "server") => {
                options.server = parser.value(inline, name).map_err(fail)?;
            }
            FlagToken::Flag { name, inline } if matches!(name, "t" | "timeout") => {
                let raw = parser.value(inline, name).map_err(fail)?;
                let seconds: i64 = raw.parse().map_err(|_| {
                    fail(format!(
                        "invalid value {raw:?} for flag -{name}: parse error"
                    ))
                })?;
                let seconds = seconds.max(0) as u64;
                options.timeout = if seconds == 0 {
                    Duration::from_millis(1)
                } else {
                    Duration::from_secs(seconds)
                };
            }
            FlagToken::Flag { name, inline } if string_flags.contains(&name) => {
                let value = parser.value(inline, name).map_err(fail)?;
                options.values.insert(name.to_owned(), value);
            }
            FlagToken::Flag { name, inline } if bool_flags.contains(&name) || name == "json" => {
                let value = bool_flag(inline, name).map_err(fail)?;
                options.flags.insert(name.to_owned(), value);
            }
            FlagToken::Flag {
                name: "h" | "help", ..
            } => return Err(fail(String::new())),
            FlagToken::Flag { name, .. } => {
                return Err(fail(format!("flag provided but not defined: -{name}")));
            }
            FlagToken::Positional(value) => {
                options.positionals.push(value.to_owned());
                options.positionals.extend(parser.rest());
                break;
            }
        }
    }
    Ok(options)
}

async fn connect(server: &str, timeout: Duration) -> Result<Channel> {
    let target = if server.contains("://") {
        server.to_owned()
    } else {
        format!("http://{server}")
    };
    let dial_error = || CliExit::fatal(format!("failed to dial {server}"));
    let mut endpoint = Endpoint::from_shared(target).map_err(|_| dial_error())?;
    endpoint = endpoint.connect_timeout(timeout).timeout(timeout);
    endpoint.connect().await.map_err(|_| dial_error())
}

async fn unary_raw(
    channel: &Channel,
    path: &'static str,
    body: Vec<u8>,
    timeout: Duration,
) -> Result<Vec<u8>> {
    let mut grpc = tonic::client::Grpc::new(channel.clone());
    grpc.ready().await.map_err(|e| anyhow!("{e}"))?;
    let call = grpc.unary(
        tonic::Request::new(body),
        http::uri::PathAndQuery::from_static(path),
        xray_app::commander::RawBytesCodec,
    );
    let response = tokio::time::timeout(timeout, call)
        .await
        .map_err(|_| {
            anyhow!("rpc error: code = DeadlineExceeded desc = context deadline exceeded")
        })?
        .map_err(|status| {
            anyhow!(
                "rpc error: code = {:?} desc = {}",
                status.code(),
                status.message()
            )
        })?;
    Ok(response.into_inner())
}

async fn unary<Req, Resp>(
    channel: &Channel,
    path: &'static str,
    request: Req,
    timeout: Duration,
) -> Result<Resp>
where
    Req: Message + Default,
    Resp: Message + Default,
{
    let raw = unary_raw(channel, path, request.encode_to_vec(), timeout).await?;
    Resp::decode(raw.as_slice()).map_err(|e| anyhow!("invalid gRPC response: {e}"))
}

fn rpc_failure(prefix: &str, error: anyhow::Error) -> anyhow::Error {
    CliExit::fatal(format!("{prefix}: {error:#}"))
}

/// Render a response exactly like Go's `showJSONResponse`: 4-space indented JSON,
/// no HTML escaping, omitted zero/empty fields, and the extra newline produced by
/// `JSONMarshalWithoutEscape` followed by `fmt.Println`.
pub fn format_json_response(value: &Value) -> Result<String> {
    let mut buffer = Vec::new();
    let formatter = serde_json::ser::PrettyFormatter::with_indent(b"    ");
    let mut serializer = serde_json::Serializer::with_formatter(&mut buffer, formatter);
    value.serialize(&mut serializer)?;
    buffer.push(b'\n');
    buffer.push(b'\n');
    Ok(String::from_utf8(buffer)?)
}

fn print_json(value: &Value) -> Result<()> {
    print!("{}", format_json_response(value)?);
    Ok(())
}

fn put_str(map: &mut Map<String, Value>, key: &str, value: &str) {
    if !value.is_empty() {
        map.insert(key.into(), Value::String(value.into()));
    }
}

fn put_bool(map: &mut Map<String, Value>, key: &str, value: bool) {
    if value {
        map.insert(key.into(), Value::Bool(true));
    }
}

fn put_u64(map: &mut Map<String, Value>, key: &str, value: u64) {
    if value != 0 {
        map.insert(key.into(), json!(value));
    }
}

fn put_u32(map: &mut Map<String, Value>, key: &str, value: u32) {
    if value != 0 {
        map.insert(key.into(), json!(value));
    }
}

fn put_i32(map: &mut Map<String, Value>, key: &str, value: i32) {
    if value != 0 {
        map.insert(key.into(), json!(value));
    }
}

fn put_i64(map: &mut Map<String, Value>, key: &str, value: i64) {
    if value != 0 {
        map.insert(key.into(), json!(value));
    }
}

fn put_vec<T: Into<Value>>(map: &mut Map<String, Value>, key: &str, values: Vec<T>) {
    if !values.is_empty() {
        map.insert(
            key.into(),
            Value::Array(values.into_iter().map(Into::into).collect()),
        );
    }
}

fn decode_typed<T: Message + Default>(tm: &TypedMessage) -> Option<T> {
    T::decode(tm.value.as_slice()).ok()
}

fn ip_or_domain_string(value: &IpOrDomain) -> String {
    match value.address.as_ref() {
        Some(Host::Ip(bytes)) if bytes.len() == 4 => {
            Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]).to_string()
        }
        Some(Host::Ip(bytes)) if bytes.len() == 16 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(bytes);
            Ipv6Addr::from(octets).to_string()
        }
        Some(Host::Domain(domain)) => domain.clone(),
        _ => String::new(),
    }
}

fn port_list_value(list: &PortList) -> Value {
    if list.range.len() == 1 && list.range[0].from == list.range[0].to {
        return json!(list.range[0].from);
    }
    let parts: Vec<String> = list
        .range
        .iter()
        .map(|range| {
            if range.from == range.to {
                range.from.to_string()
            } else {
                format!("{}-{}", range.from, range.to)
            }
        })
        .collect();
    Value::String(parts.join(","))
}

fn bytes_value(bytes: &[u8]) -> Value {
    Value::Array(bytes.iter().map(|b| json!(*b)).collect())
}

fn fallback_json(fallback: &FallbackProto) -> Value {
    let mut map = Map::new();
    put_str(&mut map, "name", &fallback.name);
    put_str(&mut map, "alpn", &fallback.alpn);
    put_str(&mut map, "path", &fallback.path);
    put_str(&mut map, "type", &fallback.r#type);
    put_str(&mut map, "dest", &fallback.dest);
    put_u64(&mut map, "xver", fallback.xver);
    Value::Object(map)
}

fn endpoint_json(endpoint: &ServerEndpoint) -> Value {
    let mut map = Map::new();
    if let Some(address) = &endpoint.address {
        put_str(&mut map, "address", &ip_or_domain_string(address));
    }
    put_u32(&mut map, "port", endpoint.port);
    if let Some(user) = &endpoint.user {
        map.insert("user".into(), user_json(user));
    }
    Value::Object(map)
}

fn multiplex_json(multiplex: &VlessMultiplexProto) -> Value {
    let mut map = Map::new();
    put_i32(&mut map, "maxInnerConns", multiplex.max_inner_conns);
    put_i32(
        &mut map,
        "xudpMaxInnerConns",
        multiplex.xudp_max_inner_conns,
    );
    put_str(&mut map, "xudpProxyUDP443", &multiplex.xudp_proxy_udp443);
    put_i32(&mut map, "maxReuseTimes", multiplex.max_reuse_times);
    put_i32(
        &mut map,
        "xudpMaxReuseTimes",
        multiplex.xudp_max_reuse_times,
    );
    Value::Object(map)
}

fn security_settings_json(settings: &SecurityConfigProto) -> Value {
    let mut map = Map::new();
    put_i32(&mut map, "type", settings.r#type);
    Value::Object(map)
}

fn typed_json(tm: &TypedMessage) -> Value {
    typed_json_with_type(tm, true)
}

/// Render a `TypedMessage` the way `creflect.MarshalToJson` does. When
/// `insert_type_info` is false the `_TypedMessage_` field is omitted.
pub(crate) fn typed_json_with_type(tm: &TypedMessage, insert_type_info: bool) -> Value {
    let canonical = tm
        .r#type
        .strip_prefix("v2ray.core.")
        .map(|rest| format!("xray.{rest}"))
        .unwrap_or_else(|| tm.r#type.clone());
    let mut map = Map::new();
    if insert_type_info {
        map.insert("_TypedMessage_".into(), Value::String(tm.r#type.clone()));
    }
    match canonical.as_str() {
        "xray.app.proxyman.ReceiverConfig" => {
            if let Some(value) = decode_typed::<ReceiverConfig>(tm) {
                if let Some(port_list) = &value.port_list {
                    map.insert("portList".into(), port_list_value(port_list));
                }
                if let Some(listen) = &value.listen {
                    put_str(&mut map, "listen", &ip_or_domain_string(listen));
                }
                if let Some(stream) = &value.stream_settings {
                    map.insert("streamSettings".into(), stream_json(stream));
                }
                put_bool(
                    &mut map,
                    "receiveOriginalDestination",
                    value.receive_original_destination,
                );
                if let Some(sniffing) = &value.sniffing_settings {
                    map.insert("sniffingSettings".into(), sniffing_json(sniffing));
                }
            }
        }
        "xray.app.proxyman.SenderConfig" => {
            if let Some(value) = decode_typed::<SenderConfig>(tm) {
                if let Some(via) = &value.via {
                    put_str(&mut map, "via", &ip_or_domain_string(via));
                }
                if let Some(stream) = &value.stream_settings {
                    map.insert("streamSettings".into(), stream_json(stream));
                }
                put_str(&mut map, "viaCidr", &value.via_cidr);
                put_i32(&mut map, "targetStrategy", value.target_strategy);
            }
        }
        "xray.proxy.vless.inbound.Config" => {
            if let Some(value) = decode_typed::<VlessInboundConfigProto>(tm) {
                put_vec(
                    &mut map,
                    "users",
                    value.users.iter().map(user_json).collect::<Vec<_>>(),
                );
                put_vec(
                    &mut map,
                    "fallbacks",
                    value
                        .fallbacks
                        .iter()
                        .map(fallback_json)
                        .collect::<Vec<_>>(),
                );
                put_str(&mut map, "decryption", &value.decryption);
                put_u32(&mut map, "xorMode", value.xor_mode);
                put_i64(&mut map, "secondsFrom", value.seconds_from);
                put_i64(&mut map, "secondsTo", value.seconds_to);
                put_str(&mut map, "padding", &value.padding);
            }
        }
        "xray.proxy.vless.outbound.Config" => {
            if let Some(value) = decode_typed::<VlessOutboundConfigProto>(tm) {
                if let Some(vnext) = &value.vnext {
                    map.insert("vnext".into(), endpoint_json(vnext));
                }
                if let Some(multiplex) = &value.multiplex {
                    map.insert("multiplex".into(), multiplex_json(multiplex));
                }
            }
        }
        "xray.proxy.vmess.inbound.Config" => {
            if let Some(value) = decode_typed::<VmessInboundConfigProto>(tm) {
                put_vec(
                    &mut map,
                    "user",
                    value.user.iter().map(user_json).collect::<Vec<_>>(),
                );
                if let Some(default) = &value.default {
                    let mut entry = Map::new();
                    put_u32(&mut entry, "level", default.level);
                    map.insert("default".into(), Value::Object(entry));
                }
            }
        }
        "xray.proxy.vmess.outbound.Config" => {
            if let Some(value) = decode_typed::<VmessOutboundConfigProto>(tm) {
                if let Some(receiver) = &value.receiver {
                    map.insert("receiver".into(), endpoint_json(receiver));
                }
                if let Some(multiplex) = &value.multiplex {
                    map.insert("multiplex".into(), multiplex_json(multiplex));
                }
            }
        }
        "xray.proxy.trojan.ServerConfig" => {
            if let Some(value) = decode_typed::<TrojanServerConfigProto>(tm) {
                put_vec(
                    &mut map,
                    "users",
                    value.users.iter().map(user_json).collect::<Vec<_>>(),
                );
                put_vec(
                    &mut map,
                    "fallbacks",
                    value
                        .fallbacks
                        .iter()
                        .map(fallback_json)
                        .collect::<Vec<_>>(),
                );
            }
        }
        "xray.proxy.trojan.ClientConfig" => {
            if let Some(value) = decode_typed::<TrojanClientConfigProto>(tm)
                && let Some(server) = &value.server
            {
                map.insert("server".into(), endpoint_json(server));
            }
        }
        "xray.proxy.shadowsocks.ServerConfig" => {
            if let Some(value) = decode_typed::<ShadowsocksServerConfigProto>(tm) {
                put_vec(
                    &mut map,
                    "users",
                    value.users.iter().map(user_json).collect::<Vec<_>>(),
                );
                put_vec(
                    &mut map,
                    "network",
                    value.network.iter().map(|v| json!(v)).collect::<Vec<_>>(),
                );
            }
        }
        "xray.proxy.shadowsocks.ClientConfig" => {
            if let Some(value) = decode_typed::<ShadowsocksClientConfigProto>(tm)
                && let Some(server) = &value.server
            {
                map.insert("server".into(), endpoint_json(server));
            }
        }
        "xray.proxy.shadowsocks_2022.ServerConfig" => {
            if let Some(value) = decode_typed::<Shadowsocks2022ServerConfigProto>(tm) {
                put_str(&mut map, "method", &value.method);
                put_str(&mut map, "key", &value.key);
                put_str(&mut map, "email", &value.email);
                put_i32(&mut map, "level", value.level);
                put_vec(
                    &mut map,
                    "network",
                    value.network.iter().map(|v| json!(v)).collect::<Vec<_>>(),
                );
            }
        }
        "xray.proxy.shadowsocks_2022.MultiUserServerConfig" => {
            if let Some(value) = decode_typed::<Shadowsocks2022MultiUserServerConfigProto>(tm) {
                put_str(&mut map, "method", &value.method);
                put_str(&mut map, "key", &value.key);
                put_vec(
                    &mut map,
                    "users",
                    value.users.iter().map(user_json).collect::<Vec<_>>(),
                );
                put_vec(
                    &mut map,
                    "network",
                    value.network.iter().map(|v| json!(v)).collect::<Vec<_>>(),
                );
            }
        }
        "xray.proxy.shadowsocks_2022.RelayServerConfig" => {
            if let Some(value) = decode_typed::<Shadowsocks2022RelayServerConfigProto>(tm) {
                put_str(&mut map, "method", &value.method);
                put_str(&mut map, "key", &value.key);
                put_vec(
                    &mut map,
                    "destinations",
                    value
                        .destinations
                        .iter()
                        .map(|destination| {
                            let mut item = Map::new();
                            put_str(&mut item, "key", &destination.key);
                            if let Some(address) = &destination.address {
                                put_str(&mut item, "address", &ip_or_domain_string(address));
                            }
                            put_u32(&mut item, "port", destination.port);
                            put_str(&mut item, "email", &destination.email);
                            put_i32(&mut item, "level", destination.level);
                            Value::Object(item)
                        })
                        .collect::<Vec<_>>(),
                );
                put_vec(
                    &mut map,
                    "network",
                    value.network.iter().map(|v| json!(v)).collect::<Vec<_>>(),
                );
            }
        }
        "xray.proxy.shadowsocks_2022.ClientConfig" => {
            if let Some(value) = decode_typed::<Shadowsocks2022ClientConfigProto>(tm) {
                if let Some(address) = &value.address {
                    put_str(&mut map, "address", &ip_or_domain_string(address));
                }
                put_u32(&mut map, "port", value.port);
                put_str(&mut map, "method", &value.method);
                put_str(&mut map, "key", &value.key);
            }
        }
        "xray.proxy.socks.ServerConfig" => {
            if let Some(value) = decode_typed::<SocksServerConfigProto>(tm) {
                put_i32(&mut map, "authType", value.auth_type);
                if !value.accounts.is_empty() {
                    map.insert("accounts".into(), json!(value.accounts));
                }
                if let Some(address) = &value.address {
                    put_str(&mut map, "address", &ip_or_domain_string(address));
                }
                put_bool(&mut map, "udpEnabled", value.udp_enabled);
                put_u32(&mut map, "userLevel", value.user_level);
            }
        }
        "xray.proxy.socks.ClientConfig" => {
            if let Some(value) = decode_typed::<SocksClientConfigProto>(tm)
                && let Some(server) = &value.server
            {
                map.insert("server".into(), endpoint_json(server));
            }
        }
        "xray.proxy.http.ServerConfig" => {
            if let Some(value) = decode_typed::<HttpServerConfigProto>(tm) {
                if !value.accounts.is_empty() {
                    map.insert("accounts".into(), json!(value.accounts));
                }
                put_bool(&mut map, "allowTransparent", value.allow_transparent);
                put_u32(&mut map, "userLevel", value.user_level);
            }
        }
        "xray.proxy.http.ClientConfig" => {
            if let Some(value) = decode_typed::<HttpClientConfigProto>(tm) {
                if let Some(server) = &value.server {
                    map.insert("server".into(), endpoint_json(server));
                }
                put_vec(
                    &mut map,
                    "header",
                    value
                        .header
                        .iter()
                        .map(|header| json!({"key": header.key, "value": header.value}))
                        .collect::<Vec<_>>(),
                );
            }
        }
        "xray.proxy.dokodemo.Config" => {
            if let Some(value) = decode_typed::<DokodemoConfigProto>(tm) {
                if let Some(address) = &value.rewrite_address {
                    put_str(&mut map, "rewriteAddress", &ip_or_domain_string(address));
                }
                put_u32(&mut map, "rewritePort", value.rewrite_port);
                if !value.port_map.is_empty() {
                    map.insert("portMap".into(), json!(value.port_map));
                }
                put_bool(&mut map, "followRedirect", value.follow_redirect);
                put_u32(&mut map, "userLevel", value.user_level);
                put_vec(
                    &mut map,
                    "allowedNetworks",
                    value
                        .allowed_networks
                        .iter()
                        .map(|v| json!(v))
                        .collect::<Vec<_>>(),
                );
            }
        }
        "xray.proxy.loopback.Config" => {
            if let Some(value) = decode_typed::<LoopbackConfigProto>(tm) {
                put_str(&mut map, "inboundTag", &value.inbound_tag);
                if let Some(sniffing) = &value.sniffing {
                    map.insert("sniffing".into(), sniffing_json(sniffing));
                }
            }
        }
        "xray.proxy.freedom.Config" => {
            if let Some(value) = decode_typed::<FreedomConfigProto>(tm) {
                put_i32(&mut map, "domainStrategy", value.domain_strategy);
                if let Some(override_info) = &value.destination_override {
                    let mut entry = Map::new();
                    if let Some(server) = &override_info.server {
                        entry.insert("server".into(), endpoint_json(server));
                    }
                    map.insert("destinationOverride".into(), Value::Object(entry));
                }
                put_u32(&mut map, "userLevel", value.user_level);
                if let Some(fragment) = &value.fragment {
                    let mut entry = Map::new();
                    put_u64(&mut entry, "packetsFrom", fragment.packets_from);
                    put_u64(&mut entry, "packetsTo", fragment.packets_to);
                    put_u64(&mut entry, "lengthMin", fragment.length_min);
                    put_u64(&mut entry, "lengthMax", fragment.length_max);
                    put_u64(&mut entry, "intervalMin", fragment.interval_min);
                    put_u64(&mut entry, "intervalMax", fragment.interval_max);
                    put_u64(&mut entry, "maxSplitMin", fragment.max_split_min);
                    put_u64(&mut entry, "maxSplitMax", fragment.max_split_max);
                    map.insert("fragment".into(), Value::Object(entry));
                }
                put_vec(
                    &mut map,
                    "noises",
                    value
                        .noises
                        .iter()
                        .map(|noise| {
                            let mut entry = Map::new();
                            put_u64(&mut entry, "lengthMin", noise.length_min);
                            put_u64(&mut entry, "lengthMax", noise.length_max);
                            put_u64(&mut entry, "delayMin", noise.delay_min);
                            put_u64(&mut entry, "delayMax", noise.delay_max);
                            if !noise.packet.is_empty() {
                                entry.insert("packet".into(), bytes_value(&noise.packet));
                            }
                            put_str(&mut entry, "applyTo", &noise.apply_to);
                            Value::Object(entry)
                        })
                        .collect::<Vec<_>>(),
                );
                put_vec(
                    &mut map,
                    "firewall",
                    value
                        .firewall
                        .iter()
                        .map(|rule| {
                            let mut entry = Map::new();
                            put_i32(&mut entry, "action", rule.action);
                            put_vec(
                                &mut entry,
                                "networks",
                                rule.networks.iter().map(|v| json!(v)).collect::<Vec<_>>(),
                            );
                            if let Some(port_list) = &rule.port_list {
                                entry.insert("portList".into(), port_list_value(port_list));
                            }
                            if let Some(delay) = &rule.delay {
                                let mut range = Map::new();
                                put_u64(&mut range, "min", delay.min);
                                put_u64(&mut range, "max", delay.max);
                                entry.insert("delay".into(), Value::Object(range));
                            }
                            if let Some(level) = rule.log_level {
                                entry.insert("logLevel".into(), json!(level));
                            }
                            if let Some(reply) = &rule.reply {
                                let mut out = Map::new();
                                put_str(&mut out, "type", &reply.r#type);
                                if !reply.custom_response_data.is_empty() {
                                    out.insert(
                                        "customResponseData".into(),
                                        bytes_value(&reply.custom_response_data),
                                    );
                                }
                                entry.insert("reply".into(), Value::Object(out));
                            }
                            Value::Object(entry)
                        })
                        .collect::<Vec<_>>(),
                );
            }
        }
        "xray.proxy.wireguard.DeviceConfig" => {
            if let Some(value) = decode_typed::<WireguardDeviceConfigProto>(tm) {
                put_str(&mut map, "secretKey", &value.secret_key);
                put_vec(
                    &mut map,
                    "endpoint",
                    value
                        .endpoint
                        .iter()
                        .map(|v| Value::String(v.clone()))
                        .collect::<Vec<_>>(),
                );
                put_vec(
                    &mut map,
                    "peers",
                    value
                        .peers
                        .iter()
                        .map(|peer| {
                            let mut entry = Map::new();
                            put_str(&mut entry, "publicKey", &peer.public_key);
                            put_str(&mut entry, "preSharedKey", &peer.pre_shared_key);
                            put_str(&mut entry, "endpoint", &peer.endpoint);
                            put_str(&mut entry, "keepAlive", &peer.keep_alive);
                            put_vec(
                                &mut entry,
                                "allowedIps",
                                peer.allowed_ips
                                    .iter()
                                    .map(|v| Value::String(v.clone()))
                                    .collect::<Vec<_>>(),
                            );
                            put_str(&mut entry, "relayKey", &peer.relay_key);
                            put_str(&mut entry, "relayPath", &peer.relay_path);
                            Value::Object(entry)
                        })
                        .collect::<Vec<_>>(),
                );
                put_i32(&mut map, "mtu", value.mtu);
                put_vec(
                    &mut map,
                    "users",
                    value.users.iter().map(user_json).collect::<Vec<_>>(),
                );
                if !value.reserved.is_empty() {
                    map.insert("reserved".into(), bytes_value(&value.reserved));
                }
                put_bool(&mut map, "isClient", value.is_client);
                put_bool(&mut map, "noKernelTun", value.no_kernel_tun);
                put_vec(
                    &mut map,
                    "dns",
                    value
                        .dns
                        .iter()
                        .map(|v| Value::String(v.clone()))
                        .collect::<Vec<_>>(),
                );
                if !value.amnezia_options.is_empty() {
                    let opts = value
                        .amnezia_options
                        .iter()
                        .map(|(k, v)| (k.clone(), Value::String(v.clone())))
                        .collect();
                    map.insert("amneziaOptions".into(), Value::Object(opts));
                }
            }
        }
        "xray.transport.internet.raw.Config" => {
            if let Some(value) = decode_typed::<RawConfigProto>(tm) {
                if let Some(header) = &value.header_settings {
                    map.insert(
                        "headerSettings".into(),
                        typed_json_with_type(header, insert_type_info),
                    );
                }
                put_bool(&mut map, "acceptProxyProtocol", value.accept_proxy_protocol);
            }
        }
        "xray.transport.internet.kcp.Config" => {
            if let Some(value) = decode_typed::<KcpConfigProto>(tm) {
                put_u32(&mut map, "mtu", value.mtu);
                put_u32(&mut map, "tti", value.tti);
                put_u32(&mut map, "uplinkCapacity", value.uplink_capacity);
                put_u32(&mut map, "downlinkCapacity", value.downlink_capacity);
                put_u32(&mut map, "cwndMultiplier", value.cwnd_multiplier);
                put_u32(&mut map, "maxSendingWindow", value.max_sending_window);
            }
        }
        "xray.transport.internet.websocket.Config" => {
            if let Some(value) = decode_typed::<WsConfigProto>(tm) {
                put_str(&mut map, "host", &value.host);
                put_str(&mut map, "path", &value.path);
                if !value.header.is_empty() {
                    map.insert("header".into(), json!(value.header));
                }
                put_bool(&mut map, "acceptProxyProtocol", value.accept_proxy_protocol);
                put_u32(&mut map, "ed", value.ed);
                put_u32(&mut map, "heartbeatPeriod", value.heartbeat_period);
            }
        }
        "xray.transport.internet.grpc.encoding.Config" => {
            if let Some(value) = decode_typed::<GrpcConfigProto>(tm) {
                put_str(&mut map, "authority", &value.authority);
                put_str(&mut map, "serviceName", &value.service_name);
                put_bool(&mut map, "multiMode", value.multi_mode);
                put_i32(&mut map, "idleTimeout", value.idle_timeout);
                put_i32(&mut map, "healthCheckTimeout", value.health_check_timeout);
                put_bool(&mut map, "permitWithoutStream", value.permit_without_stream);
                put_i32(&mut map, "initialWindowsSize", value.initial_windows_size);
                put_str(&mut map, "userAgent", &value.user_agent);
            }
        }
        "xray.transport.internet.httpupgrade.Config" => {
            if let Some(value) = decode_typed::<HttpUpgradeConfigProto>(tm) {
                put_str(&mut map, "host", &value.host);
                put_str(&mut map, "path", &value.path);
                if !value.header.is_empty() {
                    map.insert("header".into(), json!(value.header));
                }
                put_bool(&mut map, "acceptProxyProtocol", value.accept_proxy_protocol);
                put_u32(&mut map, "ed", value.ed);
            }
        }
        "xray.transport.internet.splithttp.Config" => {
            if let Some(value) = decode_typed::<SplitHttpConfigProto>(tm) {
                put_str(&mut map, "host", &value.host);
                put_str(&mut map, "path", &value.path);
                put_str(&mut map, "mode", &value.mode);
                if !value.headers.is_empty() {
                    map.insert("headers".into(), json!(value.headers));
                }
                put_bool(&mut map, "noGrpcHeader", value.no_grpc_header);
                put_bool(&mut map, "noSseHeader", value.no_sse_header);
                if let Some(download) = &value.download_settings {
                    map.insert("downloadSettings".into(), stream_json(download));
                }
                put_bool(&mut map, "xPaddingObfsMode", value.x_padding_obfs_mode);
                put_str(&mut map, "xPaddingKey", &value.x_padding_key);
                put_str(&mut map, "xPaddingHeader", &value.x_padding_header);
                put_str(&mut map, "xPaddingPlacement", &value.x_padding_placement);
                put_str(&mut map, "xPaddingMethod", &value.x_padding_method);
                put_str(&mut map, "uplinkHttpMethod", &value.uplink_http_method);
                put_str(&mut map, "sessionIdPlacement", &value.session_id_placement);
                put_str(&mut map, "sessionIdKey", &value.session_id_key);
                put_str(&mut map, "seqPlacement", &value.seq_placement);
                put_str(&mut map, "seqKey", &value.seq_key);
                put_str(
                    &mut map,
                    "uplinkDataPlacement",
                    &value.uplink_data_placement,
                );
                put_str(&mut map, "uplinkDataKey", &value.uplink_data_key);
                put_i32(
                    &mut map,
                    "serverMaxHeaderBytes",
                    value.server_max_header_bytes,
                );
                put_str(&mut map, "sessionIdTable", &value.session_id_table);
            }
        }
        "xray.transport.internet.tls.Config" => {
            if let Some(value) = decode_typed::<TlsConfigProto>(tm) {
                put_vec(
                    &mut map,
                    "certificate",
                    value
                        .certificate
                        .iter()
                        .map(|cert| {
                            let mut entry = Map::new();
                            if !cert.certificate.is_empty() {
                                entry.insert("certificate".into(), bytes_value(&cert.certificate));
                            }
                            if !cert.key.is_empty() {
                                entry.insert("key".into(), bytes_value(&cert.key));
                            }
                            put_i32(&mut entry, "usage", cert.usage);
                            put_u64(&mut entry, "ocspStapling", cert.ocsp_stapling);
                            put_str(&mut entry, "certificatePath", &cert.certificate_path);
                            put_str(&mut entry, "keyPath", &cert.key_path);
                            put_bool(&mut entry, "oneTimeLoading", cert.one_time_loading);
                            put_bool(&mut entry, "buildChain", cert.build_chain);
                            Value::Object(entry)
                        })
                        .collect::<Vec<_>>(),
                );
                put_str(&mut map, "serverName", &value.server_name);
                put_vec(
                    &mut map,
                    "nextProtocol",
                    value
                        .next_protocol
                        .iter()
                        .map(|v| Value::String(v.clone()))
                        .collect::<Vec<_>>(),
                );
                put_bool(
                    &mut map,
                    "enableSessionResumption",
                    value.enable_session_resumption,
                );
                put_bool(&mut map, "disableSystemRoot", value.disable_system_root);
                put_str(&mut map, "minVersion", &value.min_version);
                put_str(&mut map, "maxVersion", &value.max_version);
                put_str(&mut map, "cipherSuites", &value.cipher_suites);
                put_str(&mut map, "fingerprint", &value.fingerprint);
                put_bool(&mut map, "rejectUnknownSni", value.reject_unknown_sni);
                put_str(&mut map, "masterKeyLog", &value.master_key_log);
                put_vec(
                    &mut map,
                    "curvePreferences",
                    value
                        .curve_preferences
                        .iter()
                        .map(|v| Value::String(v.clone()))
                        .collect::<Vec<_>>(),
                );
                put_vec(
                    &mut map,
                    "verifyPeerCertByName",
                    value
                        .verify_peer_cert_by_name
                        .iter()
                        .map(|v| Value::String(v.clone()))
                        .collect::<Vec<_>>(),
                );
                put_vec(
                    &mut map,
                    "pinnedPeerCertSha256",
                    value
                        .pinned_peer_cert_sha256
                        .iter()
                        .map(|v| bytes_value(v))
                        .collect::<Vec<_>>(),
                );
                put_str(&mut map, "echConfigList", &value.ech_config_list);
                put_bool(&mut map, "useSystemCa", value.use_system_ca);
            }
        }
        "xray.transport.internet.reality.Config" => {
            if let Some(value) = decode_typed::<RealityConfigProto>(tm) {
                put_bool(&mut map, "show", value.show);
                put_str(&mut map, "dest", &value.dest);
                put_str(&mut map, "type", &value.r#type);
                put_u64(&mut map, "xver", value.xver);
                put_vec(
                    &mut map,
                    "serverNames",
                    value
                        .server_names
                        .iter()
                        .map(|v| Value::String(v.clone()))
                        .collect::<Vec<_>>(),
                );
                put_u64(&mut map, "maxTimeDiff", value.max_time_diff);
                put_str(&mut map, "fingerprint", &value.fingerprint);
                put_str(&mut map, "serverName", &value.server_name);
                put_str(&mut map, "spiderX", &value.spider_x);
                put_str(&mut map, "masterKeyLog", &value.master_key_log);
            }
        }
        "xray.proxy.vless.Account" => {
            if let Some(value) = decode_typed::<VlessAccountProto>(tm) {
                put_str(&mut map, "id", &value.id);
                put_str(&mut map, "flow", &value.flow);
                put_str(&mut map, "encryption", &value.encryption);
                put_u32(&mut map, "xorMode", value.xor_mode);
                put_u32(&mut map, "seconds", value.seconds);
                put_str(&mut map, "padding", &value.padding);
                if let Some(reverse) = &value.reverse {
                    let mut entry = Map::new();
                    put_str(&mut entry, "tag", &reverse.tag);
                    if let Some(sniffing) = &reverse.sniffing {
                        entry.insert("sniffing".into(), sniffing_json(sniffing));
                    }
                    map.insert("reverse".into(), Value::Object(entry));
                }
                put_u32(&mut map, "testpre", value.testpre);
                put_vec(
                    &mut map,
                    "testseed",
                    value.testseed.iter().map(|v| json!(v)).collect::<Vec<_>>(),
                );
            }
        }
        "xray.proxy.vmess.Account" => {
            if let Some(value) = decode_typed::<VmessAccountProto>(tm) {
                put_str(&mut map, "id", &value.id);
                if let Some(settings) = &value.security_settings {
                    map.insert("securitySettings".into(), security_settings_json(settings));
                }
                put_str(&mut map, "testsEnabled", &value.tests_enabled);
            }
        }
        "xray.proxy.trojan.Account" => {
            if let Some(value) = decode_typed::<TrojanAccountProto>(tm) {
                put_str(&mut map, "password", &value.password);
            }
        }
        "xray.proxy.shadowsocks.Account" => {
            if let Some(value) = decode_typed::<ShadowsocksAccountProto>(tm) {
                put_str(&mut map, "password", &value.password);
                match value.cipher_type {
                    5 => put_str(&mut map, "cipherType", "AES_128_GCM"),
                    6 => put_str(&mut map, "cipherType", "AES_256_GCM"),
                    7 => put_str(&mut map, "cipherType", "CHACHA20_POLY1305"),
                    8 => put_str(&mut map, "cipherType", "XCHACHA20_POLY1305"),
                    other => put_i32(&mut map, "cipherType", other),
                }
                put_bool(&mut map, "ivCheck", value.iv_check);
            }
        }
        "xray.proxy.shadowsocks_2022.Account" => {
            if let Some(value) = decode_typed::<Shadowsocks2022AccountProto>(tm) {
                put_str(&mut map, "key", &value.key);
            }
        }
        "xray.proxy.socks.Account" => {
            if let Some(value) = decode_typed::<SocksAccountProto>(tm) {
                put_str(&mut map, "username", &value.username);
                put_str(&mut map, "password", &value.password);
            }
        }
        "xray.proxy.http.Account" => {
            if let Some(value) = decode_typed::<HttpAccountProto>(tm) {
                put_str(&mut map, "username", &value.username);
                put_str(&mut map, "password", &value.password);
            }
        }
        _ => {}
    }
    Value::Object(map)
}

fn user_json(user: &User) -> Value {
    let mut map = Map::new();
    put_u32(&mut map, "level", user.level);
    put_str(&mut map, "email", &user.email);
    if let Some(account) = &user.account {
        map.insert("account".into(), typed_json(account));
    }
    Value::Object(map)
}

fn sniffing_json(sniffing: &SniffingConfig) -> Value {
    let mut map = Map::new();
    put_bool(&mut map, "enabled", sniffing.enabled);
    put_vec(
        &mut map,
        "destinationOverride",
        sniffing
            .destination_override
            .iter()
            .map(|v| Value::String(v.clone()))
            .collect::<Vec<_>>(),
    );
    put_bool(&mut map, "metadataOnly", sniffing.metadata_only);
    put_bool(&mut map, "routeOnly", sniffing.route_only);
    Value::Object(map)
}

fn stream_json(stream: &StreamConfig) -> Value {
    let mut map = Map::new();
    if let Some(address) = &stream.address {
        put_str(&mut map, "address", &ip_or_domain_string(address));
    }
    put_u32(&mut map, "port", stream.port);
    put_str(&mut map, "protocolName", &stream.protocol_name);
    put_vec(
        &mut map,
        "transportSettings",
        stream
            .transport_settings
            .iter()
            .map(|transport| {
                let mut entry = Map::new();
                put_str(&mut entry, "protocolName", &transport.protocol_name);
                if let Some(settings) = &transport.settings {
                    entry.insert("settings".into(), typed_json(settings));
                }
                Value::Object(entry)
            })
            .collect::<Vec<_>>(),
    );
    put_str(&mut map, "securityType", &stream.security_type);
    put_vec(
        &mut map,
        "securitySettings",
        stream
            .security_settings
            .iter()
            .map(typed_json)
            .collect::<Vec<_>>(),
    );
    if let Some(socket) = &stream.socket_settings {
        map.insert("socketSettings".into(), socket_json(socket));
    }
    Value::Object(map)
}

fn socket_json(socket: &SocketConfig) -> Value {
    let mut map = Map::new();
    put_i32(&mut map, "mark", socket.mark);
    put_i32(&mut map, "tfo", socket.tfo);
    put_i32(&mut map, "tproxy", socket.tproxy);
    put_bool(
        &mut map,
        "receiveOriginalDestAddress",
        socket.receive_original_dest_address,
    );
    put_bool(
        &mut map,
        "acceptProxyProtocol",
        socket.accept_proxy_protocol,
    );
    put_i32(&mut map, "domainStrategy", socket.domain_strategy);
    put_str(&mut map, "dialerProxy", &socket.dialer_proxy);
    put_i32(
        &mut map,
        "tcpKeepAliveInterval",
        socket.tcp_keep_alive_interval,
    );
    put_i32(&mut map, "tcpKeepAliveIdle", socket.tcp_keep_alive_idle);
    put_str(&mut map, "tcpCongestion", &socket.tcp_congestion);
    put_str(&mut map, "interface", &socket.interface);
    put_bool(&mut map, "v6only", socket.v6only);
    put_i32(&mut map, "tcpWindowClamp", socket.tcp_window_clamp);
    put_i32(&mut map, "tcpUserTimeout", socket.tcp_user_timeout);
    put_i32(&mut map, "tcpMaxSeg", socket.tcp_max_seg);
    put_bool(&mut map, "penetrate", socket.penetrate);
    put_bool(&mut map, "tcpMptcp", socket.tcp_mptcp);
    put_i32(
        &mut map,
        "addressPortStrategy",
        socket.address_port_strategy,
    );
    put_vec(
        &mut map,
        "trustedXForwardedFor",
        socket
            .trusted_x_forwarded_for
            .iter()
            .map(|v| Value::String(v.clone()))
            .collect::<Vec<_>>(),
    );
    Value::Object(map)
}

fn stat_json(stat: &Stat) -> Value {
    let mut map = Map::new();
    put_str(&mut map, "name", &stat.name);
    put_i64(&mut map, "value", stat.value);
    Value::Object(map)
}

fn get_stats_response_json(response: &GetStatsResponse) -> Value {
    let mut map = Map::new();
    if let Some(stat) = &response.stat {
        map.insert("stat".into(), stat_json(stat));
    }
    Value::Object(map)
}

fn query_stats_response_json(response: &QueryStatsResponse) -> Value {
    let mut map = Map::new();
    put_vec(
        &mut map,
        "stat",
        response.stat.iter().map(stat_json).collect::<Vec<_>>(),
    );
    Value::Object(map)
}

fn sys_stats_response_json(response: &SysStatsResponse) -> Value {
    let mut map = Map::new();
    put_u32(&mut map, "NumGoroutine", response.num_goroutine);
    put_u32(&mut map, "NumGC", response.num_gc);
    put_u64(&mut map, "Alloc", response.alloc);
    put_u64(&mut map, "TotalAlloc", response.total_alloc);
    put_u64(&mut map, "Sys", response.sys);
    put_u64(&mut map, "Mallocs", response.mallocs);
    put_u64(&mut map, "Frees", response.frees);
    put_u64(&mut map, "LiveObjects", response.live_objects);
    put_u64(&mut map, "PauseTotalNs", response.pause_total_ns);
    put_u32(&mut map, "Uptime", response.uptime);
    Value::Object(map)
}

fn inbound_handler_json(inbound: &InboundHandlerConfig) -> Value {
    let mut map = Map::new();
    put_str(&mut map, "tag", &inbound.tag);
    if let Some(settings) = &inbound.receiver_settings {
        map.insert("receiverSettings".into(), typed_json(settings));
    }
    if let Some(settings) = &inbound.proxy_settings {
        map.insert("proxySettings".into(), typed_json(settings));
    }
    Value::Object(map)
}

fn outbound_handler_json(outbound: &OutboundHandlerConfig) -> Value {
    let mut map = Map::new();
    put_str(&mut map, "tag", &outbound.tag);
    if let Some(settings) = &outbound.sender_settings {
        map.insert("senderSettings".into(), typed_json(settings));
    }
    if let Some(settings) = &outbound.proxy_settings {
        map.insert("proxySettings".into(), typed_json(settings));
    }
    put_i64(&mut map, "expire", outbound.expire);
    put_str(&mut map, "comment", &outbound.comment);
    Value::Object(map)
}

fn list_inbounds_response_json(response: &ListInboundsResponse) -> Value {
    let mut map = Map::new();
    put_vec(
        &mut map,
        "inbounds",
        response
            .inbounds
            .iter()
            .map(inbound_handler_json)
            .collect::<Vec<_>>(),
    );
    Value::Object(map)
}

fn list_outbounds_response_json(response: &ListOutboundsResponse) -> Value {
    let mut map = Map::new();
    put_vec(
        &mut map,
        "outbounds",
        response
            .outbounds
            .iter()
            .map(outbound_handler_json)
            .collect::<Vec<_>>(),
    );
    Value::Object(map)
}

/// Port of Go's `loadArg`: stdin:, local files and HTTP(S) URLs.
async fn load_arg(arg: &str) -> std::result::Result<Vec<u8>, String> {
    if arg.starts_with("http://") || arg.starts_with("https://") {
        return fetch_http_content(arg).await;
    }
    if arg == "stdin:" {
        let mut bytes = Vec::new();
        std::io::stdin()
            .read_to_end(&mut bytes)
            .map_err(|error| error.to_string())?;
        return Ok(bytes);
    }
    std::fs::read(arg).map_err(|error| format!("open {arg}: {}", io_error_text(&error)))
}

/// Port of Go's `fetchHTTPContent`: GET a config/user snippet over HTTP(S).
async fn fetch_http_content(target: &str) -> std::result::Result<Vec<u8>, String> {
    let parsed = reqwest::Url::parse(target).map_err(|error| error.to_string())?;
    let scheme = parsed.scheme().to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err(format!("invalid scheme: {}", parsed.scheme()));
    }
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()
        .map_err(|error| error.to_string())?;
    let response = client
        .get(parsed)
        .send()
        .await
        .map_err(|_| format!("failed to dial to {target}"))?;
    let status = response.status().as_u16();
    if status != 200 {
        return Err(format!("unexpected HTTP status code: {status}"));
    }
    response
        .bytes()
        .await
        .map(|bytes| bytes.to_vec())
        .map_err(|_| "failed to read HTTP response".to_owned())
}

fn decode_json(bytes: &[u8]) -> std::result::Result<Value, String> {
    let text = String::from_utf8(bytes.to_vec()).map_err(|error| error.to_string())?;
    let clean = xray_config::strip_jsonc(&text);
    serde_json::from_str(&clean).map_err(|error| error.to_string())
}

fn extract_tags(value: &Value, section: &str) -> Vec<String> {
    value
        .get(section)
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .map(|item| {
                    item.get("tag")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned()
                })
                .collect()
        })
        .unwrap_or_default()
}

fn normalize_settings(settings: &mut Value) {
    if settings.is_null() {
        *settings = Value::Object(Map::new());
    }
}

fn section_values(value: &Value, section: &str) -> Vec<Value> {
    value
        .get(section)
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
}

fn sniffing_to_proto(sniffing: &xray_config::SniffingConfig) -> SniffingConfig {
    SniffingConfig {
        enabled: sniffing.Enabled,
        destination_override: sniffing.DestOverride.clone(),
        domains_excluded: Vec::new(),
        metadata_only: sniffing.MetadataOnly,
        route_only: sniffing.RouteOnly,
        ips_excluded: Vec::new(),
    }
}

fn cipher_to_proto(name: &str) -> Result<i32> {
    match name.to_ascii_lowercase().as_str() {
        "aes-128-gcm" | "aead_aes_128_gcm" => Ok(5),
        "aes-256-gcm" | "aead_aes_256_gcm" => Ok(6),
        "chacha20-poly1305" | "aead_chacha20_poly1305" | "chacha20-ietf-poly1305" => Ok(7),
        "xchacha20-poly1305" | "aead_xchacha20_poly1305" | "xchacha20-ietf-poly1305" => Ok(8),
        "none" | "plain" => Ok(0),
        _ => bail!("unsupported Shadowsocks cipher"),
    }
}

fn security_to_proto(name: &str) -> i32 {
    match name.to_ascii_lowercase().as_str() {
        "aes-128-gcm" => 3,
        "chacha20-poly1305" => 4,
        _ => 2,
    }
}

fn inbound_users(inbound: &InboundDetourConfig) -> Result<Option<Vec<User>>> {
    Ok(Some(match inbound.Protocol.to_ascii_lowercase().as_str() {
        "vless" => {
            let config: VLessInboundConfig = inbound.settings_as()?;
            config
                .Users
                .iter()
                .map(|user| {
                    let account = VlessAccountProto {
                        id: user.Id.clone(),
                        flow: if user.Flow.is_empty() {
                            config.Flow.clone()
                        } else {
                            user.Flow.clone()
                        },
                        encryption: user.Encryption.clone(),
                        reverse: user.Reverse.as_ref().map(|reverse| VlessReverseProto {
                            tag: reverse.Tag.clone(),
                            sniffing: reverse.Sniffing.as_ref().map(sniffing_to_proto),
                        }),
                        testpre: user.Testpre,
                        testseed: user.Testseed.clone(),
                        ..Default::default()
                    };
                    User {
                        level: user.Level,
                        email: user.Email.clone(),
                        account: Some(TypedMessage::pack("xray.proxy.vless.Account", &account)),
                    }
                })
                .collect()
        }
        "vmess" => {
            let config: VMessInboundConfig = inbound.settings_as()?;
            config
                .Users
                .iter()
                .map(|user| {
                    let account = VmessAccountProto {
                        id: user.ID.clone(),
                        security_settings: Some(SecurityConfigProto {
                            r#type: security_to_proto(&user.Security),
                        }),
                        tests_enabled: user.Experiments.clone(),
                    };
                    User {
                        level: user.Level,
                        email: user.Email.clone(),
                        account: Some(TypedMessage::pack("xray.proxy.vmess.Account", &account)),
                    }
                })
                .collect()
        }
        "trojan" => {
            let config: TrojanServerConfig = inbound.settings_as()?;
            config
                .Users
                .iter()
                .map(|user| {
                    let account = TrojanAccountProto {
                        password: user.Password.clone(),
                    };
                    User {
                        level: user.Level,
                        email: user.Email.clone(),
                        account: Some(TypedMessage::pack("xray.proxy.trojan.Account", &account)),
                    }
                })
                .collect()
        }
        "shadowsocks" | "shadowsocks-2022" | "shadowsocks_2022" => {
            let config: ShadowsocksServerConfig = inbound.settings_as()?;
            let method = config.account.Cipher.to_ascii_lowercase();
            if method.starts_with("2022-") {
                let mut users = Vec::new();
                for user in config.Users.as_deref().unwrap_or_default() {
                    let key = if user.account.Password.is_empty() {
                        config.account.Password.clone()
                    } else {
                        user.account.Password.clone()
                    };
                    let account = Shadowsocks2022AccountProto { key };
                    users.push(User {
                        level: user.account.Level,
                        email: user.account.Email.clone(),
                        account: Some(TypedMessage::pack(
                            "xray.proxy.shadowsocks_2022.Account",
                            &account,
                        )),
                    });
                }
                users
            } else {
                let mut users = Vec::new();
                for user in config.Users.as_deref().unwrap_or_default() {
                    let cipher = if user.account.Cipher.is_empty() {
                        config.account.Cipher.as_str()
                    } else {
                        user.account.Cipher.as_str()
                    };
                    let password = if user.account.Password.is_empty() {
                        config.account.Password.clone()
                    } else {
                        user.account.Password.clone()
                    };
                    let account = ShadowsocksAccountProto {
                        password,
                        cipher_type: cipher_to_proto(cipher)?,
                        iv_check: false,
                    };
                    users.push(User {
                        level: user.account.Level,
                        email: user.account.Email.clone(),
                        account: Some(TypedMessage::pack(
                            "xray.proxy.shadowsocks.Account",
                            &account,
                        )),
                    });
                }
                if users.is_empty() {
                    let account = ShadowsocksAccountProto {
                        password: config.account.Password.clone(),
                        cipher_type: cipher_to_proto(&config.account.Cipher)?,
                        iv_check: false,
                    };
                    users.push(User {
                        level: config.account.Level,
                        email: config.account.Email.clone(),
                        account: Some(TypedMessage::pack(
                            "xray.proxy.shadowsocks.Account",
                            &account,
                        )),
                    });
                }
                users
            }
        }
        _ => return Ok(None),
    }))
}

fn online_ip_list_response_json(response: &GetStatsOnlineIpListResponse) -> Value {
    let mut map = Map::new();
    put_str(&mut map, "name", &response.name);
    if !response.ips.is_empty() {
        let mut ips = Map::new();
        for (key, value) in &response.ips {
            ips.insert(key.clone(), json!(*value));
        }
        map.insert("ips".into(), Value::Object(ips));
    }
    Value::Object(map)
}

fn get_all_online_users_response_json(response: &GetAllOnlineUsersResponse) -> Value {
    let mut map = Map::new();
    put_vec(
        &mut map,
        "users",
        response
            .users
            .iter()
            .cloned()
            .map(Value::String)
            .collect::<Vec<_>>(),
    );
    Value::Object(map)
}

fn online_ip_entry_json(entry: &OnlineIpEntry) -> Value {
    let mut map = Map::new();
    put_str(&mut map, "ip", &entry.ip);
    put_i64(&mut map, "lastSeen", entry.last_seen);
    Value::Object(map)
}

fn traffic_user_stat_json(stat: &TrafficUserStat) -> Value {
    let mut map = Map::new();
    put_i64(&mut map, "uplink", stat.uplink);
    put_i64(&mut map, "downlink", stat.downlink);
    Value::Object(map)
}

fn user_stat_json(stat: &UserStat) -> Value {
    let mut map = Map::new();
    put_str(&mut map, "email", &stat.email);
    put_vec(
        &mut map,
        "ips",
        stat.ips
            .iter()
            .map(online_ip_entry_json)
            .collect::<Vec<_>>(),
    );
    if let Some(traffic) = &stat.traffic {
        map.insert("traffic".into(), traffic_user_stat_json(traffic));
    }
    Value::Object(map)
}

fn users_stats_response_json(response: &GetUsersStatsResponse) -> Value {
    let mut map = Map::new();
    put_vec(
        &mut map,
        "users",
        response
            .users
            .iter()
            .map(user_stat_json)
            .collect::<Vec<_>>(),
    );
    Value::Object(map)
}

fn list_rule_response_json(response: &ListRuleResponse) -> Value {
    let mut map = Map::new();
    put_vec(
        &mut map,
        "rules",
        response
            .rules
            .iter()
            .map(|item| {
                let mut entry = Map::new();
                put_str(&mut entry, "tag", &item.tag);
                put_str(&mut entry, "ruleTag", &item.rule_tag);
                Value::Object(entry)
            })
            .collect::<Vec<_>>(),
    );
    Value::Object(map)
}

fn balancer_msg_json(balancer: &BalancerMsg) -> Value {
    let mut map = Map::new();
    if let Some(override_info) = &balancer.r#override {
        let mut entry = Map::new();
        put_str(&mut entry, "target", &override_info.target);
        map.insert("override".into(), Value::Object(entry));
    }
    if let Some(target) = &balancer.principle_target {
        let mut entry = Map::new();
        put_vec(
            &mut entry,
            "tag",
            target
                .tag
                .iter()
                .cloned()
                .map(Value::String)
                .collect::<Vec<_>>(),
        );
        map.insert("principleTarget".into(), Value::Object(entry));
    }
    Value::Object(map)
}

fn get_balancer_info_response_json(response: &GetBalancerInfoResponse) -> Value {
    let mut map = Map::new();
    if let Some(balancer) = &response.balancer {
        map.insert("balancer".into(), balancer_msg_json(balancer));
    }
    Value::Object(map)
}

fn write_row(out: &mut String, indent: usize, index: usize, values: &[&str]) {
    if index == 0 {
        out.push_str(&" ".repeat(indent + 4));
    } else {
        out.push_str(&format!("{}{:<4}", " ".repeat(indent), index));
    }
    for value in values {
        out.push_str(&format!("{value:<14}"));
    }
    out.push('\n');
}

fn show_balancer_info(balancer: Option<&BalancerMsg>) {
    let Some(balancer) = balancer else {
        return;
    };
    let mut out = String::new();
    if let Some(override_info) = &balancer.r#override {
        out.push_str("  - Selecting Override:\n");
        write_row(&mut out, 4, 1, &[override_info.target.as_str()]);
    }
    out.push_str("  - Selects:\n");
    if let Some(target) = &balancer.principle_target {
        for (index, tag) in target.tag.iter().enumerate() {
            write_row(&mut out, 4, index + 1, &[tag.as_str()]);
        }
    }
    print!("{out}");
}

fn health_ping_json(result: &HealthPingMeasurementResult) -> Value {
    let mut map = Map::new();
    put_i64(&mut map, "all", result.all);
    put_i64(&mut map, "fail", result.fail);
    put_i64(&mut map, "deviation", result.deviation);
    put_i64(&mut map, "average", result.average);
    put_i64(&mut map, "max", result.max);
    put_i64(&mut map, "min", result.min);
    Value::Object(map)
}

fn outbound_status_json(status: &OutboundStatus) -> Value {
    let mut map = Map::new();
    put_bool(&mut map, "alive", status.alive);
    put_i64(&mut map, "delay", status.delay);
    put_str(&mut map, "lastErrorReason", &status.last_error_reason);
    put_str(&mut map, "outboundTag", &status.outbound_tag);
    put_i64(&mut map, "lastSeenTime", status.last_seen_time);
    put_i64(&mut map, "lastTryTime", status.last_try_time);
    if let Some(health_ping) = &status.health_ping {
        map.insert("healthPing".into(), health_ping_json(health_ping));
    }
    Value::Object(map)
}

fn get_outbound_status_response_json(response: &GetOutboundStatusResponse) -> Value {
    let mut map = Map::new();
    if let Some(status) = &response.status {
        let mut result = Map::new();
        put_vec(
            &mut result,
            "status",
            status
                .status
                .iter()
                .map(outbound_status_json)
                .collect::<Vec<_>>(),
        );
        map.insert("status".into(), Value::Object(result));
    }
    Value::Object(map)
}

fn fatal_rpc(prefix: &str, error: anyhow::Error) -> anyhow::Error {
    rpc_failure(prefix, error)
}

async fn collect_tags(
    positionals: &[String],
    section: &str,
    print_stdin: bool,
) -> Result<Vec<String>> {
    let mut args = positionals.to_vec();
    if args.is_empty() {
        if print_stdin {
            println!("reading from stdin:");
        }
        args.push("stdin:".into());
    }
    let mut tags = Vec::new();
    for arg in args {
        match load_arg(&arg).await {
            Ok(bytes) => {
                let value = decode_json(&bytes)
                    .map_err(|error| CliExit::fatal(format!("failed to decode {arg}: {error}")))?;
                tags.extend(extract_tags(&value, section));
            }
            Err(_) => tags.push(arg),
        }
    }
    Ok(tags)
}

async fn load_section_values(args: &[String], section: &str) -> Result<Vec<Value>> {
    let mut values = Vec::new();
    for arg in args {
        let bytes = load_arg(arg)
            .await
            .map_err(|error| CliExit::fatal(format!("failed to load {arg}: {error}")))?;
        let value = decode_json(&bytes)
            .map_err(|error| CliExit::fatal(format!("failed to decode {arg}: {error}")))?;
        values.extend(section_values(&value, section));
    }
    Ok(values)
}

pub async fn cmd_api(args: &[String]) -> Result<()> {
    let Some((sub, rest)) = args.split_first() else {
        return Err(CliExit::usage(crate::group_usage_text("api")));
    };
    match sub.as_str() {
        "help" => crate::group_help("api", rest),
        "restartlogger" => api_restart_logger(rest).await,
        "stats" => api_stats(rest).await,
        "statsquery" => api_stats_query(rest).await,
        "statssys" => api_stats_sys(rest).await,
        "bi" => api_balancer_info(rest).await,
        "bo" => api_balancer_override(rest).await,
        "adi" => api_add_inbounds(rest).await,
        "ado" => api_add_outbounds(rest).await,
        "rmi" => api_remove_inbounds(rest).await,
        "rmo" => api_remove_outbounds(rest).await,
        "lsi" => api_list_inbounds(rest).await,
        "lso" => api_list_outbounds(rest).await,
        "adu" => api_add_users(rest).await,
        "rmu" => api_remove_users(rest).await,
        "inbounduser" => api_inbound_user(rest).await,
        "inboundusercount" => api_inbound_user_count(rest).await,
        "adrules" => api_add_rules(rest).await,
        "rmrules" => api_remove_rules(rest).await,
        "lsrules" => api_list_rules(rest).await,
        "sib" => api_source_ip_block(rest).await,
        "statsonline" => api_stats_online(rest).await,
        "statsonlineiplist" => api_stats_online_ip_list(rest).await,
        "statsgetallonlineusers" => api_get_all_online_users(rest).await,
        "obs" => api_observatory(rest).await,
        other => Err(unknown_command(&format!("api {other}"), " api")),
    }
}

async fn api_restart_logger(args: &[String]) -> Result<()> {
    let usage = format!("{EXEC_NAME} api restartlogger [--server=127.0.0.1:8080]");
    let options = parse_api_args(args, &usage, "api restartlogger", &[], &[])?;
    let channel = connect(&options.server, options.timeout).await?;
    let _: RestartLoggerResponse = unary(
        &channel,
        "/xray.app.log.command.LoggerService/RestartLogger",
        RestartLoggerRequest {},
        options.timeout,
    )
    .await
    .map_err(|error| fatal_rpc("failed to restart logger", error))?;
    print_json(&json!({}))
}

async fn api_stats(args: &[String]) -> Result<()> {
    let usage = format!("{EXEC_NAME} api stats [--server=127.0.0.1:8080] [-name '']");
    let options = parse_api_args(args, &usage, "api stats", &["name"], &["reset"])?;
    let channel = connect(&options.server, options.timeout).await?;
    let request = GetStatsRequest {
        name: options.value("name").unwrap_or_default().to_owned(),
        reset: options.flag("reset"),
    };
    let response: GetStatsResponse = unary(
        &channel,
        "/xray.app.stats.command.StatsService/GetStats",
        request,
        options.timeout,
    )
    .await
    .map_err(|error| fatal_rpc("failed to get stats", error))?;
    print_json(&get_stats_response_json(&response))
}

async fn api_stats_online(args: &[String]) -> Result<()> {
    let usage = format!("{EXEC_NAME} api statsonline [--server=127.0.0.1:8080] [-email '']");
    let options = parse_api_args(args, &usage, "api statsonline", &["email"], &[])?;
    let email = options.value("email").unwrap_or_default();
    let request = GetStatsRequest {
        name: format!("user>>>{email}>>>online"),
        reset: false,
    };
    let channel = connect(&options.server, options.timeout).await?;
    let response: GetStatsResponse = unary(
        &channel,
        "/xray.app.stats.command.StatsService/GetStatsOnline",
        request,
        options.timeout,
    )
    .await
    .map_err(|error| fatal_rpc("failed to get stats", error))?;
    print_json(&get_stats_response_json(&response))
}

async fn api_stats_online_ip_list(args: &[String]) -> Result<()> {
    let usage = format!(
        "{EXEC_NAME} api statsonlineiplist [--server=127.0.0.1:8080] [-email '' | -all [-include-traffic] [-reset]]"
    );
    let options = parse_api_args(
        args,
        &usage,
        "api statsonlineiplist",
        &["email"],
        &["all", "include-traffic", "reset"],
    )?;
    let email = options.value("email").unwrap_or_default().to_owned();
    let all = options.flag("all");
    if all && !email.is_empty() {
        return Err(CliExit::fatal("-all and -email are mutually exclusive"));
    }
    if !all && email.is_empty() {
        return Err(CliExit::fatal("either -all or -email must be specified"));
    }
    let channel = connect(&options.server, options.timeout).await?;
    if all {
        let request = GetUsersStatsRequest {
            include_traffic: options.flag("include-traffic"),
            reset: options.flag("reset"),
        };
        let response: GetUsersStatsResponse = unary(
            &channel,
            "/xray.app.stats.command.StatsService/GetUsersStats",
            request,
            options.timeout,
        )
        .await
        .map_err(|error| fatal_rpc("failed to get stats", error))?;
        return print_json(&users_stats_response_json(&response));
    }
    let request = GetStatsRequest {
        name: format!("user>>>{email}>>>online"),
        reset: false,
    };
    let response: GetStatsOnlineIpListResponse = unary(
        &channel,
        "/xray.app.stats.command.StatsService/GetStatsOnlineIpList",
        request,
        options.timeout,
    )
    .await
    .map_err(|error| fatal_rpc("failed to get stats", error))?;
    print_json(&online_ip_list_response_json(&response))
}

async fn api_get_all_online_users(args: &[String]) -> Result<()> {
    let usage = format!("{EXEC_NAME} api statsgetallonlineusers [--server=127.0.0.1:8080]");
    let options = parse_api_args(args, &usage, "api statsgetallonlineusers", &[], &[])?;
    let channel = connect(&options.server, options.timeout).await?;
    let response: GetAllOnlineUsersResponse = unary(
        &channel,
        "/xray.app.stats.command.StatsService/GetAllOnlineUsers",
        GetAllOnlineUsersRequest {},
        options.timeout,
    )
    .await
    .map_err(|error| fatal_rpc("failed to get stats", error))?;
    print_json(&get_all_online_users_response_json(&response))
}

async fn api_stats_query(args: &[String]) -> Result<()> {
    let usage = format!("{EXEC_NAME} api statsquery [--server=127.0.0.1:8080] [-pattern '']");
    let options = parse_api_args(args, &usage, "api statsquery", &["pattern"], &["reset"])?;
    let channel = connect(&options.server, options.timeout).await?;
    let request = QueryStatsRequest {
        pattern: options.value("pattern").unwrap_or_default().to_owned(),
        reset: options.flag("reset"),
    };
    let response: QueryStatsResponse = unary(
        &channel,
        "/xray.app.stats.command.StatsService/QueryStats",
        request,
        options.timeout,
    )
    .await
    .map_err(|error| fatal_rpc("failed to query stats", error))?;
    print_json(&query_stats_response_json(&response))
}

async fn api_stats_sys(args: &[String]) -> Result<()> {
    let usage = format!("{EXEC_NAME} api statssys [--server=127.0.0.1:8080]");
    let options = parse_api_args(args, &usage, "api statssys", &[], &[])?;
    let channel = connect(&options.server, options.timeout).await?;
    let response: SysStatsResponse = unary(
        &channel,
        "/xray.app.stats.command.StatsService/GetSysStats",
        SysStatsRequest {},
        options.timeout,
    )
    .await
    .map_err(|error| fatal_rpc("failed to get sys stats", error))?;
    print_json(&sys_stats_response_json(&response))
}

async fn api_list_inbounds(args: &[String]) -> Result<()> {
    let usage = format!("{EXEC_NAME} api lsi [--server=127.0.0.1:8080] [--isOnlyTags=true]");
    let options = parse_api_args(args, &usage, "api lsi", &["isOnlyTags"], &[])?;
    let channel = connect(&options.server, options.timeout).await?;
    let is_only_tags = options.value("isOnlyTags") == Some("true");
    let response: ListInboundsResponse = unary(
        &channel,
        "/xray.app.proxyman.command.HandlerService/ListInbounds",
        ListInboundsRequest { is_only_tags },
        options.timeout,
    )
    .await
    .map_err(|error| fatal_rpc("failed to list inbounds", error))?;
    print_json(&list_inbounds_response_json(&response))
}

async fn api_list_outbounds(args: &[String]) -> Result<()> {
    let usage = format!("{EXEC_NAME} api lso [--server=127.0.0.1:8080]");
    let options = parse_api_args(args, &usage, "api lso", &[], &[])?;
    let channel = connect(&options.server, options.timeout).await?;
    let response: ListOutboundsResponse = unary(
        &channel,
        "/xray.app.proxyman.command.HandlerService/ListOutbounds",
        ListOutboundsRequest {},
        options.timeout,
    )
    .await
    .map_err(|error| fatal_rpc("failed to list outbounds", error))?;
    print_json(&list_outbounds_response_json(&response))
}

async fn api_remove_inbounds(args: &[String]) -> Result<()> {
    let usage = format!(
        "{EXEC_NAME} api rmi [--server=127.0.0.1:8080] <json_file|tag> [json_file] [tag]..."
    );
    let options = parse_api_args(args, &usage, "api rmi", &[], &[])?;
    let tags = collect_tags(&options.positionals, "inbounds", true).await?;
    if tags.is_empty() {
        return Err(CliExit::fatal("no inbound to remove"));
    }
    println!("removing inbounds: [{}]", tags.join(" "));
    let channel = connect(&options.server, options.timeout).await?;
    for tag in tags {
        println!("removing: {tag}");
        let _: RemoveInboundResponse = unary(
            &channel,
            "/xray.app.proxyman.command.HandlerService/RemoveInbound",
            RemoveInboundRequest { tag },
            options.timeout,
        )
        .await
        .map_err(|error| fatal_rpc("failed to remove inbound", error))?;
        print_json(&json!({}))?;
    }
    Ok(())
}

async fn api_remove_outbounds(args: &[String]) -> Result<()> {
    let usage = format!(
        "{EXEC_NAME} api rmo [--server=127.0.0.1:8080] <json_file|tag> [json_file] [tag]..."
    );
    let options = parse_api_args(args, &usage, "api rmo", &[], &[])?;
    let tags = collect_tags(&options.positionals, "outbounds", true).await?;
    if tags.is_empty() {
        return Err(CliExit::fatal("no outbound to remove"));
    }
    let channel = connect(&options.server, options.timeout).await?;
    for tag in tags {
        println!("removing: {tag}");
        let _: RemoveOutboundResponse = unary(
            &channel,
            "/xray.app.proxyman.command.HandlerService/RemoveOutbound",
            RemoveOutboundRequest { tag },
            options.timeout,
        )
        .await
        .map_err(|error| fatal_rpc("failed to remove outbound", error))?;
        print_json(&json!({}))?;
    }
    Ok(())
}

async fn api_add_inbounds(args: &[String]) -> Result<()> {
    let usage = format!("{EXEC_NAME} api adi [--server=127.0.0.1:8080] <c1.json> [c2.json]...");
    let options = parse_api_args(args, &usage, "api adi", &[], &[])?;
    let mut unnamed = options.positionals.clone();
    if unnamed.is_empty() {
        println!("reading from stdin:");
        unnamed.push("stdin:".into());
    }
    let raws = load_section_values(&unnamed, "inbounds").await?;
    if raws.is_empty() {
        return Err(CliExit::fatal("no valid inbound found"));
    }
    let channel = connect(&options.server, options.timeout).await?;
    for raw in raws {
        let tag = raw
            .get("tag")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        println!("adding: {tag}");
        let mut inbound: InboundDetourConfig = serde_json::from_value(raw)
            .map_err(|error| CliExit::fatal(format!("failed to build conf: {error}")))?;
        normalize_settings(&mut inbound.Settings);
        inbound
            .validate()
            .map_err(|error| CliExit::fatal(format!("failed to build conf: {error}")))?;
        let handler = EncodeInboundConfig(&inbound)
            .map_err(|error| CliExit::fatal(format!("failed to build conf: {error}")))?;
        let _: AddInboundResponse = unary(
            &channel,
            "/xray.app.proxyman.command.HandlerService/AddInbound",
            AddInboundRequest {
                inbound: Some(handler),
            },
            options.timeout,
        )
        .await
        .map_err(|error| fatal_rpc("failed to add inbound", error))?;
        print_json(&json!({}))?;
    }
    Ok(())
}

async fn api_add_outbounds(args: &[String]) -> Result<()> {
    let usage = format!("{EXEC_NAME} api ado [--server=127.0.0.1:8080] <c1.json> [c2.json]...");
    let options = parse_api_args(args, &usage, "api ado", &[], &[])?;
    let mut unnamed = options.positionals.clone();
    if unnamed.is_empty() {
        println!("Reading from STDIN");
        unnamed.push("stdin:".into());
    }
    let raws = load_section_values(&unnamed, "outbounds").await?;
    if raws.is_empty() {
        return Err(CliExit::fatal("no valid outbound found"));
    }
    let channel = connect(&options.server, options.timeout).await?;
    for raw in raws {
        let tag = raw
            .get("tag")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        println!("adding: {tag}");
        let mut outbound: OutboundDetourConfig = serde_json::from_value(raw)
            .map_err(|error| CliExit::fatal(format!("failed to build conf: {error}")))?;
        normalize_settings(&mut outbound.Settings);
        outbound
            .validate()
            .map_err(|error| CliExit::fatal(format!("failed to build conf: {error}")))?;
        let handler = EncodeOutboundConfig(&outbound)
            .map_err(|error| CliExit::fatal(format!("failed to build conf: {error}")))?;
        let _: AddOutboundResponse = unary(
            &channel,
            "/xray.app.proxyman.command.HandlerService/AddOutbound",
            AddOutboundRequest {
                outbound: Some(handler),
            },
            options.timeout,
        )
        .await
        .map_err(|error| fatal_rpc("failed to add outbound", error))?;
        print_json(&json!({}))?;
    }
    Ok(())
}

async fn api_inbound_user(args: &[String]) -> Result<()> {
    let usage =
        format!("{EXEC_NAME} api inbounduser [--server=127.0.0.1:8080] -tag=tag [-email=email]");
    let options = parse_api_args(args, &usage, "api inbounduser", &["tag", "email"], &[])?;
    let channel = connect(&options.server, options.timeout).await?;
    let request = GetInboundUserRequest {
        tag: options.value("tag").unwrap_or_default().to_owned(),
        email: options.value("email").unwrap_or_default().to_owned(),
    };
    let response: GetInboundUserResponse = unary(
        &channel,
        "/xray.app.proxyman.command.HandlerService/GetInboundUsers",
        request,
        options.timeout,
    )
    .await
    .map_err(|error| fatal_rpc("failed to get inbound user", error))?;
    let mut map = Map::new();
    put_vec(
        &mut map,
        "users",
        response.users.iter().map(user_json).collect::<Vec<_>>(),
    );
    print_json(&Value::Object(map))
}

async fn api_inbound_user_count(args: &[String]) -> Result<()> {
    let usage = format!("{EXEC_NAME} api inboundusercount [--server=127.0.0.1:8080] -tag=tag");
    let options = parse_api_args(args, &usage, "api inboundusercount", &["tag"], &[])?;
    let channel = connect(&options.server, options.timeout).await?;
    let request = GetInboundUserRequest {
        tag: options.value("tag").unwrap_or_default().to_owned(),
        email: String::new(),
    };
    let response: GetInboundUsersCountResponse = unary(
        &channel,
        "/xray.app.proxyman.command.HandlerService/GetInboundUsersCount",
        request,
        options.timeout,
    )
    .await
    .map_err(|error| fatal_rpc("failed to get inbound user count", error))?;
    let mut map = Map::new();
    put_i64(&mut map, "count", response.count);
    print_json(&Value::Object(map))
}

async fn api_add_users(args: &[String]) -> Result<()> {
    let usage = format!("{EXEC_NAME} api adu [--server=127.0.0.1:8080] <c1.json> [c2.json]...");
    let options = parse_api_args(args, &usage, "api adu", &[], &[])?;
    let raws = load_section_values(&options.positionals, "inbounds").await?;
    let channel = connect(&options.server, options.timeout).await?;
    let mut success = 0usize;
    for raw in raws {
        let tag = raw
            .get("tag")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        if tag.is_empty() {
            continue;
        }
        println!("processing inbound: {tag}");
        let mut inbound: InboundDetourConfig = match serde_json::from_value(raw) {
            Ok(inbound) => inbound,
            Err(error) => {
                println!("failed to build config: {error}");
                continue;
            }
        };
        normalize_settings(&mut inbound.Settings);
        if let Err(error) = inbound.validate() {
            println!("failed to build config: {error}");
            continue;
        }
        let users = match inbound_users(&inbound) {
            Ok(Some(users)) => users,
            Ok(None) => {
                println!("unsupported inbound type");
                continue;
            }
            Err(error) => {
                println!("failed to build config: {error}");
                continue;
            }
        };
        for user in users {
            if user.email.is_empty() {
                continue;
            }
            println!("add user: {}", user.email);
            let operation = AddUserOperation { user: Some(user) };
            let request = AlterInboundRequest {
                tag: tag.clone(),
                operation: Some(TypedMessage::pack(
                    "xray.app.proxyman.command.AddUserOperation",
                    &operation,
                )),
            };
            match unary::<_, AlterInboundResponse>(
                &channel,
                "/xray.app.proxyman.command.HandlerService/AlterInbound",
                request,
                options.timeout,
            )
            .await
            {
                Ok(_) => {
                    println!("result: ok");
                    success += 1;
                }
                Err(error) => println!("{error:#}"),
            }
        }
    }
    println!("Added {success} user(s) in total.");
    Ok(())
}

async fn api_remove_users(args: &[String]) -> Result<()> {
    let usage =
        format!("{EXEC_NAME} api rmu [--server=127.0.0.1:8080] -tag=tag <email1> [email2]...");
    let options = parse_api_args(args, &usage, "api rmu", &["tag"], &[])?;
    let tag = options.value("tag").unwrap_or_default().to_owned();
    if tag.is_empty() {
        return Err(CliExit::fatal("inbound tag not specified"));
    }
    let channel = connect(&options.server, options.timeout).await?;
    let mut success = 0usize;
    for email in options.positionals {
        println!("remove user: {email}");
        let operation = RemoveUserOperation { email };
        let request = AlterInboundRequest {
            tag: tag.clone(),
            operation: Some(TypedMessage::pack(
                "xray.app.proxyman.command.RemoveUserOperation",
                &operation,
            )),
        };
        match unary::<_, AlterInboundResponse>(
            &channel,
            "/xray.app.proxyman.command.HandlerService/AlterInbound",
            request,
            options.timeout,
        )
        .await
        {
            Ok(_) => success += 1,
            Err(error) => println!("{error:#}"),
        }
    }
    println!("Removed {success} user(s) in total.");
    Ok(())
}

async fn api_add_rules(args: &[String]) -> Result<()> {
    let usage = format!("{EXEC_NAME} api adrules [--server=127.0.0.1:8080] <c1.json> [c2.json]...");
    let options = parse_api_args(args, &usage, "api adrules", &[], &["append"])?;
    let mut unnamed = options.positionals.clone();
    if unnamed.is_empty() {
        println!("reading from stdin:");
        unnamed.push("stdin:".into());
    }
    let mut routings = Vec::new();
    for arg in unnamed {
        let bytes = load_arg(&arg)
            .await
            .map_err(|error| CliExit::fatal(format!("failed to load {arg}: {error}")))?;
        let value = decode_json(&bytes)
            .map_err(|error| CliExit::fatal(format!("failed to decode {arg}: {error}")))?;
        let routing_value = match value.get("routing") {
            None | Some(Value::Null) => {
                return Err(CliExit::fatal(
                    "failed to add routing rule: config did not have \"routing\" field",
                ));
            }
            Some(Value::Object(_)) => value.get("routing").cloned().unwrap_or(Value::Null),
            Some(_) => {
                return Err(CliExit::fatal(format!(
                    "failed to decode {arg}: invalid routing field"
                )));
            }
        };
        let routing: RouterConfig = serde_json::from_value(routing_value)
            .map_err(|error| CliExit::fatal(format!("failed to decode {arg}: {error}")))?;
        routings.push(routing);
    }
    if routings.is_empty() {
        return Err(CliExit::fatal("no valid rule found in config"));
    }
    let channel = connect(&options.server, options.timeout).await?;
    let mut should_append = options.flag("append");
    for routing in routings {
        let typed = EncodeRouterConfig(&routing)
            .map_err(|error| CliExit::fatal(format!("failed to build conf: {error}")))?;
        let request = AddRuleRequest {
            config: Some(typed),
            should_append,
        };
        let _: AddRuleResponse = unary(
            &channel,
            "/xray.app.router.command.RoutingService/AddRule",
            request,
            options.timeout,
        )
        .await
        .map_err(|error| fatal_rpc("failed to perform AddRule", error))?;
        should_append = true;
        print_json(&json!({}))?;
    }
    Ok(())
}

async fn api_remove_rules(args: &[String]) -> Result<()> {
    let usage = format!("{EXEC_NAME} api rmrules [--server=127.0.0.1:8080] [ruleTag]...");
    let options = parse_api_args(args, &usage, "api rmrules", &[], &[])?;
    let mut rule_tags = options.positionals.clone();
    if rule_tags.is_empty() {
        println!("reading from stdin:");
        rule_tags.push("stdin:".into());
    }
    let channel = connect(&options.server, options.timeout).await?;
    for tag in rule_tags {
        let _: RemoveRuleResponse = unary(
            &channel,
            "/xray.app.router.command.RoutingService/RemoveRule",
            RemoveRuleRequest { rule_tag: tag },
            options.timeout,
        )
        .await
        .map_err(|error| fatal_rpc("failed to perform RemoveRule", error))?;
        print_json(&json!({}))?;
    }
    Ok(())
}

async fn api_list_rules(args: &[String]) -> Result<()> {
    let usage = format!("{EXEC_NAME} api lsrules [--server=127.0.0.1:8080]");
    let options = parse_api_args(args, &usage, "api lsrules", &[], &[])?;
    let channel = connect(&options.server, options.timeout).await?;
    let response: ListRuleResponse = unary(
        &channel,
        "/xray.app.router.command.RoutingService/ListRule",
        ListRuleRequest {},
        options.timeout,
    )
    .await
    .map_err(|error| fatal_rpc("failed to list rules", error))?;
    print_json(&list_rule_response_json(&response))
}

async fn api_source_ip_block(args: &[String]) -> Result<()> {
    let usage = format!(
        "{EXEC_NAME} api sib [--server=127.0.0.1:8080] -outbound=blocked -inbound=socks 1.2.3.4"
    );
    let options = parse_api_args(
        args,
        &usage,
        "api sib",
        &["inbound", "outbound", "ruletag"],
        &["reset"],
    )?;
    let inbound = options.value("inbound").unwrap_or_default().to_owned();
    let outbound = options.value("outbound").unwrap_or_default().to_owned();
    let ruletag = options
        .value("ruletag")
        .unwrap_or("sourceIpBlock")
        .to_owned();
    let reset = options.flag("reset");
    let mut unnamed = options.positionals.clone();
    if unnamed.is_empty() {
        println!("reading from stdin:");
        unnamed.push("stdin:".into());
    }
    let channel = connect(&options.server, options.timeout).await?;
    let inbound_tags: Vec<String> = if inbound.is_empty() {
        Vec::new()
    } else {
        vec![inbound]
    };
    let rule = json!({
        "ruleTag": ruletag,
        "inboundTag": inbound_tags,
        "outboundTag": outbound,
        "source": unnamed,
    });
    let routing: RouterConfig = serde_json::from_value(json!({ "rules": [rule] }))
        .map_err(|error| CliExit::fatal(format!("failed to decode : {error}")))?;
    let typed = EncodeRouterConfig(&routing)
        .map_err(|error| CliExit::fatal(format!("failed to build conf: {error}")))?;
    if reset {
        let _: RemoveRuleResponse = unary(
            &channel,
            "/xray.app.router.command.RoutingService/RemoveRule",
            RemoveRuleRequest {
                rule_tag: ruletag.clone(),
            },
            options.timeout,
        )
        .await
        .map_err(|error| fatal_rpc("failed to perform RemoveRule", error))?;
        print_json(&json!({}))?;
    }
    let _: AddRuleResponse = unary(
        &channel,
        "/xray.app.router.command.RoutingService/AddRule",
        AddRuleRequest {
            config: Some(typed),
            should_append: true,
        },
        options.timeout,
    )
    .await
    .map_err(|error| fatal_rpc("failed to perform AddRule", error))?;
    print_json(&json!({}))
}

async fn api_balancer_info(args: &[String]) -> Result<()> {
    let usage = format!("{EXEC_NAME} api bi [--server=127.0.0.1:8080] [balancer]...");
    let options = parse_api_args(args, &usage, "api bi", &[], &[])?;
    let mut unnamed = options.positionals.clone();
    if unnamed.is_empty() {
        println!("set balancer tag");
        unnamed.push(String::new());
    }
    let channel = connect(&options.server, options.timeout).await?;
    for tag in unnamed {
        let response: GetBalancerInfoResponse = unary(
            &channel,
            "/xray.app.router.command.RoutingService/GetBalancerInfo",
            GetBalancerInfoRequest { tag },
            options.timeout,
        )
        .await
        .map_err(|error| fatal_rpc("failed to get health information", error))?;
        if options.flag("json") {
            print_json(&get_balancer_info_response_json(&response))?;
        } else {
            show_balancer_info(response.balancer.as_ref());
        }
    }
    Ok(())
}

async fn api_balancer_override(args: &[String]) -> Result<()> {
    let usage =
        format!("{EXEC_NAME} api bo [--server=127.0.0.1:8080] <-b balancer> outboundTag <-r>");
    let options = parse_api_args(args, &usage, "api bo", &["b", "balancer"], &["r", "remove"])?;
    let balancer = options
        .value("balancer")
        .or_else(|| options.value("b"))
        .unwrap_or_default()
        .to_owned();
    if balancer.is_empty() {
        return Err(CliExit::fatal("balancer tag not specified"));
    }
    let remove = options.flag("remove") || options.flag("r");
    let target = if remove {
        String::new()
    } else {
        options
            .positionals
            .first()
            .cloned()
            .ok_or_else(|| CliExit::fatal("outbound tag not specified"))?
    };
    let channel = connect(&options.server, options.timeout).await?;
    let _: OverrideBalancerTargetResponse = unary(
        &channel,
        "/xray.app.router.command.RoutingService/OverrideBalancerTarget",
        OverrideBalancerTargetRequest {
            balancer_tag: balancer,
            target,
        },
        options.timeout,
    )
    .await
    .map_err(|error| fatal_rpc("failed to perform balancer health checks", error))?;
    Ok(())
}

async fn api_observatory(args: &[String]) -> Result<()> {
    let usage = format!("{EXEC_NAME} api obs [--server=127.0.0.1:8080]");
    let options = parse_api_args(args, &usage, "api obs", &[], &[])?;
    let channel = connect(&options.server, options.timeout).await?;
    let response: GetOutboundStatusResponse = unary(
        &channel,
        "/xray.core.app.observatory.command.ObservatoryService/GetOutboundStatus",
        GetOutboundStatusRequest {},
        options.timeout,
    )
    .await
    .map_err(|error| fatal_rpc("failed to get outbound status", error))?;
    print_json(&get_outbound_status_response_json(&response))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cmd_utils::{OutputStream, classify_exit};

    fn strings(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_owned()).collect()
    }

    #[test]
    fn show_json_response_has_upstream_trailing_blank_line() {
        let text = format_json_response(&json!({})).unwrap();
        assert_eq!(text, "{}\n\n");
        let text = format_json_response(&json!({"value": 1, "html": "<a>&</a>"})).unwrap();
        assert!(text.ends_with("}\n\n"));
        assert!(!text.ends_with("}\n\n\n"));
        assert!(text.contains("\"html\": \"<a>&</a>\""));
        assert!(text.contains("\n    \"html\""));
    }

    #[test]
    fn response_json_omits_zero_fields_like_reflect_marshal() {
        let text = format_json_response(&sys_stats_response_json(&SysStatsResponse {
            num_goroutine: 4,
            ..Default::default()
        }))
        .unwrap();
        assert_eq!(text, "{\n    \"NumGoroutine\": 4\n}\n\n");
        let value = get_stats_response_json(&GetStatsResponse {
            stat: Some(Stat {
                name: "counter".into(),
                value: 0,
            }),
        });
        assert_eq!(value, json!({"stat": {"name": "counter"}}));
    }

    #[test]
    fn api_flag_parsing_matches_go_stop_at_positional() {
        let options = parse_api_args(
            &strings(&[
                "-server",
                "127.0.0.1:9000",
                "-t",
                "5",
                "-reset",
                "tag1",
                "-reset",
            ]),
            "usage",
            "api test",
            &["name"],
            &["reset"],
        )
        .unwrap();
        assert_eq!(options.server, "127.0.0.1:9000");
        assert_eq!(options.timeout, Duration::from_secs(5));
        assert!(options.flag("reset"));
        assert_eq!(options.positionals, strings(&["tag1", "-reset"]));

        let err = parse_api_args(&strings(&["-bogus"]), "usage", "api test", &[], &[]).unwrap_err();
        let (code, stream, message) = classify_exit(&err);
        assert_eq!(code, 2);
        assert_eq!(stream, OutputStream::Stderr);
        assert!(
            message
                .unwrap()
                .starts_with("flag provided but not defined: -bogus")
        );
    }

    #[tokio::test]
    async fn unknown_api_subcommand_is_exit_two() {
        let err = cmd_api(&strings(&["bogus"])).await;
        let (code, stream, message) = classify_exit(&err.unwrap_err());
        assert_eq!(code, 2);
        assert_eq!(stream, OutputStream::Stderr);
        assert_eq!(
            message.unwrap(),
            "xray-rs api bogus: unknown command\nRun 'xray-rs help api' for usage."
        );
    }

    #[test]
    fn online_ip_list_json_uses_upstream_field_names() {
        let mut ips = BTreeMap::new();
        ips.insert("1.2.3.4".to_owned(), 7i64);
        let value = online_ip_list_response_json(&GetStatsOnlineIpListResponse {
            name: "user>>>a>>>online".into(),
            ips: ips.into_iter().collect(),
        });
        assert_eq!(
            value,
            json!({"name": "user>>>a>>>online", "ips": {"1.2.3.4": 7}})
        );
        let value = users_stats_response_json(&GetUsersStatsResponse {
            users: vec![UserStat {
                email: "a".into(),
                ips: vec![OnlineIpEntry {
                    ip: "1.2.3.4".into(),
                    last_seen: 9,
                }],
                traffic: Some(TrafficUserStat {
                    uplink: 1,
                    downlink: 0,
                }),
            }],
        });
        assert_eq!(
            value,
            json!({"users": [{"email": "a", "ips": [{"ip": "1.2.3.4", "lastSeen": 9}], "traffic": {"uplink": 1}}]})
        );
    }

    #[tokio::test]
    async fn load_arg_fetches_http_and_reports_errors() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for (status, body) in [
                ("200 OK", &b"{\"ok\":true}"[..]),
                ("404 Not Found", &b""[..]),
            ] {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut buffer = [0u8; 1024];
                let _ = stream.read(&mut buffer).await;
                let head = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                stream.write_all(head.as_bytes()).await.unwrap();
                stream.write_all(body).await.unwrap();
                stream.shutdown().await.unwrap();
            }
        });

        let url = format!("http://{addr}/config.json");
        assert_eq!(load_arg(&url).await.unwrap(), b"{\"ok\":true}");
        assert_eq!(
            load_arg(&url).await.unwrap_err(),
            "unexpected HTTP status code: 404"
        );
        server.await.unwrap();

        assert_eq!(
            fetch_http_content("ftp://example.com/x").await.unwrap_err(),
            "invalid scheme: ftp"
        );
        let missing = "http://127.0.0.1:1/config.json";
        assert_eq!(
            load_arg(missing).await.unwrap_err(),
            format!("failed to dial to {missing}")
        );
    }
}
