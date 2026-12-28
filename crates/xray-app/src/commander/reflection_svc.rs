use std::{
    collections::{HashMap, HashSet, VecDeque},
    convert::Infallible,
    sync::{Arc, LazyLock},
};

use hyper::{Request, Response, body::Incoming};
use prost::Message;
use tokio_stream::StreamExt;
use tonic::{Status, body::BoxBody, codec::ProstCodec, server::Grpc};

use super::{Services, proto::*};

const STATUS_SYMBOL_NOT_FOUND: i32 = 5;
const STATUS_INVALID_ARGUMENT: i32 = 3;

// Minimal google.protobuf descriptor wire types. Only fields needed to
// describe the commander schema are declared; prost omits empty fields.
#[derive(Clone, PartialEq, prost::Message)]
struct FileDescriptorProto {
    #[prost(string, tag = "1")]
    name: String,
    #[prost(string, tag = "2")]
    package: String,
    #[prost(string, repeated, tag = "3")]
    dependency: Vec<String>,
    #[prost(message, repeated, tag = "4")]
    message_type: Vec<DescriptorProto>,
    #[prost(message, repeated, tag = "5")]
    enum_type: Vec<EnumDescriptorProto>,
    #[prost(message, repeated, tag = "6")]
    service: Vec<ServiceDescriptorProto>,
    #[prost(string, tag = "12")]
    syntax: String,
}

#[derive(Clone, PartialEq, prost::Message)]
struct DescriptorProto {
    #[prost(string, tag = "1")]
    name: String,
    #[prost(message, repeated, tag = "2")]
    field: Vec<FieldDescriptorProto>,
    #[prost(message, repeated, tag = "3")]
    nested_type: Vec<DescriptorProto>,
    #[prost(message, repeated, tag = "4")]
    enum_type: Vec<EnumDescriptorProto>,
    #[prost(message, optional, tag = "7")]
    options: Option<MessageOptions>,
    #[prost(message, repeated, tag = "8")]
    oneof_decl: Vec<OneofDescriptorProto>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct MessageOptions {
    #[prost(bool, tag = "7")]
    map_entry: bool,
}

#[derive(Clone, PartialEq, prost::Message)]
struct FieldDescriptorProto {
    #[prost(string, tag = "1")]
    name: String,
    #[prost(int32, tag = "3")]
    number: i32,
    #[prost(int32, tag = "4")]
    label: i32,
    #[prost(int32, tag = "5")]
    type_: i32,
    #[prost(string, tag = "6")]
    type_name: String,
    #[prost(int32, tag = "9")]
    oneof_index: i32,
}

#[derive(Clone, PartialEq, prost::Message)]
struct OneofDescriptorProto {
    #[prost(string, tag = "1")]
    name: String,
}

#[derive(Clone, PartialEq, prost::Message)]
struct EnumDescriptorProto {
    #[prost(string, tag = "1")]
    name: String,
    #[prost(message, repeated, tag = "2")]
    value: Vec<EnumValueDescriptorProto>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct EnumValueDescriptorProto {
    #[prost(string, tag = "1")]
    name: String,
    #[prost(int32, tag = "2")]
    number: i32,
}

#[derive(Clone, PartialEq, prost::Message)]
struct ServiceDescriptorProto {
    #[prost(string, tag = "1")]
    name: String,
    #[prost(message, repeated, tag = "2")]
    method: Vec<MethodDescriptorProto>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct MethodDescriptorProto {
    #[prost(string, tag = "1")]
    name: String,
    #[prost(string, tag = "2")]
    input_type: String,
    #[prost(string, tag = "3")]
    output_type: String,
    #[prost(bool, tag = "5")]
    client_streaming: bool,
    #[prost(bool, tag = "6")]
    server_streaming: bool,
}

const LABEL_OPTIONAL: i32 = 1;
const LABEL_REPEATED: i32 = 3;

const T_INT64: i32 = 3;
const T_UINT64: i32 = 4;
const T_INT32: i32 = 5;
const T_BOOL: i32 = 8;
const T_STRING: i32 = 9;
const T_MESSAGE: i32 = 11;
const T_BYTES: i32 = 12;
const T_UINT32: i32 = 13;
const T_ENUM: i32 = 14;

fn field(name: &str, number: i32, type_: i32) -> FieldDescriptorProto {
    FieldDescriptorProto {
        name: name.into(),
        number,
        label: LABEL_OPTIONAL,
        type_,
        ..Default::default()
    }
}

fn repeated(name: &str, number: i32, type_: i32) -> FieldDescriptorProto {
    FieldDescriptorProto {
        label: LABEL_REPEATED,
        ..field(name, number, type_)
    }
}

fn message_field(name: &str, number: i32, type_name: &str) -> FieldDescriptorProto {
    FieldDescriptorProto {
        type_: T_MESSAGE,
        type_name: type_name.into(),
        ..field(name, number, T_MESSAGE)
    }
}

fn repeated_message(name: &str, number: i32, type_name: &str) -> FieldDescriptorProto {
    FieldDescriptorProto {
        label: LABEL_REPEATED,
        ..message_field(name, number, type_name)
    }
}

fn oneof_scalar(name: &str, number: i32, type_: i32) -> FieldDescriptorProto {
    FieldDescriptorProto {
        label: LABEL_OPTIONAL,
        oneof_index: 0,
        ..field(name, number, type_)
    }
}

fn oneof_message(name: &str, number: i32, type_name: &str) -> FieldDescriptorProto {
    FieldDescriptorProto {
        name: name.into(),
        number,
        label: LABEL_OPTIONAL,
        type_: T_MESSAGE,
        type_name: type_name.into(),
        oneof_index: 0,
    }
}

fn message(name: &str, field: Vec<FieldDescriptorProto>) -> DescriptorProto {
    DescriptorProto {
        name: name.into(),
        field,
        ..Default::default()
    }
}

fn enum_type(name: &str, values: &[(&str, i32)]) -> EnumDescriptorProto {
    EnumDescriptorProto {
        name: name.into(),
        value: values
            .iter()
            .map(|(name, number)| EnumValueDescriptorProto {
                name: (*name).into(),
                number: *number,
            })
            .collect(),
    }
}

fn method(name: &str, input: &str, output: &str) -> MethodDescriptorProto {
    MethodDescriptorProto {
        name: name.into(),
        input_type: input.into(),
        output_type: output.into(),
        ..Default::default()
    }
}

fn streaming_method(
    name: &str,
    input: &str,
    output: &str,
    client_streaming: bool,
    server_streaming: bool,
) -> MethodDescriptorProto {
    MethodDescriptorProto {
        client_streaming,
        server_streaming,
        ..method(name, input, output)
    }
}

fn service(name: &str, method: Vec<MethodDescriptorProto>) -> ServiceDescriptorProto {
    ServiceDescriptorProto {
        name: name.into(),
        method,
    }
}

fn file(
    name: &str,
    package: &str,
    dependency: &[&str],
    message_type: Vec<DescriptorProto>,
    enum_type: Vec<EnumDescriptorProto>,
    service: Vec<ServiceDescriptorProto>,
) -> FileDescriptorProto {
    FileDescriptorProto {
        name: name.into(),
        package: package.into(),
        dependency: dependency.iter().map(|dep| (*dep).to_owned()).collect(),
        message_type,
        enum_type,
        service,
        syntax: "proto3".into(),
    }
}

fn command_files() -> Vec<FileDescriptorProto> {
    let typed_message = file(
        "common/serial/typed_message.proto",
        "xray.common.serial",
        &[],
        vec![message(
            "TypedMessage",
            vec![field("type", 1, T_STRING), field("value", 2, T_BYTES)],
        )],
        Vec::new(),
        Vec::new(),
    );

    let core_config = file(
        "core/configpb/config.proto",
        "xray.core",
        &["common/serial/typed_message.proto"],
        vec![
            message(
                "Config",
                vec![
                    repeated_message("inbound", 1, ".xray.core.InboundHandlerConfig"),
                    repeated_message("outbound", 2, ".xray.core.OutboundHandlerConfig"),
                    repeated_message("app", 4, ".xray.common.serial.TypedMessage"),
                    repeated_message("extension", 6, ".xray.common.serial.TypedMessage"),
                ],
            ),
            message(
                "InboundHandlerConfig",
                vec![
                    field("tag", 1, T_STRING),
                    message_field("receiver_settings", 2, ".xray.common.serial.TypedMessage"),
                    message_field("proxy_settings", 3, ".xray.common.serial.TypedMessage"),
                ],
            ),
            message(
                "OutboundHandlerConfig",
                vec![
                    field("tag", 1, T_STRING),
                    message_field("sender_settings", 2, ".xray.common.serial.TypedMessage"),
                    message_field("proxy_settings", 3, ".xray.common.serial.TypedMessage"),
                    field("expire", 4, T_INT64),
                    field("comment", 5, T_STRING),
                ],
            ),
        ],
        Vec::new(),
        Vec::new(),
    );

    let user_proto = file(
        "common/protocol/user.proto",
        "xray.common.protocol",
        &["common/serial/typed_message.proto"],
        vec![message(
            "User",
            vec![
                field("level", 1, T_UINT32),
                field("email", 2, T_STRING),
                message_field("account", 3, ".xray.common.serial.TypedMessage"),
            ],
        )],
        Vec::new(),
        Vec::new(),
    );

    let network_proto = file(
        "common/net/network.proto",
        "xray.common.net",
        &[],
        vec![message(
            "NetworkList",
            vec![FieldDescriptorProto {
                type_: T_ENUM,
                type_name: ".xray.common.net.Network".into(),
                ..repeated("network", 1, T_ENUM)
            }],
        )],
        vec![enum_type(
            "Network",
            &[("Unknown", 0), ("TCP", 2), ("UDP", 3), ("UNIX", 4)],
        )],
        Vec::new(),
    );

    let observatory_config = file(
        "app/observatory/config.proto",
        "xray.core.app.observatory",
        &[],
        vec![
            message(
                "ObservationResult",
                vec![repeated_message(
                    "status",
                    1,
                    ".xray.core.app.observatory.OutboundStatus",
                )],
            ),
            message(
                "HealthPingMeasurementResult",
                vec![
                    field("all", 1, T_INT64),
                    field("fail", 2, T_INT64),
                    field("deviation", 3, T_INT64),
                    field("average", 4, T_INT64),
                    field("max", 5, T_INT64),
                    field("min", 6, T_INT64),
                ],
            ),
            message(
                "OutboundStatus",
                vec![
                    field("alive", 1, T_BOOL),
                    field("delay", 2, T_INT64),
                    field("last_error_reason", 3, T_STRING),
                    field("outbound_tag", 4, T_STRING),
                    field("last_seen_time", 5, T_INT64),
                    field("last_try_time", 6, T_INT64),
                    message_field(
                        "health_ping",
                        7,
                        ".xray.core.app.observatory.HealthPingMeasurementResult",
                    ),
                ],
            ),
            message(
                "ProbeResult",
                vec![
                    field("alive", 1, T_BOOL),
                    field("delay", 2, T_INT64),
                    field("last_error_reason", 3, T_STRING),
                ],
            ),
            message("Intensity", vec![field("probe_interval", 1, T_UINT32)]),
            message(
                "Config",
                vec![
                    repeated("subject_selector", 2, T_STRING),
                    field("probe_url", 3, T_STRING),
                    field("probe_interval", 4, T_INT64),
                    field("enable_concurrency", 5, T_BOOL),
                ],
            ),
        ],
        Vec::new(),
        Vec::new(),
    );

    let stats_proto = file(
        "app/stats/command/command.proto",
        "xray.app.stats.command",
        &[],
        vec![
            message(
                "GetStatsRequest",
                vec![field("name", 1, T_STRING), field("reset", 2, T_BOOL)],
            ),
            message(
                "Stat",
                vec![field("name", 1, T_STRING), field("value", 2, T_INT64)],
            ),
            message(
                "GetStatsResponse",
                vec![message_field("stat", 1, ".xray.app.stats.command.Stat")],
            ),
            message(
                "QueryStatsRequest",
                vec![field("pattern", 1, T_STRING), field("reset", 2, T_BOOL)],
            ),
            message(
                "QueryStatsResponse",
                vec![repeated_message("stat", 1, ".xray.app.stats.command.Stat")],
            ),
            message("SysStatsRequest", Vec::new()),
            message(
                "SysStatsResponse",
                vec![
                    field("NumGoroutine", 1, T_UINT32),
                    field("NumGC", 2, T_UINT32),
                    field("Alloc", 3, T_UINT64),
                    field("TotalAlloc", 4, T_UINT64),
                    field("Sys", 5, T_UINT64),
                    field("Mallocs", 6, T_UINT64),
                    field("Frees", 7, T_UINT64),
                    field("LiveObjects", 8, T_UINT64),
                    field("PauseTotalNs", 9, T_UINT64),
                    field("Uptime", 10, T_UINT32),
                ],
            ),
            DescriptorProto {
                name: "GetStatsOnlineIpListResponse".into(),
                field: vec![
                    field("name", 1, T_STRING),
                    FieldDescriptorProto {
                        label: LABEL_REPEATED,
                        type_: T_MESSAGE,
                        type_name: ".xray.app.stats.command.GetStatsOnlineIpListResponse.IpsEntry"
                            .into(),
                        ..field("ips", 2, T_MESSAGE)
                    },
                ],
                nested_type: vec![DescriptorProto {
                    name: "IpsEntry".into(),
                    field: vec![field("key", 1, T_STRING), field("value", 2, T_INT64)],
                    options: Some(MessageOptions { map_entry: true }),
                    ..Default::default()
                }],
                ..Default::default()
            },
            message("GetAllOnlineUsersRequest", Vec::new()),
            message(
                "GetAllOnlineUsersResponse",
                vec![repeated("users", 1, T_STRING)],
            ),
            message(
                "OnlineIPEntry",
                vec![field("ip", 1, T_STRING), field("last_seen", 2, T_INT64)],
            ),
            message(
                "TrafficUserStat",
                vec![field("uplink", 1, T_INT64), field("downlink", 2, T_INT64)],
            ),
            message(
                "UserStat",
                vec![
                    field("email", 1, T_STRING),
                    repeated_message("ips", 2, ".xray.app.stats.command.OnlineIPEntry"),
                    message_field("traffic", 3, ".xray.app.stats.command.TrafficUserStat"),
                ],
            ),
            message(
                "GetUsersStatsRequest",
                vec![
                    field("include_traffic", 1, T_BOOL),
                    field("reset", 2, T_BOOL),
                ],
            ),
            message(
                "GetUsersStatsResponse",
                vec![repeated_message(
                    "users",
                    1,
                    ".xray.app.stats.command.UserStat",
                )],
            ),
            message("Config", Vec::new()),
        ],
        Vec::new(),
        vec![service(
            "StatsService",
            vec![
                method(
                    "GetStats",
                    ".xray.app.stats.command.GetStatsRequest",
                    ".xray.app.stats.command.GetStatsResponse",
                ),
                method(
                    "GetStatsOnline",
                    ".xray.app.stats.command.GetStatsRequest",
                    ".xray.app.stats.command.GetStatsResponse",
                ),
                method(
                    "QueryStats",
                    ".xray.app.stats.command.QueryStatsRequest",
                    ".xray.app.stats.command.QueryStatsResponse",
                ),
                method(
                    "GetSysStats",
                    ".xray.app.stats.command.SysStatsRequest",
                    ".xray.app.stats.command.SysStatsResponse",
                ),
                method(
                    "GetStatsOnlineIpList",
                    ".xray.app.stats.command.GetStatsRequest",
                    ".xray.app.stats.command.GetStatsOnlineIpListResponse",
                ),
                method(
                    "GetAllOnlineUsers",
                    ".xray.app.stats.command.GetAllOnlineUsersRequest",
                    ".xray.app.stats.command.GetAllOnlineUsersResponse",
                ),
                method(
                    "GetUsersStats",
                    ".xray.app.stats.command.GetUsersStatsRequest",
                    ".xray.app.stats.command.GetUsersStatsResponse",
                ),
            ],
        )],
    );
    let proxyman_proto = file(
        "app/proxyman/command/command.proto",
        "xray.app.proxyman.command",
        &[
            "common/protocol/user.proto",
            "common/serial/typed_message.proto",
            "core/configpb/config.proto",
        ],
        vec![
            message(
                "AddUserOperation",
                vec![message_field("user", 1, ".xray.common.protocol.User")],
            ),
            message("RemoveUserOperation", vec![field("email", 1, T_STRING)]),
            message(
                "AddInboundRequest",
                vec![message_field(
                    "inbound",
                    1,
                    ".xray.core.InboundHandlerConfig",
                )],
            ),
            message("AddInboundResponse", Vec::new()),
            message("RemoveInboundRequest", vec![field("tag", 1, T_STRING)]),
            message("RemoveInboundResponse", Vec::new()),
            message(
                "AlterInboundRequest",
                vec![
                    field("tag", 1, T_STRING),
                    message_field("operation", 2, ".xray.common.serial.TypedMessage"),
                ],
            ),
            message("AlterInboundResponse", Vec::new()),
            message("ListInboundsRequest", vec![field("isOnlyTags", 1, T_BOOL)]),
            message(
                "ListInboundsResponse",
                vec![repeated_message(
                    "inbounds",
                    1,
                    ".xray.core.InboundHandlerConfig",
                )],
            ),
            message(
                "GetInboundUserRequest",
                vec![field("tag", 1, T_STRING), field("email", 2, T_STRING)],
            ),
            message(
                "GetInboundUserResponse",
                vec![repeated_message("users", 1, ".xray.common.protocol.User")],
            ),
            message(
                "GetInboundUsersCountResponse",
                vec![field("count", 1, T_INT64)],
            ),
            message(
                "AddOutboundRequest",
                vec![message_field(
                    "outbound",
                    1,
                    ".xray.core.OutboundHandlerConfig",
                )],
            ),
            message("AddOutboundResponse", Vec::new()),
            message("RemoveOutboundRequest", vec![field("tag", 1, T_STRING)]),
            message("RemoveOutboundResponse", Vec::new()),
            message(
                "AlterOutboundRequest",
                vec![
                    field("tag", 1, T_STRING),
                    message_field("operation", 2, ".xray.common.serial.TypedMessage"),
                ],
            ),
            message("AlterOutboundResponse", Vec::new()),
            message("ListOutboundsRequest", Vec::new()),
            message(
                "ListOutboundsResponse",
                vec![repeated_message(
                    "outbounds",
                    1,
                    ".xray.core.OutboundHandlerConfig",
                )],
            ),
            message("Config", Vec::new()),
        ],
        Vec::new(),
        vec![service(
            "HandlerService",
            vec![
                method(
                    "AddInbound",
                    ".xray.app.proxyman.command.AddInboundRequest",
                    ".xray.app.proxyman.command.AddInboundResponse",
                ),
                method(
                    "RemoveInbound",
                    ".xray.app.proxyman.command.RemoveInboundRequest",
                    ".xray.app.proxyman.command.RemoveInboundResponse",
                ),
                method(
                    "AlterInbound",
                    ".xray.app.proxyman.command.AlterInboundRequest",
                    ".xray.app.proxyman.command.AlterInboundResponse",
                ),
                method(
                    "ListInbounds",
                    ".xray.app.proxyman.command.ListInboundsRequest",
                    ".xray.app.proxyman.command.ListInboundsResponse",
                ),
                method(
                    "GetInboundUsers",
                    ".xray.app.proxyman.command.GetInboundUserRequest",
                    ".xray.app.proxyman.command.GetInboundUserResponse",
                ),
                method(
                    "GetInboundUsersCount",
                    ".xray.app.proxyman.command.GetInboundUserRequest",
                    ".xray.app.proxyman.command.GetInboundUsersCountResponse",
                ),
                method(
                    "AddOutbound",
                    ".xray.app.proxyman.command.AddOutboundRequest",
                    ".xray.app.proxyman.command.AddOutboundResponse",
                ),
                method(
                    "RemoveOutbound",
                    ".xray.app.proxyman.command.RemoveOutboundRequest",
                    ".xray.app.proxyman.command.RemoveOutboundResponse",
                ),
                method(
                    "AlterOutbound",
                    ".xray.app.proxyman.command.AlterOutboundRequest",
                    ".xray.app.proxyman.command.AlterOutboundResponse",
                ),
                method(
                    "ListOutbounds",
                    ".xray.app.proxyman.command.ListOutboundsRequest",
                    ".xray.app.proxyman.command.ListOutboundsResponse",
                ),
            ],
        )],
    );

    let log_proto = file(
        "app/log/command/config.proto",
        "xray.app.log.command",
        &[],
        vec![
            message("Config", Vec::new()),
            message("RestartLoggerRequest", Vec::new()),
            message("RestartLoggerResponse", Vec::new()),
        ],
        Vec::new(),
        vec![service(
            "LoggerService",
            vec![method(
                "RestartLogger",
                ".xray.app.log.command.RestartLoggerRequest",
                ".xray.app.log.command.RestartLoggerResponse",
            )],
        )],
    );

    let router_proto = file(
        "app/router/command/command.proto",
        "xray.app.router.command",
        &[
            "common/net/network.proto",
            "common/serial/typed_message.proto",
        ],
        vec![
            message(
                "RoutingContext",
                vec![
                    field("InboundTag", 1, T_STRING),
                    FieldDescriptorProto {
                        type_: T_ENUM,
                        type_name: ".xray.common.net.Network".into(),
                        ..field("Network", 2, T_ENUM)
                    },
                    repeated("SourceIPs", 3, T_BYTES),
                    repeated("TargetIPs", 4, T_BYTES),
                    field("SourcePort", 5, T_UINT32),
                    field("TargetPort", 6, T_UINT32),
                    field("TargetDomain", 7, T_STRING),
                    field("Protocol", 8, T_STRING),
                    field("User", 9, T_STRING),
                    FieldDescriptorProto {
                        label: LABEL_REPEATED,
                        type_: T_MESSAGE,
                        type_name: ".xray.app.router.command.RoutingContext.AttributesEntry".into(),
                        ..field("Attributes", 10, T_MESSAGE)
                    },
                    repeated("OutboundGroupTags", 11, T_STRING),
                    field("OutboundTag", 12, T_STRING),
                    repeated("LocalIPs", 13, T_BYTES),
                    field("LocalPort", 14, T_UINT32),
                    field("VlessRoute", 15, T_UINT32),
                ],
            ),
            message(
                "SubscribeRoutingStatsRequest",
                vec![repeated("FieldSelectors", 1, T_STRING)],
            ),
            message(
                "TestRouteRequest",
                vec![
                    message_field(
                        "RoutingContext",
                        1,
                        ".xray.app.router.command.RoutingContext",
                    ),
                    repeated("FieldSelectors", 2, T_STRING),
                    field("PublishResult", 3, T_BOOL),
                ],
            ),
            message("PrincipleTargetInfo", vec![repeated("tag", 1, T_STRING)]),
            message("OverrideInfo", vec![field("target", 2, T_STRING)]),
            message(
                "BalancerMsg",
                vec![
                    message_field("override", 5, ".xray.app.router.command.OverrideInfo"),
                    message_field(
                        "principle_target",
                        6,
                        ".xray.app.router.command.PrincipleTargetInfo",
                    ),
                ],
            ),
            message("GetBalancerInfoRequest", vec![field("tag", 1, T_STRING)]),
            message(
                "GetBalancerInfoResponse",
                vec![message_field(
                    "balancer",
                    1,
                    ".xray.app.router.command.BalancerMsg",
                )],
            ),
            message(
                "OverrideBalancerTargetRequest",
                vec![
                    field("balancerTag", 1, T_STRING),
                    field("target", 2, T_STRING),
                ],
            ),
            message("OverrideBalancerTargetResponse", Vec::new()),
            message(
                "AddRuleRequest",
                vec![
                    message_field("config", 1, ".xray.common.serial.TypedMessage"),
                    field("shouldAppend", 2, T_BOOL),
                ],
            ),
            message("AddRuleResponse", Vec::new()),
            message("RemoveRuleRequest", vec![field("ruleTag", 1, T_STRING)]),
            message("RemoveRuleResponse", Vec::new()),
            message("ListRuleRequest", Vec::new()),
            message(
                "ListRuleItem",
                vec![field("tag", 1, T_STRING), field("ruleTag", 2, T_STRING)],
            ),
            message(
                "ListRuleResponse",
                vec![repeated_message(
                    "rules",
                    1,
                    ".xray.app.router.command.ListRuleItem",
                )],
            ),
            message("Config", Vec::new()),
        ],
        Vec::new(),
        vec![service(
            "RoutingService",
            vec![
                streaming_method(
                    "SubscribeRoutingStats",
                    ".xray.app.router.command.SubscribeRoutingStatsRequest",
                    ".xray.app.router.command.RoutingContext",
                    false,
                    true,
                ),
                method(
                    "TestRoute",
                    ".xray.app.router.command.TestRouteRequest",
                    ".xray.app.router.command.RoutingContext",
                ),
                method(
                    "GetBalancerInfo",
                    ".xray.app.router.command.GetBalancerInfoRequest",
                    ".xray.app.router.command.GetBalancerInfoResponse",
                ),
                method(
                    "OverrideBalancerTarget",
                    ".xray.app.router.command.OverrideBalancerTargetRequest",
                    ".xray.app.router.command.OverrideBalancerTargetResponse",
                ),
                method(
                    "AddRule",
                    ".xray.app.router.command.AddRuleRequest",
                    ".xray.app.router.command.AddRuleResponse",
                ),
                method(
                    "RemoveRule",
                    ".xray.app.router.command.RemoveRuleRequest",
                    ".xray.app.router.command.RemoveRuleResponse",
                ),
                method(
                    "ListRule",
                    ".xray.app.router.command.ListRuleRequest",
                    ".xray.app.router.command.ListRuleResponse",
                ),
            ],
        )],
    );
    let mut router_proto = router_proto;
    // Attach the map entry message for RoutingContext.Attributes.
    for message_type in &mut router_proto.message_type {
        if message_type.name == "RoutingContext" {
            message_type.nested_type.push(DescriptorProto {
                name: "AttributesEntry".into(),
                field: vec![field("key", 1, T_STRING), field("value", 2, T_STRING)],
                options: Some(MessageOptions { map_entry: true }),
                ..Default::default()
            });
        }
    }

    let observatory_command = file(
        "app/observatory/command/command.proto",
        "xray.core.app.observatory.command",
        &["app/observatory/config.proto"],
        vec![
            message("GetOutboundStatusRequest", Vec::new()),
            message(
                "GetOutboundStatusResponse",
                vec![message_field(
                    "status",
                    1,
                    ".xray.core.app.observatory.ObservationResult",
                )],
            ),
            message("Config", Vec::new()),
        ],
        Vec::new(),
        vec![service(
            "ObservatoryService",
            vec![method(
                "GetOutboundStatus",
                ".xray.core.app.observatory.command.GetOutboundStatusRequest",
                ".xray.core.app.observatory.command.GetOutboundStatusResponse",
            )],
        )],
    );

    let commander_config = file(
        "app/commander/config.proto",
        "xray.app.commander",
        &["common/serial/typed_message.proto"],
        vec![
            message(
                "Config",
                vec![
                    field("tag", 1, T_STRING),
                    field("listen", 3, T_STRING),
                    repeated_message("service", 2, ".xray.common.serial.TypedMessage"),
                ],
            ),
            message("ReflectionConfig", Vec::new()),
        ],
        Vec::new(),
        Vec::new(),
    );

    let mut files = vec![
        typed_message,
        core_config,
        user_proto,
        network_proto,
        observatory_config,
        stats_proto,
        proxyman_proto,
        log_proto,
        router_proto,
        observatory_command,
        commander_config,
    ];
    files.push(reflection_file("v1"));
    files.push(reflection_file("v1alpha"));
    files
}

fn reflection_file(version: &str) -> FileDescriptorProto {
    let package = format!("grpc.reflection.{version}");
    let q = |name: &str| format!(".{package}.{name}");
    let server_reflection_request = message(
        "ServerReflectionRequest",
        vec![
            field("host", 1, T_STRING),
            oneof_scalar("file_by_filename", 3, T_STRING),
            oneof_scalar("file_containing_symbol", 4, T_STRING),
            oneof_message("file_containing_extension", 5, &q("ExtensionRequest")),
            oneof_scalar("all_extension_numbers_of_type", 6, T_STRING),
            oneof_scalar("list_services", 7, T_STRING),
        ],
    );
    let mut server_reflection_request = server_reflection_request;
    server_reflection_request.oneof_decl = vec![OneofDescriptorProto {
        name: "message_request".into(),
    }];
    let mut server_reflection_response = message(
        "ServerReflectionResponse",
        vec![
            field("valid_host", 1, T_STRING),
            message_field("original_request", 2, &q("ServerReflectionRequest")),
            oneof_message("file_descriptor_response", 4, &q("FileDescriptorResponse")),
            oneof_message(
                "all_extension_numbers_response",
                5,
                &q("ExtensionNumberResponse"),
            ),
            oneof_message("list_services_response", 6, &q("ListServiceResponse")),
            oneof_message("error_response", 7, &q("ErrorResponse")),
        ],
    );
    server_reflection_response.oneof_decl = vec![OneofDescriptorProto {
        name: "message_response".into(),
    }];
    file(
        &format!("grpc/reflection/{version}/reflection.proto"),
        &package,
        &[],
        vec![
            server_reflection_request,
            message(
                "ExtensionRequest",
                vec![
                    field("containing_type", 1, T_STRING),
                    field("extension_number", 2, T_INT32),
                ],
            ),
            server_reflection_response,
            message(
                "FileDescriptorResponse",
                vec![repeated("file_descriptor_proto", 1, T_BYTES)],
            ),
            message(
                "ExtensionNumberResponse",
                vec![
                    field("base_type_name", 1, T_STRING),
                    repeated("extension_number", 2, T_INT32),
                ],
            ),
            message(
                "ListServiceResponse",
                vec![repeated_message("service", 1, &q("ServiceResponse"))],
            ),
            message("ServiceResponse", vec![field("name", 1, T_STRING)]),
            message(
                "ErrorResponse",
                vec![
                    field("error_code", 1, T_INT32),
                    field("error_message", 2, T_STRING),
                ],
            ),
        ],
        Vec::new(),
        vec![service(
            "ServerReflection",
            vec![streaming_method(
                "ServerReflectionInfo",
                &q("ServerReflectionRequest"),
                &q("ServerReflectionResponse"),
                true,
                true,
            )],
        )],
    )
}

struct FileEntry {
    proto: FileDescriptorProto,
    encoded: Vec<u8>,
}

struct Catalog {
    files: Vec<FileEntry>,
    by_name: HashMap<String, usize>,
    symbols: HashMap<String, usize>,
    extensions: HashMap<(String, i32), usize>,
}

static CATALOG: LazyLock<Catalog> = LazyLock::new(build_catalog);

fn build_catalog() -> Catalog {
    let files: Vec<FileEntry> = command_files()
        .into_iter()
        .map(|proto| FileEntry {
            encoded: proto.encode_to_vec(),
            proto,
        })
        .collect();
    let mut catalog = Catalog {
        files,
        by_name: HashMap::new(),
        symbols: HashMap::new(),
        extensions: HashMap::new(),
    };
    for (index, entry) in catalog.files.iter().enumerate() {
        catalog.by_name.insert(entry.proto.name.clone(), index);
    }
    for index in 0..catalog.files.len() {
        let proto = &catalog.files[index].proto;
        let package = &proto.package;
        for message in &proto.message_type {
            register_message_symbols(package, message, index, &mut catalog.symbols);
        }
        for enum_desc in &proto.enum_type {
            catalog
                .symbols
                .insert(format!("{package}.{}", enum_desc.name), index);
        }
        for service in &proto.service {
            let service_name = format!("{package}.{}", service.name);
            catalog.symbols.insert(service_name.clone(), index);
            for method in &service.method {
                catalog
                    .symbols
                    .insert(format!("{service_name}.{}", method.name), index);
            }
        }
    }
    catalog
}

fn register_message_symbols(
    prefix: &str,
    message: &DescriptorProto,
    file: usize,
    symbols: &mut HashMap<String, usize>,
) {
    let full = format!("{prefix}.{}", message.name);
    symbols.insert(full.clone(), file);
    for nested in &message.nested_type {
        register_message_symbols(&full, nested, file, symbols);
    }
    for enum_desc in &message.enum_type {
        symbols.insert(format!("{full}.{}", enum_desc.name), file);
    }
}

fn catalog() -> &'static Catalog {
    &CATALOG
}

fn files_with_dependencies(root: usize) -> Vec<Vec<u8>> {
    let catalog = catalog();
    let mut seen = HashSet::new();
    let mut queue = VecDeque::from([root]);
    let mut files = Vec::new();
    while let Some(index) = queue.pop_front() {
        if !seen.insert(index) {
            continue;
        }
        let entry = &catalog.files[index];
        files.push(entry.encoded.clone());
        for dependency in &entry.proto.dependency {
            if let Some(&dep) = catalog.by_name.get(dependency.as_str()) {
                queue.push_back(dep);
            }
        }
    }
    files
}

fn descriptor_response(files: Vec<Vec<u8>>) -> ReflectionMessageResponse {
    ReflectionMessageResponse::FileDescriptorResponse(FileDescriptorResponse {
        file_descriptor_proto: files,
    })
}

fn normalize_symbol(name: &str) -> &str {
    name.trim_start_matches('.')
}

fn file_by_filename(name: &str) -> Option<ReflectionMessageResponse> {
    let catalog = catalog();
    let index = *catalog.by_name.get(name.trim_start_matches('/'))?;
    Some(descriptor_response(files_with_dependencies(index)))
}

fn file_containing_symbol(symbol: &str) -> Option<ReflectionMessageResponse> {
    let catalog = catalog();
    let index = *catalog.symbols.get(normalize_symbol(symbol))?;
    Some(descriptor_response(files_with_dependencies(index)))
}

fn file_containing_extension(
    containing_type: &str,
    number: i32,
) -> Option<ReflectionMessageResponse> {
    let catalog = catalog();
    let index = *catalog
        .extensions
        .get(&(normalize_symbol(containing_type).to_owned(), number))?;
    Some(descriptor_response(files_with_dependencies(index)))
}

fn extension_numbers(base_type_name: &str) -> Option<ExtensionNumberResponse> {
    let catalog = catalog();
    let name = normalize_symbol(base_type_name);
    let mut numbers: Vec<i32> = catalog
        .extensions
        .keys()
        .filter(|(ty, _)| ty.as_str() == name)
        .map(|(_, number)| *number)
        .collect();
    if numbers.is_empty() && !catalog.symbols.contains_key(name) {
        return None;
    }
    numbers.sort_unstable();
    Some(ExtensionNumberResponse {
        base_type_name: base_type_name.to_owned(),
        extension_number: numbers,
    })
}

fn service_names(services: &[String]) -> ListServiceResponse {
    ListServiceResponse {
        service: services
            .iter()
            .map(|name| ServiceResponse { name: name.clone() })
            .collect(),
    }
}

fn error_response(code: i32, message: String) -> ReflectionMessageResponse {
    ReflectionMessageResponse::ErrorResponse(ErrorResponse {
        error_code: code,
        error_message: message,
    })
}

pub(super) fn reflection_response(
    request: ServerReflectionRequest,
    services: &ListServiceResponse,
) -> ServerReflectionResponse {
    let response = match &request.message_request {
        Some(ReflectionMessageRequest::ListServices(_)) => {
            ReflectionMessageResponse::ListServicesResponse(services.clone())
        }
        Some(ReflectionMessageRequest::FileByFilename(name)) => file_by_filename(name)
            .unwrap_or_else(|| {
                error_response(STATUS_SYMBOL_NOT_FOUND, format!("file not found: {name}"))
            }),
        Some(ReflectionMessageRequest::FileContainingSymbol(symbol)) => {
            file_containing_symbol(symbol).unwrap_or_else(|| {
                error_response(
                    STATUS_SYMBOL_NOT_FOUND,
                    format!("symbol not found: {symbol}"),
                )
            })
        }
        Some(ReflectionMessageRequest::FileContainingExtension(request)) => {
            file_containing_extension(&request.containing_type, request.extension_number)
                .unwrap_or_else(|| {
                    error_response(
                        STATUS_SYMBOL_NOT_FOUND,
                        format!(
                            "extension {} for {} not found",
                            request.extension_number, request.containing_type
                        ),
                    )
                })
        }
        Some(ReflectionMessageRequest::AllExtensionNumbersOfType(name)) => {
            match extension_numbers(name) {
                Some(response) => ReflectionMessageResponse::ExtensionNumberResponse(response),
                None => error_response(STATUS_SYMBOL_NOT_FOUND, format!("type not found: {name}")),
            }
        }
        None => error_response(
            STATUS_INVALID_ARGUMENT,
            "one of the reflection requests must be set".into(),
        ),
    };
    ServerReflectionResponse {
        valid_host: request.host.clone(),
        original_request: Some(request),
        message_response: Some(response),
    }
}

#[allow(clippy::result_large_err)]
pub(super) async fn handle(
    services: Arc<Services>,
    req: Request<Incoming>,
) -> std::result::Result<Response<BoxBody>, Infallible> {
    let listed = service_names(&services.reflection_service_names());
    let svc = tower::service_fn(
        move |request: tonic::Request<tonic::Streaming<ServerReflectionRequest>>| {
            let listed = listed.clone();
            async move {
                let stream = request.into_inner().map(move |message| match message {
                    Ok(request) => Ok(reflection_response(request, &listed)),
                    Err(status) => Err(status),
                });
                Ok::<_, Status>(tonic::Response::new(stream))
            }
        },
    );
    let mut grpc = Grpc::new(ProstCodec::default());
    Ok(grpc.streaming(svc, req).await)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(message_request: ReflectionMessageRequest) -> ServerReflectionRequest {
        ServerReflectionRequest {
            host: "127.0.0.1:8080".into(),
            message_request: Some(message_request),
        }
    }

    fn listed() -> ListServiceResponse {
        ListServiceResponse {
            service: vec![
                ServiceResponse {
                    name: "xray.app.proxyman.command.HandlerService".into(),
                },
                ServiceResponse {
                    name: "xray.app.stats.command.StatsService".into(),
                },
                ServiceResponse {
                    name: "xray.app.stats.command.StatsService".into(),
                },
            ],
        }
    }

    fn response_for(request: ServerReflectionRequest) -> ReflectionMessageResponse {
        reflection_response(request, &listed())
            .message_response
            .unwrap()
    }

    fn decoded_files(response: &ReflectionMessageResponse) -> Vec<FileDescriptorProto> {
        let ReflectionMessageResponse::FileDescriptorResponse(response) = response else {
            panic!("expected file descriptor response");
        };
        response
            .file_descriptor_proto
            .iter()
            .map(|bytes| FileDescriptorProto::decode(bytes.as_slice()).unwrap())
            .collect()
    }

    #[test]
    fn file_by_filename_returns_decodable_stats_descriptor() {
        let response = response_for(request(ReflectionMessageRequest::FileByFilename(
            "app/stats/command/command.proto".into(),
        )));
        let files = decoded_files(&response);
        let root = &files[0];
        assert_eq!(root.name, "app/stats/command/command.proto");
        assert_eq!(root.package, "xray.app.stats.command");
        assert_eq!(root.syntax, "proto3");
        assert_eq!(root.service.len(), 1);
        assert_eq!(root.service[0].name, "StatsService");
        assert!(
            root.service[0]
                .method
                .iter()
                .any(|method| method.name == "GetSysStats")
        );
        let stats = root
            .message_type
            .iter()
            .find(|message| message.name == "SysStatsResponse")
            .unwrap();
        assert_eq!(stats.field[0].name, "NumGoroutine");
        assert_eq!(stats.field[0].number, 1);
        let ips = root
            .message_type
            .iter()
            .find(|message| message.name == "GetStatsOnlineIpListResponse")
            .unwrap();
        assert_eq!(ips.nested_type[0].name, "IpsEntry");
        assert!(ips.nested_type[0].options.as_ref().unwrap().map_entry);
        assert_eq!(
            ips.field[1].type_name,
            ".xray.app.stats.command.GetStatsOnlineIpListResponse.IpsEntry"
        );
    }

    #[test]
    fn file_containing_symbol_resolves_services_methods_and_messages() {
        for symbol in [
            "xray.app.stats.command.StatsService",
            "xray.app.stats.command.StatsService.QueryStats",
            "xray.app.stats.command.Stat",
            "xray.app.stats.command.GetStatsOnlineIpListResponse.IpsEntry",
        ] {
            let response = response_for(request(ReflectionMessageRequest::FileContainingSymbol(
                symbol.into(),
            )));
            let files = decoded_files(&response);
            assert_eq!(files[0].name, "app/stats/command/command.proto");
        }

        let response = response_for(request(ReflectionMessageRequest::FileContainingSymbol(
            "xray.app.proxyman.command.HandlerService.ListOutbounds".into(),
        )));
        let files = decoded_files(&response);
        assert_eq!(files[0].name, "app/proxyman/command/command.proto");
        let names: Vec<&str> = files.iter().map(|file| file.name.as_str()).collect();
        assert!(names.contains(&"core/configpb/config.proto"));
        assert!(names.contains(&"common/serial/typed_message.proto"));
        assert!(files.iter().any(|file| {
            file.package == "xray.core"
                && file
                    .message_type
                    .iter()
                    .any(|message| message.name == "OutboundHandlerConfig")
        }));

        let response = response_for(request(ReflectionMessageRequest::FileContainingSymbol(
            "missing.Symbol".into(),
        )));
        match response {
            ReflectionMessageResponse::ErrorResponse(error) => {
                assert_eq!(error.error_code, STATUS_SYMBOL_NOT_FOUND);
                assert!(error.error_message.contains("missing.Symbol"));
            }
            _ => panic!("expected not found error"),
        }
    }

    #[test]
    fn all_extension_numbers_and_extension_lookup_are_honest() {
        let response = response_for(request(
            ReflectionMessageRequest::AllExtensionNumbersOfType(
                "xray.app.stats.command.Stat".into(),
            ),
        ));
        match response {
            ReflectionMessageResponse::ExtensionNumberResponse(response) => {
                assert_eq!(response.base_type_name, "xray.app.stats.command.Stat");
                assert!(response.extension_number.is_empty());
            }
            _ => panic!("expected extension numbers response"),
        }

        let response = response_for(request(
            ReflectionMessageRequest::AllExtensionNumbersOfType("missing.Type".into()),
        ));
        assert!(matches!(
            response,
            ReflectionMessageResponse::ErrorResponse(ErrorResponse {
                error_code: STATUS_SYMBOL_NOT_FOUND,
                ..
            })
        ));

        let response = response_for(request(ReflectionMessageRequest::FileContainingExtension(
            ExtensionRequest {
                containing_type: "xray.app.stats.command.Stat".into(),
                extension_number: 100,
            },
        )));
        match response {
            ReflectionMessageResponse::ErrorResponse(error) => {
                assert_eq!(error.error_code, STATUS_SYMBOL_NOT_FOUND);
                assert!(error.error_message.contains("extension 100"));
            }
            _ => panic!("expected not found error"),
        }
    }

    #[test]
    fn reflection_v1_and_v1alpha_descriptors_are_served() {
        for version in ["v1", "v1alpha"] {
            let filename = format!("grpc/reflection/{version}/reflection.proto");
            let response = response_for(request(ReflectionMessageRequest::FileByFilename(
                filename.clone(),
            )));
            let files = decoded_files(&response);
            let root = &files[0];
            assert_eq!(root.name, filename);
            assert_eq!(root.package, format!("grpc.reflection.{version}"));
            assert_eq!(root.service[0].name, "ServerReflection");
            let method = &root.service[0].method[0];
            assert_eq!(method.name, "ServerReflectionInfo");
            assert!(method.client_streaming);
            assert!(method.server_streaming);
            assert_eq!(
                method.input_type,
                format!(".grpc.reflection.{version}.ServerReflectionRequest")
            );
            let response = response_for(request(ReflectionMessageRequest::FileContainingSymbol(
                format!("grpc.reflection.{version}.ServerReflection"),
            )));
            assert_eq!(decoded_files(&response)[0].name, filename);
        }
    }

    #[test]
    fn served_descriptors_cover_every_enabled_service() {
        let catalog = catalog();
        for service in [
            "xray.app.proxyman.command.HandlerService",
            "xray.app.stats.command.StatsService",
            "xray.app.router.command.RoutingService",
            "xray.app.log.command.LoggerService",
            "xray.core.app.observatory.command.ObservatoryService",
            "grpc.reflection.v1.ServerReflection",
            "grpc.reflection.v1alpha.ServerReflection",
        ] {
            let response = response_for(request(ReflectionMessageRequest::FileContainingSymbol(
                service.into(),
            )));
            assert!(
                matches!(
                    response,
                    ReflectionMessageResponse::FileDescriptorResponse(_)
                ),
                "missing descriptor for {service}"
            );
        }
        for file in &catalog.files {
            let decoded = FileDescriptorProto::decode(file.encoded.as_slice()).unwrap();
            assert_eq!(decoded.encode_to_vec(), file.encoded);
        }
    }
}
