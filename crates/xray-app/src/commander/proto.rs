//! Wire types for the Xray Commander API. TypedMessage uses a fully qualified
//! protobuf name, not the URL used by google.protobuf.Any.
use prost::Message;
use std::collections::{BTreeMap, HashMap};
use xray_config::geodata::{CIDR, Domain};

// Keep wire type and field number next to each Rust field, including the
// non-contiguous numbers in upstream's older settings messages.
macro_rules! messages {
    ($($name:ident { $($field:ident: $ty:ty => ($($wire:tt)*)),* $(,)? })*) => {
        $(#[derive(Clone, PartialEq, Message)]
        pub struct $name { $(#[prost($($wire)*)] pub $field: $ty,)* })*
    };
}

messages! {
    TypedMessage { r#type: String => (string, tag="1"), value: Vec<u8> => (bytes, tag="2") }
    User { level: u32 => (uint32, tag="1"), email: String => (string, tag="2"), account: Option<TypedMessage> => (message, optional, tag="3") }
    AddUserOperation { user: Option<User> => (message, optional, tag="1") }
    RemoveUserOperation { email: String => (string, tag="1") }
    InboundHandlerConfig {
        tag: String => (string, tag="1"),
        receiver_settings: Option<TypedMessage> => (message, optional, tag="2"),
        proxy_settings: Option<TypedMessage> => (message, optional, tag="3"),
    }
    OutboundHandlerConfig {
        tag: String => (string, tag="1"),
        sender_settings: Option<TypedMessage> => (message, optional, tag="2"),
        proxy_settings: Option<TypedMessage> => (message, optional, tag="3"),
        expire: i64 => (int64, tag="4"), comment: String => (string, tag="5"),
    }
    AddInboundRequest { inbound: Option<InboundHandlerConfig> => (message, optional, tag="1") }
    AddInboundResponse {}
    RemoveInboundRequest { tag: String => (string, tag="1") }
    RemoveInboundResponse {}
    AlterInboundRequest { tag: String => (string, tag="1"), operation: Option<TypedMessage> => (message, optional, tag="2") }
    AlterInboundResponse {}
    ListInboundsRequest { is_only_tags: bool => (bool, tag="1") }
    ListInboundsResponse { inbounds: Vec<InboundHandlerConfig> => (message, repeated, tag="1") }
    GetInboundUserRequest { tag: String => (string, tag="1"), email: String => (string, tag="2") }
    GetInboundUserResponse { users: Vec<User> => (message, repeated, tag="1") }
    GetInboundUsersCountResponse { count: i64 => (int64, tag="1") }
    AddOutboundRequest { outbound: Option<OutboundHandlerConfig> => (message, optional, tag="1") }
    AddOutboundResponse {}
    RemoveOutboundRequest { tag: String => (string, tag="1") }
    RemoveOutboundResponse {}
    AlterOutboundRequest { tag: String => (string, tag="1"), operation: Option<TypedMessage> => (message, optional, tag="2") }
    AlterOutboundResponse {}
    ListOutboundsRequest {}
    ListOutboundsResponse { outbounds: Vec<OutboundHandlerConfig> => (message, repeated, tag="1") }

    GetStatsRequest { name: String => (string, tag="1"), reset: bool => (bool, tag="2") }
    Stat { name: String => (string, tag="1"), value: i64 => (int64, tag="2") }
    GetStatsResponse { stat: Option<Stat> => (message, optional, tag="1") }
    QueryStatsRequest { pattern: String => (string, tag="1"), reset: bool => (bool, tag="2") }
    QueryStatsResponse { stat: Vec<Stat> => (message, repeated, tag="1") }
    SysStatsRequest {}
    SysStatsResponse {
        num_goroutine: u32 => (uint32, tag="1"), num_gc: u32 => (uint32, tag="2"),
        alloc: u64 => (uint64, tag="3"), total_alloc: u64 => (uint64, tag="4"),
        sys: u64 => (uint64, tag="5"), mallocs: u64 => (uint64, tag="6"),
        frees: u64 => (uint64, tag="7"), live_objects: u64 => (uint64, tag="8"),
        pause_total_ns: u64 => (uint64, tag="9"), uptime: u32 => (uint32, tag="10"),
    }
    GetStatsOnlineIpListResponse { name: String => (string, tag="1"), ips: HashMap<String,i64> => (map="string, int64", tag="2") }
    GetAllOnlineUsersRequest {}
    GetAllOnlineUsersResponse { users: Vec<String> => (string, repeated, tag="1") }
    OnlineIpEntry { ip: String => (string, tag="1"), last_seen: i64 => (int64, tag="2") }
    TrafficUserStat { uplink: i64 => (int64, tag="1"), downlink: i64 => (int64, tag="2") }
    UserStat {
        email: String => (string,tag="1"), ips: Vec<OnlineIpEntry> => (message,repeated,tag="2"),
        traffic: Option<TrafficUserStat> => (message,optional,tag="3"),
    }
    GetUsersStatsRequest { include_traffic: bool => (bool, tag="1"), reset: bool => (bool, tag="2") }
    GetUsersStatsResponse { users: Vec<UserStat> => (message,repeated,tag="1") }

    RestartLoggerRequest {}
    RestartLoggerResponse {}

    RoutingContext {
        inbound_tag: String => (string,tag="1"), network: i32 => (int32,tag="2"),
        source_ips: Vec<Vec<u8>> => (bytes,repeated,tag="3"), target_ips: Vec<Vec<u8>> => (bytes,repeated,tag="4"),
        source_port: u32 => (uint32,tag="5"), target_port: u32 => (uint32,tag="6"),
        target_domain: String => (string,tag="7"), protocol: String => (string,tag="8"), user: String => (string,tag="9"),
        attributes: HashMap<String,String> => (map="string, string",tag="10"),
        outbound_group_tags: Vec<String> => (string,repeated,tag="11"), outbound_tag: String => (string,tag="12"),
        local_ips: Vec<Vec<u8>> => (bytes,repeated,tag="13"), local_port: u32 => (uint32,tag="14"),
        vless_route: u32 => (uint32,tag="15"),
    }
    SubscribeRoutingStatsRequest { field_selectors: Vec<String> => (string,repeated,tag="1") }
    TestRouteRequest {
        routing_context: Option<RoutingContext> => (message,optional,tag="1"),
        field_selectors: Vec<String> => (string,repeated,tag="2"), publish_result: bool => (bool,tag="3"),
    }
    PrincipleTargetInfo { tag: Vec<String> => (string,repeated,tag="1") }
    OverrideInfo { target: String => (string,tag="2") }
    BalancerMsg {
        r#override: Option<OverrideInfo> => (message,optional,tag="5"),
        principle_target: Option<PrincipleTargetInfo> => (message,optional,tag="6"),
    }
    GetBalancerInfoRequest { tag: String => (string,tag="1") }
    GetBalancerInfoResponse { balancer: Option<BalancerMsg> => (message,optional,tag="1") }
    OverrideBalancerTargetRequest { balancer_tag: String => (string,tag="1"), target: String => (string,tag="2") }
    OverrideBalancerTargetResponse {}
    AddRuleRequest { config: Option<TypedMessage> => (message,optional,tag="1"), should_append: bool => (bool,tag="2") }
    AddRuleResponse {}
    RemoveRuleRequest { rule_tag: String => (string,tag="1") }
    RemoveRuleResponse {}
    ListRuleRequest {}
    ListRuleItem { tag: String => (string,tag="1"), rule_tag: String => (string,tag="2") }
    ListRuleResponse { rules: Vec<ListRuleItem> => (message,repeated,tag="1") }
}

impl TypedMessage {
    pub fn pack(name: impl Into<String>, message: &impl Message) -> Self {
        Self {
            r#type: name.into(),
            value: message.encode_to_vec(),
        }
    }
    pub fn unpack<M: Message + Default>(&self, name: &str) -> super::Rpc<M> {
        if self.r#type != name {
            return Err(super::invalid(format!("expected {name}")));
        }
        M::decode(self.value.as_slice()).map_err(super::invalid)
    }
}

messages! {
    IpOrDomain { address: Option<Host> => (oneof="Host", tags="1,2") }
    PortList { range: Vec<PortRange> => (message,repeated,tag="1") }
    PortRange { from: u32 => (uint32,tag="1"), to: u32 => (uint32,tag="2") }
    ServerEndpoint {
        address: Option<IpOrDomain> => (message,optional,tag="1"), port: u32 => (uint32,tag="2"),
        user: Option<User> => (message,optional,tag="3"),
    }
    ReceiverConfig {
        port_list: Option<PortList> => (message,optional,tag="1"), listen: Option<IpOrDomain> => (message,optional,tag="2"),
        stream_settings: Option<StreamConfig> => (message,optional,tag="3"), receive_original_destination: bool => (bool,tag="4"),
        sniffing_settings: Option<SniffingConfig> => (message,optional,tag="6"),
    }
    SenderConfig {
        via: Option<IpOrDomain> => (message,optional,tag="1"), stream_settings: Option<StreamConfig> => (message,optional,tag="2"),
        via_cidr: String => (string,tag="5"), target_strategy: i32 => (int32,tag="6"),
    }
    SniffingConfig {
        enabled: bool => (bool,tag="1"), destination_override: Vec<String> => (string,repeated,tag="2"),
        domains_excluded: Vec<DomainRule> => (message,repeated,tag="3"), metadata_only: bool => (bool,tag="4"),
        route_only: bool => (bool,tag="5"), ips_excluded: Vec<IpRule> => (message,repeated,tag="6"),
    }
    DomainRule { value: Option<DomainValue> => (oneof="DomainValue", tags="1,2") }
    IpRule { value: Option<IpValue> => (oneof="IpValue", tags="1,2") }
    GeoSiteRule { file: String => (string,tag="1"), code: String => (string,tag="2"), attrs: String => (string,tag="3") }
    GeoIpRule { file: String => (string,tag="1"), code: String => (string,tag="2"), reverse_match: bool => (bool,tag="3") }
    CidrRule { cidr: Option<CIDR> => (message,optional,tag="1"), reverse_match: bool => (bool,tag="2") }
    RouterConfig {
        domain_strategy: i32 => (int32,tag="1"), rule: Vec<RoutingRule> => (message,repeated,tag="2"),
        balancing_rule: Vec<BalancingRule> => (message,repeated,tag="3"), script: String => (string,tag="4"),
    }
    RoutingRule {
        target_tag: Option<TargetTag> => (oneof="TargetTag", tags="1,12"), domain: Vec<DomainRule> => (message,repeated,tag="2"),
        user_email: Vec<String> => (string,repeated,tag="7"), inbound_tag: Vec<String> => (string,repeated,tag="8"),
        protocol: Vec<String> => (string,repeated,tag="9"), ip: Vec<IpRule> => (message,repeated,tag="10"),
        source_ip: Vec<IpRule> => (message,repeated,tag="11"), networks: Vec<i32> => (int32,repeated,tag="13"),
        port_list: Option<PortList> => (message,optional,tag="14"), attributes: BTreeMap<String,String> => (btree_map="string, string",tag="15"),
        source_port_list: Option<PortList> => (message,optional,tag="16"), local_ip: Vec<IpRule> => (message,repeated,tag="17"),
        local_port_list: Option<PortList> => (message,optional,tag="18"), rule_tag: String => (string,tag="19"),
        vless_route_list: Option<PortList> => (message,optional,tag="20"), process: Vec<String> => (string,repeated,tag="21"),
        webhook: Option<WebhookConfig> => (message,optional,tag="22"), local_os: Vec<String> => (string,repeated,tag="23"),
    }
    WebhookConfig { url:String => (string,tag="1"), deduplication:u32 => (uint32,tag="2"), headers:BTreeMap<String,String> => (btree_map="string, string",tag="3") }
    BalancingRule {
        tag: String => (string,tag="1"), outbound_selector: Vec<String> => (string,repeated,tag="2"), strategy: String => (string,tag="3"),
        strategy_settings: Option<TypedMessage> => (message,optional,tag="4"), fallback_tag: String => (string,tag="5"),
    }
    StrategyWeight { regexp:bool => (bool,tag="1"), r#match:String => (string,tag="2"), value:f32 => (float,tag="3") }
    StrategyLeastLoadConfig {
        costs:Vec<StrategyWeight> => (message,repeated,tag="2"), baselines:Vec<i64> => (int64,repeated,tag="3"),
        expected:i32 => (int32,tag="4"), max_rtt:i64 => (int64,tag="5"), tolerance:f32 => (float,tag="6"),
    }
}

messages! {
    TransportConfig {
        protocol_name: String => (string, tag="3"),
        settings: Option<TypedMessage> => (message, optional, tag="2"),
    }
    StreamConfig {
        address: Option<IpOrDomain> => (message, optional, tag="8"),
        port: u32 => (uint32, tag="9"),
        protocol_name: String => (string, tag="5"),
        transport_settings: Vec<TransportConfig> => (message, repeated, tag="2"),
        security_type: String => (string, tag="3"),
        security_settings: Vec<TypedMessage> => (message, repeated, tag="4"),
        udpmasks: Vec<TypedMessage> => (message, repeated, tag="10"),
        tcpmasks: Vec<TypedMessage> => (message, repeated, tag="11"),
        quic_params: Option<QuicParams> => (message, optional, tag="12"),
        socket_settings: Option<SocketConfig> => (message, optional, tag="6"),
    }
    QuicParams {
        congestion: String => (string, tag="1"),
        bbr_profile: String => (string, tag="2"),
        brutal_up: u64 => (uint64, tag="3"),
        brutal_down: u64 => (uint64, tag="4"),
        brutal_disable_loss_compensation: bool => (bool, tag="5"),
        init_stream_receive_window: u64 => (uint64, tag="6"),
        max_stream_receive_window: u64 => (uint64, tag="7"),
        init_conn_receive_window: u64 => (uint64, tag="8"),
        max_conn_receive_window: u64 => (uint64, tag="9"),
        max_idle_timeout: i64 => (int64, tag="10"),
        keep_alive_period: i64 => (int64, tag="11"),
        disable_path_mtu_discovery: bool => (bool, tag="12"),
        disable_chrome_parrot: bool => (bool, tag="13"),
        disable_gso: bool => (bool, tag="14"),
        max_incoming_streams: i64 => (int64, tag="15"),
        disable_stateless_reset: bool => (bool, tag="16"),
    }
    CustomSockopt {
        system: String => (string, tag="1"),
        network: String => (string, tag="2"),
        level: String => (string, tag="3"),
        opt: String => (string, tag="4"),
        value: String => (string, tag="5"),
        r#type: String => (string, tag="6"),
    }
    SocketConfig {
        mark: i32 => (int32, tag="1"),
        tfo: i32 => (int32, tag="2"),
        tproxy: i32 => (int32, tag="3"),
        receive_original_dest_address: bool => (bool, tag="4"),
        accept_proxy_protocol: bool => (bool, tag="7"),
        domain_strategy: i32 => (int32, tag="8"),
        dialer_proxy: String => (string, tag="9"),
        tcp_keep_alive_interval: i32 => (int32, tag="10"),
        tcp_keep_alive_idle: i32 => (int32, tag="11"),
        tcp_congestion: String => (string, tag="12"),
        interface: String => (string, tag="13"),
        v6only: bool => (bool, tag="14"),
        tcp_window_clamp: i32 => (int32, tag="15"),
        tcp_user_timeout: i32 => (int32, tag="16"),
        tcp_max_seg: i32 => (int32, tag="17"),
        penetrate: bool => (bool, tag="18"),
        tcp_mptcp: bool => (bool, tag="19"),
        custom_sockopt: Vec<CustomSockopt> => (message, repeated, tag="20"),
        address_port_strategy: i32 => (int32, tag="21"),
        happy_eyeballs: Option<HappyEyeballsConfigProto> => (message, optional, tag="22"),
        trusted_x_forwarded_for: Vec<String> => (string, repeated, tag="23"),
    }
    HappyEyeballsConfigProto {
        prioritize_ipv6: bool => (bool, tag="1"),
        interleave: u32 => (uint32, tag="2"),
        try_delay_ms: u64 => (uint64, tag="3"),
        max_concurrent_try: u32 => (uint32, tag="4"),
    }
    HeadersHttpVersion { value: String => (string, tag="1") }
    HeadersHttpMethod { value: String => (string, tag="1") }
    HeadersHttpStatus {
        code: String => (string, tag="1"),
        reason: String => (string, tag="2"),
    }
    HeadersHttpHeader {
        name: String => (string, tag="1"),
        value: Vec<String> => (string, repeated, tag="2"),
    }
    HeadersHttpRequest {
        version: Option<HeadersHttpVersion> => (message, optional, tag="1"),
        method: Option<HeadersHttpMethod> => (message, optional, tag="2"),
        uri: Vec<String> => (string, repeated, tag="3"),
        header: Vec<HeadersHttpHeader> => (message, repeated, tag="4"),
    }
    HeadersHttpResponse {
        version: Option<HeadersHttpVersion> => (message, optional, tag="1"),
        status: Option<HeadersHttpStatus> => (message, optional, tag="2"),
        header: Vec<HeadersHttpHeader> => (message, repeated, tag="3"),
    }
    HeadersHttpConfig {
        request: Option<HeadersHttpRequest> => (message, optional, tag="1"),
        response: Option<HeadersHttpResponse> => (message, optional, tag="2"),
    }
    RawConfigProto {
        header_settings: Option<TypedMessage> => (message, optional, tag="2"),
        accept_proxy_protocol: bool => (bool, tag="3"),
    }
    KcpConfigProto {
        mtu: u32 => (uint32, tag="1"),
        tti: u32 => (uint32, tag="2"),
        uplink_capacity: u32 => (uint32, tag="3"),
        downlink_capacity: u32 => (uint32, tag="4"),
        cwnd_multiplier: u32 => (uint32, tag="5"),
        max_sending_window: u32 => (uint32, tag="6"),
    }
    WsConfigProto {
        host: String => (string, tag="1"),
        path: String => (string, tag="2"),
        header: HashMap<String, String> => (map="string, string", tag="3"),
        accept_proxy_protocol: bool => (bool, tag="4"),
        ed: u32 => (uint32, tag="5"),
        heartbeat_period: u32 => (uint32, tag="6"),
    }
    GrpcConfigProto {
        authority: String => (string, tag="1"),
        service_name: String => (string, tag="2"),
        multi_mode: bool => (bool, tag="3"),
        idle_timeout: i32 => (int32, tag="4"),
        health_check_timeout: i32 => (int32, tag="5"),
        permit_without_stream: bool => (bool, tag="6"),
        initial_windows_size: i32 => (int32, tag="7"),
        user_agent: String => (string, tag="8"),
    }
    HttpUpgradeConfigProto {
        host: String => (string, tag="1"),
        path: String => (string, tag="2"),
        header: HashMap<String, String> => (map="string, string", tag="3"),
        accept_proxy_protocol: bool => (bool, tag="4"),
        ed: u32 => (uint32, tag="5"),
    }
    SplitHttpRangeProto {
        from: i32 => (int32, tag="1"),
        to: i32 => (int32, tag="2"),
    }
    SplitHttpXmuxProto {
        max_concurrency: Option<SplitHttpRangeProto> => (message, optional, tag="1"),
        max_connections: Option<SplitHttpRangeProto> => (message, optional, tag="2"),
        c_max_reuse_times: Option<SplitHttpRangeProto> => (message, optional, tag="3"),
        h_max_request_times: Option<SplitHttpRangeProto> => (message, optional, tag="4"),
        h_max_reusable_secs: Option<SplitHttpRangeProto> => (message, optional, tag="5"),
        h_keep_alive_period: i64 => (int64, tag="6"),
    }
    SplitHttpConfigProto {
        host: String => (string, tag="1"),
        path: String => (string, tag="2"),
        mode: String => (string, tag="3"),
        headers: HashMap<String, String> => (map="string, string", tag="4"),
        x_padding_bytes: Option<SplitHttpRangeProto> => (message, optional, tag="5"),
        no_grpc_header: bool => (bool, tag="6"),
        no_sse_header: bool => (bool, tag="7"),
        sc_max_each_post_bytes: Option<SplitHttpRangeProto> => (message, optional, tag="8"),
        sc_min_posts_interval_ms: Option<SplitHttpRangeProto> => (message, optional, tag="9"),
        sc_max_buffered_posts: i64 => (int64, tag="10"),
        sc_stream_up_server_secs: Option<SplitHttpRangeProto> => (message, optional, tag="11"),
        xmux: Option<SplitHttpXmuxProto> => (message, optional, tag="12"),
        download_settings: Option<StreamConfig> => (message, optional, tag="13"),
        x_padding_obfs_mode: bool => (bool, tag="14"),
        x_padding_key: String => (string, tag="15"),
        x_padding_header: String => (string, tag="16"),
        x_padding_placement: String => (string, tag="17"),
        x_padding_method: String => (string, tag="18"),
        uplink_http_method: String => (string, tag="19"),
        session_id_placement: String => (string, tag="20"),
        session_id_key: String => (string, tag="21"),
        seq_placement: String => (string, tag="22"),
        seq_key: String => (string, tag="23"),
        uplink_data_placement: String => (string, tag="24"),
        uplink_data_key: String => (string, tag="25"),
        uplink_chunk_size: Option<SplitHttpRangeProto> => (message, optional, tag="26"),
        server_max_header_bytes: i32 => (int32, tag="27"),
        session_id_table: String => (string, tag="28"),
        session_id_length: Option<SplitHttpRangeProto> => (message, optional, tag="29"),
        h2_params: Vec<u8> => (bytes, tag="30"),
    }
    TlsCertificateProto {
        certificate: Vec<u8> => (bytes, tag="1"),
        key: Vec<u8> => (bytes, tag="2"),
        usage: i32 => (int32, tag="3"),
        ocsp_stapling: u64 => (uint64, tag="4"),
        certificate_path: String => (string, tag="5"),
        key_path: String => (string, tag="6"),
        one_time_loading: bool => (bool, tag="7"),
        build_chain: bool => (bool, tag="8"),
    }
    TlsConfigProto {
        certificate: Vec<TlsCertificateProto> => (message, repeated, tag="2"),
        server_name: String => (string, tag="3"),
        next_protocol: Vec<String> => (string, repeated, tag="4"),
        enable_session_resumption: bool => (bool, tag="5"),
        disable_system_root: bool => (bool, tag="6"),
        min_version: String => (string, tag="7"),
        max_version: String => (string, tag="8"),
        cipher_suites: String => (string, tag="9"),
        fingerprint: String => (string, tag="11"),
        reject_unknown_sni: bool => (bool, tag="12"),
        master_key_log: String => (string, tag="15"),
        curve_preferences: Vec<String> => (string, repeated, tag="16"),
        verify_peer_cert_by_name: Vec<String> => (string, repeated, tag="17"),
        ech_server_keys: Vec<u8> => (bytes, tag="18"),
        ech_config_list: String => (string, tag="19"),
        ech_socket_settings: Option<SocketConfig> => (message, optional, tag="21"),
        pinned_peer_cert_sha256: Vec<Vec<u8>> => (bytes, repeated, tag="22"),
        use_system_ca: bool => (bool, tag="23"),
    }
    RealityLimitFallbackProto {
        after_bytes: u64 => (uint64, tag="1"),
        bytes_per_sec: u64 => (uint64, tag="2"),
        burst_bytes_per_sec: u64 => (uint64, tag="3"),
    }
    RealityConfigProto {
        show: bool => (bool, tag="1"),
        dest: String => (string, tag="2"),
        r#type: String => (string, tag="3"),
        xver: u64 => (uint64, tag="4"),
        server_names: Vec<String> => (string, repeated, tag="5"),
        private_key: Vec<u8> => (bytes, tag="6"),
        min_client_ver: Vec<u8> => (bytes, tag="7"),
        max_client_ver: Vec<u8> => (bytes, tag="8"),
        max_time_diff: u64 => (uint64, tag="9"),
        short_ids: Vec<Vec<u8>> => (bytes, repeated, tag="10"),
        mldsa65_seed: Vec<u8> => (bytes, tag="11"),
        limit_fallback_upload: Option<RealityLimitFallbackProto> => (message, optional, tag="12"),
        limit_fallback_download: Option<RealityLimitFallbackProto> => (message, optional, tag="13"),
        fingerprint: String => (string, tag="21"),
        server_name: String => (string, tag="22"),
        public_key: Vec<u8> => (bytes, tag="23"),
        short_id: Vec<u8> => (bytes, tag="24"),
        mldsa65_verify: Vec<u8> => (bytes, tag="25"),
        spider_x: String => (string, tag="26"),
        spider_y: Vec<i64> => (int64, repeated, tag="27"),
        master_key_log: String => (string, tag="31"),
    }

    FallbackProto {
        name: String => (string, tag="1"),
        alpn: String => (string, tag="2"),
        path: String => (string, tag="3"),
        r#type: String => (string, tag="4"),
        dest: String => (string, tag="5"),
        xver: u64 => (uint64, tag="6"),
    }
    VlessReverseProto {
        tag: String => (string, tag="1"),
        sniffing: Option<SniffingConfig> => (message, optional, tag="2"),
    }
    VlessAccountProto {
        id: String => (string, tag="1"),
        flow: String => (string, tag="2"),
        encryption: String => (string, tag="3"),
        xor_mode: u32 => (uint32, tag="4"),
        seconds: u32 => (uint32, tag="5"),
        padding: String => (string, tag="6"),
        reverse: Option<VlessReverseProto> => (message, optional, tag="7"),
        testpre: u32 => (uint32, tag="8"),
        testseed: Vec<u32> => (uint32, repeated, tag="9"),
    }
    VlessMultiplexProto {
        max_inner_conns: i32 => (int32, tag="1"),
        xudp_max_inner_conns: i32 => (int32, tag="2"),
        xudp_proxy_udp443: String => (string, tag="3"),
        max_reuse_times: i32 => (int32, tag="4"),
        xudp_max_reuse_times: i32 => (int32, tag="5"),
    }
    VlessInboundConfigProto {
        users: Vec<User> => (message, repeated, tag="1"),
        fallbacks: Vec<FallbackProto> => (message, repeated, tag="2"),
        decryption: String => (string, tag="3"),
        xor_mode: u32 => (uint32, tag="4"),
        seconds_from: i64 => (int64, tag="5"),
        seconds_to: i64 => (int64, tag="6"),
        padding: String => (string, tag="7"),
    }
    VlessOutboundConfigProto {
        vnext: Option<ServerEndpoint> => (message, optional, tag="1"),
        multiplex: Option<VlessMultiplexProto> => (message, optional, tag="2"),
    }
    SecurityConfigProto { r#type: i32 => (int32, tag="1") }
    VmessAccountProto {
        id: String => (string, tag="1"),
        security_settings: Option<SecurityConfigProto> => (message, optional, tag="3"),
        tests_enabled: String => (string, tag="4"),
    }
    VmessDefaultConfigProto { level: u32 => (uint32, tag="2") }
    VmessInboundConfigProto {
        user: Vec<User> => (message, repeated, tag="1"),
        default: Option<VmessDefaultConfigProto> => (message, optional, tag="2"),
    }
    VmessOutboundConfigProto {
        receiver: Option<ServerEndpoint> => (message, optional, tag="1"),
        multiplex: Option<VlessMultiplexProto> => (message, optional, tag="2"),
    }
    TrojanAccountProto { password: String => (string, tag="1") }
    TrojanServerConfigProto {
        users: Vec<User> => (message, repeated, tag="1"),
        fallbacks: Vec<FallbackProto> => (message, repeated, tag="2"),
    }
    TrojanClientConfigProto { server: Option<ServerEndpoint> => (message, optional, tag="1") }
    ShadowsocksAccountProto {
        password: String => (string, tag="1"),
        cipher_type: i32 => (int32, tag="2"),
        iv_check: bool => (bool, tag="3"),
    }
    ShadowsocksServerConfigProto {
        users: Vec<User> => (message, repeated, tag="1"),
        network: Vec<i32> => (int32, repeated, tag="2"),
    }
    ShadowsocksClientConfigProto { server: Option<ServerEndpoint> => (message, optional, tag="1") }
    Shadowsocks2022ServerConfigProto {
        method: String => (string, tag="1"),
        key: String => (string, tag="2"),
        email: String => (string, tag="3"),
        level: i32 => (int32, tag="4"),
        network: Vec<i32> => (int32, repeated, tag="5"),
    }
    Shadowsocks2022MultiUserServerConfigProto {
        method: String => (string, tag="1"),
        key: String => (string, tag="2"),
        users: Vec<User> => (message, repeated, tag="3"),
        network: Vec<i32> => (int32, repeated, tag="4"),
    }
    Shadowsocks2022RelayDestinationProto {
        key: String => (string, tag="1"),
        address: Option<IpOrDomain> => (message, optional, tag="2"),
        port: u32 => (uint32, tag="3"),
        email: String => (string, tag="4"),
        level: i32 => (int32, tag="5"),
    }
    Shadowsocks2022RelayServerConfigProto {
        method: String => (string, tag="1"),
        key: String => (string, tag="2"),
        destinations: Vec<Shadowsocks2022RelayDestinationProto> => (message, repeated, tag="3"),
        network: Vec<i32> => (int32, repeated, tag="4"),
    }
    Shadowsocks2022AccountProto { key: String => (string, tag="1") }
    Shadowsocks2022ClientConfigProto {
        address: Option<IpOrDomain> => (message, optional, tag="1"),
        port: u32 => (uint32, tag="2"),
        method: String => (string, tag="3"),
        key: String => (string, tag="4"),
    }
    SocksAccountProto {
        username: String => (string, tag="1"),
        password: String => (string, tag="2"),
    }
    SocksServerConfigProto {
        auth_type: i32 => (int32, tag="1"),
        accounts: HashMap<String, String> => (map="string, string", tag="2"),
        address: Option<IpOrDomain> => (message, optional, tag="3"),
        udp_enabled: bool => (bool, tag="4"),
        user_level: u32 => (uint32, tag="6"),
    }
    SocksClientConfigProto { server: Option<ServerEndpoint> => (message, optional, tag="1") }
    HttpServerConfigProto {
        accounts: HashMap<String, String> => (map="string, string", tag="2"),
        allow_transparent: bool => (bool, tag="3"),
        user_level: u32 => (uint32, tag="4"),
    }
    HttpAccountProto {
        username: String => (string, tag="1"),
        password: String => (string, tag="2"),
    }
    HttpHeaderProto {
        key: String => (string, tag="1"),
        value: String => (string, tag="2"),
    }
    HttpClientConfigProto {
        server: Option<ServerEndpoint> => (message, optional, tag="1"),
        header: Vec<HttpHeaderProto> => (message, repeated, tag="2"),
    }
    DokodemoConfigProto {
        rewrite_address: Option<IpOrDomain> => (message, optional, tag="1"),
        rewrite_port: u32 => (uint32, tag="2"),
        port_map: HashMap<String, String> => (map="string, string", tag="3"),
        follow_redirect: bool => (bool, tag="5"),
        user_level: u32 => (uint32, tag="6"),
        allowed_networks: Vec<i32> => (int32, repeated, tag="7"),
    }
    FreedomRangeProto {
        min: u64 => (uint64, tag="1"),
        max: u64 => (uint64, tag="2"),
    }
    FreedomReplyProto {
        r#type: String => (string, tag="1"),
        custom_response_data: Vec<u8> => (bytes, tag="2"),
    }
    FreedomFragmentProto {
        packets_from: u64 => (uint64, tag="1"),
        packets_to: u64 => (uint64, tag="2"),
        length_min: u64 => (uint64, tag="3"),
        length_max: u64 => (uint64, tag="4"),
        interval_min: u64 => (uint64, tag="5"),
        interval_max: u64 => (uint64, tag="6"),
        max_split_min: u64 => (uint64, tag="7"),
        max_split_max: u64 => (uint64, tag="8"),
    }
    FreedomNoiseProto {
        length_min: u64 => (uint64, tag="1"),
        length_max: u64 => (uint64, tag="2"),
        delay_min: u64 => (uint64, tag="3"),
        delay_max: u64 => (uint64, tag="4"),
        packet: Vec<u8> => (bytes, tag="5"),
        apply_to: String => (string, tag="6"),
    }
    FreedomFirewallConfigProto {
        action: i32 => (int32, tag="1"),
        networks: Vec<i32> => (int32, repeated, tag="2"),
        port_list: Option<PortList> => (message, optional, tag="3"),
        ip: Vec<IpRule> => (message, repeated, tag="4"),
        delay: Option<FreedomRangeProto> => (message, optional, tag="5"),
        log_level: Option<i32> => (int32, optional, tag="6"),
        reply: Option<FreedomReplyProto> => (message, optional, tag="7"),
    }
    FreedomDestinationOverrideProto { server: Option<ServerEndpoint> => (message, optional, tag="1") }
    FreedomConfigProto {
        domain_strategy: i32 => (int32, tag="1"),
        destination_override: Option<FreedomDestinationOverrideProto> => (message, optional, tag="3"),
        user_level: u32 => (uint32, tag="4"),
        fragment: Option<FreedomFragmentProto> => (message, optional, tag="5"),
        noises: Vec<FreedomNoiseProto> => (message, repeated, tag="7"),
        firewall: Vec<FreedomFirewallConfigProto> => (message, repeated, tag="8"),
    }
    LoopbackConfigProto {
        inbound_tag: String => (string, tag="1"),
        sniffing: Option<SniffingConfig> => (message, optional, tag="2"),
    }
    WireguardPeerConfigProto {
        public_key: String => (string, tag="1"),
        pre_shared_key: String => (string, tag="2"),
        endpoint: String => (string, tag="3"),
        keep_alive: String => (string, tag="4"),
        allowed_ips: Vec<String> => (string, repeated, tag="5"),
        relay_key: String => (string, tag="6"),
        relay_path: String => (string, tag="7"),
    }
    WireguardDeviceConfigProto {
        secret_key: String => (string, tag="1"),
        endpoint: Vec<String> => (string, repeated, tag="2"),
        peers: Vec<WireguardPeerConfigProto> => (message, repeated, tag="3"),
        mtu: i32 => (int32, tag="4"),
        users: Vec<User> => (message, repeated, tag="5"),
        reserved: Vec<u8> => (bytes, tag="6"),
        is_client: bool => (bool, tag="8"),
        no_kernel_tun: bool => (bool, tag="9"),
        dns: Vec<String> => (string, repeated, tag="10"),
        amnezia_options: BTreeMap<String, String> => (btree_map="string, string", tag="11"),
    }

    Endpoint {
        network: i32 => (int32, tag="1"),
        address: Option<IpOrDomain> => (message, optional, tag="2"),
        port: u32 => (uint32, tag="3"),
    }
    DnsRuleConfigProto {
        action: i32 => (int32, tag="1"),
        q_type: Vec<i32> => (int32, repeated, tag="2"),
        domain: Vec<DomainRule> => (message, repeated, tag="3"),
        r_code: u32 => (uint32, tag="4"),
    }
    DnsConfigProto {
        user_level: u32 => (uint32, tag="1"),
        rule: Vec<DnsRuleConfigProto> => (message, repeated, tag="2"),
        rewrite_server: Option<Endpoint> => (message, optional, tag="3"),
    }

    HysteriaAccountProto { auth: String => (string, tag="1") }
    HysteriaClientConfigProto { server: Option<ServerEndpoint> => (message, optional, tag="1") }
    HysteriaServerConfigProto { users: Vec<User> => (message, repeated, tag="1") }

    MasqueAccountProto { password: String => (string, tag="1") }
    MasqueClientConfigProto {
        server: Option<ServerEndpoint> => (message, optional, tag="1"),
        remote_dns: Vec<String> => (string, repeated, tag="2"),
    }
    MasqueServerConfigProto {
        users: Vec<User> => (message, repeated, tag="1"),
        address: Vec<String> => (string, repeated, tag="2"),
        mtu: u32 => (uint32, tag="3"),
    }

    TunConfigProto {
        name: String => (string, tag="1"),
        mtu: u32 => (uint32, tag="2"),
        gateway: Vec<String> => (string, repeated, tag="3"),
        dns: Vec<String> => (string, repeated, tag="4"),
        user_level: u32 => (uint32, tag="5"),
        auto_system_routing_table: Vec<String> => (string, repeated, tag="6"),
        auto_outbounds_interface: String => (string, tag="7"),
        desc: String => (string, tag="8"),
        auto_system_dns_to_gateway: bool => (bool, tag="9"),
        auto_system_wfp_block_leak: Vec<String> => (string, repeated, tag="10"),
        guid: String => (string, tag="11"),
    }

    HysteriaTransportConfigProto {
        auth: String => (string, tag="2"),
        udp_idle_timeout: i64 => (int64, tag="3"),
        masq_type: String => (string, tag="4"),
        masq_file: String => (string, tag="5"),
        masq_url: String => (string, tag="6"),
        masq_url_rewrite_host: bool => (bool, tag="7"),
        masq_url_x_forwarded: bool => (bool, tag="8"),
        masq_url_insecure: bool => (bool, tag="9"),
        masq_string: String => (string, tag="10"),
        masq_string_headers: HashMap<String, String> => (map="string, string", tag="11"),
        masq_string_status_code: i32 => (int32, tag="12"),
    }
    MasqueWarpProto {
        private_key: Vec<u8> => (bytes, tag="1"),
        public_key: Vec<u8> => (bytes, tag="2"),
        address: Vec<String> => (string, repeated, tag="3"),
    }
    MasqueTransportConfigProto {
        host: String => (string, tag="1"),
        path: String => (string, tag="2"),
        headers: HashMap<String, String> => (map="string, string", tag="3"),
        warp: Option<MasqueWarpProto> => (message, optional, tag="4"),
        xmux: Option<SplitHttpXmuxProto> => (message, optional, tag="5"),
    }
    XDriveS3ConfigProto {
        endpoint: String => (string, tag="1"),
        region: String => (string, tag="2"),
        bucket: String => (string, tag="3"),
        path_style: bool => (bool, tag="4"),
    }
    XDriveTransportConfigProto {
        remote_folder: String => (string, tag="1"),
        service: String => (string, tag="2"),
        secrets: Vec<String> => (string, repeated, tag="3"),
        segment_bytes: u32 => (uint32, tag="4"),
        flush_interval_ms: u32 => (uint32, tag="5"),
        poll_interval_ms: u32 => (uint32, tag="6"),
        max_poll_interval_ms: u32 => (uint32, tag="7"),
        session_ttl_seconds: u32 => (uint32, tag="8"),
        concurrency: u32 => (uint32, tag="9"),
        eager_window_ms: u32 => (uint32, tag="10"),
        hole_timeout_ms: u32 => (uint32, tag="11"),
        template: String => (string, tag="12"),
        xmux: Option<SplitHttpXmuxProto> => (message, optional, tag="13"),
        s3: Option<XDriveS3ConfigProto> => (message, optional, tag="14"),
    }

    FilterConfigProto {
        blocked_source_ips: Vec<IpRule> => (message, repeated, tag="1"),
        allowed_source_ips: Vec<IpRule> => (message, repeated, tag="2"),
    }
    FragmentMaskConfigProto {
        packets_from: i64 => (int64, tag="1"),
        packets_to: i64 => (int64, tag="2"),
        max_split_min: i64 => (int64, tag="7"),
        max_split_max: i64 => (int64, tag="8"),
        lengths_min: Vec<i64> => (int64, repeated, tag="9"),
        lengths_max: Vec<i64> => (int64, repeated, tag="10"),
        delays_min: Vec<i64> => (int64, repeated, tag="11"),
        delays_max: Vec<i64> => (int64, repeated, tag="12"),
    }
    NoiseSegmentProto {
        kind: i32 => (int32, tag="1"),
        bytes: Vec<u8> => (bytes, tag="2"),
        min_size: i64 => (int64, tag="3"),
        max_size: i64 => (int64, tag="4"),
    }
    NoiseItemProto {
        rand_min: i64 => (int64, tag="1"),
        rand_max: i64 => (int64, tag="2"),
        rand_range_min: i32 => (int32, tag="3"),
        rand_range_max: i32 => (int32, tag="4"),
        packet: Vec<u8> => (bytes, tag="5"),
        delay_min: i64 => (int64, tag="6"),
        delay_max: i64 => (int64, tag="7"),
        segments: Vec<NoiseSegmentProto> => (message, repeated, tag="8"),
    }
    NoiseConfigProto {
        reset_min: i64 => (int64, tag="1"),
        reset_max: i64 => (int64, tag="2"),
        items: Vec<NoiseItemProto> => (message, repeated, tag="3"),
        script: String => (string, tag="4"),
    }
    ProxyProtocolConfigProto { version: u32 => (uint32, tag="1") }
    HeaderCustomExprProto {
        op: String => (string, tag="1"),
        args: Vec<HeaderCustomExprArgProto> => (message, repeated, tag="2"),
    }
    HeaderCustomExprArgProto {
        value: Option<HeaderCustomExprArgValue> => (oneof="HeaderCustomExprArgValue", tags="1,2,3,4,5"),
    }
    HeaderCustomTcpItemProto {
        delay_min: i64 => (int64, tag="1"),
        delay_max: i64 => (int64, tag="2"),
        rand: i32 => (int32, tag="3"),
        rand_min: i32 => (int32, tag="4"),
        rand_max: i32 => (int32, tag="5"),
        packet: Vec<u8> => (bytes, tag="6"),
        save: String => (string, tag="7"),
        r#var: String => (string, tag="8"),
        expr: Option<HeaderCustomExprProto> => (message, optional, tag="9"),
    }
    HeaderCustomTcpSequenceProto {
        sequence: Vec<HeaderCustomTcpItemProto> => (message, repeated, tag="1"),
    }
    HeaderCustomTcpConfigProto {
        clients: Vec<HeaderCustomTcpSequenceProto> => (message, repeated, tag="1"),
        servers: Vec<HeaderCustomTcpSequenceProto> => (message, repeated, tag="2"),
        errors: Vec<HeaderCustomTcpSequenceProto> => (message, repeated, tag="3"),
    }
    HeaderCustomUdpItemProto {
        rand: i32 => (int32, tag="1"),
        rand_min: i32 => (int32, tag="2"),
        rand_max: i32 => (int32, tag="3"),
        packet: Vec<u8> => (bytes, tag="4"),
        save: String => (string, tag="5"),
        r#var: String => (string, tag="6"),
        expr: Option<HeaderCustomExprProto> => (message, optional, tag="7"),
    }
    HeaderCustomUdpConfigProto {
        client: Vec<HeaderCustomUdpItemProto> => (message, repeated, tag="1"),
        server: Vec<HeaderCustomUdpItemProto> => (message, repeated, tag="2"),
    }
    HeaderCustomUdpStandaloneConfigProto {
        client: Vec<HeaderCustomUdpItemProto> => (message, repeated, tag="1"),
        server: Vec<HeaderCustomUdpItemProto> => (message, repeated, tag="2"),
    }
    MkcpAes128GcmConfigProto { password: String => (string, tag="1") }
    MkcpHeaderConfigProto {
        id: i32 => (int32, tag="1"),
        domain: String => (string, tag="2"),
    }
    MkcpOriginalConfigProto {}
    SalamanderConfigProto { password: String => (string, tag="1") }
    SalamanderGeckoConfigProto {
        password: String => (string, tag="1"),
        min_packet_size: i32 => (int32, tag="2"),
        max_packet_size: i32 => (int32, tag="3"),
    }
    SudokuConfigProto {
        password: String => (string, tag="1"),
        ascii: String => (string, tag="2"),
        custom_table: String => (string, tag="3"),
        padding_min: u32 => (uint32, tag="4"),
        padding_max: u32 => (uint32, tag="5"),
        custom_tables: Vec<String> => (string, repeated, tag="7"),
    }
    XdnsDomainProto {
        name: String => (string, tag="1"),
        len_limit: i32 => (int32, tag="2"),
        label_limit: i32 => (int32, tag="3"),
        types: Vec<i32> => (int32, repeated, tag="4"),
        edns0: i32 => (int32, tag="5"),
        alphabet: String => (string, tag="6"),
    }
    XdnsResolverProto {
        r#type: String => (string, tag="1"),
        addr: String => (string, tag="2"),
        worker: i32 => (int32, tag="3"),
        tls_config: Option<TlsConfigProto> => (message, optional, tag="4"),
        quic_config: Option<QuicParams> => (message, optional, tag="5"),
    }
    XdnsConfigProto {
        domains: Vec<XdnsDomainProto> => (message, repeated, tag="1"),
        resolvers: Vec<XdnsResolverProto> => (message, repeated, tag="2"),
        extra_poll: i32 => (int32, tag="3"),
    }
    XicmpConfigProto {
        dgram: bool => (bool, tag="1"),
        ips: Vec<String> => (string, repeated, tag="2"),
    }
    RealmPortMappingProto {
        enabled: bool => (bool, tag="1"),
        timeout: i64 => (int64, tag="2"),
        lifetime: i64 => (int64, tag="3"),
    }
    RealmConfigProto {
        scheme: String => (string, tag="1"),
        host: String => (string, tag="2"),
        port: String => (string, tag="3"),
        token: String => (string, tag="4"),
        id: String => (string, tag="5"),
        stun_servers: Vec<String> => (string, repeated, tag="6"),
        tls_config: Option<TlsConfigProto> => (message, optional, tag="7"),
        ip_mode: String => (string, tag="8"),
        port_mapping: Option<RealmPortMappingProto> => (message, optional, tag="9"),
    }
    UdphopConfigProto {
        local: bool => (bool, tag="2"),
        remote: bool => (bool, tag="3"),
        remote_once: bool => (bool, tag="4"),
        interval_min: i64 => (int64, tag="5"),
        interval_max: i64 => (int64, tag="6"),
        remote_ips: Vec<String> => (string, repeated, tag="7"),
        remote_ports: Vec<u32> => (uint32, repeated, tag="8"),
    }
    TurnServerProto {
        server: String => (string, tag="1"),
        username: String => (string, tag="2"),
        password: String => (string, tag="3"),
    }
    TurnConfigProto {
        servers: Vec<TurnServerProto> => (message, repeated, tag="1"),
        timeout: i64 => (int64, tag="2"),
        lifetime: i64 => (int64, tag="3"),
        idle: i64 => (int64, tag="4"),
        disable_channel_bind: bool => (bool, tag="5"),
    }
    XmcProfileProto {
        username: String => (string, tag="1"),
        uuid: Vec<u8> => (bytes, tag="2"),
        textures_value: String => (string, tag="3"),
        textures_signature: String => (string, tag="4"),
    }
    XmcYggdrasilAllowProto {
        uuid: Vec<u8> => (bytes, tag="1"),
        name: String => (string, tag="2"),
    }
    XmcYggdrasilProto {
        api: String => (string, tag="1"),
        username: String => (string, tag="2"),
        password: String => (string, tag="3"),
        player: String => (string, tag="4"),
        allow: Vec<XmcYggdrasilAllowProto> => (message, repeated, tag="5"),
    }
    XmcPaddingProto {
        length_min: i64 => (int64, tag="1"),
        length_max: i64 => (int64, tag="2"),
        direction: i32 => (int32, tag="3"),
        delay_min: i64 => (int64, tag="4"),
        delay_max: i64 => (int64, tag="5"),
    }
    XmcConfigProto {
        password: String => (string, tag="1"),
        rsa_private_key: Vec<u8> => (bytes, tag="8"),
        rsa_public_key: Vec<u8> => (bytes, tag="9"),
        hostname: String => (string, tag="10"),
        profiles: Vec<XmcProfileProto> => (message, repeated, tag="11"),
        paddings: Vec<XmcPaddingProto> => (message, repeated, tag="12"),
        yggdrasil: Option<XmcYggdrasilProto> => (message, optional, tag="13"),
        no_padding: bool => (bool, tag="14"),
        data_channel: String => (string, tag="15"),
        padding_channel: String => (string, tag="16"),
        protocol_version: u32 => (uint32, tag="17"),
    }
}

messages! {
    ObservationResult { status: Vec<OutboundStatus> => (message, repeated, tag="1") }
    HealthPingMeasurementResult {
        all: i64 => (int64, tag="1"),
        fail: i64 => (int64, tag="2"),
        deviation: i64 => (int64, tag="3"),
        average: i64 => (int64, tag="4"),
        max: i64 => (int64, tag="5"),
        min: i64 => (int64, tag="6"),
    }
    OutboundStatus {
        alive: bool => (bool, tag="1"),
        delay: i64 => (int64, tag="2"),
        last_error_reason: String => (string, tag="3"),
        outbound_tag: String => (string, tag="4"),
        last_seen_time: i64 => (int64, tag="5"),
        last_try_time: i64 => (int64, tag="6"),
        health_ping: Option<HealthPingMeasurementResult> => (message, optional, tag="7"),
    }
    ProbeResult {
        alive: bool => (bool, tag="1"),
        delay: i64 => (int64, tag="2"),
        last_error_reason: String => (string, tag="3"),
    }
    Intensity { probe_interval: u32 => (uint32, tag="1") }
    ObservatoryConfigProto {
        subject_selector: Vec<String> => (string, repeated, tag="2"),
        probe_url: String => (string, tag="3"),
        probe_interval: i64 => (int64, tag="4"),
        enable_concurrency: bool => (bool, tag="5"),
    }
    GetOutboundStatusRequest {}
    GetOutboundStatusResponse {
        status: Option<ObservationResult> => (message, optional, tag="1"),
    }
    ObservatoryCommandConfig {}

    ReflectionConfig {}

    ExtensionRequest {
        containing_type: String => (string, tag="1"),
        extension_number: i32 => (int32, tag="2"),
    }
    ServerReflectionRequest {
        host: String => (string, tag="1"),
        message_request: Option<ReflectionMessageRequest> => (oneof="ReflectionMessageRequest", tags="3,4,5,6,7"),
    }
    FileDescriptorResponse {
        file_descriptor_proto: Vec<Vec<u8>> => (bytes, repeated, tag="1"),
    }
    ExtensionNumberResponse {
        base_type_name: String => (string, tag="1"),
        extension_number: Vec<i32> => (int32, repeated, tag="2"),
    }
    ServiceResponse { name: String => (string, tag="1") }
    ListServiceResponse {
        service: Vec<ServiceResponse> => (message, repeated, tag="1"),
    }
    ErrorResponse {
        error_code: i32 => (int32, tag="1"),
        error_message: String => (string, tag="2"),
    }
    ServerReflectionResponse {
        valid_host: String => (string, tag="1"),
        original_request: Option<ServerReflectionRequest> => (message, optional, tag="2"),
        message_response: Option<ReflectionMessageResponse> => (oneof="ReflectionMessageResponse", tags="4,5,6,7"),
    }
}

#[derive(Clone, PartialEq, prost::Oneof)]
pub enum Host {
    #[prost(bytes, tag = "1")]
    Ip(Vec<u8>),
    #[prost(string, tag = "2")]
    Domain(String),
}
#[derive(Clone, PartialEq, prost::Oneof)]
pub enum TargetTag {
    #[prost(string, tag = "1")]
    Tag(String),
    #[prost(string, tag = "12")]
    BalancingTag(String),
}
#[derive(Clone, PartialEq, prost::Oneof)]
pub enum DomainValue {
    #[prost(message, tag = "1")]
    Geosite(GeoSiteRule),
    #[prost(message, tag = "2")]
    Custom(Domain),
}
#[derive(Clone, PartialEq, prost::Oneof)]
pub enum IpValue {
    #[prost(message, tag = "1")]
    Geoip(GeoIpRule),
    #[prost(message, tag = "2")]
    Custom(CidrRule),
}
#[derive(Clone, PartialEq, prost::Oneof)]
pub enum HeaderCustomExprArgValue {
    #[prost(bytes, tag = "1")]
    Bytes(Vec<u8>),
    #[prost(uint64, tag = "2")]
    U64(u64),
    #[prost(string, tag = "3")]
    Var(String),
    #[prost(string, tag = "4")]
    Metadata(String),
    #[prost(message, tag = "5")]
    Expr(HeaderCustomExprProto),
}
#[derive(Clone, PartialEq, prost::Oneof)]
pub enum ReflectionMessageRequest {
    #[prost(string, tag = "3")]
    FileByFilename(String),
    #[prost(string, tag = "4")]
    FileContainingSymbol(String),
    #[prost(message, tag = "5")]
    FileContainingExtension(ExtensionRequest),
    #[prost(string, tag = "6")]
    AllExtensionNumbersOfType(String),
    #[prost(string, tag = "7")]
    ListServices(String),
}
#[derive(Clone, PartialEq, prost::Oneof)]
pub enum ReflectionMessageResponse {
    #[prost(message, tag = "4")]
    FileDescriptorResponse(FileDescriptorResponse),
    #[prost(message, tag = "5")]
    ExtensionNumberResponse(ExtensionNumberResponse),
    #[prost(message, tag = "6")]
    ListServicesResponse(ListServiceResponse),
    #[prost(message, tag = "7")]
    ErrorResponse(ErrorResponse),
}

#[cfg(test)]
mod tests {
    use super::*;
    use prost::Message;

    #[test]
    fn stream_quic_params_wire_tag_and_roundtrip() {
        let minimal = QuicParams {
            congestion: "x".into(),
            ..Default::default()
        };
        assert_eq!(
            minimal.encode_to_vec(),
            vec![0x0a, 0x01, b'x'],
            "congestion must be field 1"
        );
        let stream = StreamConfig {
            quic_params: Some(minimal.clone()),
            ..Default::default()
        };
        assert_eq!(
            stream.encode_to_vec(),
            vec![0x62, 0x03, 0x0a, 0x01, b'x'],
            "quic_params must be field 12"
        );
        let decoded = StreamConfig::decode(stream.encode_to_vec().as_slice()).unwrap();
        assert_eq!(decoded.quic_params, Some(minimal));

        let params = QuicParams {
            congestion: "bbr".into(),
            bbr_profile: "standard".into(),
            brutal_up: 1_250_000,
            brutal_down: 2_500_000,
            brutal_disable_loss_compensation: true,
            init_stream_receive_window: 1,
            max_stream_receive_window: 2,
            init_conn_receive_window: 3,
            max_conn_receive_window: 4,
            max_idle_timeout: 5,
            keep_alive_period: 6,
            disable_path_mtu_discovery: true,
            disable_chrome_parrot: true,
            disable_gso: true,
            max_incoming_streams: 7,
            disable_stateless_reset: true,
        };
        let bytes = params.encode_to_vec();
        assert_eq!(QuicParams::decode(bytes.as_slice()).unwrap(), params);
    }

    #[test]
    fn tls_ech_socket_settings_wire_tag() {
        let tls = TlsConfigProto {
            ech_socket_settings: Some(SocketConfig {
                mark: 7,
                ..Default::default()
            }),
            ..Default::default()
        };
        assert_eq!(
            tls.encode_to_vec(),
            vec![0xaa, 0x01, 0x02, 0x08, 0x07],
            "ech_socket_settings must be field 21"
        );
        let decoded = TlsConfigProto::decode(tls.encode_to_vec().as_slice()).unwrap();
        assert_eq!(decoded.ech_socket_settings.unwrap().mark, 7);
    }

    #[test]
    fn reality_spider_y_wire_tag() {
        let reality = RealityConfigProto {
            spider_y: vec![1, 2],
            ..Default::default()
        };
        assert_eq!(
            reality.encode_to_vec(),
            vec![0xda, 0x01, 0x02, 0x01, 0x02],
            "spider_y must be packed field 27"
        );
        let decoded = RealityConfigProto::decode(reality.encode_to_vec().as_slice()).unwrap();
        assert_eq!(decoded.spider_y, vec![1, 2]);
    }

    #[test]
    fn observatory_messages_roundtrip() {
        let response = GetOutboundStatusResponse {
            status: Some(ObservationResult {
                status: vec![OutboundStatus {
                    alive: true,
                    delay: 12,
                    last_error_reason: "boom".into(),
                    outbound_tag: "direct".into(),
                    last_seen_time: 100,
                    last_try_time: 90,
                    health_ping: Some(HealthPingMeasurementResult {
                        all: 3,
                        fail: 1,
                        deviation: 2,
                        average: 10,
                        max: 20,
                        min: 4,
                    }),
                }],
            }),
        };
        let bytes = response.encode_to_vec();
        assert_eq!(
            GetOutboundStatusResponse::decode(bytes.as_slice()).unwrap(),
            response
        );
        assert_eq!(
            OutboundStatus {
                alive: true,
                ..Default::default()
            }
            .encode_to_vec(),
            vec![0x08, 0x01]
        );
    }

    #[test]
    fn dns_outbound_messages_roundtrip() {
        let config = DnsConfigProto {
            user_level: 2,
            rule: vec![DnsRuleConfigProto {
                action: 3,
                q_type: vec![1, 28],
                domain: vec![DomainRule {
                    value: Some(DomainValue::Custom(Domain {
                        Type: 0,
                        Value: "example.com".into(),
                        Attribute: Vec::new(),
                    })),
                }],
                r_code: 0,
            }],
            rewrite_server: Some(Endpoint {
                network: 3,
                address: Some(IpOrDomain {
                    address: Some(Host::Domain("1.1.1.1".into())),
                }),
                port: 53,
            }),
        };
        let bytes = config.encode_to_vec();
        assert_eq!(DnsConfigProto::decode(bytes.as_slice()).unwrap(), config);
    }

    #[test]
    fn reflection_messages_roundtrip() {
        let request = ServerReflectionRequest {
            host: "127.0.0.1:8080".into(),
            message_request: Some(ReflectionMessageRequest::ListServices(String::new())),
        };
        let response = ServerReflectionResponse {
            valid_host: "127.0.0.1:8080".into(),
            original_request: Some(request.clone()),
            message_response: Some(ReflectionMessageResponse::ListServicesResponse(
                ListServiceResponse {
                    service: vec![ServiceResponse {
                        name: "xray.app.stats.command.StatsService".into(),
                    }],
                },
            )),
        };
        let bytes = response.encode_to_vec();
        assert_eq!(
            ServerReflectionResponse::decode(bytes.as_slice()).unwrap(),
            response
        );
        let bytes = request.encode_to_vec();
        assert_eq!(
            ServerReflectionRequest::decode(bytes.as_slice()).unwrap(),
            request
        );
    }

    #[test]
    fn finalmask_messages_roundtrip() {
        let noise = NoiseConfigProto {
            reset_min: 1,
            reset_max: 2,
            items: vec![NoiseItemProto {
                rand_min: 3,
                rand_max: 4,
                rand_range_min: 5,
                rand_range_max: 6,
                packet: vec![7, 8],
                delay_min: 9,
                delay_max: 10,
                segments: vec![NoiseSegmentProto {
                    kind: 1,
                    bytes: vec![11],
                    min_size: 12,
                    max_size: 13,
                }],
            }],
            script: "return".into(),
        };
        let bytes = noise.encode_to_vec();
        assert_eq!(NoiseConfigProto::decode(bytes.as_slice()).unwrap(), noise);

        let expr = HeaderCustomExprProto {
            op: "xor".into(),
            args: vec![
                HeaderCustomExprArgProto {
                    value: Some(HeaderCustomExprArgValue::Var("a".into())),
                },
                HeaderCustomExprArgProto {
                    value: Some(HeaderCustomExprArgValue::Expr(HeaderCustomExprProto {
                        op: "u64".into(),
                        args: vec![HeaderCustomExprArgProto {
                            value: Some(HeaderCustomExprArgValue::U64(9)),
                        }],
                    })),
                },
            ],
        };
        let bytes = expr.encode_to_vec();
        assert_eq!(
            HeaderCustomExprProto::decode(bytes.as_slice()).unwrap(),
            expr
        );

        let xmc = XmcConfigProto {
            password: "pw".into(),
            hostname: "example.com".into(),
            paddings: vec![XmcPaddingProto {
                length_min: 1,
                length_max: 2,
                direction: 1,
                delay_min: 3,
                delay_max: 4,
            }],
            no_padding: false,
            data_channel: "xmc:data".into(),
            padding_channel: "xmc:pad".into(),
            protocol_version: 777,
            ..Default::default()
        };
        let bytes = xmc.encode_to_vec();
        assert_eq!(XmcConfigProto::decode(bytes.as_slice()).unwrap(), xmc);
    }
}
