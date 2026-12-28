#![allow(non_snake_case)]
use super::{
    Int32Range,
    types::{address, destination, list_map, one_or_many, option_destination, strings},
};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

merged_config! {
    #[derive(Debug, Clone, Default, Serialize)]
    #[serde(default)]
    pub struct StreamConfig {
        #[serde(rename = "address", deserialize_with = "address")]
        pub Address: String,
        #[serde(rename = "port")]
        pub Port: u16,
        #[serde(rename = "network", deserialize_with = "network")]
        pub Network: String,
        #[serde(
            rename = "method",
            default,
            deserialize_with = "option_network",
            skip_serializing
        )]
        pub Method: Option<String>,
        #[serde(rename = "security", deserialize_with = "lowercase")]
        pub Security: String,
        #[serde(rename = "tlsSettings")]
        pub TLSSettings: Option<TLSConfig>,
        #[serde(rename = "realitySettings")]
        pub REALITYSettings: Option<REALITYConfig>,
        #[serde(rename = "rawSettings")]
        pub RAWSettings: Option<TCPConfig>,
        #[serde(rename = "tcpSettings", default, skip_serializing)]
        pub TCPSettings: Option<TCPConfig>,
        #[serde(rename = "kcpSettings")]
        pub KCPSettings: Option<KCPConfig>,
        #[serde(rename = "wsSettings")]
        pub WSSettings: Option<WebSocketConfig>,
        #[serde(rename = "grpcSettings")]
        pub GRPCSettings: Option<GRPCConfig>,
        #[serde(rename = "httpupgradeSettings")]
        pub HTTPUPGRADESettings: Option<HttpUpgradeConfig>,
        #[serde(rename = "xhttpSettings", deserialize_with = "split_http")]
        pub XHTTPSettings: Option<SplitHTTPConfig>,
        #[serde(
            rename = "splithttpSettings",
            default,
            deserialize_with = "split_http",
            skip_serializing
        )]
        pub SplitHTTPSettings: Option<SplitHTTPConfig>,
        #[serde(rename = "sockopt")]
        pub SocketSettings: Option<SocketConfig>,
        #[serde(rename = "finalmask")]
        pub FinalMask: Option<Value>,
        #[serde(rename = "hysteriaSettings")]
        pub HysteriaSettings: Option<Box<HysteriaConfig>>,
        #[serde(rename = "masqueSettings")]
        pub MASQUESettings: Option<Box<MasqueConfig>>,
        #[serde(rename = "xdriveSettings")]
        pub XDRIVESettings: Option<Box<XDriveConfig>>,
    }
    raw StreamSettingsRaw;
    merge |raw, out, keys| {
        let _ = (&raw, &keys);
        if let Some(method) = out.Method.take() {
            out.Network = method;
        }
        if out.RAWSettings.is_none() {
            out.RAWSettings = out.TCPSettings.take();
        }
        if out.XHTTPSettings.is_none() {
            out.XHTTPSettings = out.SplitHTTPSettings.take();
        }
    }
}

fn lowercase<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    let mut name = String::deserialize(d)?;
    name.make_ascii_lowercase();
    Ok(name)
}

fn normalize_network(name: &str) -> String {
    match name {
        "tcp" => "raw".into(),
        "splithttp" => "xhttp".into(),
        "websocket" => "ws".into(),
        "mkcp" => "kcp".into(),
        _ => name.to_string(),
    }
}

fn network<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    let name = lowercase(d)?;
    Ok(normalize_network(&name))
}

fn option_network<'de, D: Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    Ok(Option::<String>::deserialize(d)?.map(|name| normalize_network(&name.to_ascii_lowercase())))
}

fn split_http<'de, D: Deserializer<'de>>(d: D) -> Result<Option<SplitHTTPConfig>, D::Error> {
    let Some(mut config) = Option::<SplitHTTPConfig>::deserialize(d)? else {
        return Ok(None);
    };
    if let Some(mut extra) = config.Extra.take() {
        extra.Host = config.Host;
        extra.Path = config.Path;
        extra.Mode = config.Mode;
        config = *extra;
    }
    Ok(Some(config))
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SocketConfig {
    #[serde(rename = "dialerProxy")]
    pub DialerProxy: String,
    #[serde(rename = "mark")]
    pub Mark: i32,
    #[serde(rename = "tcpFastOpen", deserialize_with = "tcp_fast_open")]
    pub TFO: i32,
    #[serde(rename = "tcpNoDelay", skip_serializing)]
    pub tcp_no_delay: Option<bool>,
    #[serde(rename = "tproxy")]
    pub TProxy: String,
    #[serde(rename = "receiveOriginalDestAddress")]
    pub ReceiveOriginalDestAddress: bool,
    #[serde(rename = "acceptProxyProtocol")]
    pub AcceptProxyProtocol: bool,
    #[serde(rename = "domainStrategy")]
    pub DomainStrategy: String,
    #[serde(rename = "tcpKeepAliveInterval")]
    pub TCPKeepAliveInterval: i32,
    #[serde(rename = "tcpKeepAliveIdle")]
    pub TCPKeepAliveIdle: i32,
    #[serde(rename = "tcpCongestion")]
    pub TCPCongestion: String,
    #[serde(rename = "tcpWindowClamp")]
    pub TCPWindowClamp: i32,
    #[serde(rename = "tcpMaxSeg")]
    pub TCPMaxSeg: i32,
    #[serde(rename = "penetrate")]
    pub Penetrate: bool,
    #[serde(rename = "tcpUserTimeout")]
    pub TCPUserTimeout: i32,
    #[serde(rename = "v6only")]
    pub V6only: bool,
    #[serde(rename = "interface")]
    pub Interface: String,
    #[serde(rename = "tcpMptcp")]
    pub TcpMptcp: bool,
    #[serde(rename = "customSockopt")]
    pub CustomSockopt: Vec<CustomSockoptConfig>,
    #[serde(rename = "addressPortStrategy")]
    pub AddressPortStrategy: String,
    #[serde(rename = "happyEyeballs")]
    pub HappyEyeballsSettings: HappyEyeballsConfig,
    #[serde(rename = "trustedXForwardedFor")]
    pub TrustedXForwardedFor: Vec<String>,
}

fn tcp_fast_open<'de, D: Deserializer<'de>>(d: D) -> Result<i32, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Setting {
        Enabled(bool),
        Queue(i64),
    }
    Ok(match Option::<Setting>::deserialize(d)? {
        Some(Setting::Enabled(true)) => 256,
        Some(Setting::Enabled(false)) => -1,
        Some(Setting::Queue(n)) => n.clamp(i32::MIN.into(), i32::MAX.into()) as i32,
        None => 0,
    })
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct CustomSockoptConfig {
    #[serde(rename = "system")]
    pub System: String,
    #[serde(rename = "network")]
    pub Network: String,
    #[serde(rename = "level")]
    pub Level: String,
    #[serde(rename = "opt")]
    pub Opt: String,
    #[serde(rename = "value")]
    pub Value: String,
    #[serde(rename = "type")]
    pub Type: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct HappyEyeballsConfig {
    #[serde(rename = "prioritizeIPv6", alias = "prioritizeIpv6")]
    pub PrioritizeIPv6: bool,
    #[serde(rename = "tryDelayMs")]
    pub TryDelayMs: u64,
    #[serde(rename = "interleave")]
    pub Interleave: u32,
    #[serde(rename = "maxConcurrentTry")]
    pub MaxConcurrentTry: u32,
}

impl Default for HappyEyeballsConfig {
    fn default() -> Self {
        Self {
            PrioritizeIPv6: false,
            TryDelayMs: 0,
            Interleave: 1,
            MaxConcurrentTry: 4,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct TLSConfig {
    #[serde(rename = "allowInsecure")]
    pub AllowInsecure: bool,
    #[serde(rename = "certificates")]
    pub Certs: Vec<TLSCertConfig>,
    #[serde(rename = "serverName")]
    pub ServerName: String,
    #[serde(rename = "alpn", deserialize_with = "strings")]
    pub ALPN: Vec<String>,
    #[serde(rename = "enableSessionResumption")]
    pub EnableSessionResumption: bool,
    #[serde(rename = "disableSystemRoot")]
    pub DisableSystemRoot: bool,
    #[serde(rename = "minVersion")]
    pub MinVersion: String,
    #[serde(rename = "maxVersion")]
    pub MaxVersion: String,
    #[serde(rename = "cipherSuites")]
    pub CipherSuites: String,
    #[serde(rename = "fingerprint")]
    pub Fingerprint: String,
    #[serde(rename = "rejectUnknownSni", alias = "rejectUnknownSNI")]
    pub RejectUnknownSNI: bool,
    #[serde(rename = "curvePreferences", deserialize_with = "strings")]
    pub CurvePreferences: Vec<String>,
    #[serde(rename = "masterKeyLog")]
    pub MasterKeyLog: String,
    #[serde(rename = "pinnedPeerCertSha256", deserialize_with = "strings")]
    pub PinnedPeerCertSha256: Vec<String>,
    #[serde(
        rename = "pinnedPeerCertificateChainSha256",
        deserialize_with = "strings",
        skip_serializing
    )]
    pub pinned_peer_certificate_chain_sha256: Vec<String>,
    #[serde(rename = "verifyPeerCertByName", deserialize_with = "strings")]
    pub VerifyPeerCertByName: Vec<String>,
    #[serde(rename = "echServerKeys")]
    pub ECHServerKeys: String,
    #[serde(rename = "echConfigList")]
    pub ECHConfigList: String,
    #[serde(rename = "echSockopt")]
    pub ECHSocketSettings: Option<Box<SocketConfig>>,
    #[serde(rename = "useSystemCA", alias = "useSystemCa")]
    pub UseSystemCA: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct TLSCertConfig {
    #[serde(rename = "certificateFile")]
    pub CertFile: String,
    #[serde(rename = "certificate", deserialize_with = "one_or_many")]
    pub CertStr: Vec<String>,
    #[serde(rename = "keyFile")]
    pub KeyFile: String,
    #[serde(rename = "key", deserialize_with = "one_or_many")]
    pub KeyStr: Vec<String>,
    #[serde(rename = "usage")]
    pub Usage: String,
    #[serde(rename = "ocspStapling")]
    pub OcspStapling: u64,
    #[serde(rename = "oneTimeLoading")]
    pub OneTimeLoading: bool,
    #[serde(rename = "buildChain")]
    pub BuildChain: bool,
}

merged_config! {
    #[derive(Debug, Clone, Default, Serialize)]
    #[serde(default)]
    pub struct REALITYConfig {
        #[serde(rename = "masterKeyLog")]
        pub MasterKeyLog: String,
        #[serde(rename = "show")]
        pub Show: bool,
        #[serde(
            rename = "dest",
            deserialize_with = "destination",
            skip_serializing_if = "String::is_empty"
        )]
        pub Dest: String,
        #[serde(
            rename = "target",
            default,
            deserialize_with = "option_destination",
            skip_serializing
        )]
        pub Target: Option<String>,
        #[serde(rename = "type")]
        pub Type: String,
        #[serde(rename = "xver")]
        pub Xver: u64,
        #[serde(rename = "serverNames")]
        pub ServerNames: Vec<String>,
        #[serde(rename = "privateKey")]
        pub PrivateKey: String,
        #[serde(rename = "minClientVer")]
        pub MinClientVer: String,
        #[serde(rename = "maxClientVer")]
        pub MaxClientVer: String,
        #[serde(rename = "maxTimeDiff")]
        pub MaxTimeDiff: u64,
        #[serde(rename = "shortIds", alias = "shortIDs")]
        pub ShortIds: Vec<String>,
        #[serde(rename = "mldsa65Seed")]
        pub Mldsa65Seed: String,
        #[serde(rename = "limitFallbackUpload")]
        pub LimitFallbackUpload: LimitFallback,
        #[serde(rename = "limitFallbackDownload")]
        pub LimitFallbackDownload: LimitFallback,
        #[serde(rename = "fingerprint")]
        pub Fingerprint: String,
        #[serde(rename = "serverName")]
        pub ServerName: String,
        #[serde(rename = "publicKey")]
        pub PublicKey: String,
        #[serde(rename = "password", default, skip_serializing)]
        pub Password: String,
        #[serde(rename = "shortId", alias = "shortID")]
        pub ShortId: String,
        #[serde(rename = "mldsa65Verify")]
        pub Mldsa65Verify: String,
        #[serde(rename = "spiderX")]
        pub SpiderX: String,
        #[serde(rename = "spiderY", skip_serializing_if = "Vec::is_empty")]
        pub SpiderY: Vec<i64>,
    }
    raw RealityConfigRaw;
    merge |raw, out, keys| {
        let _ = (&raw, &keys);
        if let Some(target) = out.Target.take() {
            out.Dest = target;
        }
        if !out.Password.is_empty() {
            out.PublicKey = std::mem::take(&mut out.Password);
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct LimitFallback {
    #[serde(rename = "AfterBytes")]
    pub AfterBytes: u64,
    #[serde(rename = "BytesPerSec")]
    pub BytesPerSec: u64,
    #[serde(rename = "BurstBytesPerSec")]
    pub BurstBytesPerSec: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct TCPConfig {
    #[serde(rename = "header")]
    pub HeaderConfig: Option<HeaderConfig>,
    #[serde(rename = "acceptProxyProtocol")]
    pub AcceptProxyProtocol: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct HeaderConfig {
    #[serde(rename = "type")]
    pub Type: String,
    #[serde(rename = "domain")]
    pub Domain: String,
    #[serde(rename = "request")]
    pub Request: Option<Box<HttpHeaderConfig>>,
    #[serde(rename = "response")]
    pub Response: Option<Box<HttpHeaderConfig>>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct HttpHeaderConfig {
    #[serde(rename = "version")]
    pub Version: String,
    #[serde(rename = "method")]
    pub Method: String,
    #[serde(rename = "path", deserialize_with = "strings")]
    pub Path: Vec<String>,
    #[serde(rename = "status")]
    pub Status: String,
    #[serde(rename = "reason")]
    pub Reason: String,
    #[serde(rename = "headers", deserialize_with = "list_map")]
    pub Headers: BTreeMap<String, Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct KCPConfig {
    #[serde(skip)]
    pub udp_masks: Vec<Mask>,
    #[serde(rename = "mtu")]
    pub Mtu: u32,
    #[serde(rename = "tti")]
    pub Tti: u32,
    #[serde(rename = "uplinkCapacity")]
    pub UpCap: u32,
    #[serde(rename = "downlinkCapacity")]
    pub DownCap: u32,
    #[serde(rename = "cwndMultiplier")]
    pub CwndMultiplier: u32,
    #[serde(rename = "maxSendingWindow")]
    pub MaxSendingWindow: u32,
    #[serde(rename = "header")]
    pub HeaderConfig: Option<HeaderConfig>,
    #[serde(rename = "seed")]
    pub Seed: Option<String>,
    #[serde(rename = "congestion", skip_serializing)]
    pub congestion: bool,
    #[serde(rename = "readBufferSize", skip_serializing)]
    pub read_buffer_size: Option<u32>,
    #[serde(rename = "writeBufferSize", skip_serializing)]
    pub write_buffer_size: Option<u32>,
}

impl Default for KCPConfig {
    fn default() -> Self {
        Self {
            udp_masks: Vec::new(),
            Mtu: 1350,
            Tti: 50,
            UpCap: 5,
            DownCap: 20,
            CwndMultiplier: 1,
            MaxSendingWindow: 2 * 1024 * 1024,
            HeaderConfig: None,
            Seed: None,
            congestion: false,
            read_buffer_size: None,
            write_buffer_size: None,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct WebSocketConfig {
    #[serde(rename = "host")]
    pub Host: String,
    #[serde(rename = "path")]
    pub Path: String,
    #[serde(rename = "headers")]
    pub Headers: BTreeMap<String, String>,
    #[serde(rename = "acceptProxyProtocol")]
    pub AcceptProxyProtocol: bool,
    #[serde(rename = "heartbeatPeriod")]
    pub HeartbeatPeriod: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct GRPCConfig {
    #[serde(rename = "authority")]
    pub Authority: String,
    #[serde(rename = "serviceName")]
    pub ServiceName: String,
    #[serde(rename = "multiMode")]
    pub MultiMode: bool,
    #[serde(rename = "idle_timeout", alias = "idleTimeout")]
    pub IdleTimeout: i32,
    #[serde(rename = "health_check_timeout", alias = "healthCheckTimeout")]
    pub HealthCheckTimeout: i32,
    #[serde(rename = "permit_without_stream", alias = "permitWithoutStream")]
    pub PermitWithoutStream: bool,
    #[serde(
        rename = "initial_windows_size",
        alias = "initialWindowsSize",
        alias = "initial_window_size"
    )]
    pub InitialWindowsSize: i32,
    #[serde(rename = "user_agent", alias = "userAgent")]
    pub UserAgent: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct HttpUpgradeConfig {
    #[serde(rename = "host")]
    pub Host: String,
    #[serde(rename = "path")]
    pub Path: String,
    #[serde(rename = "headers")]
    pub Headers: BTreeMap<String, String>,
    #[serde(rename = "acceptProxyProtocol")]
    pub AcceptProxyProtocol: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SplitHTTPConfig {
    #[serde(rename = "host")]
    pub Host: String,
    #[serde(rename = "path")]
    pub Path: String,
    #[serde(rename = "mode")]
    pub Mode: String,
    #[serde(rename = "headers")]
    pub Headers: BTreeMap<String, String>,
    #[serde(rename = "xPaddingBytes")]
    pub XPaddingBytes: Int32Range,
    #[serde(rename = "xPaddingObfsMode")]
    pub XPaddingObfsMode: bool,
    #[serde(rename = "xPaddingKey")]
    pub XPaddingKey: String,
    #[serde(rename = "xPaddingHeader")]
    pub XPaddingHeader: String,
    #[serde(rename = "xPaddingPlacement")]
    pub XPaddingPlacement: String,
    #[serde(rename = "xPaddingMethod")]
    pub XPaddingMethod: String,
    #[serde(rename = "uplinkHTTPMethod", alias = "uplinkHttpMethod")]
    pub UplinkHTTPMethod: String,
    #[serde(rename = "sessionIDPlacement", alias = "sessionIdPlacement")]
    pub SessionIDPlacement: String,
    #[serde(rename = "sessionIDKey", alias = "sessionIdKey")]
    pub SessionIDKey: String,
    #[serde(rename = "sessionIDTable", alias = "sessionIdTable")]
    pub SessionIDTable: String,
    #[serde(rename = "sessionIDLength", alias = "sessionIdLength")]
    pub SessionIDLength: Int32Range,
    #[serde(rename = "seqPlacement")]
    pub SeqPlacement: String,
    #[serde(rename = "seqKey")]
    pub SeqKey: String,
    #[serde(rename = "uplinkDataPlacement")]
    pub UplinkDataPlacement: String,
    #[serde(rename = "uplinkDataKey")]
    pub UplinkDataKey: String,
    #[serde(rename = "uplinkChunkSize")]
    pub UplinkChunkSize: Int32Range,
    #[serde(rename = "noGRPCHeader", alias = "noGrpcHeader")]
    pub NoGRPCHeader: bool,
    #[serde(rename = "noSSEHeader", alias = "noSseHeader")]
    pub NoSSEHeader: bool,
    #[serde(rename = "scMaxEachPostBytes")]
    pub ScMaxEachPostBytes: Int32Range,
    #[serde(rename = "scMinPostsIntervalMs")]
    pub ScMinPostsIntervalMs: Int32Range,
    #[serde(rename = "scMaxBufferedPosts")]
    pub ScMaxBufferedPosts: i64,
    #[serde(rename = "scStreamUpServerSecs")]
    pub ScStreamUpServerSecs: Int32Range,
    #[serde(rename = "serverMaxHeaderBytes")]
    pub ServerMaxHeaderBytes: i32,
    #[serde(rename = "xmux")]
    pub Xmux: XmuxConfig,
    #[serde(rename = "downloadSettings")]
    pub DownloadSettings: Option<Box<StreamConfig>>,
    #[serde(rename = "h2Params")]
    pub H2Params: Option<Value>,
    #[serde(rename = "extra", skip_serializing_if = "Option::is_none")]
    pub Extra: Option<Box<SplitHTTPConfig>>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct XmuxConfig {
    #[serde(rename = "maxConcurrency")]
    pub MaxConcurrency: Int32Range,
    #[serde(rename = "maxConnections")]
    pub MaxConnections: Int32Range,
    #[serde(rename = "cMaxReuseTimes")]
    pub CMaxReuseTimes: Int32Range,
    #[serde(rename = "hMaxRequestTimes")]
    pub HMaxRequestTimes: Int32Range,
    #[serde(rename = "hMaxReusableSecs")]
    pub HMaxReusableSecs: Int32Range,
    #[serde(rename = "hKeepAlivePeriod")]
    pub HKeepAlivePeriod: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct HysteriaConfig {
    #[serde(rename = "version")]
    pub Version: i32,
    #[serde(rename = "auth")]
    pub Auth: String,
    #[serde(rename = "udpIdleTimeout")]
    pub UdpIdleTimeout: i64,
    #[serde(rename = "masquerade")]
    pub Masquerade: Masquerade,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Masquerade {
    #[serde(rename = "type")]
    pub Type: String,
    #[serde(rename = "dir")]
    pub Dir: String,
    #[serde(rename = "url")]
    pub Url: String,
    #[serde(rename = "rewriteHost")]
    pub RewriteHost: bool,
    #[serde(rename = "xForwarded")]
    pub XForwarded: bool,
    #[serde(rename = "insecure")]
    pub Insecure: bool,
    #[serde(rename = "content")]
    pub Content: String,
    #[serde(rename = "headers")]
    pub Headers: BTreeMap<String, String>,
    #[serde(rename = "statusCode")]
    pub StatusCode: i32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct MasqueConfig {
    #[serde(rename = "host")]
    pub Host: String,
    #[serde(rename = "path")]
    pub Path: String,
    #[serde(rename = "user")]
    pub User: String,
    #[serde(rename = "pass")]
    pub Pass: String,
    #[serde(rename = "headers")]
    pub Headers: BTreeMap<String, String>,
    #[serde(rename = "warp")]
    pub Warp: Option<MasqueWarpConfig>,
    #[serde(rename = "xmux")]
    pub Xmux: XmuxConfig,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct MasqueWarpConfig {
    #[serde(rename = "privateKey")]
    pub PrivateKey: String,
    #[serde(rename = "publicKey")]
    pub PublicKey: String,
    #[serde(rename = "address")]
    pub Address: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct XDriveConfig {
    #[serde(rename = "remoteFolder")]
    pub RemoteFolder: String,
    #[serde(rename = "service")]
    pub Service: String,
    #[serde(rename = "secrets")]
    pub Secrets: Vec<String>,
    #[serde(rename = "segmentBytes")]
    pub SegmentBytes: u32,
    #[serde(rename = "flushIntervalMs")]
    pub FlushIntervalMs: u32,
    #[serde(rename = "pollIntervalMs")]
    pub PollIntervalMs: u32,
    #[serde(rename = "maxPollIntervalMs")]
    pub MaxPollIntervalMs: u32,
    #[serde(rename = "sessionTtlSeconds")]
    pub SessionTTLSeconds: u32,
    #[serde(rename = "concurrency")]
    pub Concurrency: u32,
    #[serde(rename = "eagerWindowMs")]
    pub EagerWindowMs: u32,
    #[serde(rename = "holeTimeoutMs")]
    pub HoleTimeoutMs: u32,
    #[serde(rename = "template")]
    pub Template: Option<Value>,
    #[serde(rename = "s3")]
    pub S3: Option<XDriveS3Config>,
    #[serde(rename = "xmux")]
    pub Xmux: XmuxConfig,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct XDriveS3Config {
    #[serde(rename = "endpoint")]
    pub Endpoint: String,
    #[serde(rename = "region")]
    pub Region: String,
    #[serde(rename = "bucket")]
    pub Bucket: String,
    #[serde(rename = "pathStyle")]
    pub PathStyle: Option<bool>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct FinalMask {
    #[serde(rename = "tcp")]
    pub Tcp: Vec<Mask>,
    #[serde(rename = "udp")]
    pub Udp: Vec<Mask>,
    #[serde(rename = "quicParams")]
    pub QuicParams: Option<QuicParamsConfig>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Mask {
    #[serde(rename = "type")]
    pub Type: String,
    #[serde(rename = "settings")]
    pub Settings: Value,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct QuicParamsConfig {
    #[serde(rename = "congestion")]
    pub Congestion: String,
    #[serde(rename = "debug")]
    pub Debug: bool,
    #[serde(rename = "bbrProfile")]
    pub BbrProfile: String,
    #[serde(rename = "brutalUp")]
    pub BrutalUp: Value,
    #[serde(rename = "brutalDown")]
    pub BrutalDown: Value,
    #[serde(rename = "brutalDisableLossCompensation")]
    pub BrutalDisableLossCompensation: bool,
    #[serde(rename = "initStreamReceiveWindow")]
    pub InitStreamReceiveWindow: u64,
    #[serde(rename = "maxStreamReceiveWindow")]
    pub MaxStreamReceiveWindow: u64,
    #[serde(rename = "initConnectionReceiveWindow")]
    pub InitConnectionReceiveWindow: u64,
    #[serde(rename = "maxConnectionReceiveWindow")]
    pub MaxConnectionReceiveWindow: u64,
    #[serde(rename = "maxIdleTimeout")]
    pub MaxIdleTimeout: i64,
    #[serde(rename = "keepAlivePeriod")]
    pub KeepAlivePeriod: i64,
    #[serde(rename = "disablePathMTUDiscovery")]
    pub DisablePathMTUDiscovery: bool,
    #[serde(rename = "disableChromeParrot")]
    pub DisableChromeParrot: bool,
    #[serde(rename = "disableGSO")]
    pub DisableGSO: bool,
    #[serde(rename = "maxIncomingStreams")]
    pub MaxIncomingStreams: i64,
    #[serde(rename = "disableStatelessReset")]
    pub DisableStatelessReset: bool,
}
