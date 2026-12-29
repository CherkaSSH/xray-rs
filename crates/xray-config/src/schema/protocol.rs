#![allow(non_snake_case)]
use super::{
    Int32Range, SniffingConfig,
    types::{address, destination, empty_ports, option_address, option_strings, ports, strings},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Deserializer, Serialize};
use std::{collections::BTreeMap, net::IpAddr};
use xray_common::{PortList, Result, XrayError};

/// The flat endpoint introduced in Xray 26 and legacy arrays describe the same servers.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, bound(deserialize = "T: Deserialize<'de> + Default"))]
pub struct RemoteConfig<T> {
    #[serde(flatten)]
    pub endpoint: RemoteEndpoint<T>,
    #[serde(alias = "vnext", skip_serializing)]
    pub servers: Vec<RemoteEndpoint<T>>,
    #[serde(rename = "multiplex")]
    pub Multiplex: Option<MultiplexConfig>,
}

impl<T> RemoteConfig<T> {
    pub fn endpoints(&self) -> &[RemoteEndpoint<T>] {
        if self.servers.is_empty() {
            std::slice::from_ref(&self.endpoint)
        } else {
            &self.servers
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, bound(deserialize = "T: Deserialize<'de> + Default"))]
pub struct RemoteEndpoint<T> {
    #[serde(rename = "address", deserialize_with = "address")]
    pub Address: String,
    #[serde(rename = "port")]
    pub Port: u16,
    #[serde(flatten)]
    pub account: T,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub users: Vec<T>,
    #[serde(rename = "headers", skip_serializing_if = "BTreeMap::is_empty")]
    pub Headers: BTreeMap<String, String>,
}

impl<T> RemoteEndpoint<T> {
    pub fn accounts(&self) -> &[T] {
        if self.users.is_empty() {
            std::slice::from_ref(&self.account)
        } else {
            &self.users
        }
    }
}

pub type VLessOutboundConfig = RemoteConfig<VLessUser>;
pub type VMessOutboundConfig = RemoteConfig<VMessUser>;
pub type TrojanClientConfig = RemoteConfig<TrojanUserConfig>;
pub type ShadowsocksClientConfig = RemoteConfig<ShadowsocksAccount>;
pub type SocksClientConfig = RemoteConfig<PasswordAccount>;
pub type HTTPClientConfig = RemoteConfig<PasswordAccount>;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct MultiplexConfig {
    #[serde(rename = "maxInnerConns")]
    pub MaxInnerConns: i16,
    #[serde(rename = "xudpMaxInnerConns")]
    pub XudpMaxInnerConns: i16,
    #[serde(rename = "xudpProxyUDP443", alias = "xudpProxyUdp443")]
    pub XudpProxyUDP443: String,
    #[serde(rename = "maxReuseTimes")]
    pub MaxReuseTimes: i32,
    #[serde(rename = "xudpMaxReuseTimes")]
    pub XudpMaxReuseTimes: i32,
}

impl MultiplexConfig {
    /// A zero-sized pair of pools disables native multiplexing, regardless of legacy mux.
    pub fn normalized(mut self) -> Result<Option<Self>> {
        if self.MaxInnerConns < 0
            || self.XudpMaxInnerConns < 0
            || self.MaxReuseTimes < 0
            || self.XudpMaxReuseTimes < 0
        {
            return Err(XrayError::Config(
                "multiplex limits must be non-negative".into(),
            ));
        }
        match self.XudpProxyUDP443.as_str() {
            "" => self.XudpProxyUDP443 = "reject".into(),
            "reject" | "allow" | "skip" => (),
            _ => return Err(XrayError::Config("invalid xudpProxyUDP443 policy".into())),
        }
        if self.MaxInnerConns == 0 && self.XudpMaxInnerConns == 0 {
            return Ok(None);
        }
        if self.MaxReuseTimes == 0 {
            self.MaxReuseTimes = 1024;
        }
        if self.XudpMaxReuseTimes == 0 {
            self.XudpMaxReuseTimes = 1024;
        }
        Ok(Some(self))
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct FallbackConfig {
    #[serde(rename = "name")]
    pub Name: String,
    #[serde(rename = "alpn")]
    pub Alpn: String,
    #[serde(rename = "path")]
    pub Path: String,
    #[serde(rename = "type")]
    pub Type: String,
    #[serde(rename = "dest", deserialize_with = "destination")]
    pub Dest: String,
    #[serde(rename = "xver")]
    pub Xver: u8,
}

impl FallbackConfig {
    pub fn transport(&self) -> &str {
        if !self.Type.is_empty() {
            return &self.Type;
        }
        if self.Dest == "serve-ws-none" {
            "serve"
        } else if self.Dest.starts_with(['/', '@']) {
            "unix"
        } else {
            "tcp"
        }
    }
}

merged_config! {
    #[derive(Debug, Clone, Default, Serialize)]
    #[serde(default)]
    pub struct VLessInboundConfig {
        #[serde(rename = "users")]
        pub Users: Vec<VLessUser>,
        #[serde(rename = "clients", default, skip_serializing)]
        pub Clients: Option<Vec<VLessUser>>,
        #[serde(rename = "decryption")]
        pub Decryption: String,
        #[serde(rename = "fallbacks")]
        pub Fallbacks: Vec<FallbackConfig>,
        #[serde(rename = "flow")]
        pub Flow: String,
        #[serde(rename = "testseed")]
        pub Testseed: Vec<u32>,
    }
    raw VlessInboundConfigRaw;
    merge |raw, out, keys| {
        let _ = (&raw, &keys);
        if let Some(clients) = out.Clients.take() {
            out.Users = clients;
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct VLessUser {
    #[serde(rename = "level")]
    pub Level: u32,
    #[serde(rename = "email")]
    pub Email: String,
    #[serde(rename = "id")]
    pub Id: String,
    #[serde(rename = "flow")]
    pub Flow: String,
    #[serde(rename = "seed")]
    pub Seed: String,
    #[serde(rename = "encryption")]
    pub Encryption: String,
    #[serde(rename = "reverse")]
    pub Reverse: Option<VLessReverseConfig>,
    #[serde(rename = "testpre")]
    pub Testpre: u32,
    #[serde(rename = "testseed")]
    pub Testseed: Vec<u32>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct VLessReverseConfig {
    #[serde(rename = "tag")]
    pub Tag: String,
    #[serde(rename = "sniffing")]
    pub Sniffing: Option<SniffingConfig>,
}

merged_config! {
    #[derive(Debug, Clone, Default, Serialize)]
    #[serde(default)]
    pub struct VMessInboundConfig {
        #[serde(rename = "users")]
        pub Users: Vec<VMessUser>,
        #[serde(rename = "clients", default, skip_serializing)]
        pub Clients: Option<Vec<VMessUser>>,
        #[serde(rename = "default")]
        pub Defaults: Option<VMessDefaultConfig>,
        #[serde(rename = "disableInsecureEncryption", skip_serializing)]
        pub disable_insecure_encryption: bool,
    }
    raw VmessInboundConfigRaw;
    merge |raw, out, keys| {
        let _ = (&raw, &keys);
        if let Some(clients) = out.Clients.take() {
            out.Users = clients;
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct VMessDefaultConfig {
    #[serde(rename = "level")]
    pub Level: u8,
    #[serde(rename = "alterId", alias = "alterID", skip_serializing)]
    pub alter_id: u16,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct VMessUser {
    #[serde(rename = "level")]
    pub Level: u32,
    #[serde(rename = "email")]
    pub Email: String,
    #[serde(rename = "id")]
    pub ID: String,
    #[serde(rename = "alterId", alias = "alterID", skip_serializing)]
    pub alter_id: u16,
    #[serde(rename = "security")]
    pub Security: String,
    #[serde(rename = "experiments")]
    pub Experiments: String,
}

merged_config! {
    #[derive(Debug, Clone, Default, Serialize)]
    #[serde(default)]
    pub struct TrojanServerConfig {
        #[serde(rename = "users")]
        pub Users: Vec<TrojanUserConfig>,
        #[serde(rename = "clients", default, skip_serializing)]
        pub Clients: Option<Vec<TrojanUserConfig>>,
        #[serde(rename = "fallbacks")]
        pub Fallbacks: Vec<FallbackConfig>,
    }
    raw TrojanInboundConfigRaw;
    merge |raw, out, keys| {
        let _ = (&raw, &keys);
        if let Some(clients) = out.Clients.take() {
            out.Users = clients;
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct TrojanUserConfig {
    #[serde(rename = "level")]
    pub Level: u32,
    #[serde(rename = "email")]
    pub Email: String,
    #[serde(rename = "password")]
    pub Password: String,
}

merged_config! {
    #[derive(Debug, Clone, Default, Serialize)]
    #[serde(default)]
    pub struct ShadowsocksServerConfig {
        #[serde(flatten)]
        pub account: ShadowsocksAccount,
        #[serde(rename = "users")]
        pub Users: Option<Vec<ShadowsocksUserConfig>>,
        #[serde(rename = "clients", default, skip_serializing)]
        pub Clients: Option<Vec<ShadowsocksUserConfig>>,
        #[serde(rename = "network", deserialize_with = "strings")]
        pub NetworkList: Vec<String>,
    }
    raw ShadowsocksInboundConfigRaw;
    merge |raw, out, keys| {
        let _ = (&raw, &keys);
        if let Some(clients) = out.Clients.take() {
            out.Users = Some(clients);
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ShadowsocksAccount {
    #[serde(rename = "level")]
    pub Level: u32,
    #[serde(rename = "email")]
    pub Email: String,
    #[serde(rename = "method")]
    pub Cipher: String,
    #[serde(rename = "password")]
    pub Password: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ShadowsocksUserConfig {
    #[serde(flatten)]
    pub account: ShadowsocksAccount,
    #[serde(rename = "address", deserialize_with = "address")]
    pub Address: String,
    #[serde(rename = "port")]
    pub Port: u16,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PasswordAccount {
    #[serde(rename = "level")]
    pub Level: u32,
    #[serde(rename = "email")]
    pub Email: String,
    #[serde(rename = "user")]
    pub Username: String,
    #[serde(rename = "pass")]
    pub Password: String,
}

merged_config! {
    #[derive(Debug, Clone, Default, Serialize)]
    #[serde(default)]
    pub struct SocksServerConfig {
        #[serde(rename = "auth")]
        pub AuthMethod: String,
        #[serde(rename = "accounts")]
        pub Accounts: Vec<PasswordAccount>,
        #[serde(rename = "users", default, skip_serializing)]
        pub Users: Option<Vec<PasswordAccount>>,
        #[serde(rename = "udp")]
        pub UDP: bool,
        #[serde(rename = "ip")]
        pub Host: String,
        #[serde(rename = "userLevel")]
        pub UserLevel: u32,
    }
    raw SocksInboundConfigRaw;
    merge |raw, out, keys| {
        let _ = &raw;
        if !keys.iter().any(|key| key == "accounts")
            && let Some(users) = out.Users.take()
        {
            out.Accounts = users;
        }
    }
}

merged_config! {
    #[derive(Debug, Clone, Default, Serialize)]
    #[serde(default)]
    pub struct HTTPServerConfig {
        #[serde(rename = "accounts")]
        pub Accounts: Vec<PasswordAccount>,
        #[serde(rename = "users", default, skip_serializing)]
        pub Users: Option<Vec<PasswordAccount>>,
        #[serde(rename = "allowTransparent")]
        pub Transparent: bool,
        #[serde(rename = "userLevel")]
        pub UserLevel: u32,
        #[serde(rename = "timeout", skip_serializing)]
        pub timeout: u32,
    }
    raw HttpInboundConfigRaw;
    merge |raw, out, keys| {
        let _ = &raw;
        if !keys.iter().any(|key| key == "accounts")
            && let Some(users) = out.Users.take()
        {
            out.Accounts = users;
        }
    }
}

merged_config! {
    #[derive(Debug, Clone, Default, Serialize)]
    #[serde(default)]
    pub struct DokodemoConfig {
        #[serde(rename = "network", deserialize_with = "strings")]
        pub Network: Vec<String>,
        #[serde(rename = "allowedNetwork", deserialize_with = "option_strings", skip_serializing)]
        pub AllowedNetwork: Option<Vec<String>>,
        #[serde(rename = "address", deserialize_with = "address")]
        pub Address: String,
        #[serde(rename = "rewriteAddress", deserialize_with = "option_address", skip_serializing)]
        pub RewriteAddress: Option<String>,
        #[serde(rename = "port")]
        pub Port: u16,
        #[serde(rename = "rewritePort", skip_serializing)]
        pub RewritePort: u16,
        #[serde(rename = "portMap")]
        pub PortMap: BTreeMap<String, String>,
        #[serde(rename = "followRedirect")]
        pub FollowRedirect: bool,
        #[serde(rename = "userLevel")]
        pub UserLevel: u32,
        #[serde(rename = "timeout", skip_serializing)]
        pub timeout: u32,
    }
    raw DokodemoConfigRaw;
    merge |raw, out, keys| {
        let _ = &raw;
        if !keys.iter().any(|key| key == "network")
            && let Some(network) = out.AllowedNetwork.take()
        {
            out.Network = network;
        }
        if !keys.iter().any(|key| key == "address")
            && let Some(address) = out.RewriteAddress.take()
        {
            out.Address = address;
        }
        if out.Port == 0 {
            out.Port = out.RewritePort;
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct LoopbackConfig {
    #[serde(rename = "inboundTag")]
    pub InboundTag: String,
    #[serde(rename = "sniffing")]
    pub Sniffing: Option<SniffingConfig>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct BlackholeConfig {
    #[serde(rename = "response")]
    pub Response: Option<ReplyConfig>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ReplyConfig {
    #[serde(rename = "type")]
    pub Type: String,
    #[serde(rename = "customResponseData")]
    pub CustomResponseData: String,
}

merged_config! {
    #[derive(Debug, Clone, Default, Serialize)]
    #[serde(default)]
    pub struct FreedomConfig {
        #[serde(rename = "targetStrategy")]
        pub TargetStrategy: String,
        #[serde(rename = "domainStrategy")]
        pub DomainStrategy: String,
        #[serde(rename = "redirect")]
        pub Redirect: String,
        #[serde(rename = "userLevel")]
        pub UserLevel: u32,
        #[serde(rename = "fragment")]
        pub Fragment: Option<Fragment>,
        #[serde(rename = "noise")]
        pub Noise: Option<Noise>,
        #[serde(rename = "noises")]
        pub Noises: Vec<Noise>,
        #[serde(rename = "proxyProtocol")]
        pub ProxyProtocol: u32,
        #[serde(rename = "ipsBlocked", deserialize_with = "strings")]
        pub IPsBlocked: Vec<String>,
        #[serde(rename = "firewall")]
        pub Firewall: Vec<FreedomFirewallConfig>,
        #[serde(rename = "finalRules", default, skip_serializing)]
        pub FinalRules: Option<Vec<FreedomFirewallConfig>>,
    }
    raw FreedomConfigRaw;
    merge |raw, out, keys| {
        let _ = &raw;
        if !keys.iter().any(|key| key == "firewall")
            && let Some(final_rules) = out.FinalRules.take()
        {
            out.Firewall = final_rules;
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Fragment {
    #[serde(rename = "packets", default)]
    pub Packets: String,
    #[serde(rename = "length")]
    pub Length: Int32Range,
    #[serde(rename = "interval")]
    pub Interval: Int32Range,
    #[serde(rename = "maxSplit")]
    pub MaxSplit: Option<Int32Range>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Noise {
    #[serde(rename = "type")]
    pub Type: String,
    #[serde(rename = "packet")]
    pub Packet: String,
    #[serde(rename = "delay")]
    pub Delay: Option<Int32Range>,
    #[serde(rename = "applyTo")]
    pub ApplyTo: String,
}

merged_config! {
    #[derive(Debug, Clone, Default, Serialize)]
    #[serde(default)]
    pub struct FreedomFirewallConfig {
        #[serde(rename = "action")]
        pub Action: String,
        #[serde(rename = "network", deserialize_with = "strings")]
        pub Network: Vec<String>,
        #[serde(
            rename = "port",
            deserialize_with = "ports",
            skip_serializing_if = "empty_ports"
        )]
        pub Port: PortList,
        #[serde(rename = "ip", deserialize_with = "strings")]
        pub IP: Vec<String>,
        #[serde(rename = "delay")]
        pub Delay: Option<Int32Range>,
        #[serde(rename = "blockDelay", default, skip_serializing)]
        pub BlockDelay: Option<Int32Range>,
        #[serde(rename = "logLevel")]
        pub LogLevel: String,
        #[serde(rename = "reply")]
        pub Reply: Option<ReplyConfig>,
    }
    raw FirewallRuleRaw;
    merge |raw, out, keys| {
        let _ = (&raw, &keys);
        if let Some(delay) = out.BlockDelay.take() {
            out.Delay = Some(delay);
        }
    }
}

merged_config! {
    #[derive(Debug, Clone, Default, Serialize)]
    #[serde(default)]
    pub struct DNSOutboundConfig {
        #[serde(rename = "network")]
        pub Network: String,
        #[serde(rename = "rewriteNetwork", skip_serializing)]
        pub RewriteNetwork: String,
        #[serde(rename = "address", deserialize_with = "address")]
        pub Address: String,
        #[serde(rename = "rewriteAddress", deserialize_with = "option_address", skip_serializing)]
        pub RewriteAddress: Option<String>,
        #[serde(rename = "port")]
        pub Port: u16,
        #[serde(rename = "rewritePort", skip_serializing)]
        pub RewritePort: u16,
        #[serde(rename = "userLevel")]
        pub UserLevel: u32,
        #[serde(rename = "rules")]
        pub Rules: Option<Vec<DNSOutboundRuleConfig>>,
        #[serde(rename = "nonIPQuery", alias = "nonIpQuery")]
        pub NonIPQuery: Option<String>,
        #[serde(rename = "blockTypes")]
        pub BlockTypes: Option<Vec<u16>>,
    }
    raw DnsOutboundConfigRaw;
    merge |raw, out, keys| {
        let _ = &raw;
        if out.Network.is_empty() {
            out.Network = std::mem::take(&mut out.RewriteNetwork);
        }
        if !keys.iter().any(|key| key == "address")
            && let Some(address) = out.RewriteAddress.take()
        {
            out.Address = address;
        }
        if out.Port == 0 {
            out.Port = out.RewritePort;
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct DNSOutboundRuleConfig {
    #[serde(rename = "action")]
    pub Action: String,
    #[serde(
        rename = "qType",
        deserialize_with = "ports",
        skip_serializing_if = "empty_ports"
    )]
    pub QType: PortList,
    #[serde(rename = "domain", deserialize_with = "strings")]
    pub Domain: Vec<String>,
    #[serde(rename = "rCode")]
    pub RCode: u16,
}

/// Inclusive unsigned 32-bit range (`"a-b"` or single value `"a"` / `a`) used by
/// AmneziaWG 2.0/3.0/3.1 headers, content padding, timings, and peer keepalives.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AwgUintRange {
    pub from: u32,
    pub to: u32,
}

impl AwgUintRange {
    pub const fn single(v: u32) -> Self {
        Self { from: v, to: v }
    }

    pub const fn new(from: u32, to: u32) -> Self {
        Self { from, to }
    }

    pub const fn is_zero(self) -> bool {
        self.from == 0 && self.to == 0
    }

    pub const fn contains(self, v: u32) -> bool {
        self.from <= v && v <= self.to
    }

    pub const fn overlaps(self, other: Self) -> bool {
        self.from <= other.to && other.from <= self.to
    }
}

impl std::fmt::Display for AwgUintRange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.from == self.to {
            write!(f, "{}", self.from)
        } else {
            write!(f, "{}-{}", self.from, self.to)
        }
    }
}

impl std::str::FromStr for AwgUintRange {
    type Err = XrayError;

    fn from_str(s: &str) -> Result<Self> {
        let s = s.trim();
        let mut parts = s.split('-');
        let lo_str = parts
            .next()
            .filter(|p| !p.is_empty())
            .ok_or_else(|| XrayError::Config(format!("invalid AmneziaWG range: {s}")))?;
        let lo = lo_str
            .parse::<u32>()
            .map_err(|_| XrayError::Config(format!("invalid AmneziaWG range: {s}")))?;
        let hi = match parts.next() {
            None => lo,
            Some(hi_str) if parts.next().is_none() => hi_str
                .parse::<u32>()
                .map_err(|_| XrayError::Config(format!("invalid AmneziaWG range: {s}")))?,
            Some(_) => {
                return Err(XrayError::Config(format!("invalid AmneziaWG range: {s}")));
            }
        };
        if hi < lo {
            return Err(XrayError::Config(format!(
                "invalid AmneziaWG range (min > max): {s}"
            )));
        }
        Ok(Self { from: lo, to: hi })
    }
}

impl Serialize for AwgUintRange {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        if self.from == self.to {
            serializer.serialize_u32(self.from)
        } else {
            serializer.serialize_str(&self.to_string())
        }
    }
}

impl<'de> Deserialize<'de> for AwgUintRange {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum RawRange {
            Number(u32),
            Text(String),
        }
        match RawRange::deserialize(deserializer)? {
            RawRange::Number(v) => Ok(Self::single(v)),
            RawRange::Text(s) => s.parse().map_err(serde::de::Error::custom),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct WireGuardConfig {
    #[serde(rename = "noKernelTun")]
    pub NoKernelTun: bool,
    #[serde(rename = "secretKey")]
    pub SecretKey: String,
    #[serde(rename = "address")]
    pub Address: Vec<String>,
    #[serde(rename = "peers")]
    pub Peers: Vec<WireGuardPeerConfig>,
    #[serde(rename = "mtu")]
    pub MTU: u32,
    #[serde(rename = "reserved", deserialize_with = "reserved")]
    pub Reserved: Vec<u8>,
    #[serde(rename = "remoteDNS", alias = "remoteDns")]
    pub DNS: Vec<IpAddr>,
    #[serde(rename = "domainStrategy", skip_serializing)]
    pub domain_strategy: String,
    #[serde(rename = "workers", skip_serializing)]
    pub workers: u32,
    // AmneziaWG 1.0 - 3.1 options
    #[serde(rename = "jc", alias = "Jc", skip_serializing_if = "Option::is_none")]
    pub Jc: Option<u32>,
    #[serde(rename = "jmin", alias = "Jmin", skip_serializing_if = "Option::is_none")]
    pub Jmin: Option<u32>,
    #[serde(rename = "jmax", alias = "Jmax", skip_serializing_if = "Option::is_none")]
    pub Jmax: Option<u32>,
    #[serde(rename = "s1", alias = "S1", skip_serializing_if = "Option::is_none")]
    pub S1: Option<u16>,
    #[serde(rename = "s2", alias = "S2", skip_serializing_if = "Option::is_none")]
    pub S2: Option<u16>,
    #[serde(rename = "s3", alias = "S3", skip_serializing_if = "Option::is_none")]
    pub S3: Option<u16>,
    #[serde(rename = "s4", alias = "S4", skip_serializing_if = "Option::is_none")]
    pub S4: Option<u16>,
    #[serde(rename = "h1", alias = "H1", skip_serializing_if = "Option::is_none")]
    pub H1: Option<AwgUintRange>,
    #[serde(rename = "h2", alias = "H2", skip_serializing_if = "Option::is_none")]
    pub H2: Option<AwgUintRange>,
    #[serde(rename = "h3", alias = "H3", skip_serializing_if = "Option::is_none")]
    pub H3: Option<AwgUintRange>,
    #[serde(rename = "h4", alias = "H4", skip_serializing_if = "Option::is_none")]
    pub H4: Option<AwgUintRange>,
    #[serde(rename = "i1", alias = "I1", skip_serializing_if = "String::is_empty")]
    pub I1: String,
    #[serde(rename = "i2", alias = "I2", skip_serializing_if = "String::is_empty")]
    pub I2: String,
    #[serde(rename = "i3", alias = "I3", skip_serializing_if = "String::is_empty")]
    pub I3: String,
    #[serde(rename = "i4", alias = "I4", skip_serializing_if = "String::is_empty")]
    pub I4: String,
    #[serde(rename = "i5", alias = "I5", skip_serializing_if = "String::is_empty")]
    pub I5: String,
    #[serde(
        rename = "header_protection_key",
        alias = "headerProtectionKey",
        alias = "HeaderProtectionKey",
        skip_serializing_if = "String::is_empty"
    )]
    pub HeaderProtectionKey: String,
    #[serde(
        rename = "content_padding_addition",
        alias = "contentPaddingAddition",
        alias = "ContentPaddingAddition",
        skip_serializing_if = "Option::is_none"
    )]
    pub ContentPaddingAddition: Option<AwgUintRange>,
    #[serde(
        rename = "rekey_after_time",
        alias = "rekeyAfterTime",
        alias = "RekeyAfterTime",
        skip_serializing_if = "Option::is_none"
    )]
    pub RekeyAfterTime: Option<AwgUintRange>,
    #[serde(
        rename = "rekey_timeout",
        alias = "rekeyTimeout",
        alias = "RekeyTimeout",
        skip_serializing_if = "Option::is_none"
    )]
    pub RekeyTimeout: Option<AwgUintRange>,
    #[serde(
        rename = "reject_after_time",
        alias = "rejectAfterTime",
        alias = "RejectAfterTime",
        skip_serializing_if = "Option::is_none"
    )]
    pub RejectAfterTime: Option<AwgUintRange>,
    #[serde(
        rename = "keepalive_timeout",
        alias = "keepaliveTimeout",
        alias = "KeepaliveTimeout",
        skip_serializing_if = "Option::is_none"
    )]
    pub KeepaliveTimeout: Option<AwgUintRange>,
    #[serde(
        rename = "max_handshake_attempts",
        alias = "maxHandshakeAttempts",
        alias = "MaxHandshakeAttempts",
        skip_serializing_if = "Option::is_none"
    )]
    pub MaxHandshakeAttempts: Option<AwgUintRange>,
    #[serde(
        rename = "random_trailers",
        alias = "randomTrailers",
        alias = "RandomTrailers",
        skip_serializing_if = "Option::is_none"
    )]
    pub RandomTrailers: Option<bool>,
    #[serde(
        rename = "disable_cookies",
        alias = "disableCookies",
        alias = "DisableCookies",
        skip_serializing_if = "Option::is_none"
    )]
    pub DisableCookies: Option<bool>,
    #[serde(rename = "obfs", skip_serializing_if = "Option::is_none")]
    pub Obfs: Option<WireGuardObfsConfig>,
}

/// WireGuard UDP obfuscator (`wg-obfuscator`, `phobos`, `wgobfs`) matching Rawline.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct WireGuardObfsConfig {
    #[serde(rename = "type")]
    pub Type: String,
    #[serde(rename = "key")]
    pub Key: String,
    #[serde(rename = "masking", skip_serializing_if = "String::is_empty")]
    pub Masking: String,
    #[serde(
        rename = "max_dummy",
        alias = "maxDummy",
        skip_serializing_if = "Option::is_none"
    )]
    pub MaxDummy: Option<u16>,
    #[serde(
        rename = "obfuscate_bytes",
        alias = "obfuscateBytes",
        skip_serializing_if = "Option::is_none"
    )]
    pub ObfuscateBytes: Option<u32>,
    #[serde(
        rename = "media_pt",
        alias = "mediaPt",
        skip_serializing_if = "Option::is_none"
    )]
    pub MediaPT: Option<u8>,
    #[serde(
        rename = "media_ssrc",
        alias = "mediaSsrc",
        skip_serializing_if = "Option::is_none"
    )]
    pub MediaSSRC: Option<u32>,
    #[serde(
        rename = "media_clock",
        alias = "mediaClock",
        skip_serializing_if = "Option::is_none"
    )]
    pub MediaClock: Option<u16>,
}

/// Phobos SOCKS5-over-obfuscated-TCP outbound config (STUN / MEDIA / TLS / plain CRC8).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PhobosClientConfig {
    #[serde(rename = "address", alias = "server", deserialize_with = "address")]
    pub Address: String,
    #[serde(rename = "port", alias = "server_port")]
    pub Port: u16,
    #[serde(rename = "username", alias = "user", skip_serializing_if = "String::is_empty")]
    pub Username: String,
    #[serde(rename = "password", alias = "pass", skip_serializing_if = "String::is_empty")]
    pub Password: String,
    #[serde(rename = "key")]
    pub Key: String,
    #[serde(rename = "masking", skip_serializing_if = "String::is_empty")]
    pub Masking: String,
    #[serde(
        rename = "media_pt",
        alias = "mediaPt",
        skip_serializing_if = "Option::is_none"
    )]
    pub MediaPT: Option<u8>,
    #[serde(
        rename = "media_ssrc",
        alias = "mediaSsrc",
        skip_serializing_if = "Option::is_none"
    )]
    pub MediaSSRC: Option<u32>,
    #[serde(
        rename = "media_clock",
        alias = "mediaClock",
        skip_serializing_if = "Option::is_none"
    )]
    pub MediaClock: Option<u16>,
}

/// Phobos SOCKS5-over-obfuscated-TCP inbound config.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PhobosServerConfig {
    #[serde(rename = "key")]
    pub Key: String,
    #[serde(rename = "masking", skip_serializing_if = "String::is_empty")]
    pub Masking: String,
    #[serde(
        rename = "media_pt",
        alias = "mediaPt",
        skip_serializing_if = "Option::is_none"
    )]
    pub MediaPT: Option<u8>,
    #[serde(
        rename = "media_ssrc",
        alias = "mediaSsrc",
        skip_serializing_if = "Option::is_none"
    )]
    pub MediaSSRC: Option<u32>,
    #[serde(
        rename = "media_clock",
        alias = "mediaClock",
        skip_serializing_if = "Option::is_none"
    )]
    pub MediaClock: Option<u16>,
    #[serde(rename = "accounts", skip_serializing_if = "Vec::is_empty")]
    pub Accounts: Vec<PasswordAccount>,
    #[serde(rename = "username", alias = "user", skip_serializing_if = "String::is_empty")]
    pub Username: String,
    #[serde(rename = "password", alias = "pass", skip_serializing_if = "String::is_empty")]
    pub Password: String,
    #[serde(rename = "userLevel")]
    pub UserLevel: u32,
}

/// Fedarisha / Rawline S3 Bypass storage backend configuration (`s3` or `local`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct FedarishaStorageConfig {
    #[serde(rename = "type", skip_serializing_if = "String::is_empty")]
    pub Type: String,
    #[serde(rename = "bucket", skip_serializing_if = "String::is_empty")]
    pub Bucket: String,
    #[serde(rename = "endpoint", skip_serializing_if = "String::is_empty")]
    pub Endpoint: String,
    #[serde(rename = "region", skip_serializing_if = "String::is_empty")]
    pub Region: String,
    #[serde(rename = "prefix", skip_serializing_if = "String::is_empty")]
    pub Prefix: String,
    #[serde(
        rename = "accessKey",
        alias = "access_key",
        skip_serializing_if = "String::is_empty"
    )]
    pub AccessKey: String,
    #[serde(
        rename = "secretKey",
        alias = "secret_key",
        skip_serializing_if = "String::is_empty"
    )]
    pub SecretKey: String,
    #[serde(
        rename = "localDir",
        alias = "local_dir",
        skip_serializing_if = "String::is_empty"
    )]
    pub LocalDir: String,
    #[serde(
        rename = "sessionsDir",
        alias = "sessions_dir",
        skip_serializing_if = "String::is_empty"
    )]
    pub SessionsDir: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct FedarishaTuningConfig {
    #[serde(rename = "pollIntervalMs", alias = "poll_interval_ms")]
    pub PollIntervalMs: u32,
    #[serde(rename = "writeIntervalMs", alias = "write_interval_ms")]
    pub WriteIntervalMs: u32,
    #[serde(rename = "idleTimeoutSec", alias = "idle_timeout_sec")]
    pub IdleTimeoutSec: u32,
    #[serde(rename = "maxFileSizeBytes", alias = "max_file_size_bytes")]
    pub MaxFileSizeBytes: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct FedarishaUserConfig {
    #[serde(rename = "id", skip_serializing_if = "String::is_empty")]
    pub ID: String,
    #[serde(rename = "email", skip_serializing_if = "String::is_empty")]
    pub Email: String,
    #[serde(rename = "level")]
    pub Level: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct FedarishaClientConfig {
    #[serde(rename = "storage")]
    pub Storage: FedarishaStorageConfig,
    #[serde(rename = "tuning", skip_serializing_if = "Option::is_none")]
    pub Tuning: Option<FedarishaTuningConfig>,
    #[serde(rename = "userLevel", alias = "user_level")]
    pub UserLevel: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct FedarishaServerConfig {
    #[serde(rename = "storage")]
    pub Storage: FedarishaStorageConfig,
    #[serde(rename = "tuning", skip_serializing_if = "Option::is_none")]
    pub Tuning: Option<FedarishaTuningConfig>,
    #[serde(rename = "clients", skip_serializing_if = "Vec::is_empty")]
    pub Clients: Vec<FedarishaUserConfig>,
    #[serde(rename = "userLevel", alias = "user_level")]
    pub UserLevel: u32,
}

/// Shared inline TLS options for protocols that manage their own TLS/QUIC (TUIC,
/// Hysteria v1, NaiveProxy, TrustTunnel, Juicity, ShadowTLS).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ProtocolTlsConfig {
    #[serde(rename = "enabled")]
    pub Enabled: bool,
    #[serde(rename = "serverName", alias = "server_name", skip_serializing_if = "String::is_empty")]
    pub ServerName: String,
    #[serde(rename = "insecure", alias = "allowInsecure")]
    pub Insecure: bool,
    #[serde(rename = "alpn", skip_serializing_if = "Vec::is_empty")]
    pub Alpn: Vec<String>,
    #[serde(rename = "certificateFile", alias = "certificate_path", skip_serializing_if = "String::is_empty")]
    pub CertificateFile: String,
    #[serde(rename = "keyFile", alias = "key_path", skip_serializing_if = "String::is_empty")]
    pub KeyFile: String,
    #[serde(rename = "certificate", skip_serializing_if = "String::is_empty")]
    pub Certificate: String,
    #[serde(rename = "key", skip_serializing_if = "String::is_empty")]
    pub Key: String,
    #[serde(rename = "caFile", alias = "ca_path", skip_serializing_if = "String::is_empty")]
    pub CaFile: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct TuicUserConfig {
    #[serde(rename = "name", alias = "email", skip_serializing_if = "String::is_empty")]
    pub Name: String,
    #[serde(rename = "uuid")]
    pub UUID: String,
    #[serde(rename = "password")]
    pub Password: String,
    #[serde(rename = "level")]
    pub Level: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct TuicClientConfig {
    #[serde(rename = "address", alias = "server", deserialize_with = "address")]
    pub Address: String,
    #[serde(rename = "port", alias = "server_port")]
    pub Port: u16,
    #[serde(rename = "uuid")]
    pub UUID: String,
    #[serde(rename = "password")]
    pub Password: String,
    #[serde(rename = "congestionControl", alias = "congestion_control", skip_serializing_if = "String::is_empty")]
    pub CongestionControl: String,
    #[serde(rename = "udpRelayMode", alias = "udp_relay_mode", skip_serializing_if = "String::is_empty")]
    pub UdpRelayMode: String,
    #[serde(rename = "zeroRttHandshake", alias = "zero_rtt_handshake")]
    pub ZeroRttHandshake: bool,
    #[serde(rename = "heartbeat", skip_serializing_if = "String::is_empty")]
    pub Heartbeat: String,
    #[serde(rename = "tls", skip_serializing_if = "Option::is_none")]
    pub Tls: Option<ProtocolTlsConfig>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct TuicServerConfig {
    #[serde(rename = "users")]
    pub Users: Vec<TuicUserConfig>,
    #[serde(rename = "congestionControl", alias = "congestion_control", skip_serializing_if = "String::is_empty")]
    pub CongestionControl: String,
    #[serde(rename = "authTimeout", alias = "auth_timeout", skip_serializing_if = "String::is_empty")]
    pub AuthTimeout: String,
    #[serde(rename = "zeroRttHandshake", alias = "zero_rtt_handshake")]
    pub ZeroRttHandshake: bool,
    #[serde(rename = "tls", skip_serializing_if = "Option::is_none")]
    pub Tls: Option<ProtocolTlsConfig>,
    #[serde(rename = "userLevel")]
    pub UserLevel: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct AnyTlsUserConfig {
    #[serde(rename = "name", alias = "email", skip_serializing_if = "String::is_empty")]
    pub Name: String,
    #[serde(rename = "password")]
    pub Password: String,
    #[serde(rename = "level")]
    pub Level: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct AnyTlsClientConfig {
    #[serde(rename = "address", alias = "server", deserialize_with = "address")]
    pub Address: String,
    #[serde(rename = "port", alias = "server_port")]
    pub Port: u16,
    #[serde(rename = "password")]
    pub Password: String,
    #[serde(rename = "idleSessionCheckInterval", alias = "idle_session_check_interval", skip_serializing_if = "String::is_empty")]
    pub IdleSessionCheckInterval: String,
    #[serde(rename = "idleSessionTimeout", alias = "idle_session_timeout", skip_serializing_if = "String::is_empty")]
    pub IdleSessionTimeout: String,
    #[serde(rename = "minIdleSession", alias = "min_idle_session")]
    pub MinIdleSession: u32,
    #[serde(rename = "tls", skip_serializing_if = "Option::is_none")]
    pub Tls: Option<ProtocolTlsConfig>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct AnyTlsServerConfig {
    #[serde(rename = "users")]
    pub Users: Vec<AnyTlsUserConfig>,
    #[serde(rename = "paddingScheme", alias = "padding_scheme", skip_serializing_if = "Vec::is_empty")]
    pub PaddingScheme: Vec<String>,
    #[serde(rename = "tls", skip_serializing_if = "Option::is_none")]
    pub Tls: Option<ProtocolTlsConfig>,
    #[serde(rename = "userLevel")]
    pub UserLevel: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ShadowTlsHandshakeConfig {
    #[serde(rename = "server", alias = "address", deserialize_with = "address")]
    pub Server: String,
    #[serde(rename = "server_port", alias = "port")]
    pub Port: u16,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ShadowTlsUserConfig {
    #[serde(rename = "name", alias = "email", skip_serializing_if = "String::is_empty")]
    pub Name: String,
    #[serde(rename = "password")]
    pub Password: String,
    #[serde(rename = "level")]
    pub Level: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ShadowTlsClientConfig {
    #[serde(rename = "address", alias = "server", deserialize_with = "address")]
    pub Address: String,
    #[serde(rename = "port", alias = "server_port")]
    pub Port: u16,
    #[serde(rename = "version")]
    pub Version: u8,
    #[serde(rename = "password", skip_serializing_if = "String::is_empty")]
    pub Password: String,
    #[serde(rename = "tls", skip_serializing_if = "Option::is_none")]
    pub Tls: Option<ProtocolTlsConfig>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ShadowTlsServerConfig {
    #[serde(rename = "version")]
    pub Version: u8,
    #[serde(rename = "password", skip_serializing_if = "String::is_empty")]
    pub Password: String,
    #[serde(rename = "users", skip_serializing_if = "Vec::is_empty")]
    pub Users: Vec<ShadowTlsUserConfig>,
    #[serde(rename = "handshake")]
    pub Handshake: ShadowTlsHandshakeConfig,
    #[serde(rename = "strictMode", alias = "strict_mode")]
    pub StrictMode: bool,
    #[serde(rename = "detour", skip_serializing_if = "String::is_empty")]
    pub Detour: String,
    #[serde(rename = "userLevel")]
    pub UserLevel: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Hysteria1ClientConfig {
    #[serde(rename = "version")]
    pub Version: u32,
    #[serde(rename = "address", alias = "server", deserialize_with = "address")]
    pub Address: String,
    #[serde(rename = "port", alias = "server_port")]
    pub Port: u16,
    #[serde(rename = "upMbps", alias = "up_mbps")]
    pub UpMbps: u64,
    #[serde(rename = "downMbps", alias = "down_mbps")]
    pub DownMbps: u64,
    #[serde(rename = "auth", alias = "auth_str", skip_serializing_if = "String::is_empty")]
    pub Auth: String,
    #[serde(rename = "obfs", skip_serializing_if = "String::is_empty")]
    pub Obfs: String,
    #[serde(rename = "tls", skip_serializing_if = "Option::is_none")]
    pub Tls: Option<ProtocolTlsConfig>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Hysteria1ServerConfig {
    #[serde(rename = "version")]
    pub Version: u32,
    #[serde(rename = "upMbps", alias = "up_mbps")]
    pub UpMbps: u64,
    #[serde(rename = "downMbps", alias = "down_mbps")]
    pub DownMbps: u64,
    #[serde(rename = "auth", alias = "auth_str", skip_serializing_if = "String::is_empty")]
    pub Auth: String,
    #[serde(rename = "users", skip_serializing_if = "Vec::is_empty")]
    pub Users: Vec<AnyTlsUserConfig>,
    #[serde(rename = "obfs", skip_serializing_if = "String::is_empty")]
    pub Obfs: String,
    #[serde(rename = "tls", skip_serializing_if = "Option::is_none")]
    pub Tls: Option<ProtocolTlsConfig>,
    #[serde(rename = "userLevel")]
    pub UserLevel: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct NaiveClientConfig {
    #[serde(rename = "address", alias = "server", deserialize_with = "address")]
    pub Address: String,
    #[serde(rename = "port", alias = "server_port")]
    pub Port: u16,
    #[serde(rename = "username", alias = "user", skip_serializing_if = "String::is_empty")]
    pub Username: String,
    #[serde(rename = "password", alias = "pass", skip_serializing_if = "String::is_empty")]
    pub Password: String,
    #[serde(rename = "quic")]
    pub Quic: bool,
    #[serde(rename = "insecureConcurrency", alias = "insecure_concurrency")]
    pub InsecureConcurrency: u32,
    #[serde(rename = "extraHeaders", alias = "extra_headers", skip_serializing_if = "BTreeMap::is_empty")]
    pub ExtraHeaders: BTreeMap<String, String>,
    #[serde(rename = "tls", skip_serializing_if = "Option::is_none")]
    pub Tls: Option<ProtocolTlsConfig>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct NaiveServerConfig {
    #[serde(rename = "users", alias = "accounts", skip_serializing_if = "Vec::is_empty")]
    pub Users: Vec<PasswordAccount>,
    #[serde(rename = "username", alias = "user", skip_serializing_if = "String::is_empty")]
    pub Username: String,
    #[serde(rename = "password", alias = "pass", skip_serializing_if = "String::is_empty")]
    pub Password: String,
    #[serde(rename = "quic")]
    pub Quic: bool,
    #[serde(rename = "tls", skip_serializing_if = "Option::is_none")]
    pub Tls: Option<ProtocolTlsConfig>,
    #[serde(rename = "userLevel")]
    pub UserLevel: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct TrustTunnelClientConfig {
    #[serde(rename = "address", alias = "server", deserialize_with = "address")]
    pub Address: String,
    #[serde(rename = "port", alias = "server_port")]
    pub Port: u16,
    #[serde(rename = "username", alias = "user", skip_serializing_if = "String::is_empty")]
    pub Username: String,
    #[serde(rename = "password", alias = "pass", skip_serializing_if = "String::is_empty")]
    pub Password: String,
    #[serde(rename = "quic")]
    pub Quic: bool,
    #[serde(rename = "healthCheck", alias = "health_check")]
    pub HealthCheck: bool,
    #[serde(rename = "tls", skip_serializing_if = "Option::is_none")]
    pub Tls: Option<ProtocolTlsConfig>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct TrustTunnelServerConfig {
    #[serde(rename = "users", alias = "accounts", skip_serializing_if = "Vec::is_empty")]
    pub Users: Vec<PasswordAccount>,
    #[serde(rename = "username", alias = "user", skip_serializing_if = "String::is_empty")]
    pub Username: String,
    #[serde(rename = "password", alias = "pass", skip_serializing_if = "String::is_empty")]
    pub Password: String,
    #[serde(rename = "quic")]
    pub Quic: bool,
    #[serde(rename = "tls", skip_serializing_if = "Option::is_none")]
    pub Tls: Option<ProtocolTlsConfig>,
    #[serde(rename = "userLevel")]
    pub UserLevel: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct JuicityClientConfig {
    #[serde(rename = "address", alias = "server", deserialize_with = "address")]
    pub Address: String,
    #[serde(rename = "port", alias = "server_port")]
    pub Port: u16,
    #[serde(rename = "uuid")]
    pub UUID: String,
    #[serde(rename = "password")]
    pub Password: String,
    #[serde(rename = "pinnedCertchainSha256", alias = "pinned_certchain_sha256", skip_serializing_if = "String::is_empty")]
    pub PinnedCertchainSha256: String,
    #[serde(rename = "tls", skip_serializing_if = "Option::is_none")]
    pub Tls: Option<ProtocolTlsConfig>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct JuicityServerConfig {
    #[serde(rename = "users")]
    pub Users: Vec<TuicUserConfig>,
    #[serde(rename = "tls", skip_serializing_if = "Option::is_none")]
    pub Tls: Option<ProtocolTlsConfig>,
    #[serde(rename = "userLevel")]
    pub UserLevel: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SnellClientConfig {
    #[serde(rename = "address", alias = "server", deserialize_with = "address")]
    pub Address: String,
    #[serde(rename = "port", alias = "server_port")]
    pub Port: u16,
    #[serde(rename = "psk", alias = "password")]
    pub PSK: String,
    #[serde(rename = "version")]
    pub Version: u8,
    #[serde(rename = "cipher", alias = "method", skip_serializing_if = "String::is_empty")]
    pub Cipher: String,
    #[serde(rename = "obfs", skip_serializing_if = "String::is_empty")]
    pub Obfs: String,
    #[serde(rename = "obfsHost", alias = "obfs_host", skip_serializing_if = "String::is_empty")]
    pub ObfsHost: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SnellServerConfig {
    #[serde(rename = "psk", alias = "password")]
    pub PSK: String,
    #[serde(rename = "version")]
    pub Version: u8,
    #[serde(rename = "cipher", alias = "method", skip_serializing_if = "String::is_empty")]
    pub Cipher: String,
    #[serde(rename = "obfs", skip_serializing_if = "String::is_empty")]
    pub Obfs: String,
    #[serde(rename = "userLevel")]
    pub UserLevel: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ShadowsocksRClientConfig {
    #[serde(rename = "address", alias = "server", deserialize_with = "address")]
    pub Address: String,
    #[serde(rename = "port", alias = "server_port")]
    pub Port: u16,
    #[serde(rename = "method", alias = "cipher")]
    pub Method: String,
    #[serde(rename = "password")]
    pub Password: String,
    #[serde(rename = "protocol", skip_serializing_if = "String::is_empty")]
    pub Protocol: String,
    #[serde(rename = "protocolParam", alias = "protocol_param", skip_serializing_if = "String::is_empty")]
    pub ProtocolParam: String,
    #[serde(rename = "obfs", skip_serializing_if = "String::is_empty")]
    pub Obfs: String,
    #[serde(rename = "obfsParam", alias = "obfs_param", skip_serializing_if = "String::is_empty")]
    pub ObfsParam: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ShadowsocksRServerConfig {
    #[serde(rename = "method", alias = "cipher")]
    pub Method: String,
    #[serde(rename = "password")]
    pub Password: String,
    #[serde(rename = "protocol", skip_serializing_if = "String::is_empty")]
    pub Protocol: String,
    #[serde(rename = "protocolParam", alias = "protocol_param", skip_serializing_if = "String::is_empty")]
    pub ProtocolParam: String,
    #[serde(rename = "obfs", skip_serializing_if = "String::is_empty")]
    pub Obfs: String,
    #[serde(rename = "obfsParam", alias = "obfs_param", skip_serializing_if = "String::is_empty")]
    pub ObfsParam: String,
    #[serde(rename = "userLevel")]
    pub UserLevel: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SshClientConfig {
    #[serde(rename = "address", alias = "server", deserialize_with = "address")]
    pub Address: String,
    #[serde(rename = "port", alias = "server_port")]
    pub Port: u16,
    #[serde(rename = "user", alias = "username", skip_serializing_if = "String::is_empty")]
    pub User: String,
    #[serde(rename = "password", skip_serializing_if = "String::is_empty")]
    pub Password: String,
    #[serde(rename = "privateKey", alias = "private_key", skip_serializing_if = "String::is_empty")]
    pub PrivateKey: String,
    #[serde(rename = "clientVersion", alias = "client_version", skip_serializing_if = "String::is_empty")]
    pub ClientVersion: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SshServerConfig {
    #[serde(rename = "users", alias = "accounts", skip_serializing_if = "Vec::is_empty")]
    pub Users: Vec<PasswordAccount>,
    #[serde(rename = "user", alias = "username", skip_serializing_if = "String::is_empty")]
    pub User: String,
    #[serde(rename = "password", skip_serializing_if = "String::is_empty")]
    pub Password: String,
    #[serde(rename = "authorizedKeys", alias = "authorized_keys", skip_serializing_if = "Vec::is_empty")]
    pub AuthorizedKeys: Vec<String>,
    #[serde(rename = "hostKey", alias = "host_key", skip_serializing_if = "String::is_empty")]
    pub HostKey: String,
    #[serde(rename = "serverVersion", alias = "server_version", skip_serializing_if = "String::is_empty")]
    pub ServerVersion: String,
    #[serde(rename = "userLevel")]
    pub UserLevel: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct MieruClientConfig {
    #[serde(rename = "address", alias = "server", deserialize_with = "address")]
    pub Address: String,
    #[serde(rename = "port", alias = "server_port")]
    pub Port: u16,
    #[serde(rename = "username", alias = "user")]
    pub Username: String,
    #[serde(rename = "password")]
    pub Password: String,
    #[serde(rename = "transport", skip_serializing_if = "String::is_empty")]
    pub Transport: String,
    #[serde(rename = "multiplexing", skip_serializing_if = "String::is_empty")]
    pub Multiplexing: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct MieruServerConfig {
    #[serde(rename = "users", alias = "accounts", skip_serializing_if = "Vec::is_empty")]
    pub Users: Vec<PasswordAccount>,
    #[serde(rename = "username", alias = "user", skip_serializing_if = "String::is_empty")]
    pub Username: String,
    #[serde(rename = "password", skip_serializing_if = "String::is_empty")]
    pub Password: String,
    #[serde(rename = "transport", skip_serializing_if = "String::is_empty")]
    pub Transport: String,
    #[serde(rename = "userLevel")]
    pub UserLevel: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct DnsTunnelClientConfig {
    #[serde(rename = "domain", alias = "zone", skip_serializing_if = "String::is_empty")]
    pub Domain: String,
    #[serde(rename = "domains", skip_serializing_if = "Vec::is_empty")]
    pub Domains: Vec<String>,
    #[serde(rename = "resolvers", skip_serializing_if = "Vec::is_empty")]
    pub Resolvers: Vec<String>,
    #[serde(rename = "address", alias = "server", deserialize_with = "address")]
    pub Address: String,
    #[serde(rename = "port", alias = "server_port")]
    pub Port: u16,
    #[serde(rename = "pubkey", alias = "publicKey", alias = "public_key", skip_serializing_if = "String::is_empty")]
    pub Pubkey: String,
    #[serde(rename = "mkey", alias = "key", alias = "password", skip_serializing_if = "String::is_empty")]
    pub Key: String,
    #[serde(rename = "encryption")]
    pub Encryption: u8,
    #[serde(rename = "recordType", alias = "record_type", skip_serializing_if = "String::is_empty")]
    pub RecordType: String,
    #[serde(rename = "dnsttCompat", alias = "dnstt_compat")]
    pub DnsttCompat: bool,
    #[serde(rename = "clientIdSize", alias = "clientid_size")]
    pub ClientIdSize: u8,
    #[serde(rename = "authoritative")]
    pub Authoritative: bool,
    #[serde(rename = "congestionControl", alias = "congestion_control", skip_serializing_if = "String::is_empty")]
    pub CongestionControl: String,
    #[serde(rename = "keepAliveInterval", alias = "keep_alive_interval")]
    pub KeepAliveIntervalMs: u32,
    #[serde(rename = "cert", skip_serializing_if = "String::is_empty")]
    pub Cert: String,
    #[serde(rename = "mtu")]
    pub Mtu: u16,
    #[serde(rename = "tls", skip_serializing_if = "Option::is_none")]
    pub Tls: Option<ProtocolTlsConfig>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct DnsTunnelServerConfig {
    #[serde(rename = "domain", alias = "zone", skip_serializing_if = "String::is_empty")]
    pub Domain: String,
    #[serde(rename = "domains", skip_serializing_if = "Vec::is_empty")]
    pub Domains: Vec<String>,
    #[serde(rename = "privateKey", alias = "private_key", alias = "privkey", skip_serializing_if = "String::is_empty")]
    pub PrivateKey: String,
    #[serde(rename = "mkey", alias = "key", alias = "password", skip_serializing_if = "String::is_empty")]
    pub Key: String,
    #[serde(rename = "encryption")]
    pub Encryption: u8,
    #[serde(rename = "recordType", alias = "record_type", skip_serializing_if = "String::is_empty")]
    pub RecordType: String,
    #[serde(rename = "dnsttCompat", alias = "dnstt_compat")]
    pub DnsttCompat: bool,
    #[serde(rename = "cert", skip_serializing_if = "String::is_empty")]
    pub Cert: String,
    #[serde(rename = "userLevel")]
    pub UserLevel: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct RtcTunnelClientConfig {
    #[serde(rename = "address", alias = "server", alias = "peer", deserialize_with = "address")]
    pub Address: String,
    #[serde(rename = "port", alias = "server_port")]
    pub Port: u16,
    #[serde(rename = "password", alias = "token", alias = "key", skip_serializing_if = "String::is_empty")]
    pub Password: String,
    #[serde(rename = "deviceId", alias = "device_id", skip_serializing_if = "String::is_empty")]
    pub DeviceId: String,
    #[serde(rename = "turnServer", alias = "turn_server", skip_serializing_if = "String::is_empty")]
    pub TurnServer: String,
    #[serde(rename = "turnUsername", alias = "turn_username", skip_serializing_if = "String::is_empty")]
    pub TurnUsername: String,
    #[serde(rename = "turnPassword", alias = "turn_password", skip_serializing_if = "String::is_empty")]
    pub TurnPassword: String,
    #[serde(rename = "turnTransport", alias = "turn_transport", alias = "transport", skip_serializing_if = "String::is_empty")]
    pub TurnTransport: String,
    #[serde(rename = "nativeSrtp", alias = "native_srtp", alias = "encapsulation", skip_serializing_if = "String::is_empty")]
    pub NativeSrtp: String,
    #[serde(rename = "obfs", skip_serializing_if = "String::is_empty")]
    pub Obfs: String,
    #[serde(rename = "callLink", alias = "call_link", alias = "vkLink", alias = "signalingUrl", alias = "signaling_url", skip_serializing_if = "String::is_empty")]
    pub CallLink: String,
    #[serde(rename = "noDtls", alias = "no_dtls")]
    pub NoDtls: bool,
    #[serde(rename = "workers")]
    pub Workers: u8,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct RtcTunnelServerConfig {
    #[serde(rename = "password", alias = "token", alias = "key", skip_serializing_if = "String::is_empty")]
    pub Password: String,
    #[serde(rename = "turnTransport", alias = "turn_transport", alias = "transport", skip_serializing_if = "String::is_empty")]
    pub TurnTransport: String,
    #[serde(rename = "nativeSrtp", alias = "native_srtp", alias = "encapsulation", skip_serializing_if = "String::is_empty")]
    pub NativeSrtp: String,
    #[serde(rename = "obfs", skip_serializing_if = "String::is_empty")]
    pub Obfs: String,
    #[serde(rename = "noDtls", alias = "no_dtls")]
    pub NoDtls: bool,
    #[serde(rename = "userLevel")]
    pub UserLevel: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SelectorConfig {
    #[serde(rename = "outbounds")]
    pub Outbounds: Vec<String>,
    #[serde(rename = "default", skip_serializing_if = "String::is_empty")]
    pub Default: String,
    #[serde(rename = "interruptExistConnections", alias = "interrupt_exist_connections")]
    pub InterruptExistConnections: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct UrlTestConfig {
    #[serde(rename = "outbounds")]
    pub Outbounds: Vec<String>,
    #[serde(rename = "url", skip_serializing_if = "String::is_empty")]
    pub Url: String,
    #[serde(rename = "interval", skip_serializing_if = "String::is_empty")]
    pub Interval: String,
    #[serde(rename = "tolerance")]
    pub Tolerance: u32,
    #[serde(rename = "pinned", skip_serializing_if = "String::is_empty")]
    pub Pinned: String,
    #[serde(rename = "interruptExistConnections", alias = "interrupt_exist_connections")]
    pub InterruptExistConnections: bool,
}

fn reserved<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<Vec<u8>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Reserved {
        Text(String),
        Bytes(Vec<u8>),
    }
    match Reserved::deserialize(d)? {
        Reserved::Bytes(bytes) => Ok(bytes),
        Reserved::Text(s) => STANDARD.decode(s).map_err(serde::de::Error::custom),
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct WireGuardPeerConfig {
    #[serde(rename = "publicKey")]
    pub PublicKey: String,
    #[serde(rename = "preSharedKey", alias = "presharedKey")]
    pub PreSharedKey: String,
    #[serde(rename = "endpoint")]
    pub Endpoint: String,
    #[serde(
        rename = "keepAlive",
        alias = "keep_alive",
        alias = "persistentKeepalive",
        alias = "persistent_keepalive_interval",
        alias = "PersistentKeepalive",
        skip_serializing_if = "Option::is_none"
    )]
    pub KeepAlive: Option<AwgUintRange>,
    #[serde(rename = "allowedIPs", alias = "allowedIps")]
    pub AllowedIPs: Vec<String>,
    #[serde(rename = "level")]
    pub Level: u32,
    #[serde(rename = "email")]
    pub Email: String,
    #[serde(
        rename = "relay_key",
        alias = "relayKey",
        alias = "RelayKey",
        skip_serializing_if = "String::is_empty"
    )]
    pub RelayKey: String,
    #[serde(
        rename = "relay_path",
        alias = "relayPath",
        alias = "RelayPath",
        skip_serializing_if = "String::is_empty"
    )]
    pub RelayPath: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct TunConfig {
    #[serde(rename = "name")]
    pub Name: String,
    #[serde(rename = "desc")]
    pub Desc: String,
    #[serde(rename = "guid")]
    pub GUID: String,
    #[serde(rename = "mtu")]
    pub MTU: u32,
    #[serde(rename = "gateway")]
    pub Gateway: Vec<String>,
    #[serde(rename = "dns")]
    pub DNS: Vec<String>,
    #[serde(rename = "userLevel")]
    pub UserLevel: u32,
    #[serde(rename = "autoSystemRoutingTable")]
    pub AutoSystemRoutingTable: Vec<String>,
    #[serde(rename = "autoOutboundsInterface")]
    pub AutoOutboundsInterface: Option<String>,
    #[serde(rename = "autoSystemDnsToGateway")]
    pub AutoSystemDnsToGateway: bool,
    #[serde(rename = "autoSystemWfpBlockLeak")]
    pub AutoSystemWfpBlockLeak: Vec<String>,
}

merged_config! {
    #[derive(Debug, Clone, Default, Serialize)]
    #[serde(default)]
    pub struct HysteriaServerConfig {
        #[serde(rename = "version")]
        pub Version: i32,
        #[serde(rename = "users")]
        pub Users: Vec<HysteriaUserConfig>,
        #[serde(rename = "clients", default, skip_serializing)]
        pub Clients: Option<Vec<HysteriaUserConfig>>,
    }
    raw HysteriaInboundConfigRaw;
    merge |raw, out, keys| {
        let _ = (&raw, &keys);
        if let Some(clients) = out.Clients.take() {
            out.Users = clients;
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct HysteriaUserConfig {
    #[serde(rename = "auth")]
    pub Auth: String,
    #[serde(rename = "level")]
    pub Level: u32,
    #[serde(rename = "email")]
    pub Email: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct HysteriaClientConfig {
    #[serde(rename = "version")]
    pub Version: i32,
    #[serde(rename = "address")]
    pub Address: String,
    #[serde(rename = "port")]
    pub Port: u16,
}

merged_config! {
    #[derive(Debug, Clone, Default, Serialize)]
    #[serde(default)]
    pub struct MasqueServerConfig {
        #[serde(rename = "users")]
        pub Users: Vec<PasswordAccount>,
        #[serde(rename = "clients", default, skip_serializing)]
        pub Clients: Option<Vec<PasswordAccount>>,
        #[serde(rename = "address")]
        pub Address: Vec<String>,
        #[serde(rename = "mtu")]
        pub MTU: u32,
    }
    raw MasqueInboundConfigRaw;
    merge |raw, out, keys| {
        let _ = (&raw, &keys);
        if let Some(clients) = out.Clients.take() {
            out.Users = clients;
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct MasqueClientConfig {
    #[serde(rename = "address")]
    pub Address: String,
    #[serde(rename = "port")]
    pub Port: u16,
    #[serde(rename = "remoteDNS")]
    pub RemoteDNS: Vec<IpAddr>,
}
