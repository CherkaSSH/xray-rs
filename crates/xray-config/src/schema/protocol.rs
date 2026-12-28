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
    #[serde(rename = "keepAlive")]
    pub KeepAlive: u32,
    #[serde(rename = "allowedIPs", alias = "allowedIps")]
    pub AllowedIPs: Vec<String>,
    #[serde(rename = "level")]
    pub Level: u32,
    #[serde(rename = "email")]
    pub Email: String,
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
