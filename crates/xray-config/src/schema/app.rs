#![allow(non_snake_case)]
use super::types::{
    address, empty_ports, list_map, one_or_many, option_strings, policy_levels, ports, strings,
};
use croner::parser::{CronParser, Seconds, Year};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::{
    collections::BTreeMap,
    net::IpAddr,
    path::{Component, Path},
    time::Duration as StdDuration,
};
use xray_common::{PortList, Result, XrayError};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct LogConfig {
    #[serde(rename = "access")]
    pub AccessLog: String,
    #[serde(rename = "error")]
    pub ErrorLog: String,
    #[serde(rename = "logLevel", alias = "loglevel")]
    pub LogLevel: String,
    #[serde(rename = "dnsLog")]
    pub DNSLog: bool,
    #[serde(rename = "maskAddress")]
    pub MaskAddress: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct VersionConfig {
    #[serde(rename = "min")]
    pub MinVersion: String,
    #[serde(rename = "max")]
    pub MaxVersion: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct GeodataAssetConfig {
    #[serde(rename = "url")]
    pub URL: String,
    #[serde(rename = "file")]
    pub File: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct GeodataConfig {
    #[serde(rename = "cron")]
    pub Cron: Option<String>,
    #[serde(rename = "outbound")]
    pub Outbound: String,
    #[serde(rename = "assets")]
    pub Assets: Vec<GeodataAssetConfig>,
}

/// Migrate deprecated xray-rules-dat `.dat` asset URLs to the compressed form.
pub fn migrate_geodata_url(asset_url: &str) -> String {
    let lower = asset_url.to_ascii_lowercase();
    if lower.ends_with(".dat")
        && (lower.starts_with("https://github.com/xtls/xray-rules-dat/")
            || lower.starts_with("https://raw.githubusercontent.com/xtls/xray-rules-dat/"))
    {
        return format!("{asset_url}.gz");
    }
    asset_url.to_string()
}

fn validate_geodata_cron(spec: &str) -> Result<()> {
    let spec = spec.trim();
    if spec.is_empty() {
        return Err(XrayError::Config("invalid geodata cron".into()));
    }
    let lower = spec.to_ascii_lowercase();
    if lower.starts_with("@every") {
        if !lower.starts_with("@every ") && lower != "@every" {
            return Err(XrayError::Config(format!("invalid geodata cron: {spec}")));
        }
        let duration = spec[6..].trim();
        let nanos = parse_duration(duration)
            .ok_or_else(|| XrayError::Config(format!("invalid geodata cron: {spec}")))?;
        if nanos < 60_000_000_000 {
            return Err(XrayError::Config(
                "geodata cron interval must be at least 1 minute".into(),
            ));
        }
        return Ok(());
    }
    match lower.as_str() {
        "@yearly" | "@annually" | "@monthly" | "@weekly" | "@daily" | "@midnight" | "@hourly" => {
            return Ok(());
        }
        _ if lower.starts_with('@') => {
            return Err(XrayError::Config(format!("invalid geodata cron: {spec}")));
        }
        _ => (),
    }
    let parser = CronParser::builder()
        .seconds(Seconds::Disallowed)
        .year(Year::Disallowed)
        .build();
    parser
        .parse(spec)
        .map(|_| ())
        .map_err(|error| XrayError::Config(format!("invalid geodata cron: {error}")))
}

fn validate_geodata_file(file: &str) -> Result<()> {
    if file.is_empty() || file.contains(['\\', '\0']) {
        return Err(XrayError::Config(format!(
            "invalid geodata asset file: {file}"
        )));
    }
    let path = Path::new(file);
    let mut normal = 0;
    for component in path.components() {
        match component {
            Component::Normal(_) => normal += 1,
            Component::CurDir => (),
            _ => {
                return Err(XrayError::Config(format!(
                    "invalid geodata asset file: {file}"
                )));
            }
        }
    }
    if normal == 0 {
        return Err(XrayError::Config(format!(
            "invalid geodata asset file: {file}"
        )));
    }
    if !path
        .extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| extension.eq_ignore_ascii_case("dat"))
    {
        return Err(XrayError::Config(
            "geodata asset file extension must be .dat".into(),
        ));
    }
    Ok(())
}

impl GeodataConfig {
    pub(super) fn validate(&self) -> Result<()> {
        if let Some(cron) = &self.Cron {
            validate_geodata_cron(cron)?;
        }
        if self.Assets.len() > 100 {
            return Err(XrayError::Config(
                "geodata supports at most 100 assets".into(),
            ));
        }
        for asset in &self.Assets {
            let host = asset
                .URL
                .strip_prefix("https://")
                .and_then(|url| url.split(['/', '?', '#']).next());
            if host.is_none_or(str::is_empty) || asset.URL.contains(char::is_whitespace) {
                return Err(XrayError::Config(
                    "geodata assets require an HTTPS URL".into(),
                ));
            }
            validate_geodata_file(&asset.File)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct MetricsConfig {
    #[serde(rename = "tag")]
    pub Tag: String,
    #[serde(rename = "listen")]
    pub Listen: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct APIConfig {
    #[serde(rename = "tag")]
    pub Tag: String,
    #[serde(rename = "listen")]
    pub Listen: String,
    #[serde(rename = "services")]
    pub Services: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PolicyConfig {
    #[serde(rename = "levels", deserialize_with = "policy_levels")]
    pub Levels: BTreeMap<u32, Policy>,
    #[serde(rename = "system")]
    pub System: SystemPolicy,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Policy {
    #[serde(rename = "handshake")]
    pub Handshake: Option<u32>,
    #[serde(rename = "connIdle")]
    pub ConnectionIdle: Option<u32>,
    #[serde(rename = "uplinkOnly")]
    pub UplinkOnly: Option<u32>,
    #[serde(rename = "downlinkOnly")]
    pub DownlinkOnly: Option<u32>,
    #[serde(rename = "bufferSize")]
    pub BufferSize: Option<i32>,
    #[serde(rename = "statsUserUplink")]
    pub StatsUserUplink: bool,
    #[serde(rename = "statsUserDownlink")]
    pub StatsUserDownlink: bool,
    #[serde(rename = "statsUserOnline")]
    pub StatsUserOnline: bool,
}

impl Policy {
    pub fn buffer_bytes(&self) -> Option<i64> {
        self.BufferSize
            .map(|size| if size < 0 { -1 } else { i64::from(size) * 1024 })
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SystemPolicy {
    #[serde(rename = "statsInboundUplink")]
    pub StatsInboundUplink: bool,
    #[serde(rename = "statsInboundDownlink")]
    pub StatsInboundDownlink: bool,
    #[serde(rename = "statsOutboundUplink")]
    pub StatsOutboundUplink: bool,
    #[serde(rename = "statsOutboundDownlink")]
    pub StatsOutboundDownlink: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(transparent)]
pub struct FakeDNSConfig {
    #[serde(deserialize_with = "one_or_many")]
    pub pools: Vec<FakeDNSPoolElementConfig>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FakeDNSPoolElementConfig {
    #[serde(rename = "ipPool")]
    pub IPPool: String,
    #[serde(rename = "poolSize")]
    pub LRUSize: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct DNSConfig {
    #[serde(rename = "servers", deserialize_with = "servers")]
    pub Servers: Vec<NameServerConfig>,
    #[serde(rename = "script")]
    pub Script: String,
    #[serde(rename = "hosts", deserialize_with = "list_map")]
    pub Hosts: BTreeMap<String, Vec<String>>,
    #[serde(rename = "clientIp", alias = "clientIP")]
    pub ClientIP: Option<IpAddr>,
    #[serde(rename = "tag")]
    pub Tag: String,
    #[serde(rename = "queryStrategy")]
    pub QueryStrategy: String,
    #[serde(rename = "disableCache")]
    pub DisableCache: bool,
    #[serde(rename = "serveStale")]
    pub ServeStale: bool,
    #[serde(rename = "serveExpiredTTL", alias = "serveExpiredTtl")]
    pub ServeExpiredTTL: u32,
    #[serde(rename = "disableFallback")]
    pub DisableFallback: bool,
    #[serde(rename = "disableFallbackIfMatch")]
    pub DisableFallbackIfMatch: bool,
    #[serde(rename = "enableParallelQuery")]
    pub EnableParallelQuery: bool,
    #[serde(rename = "useSystemHosts")]
    pub UseSystemHosts: bool,
}

merged_config! {
    #[derive(Debug, Clone, Default, Serialize)]
    #[serde(default)]
    pub struct NameServerConfig {
        #[serde(rename = "id")]
        pub ID: String,
        #[serde(rename = "address", deserialize_with = "address")]
        pub Address: String,
        #[serde(rename = "clientIp", alias = "clientIP")]
        pub ClientIP: Option<IpAddr>,
        #[serde(rename = "port")]
        pub Port: u16,
        #[serde(rename = "skipFallback")]
        pub SkipFallback: bool,
        #[serde(rename = "domains", deserialize_with = "strings")]
        pub Domains: Vec<String>,
        #[serde(rename = "expectedIPs", deserialize_with = "strings")]
        pub ExpectedIPs: Vec<String>,
        #[serde(rename = "expectIPs", deserialize_with = "strings", skip_serializing)]
        pub ExpectIPs: Vec<String>,
        #[serde(
            rename = "unexpectedIPs",
            alias = "unexpectedIps",
            deserialize_with = "strings"
        )]
        pub UnexpectedIPs: Vec<String>,
        #[serde(rename = "queryStrategy")]
        pub QueryStrategy: String,
        #[serde(rename = "tag")]
        pub Tag: String,
        #[serde(rename = "timeoutMs")]
        pub TimeoutMs: u64,
        #[serde(rename = "disableCache")]
        pub DisableCache: Option<bool>,
        #[serde(rename = "serveStale")]
        pub ServeStale: Option<bool>,
        #[serde(rename = "serveExpiredTTL", alias = "serveExpiredTtl")]
        pub ServeExpiredTTL: Option<u32>,
        #[serde(rename = "finalQuery")]
        pub FinalQuery: bool,
    }
    raw NameServerConfigRaw;
    merge |raw, out, keys| {
        let _ = (&raw, &keys);
        if out.ExpectedIPs.is_empty() {
            out.ExpectedIPs = std::mem::take(&mut out.ExpectIPs);
        }
    }
}

fn servers<'de, D: Deserializer<'de>>(
    d: D,
) -> std::result::Result<Vec<NameServerConfig>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Server {
        Address(#[serde(deserialize_with = "address")] String),
        Object(Box<NameServerConfig>),
    }
    Ok(Vec::<Server>::deserialize(d)?
        .into_iter()
        .map(|server| match server {
            Server::Address(address) => NameServerConfig {
                Address: address,
                ..Default::default()
            },
            Server::Object(server) => *server,
        })
        .collect())
}

impl DNSConfig {
    pub(super) fn default_fake_dns(&self) -> Option<FakeDNSConfig> {
        if !self
            .Servers
            .iter()
            .any(|s| s.Address.eq_ignore_ascii_case("fakedns"))
        {
            return None;
        }
        let v4 = "198.18.0.0/15";
        let v6 = "2001:2::/48";
        let pool = |ip_pool: &str, pool_size| FakeDNSPoolElementConfig {
            IPPool: ip_pool.into(),
            LRUSize: pool_size,
        };
        let pools = match self
            .QueryStrategy
            .to_ascii_lowercase()
            .replace(['_', '-'], "")
            .as_str()
        {
            "useip4" | "useipv4" => vec![pool(v4, 65535)],
            "useip6" | "useipv6" => vec![pool(v6, 65535)],
            _ => vec![pool(v4, 32768), pool(v6, 32768)],
        };
        Some(FakeDNSConfig { pools })
    }

    pub fn validate(&self) -> Result<()> {
        if !self.Script.is_empty()
            && (self.DisableFallback || self.DisableFallbackIfMatch || self.EnableParallelQuery)
        {
            return Err(XrayError::Config("DNS script cannot be used with disableFallback, disableFallbackIfMatch or enableParallelQuery".into()));
        }
        for (i, server) in self.Servers.iter().enumerate() {
            if server.Address.is_empty() {
                return Err(XrayError::Config(format!(
                    "DNS server {i} requires address"
                )));
            }
            if !self.Script.is_empty()
                && (!server.Domains.is_empty() || server.SkipFallback || server.FinalQuery)
            {
                return Err(XrayError::Config(format!(
                    "DNS script cannot be used with domains, skipFallback or finalQuery in server {i}"
                )));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct RouterConfig {
    #[serde(rename = "domainStrategy")]
    pub DomainStrategy: Option<String>,
    #[serde(rename = "domainMatcher", skip_serializing)]
    pub domain_matcher: String,
    #[serde(rename = "rules")]
    pub RuleList: Vec<RouterRule>,
    #[serde(rename = "balancers")]
    pub Balancers: Vec<BalancingRule>,
    #[serde(rename = "script")]
    pub Script: String,
}

impl RouterConfig {
    pub fn validate(&self) -> Result<()> {
        if !self.Script.is_empty() && (self.DomainStrategy.is_some() || !self.RuleList.is_empty()) {
            return Err(XrayError::Config(
                "routing script cannot be used with domainStrategy or rules".into(),
            ));
        }
        for (i, rule) in self.RuleList.iter().enumerate() {
            if rule.OutboundTag.is_empty() && rule.BalancerTag.is_empty() {
                return Err(XrayError::Config(format!(
                    "routing.rules[{i}] requires outboundTag or balancerTag"
                )));
            }
        }
        for b in &self.Balancers {
            if b.Tag.is_empty() || b.Selectors.is_empty() {
                return Err(XrayError::Config(
                    "balancer requires tag and selector".into(),
                ));
            }
            if !matches!(
                b.Strategy.Type.to_ascii_lowercase().as_str(),
                "" | "random" | "roundrobin" | "leastload" | "leastping"
            ) {
                return Err(XrayError::Config(format!(
                    "unknown balancing strategy: {}",
                    b.Strategy.Type
                )));
            }
        }
        Ok(())
    }
}

merged_config! {
    #[derive(Debug, Clone, Default, Serialize)]
    #[serde(default)]
    pub struct RouterRule {
        #[serde(rename = "type")]
        pub kind: String,
        #[serde(rename = "ruleTag")]
        pub RuleTag: String,
        #[serde(rename = "outboundTag")]
        pub OutboundTag: String,
        #[serde(rename = "balancerTag")]
        pub BalancerTag: String,
        #[serde(rename = "domain", deserialize_with = "strings")]
        pub Domain: Vec<String>,
        #[serde(rename = "domains", deserialize_with = "option_strings", skip_serializing)]
        pub Domains: Option<Vec<String>>,
        #[serde(rename = "ip", deserialize_with = "strings")]
        pub IP: Vec<String>,
        #[serde(
            rename = "port",
            deserialize_with = "ports",
            skip_serializing_if = "empty_ports"
        )]
        pub Port: PortList,
        #[serde(rename = "network", deserialize_with = "strings")]
        pub Network: Vec<String>,
        #[serde(rename = "source", deserialize_with = "strings")]
        pub Source: Vec<String>,
        #[serde(
            rename = "sourceIP",
            deserialize_with = "option_strings",
            skip_serializing
        )]
        pub SourceIP: Option<Vec<String>>,
        #[serde(
            rename = "sourcePort",
            deserialize_with = "ports",
            skip_serializing_if = "empty_ports"
        )]
        pub SourcePort: PortList,
        #[serde(rename = "user", deserialize_with = "strings")]
        pub User: Vec<String>,
        #[serde(
            rename = "vlessRoute",
            deserialize_with = "ports",
            skip_serializing_if = "empty_ports"
        )]
        pub VlessRoute: PortList,
        #[serde(rename = "inboundTag", deserialize_with = "strings")]
        pub InboundTag: Vec<String>,
        #[serde(rename = "protocol", deserialize_with = "strings")]
        pub Protocols: Vec<String>,
        #[serde(rename = "attrs")]
        pub Attributes: BTreeMap<String, String>,
        #[serde(rename = "localIP", alias = "localIp", deserialize_with = "strings")]
        pub LocalIP: Vec<String>,
        #[serde(
            rename = "localPort",
            deserialize_with = "ports",
            skip_serializing_if = "empty_ports"
        )]
        pub LocalPort: PortList,
        #[serde(rename = "process", deserialize_with = "strings")]
        pub Process: Vec<String>,
        #[serde(rename = "localOS", alias = "localOs", deserialize_with = "strings")]
        pub LocalOS: Vec<String>,
        #[serde(rename = "webhook")]
        pub Webhook: Option<WebhookRuleConfig>,
    }
    raw RoutingRuleRaw;
    merge |raw, out, keys| {
        let _ = (&raw, &keys);
        if let Some(domains) = out.Domains.take() {
            out.Domain = domains;
        }
        if let Some(source) = out.SourceIP.take() {
            out.Source = source;
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct WebhookRuleConfig {
    #[serde(rename = "url")]
    pub URL: String,
    #[serde(rename = "deduplication")]
    pub Deduplication: u32,
    #[serde(rename = "headers")]
    pub Headers: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct BalancingRule {
    #[serde(rename = "tag")]
    pub Tag: String,
    #[serde(rename = "selector", deserialize_with = "strings")]
    pub Selectors: Vec<String>,
    #[serde(rename = "strategy")]
    pub Strategy: StrategyConfig,
    #[serde(rename = "fallbackTag")]
    pub FallbackTag: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct StrategyConfig {
    #[serde(rename = "type")]
    pub Type: String,
    #[serde(rename = "settings")]
    pub Settings: LeastLoadSettings,
}

impl Default for StrategyConfig {
    fn default() -> Self {
        Self {
            Type: "random".into(),
            Settings: LeastLoadSettings::default(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct LeastLoadSettings {
    #[serde(rename = "costs")]
    pub Costs: Vec<StrategyWeight>,
    #[serde(rename = "baselines")]
    pub Baselines: Vec<Duration>,
    #[serde(rename = "expected")]
    pub Expected: i32,
    #[serde(rename = "maxRTT", alias = "maxRtt")]
    pub MaxRTT: Duration,
    #[serde(rename = "tolerance")]
    pub Tolerance: f64,
    #[serde(rename = "healthCheck", skip_serializing)]
    pub health_check: Option<HealthCheckSettings>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct StrategyWeight {
    #[serde(rename = "regexp")]
    pub Regexp: bool,
    #[serde(rename = "match")]
    pub Match: String,
    #[serde(rename = "value")]
    pub Value: f32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ObservatoryConfig {
    #[serde(rename = "subjectSelector")]
    pub SubjectSelector: Vec<String>,
    #[serde(rename = "probeURL", alias = "probeUrl")]
    pub ProbeURL: String,
    #[serde(rename = "probeInterval")]
    pub ProbeInterval: Duration,
    #[serde(rename = "enableConcurrency")]
    pub EnableConcurrency: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct BurstObservatoryConfig {
    #[serde(rename = "subjectSelector")]
    pub SubjectSelector: Vec<String>,
    #[serde(rename = "pingConfig")]
    pub HealthCheck: Option<HealthCheckSettings>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct HealthCheckSettings {
    #[serde(rename = "destination")]
    pub Destination: String,
    #[serde(rename = "connectivity")]
    pub Connectivity: String,
    #[serde(rename = "interval")]
    pub Interval: Duration,
    #[serde(rename = "sampling")]
    pub SamplingCount: i32,
    #[serde(rename = "timeout")]
    pub Timeout: Duration,
    #[serde(rename = "httpMethod")]
    pub HttpMethod: String,
}

/// Go time.Duration in signed nanoseconds. Negative timeouts clamp to zero at use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Duration(pub i64);

impl Duration {
    pub fn duration(self) -> StdDuration {
        StdDuration::from_nanos(self.0.try_into().unwrap_or_default())
    }
}

impl Serialize for Duration {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.collect_str(&format_args!("{}ns", self.0))
    }
}

impl<'de> Deserialize<'de> for Duration {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        parse_duration(&s)
            .map(Self)
            .ok_or_else(|| serde::de::Error::custom(format!("invalid duration: {s}")))
    }
}

fn parse_duration(input: &str) -> Option<i64> {
    let mut s = input.strip_prefix(['+', '-']).unwrap_or(input);
    if s == "0" {
        return Some(0);
    }
    if s.is_empty() {
        return None;
    }
    let mut total = 0i128;
    while !s.is_empty() {
        let end = s.find(|c: char| !c.is_ascii_digit() && c != '.')?;
        let (num, rest) = s.split_at(end);
        let (unit, multiplier) = [
            ("ns", 1),
            ("us", 1000),
            ("µs", 1000),
            ("μs", 1000),
            ("ms", 1_000_000),
            ("s", 1_000_000_000),
            ("m", 60_000_000_000),
            ("h", 3_600_000_000_000i128),
        ]
        .into_iter()
        .find(|(unit, _)| rest.starts_with(unit))?;
        let (integer, fraction) = num.split_once('.').unwrap_or((num, ""));
        if integer.is_empty() && fraction.is_empty() {
            return None;
        }
        if !integer.is_empty() {
            total = total.checked_add(integer.parse::<i128>().ok()?.checked_mul(multiplier)?)?;
        }
        if !fraction.is_empty() {
            if !fraction.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let digits = &fraction[..fraction.len().min(20)];
            total = total.checked_add(
                digits.parse::<i128>().ok()? * multiplier / 10i128.pow(digits.len() as u32),
            )?;
        }
        s = &rest[unit.len()..];
    }
    if input.starts_with('-') {
        total = -total;
    }
    total.try_into().ok()
}

/// Sing-box / Clash REST API settings (`experimental.clash_api`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ClashApiConfig {
    #[serde(rename = "externalController", alias = "external_controller", skip_serializing_if = "String::is_empty")]
    pub ExternalController: String,
    #[serde(rename = "secret", skip_serializing_if = "String::is_empty")]
    pub Secret: String,
    #[serde(rename = "defaultMode", alias = "default_mode", skip_serializing_if = "String::is_empty")]
    pub DefaultMode: String,
    #[serde(rename = "externalUi", alias = "external_ui", skip_serializing_if = "String::is_empty")]
    pub ExternalUi: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ExperimentalConfig {
    #[serde(rename = "clashApi", alias = "clash_api", skip_serializing_if = "Option::is_none")]
    pub ClashApi: Option<ClashApiConfig>,
}
