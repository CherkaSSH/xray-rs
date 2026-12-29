/// Generate a serializable config struct whose deserializer canonicalizes
/// case-insensitive JSON keys and resolves legacy/current alias pairs with Go
/// field precedence. The merge body runs after field decoding and may use
/// `keys` (canonical keys present in the input object) to distinguish an
/// explicitly empty value from an omitted field.
macro_rules! merged_config {
    // Streaming arm used for the root config so serde_json keeps line/column
    // diagnostics for type errors in top-level fields.
    (
        stream
        $(#[$smeta:meta])*
        pub struct $name:ident {
            $(
                $(#[$fmeta:meta])*
                pub $field:ident : $fty:ty
            ),* $(,)?
        }
        raw $raw:ident;
        merge |$r:ident, $o:ident, $keys:ident| $body:block
    ) => {
        $(#[$smeta])*
        pub struct $name {
            $( $(#[$fmeta])* pub $field : $fty ),*
        }

        $(#[$smeta])*
        #[derive(serde::Deserialize)]
        struct $raw {
            $( $(#[$fmeta])* pub $field : $fty ),*
        }

        impl<'de> serde::Deserialize<'de> for $name {
            fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
            where
                D: serde::Deserializer<'de>,
            {
                let (deserializer, seen_keys) =
                    crate::loader::canonical_deserializer(deserializer);
                let $r = <$raw as serde::Deserialize>::deserialize(deserializer)?;
                let $keys: Vec<String> = std::mem::take(&mut *seen_keys.borrow_mut());
                let mut $o = $name {
                    $( $field: $r.$field ),*
                };
                let _ = &mut $o;
                let $r = ();
                let _ = &$r;
                let _ = &$keys;
                $body
                Ok($o)
            }
        }
    };
    // Value arm for nested config structs. Working through a Value also breaks
    // the recursive deserializer types in `StreamConfig`/`SplitHTTPConfig`.
    (
        $(#[$smeta:meta])*
        pub struct $name:ident {
            $(
                $(#[$fmeta:meta])*
                pub $field:ident : $fty:ty
            ),* $(,)?
        }
        raw $raw:ident;
        merge |$r:ident, $o:ident, $keys:ident| $body:block
    ) => {
        $(#[$smeta])*
        pub struct $name {
            $( $(#[$fmeta])* pub $field : $fty ),*
        }

        $(#[$smeta])*
        #[derive(serde::Deserialize)]
        struct $raw {
            $( $(#[$fmeta])* pub $field : $fty ),*
        }

        impl<'de> serde::Deserialize<'de> for $name {
            fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
            where
                D: serde::Deserializer<'de>,
            {
                let value = <serde_json::Value as serde::Deserialize>::deserialize(deserializer)?;
                let value = crate::loader::canonicalize_json_keys(value);
                let $keys: Vec<String> = value
                    .as_object()
                    .map(|object| object.keys().cloned().collect())
                    .unwrap_or_default();
                let $r = <$raw as serde::Deserialize>::deserialize(value)
                    .map_err(serde::de::Error::custom)?;
                let mut $o = $name {
                    $( $field: $r.$field ),*
                };
                let _ = &mut $o;
                let $r = ();
                let _ = &$r;
                let _ = &$keys;
                $body
                Ok($o)
            }
        }
    };
}

mod app;
mod protocol;
mod transport;
mod types;
mod validate;

pub use app::*;
pub use protocol::*;
pub use transport::*;
pub use types::Int32Range;
pub(crate) use validate::decode_wg_key;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use types::{ports, strings};
use xray_common::{PortList, Result, XrayError};

merged_config! {
    stream
    #[derive(Debug, Clone, Default, Serialize)]
    #[serde(default)]
    pub struct Config {
        #[serde(rename = "inbounds")]
        pub InboundConfigs: Vec<InboundDetourConfig>,
        #[serde(rename = "outbounds")]
        pub OutboundConfigs: Vec<OutboundDetourConfig>,
        #[serde(rename = "dns")]
        pub DNSConfig: Option<DNSConfig>,
        #[serde(rename = "routing")]
        pub RouterConfig: Option<RouterConfig>,
        #[serde(rename = "policy")]
        pub Policy: Option<PolicyConfig>,
        #[serde(rename = "metrics")]
        pub Metrics: Option<MetricsConfig>,
        #[serde(rename = "api")]
        pub API: Option<APIConfig>,
        #[serde(rename = "fakeDns", alias = "fakedns", alias = "fakeDNS")]
        pub FakeDNS: Option<FakeDNSConfig>,
        #[serde(rename = "observatory")]
        pub Observatory: Option<ObservatoryConfig>,
        #[serde(rename = "burstObservatory")]
        pub BurstObservatory: Option<BurstObservatoryConfig>,
        #[serde(rename = "stats")]
        pub Stats: Option<Value>,
        #[serde(rename = "log")]
        pub LogConfig: Option<Value>,
        #[serde(rename = "env")]
        pub Env: BTreeMap<String, String>,
        #[serde(rename = "version")]
        pub Version: Option<VersionConfig>,
        #[serde(rename = "geodata")]
        pub Geodata: Option<GeodataConfig>,
        #[serde(rename = "reverse")]
        pub Reverse: Option<Value>,
        #[serde(rename = "transport")]
        pub Transport: Option<BTreeMap<String, Value>>,
        #[serde(rename = "experimental")]
        pub Experimental: Option<ExperimentalConfig>,
    }
    raw XrayConfigRaw;
    merge |raw, out, keys| {
        let _ = (&raw, &keys);
    }
}

impl Config {
    /// Apply defaults that depend on other sections only after merging all files.
    pub fn apply_defaults(&mut self) {
        if let Some(metrics) = &mut self.Metrics
            && metrics.Tag.is_empty()
            && !metrics.Listen.is_empty()
        {
            metrics.Tag = "Metrics".into();
        }
        if self.FakeDNS.is_none()
            && let Some(dns) = &self.DNSConfig
        {
            self.FakeDNS = dns.default_fake_dns();
        }
    }

    /// Check the final config, without opening sockets or accessing remote servers.
    pub fn validate(&self) -> Result<()> {
        if let Some(log) = &self.LogConfig {
            types::decode::<LogConfig>(log)?;
        }
        if self.Stats.as_ref().is_some_and(|s| !s.is_object()) {
            return Err(XrayError::Config("stats must be an object".into()));
        }
        if self.API.as_ref().is_some_and(|a| a.Tag.is_empty()) {
            return Err(XrayError::Config("API tag can't be empty.".into()));
        }
        if self
            .Metrics
            .as_ref()
            .is_some_and(|m| m.Tag.is_empty() && m.Listen.is_empty())
        {
            return Err(XrayError::Config("metrics requires tag or listen".into()));
        }
        if self
            .BurstObservatory
            .as_ref()
            .is_some_and(|o| o.HealthCheck.is_none())
        {
            return Err(XrayError::Config(
                "burstObservatory requires pingConfig".into(),
            ));
        }
        if self.Reverse.is_some() {
            return Err(XrayError::Config(
                "legacy reverse was removed; use VLESS reverse".into(),
            ));
        }
        if self.Transport.as_ref().is_some_and(|t| !t.is_empty()) {
            return Err(XrayError::Config(
                "global transport was removed; use streamSettings".into(),
            ));
        }
        if let Some(dns) = &self.DNSConfig {
            dns.validate()?;
        }
        if let Some(routing) = &self.RouterConfig {
            routing.validate()?;
        }
        if let Some(geodata) = &self.Geodata {
            geodata.validate()?;
        }
        for (i, inbound) in self.InboundConfigs.iter().enumerate() {
            inbound.validate().map_err(|e| {
                XrayError::Config(format!("inbounds[{i}] ({}): {e}", inbound.Protocol))
            })?;
        }
        for (i, outbound) in self.OutboundConfigs.iter().enumerate() {
            outbound.validate().map_err(|e| {
                XrayError::Config(format!("outbounds[{i}] ({}): {e}", outbound.Protocol))
            })?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct InboundDetourConfig {
    #[serde(rename = "tag")]
    pub Tag: String,
    #[serde(rename = "listen", deserialize_with = "types::address")]
    pub ListenOn: String,
    #[serde(
        rename = "port",
        deserialize_with = "ports",
        skip_serializing_if = "types::empty_ports"
    )]
    pub PortList: PortList,
    #[serde(rename = "protocol", deserialize_with = "types::protocol")]
    pub Protocol: String,
    #[serde(rename = "settings")]
    pub Settings: Value,
    #[serde(rename = "streamSettings")]
    pub StreamSetting: Option<StreamConfig>,
    #[serde(rename = "sniffing")]
    pub SniffingConfig: Option<SniffingConfig>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct OutboundDetourConfig {
    #[serde(rename = "tag")]
    pub Tag: String,
    #[serde(rename = "protocol", deserialize_with = "types::protocol")]
    pub Protocol: String,
    #[serde(rename = "settings")]
    pub Settings: Value,
    #[serde(rename = "sendThrough")]
    pub SendThrough: Option<String>,
    #[serde(rename = "streamSettings")]
    pub StreamSetting: Option<StreamConfig>,
    #[serde(rename = "proxySettings", skip_serializing_if = "Option::is_none")]
    pub ProxySettings: Option<ProxySettings>,
    #[serde(rename = "mux", skip_serializing_if = "Option::is_none")]
    pub LegacyMux: Option<MuxConfig>,
    #[serde(rename = "targetStrategy")]
    pub TargetStrategy: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct ProxySettings {
    pub tag: String,
    pub transport_layer: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SniffingConfig {
    #[serde(rename = "enabled")]
    pub Enabled: bool,
    #[serde(rename = "destOverride", deserialize_with = "sniff_protocols")]
    pub DestOverride: Vec<String>,
    #[serde(rename = "routeOnly")]
    pub RouteOnly: bool,
    #[serde(rename = "metadataOnly")]
    pub MetadataOnly: bool,
    #[serde(rename = "domainsExcluded", deserialize_with = "strings")]
    pub DomainsExcluded: Vec<String>,
    #[serde(rename = "ipsExcluded", deserialize_with = "strings")]
    pub IPsExcluded: Vec<String>,
}

fn sniff_protocols<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Vec<String>, D::Error> {
    let mut list = strings(d)?;
    for name in &mut list {
        name.make_ascii_lowercase();
        match name.as_str() {
            "https" | "ssl" => *name = "tls".into(),
            "fakedns+others" => name.truncate(7),
            _ => (),
        }
    }
    Ok(list)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct MuxConfig {
    pub enabled: bool,
    pub concurrency: i32,
    pub xudp_concurrency: i32,
    #[serde(rename = "xudpProxyUDP443", alias = "xudpProxyUdp443")]
    pub xudp_proxy_udp443: String,
}

#[cfg(test)]
mod tests;
