//! Runtime component registry, sniffing policy, and protocol construction.

use crate::{
    InboundSummary, Router, dns::DNS, fakedns::HolderMulti, log::RuntimeLog, policy, stats,
};
use std::{
    collections::{BTreeSet, HashMap, HashSet},
    net::IpAddr,
    sync::{Arc, Mutex, RwLock},
};
use tokio_util::sync::CancellationToken;
use xray_common::{Result, XrayError};
use xray_config::{
    FreedomConfig, GeoDataLoader, InboundDetourConfig, LoopbackConfig, OutboundDetourConfig,
    ShadowsocksClientConfig, ShadowsocksServerConfig, SniffingConfig, StreamConfig,
    VLessOutboundConfig, geodata::Domain_Type,
};
use xray_proxy::{InboundHandler, OutboundHandler, serve::ListenerScope};

#[derive(Clone, Copy, Default)]
pub(crate) struct SessionGateway {
    pub(crate) origin: Option<IpAddr>,
    pub(crate) source: Option<IpAddr>,
}

tokio::task_local! {
    /// Source/local IP selected by `sendThrough: "origin" | "srcip"`.
    pub(crate) static SESSION_GATEWAY: SessionGateway;
}

/// Canonical protocol name matching the JSON config loader aliases.
pub(crate) fn canonical_protocol(name: &str) -> String {
    let name = name.trim().to_ascii_lowercase();
    match name.as_str() {
        "tunnel" | "redirect" | "tproxy" => "dokodemo-door".into(),
        "auto-selector" | "autoselector" => "urltest".into(),
        "mixed" => "socks".into(),
        "direct" => "freedom".into(),
        "block" => "blackhole".into(),
        "amneziawg" | "awg" => "wireguard".into(),
        "s3bypass" | "s3-bypass" => "fedarisha".into(),
        "hysteria2" => "hysteria".into(),
        "ssr" => "shadowsocksr".into(),
        "stormdns" | "masterdnsvpn" => "masterdns".into(),
        "wdttplus" => "wdtt-plus".into(),
        _ => name,
    }
}

fn normalize_sniff_protocols(values: &[String]) -> Result<Vec<String>> {
    let mut out = Vec::with_capacity(values.len());
    for value in values {
        let name = value.trim().to_ascii_lowercase();
        let name = match name.as_str() {
            "http" => "http".to_owned(),
            "tls" | "https" | "ssl" => "tls".to_owned(),
            "quic" => "quic".to_owned(),
            "fakedns" | "fakedns+others" => "fakedns".to_owned(),
            other => {
                return Err(XrayError::Config(format!(
                    "unknown sniffing protocol: {other}"
                )));
            }
        };
        out.push(name);
    }
    Ok(out)
}

#[derive(Clone)]
pub(crate) struct SniffPolicy {
    pub(crate) enabled: bool,
    pub(crate) dest_override: Vec<String>,
    pub(crate) route_only: bool,
    pub(crate) metadata_only: bool,
    domains_excluded: Option<Arc<xray_config::geodata::DomainMatcher>>,
    ips_excluded: Option<Arc<xray_config::geodata::IPMatcher>>,
}

impl SniffPolicy {
    pub(crate) fn disabled() -> Self {
        Self {
            enabled: false,
            dest_override: Vec::new(),
            route_only: false,
            metadata_only: false,
            domains_excluded: None,
            ips_excluded: None,
        }
    }

    pub(crate) fn compile(cfg: &SniffingConfig, geodata: &GeoDataLoader) -> Result<Self> {
        let protocols = normalize_sniff_protocols(&cfg.DestOverride)?;
        let domains_excluded = if cfg.DomainsExcluded.is_empty() {
            None
        } else {
            Some(Arc::new(geodata.compile_domains(
                &cfg.DomainsExcluded,
                Domain_Type::Domain_Substr,
            )?))
        };
        let ips_excluded = if cfg.IPsExcluded.is_empty() {
            None
        } else {
            Some(Arc::new(geodata.compile_ips(&cfg.IPsExcluded)?))
        };
        Ok(Self {
            enabled: cfg.Enabled,
            dest_override: protocols,
            route_only: cfg.RouteOnly,
            metadata_only: cfg.MetadataOnly,
            domains_excluded,
            ips_excluded,
        })
    }

    pub(crate) fn overrides(&self, protocol: &str) -> bool {
        self.dest_override.iter().any(|entry| {
            !entry.is_empty()
                && (protocol.starts_with(entry.as_str()) || entry.starts_with(protocol))
        })
    }

    pub(crate) fn allows_fakedns(&self) -> bool {
        self.dest_override.iter().any(|entry| entry == "fakedns")
    }

    pub(crate) fn excluded(&self, domain: Option<&str>, ip: Option<IpAddr>) -> bool {
        if let Some(matcher) = &self.domains_excluded
            && let Some(domain) = domain
            && matcher.MatchAny(domain)
        {
            return true;
        }
        if let Some(matcher) = &self.ips_excluded
            && let Some(ip) = ip
            && matcher.Match(ip.to_canonical())
        {
            return true;
        }
        false
    }
}

#[derive(Clone)]
pub(crate) struct InboundEntry {
    pub(crate) config: InboundDetourConfig,
    pub(crate) handler: Arc<dyn InboundHandler>,
    pub(crate) cancel: CancellationToken,
    pub(crate) scope: ListenerScope,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum OutboundKind {
    Regular,
    #[cfg(feature = "extra-apps")]
    Metrics,
    #[cfg(feature = "commander")]
    Commander,
}

impl OutboundKind {
    pub(crate) fn is_internal(self) -> bool {
        !matches!(self, Self::Regular)
    }

    pub(crate) fn is_commander(self) -> bool {
        #[cfg(feature = "commander")]
        {
            matches!(self, Self::Commander)
        }
        #[cfg(not(feature = "commander"))]
        {
            false
        }
    }
}

#[derive(Clone)]
pub(crate) struct OutboundEntry {
    pub(crate) id: u64,
    pub(crate) tag: String,
    pub(crate) config: OutboundDetourConfig,
    pub(crate) handler: Arc<dyn OutboundHandler>,
    pub(crate) cancel: CancellationToken,
    pub(crate) kind: OutboundKind,
}

struct OutboundsState {
    entries: Vec<OutboundEntry>,
    default_id: Option<u64>,
    next_id: u64,
}

impl Default for OutboundsState {
    fn default() -> Self {
        Self {
            entries: Vec::new(),
            default_id: None,
            next_id: 1,
        }
    }
}

struct SniffState {
    inbound: HashMap<String, SniffPolicy>,
    virtual_tags: HashMap<String, SniffPolicy>,
}

pub struct Registry {
    pub(crate) log: Arc<RuntimeLog>,
    pub(crate) stats: Arc<stats::Instance>,
    pub(crate) policy: Arc<policy::Instance>,
    pub(crate) router: Arc<Router>,
    pub(crate) dns: Option<Arc<DNS>>,
    pub(crate) fakedns: Option<Arc<HolderMulti>>,
    pub(crate) geodata: Arc<GeoDataLoader>,
    inbounds: RwLock<Vec<InboundEntry>>,
    outbounds: RwLock<OutboundsState>,
    sniff: RwLock<SniffState>,
    virtual_outbound_tags: Mutex<BTreeSet<String>>,
}

impl Registry {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        log: Arc<RuntimeLog>,
        stats: Arc<stats::Instance>,
        policy: Arc<policy::Instance>,
        router: Arc<Router>,
        dns: Option<Arc<DNS>>,
        fakedns: Option<Arc<HolderMulti>>,
        geodata: Arc<GeoDataLoader>,
    ) -> Self {
        Self {
            log,
            stats,
            policy,
            router,
            dns,
            fakedns,
            geodata,
            inbounds: RwLock::new(Vec::new()),
            outbounds: RwLock::new(OutboundsState::default()),
            sniff: RwLock::new(SniffState {
                inbound: HashMap::new(),
                virtual_tags: HashMap::new(),
            }),
            virtual_outbound_tags: Mutex::new(BTreeSet::new()),
        }
    }

    pub(crate) fn set_inbound_sniff(&self, tag: &str, policy: Option<SniffPolicy>) {
        let mut sniff = self.sniff.write().expect("sniffing lock");
        match policy {
            Some(policy) => {
                sniff.inbound.insert(tag.to_owned(), policy);
            }
            None => {
                sniff.inbound.remove(tag);
            }
        }
    }

    pub(crate) fn sniff_policy(&self, ctx: &xray_proxy::SessionContext) -> SniffPolicy {
        let sniff = self.sniff.read().expect("sniffing lock");
        if ctx.hop_count > 0 || ctx.inbound_protocol == "vless-reverse" {
            sniff
                .virtual_tags
                .get(&ctx.inbound_tag)
                .cloned()
                .unwrap_or_else(SniffPolicy::disabled)
        } else {
            sniff
                .inbound
                .get(&ctx.inbound_tag)
                .cloned()
                .unwrap_or_else(SniffPolicy::disabled)
        }
    }

    /// Rebuild the virtual sniffing table from loopback and VLESS reverse configs.
    pub(crate) fn rebuild_virtual_sniff(&self) -> Result<()> {
        let configs: Vec<OutboundDetourConfig> = self
            .outbounds
            .read()
            .expect("outbounds lock")
            .entries
            .iter()
            .map(|entry| entry.config.clone())
            .collect();
        let mut virtual_tags = HashMap::new();
        for cfg in &configs {
            match canonical_protocol(&cfg.Protocol).as_str() {
                "loopback" => {
                    let settings: LoopbackConfig = cfg.settings_as()?;
                    let policy = match settings.Sniffing.as_ref().filter(|s| s.Enabled) {
                        Some(sniff) => SniffPolicy::compile(sniff, &self.geodata)?,
                        None => SniffPolicy::disabled(),
                    };
                    virtual_tags.insert(settings.InboundTag, policy);
                }
                "vless" => {
                    let settings: VLessOutboundConfig = cfg.settings_as()?;
                    for endpoint in settings.endpoints() {
                        for account in endpoint.accounts() {
                            let Some(reverse) = &account.Reverse else {
                                continue;
                            };
                            if reverse.Tag.is_empty() {
                                continue;
                            }
                            let policy = match reverse.Sniffing.as_ref().filter(|s| s.Enabled) {
                                Some(sniff) => SniffPolicy::compile(sniff, &self.geodata)?,
                                None => SniffPolicy::disabled(),
                            };
                            virtual_tags.insert(reverse.Tag.clone(), policy);
                        }
                    }
                }
                _ => {}
            }
        }
        self.sniff.write().expect("sniffing lock").virtual_tags = virtual_tags;
        Ok(())
    }

    pub(crate) fn insert_inbound(&self, entry: InboundEntry) -> Result<()> {
        let mut inbounds = self.inbounds.write().expect("inbounds lock");
        if !entry.config.Tag.is_empty()
            && inbounds
                .iter()
                .any(|existing| existing.config.Tag == entry.config.Tag)
        {
            return Err(XrayError::Config(format!(
                "existing tag found: {}",
                entry.config.Tag
            )));
        }
        inbounds.push(entry);
        Ok(())
    }

    pub(crate) fn remove_inbound_entry(&self, tag: &str) -> Option<InboundEntry> {
        if tag.is_empty() {
            return None;
        }
        let mut inbounds = self.inbounds.write().expect("inbounds lock");
        let index = inbounds.iter().position(|entry| entry.config.Tag == tag)?;
        Some(inbounds.remove(index))
    }

    pub(crate) fn take_inbounds(&self) -> Vec<InboundEntry> {
        std::mem::take(&mut *self.inbounds.write().expect("inbounds lock"))
    }

    pub(crate) fn inbound_handler(&self, tag: &str) -> Option<Arc<dyn InboundHandler>> {
        if tag.is_empty() {
            return None;
        }
        self.inbounds
            .read()
            .expect("inbounds lock")
            .iter()
            .find(|entry| entry.config.Tag == tag)
            .map(|entry| entry.handler.clone())
    }

    pub(crate) fn fill_protocol(&self, ctx: &mut xray_proxy::SessionContext) {
        if !ctx.inbound_protocol.is_empty() {
            return;
        }
        if let Some(protocol) = self
            .inbounds
            .read()
            .expect("inbounds lock")
            .iter()
            .find(|entry| !ctx.inbound_tag.is_empty() && entry.config.Tag == ctx.inbound_tag)
            .map(|entry| entry.config.Protocol.clone())
        {
            ctx.inbound_protocol = protocol;
        }
    }

    pub(crate) fn insert_outbound(
        &self,
        config: OutboundDetourConfig,
        handler: Arc<dyn OutboundHandler>,
        cancel: CancellationToken,
        kind: OutboundKind,
    ) -> Result<()> {
        let tag = config.Tag.clone();
        if !tag.is_empty()
            && self
                .virtual_outbound_tags
                .lock()
                .expect("virtual tags lock")
                .contains(&tag)
        {
            return Err(XrayError::Config(format!("existing tag found: {tag}")));
        }
        let mut outbounds = self.outbounds.write().expect("outbounds lock");
        if !tag.is_empty()
            && outbounds
                .entries
                .iter()
                .any(|entry| !entry.tag.is_empty() && entry.tag == tag)
        {
            return Err(XrayError::Config(format!("existing tag found: {tag}")));
        }
        let id = outbounds.next_id;
        outbounds.next_id += 1;
        if outbounds.default_id.is_none() && !kind.is_internal() {
            outbounds.default_id = Some(id);
        }
        outbounds.entries.push(OutboundEntry {
            id,
            tag,
            config,
            handler,
            cancel,
            kind,
        });
        Ok(())
    }

    pub(crate) fn remove_outbound_entry(&self, tag: &str) -> Option<OutboundEntry> {
        if tag.is_empty() {
            return None;
        }
        let mut outbounds = self.outbounds.write().expect("outbounds lock");
        let index = outbounds
            .entries
            .iter()
            .position(|entry| !entry.tag.is_empty() && entry.tag == tag)?;
        let removed = outbounds.entries.remove(index);
        if outbounds.default_id == Some(removed.id) {
            outbounds.default_id = None;
        }
        Some(removed)
    }

    pub(crate) fn outbound_entries(&self) -> Vec<OutboundEntry> {
        self.outbounds
            .read()
            .expect("outbounds lock")
            .entries
            .clone()
    }

    pub(crate) fn take_outbounds(&self) -> Vec<OutboundEntry> {
        let mut outbounds = self.outbounds.write().expect("outbounds lock");
        outbounds.default_id = None;
        std::mem::take(&mut outbounds.entries)
    }

    pub(crate) fn outbound_handler(&self, tag: &str) -> Option<Arc<dyn OutboundHandler>> {
        if tag.is_empty() {
            return None;
        }
        self.outbounds
            .read()
            .expect("outbounds lock")
            .entries
            .iter()
            .find(|entry| !entry.tag.is_empty() && entry.tag == tag)
            .map(|entry| entry.handler.clone())
    }

    pub(crate) fn default_outbound(&self) -> Option<Arc<dyn OutboundHandler>> {
        let outbounds = self.outbounds.read().expect("outbounds lock");
        let id = outbounds.default_id?;
        outbounds
            .entries
            .iter()
            .find(|entry| entry.id == id)
            .map(|entry| entry.handler.clone())
    }

    pub(crate) fn outbound_configs(&self) -> Vec<OutboundDetourConfig> {
        self.outbounds
            .read()
            .expect("outbounds lock")
            .entries
            .iter()
            .filter(|entry| !entry.kind.is_commander())
            .map(|entry| entry.config.clone())
            .collect()
    }

    pub(crate) fn outbound_tags(&self) -> Vec<String> {
        self.outbounds
            .read()
            .expect("outbounds lock")
            .entries
            .iter()
            .filter(|entry| !entry.tag.is_empty())
            .map(|entry| entry.tag.clone())
            .collect()
    }

    pub(crate) fn has_regular_outbound(&self, tag: &str) -> bool {
        self.outbounds
            .read()
            .expect("outbounds lock")
            .entries
            .iter()
            .any(|entry| !entry.tag.is_empty() && entry.tag == tag)
    }

    pub(crate) fn add_virtual_tag(&self, tag: &str) -> Result<()> {
        if tag.is_empty() {
            return Err(XrayError::Config("VLESS reverse requires a tag".into()));
        }
        if self.has_regular_outbound(tag) {
            return Err(XrayError::Config(format!("existing tag found: {tag}")));
        }
        self.virtual_outbound_tags
            .lock()
            .expect("virtual tags lock")
            .insert(tag.to_owned());
        self.refresh_router_tags();
        Ok(())
    }

    pub(crate) fn remove_virtual_tag(&self, tag: &str) {
        self.virtual_outbound_tags
            .lock()
            .expect("virtual tags lock")
            .remove(tag);
        self.refresh_router_tags();
    }

    pub(crate) fn refresh_router_tags(&self) {
        let mut tags = self.outbound_tags();
        tags.extend(
            self.virtual_outbound_tags
                .lock()
                .expect("virtual tags lock")
                .iter()
                .cloned(),
        );
        self.router.set_outbound_tags(tags);
    }

    pub(crate) fn list_inbound_summaries(&self, only_user_inbounds: bool) -> Vec<InboundSummary> {
        self.inbounds
            .read()
            .expect("inbounds lock")
            .iter()
            .filter(|entry| {
                !only_user_inbounds
                    || matches!(
                        entry.config.Protocol.as_str(),
                        "vless"
                            | "vmess"
                            | "trojan"
                            | "shadowsocks"
                            | "shadowsocks-2022"
                            | "shadowsocks_2022"
                            | "socks"
                            | "mixed"
                            | "http"
                            | "wireguard"
                            | "amneziawg"
                            | "awg"
                            | "phobos"
                            | "fedarisha"
                            | "s3bypass"
                            | "s3-bypass"
                            | "tuic"
                            | "anytls"
                            | "shadowtls"
                            | "hysteria"
                            | "hysteria1"
                            | "hysteria2"
                            | "naive"
                            | "trusttunnel"
                            | "juicity"
                            | "snell"
                            | "shadowsocksr"
                            | "ssr"
                            | "ssh"
                            | "mieru"
                            | "dnstt"
                            | "vaydns"
                            | "slipstream"
                            | "masterdns"
                            | "stormdns"
                            | "cottendns"
                            | "soar"
                            | "mrtt"
                            | "qwdtt"
                            | "wdtt-plus"
                            | "wdttplus"
                            | "csqtt"
                            | "freeturn"
                            | "olcrtc"
                            | "openflux"
                    )
            })
            .map(|entry| InboundSummary {
                tag: entry.config.Tag.clone(),
                protocol: entry.config.Protocol.clone(),
                config: entry.config.clone(),
            })
            .collect()
    }
}

/// Build the inbound handler for a configured protocol.
pub(crate) fn build_inbound_handler(
    cfg: &InboundDetourConfig,
    ctx: &xray_proxy::ProxyBuildContext,
) -> Result<Arc<dyn InboundHandler>> {
    let protocol = canonical_protocol(&cfg.Protocol);
    match protocol.as_str() {
        "socks" => xray_proxy::socks::NewServer(cfg, ctx),
        "http" => xray_proxy::http::NewServer(cfg, ctx),
        "dokodemo-door" => xray_proxy::dokodemo::New(cfg, ctx),
        "vless" => xray_proxy::vless::inbound::New(cfg, ctx),
        "vmess" => xray_proxy::vmess::inbound::New(cfg, ctx),
        "trojan" => xray_proxy::trojan::NewServer(cfg, ctx),
        "wireguard" => xray_proxy::wireguard::NewServer(cfg, ctx),
        #[cfg(feature = "proto-wg-obfs")]
        "phobos" => xray_proxy::phobos::NewServer(cfg, ctx),
        #[cfg(feature = "proto-s3-bypass")]
        "fedarisha" => xray_proxy::fedarisha::NewServer(cfg, ctx),
        "hysteria" => {
            let v = cfg
                .Settings
                .get("version")
                .and_then(|v| v.as_u64())
                .unwrap_or(2);
            if v == 1 {
                #[cfg(feature = "proto-tls-quic")]
                {
                    xray_proxy::hysteria1::NewServer(cfg, ctx)
                }
                #[cfg(not(feature = "proto-tls-quic"))]
                {
                    Err(XrayError::Unsupported(
                        "hysteria1 disabled in this build (enable feature `proto-tls-quic`)".into(),
                    ))
                }
            } else {
                xray_proxy::hysteria::NewServer(cfg, ctx)
            }
        }
        #[cfg(feature = "proto-tls-quic")]
        "hysteria1" => xray_proxy::hysteria1::NewServer(cfg, ctx),
        #[cfg(feature = "proto-tls-quic")]
        "tuic" => xray_proxy::tuic::NewServer(cfg, ctx),
        #[cfg(feature = "proto-tls-quic")]
        "anytls" => xray_proxy::anytls::NewServer(cfg, ctx),
        #[cfg(feature = "proto-tls-quic")]
        "shadowtls" => xray_proxy::shadowtls::NewServer(cfg, ctx),
        #[cfg(feature = "proto-tls-quic")]
        "naive" => xray_proxy::naive::NewServer(cfg, ctx),
        #[cfg(feature = "proto-tls-quic")]
        "trusttunnel" => xray_proxy::trusttunnel::NewServer(cfg, ctx),
        #[cfg(feature = "proto-tls-quic")]
        "juicity" => xray_proxy::juicity::NewServer(cfg, ctx),
        #[cfg(feature = "proto-tls-quic")]
        "snell" => xray_proxy::snell::NewServer(cfg, ctx),
        #[cfg(feature = "proto-tls-quic")]
        "shadowsocksr" => xray_proxy::ssr::NewServer(cfg, ctx),
        #[cfg(feature = "proto-tls-quic")]
        "ssh" => xray_proxy::ssh::NewServer(cfg, ctx),
        #[cfg(feature = "proto-tls-quic")]
        "mieru" => xray_proxy::mieru::NewServer(cfg, ctx),
        #[cfg(feature = "proto-dns-tunnels")]
        "dnstt" | "vaydns" | "slipstream" | "masterdns" | "cottendns" | "soar" => {
            xray_proxy::dns_tunnel::NewServer(cfg, ctx)
        }
        #[cfg(feature = "proto-rtc-tunnels")]
        "mrtt" | "qwdtt" | "wdtt-plus" | "csqtt" | "freeturn" | "olcrtc" | "openflux" => {
            xray_proxy::rtc_tunnel::NewServer(cfg, ctx)
        }
        "masque" => xray_proxy::masque::NewServer(cfg, ctx),
        "tun" => xray_proxy::tun::New(cfg, ctx),
        "shadowsocks-2022" | "shadowsocks_2022" => {
            xray_proxy::shadowsocks_2022::NewServer(cfg, ctx)
        }
        "shadowsocks" => {
            let settings: ShadowsocksServerConfig = cfg.settings_as()?;
            if settings.account.Cipher.starts_with("2022-") {
                xray_proxy::shadowsocks_2022::NewServer(cfg, ctx)
            } else {
                xray_proxy::shadowsocks::NewServer(cfg, ctx)
            }
        }
        other => Err(XrayError::Config(format!(
            "unknown inbound protocol: {other}"
        ))),
    }
}

/// Build the outbound handler for a configured protocol.
pub(crate) fn build_outbound_handler(
    cfg: &OutboundDetourConfig,
    ctx: &xray_proxy::ProxyBuildContext,
) -> Result<Arc<dyn OutboundHandler>> {
    let protocol = canonical_protocol(&cfg.Protocol);
    match protocol.as_str() {
        "freedom" => {
            let freedom = with_freedom_proxy_protocol(cfg)?;
            xray_proxy::freedom::New(&freedom, ctx)
        }
        "blackhole" => xray_proxy::blackhole::build_outbound(cfg, ctx),
        "vless" => xray_proxy::vless::outbound::New(cfg, ctx),
        "vmess" => xray_proxy::vmess::outbound::New(cfg, ctx),
        "trojan" => xray_proxy::trojan::NewClient(cfg, ctx),
        "socks" => xray_proxy::socks::NewClient(cfg, ctx),
        "http" => xray_proxy::http::NewClient(cfg, ctx),
        "wireguard" => xray_proxy::wireguard::NewClient(cfg, ctx),
        #[cfg(feature = "proto-wg-obfs")]
        "phobos" => xray_proxy::phobos::NewClient(cfg, ctx),
        #[cfg(feature = "proto-s3-bypass")]
        "fedarisha" => xray_proxy::fedarisha::NewClient(cfg, ctx),
        "hysteria" => {
            let v = cfg
                .Settings
                .get("version")
                .and_then(|v| v.as_u64())
                .unwrap_or(2);
            if v == 1 {
                #[cfg(feature = "proto-tls-quic")]
                {
                    xray_proxy::hysteria1::NewClient(cfg, ctx)
                }
                #[cfg(not(feature = "proto-tls-quic"))]
                {
                    Err(XrayError::Unsupported(
                        "hysteria1 disabled in this build (enable feature `proto-tls-quic`)".into(),
                    ))
                }
            } else {
                xray_proxy::hysteria::NewClient(cfg, ctx)
            }
        }
        #[cfg(feature = "proto-tls-quic")]
        "hysteria1" => xray_proxy::hysteria1::NewClient(cfg, ctx),
        #[cfg(feature = "proto-tls-quic")]
        "tuic" => xray_proxy::tuic::NewClient(cfg, ctx),
        #[cfg(feature = "proto-tls-quic")]
        "anytls" => xray_proxy::anytls::NewClient(cfg, ctx),
        #[cfg(feature = "proto-tls-quic")]
        "shadowtls" => xray_proxy::shadowtls::NewClient(cfg, ctx),
        #[cfg(feature = "proto-tls-quic")]
        "naive" => xray_proxy::naive::NewClient(cfg, ctx),
        #[cfg(feature = "proto-tls-quic")]
        "trusttunnel" => xray_proxy::trusttunnel::NewClient(cfg, ctx),
        #[cfg(feature = "proto-tls-quic")]
        "juicity" => xray_proxy::juicity::NewClient(cfg, ctx),
        #[cfg(feature = "proto-tls-quic")]
        "snell" => xray_proxy::snell::NewClient(cfg, ctx),
        #[cfg(feature = "proto-tls-quic")]
        "shadowsocksr" => xray_proxy::ssr::NewClient(cfg, ctx),
        #[cfg(feature = "proto-tls-quic")]
        "ssh" => xray_proxy::ssh::NewClient(cfg, ctx),
        #[cfg(feature = "proto-tls-quic")]
        "mieru" => xray_proxy::mieru::NewClient(cfg, ctx),
        #[cfg(feature = "proto-dns-tunnels")]
        "dnstt" | "vaydns" | "slipstream" | "masterdns" | "cottendns" | "soar" => {
            xray_proxy::dns_tunnel::NewClient(cfg, ctx)
        }
        #[cfg(feature = "proto-rtc-tunnels")]
        "mrtt" | "qwdtt" | "wdtt-plus" | "csqtt" | "freeturn" | "olcrtc" | "openflux" => {
            xray_proxy::rtc_tunnel::NewClient(cfg, ctx)
        }
        "masque" => xray_proxy::masque::NewClient(cfg, ctx),
        #[cfg(feature = "singbox")]
        "selector" => xray_proxy::group::NewSelector(cfg, ctx),
        #[cfg(feature = "singbox")]
        "urltest" => xray_proxy::group::NewUrlTest(cfg, ctx),
        "loopback" => xray_proxy::loopback::New(cfg, ctx),
        "dns" => xray_proxy::dns::New(cfg, ctx),
        "shadowsocks-2022" | "shadowsocks_2022" => {
            xray_proxy::shadowsocks_2022::NewClient(cfg, ctx)
        }
        "shadowsocks" => {
            let settings: ShadowsocksClientConfig = cfg.settings_as()?;
            let modern = settings.endpoints().iter().any(|endpoint| {
                endpoint
                    .accounts()
                    .iter()
                    .any(|account| account.Cipher.starts_with("2022-"))
            });
            if modern {
                xray_proxy::shadowsocks_2022::NewClient(cfg, ctx)
            } else {
                xray_proxy::shadowsocks::NewClient(cfg, ctx)
            }
        }
        other => Err(XrayError::Config(format!(
            "unknown outbound protocol: {other}"
        ))),
    }
}

/// `freedom.proxyProtocol` is sugar for a `proxy-protocol` TCP finalmask
/// (upstream `addProxyProtocolMask` puts it directly on the socket).
fn with_freedom_proxy_protocol(cfg: &OutboundDetourConfig) -> Result<OutboundDetourConfig> {
    let settings: FreedomConfig = cfg.settings_as()?;
    let version = settings.ProxyProtocol;
    if !(1..=2).contains(&version) {
        return Ok(cfg.clone());
    }
    let mut out = cfg.clone();
    let stream = out.StreamSetting.get_or_insert_with(StreamConfig::default);
    if stream
        .FinalMask
        .as_ref()
        .is_none_or(|value| value.is_null())
    {
        stream.FinalMask = Some(serde_json::json!({}));
    }
    let root = stream
        .FinalMask
        .as_mut()
        .and_then(|value| value.as_object_mut())
        .ok_or_else(|| XrayError::Config("finalmask must be an object".into()))?;
    let tcp = root
        .entry("tcp".to_owned())
        .or_insert_with(|| serde_json::json!([]));
    let masks = tcp
        .as_array_mut()
        .ok_or_else(|| XrayError::Config("finalmask.tcp must be an array".into()))?;
    let exists = masks.iter().any(|mask| {
        mask.get("type")
            .and_then(|kind| kind.as_str())
            .is_some_and(|kind| kind.eq_ignore_ascii_case("proxy-protocol"))
    });
    if !exists {
        masks.push(serde_json::json!({
            "type": "proxy-protocol",
            "settings": {"version": version}
        }));
    }
    if let Some(obj) = out.Settings.as_object_mut() {
        obj.remove("proxyProtocol");
        obj.remove("ProxyProtocol");
    }
    Ok(out)
}

/// Reject duplicate tags and cycles in `streamSettings.sockopt.dialerProxy`.
pub(crate) fn validate_outbound_graph(outbounds: &[OutboundDetourConfig]) -> Result<()> {
    let mut tags = HashSet::new();
    for outbound in outbounds {
        if !outbound.Tag.is_empty() && !tags.insert(outbound.Tag.as_str()) {
            return Err(XrayError::Config(format!(
                "existing tag found: {}",
                outbound.Tag
            )));
        }
    }
    let mut edges: HashMap<&str, &str> = HashMap::new();
    for outbound in outbounds {
        let Some(proxy) = outbound
            .StreamSetting
            .as_ref()
            .and_then(|stream| stream.SocketSettings.as_ref())
            .map(|sock| sock.DialerProxy.as_str())
            .filter(|proxy| !proxy.is_empty())
        else {
            continue;
        };
        if outbound.Tag.is_empty() {
            continue;
        }
        edges.insert(outbound.Tag.as_str(), proxy);
    }
    for outbound in outbounds {
        if outbound.Tag.is_empty() {
            continue;
        }
        let mut visited = HashSet::new();
        visited.insert(outbound.Tag.as_str());
        let mut current = outbound.Tag.as_str();
        while let Some(next) = edges.get(current).copied() {
            if !visited.insert(next) {
                return Err(XrayError::Config(format!(
                    "dialerProxy cycle detected at {next}"
                )));
            }
            if !tags.contains(next) {
                break;
            }
            current = next;
        }
    }
    Ok(())
}

/// Compile every inbound and virtual sniffing policy for validation.
pub(crate) fn validate_sniffing(
    inbounds: &[InboundDetourConfig],
    outbounds: &[OutboundDetourConfig],
    geodata: &GeoDataLoader,
) -> Result<()> {
    for inbound in inbounds {
        if let Some(sniff) = &inbound.SniffingConfig {
            let _ = SniffPolicy::compile(sniff, geodata)?;
        }
    }
    for outbound in outbounds {
        match canonical_protocol(&outbound.Protocol).as_str() {
            "loopback" => {
                let settings: LoopbackConfig = outbound.settings_as()?;
                if let Some(sniff) = settings.Sniffing.as_ref().filter(|s| s.Enabled) {
                    let _ = SniffPolicy::compile(sniff, geodata)?;
                }
            }
            "vless" => {
                let settings: VLessOutboundConfig = outbound.settings_as()?;
                for endpoint in settings.endpoints() {
                    for account in endpoint.accounts() {
                        if let Some(reverse) = &account.Reverse
                            && let Some(sniff) = reverse.Sniffing.as_ref().filter(|s| s.Enabled)
                        {
                            let _ = SniffPolicy::compile(sniff, geodata)?;
                        }
                    }
                }
            }
            _ => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn freedom(proxy_protocol: u32, stream: Option<serde_json::Value>) -> OutboundDetourConfig {
        let mut cfg: OutboundDetourConfig = serde_json::from_value(json!({
            "protocol": "freedom",
            "settings": {"proxyProtocol": proxy_protocol}
        }))
        .unwrap();
        cfg.StreamSetting = stream.map(|value| serde_json::from_value(value).unwrap());
        cfg
    }

    #[test]
    fn freedom_proxy_protocol_appends_finalmask_without_duplicates() {
        let wrapped = with_freedom_proxy_protocol(&freedom(1, None)).unwrap();
        let stream = wrapped.StreamSetting.unwrap();
        assert_eq!(
            stream.FinalMask,
            Some(json!({"tcp": [{"type": "proxy-protocol", "settings": {"version": 1}}]}))
        );
        let wrapped = with_freedom_proxy_protocol(&freedom(
            2,
            Some(json!({"network": "raw", "finalmask": {"tcp": [
                {"type": "proxy-protocol", "settings": {"version": 1}}
            ]}})),
        ))
        .unwrap();
        let tcp = wrapped
            .StreamSetting
            .unwrap()
            .FinalMask
            .unwrap()
            .get("tcp")
            .unwrap()
            .as_array()
            .unwrap()
            .len();
        assert_eq!(tcp, 1);
        let unchanged = with_freedom_proxy_protocol(&freedom(3, None)).unwrap();
        assert!(unchanged.StreamSetting.is_none());
    }
}
