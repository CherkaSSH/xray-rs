//! TUN network layer 3 inbound (port of `proxy/tun`).
pub mod device;
mod packet;
mod stack;

pub use device::{Tun, from_fd};

use crate::{Dispatcher, InboundHandler, ProxyBuildContext, serve};
use std::sync::Arc;
use tokio_util::sync::CancellationToken;
use xray_common::{
    Destination, Result, XrayError,
    log::{RecordGeneral, Severity},
};
use xray_config::{InboundDetourConfig, TunConfig};

pub(crate) const CALLER: &str = "proxy/tun";
const TUN_NAME_PREFIX: &str = "utun";
const MIN_TUN_INDEX: u32 = 10;
const MAX_TUN_INDEX: u32 = 1024;

#[allow(dead_code)]
#[derive(Debug)]
pub(crate) struct Config {
    pub(crate) name: String,
    pub(crate) desc: String,
    pub(crate) mtu: usize,
    pub(crate) gateway: Vec<String>,
    pub(crate) user_level: u32,
    pub(crate) auto_system_routing_table: Vec<String>,
    pub(crate) auto_outbounds_interface: String,
    pub(crate) auto_system_dns_to_gateway: bool,
}

impl Config {
    pub(crate) fn parse(settings: &InboundDetourConfig) -> Result<Self> {
        let raw: TunConfig = settings.settings_as()?;
        if !raw.GUID.is_empty() {
            parse_guid(&raw.GUID)?;
        }
        if raw.AutoSystemDnsToGateway && raw.Gateway.is_empty() {
            return Err(XrayError::Config(
                "autoSystemDnsToGateway needs gateway to be set".into(),
            ));
        }
        let auto_outbounds_interface = match raw.AutoOutboundsInterface {
            Some(value) => value,
            None if !raw.AutoSystemRoutingTable.is_empty() => "auto".into(),
            None => String::new(),
        };
        let mut name = raw.Name;
        if name.is_empty() {
            name = get_available_tun_name()?;
        }
        let desc = if raw.Desc.is_empty() {
            "Wintun".into()
        } else {
            raw.Desc
        };
        let mtu = if raw.MTU == 0 { 1500 } else { raw.MTU as usize };
        Ok(Self {
            name,
            desc,
            mtu,
            gateway: raw.Gateway,
            user_level: raw.UserLevel,
            auto_system_routing_table: raw.AutoSystemRoutingTable,
            auto_outbounds_interface,
            auto_system_dns_to_gateway: raw.AutoSystemDnsToGateway,
        })
    }
}

fn parse_guid(s: &str) -> Result<[u8; 16]> {
    if s.len() != 36 {
        return Err(XrayError::Config(format!(
            "{CALLER}: invalid guid: {s}, want xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
        )));
    }
    uuid::Uuid::parse_str(s)
        .map(|id| *id.as_bytes())
        .map_err(|e| {
            XrayError::Config(format!(
                "{CALLER}: invalid guid: {s}, want xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx > {e}"
            ))
        })
}

fn get_available_tun_name() -> Result<String> {
    let mut used = std::collections::HashSet::new();
    if let Ok(entries) = std::fs::read_dir("/sys/class/net") {
        for entry in entries.flatten() {
            used.insert(entry.file_name().to_string_lossy().into_owned());
        }
    }
    let range = MAX_TUN_INDEX - MIN_TUN_INDEX + 1;
    let start = MIN_TUN_INDEX + rand::random::<u32>() % range;
    for offset in 0..range {
        let index = MIN_TUN_INDEX + (start - MIN_TUN_INDEX + offset) % range;
        let name = format!("{TUN_NAME_PREFIX}{index}");
        if !used.contains(&name) {
            return Ok(name);
        }
    }
    Err(XrayError::Config(format!(
        "{CALLER}: no available TUN interface name in range {TUN_NAME_PREFIX}{MIN_TUN_INDEX}-{TUN_NAME_PREFIX}{MAX_TUN_INDEX}"
    )))
}

pub(crate) fn log_general(severity: Severity, content: &str) {
    RecordGeneral(severity, None, CALLER, content);
}

pub(crate) fn log_inner(severity: Severity, content: &str, err: impl std::fmt::Display) {
    RecordGeneral(severity, None, CALLER, &format!("{content} > {err}"));
}

pub fn New(cfg: &InboundDetourConfig, _ctx: &ProxyBuildContext) -> Result<Arc<dyn InboundHandler>> {
    let config = Arc::new(Config::parse(cfg)?);
    Ok(Arc::new(Inbound::new(cfg.Tag.clone(), config, None)))
}

/// Build a TUN inbound backed by a caller-supplied [`Tun`] device (e.g. mobile VPN fd or simulated stack).
pub fn NewWithDevice(
    cfg: &InboundDetourConfig,
    device: Arc<dyn Tun>,
) -> Result<Arc<dyn InboundHandler>> {
    let config = Arc::new(Config::parse(cfg)?);
    Ok(Arc::new(Inbound::new(
        cfg.Tag.clone(),
        config,
        Some(device),
    )))
}

pub(crate) struct Inbound {
    tag: String,
    config: Arc<Config>,
    device: Option<Arc<dyn device::Tun>>,
}

impl Inbound {
    pub(crate) fn new(
        tag: String,
        config: Arc<Config>,
        device: Option<Arc<dyn device::Tun>>,
    ) -> Self {
        Self {
            tag,
            config,
            device,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_device(
        tag: &str,
        config: Arc<Config>,
        device: Arc<dyn device::Tun>,
    ) -> Self {
        Self {
            tag: tag.to_owned(),
            config,
            device: Some(device),
        }
    }
}

#[async_trait::async_trait]
impl InboundHandler for Inbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    async fn start(
        &self,
        dispatcher: Arc<dyn Dispatcher>,
        cancel: CancellationToken,
    ) -> Result<()> {
        let device = match &self.device {
            Some(device) => device.clone(),
            None => device::new_tun(&self.config)?,
        };
        let name = device.Name()?.to_string();
        log_general(Severity::Info, &format!("{name} created"));
        device.Start().await?;
        if let Err(err) = device
            .configure_system_dns(
                self.config.auto_system_dns_to_gateway,
                &self.config.gateway,
                &self.tag,
                dispatcher.as_ref(),
            )
            .await
        {
            let _ = device.Close().await;
            return Err(XrayError::Config(format!(
                "unable to set the system DNS (remove autoSystemDnsToGateway to run without) > {err}"
            )));
        }
        let config = self.config.clone();
        let tag = self.tag.clone();
        let name_for_task = name.clone();
        serve::spawn_listener(async move {
            if let Err(err) = stack::serve(
                device,
                config,
                tag,
                dispatcher,
                cancel.clone(),
                name_for_task,
            )
            .await
                && !cancel.is_cancelled()
            {
                log_inner(
                    Severity::Error,
                    "[tun] failed to read a packet, no more are read",
                    err,
                );
            }
        });
        log_general(Severity::Info, &format!("{name} up"));
        Ok(())
    }
}

pub(crate) fn record_accepted(source: Destination, destination: &Destination) {
    log_general(
        Severity::Info,
        &format!("processing from {source} to {destination}"),
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use xray_config::InboundDetourConfig;

    fn inbound(settings: serde_json::Value) -> InboundDetourConfig {
        InboundDetourConfig {
            Tag: "tun".into(),
            Protocol: "tun".into(),
            Settings: settings,
            ..Default::default()
        }
    }

    #[test]
    fn config_defaults_and_validation() {
        let cfg = Config::parse(&inbound(json!({"name": "xray0"}))).unwrap();
        assert_eq!(cfg.name, "xray0");
        assert_eq!(cfg.desc, "Wintun");
        assert_eq!(cfg.mtu, 1500);

        let cfg = Config::parse(&inbound(json!({
            "name": "xray0",
            "gateway": ["192.168.100.1/30"],
            "autoSystemDnsToGateway": true
        })))
        .unwrap();
        assert_eq!(cfg.gateway, vec!["192.168.100.1/30"]);
        assert!(cfg.auto_system_dns_to_gateway);

        let err = Config::parse(&inbound(json!({
            "name": "xray0",
            "autoSystemDnsToGateway": true
        })))
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("autoSystemDnsToGateway needs gateway to be set")
        );

        let err =
            Config::parse(&inbound(json!({"name": "xray0", "guid": "not-a-guid"}))).unwrap_err();
        assert!(err.to_string().contains("invalid guid"));

        let cfg = Config::parse(&inbound(json!({
            "name": "xray0",
            "autoSystemRoutingTable": ["0.0.0.0/0"]
        })))
        .unwrap();
        assert_eq!(cfg.auto_outbounds_interface, "auto");
    }

    #[test]
    fn auto_generated_tun_name_is_in_range() {
        let name = get_available_tun_name().unwrap();
        assert!(name.starts_with("utun"));
        let index: u32 = name.strip_prefix("utun").unwrap().parse().unwrap();
        assert!((MIN_TUN_INDEX..=MAX_TUN_INDEX).contains(&index));
    }
}
