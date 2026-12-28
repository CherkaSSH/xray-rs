use super::protocol::{self, Key};
use crate::{OutboundHandler, ProxyBuildContext};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use xray_common::{
    BoxedStream, Destination, Network, PacketConn, Result, XrayError,
    log::{RecordGeneral, Severity},
};
use xray_config::{OutboundDetourConfig, TrojanClientConfig};
use xray_transport::{Dialer, build_dialer};

struct Server {
    destination: Destination,
    key: Key,
}

fn servers(cfg: &OutboundDetourConfig) -> Result<Vec<Server>> {
    let settings: TrojanClientConfig = cfg.settings_as()?;
    let mut servers = Vec::new();
    for endpoint in settings.endpoints() {
        if endpoint.Address.is_empty() || endpoint.Port == 0 {
            return Err(XrayError::Config(
                "Trojan server address and port are required".into(),
            ));
        }
        for account in endpoint.accounts() {
            servers.push(Server {
                destination: Destination {
                    Network: Network::TCP,
                    Address: endpoint.Address.parse()?,
                    Port: endpoint.Port,
                },
                key: protocol::key(&account.Password)?,
            });
        }
    }
    Ok(servers)
}

pub(super) struct Outbound {
    tag: String,
    dialer: Arc<dyn Dialer>,
    servers: Vec<Server>,
    next: AtomicUsize,
}

impl Outbound {
    pub(super) fn new(cfg: &OutboundDetourConfig, ctx: &ProxyBuildContext) -> Result<Self> {
        Ok(Self {
            tag: cfg.Tag.clone(),
            servers: servers(cfg)?,
            dialer: build_dialer(cfg.StreamSetting.as_ref(), ctx.base_dialer.clone())?,
            next: AtomicUsize::new(0),
        })
    }

    async fn connect(&self, network: Network, target: &Destination) -> Result<BoxedStream> {
        let server = if let [server] = self.servers.as_slice() {
            server
        } else {
            &self.servers[self.next.fetch_add(1, Ordering::Relaxed) % self.servers.len()]
        };
        RecordGeneral(
            Severity::Info,
            xray_common::log::CurrentSessionID(),
            "proxy/trojan",
            &format!(
                "tunneling request to {target} via {}",
                server.destination.NetAddr()
            ),
        );
        let mut stream = self.dialer.Dial(&server.destination).await?;
        protocol::write_request(&mut stream, &server.key, network, target).await?;
        Ok(stream)
    }
}

#[async_trait::async_trait]
impl OutboundHandler for Outbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    async fn dial_tcp(&self, dest: &Destination) -> Result<BoxedStream> {
        self.connect(Network::TCP, dest).await
    }

    async fn dial_udp(&self, dest: &Destination) -> Result<Box<dyn PacketConn>> {
        Ok(protocol::packets(
            self.connect(Network::UDP, dest).await?,
            None,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn flat_settings_and_legacy_servers() -> Result<()> {
        let endpoint = json!({"address":"127.0.0.1", "port":443, "password":"secret"});
        for settings in [endpoint.clone(), json!({"servers":[endpoint]})] {
            let cfg = OutboundDetourConfig {
                Settings: settings,
                ..Default::default()
            };
            let server = servers(&cfg)?.pop().unwrap();
            assert_eq!(server.destination, "127.0.0.1:443".parse()?);
            assert_eq!(server.key, protocol::key("secret")?);
        }
        Ok(())
    }
}
