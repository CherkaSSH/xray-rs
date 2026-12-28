use super::{
    protocol::{Keys, Method},
    tcp, udp,
};
use crate::{OutboundHandler, ProxyBuildContext, SessionContext};
use async_trait::async_trait;
use futures_util::FutureExt;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use tokio::io::AsyncReadExt;
use xray_common::{
    BoxedStream, Destination, Network, PacketConn, Result, XrayError,
    log::{RecordGeneral, Severity},
};
use xray_config::{OutboundDetourConfig, ShadowsocksClientConfig, SocketConfig};
use xray_transport::{Dialer, SystemDialer, build_dialer};

struct Remote {
    server: Destination,
    keys: Arc<Keys>,
}

fn remotes(cfg: &OutboundDetourConfig) -> Result<Vec<Remote>> {
    let settings: ShadowsocksClientConfig = cfg.settings_as()?;
    let mut remotes = Vec::new();
    for endpoint in settings.endpoints() {
        if endpoint.Port == 0 {
            return Err(XrayError::Config("invalid Shadowsocks 2022 port".into()));
        }
        for account in endpoint.accounts() {
            let method = Method::parse(&account.Cipher)?;
            remotes.push(Remote {
                server: Destination {
                    Network: Network::TCP,
                    Address: endpoint.Address.parse()?,
                    Port: endpoint.Port,
                },
                keys: Arc::new(Keys::parse(method, &account.Password)?),
            });
        }
    }
    Ok(remotes)
}

pub(super) struct Outbound {
    tag: String,
    remotes: Vec<Remote>,
    next: AtomicUsize,
    transport: Arc<dyn Dialer>,
    base: Arc<dyn SystemDialer>,
    sockopt: Option<SocketConfig>,
}

impl Outbound {
    pub fn new(cfg: &OutboundDetourConfig, ctx: &ProxyBuildContext) -> Result<Self> {
        let settings = cfg.StreamSetting.as_ref();
        Ok(Self {
            tag: cfg.Tag.clone(),
            remotes: remotes(cfg)?,
            next: AtomicUsize::new(0),
            transport: build_dialer(settings, ctx.base_dialer.clone())?,
            base: ctx.base_dialer.clone(),
            sockopt: settings.and_then(|s| s.SocketSettings.clone()),
        })
    }

    fn remote(&self) -> &Remote {
        if self.remotes.len() == 1 {
            return &self.remotes[0];
        }
        &self.remotes[self.next.fetch_add(1, Ordering::Relaxed) % self.remotes.len()]
    }
}

#[async_trait]
impl OutboundHandler for Outbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    async fn dial_tcp(&self, dest: &Destination) -> Result<BoxedStream> {
        let remote = self.remote();
        RecordGeneral(
            Severity::Info,
            xray_common::log::CurrentSessionID(),
            "proxy/shadowsocks_2022",
            &format!(
                "tunneling request to {dest} via {}",
                remote.server.NetAddr()
            ),
        );
        let stream = self.transport.Dial(&remote.server).await?;
        tcp::connect(stream, &remote.keys, dest, &[]).await
    }

    async fn handle_tcp(&self, ctx: SessionContext, mut stream: BoxedStream) -> Result<()> {
        let remote = self.remote();
        RecordGeneral(
            Severity::Info,
            xray_common::log::CurrentSessionID(),
            "proxy/shadowsocks_2022",
            &format!(
                "tunneling request to {} via {}",
                ctx.destination,
                remote.server.NetAddr()
            ),
        );
        let conn = self.transport.Dial(&remote.server).await?;
        // Piggyback only data already available. Waiting would deadlock server-first protocols.
        let mut buf = [0; 8192];
        let n = stream
            .read(&mut buf)
            .now_or_never()
            .transpose()?
            .unwrap_or(0);
        let mut upstream = tcp::connect(conn, &remote.keys, &ctx.destination, &buf[..n]).await?;
        xray_common::copy_bidirectional_adaptive(&mut stream, &mut upstream).await?;
        Ok(())
    }

    async fn dial_udp(&self, dest: &Destination) -> Result<Box<dyn PacketConn>> {
        let remote = self.remote();
        RecordGeneral(
            Severity::Info,
            xray_common::log::CurrentSessionID(),
            "proxy/shadowsocks_2022",
            &format!(
                "tunneling request to {dest} via {}",
                remote.server.NetAddr()
            ),
        );
        let mut server = remote.server.clone();
        server.Network = Network::UDP;
        let socket = self.base.DialUDP(&server, self.sockopt.as_ref()).await?;
        Ok(Box::new(udp::Client::new(socket, remote.keys.clone())))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn flat_and_legacy_servers() {
        let endpoint = json!({"address":"127.0.0.1","port":8388,"method":"2022-BLAKE3-AES-128-GCM","password":"MDEyMzQ1Njc4OWFiY2RlZg==:ZmVkY2JhOTg3NjU0MzIxMA=="});
        for settings in [json!({"servers":[endpoint]}), endpoint] {
            let v = remotes(&OutboundDetourConfig {
                Settings: settings,
                ..Default::default()
            })
            .unwrap();
            assert_eq!(v[0].server.NetAddr(), "127.0.0.1:8388");
            assert_eq!(
                hex::encode(v[0].keys.user.hash),
                "56e97f224779547213a7ff715f663262"
            );
            assert_eq!(v[0].keys.identities.len(), 1);
        }
    }
}
