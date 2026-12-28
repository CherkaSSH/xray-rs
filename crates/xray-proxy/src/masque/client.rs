#![allow(non_snake_case, non_camel_case_types, non_upper_case_globals)]
//! MASQUE outbound client. Ported from `proxy/masque/client.go`.

use super::netstack::{self, Dialer, StackConfig};
use crate::{OutboundHandler, ProxyBuildContext};
use async_trait::async_trait;
use bytes::Bytes;
use hickory_proto::{
    op::{Message, Query, ResponseCode},
    rr::{
        DNSClass, Name, RData, RecordType,
        rdata::{A, AAAA},
    },
};
use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::{Mutex, mpsc},
    task::JoinSet,
    time::timeout,
};
use tokio_util::sync::CancellationToken;
use xray_common::log::{RecordGeneral, Severity};
use xray_common::{
    Address, BoxedStream, Destination, Network, PacketConn, PacketPipe, Result, UdpPacket,
    XrayError,
};
use xray_config::{MasqueClientConfig, OutboundDetourConfig, StreamConfig};
use xray_transport::masque::{self, MinPacketSize};

const DNS_TIMEOUT: Duration = Duration::from_secs(5);
const DNS_PORT: u16 = 53;

fn format_addrs(addrs: &[IpAddr]) -> String {
    format!(
        "[{}]",
        addrs
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(" ")
    )
}

struct UdpOut {
    pipe: PacketPipe,
    target: SocketAddr,
}

#[async_trait]
impl PacketConn for UdpOut {
    async fn read_packet(&mut self) -> Result<UdpPacket> {
        self.pipe.read_packet().await
    }

    async fn write_packet(&mut self, mut packet: UdpPacket) -> Result<()> {
        packet.destination = Destination::from_socket(Network::UDP, self.target);
        self.pipe.write_packet(packet).await
    }

    async fn close(&mut self) -> Result<()> {
        self.pipe.close().await
    }
}

struct Client {
    dialer: Dialer,
    local: Vec<IpAddr>,
    dns: Vec<IpAddr>,
    _tasks: JoinSet<()>,
}

pub(super) struct Outbound {
    tag: String,
    server: Destination,
    remote_dns: Vec<IpAddr>,
    stream_settings: StreamConfig,
    ctx: ProxyBuildContext,
    stop: CancellationToken,
    client: Mutex<Option<Client>>,
}

fn config_error(message: impl Into<String>) -> XrayError {
    XrayError::Config(message.into())
}

fn dns_error(error: impl std::fmt::Display) -> XrayError {
    XrayError::Dns(error.to_string())
}

pub(super) fn new(cfg: &OutboundDetourConfig, ctx: &ProxyBuildContext) -> Result<Outbound> {
    let settings: MasqueClientConfig = cfg.settings_as()?;
    if settings.Port == 0 {
        return Err(config_error("MASQUE: \"port\" is not set"));
    }
    let stream_settings = cfg
        .StreamSetting
        .clone()
        .ok_or_else(|| config_error("not masque transport"))?;
    if stream_settings.MASQUESettings.is_none() {
        return Err(config_error("not masque transport"));
    }
    if stream_settings.TLSSettings.is_none() {
        return Err(config_error("MASQUE requires \"security\": \"tls\""));
    }
    let address: Address = settings.Address.parse()?;
    let mut remote_dns = Vec::new();
    let raw_dns = if settings.RemoteDNS.is_empty() {
        vec![
            "1.1.1.1".parse().unwrap(),
            "1.0.0.1".parse().unwrap(),
            "2606:4700:4700::1111".parse().unwrap(),
            "2606:4700:4700::1001".parse().unwrap(),
        ]
    } else {
        settings.RemoteDNS.clone()
    };
    for addr in raw_dns {
        if !addr.is_ipv4() && !addr.is_ipv6() {
            return Err(config_error("invalid remote DNS server"));
        }
        remote_dns.push(addr);
    }
    Ok(Outbound {
        tag: cfg.Tag.clone(),
        server: Destination {
            Network: Network::TCP,
            Address: address,
            Port: settings.Port,
        },
        remote_dns,
        stream_settings,
        ctx: ctx.clone(),
        stop: CancellationToken::new(),
        client: Mutex::new(None),
    })
}

fn build_query(host: &str, kind: RecordType) -> Result<(u16, Vec<u8>)> {
    let mut host = host.to_owned();
    if !host.ends_with('.') {
        host.push('.');
    }
    let name = Name::from_ascii(host).map_err(dns_error)?;
    let id = rand::random();
    let mut message = Message::new();
    message
        .set_id(id)
        .set_recursion_desired(true)
        .add_query(Query::query(name, kind));
    let bytes = message.to_vec().map_err(dns_error)?;
    Ok((id, bytes))
}

struct LookupResult(Vec<IpAddr>);

impl Outbound {
    async fn client(&self) -> Result<(Dialer, Vec<IpAddr>, Vec<IpAddr>)> {
        let mut guard = self.client.lock().await;
        if let Some(client) = guard.as_ref()
            && !client.dialer.is_closed()
        {
            return Ok((
                client.dialer.clone(),
                client.local.clone(),
                client.dns.clone(),
            ));
        }
        *guard = None;
        let conn = masque::Dial(
            &self.stream_settings,
            self.ctx.base_dialer.clone(),
            self.server.clone(),
        )
        .await
        .map_err(|error| {
            XrayError::Protocol(format!("failed to establish CONNECT-IP tunnel: {error}"))
        })?;
        let local = conn.LocalAddrs().to_vec();
        if local.is_empty() {
            return Err(XrayError::Protocol("MASQUE: no address assigned".into()));
        }
        let dns: Vec<IpAddr> = self
            .remote_dns
            .iter()
            .copied()
            .filter(|addr| local.iter().any(|l| l.is_ipv4() == addr.is_ipv4()))
            .collect();
        let dns = if dns.is_empty() {
            RecordGeneral(
                Severity::Warning,
                None,
                "masque",
                &format!(
                    "MASQUE: no remote DNS server is reachable from the assigned addresses {}, domain names will fail to resolve",
                    format_addrs(&local)
                ),
            );
            self.remote_dns.clone()
        } else {
            dns
        };
        RecordGeneral(
            Severity::Info,
            None,
            "masque",
            &format!("MASQUE: tunnel established from {}", format_addrs(&local)),
        );

        let (dialer, role) = Dialer::channel();
        let conn = Arc::new(conn);
        let (stack_in_tx, stack_in_rx) = mpsc::channel::<Vec<u8>>(1024);
        let (stack_out_tx, mut stack_out_rx) = mpsc::channel::<Vec<u8>>(1024);
        let mut tasks = JoinSet::new();

        let reader_conn = conn.clone();
        let reader_in = stack_in_tx.clone();
        tasks.spawn(async move {
            let mut buf = vec![0u8; 65536];
            loop {
                match reader_conn.ReadPacket(&mut buf).await {
                    Ok(n) => {
                        if reader_in.send(buf[..n].to_vec()).await.is_err() {
                            return;
                        }
                    }
                    Err(_) => return,
                }
            }
        });
        let writer_conn = conn;
        let writer_in = stack_in_tx.clone();
        tasks.spawn(async move {
            while let Some(packet) = stack_out_rx.recv().await {
                match writer_conn.WritePacket(&packet) {
                    Ok(Some(icmp)) => {
                        if writer_in.send(icmp).await.is_err() {
                            return;
                        }
                    }
                    Ok(None) => {}
                    Err(_) => return,
                }
            }
        });
        let config = Arc::new(StackConfig {
            locals: local.clone(),
            mtu: MinPacketSize,
        });
        tasks.spawn(async move {
            netstack::serve(config, role, stack_in_rx, stack_out_tx).await;
        });

        *guard = Some(Client {
            dialer: dialer.clone(),
            local: local.clone(),
            dns: dns.clone(),
            _tasks: tasks,
        });
        Ok((dialer, local, dns))
    }

    async fn reset(&self) {
        let mut guard = self.client.lock().await;
        *guard = None;
    }

    async fn exchange_udp(&self, dialer: &Dialer, server: IpAddr, query: &[u8]) -> Result<Vec<u8>> {
        let target = SocketAddr::new(server, DNS_PORT);
        let mut conn = dialer.udp(target).await?;
        conn.write_packet(UdpPacket {
            payload: Bytes::copy_from_slice(query),
            source: None,
            destination: Destination::from_socket(Network::UDP, target),
        })
        .await?;
        Ok(conn.read_packet().await?.payload.to_vec())
    }

    async fn exchange_tcp(&self, dialer: &Dialer, server: IpAddr, query: &[u8]) -> Result<Vec<u8>> {
        let mut stream = dialer.tcp(SocketAddr::new(server, DNS_PORT)).await?;
        let length = u16::try_from(query.len())
            .map_err(|_| XrayError::Protocol("DNS message too large".into()))?;
        stream.write_all(&length.to_be_bytes()).await?;
        stream.write_all(query).await?;
        stream.flush().await?;
        let length = stream.read_u16().await?;
        let mut reply = vec![0; usize::from(length)];
        stream.read_exact(&mut reply).await?;
        Ok(reply)
    }

    async fn exchange(
        &self,
        dialer: &Dialer,
        server: IpAddr,
        host: &str,
        kind: RecordType,
    ) -> Result<LookupResult> {
        let (id, query) = build_query(host, kind)?;
        let reply = timeout(DNS_TIMEOUT, self.exchange_udp(dialer, server, &query))
            .await
            .map_err(|_| XrayError::Timeout)??;
        let message = match Message::from_vec(&reply) {
            Ok(message) if !message.truncated() => message,
            _ => {
                let reply = timeout(DNS_TIMEOUT, self.exchange_tcp(dialer, server, &query))
                    .await
                    .map_err(|_| XrayError::Timeout)??;
                Message::from_vec(&reply).map_err(dns_error)?
            }
        };
        if message.id() != id {
            return Err(XrayError::Dns("DNS response ID mismatch".into()));
        }
        if message.response_code() == ResponseCode::NXDomain {
            return Ok(LookupResult(Vec::new()));
        }
        let mut ips = Vec::new();
        for record in message.answers() {
            if record.dns_class() != DNSClass::IN {
                continue;
            }
            match record.data() {
                Some(RData::A(A(ip))) => ips.push(IpAddr::V4(*ip)),
                Some(RData::AAAA(AAAA(ip))) => ips.push(IpAddr::V6(*ip)),
                _ => {}
            }
        }
        if ips.is_empty() {
            return Err(XrayError::Dns("no answer from DNS server".into()));
        }
        Ok(LookupResult(ips))
    }

    async fn query(
        &self,
        dialer: &Dialer,
        dns: &[IpAddr],
        host: &str,
        kind: RecordType,
    ) -> Result<Option<LookupResult>> {
        let mut last = None;
        for server in dns {
            match self.exchange(dialer, *server, host, kind).await {
                Ok(result) => {
                    if !result.0.is_empty() {
                        return Ok(Some(result));
                    }
                }
                Err(error) => last = Some(error),
            }
        }
        match last {
            Some(error) if error.to_string().is_empty() => Err(error),
            _ => Ok(None),
        }
    }

    async fn resolve(
        &self,
        dialer: &Dialer,
        dns: &[IpAddr],
        dest: &Destination,
    ) -> Result<Vec<SocketAddr>> {
        if let Some(addr) = dest.socket_addr() {
            return Ok(vec![addr]);
        }
        let Address::Domain(host) = &dest.Address else {
            return Err(config_error("invalid MASQUE destination"));
        };
        let mut ips = Vec::new();
        if let Some(result) = self.query(dialer, dns, host, RecordType::A).await? {
            ips.extend(result.0);
        }
        if let Some(result) = self.query(dialer, dns, host, RecordType::AAAA).await? {
            ips.extend(result.0);
        }
        if ips.is_empty() {
            return Err(XrayError::Dns(format!("no address for {host}")));
        }
        Ok(ips
            .into_iter()
            .map(|ip| SocketAddr::new(ip, dest.Port))
            .collect())
    }
}

#[async_trait]
impl OutboundHandler for Outbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    async fn start(
        &self,
        _dispatcher: Arc<dyn crate::Dispatcher>,
        cancel: CancellationToken,
    ) -> Result<()> {
        let stop = self.stop.clone();
        tokio::spawn(async move {
            cancel.cancelled().await;
            stop.cancel();
        });
        Ok(())
    }

    async fn dial_tcp(&self, dest: &Destination) -> Result<BoxedStream> {
        for attempt in 0..2 {
            let (dialer, _local, dns) = self.client().await?;
            let addrs = self.resolve(&dialer, &dns, dest).await?;
            let mut last = None;
            for addr in addrs {
                match dialer.tcp(addr).await {
                    Ok(stream) => return Ok(stream),
                    Err(error) => last = Some(error),
                }
            }
            if attempt == 0 && dialer.is_closed() {
                self.reset().await;
                continue;
            }
            return Err(XrayError::Protocol(format!(
                "failed to create TCP connection: {}",
                last.map(|e| e.to_string())
                    .unwrap_or_else(|| format!("no address for {}", dest.NetAddr()))
            )));
        }
        Err(XrayError::Protocol(
            "failed to create TCP connection".into(),
        ))
    }

    async fn dial_udp(&self, dest: &Destination) -> Result<Box<dyn PacketConn>> {
        for attempt in 0..2 {
            let (dialer, _local, dns) = self.client().await?;
            let addrs = self.resolve(&dialer, &dns, dest).await?;
            let mut last = None;
            for addr in addrs {
                match dialer.udp(addr).await {
                    Ok(pipe) => {
                        return Ok(Box::new(UdpOut { pipe, target: addr }));
                    }
                    Err(error) => last = Some(error),
                }
            }
            if attempt == 0 && dialer.is_closed() {
                self.reset().await;
                continue;
            }
            return Err(XrayError::Protocol(format!(
                "failed to create UDP connection: {}",
                last.map(|e| e.to_string())
                    .unwrap_or_else(|| format!("no address for {}", dest.NetAddr()))
            )));
        }
        Err(XrayError::Protocol(
            "failed to create UDP connection".into(),
        ))
    }
}
