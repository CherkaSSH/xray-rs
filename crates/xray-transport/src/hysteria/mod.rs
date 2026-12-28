#![allow(non_snake_case, non_camel_case_types, non_upper_case_globals)]
//! Hysteria v2 transport over QUIC/HTTP3.
//!
//! The transport authenticates a QUIC connection via HTTP/3 `POST /auth`,
//! then multiplexes raw bidirectional streams (frame type `0x401`) and
//! unreliable UDP sessions over QUIC datagrams.

mod client;
mod congestion;
mod conn;
mod h3conn;
mod server;
pub(crate) mod socket;

use crate::SystemDialer;
use rand::{Rng, thread_rng};
use serde::Deserialize;
use std::{net::SocketAddr, sync::Arc};
use xray_common::{BoxedStream, Result, XrayError};
use xray_config::{Mask, Masquerade, QuicParamsConfig, StreamConfig, TLSConfig};

pub use client::Client;
pub use conn::InterConn;
pub use server::{AuthUser, AuthValidator, FixedAuthValidator, Server, ServerEvent};

pub const CloseErrCodeOK: u32 = 0x100;
pub const CloseErrCodeProtocolError: u32 = 0x101;
pub const URLHost: &str = "hysteria";
pub const URLPath: &str = "/auth";
pub const RequestHeaderAuth: &str = "Hysteria-Auth";
pub const ResponseHeaderUDPEnabled: &str = "Hysteria-UDP";
pub const CommonHeaderCCRX: &str = "Hysteria-CC-RX";
pub const CommonHeaderPadding: &str = "Hysteria-Padding";
pub const StatusAuthOK: u16 = 233;
pub const FrameTypeTCPRequest: u64 = 0x401;
pub const MaxDatagramFrameSize: usize = 1200;
pub const UdpMessageChanSize: usize = 1024;
pub const IdleCleanupInterval: std::time::Duration = std::time::Duration::from_secs(1);

const PADDING_CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

#[derive(Debug, Clone, Copy)]
pub struct Padding {
    pub Min: usize,
    pub Max: usize,
}

impl Padding {
    pub fn r#gen(&self) -> String {
        let max = self.Max.max(self.Min);
        let n = if max == self.Min {
            self.Min
        } else {
            self.Min + thread_rng().gen_range(0..(max - self.Min))
        };
        let mut rng = thread_rng();
        let mut out = String::with_capacity(n);
        for _ in 0..n {
            out.push(PADDING_CHARS[rng.gen_range(0..PADDING_CHARS.len())] as char);
        }
        out
    }
}

pub const AuthRequestPadding: Padding = Padding {
    Min: 256,
    Max: 2048,
};
pub const AuthResponsePadding: Padding = Padding {
    Min: 256,
    Max: 2048,
};
pub const TcpRequestPadding: Padding = Padding { Min: 64, Max: 512 };
pub const TcpResponsePadding: Padding = Padding {
    Min: 128,
    Max: 1024,
};

/// Parsed transport-level Hysteria configuration.
#[derive(Debug, Clone)]
pub(crate) struct HysteriaTransportSettings {
    pub config: xray_config::HysteriaConfig,
    pub tls: TLSConfig,
    pub sockopt: Option<xray_config::SocketConfig>,
    pub udp_masks: Vec<Mask>,
    pub quic: Option<QuicParamsConfig>,
    pub brutal_up: u64,
    pub brutal_down: u64,
    pub congestion: String,
}

impl HysteriaTransportSettings {
    pub fn parse(stream: &StreamConfig) -> Result<Arc<Self>> {
        if !stream.Security.eq_ignore_ascii_case("tls") {
            return Err(XrayError::Config("tls config is nil".into()));
        }
        let config = stream
            .HysteriaSettings
            .as_deref()
            .ok_or_else(|| XrayError::Config("not hysteria transport".into()))?
            .clone();
        if config.Version != 2 {
            return Err(XrayError::Config("version != 2".into()));
        }
        if config.UdpIdleTimeout != 0 && !(2..=600).contains(&config.UdpIdleTimeout) {
            return Err(XrayError::Config(
                "UdpIdleTimeout must be between 2 and 600".into(),
            ));
        }
        let mut config = config;
        if config.UdpIdleTimeout == 0 {
            config.UdpIdleTimeout = 60;
        }
        validate_masquerade(&config.Masquerade)?;
        let tls = stream.TLSSettings.clone().unwrap_or_default();
        let (udp_masks, quic) = parse_finalmask(stream)?;
        let (brutal_up, brutal_down, congestion) = validate_quic(quic.as_ref())?;
        Ok(Arc::new(Self {
            config,
            tls,
            sockopt: stream.SocketSettings.clone(),
            udp_masks,
            quic,
            brutal_up,
            brutal_down,
            congestion,
        }))
    }

    pub fn udp_idle_timeout(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.config.UdpIdleTimeout.max(0) as u64)
    }
}

fn validate_masquerade(cfg: &Masquerade) -> Result<()> {
    match cfg.Type.to_ascii_lowercase().as_str() {
        "" | "404" | "file" | "string" => Ok(()),
        "proxy" => {
            if cfg.Url.is_empty() {
                return Err(XrayError::Config(
                    "hysteria masquerade proxy url is empty".into(),
                ));
            }
            if cfg.Url.starts_with('/') {
                return Ok(());
            }
            let parsed = url::Url::parse(&cfg.Url)
                .map_err(|e| XrayError::Config(format!("invalid masquerade url: {e}")))?;
            match parsed.scheme() {
                "http" | "https" | "" | "unix" => Ok(()),
                other => Err(XrayError::Config(format!(
                    "hysteria masquerade unknown scheme: {other}"
                ))),
            }
        }
        other => Err(XrayError::Config(format!(
            "hysteria unknown masq type: {other}"
        ))),
    }
}

#[derive(Debug, Deserialize)]
struct FinalMaskUdpOnly {
    #[serde(default)]
    udp: Vec<Mask>,
}

fn parse_finalmask(stream: &StreamConfig) -> Result<(Vec<Mask>, Option<QuicParamsConfig>)> {
    let Some(value) = stream.FinalMask.as_ref().filter(|v| !v.is_null()) else {
        return Ok((Vec::new(), None));
    };
    let Some(obj) = value.as_object() else {
        return Ok((Vec::new(), None));
    };
    let mut quic = None;
    for (key, val) in obj {
        let norm = key.to_ascii_lowercase().replace(['_', '-'], "");
        if norm == "quicparams" && !val.is_null() {
            quic = Some(
                serde_json::from_value::<QuicParamsConfig>(val.clone())
                    .map_err(|e| XrayError::Config(format!("hysteria invalid quicParams: {e}")))?,
            );
        }
    }
    let udp = match obj.get("udp").or_else(|| {
        obj.iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("udp"))
            .map(|(_, v)| v)
    }) {
        None | Some(serde_json::Value::Null) => Vec::new(),
        Some(_) => {
            let parsed: FinalMaskUdpOnly = serde_json::from_value(value.clone())
                .map_err(|e| XrayError::Config(format!("hysteria invalid finalmask.udp: {e}")))?;
            parsed.udp
        }
    };
    if !udp.is_empty() {
        crate::finalmask::udp::ValidateUdpMasks(&udp)?;
    }
    Ok((udp, quic))
}

fn parse_bandwidth(value: &serde_json::Value) -> Result<u64> {
    let text = match value {
        serde_json::Value::Null => return Ok(0),
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Number(n) => n.to_string(),
        _ => return Err(XrayError::Config("hysteria invalid bandwidth".into())),
    };
    let text = text.trim().to_ascii_lowercase();
    if text.is_empty() {
        return Ok(0);
    }
    let index = text
        .char_indices()
        .find(|(_, c)| !c.is_ascii_digit() && *c != '.')
        .map_or(text.len(), |(i, _)| i);
    let number: f64 = text[..index]
        .parse()
        .map_err(|_| XrayError::Config("hysteria invalid bandwidth".into()))?;
    let unit = text[index..].trim();
    let multiplier = match unit {
        "" | "b" | "bps" => 1.0,
        "k" | "kb" | "kbps" => 1_000.0,
        "m" | "mb" | "mbps" => 1_000_000.0,
        "g" | "gb" | "gbps" => 1_000_000_000.0,
        "t" | "tb" | "tbps" => 1_000_000_000_000.0,
        _ => {
            return Err(XrayError::Config(format!(
                "hysteria unsupported bandwidth unit: {unit}"
            )));
        }
    };
    Ok((number * multiplier / 8.0) as u64)
}

fn validate_quic(quic: Option<&QuicParamsConfig>) -> Result<(u64, u64, String)> {
    let Some(quic) = quic else {
        return Ok((0, 0, String::new()));
    };
    let profile = quic.BbrProfile.to_ascii_lowercase();
    match profile.as_str() {
        "" | "conservative" | "standard" | "aggressive" => {}
        _ => return Err(XrayError::Config("unknown bbr profile".into())),
    }
    let up = parse_bandwidth(&quic.BrutalUp)?;
    let down = parse_bandwidth(&quic.BrutalDown)?;
    if up > 0 && up < 65536 {
        return Err(XrayError::Config(
            "BrutalUp must be at least 65536 bytes per second".into(),
        ));
    }
    if down > 0 && down < 65536 {
        return Err(XrayError::Config(
            "BrutalDown must be at least 65536 bytes per second".into(),
        ));
    }
    let congestion = quic.Congestion.to_ascii_lowercase();
    match congestion.as_str() {
        "" | "brutal" | "reno" | "bbr" => {}
        "force-brutal" => {
            if up == 0 {
                return Err(XrayError::Config("force-brutal requires up".into()));
            }
        }
        _ => {
            return Err(XrayError::Config(format!(
                "unknown congestion control: {congestion}"
            )));
        }
    }
    for window in [
        quic.InitStreamReceiveWindow,
        quic.MaxStreamReceiveWindow,
        quic.InitConnectionReceiveWindow,
        quic.MaxConnectionReceiveWindow,
    ] {
        if window > 0 && window < 16384 {
            return Err(XrayError::Config(
                "receive window must be at least 16384".into(),
            ));
        }
    }
    if quic.MaxIdleTimeout != 0 && !(4..=120).contains(&quic.MaxIdleTimeout) {
        return Err(XrayError::Config(
            "MaxIdleTimeout must be between 4 and 120".into(),
        ));
    }
    if quic.KeepAlivePeriod != 0 && !(2..=60).contains(&quic.KeepAlivePeriod) {
        return Err(XrayError::Config(
            "KeepAlivePeriod must be between 2 and 60".into(),
        ));
    }
    if quic.MaxIncomingStreams != 0 && quic.MaxIncomingStreams < 8 {
        return Err(XrayError::Config(
            "MaxIncomingStreams must be at least 8".into(),
        ));
    }
    Ok((up, down, congestion))
}

pub(crate) fn quic_transport_config(
    settings: &HysteriaTransportSettings,
    server: bool,
) -> Result<Arc<quinn::TransportConfig>> {
    Ok(quic_transport_config_with_control(settings, server)?.0)
}

pub(crate) fn quic_transport_config_with_control(
    settings: &HysteriaTransportSettings,
    _server: bool,
) -> Result<(Arc<quinn::TransportConfig>, Arc<congestion::ControlShared>)> {
    let quic = settings.quic.as_ref();
    let mut cfg = quinn::TransportConfig::default();
    let varint = |value: u64, field: &str| {
        quinn::VarInt::from_u64(value)
            .map_err(|_| XrayError::Config(format!("quicParams.{field} is out of range")))
    };
    let stream_window = quic
        .map(|q| {
            if q.InitStreamReceiveWindow > 0 {
                q.InitStreamReceiveWindow
            } else if q.MaxStreamReceiveWindow > 0 {
                q.MaxStreamReceiveWindow
            } else {
                0
            }
        })
        .unwrap_or(0);
    cfg.stream_receive_window(varint(
        if stream_window > 0 {
            stream_window
        } else {
            4 * 1024 * 1024
        },
        "streamReceiveWindow",
    )?);
    let conn_window = quic
        .map(|q| {
            if q.InitConnectionReceiveWindow > 0 {
                q.InitConnectionReceiveWindow
            } else if q.MaxConnectionReceiveWindow > 0 {
                q.MaxConnectionReceiveWindow
            } else {
                0
            }
        })
        .unwrap_or(0);
    cfg.receive_window(varint(
        if conn_window > 0 {
            conn_window
        } else {
            10 * 1024 * 1024
        },
        "connectionReceiveWindow",
    )?);
    let idle_secs = quic
        .map(|q| {
            if q.MaxIdleTimeout > 0 {
                q.MaxIdleTimeout
            } else {
                30
            }
        })
        .unwrap_or(30);
    let timeout = quinn::IdleTimeout::try_from(std::time::Duration::from_secs(idle_secs as u64))
        .map_err(|_| XrayError::Config("invalid quic max idle timeout".into()))?;
    cfg.max_idle_timeout(Some(timeout));
    let keep_alive = quic
        .map(|q| q.KeepAlivePeriod)
        .filter(|s| *s > 0)
        .map(|s| std::time::Duration::from_secs(s as u64));
    cfg.keep_alive_interval(keep_alive);
    if quic.is_some_and(|q| q.DisablePathMTUDiscovery) {
        cfg.mtu_discovery_config(None);
    }
    cfg.enable_segmentation_offload(!quic.is_some_and(|q| q.DisableGSO));
    let max_streams = quic
        .map(|q| {
            if q.MaxIncomingStreams > 0 {
                q.MaxIncomingStreams
            } else {
                1024
            }
        })
        .unwrap_or(1024);
    cfg.max_concurrent_bidi_streams(varint(max_streams as u64, "maxIncomingStreams")?);
    cfg.datagram_receive_buffer_size(Some(256 * 1024));
    cfg.datagram_send_buffer_size(256 * 1024);
    let (factory, control) = congestion::controller_factory(settings)?;
    cfg.congestion_controller_factory(factory);
    Ok((Arc::new(cfg), control))
}

pub(crate) fn h3_client_quic_config_with_control(
    settings: &HysteriaTransportSettings,
) -> Result<(quinn::ClientConfig, Arc<congestion::ControlShared>)> {
    let (transport, control) = quic_transport_config_with_control(settings, false)?;
    let mut cfg = crate::splithttp::h3_client_config(&settings.tls, None, 0)?;
    cfg.transport_config(transport);
    Ok((cfg, control))
}

pub(crate) fn h3_server_quic_config(
    settings: &HysteriaTransportSettings,
) -> Result<quinn::ServerConfig> {
    let mut cfg = crate::splithttp::h3_server_config(&settings.tls, None)?;
    cfg.transport_config(quic_transport_config(settings, true)?);
    Ok(cfg)
}

/// Transport dialer for Hysteria v2. `dest.network == Udp` selects a UDP
/// session conn; `Tcp` selects a framed reliable stream.
struct Dialer {
    settings: Arc<HysteriaTransportSettings>,
    base: Arc<dyn SystemDialer>,
    clients: std::sync::Mutex<std::collections::HashMap<(xray_common::Address, u16), Arc<Client>>>,
}

#[async_trait::async_trait]
impl crate::Dialer for Dialer {
    async fn Dial(&self, dest: &xray_common::Destination) -> Result<BoxedStream> {
        let datagram = dest.Network == xray_common::Network::UDP;
        let server_dest = xray_common::Destination {
            Network: xray_common::Network::UDP,
            Address: dest.Address.clone(),
            Port: dest.Port,
        };
        let client = {
            let mut map = self.clients.lock().unwrap_or_else(|e| e.into_inner());
            map.entry((dest.Address.clone(), dest.Port))
                .or_insert_with(|| {
                    Arc::new(Client::new(
                        self.settings.clone(),
                        server_dest,
                        self.base.clone(),
                    ))
                })
                .clone()
        };
        if datagram {
            client.udp().await
        } else {
            client.tcp().await
        }
    }
}

pub fn build_dialer(
    stream: &StreamConfig,
    base: Arc<dyn SystemDialer>,
) -> Result<Arc<dyn crate::Dialer>> {
    let settings = HysteriaTransportSettings::parse(stream)?;
    Ok(Arc::new(Dialer {
        settings,
        base,
        clients: std::sync::Mutex::new(std::collections::HashMap::new()),
    }))
}

struct Listener {
    server: Arc<Server>,
    local: SocketAddr,
}

#[async_trait::async_trait]
impl crate::Listener for Listener {
    async fn Accept(&self) -> Result<(BoxedStream, SocketAddr)> {
        match self.server.accept().await? {
            ServerEvent::Tcp { stream, source, .. } | ServerEvent::Udp { stream, source, .. } => {
                Ok((stream, source))
            }
        }
    }

    fn Addr(&self) -> Result<SocketAddr> {
        Ok(self.local)
    }
}

pub async fn build_listener(
    addr: SocketAddr,
    stream: &StreamConfig,
) -> Result<Box<dyn crate::Listener>> {
    let settings = HysteriaTransportSettings::parse(stream)?;
    if settings.config.Auth.is_empty() {
        return Err(XrayError::Config("validator is nil".into()));
    }
    let validator = Arc::new(FixedAuthValidator {
        auth: settings.config.Auth.clone(),
    });
    let server = Server::bind_with_settings(addr, settings, validator).await?;
    let local = server.local_addr()?;
    Ok(Box::new(Listener {
        server: Arc::new(server),
        local,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use xray_common::{Address, Destination, Network};
    use xray_config::{HysteriaConfig, TLSConfig};

    fn stream_settings(auth: &str) -> StreamConfig {
        StreamConfig {
            Network: "hysteria".into(),
            Security: "tls".into(),
            TLSSettings: Some(TLSConfig {
                AllowInsecure: true,
                ServerName: "localhost".into(),
                ..Default::default()
            }),
            HysteriaSettings: Some(Box::new(HysteriaConfig {
                Version: 2,
                Auth: auth.into(),
                UdpIdleTimeout: 60,
                Masquerade: Default::default(),
            })),
            ..Default::default()
        }
    }

    fn server_dest(port: u16, network: Network) -> Destination {
        Destination {
            Network: network,
            Address: Address::IPv4(std::net::Ipv4Addr::LOCALHOST),
            Port: port,
        }
    }

    #[tokio::test]
    async fn auth_valid_and_invalid() -> Result<()> {
        let stream = stream_settings("secret");
        let server = Server::bind(
            "127.0.0.1:0".parse().unwrap(),
            &stream,
            Arc::new(FixedAuthValidator {
                auth: "secret".into(),
            }),
        )
        .await?;
        let port = server.local_addr()?.port();
        let server_task = tokio::spawn(async move {
            let event = server.accept().await?;
            match event {
                ServerEvent::Tcp { mut stream, .. } => {
                    let mut buf = [0u8; 5];
                    stream.read_exact(&mut buf).await?;
                    stream.write_all(&buf).await?;
                    stream.flush().await?;
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    Ok::<_, XrayError>(())
                }
                _ => Ok(()),
            }
        });
        let base: Arc<dyn SystemDialer> = Arc::new(crate::DefaultSystemDialer::default());
        let dialer = build_dialer(&stream, base.clone())?;
        let mut conn = dialer
            .Dial(&server_dest(port, Network::TCP))
            .await
            .map_err(|e| XrayError::Protocol(format!("unexpected auth failure: {e}")))?;
        conn.write_all(b"hello").await?;
        conn.flush().await?;
        let mut answer = [0u8; 5];
        conn.read_exact(&mut answer).await?;
        assert_eq!(&answer, b"hello");
        server_task.await.unwrap()?;

        let bad = stream_settings("wrong");
        let bad_server = Server::bind(
            "127.0.0.1:0".parse().unwrap(),
            &bad,
            Arc::new(FixedAuthValidator {
                auth: "secret".into(),
            }),
        )
        .await?;
        let bad_port = bad_server.local_addr()?.port();
        let bad_dialer = build_dialer(&bad, base)?;
        let result = bad_dialer.Dial(&server_dest(bad_port, Network::TCP)).await;
        match result {
            Err(XrayError::Auth(message)) => {
                assert!(message.contains("404"), "unexpected auth error: {message}");
            }
            Err(other) => return Err(XrayError::Protocol(format!("unexpected error: {other}"))),
            Ok(_) => return Err(XrayError::Protocol("auth should have failed".into())),
        }
        Ok(())
    }

    #[tokio::test]
    async fn loopback_tcp_and_udp_echo() -> Result<()> {
        let stream = stream_settings("secret");
        let server = Server::bind(
            "127.0.0.1:0".parse().unwrap(),
            &stream,
            Arc::new(FixedAuthValidator {
                auth: "secret".into(),
            }),
        )
        .await?;
        let port = server.local_addr()?.port();
        let server = Arc::new(server);
        let server_task = {
            let server = server.clone();
            tokio::spawn(async move {
                let tcp = server.accept().await?;
                let ServerEvent::Tcp { mut stream, .. } = tcp else {
                    return Err(XrayError::Protocol("expected TCP event".into()));
                };
                let mut buf = [0u8; 11];
                stream.read_exact(&mut buf).await?;
                stream.write_all(&buf).await?;
                stream.flush().await?;
                let udp = server.accept().await?;
                let ServerEvent::Udp { mut stream, .. } = udp else {
                    return Err(XrayError::Protocol("expected UDP event".into()));
                };
                // Datagrams carry the 4-byte session id prefix on both ends.
                let mut buf = vec![0u8; 64];
                let n = stream.read(&mut buf).await?;
                stream.write_all(&buf[..n]).await?;
                stream.flush().await?;
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                Ok::<_, XrayError>(())
            })
        };
        let base: Arc<dyn SystemDialer> = Arc::new(crate::DefaultSystemDialer::default());
        let dialer = build_dialer(&stream, base)?;
        let mut tcp = dialer.Dial(&server_dest(port, Network::TCP)).await?;
        tcp.write_all(b"hello world").await?;
        tcp.flush().await?;
        let mut reply = [0u8; 11];
        tcp.read_exact(&mut reply).await?;
        assert_eq!(&reply, b"hello world");

        let mut udp = dialer.Dial(&server_dest(port, Network::UDP)).await?;
        // The first 4 bytes are the transport's session-id slot.
        udp.write_all(b"\0\0\0\0ping").await?;
        udp.flush().await?;
        let mut buf = [0u8; 64];
        let n = tokio::time::timeout(std::time::Duration::from_secs(2), udp.read(&mut buf))
            .await
            .map_err(|_| XrayError::Timeout)??;
        assert_eq!(n, 8);
        assert_eq!(&buf[4..n], b"ping");
        server_task.await.unwrap()?;
        Ok(())
    }

    #[test]
    fn quic_params_brutal_and_bbr_profiles_parse() -> Result<()> {
        for profile in ["conservative", "standard", "aggressive"] {
            let mut stream = stream_settings("secret");
            stream.FinalMask = Some(serde_json::json!({
                "quicParams": {
                    "congestion": "bbr",
                    "bbrProfile": profile
                }
            }));
            let settings = HysteriaTransportSettings::parse(&stream)?;
            assert_eq!(settings.congestion, "bbr");
            quic_transport_config_with_control(&settings, false)?;
        }
        let mut stream = stream_settings("secret");
        stream.FinalMask = Some(serde_json::json!({
            "quicParams": {
                "congestion": "brutal",
                "brutalUp": "1mbps",
                "brutalDown": "2mbps",
                "brutalDisableLossCompensation": true
            }
        }));
        let settings = HysteriaTransportSettings::parse(&stream)?;
        assert_eq!(settings.congestion, "brutal");
        assert_eq!(settings.brutal_up, 125_000);
        assert_eq!(settings.brutal_down, 250_000);
        let (_transport, _control) = quic_transport_config_with_control(&settings, true)?;
        Ok(())
    }

    #[tokio::test]
    async fn loopback_tcp_with_salamander_udp_finalmask() -> Result<()> {
        let mut stream = stream_settings("secret");
        stream.FinalMask = Some(serde_json::json!({
            "udp": [{
                "type": "salamander",
                "settings": { "password": "salamander-secret" }
            }]
        }));
        let server = Server::bind(
            "127.0.0.1:0".parse().unwrap(),
            &stream,
            Arc::new(FixedAuthValidator {
                auth: "secret".into(),
            }),
        )
        .await?;
        let port = server.local_addr()?.port();
        let server = Arc::new(server);
        let server_task = {
            let server = server.clone();
            tokio::spawn(async move {
                let event = server.accept().await?;
                let ServerEvent::Tcp { mut stream, .. } = event else {
                    return Err(XrayError::Protocol("expected TCP event".into()));
                };
                let mut buf = [0u8; 6];
                stream.read_exact(&mut buf).await?;
                stream.write_all(&buf).await?;
                stream.flush().await?;
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                Ok::<_, XrayError>(())
            })
        };
        let base: Arc<dyn SystemDialer> = Arc::new(crate::DefaultSystemDialer::default());
        let dialer = build_dialer(&stream, base)?;
        let mut conn = dialer.Dial(&server_dest(port, Network::TCP)).await?;
        conn.write_all(b"masked").await?;
        conn.flush().await?;
        let mut answer = [0u8; 6];
        conn.read_exact(&mut answer).await?;
        assert_eq!(&answer, b"masked");
        server_task.await.unwrap()?;
        Ok(())
    }
}
