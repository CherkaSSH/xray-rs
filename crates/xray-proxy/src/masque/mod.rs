#![allow(non_snake_case, non_camel_case_types, non_upper_case_globals)]
//! MASQUE proxy (RFC 9484 CONNECT-IP) client and server.
//!
//! The transport tunnel is provided by `xray-transport::masque`; this module
//! allocates addresses, authenticates users and forwards TCP/UDP flows through
//! a userspace `smoltcp` stack.

mod account;
mod client;
mod netstack;
mod pool;
mod server;

use crate::{InboundHandler, OutboundHandler, ProxyBuildContext};
use std::sync::Arc;
use xray_common::Result;
use xray_config::{InboundDetourConfig, OutboundDetourConfig};

pub fn NewServer(
    cfg: &InboundDetourConfig,
    ctx: &ProxyBuildContext,
) -> Result<Arc<dyn InboundHandler>> {
    Ok(Arc::new(server::new(cfg, ctx)?))
}

pub fn NewClient(
    cfg: &OutboundDetourConfig,
    ctx: &ProxyBuildContext,
) -> Result<Arc<dyn OutboundHandler>> {
    Ok(Arc::new(client::new(cfg, ctx)?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use std::{
        net::{IpAddr, Ipv4Addr, SocketAddr},
        sync::Arc,
        time::Duration,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::mpsc;
    use tokio_util::sync::CancellationToken;
    use xray_common::{
        Address, BoxedStream, Destination, Network, PacketConn, PortList, PortRange, Result,
        UdpPacket, XrayError,
    };
    use xray_config::{
        InboundDetourConfig, MasqueConfig, OutboundDetourConfig, StreamConfig, TLSCertConfig,
        TLSConfig,
    };

    const TEST_CERT: &str = "-----BEGIN CERTIFICATE-----
MIIBljCCATygAwIBAgIRAJQm6VT7SQcwl0IoTsiN5AwwCgYIKoZIzj0EAwIwJjER
MA8GA1UEChMIWHJheSBJbmMxETAPBgNVBAMTCFhyYXkgSW5jMB4XDTI2MTIyODA1
MTkwNVoXDTI3MDMyODA2MTkwNVowJjERMA8GA1UEChMIWHJheSBJbmMxETAPBgNV
BAMTCFhyYXkgSW5jMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEKLLYrjwVnjwy
O2pLMD4JUWFlIHG1z2ZsIf6g7T/VqGYr+X/MaATs5wNd2DkdWkUYbIUlL9WqaOxl
Xo10meozWKNLMEkwDgYDVR0PAQH/BAQDAgWgMBMGA1UdJQQMMAoGCCsGAQUFBwMB
MAwGA1UdEwEB/wQCMAAwFAYDVR0RBA0wC4IJbG9jYWxob3N0MAoGCCqGSM49BAMC
A0gAMEUCIQDa7NiD3ZWSGKeSTSqOTdvjjusutQBVvaUNgTdFsjxVFAIgFC2TzjVa
dWE0pkNsaxNF0euv9URpQoT2kkIlkqQ3Pi8=
-----END CERTIFICATE-----
";
    const TEST_KEY: &str = "-----BEGIN RSA PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg4vbl/M9WIvPJb1Rc
6PmuhCLHcwdMs+a8MxDJPVz4QHGhRANCAAQostiuPBWePDI7akswPglRYWUgcbXP
Zmwh/qDtP9WoZiv5f8xoBOznA13YOR1aRRhshSUv1apo7GVejXSZ6jNY
-----END RSA PRIVATE KEY-----
";
    const TEST_PIN: &str = "af26da71e311925a98bd88aa64796821e6c132fcb498455ca5ff1bc67b2c8374";

    fn tls_pair(alpn: &[&str]) -> (TLSConfig, TLSConfig) {
        let alpn: Vec<String> = alpn.iter().map(|s| s.to_string()).collect();
        let server = TLSConfig {
            Certs: vec![TLSCertConfig {
                CertStr: vec![TEST_CERT.to_string()],
                KeyStr: vec![TEST_KEY.to_string()],
                ..Default::default()
            }],
            ALPN: alpn.clone(),
            ..Default::default()
        };
        let client = TLSConfig {
            PinnedPeerCertSha256: vec![TEST_PIN.to_string()],
            ALPN: alpn,
            ..Default::default()
        };
        (server, client)
    }

    fn stream_settings(tls: TLSConfig, path: &str, user: &str, pass: &str) -> StreamConfig {
        StreamConfig {
            Network: "masque".to_string(),
            Security: "tls".to_string(),
            TLSSettings: Some(tls),
            MASQUESettings: Some(Box::new(MasqueConfig {
                Path: path.to_string(),
                User: user.to_string(),
                Pass: pass.to_string(),
                ..Default::default()
            })),
            ..Default::default()
        }
    }

    fn free_port(udp: bool) -> u16 {
        if udp {
            std::net::UdpSocket::bind(("127.0.0.1", 0))
                .unwrap()
                .local_addr()
                .unwrap()
                .port()
        } else {
            std::net::TcpListener::bind(("127.0.0.1", 0))
                .unwrap()
                .local_addr()
                .unwrap()
                .port()
        }
    }

    struct TestReverse;

    #[async_trait::async_trait]
    impl crate::ReverseRegistry for TestReverse {
        async fn register_portal_session(
            &self,
            _tag: &str,
            _sender: mpsc::Sender<(Destination, BoxedStream)>,
        ) -> Result<()> {
            Err(XrayError::Unsupported("reverse".into()))
        }

        async fn dial_portal(&self, _tag: &str, _dest: Destination) -> Result<BoxedStream> {
            Err(XrayError::Unsupported("reverse".into()))
        }
    }

    struct TestDispatcher;

    #[async_trait::async_trait]
    impl crate::Dispatcher for TestDispatcher {
        async fn dispatch_tcp(
            &self,
            _ctx: crate::SessionContext,
            mut stream: BoxedStream,
        ) -> Result<()> {
            let mut buf = vec![0u8; 4096];
            loop {
                let n = stream.read(&mut buf).await?;
                if n == 0 {
                    return Ok(());
                }
                stream.write_all(&buf[..n]).await?;
                stream.flush().await?;
            }
        }

        async fn dispatch_udp(
            &self,
            _ctx: crate::SessionContext,
            mut conn: Box<dyn PacketConn>,
        ) -> Result<()> {
            loop {
                let packet = conn.read_packet().await?;
                conn.write_packet(UdpPacket {
                    payload: packet.payload,
                    source: None,
                    destination: packet.destination,
                })
                .await?;
            }
        }

        async fn dial_outbound_tcp(&self, _tag: &str, _dest: &Destination) -> Result<BoxedStream> {
            Err(XrayError::Unsupported("outbound".into()))
        }

        async fn dial_outbound_udp(
            &self,
            _tag: &str,
            _dest: &Destination,
        ) -> Result<Box<dyn PacketConn>> {
            Err(XrayError::Unsupported("outbound".into()))
        }

        fn dns(&self) -> Option<Arc<dyn crate::DnsLookup>> {
            None
        }

        fn reverse(&self) -> Arc<dyn crate::ReverseRegistry> {
            Arc::new(TestReverse)
        }
    }

    async fn proxy_roundtrip(use_h3: bool) {
        let (server_tls, client_tls) = tls_pair(if use_h3 { &["h3"] } else { &["h2"] });
        let port = free_port(use_h3);
        let inbound_cfg = InboundDetourConfig {
            Tag: "masque-in".to_string(),
            ListenOn: "127.0.0.1".to_string(),
            PortList: PortList(vec![PortRange {
                From: port,
                To: port,
            }]),
            Protocol: "masque".to_string(),
            Settings: serde_json::json!({
                "users": [{"email": "u@example.com", "pass": "secret"}],
                "address": ["10.0.0.1/24"]
            }),
            StreamSetting: Some(stream_settings(server_tls, "/masque", "", "")),
            SniffingConfig: None,
        };
        let outbound_cfg = OutboundDetourConfig {
            Tag: "masque-out".to_string(),
            Protocol: "masque".to_string(),
            Settings: serde_json::json!({
                "address": "127.0.0.1",
                "port": port
            }),
            SendThrough: None,
            StreamSetting: Some(stream_settings(
                client_tls,
                "/masque",
                "u@example.com",
                "secret",
            )),
            ProxySettings: None,
            LegacyMux: None,
            TargetStrategy: String::new(),
        };
        let ctx = ProxyBuildContext {
            base_dialer: Arc::new(xray_transport::DefaultSystemDialer::default()),
            dns: None,
            reverse: Arc::new(TestReverse),
        };
        let inbound = NewServer(&inbound_cfg, &ctx).unwrap();
        let outbound = NewClient(&outbound_cfg, &ctx).unwrap();
        let cancel = CancellationToken::new();
        inbound
            .start(Arc::new(TestDispatcher), cancel.clone())
            .await
            .unwrap();

        let target = Destination {
            Network: Network::TCP,
            Address: Address::IPv4(Ipv4Addr::new(192, 0, 2, 1)),
            Port: 8080,
        };
        let mut stream = tokio::time::timeout(Duration::from_secs(10), outbound.dial_tcp(&target))
            .await
            .unwrap()
            .unwrap();
        stream.write_all(b"hello masque").await.unwrap();
        stream.flush().await.unwrap();
        let mut buf = vec![0u8; 12];
        tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf, b"hello masque");
        drop(stream);

        let udp_target = Destination {
            Network: Network::UDP,
            Address: Address::IPv4(Ipv4Addr::new(192, 0, 2, 1)),
            Port: 5353,
        };
        let mut udp = tokio::time::timeout(Duration::from_secs(10), outbound.dial_udp(&udp_target))
            .await
            .unwrap()
            .unwrap();
        udp.write_packet(UdpPacket {
            payload: Bytes::from_static(b"ping-udp"),
            source: None,
            destination: udp_target.clone(),
        })
        .await
        .unwrap();
        let reply = tokio::time::timeout(Duration::from_secs(5), udp.read_packet())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&reply.payload[..], b"ping-udp");
        assert_eq!(
            reply.source,
            Some(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
                5353
            ))
        );
        cancel.cancel();
    }

    #[tokio::test]
    async fn loopback_http2_proxy_roundtrip() {
        proxy_roundtrip(false).await;
    }

    #[tokio::test]
    async fn loopback_http3_proxy_roundtrip() {
        proxy_roundtrip(true).await;
    }
}
