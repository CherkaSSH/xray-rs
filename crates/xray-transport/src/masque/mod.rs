#![allow(non_snake_case, non_camel_case_types, non_upper_case_globals)]
//! MASQUE transport (`masqueSettings`): CONNECT-IP over HTTP/2 or HTTP/3.

pub mod connectip;

mod cloudflare_h3;
mod config;
mod http2;
mod http3;
mod stream;
mod tunnel;
mod warp;

pub use config::{
    ChromeH2KeepAlivePeriod, DefaultPath, MinPacketSize, QuicgoH3KeepAlivePeriod, WarpHost,
    WarpPath, authority, local_addrs, normalize_config, server_versions, set_user_agent,
    uses_http2,
};
pub use tunnel::{Conn, Dial, Listen, Listener, ServerConn, build_dialer, build_listener};

#[cfg(test)]
mod tests {
    use super::*;
    use http::{HeaderMap, HeaderValue, Method};
    use sha2::{Digest, Sha256};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::Arc;
    use std::time::Duration;
    use xray_common::{Address, Destination, Network};
    use xray_config::{MasqueConfig, StreamConfig, TLSCertConfig, TLSConfig};

    fn prefix(s: &str) -> ipnet::IpNet {
        s.parse().unwrap()
    }

    #[test]
    fn protocol_helpers() {
        let cases: [(&[&str], bool); 6] = [
            (&[], false),
            (&["h3"], false),
            (&["h2"], true),
            (&["h2", "http/1.1"], true),
            (&["h3", "h2"], false),
            (&["http/1.1"], false),
        ];
        for (alpn, want) in cases {
            let alpn: Vec<String> = alpn.iter().map(|s| s.to_string()).collect();
            assert_eq!(uses_http2(&alpn), want, "{alpn:?}");
        }
        assert_eq!(authority("", "example.com", 443), "example.com");
        assert_eq!(authority("", "example.com", 8443), "example.com:8443");
        assert_eq!(authority("", "127.0.0.1", 443), "127.0.0.1");
        assert_eq!(authority("", "[2001:db8::1]", 443), "[2001:db8::1]");
        assert_eq!(authority("", "[2001:db8::1]", 8443), "[2001:db8::1]:8443");
        assert_eq!(authority("", "2001:db8::1", 8443), "[2001:db8::1]:8443");
        assert_eq!(
            authority("proxy.example", "example.com", 8443),
            "proxy.example"
        );
    }

    #[test]
    fn local_addrs_matches_go() {
        let list = |values: &[&str]| -> Vec<connectip::AssignedAddress> {
            values
                .iter()
                .map(|p| connectip::AssignedAddress {
                    RequestID: 0,
                    IPPrefix: prefix(p),
                })
                .collect()
        };
        assert_eq!(
            local_addrs(&list(&["192.0.2.2/32", "2001:db8::2/128"])),
            vec![
                "192.0.2.2".parse::<IpAddr>().unwrap(),
                "2001:db8::2".parse().unwrap()
            ]
        );
        assert_eq!(
            local_addrs(&list(&["2001:db8::/64", "192.0.2.0/24", "198.51.100.7/32"])),
            vec![
                "2001:db8::1".parse::<IpAddr>().unwrap(),
                "192.0.2.1".parse().unwrap()
            ]
        );
        assert!(local_addrs(&list(&["0.0.0.0/32", "::/128"])).is_empty());
    }

    #[test]
    fn user_agent_mapping() {
        let mut headers = HeaderMap::new();
        set_user_agent(&mut headers);
        assert!(
            headers
                .get("user-agent")
                .unwrap()
                .to_str()
                .unwrap()
                .contains("Chrome")
        );
        let mut headers = HeaderMap::new();
        headers.insert("user-agent", HeaderValue::from_static(""));
        set_user_agent(&mut headers);
        assert!(headers.get("user-agent").is_none());
        let mut headers = HeaderMap::new();
        headers.insert("user-agent", HeaderValue::from_static("golang"));
        set_user_agent(&mut headers);
        assert!(headers.get("user-agent").is_none());
        let mut headers = HeaderMap::new();
        headers.insert("user-agent", HeaderValue::from_static("custom/1.0"));
        set_user_agent(&mut headers);
        assert_eq!(headers.get("user-agent").unwrap(), "custom/1.0");
    }

    #[test]
    fn path_matcher_percent_decoding() {
        let matcher = config::PathMatcher::new(DefaultPath).unwrap();
        assert!(matcher.matches(&"/.well-known/masque/ip/*/*/".parse().unwrap()));
        assert!(matcher.matches(&"/.well-known/masque/ip/%2A/%2A/".parse().unwrap()));
        assert!(!matcher.matches(&"/.well-known/masque/ip/*/*".parse().unwrap()));
        assert!(!matcher.matches(&"/.well-known/masque/ip/*/*/?x=1".parse().unwrap()));
        assert!(config::PathMatcher::new("masque").is_err());
    }

    fn tls_pair(alpn: &[&str]) -> (TLSConfig, TLSConfig) {
        let generated = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_pem = generated.cert.pem();
        let key_pem = generated.key_pair.serialize_pem();
        let pin = hex::encode(Sha256::digest(generated.cert.der()));
        let alpn: Vec<String> = alpn.iter().map(|s| s.to_string()).collect();
        let server = TLSConfig {
            Certs: vec![TLSCertConfig {
                CertStr: vec![cert_pem],
                KeyStr: vec![key_pem],
                ..Default::default()
            }],
            ALPN: alpn.clone(),
            ..Default::default()
        };
        let client = TLSConfig {
            PinnedPeerCertSha256: vec![pin],
            ALPN: alpn,
            ..Default::default()
        };
        (server, client)
    }

    fn stream_settings(tls: TLSConfig, path: &str) -> StreamConfig {
        StreamConfig {
            Network: "masque".to_string(),
            Security: "tls".to_string(),
            TLSSettings: Some(tls),
            MASQUESettings: Some(Box::new(MasqueConfig {
                Path: path.to_string(),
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

    fn ipv4_udp_packet(src: Ipv4Addr, dst: Ipv4Addr, payload: &[u8]) -> Vec<u8> {
        let src = IpAddr::V4(src);
        let dst = IpAddr::V4(dst);
        let udp_len = 8 + payload.len();
        let mut packet = vec![0u8; 20 + udp_len];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&((20 + udp_len) as u16).to_be_bytes());
        packet[8] = 64;
        packet[9] = 17;
        packet[12..16].copy_from_slice(&[10, 0, 0, 2]);
        packet[16..20].copy_from_slice(&[192, 0, 2, 1]);
        // Rewrite source/destination according to the caller's addresses.
        match src {
            IpAddr::V4(v) => packet[12..16].copy_from_slice(&v.octets()),
            _ => unreachable!(),
        }
        match dst {
            IpAddr::V4(v) => packet[16..20].copy_from_slice(&v.octets()),
            _ => unreachable!(),
        }
        packet[20..22].copy_from_slice(&1234u16.to_be_bytes());
        packet[22..24].copy_from_slice(&53u16.to_be_bytes());
        packet[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
        packet[28..].copy_from_slice(payload);
        // Compute IPv4 header checksum.
        let mut sum = 0u32;
        for i in (0..20).step_by(2) {
            if i != 10 {
                sum += u32::from(u16::from_be_bytes([packet[i], packet[i + 1]]));
            }
        }
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        let csum = !(sum as u16);
        packet[10..12].copy_from_slice(&csum.to_be_bytes());
        // Compute UDP checksum.
        let mut udp_sum = 17u32;
        let src_bytes = match src {
            IpAddr::V4(v) => v.octets(),
            _ => unreachable!(),
        };
        let dst_bytes = match dst {
            IpAddr::V4(v) => v.octets(),
            _ => unreachable!(),
        };
        for chunk in [&src_bytes[..], &dst_bytes[..]] {
            let (pairs, _) = chunk.as_chunks::<2>();
            for pair in pairs {
                udp_sum += u32::from(u16::from_be_bytes(*pair));
            }
        }
        udp_sum += udp_len as u32;
        let (pairs, remainder) = packet[20..].as_chunks::<2>();
        for pair in pairs {
            udp_sum += u32::from(u16::from_be_bytes(*pair));
        }
        if let [last] = remainder {
            udp_sum += u32::from(*last) << 8;
        }
        while udp_sum >> 16 != 0 {
            udp_sum = (udp_sum & 0xffff) + (udp_sum >> 16);
        }
        let mut udp_csum = !(udp_sum as u16);
        if udp_csum == 0 {
            udp_csum = 0xffff;
        }
        packet[26..28].copy_from_slice(&udp_csum.to_be_bytes());
        packet
    }

    async fn tunnel_roundtrip(use_h3: bool) {
        tunnel_roundtrip_with_mask(use_h3, false).await;
    }

    async fn tunnel_roundtrip_with_mask(use_h3: bool, masked: bool) {
        let (server_tls, client_tls) = tls_pair(if use_h3 { &["h3"] } else { &["h2"] });
        let port = free_port(use_h3);
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
        let mut server_stream = stream_settings(server_tls, "/masque");
        let mut client_stream = stream_settings(client_tls, "/masque");
        if masked {
            let mask = serde_json::json!({
                "udp": [{
                    "type": "salamander",
                    "settings": { "password": "salamander-secret" }
                }]
            });
            server_stream.FinalMask = Some(mask.clone());
            client_stream.FinalMask = Some(mask);
        }
        let listener = Listen(addr, &server_stream).await.unwrap();
        let (server_packet_tx, server_packet_rx) = tokio::sync::oneshot::channel();
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
        let server_task = tokio::spawn(async move {
            let conn = listener.accept().await.unwrap();
            assert_eq!(conn.Request().method(), Method::CONNECT);
            let ip = conn.Accept().await.unwrap();
            let request = tokio::time::timeout(Duration::from_secs(5), ip.ReceiveAddressRequest())
                .await
                .unwrap()
                .unwrap();
            let mut assignments = Vec::new();
            for prefix in &request.Prefixes {
                if prefix.addr().is_ipv4() {
                    assignments.push(Some("10.0.0.2/32".parse().unwrap()));
                } else {
                    assignments.push(Some("fd00::2/128".parse().unwrap()));
                }
            }
            request.Respond(&assignments, &[]).unwrap();
            ip.AdvertiseRoute(&[
                connectip::IPRoute {
                    StartIP: "0.0.0.0".parse().unwrap(),
                    EndIP: "255.255.255.255".parse().unwrap(),
                    IPProtocol: 0,
                },
                connectip::IPRoute {
                    StartIP: "::".parse().unwrap(),
                    EndIP: "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff".parse().unwrap(),
                    IPProtocol: 0,
                },
            ])
            .unwrap();
            let mut buf = vec![0u8; 65535];
            let n = tokio::time::timeout(Duration::from_secs(5), ip.ReadPacket(&mut buf))
                .await
                .unwrap()
                .unwrap();
            let received = buf[..n].to_vec();
            let reply = ipv4_udp_packet(
                "192.0.2.1".parse().unwrap(),
                "10.0.0.2".parse().unwrap(),
                b"pong",
            );
            ip.WritePacket(&reply).unwrap();
            let _ = server_packet_tx.send(received);
            let _ = done_rx.await;
        });

        let base: Arc<dyn crate::SystemDialer> = Arc::new(crate::DefaultSystemDialer::default());
        let dest = Destination {
            Network: Network::TCP,
            Address: Address::IPv4(Ipv4Addr::LOCALHOST),
            Port: port,
        };
        let conn = tokio::time::timeout(Duration::from_secs(10), Dial(&client_stream, base, dest))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            conn.LocalAddrs(),
            &[
                "10.0.0.2".parse::<IpAddr>().unwrap(),
                "fd00::2".parse::<IpAddr>().unwrap()
            ]
        );
        let packet = ipv4_udp_packet(
            "10.0.0.2".parse().unwrap(),
            "192.0.2.1".parse().unwrap(),
            b"ping",
        );
        conn.WritePacket(&packet).unwrap();
        let mut buf = vec![0u8; 65535];
        let n = tokio::time::timeout(Duration::from_secs(5), conn.ReadPacket(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let reply = &buf[..n];
        assert_eq!(
            &reply[20..],
            &ipv4_udp_packet(
                "10.0.0.2".parse().unwrap(),
                "192.0.2.1".parse().unwrap(),
                b"pong",
            )[20..]
        );
        let received = tokio::time::timeout(Duration::from_secs(5), server_packet_rx)
            .await
            .unwrap()
            .unwrap();
        let mut expected = packet.clone();
        expected[8] -= 1;
        expected[10] = 0;
        expected[11] = 0;
        let mut sum = 0u32;
        for i in (0..20).step_by(2) {
            if i != 10 {
                sum += u32::from(u16::from_be_bytes([expected[i], expected[i + 1]]));
            }
        }
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        let csum = !(sum as u16);
        expected[10..12].copy_from_slice(&csum.to_be_bytes());
        assert_eq!(received, expected);
        let _ = done_tx.send(());
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn loopback_http2_connect_ip_roundtrip() {
        tunnel_roundtrip(false).await;
    }

    #[tokio::test]
    async fn loopback_http3_connect_ip_roundtrip() {
        tunnel_roundtrip(true).await;
    }

    #[tokio::test]
    async fn loopback_http3_connect_ip_salamander_udp_finalmask() {
        tunnel_roundtrip_with_mask(true, true).await;
    }

    #[test]
    fn cloudflare_http2_request_headers() {
        let mut request = connectip::NewRequest("https://cloudflareaccess.com/").unwrap();
        connectip::request::applyCloudflareHTTP2(&mut request).unwrap();
        assert_eq!(request.method(), Method::CONNECT);
        assert!(
            request
                .headers()
                .get(connectip::capsuleProtocolHeader)
                .is_none()
        );
        assert_eq!(
            request.headers().get("cf-connect-proto").unwrap(),
            "cf-connect-ip"
        );
        assert_eq!(request.headers().get("pq-enabled").unwrap(), "false");
        assert_eq!(
            request.uri().authority().unwrap().as_str(),
            "cloudflareaccess.com:443"
        );

        let mut request = connectip::NewRequest("https://cloudflareaccess.com:8443/").unwrap();
        connectip::request::applyCloudflareHTTP2(&mut request).unwrap();
        assert_eq!(
            request.uri().authority().unwrap().as_str(),
            "cloudflareaccess.com:8443"
        );
    }

    struct DuplexRead(tokio::io::ReadHalf<tokio::io::DuplexStream>);

    #[async_trait::async_trait]
    impl connectip::TunnelRead for DuplexRead {
        async fn read_bytes(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            use tokio::io::AsyncReadExt;
            self.0.read(buf).await
        }
    }

    struct DuplexWrite(tokio::io::WriteHalf<tokio::io::DuplexStream>);

    #[async_trait::async_trait]
    impl connectip::TunnelWrite for DuplexWrite {
        async fn write_bytes(&mut self, data: &[u8]) -> std::io::Result<()> {
            use tokio::io::AsyncWriteExt;
            self.0.write_all(data).await
        }

        async fn shutdown(&mut self) -> std::io::Result<()> {
            use tokio::io::AsyncWriteExt;
            self.0.shutdown().await
        }
    }

    #[tokio::test]
    async fn cloudflare_http2_bare_connection_roundtrip() {
        let (client_wire, server_wire) = tokio::io::duplex(64 * 1024);
        let (client_read, client_write) = tokio::io::split(client_wire);
        let (server_read, server_write) = tokio::io::split(server_wire);
        let client = connectip::Conn::new(
            Box::new(DuplexRead(client_read)),
            Box::new(DuplexWrite(client_write)),
            None,
            true,
        );
        let server = connectip::Conn::new(
            Box::new(DuplexRead(server_read)),
            Box::new(DuplexWrite(server_write)),
            None,
            true,
        );
        client.SetAssignedAddresses(&[prefix("10.0.0.2/32")]);
        server
            .AdvertiseRoute(&[connectip::IPRoute {
                StartIP: "0.0.0.0".parse().unwrap(),
                EndIP: "255.255.255.255".parse().unwrap(),
                IPProtocol: 0,
            }])
            .unwrap();

        let packet = ipv4_udp_packet(
            "10.0.0.2".parse().unwrap(),
            "192.0.2.1".parse().unwrap(),
            b"ping",
        );
        client.WritePacket(&packet).unwrap();
        let mut buf = vec![0u8; 65535];
        let n = tokio::time::timeout(Duration::from_secs(5), server.ReadPacket(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let received = &buf[..n];
        assert_eq!(received[0] >> 4, 4);
        assert_eq!(&received[28..], b"ping");

        let reply = ipv4_udp_packet(
            "192.0.2.1".parse().unwrap(),
            "10.0.0.2".parse().unwrap(),
            b"pong",
        );
        server.WritePacket(&reply).unwrap();
        let n = tokio::time::timeout(Duration::from_secs(5), client.ReadPacket(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[28..n], b"pong");
        let _ = client.Close();
        let _ = server.Close();
    }
}
