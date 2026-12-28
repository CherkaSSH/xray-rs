#![allow(non_snake_case, non_camel_case_types, non_upper_case_globals)]
//! CONNECT-IP (RFC 9484) implementation ported from
//! `transport/internet/masque/connectip`.

pub mod address;
pub mod capsule;
pub mod checksum;
pub mod conn;
pub mod icmp;
pub mod iprange;
pub mod request;

pub use address::AddressRequest;
pub use capsule::{
    AddressAssignCapsule, AddressRequestCapsule, AddressRequestID, AssignedAddress, IPRoute,
    RouteAdvertisementCapsule, append_varint, parse_varint, parseAddressAssignCapsule,
    parseAddressRequestCapsule, parseRouteAdvertisementCapsule, varint_len,
};
pub use checksum::calculateIPv4Checksum;
pub use conn::{
    CloseError, Conn, DatagramError, DatagramIo, TunnelRead, TunnelWrite, strip_context_id,
};
pub use icmp::{ERR_MTU_TOO_SMALL, composeICMPTooLargePacket};
pub use iprange::rangeToPrefixes;
pub use request::{
    NewRequest, ParseProxyRequest, ProxyRequest, ProxyRequestParseError, SettingDatagramDraft00,
    capsuleProtocolHeader, capsuleProtocolHeaderValue, requestProtocol,
};

#[cfg(test)]
mod tests {
    use super::*;
    use ipnet::IpNet;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    fn prefix(s: &str) -> IpNet {
        s.parse().unwrap()
    }

    #[test]
    fn varint_roundtrip() {
        for value in [
            0u64,
            1,
            63,
            64,
            16383,
            16384,
            (1 << 30) - 1,
            1 << 30,
            (1 << 62) - 1,
        ] {
            let mut buf = Vec::new();
            append_varint(&mut buf, value);
            assert_eq!(buf.len(), varint_len(value));
            assert_eq!(parse_varint(&buf), Some((value, buf.len())));
        }
    }

    #[test]
    fn address_assign_capsule_roundtrip() {
        let capsule = AddressAssignCapsule {
            AssignedAddresses: vec![
                AssignedAddress {
                    RequestID: 1337,
                    IPPrefix: prefix("1.2.3.0/24"),
                },
                AssignedAddress {
                    RequestID: 1338,
                    IPPrefix: prefix("2001:db8::1/128"),
                },
            ],
        };
        let data = capsule.encode();
        let (typ, len) = parse_varint(&data).unwrap();
        assert_eq!(typ, capsule::capsuleTypeAddressAssign);
        let (payload_len, n) = parse_varint(&data[len..]).unwrap();
        assert_eq!(payload_len as usize, data.len() - len - n);
        let parsed = parseAddressAssignCapsule(&data[len + n..]).unwrap();
        assert_eq!(parsed, capsule);
    }

    #[test]
    fn assigned_address_rejected() {
        for value in ["0.0.0.0/32", "::/128"] {
            assert!(
                AssignedAddress {
                    RequestID: 1,
                    IPPrefix: prefix(value),
                }
                .Rejected()
            );
        }
        for value in [
            "0.0.0.0/0",
            "0.0.0.0/31",
            "::/0",
            "::/127",
            "192.0.2.1/32",
            "2001:db8::1/128",
        ] {
            assert!(
                !AssignedAddress {
                    RequestID: 1,
                    IPPrefix: prefix(value),
                }
                .Rejected()
            );
        }
        assert!(
            !AssignedAddress {
                RequestID: 0,
                IPPrefix: prefix("0.0.0.0/0"),
            }
            .Rejected()
        );
    }

    #[test]
    fn address_request_capsule_roundtrip_and_validation() {
        let capsule = AddressRequestCapsule {
            RequestIDs: vec![1337, 1338],
            Prefixes: vec![prefix("1.2.3.0/24"), prefix("2001:db8::1/128")],
        };
        let data = capsule.encode();
        let (typ, len) = parse_varint(&data).unwrap();
        assert_eq!(typ, capsule::capsuleTypeAddressRequest);
        let (payload_len, n) = parse_varint(&data[len..]).unwrap();
        assert_eq!(payload_len as usize, data.len() - len - n);
        assert_eq!(
            parseAddressRequestCapsule(&data[len + n..]).unwrap(),
            capsule
        );

        let empty = parseAddressRequestCapsule(&[]).unwrap_err().to_string();
        assert!(empty.contains("contains no addresses"), "{empty}");

        let zero = [0u8, 4, 192, 0, 2, 1, 32];
        let err = parseAddressRequestCapsule(&zero).unwrap_err().to_string();
        assert!(err.contains("zero request ID"), "{err}");

        let invalid_version = [1u8, 5, 1, 2, 3, 4, 32];
        let err = parseAddressRequestCapsule(&invalid_version)
            .unwrap_err()
            .to_string();
        assert!(err.contains("invalid IP version: 5"), "{err}");

        let invalid_prefix = [1u8, 4, 1, 2, 3, 4, 33];
        let err = parseAddressRequestCapsule(&invalid_prefix)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("prefix length 33 exceeds IP address length (32)"),
            "{err}"
        );

        let unmasked = [1u8, 4, 1, 2, 3, 4, 28];
        let err = parseAddressRequestCapsule(&unmasked)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("lower bits not covered by prefix length are not all zero"),
            "{err}"
        );
    }

    #[test]
    fn route_advertisement_roundtrip() {
        let capsule = RouteAdvertisementCapsule {
            IPAddressRanges: vec![
                IPRoute {
                    StartIP: "1.1.1.1".parse().unwrap(),
                    EndIP: "1.2.3.4".parse().unwrap(),
                    IPProtocol: 13,
                },
                IPRoute {
                    StartIP: "2001:db8::1".parse().unwrap(),
                    EndIP: "2001:db8::100".parse().unwrap(),
                    IPProtocol: 37,
                },
            ],
        };
        let data = capsule.encode();
        let (typ, len) = parse_varint(&data).unwrap();
        assert_eq!(typ, capsule::capsuleTypeRouteAdvertisement);
        let (_payload_len, n) = parse_varint(&data[len..]).unwrap();
        let parsed = parseRouteAdvertisementCapsule(&data[len + n..]).unwrap();
        assert_eq!(parsed, capsule);
    }

    #[test]
    fn ipv4_checksum_vectors() {
        let data = [
            0x45, 0x00, 0x00, 0x73, 0x00, 0x00, 0x40, 0x00, 0x40, 0x11, 0xb8, 0x61, 0xc0, 0xa8,
            0x00, 0x01, 0xc0, 0xa8, 0x00, 0xc7,
        ];
        assert_eq!(calculateIPv4Checksum(&data), 0xb861);

        let mut options = [
            0x46, 0x00, 0x00, 0x77, 0x00, 0x00, 0x40, 0x00, 0x40, 0x11, 0x00, 0x00, 0xc0, 0xa8,
            0x00, 0x01, 0xc0, 0xa8, 0x00, 0xc7, 0x94, 0x04, 0x00, 0x00,
        ];
        let sum = calculateIPv4Checksum(&options);
        options[10..12].copy_from_slice(&sum.to_be_bytes());
        assert_ne!(sum, calculateIPv4Checksum(&options[..20]));
    }

    #[test]
    fn ip_ranges_match_go_vectors() {
        let cases: [(&str, &str, &[&str]); 9] = [
            ("192.168.1.1", "192.168.1.1", &["192.168.1.1/32"]),
            ("192.168.1.0", "192.168.1.1", &["192.168.1.0/31"]),
            (
                "192.168.1.1",
                "192.168.1.2",
                &["192.168.1.1/32", "192.168.1.2/32"],
            ),
            ("192.168.1.0", "192.168.1.255", &["192.168.1.0/24"]),
            ("10.0.0.0", "10.1.0.255", &["10.0.0.0/16", "10.1.0.0/24"]),
            (
                "2001:db8:85a3::8a2e:370:7334",
                "2001:db8:85a3::8a2e:370:7334",
                &["2001:db8:85a3::8a2e:370:7334/128"],
            ),
            (
                "2001:db8::0",
                "2001:db8::ffff:ffff:ffff:ffff",
                &["2001:db8::/64"],
            ),
            (
                "2001:db8::1",
                "2001:db8::2",
                &["2001:db8::1/128", "2001:db8::2/128"],
            ),
            (
                "2001:db8:1234:5678::",
                "2001:db8:1234:5679::",
                &["2001:db8:1234:5678::/64", "2001:db8:1234:5679::/128"],
            ),
        ];
        for (start, end, want) in cases {
            let got: Vec<IpNet> = rangeToPrefixes(start.parse().unwrap(), end.parse().unwrap());
            let want: Vec<IpNet> = want.iter().map(|p| p.parse().unwrap()).collect();
            assert_eq!(got, want, "{start}-{end}");
        }
    }

    #[test]
    fn icmp_packet_too_big_ipv4_and_ipv6() {
        let src: IpAddr = "192.168.1.1".parse().unwrap();
        let dst: IpAddr = "8.8.8.8".parse().unwrap();
        let mut orig = vec![0u8; 20];
        orig[0] = 0x45;
        orig[2..4].copy_from_slice(&60u16.to_be_bytes());
        orig[8] = 64;
        orig[9] = 6;
        orig[12..16].copy_from_slice(&"192.168.1.1".parse::<Ipv4Addr>().unwrap().octets());
        orig[16..20].copy_from_slice(&"8.8.8.8".parse::<Ipv4Addr>().unwrap().octets());
        let packet = composeICMPTooLargePacket(&orig, 1200).unwrap();
        assert_eq!(packet[0] >> 4, 4);
        assert_eq!(packet[9], 1);
        assert_eq!(
            IpAddr::V4(Ipv4Addr::new(
                packet[12], packet[13], packet[14], packet[15]
            )),
            dst
        );
        assert_eq!(
            IpAddr::V4(Ipv4Addr::new(
                packet[16], packet[17], packet[18], packet[19]
            )),
            src
        );
        assert_eq!(packet[20], 3);
        assert_eq!(packet[21], 4);
        assert_eq!(u16::from_be_bytes([packet[26], packet[27]]), 1200);
        assert_eq!(&packet[28..], &orig);

        let src6: IpAddr = "2001:db8::1".parse().unwrap();
        let dst6: IpAddr = "1:2:3:4::5".parse().unwrap();
        let mut orig6 = vec![0x60, 0, 0, 0, 0, 0, 0, 0x2a];
        orig6.extend_from_slice(&"2001:db8::1".parse::<Ipv6Addr>().unwrap().octets());
        orig6.extend_from_slice(&"1:2:3:4::5".parse::<Ipv6Addr>().unwrap().octets());
        orig6.extend_from_slice(b"foobar");
        let packet6 = composeICMPTooLargePacket(&orig6, 1337).unwrap();
        assert_eq!(packet6[0] >> 4, 6);
        assert_eq!(packet6[6], 58);
        assert_eq!(
            IpAddr::V6(Ipv6Addr::from(
                <[u8; 16]>::try_from(&packet6[8..24]).unwrap()
            )),
            dst6
        );
        assert_eq!(
            IpAddr::V6(Ipv6Addr::from(
                <[u8; 16]>::try_from(&packet6[24..40]).unwrap()
            )),
            src6
        );
        assert_eq!(packet6[40], 2);
        assert_eq!(
            u32::from_be_bytes([packet6[44], packet6[45], packet6[46], packet6[47]]),
            1337
        );
        assert_eq!(&packet6[48..], &orig6);

        assert!(composeICMPTooLargePacket(&[], 1).is_err());
        assert!(
            composeICMPTooLargePacket(&orig, 67)
                .unwrap_err()
                .to_string()
                .contains(ERR_MTU_TOO_SMALL)
        );
        assert!(
            composeICMPTooLargePacket(&orig6, 1279)
                .unwrap_err()
                .to_string()
                .contains(ERR_MTU_TOO_SMALL)
        );
    }

    #[test]
    fn request_validation() {
        let mut headers = http::HeaderMap::new();
        headers.insert(
            capsuleProtocolHeader,
            http::HeaderValue::from_static(capsuleProtocolHeaderValue),
        );
        assert!(ParseProxyRequest(&http::Method::GET, Some("connect-ip"), &headers, 2).is_err());
        assert!(ParseProxyRequest(&http::Method::CONNECT, Some("offset"), &headers, 2).is_err());
        headers.remove(capsuleProtocolHeader);
        assert!(
            ParseProxyRequest(&http::Method::CONNECT, Some("connect-ip"), &headers, 2).is_err()
        );
        let request = NewRequest("https://example.com/.well-known/masque/ip/*/*/").unwrap();
        assert_eq!(request.method(), http::Method::CONNECT);
        assert_eq!(
            request.headers().get(capsuleProtocolHeader).unwrap(),
            capsuleProtocolHeaderValue
        );
        assert!(NewRequest("https://example.com/{target}").is_err());
    }
}
