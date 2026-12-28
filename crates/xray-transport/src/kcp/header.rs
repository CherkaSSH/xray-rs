use bytes::BufMut;
use std::sync::atomic::{AtomicU32, Ordering};
use xray_common::{Result, XrayError};

pub(super) enum Header {
    Dns(Vec<u8>),
    Dtls(AtomicU32),
    Srtp(AtomicU32),
    Utp,
    Wechat(AtomicU32),
    Wireguard,
}

impl Header {
    pub fn new(kind: &str, domain: &str) -> Result<Self> {
        Ok(match kind.to_ascii_lowercase().as_str() {
            "dns" => Self::Dns(dns_query(if domain.is_empty() {
                "www.baidu.com"
            } else {
                domain
            })?),
            "dtls" => Self::Dtls(AtomicU32::new(0)),
            "srtp" => Self::Srtp(AtomicU32::new(0)),
            "utp" => Self::Utp,
            "wechat" | "wechat-video" => Self::Wechat(AtomicU32::new(0)),
            "wireguard" => Self::Wireguard,
            _ => return Err(XrayError::Config(format!("invalid mKCP header {kind}"))),
        })
    }

    pub fn size(&self) -> usize {
        match self {
            Self::Dns(query) => query.len(),
            Self::Dtls(_) | Self::Wechat(_) => 13,
            Self::Srtp(_) | Self::Utp | Self::Wireguard => 4,
        }
    }

    pub fn write(&self, mut out: &mut [u8]) {
        match self {
            Self::Dns(query) => {
                out.put_u16(rand::random());
                out.copy_from_slice(&query[2..]);
            }
            Self::Dtls(seq) => {
                let n = seq.fetch_add(1, Ordering::Relaxed);
                out.put_slice(&[23, 254, 253, 0, 0, 0, 0]);
                out.put_u32(n);
                // The legacy header increments its synthetic length by 17,
                // subtracting 50 whenever the result exceeds 100.
                let length = 17 * u64::from(n);
                out.put_u16(if length <= 100 {
                    length
                } else {
                    51 + (length - 51) % 50
                } as u16);
            }
            Self::Srtp(seq) => {
                out.put_u16(0);
                out.put_u16(seq.fetch_add(1, Ordering::Relaxed).wrapping_add(1) as u16);
            }
            Self::Utp => out.put_u32(0),
            Self::Wechat(seq) => {
                out.put_u16(0xa108);
                out.put_u32(seq.fetch_add(1, Ordering::Relaxed).wrapping_add(1));
                out.put_slice(&[0x00, 0x10, 0x11, 0x18, 0x30, 0x22, 0x30]);
            }
            Self::Wireguard => out.put_u32_le(4),
        }
    }
}

fn dns_query(domain: &str) -> Result<Vec<u8>> {
    let mut query = vec![0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    let mut label = query.len();
    query.push(0);
    let mut name = domain.bytes();
    while let Some(c) = name.next() {
        match c {
            b'.' => {
                label = query.len();
                query.push(0);
            }
            _ => {
                let c = if c == b'\\' {
                    name.next()
                        .ok_or_else(|| XrayError::Config("incomplete mKCP DNS escape".into()))?
                } else {
                    c
                };
                if query[label] == 63 {
                    return Err(XrayError::Config("mKCP DNS label exceeds 63 bytes".into()));
                }
                query[label] += 1;
                query.push(c);
            }
        }
        if query.len() - 12 >= 256 {
            return Err(XrayError::Config("mKCP DNS name too long".into()));
        }
    }
    query.extend_from_slice(&[0, 0, 1, 0, 1]);
    Ok(query)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_headers() {
        for (kind, expected) in [
            ("utp", &[0, 0, 0, 0][..]),
            ("srtp", &[0, 0, 0, 1]),
            ("wireguard", &[4, 0, 0, 0]),
            (
                "wechat-video",
                &[161, 8, 0, 0, 0, 1, 0, 16, 17, 24, 48, 34, 48],
            ),
            ("dtls", &[23, 254, 253, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
        ] {
            let header = Header::new(kind, "").unwrap();
            let mut out = vec![0xff; header.size()];
            header.write(&mut out);
            assert_eq!(out, expected);
        }
        let dtls = Header::new("dtls", "").unwrap();
        let mut out = [0; 13];
        for length in [0, 17, 34, 51, 68, 85, 52, 69] {
            dtls.write(&mut out);
            assert_eq!(out[12], length);
        }
        assert_eq!(
            &dns_query(r"a\.b.test").unwrap()[12..],
            b"\x03a.b\x04test\0\0\x01\0\x01"
        );
        assert!(dns_query(&"a".repeat(64)).is_err());
    }
}
