//! Inspect a borrowed prefix without modifying the bytes forwarded to the peer.

use aes::cipher::{BlockEncrypt, KeyInit};
use aes_gcm::{Aes128Gcm, Nonce, Tag, aead::AeadInPlace};
use hkdf::Hkdf;
use sha2::Sha256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SniffProtocol {
    Http,
    Tls,
    Quic,
    BitTorrent,
    FakeDns,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SniffResult {
    pub Protocol: SniffProtocol,
    pub Domain: Option<String>,
}

const BITTORRENT: SniffResult = SniffResult {
    Protocol: SniffProtocol::BitTorrent,
    Domain: None,
};

pub fn SniffBittorrent(data: &[u8]) -> Option<SniffResult> {
    data.starts_with(b"\x13BitTorrent protocol")
        .then_some(BITTORRENT)
}

pub fn SniffTLS(data: &[u8]) -> Option<SniffResult> {
    if data.first() != Some(&0x16) {
        return None;
    }
    let mut record = data.get(1..)?;
    tls_version(&mut record)?;
    let handshake = vector16(&mut record)?;
    if handshake.len() > 16384 {
        return None;
    }
    Some(SniffResult {
        Protocol: SniffProtocol::Tls,
        Domain: Some(client_hello(handshake)?.into()),
    })
}

pub fn SniffHTTP(data: &[u8]) -> Option<SniffResult> {
    Some(SniffResult {
        Protocol: SniffProtocol::Http,
        Domain: Some(http_host(data)?),
    })
}

pub fn sniff_tcp(data: &[u8]) -> Option<SniffResult> {
    if data.starts_with(b"\x13BitTorrent protocol") {
        return Some(BITTORRENT);
    }
    if data.first() == Some(&0x16) {
        return SniffTLS(data);
    }
    SniffHTTP(data)
}

fn http_host(data: &[u8]) -> Option<String> {
    let mut lines = data.split(|&b| b == b'\n');
    let method = lines.next()?.split(|&b| b == b' ').next()?;
    if !["get", "post", "head", "put", "delete", "options", "connect"]
        .iter()
        .any(|m| method.eq_ignore_ascii_case(m.as_bytes()))
    {
        return None;
    }
    let mut found = None;
    for line in lines {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            break;
        }
        let Some((name, value)) = line.split_at_checked(5) else {
            continue;
        };
        if !name.eq_ignore_ascii_case(b"Host:") {
            continue;
        }
        let value = std::str::from_utf8(value.trim_ascii()).ok()?;
        let (host, port) = if let Some(bracketed) = value.strip_prefix('[') {
            let (literal, rest) = bracketed.split_once(']')?;
            literal.parse::<std::net::Ipv6Addr>().ok()?;
            (
                &value[..literal.len() + 2],
                if rest.is_empty() {
                    ""
                } else {
                    rest.strip_prefix(':')?
                },
            )
        } else {
            value.split_once(':').unwrap_or((value, ""))
        };
        if !port.is_empty() {
            port.parse::<u16>().ok()?;
        }
        if host.is_empty() || host.bytes().any(|b| b <= b' ' || b == 0x7f) {
            return None;
        }
        found = Some(host);
    }
    found.map(str::to_ascii_lowercase)
}

fn take<'a>(data: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    data.split_off(..n)
}

fn byte(data: &mut &[u8]) -> Option<u8> {
    data.split_off_first().copied()
}

fn word(data: &mut &[u8]) -> Option<u16> {
    Some(u16::from_be_bytes(take(data, 2)?.try_into().ok()?))
}

fn vector8<'a>(data: &mut &'a [u8]) -> Option<&'a [u8]> {
    let len = usize::from(byte(data)?);
    take(data, len)
}

fn vector16<'a>(data: &mut &'a [u8]) -> Option<&'a [u8]> {
    let len = usize::from(word(data)?);
    take(data, len)
}

fn tls_version(data: &mut &[u8]) -> Option<()> {
    (0x0301..=0x0304).contains(&word(data)?).then_some(())
}

// QUIC CRYPTO contains TLS handshake messages without the record envelope.
fn client_hello(mut input: &[u8]) -> Option<&str> {
    if byte(&mut input)? != 1 {
        return None;
    }
    let len = (usize::from(byte(&mut input)?) << 16) | usize::from(word(&mut input)?);
    let mut body = take(&mut input, len)?;
    tls_version(&mut body)?;
    take(&mut body, 32)?; // random
    if vector8(&mut body)?.len() > 32 || !vector16(&mut body)?.len().is_multiple_of(2) {
        return None;
    }
    vector8(&mut body)?; // compression methods
    let mut extensions = vector16(&mut body)?;
    if !body.is_empty() {
        return None;
    }
    while !extensions.is_empty() {
        let ty = word(&mut extensions)?;
        let mut ext = vector16(&mut extensions)?;
        if ty != 0 {
            continue;
        }
        let mut names = vector16(&mut ext)?;
        if !ext.is_empty() {
            return None;
        }
        while !names.is_empty() {
            let kind = byte(&mut names)?;
            let name = vector16(&mut names)?;
            if kind != 0 {
                continue;
            }
            if name.is_empty() || name.ends_with(b".") || name.iter().any(|&b| b <= b' ') {
                return None;
            }
            return std::str::from_utf8(name).ok();
        }
    }
    None
}

/// Recognize a BEP 29 µTP SYN, including the entire extension chain. Checking
/// just the first byte would misclassify DNS packets with matching transaction IDs.
pub fn SniffUTP(mut data: &[u8]) -> Option<SniffResult> {
    let header = take(&mut data, 20)?;
    if header[0] != 0x41 || header[8..12] != [0; 4] {
        return None;
    }
    let mut ext = header[1];
    while ext != 0 {
        let next = byte(&mut data)?;
        let payload = vector8(&mut data)?;
        match ext {
            1 if !payload.is_empty() && payload.len().is_multiple_of(4) => {}
            2 if payload.len() == 8 => {}
            _ => return None,
        }
        ext = next;
    }
    data.is_empty().then_some(BITTORRENT)
}

pub fn sniff_udp(data: &[u8]) -> Option<SniffResult> {
    SniffUTP(data).or_else(|| SniffQUIC(data))
}

// Xray bounds all QUIC Initial variable-length fields, including ACK counts.
fn varint(data: &mut &[u8]) -> Option<usize> {
    let first = byte(data)?;
    let tail = take(data, (1 << (first >> 6)) - 1)?;
    let value = tail
        .iter()
        .fold(u64::from(first & 0x3f), |n, &b| (n << 8) | u64::from(b));
    u16::try_from(value).ok().map(usize::from)
}

struct Version {
    initial: u8,
    salt: [u8; 20],
    label: &'static [u8],
}

impl Version {
    fn parse(version: u32) -> Option<Self> {
        match version {
            0xff00001d => Some(Self {
                initial: 0,
                salt: *b"\xaf\xbf\xec\x28\x99\x93\xd2\x4c\x9e\x97\x86\xf1\x9c\x61\x11\xe0\x43\x90\xa8\x99",
                label: b"quic",
            }),
            1 => Some(Self {
                initial: 0,
                salt: *b"\x38\x76\x2c\xf7\xf5\x59\x34\xb3\x4d\x17\x9a\xe6\xa4\xc8\x0c\xad\xcc\xbb\x7f\x0a",
                label: b"quic",
            }),
            0x6b3343cf => Some(Self {
                initial: 1,
                salt: *b"\x0d\xed\xe3\xde\xf7\x00\xa6\xdb\x81\x93\x81\xbe\x6e\x26\x9d\xcb\xf9\xbd\x2e\xd9",
                label: b"quicv2",
            }),
            _ => None,
        }
    }
}

fn expand<const N: usize>(hkdf: &Hkdf<Sha256>, prefix: &[u8], label: &[u8]) -> [u8; N] {
    let mut out = [0; N];
    let header = [0, N as u8, (6 + prefix.len() + label.len()) as u8];
    hkdf.expand_multi_info(&[&header, b"tls13 ", prefix, label, &[0]], &mut out)
        .expect("QUIC Initial keys fit HKDF-SHA256");
    out
}

struct InitialKeys {
    hp: aes::Aes128,
    cipher: Aes128Gcm,
    iv: [u8; 12],
}

impl InitialKeys {
    fn new(version: &Version, dcid: &[u8]) -> Self {
        let initial = Hkdf::<Sha256>::new(Some(&version.salt), dcid);
        let secret = expand::<32>(&initial, b"", b"client in");
        let client = Hkdf::<Sha256>::from_prk(&secret).expect("32-byte SHA256 PRK");
        let hp = expand::<16>(&client, version.label, b" hp");
        let key = expand::<16>(&client, version.label, b" key");
        Self {
            hp: aes::Aes128::new(&hp.into()),
            cipher: Aes128Gcm::new(&key.into()),
            iv: expand(&client, version.label, b" iv"),
        }
    }

    fn open<'a>(&self, packet: &'a mut [u8], pn_start: usize) -> Option<&'a [u8]> {
        // RFC 9001 §5.4.2: sample starts four bytes after the PN offset,
        // independently of the actual encoded packet number length.
        let mut mask = aes::Block::clone_from_slice(packet.get(pn_start + 4..pn_start + 20)?);
        self.hp.encrypt_block(&mut mask);
        packet[0] ^= mask[0] & 0x0f;
        let pn_len = usize::from(packet[0] & 3) + 1;
        let (aad, ciphertext) = packet.split_at_mut(pn_start + pn_len);
        let mut nonce = self.iv;
        for (i, b) in aad[pn_start..].iter_mut().enumerate() {
            *b ^= mask[i + 1];
            nonce[12 - pn_len + i] ^= *b;
        }
        let (payload, tag) = ciphertext.split_at_mut(ciphertext.len() - 16);
        self.cipher
            .decrypt_in_place_detached(
                Nonce::from_slice(&nonce),
                aad,
                payload,
                Tag::from_slice(tag),
            )
            .ok()?;
        Some(payload)
    }
}

#[derive(Default)]
struct CryptoStream {
    bytes: Vec<u8>,
    received: Vec<bool>,
    contiguous: usize,
}

impl CryptoStream {
    fn push(&mut self, offset: usize, fragment: &[u8]) -> Option<()> {
        let end = offset + fragment.len();
        if end > 32767 {
            return None;
        }
        if end > self.bytes.len() {
            self.bytes.resize(end, 0);
            self.received.resize(end, false);
        }
        self.bytes[offset..end].copy_from_slice(fragment);
        self.received[offset..end].fill(true);
        while self.received.get(self.contiguous) == Some(&true) {
            self.contiguous += 1;
        }
        Some(())
    }

    fn frames(&mut self, mut data: &[u8]) -> Option<()> {
        while !data.is_empty() {
            match byte(&mut data)? {
                0 | 1 => {} // padding, ping
                ty @ (2 | 3) => {
                    varint(&mut data)?; // largest acknowledged
                    varint(&mut data)?; // delay
                    let ranges = varint(&mut data)?;
                    varint(&mut data)?; // first ACK range
                    for _ in 0..ranges {
                        varint(&mut data)?;
                        varint(&mut data)?;
                    }
                    if ty == 3 {
                        for _ in 0..3 {
                            varint(&mut data)?;
                        } // ECN counts
                    }
                }
                6 => {
                    let offset = varint(&mut data)?;
                    let len = varint(&mut data)?;
                    self.push(offset, take(&mut data, len)?)?;
                }
                0x1c => {
                    varint(&mut data)?; // transport error
                    varint(&mut data)?; // offending frame type
                    let len = varint(&mut data)?;
                    take(&mut data, len)?;
                }
                _ => return None,
            }
        }
        Some(())
    }
}

/// Sniff QUIC v1, v2 or draft-29. Multiple Initial packets may arrive out of
/// order or be separated by zero padding from a cached datagram reader.
pub fn SniffQUIC(mut data: &[u8]) -> Option<SniffResult> {
    let mut stream = CryptoStream::default();
    let mut session = None;
    let mut packet = Vec::new();
    while !data.is_empty() {
        let start = data;
        let flags = byte(&mut data)?;
        if flags & 0xc0 != 0xc0 {
            return None;
        }
        let number = u32::from_be_bytes(take(&mut data, 4)?.try_into().ok()?);
        let version = Version::parse(number)?;
        let dcid = vector8(&mut data)?;
        vector8(&mut data)?; // source connection ID
        let initial = (flags >> 4) & 3 == version.initial;
        if initial {
            let token_len = varint(&mut data)?;
            take(&mut data, token_len)?;
        }
        let len = varint(&mut data)?;
        if len < 4 {
            return None;
        }
        let pn_start = start.len() - data.len();
        take(&mut data, len)?;
        while data.first() == Some(&0) {
            data = &data[1..];
        }
        if !initial {
            continue;
        }
        let (ver, id, keys) =
            session.get_or_insert_with(|| (number, dcid, InitialKeys::new(&version, dcid)));
        if *ver != number || *id != dcid {
            return None;
        }
        packet.clear();
        packet.extend_from_slice(&start[..pn_start + len]);
        stream.frames(keys.open(&mut packet, pn_start)?)?;
        if let Some(name) = client_hello(&stream.bytes[..stream.contiguous]) {
            return Some(SniffResult {
                Protocol: SniffProtocol::Quic,
                Domain: Some(name.into()),
            });
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::BufMut;

    #[test]
    fn http_headers() {
        for (request, expected) in [
            (
                "GET /tutorials/ HTTP/1.1\nHost: net.tutsplus.com\nAccept: */*",
                Some("net.tutsplus.com"),
            ),
            ("POST /foo.php HTTP/1.1\nHost: localhost", Some("localhost")),
            ("X /foo.php HTTP/1.1\nHost: localhost", None),
            (
                "GET /foo.php HTTP/1.1\nContent-Length: 15\n\nHost: localhost",
                None,
            ),
            (
                "GET /foo.php HTTP/1.1\r\nUser-Agent: curl/8.0\r\nContent-Length: 15\r\n\r\nHost: localhost",
                None,
            ),
            (
                "POST /foo.php HTTP/1.1\r\nHost: example.com\r\nContent-Length: 15\r\n\r\nHost: localhost",
                Some("example.com"),
            ),
            ("GET /tutorials/ HTTP/1.1", None),
            (
                "CONNECT anywhere:443 HTTP/1.1\r\nhOsT: \tEXAMPLE.org:443 \r\n\r\n",
                Some("example.org"),
            ),
            ("GET / HTTP/1.1\r\nHost: [::1]:8080\r\n", Some("[::1]")),
            ("GET / HTTP/1.1\r\nHost: example.com:bad\r\n", None),
        ] {
            assert_eq!(
                sniff_tcp(request.as_bytes()),
                expected.map(|domain| SniffResult {
                    Protocol: SniffProtocol::Http,
                    Domain: Some(domain.into())
                })
            );
        }
    }

    fn hello(name: &[u8], session: usize) -> Vec<u8> {
        let n = name.len() as u16;
        let mut data = vec![1, 0, 0, 0, 3, 3];
        data.extend_from_slice(&[42; 32]);
        data.push(session as u8);
        data.resize(data.len() + session, 33);
        data.extend_from_slice(b"\0\x02\x13\x01\x01\0");
        data.put_u16(n + 13);
        data.extend_from_slice(b"\xba\xba\0\0\0\0"); // GREASE, then server_name
        data.put_u16(n + 5);
        data.put_u16(n + 3);
        data.push(0);
        data.put_u16(n);
        data.extend_from_slice(name);
        let len = (data.len() - 4) as u16;
        data[2..4].copy_from_slice(&len.to_be_bytes());
        data
    }

    #[test]
    fn tls_headers() {
        for (domain, session) in [
            ("c.s-microsoft.com", 0),
            ("www07.clicktale.net", 32),
            ("dogfish", 32),
            ("10.42.0.243", 0),
        ] {
            let client = hello(domain.as_bytes(), session);
            let mut record = vec![0x16, 3, 1];
            record.put_u16(client.len() as u16);
            record.extend_from_slice(&client);
            for end in 0..record.len() {
                assert_eq!(sniff_tcp(&record[..end]), None);
            }
            record.extend_from_slice(b"following record");
            assert_eq!(
                sniff_tcp(&record),
                Some(SniffResult {
                    Protocol: SniffProtocol::Tls,
                    Domain: Some(domain.into())
                })
            );
        }
        for invalid in [b"".as_slice(), b"example.org.", b"ex\0ample", b"ex ample"] {
            assert_eq!(client_hello(&hello(invalid, 0)), None);
        }
        assert_eq!(client_hello(&hello(b"example.org", 33)), None);
    }

    #[test]
    fn bittorrent_handshake_and_utp_syn() {
        assert_eq!(sniff_tcp(b"\x13BitTorrent protocol\0\0"), Some(BITTORRENT));
        assert_eq!(sniff_tcp(b"\x13BitTorrent protoco"), None);
        let mut packet = vec![0; 20];
        packet[0] = 0x41;
        for (extension, payload, accepted) in [
            (0, b"".as_slice(), true),
            (1, b"\x00\x04\xff\0\xff\0", true),
            (2, b"\x00\x08abcdefgh", true),
            (2, b"\x01\x08abcdefgh\x00\x04abcd", true),
            (2, b"\x00\x04abcd", false),
            (0, b"x", false),
            (2, b"", false),
            (3, b"\x00\x04abcd", false),
            (1, b"\x00\x08\xff", false),
            (1, b"\x00\x03xyz", false),
        ] {
            packet[1] = extension;
            packet.truncate(20);
            packet.extend_from_slice(payload);
            assert_eq!(sniff_udp(&packet), accepted.then_some(BITTORRENT));
        }
        packet.truncate(20);
        packet[1] = 0;
        packet[10] = 1;
        assert_eq!(sniff_udp(&packet), None);
        packet[10] = 0;
        for ty in [0x01, 0x21, 0x11, 0x42, 0x51] {
            packet[0] = ty;
            assert_eq!(sniff_udp(&packet), None);
        }
        assert_eq!(sniff_udp(&[0x41; 19]), None);
        assert_eq!(
            sniff_udp(b"\x41\0\x01\0\0\x01\0\0\0\0\0\0\x01a\x02co\0\0\x01\0\x01"),
            None
        );
    }

    #[test]
    fn quic_upstream_v1_capture() {
        // common/protocol/quic/sniff_test.go: TestSniffQUIC.
        let mut wire = hex::decode(concat!(
            "cd0000000108f1fb7bcc78aa5e7203a8f86400421531fe825b19541876db6c55c38890cd73149d267a084afee6087304",
            "095417a3033df6a81bbb71d8512e7a3e16df1e277cae5df3182cb214b8fe982ba3fdffbaa9ffec474547d55945f0fdd",
            "beadfb0b5243890b2fa3da45169e2bd34ec04b2e29382f48d612b28432a559757504d158e9e505407a77dd34f4b60b8d",
            "3b555ee85aacd6648686802f4de25e7216b19e54c5f78e8a5963380c742d861306db4c16e4f7fc94957aa50b9578a0b6",
            "1f1e406b2ad5f0cd3cd271c4d99476409797b0c3cb3efec256118912d4b7e4fd79d9cb9016b6e5eaa4f5e57b637b2177",
            "55daf8968a4092bed0ed5413f5d04904b3a61e4064f9211b2629e5b52a89c7b19f37a713e41e27743ea6dfa736dfa1bb",
            "0a4b2bc8c8dc632c6ce963493a20c550e6fdb2475213665e9a85cfc394da9cec0cf41f0c8abed3fc83be5245b2b5aa5e",
            "825d29349f721d30774ef5bf965b540f3d8d98febe20956b1fc8fa047e10e7d2f921c9c6622389e02322e80621a1cf52",
            "64e245b7276966eb02932584e3f7038bd36aa908766ad3fb98344025dec18670d6db43a1c5daac00937fce7b7c7d61ff",
            "4e6efd01a2bdee0ee183108b926393df4f3d74bbcbb015f240e7e346b7d01c41111a401225ce3b095ab4623a5836169b",
            "f9599eeca79d1d2e9b2202b5960a09211e978058d6fc0484eff3e91ce4649a5e3ba15b906d334cf66e28d9ff575406e1",
            "ae1ac2febafd72870b6f5d58fc5fb949cb1f40feb7c1d9ce5e71b"
        )).unwrap();
        assert_eq!(
            SniffQUIC(&wire),
            Some(SniffResult {
                Protocol: SniffProtocol::Quic,
                Domain: Some("www.google.com".into())
            })
        );
        *wire.last_mut().unwrap() ^= 1;
        assert_eq!(SniffQUIC(&wire), None);
        for fake in [
            "cb00000001081c8c6d5aeb53d54400000090709b8600000000000000000000000000000000",
            "cb00000001081c8c6d5aeb53d54400000090709b86",
        ] {
            assert_eq!(SniffQUIC(&hex::decode(fake).unwrap()), None);
        }
    }

    fn initial_v2(pn: u8, offset: usize, fragment: &[u8]) -> Vec<u8> {
        // RFC 9369 Appendix A.1: independent client Initial keys and DCID.
        let key = hex::decode("8b1a0bc121284290a29e0971b5cd045d").unwrap();
        let hp = hex::decode("45b95e15235d6f45a6b19cbcb0294ba9").unwrap();
        let mut nonce = hex::decode("91f73e2351d8fa91660e909f").unwrap();
        nonce[11] ^= pn;
        let mut aad = hex::decode("d36b3343cf088394c8f03e5157080000").unwrap();
        let mut frames = vec![0, 1, 3, 1, 0, 1, 0, 0, 0, 0, 0, 0, 6];
        frames.put_u16(0x4000 | offset as u16);
        frames.put_u16(0x4000 | fragment.len() as u16);
        frames.extend_from_slice(fragment);
        frames.extend_from_slice(&[0x1c, 0, 0, 0, 0]);
        aad.put_u16(0x4000 | (frames.len() + 4 + 16) as u16);
        aad.put_u32(pn.into());
        Aes128Gcm::new_from_slice(&key)
            .unwrap()
            .encrypt_in_place(Nonce::from_slice(&nonce), &aad, &mut frames)
            .unwrap();
        let mut mask = aes::Block::clone_from_slice(&frames[..16]);
        aes::Aes128::new_from_slice(&hp)
            .unwrap()
            .encrypt_block(&mut mask);
        aad[0] ^= mask[0] & 15;
        for i in 0..4 {
            aad[18 + i] ^= mask[1 + i];
        }
        aad.extend_from_slice(&frames);
        aad
    }

    #[test]
    fn quic_v2_fragmented_sni_and_trailing_padding() {
        let data = hello(b"test.example.com", 0);
        let split = data.len() - 6;
        let first = initial_v2(1, 0, &data[..split]);
        let last = initial_v2(2, split, &data[split..]);
        for (a, b) in [(&first, &last), (&last, &first)] {
            let mut wire = a.clone();
            wire.extend_from_slice(&[0; 32]);
            assert_eq!(SniffQUIC(&wire), None);
            wire.extend_from_slice(b);
            assert_eq!(
                SniffQUIC(&wire),
                Some(SniffResult {
                    Protocol: SniffProtocol::Quic,
                    Domain: Some("test.example.com".into())
                })
            );
        }
    }

    #[test]
    fn malformed_crypto_frames_do_not_grow_the_stream() {
        for bad in [
            &b"\x06\x80\x00\x80\x00\x01A"[..],
            b"\x06\x00\x80\x01\x00\x00",
            b"\x06\x00\x02A",
            b"\x03\x01",
            b"\x1c\x01",
            b"\x1d",
        ] {
            let mut stream = CryptoStream::default();
            assert!(stream.frames(bad).is_none());
            assert!(stream.bytes.is_empty());
        }
    }
}
