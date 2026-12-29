//! RFC 1035 DNS packet QNAME/RR Base32 codec and UDP/DoH/DoT resolver transports.

use crate::quic_common::{build_rustls_client, resolve_socket_addr};
use hickory_proto::{
    op::{Message, MessageType, OpCode, Query, ResponseCode},
    rr::{
        Name, RData, Record, RecordType,
        rdata::{A, AAAA, CNAME, MX, NULL, TXT},
    },
    serialize::binary::{BinDecodable, BinEncodable},
};
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    str::FromStr,
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
};
use tokio_rustls::TlsConnector;
use xray_common::{Result, XrayError};
use xray_config::ProtocolTlsConfig;

const B32_ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

fn b32_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity((data.len() * 8).div_ceil(5));
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for &b in data {
        acc = (acc << 8) | (b as u32);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(B32_ALPHABET[((acc >> bits) & 0x1F) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(B32_ALPHABET[((acc << (5 - bits)) & 0x1F) as usize] as char);
    }
    out
}

fn b32_decode(s: &str) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity((s.len() * 5) / 8);
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for ch in s.bytes() {
        let v = match ch {
            b'a'..=b'z' => ch - b'a',
            b'A'..=b'Z' => ch - b'A',
            b'2'..=b'7' => (ch - b'2') + 26,
            b'=' | b'.' => continue,
            _ => return Err(XrayError::Protocol("dns tunnel invalid base32 char".into())),
        };
        acc = (acc << 5) | (v as u32);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xFF) as u8);
        }
    }
    Ok(out)
}

/// Encode binary payload into an RFC 1035 DNS query message under `domain`.
pub(super) fn build_dns_query(id: u16, payload: &[u8], domain: &str, rtype: RecordType) -> Result<Vec<u8>> {
    let encoded = b32_encode(payload);
    let mut qname = String::with_capacity(encoded.len() + domain.len() + 16);
    for chunk in encoded.as_bytes().chunks(60) {
        if !qname.is_empty() {
            qname.push('.');
        }
        qname.push_str(std::str::from_utf8(chunk).unwrap_or_default());
    }
    if !qname.is_empty() {
        qname.push('.');
    }
    qname.push_str(domain.trim_end_matches('.'));
    qname.push('.');

    let name = Name::from_str(&qname)
        .map_err(|e| XrayError::Protocol(format!("dns tunnel invalid qname: {e}")))?;
    let mut msg = Message::new();
    msg.set_id(id);
    msg.set_message_type(MessageType::Query);
    msg.set_op_code(OpCode::Query);
    msg.set_recursion_desired(true);
    msg.add_query(Query::query(name, rtype));
    msg.to_bytes()
        .map_err(|e| XrayError::Protocol(format!("dns query encode: {e}")))
}

/// Decode binary payload from an incoming DNS query's QNAME under any configured domain.
pub(super) fn parse_dns_query(raw: &[u8], domains: &[String]) -> Result<(Message, Name, RecordType, Vec<u8>)> {
    let msg = Message::from_bytes(raw)
        .map_err(|e| XrayError::Protocol(format!("dns query decode: {e}")))?;
    let q = msg
        .queries()
        .first()
        .ok_or_else(|| XrayError::Protocol("dns query missing question".into()))?;
    let qname = q.name().clone();
    let qtype = q.query_type();
    let qstr = qname.to_ascii().trim_end_matches('.').to_ascii_lowercase();
    for dom in domains {
        let suffix = format!(".{dom}");
        if let Some(prefix) = qstr.strip_suffix(&suffix) {
            let clean: String = prefix.chars().filter(|&c| c != '.').collect();
            let payload = b32_decode(&clean)?;
            return Ok((msg, qname, qtype, payload));
        }
    }
    Err(XrayError::Protocol("dns query outside tunnel domain".into()))
}

/// Pack response binary payload into an RFC 1035 DNS response matching `qtype`.
pub(super) fn build_dns_response(
    req: &Message,
    qname: Name,
    qtype: RecordType,
    payload: &[u8],
) -> Result<Vec<u8>> {
    let mut resp = Message::new();
    resp.set_id(req.id());
    resp.set_message_type(MessageType::Response);
    resp.set_op_code(OpCode::Query);
    resp.set_authoritative(true);
    resp.set_recursion_desired(req.recursion_desired());
    resp.set_recursion_available(true);
    resp.set_response_code(ResponseCode::NoError);
    for q in req.queries() {
        resp.add_query(q.clone());
    }

    match qtype {
        RecordType::NULL => {
            let rec = Record::from_rdata(qname, 60, RData::NULL(NULL::with(payload.to_vec())));
            resp.add_answer(rec);
        }
        RecordType::CNAME => {
            let enc = b32_encode(payload);
            let mut cname_str = String::new();
            for chunk in enc.as_bytes().chunks(60) {
                if !cname_str.is_empty() {
                    cname_str.push('.');
                }
                cname_str.push_str(std::str::from_utf8(chunk).unwrap_or_default());
            }
            if cname_str.is_empty() {
                cname_str.push('a');
            }
            cname_str.push_str(".r.local.");
            let target = Name::from_str(&cname_str)
                .map_err(|e| XrayError::Protocol(format!("dns cname encode: {e}")))?;
            resp.add_answer(Record::from_rdata(qname, 60, RData::CNAME(CNAME(target))));
        }
        RecordType::AAAA => {
            // Length-prefixed payload split across 16-byte AAAA records.
            let mut framed = Vec::with_capacity(2 + payload.len());
            framed.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            framed.extend_from_slice(payload);
            for chunk in framed.chunks(16) {
                let mut bytes = [0u8; 16];
                bytes[..chunk.len()].copy_from_slice(chunk);
                resp.add_answer(Record::from_rdata(
                    qname.clone(),
                    60,
                    RData::AAAA(AAAA::from(Ipv6Addr::from(bytes))),
                ));
            }
        }
        RecordType::A => {
            let mut framed = Vec::with_capacity(2 + payload.len());
            framed.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            framed.extend_from_slice(payload);
            for chunk in framed.chunks(4) {
                let mut bytes = [0u8; 4];
                bytes[..chunk.len()].copy_from_slice(chunk);
                resp.add_answer(Record::from_rdata(
                    qname.clone(),
                    60,
                    RData::A(A::from(Ipv4Addr::from(bytes))),
                ));
            }
        }
        RecordType::MX => {
            let enc = b32_encode(payload);
            let mut exch = String::new();
            for chunk in enc.as_bytes().chunks(60) {
                if !exch.is_empty() {
                    exch.push('.');
                }
                exch.push_str(std::str::from_utf8(chunk).unwrap_or_default());
            }
            if exch.is_empty() {
                exch.push('a');
            }
            exch.push_str(".r.local.");
            let target = Name::from_str(&exch)
                .map_err(|e| XrayError::Protocol(format!("dns mx encode: {e}")))?;
            resp.add_answer(Record::from_rdata(qname, 60, RData::MX(MX::new(10, target))));
        }
        _ => {
            // TXT record: split raw bytes into <=250-byte character-strings inside one TXT RR.
            let chunks: Vec<String> = if payload.is_empty() {
                vec![String::new()]
            } else {
                // Base32 inside TXT keeps every TXT string strictly printable ASCII.
                let enc = b32_encode(payload);
                enc.as_bytes()
                    .chunks(250)
                    .map(|c| std::str::from_utf8(c).unwrap_or_default().to_owned())
                    .collect()
            };
            resp.add_answer(Record::from_rdata(qname, 60, RData::TXT(TXT::new(chunks))));
        }
    }

    resp.to_bytes()
        .map_err(|e| XrayError::Protocol(format!("dns response encode: {e}")))
}

/// Extract response binary payload from an RFC 1035 DNS response.
pub(super) fn parse_dns_response(raw: &[u8]) -> Result<Vec<u8>> {
    let msg = Message::from_bytes(raw)
        .map_err(|e| XrayError::Protocol(format!("dns response decode: {e}")))?;
    if msg.response_code() != ResponseCode::NoError {
        return Err(XrayError::Protocol(format!(
            "dns tunnel error rcode {:?}",
            msg.response_code()
        )));
    }
    let answers = msg.answers();
    if answers.is_empty() {
        return Ok(Vec::new());
    }
    match answers[0].data() {
        Some(RData::TXT(txt)) => {
            let mut joined = String::new();
            for part in txt.iter() {
                joined.push_str(&String::from_utf8_lossy(part));
            }
            b32_decode(&joined)
        }
        Some(RData::NULL(null)) => Ok(null.anything().to_vec()),
        Some(RData::CNAME(cname)) => {
            let s = cname.0.to_ascii();
            let prefix = s.strip_suffix(".r.local.").unwrap_or(s.trim_end_matches('.'));
            let clean: String = prefix.chars().filter(|&c| c != '.').collect();
            b32_decode(&clean)
        }
        Some(RData::MX(mx)) => {
            let s = mx.exchange().to_ascii();
            let prefix = s.strip_suffix(".r.local.").unwrap_or(s.trim_end_matches('.'));
            let clean: String = prefix.chars().filter(|&c| c != '.').collect();
            b32_decode(&clean)
        }
        Some(RData::AAAA(_)) => {
            let mut raw_bytes = Vec::new();
            for rec in answers {
                if let Some(RData::AAAA(aaaa)) = rec.data() {
                    raw_bytes.extend_from_slice(&aaaa.0.octets());
                }
            }
            if raw_bytes.len() < 2 {
                return Ok(Vec::new());
            }
            let len = u16::from_be_bytes([raw_bytes[0], raw_bytes[1]]) as usize;
            Ok(raw_bytes[2..(2 + len).min(raw_bytes.len())].to_vec())
        }
        Some(RData::A(_)) => {
            let mut raw_bytes = Vec::new();
            for rec in answers {
                if let Some(RData::A(a)) = rec.data() {
                    raw_bytes.extend_from_slice(&a.0.octets());
                }
            }
            if raw_bytes.len() < 2 {
                return Ok(Vec::new());
            }
            let len = u16::from_be_bytes([raw_bytes[0], raw_bytes[1]]) as usize;
            Ok(raw_bytes[2..(2 + len).min(raw_bytes.len())].to_vec())
        }
        _ => Ok(Vec::new()),
    }
}

/// Multi-transport DNS resolver (UDP, DoH `https://`, DoT `tls://`).
pub(super) enum ResolverEndpoint {
    Udp(SocketAddr),
    Doh(String, reqwest::Client),
    Dot(String, u16, String, Arc<rustls::ClientConfig>),
}

impl ResolverEndpoint {
    pub(super) async fn parse(spec: &str, tls_override: Option<&ProtocolTlsConfig>) -> Result<Self> {
        let s = spec.trim();
        if s.starts_with("https://") || s.starts_with("http://") {
            let insecure = tls_override.is_some_and(|t| t.Insecure);
            let client = reqwest::Client::builder()
                .danger_accept_invalid_certs(insecure)
                .timeout(Duration::from_secs(10))
                .build()
                .map_err(|e| XrayError::Config(format!("doh client: {e}")))?;
            return Ok(Self::Doh(s.to_owned(), client));
        }
        if let Some(rest) = s.strip_prefix("tls://") {
            let (host, port) = if let Some((h, p)) = rest.rsplit_once(':') {
                (h.to_owned(), p.parse::<u16>().unwrap_or(853))
            } else {
                (rest.to_owned(), 853)
            };
            let mut tls = tls_override.cloned().unwrap_or_default();
            tls.Enabled = true;
            if tls.ServerName.is_empty() {
                tls.ServerName = host.clone();
            }
            let sni = tls.ServerName.clone();
            let cfg = build_rustls_client(&tls, &["dot"])?;
            return Ok(Self::Dot(host, port, sni, Arc::new(cfg)));
        }
        let clean = s.strip_prefix("udp://").unwrap_or(s);
        let addr = if let Ok(sa) = clean.parse::<SocketAddr>() {
            sa
        } else if let Ok(ip) = clean.parse::<IpAddr>() {
            SocketAddr::new(ip, 53)
        } else if let Some((h, p)) = clean.rsplit_once(':') {
            resolve_socket_addr(h, p.parse::<u16>().unwrap_or(53)).await?
        } else {
            resolve_socket_addr(clean, 53).await?
        };
        Ok(Self::Udp(addr))
    }

    pub(super) async fn exchange(&self, udp_sock: &UdpSocket, query: &[u8]) -> Result<Vec<u8>> {
        match self {
            Self::Udp(addr) => {
                udp_sock.send_to(query, *addr).await?;
                let mut buf = vec![0u8; 4096];
                let (n, _) =
                    tokio::time::timeout(Duration::from_secs(3), udp_sock.recv_from(&mut buf))
                        .await
                        .map_err(|_| XrayError::Protocol("dns tunnel udp query timeout".into()))??;
                buf.truncate(n);
                Ok(buf)
            }
            Self::Doh(url, client) => {
                let resp = client
                    .post(url)
                    .header("content-type", "application/dns-message")
                    .header("accept", "application/dns-message")
                    .body(query.to_vec())
                    .send()
                    .await
                    .map_err(|e| XrayError::Protocol(format!("doh request: {e}")))?;
                let bytes = resp
                    .bytes()
                    .await
                    .map_err(|e| XrayError::Protocol(format!("doh body: {e}")))?;
                Ok(bytes.to_vec())
            }
            Self::Dot(host, port, sni_name, tls_cfg) => {
                let addr = resolve_socket_addr(host, *port).await?;
                let tcp = TcpStream::connect(addr).await?;
                let sni = rustls::pki_types::ServerName::try_from(sni_name.clone())
                    .map_err(|_| XrayError::Tls("dot sni".into()))?;
                let mut tls = TlsConnector::from(tls_cfg.clone())
                    .connect(sni, tcp)
                    .await?;
                let len = (query.len() as u16).to_be_bytes();
                tls.write_all(&len).await?;
                tls.write_all(query).await?;
                let mut rlen = [0u8; 2];
                tls.read_exact(&mut rlen).await?;
                let mut resp = vec![0u8; u16::from_be_bytes(rlen) as usize];
                tls.read_exact(&mut resp).await?;
                Ok(resp)
            }
        }
    }
}

