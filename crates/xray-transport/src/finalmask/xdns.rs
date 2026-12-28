#![allow(non_snake_case)]

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use bytes::Bytes;
use rand::Rng;
use rand::RngCore;
use serde_json::Value;
use xray_common::{Address, Destination, Network, PacketConn, Result, UdpPacket, XrayError};

// ---------------------------------------------------------------------------
// DNS types / wire codec (matching gopkg.in/x/net/dns/dnsmessage subset used by
// Xray's xdns mask).
// ---------------------------------------------------------------------------

const TYPE_A: u16 = 1;
const TYPE_CNAME: u16 = 5;
const TYPE_TXT: u16 = 16;
const TYPE_AAAA: u16 = 28;
const TYPE_OPT: u16 = 41;

const CLASS_INET: u16 = 1;

const FLAG_QR: u16 = 0x8000;
const FLAG_AA: u16 = 0x0400;
const FLAG_TC: u16 = 0x0200;
const FLAG_RD: u16 = 0x0100;

const RCODE_SUCCESS: u16 = 0;
const RCODE_FORMAT_ERROR: u16 = 1;
const RCODE_NAME_ERROR: u16 = 3;
const RCODE_NOT_IMPLEMENTED: u16 = 4;

#[derive(Debug, Clone, PartialEq, Eq)]
struct DnsQuestion {
    name: String,
    qtype: u16,
    qclass: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Rdata {
    A([u8; 4]),
    Aaaa([u8; 16]),
    Cname(String),
    Txt(Vec<Vec<u8>>),
    Opt(Vec<u8>),
    Other(Vec<u8>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DnsResource {
    name: String,
    rtype: u16,
    class: u16,
    ttl: u32,
    rdata: Rdata,
}

#[derive(Debug, Clone)]
struct DnsMessage {
    id: u16,
    flags: u16,
    questions: Vec<DnsQuestion>,
    answers: Vec<DnsResource>,
    additionals: Vec<DnsResource>,
}

fn read_u16(buf: &[u8], off: &mut usize) -> Option<u16> {
    if *off + 2 > buf.len() {
        return None;
    }
    let v = u16::from_be_bytes([buf[*off], buf[*off + 1]]);
    *off += 2;
    Some(v)
}

fn read_u32(buf: &[u8], off: &mut usize) -> Option<u32> {
    if *off + 4 > buf.len() {
        return None;
    }
    let v = u32::from_be_bytes([buf[*off], buf[*off + 1], buf[*off + 2], buf[*off + 3]]);
    *off += 4;
    Some(v)
}

fn parse_name(buf: &[u8], off: &mut usize) -> Option<String> {
    let mut labels: Vec<String> = Vec::new();
    let mut pos = *off;
    let mut jumped = false;
    let mut jumps = 0usize;
    loop {
        if pos >= buf.len() {
            return None;
        }
        let b = buf[pos];
        if b == 0 {
            pos += 1;
            if !jumped {
                *off = pos;
            }
            break;
        }
        if b & 0xC0 == 0xC0 {
            if pos + 1 >= buf.len() {
                return None;
            }
            let ptr = (((b & 0x3F) as usize) << 8) | buf[pos + 1] as usize;
            if !jumped {
                *off = pos + 2;
            }
            jumped = true;
            jumps += 1;
            if jumps > 128 || ptr >= buf.len() {
                return None;
            }
            pos = ptr;
            continue;
        }
        if b & 0xC0 != 0 {
            return None;
        }
        let len = b as usize;
        pos += 1;
        if pos + len > buf.len() {
            return None;
        }
        labels.push(String::from_utf8_lossy(&buf[pos..pos + len]).into_owned());
        pos += len;
    }
    if labels.is_empty() {
        Some(".".to_string())
    } else {
        Some(format!("{}.", labels.join(".")))
    }
}

fn parse_rdata(buf: &[u8], rtype: u16, rlen: usize, start: usize) -> Option<Rdata> {
    if start + rlen > buf.len() {
        return None;
    }
    let data = &buf[start..start + rlen];
    match rtype {
        TYPE_A => {
            if data.len() != 4 {
                return None;
            }
            let mut a = [0u8; 4];
            a.copy_from_slice(data);
            Some(Rdata::A(a))
        }
        TYPE_AAAA => {
            if data.len() != 16 {
                return None;
            }
            let mut a = [0u8; 16];
            a.copy_from_slice(data);
            Some(Rdata::Aaaa(a))
        }
        TYPE_CNAME => {
            let mut off = start;
            let name = parse_name(buf, &mut off)?;
            Some(Rdata::Cname(name))
        }
        TYPE_TXT => {
            let mut txt = Vec::new();
            let mut i = 0usize;
            while i < data.len() {
                let len = data[i] as usize;
                i += 1;
                if i + len > data.len() {
                    return None;
                }
                txt.push(data[i..i + len].to_vec());
                i += len;
            }
            Some(Rdata::Txt(txt))
        }
        TYPE_OPT => Some(Rdata::Opt(data.to_vec())),
        _ => Some(Rdata::Other(data.to_vec())),
    }
}

fn parse_resource(buf: &[u8], off: &mut usize) -> Option<DnsResource> {
    let name = parse_name(buf, off)?;
    let rtype = read_u16(buf, off)?;
    let class = read_u16(buf, off)?;
    let ttl = read_u32(buf, off)?;
    let rlen = read_u16(buf, off)? as usize;
    let start = *off;
    if start + rlen > buf.len() {
        return None;
    }
    let rdata = parse_rdata(buf, rtype, rlen, start)?;
    *off = start + rlen;
    Some(DnsResource {
        name,
        rtype,
        class,
        ttl,
        rdata,
    })
}

fn unpack_message(buf: &[u8]) -> Option<DnsMessage> {
    if buf.len() < 12 {
        return None;
    }
    let id = u16::from_be_bytes([buf[0], buf[1]]);
    let flags = u16::from_be_bytes([buf[2], buf[3]]);
    let qdcount = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    let ancount = u16::from_be_bytes([buf[6], buf[7]]) as usize;
    let nscount = u16::from_be_bytes([buf[8], buf[9]]) as usize;
    let arcount = u16::from_be_bytes([buf[10], buf[11]]) as usize;
    let mut off = 12usize;
    let mut questions = Vec::with_capacity(qdcount.min(8));
    for _ in 0..qdcount {
        let name = parse_name(buf, &mut off)?;
        let qtype = read_u16(buf, &mut off)?;
        let qclass = read_u16(buf, &mut off)?;
        questions.push(DnsQuestion {
            name,
            qtype,
            qclass,
        });
    }
    let mut answers = Vec::with_capacity(ancount.min(16));
    for _ in 0..ancount {
        answers.push(parse_resource(buf, &mut off)?);
    }
    for _ in 0..nscount {
        parse_resource(buf, &mut off)?;
    }
    let mut additionals = Vec::with_capacity(arcount.min(8));
    for _ in 0..arcount {
        additionals.push(parse_resource(buf, &mut off)?);
    }
    Some(DnsMessage {
        id,
        flags,
        questions,
        answers,
        additionals,
    })
}

fn write_name(out: &mut Vec<u8>, name: &str) {
    if name == "." || name.is_empty() {
        out.push(0);
        return;
    }
    let trimmed = name.trim_end_matches('.');
    for label in trimmed.split('.') {
        if label.is_empty() {
            continue;
        }
        let bytes = label.as_bytes();
        let len = bytes.len().min(63);
        out.push(len as u8);
        out.extend_from_slice(&bytes[..len]);
    }
    out.push(0);
}

fn write_resource(out: &mut Vec<u8>, res: &DnsResource, compress_to: Option<&str>) {
    if let Some(qname) = compress_to
        && res.name.eq_ignore_ascii_case(qname)
        && out.len() >= 12
    {
        // Pointer to the question name, which is always the first name at
        // offset 12 in the messages we generate.
        out.push(0xC0);
        out.push(0x0C);
    } else {
        write_name(out, &res.name);
    }
    out.extend_from_slice(&res.rtype.to_be_bytes());
    out.extend_from_slice(&res.class.to_be_bytes());
    out.extend_from_slice(&res.ttl.to_be_bytes());
    let rlen_pos = out.len();
    out.extend_from_slice(&[0, 0]);
    let start = out.len();
    match &res.rdata {
        Rdata::A(a) => out.extend_from_slice(a),
        Rdata::Aaaa(a) => out.extend_from_slice(a),
        Rdata::Cname(name) => write_name(out, name),
        Rdata::Txt(txt) => {
            for part in txt {
                let take = part.len().min(255);
                out.push(take as u8);
                out.extend_from_slice(&part[..take]);
            }
        }
        Rdata::Opt(raw) | Rdata::Other(raw) => out.extend_from_slice(raw),
    }
    let rlen = (out.len() - start) as u16;
    out[rlen_pos..rlen_pos + 2].copy_from_slice(&rlen.to_be_bytes());
}

fn pack_message(
    id: u16,
    flags: u16,
    questions: &[DnsQuestion],
    answers: &[DnsResource],
    additionals: &[DnsResource],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(512);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&(questions.len() as u16).to_be_bytes());
    out.extend_from_slice(&(answers.len() as u16).to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&(additionals.len() as u16).to_be_bytes());
    for q in questions {
        write_name(&mut out, &q.name);
        out.extend_from_slice(&q.qtype.to_be_bytes());
        out.extend_from_slice(&q.qclass.to_be_bytes());
    }
    let qname = questions.first().map(|q| q.name.as_str());
    for a in answers {
        write_resource(&mut out, a, qname);
    }
    for a in additionals {
        write_resource(&mut out, a, None);
    }
    out
}

fn make_opt(edns0: u16) -> DnsResource {
    DnsResource {
        name: ".".into(),
        rtype: TYPE_OPT,
        class: edns0,
        ttl: 0,
        rdata: Rdata::Opt(Vec::new()),
    }
}

fn type_from_bits(bits: u8) -> Option<u16> {
    match bits {
        0 => Some(TYPE_A),
        1 => Some(TYPE_CNAME),
        2 => Some(TYPE_TXT),
        3 => Some(TYPE_AAAA),
        _ => None,
    }
}

fn bits_for_type(qtype: u16) -> Option<u8> {
    match qtype {
        TYPE_A => Some(0),
        TYPE_CNAME => Some(1),
        TYPE_TXT => Some(2),
        TYPE_AAAA => Some(3),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Domain encoding (base32abels + suffix domain)
// ---------------------------------------------------------------------------

fn decoded_len(n: usize) -> usize {
    n * 5 / 8
}

fn encoded_len(n: usize) -> usize {
    (n * 8).div_ceil(5)
}

const DEFAULT_ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

#[derive(Debug, Clone)]
struct Domain {
    name: String,
    label_limit: usize,
    types: Vec<u16>,
    edns0: u16,
    alphabet: [u8; 32],
    decode_map: [u8; 256],
    cap: usize,
    len_max: usize,
}

impl Domain {
    #[allow(clippy::too_many_arguments)]
    fn new(
        domain: &str,
        len_limit: i64,
        label_limit: i64,
        types: &[u16],
        edns0: u16,
        alphabet: &str,
    ) -> Result<Self> {
        if domain.contains("..") {
            return Err(XrayError::Config("invalid domain".into()));
        }
        if !(0..=255).contains(&len_limit) {
            return Err(XrayError::Config("lenLimit < 0 || lenLimit > 255".into()));
        }
        if !(0..=63).contains(&label_limit) || label_limit == 0 {
            return Err(XrayError::Config(
                "labelLimit < 0 || labelLimit > 63".into(),
            ));
        }
        let len_limit = len_limit as usize;
        let label_limit = label_limit as usize;
        if types.is_empty() {
            return Err(XrayError::Config("empty types".into()));
        }
        for t in types {
            if !matches!(*t, TYPE_A | TYPE_CNAME | TYPE_TXT | TYPE_AAAA) {
                return Err(XrayError::Config("unknown types".into()));
            }
        }
        if edns0 != 0 && !(512..=4096).contains(&edns0) {
            return Err(XrayError::Config(
                "edns0 != 0 && (edns0 < 512 || edns0 > 4096)".into(),
            ));
        }

        let mut alphabet_bytes = *DEFAULT_ALPHABET;
        if !alphabet.is_empty() {
            let lower = alphabet.to_ascii_lowercase();
            if lower.len() != 32 {
                return Err(XrayError::Config("len(alphabet) != 32".into()));
            }
            let bytes = lower.as_bytes();
            for i in 0..32 {
                let c = bytes[i];
                if !(c.is_ascii_lowercase() || c.is_ascii_digit()) {
                    return Err(XrayError::Config("invalid alphabet".into()));
                }
                if bytes[..i].contains(&c) {
                    return Err(XrayError::Config("invalid alphabet".into()));
                }
            }
            alphabet_bytes.copy_from_slice(bytes);
        }
        let mut decode_map = [0xFFu8; 256];
        for (i, &c) in alphabet_bytes.iter().enumerate() {
            decode_map[c as usize] = i as u8;
            if c.is_ascii_uppercase() {
                decode_map[c.to_ascii_lowercase() as usize] = i as u8;
            }
        }

        let ascii = to_ascii_domain(domain)?;
        let ascii = ascii.trim_matches('.').to_string();
        if ascii.is_empty() {
            return Err(XrayError::Config("empty domain".into()));
        }
        for label in ascii.split('.') {
            if label.is_empty() || label.len() > 63 {
                return Err(XrayError::Config("invalid domain".into()));
            }
        }
        let name = format!("{ascii}.");
        if name.len() > 255 {
            return Err(XrayError::Config("invalid domain".into()));
        }
        if len_limit < name.len() + 1 {
            return Err(XrayError::Config("lenLimit < int(name.Length)+1".into()));
        }
        let n = (len_limit - name.len() - 1) / (label_limit + 1);
        let left = (len_limit - name.len() - 1) % (label_limit + 1);
        let mut total = n * label_limit;
        if left > 1 {
            total += left - 1;
        }
        if total > 255 {
            total = 255;
        }
        let cap = decoded_len(total);
        if cap < 17 {
            return Err(XrayError::Config("cap < 17".into()));
        }
        let total = encoded_len(cap);
        let mut len_max = name.len() + 1 + total + total / label_limit;
        if !total.is_multiple_of(label_limit) {
            len_max += 1;
        }
        Ok(Self {
            name,
            label_limit,
            types: types.to_vec(),
            edns0,
            alphabet: alphabet_bytes,
            decode_map,
            cap,
            len_max,
        })
    }

    fn is_domain(&self, name: &str) -> bool {
        if self.name.len() >= name.len() {
            return false;
        }
        let suffix = &name[name.len() - self.name.len()..];
        suffix.eq_ignore_ascii_case(&self.name)
    }

    fn has_type(&self, qtype: u16) -> bool {
        self.types.contains(&qtype)
    }

    fn encode(&self, data: &[u8]) -> Result<String> {
        let encoded = self.encode_base32(data);
        let mut out = String::with_capacity(encoded.len() + self.label_limit + self.name.len());
        let mut rest = encoded.as_str();
        while !rest.is_empty() {
            let take = rest.len().min(self.label_limit);
            out.push_str(&rest[..take]);
            out.push('.');
            rest = &rest[take..];
        }
        out.push_str(&self.name);
        if out.len() > 254 {
            return Err(XrayError::Protocol("xdns: encoded name too long".into()));
        }
        Ok(out)
    }

    fn decode(&self, name: &str) -> Option<Vec<u8>> {
        if !self.is_domain(name) {
            return None;
        }
        let prefix = &name[..name.len() - self.name.len()];
        let mut compact = Vec::with_capacity(prefix.len());
        for b in prefix.bytes() {
            if b != b'.' {
                compact.push(b.to_ascii_lowercase());
            }
        }
        self.decode_base32(&compact)
    }

    fn encode_base32(&self, data: &[u8]) -> String {
        let out_len = encoded_len(data.len());
        let mut out = String::with_capacity(out_len);
        let mut acc: u32 = 0;
        let mut bits: u32 = 0;
        for &b in data {
            acc = (acc << 8) | b as u32;
            bits += 8;
            while bits >= 5 {
                bits -= 5;
                let idx = ((acc >> bits) & 0x1F) as usize;
                out.push(self.alphabet[idx] as char);
            }
        }
        if bits > 0 {
            let idx = ((acc << (5 - bits)) & 0x1F) as usize;
            out.push(self.alphabet[idx] as char);
        }
        out
    }

    fn decode_base32(&self, input: &[u8]) -> Option<Vec<u8>> {
        let mut out = Vec::with_capacity(decoded_len(input.len()));
        let mut acc: u32 = 0;
        let mut bits: u32 = 0;
        for &c in input {
            if c > 0x7F {
                return None;
            }
            let v = self.decode_map[c as usize];
            if v == 0xFF {
                return None;
            }
            acc = (acc << 5) | v as u32;
            bits += 5;
            if bits >= 8 {
                bits -= 8;
                out.push(((acc >> bits) & 0xFF) as u8);
            }
        }
        Some(out)
    }
}

fn to_ascii_domain(domain: &str) -> Result<String> {
    if domain.is_ascii() {
        if domain.bytes().any(|b| b <= 0x20 || b == 0x7F || b == b'\\') {
            return Err(XrayError::Config("invalid domain".into()));
        }
        return Ok(domain.to_string());
    }
    match url::Host::parse(domain) {
        Ok(url::Host::Domain(d)) => Ok(d),
        _ => Err(XrayError::Config("invalid domain".into())),
    }
}

// ---------------------------------------------------------------------------
// Resp: DNS response construction/decoding.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct Resp {
    msg: DnsMessage,
    domain: Domain,
    edns0: u16,
    cap: usize,
}

impl Resp {
    fn new(msg: DnsMessage, domain: &Domain, edns0: u16) -> Option<Self> {
        if msg.flags & FLAG_QR != 0 {
            return Some(Self {
                msg,
                domain: domain.clone(),
                edns0: 0,
                cap: 0,
            });
        }
        let q = msg.questions.first()?.clone();
        let size = (edns0.max(512)).min(domain.edns0.max(512)) as i64;
        let mut left = size - 12 - q.name.len() as i64 - 1 - 2 - 2;
        if edns0 > 0 {
            left -= 1 + 2 + 2 + 4 + 2;
        }
        let cap: i64 = match q.qtype {
            TYPE_A => {
                let single = 2 + 2 + 2 + 4 + 2 + 4;
                let n = (left / single).clamp(0, 255);
                4 * n - n - 1
            }
            TYPE_CNAME => {
                let single = 2 + 2 + 2 + 4 + 2 + domain.len_max as i64;
                let n = (left / single).clamp(0, 255);
                domain.cap as i64 * n - n - 1
            }
            TYPE_TXT => {
                left -= 2 + 2 + 2 + 4 + 2;
                let single = 255;
                let n = (left / single).max(0);
                let m = left % single;
                let mut c = 255 * n - n;
                if m > 1 {
                    c += m - 1;
                }
                c
            }
            TYPE_AAAA => {
                let single = 2 + 2 + 2 + 4 + 2 + 16;
                let n = (left / single).clamp(0, 255);
                16 * n - n - 1
            }
            _ => 0,
        };
        Some(Self {
            msg,
            domain: domain.clone(),
            edns0,
            cap: cap.max(0) as usize,
        })
    }

    fn encode(&self, data: &[u8]) -> Vec<u8> {
        let q = self.msg.questions[0].clone();
        let mut flags = FLAG_QR | FLAG_AA;
        flags = (flags & !0x000F) | RCODE_SUCCESS;
        let mut answers = Vec::new();
        let mut remaining = data;
        match q.qtype {
            TYPE_A => {
                let mut frag_n = 0usize;
                if !data.is_empty() {
                    frag_n = 1;
                }
                if data.len() > (4 - 2) {
                    frag_n += (data.len() - (4 - 2)) / (4 - 1);
                    if !(data.len() - (4 - 2)).is_multiple_of(4 - 1) {
                        frag_n += 1;
                    }
                }
                for i in 0..frag_n {
                    let mut a = [0u8; 4];
                    a[0] = i as u8;
                    if i == 0 {
                        a[1] = frag_n as u8;
                        let n = remaining.len().min(2);
                        a[2..2 + n].copy_from_slice(&remaining[..n]);
                        remaining = &remaining[n..];
                    } else {
                        let n = remaining.len().min(3);
                        a[1..1 + n].copy_from_slice(&remaining[..n]);
                        remaining = &remaining[n..];
                    }
                    answers.push(DnsResource {
                        name: q.name.clone(),
                        rtype: TYPE_A,
                        class: CLASS_INET,
                        ttl: 60,
                        rdata: Rdata::A(a),
                    });
                }
            }
            TYPE_CNAME => {
                let mut frag_n = 0usize;
                if !data.is_empty() {
                    frag_n = 1;
                }
                let cap = self.domain.cap;
                if cap >= 3 && data.len() > cap - 2 {
                    frag_n += (data.len() - (cap - 2)) / (cap - 1);
                    if !(data.len() - (cap - 2)).is_multiple_of(cap - 1) {
                        frag_n += 1;
                    }
                }
                let mut buf = vec![0u8; cap];
                for i in 0..frag_n {
                    buf[0] = i as u8;
                    let (n, name) = if i == 0 {
                        buf[1] = frag_n as u8;
                        let n = remaining.len().min(cap - 2);
                        buf[2..2 + n].copy_from_slice(&remaining[..n]);
                        remaining = &remaining[n..];
                        (n, self.domain.encode(&buf[..2 + n]).unwrap_or_default())
                    } else {
                        let n = remaining.len().min(cap - 1);
                        buf[1..1 + n].copy_from_slice(&remaining[..n]);
                        remaining = &remaining[n..];
                        (n, self.domain.encode(&buf[..1 + n]).unwrap_or_default())
                    };
                    let _ = n;
                    answers.push(DnsResource {
                        name: q.name.clone(),
                        rtype: TYPE_CNAME,
                        class: CLASS_INET,
                        ttl: 60,
                        rdata: Rdata::Cname(name),
                    });
                }
            }
            TYPE_TXT => {
                let mut txt = Vec::new();
                while !remaining.is_empty() {
                    let size = remaining.len().min(255);
                    txt.push(remaining[..size].to_vec());
                    remaining = &remaining[size..];
                }
                answers.push(DnsResource {
                    name: q.name.clone(),
                    rtype: TYPE_TXT,
                    class: CLASS_INET,
                    ttl: 60,
                    rdata: Rdata::Txt(txt),
                });
            }
            TYPE_AAAA => {
                let mut frag_n = 0usize;
                if !data.is_empty() {
                    frag_n = 1;
                }
                if data.len() > (16 - 2) {
                    frag_n += (data.len() - (16 - 2)) / (16 - 1);
                    if !(data.len() - (16 - 2)).is_multiple_of(16 - 1) {
                        frag_n += 1;
                    }
                }
                for i in 0..frag_n {
                    let mut a = [0u8; 16];
                    a[0] = i as u8;
                    if i == 0 {
                        a[1] = frag_n as u8;
                        let n = remaining.len().min(14);
                        a[2..2 + n].copy_from_slice(&remaining[..n]);
                        remaining = &remaining[n..];
                    } else {
                        let n = remaining.len().min(15);
                        a[1..1 + n].copy_from_slice(&remaining[..n]);
                        remaining = &remaining[n..];
                    }
                    answers.push(DnsResource {
                        name: q.name.clone(),
                        rtype: TYPE_AAAA,
                        class: CLASS_INET,
                        ttl: 60,
                        rdata: Rdata::Aaaa(a),
                    });
                }
            }
            _ => {}
        }
        let mut additionals = Vec::new();
        if self.edns0 > 0 {
            additionals.push(make_opt(self.edns0));
        }
        pack_message(
            q17_id(&self.msg),
            flags,
            &self.msg.questions,
            &answers,
            &additionals,
        )
    }

    fn decode(&self, msg: &DnsMessage) -> Vec<u8> {
        let q = match msg.questions.first() {
            Some(q) => q,
            None => return Vec::new(),
        };
        if q.qtype == TYPE_TXT {
            if msg.answers.len() == 1
                && self.domain.is_domain(&msg.answers[0].name)
                && msg.answers[0].rtype == TYPE_TXT
                && let Rdata::Txt(txt) = &msg.answers[0].rdata
            {
                let mut out = Vec::new();
                for part in txt {
                    out.extend_from_slice(part);
                }
                return out;
            }
            return Vec::new();
        }
        let mut frags: Vec<Vec<u8>> = Vec::new();
        for ans in &msg.answers {
            if !self.domain.is_domain(&ans.name) || ans.rtype != q.qtype {
                continue;
            }
            match (&ans.rdata, q.qtype) {
                (Rdata::A(a), TYPE_A) => frags.push(a.to_vec()),
                (Rdata::Aaaa(a), TYPE_AAAA) => frags.push(a.to_vec()),
                (Rdata::Cname(name), TYPE_CNAME) => {
                    if let Some(decoded) = self.domain.decode(name)
                        && !decoded.is_empty()
                    {
                        frags.push(decoded);
                    }
                }
                _ => {}
            }
        }
        if frags.iter().any(|f| f.is_empty()) {
            return Vec::new();
        }
        frags.sort_by_key(|f| f[0]);
        if frags.is_empty() || frags[0].len() < 2 || frags[0][1] as usize > frags.len() {
            return Vec::new();
        }
        let mut decoded = frags[0][2..].to_vec();
        for i in 1..frags.len() {
            if frags[i][0] == frags[i - 1][0] {
                return Vec::new();
            }
            decoded.extend_from_slice(&frags[i][1..]);
        }
        decoded
    }
}

fn q17_id(msg: &DnsMessage) -> u16 {
    msg.id
}

// ---------------------------------------------------------------------------
// ClientID / fragmentation
// ---------------------------------------------------------------------------

fn new_client_id() -> [u8; 8] {
    let mut id = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut id);
    id[0] &= 0xFC;
    id
}

fn client_id_from_raw(mut raw: [u8; 8]) -> [u8; 8] {
    raw[0] &= 0xFC;
    raw
}

fn client_id_addr(id: [u8; 8]) -> SocketAddr {
    let mut octets = [0u8; 16];
    octets[0] = 0xFD;
    octets[8..16].copy_from_slice(&id);
    SocketAddr::V6(std::net::SocketAddrV6::new(Ipv6Addr::from(octets), 0, 0, 0))
}

#[derive(Debug)]
struct FragEntry {
    data: Vec<Option<Vec<u8>>>,
    size: usize,
    count: usize,
    total: u8,
    deadline: Instant,
}

const FRAG_TTL: Duration = Duration::from_secs(4);
const FRAG_SIZE: usize = 4096;
const FRAG_COUNT: usize = 4096;

struct FragManager {
    map: HashMap<([u8; 8], u8), FragEntry>,
}

impl FragManager {
    fn new() -> Self {
        Self {
            map: HashMap::new(),
        }
    }

    fn feed(
        &mut self,
        key: ([u8; 8], u8),
        frag_idx: u8,
        frag_n: u8,
        data: &[u8],
    ) -> Option<Vec<u8>> {
        if frag_n < 2 || frag_idx >= frag_n {
            return None;
        }
        let now = Instant::now();
        if self.map.len() >= FRAG_COUNT && !self.map.contains_key(&key) {
            let oldest = self
                .map
                .iter()
                .min_by_key(|(_, e)| e.deadline)
                .map(|(k, _)| *k);
            if let Some(k) = oldest {
                self.map.remove(&k);
            }
        }
        let entry = self.map.entry(key).or_insert_with(|| FragEntry {
            data: vec![None; frag_n as usize],
            size: 0,
            count: 0,
            total: frag_n,
            deadline: now + FRAG_TTL,
        });
        if now > entry.deadline {
            *entry = FragEntry {
                data: vec![None; frag_n as usize],
                size: 0,
                count: 0,
                total: frag_n,
                deadline: now + FRAG_TTL,
            };
        }
        if frag_n != entry.total || frag_idx >= entry.total {
            return None;
        }
        if entry.data[frag_idx as usize].is_some() {
            return None;
        }
        if entry.size + data.len() > FRAG_SIZE {
            return None;
        }
        entry.data[frag_idx as usize] = Some(data.to_vec());
        entry.size += data.len();
        entry.count += 1;
        entry.deadline = now + FRAG_TTL;
        if entry.count < entry.total as usize {
            return None;
        }
        let mut out = Vec::with_capacity(entry.size);
        for chunk in &entry.data {
            out.extend_from_slice(chunk.as_deref().unwrap_or_default());
        }
        self.map.remove(&key);
        Some(out)
    }
}

// ---------------------------------------------------------------------------
// Settings parsing
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct DomainSettings {
    names: Vec<String>,
    len_limit: i64,
    label_limit: i64,
    types: Vec<u16>,
    edns0: u16,
    alphabet: String,
}

#[derive(Debug, Clone)]
struct ResolverSettings {
    addrs: Vec<String>,
    tls_allow_insecure: bool,
}

#[derive(Debug, Clone)]
struct XdnsSettings {
    extra_poll: u8,
    domains: Vec<DomainSettings>,
    resolvers: Vec<ResolverSettings>,
}

fn parse_settings(settings: &Value) -> Result<XdnsSettings> {
    if !settings.is_object() {
        return Err(XrayError::Config("xdns: settings must be an object".into()));
    }
    let extra_poll_i = settings
        .get("extraPoll")
        .and_then(Value::as_i64)
        .unwrap_or(0);
    if !(0..=3).contains(&extra_poll_i) {
        return Err(XrayError::Config(
            "c.ExtraPoll < 0 || c.ExtraPoll > 3".into(),
        ));
    }
    let mut domains = Vec::new();
    if let Some(arr) = settings.get("domains").and_then(Value::as_array) {
        for d in arr {
            if !d.is_object() {
                return Err(XrayError::Config("xdns: invalid domain entry".into()));
            }
            let mut names = Vec::new();
            if let Some(ns) = d.get("names").and_then(Value::as_array) {
                for n in ns {
                    let Some(s) = n.as_str() else {
                        return Err(XrayError::Config("xdns: invalid domain name".into()));
                    };
                    names.push(s.to_string());
                }
            }
            let mut len_limit = d.get("lenLimit").and_then(Value::as_i64).unwrap_or(0);
            if len_limit == 0 {
                len_limit = 255;
            }
            let mut label_limit = d.get("labelLimit").and_then(Value::as_i64).unwrap_or(0);
            if label_limit == 0 {
                label_limit = 63;
            }
            let mut types = Vec::new();
            if let Some(ts) = d.get("types").and_then(Value::as_array) {
                for t in ts {
                    let Some(v) = t.as_i64() else {
                        return Err(XrayError::Config("xdns: invalid domain type".into()));
                    };
                    if !(0..=65535).contains(&v) {
                        return Err(XrayError::Config("xdns: invalid domain type".into()));
                    }
                    types.push(v as u16);
                }
            }
            let edns0_i = d.get("edns0").and_then(Value::as_i64).unwrap_or(0);
            if !(0..=65535).contains(&edns0_i) {
                return Err(XrayError::Config("xdns: invalid edns0".into()));
            }
            let alphabet = d
                .get("alphabet")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            domains.push(DomainSettings {
                names,
                len_limit,
                label_limit,
                types,
                edns0: edns0_i as u16,
                alphabet,
            });
        }
    }
    let mut resolvers = Vec::new();
    if let Some(arr) = settings.get("resolvers").and_then(Value::as_array) {
        for r in arr {
            if !r.is_object() {
                return Err(XrayError::Config("xdns: invalid resolver entry".into()));
            }
            let mut addrs = Vec::new();
            if let Some(as_) = r.get("addrs").and_then(Value::as_array) {
                for a in as_ {
                    let Some(s) = a.as_str() else {
                        return Err(XrayError::Config("xdns: invalid resolver addr".into()));
                    };
                    addrs.push(s.to_string());
                }
            }
            let tls_allow_insecure = r
                .get("tlsConfig")
                .and_then(|v| v.get("allowInsecure"))
                .and_then(Value::as_bool)
                .unwrap_or(false);
            resolvers.push(ResolverSettings {
                addrs,
                tls_allow_insecure,
            });
        }
    }
    Ok(XdnsSettings {
        extra_poll: extra_poll_i as u8,
        domains,
        resolvers,
    })
}

fn build_domains(settings: &XdnsSettings, default_types: &[u16]) -> Result<Vec<Domain>> {
    let mut out = Vec::new();
    for ds in &settings.domains {
        for name in &ds.names {
            let types: Vec<u16> = if ds.types.is_empty() {
                default_types.to_vec()
            } else {
                ds.types.clone()
            };
            let domain = Domain::new(
                name,
                ds.len_limit,
                ds.label_limit,
                &types,
                ds.edns0,
                &ds.alphabet,
            )?;
            out.push(domain);
        }
    }
    Ok(out)
}

fn validate_resolver_addr(addr: &str) -> Result<()> {
    let full = if addr.contains("://") {
        addr.to_string()
    } else {
        format!("udp://{addr}")
    };
    let rest = full.split_once("://").map(|(_, r)| r).unwrap_or(&full);
    let scheme = full.split_once("://").map(|(s, _)| s).unwrap_or("");
    if scheme != "udp" && scheme != "tcp" && scheme != "https" {
        return Err(XrayError::Config("invalid protocol".into()));
    }
    if scheme == "https" {
        return Ok(());
    }
    let hostport = rest.split('/').next().unwrap_or("");
    let host = if let Some(rest) = hostport.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else if hostport.matches(':').count() > 1 {
        hostport
    } else {
        hostport.split(':').next().unwrap_or("")
    };
    if host.is_empty() {
        return Err(XrayError::Config("xdns: empty resolver host".into()));
    }
    if !hostport.starts_with('[')
        && hostport.matches(':').count() == 1
        && let Some((_, port)) = hostport.split_once(':')
        && !port.is_empty()
        && port.parse::<u16>().is_err()
    {
        return Err(XrayError::Config("xdns: invalid resolver port".into()));
    }
    Ok(())
}

pub fn Validate(settings: &Value) -> Result<()> {
    let parsed = parse_settings(settings)?;
    if parsed.domains.is_empty() {
        return Err(XrayError::Config("empty domains".into()));
    }
    let mut any_name = false;
    for ds in &parsed.domains {
        if ds.names.is_empty() {
            return Err(XrayError::Config("empty domains".into()));
        }
        for name in &ds.names {
            any_name = true;
            let types: Vec<u16> = if ds.types.is_empty() {
                vec![TYPE_A, TYPE_CNAME, TYPE_TXT, TYPE_AAAA]
            } else {
                ds.types.clone()
            };
            Domain::new(
                name,
                ds.len_limit,
                ds.label_limit,
                &types,
                ds.edns0,
                &ds.alphabet,
            )?;
        }
    }
    if !any_name {
        return Err(XrayError::Config("empty domains".into()));
    }
    for r in &parsed.resolvers {
        for addr in &r.addrs {
            validate_resolver_addr(addr)?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Client implementation
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum ResolverEndpoint {
    Udp {
        host: String,
        port: u16,
        resolved: Option<SocketAddr>,
    },
    Tcp {
        host: String,
        port: u16,
    },
    Https {
        url: String,
        allow_insecure: bool,
    },
}

fn parse_resolver_endpoint(addr: &str, allow_insecure: bool) -> Result<ResolverEndpoint> {
    let full = if addr.contains("://") {
        addr.to_string()
    } else {
        format!("udp://{addr}")
    };
    let (scheme, rest) = full
        .split_once("://")
        .ok_or_else(|| XrayError::Config("xdns: invalid resolver addr".into()))?;
    match scheme {
        "https" => Ok(ResolverEndpoint::Https {
            url: full,
            allow_insecure,
        }),
        "udp" | "tcp" => {
            let hostport = rest.split('/').next().unwrap_or("");
            let (host, port) = if let Some(stripped) = hostport.strip_prefix('[') {
                let (h, tail) = stripped
                    .split_once(']')
                    .ok_or_else(|| XrayError::Config("xdns: invalid resolver host".into()))?;
                let port = tail
                    .strip_prefix(':')
                    .map(|p| p.parse::<u16>())
                    .transpose()
                    .map_err(|_| XrayError::Config("xdns: invalid resolver port".into()))?
                    .unwrap_or(53);
                (h.to_string(), port)
            } else if hostport.matches(':').count() > 1 {
                (hostport.to_string(), 53)
            } else if let Some((h, p)) = hostport.split_once(':') {
                let port = if p.is_empty() {
                    53
                } else {
                    p.parse::<u16>()
                        .map_err(|_| XrayError::Config("xdns: invalid resolver port".into()))?
                };
                (h.to_string(), port)
            } else {
                (hostport.to_string(), 53)
            };
            if host.is_empty() {
                return Err(XrayError::Config("xdns: empty resolver host".into()));
            }
            if scheme == "udp" {
                Ok(ResolverEndpoint::Udp {
                    host,
                    port,
                    resolved: None,
                })
            } else {
                Ok(ResolverEndpoint::Tcp { host, port })
            }
        }
        _ => Err(XrayError::Config("invalid protocol".into())),
    }
}

async fn resolve_host_port(host: &str, port: u16) -> Result<SocketAddr> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }
    let mut addrs = tokio::net::lookup_host((host, port))
        .await
        .map_err(|e| XrayError::Config(format!("xdns: resolve {host}: {e}")))?;
    addrs
        .next()
        .ok_or_else(|| XrayError::Config(format!("xdns: no address for {host}")))
}

struct XdnsClient {
    inner: Box<dyn PacketConn>,
    client_id: [u8; 8],
    domains: Vec<Domain>,
    extra_poll: u8,
    resolvers: Vec<ResolverEndpoint>,
    resolver_sends: Vec<u32>,
    resolver_index: usize,
    frag_id: u8,
    pending: VecDeque<UdpPacket>,
    tcp_inbox: VecDeque<(Vec<u8>, SocketAddr)>,
    logical_dest: Option<Destination>,
    reqwest_client: Option<reqwest::Client>,
    closed: bool,
}

impl XdnsClient {
    fn build_query(domain: &Domain, qtype: u16, data: &[u8]) -> Result<Vec<u8>> {
        let name = domain.encode(data)?;
        let id: u16 = rand::thread_rng().gen_range(0..=u16::MAX);
        let mut additionals = Vec::new();
        if domain.edns0 > 0 {
            additionals.push(make_opt(domain.edns0));
        }
        Ok(pack_message(
            id,
            FLAG_RD,
            &[DnsQuestion {
                name,
                qtype,
                qclass: CLASS_INET,
            }],
            &[],
            &additionals,
        ))
    }

    fn build_data_frames(&mut self, domain: &Domain, qtype: u16, p: &[u8]) -> Result<Vec<Vec<u8>>> {
        let tm = bits_for_type(qtype)
            .ok_or_else(|| XrayError::Config("xdns: unknown query type".into()))?;
        let mut frames = Vec::new();
        let mut rng = rand::thread_rng();
        if p.is_empty() {
            let mut data = vec![0u8; 17];
            data[..8].copy_from_slice(&self.client_id);
            data[0] |= tm;
            data[8] = 8;
            rng.fill_bytes(&mut data[9..17]);
            frames.push(data);
            return Ok(frames);
        }
        if p.len() <= domain.cap - 12 {
            let mut data = vec![0u8; 12 + p.len()];
            data[..8].copy_from_slice(&self.client_id);
            data[0] |= tm;
            data[8] = 3;
            rng.fill_bytes(&mut data[9..12]);
            data[12..].copy_from_slice(p);
            frames.push(data);
            return Ok(frames);
        }
        if p.len() <= 255 * (domain.cap - 15) {
            let chunk_cap = domain.cap - 15;
            self.frag_id = self.frag_id.wrapping_add(1);
            let frag_id = self.frag_id;
            let frag_n = p.len().div_ceil(chunk_cap);
            let frag_n = frag_n.min(255);
            let mut rest = p;
            for i in 0..frag_n {
                let size = rest.len().min(chunk_cap);
                let mut data = vec![0u8; 15 + size];
                data[..8].copy_from_slice(&self.client_id);
                data[0] |= tm;
                data[8] = 3 | 0xC0;
                rng.fill_bytes(&mut data[9..12]);
                data[12] = frag_id;
                data[13] = i as u8;
                data[14] = frag_n as u8;
                data[15..].copy_from_slice(&rest[..size]);
                rest = &rest[size..];
                frames.push(data);
            }
            return Ok(frames);
        }
        tracing::warn!("xdns: dropping oversized packet {}", p.len());
        Ok(frames)
    }

    async fn send_query_frame(&mut self, domain: &Domain, qtype: u16, data: &[u8]) -> Result<()> {
        if self.resolvers.is_empty() {
            return Err(XrayError::Config("empty resolvers".into()));
        }
        let pack = Self::build_query(domain, qtype, data)?;
        let index = self.resolver_index % self.resolvers.len();
        self.resolver_sends[index] += 1;
        let cur = self.resolver_sends[index];
        let mut i = index;
        loop {
            i += 1;
            if i == self.resolvers.len() {
                i = 0;
            }
            if i == index {
                break;
            }
            if cur > self.resolver_sends[i] {
                break;
            }
        }
        self.resolver_index = i;

        match self.resolvers[index].clone() {
            ResolverEndpoint::Udp {
                host,
                port,
                resolved,
            } => {
                let addr = if let Some(a) = resolved {
                    a
                } else {
                    let a = resolve_host_port(&host, port).await?;
                    if let ResolverEndpoint::Udp {
                        resolved: ref mut r,
                        ..
                    } = self.resolvers[index]
                    {
                        *r = Some(a);
                    }
                    a
                };
                self.inner
                    .write_packet(UdpPacket {
                        payload: Bytes::from(pack),
                        source: None,
                        destination: Destination::from_socket(Network::UDP, addr),
                    })
                    .await?;
            }
            ResolverEndpoint::Tcp { host, port } => {
                let addr = resolve_host_port(&host, port).await?;
                let fut = async {
                    let mut stream = tokio::net::TcpStream::connect(addr).await?;
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};
                    let mut hdr = [0u8; 2];
                    hdr.copy_from_slice(&(pack.len() as u16).to_be_bytes());
                    stream.write_all(&hdr).await?;
                    stream.write_all(&pack).await?;
                    let mut len = [0u8; 2];
                    stream.read_exact(&mut len).await?;
                    let n = u16::from_be_bytes(len) as usize;
                    if n == 0 || n > 4096 {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "invalid response length",
                        ));
                    }
                    let mut resp = vec![0u8; n];
                    stream.read_exact(&mut resp).await?;
                    Ok::<Vec<u8>, std::io::Error>(resp)
                };
                let resp = tokio::time::timeout(Duration::from_secs(5), fut)
                    .await
                    .map_err(|_| XrayError::Timeout)?
                    .map_err(XrayError::Io)?;
                self.tcp_inbox.push_back((resp, addr));
            }
            ResolverEndpoint::Https {
                url,
                allow_insecure,
            } => {
                if self.reqwest_client.is_none() {
                    let client = reqwest::Client::builder()
                        .danger_accept_invalid_certs(allow_insecure)
                        .timeout(Duration::from_secs(5))
                        .build()
                        .map_err(|e| XrayError::Config(format!("xdns: http client: {e}")))?;
                    self.reqwest_client = Some(client);
                }
                let client = self.reqwest_client.as_ref().unwrap().clone();
                let resp = client
                    .post(&url)
                    .header(http::header::CONTENT_TYPE, "application/dns-message")
                    .body(pack)
                    .send()
                    .await
                    .map_err(|e| XrayError::Protocol(format!("xdns: doh: {e}")))?;
                if !resp.status().is_success() {
                    return Err(XrayError::Protocol(format!(
                        "xdns: doh status {}",
                        resp.status()
                    )));
                }
                let body = resp
                    .bytes()
                    .await
                    .map_err(|e| XrayError::Protocol(format!("xdns: doh body: {e}")))?;
                self.tcp_inbox
                    .push_back((body.to_vec(), SocketAddr::from(([0, 0, 0, 0], 53))));
            }
        }
        Ok(())
    }

    async fn send_payload(&mut self, p: &[u8]) -> Result<()> {
        let (domain, qtype) = {
            let mut rng = rand::thread_rng();
            let domain = self.domains[rng.gen_range(0..self.domains.len())].clone();
            let qtype = domain.types[rng.gen_range(0..domain.types.len())];
            (domain, qtype)
        };
        let frames = self.build_data_frames(&domain, qtype, p)?;
        for frame in frames {
            self.send_query_frame(&domain, qtype, &frame).await?;
        }
        Ok(())
    }

    fn decode_dns_response(&mut self, raw: &[u8], src: Option<SocketAddr>) -> Vec<UdpPacket> {
        let Some(msg) = unpack_message(raw) else {
            return Vec::new();
        };
        if msg.flags & FLAG_QR == 0
            || msg.flags & FLAG_TC != 0
            || (msg.flags & 0x000F) != RCODE_SUCCESS
            || msg.questions.len() != 1
        {
            return Vec::new();
        }
        let q = &msg.questions[0];
        let domain = match self.domains.iter().find(|d| d.is_domain(&q.name)) {
            Some(d) => d.clone(),
            None => return Vec::new(),
        };
        if !domain.has_type(q.qtype) {
            return Vec::new();
        }
        let resp = match Resp::new(msg.clone(), &domain, 0) {
            Some(r) => r,
            None => return Vec::new(),
        };
        let decoded = resp.decode(&msg);
        if decoded.is_empty() {
            return Vec::new();
        }
        let mut out = Vec::new();
        let mut b = &decoded[..];
        while b.len() > 1 {
            let last = b[0] & 0xC0 == 0xC0;
            let length = (((b[0] & 0x3F) as usize) << 8) | b[1] as usize;
            b = &b[2..];
            if length > b.len() {
                out.clear();
                break;
            }
            let payload = Bytes::copy_from_slice(&b[..length]);
            let destination = self.logical_dest.clone().unwrap_or_else(|| {
                src.map(|s| Destination::from_socket(Network::UDP, s))
                    .unwrap_or_else(|| Destination {
                        Network: Network::UDP,
                        Address: Address::Domain("xdns".into()),
                        Port: 0,
                    })
            });
            out.push(UdpPacket {
                payload,
                source: src,
                destination,
            });
            if last {
                break;
            }
            b = &b[length..];
            if b.len() < 2 {
                out.clear();
                break;
            }
        }
        out
    }
}

#[async_trait]
impl PacketConn for XdnsClient {
    async fn read_packet(&mut self) -> Result<UdpPacket> {
        if self.closed {
            return Err(XrayError::Closed);
        }
        if let Some(p) = self.pending.pop_front() {
            return Ok(p);
        }
        let mut poll_delay = Duration::from_millis(500);
        loop {
            while let Some((raw, src)) = self.tcp_inbox.pop_front() {
                let pkts = self.decode_dns_response(&raw, Some(src));
                for p in pkts {
                    self.pending.push_back(p);
                }
            }
            if let Some(p) = self.pending.pop_front() {
                return Ok(p);
            }
            match tokio::time::timeout(poll_delay, self.inner.read_packet()).await {
                Ok(res) => {
                    let pkt = res?;
                    let src = pkt.source.or_else(|| pkt.destination.socket_addr());
                    let pkts = self.decode_dns_response(&pkt.payload, src);
                    if !pkts.is_empty() {
                        poll_delay = Duration::from_millis(500);
                        for p in pkts {
                            self.pending.push_back(p);
                        }
                    }
                }
                Err(_) => {
                    self.send_payload(&[]).await?;
                    for _ in 0..self.extra_poll {
                        self.send_payload(&[]).await?;
                    }
                    poll_delay = (poll_delay * 2).min(Duration::from_secs(10));
                }
            }
        }
    }

    async fn write_packet(&mut self, pkt: UdpPacket) -> Result<()> {
        if self.closed {
            return Err(XrayError::Closed);
        }
        if pkt.payload.is_empty() || pkt.payload.len() > 4096 {
            return Err(XrayError::Protocol(format!(
                "xdns: invalid packet size {}",
                pkt.payload.len()
            )));
        }
        self.logical_dest = Some(pkt.destination.clone());
        self.send_payload(&pkt.payload).await?;
        for _ in 0..self.extra_poll {
            self.send_payload(&[]).await?;
        }
        Ok(())
    }

    async fn close(&mut self) -> Result<()> {
        if !self.closed {
            self.closed = true;
            self.inner.close().await?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Server implementation
// ---------------------------------------------------------------------------

struct XdnsServer {
    inner: Box<dyn PacketConn>,
    domains: Vec<Domain>,
    frag: FragManager,
    pending: VecDeque<UdpPacket>,
    send_queue: HashMap<[u8; 8], VecDeque<Vec<u8>>>,
    last_query: HashMap<[u8; 8], (Resp, SocketAddr)>,
    closed: bool,
}

impl XdnsServer {
    fn error_response(&self, msg: &DnsMessage, rcode: u16, aa: bool) -> Vec<u8> {
        let mut flags = (msg.flags & !0x000F) | FLAG_QR | rcode;
        if aa {
            flags |= FLAG_AA;
        }
        pack_message(msg.id, flags, &msg.questions, &[], &msg.additionals)
    }

    fn drain_send_queue(
        &mut self,
        client_id: [u8; 8],
        resp: &Resp,
        addr: SocketAddr,
        out: &mut Vec<(Vec<u8>, SocketAddr)>,
    ) {
        while let Some(queue) = self.send_queue.get_mut(&client_id) {
            if queue.is_empty() {
                break;
            }
            let mut ps: Vec<Vec<u8>> = Vec::new();
            let mut left = resp.cap as isize;
            while let Some(front) = queue.front() {
                let need = 2 + front.len();
                if need as isize > left {
                    if ps.is_empty() {
                        tracing::warn!("xdns: dropping oversized outgoing packet {}", front.len());
                        queue.pop_front();
                        left = resp.cap as isize;
                        continue;
                    }
                    break;
                }
                left -= need as isize;
                ps.push(queue.pop_front().unwrap());
            }
            if ps.is_empty() {
                break;
            }
            let mut d = Vec::new();
            for (i, p) in ps.iter().enumerate() {
                let mut l = p.len();
                if i == ps.len() - 1 {
                    l |= 0xC000;
                }
                d.extend_from_slice(&[(l >> 8) as u8, l as u8]);
                d.extend_from_slice(p);
            }
            out.push((resp.encode(&d), addr));
        }
        self.send_queue.remove(&client_id);
    }

    fn process_query(&mut self, pkt: UdpPacket, out: &mut Vec<(Vec<u8>, SocketAddr)>) {
        let Some(actual) = pkt.source.or_else(|| pkt.destination.socket_addr()) else {
            return;
        };
        let Some(msg) = unpack_message(&pkt.payload) else {
            return;
        };
        if msg.flags & FLAG_QR != 0 {
            return;
        }
        let opcode = (msg.flags >> 11) & 0xF;
        if opcode != 0 {
            let bytes = self.error_response(&msg, RCODE_NOT_IMPLEMENTED, false);
            out.push((bytes, actual));
            return;
        }
        if msg.questions.len() != 1 {
            let bytes = self.error_response(&msg, RCODE_FORMAT_ERROR, false);
            out.push((bytes, actual));
            return;
        }
        let mut opt = false;
        let mut edns0: u16 = 0;
        for res in &msg.additionals {
            if res.rtype == TYPE_OPT {
                if opt {
                    let bytes = self.error_response(&msg, RCODE_FORMAT_ERROR, false);
                    out.push((bytes, actual));
                    return;
                }
                opt = true;
                edns0 = res.class;
                let ver = ((res.ttl >> 16) & 0xFF) as u8;
                if ver != 0 {
                    let mut m = msg.clone();
                    m.flags |= FLAG_QR;
                    m.answers.clear();
                    for r in &mut m.additionals {
                        if r.rtype == TYPE_OPT {
                            r.ttl = 1 << 24;
                        }
                    }
                    let bytes = pack_message(m.id, m.flags, &m.questions, &[], &m.additionals);
                    out.push((bytes, actual));
                    return;
                }
            }
        }
        if opt {
            edns0 = edns0.clamp(512, 4096);
        }

        let q = msg.questions[0].clone();
        let domain_idx = self.domains.iter().position(|d| d.is_domain(&q.name));
        let Some(di) = domain_idx else {
            let bytes = self.error_response(&msg, RCODE_NAME_ERROR, false);
            out.push((bytes, actual));
            return;
        };
        let domain = self.domains[di].clone();
        if !domain.has_type(q.qtype) {
            let bytes = self.error_response(&msg, RCODE_SUCCESS, true);
            out.push((bytes, actual));
            return;
        }
        let Some(decoded) = domain.decode(&q.name) else {
            let bytes = self.error_response(&msg, RCODE_SUCCESS, true);
            out.push((bytes, actual));
            return;
        };
        if decoded.len() < 9 {
            let bytes = self.error_response(&msg, RCODE_SUCCESS, true);
            out.push((bytes, actual));
            return;
        }
        let kind = decoded[8] & 0x3F;
        let fragmented = decoded[8] & 0xC0 == 0xC0;
        let mut data_offset = 9 + 3;
        if fragmented {
            data_offset += 3;
        }
        let type_ok = type_from_bits(decoded[0] & 3) == Some(q.qtype);
        if !type_ok
            || (kind != 3 && kind != 8)
            || (kind == 3 && decoded.len() <= data_offset)
            || (kind == 8 && decoded.len() != 17)
        {
            let bytes = self.error_response(&msg, RCODE_SUCCESS, true);
            out.push((bytes, actual));
            return;
        }
        let mut raw_id = [0u8; 8];
        raw_id.copy_from_slice(&decoded[..8]);
        let client_id = client_id_from_raw(raw_id);
        let resp = match Resp::new(msg.clone(), &domain, edns0) {
            Some(r) => r,
            None => {
                let bytes = self.error_response(&msg, RCODE_SUCCESS, true);
                out.push((bytes, actual));
                return;
            }
        };
        self.last_query.insert(client_id, (resp.clone(), actual));
        self.drain_send_queue(client_id, &resp, actual, out);
        if kind == 8 {
            return;
        }
        let payload = if fragmented {
            self.frag.feed(
                (client_id, decoded[12]),
                decoded[13],
                decoded[14],
                &decoded[data_offset..],
            )
        } else {
            Some(decoded[data_offset..].to_vec())
        };
        if let Some(payload) = payload {
            let synth = client_id_addr(client_id);
            let dest = Destination::from_socket(Network::UDP, synth);
            self.pending.push_back(UdpPacket {
                payload: Bytes::from(payload),
                source: Some(synth),
                destination: dest,
            });
        }
    }
}

#[async_trait]
impl PacketConn for XdnsServer {
    async fn read_packet(&mut self) -> Result<UdpPacket> {
        if self.closed {
            return Err(XrayError::Closed);
        }
        loop {
            if let Some(p) = self.pending.pop_front() {
                return Ok(p);
            }
            let pkt = self.inner.read_packet().await?;
            let mut out = Vec::new();
            self.process_query(pkt, &mut out);
            for (bytes, addr) in out {
                self.inner
                    .write_packet(UdpPacket {
                        payload: Bytes::from(bytes),
                        source: None,
                        destination: Destination::from_socket(Network::UDP, addr),
                    })
                    .await?;
            }
            if let Some(p) = self.pending.pop_front() {
                return Ok(p);
            }
        }
    }

    async fn write_packet(&mut self, pkt: UdpPacket) -> Result<()> {
        if self.closed {
            return Err(XrayError::Closed);
        }
        if pkt.payload.is_empty() || pkt.payload.len() > 4096 {
            return Err(XrayError::Protocol(format!(
                "xdns: invalid packet size {}",
                pkt.payload.len()
            )));
        }
        let client_id = match pkt.destination.Address {
            Address::IPv6(v6) => {
                let o = v6.octets();
                let mut id = [0u8; 8];
                id.copy_from_slice(&o[8..16]);
                client_id_from_raw(id)
            }
            _ => {
                tracing::warn!("xdns: write to non-synthetic destination");
                return Ok(());
            }
        };
        self.send_queue
            .entry(client_id)
            .or_default()
            .push_back(pkt.payload.to_vec());
        if let Some((resp, actual)) = self.last_query.get(&client_id).cloned() {
            let mut out = Vec::new();
            self.drain_send_queue(client_id, &resp, actual, &mut out);
            for (bytes, addr) in out {
                self.inner
                    .write_packet(UdpPacket {
                        payload: Bytes::from(bytes),
                        source: None,
                        destination: Destination::from_socket(Network::UDP, addr),
                    })
                    .await?;
            }
        }
        Ok(())
    }

    async fn close(&mut self) -> Result<()> {
        if !self.closed {
            self.closed = true;
            self.inner.close().await?;
        }
        Ok(())
    }
}

pub fn WrapClient(conn: Box<dyn PacketConn>, settings: &Value) -> Result<Box<dyn PacketConn>> {
    Validate(settings)?;
    let parsed = parse_settings(settings)?;
    if parsed.resolvers.is_empty() {
        return Err(XrayError::Config("empty resolvers".into()));
    }
    let mut resolvers = Vec::new();
    for r in &parsed.resolvers {
        for addr in &r.addrs {
            resolvers.push(parse_resolver_endpoint(addr, r.tls_allow_insecure)?);
        }
    }
    if resolvers.is_empty() {
        return Err(XrayError::Config("empty resolvers".into()));
    }
    let domains = build_domains(&parsed, &[TYPE_TXT])?;
    if domains.is_empty() {
        return Err(XrayError::Config("empty domains".into()));
    }
    let sends = vec![0u32; resolvers.len()];
    Ok(Box::new(XdnsClient {
        inner: conn,
        client_id: new_client_id(),
        domains,
        extra_poll: parsed.extra_poll,
        resolvers,
        resolver_sends: sends,
        resolver_index: 0,
        frag_id: 0,
        pending: VecDeque::new(),
        tcp_inbox: VecDeque::new(),
        logical_dest: None,
        reqwest_client: None,
        closed: false,
    }))
}

pub fn WrapServer(conn: Box<dyn PacketConn>, settings: &Value) -> Result<Box<dyn PacketConn>> {
    Validate(settings)?;
    let parsed = parse_settings(settings)?;
    let domains = build_domains(&parsed, &[TYPE_A, TYPE_CNAME, TYPE_TXT, TYPE_AAAA])?;
    if domains.is_empty() {
        return Err(XrayError::Config("empty domains".into()));
    }
    Ok(Box::new(XdnsServer {
        inner: conn,
        domains,
        frag: FragManager::new(),
        pending: VecDeque::new(),
        send_queue: HashMap::new(),
        last_query: HashMap::new(),
        closed: false,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tokio::net::UdpSocket;

    struct UdpSockConn {
        socket: UdpSocket,
    }

    impl UdpSockConn {
        async fn bind() -> Self {
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            Self { socket }
        }
        fn local_addr(&self) -> SocketAddr {
            self.socket.local_addr().unwrap()
        }
    }

    #[async_trait]
    impl PacketConn for UdpSockConn {
        async fn read_packet(&mut self) -> Result<UdpPacket> {
            let mut buf = vec![0u8; 65535];
            let (n, from) = self.socket.recv_from(&mut buf).await?;
            let local = self.socket.local_addr()?;
            Ok(UdpPacket {
                payload: Bytes::copy_from_slice(&buf[..n]),
                source: Some(from),
                destination: Destination::from_socket(Network::UDP, local),
            })
        }

        async fn write_packet(&mut self, pkt: UdpPacket) -> Result<()> {
            let dest = pkt
                .destination
                .socket_addr()
                .ok_or_else(|| XrayError::Protocol("test: no socket addr".into()))?;
            self.socket.send_to(&pkt.payload, dest).await?;
            Ok(())
        }
    }

    #[test]
    fn domain_encode_decode_roundtrip() {
        let domain = Domain::new("example.com", 255, 63, &[TYPE_TXT], 0, "").unwrap();
        let data = b"hello xdns domain";
        let encoded = domain.encode(data).unwrap();
        assert!(encoded.ends_with(".example.com."));
        assert_eq!(domain.decode(&encoded).unwrap(), data);

        // Case-insensitive decode
        assert_eq!(domain.decode(&encoded.to_ascii_uppercase()).unwrap(), data);

        // Non-suffix / equal domain rejected.
        assert!(!domain.is_domain("example.com."));
        assert!(!domain.is_domain("notexample.org."));
        assert!(domain.is_domain("abc.example.com."));
    }

    #[test]
    fn domain_cap_matches_go_formula() {
        // Values mirrored from upstream domain.go for a.example.com / 200 / 1.
        let domain = Domain::new("a.example.com", 200, 1, &[TYPE_A], 0, "").unwrap();
        // name.Length = len("a.example.com.") = 14.
        // n = (200-14-1)/2 = 92; left = 1; total = 92;
        // cap = decoded_len(92) = 57.
        assert_eq!(domain.cap, 57);
        let total = encoded_len(domain.cap);
        let len_max = "a.example.com.".len() + 1 + total + total;
        assert_eq!(domain.len_max, len_max);
    }

    #[test]
    fn custom_alphabet_and_validation() {
        let domain = Domain::new(
            "example.com",
            255,
            63,
            &[TYPE_TXT],
            0,
            "0123456789ABCDEFGHIJKLMNOPQRSTUV",
        )
        .unwrap();
        let name = domain.encode(b"data").unwrap();
        assert_eq!(domain.decode(&name).unwrap(), b"data");

        assert!(Domain::new("example.com", 255, 63, &[TYPE_TXT], 0, "short").is_err());
        assert!(
            Domain::new(
                "example.com",
                255,
                63,
                &[TYPE_TXT],
                0,
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            )
            .is_err()
        );
        assert!(Domain::new("a..b", 255, 63, &[TYPE_TXT], 0, "").is_err());
        assert!(Domain::new("example.com", 10, 63, &[TYPE_TXT], 0, "").is_err());
        assert!(Domain::new("example.com", 255, 63, &[], 0, "").is_err());
        assert!(Domain::new("example.com", 255, 63, &[TYPE_TXT], 100, "").is_err());
    }

    #[test]
    fn dns_message_roundtrip_txt() {
        let msg = DnsMessage {
            id: 0x1234,
            flags: FLAG_QR | FLAG_AA,
            questions: vec![DnsQuestion {
                name: "q.example.com.".into(),
                qtype: TYPE_TXT,
                qclass: CLASS_INET,
            }],
            answers: vec![DnsResource {
                name: "q.example.com.".into(),
                rtype: TYPE_TXT,
                class: CLASS_INET,
                ttl: 60,
                rdata: Rdata::Txt(vec![vec![1, 2, 3], vec![4, 5]]),
            }],
            additionals: vec![make_opt(1232)],
        };
        let packed = pack_message(
            msg.id,
            msg.flags,
            &msg.questions,
            &msg.answers,
            &msg.additionals,
        );
        let parsed = unpack_message(&packed).unwrap();
        assert_eq!(parsed.id, msg.id);
        assert_eq!(parsed.flags, msg.flags);
        assert_eq!(parsed.questions, msg.questions);
        assert_eq!(parsed.answers.len(), 1);
        assert_eq!(
            parsed.answers[0].rdata,
            Rdata::Txt(vec![vec![1, 2, 3], vec![4, 5]])
        );
        assert_eq!(parsed.additionals.len(), 1);
        assert_eq!(parsed.additionals[0].rtype, TYPE_OPT);
        assert_eq!(parsed.additionals[0].class, 1232);
    }

    #[test]
    fn validate_rejects_bad_settings() {
        assert!(Validate(&json!({})).is_err());
        assert!(Validate(&json!({"domains": []})).is_err());
        assert!(
            Validate(&json!({
                "domains": [{"names": ["a.example.com"], "types": [16]}],
                "resolvers": [{"addrs": ["udp://127.0.0.1:53"]}],
                "extraPoll": 4
            }))
            .is_err()
        );
        assert!(
            Validate(&json!({
                "domains": [{"names": ["a.example.com"], "types": [16]}],
                "resolvers": [{"addrs": ["ftp://127.0.0.1:53"]}]
            }))
            .is_err()
        );
        assert!(
            Validate(&json!({
                "domains": [{"names": ["a.example.com"], "types": [99]}]
            }))
            .is_err()
        );
        assert!(
            Validate(&json!({
                "domains": [{"names": ["a.example.com"], "types": [16], "alphabet": "bad"}]
            }))
            .is_err()
        );
        assert!(
            Validate(&json!({
                "domains": [{"names": ["a.example.com"], "types": [16]}],
                "resolvers": [{"addrs": ["127.0.0.1:53"]}]
            }))
            .is_ok()
        );
    }

    fn test_settings(server_port: u16) -> Value {
        json!({
            "domains": [{
                "names": ["d.example.com"],
                "lenLimit": 255,
                "labelLimit": 63,
                "types": [16],
                "edns0": 2048
            }],
            "resolvers": [{
                "addrs": [format!("udp://127.0.0.1:{server_port}")],
                "worker": 2
            }],
            "extraPoll": 0
        })
    }

    async fn start_xdns_echo() -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let server_conn = UdpSockConn::bind().await;
        let addr = server_conn.local_addr();
        let settings = test_settings(addr.port());
        let mut server = WrapServer(Box::new(server_conn), &settings).unwrap();
        let handle = tokio::spawn(async move {
            loop {
                let pkt = match server.read_packet().await {
                    Ok(p) => p,
                    Err(_) => break,
                };
                if server
                    .write_packet(UdpPacket {
                        payload: pkt.payload,
                        source: None,
                        destination: pkt.destination,
                    })
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });
        (addr, handle)
    }

    #[tokio::test]
    async fn client_server_loopback_single_and_fragmented() {
        let (server_addr, handle) = start_xdns_echo().await;
        let client_conn = UdpSockConn::bind().await;
        let settings = test_settings(server_addr.port());
        let mut client = WrapClient(Box::new(client_conn), &settings).unwrap();
        let dest: Destination = "udp:1.2.3.4:443".parse().unwrap();

        // Single query/response.
        client
            .write_packet(UdpPacket {
                payload: Bytes::from_static(b"hello xdns"),
                source: None,
                destination: dest.clone(),
            })
            .await
            .unwrap();
        let got = tokio::time::timeout(Duration::from_secs(3), client.read_packet())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&got.payload[..], b"hello xdns");
        assert_eq!(got.destination.to_string(), dest.to_string());

        // Fragmented request (> domain.cap - 12 = ~135 bytes), still fits the
        // large edns0 response budget.
        let big: Vec<u8> = (0..600u32).map(|i| (i * 7) as u8).collect();
        client
            .write_packet(UdpPacket {
                payload: Bytes::copy_from_slice(&big),
                source: None,
                destination: dest.clone(),
            })
            .await
            .unwrap();
        let got = tokio::time::timeout(Duration::from_secs(3), client.read_packet())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&got.payload[..], &big[..]);

        // Multi-fragment large response (> 1500 bytes).
        let huge: Vec<u8> = (0..1500u32).map(|i| (i % 251) as u8).collect();
        client
            .write_packet(UdpPacket {
                payload: Bytes::copy_from_slice(&huge),
                source: None,
                destination: dest.clone(),
            })
            .await
            .unwrap();
        let got = tokio::time::timeout(Duration::from_secs(3), client.read_packet())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&got.payload[..], &huge[..]);

        client.close().await.unwrap();
        handle.abort();
    }

    #[tokio::test]
    async fn server_error_response_for_unknown_domain() {
        let server_conn = UdpSockConn::bind().await;
        let server_addr = server_conn.local_addr();
        let settings = test_settings(server_addr.port());
        let mut server = WrapServer(Box::new(server_conn), &settings).unwrap();

        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        // Build a query for an unrelated domain.
        let query = pack_message(
            0xAAAA,
            FLAG_RD,
            &[DnsQuestion {
                name: "www.other.test.".into(),
                qtype: TYPE_TXT,
                qclass: CLASS_INET,
            }],
            &[],
            &[],
        );
        sock.send_to(&query, server_addr).await.unwrap();

        let server_task = tokio::spawn(async move {
            let _ = server.read_packet().await;
        });
        let mut buf = [0u8; 512];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let msg = unpack_message(&buf[..n]).unwrap();
        assert_eq!(msg.id, 0xAAAA);
        assert!(msg.flags & FLAG_QR != 0);
        assert_eq!(msg.flags & 0x000F, RCODE_NAME_ERROR);
        server_task.abort();
    }
}
