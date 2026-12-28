//! Xray geodata files and rule matchers shared by DNS and routing.

use std::borrow::Cow;
use std::collections::{HashMap, VecDeque};
use std::env;
use std::fs::File;
use std::io::{BufReader, Read, Seek};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use ipnet::IpNet;
use prost::encoding::{DecodeContext, WireType, decode_key, decode_varint, skip_field};
use prost::{Message, decode_length_delimiter};
use regex::Regex;
use xray_common::{Result, XrayError};

const GEOIP: &str = "geoip.dat";
const GEOSITE: &str = "geosite.dat";
const UPSTREAM: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../.cache/xray-upstream");

#[derive(Clone, PartialEq, Message)]
pub struct GeoIPList {
    #[prost(message, repeated, tag = "1")]
    pub Entry: Vec<GeoIP>,
}

#[derive(Clone, PartialEq, Message)]
pub struct GeoIP {
    #[prost(string, tag = "1")]
    pub Code: String,
    #[prost(message, repeated, tag = "2")]
    pub Cidr: Vec<CIDR>,
    #[prost(bool, tag = "3")]
    pub ReverseMatch: bool,
}

#[derive(Clone, PartialEq, Message)]
pub struct CIDR {
    #[prost(bytes = "vec", tag = "1")]
    pub Ip: Vec<u8>,
    #[prost(uint32, tag = "2")]
    pub Prefix: u32,
}

#[derive(Clone, PartialEq, Message)]
pub struct GeoSiteList {
    #[prost(message, repeated, tag = "1")]
    pub Entry: Vec<GeoSite>,
}

#[derive(Clone, PartialEq, Message)]
pub struct GeoSite {
    #[prost(string, tag = "1")]
    pub Code: String,
    #[prost(message, repeated, tag = "2")]
    pub Domain: Vec<Domain>,
}

#[derive(Clone, PartialEq, Message)]
pub struct Domain {
    #[prost(enumeration = "Domain_Type", tag = "1")]
    pub Type: i32,
    #[prost(string, tag = "2")]
    pub Value: String,
    #[prost(message, repeated, tag = "3")]
    pub Attribute: Vec<Domain_Attribute>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
pub enum Domain_Type {
    Domain_Substr = 0,
    Domain_Regex = 1,
    Domain_Domain = 2,
    Domain_Full = 3,
}

#[derive(Clone, PartialEq, Message)]
pub struct Domain_Attribute {
    #[prost(string, tag = "1")]
    pub Key: String,
    #[prost(oneof = "TypedValue", tags = "2, 3")]
    pub TypedValue: Option<TypedValue>,
}

#[derive(Clone, Copy, PartialEq, prost::Oneof)]
pub enum TypedValue {
    #[prost(bool, tag = "2")]
    BoolValue(bool),
    #[prost(int64, tag = "3")]
    IntValue(i64),
}

fn invalid(error: impl std::fmt::Display) -> XrayError {
    XrayError::Config(format!("invalid geodata: {error}"))
}

fn read_length(reader: &mut impl Read) -> Result<usize> {
    let mut bytes = [0; 10];
    for i in 0..bytes.len() {
        reader.read_exact(&mut bytes[i..=i])?;
        if bytes[i] < 128 {
            return decode_length_delimiter(&bytes[..=i]).map_err(invalid);
        }
    }
    Err(invalid("varint overflow"))
}

// Both list types are repeated field 1, with the code as the first field of
// each entry. Seek over unrelated entries instead of decoding every country.
fn read_entry(path: &Path, code: &str) -> Result<Vec<u8>> {
    if code.is_empty() || code.len() > 127 {
        return Err(invalid("expected a non-empty, single-byte length code"));
    }
    let file = File::open(path)?;
    let size = file.metadata()?.len();
    let mut reader = BufReader::with_capacity(64 * 1024, file);
    let mut prefix = [0; 129];
    while reader.stream_position()? < size {
        let mut tag = [0];
        reader.read_exact(&mut tag)?;
        let len = read_length(&mut reader)?;
        let remaining = size - reader.stream_position()?;
        if len == 0 || len as u64 > remaining {
            return Err(invalid(format!("invalid body length {len}")));
        }
        let n = len.min(code.len() + 2);
        reader.read_exact(&mut prefix[..n])?;
        if tag[0] == 0x0a
            && n == code.len() + 2
            && prefix[0] == 0x0a
            && usize::from(prefix[1]) == code.len()
            && &prefix[2..n] == code.as_bytes()
        {
            let mut body = vec![0; len];
            body[..n].copy_from_slice(&prefix[..n]);
            reader.read_exact(&mut body[n..])?;
            return Ok(body);
        }
        reader.seek_relative(i64::try_from(len - n).map_err(invalid)?)?;
    }
    Err(invalid(format!(
        "code {code} not found in {}",
        path.display()
    )))
}

fn bytes_field<'a>(input: &mut &'a [u8]) -> Result<&'a [u8]> {
    let n = decode_length_delimiter(&mut *input).map_err(invalid)?;
    let (field, rest) = input
        .split_at_checked(n)
        .ok_or_else(|| invalid("truncated field"))?;
    *input = rest;
    Ok(field)
}

// Decode a domain at a time. Only the matching values need owned strings;
// attribute values are irrelevant, including false and zero.
fn visit_site(mut entry: &[u8], attrs: &[&str], mut visit: impl FnMut(i32, &str)) -> Result<()> {
    let mut found = vec![false; attrs.len()];
    while !entry.is_empty() {
        let (tag, wire) = decode_key(&mut entry).map_err(invalid)?;
        match (tag, wire) {
            (1, WireType::LengthDelimited) => {
                str::from_utf8(bytes_field(&mut entry)?).map_err(invalid)?;
            }
            (2, WireType::LengthDelimited) => {
                let mut domain = bytes_field(&mut entry)?;
                let mut kind = 0;
                let mut value = "";
                found.fill(false);
                while !domain.is_empty() {
                    let (field, wire) = decode_key(&mut domain).map_err(invalid)?;
                    match (field, wire) {
                        (1, WireType::Varint) => {
                            kind = decode_varint(&mut domain).map_err(invalid)? as i32
                        }
                        (2, WireType::LengthDelimited) => {
                            value = str::from_utf8(bytes_field(&mut domain)?).map_err(invalid)?;
                        }
                        (3, WireType::LengthDelimited) => {
                            let attr = Domain_Attribute::decode(bytes_field(&mut domain)?)
                                .map_err(invalid)?;
                            for (has, want) in found.iter_mut().zip(attrs) {
                                *has |= attr.Key == *want;
                            }
                        }
                        _ => skip_field(wire, field, &mut domain, DecodeContext::default())
                            .map_err(invalid)?,
                    }
                }
                if found.iter().all(|has| *has) {
                    visit(kind, value);
                }
            }
            _ => skip_field(wire, tag, &mut entry, DecodeContext::default()).map_err(invalid)?,
        }
    }
    Ok(())
}

#[derive(Debug, Default, Clone)]
struct IpRanges {
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
}

// Binary search by start address is only sufficient after removing overlaps.
fn merge_ranges<T: Copy + Ord>(ranges: &mut Vec<(T, T)>) {
    ranges.sort_unstable();
    ranges.dedup_by(|next, prev| {
        if next.0 <= prev.1 {
            prev.1 = prev.1.max(next.1);
            true
        } else {
            false
        }
    });
}

fn in_ranges<T: Ord>(ranges: &[(T, T)], ip: T, reverse: bool) -> bool {
    if ranges.is_empty() {
        // A reversed v4-only rule must still reject every IPv6 address.
        return false;
    }
    let i = ranges.partition_point(|(start, _)| *start <= ip);
    (i > 0 && ip <= ranges[i - 1].1) != reverse
}

impl IpRanges {
    fn add(&mut self, net: IpNet) {
        match net {
            IpNet::V4(n) => self.v4.push((n.network().into(), n.broadcast().into())),
            IpNet::V6(n) => self.v6.push((n.network().into(), n.broadcast().into())),
        }
    }

    fn normalize(&mut self) {
        merge_ranges(&mut self.v4);
        merge_ranges(&mut self.v6);
    }

    fn from_geoip(entry: GeoIP) -> Self {
        let mut ranges = Self::default();
        for cidr in entry.Cidr {
            let ip = match cidr.Ip.as_slice() {
                [a, b, c, d] => IpAddr::V4(Ipv4Addr::new(*a, *b, *c, *d)),
                bytes => match <[u8; 16]>::try_from(bytes) {
                    Ok(v6) => IpAddr::V6(Ipv6Addr::from(v6)),
                    Err(_) => continue,
                },
            };
            if let Ok(bits) = u8::try_from(cidr.Prefix)
                && let Ok(net) = IpNet::new(ip, bits)
            {
                ranges.add(net);
            }
        }
        ranges.normalize();
        ranges
    }

    fn matches(&self, ip: IpAddr, reverse: bool) -> bool {
        match ip.to_canonical() {
            IpAddr::V4(v4) => in_ranges(&self.v4, u32::from(v4), reverse),
            IpAddr::V6(v6) => in_ranges(&self.v6, u128::from(v6), reverse),
        }
    }
}

/// IP rules grouped by source and inversion, as in Xray's IP matcher.
#[derive(Clone, Debug)]
pub struct IPMatcher {
    groups: Vec<(Arc<IpRanges>, bool)>,
}

impl IPMatcher {
    pub fn Match(&self, ip: IpAddr) -> bool {
        self.groups
            .iter()
            .any(|(set, reverse)| set.matches(ip, *reverse))
    }

    pub fn AnyMatch(&self, ips: &[IpAddr]) -> bool {
        ips.iter().any(|ip| self.Match(*ip))
    }

    /// True if one group matches every address of a nonempty answer.
    pub fn Matches(&self, ips: &[IpAddr]) -> bool {
        !ips.is_empty()
            && self
                .groups
                .iter()
                .any(|(set, reverse)| ips.iter().all(|ip| set.matches(*ip, *reverse)))
    }

    pub fn FilterIPs(&self, ips: &[IpAddr]) -> (Vec<IpAddr>, Vec<IpAddr>) {
        ips.iter().copied().partition(|ip| self.Match(*ip))
    }

    pub fn SetReverse(&mut self, reverse: bool) {
        for (_, reversed) in &mut self.groups {
            *reversed = reverse;
        }
    }

    pub fn ToggleReverse(&mut self) {
        for (_, reversed) in &mut self.groups {
            *reversed = !*reversed;
        }
    }
}

#[derive(Debug)]
enum CompactHits {
    /// Every matching slot carries rule index 0 (geosite sets): 1 bit per slot.
    ZeroBitset(Box<[u64]>),
    /// Arbitrary rule indices (`compile_domains`).
    Indexed {
        starts: Box<[u32]>,
        values: Box<[u32]>,
    },
}

impl Default for CompactHits {
    fn default() -> Self {
        Self::ZeroBitset(Box::new([]))
    }
}

impl CompactHits {
    fn from_slots(slots: &[Vec<usize>]) -> Self {
        let all_zero = slots.iter().all(|v| v.iter().all(|&id| id == 0));
        if all_zero {
            let mut bits = vec![0u64; slots.len().div_ceil(64)];
            for (idx, ids) in slots.iter().enumerate() {
                if !ids.is_empty() {
                    bits[idx >> 6] |= 1u64 << (idx & 63);
                }
            }
            Self::ZeroBitset(bits.into_boxed_slice())
        } else {
            let mut starts = Vec::with_capacity(slots.len() + 1);
            let total: usize = slots.iter().map(Vec::len).sum();
            let mut values = Vec::with_capacity(total);
            for ids in slots {
                starts.push(values.len() as u32);
                values.extend(ids.iter().map(|&id| id as u32));
            }
            starts.push(values.len() as u32);
            Self::Indexed {
                starts: starts.into_boxed_slice(),
                values: values.into_boxed_slice(),
            }
        }
    }

    #[inline]
    fn visit(&self, slot: usize, hit: &mut impl FnMut(usize) -> bool) -> bool {
        match self {
            Self::ZeroBitset(bits) => {
                let word = bits.get(slot >> 6).copied().unwrap_or(0);
                ((word >> (slot & 63)) & 1 != 0) && hit(0)
            }
            Self::Indexed { starts, values } => {
                let lo = starts[slot] as usize;
                let hi = starts[slot + 1] as usize;
                values[lo..hi].iter().any(|&id| hit(id as usize))
            }
        }
    }
}

#[derive(Debug, Default)]
struct CompactFull {
    bytes: Box<[u8]>,
    offsets: Box<[u32]>,
    hits: CompactHits,
}

impl CompactFull {
    fn from_map(map: HashMap<String, Vec<usize>>) -> Self {
        if map.is_empty() {
            return Self::default();
        }
        let mut entries: Vec<(String, Vec<usize>)> = map.into_iter().collect();
        entries.sort_unstable_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
        let total_bytes: usize = entries.iter().map(|(s, _)| s.len()).sum();
        let mut bytes = Vec::with_capacity(total_bytes);
        let mut offsets = Vec::with_capacity(entries.len() + 1);
        let mut hit_slots = Vec::with_capacity(entries.len());
        for (domain, ids) in entries {
            offsets.push(bytes.len() as u32);
            bytes.extend_from_slice(domain.as_bytes());
            hit_slots.push(ids);
        }
        offsets.push(bytes.len() as u32);
        let hits = CompactHits::from_slots(&hit_slots);
        Self {
            bytes: bytes.into_boxed_slice(),
            offsets: offsets.into_boxed_slice(),
            hits,
        }
    }

    #[inline]
    fn visit(&self, name: &str, hit: &mut impl FnMut(usize) -> bool) -> bool {
        let count = self.offsets.len().saturating_sub(1);
        if count == 0 {
            return false;
        }
        let target = name.as_bytes();
        let mut lo = 0usize;
        let mut hi = count;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let s = self.offsets[mid] as usize;
            let e = self.offsets[mid + 1] as usize;
            match self.bytes[s..e].cmp(target) {
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
                std::cmp::Ordering::Equal => return self.hits.visit(mid, hit),
            }
        }
        false
    }
}

/// BFS-ordered Compressed Sparse Row (CSR) suffix trie.
/// Every edge `e` (`0..E`) implicitly targets BFS node `e + 1`, so each node
/// costs only 4 bytes (`child_starts`) + 4 bytes (`label_offsets`) + raw label
/// bytes + 1 hit bit (for geosites).
#[derive(Debug, Default)]
struct CompactSuffix {
    labels: Box<[u8]>,
    label_offsets: Box<[u32]>,
    child_starts: Box<[u32]>,
    hits: CompactHits,
}

impl CompactSuffix {
    fn from_builder(nodes: Vec<SuffixBuildNode>) -> Self {
        if nodes.is_empty() {
            return Self::default();
        }
        let num_nodes = nodes.len();
        let num_edges = num_nodes - 1;
        let mut child_starts = Vec::with_capacity(num_nodes + 1);
        let mut label_offsets = Vec::with_capacity(num_edges + 1);
        let mut labels = Vec::new();
        let mut hit_slots: Vec<Vec<usize>> = Vec::with_capacity(num_nodes);

        let mut nodes: Vec<Option<SuffixBuildNode>> = nodes.into_iter().map(Some).collect();
        let mut queue = VecDeque::with_capacity(num_nodes);
        queue.push_back(0usize);

        let mut edges_so_far = 0u32;
        while let Some(old_idx) = queue.pop_front() {
            let node = nodes[old_idx].take().expect("trie is a tree");
            child_starts.push(edges_so_far);
            hit_slots.push(node.hits);

            let mut children: Vec<(Box<str>, usize)> = node.children.into_iter().collect();
            children.sort_unstable_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
            for (label, next_old_idx) in children {
                label_offsets.push(labels.len() as u32);
                labels.extend_from_slice(label.as_bytes());
                queue.push_back(next_old_idx);
                edges_so_far += 1;
            }
        }
        child_starts.push(edges_so_far);
        label_offsets.push(labels.len() as u32);
        let hits = CompactHits::from_slots(&hit_slots);
        Self {
            labels: labels.into_boxed_slice(),
            label_offsets: label_offsets.into_boxed_slice(),
            child_starts: child_starts.into_boxed_slice(),
            hits,
        }
    }

    #[inline]
    fn visit(&self, name: &str, hit: &mut impl FnMut(usize) -> bool) -> bool {
        if self.child_starts.len() <= 1 {
            return false;
        }
        let mut node = 0usize;
        for label in name.rsplit('.') {
            let mut lo = self.child_starts[node] as usize;
            let mut hi = self.child_starts[node + 1] as usize;
            let target = label.as_bytes();
            let mut found = None;
            while lo < hi {
                let mid = lo + (hi - lo) / 2;
                let s = self.label_offsets[mid] as usize;
                let e = self.label_offsets[mid + 1] as usize;
                match self.labels[s..e].cmp(target) {
                    std::cmp::Ordering::Less => lo = mid + 1,
                    std::cmp::Ordering::Greater => hi = mid,
                    std::cmp::Ordering::Equal => {
                        found = Some(mid);
                        break;
                    }
                }
            }
            let Some(edge) = found else {
                break;
            };
            node = edge + 1;
            if self.hits.visit(node, hit) {
                return true;
            }
        }
        false
    }
}

#[derive(Default)]
struct SuffixBuildNode {
    children: HashMap<Box<str>, usize>,
    hits: Vec<usize>,
}

#[derive(Default)]
struct DomainMatcherBuilder {
    full: HashMap<String, Vec<usize>>,
    suffix: Vec<SuffixBuildNode>,
    substr: Vec<(String, usize)>,
    regex: Vec<(Regex, usize)>,
    sites: Vec<(Arc<DomainMatcher>, usize)>,
}

impl DomainMatcherBuilder {
    fn add(&mut self, kind: Domain_Type, value: &str, index: usize) -> Result<()> {
        match kind {
            Domain_Type::Domain_Full => self
                .full
                .entry(lowercase(value).into_owned())
                .or_default()
                .push(index),
            Domain_Type::Domain_Substr => self
                .substr
                .push((lowercase(value).into_owned(), index)),
            Domain_Type::Domain_Regex => self
                .regex
                .push((Regex::new(value).map_err(invalid)?, index)),
            Domain_Type::Domain_Domain => {
                if self.suffix.is_empty() {
                    self.suffix.push(SuffixBuildNode::default());
                }
                let mut node = 0;
                for label in lowercase(value).rsplit('.') {
                    node = match self.suffix[node].children.get(label) {
                        Some(&next) => next,
                        None => {
                            let next = self.suffix.len();
                            self.suffix[node].children.insert(label.into(), next);
                            self.suffix.push(SuffixBuildNode::default());
                            next
                        }
                    };
                }
                self.suffix[node].hits.push(index);
            }
        }
        Ok(())
    }

    fn finish(self) -> DomainMatcher {
        DomainMatcher {
            full: CompactFull::from_map(self.full),
            suffix: CompactSuffix::from_builder(self.suffix),
            substr: self.substr.into_boxed_slice(),
            regex: self.regex.into_boxed_slice(),
            sites: self.sites.into_boxed_slice(),
        }
    }
}

/// A compiled set of rules. DNS can retrieve the original rule indices, while
/// routing can stop at the first match without allocating a result vector.
#[derive(Debug, Default)]
pub struct DomainMatcher {
    full: CompactFull,
    suffix: CompactSuffix,
    substr: Box<[(String, usize)]>,
    regex: Box<[(Regex, usize)]>,
    sites: Box<[(Arc<DomainMatcher>, usize)]>,
}

#[inline]
fn lowercase(input: &str) -> Cow<'_, str> {
    if input.bytes().all(|b| b.is_ascii() && !b.is_ascii_uppercase()) {
        Cow::Borrowed(input)
    } else if input.chars().any(char::is_uppercase) {
        Cow::Owned(input.to_lowercase())
    } else {
        Cow::Borrowed(input)
    }
}

impl DomainMatcher {
    fn visit(&self, input: &str, name: &str, mut hit: impl FnMut(usize) -> bool) -> bool {
        fn any_hit(_: usize) -> bool {
            true
        }
        if self.full.visit(name, &mut hit) {
            return true;
        }
        if self.suffix.visit(name, &mut hit) {
            return true;
        }
        self.substr.iter().any(|(s, i)| name.contains(s) && hit(*i))
            || self
                .regex
                .iter()
                .any(|(re, i)| re.is_match(input) && hit(*i))
            || self
                .sites
                .iter()
                .any(|(site, i)| site.visit(input, name, any_hit) && hit(*i))
    }

    pub fn MatchAny(&self, domain: &str) -> bool {
        self.visit(domain, &lowercase(domain), |_| true)
    }

    pub fn Match(&self, domain: &str) -> Vec<usize> {
        let mut hits = Vec::new();
        self.visit(domain, &lowercase(domain), |index| {
            hits.push(index);
            false
        });
        hits
    }
}

#[derive(Debug, Hash, PartialEq, Eq)]
struct Selector {
    file: PathBuf,
    code: String,
    attrs: String,
}

fn external(rule: &str) -> Result<(&str, &str)> {
    rule.split_once(':')
        .filter(|(file, _)| !file.is_empty())
        .ok_or_else(|| invalid(format!("expected file:code in {rule:?}")))
}

fn inversion(rule: &str) -> (&str, bool) {
    let stripped = rule.trim_start_matches('!');
    (stripped, (rule.len() - stripped.len()) % 2 == 1)
}

fn site_rule(rule: &str) -> Option<&str> {
    rule.strip_prefix("ext:")
        .or_else(|| rule.strip_prefix("ext-site:"))
        .or_else(|| rule.strip_prefix("ext-domain:"))
}

fn custom_domain(rule: &str, default: Domain_Type) -> Result<(Domain_Type, Cow<'_, str>)> {
    let (kind, pattern) = match rule.split_once(':') {
        Some(("full", s)) => (Domain_Type::Domain_Full, s),
        Some(("domain", s)) => (Domain_Type::Domain_Domain, s),
        Some(("regexp", s)) => (Domain_Type::Domain_Regex, s),
        Some(("keyword", s)) => (Domain_Type::Domain_Substr, s),
        Some(("dotless", s)) => {
            if s.contains('.') {
                return Err(invalid("dotless rule cannot contain a dot"));
            }
            let pattern = if s.is_empty() {
                Cow::Borrowed("^[^.]*$")
            } else {
                Cow::Owned(format!("^[^.]*{s}[^.]*$"))
            };
            return Ok((Domain_Type::Domain_Regex, pattern));
        }
        _ => (default, rule),
    };
    Ok((kind, Cow::Borrowed(pattern)))
}

/// Compiled sets are shared by all consumers of this loader. No files are
/// required until the first rule referencing an asset is compiled.
#[derive(Debug)]
pub struct GeoDataLoader {
    dirs: Vec<PathBuf>,
    ips: Mutex<HashMap<Selector, Arc<IpRanges>>>,
    sites: Mutex<HashMap<Selector, Arc<DomainMatcher>>>,
}

impl Default for GeoDataLoader {
    fn default() -> Self {
        let mut dirs = Vec::new();
        if let Some(dir) =
            env::var_os("XRAY_LOCATION_ASSET").or_else(|| env::var_os("xray.location.asset"))
        {
            dirs.push(dir.into());
        }
        if let Ok(exe) = env::current_exe()
            && let Some(parent) = exe.parent()
        {
            dirs.push(parent.to_owned());
        }
        dirs.extend([
            PathBuf::from(".cache/xray-upstream"),
            PathBuf::from(UPSTREAM),
            PathBuf::from("/usr/local/share/xray"),
        ]);
        Self::new(dirs)
    }
}

impl GeoDataLoader {
    fn new(dirs: Vec<PathBuf>) -> Self {
        Self {
            dirs,
            ips: Mutex::default(),
            sites: Mutex::default(),
        }
    }

    /// Restrict relative asset lookups to an explicit directory.
    pub fn from_dir(dir: impl Into<PathBuf>) -> Self {
        Self::new(vec![dir.into()])
    }

    /// Clear cached matchers so replaced asset files are reloaded on next lookup.
    pub fn reload(&self) {
        self.ips.lock().unwrap_or_else(|e| e.into_inner()).clear();
        self.sites.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }

    fn selector(&self, file: &str, code: &str, attrs: &str) -> Result<Selector> {
        let path = self
            .dirs
            .iter()
            .map(|dir| dir.join(file))
            .find(|p| p.is_file())
            .ok_or_else(|| XrayError::Config(format!("geodata asset {file:?} not found")))?;
        Ok(Selector {
            file: path,
            code: code.to_uppercase(),
            attrs: attrs.to_lowercase(),
        })
    }

    fn ip_set(&self, rule: &str) -> Result<(Arc<IpRanges>, bool)> {
        let (rule, inverse) = inversion(rule);
        let (file, raw) = if let Some(ext) = rule
            .strip_prefix("ext:")
            .or_else(|| rule.strip_prefix("ext-ip:"))
        {
            external(ext)?
        } else {
            (GEOIP, rule.strip_prefix("geoip:").unwrap_or(rule))
        };
        let (code, reverse) = inversion(raw);
        let key = self.selector(file, code, "")?;
        let mut cache = self.ips.lock().map_err(|_| invalid("IP cache poisoned"))?;
        let ranges = match cache.entry(key) {
            std::collections::hash_map::Entry::Occupied(e) => Arc::clone(e.get()),
            std::collections::hash_map::Entry::Vacant(e) => {
                let data = read_entry(&e.key().file, &e.key().code)?;
                let entry = GeoIP::decode(data.as_slice()).map_err(invalid)?;
                Arc::clone(e.insert(Arc::new(IpRanges::from_geoip(entry))))
            }
        };
        Ok((ranges, inverse ^ reverse))
    }

    /// Compile a country code, `geoip:code`, or `ext-ip:file:code` rule.
    pub fn geoip(&self, rule: &str) -> Result<IPMatcher> {
        Ok(IPMatcher {
            groups: vec![self.ip_set(rule)?],
        })
    }

    /// Compile IP literals, CIDRs and GeoIP references. Xray inverts the
    /// union of all negated CIDRs separately from the union of negated sites.
    pub fn compile_ips(&self, rules: &[impl AsRef<str>]) -> Result<IPMatcher> {
        if rules.is_empty() {
            return Err(invalid("empty IP rule list"));
        }
        let mut custom = [IpRanges::default(), IpRanges::default()];
        let mut geo: [Option<Arc<IpRanges>>; 2] = [None, None];
        for rule in rules {
            let (raw, inverse) = inversion(rule.as_ref());
            if raw.starts_with("geoip:") || raw.starts_with("ext:") || raw.starts_with("ext-ip:") {
                let (ranges, reverse) = self.ip_set(rule.as_ref())?;
                let group = &mut geo[usize::from(reverse)];
                if let Some(current) = group {
                    if !Arc::ptr_eq(current, &ranges) {
                        let set = Arc::make_mut(current);
                        set.v4.extend_from_slice(&ranges.v4);
                        set.v6.extend_from_slice(&ranges.v6);
                    }
                } else {
                    *group = Some(ranges);
                }
            } else {
                let net = if let Some((_, prefix)) = raw.split_once('/')
                    && !prefix.is_empty()
                {
                    raw.parse::<IpNet>().map_err(invalid)?
                } else {
                    IpNet::from(
                        raw.strip_suffix('/')
                            .unwrap_or(raw)
                            .parse::<IpAddr>()
                            .map_err(invalid)?,
                    )
                };
                custom[usize::from(inverse)].add(net);
            }
        }
        let mut groups = Vec::new();
        for (i, mut set) in custom.into_iter().enumerate() {
            if !set.v4.is_empty() || !set.v6.is_empty() {
                set.normalize();
                groups.push((Arc::new(set), i != 0));
            }
        }
        for (i, set) in geo.into_iter().enumerate() {
            if let Some(mut set) = set {
                if let Some(combined) = Arc::get_mut(&mut set) {
                    combined.normalize();
                }
                groups.push((set, i != 0));
            }
        }
        Ok(IPMatcher { groups })
    }

    /// Compile a site code or a `geosite:`/`ext-site:` reference. `@!cn`
    /// selects a literal `!cn` attribute, not the absence of `cn`.
    pub fn geosite(&self, rule: &str) -> Result<Arc<DomainMatcher>> {
        let (file, raw) = match site_rule(rule) {
            Some(ext) => external(ext)?,
            None => (GEOSITE, rule.strip_prefix("geosite:").unwrap_or(rule)),
        };
        if raw.ends_with('@') || raw.contains("@@") {
            return Err(invalid("empty attribute"));
        }
        let (code, attrs) = raw.split_once('@').unwrap_or((raw, ""));
        let key = self.selector(file, code, attrs)?;
        let mut cache = self
            .sites
            .lock()
            .map_err(|_| invalid("site cache poisoned"))?;
        if let Some(matcher) = cache.get(&key) {
            return Ok(Arc::clone(matcher));
        }
        let data = read_entry(&key.file, &key.code)?;
        let attrs: Vec<_> = key.attrs.split_terminator('@').collect();
        let mut builder = DomainMatcherBuilder::default();
        visit_site(&data, &attrs, |kind, value| {
            // Invalid patterns in an external list are ignored by Xray.
            if let Ok(kind) = Domain_Type::try_from(kind) {
                let _ = builder.add(kind, value, 0);
            }
        })?;
        let matcher = Arc::new(builder.finish());
        cache.insert(key, Arc::clone(&matcher));
        Ok(matcher)
    }

    /// Compile a mixture of geosite and custom rules, preserving input indices.
    pub fn compile_domains(
        &self,
        rules: &[impl AsRef<str>],
        default: Domain_Type,
    ) -> Result<DomainMatcher> {
        if rules.is_empty() {
            return Err(invalid("empty domain rule list"));
        }
        let mut builder = DomainMatcherBuilder::default();
        for (index, rule) in rules.iter().enumerate() {
            let rule = rule.as_ref();
            if rule.starts_with("geosite:") || site_rule(rule).is_some() {
                builder.sites.push((self.geosite(rule)?, index));
            } else {
                let (kind, value) = custom_domain(rule, default)?;
                builder.add(kind, &value, index)?;
            }
        }
        Ok(builder.finish())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::tempdir;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn official() -> GeoDataLoader {
        GeoDataLoader::from_dir(UPSTREAM)
    }

    #[test]
    fn ip_matcher_networks_hosts_and_overlaps() {
        let matcher = GeoDataLoader::default()
            .compile_ips(&[
                "0.0.0.0/8",
                "10.0.0.0/8",
                "100.64.0.0/10",
                "127.0.0.0/8",
                "169.254.0.0/16",
                "172.16.0.0/12",
                "192.0.0.0/24",
                "192.0.2.0/24",
                "192.168.0.0/16",
                "192.18.0.0/15",
                "198.51.100.0/24",
                "203.0.113.0/24",
                "8.8.8.8/32",
                "91.108.4.0/16",
                "98.108.20.0/22",
                "98.108.20.0/23",
                "98.108.21.7",
                "2001:db8::/32",
                "2001:db8:10::/48",
            ])
            .unwrap();
        for (addr, expected) in [
            ("192.168.1.1", true),
            ("192.0.0.0", true),
            ("192.0.1.0", false),
            ("0.1.0.0", true),
            ("1.0.0.1", false),
            ("8.8.8.7", false),
            ("8.8.8.8", true),
            ("2001:cdba::3257:9652", false),
            ("91.108.255.254", true),
            ("98.108.22.11", true),
            ("98.108.25.0", false),
            ("2001:db8:ffff::1", true),
            ("::ffff:8.8.8.8", true),
        ] {
            assert_eq!(matcher.Match(ip(addr)), expected, "{addr}");
        }
    }

    #[test]
    fn full_prefixes_and_reversal_stay_in_their_address_family() {
        let loader = GeoDataLoader::default();
        for (rule, v4) in [("0.0.0.0/0", true), ("::0/0", false)] {
            let matcher = loader.compile_ips(&[rule]).unwrap();
            for addr in [
                "192.168.1.1",
                "0.0.0.0",
                "255.255.255.255",
                "2001:cdba::3257:9652",
                "::0",
                "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            ] {
                assert_eq!(
                    matcher.Match(ip(addr)),
                    ip(addr).is_ipv4() == v4,
                    "{rule} {addr}"
                );
            }
        }
        for dual_stack in [true, false] {
            let mut rules = vec!["8.8.8.8/32", "91.108.4.0/16"];
            if dual_stack {
                rules.push("fe80::");
            }
            let mut matcher = loader.compile_ips(&rules).unwrap();
            matcher.SetReverse(true);
            assert!(!matcher.Match(ip("8.8.8.8")));
            assert!(!matcher.Match(ip("91.108.255.254")));
            assert_eq!(matcher.Match(ip("2001:cdba::3257:9652")), dual_stack);
            matcher.ToggleReverse();
            assert!(matcher.Match(ip("8.8.8.8")));
        }
        let negative = loader.compile_ips(&["!8.8.8.8/32", "!9.9.9.9"]).unwrap();
        assert!(negative.Match(ip("1.1.1.1")));
        assert!(!negative.Match(ip("8.8.8.8")));
        assert!(!negative.Match(ip("9.9.9.9")));
        assert!(!negative.Match(ip("2001:cdba::3257:9652")));
    }

    #[test]
    fn filter_dns_answers() {
        let matcher = GeoDataLoader::default()
            .compile_ips(&["8.8.8.8/32", "91.108.4.0/16", "2001:4860:4860::8888/128"])
            .unwrap();
        let yes = ["8.8.8.8", "91.108.255.254", "2001:4860:4860::8888"].map(ip);
        let no = ["1.1.1.1", "2001:db8::1"].map(ip);
        assert!(!matcher.AnyMatch(&[]));
        assert!(!matcher.Matches(&[]));
        assert!(!matcher.AnyMatch(&no));
        assert!(matcher.Matches(&yes));
        let mixed = [yes[0], yes[1], no[0], yes[2], no[1]];
        assert!(matcher.AnyMatch(&mixed));
        assert!(!matcher.Matches(&mixed));
        assert_eq!(matcher.FilterIPs(&mixed), (yes.to_vec(), no.to_vec()));
    }

    #[test]
    fn official_geoip_codes_and_reverse_syntax() {
        let loader = official();
        let cn = loader.geoip("geoip:cn").unwrap();
        assert!(!cn.Match(ip("8.8.8.8")));
        assert!(cn.Match(ip("223.5.5.5")));
        assert!(loader.geoip("RU").unwrap().Match(ip("2a02:6b8::feed:0ff")));
        assert!(loader.geoip("private").unwrap().Match(ip("192.168.10.1")));
        for (rule, reverse) in [
            ("!192.168.0.0/24", true),
            ("!!192.168.0.0/24", false),
            ("!!!192.168.0.0/24", true),
            ("!!!!192.168.0.0/24", false),
            ("geoip:cn", false),
            ("!geoip:cn", true),
            ("!!geoip:cn", false),
            ("geoip:!cn", true),
            ("geoip:!!cn", false),
            ("!geoip:!cn", false),
            ("!!geoip:!cn", true),
            ("!geoip:!!cn", true),
            ("ext:geoip.dat:!!!cn", true),
            ("ext-ip:geoip.dat:!cn", true),
            ("ext:geoip.dat:!!cn", false),
        ] {
            let matcher = loader.compile_ips(&[rule]).unwrap();
            assert_eq!(matcher.Match(ip("8.8.8.8")), reverse, "{rule}");
        }
        let mixed = loader
            .compile_ips(&[
                "geoip:ru",
                "geoip:cn",
                "ext:geoip.dat:ir",
                "ext-ip:geoip.dat:!ir",
                "192.168.0.1",
                "fe80::/64",
                "fe80::",
            ])
            .unwrap();
        assert!(mixed.Matches(&[ip("223.5.5.5"), ip("2a02:6b8::feed:0ff")]));
        for rule in [
            "",
            "!",
            "geoip:",
            "geoip:!",
            "ext::cn",
            "ext-ip:missing",
            "192.168.0.0/33",
            "fe80::/129",
            "2001:db8::/x",
        ] {
            assert!(loader.compile_ips(&[rule]).is_err(), "{rule}");
        }
    }

    #[test]
    fn official_domains_preserve_rule_indices_across_threads() {
        let loader = official();
        let matcher = loader
            .compile_domains(
                &[
                    "full:example.com",
                    "domain:example.com",
                    "keyword:exam",
                    r"regexp:^ex.*\.org$",
                    "keyword:exam",
                    "geosite:cn",
                    "full:only.full.test",
                ],
                Domain_Type::Domain_Substr,
            )
            .unwrap();
        let cases: &[(&str, &[usize])] = &[
            ("example.com", &[0, 1, 2, 4]),
            ("www.example.com", &[1, 2, 4]),
            ("exam.net", &[2, 4]),
            ("example.org", &[2, 3, 4]),
            ("163.com", &[5]),
            ("www.163.com", &[5]),
            ("only.full.test", &[6]),
            ("nomatch.test", &[]),
        ];
        let check = || {
            for &(name, want) in cases {
                let mut hits = matcher.Match(name);
                hits.sort_unstable();
                assert_eq!(hits, want, "{name}");
                hits.fill(usize::MAX);
            }
        };
        check();
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    for _ in 0..500 {
                        check();
                    }
                });
            }
        });
        let mixed = loader
            .compile_domains(&["geosite:cn", "full:163.com"], Domain_Type::Domain_Domain)
            .unwrap();
        let mut hits = mixed.Match("163.com");
        hits.sort_unstable();
        assert_eq!(hits, [0, 1]);
        assert!(loader.geosite("CN").unwrap().MatchAny("www.163.com"));
        let external = loader
            .compile_domains(
                &[
                    "geosite:geolocation-!cn",
                    "geosite:cn@!cn",
                    "ext:geosite.dat:geolocation-!cn",
                    "ext:geosite.dat:cn@!cn",
                    "ext-site:geosite.dat:geolocation-!cn",
                    "ext-site:geosite.dat:cn@!cn",
                    "domain:google.com",
                ],
                Domain_Type::Domain_Domain,
            )
            .unwrap();
        assert!(external.MatchAny("www.google.com"));
    }

    #[test]
    fn custom_domain_rules_use_label_boundaries_and_case_sensitive_regexes() {
        let loader = GeoDataLoader::default();
        let matcher = loader
            .compile_domains(
                &[
                    "full:Example.com",
                    "domain:example.com",
                    "dotless:printer",
                    "regexp:^UPPER$",
                    "KEYword",
                ],
                Domain_Type::Domain_Substr,
            )
            .unwrap();
        assert_eq!(matcher.Match("example.com"), [0, 1]);
        assert_eq!(matcher.Match("a.Example.COM"), [1]);
        assert!(!matcher.MatchAny("notexample.com"));
        assert!(!matcher.MatchAny("example.com.evil"));
        assert!(matcher.MatchAny("printer2"));
        assert!(!matcher.MatchAny("printer2.net"));
        assert!(matcher.MatchAny("UPPER"));
        assert!(!matcher.MatchAny("upper"));
        assert!(matcher.MatchAny("akeyword.test"));
        let dotless = loader
            .compile_domains(&["dotless:"], Domain_Type::Domain_Domain)
            .unwrap();
        assert!(dotless.MatchAny("localhost"));
        assert!(!dotless.MatchAny("a.b"));
        for bad in [
            "regexp:[",
            "dotless:a.b",
            "geosite:cn@",
            "geosite:cn@@ads",
            "geosite:",
            "ext-site::cn",
        ] {
            assert!(
                loader
                    .compile_domains(&[bad], Domain_Type::Domain_Full)
                    .is_err(),
                "{bad}"
            );
        }
    }

    fn domain(kind: Domain_Type, value: impl Into<String>, attrs: &[&str]) -> Domain {
        Domain {
            Type: kind as i32,
            Value: value.into(),
            Attribute: attrs
                .iter()
                .map(|key| Domain_Attribute {
                    Key: key.to_string(),
                    TypedValue: Some(if *key == "cn" {
                        TypedValue::BoolValue(false)
                    } else {
                        TypedValue::IntValue(0)
                    }),
                })
                .collect(),
        }
    }

    #[test]
    fn site_requires_every_attribute_including_literal_bang_keys() {
        let dir = tempdir().unwrap();
        let list = GeoSiteList {
            Entry: vec![GeoSite {
                Code: "TEST".into(),
                Domain: vec![
                    domain(Domain_Type::Domain_Domain, "a.test", &["cn", "ads"]),
                    domain(Domain_Type::Domain_Full, "b.test", &["!cn", "ads"]),
                    domain(Domain_Type::Domain_Substr, "keyword", &[]),
                    domain(Domain_Type::Domain_Regex, "[", &[]),
                    domain(Domain_Type::Domain_Regex, "^host[0-9]+$", &["cn"]),
                ],
            }],
        };
        fs::write(dir.path().join("custom.dat"), list.encode_to_vec()).unwrap();
        let loader = GeoDataLoader::from_dir(dir.path());
        let site = loader.geosite("ext-domain:custom.dat:test@CN@ads").unwrap();
        assert!(site.MatchAny("sub.a.test"));
        assert!(!site.MatchAny("b.test"));
        assert!(!site.MatchAny("host42"));
        let site = loader.geosite("ext:custom.dat:test@!cn").unwrap();
        assert!(site.MatchAny("b.test"));
        assert!(!site.MatchAny("sub.b.test"));
        assert!(!site.MatchAny("keyword"));
        let all = loader.geosite("ext-site:custom.dat:test").unwrap();
        assert!(all.MatchAny("host42"));
        assert!(all.MatchAny("somekeyword.test"));
        assert!(!all.MatchAny("unrelated.test"));
    }

    #[test]
    fn external_geoip_skips_bad_networks_and_preserves_family() {
        let dir = tempdir().unwrap();
        let data = GeoIPList {
            Entry: vec![GeoIP {
                Code: "TEST".into(),
                Cidr: vec![
                    CIDR {
                        Ip: vec![10, 5, 6, 7],
                        Prefix: 8,
                    },
                    CIDR {
                        Ip: vec![192, 168, 0, 0],
                        Prefix: 256,
                    },
                    CIDR {
                        Ip: vec![0; 16],
                        Prefix: 129,
                    },
                    CIDR {
                        Ip: vec![0; 7],
                        Prefix: 0,
                    },
                ],
                ReverseMatch: false,
            }],
        };
        fs::write(dir.path().join("custom.dat"), data.encode_to_vec()).unwrap();
        let loader = GeoDataLoader::from_dir(dir.path());
        let positive = loader.geoip("ext:custom.dat:test").unwrap();
        let negative = loader.geoip("ext-ip:custom.dat:!test").unwrap();
        assert!(positive.Match(ip("10.255.0.1")));
        assert!(!negative.Match(ip("10.255.0.1")));
        assert!(!positive.Match(ip("192.168.3.4")));
        assert!(negative.Match(ip("192.168.3.4")));
        assert!(!negative.Match(ip("2001:db8::1")));
        assert!(loader.geoip("ext:custom.dat:missing").is_err());
    }

    #[test]
    fn file_rejects_bad_tags_overflow_and_oversized_entries() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("invalid.dat");
        for payload in [
            &b"\x12\x06\x0a\x04TEST"[..],
            b"\x08\x06\x0a\x04TEST",
            b"\x0a\x06\x1a\x04TEST",
            b"\x0a\x06\x08\x04TEST",
            b"\x0a\x86\x80\x80\x80\x80\x80\x80\x80\x80\x02\x0a\x04TEST",
            b"\x0a\x03\x0a\x01A\x0a\x80\x80\x80\x80\x04\x0a\x04TEST",
        ] {
            fs::write(&path, payload).unwrap();
            assert!(read_entry(&path, "TEST").is_err(), "{payload:?}");
        }
    }

    fn field(tag: u8, value: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        prost::encode_length_delimiter(value.len(), &mut out).unwrap();
        out.extend_from_slice(value);
        out
    }

    fn decoded(data: &[u8], attrs: &[&str]) -> Result<Vec<(i32, String)>> {
        let mut hits = vec![];
        visit_site(data, attrs, |kind, value| {
            hits.push((kind, value.to_owned()))
        })?;
        Ok(hits)
    }

    #[test]
    fn site_decoder_handles_unknown_fields_last_value_and_invalid_encodings() {
        for (raw, kind, value) in [
            (
                &b"\x08\x03\x4d\x01\x00\x00\x00\x12\x05a.com"[..],
                3,
                "a.com",
            ),
            (b"\x12\x05a.com\x08\x03\x12\x05b.com", 3, "b.com"),
            (b"\x08\x03\x12\x05a.com\x08\x01", 1, "a.com"),
            (b"\x0a\x01x\x12\x05a.com", 0, "a.com"),
            (b"\x08\x02\x1a\x04\x0a\x02cn", 2, ""),
        ] {
            assert_eq!(
                decoded(&field(0x12, raw), &[]).unwrap(),
                [(kind, value.to_owned())]
            );
        }
        let attrs = field(0x12, b"\x12\x05a.com\x1a\x09\x0a\x02cn\x0a\x03ads");
        assert_eq!(
            decoded(&attrs, &["ads"]).unwrap(),
            [(0, "a.com".to_owned())]
        );
        assert!(decoded(&attrs, &["cn"]).unwrap().is_empty());
        for malformed in [
            &b"\x12\x0f\x08\x03\x12\x0bexample"[..],
            b"\x12\x03\x12\x01\xff",
            b"\x12\x05\x1a\x03\x0a\x01\xff",
            b"\x80\x80\x80\x80\x10\x01",
            b"\x2c",
        ] {
            assert!(decoded(malformed, &[]).is_err(), "{malformed:?}");
        }
    }

    #[test]
    fn official_site_decoder_agrees_with_prost() {
        let data = fs::read(Path::new(UPSTREAM).join(GEOSITE)).unwrap();
        let mut rest = data.as_slice();
        while !rest.is_empty() {
            assert_eq!(
                decode_key(&mut rest).unwrap(),
                (1, WireType::LengthDelimited)
            );
            let entry = bytes_field(&mut rest).unwrap();
            let site = GeoSite::decode(entry).unwrap();
            let mut queries = std::collections::HashSet::from(["none"]);
            for d in &site.Domain {
                queries.extend(d.Attribute.iter().map(|a| a.Key.as_str()));
            }
            let compare = |attrs: &[&str]| {
                let mut want = site.Domain.iter().filter(|d| {
                    attrs
                        .iter()
                        .all(|key| d.Attribute.iter().any(|a| a.Key == *key))
                });
                visit_site(entry, attrs, |kind, value| {
                    let d = want.next().unwrap();
                    assert_eq!(
                        (kind, value),
                        (d.Type, d.Value.as_str()),
                        "{} {attrs:?}",
                        site.Code
                    );
                })
                .unwrap();
                assert!(want.next().is_none(), "{} {attrs:?}", site.Code);
            };
            compare(&[]);
            for attr in queries {
                compare(&[attr]);
                if attr != "none" {
                    compare(&[attr, "none"]);
                }
            }
        }
    }

    #[test]
    fn large_fields_cross_read_boundaries_and_long_codes_are_skipped() {
        let mut domains: Vec<_> = (0..12000)
            .map(|i| {
                domain(
                    Domain_Type::Domain_Domain,
                    format!("host{i}.{}.example.com", "y".repeat(i % 30)),
                    if i % 3 == 0 { &["cn"] } else { &[] },
                )
            })
            .collect();
        domains.insert(
            8000,
            domain(Domain_Type::Domain_Regex, "a".repeat(100_000), &[]),
        );
        let long = "Z".repeat(70_000);
        let list = GeoSiteList {
            Entry: vec![
                GeoSite {
                    Code: "FIRST".into(),
                    Domain: vec![domain(Domain_Type::Domain_Full, "first.com", &[])],
                },
                GeoSite {
                    Code: long.clone(),
                    Domain: vec![domain(Domain_Type::Domain_Full, "huge.com", &[])],
                },
                GeoSite {
                    Code: "BIG".into(),
                    Domain: domains,
                },
            ],
        };
        let dir = tempdir().unwrap();
        let path = dir.path().join("big.dat");
        let bytes = list.encode_to_vec();
        fs::write(&path, &bytes).unwrap();
        assert_eq!(
            decoded(&read_entry(&path, "FIRST").unwrap(), &[]).unwrap(),
            [(3, "first.com".into())]
        );
        assert!(read_entry(&path, &long).is_err());
        let entry = read_entry(&path, "BIG").unwrap();
        assert_eq!(GeoSite::decode(entry.as_slice()).unwrap(), list.Entry[2]);
        for attrs in [&[][..], &["cn"][..]] {
            let expected: Vec<_> = list.Entry[2]
                .Domain
                .iter()
                .filter(|d| attrs.is_empty() || !d.Attribute.is_empty())
                .map(|d| (d.Type, d.Value.clone()))
                .collect();
            assert_eq!(decoded(&entry, attrs).unwrap(), expected);
        }
        for cut in [30_000, bytes.len() - 150_000, bytes.len() - 1] {
            fs::write(&path, &bytes[..cut]).unwrap();
            assert!(read_entry(&path, "BIG").is_err());
        }
        const WINDOW: usize = 65536;
        for offset in [
            3,
            40,
            4000,
            WINDOW - 1,
            WINDOW,
            WINDOW + 1,
            2 * WINDOW - 2,
            2 * WINDOW,
        ] {
            let mut flipped = entry.clone();
            flipped[offset] ^= 0xff;
            for mutated in [&flipped[..], &entry[..offset]] {
                fs::write(&path, field(0x0a, mutated)).unwrap();
                for attrs in [&[][..], &["cn"][..]] {
                    let expected = decoded(mutated, attrs);
                    let actual = read_entry(&path, "BIG").and_then(|b| decoded(&b, attrs));
                    assert_eq!(actual.ok(), expected.ok(), "offset {offset}");
                }
            }
        }
    }
}
