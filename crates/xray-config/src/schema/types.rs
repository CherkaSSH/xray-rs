use serde::{
    Deserialize, Deserializer, Serialize, Serializer,
    de::{DeserializeOwned, Error},
};
use serde_json::Value;
use std::{collections::BTreeMap, str::FromStr};
use xray_common::{PortList, PortRange, XrayError};

pub(super) fn decode<T: DeserializeOwned + Default>(value: &Value) -> xray_common::Result<T> {
    if value.is_null() {
        return Ok(T::default());
    }
    if !value.is_object() {
        return Err(XrayError::Config("expected an object".into()));
    }
    let value = crate::loader::canonicalize_json_keys(value.clone());
    T::deserialize(value).map_err(|e| XrayError::Config(e.to_string()))
}

pub(super) fn protocol<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    let mut name = String::deserialize(d)?;
    name.make_ascii_lowercase();
    Ok(match name.as_str() {
        "tunnel" => "dokodemo-door".into(),
        "mixed" => "socks".into(),
        "block" => "blackhole".into(),
        "direct" => "freedom".into(),
        _ => name,
    })
}

fn resolve_env(value: String) -> String {
    if let Some(key) = value.strip_prefix("env:") {
        return std::env::var(key)
            .or_else(|_| std::env::var(key.replace('.', "_").to_ascii_uppercase()))
            .unwrap_or_default();
    }
    value
}

pub(super) fn address<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    Ok(resolve_env(String::deserialize(d)?))
}

pub(super) fn option_address<'de, D: Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    Ok(Option::<String>::deserialize(d)?.map(resolve_env))
}

#[derive(Deserialize)]
#[serde(untagged)]
enum OneOrMany<T> {
    One(T),
    Many(Vec<T>),
}

pub(super) fn one_or_many<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> Result<Vec<T>, D::Error> {
    Ok(match OneOrMany::deserialize(d)? {
        OneOrMany::One(v) => vec![v],
        OneOrMany::Many(v) => v,
    })
}

fn split_strings(value: OneOrMany<String>) -> Vec<String> {
    match value {
        OneOrMany::One(s) if s.contains(',') => s.split(',').map(|s| s.trim().to_owned()).collect(),
        OneOrMany::One(s) => vec![s],
        OneOrMany::Many(v) => v,
    }
}

pub(super) fn strings<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    Ok(split_strings(OneOrMany::<String>::deserialize(d)?))
}

/// Distinguishes an omitted legacy alias from an explicitly empty list.
pub(super) fn option_strings<'de, D: Deserializer<'de>>(
    d: D,
) -> Result<Option<Vec<String>>, D::Error> {
    Ok(Option::<OneOrMany<String>>::deserialize(d)?.map(split_strings))
}

pub(super) fn list_map<'de, D: Deserializer<'de>>(
    d: D,
) -> Result<BTreeMap<String, Vec<String>>, D::Error> {
    #[derive(Deserialize)]
    struct List(#[serde(deserialize_with = "one_or_many")] Vec<String>);
    BTreeMap::<String, List>::deserialize(d).map(|m| m.into_iter().map(|(k, l)| (k, l.0)).collect())
}

pub(super) fn policy_levels<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> Result<BTreeMap<u32, T>, D::Error> {
    #[derive(Deserialize, Ord, PartialOrd, Eq, PartialEq)]
    #[serde(untagged)]
    enum LevelKey {
        Number(u32),
        Text(String),
    }

    let raw = BTreeMap::<LevelKey, T>::deserialize(d)?;
    let mut out = BTreeMap::new();
    for (key, value) in raw {
        let level = match key {
            LevelKey::Number(n) => n,
            LevelKey::Text(s) => s.parse::<u32>().map_err(D::Error::custom)?,
        };
        out.insert(level, value);
    }
    Ok(out)
}

#[derive(Deserialize)]
#[serde(untagged)]
enum PortSpec {
    Number(u16),
    Text(String),
}

pub(super) fn ports<'de, D: Deserializer<'de>>(d: D) -> Result<PortList, D::Error> {
    let mut ranges = Vec::new();
    for spec in one_or_many::<_, PortSpec>(d)? {
        match spec {
            PortSpec::Number(port) => ranges.push(PortRange {
                From: port,
                To: port,
            }),
            PortSpec::Text(text) => {
                for item in text.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    let expanded;
                    let item = if item.starts_with("env:") {
                        expanded = resolve_env(item.into());
                        &expanded
                    } else {
                        item
                    };
                    let parsed = item.parse::<PortList>().map_err(D::Error::custom)?;
                    ranges.extend(parsed.0);
                }
            }
        }
    }
    Ok(PortList(ranges))
}

pub(super) fn empty_ports(p: &PortList) -> bool {
    p.0.is_empty()
}

fn destination_text(spec: PortSpec) -> String {
    match spec {
        PortSpec::Number(p) => format!("localhost:{p}"),
        PortSpec::Text(s) if s.parse::<u16>().is_ok() => format!("localhost:{s}"),
        PortSpec::Text(s) => s,
    }
}

pub(super) fn destination<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    Ok(destination_text(PortSpec::deserialize(d)?))
}

pub(super) fn option_destination<'de, D: Deserializer<'de>>(
    d: D,
) -> Result<Option<String>, D::Error> {
    Ok(Option::<PortSpec>::deserialize(d)?.map(destination_text))
}

/// The ordered bounds of an Xray integer setting. Negative sentinel values are legal.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Int32Range {
    pub From: i32,
    pub To: i32,
}

impl FromStr for Int32Range {
    type Err = std::num::ParseIntError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.is_empty() {
            return Ok(Self::default());
        }
        let start = usize::from(s.starts_with('-'));
        let Some(pos) = s[start..].find('-').map(|n| n + start) else {
            let n = s.parse()?;
            return Ok(Self { From: n, To: n });
        };
        let a: i32 = s[..pos].parse()?;
        let b: i32 = s[pos + 1..].parse()?;
        Ok(Self {
            From: a.min(b),
            To: a.max(b),
        })
    }
}

impl<'de> Deserialize<'de> for Int32Range {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Repr {
            Int(i32),
            Text(String),
        }
        match Repr::deserialize(d)? {
            Repr::Int(n) => Ok(Self { From: n, To: n }),
            Repr::Text(s) => s.parse().map_err(D::Error::custom),
        }
    }
}

impl Serialize for Int32Range {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        if self.From == self.To {
            s.serialize_i32(self.From)
        } else {
            s.collect_str(&format_args!("{}-{}", self.From, self.To))
        }
    }
}
