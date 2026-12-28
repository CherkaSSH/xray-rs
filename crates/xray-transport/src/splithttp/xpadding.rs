use super::{Range, config_error, default_str};
#[cfg(test)]
use http::Request;
use http::{
    HeaderMap, HeaderValue,
    header::{COOKIE, HeaderName, REFERER, SET_COOKIE},
};
use rand::{Rng, distributions::Alphanumeric};
use std::borrow::Cow;
use url::form_urlencoded;
use xray_common::Result;
use xray_config::SplitHTTPConfig;

// RFC 7541 Appendix B. Tokenish lengths refer to the encoded header, not
// the length of the randomly generated base62 string.
fn code_len(byte: u8) -> usize {
    match byte {
        b'0'..=b'2' | b'a' | b'c' | b'e' | b'i' | b'o' | b's' | b't' => 5,
        b'3'..=b'9' | b'A' | b'b' | b'd' | b'f'..=b'h' | b'l'..=b'n' | b'p' | b'r' | b'u' => 6,
        b'X' | b'Z' => 8,
        _ => 7,
    }
}

fn tokenish(length: usize) -> String {
    let mut text = String::with_capacity((length * 5).div_ceil(4));
    let mut bits: usize = 0;
    let mut rng = rand::thread_rng();
    while bits.div_ceil(8usize) < length {
        let c = rng.sample(Alphanumeric);
        bits += code_len(c);
        text.push(char::from(c));
    }
    text
}

pub(super) fn query_value<'a>(query: &'a str, key: &str) -> Option<Cow<'a, str>> {
    form_urlencoded::parse(query.as_bytes()).find_map(|(k, v)| (k == key).then_some(v))
}

pub(super) fn set_query(query: &mut String, key: &str, value: &str) {
    let mut updated = form_urlencoded::Serializer::new(String::new());
    for (name, old) in form_urlencoded::parse(query.as_bytes()) {
        if name != key {
            updated.append_pair(&name, &old);
        }
    }
    updated.append_pair(key, value);
    *query = updated.finish();
}

pub(super) fn cookie<'a>(headers: &'a HeaderMap, key: &str) -> Option<&'a str> {
    headers
        .get_all(COOKIE)
        .iter()
        .filter_map(|line| line.to_str().ok())
        .flat_map(|line| line.split(';'))
        .find_map(|pair| {
            let (name, value) = pair.trim().split_once('=')?;
            (name == key).then_some(value.trim_matches('"'))
        })
}

pub(super) fn add_cookie(headers: &mut HeaderMap, key: &str, value: &str) -> Result<()> {
    let line = match headers.get(COOKIE) {
        Some(existing) => format!(
            "{}; {key}={value}",
            existing.to_str().map_err(config_error)?
        ),
        None => format!("{key}={value}"),
    };
    headers.insert(COOKIE, HeaderValue::try_from(line).map_err(config_error)?);
    Ok(())
}

#[derive(PartialEq, Eq)]
enum Location {
    Legacy,
    Header,
    QueryInHeader,
    Cookie,
    Query,
}

pub(super) struct Padding {
    pub(super) size: Range,
    location: Location,
    header: HeaderName,
    key: String,
    tokenish: bool,
}
impl Padding {
    pub(super) fn new(cfg: &SplitHTTPConfig) -> Result<Self> {
        let location = if cfg.XPaddingObfsMode {
            match cfg.XPaddingPlacement.as_str() {
                "" | "queryInHeader" => Location::QueryInHeader,
                "header" => Location::Header,
                "cookie" => Location::Cookie,
                "query" => Location::Query,
                _ => return Err(config_error("invalid padding placement")),
            }
        } else {
            Location::Legacy
        };
        let tokenish = match cfg.XPaddingMethod.as_str() {
            "tokenish" => true,
            "" | "repeat-x" => false,
            _ => return Err(config_error("invalid padding method")),
        };
        Ok(Self {
            size: Range::new(cfg.XPaddingBytes, 100, 1000)?,
            location,
            tokenish,
            header: default_str(&cfg.XPaddingHeader, "x-padding")
                .parse()
                .map_err(config_error)?,
            key: default_str(&cfg.XPaddingKey, "x_padding").to_owned(),
        })
    }
    pub(super) fn is_cookie(&self) -> bool {
        self.location == Location::Cookie
    }
    pub(super) fn obfuscated(&self) -> bool {
        self.location != Location::Legacy
    }
    fn generate(&self) -> String {
        let size = self.size.sample();
        if self.tokenish && self.obfuscated() {
            tokenish(size)
        } else {
            "X".repeat(size)
        }
    }
    pub(super) fn request(
        &self,
        headers: &mut HeaderMap,
        url: &str,
        query: &mut String,
    ) -> Result<()> {
        let value = self.generate();
        match self.location {
            Location::Cookie => add_cookie(headers, &self.key, &value)?,
            Location::Query => set_query(query, &self.key, &value),
            Location::Header => {
                headers.insert(
                    &self.header,
                    HeaderValue::try_from(value).map_err(config_error)?,
                );
            }
            Location::Legacy | Location::QueryInHeader => {
                let (header, key) = if self.obfuscated() {
                    (&self.header, self.key.as_str())
                } else {
                    (&REFERER, "x_padding")
                };
                headers.insert(
                    header,
                    HeaderValue::try_from(format!("{url}?{key}={value}")).map_err(config_error)?,
                );
            }
        }
        Ok(())
    }
    pub(super) fn response(&self, headers: &mut HeaderMap) -> Result<()> {
        if self.location == Location::Query {
            return Ok(());
        }
        let padding = self.generate();
        let (name, value) = match self.location {
            Location::Cookie => (SET_COOKIE, format!("{}={padding}; Path=/", self.key)),
            Location::QueryInHeader => (self.header.clone(), format!("?{}={padding}", self.key)),
            Location::Legacy => (HeaderName::from_static("x-padding"), padding),
            Location::Header => (self.header.clone(), padding),
            Location::Query => unreachable!(),
        };
        headers.insert(name, HeaderValue::try_from(value).map_err(config_error)?);
        Ok(())
    }
    fn extract_parts<'a>(&self, headers: &'a HeaderMap, query: &'a str) -> Option<Cow<'a, str>> {
        if !self.obfuscated() {
            let query = match headers.get(REFERER).and_then(|v| v.to_str().ok()) {
                Some(s) if !s.is_empty() => match s.split_once('?') {
                    Some((_, query)) => query,
                    None => return None,
                },
                _ => query,
            };
            return query_value(query, "x_padding");
        }
        if let Some(value) = cookie(headers, &self.key).filter(|v| !v.is_empty()) {
            return Some(Cow::Borrowed(value));
        }
        if let Some(value) = headers
            .get(&self.header)
            .and_then(|v| v.to_str().ok())
            .filter(|v| !v.is_empty())
        {
            if self.location == Location::Header {
                return Some(Cow::Borrowed(value));
            }
            let (_, query) = value.split_once('?')?;
            return query_value(query, &self.key);
        }
        query_value(query, &self.key)
    }
    pub(super) fn valid_parts(&self, headers: &HeaderMap, query: &str) -> bool {
        let Some(value) = self.extract_parts(headers, query).filter(|v| !v.is_empty()) else {
            return false;
        };
        if self.tokenish {
            let n = value.bytes().map(code_len).sum::<usize>().div_ceil(8);
            (self.size.min.saturating_sub(2)..=self.size.max + 2).contains(&n)
        } else {
            (self.size.min..=self.size.max).contains(&value.len())
        }
    }
    #[cfg(test)]
    pub(super) fn valid<B>(&self, req: &Request<B>) -> bool {
        self.valid_parts(req.headers(), req.uri().query().unwrap_or_default())
    }
    pub(super) fn sample(&self) -> usize {
        self.size.sample()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_defaults_and_fallback_query() {
        let pad = Padding::new(&SplitHTTPConfig::default()).unwrap();
        let mut req = Request::new(());
        let mut query = "ed=2048".into();
        pad.request(req.headers_mut(), "http://example.test/sh/", &mut query)
            .unwrap();
        assert_eq!(query, "ed=2048");
        let value = req.headers()[REFERER]
            .to_str()
            .unwrap()
            .strip_prefix("http://example.test/sh/?x_padding=")
            .unwrap();
        assert!((100..=1000).contains(&value.len()));
        assert!(value.bytes().all(|c| c == b'X'));
        assert!(pad.valid(&req));
        for (len, accepted) in [
            (0, false),
            (99, false),
            (100, true),
            (1000, true),
            (1001, false),
        ] {
            let req = Request::get(format!("/sh/?x_padding={}", "X".repeat(len)))
                .body(())
                .unwrap();
            assert_eq!(pad.valid(&req), accepted);
        }
    }

    #[test]
    fn tokenish_targets_hpack_bytes() {
        assert_eq!(b"012AaX".iter().copied().map(code_len).sum::<usize>(), 34);
        for n in [1, 2, 128, 1000] {
            let text = tokenish(n);
            assert!(text.bytes().all(|c| c.is_ascii_alphanumeric()));
            assert_eq!(text.bytes().map(code_len).sum::<usize>().div_ceil(8), n);
        }
    }
}
