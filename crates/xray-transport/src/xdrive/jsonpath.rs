//! Minimal dotted-path JSON extraction used by the template adapter.

pub(crate) fn jsonWalk(payload: &[u8], path: &str) -> Option<serde_json::Value> {
    let root: serde_json::Value = serde_json::from_slice(payload).ok()?;
    let mut node = &root;
    for key in path.split('.') {
        let obj = node.as_object()?;
        node = obj.get(key)?;
    }
    Some(node.clone())
}

pub(crate) fn jsonString(payload: &[u8], path: &str) -> String {
    match jsonWalk(payload, path) {
        Some(serde_json::Value::String(s)) => s,
        _ => String::new(),
    }
}

pub(crate) fn jsonNumber(payload: &[u8], path: &str) -> i64 {
    match jsonWalk(payload, path) {
        Some(serde_json::Value::Number(n)) => n
            .as_f64()
            .filter(|f| f.is_finite())
            .map(|f| f as i64)
            .unwrap_or(0),
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn walks_nested_objects() {
        let payload = br#"{"a":{"b":{"s":"hello","n":42.9}},"top":true}"#;
        assert_eq!(jsonString(payload, "a.b.s"), "hello");
        assert_eq!(jsonNumber(payload, "a.b.n"), 42);
        assert_eq!(jsonString(payload, "a.b.missing"), "");
        assert_eq!(jsonNumber(payload, "top"), 0);
        assert!(jsonWalk(payload, "a.b").is_some());
        assert!(jsonWalk(payload, "a.missing").is_none());
        assert!(jsonWalk(b"not json", "a").is_none());
        assert_eq!(jsonString(br#"{"s":12}"#, "s"), "");
    }
}
