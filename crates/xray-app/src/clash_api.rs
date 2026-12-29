//! Sing-box / Clash / Mihomo compatible HTTP REST API (`experimental.clash_api`).
//!
//! Serves:
//! - `GET /version` — core version metadata
//! - `GET /configs` & `PATCH /configs` — live routing mode (`rule`/`global`/`direct`)
//! - `GET /proxies` — all outbounds and `selector`/`urltest` group states & latency history
//! - `GET /proxies/{name}` — single outbound or group state
//! - `PUT /proxies/{name}` — live switch selected outbound for a `selector`/`urltest` group
//! - `GET /proxies/{name}/delay?url=...&timeout=...` — live RTT probe through `{name}`
//! - `GET /rules` — configured routing rules
//! - `GET /connections` — live stats counters (`uploadTotal`, `downloadTotal`)

use crate::registry::Registry;
use serde_json::{Map, Value, json};
use std::{
    net::SocketAddr,
    sync::{Arc, RwLock},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};
use tokio_util::sync::CancellationToken;
use xray_common::{Result, XrayError};
use xray_config::{ClashApiConfig, Config};
use xray_proxy::Dispatcher;

struct ClashState {
    secret: String,
    mode: RwLock<String>,
    config: Config,
    registry: Arc<Registry>,
    dispatcher: Arc<dyn Dispatcher>,
}

pub async fn start(
    cfg: &ClashApiConfig,
    full_config: &Config,
    registry: Arc<Registry>,
    dispatcher: Arc<dyn Dispatcher>,
    cancel: CancellationToken,
) -> Result<()> {
    let bind_addr = cfg.ExternalController.trim();
    if bind_addr.is_empty() {
        return Ok(());
    }
    let addr: SocketAddr = bind_addr
        .parse()
        .map_err(|e| XrayError::Config(format!("clash_api external_controller '{bind_addr}': {e}")))?;
    let listener = TcpListener::bind(addr).await?;
    let mode = if cfg.DefaultMode.is_empty() {
        "rule".to_owned()
    } else {
        cfg.DefaultMode.clone()
    };
    let state = Arc::new(ClashState {
        secret: cfg.Secret.clone(),
        mode: RwLock::new(mode),
        config: full_config.clone(),
        registry,
        dispatcher,
    });

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { break };
                    let state = state.clone();
                    tokio::spawn(async move {
                        let _ = handle_http(stream, state).await;
                    });
                }
            }
        }
    });
    Ok(())
}

async fn handle_http(mut stream: TcpStream, state: Arc<ClashState>) -> Result<()> {
    let mut buf = vec![0u8; 16384];
    let n = stream.read(&mut buf).await?;
    if n == 0 {
        return Ok(());
    }
    let req_text = String::from_utf8_lossy(&buf[..n]);
    let (head, body) = req_text.split_once("\r\n\r\n").unwrap_or((&req_text, ""));
    let mut lines = head.lines();
    let first = lines.next().unwrap_or("");
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("GET");
    let full_path = parts.next().unwrap_or("/");

    // CORS preflight
    if method == "OPTIONS" {
        return write_response(&mut stream, 204, "No Content", None).await;
    }

    // Optional Bearer token check
    if !state.secret.is_empty() {
        let mut auth_ok = false;
        for line in lines {
            if let Some((k, v)) = line.split_once(':')
                && k.eq_ignore_ascii_case("authorization")
            {
                let token = v.trim().strip_prefix("Bearer ").unwrap_or(v.trim());
                if token == state.secret {
                    auth_ok = true;
                    break;
                }
            }
        }
        if !auth_ok {
            return write_response(
                &mut stream,
                401,
                "Unauthorized",
                Some(json!({"message": "Unauthorized"})),
            )
            .await;
        }
    }

    let (path, query) = full_path.split_once('?').unwrap_or((full_path, ""));

    match (method, path) {
        ("GET", "/version") => {
            write_response(
                &mut stream,
                200,
                "OK",
                Some(json!({"version": "xray-rewrite-singbox", "premium": true, "meta": true})),
            )
            .await
        }
        ("GET", "/configs") => {
            let mode = state
                .mode
                .read()
                .map(|m| m.clone())
                .unwrap_or_else(|_| "rule".into());
            write_response(
                &mut stream,
                200,
                "OK",
                Some(json!({
                    "mode": mode,
                    "allow-lan": true,
                    "log-level": "info",
                })),
            )
            .await
        }
        ("PATCH", "/configs") => {
            if let Ok(val) = serde_json::from_str::<Value>(body)
                && let Some(m) = val.get("mode").and_then(Value::as_str)
                && let Ok(mut g) = state.mode.write()
            {
                *g = m.to_owned();
            }
            write_response(&mut stream, 204, "No Content", None).await
        }
        ("GET", "/proxies") => {
            let mut proxies = Map::new();
            for ob in &state.config.OutboundConfigs {
                let tag = ob.Tag.clone();
                if tag.is_empty() {
                    continue;
                }
                if let Some(group) = xray_proxy::group::get_group(&tag) {
                    proxies.insert(tag, group_to_json(&group));
                } else {
                    proxies.insert(
                        tag.clone(),
                        json!({
                            "name": tag,
                            "type": ob.Protocol,
                            "udp": true,
                            "history": [],
                        }),
                    );
                }
            }
            write_response(&mut stream, 200, "OK", Some(json!({"proxies": proxies}))).await
        }
        ("GET", p) if p.starts_with("/proxies/") && p.ends_with("/delay") => {
            let name = p
                .trim_start_matches("/proxies/")
                .trim_end_matches("/delay");
            let mut url_param = String::new();
            let mut timeout_ms = 3000u64;
            for kv in query.split('&') {
                if let Some((k, v)) = kv.split_once('=') {
                    if k == "url" {
                        url_param = percent_decode(v);
                    } else if k == "timeout"
                        && let Ok(t) = v.parse::<u64>()
                    {
                        timeout_ms = t;
                    }
                }
            }
            match xray_proxy::group::probe_outbound_delay(
                &state.dispatcher,
                name,
                &url_param,
                timeout_ms,
            )
            .await
            {
                Some(ms) => {
                    write_response(&mut stream, 200, "OK", Some(json!({"delay": ms}))).await
                }
                None => {
                    write_response(
                        &mut stream,
                        504,
                        "Gateway Timeout",
                        Some(json!({"message": "timeout"})),
                    )
                    .await
                }
            }
        }
        ("GET", p) if p.starts_with("/proxies/") => {
            let name = p.trim_start_matches("/proxies/");
            if let Some(group) = xray_proxy::group::get_group(name) {
                write_response(&mut stream, 200, "OK", Some(group_to_json(&group))).await
            } else if let Some(ob) = state
                .config
                .OutboundConfigs
                .iter()
                .find(|o| o.Tag == name)
            {
                write_response(
                    &mut stream,
                    200,
                    "OK",
                    Some(json!({
                        "name": ob.Tag,
                        "type": ob.Protocol,
                        "udp": true,
                        "history": [],
                    })),
                )
                .await
            } else {
                write_response(
                    &mut stream,
                    404,
                    "Not Found",
                    Some(json!({"message": "proxy not found"})),
                )
                .await
            }
        }
        ("PUT", p) if p.starts_with("/proxies/") => {
            let name = p.trim_start_matches("/proxies/");
            if xray_proxy::group::get_group(name).is_none() {
                return write_response(
                    &mut stream,
                    404,
                    "Not Found",
                    Some(json!({"message": "proxy group not found"})),
                )
                .await;
            }
            let target = serde_json::from_str::<Value>(body)
                .ok()
                .and_then(|v| v.get("name").and_then(Value::as_str).map(str::to_owned))
                .unwrap_or_default();
            if xray_proxy::group::select_group_member(name, &target) {
                write_response(&mut stream, 204, "No Content", None).await
            } else {
                write_response(
                    &mut stream,
                    400,
                    "Bad Request",
                    Some(json!({"message": "invalid outbound member"})),
                )
                .await
            }
        }
        ("GET", "/rules") => {
            let mut rules = Vec::new();
            if let Some(router) = &state.config.RouterConfig {
                for r in &router.RuleList {
                    rules.push(json!({
                        "type": "Rule",
                        "payload": serde_json::to_string(r).unwrap_or_default(),
                        "proxy": if r.OutboundTag.is_empty() { &r.BalancerTag } else { &r.OutboundTag },
                    }));
                }
            }
            write_response(&mut stream, 200, "OK", Some(json!({"rules": rules}))).await
        }
        ("GET", "/connections") => {
            let mut up = 0i64;
            let mut down = 0i64;
            for (name, val) in state.registry.stats.query("", false) {
                if name.ends_with(">>>uplink") {
                    up += val;
                } else if name.ends_with(">>>downlink") {
                    down += val;
                }
            }
            write_response(
                &mut stream,
                200,
                "OK",
                Some(json!({
                    "uploadTotal": up,
                    "downloadTotal": down,
                    "connections": [],
                })),
            )
            .await
        }
        _ => {
            write_response(
                &mut stream,
                404,
                "Not Found",
                Some(json!({"message": "not found"})),
            )
            .await
        }
    }
}

fn group_to_json(g: &xray_proxy::group::GroupSnapshot) -> Value {
    let history: Vec<Value> = g
        .delays
        .iter()
        .map(|(member, ms)| json!({"member": member, "delay": ms}))
        .collect();
    json!({
        "name": g.tag,
        "type": g.kind,
        "now": g.now,
        "all": g.all,
        "udp": true,
        "history": history,
    })
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(v) = u8::from_str_radix(hex_str, 16)
        {
            out.push(v);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

async fn write_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    body: Option<Value>,
) -> Result<()> {
    let payload = body
        .map(|v| serde_json::to_vec(&v).unwrap_or_default())
        .unwrap_or_default();
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Methods: GET, PUT, PATCH, POST, DELETE, OPTIONS\r\nAccess-Control-Allow-Headers: Content-Type, Authorization\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        payload.len()
    );
    stream.write_all(header.as_bytes()).await?;
    if !payload.is_empty() {
        stream.write_all(&payload).await?;
    }
    Ok(())
}
