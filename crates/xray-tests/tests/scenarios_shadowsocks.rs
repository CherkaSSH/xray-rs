//! Rust-to-Rust ports of Xray's Shadowsocks and Shadowsocks 2022 scenario tests.

use anyhow::Result;
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::json;
use xray_tests::{
    config_builders::ProxyPair,
    harness::{Roles, run_tcp_pair, run_udp_pair},
};

const PASSWORD: &str = "shadowsocks-password";

fn tcp_payload() -> Vec<u8> {
    (0..=255u8).cycle().take(64 * 1024).collect()
}

fn udp_payload() -> Vec<u8> {
    (0..=255u8).cycle().take(1024).collect()
}

fn classic_pair(method: &str, network: &str) -> ProxyPair {
    ProxyPair::new(
        "shadowsocks",
        json!({"network": network, "method": method, "password": PASSWORD}),
        json!({"method": method, "password": PASSWORD}),
    )
}

fn key(bytes: u8, len: usize) -> String {
    STANDARD.encode(vec![bytes; len])
}

fn modern_pair(method: &str, password: &str, network: &str) -> ProxyPair {
    ProxyPair::new(
        "shadowsocks",
        json!({"network": network, "method": method, "password": password}),
        json!({"method": method, "password": password}),
    )
}

#[tokio::test]
async fn test_shadowsocks_chacha20_poly1305_tcp() -> Result<()> {
    let pair = classic_pair("chacha20-ietf-poly1305", "tcp");
    run_tcp_pair(Roles::RustBoth, &pair, &tcp_payload()).await
}

#[tokio::test]
async fn test_shadowsocks_aes256_gcm_tcp() -> Result<()> {
    let pair = classic_pair("aes-256-gcm", "tcp");
    run_tcp_pair(Roles::RustBoth, &pair, &tcp_payload()).await
}

#[tokio::test]
async fn test_shadowsocks_aes128_gcm_udp() -> Result<()> {
    let pair = classic_pair("aes-128-gcm", "udp");
    run_udp_pair(Roles::RustBoth, &pair, &udp_payload()).await
}

#[tokio::test]
async fn test_shadowsocks2022_tcp() -> Result<()> {
    let methods = [
        ("2022-blake3-aes-128-gcm", 16, 0x11),
        ("2022-blake3-aes-256-gcm", 32, 0x22),
        ("2022-blake3-chacha20-poly1305", 32, 0x33),
    ];
    for (method, size, seed) in methods {
        let pair = modern_pair(method, &key(seed, size), "tcp");
        run_tcp_pair(Roles::RustBoth, &pair, &tcp_payload()).await?;
    }
    Ok(())
}

#[tokio::test]
async fn test_shadowsocks2022_udp_aes128() -> Result<()> {
    let pair = modern_pair("2022-blake3-aes-128-gcm", &key(0x44, 16), "udp");
    run_udp_pair(Roles::RustBoth, &pair, &udp_payload()).await
}

#[tokio::test]
async fn test_shadowsocks2022_udp_aes256() -> Result<()> {
    let pair = modern_pair("2022-blake3-aes-256-gcm", &key(0x55, 32), "udp");
    run_udp_pair(Roles::RustBoth, &pair, &udp_payload()).await
}

#[tokio::test]
async fn test_shadowsocks2022_udp_chacha20() -> Result<()> {
    let pair = modern_pair("2022-blake3-chacha20-poly1305", &key(0x66, 32), "udp");
    run_udp_pair(Roles::RustBoth, &pair, &udp_payload()).await
}

#[tokio::test]
async fn test_shadowsocks2022_multi_user_eih() -> Result<()> {
    let method = "2022-blake3-aes-128-gcm";
    let master = key(0x77, 16);
    let first = key(0x88, 16);
    let second = key(0x99, 16);
    let server_settings = json!({
        "network": "tcp,udp",
        "method": method,
        "password": master,
        "users": [
            {"email": "first@example.com", "password": first},
            {"email": "second@example.com", "password": second},
        ],
    });
    let first_client = ProxyPair::new(
        "shadowsocks",
        server_settings.clone(),
        json!({"method": method, "password": format!("{master}:{first}")}),
    );
    let second_client = ProxyPair::new(
        "shadowsocks",
        server_settings,
        json!({"method": method, "password": format!("{master}:{second}")}),
    );
    run_tcp_pair(Roles::RustBoth, &first_client, &tcp_payload()).await?;
    run_udp_pair(Roles::RustBoth, &second_client, &udp_payload()).await
}
