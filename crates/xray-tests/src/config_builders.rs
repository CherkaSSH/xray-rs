//! JSON fixtures shared by the Rust and upstream executables.

use std::net::SocketAddr;

use rcgen::CertifiedKey;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

pub const LOOPBACK: &str = "127.0.0.1";
pub const TEST_UUID: &str = "7ce9e71d-4973-4f4f-80b5-1ba517587984";

/// One ingress and one default egress. Keep the startup message on the console.
pub fn config(inbound: Value, outbound: Value) -> Value {
    let mut cfg = json!({"log": {"logLevel": "warning", "access": "none"}});
    cfg["inbounds"] = Value::Array(vec![inbound]);
    cfg["outbounds"] = Value::Array(vec![outbound]);
    cfg
}

pub fn inbound(protocol: &str, port: u16, settings: Value) -> Value {
    let mut input = json!({"tag": "in", "listen": LOOPBACK, "port": port, "protocol": protocol});
    input["settings"] = settings;
    input
}

pub fn outbound(protocol: &str, settings: Value) -> Value {
    let mut output = json!({"tag": "out", "protocol": protocol});
    output["settings"] = settings;
    output
}

/// The default Freedom policy blocks loopback on upstream Xray.
pub fn freedom() -> Value {
    outbound("freedom", json!({"firewall": [{"action": "allow"}]}))
}

pub fn dokodemo(port: u16, target: SocketAddr, network: &str) -> Value {
    dokodemo_tagged("in", port, target, network)
}

pub fn dokodemo_tagged(tag: &str, port: u16, target: SocketAddr, network: &str) -> Value {
    json!({
        "tag": tag,
        "listen": LOOPBACK,
        "port": port,
        "protocol": "dokodemo-door",
        "settings": {
            "network": network,
            "address": target.ip(),
            "port": target.port(),
        },
    })
}

/// The newer names for the same listener and outbound as `dokodemo-door` and `freedom`.
pub fn direct_config(port: u16, target: SocketAddr, network: &str) -> Value {
    let input = inbound(
        "tunnel",
        port,
        json!({
            "allowedNetwork": network, "rewriteAddress": target.ip(), "rewritePort": target.port(),
        }),
    );
    let mut output = freedom();
    output["protocol"] = json!("direct");
    config(input, output)
}

/// Settings for the two ends of a proxy link. The server and client ports are
/// assigned when the test starts. Upstream 26.12.22 rejects nested `vnext` and
/// `servers` outbounds, but still accepts `clients` and `accounts` on inbounds.
#[derive(Clone, Debug)]
pub struct ProxyPair {
    pub protocol: String,
    pub server_settings: Value,
    pub client_settings: Value,
    pub server_stream: Option<Value>,
    pub client_stream: Option<Value>,
}

impl ProxyPair {
    pub fn new(protocol: &str, server_settings: Value, client_settings: Value) -> Self {
        Self {
            protocol: protocol.to_owned(),
            server_settings,
            client_settings,
            server_stream: None,
            client_stream: None,
        }
    }

    pub fn vless(id: &str) -> Self {
        Self::new(
            "vless",
            json!({"users": [{"id": id}], "decryption": "none"}),
            json!({"id": id, "encryption": "none"}),
        )
    }

    pub fn vmess(id: &str, security: &str) -> Self {
        Self::new(
            "vmess",
            json!({"users": [{"id": id}]}),
            json!({"id": id, "security": security}),
        )
    }

    pub fn trojan(password: &str) -> Self {
        Self::new(
            "trojan",
            json!({"users": [{"password": password}]}),
            json!({"password": password}),
        )
    }

    pub fn shadowsocks(method: &str, password: &str) -> Self {
        Self::new(
            "shadowsocks",
            json!({"network": "tcp,udp", "method": method, "password": password}),
            json!({"method": method, "password": password}),
        )
    }

    pub fn socks() -> Self {
        Self::new(
            "socks",
            json!({"auth": "noauth", "ip": LOOPBACK, "udp": true}),
            json!({}),
        )
    }

    pub fn http() -> Self {
        Self::new("http", json!({}), json!({}))
    }

    #[must_use]
    pub fn with_streams(mut self, server: Value, client: Value) -> Self {
        self.server_stream = Some(server);
        self.client_stream = Some(client);
        self
    }

    pub fn server_config(&self, port: u16) -> Value {
        let mut input = inbound(&self.protocol, port, self.server_settings.clone());
        if let Some(stream) = &self.server_stream {
            input["streamSettings"] = stream.clone();
        }
        config(input, freedom())
    }

    pub fn client_config(
        &self,
        port: u16,
        server_port: u16,
        target: SocketAddr,
        network: &str,
    ) -> Value {
        let mut settings = self.client_settings.clone();
        settings["address"] = json!(LOOPBACK);
        settings["port"] = json!(server_port);
        let mut output = outbound(&self.protocol, settings);
        if let Some(stream) = &self.client_stream {
            output["streamSettings"] = stream.clone();
        }
        config(dokodemo(port, target, network), output)
    }
}

/// A fresh localhost certificate and matching SHA-256 pin, without disabling verification.
pub struct LocalCert(CertifiedKey);

impl LocalCert {
    pub fn generate() -> Result<Self, rcgen::Error> {
        rcgen::generate_simple_self_signed(vec!["localhost".into(), LOOPBACK.into()]).map(Self)
    }

    pub fn der(&self) -> &[u8] {
        self.0.cert.der().as_ref()
    }

    pub(crate) fn key_der(&self) -> Vec<u8> {
        self.0.key_pair.serialize_der()
    }

    pub fn pin(&self) -> String {
        hex::encode(Sha256::digest(self.der()))
    }

    pub fn server_stream(&self, network: &str) -> Value {
        json!({"network": network, "security": "tls", "tlsSettings": {
            "certificates": [{
                "certificate": self.0.cert.pem().lines().collect::<Vec<_>>(),
                "key": self.0.key_pair.serialize_pem().lines().collect::<Vec<_>>()
            }]
        }})
    }

    pub fn client_stream(&self, network: &str) -> Value {
        json!({"network": network, "security": "tls", "tlsSettings": {
            "serverName": "localhost", "pinnedPeerCertSha256": self.pin()
        }})
    }
}
