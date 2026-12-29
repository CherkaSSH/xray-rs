# xray-rs (`xray-rewrite`)

Native Rust 2024 multi-protocol proxy core combining **Xray-core** parity, **AmneziaWG 3.1**, **Rawline** circumvention transports (both inbound & outbound), and **sing-box** configuration + Clash REST API compatibility in a single static binary (`xray-rs`).

## Architecture

| Crate | Responsibility |
| --- | --- |
| `crates/xray-common` | Async stream/packet traits, addressing, crypto primitives, adaptive copy, logging, Lua hooks |
| `crates/xray-config` | JSON/JSONC/YAML/TOML/Protobuf loader, sing-box JSON auto-translator (`singbox.rs`), schema validation, geodata |
| `crates/xray-transport` | TCP/raw, WebSocket, gRPC, HTTPUpgrade, SplitHTTP/XHTTP, mKCP, XDrive, MASQUE, TLS/ECH, REALITY, FinalMask (`salamander`, `noise`, `proxy-protocol`, `udphop`, `turn`, `xdns`, `xicmp`, `xmc`, `realm`) |
| `crates/xray-proxy` | All inbound & outbound protocol handlers (Xray core, WireGuard + AmneziaWG 3.1 + WG obfuscators, Rawline TLS/QUIC/S3/DNS/WebRTC/TURN protocols, sing-box `selector`/`urltest`) |
| `crates/xray-app` | Runtime instance, router, DNS & FakeDNS, observatory/burstObservatory, stats, gRPC Commander API, Clash/sing-box REST API (`clash_api.rs`), metrics |
| `crates/xray-bin` | `xray-rs` CLI binary (`run`, `convert`, `api`, `tls`, `uuid`, `x25519`, `wg`, `mlkem768`, `mldsa65`, `vlessenc`, `base64`, `version`) |
| `crates/xray-tests` | End-to-end loopback protocol, transport, API, and interop test suite |

## Supported Protocols (Inbound & Outbound)

### Core Xray Protocols
- **VLESS** (XTLS Vision, VLESS encryption, Reverse proxy)
- **VMess** (AEAD)
- **Trojan**
- **Shadowsocks** & **Shadowsocks-2022** (TCP + UDP)
- **SOCKS5**, **HTTP**, **Mixed** (SOCKS + HTTP)
- **Dokodemo-door / Tunnel**, **Redirect**, **TProxy** (Linux transparent proxy)
- **TUN** (userspace netstack via `smoltcp`)
- **Freedom**, **Blackhole**, **DNS**, **Loopback**
- **Hysteria v2** & **MASQUE** (HTTP/2 & HTTP/3 CONNECT-IP / WARP)

### WireGuard, AmneziaWG 3.1 & WG Obfuscators
Native Rust `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s` engine (`crates/xray-proxy/src/wireguard/`):
- **WireGuard** standard peer & server (interop-verified with `boringtun`)
- **AmneziaWG 1.0 / 1.5 / 2.0 / 3.0 / 3.1**:
  - Junk packets (`jc`, `jmin`, `jmax`) & padding (`s1`, `s2`, `s3`, `s4`)
  - Custom/ranged message type headers (`h1`..`h4`, single integers or `min-max` ranges)
  - Custom CPS initiation packet templates (`i1`..`i5` supporting `<b 0x...>`, `<c>`, `<t>`, `<r N>`, `<rc N>`, `<rd N>`)
  - Range-based keepalive (`keepAlive`), per-peer PSK (`preSharedKey`), MTU, reserved bytes
- **WireGuard Obfuscators** (`crates/xray-proxy/src/wireguard/obfs.rs` & `crates/xray-proxy/src/phobos.rs`):
  - **`wg-obfuscator`** (`obfs.type: "wg-obfuscator"`) with `STUN` / `MEDIA` masking
  - **`phobos`** UDP obfuscator (`STUN` / `MEDIA`) and standalone **`phobos`** SOCKS5 TCP protocol (`none`, `STUN`, `MEDIA`, `TLS`)
  - **`wgobfs`** / **`xt_wgobfs`** / **`rs-wgobfs`** ChaCha6 packet obfuscation

### TLS / QUIC / Multiplexed Proxy Protocols (Rawline & sing-box)
| Protocol | Transport | Features |
| --- | --- | --- |
| **`tuic`** | QUIC | TUIC v5, TLS EKM auth, TCP + UDP (`native` datagram & `quic` uni-stream with fragmentation/reassembly), Dissociate |
| **`anytls`** | TLS | `SHA256(password)` auth, binary session framing `0..=10`, configurable `padding_scheme`, stream mux |
| **`shadowtls`** | TLS | ShadowTLS v1, v2 (8B HMAC-SHA1 record tags), v3 (4B seq-bound HMAC-SHA1 bound to `ServerHello.random`), decoy handshake relay + transparent fallback |
| **`hysteria` (`version: 1`) / `hysteria1`** | QUIC | Hysteria v1 (`ProtocolVersion = 3`), optional XPlus `SHA256(key\|\|salt)` UDP obfuscation, TCP + UDP |
| **`naive`** | TLS (H2) / QUIC (H3) | NaiveProxy `CONNECT`, Basic auth, `Padding` + `Padding-Type-Request/Reply: 1` |
| **`trusttunnel`** | H2 + H3 (QUIC) | Automatic H3-to-H2 fallback racing, `CONNECT`, `CONNECT _udp2` (40/41B padded-IP UDP frames), `CONNECT _check` |
| **`juicity`** | QUIC (`h3`) | 50B EKM auth uni-stream, TCP + UDP bi-stream framing |
| **`snell`** | TCP | Snell v1–v5, HKDF-SHA1 + ChaCha20-Poly1305 / AES-128-GCM / AES-256-GCM, `http` & `tls` simple-obfs, TCP + UDP |
| **`shadowsocksr` / `ssr`** | TCP + UDP | `aes-128/192/256-cfb`, `aes-128/256-ctr`, `chacha20-ietf`, `chacha20`, `rc4-md5`, `none`; `origin`, `auth_sha1_v4`, `auth_aes128_md5/sha1`, `auth_chain_a/b`; `plain`, `http_simple`, `http_post`, `tls1.2_ticket_auth` |
| **`ssh`** | TCP | Native RFC 4251–4254 SSH-2.0 (`curve25519-sha256`, `ssh-ed25519`, `aes256-ctr`, `hmac-sha2-256`, `password` & `publickey` auth, multiplexed `direct-tcpip`) |
| **`mieru`** | TCP / UDP | Iterated SHA-256 user key derivation + XChaCha20-Poly1305 multiplexed TCP & UDP |

### S3 Bypass (`fedarisha` / `s3bypass` / `s3-bypass`)
- Wire-compatible with `Fedarisha/Xray-core-fedarisha` and Rawline `s3bypass`
- AWS S3 SigV4 (`PUT`, `GET`, `DELETE`, `ListObjectsV2`) + `local` filesystem backend
- `c_hello` / `s_ack` X25519 + HKDF-SHA256 (`"fedarisha-e2e-v1"`) + AES-256-GCM, raw-deflate chunk framing (`c_%08x` / `s_%08x`), HashiCorp yamux v0 multiplexer, TCP + UDP

### DNS Tunnel Family (`crates/xray-proxy/src/dns_tunnel.rs`)
Real RFC 1035 DNS packet transport (`hickory-proto`, Base32 QNAME labels, `TXT`/`NULL`/`CNAME`/`AAAA`/`MX`/`A` answers, UDP + DoH `https://` + DoT `tls://`, multi-resolver failover, ordered ARQ + TCP/UDP mux):
- **`dnstt`** — X25519 + BLAKE2s + ChaCha20-Poly1305
- **`vaydns`** — DNSTT-compatible + configurable record types & client ID sizing
- **`slipstream`** — Low-latency pipelined DNS datagram carrier (`authoritative`, `congestion_control`)
- **`masterdns`** / **`stormdns`** — Multi-domain + `encryption` modes `0..=5` (`mkey`)
- **`cottendns`** — Multi-domain + `encryption` modes `0..=5` (`mkey`)
- **`soar`** — Ed25519-authenticated X25519 + ChaCha20-Poly1305 zone tunnel

### WebRTC / VK / TURN Tunnel Family (`crates/xray-proxy/src/rtc_tunnel.rs`)
RFC 5389 STUN Binding, RFC 5766 TURN ChannelData, RFC 3550/3711 RTP/SRTP, and RFC 6347 DTLS 1.2 encapsulation over UDP or TCP TURN with X25519 + BLAKE2s + ChaCha20-Poly1305 AEAD, ARQ reordering, and TCP/UDP mux:
- **`mrtt`** — Multi-worker TURN + SRTP/DTLS (UDP or TCP TURN)
- **`qwdtt`** — VK TURN + RTP/AEAD
- **`wdtt-plus`** (`wdttplus`) — TURN + RTP/AEAD with out-of-order reassembly
- **`csqtt`** — Password-bound DTLS 1.2 + TURN/UDP
- **`freeturn`** — RFC 5766 TURN ChannelData / STUN relay
- **`olcrtc`** — WebRTC ICE / DTLS 1.2 DataChannel tunnel
- **`openflux`** — Stealth DTLS-over-UDP/TCP tunnel

### sing-box Compatibility & Clash REST API
- **Auto-detected sing-box JSON configs** (`crates/xray-config/src/singbox.rs`): pass sing-box JSON files directly to `xray-rs run -c config.json` — translates `inbounds`, `outbounds` (`type`, `server`, `server_port`, `direct`, `block`, `selector`, `urltest`, `auto-selector`, `detour`, `transport`, `tls`), `route` (`domain`, `domain_suffix`, `domain_keyword`, `domain_regex`, `ip_cidr`, `port`, `inbound`, `network`, `action: "reject"`, `final`), `dns`, `log`, and `experimental.clash_api`.
- **Outbound Proxy Groups** (`crates/xray-proxy/src/group.rs`):
  - **`selector`** — manual/API-switchable outbound group
  - **`urltest`** / **`auto-selector`** — background latency prober with `tolerance` hysteresis and optional `pinned` override
- **Clash / Mihomo REST API** (`crates/xray-app/src/clash_api.rs`, configured via `experimental.clash_api`):
  - `GET /version`
  - `GET /configs`, `PATCH /configs`
  - `GET /proxies`, `GET /proxies/{name}`, `PUT /proxies/{name}` (live switch)
  - `GET /proxies/{name}/delay?url=...&timeout=...` (live RTT measurement)
  - `GET /rules`, `GET /connections`
  - Optional `Authorization: Bearer <secret>` + CORS headers

## Building

Requires Rust 2024 toolchain (`rustup` / `cargo`).

```bash
# Full build (default features: commander, extra-formats, extra-cli, lua, all protocols)
cargo build --release -p xray-bin

# Minimal router / OpenWrt build (core Xray + WireGuard/AWG 3.1, single-threaded, 16 KiB buffers)
cargo build --release --no-default-features --features router,low-mem -p xray-bin

# Modular router build selecting specific protocol families
cargo build --release --no-default-features --features router,proto-tls-quic,singbox -p xray-bin

# Maximum-throughput release profile
cargo build --profile release-fast -p xray-bin
```

Binary output: `target/release/xray-rs`.

### Modular Cargo Features (`xray-bin`, `xray-app`, `xray-proxy`)

| Feature | Included Modules |
| --- | --- |
| `full` *(default)* | All features below + Lua scripting, gRPC Commander, YAML/TOML/Protobuf, keygen CLI |
| `router` | Minimal core Xray + WireGuard/AmneziaWG 3.1 (omits optional heavy deps) |
| `low-mem` | Single-threaded Tokio runtime, 16 KiB relay buffers, compact DNS cache |
| `proto-wg-obfs` | `phobos` SOCKS5 TCP protocol (`none`/`STUN`/`MEDIA`/`TLS`) |
| `proto-s3-bypass` | `fedarisha` / `s3bypass` (S3 SigV4 + local backend + yamux) |
| `proto-tls-quic` | `tuic`, `anytls`, `shadowtls`, `hysteria1`, `naive`, `trusttunnel`, `juicity`, `snell`, `ssr`, `ssh`, `mieru` |
| `proto-dns-tunnels` | `dnstt`, `vaydns`, `slipstream`, `masterdns`/`stormdns`, `cottendns`, `soar` |
| `proto-rtc-tunnels` | `mrtt`, `qwdtt`, `wdtt-plus`, `csqtt`, `freeturn`, `olcrtc`, `openflux` |
| `singbox` | `selector` / `urltest` outbound groups + Clash REST API (`experimental.clash_api`) |

## CLI Usage

```bash
# Run with an Xray JSON/JSONC/YAML/TOML/Protobuf or sing-box JSON config
xray-rs run -c config.json

# Run with a config directory
xray-rs run -confdir ./conf.d

# Key & credential generators
xray-rs uuid
xray-rs x25519
xray-rs wg
xray-rs mlkem768
xray-rs mldsa65
xray-rs vlessenc

# Normalize a mixed file, or export to another core
xray-rs convert xray-rs -o native.json config.yaml
xray-rs convert xray -o stock.json shared.json
xray-rs convert sing-box -o sing.json shared.json

# Change the file format
xray-rs convert yaml native.json
xray-rs convert toml -format json stdin:
xray-rs convert pb -o shared.pb shared.json
xray-rs convert json shared.pb

# Query live gRPC Commander API
xray-rs api statsquery -s 127.0.0.1:10085
```

### Use several VPNs in one file

Mix native `protocol` plus `settings` entries with flat sing-box `type` entries in the same `inbounds` and `outbounds` arrays. Give each a unique tag. Use either `routing` or `route` for the whole file. In the full build, a `selector` can switch between VPNs by tag through the Clash API.

```json
{
  "inbounds": [
    {"type": "mixed", "tag": "local", "listen": "127.0.0.1", "listen_port": 1080}
  ],
  "outbounds": [
    {"type": "selector", "tag": "vpn", "outbounds": ["office", "backup"]},
    {"protocol": "socks", "tag": "office", "settings": {"address": "127.0.0.1", "port": 1081}},
    {"type": "http", "tag": "backup", "server": "127.0.0.1", "server_port": 1082}
  ],
  "route": {"final": "vpn"},
  "experimental": {"clash_api": {"external_controller": "127.0.0.1:9090"}}
}
```

Replace either proxy with any native VPN outbound, including the AmneziaWG example below, and use its tag in `outbounds` on the selector. `convert xray-rs` keeps native extensions. `convert xray` targets stock Xray, and `convert sing-box` targets sing-box. A setting without a translation, such as AWG padding or a keepalive range, causes an error instead of exporting plain WireGuard. Standard WireGuard exports as a sing-box endpoint.

Text conversions read one JSON, JSONC, YAML, TOML or protobuf document. Use `-format` for input without a matching extension and `-o` to write a file instead of stdout. `convert json` still decodes Xray typed messages. Protobuf supports only protocols and settings with a protobuf representation.

## Configuration Examples

### AmneziaWG 3.1 Outbound

```json
{
  "inbounds": [
    { "tag": "socks", "listen": "127.0.0.1", "port": 1080, "protocol": "socks", "settings": { "udp": true } }
  ],
  "outbounds": [
    {
      "tag": "awg",
      "protocol": "wireguard",
      "settings": {
        "secretKey": "<base64-private-key>",
        "address": ["10.8.0.2/32"],
        "mtu": 1280,
        "jc": 4,
        "jmin": 40,
        "jmax": 70,
        "s1": 30,
        "s2": 40,
        "s3": 16,
        "s4": 24,
        "h1": "100000-200000",
        "h2": "200001-300000",
        "h3": "300001-400000",
        "h4": "400001-500000",
        "i1": "<b 0xc700000001><r 16><t><c>",
        "peers": [
          {
            "publicKey": "<base64-peer-pubkey>",
            "preSharedKey": "<base64-psk>",
            "endpoint": "vpn.example.com:51820",
            "keepAlive": "20-30"
          }
        ]
      }
    }
  ]
}
```

### sing-box JSON Config with `selector`, `urltest`, and `clash_api`

```json
{
  "log": { "level": "warning" },
  "experimental": {
    "clash_api": {
      "external_controller": "127.0.0.1:9090",
      "secret": "change-me",
      "default_mode": "rule"
    }
  },
  "inbounds": [
    { "type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 7890 }
  ],
  "outbounds": [
    { "type": "selector", "tag": "proxy", "outbounds": ["auto", "tuic-1", "anytls-1", "direct"], "default": "auto" },
    { "type": "urltest", "tag": "auto", "outbounds": ["tuic-1", "anytls-1"], "url": "http://www.gstatic.com/generate_204", "interval": "3m", "tolerance": 50 },
    { "type": "tuic", "tag": "tuic-1", "server": "tuic.example.com", "server_port": 443, "uuid": "11111111-2222-3333-4444-555555555555", "password": "secret", "tls": { "enabled": true, "server_name": "tuic.example.com" } },
    { "type": "anytls", "tag": "anytls-1", "server": "anytls.example.com", "server_port": 443, "password": "secret", "tls": { "enabled": true, "server_name": "anytls.example.com" } },
    { "type": "direct", "tag": "direct" },
    { "type": "block", "tag": "block" }
  ],
  "route": {
    "rules": [
      { "domain_suffix": ["local", "lan"], "outbound": "direct" },
      { "ip_cidr": ["127.0.0.0/8", "10.0.0.0/8"], "outbound": "direct" }
    ],
    "final": "proxy"
  }
}
```

## Verification & Testing

```bash
# Lint all workspace crates with warnings denied
cargo clippy -p xray-config -p xray-proxy -p xray-app -p xray-bin -- -D warnings

# Targeted end-to-end feature tests
cargo test -p xray-tests --test scenarios_features -- test_amneziawg_3_1_tcp_and_udp
cargo test -p xray-tests --test scenarios_features -- test_wg_obfs_and_phobos_end_to_end
cargo test -p xray-tests --test scenarios_features -- test_fedarisha_s3_bypass_tcp_and_udp
cargo test -p xray-tests --test scenarios_features -- test_tuic_anytls_hysteria1_naive_trusttunnel_shadowtls
cargo test -p xray-tests --test scenarios_features -- test_juicity_snell_ssr_ssh_mieru
cargo test -p xray-tests --test scenarios_features -- test_dns_tunnels_all_six
cargo test -p xray-tests --test scenarios_features -- test_webrtc_vk_tunnels_all_seven
cargo test -p xray-tests --test scenarios_features -- test_singbox_config_selector_urltest_clash_api
```

## License

MPL-2.0 (see `Cargo.toml`).
