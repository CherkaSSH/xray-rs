//! Independent simulated AWS S3 (SigV4-verified) backend tests for:
//! - Fedarisha / Rawline S3 Bypass (`fedarisha` / `s3bypass`) over real HTTP SigV4 S3
//!   (both xray-rs <-> xray-rs over MockS3Server AND independent spec-recreated Fedarisha
//!   client <-> xray-rs server proving X25519 + HKDF-SHA256 + AES-256-GCM + deflate + yamux v0).
//! - XDrive S3 transport over real HTTP SigV4 S3 (`MockS3Server`).

use std::{
    io::{Read, Write},
    time::Duration,
};

use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use anyhow::{Context, Result, ensure};
use flate2::{Compression, read::DeflateDecoder, write::DeflateEncoder};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use serde_json::json;
use sha2::{Digest, Sha256};
use tokio::time::{sleep, timeout};
use x25519_dalek::{PublicKey, StaticSecret};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use xray_tests::{
    config_builders::{TEST_UUID, config, dokodemo, dokodemo_tagged, freedom, inbound, outbound},
    harness::{
        RustInstanceHandle, assert_tcp_xor_roundtrip, assert_udp_xor_roundtrip, loopback,
        pick_free_port,
    },
    mock_servers::{MockTcpServer, MockUdpServer, XOR_KEY},
    sim_backends::MockS3Server,
};

type HmacSha256 = Hmac<Sha256>;

fn payload(size: usize, seed: u8) -> Vec<u8> {
    (0..size)
        .map(|i| ((i as u32).wrapping_mul(29).wrapping_add(u32::from(seed))) as u8)
        .collect()
}

async fn finish(res: Result<()>, handles: Vec<RustInstanceHandle>) -> Result<()> {
    let mut err = None;
    for h in handles {
        if let Err(e) = h.shutdown().await {
            err = Some(e);
        }
    }
    res?;
    if let Some(e) = err {
        return Err(e);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 1. Fedarisha / S3 Bypass over Real SigV4-Enforcing Mock AWS S3 Server
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sim_fedarisha_over_real_sigv4_s3_server() -> Result<()> {
    let s3 = MockS3Server::start("AKIA_TEST_KEY", "SECRET_TEST_KEY_42", "us-east-1").await?;
    let origin_tcp = MockTcpServer::xor().await?;
    let origin_udp = MockUdpServer::xor().await?;
    let tcp_in = pick_free_port()?;
    let udp_in = pick_free_port()?;

    let s3_storage = json!({
        "type": "s3",
        "endpoint": s3.endpoint(),
        "bucket": "fedarisha-bucket",
        "region": "us-east-1",
        "accessKey": "AKIA_TEST_KEY",
        "secretKey": "SECRET_TEST_KEY_42",
        "prefix": "tunnel"
    });

    let server_cfg = config(
        json!({
            "tag": "fed-s3-in",
            "listen": "127.0.0.1",
            "port": 0,
            "protocol": "s3bypass",
            "settings": {
                "storage": s3_storage,
                "pollIntervalMs": 15,
                "maxPollIntervalMs": 60,
                "flushIntervalMs": 10
            }
        }),
        freedom(),
    );

    let client_cfg = json!({
        "log": {"loglevel": "warning"},
        "inbounds": [
            dokodemo_tagged("in-tcp", tcp_in, origin_tcp.addr(), "tcp"),
            dokodemo_tagged("in-udp", udp_in, origin_udp.addr(), "udp"),
        ],
        "outbounds": [{
            "tag": "fed-s3-out",
            "protocol": "fedarisha",
            "settings": {
                "storage": s3_storage,
                "pollIntervalMs": 15,
                "maxPollIntervalMs": 60,
                "flushIntervalMs": 10
            }
        }]
    });

    let server = RustInstanceHandle::start(&server_cfg).await?;
    let client = RustInstanceHandle::start(&client_cfg).await?;

    let res = timeout(Duration::from_secs(20), async {
        assert_tcp_xor_roundtrip(loopback(tcp_in), &payload(16 * 1024, 71)).await?;
        assert_udp_xor_roundtrip(loopback(udp_in), &payload(600, 72)).await
    })
    .await
    .context("Fedarisha over SigV4 S3 timed out")?;
    finish(res, vec![client, server]).await?;

    ensure!(
        s3.verified_requests() >= 8,
        "expected >= 8 SigV4-verified S3 HTTP requests, got {}",
        s3.verified_requests()
    );
    ensure!(
        s3.rejected_requests() == 0,
        "unexpected SigV4 signature rejections: {}",
        s3.rejected_requests()
    );

    // Negative check: verify MockS3Server actually rejects invalid SigV4 credentials!
    let http = reqwest::Client::new();
    let unauth = http
        .get(format!("{}/fedarisha-bucket?list-type=2", s3.endpoint()))
        .header("Authorization", "AWS4-HMAC-SHA256 Credential=BAD/20261229/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=deadbeef")
        .send()
        .await?;
    ensure!(
        unauth.status() == reqwest::StatusCode::FORBIDDEN,
        "MockS3Server must reject invalid SigV4 with 403, got {}",
        unauth.status()
    );
    ensure!(s3.rejected_requests() >= 1);

    Ok(())
}

// ---------------------------------------------------------------------------
// 2. Independent Spec-Recreated Fedarisha Client (X25519 + HKDF + AES-GCM +
//    deflate + yamux v0) speaking over Mock AWS S3 to xray-rs Fedarisha Server
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn sigv4_signed_headers(
    method: &str,
    host: &str,
    uri: &str,
    query: &str,
    ak: &str,
    sk: &str,
    region: &str,
    body: &[u8],
) -> (String, String, String) {
    let amz_date = "20261229T050000Z".to_string();
    let date_stamp = "20261229";
    let payload_hash = hex::encode(Sha256::digest(body));
    let canonical_headers =
        format!("host:{host}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\n");
    let signed = "host;x-amz-content-sha256;x-amz-date";
    let canonical_req = format!(
        "{method}\n{uri}\n{query}\n{canonical_headers}\n{signed}\n{payload_hash}"
    );
    let scope = format!("{date_stamp}/{region}/s3/aws4_request");
    let sts = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        hex::encode(Sha256::digest(canonical_req.as_bytes()))
    );
    let hmac = |k: &[u8], m: &[u8]| -> [u8; 32] {
        let mut h = <HmacSha256 as Mac>::new_from_slice(k).unwrap();
        h.update(m);
        h.finalize().into_bytes().into()
    };
    let k_date = hmac(format!("AWS4{sk}").as_bytes(), date_stamp.as_bytes());
    let k_reg = hmac(&k_date, region.as_bytes());
    let k_svc = hmac(&k_reg, b"s3");
    let k_sig = hmac(&k_svc, b"aws4_request");
    let sig = hex::encode(hmac(&k_sig, sts.as_bytes()));
    let auth =
        format!("AWS4-HMAC-SHA256 Credential={ak}/{scope}, SignedHeaders={signed}, Signature={sig}");
    (amz_date, payload_hash, auth)
}

#[allow(clippy::too_many_arguments)]
async fn s3_put(
    http: &reqwest::Client,
    endpoint: &str,
    host: &str,
    bucket: &str,
    key: &str,
    ak: &str,
    sk: &str,
    body: &[u8],
) -> Result<()> {
    let uri = format!("/{bucket}/{key}");
    let (date, hash, auth) = sigv4_signed_headers("PUT", host, &uri, "", ak, sk, "us-east-1", body);
    let resp = http
        .put(format!("{endpoint}{uri}"))
        .header("Host", host)
        .header("x-amz-date", date)
        .header("x-amz-content-sha256", hash)
        .header("Authorization", auth)
        .body(body.to_vec())
        .send()
        .await?;
    ensure!(resp.status().is_success(), "S3 PUT {key} failed: {}", resp.status());
    Ok(())
}

async fn s3_get(
    http: &reqwest::Client,
    endpoint: &str,
    host: &str,
    bucket: &str,
    key: &str,
    ak: &str,
    sk: &str,
) -> Result<Option<Vec<u8>>> {
    let uri = format!("/{bucket}/{key}");
    let (date, hash, auth) = sigv4_signed_headers("GET", host, &uri, "", ak, sk, "us-east-1", &[]);
    let resp = http
        .get(format!("{endpoint}{uri}"))
        .header("Host", host)
        .header("x-amz-date", date)
        .header("x-amz-content-sha256", hash)
        .header("Authorization", auth)
        .send()
        .await?;
    if resp.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    ensure!(resp.status().is_success(), "S3 GET {key} failed: {}", resp.status());
    Ok(Some(resp.bytes().await?.to_vec()))
}

fn fed_make_nonce(prefix: &str, seq: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    let pb = prefix.as_bytes();
    n[..pb.len().min(4)].copy_from_slice(&pb[..pb.len().min(4)]);
    n[4..12].copy_from_slice(&seq.to_be_bytes());
    n
}

fn yamux_hdr(msg_type: u8, flags: u16, sid: u32, len: u32) -> [u8; 12] {
    let mut b = [0u8; 12];
    b[0] = 0x00; // yamux v0
    b[1] = msg_type;
    b[2..4].copy_from_slice(&flags.to_be_bytes());
    b[4..8].copy_from_slice(&sid.to_be_bytes());
    b[8..12].copy_from_slice(&len.to_be_bytes());
    b
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sim_independent_fedarisha_client_to_xray_server_over_s3() -> Result<()> {
    let ak = "AKIA_SPEC_CLIENT";
    let sk = "SK_SPEC_CLIENT_99";
    let s3 = MockS3Server::start(ak, sk, "us-east-1").await?;
    let host = s3.endpoint().trim_start_matches("http://").to_owned();
    let origin = MockTcpServer::xor().await?;

    let server_cfg = config(
        json!({
            "tag": "fed-srv",
            "listen": "127.0.0.1",
            "port": 0,
            "protocol": "fedarisha",
            "settings": {
                "storage": {
                    "type": "s3",
                    "endpoint": s3.endpoint(),
                    "bucket": "spec-bucket",
                    "region": "us-east-1",
                    "accessKey": ak,
                    "secretKey": sk,
                    "prefix": "fed"
                },
                "pollIntervalMs": 15,
                "maxPollIntervalMs": 50,
                "flushIntervalMs": 10
            }
        }),
        freedom(),
    );
    let server = RustInstanceHandle::start(&server_cfg).await?;

    let res = timeout(Duration::from_secs(15), async {
        let http = reqwest::Client::new();
        let sess_id = "deadbeefcafebabe";
        let cli_sec = StaticSecret::random_from_rng(OsRng);
        let cli_pub = PublicKey::from(&cli_sec);

        // 1. Upload `c_hello` (`sess_id || cli_pub`, 48 bytes per Fedarisha spec)
        let mut c_hello = Vec::with_capacity(sess_id.len() + 32);
        c_hello.extend_from_slice(sess_id.as_bytes());
        c_hello.extend_from_slice(cli_pub.as_bytes());
        s3_put(
            &http,
            &s3.endpoint(),
            &host,
            "spec-bucket",
            &format!("fed/sessions/{sess_id}/c_hello"),
            ak,
            sk,
            &c_hello,
        )
        .await?;

        // 2. Poll `s_ack` (32-byte server X25519 public key)
        let mut srv_pub_bytes = None;
        for _ in 0..100 {
            if let Some(b) = s3_get(
                &http,
                &s3.endpoint(),
                &host,
                "spec-bucket",
                &format!("fed/sessions/{sess_id}/s_ack"),
                ak,
                sk,
            )
            .await?
            {
                srv_pub_bytes = Some(b);
                break;
            }
            sleep(Duration::from_millis(25)).await;
        }
        let srv_pub_bytes = srv_pub_bytes.context("xray Fedarisha server never uploaded s_ack")?;
        ensure!(srv_pub_bytes.len() == 32, "expected 32-byte s_ack pubkey");
        let srv_pub_arr: [u8; 32] = srv_pub_bytes.try_into().unwrap();
        let shared = cli_sec.diffie_hellman(&PublicKey::from(srv_pub_arr));

        // 3. Derive AES-256-GCM key via HKDF-SHA256(salt=session_id, info="fedarisha-e2e-v1")
        let hk = Hkdf::<Sha256>::new(Some(sess_id.as_bytes()), shared.as_bytes());
        let mut key = [0u8; 32];
        hk.expand(b"fedarisha-e2e-v1", &mut key).unwrap();
        let aead = Aes256Gcm::new_from_slice(&key).unwrap();

        // 4. Build yamux v0 SYN + Fedarisha target header + TCP payload + FIN
        let dst_host = origin.addr().ip().to_string();
        let mut stream_data = Vec::new();
        stream_data.extend_from_slice(&(dst_host.len() as u16).to_be_bytes());
        stream_data.extend_from_slice(dst_host.as_bytes());
        stream_data.extend_from_slice(&origin.addr().port().to_be_bytes());
        let test_msg = b"hello-from-independent-fedarisha-spec-client!";
        stream_data.extend_from_slice(test_msg);

        let mut yamux_blob = Vec::new();
        // SYN (Data with SYN flag=0x01, sid=1)
        yamux_blob.extend_from_slice(&yamux_hdr(0x00, 0x01, 1, stream_data.len() as u32));
        yamux_blob.extend_from_slice(&stream_data);
        // FIN (WindowUpdate with FIN flag=0x04, sid=1)
        yamux_blob.extend_from_slice(&yamux_hdr(0x01, 0x04, 1, 0));

        // Compress with raw-deflate (header 0x01) + encrypt with AES-256-GCM (AAD = session_id)
        let mut enc_deflate = DeflateEncoder::new(vec![0x01u8], Compression::default());
        enc_deflate.write_all(&yamux_blob)?;
        let plain_chunk = enc_deflate.finish()?;
        let nonce = fed_make_nonce("c_", 0);
        let ct = aead
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &plain_chunk,
                    aad: sess_id.as_bytes(),
                },
            )
            .map_err(|_| anyhow::anyhow!("encrypt failed"))?;

        s3_put(
            &http,
            &s3.endpoint(),
            &host,
            "spec-bucket",
            &format!("fed/sessions/{sess_id}/c_00000000"),
            ak,
            sk,
            &ct,
        )
        .await?;

        // 5. Poll `s_00000000..` chunks, decrypt, inflate, parse yamux frames, verify XOR reply!
        let mut got_app = Vec::new();
        let mut seq = 0u64;
        for _ in 0..150 {
            if got_app.len() >= test_msg.len() {
                break;
            }
            if let Some(ct_resp) = s3_get(
                &http,
                &s3.endpoint(),
                &host,
                "spec-bucket",
                &format!("fed/sessions/{sess_id}/s_{seq:08x}"),
                ak,
                sk,
            )
            .await?
            {
                let rn = fed_make_nonce("s_", seq);
                let plain = aead
                    .decrypt(
                        Nonce::from_slice(&rn),
                        Payload {
                            msg: &ct_resp,
                            aad: sess_id.as_bytes(),
                        },
                    )
                    .map_err(|_| anyhow::anyhow!("decrypt server chunk {seq} failed"))?;
                let decoded = if plain[0] == 0x01 {
                    let mut out = Vec::new();
                    DeflateDecoder::new(&plain[1..]).read_to_end(&mut out)?;
                    out
                } else {
                    plain[1..].to_vec()
                };
                // Parse yamux v0 frames
                let mut pos = 0;
                while pos + 12 <= decoded.len() {
                    let msg_type = decoded[pos + 1];
                    let len = u32::from_be_bytes(decoded[pos + 8..pos + 12].try_into().unwrap())
                        as usize;
                    pos += 12;
                    if msg_type == 0x00 && pos + len <= decoded.len() {
                        got_app.extend_from_slice(&decoded[pos..pos + len]);
                        pos += len;
                    }
                }
                seq += 1;
            } else {
                sleep(Duration::from_millis(25)).await;
            }
        }

        let expected: Vec<u8> = test_msg.iter().map(|b| b ^ XOR_KEY).collect();
        ensure!(
            got_app == expected,
            "independent Fedarisha client XOR mismatch: got {:?}, expected {:?}",
            got_app,
            expected
        );
        Ok(())
    })
    .await
    .context("independent Fedarisha client test timed out")?;

    finish(res, vec![server]).await
}

// ---------------------------------------------------------------------------
// 3. XDrive S3 Transport over Real SigV4-Enforcing Mock AWS S3 Server
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sim_xdrive_s3_transport_over_sigv4_mock_s3() -> Result<()> {
    let s3 = MockS3Server::start("AKIA_XDRIVE", "SECRET_XDRIVE_KEY", "us-east-1").await?;
    let origin = MockTcpServer::xor().await?;
    let in_port = pick_free_port()?;

    let xdrive_stream = json!({
        "network": "xdrive",
        "security": "none",
        "xdriveSettings": {
            "service": "s3",
            "remoteFolder": "xdrive-sess",
            "secrets": ["AKIA_XDRIVE", "SECRET_XDRIVE_KEY"],
            "s3": {
                "endpoint": s3.endpoint(),
                "bucket": "xdrive-bucket",
                "region": "us-east-1",
                "pathStyle": true
            },
            "segmentBytes": 2048,
            "flushIntervalMs": 10,
            "pollIntervalMs": 15,
            "maxPollIntervalMs": 60,
            "sessionTtlSeconds": 30,
            "holeTimeoutMs": 250
        }
    });

    let (vless_priv, vless_pub) = xray_common::crypto::generate_x25519_keypair(None);
    let decryption = format!(
        "mlkem768x25519plus.native.600s.{}",
        URL_SAFE_NO_PAD.encode(vless_priv)
    );
    let encryption = format!(
        "mlkem768x25519plus.native.0rtt.{}",
        URL_SAFE_NO_PAD.encode(vless_pub)
    );

    let server_cfg = config(
        {
            let mut ib = inbound(
                "vless",
                0,
                json!({
                    "decryption": decryption,
                    "clients": [{"id": TEST_UUID}]
                }),
            );
            ib["streamSettings"] = xdrive_stream.clone();
            ib
        },
        freedom(),
    );

    let client_cfg = config(
        dokodemo(in_port, origin.addr(), "tcp"),
        {
            let mut ob = outbound(
                "vless",
                json!({
                    "address": "127.0.0.1",
                    "port": 443,
                    "id": TEST_UUID,
                    "encryption": encryption,
                    "multiplex": {"maxInnerConns": 8}
                }),
            );
            ob["streamSettings"] = xdrive_stream;
            ob
        },
    );

    let server = RustInstanceHandle::start(&server_cfg).await?;
    let client = RustInstanceHandle::start(&client_cfg).await?;

    let res = timeout(Duration::from_secs(20), async {
        assert_tcp_xor_roundtrip(loopback(in_port), &payload(8 * 1024, 83)).await
    })
    .await
    .context("XDrive S3 over MockS3Server timed out")?;

    finish(res, vec![client, server]).await?;
    ensure!(
        s3.verified_requests() >= 4,
        "expected >= 4 SigV4-verified XDrive S3 requests, got {}",
        s3.verified_requests()
    );
    ensure!(
        s3.rejected_requests() == 0,
        "unexpected XDrive S3 SigV4 rejections: {}",
        s3.rejected_requests()
    );

    Ok(())
}
