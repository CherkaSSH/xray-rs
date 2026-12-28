//! Ported upstream `testing/scenarios/vmess_test.go` scenarios (Rust-to-Rust).

use std::{
    future::Future,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use futures_util::future::try_join_all;
use serde_json::json;
use tokio::{
    io::copy_bidirectional,
    net::{TcpListener, TcpStream},
    time::{sleep, timeout},
};
use xray_tests::{
    config_builders::{ProxyPair, TEST_UUID, dokodemo},
    harness::{
        Roles, RunningPair, assert_stream_xor_roundtrip, assert_tcp_xor_roundtrip,
        assert_udp_xor_roundtrip, loopback, pick_free_port,
    },
    mock_servers::{MockTcpServer, MockUdpServer},
};

const SCENARIO_TIMEOUT: Duration = Duration::from_secs(45);

fn payload(size: usize, seed: u8) -> Vec<u8> {
    (0..size)
        .map(|index| {
            (index as u32)
                .wrapping_mul(131)
                .wrapping_add(u32::from(seed) * 17) as u8
        })
        .collect()
}

async fn bounded<F, T>(label: &str, future: F) -> Result<T>
where
    F: Future<Output = Result<T>>,
{
    match timeout(SCENARIO_TIMEOUT, future).await {
        Ok(result) => result,
        Err(error) => Err(anyhow::Error::new(error)
            .context(format!("{label} timed out after {SCENARIO_TIMEOUT:?}"))),
    }
}

/// Shut both instances down even when the scenario failed, preserving diagnostics.
async fn finish_pair(peers: RunningPair, result: Result<()>) -> Result<()> {
    let logs = peers.logs();
    let shutdown = peers.shutdown().await;
    match result {
        Ok(()) => shutdown,
        Err(error) => {
            let _ = shutdown;
            Err(error.context(logs))
        }
    }
}

async fn tcp_roundtrips(
    pair: &ProxyPair,
    payload: &Arc<Vec<u8>>,
    connections: usize,
) -> Result<()> {
    let origin = MockTcpServer::xor().await?;
    let (peers, addr) = RunningPair::forward(Roles::RustBoth, pair, origin.addr(), "tcp").await?;
    let result = bounded("TCP roundtrips", async {
        try_join_all((0..connections).map(|connection| {
            let payload = Arc::clone(payload);
            async move {
                assert_tcp_xor_roundtrip(addr, payload.as_slice())
                    .await
                    .with_context(|| format!("TCP connection {connection}"))
            }
        }))
        .await
        .map(|_| ())
    })
    .await;
    finish_pair(peers, result).await
}

async fn udp_roundtrips(
    pair: &ProxyPair,
    payload: &Arc<Vec<u8>>,
    connections: usize,
) -> Result<()> {
    let origin = MockUdpServer::xor().await?;
    let (peers, addr) = RunningPair::forward(Roles::RustBoth, pair, origin.addr(), "udp").await?;
    let result = bounded("UDP roundtrips", async {
        try_join_all((0..connections).map(|connection| {
            let payload = Arc::clone(payload);
            async move {
                assert_udp_xor_roundtrip(addr, payload.as_slice())
                    .await
                    .with_context(|| format!("UDP connection {connection}"))
            }
        }))
        .await
        .map(|_| ())
    })
    .await;
    finish_pair(peers, result).await
}

struct CountingTcpProxy {
    addr: SocketAddr,
    accepted: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl CountingTcpProxy {
    async fn start(target: SocketAddr) -> Result<Self> {
        let listener = TcpListener::bind(loopback(0)).await?;
        let addr = listener.local_addr()?;
        let accepted = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&accepted);
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut incoming, _)) = listener.accept().await else {
                    break;
                };
                count.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let Ok(mut outgoing) = TcpStream::connect(target).await else {
                        return;
                    };
                    let _ = copy_bidirectional(&mut incoming, &mut outgoing).await;
                });
            }
        });
        Ok(Self {
            addr,
            accepted,
            task,
        })
    }

    fn addr(&self) -> SocketAddr {
        self.addr
    }

    fn count(&self) -> usize {
        self.accepted.load(Ordering::SeqCst)
    }
}

impl Drop for CountingTcpProxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_vmess_gcm() -> Result<()> {
    let pair = ProxyPair::vmess(TEST_UUID, "aes-128-gcm");
    let payload = Arc::new(payload(64 * 1024, 1));
    tcp_roundtrips(&pair, &payload, 3).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_vmess_gcm_udp() -> Result<()> {
    let pair = ProxyPair::vmess(TEST_UUID, "aes-128-gcm");
    let payload = Arc::new(payload(1024, 2));
    udp_roundtrips(&pair, &payload, 3).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_vmess_chacha20() -> Result<()> {
    let pair = ProxyPair::vmess(TEST_UUID, "chacha20-poly1305");
    let payload = Arc::new(payload(64 * 1024, 3));
    tcp_roundtrips(&pair, &payload, 3).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_vmess_kcp() -> Result<()> {
    let pair = ProxyPair::vmess(TEST_UUID, "aes-128-gcm")
        .with_streams(json!({"network": "kcp"}), json!({"network": "kcp"}));
    let payload = Arc::new(payload(1024, 4));
    tcp_roundtrips(&pair, &payload, 3).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_vmess_kcp_large() -> Result<()> {
    let pair = ProxyPair::vmess(TEST_UUID, "aes-128-gcm")
        .with_streams(json!({"network": "kcp"}), json!({"network": "kcp"}));
    let payload = Arc::new(payload(65 * 1024, 5));
    tcp_roundtrips(&pair, &payload, 3).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_vmess_gcm_mux() -> Result<()> {
    let mut pair = ProxyPair::vmess(TEST_UUID, "aes-128-gcm");
    pair.client_settings["multiplex"] = json!({"maxInnerConns": 4});

    let origin = MockTcpServer::xor().await?;
    let server_port = pick_free_port()?;
    let carrier = CountingTcpProxy::start(loopback(server_port)).await?;
    let client_port = pick_free_port()?;
    let client_config =
        pair.client_config(client_port, carrier.addr().port(), origin.addr(), "tcp");
    let peers = RunningPair::start(
        Roles::RustBoth,
        &pair.server_config(server_port),
        &client_config,
    )
    .await?;
    let addr = loopback(client_port);
    let data = Arc::new(payload(10240, 6));

    let result = bounded("VMess mux TCP", async {
        assert_tcp_xor_roundtrip(addr, data.as_slice()).await?;
        for round in 0..4 {
            try_join_all((0..3).map(|connection| {
                let data = Arc::clone(&data);
                async move {
                    assert_tcp_xor_roundtrip(addr, data.as_slice())
                        .await
                        .with_context(|| format!("round {round}, connection {connection}"))
                }
            }))
            .await?;
        }
        Ok(())
    })
    .await;
    let carriers = carrier.count();
    let result = result.and_then(|()| {
        ensure!(
            carriers == 1,
            "connections used {carriers} physical carriers, want 1"
        );
        Ok(())
    });
    finish_pair(peers, result).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_vmess_gcm_mux_udp() -> Result<()> {
    let mut pair = ProxyPair::vmess(TEST_UUID, "aes-128-gcm");
    pair.client_settings["multiplex"] = json!({"maxInnerConns": 16});

    let tcp_origin = MockTcpServer::xor().await?;
    let udp_origin = MockUdpServer::xor().await?;
    let server_port = pick_free_port()?;
    let carrier = CountingTcpProxy::start(loopback(server_port)).await?;
    let client_tcp_port = pick_free_port()?;
    let client_udp_port = pick_free_port()?;
    let mut client_config = pair.client_config(
        client_tcp_port,
        carrier.addr().port(),
        tcp_origin.addr(),
        "tcp",
    );
    let mut udp_inbound = dokodemo(client_udp_port, udp_origin.addr(), "udp");
    udp_inbound["tag"] = json!("in-udp");
    client_config["inbounds"]
        .as_array_mut()
        .context("client config has no inbounds array")?
        .push(udp_inbound);
    let peers = RunningPair::start(
        Roles::RustBoth,
        &pair.server_config(server_port),
        &client_config,
    )
    .await?;
    let tcp_addr = loopback(client_tcp_port);
    let udp_addr = loopback(client_udp_port);
    let tcp_payload = Arc::new(payload(1024, 7));
    let udp_payload = Arc::new(payload(1024, 8));

    let result = bounded("VMess mux TCP and UDP", async {
        for _ in 0..2 {
            let tcp = try_join_all((0..3).map(|connection| {
                let payload = Arc::clone(&tcp_payload);
                async move {
                    assert_tcp_xor_roundtrip(tcp_addr, payload.as_slice())
                        .await
                        .with_context(|| format!("TCP connection {connection}"))
                }
            }));
            let udp = try_join_all((0..3).map(|connection| {
                let payload = Arc::clone(&udp_payload);
                async move {
                    assert_udp_xor_roundtrip(udp_addr, payload.as_slice())
                        .await
                        .with_context(|| format!("UDP connection {connection}"))
                }
            }));
            tokio::try_join!(tcp, udp).map(|_| ())?;
            sleep(Duration::from_millis(100)).await;
        }
        Ok(())
    })
    .await;
    let carriers = carrier.count();
    let result = result.and_then(|()| {
        ensure!(
            carriers == 1,
            "TCP and UDP used {carriers} physical carriers, want 1"
        );
        Ok(())
    });
    finish_pair(peers, result).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_vmess_gcm_length_auth() -> Result<()> {
    let mut pair = ProxyPair::vmess(TEST_UUID, "aes-128-gcm");
    pair.client_settings["experiments"] = json!("AuthenticatedLength");
    let payload = Arc::new(payload(64 * 1024, 9));
    tcp_roundtrips(&pair, &payload, 3).await
}

/// GlobalPadding is always enabled for VMess AES-GCM/ChaCha20 streams. Keep
/// record sizes small and sequential so every exchange crosses the padded
/// record path and must echo the exact bytes back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_vmess_gcm_global_padding() -> Result<()> {
    let pair = ProxyPair::vmess(TEST_UUID, "aes-128-gcm");
    let origin = MockTcpServer::xor().await?;
    let (peers, addr) = RunningPair::forward(Roles::RustBoth, &pair, origin.addr(), "tcp").await?;
    let result = bounded("global padding roundtrips", async {
        try_join_all((0..3usize).map(|connection| async move {
            let mut stream = timeout(SCENARIO_TIMEOUT, TcpStream::connect(addr))
                .await
                .with_context(|| format!("connection {connection} connect timed out"))?
                .with_context(|| format!("connection {connection} connect failed"))?;
            for (index, size) in [
                1usize, 2, 3, 15, 16, 17, 31, 32, 63, 64, 127, 128, 255, 256, 1024, 4095, 8192,
            ]
            .into_iter()
            .enumerate()
            {
                let data = payload(size, (connection as u8).wrapping_mul(31) ^ index as u8);
                assert_stream_xor_roundtrip(&mut stream, &data)
                    .await
                    .with_context(|| {
                        format!("connection {connection}, padded payload {size} bytes")
                    })?;
            }
            Ok::<_, anyhow::Error>(())
        }))
        .await
        .map(|_| ())
    })
    .await;
    finish_pair(peers, result).await
}
