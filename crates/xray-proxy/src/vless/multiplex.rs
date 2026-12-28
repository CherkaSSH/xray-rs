use crate::serve::mux::Pool;
use std::sync::Arc;
use xray_common::{Result, XrayError};
use xray_config::MultiplexConfig;

#[derive(Default)]
pub(super) struct Pools {
    pub tcp: Option<Arc<Pool>>,
    udp: Option<Arc<Pool>>,
    policy: String,
}

impl Pools {
    pub fn new(cfg: Option<MultiplexConfig>, xdrive: bool) -> Result<Self> {
        let cfg = cfg.unwrap_or_default().normalized()?.unwrap_or_default();
        let pool = |limit: i16, reuse: i32| {
            let (limit, reuse) = if xdrive {
                (limit.max(128), 65535)
            } else {
                (limit, reuse)
            };
            Arc::new(Pool::new(limit as usize, reuse as usize))
        };
        Ok(Self {
            tcp: (cfg.MaxInnerConns > 0 || xdrive)
                .then(|| pool(cfg.MaxInnerConns, cfg.MaxReuseTimes)),
            udp: (cfg.XudpMaxInnerConns > 0)
                .then(|| pool(cfg.XudpMaxInnerConns, cfg.XudpMaxReuseTimes)),
            policy: cfg.XudpProxyUDP443,
        })
    }

    // Without a dedicated XUDP pool, UDP shares the TCP carrier. The UDP/443
    // policy belongs to the pool and must not affect ordinary VLESS requests.
    pub fn pool_for_udp(&self, port: u16) -> Result<Option<Arc<Pool>>> {
        let pool = self.udp.clone().or_else(|| self.tcp.clone());
        if port == 443 && pool.is_some() {
            match self.policy.as_str() {
                "skip" => return Ok(None),
                "allow" => (),
                _ => return Err(XrayError::Protocol("XUDP rejected UDP/443".into())),
            }
        }
        Ok(pool)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use std::{
        sync::atomic::{AtomicUsize, Ordering},
        time::Duration,
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt, duplex},
        time::timeout,
    };
    use xray_common::{
        BoxedStream, Destination, UdpPacket,
        mux::{FrameMetadata, SessionStatus},
    };

    #[test]
    fn udp443_policy_and_disabled_pools() -> Result<()> {
        for policy in ["", "reject", "skip", "allow"] {
            let mut cfg = MultiplexConfig {
                XudpProxyUDP443: policy.into(),
                ..Default::default()
            };
            assert!(
                Pools::new(Some(cfg.clone()), false)?
                    .pool_for_udp(443)?
                    .is_none()
            );
            cfg.MaxInnerConns = 1;
            let pools = Pools::new(Some(cfg.clone()), false)?;
            match policy {
                "skip" => assert!(pools.pool_for_udp(443)?.is_none()),
                "allow" => assert!(pools.pool_for_udp(443)?.is_some()),
                _ => assert!(pools.pool_for_udp(443).is_err()),
            }
            assert!(Arc::ptr_eq(
                pools.tcp.as_ref().unwrap(),
                pools.pool_for_udp(53)?.as_ref().unwrap()
            ));
            cfg.XudpMaxInnerConns = 1;
            let pools = Pools::new(Some(cfg), false)?;
            assert!(!Arc::ptr_eq(
                pools.tcp.as_ref().unwrap(),
                pools.pool_for_udp(53)?.as_ref().unwrap()
            ));
        }
        Ok(())
    }

    #[tokio::test]
    async fn failed_open_and_carrier_eof_release_admission() -> Result<()> {
        timeout(Duration::from_secs(2), async {
            let pool = Pool::new(4, 4);
            let d = "example.com:80".parse()?;
            let calls = AtomicUsize::new(0);
            let failed = pool
                .tcp(&d, || async {
                    calls.fetch_add(1, Ordering::Relaxed);
                    Err(XrayError::Closed)
                })
                .await;
            assert!(failed.is_err());
            assert_eq!(calls.load(Ordering::Relaxed), 1);
            for _ in 0..2 {
                let (client, mut peer) = duplex(128);
                let mut stream = pool
                    .tcp(&d, || async { Ok(Box::new(client) as BoxedStream) })
                    .await?;
                let frame = FrameMetadata::Unmarshal(&mut peer, false).await?;
                assert_eq!(frame.SessionID, 1);
                assert_eq!(frame.Target.as_ref(), Some(&d));
                drop(peer);
                assert_eq!(stream.read(&mut [0]).await?, 0);
            }
            Ok(())
        })
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn udp_source_changes_on_shared_carrier() -> Result<()> {
        timeout(Duration::from_secs(2), async {
            let (client, mut peer) = duplex(4096);
            let pools = Pools::new(
                Some(MultiplexConfig {
                    MaxInnerConns: 2,
                    ..Default::default()
                }),
                false,
            )?;
            let d: Destination = "udp:8.8.8.8:53".parse()?;
            let _tcp = pools
                .tcp
                .as_ref()
                .unwrap()
                .tcp(&"example.com:80".parse()?, || async {
                    Ok(Box::new(client) as BoxedStream)
                })
                .await?;
            assert_eq!(
                FrameMetadata::Unmarshal(&mut peer, false).await?.SessionID,
                1
            );
            let mut udp = pools
                .pool_for_udp(53)?
                .unwrap()
                .udp(&d, [0; 8], || async { Err(XrayError::Closed) })
                .await?;
            udp.write_packet(UdpPacket {
                payload: Bytes::from_static(b"query"),
                destination: d,
                source: None,
            })
            .await?;
            let first = FrameMetadata::Unmarshal(&mut peer, false).await?;
            assert_eq!(first.SessionID, 2);
            assert_eq!(first.SessionStatus, SessionStatus::New);
            let mut replies = Vec::new();
            for source in [
                "udp:1.1.1.1:1111",
                "udp:example.com:2222",
                "udp:3.3.3.3:3333",
            ] {
                let mut response = FrameMetadata::new(2, SessionStatus::Keep);
                response.Target = Some(source.parse()?);
                response.data = Some(Bytes::from_static(b"reply"));
                response.write_to(&mut peer).await?;
                replies.push((source, udp.read_packet().await?));
            }
            peer.shutdown().await?;
            for (source, pkt) in replies {
                assert_eq!(pkt.payload, &b"reply"[..]);
                assert_eq!(pkt.destination.to_string(), source);
            }
            Ok(())
        })
        .await
        .unwrap()
    }
}
