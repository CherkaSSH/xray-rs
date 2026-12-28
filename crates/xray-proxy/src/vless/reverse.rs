//! VLESS reverse: the public portal endpoint and the intranet carrier bridge.
use super::encoding;
use crate::{Dispatcher, SessionContext, serve::mux};
use bytes::Bytes;
use prost::Message;
use rand::{Rng, RngCore};
use std::{
    future::Future,
    net::SocketAddr,
    sync::{Arc, Weak},
    time::Duration,
};
use tokio::{sync::mpsc, task::JoinSet, time::MissedTickBehavior};
use tokio_util::sync::CancellationToken;
use xray_common::{
    Address, BoxedStream, Destination, MemoryUser, Network, PacketConn, Result, UdpPacket,
};

const ACTIVE: i32 = 0;
const DRAIN: i32 = 1;
const CONTROL_CAPACITY: usize = 16;
const PORTAL_CAPACITY: usize = 32;

#[derive(Clone, PartialEq, prost::Message)]
pub(super) struct Control {
    #[prost(int32, tag = "1")]
    pub state: i32,
    #[prost(bytes = "vec", tag = "99")]
    pub random: Vec<u8>,
}

impl Control {
    fn new(state: i32) -> Self {
        let mut random = vec![0; rand::thread_rng().gen_range(1..=64)];
        rand::thread_rng().fill_bytes(&mut random);
        Self { state, random }
    }
}

fn reverse_destination() -> Destination {
    Destination {
        Network: Network::UDP,
        Address: Address::Domain("reverse".into()),
        Port: 0,
    }
}

async fn send_control(
    control: &mut Box<dyn PacketConn>,
    destination: &Destination,
    state: i32,
) -> Result<()> {
    control
        .write_packet(UdpPacket {
            payload: Bytes::from(Control::new(state).encode_to_vec()),
            source: None,
            destination: destination.clone(),
        })
        .await
}

enum Opened {
    Tcp(BoxedStream),
    Udp(Box<dyn PacketConn>),
}

/// Public endpoint on the reverse server: the carrier is a multiplex client
/// which opens the control session first and then relays portal requests.
pub(super) async fn serve_portal(
    tag: &str,
    stream: BoxedStream,
    dispatcher: Arc<dyn Dispatcher>,
    cancel: CancellationToken,
) -> Result<()> {
    crate::serve::handshake_complete();
    let mut client = mux::Client::new(stream, 0);
    let control_destination = reverse_destination();
    let mut control = client.udp(&control_destination, [0; 8]).await?;
    send_control(&mut control, &control_destination, ACTIVE).await?;

    let (tx, mut rx) = mpsc::channel::<(Destination, BoxedStream)>(PORTAL_CAPACITY);
    dispatcher
        .reverse()
        .register_portal_session(tag, tx)
        .await?;

    let mut workers = JoinSet::<()>::new();
    let mut ticker = tokio::time::interval(Duration::from_secs(2));
    ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
    ticker.tick().await;
    let mut counter = 1u32;
    let mut draining = false;
    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            request = rx.recv() => {
                let Some((destination, stream)) = request else {
                    break;
                };
                let opened = if destination.Network == Network::UDP {
                    client.udp(&destination, [0; 8]).await.map(Opened::Udp)
                } else {
                    client.tcp(&destination).await.map(Opened::Tcp)
                };
                match opened {
                    Ok(Opened::Tcp(mut remote)) => {
                        let mut local = stream;
                        workers.spawn(async move {
                            if let Err(e) = xray_common::copy_bidirectional_adaptive(&mut local, &mut remote).await {
                                tracing::debug!(error = %e, "reverse portal TCP relay ended");
                            }
                        });
                    }
                    Ok(Opened::Udp(remote)) => {
                        workers.spawn(async move {
                            let local = encoding::udp_stream(stream, destination);
                            if let Err(e) = xray_common::relay_packets(local, remote).await {
                                tracing::debug!(error = %e, "reverse portal UDP relay ended");
                            }
                        });
                    }
                    Err(e) => tracing::debug!(error = %e, "reverse portal open failed"),
                }
            },
            _ = ticker.tick() => {
                counter = (counter + 1) % 5;
                if client.total() > 256 {
                    draining = true;
                }
                let state = if draining {
                    DRAIN
                } else if counter == 1 {
                    ACTIVE
                } else {
                    continue;
                };
                if send_control(&mut control, &control_destination, state).await.is_err() {
                    break;
                }
            },
            Some(result) = workers.join_next(), if !workers.is_empty() => {
                if let Err(e) = result {
                    tracing::debug!(error = %e, "reverse portal worker failed");
                }
            }
        }
    }
    workers.abort_all();
    Ok(())
}

/// Intranet side: keep at least one reverse carrier open so the remote public
/// endpoint can open multiplex sessions into the local dispatcher.
pub(super) fn start_intranet<F, Fut>(
    tag: String,
    user: MemoryUser,
    base: Destination,
    opener: F,
    dispatcher: Weak<dyn Dispatcher>,
    cancel: CancellationToken,
) -> Result<()>
where
    F: Fn() -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<BoxedStream>> + Send + 'static,
{
    tokio::spawn(async move {
        let mut workers = JoinSet::<Result<()>>::new();
        let mut next_open = tokio::time::Instant::now();
        loop {
            if cancel.is_cancelled() {
                break;
            }
            while let Some(result) = workers.try_join_next() {
                if let Ok(Err(e)) = result {
                    tracing::debug!(error = %e, "reverse intranet carrier ended");
                }
            }
            if workers.is_empty() {
                if tokio::time::Instant::now() < next_open {
                    tokio::select! {
                        _ = cancel.cancelled() => break,
                        _ = tokio::time::sleep_until(next_open) => {}
                    }
                    continue;
                }
                let opened = tokio::select! {
                    _ = cancel.cancelled() => break,
                    result = opener() => result,
                };
                match opened {
                    Ok(stream) => {
                        let Some(dispatcher) = dispatcher.upgrade() else {
                            break;
                        };
                        let source = stream
                            .peer_addr()
                            .unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 0)));
                        let local = stream.local_addr();
                        let mut context =
                            SessionContext::new(tag.clone(), source, base.clone()).with_user(&user);
                        context.local = local;
                        context.inbound_protocol = "vless-reverse".into();
                        let (control, mut controls) = mpsc::channel::<Bytes>(CONTROL_CAPACITY);
                        let server = mux::Server::default();
                        workers.spawn(async move {
                            let mut serving = std::pin::pin!(server.serve_reverse(
                                stream, dispatcher, context, control
                            ));
                            loop {
                                tokio::select! {
                                    result = serving.as_mut() => {
                                        if let Err(e) = &result {
                                            tracing::debug!(error = %e, "reverse intranet carrier ended");
                                        }
                                        return result;
                                    }
                                    message = controls.recv() => match message {
                                        Some(bytes) => {
                                            if let Err(e) = Control::decode(bytes.as_ref()) {
                                                tracing::debug!(error = %e, "invalid reverse control message");
                                            }
                                        }
                                        None => return serving.as_mut().await,
                                    },
                                }
                            }
                        });
                    }
                    Err(e) => {
                        tracing::debug!(error = %e, "failed to open reverse carrier");
                        tokio::select! {
                            _ = cancel.cancelled() => break,
                            _ = tokio::time::sleep(Duration::from_secs(2)) => {}
                        }
                        continue;
                    }
                }
            }
            tokio::select! {
                _ = cancel.cancelled() => break,
                result = workers.join_next(), if !workers.is_empty() => {
                    match result {
                        Some(Ok(Ok(()))) | None => {}
                        Some(Ok(Err(e))) => tracing::debug!(error = %e, "reverse intranet carrier ended"),
                        Some(Err(e)) => tracing::debug!(error = %e, "reverse intranet worker failed"),
                    }
                    if workers.is_empty() {
                        next_open = tokio::time::Instant::now() + Duration::from_secs(2);
                    }
                }
                _ = tokio::time::sleep(Duration::from_secs(2)) => {}
            }
        }
        workers.abort_all();
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ReverseRegistry;
    use async_trait::async_trait;
    use std::sync::Mutex;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        sync::mpsc,
    };
    use xray_common::{Destination, PacketConn, XrayError};

    #[derive(Default)]
    struct TestRegistry {
        sender: Mutex<Option<mpsc::Sender<(Destination, BoxedStream)>>>,
    }

    #[async_trait]
    impl ReverseRegistry for TestRegistry {
        async fn register_portal_session(
            &self,
            tag: &str,
            sender: mpsc::Sender<(Destination, BoxedStream)>,
        ) -> Result<()> {
            if tag != "portal" {
                return Err(XrayError::Auth("unknown reverse tag".into()));
            }
            *self.sender.lock().unwrap() = Some(sender);
            Ok(())
        }

        async fn dial_portal(&self, tag: &str, dest: Destination) -> Result<BoxedStream> {
            if tag != "portal" {
                return Err(XrayError::Auth("unknown reverse tag".into()));
            }
            let tx = self
                .sender
                .lock()
                .unwrap()
                .clone()
                .ok_or(XrayError::Closed)?;
            let (local, remote) = tokio::io::duplex(65536);
            tx.send((dest, Box::new(remote) as BoxedStream))
                .await
                .map_err(|_| XrayError::Closed)?;
            Ok(Box::new(local))
        }
    }

    struct EchoDispatcher {
        registry: Arc<TestRegistry>,
        expected: Destination,
        seen: Arc<Mutex<Option<(String, String)>>>,
        tcp_len: usize,
    }

    #[async_trait]
    impl Dispatcher for EchoDispatcher {
        async fn dispatch_tcp(&self, ctx: SessionContext, mut stream: BoxedStream) -> Result<()> {
            if ctx.destination != self.expected {
                return Err(XrayError::Protocol("unexpected TCP destination".into()));
            }
            *self.seen.lock().unwrap() =
                Some((ctx.inbound_tag.clone(), ctx.inbound_protocol.clone()));
            let mut payload = vec![0; self.tcp_len];
            stream.read_exact(&mut payload).await?;
            stream.write_all(&payload).await?;
            stream.flush().await?;
            Ok(())
        }

        async fn dispatch_udp(
            &self,
            ctx: SessionContext,
            mut conn: Box<dyn PacketConn>,
        ) -> Result<()> {
            if ctx.destination != self.expected {
                return Err(XrayError::Protocol("unexpected UDP destination".into()));
            }
            *self.seen.lock().unwrap() =
                Some((ctx.inbound_tag.clone(), ctx.inbound_protocol.clone()));
            let packet = conn.read_packet().await?;
            conn.write_packet(UdpPacket {
                payload: packet.payload,
                source: Some(ctx.source),
                destination: packet.destination,
            })
            .await
        }

        async fn dial_outbound_tcp(&self, _: &str, _: &Destination) -> Result<BoxedStream> {
            Err(XrayError::Unsupported("dial_outbound_tcp".into()))
        }

        async fn dial_outbound_udp(&self, _: &str, _: &Destination) -> Result<Box<dyn PacketConn>> {
            Err(XrayError::Unsupported("dial_outbound_udp".into()))
        }

        fn dns(&self) -> Option<Arc<dyn crate::DnsLookup>> {
            None
        }

        fn reverse(&self) -> Arc<dyn ReverseRegistry> {
            self.registry.clone()
        }
    }

    fn context() -> SessionContext {
        let mut context = SessionContext::new(
            "bridge",
            "127.0.0.1:1111".parse().unwrap(),
            "tcp:v1.rvs.cool:0".parse().unwrap(),
        );
        context.inbound_protocol = "vless-reverse".into();
        context
    }

    async fn wait_portal(registry: &TestRegistry) -> Result<()> {
        for _ in 0..200 {
            if registry.sender.lock().unwrap().is_some() {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        Err(XrayError::Timeout)
    }

    #[test]
    fn control_active_and_drain_wire_state() -> Result<()> {
        for state in [ACTIVE, DRAIN] {
            let bytes = Control::new(state).encode_to_vec();
            let decoded = Control::decode(bytes.as_ref()).unwrap();
            assert_eq!(decoded.state, state);
            assert!((1..=64).contains(&decoded.random.len()));
        }
        Ok(())
    }

    fn spawn_intranet_side(
        stream: BoxedStream,
        dispatcher: Arc<dyn Dispatcher>,
    ) -> tokio::task::JoinHandle<Result<()>> {
        tokio::spawn(async move {
            let (control, mut controls) = mpsc::channel::<Bytes>(8);
            let server = mux::Server::default();
            let mut serving =
                std::pin::pin!(server.serve_reverse(stream, dispatcher, context(), control));
            loop {
                tokio::select! {
                    result = serving.as_mut() => return result,
                    bytes = controls.recv() => match bytes {
                        Some(bytes) => {
                            let _ = Control::decode(bytes.as_ref());
                        }
                        None => return serving.as_mut().await,
                    },
                }
            }
        })
    }

    #[tokio::test]
    async fn portal_tcp_roundtrip() -> Result<()> {
        tokio::time::timeout(Duration::from_secs(5), async {
            let registry = Arc::new(TestRegistry::default());
            let target: Destination = "tcp:example.com:80".parse()?;
            let seen = Arc::new(Mutex::new(None));
            let public = Arc::new(EchoDispatcher {
                registry: registry.clone(),
                expected: target.clone(),
                seen: Arc::new(Mutex::new(None)),
                tcp_len: 0,
            });
            let intranet = Arc::new(EchoDispatcher {
                registry: registry.clone(),
                expected: target.clone(),
                seen: seen.clone(),
                tcp_len: 12,
            });
            let (portal_wire, intranet_wire) = tokio::io::duplex(65536);
            let cancel = CancellationToken::new();
            let portal = tokio::spawn(serve_portal(
                "portal",
                Box::new(portal_wire),
                public,
                cancel.clone(),
            ));
            let intranet_task = spawn_intranet_side(Box::new(intranet_wire), intranet);
            wait_portal(&registry).await?;

            let mut stream = registry.dial_portal("portal", target).await?;
            stream.write_all(b"hello portal").await?;
            let mut reply = vec![0; 12];
            stream.read_exact(&mut reply).await?;
            assert_eq!(reply, b"hello portal");
            assert_eq!(
                seen.lock().unwrap().clone(),
                Some(("bridge".into(), "vless-reverse".into()))
            );
            cancel.cancel();
            portal.abort();
            intranet_task.abort();
            Ok::<_, XrayError>(())
        })
        .await
        .map_err(|_| XrayError::Timeout)??;
        Ok(())
    }

    #[tokio::test]
    async fn portal_udp_roundtrip() -> Result<()> {
        tokio::time::timeout(Duration::from_secs(5), async {
            let registry = Arc::new(TestRegistry::default());
            let target: Destination = "udp:example.com:53".parse()?;
            let seen = Arc::new(Mutex::new(None));
            let public = Arc::new(EchoDispatcher {
                registry: registry.clone(),
                expected: target.clone(),
                seen: Arc::new(Mutex::new(None)),
                tcp_len: 0,
            });
            let intranet = Arc::new(EchoDispatcher {
                registry: registry.clone(),
                expected: target.clone(),
                seen: seen.clone(),
                tcp_len: 0,
            });
            let (portal_wire, intranet_wire) = tokio::io::duplex(65536);
            let cancel = CancellationToken::new();
            let portal = tokio::spawn(serve_portal(
                "portal",
                Box::new(portal_wire),
                public,
                cancel.clone(),
            ));
            let intranet_task = spawn_intranet_side(Box::new(intranet_wire), intranet);
            wait_portal(&registry).await?;

            let stream = registry.dial_portal("portal", target.clone()).await?;
            let mut packets = encoding::udp_stream(stream, target.clone());
            packets
                .write_packet(UdpPacket {
                    payload: Bytes::from_static(b"udp payload"),
                    source: None,
                    destination: target,
                })
                .await?;
            let reply = packets.read_packet().await?;
            assert_eq!(reply.payload, &b"udp payload"[..]);
            assert_eq!(
                seen.lock().unwrap().clone(),
                Some(("bridge".into(), "vless-reverse".into()))
            );
            cancel.cancel();
            portal.abort();
            intranet_task.abort();
            Ok::<_, XrayError>(())
        })
        .await
        .map_err(|_| XrayError::Timeout)??;
        Ok(())
    }

    #[tokio::test]
    async fn intranet_bridge_opens_carrier() -> Result<()> {
        tokio::time::timeout(Duration::from_secs(5), async {
            let registry = Arc::new(TestRegistry::default());
            let seen = Arc::new(Mutex::new(None));
            let dispatcher: Arc<dyn Dispatcher> = Arc::new(EchoDispatcher {
                registry: registry.clone(),
                expected: "tcp:example.com:443".parse()?,
                seen: seen.clone(),
                tcp_len: 10,
            });
            let weak = Arc::downgrade(&dispatcher);
            let (intranet_wire, public_wire) = tokio::io::duplex(65536);
            let slot = Arc::new(Mutex::new(Some(Box::new(intranet_wire) as BoxedStream)));
            let slot_opener = slot.clone();
            let cancel = CancellationToken::new();
            start_intranet(
                "bridge".into(),
                MemoryUser {
                    Email: "user@example.com".into(),
                    Level: 3,
                    Account: xray_common::UserAccount::Vless {
                        id: uuid::Uuid::new_v4(),
                        flow: String::new(),
                        encryption: "none".into(),
                        reverse_tag: Some("bridge".into()),
                    },
                },
                "tcp:127.0.0.1:443".parse()?,
                move || {
                    let slot = slot_opener.clone();
                    async move { slot.lock().unwrap().take().ok_or(XrayError::Closed) }
                },
                weak,
                cancel.clone(),
            )?;
            let portal = tokio::spawn(serve_portal(
                "portal",
                Box::new(public_wire),
                dispatcher.clone(),
                cancel.clone(),
            ));
            for _ in 0..200 {
                if wait_portal(&registry).await.is_ok() {
                    let target = "tcp:example.com:443".parse()?;
                    let mut stream = registry.dial_portal("portal", target).await?;
                    stream.write_all(b"via bridge").await?;
                    let mut reply = vec![0; 10];
                    stream.read_exact(&mut reply).await?;
                    assert_eq!(reply, b"via bridge");
                    assert_eq!(
                        seen.lock().unwrap().clone(),
                        Some(("bridge".into(), "vless-reverse".into()))
                    );
                    cancel.cancel();
                    portal.abort();
                    return Ok(());
                }
                tokio::task::yield_now().await;
            }
            Err(XrayError::Timeout)
        })
        .await
        .map_err(|_| XrayError::Timeout)??;
        Ok(())
    }
}
