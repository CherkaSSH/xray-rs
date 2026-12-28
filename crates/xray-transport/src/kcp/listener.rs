use super::{
    KcpSocket, Settings, UdpSocketPacketConn,
    conn::Session,
    segment::{Body, Segment},
};

use bytes::Bytes;
use std::{collections::HashMap, net::SocketAddr, sync::Arc};
use tokio::{
    net::UdpSocket,
    sync::{Mutex, mpsc},
    task::{JoinHandle, JoinSet},
};
use xray_common::{BoxedStream, Result, XrayError};

type Accepted = Result<(BoxedStream, SocketAddr)>;

struct Listener {
    local: SocketAddr,
    accepted: Mutex<mpsc::Receiver<Accepted>>,
    worker: JoinHandle<()>,
}

impl Drop for Listener {
    fn drop(&mut self) {
        // Dropping the demultiplexer also aborts its JoinSet of sessions.
        self.worker.abort();
    }
}

#[async_trait::async_trait]
impl crate::Listener for Listener {
    fn Addr(&self) -> Result<SocketAddr> {
        Ok(self.local)
    }

    async fn Accept(&self) -> Accepted {
        self.accepted
            .lock()
            .await
            .recv()
            .await
            .ok_or(XrayError::Closed)?
    }
}

pub(super) async fn bind(addr: SocketAddr, cfg: Arc<Settings>) -> Result<Box<dyn crate::Listener>> {
    let socket = Arc::new(UdpSocket::bind(addr).await?);
    let local = socket.local_addr()?;
    let (tx, rx) = mpsc::channel(128);
    let worker = tokio::spawn(async move {
        if let Err(e) = demux(socket, cfg, &tx).await {
            let _ = tx.send(Err(e)).await;
        }
    });
    Ok(Box::new(Listener {
        local,
        accepted: Mutex::new(rx),
        worker,
    }))
}

async fn demux(
    socket: Arc<UdpSocket>,
    cfg: Arc<Settings>,
    accepted: &mpsc::Sender<Accepted>,
) -> Result<()> {
    let (kcp_socket, mut masked_in) = if cfg.outer_masks.is_empty() {
        (KcpSocket::raw(socket.clone()), None)
    } else {
        let local = socket.local_addr()?;
        let base = Box::new(UdpSocketPacketConn::new(socket.clone(), local, None));
        let masked = crate::finalmask::udp::ApplyUdpServer(base, &cfg.outer_masks)?;
        let (sock, rx) = KcpSocket::wrap_masked(masked, local);
        (sock, Some(rx))
    };
    let mut sessions = HashMap::<(SocketAddr, u16), mpsc::Sender<Bytes>>::new();
    let mut tasks = JoinSet::new();
    let mut buf = vec![0; 65536];
    loop {
        let (n, peer) = tokio::select! {
            done = tasks.join_next(), if !tasks.is_empty() => {
                if let Some(Ok(key)) = done { sessions.remove(&key); }
                continue;
            }
            packet = async {
                match masked_in.as_mut() {
                    Some(rx) => match rx.recv().await {
                        Some((payload, Some(peer))) if payload.len() <= buf.len() => {
                            let len = payload.len();
                            buf[..len].copy_from_slice(&payload);
                            Ok((len, peer))
                        }
                        Some(_) => Ok((0, SocketAddr::from(([0, 0, 0, 0], 0)))),
                        None => Err(std::io::Error::new(
                            std::io::ErrorKind::UnexpectedEof,
                            "masked KCP UDP listener closed",
                        )),
                    },
                    None => socket.recv_from(&mut buf).await,
                }
            } => packet?,
        };
        if n == 0 {
            continue;
        }
        let Some(packet) = cfg.masks.decode(&mut buf[..n]) else {
            continue;
        };
        let Some(first) = Segment::parse(&mut &packet[..]) else {
            continue;
        };
        let key = (peer, first.conv);
        if let Some(sender) = sessions.get(&key) {
            // A slow conversation cannot stall every other peer. The sender
            // will retransmit a dropped datagram once the queue drains.
            if let Ok(permit) = sender.try_reserve() {
                permit.send(Bytes::copy_from_slice(packet));
            }
            continue;
        }
        if matches!(
            first.body,
            Body::Control {
                terminate: true,
                ..
            } | Body::Ack { .. }
        ) {
            continue;
        }
        let Ok(permit) = accepted.try_reserve() else {
            continue;
        };
        let (tx, rx) = mpsc::channel(1024);
        let (stream, session) =
            Session::new(cfg.clone(), kcp_socket.clone(), peer, first.conv, Some(rx))?;
        let _ = tx.try_send(Bytes::copy_from_slice(packet));
        sessions.insert(key, tx);
        tasks.spawn(async move {
            session.run().await;
            key
        });
        permit.send(Ok((stream, peer)));
    }
}
