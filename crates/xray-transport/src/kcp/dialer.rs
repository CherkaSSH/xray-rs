use super::{KcpSocket, Settings, UdpSocketPacketConn, conn::Session};
use crate::SystemDialer;
use std::sync::{
    Arc,
    atomic::{AtomicU16, Ordering},
};
use tokio::sync::mpsc;
use xray_common::{BoxedStream, Destination, Network, Result};
use xray_config::SocketConfig;

pub(super) struct Dialer {
    base: Arc<dyn SystemDialer>,
    cfg: Arc<Settings>,
    sockopt: Option<SocketConfig>,
    next: AtomicU16,
}

impl Dialer {
    pub fn new(
        base: Arc<dyn SystemDialer>,
        cfg: Arc<Settings>,
        sockopt: Option<SocketConfig>,
    ) -> Self {
        Self {
            base,
            cfg,
            sockopt,
            next: AtomicU16::new(rand::random()),
        }
    }
}

#[async_trait::async_trait]
impl crate::Dialer for Dialer {
    async fn Dial(&self, dest: &Destination) -> Result<BoxedStream> {
        let mut udp;
        let dest = if dest.Network == Network::UDP {
            dest
        } else {
            udp = dest.clone();
            udp.Network = Network::UDP;
            &udp
        };
        let socket = Arc::new(self.base.DialUDP(dest, self.sockopt.as_ref()).await?);
        let peer = socket.peer_addr()?;
        let conv = self.next.fetch_add(1, Ordering::Relaxed);
        let (kcp_socket, input_rx) = if self.cfg.outer_masks.is_empty() {
            (KcpSocket::raw(socket), None)
        } else {
            let local = socket.local_addr()?;
            let base = Box::new(UdpSocketPacketConn::new(socket, local, Some(peer)));
            let masked = crate::finalmask::udp::ApplyUdpClient(base, &self.cfg.outer_masks)?;
            let (sock, mut raw_in) = KcpSocket::wrap_masked(masked, local);
            let (tx, rx) = mpsc::channel(1024);
            tokio::spawn(async move {
                while let Some((payload, _)) = raw_in.recv().await {
                    if tx.send(payload).await.is_err() {
                        break;
                    }
                }
            });
            (sock, Some(rx))
        };
        let (stream, session) = Session::new(self.cfg.clone(), kcp_socket, peer, conv, input_rx)?;
        tokio::spawn(session.run());
        Ok(stream)
    }
}
