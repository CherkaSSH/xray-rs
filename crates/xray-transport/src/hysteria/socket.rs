#![allow(non_snake_case, non_camel_case_types, non_upper_case_globals)]
use std::{
    fmt, io,
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context as TaskContext, Poll},
};

use bytes::Bytes;
use tokio::sync::mpsc;
use tokio_util::task::AbortOnDropHandle;
use xray_common::{Destination, Network, PacketConn, Result, UdpPacket, XrayError};

/// `PacketConn` view over a tokio UDP socket, preserving destination metadata
/// for the finalmask UDP pipeline.
pub(crate) struct UdpSocketPacketConn {
    socket: Arc<tokio::net::UdpSocket>,
    local: SocketAddr,
    fixed_peer: Option<SocketAddr>,
}

impl UdpSocketPacketConn {
    pub fn new(
        socket: Arc<tokio::net::UdpSocket>,
        local: SocketAddr,
        fixed_peer: Option<SocketAddr>,
    ) -> Self {
        Self {
            socket,
            local,
            fixed_peer,
        }
    }
}

#[async_trait::async_trait]
impl PacketConn for UdpSocketPacketConn {
    async fn read_packet(&mut self) -> Result<UdpPacket> {
        let mut buf = vec![0u8; 65535];
        let (n, source) = self.socket.recv_from(&mut buf).await?;
        buf.truncate(n);
        let destination = match self.fixed_peer {
            Some(peer) => Destination::from_socket(Network::UDP, peer),
            None => Destination::from_socket(Network::UDP, self.local),
        };
        Ok(UdpPacket {
            payload: Bytes::from(buf),
            source: Some(source),
            destination,
        })
    }

    async fn write_packet(&mut self, packet: UdpPacket) -> Result<()> {
        let target = match self.fixed_peer {
            Some(peer) => peer,
            None => packet
                .destination
                .socket_addr()
                .ok_or_else(|| XrayError::Protocol("UDP destination is not an IP".into()))?,
        };
        self.socket.send_to(&packet.payload, target).await?;
        Ok(())
    }

    async fn close(&mut self) -> Result<()> {
        Ok(())
    }
}

#[derive(Debug)]
struct AlwaysWritable;

impl quinn::UdpPoller for AlwaysWritable {
    fn poll_writable(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// Adapts a `PacketConn` (possibly wrapped in finalmask UDP layers) to the
/// `quinn::AsyncUdpSocket` interface.
pub(crate) struct PacketConnSocket {
    local: SocketAddr,
    out: mpsc::UnboundedSender<UdpPacket>,
    incoming: Mutex<mpsc::UnboundedReceiver<UdpPacket>>,
    _task: AbortOnDropHandle<()>,
}

impl fmt::Debug for PacketConnSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PacketConnSocket")
            .field("local", &self.local)
            .finish()
    }
}

impl PacketConnSocket {
    pub fn new(mut conn: Box<dyn PacketConn>, local: SocketAddr) -> Self {
        let (out_tx, mut out_rx) = mpsc::unbounded_channel::<UdpPacket>();
        let (in_tx, in_rx) = mpsc::unbounded_channel::<UdpPacket>();
        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    cmd = out_rx.recv() => match cmd {
                        Some(packet) => {
                            if conn.write_packet(packet).await.is_err() {
                                break;
                            }
                        }
                        None => break,
                    },
                    res = conn.read_packet() => match res {
                        Ok(packet) => {
                            if in_tx.send(packet).is_err() {
                                break;
                            }
                        }
                        Err(XrayError::Closed) => break,
                        Err(_) => continue,
                    },
                }
            }
            let _ = conn.close().await;
        });
        Self {
            local,
            out: out_tx,
            incoming: Mutex::new(in_rx),
            _task: AbortOnDropHandle::new(task),
        }
    }
}

impl quinn::AsyncUdpSocket for PacketConnSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn quinn::UdpPoller>> {
        Box::pin(AlwaysWritable)
    }

    fn try_send(&self, transmit: &quinn::udp::Transmit<'_>) -> io::Result<()> {
        let packet = UdpPacket {
            payload: Bytes::copy_from_slice(transmit.contents),
            source: Some(self.local),
            destination: Destination::from_socket(Network::UDP, transmit.destination),
        };
        self.out
            .send(packet)
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "hysteria UDP channel closed"))
    }

    fn poll_recv(
        &self,
        cx: &mut TaskContext<'_>,
        bufs: &mut [io::IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let mut rx = self.incoming.lock().unwrap_or_else(|e| e.into_inner());
        match rx.poll_recv(cx) {
            Poll::Ready(Some(packet)) => {
                if bufs.is_empty() || meta.is_empty() {
                    return Poll::Ready(Ok(0));
                }
                let len = packet.payload.len().min(bufs[0].len());
                bufs[0][..len].copy_from_slice(&packet.payload[..len]);
                meta[0].addr = packet.source.unwrap_or(self.local);
                meta[0].len = len;
                meta[0].stride = len;
                meta[0].ecn = None;
                meta[0].dst_ip = None;
                Poll::Ready(Ok(1))
            }
            Poll::Ready(None) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "hysteria UDP channel closed",
            ))),
            Poll::Pending => Poll::Pending,
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local)
    }
}
