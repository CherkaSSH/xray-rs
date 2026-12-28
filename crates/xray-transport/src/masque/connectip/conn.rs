#![allow(non_snake_case, non_camel_case_types, non_upper_case_globals)]
//! CONNECT-IP tunnel connection. Ported from `connectip/conn.go` and
//! `connectip/address.go` connection plumbing.

use super::address::{AddressRequest, new_address_request};
use super::capsule::{
    AddressAssignCapsule, AddressRequestCapsule, AddressRequestID, AssignedAddress, CapsuleDecoder,
    IPRoute, RouteAdvertisementCapsule, append_varint, capsuleTypeAddressAssign,
    capsuleTypeAddressRequest, capsuleTypeDatagram, capsuleTypeRouteAdvertisement,
    datagram_capsule, parse_varint, parseAddressAssignCapsule, parseAddressRequestCapsule,
    parseRouteAdvertisementCapsule, varint_len,
};
use super::checksum::calculateIPv4Checksum;
use super::icmp::composeICMPTooLargePacket;
use futures_util::task::AtomicWaker;
use ipnet::IpNet;
use std::collections::VecDeque;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Notify, mpsc, watch};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use xray_common::{Result, XrayError};

const maxQueuedCapsules: usize = 128;
const maxQueuedPackets: usize = 1024;
const maxCapsulePacketSize: usize = (1 << 16) - 1;

const ipProtoICMP: u8 = 1;
const ipProtoICMPv6: u8 = 58;

/// Error returned when the peer closes the CONNECT-IP stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CloseError {
    pub Remote: bool,
}

impl std::fmt::Display for CloseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("use of closed network connection")
    }
}

impl std::error::Error for CloseError {}

/// Reason a QUIC HTTP/3 datagram could not be sent.
#[derive(Debug)]
pub enum DatagramError {
    TooLarge,
    Closed,
    Other(String),
}

/// Stream reader half yielding raw capsule stream bytes.
#[async_trait::async_trait]
pub trait TunnelRead: Send {
    async fn read_bytes(&mut self, buf: &mut [u8]) -> std::io::Result<usize>;
}

/// Stream writer half accepting raw capsule stream bytes.
#[async_trait::async_trait]
pub trait TunnelWrite: Send {
    async fn write_bytes(&mut self, data: &[u8]) -> std::io::Result<()>;
    async fn shutdown(&mut self) -> std::io::Result<()>;
}

/// HTTP/3 QUIC datagram transport bound to a single request stream.
#[async_trait::async_trait]
pub trait DatagramIo: Send + Sync {
    /// Quarter-stream identifier (`StreamID / 4`).
    fn quarter_stream_id(&self) -> u64;
    /// Maximum QUIC datagram payload size including HTTP/3 datagram framing.
    fn max_size(&self) -> Option<usize>;
    fn send(&self, data: Vec<u8>) -> std::result::Result<(), DatagramError>;
    /// Receive one HTTP/3 datagram payload (after the quarter-stream prefix).
    async fn recv(&self) -> Result<Vec<u8>>;
}

enum OutMsg {
    Bytes(Vec<u8>),
    Fin,
}

#[derive(Default)]
struct PacketQueue {
    queue: Mutex<VecDeque<Vec<u8>>>,
    waker: AtomicWaker,
}

impl PacketQueue {
    fn push(&self, packet: Vec<u8>) {
        let mut queue = self.queue.lock().expect("packet queue");
        if queue.len() >= maxQueuedPackets {
            return;
        }
        queue.push_back(packet);
        drop(queue);
        self.waker.wake();
    }

    fn poll_pop(&self, cx: &mut Context<'_>) -> Poll<Vec<u8>> {
        if let Some(packet) = self.queue.lock().expect("packet queue").pop_front() {
            return Poll::Ready(packet);
        }
        self.waker.register(cx.waker());
        if let Some(packet) = self.queue.lock().expect("packet queue").pop_front() {
            return Poll::Ready(packet);
        }
        Poll::Pending
    }

    fn wake(&self) {
        self.waker.wake();
    }

    fn is_empty(&self) -> bool {
        self.queue.lock().expect("packet queue").is_empty()
    }
}

struct State {
    peer_addresses: Option<Vec<IpNet>>,
    assigned_addresses: Vec<IpNet>,
    local_routes: Vec<IPRoute>,
    last_address_request_id: AddressRequestID,
    latest_routes: Option<Vec<IPRoute>>,
}

struct Shared {
    state: Mutex<State>,
    closed: AtomicBool,
    close_remote: AtomicBool,
    packets: PacketQueue,
    closed_tx: watch::Sender<bool>,
    routes_notify: Notify,
    out: mpsc::UnboundedSender<OutMsg>,
    cancel: CancellationToken,
    bare: bool,
    datagrams: Option<Arc<dyn DatagramIo>>,
    h3_datagram_warned: AtomicBool,
}

impl Shared {
    fn close(&self, remote: bool, send_fin: bool) {
        if self.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        self.close_remote.store(remote, Ordering::SeqCst);
        self.packets.wake();
        self.closed_tx.send_replace(true);
        self.routes_notify.notify_waiters();
        if send_fin {
            let _ = self.out.send(OutMsg::Fin);
        }
        self.cancel.cancel();
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    fn max_datagram_ip_size(&self) -> usize {
        let Some(datagrams) = &self.datagrams else {
            return maxCapsulePacketSize;
        };
        let Some(size) = datagrams.max_size() else {
            return 0;
        };
        let overhead = varint_len(datagrams.quarter_stream_id()) + 1;
        size.saturating_sub(overhead)
    }

    fn write_packet(&self, b: &[u8]) -> Result<Option<Vec<u8>>> {
        if self.is_closed() {
            return Err(XrayError::Closed);
        }
        let Some(packet) = compose_datagram(b) else {
            return Ok(None);
        };
        let context_id_len = if self.bare { 0 } else { 1 };
        if let Some(datagrams) = &self.datagrams {
            let mut data = Vec::with_capacity(context_id_len + packet.len());
            if !self.bare {
                append_varint(&mut data, 0);
            }
            data.extend_from_slice(&packet);
            match datagrams.send(data) {
                Ok(()) => Ok(None),
                Err(DatagramError::TooLarge) => {
                    let mtu = self.max_datagram_ip_size() as i64;
                    match composeICMPTooLargePacket(&packet, mtu) {
                        Ok(icmp) => Ok(Some(icmp)),
                        Err(error) => {
                            if error
                                .to_string()
                                .contains("tunnel MTU below the minimum link MTU")
                            {
                                Err(error)
                            } else {
                                Ok(None)
                            }
                        }
                    }
                }
                Err(DatagramError::Closed) => Err(XrayError::Closed),
                Err(DatagramError::Other(message)) => Err(XrayError::Protocol(message)),
            }
        } else {
            let mut payload = Vec::with_capacity(context_id_len + packet.len());
            if !self.bare {
                append_varint(&mut payload, 0);
            }
            payload.extend_from_slice(&packet);
            let capsule = datagram_capsule(&payload);
            if self.out.send(OutMsg::Bytes(capsule)).is_err() {
                return Err(XrayError::Closed);
            }
            Ok(None)
        }
    }

    fn poll_next_packet(&self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        loop {
            match self.packets.poll_pop(cx) {
                Poll::Ready(packet) => {
                    if let Err(error) = handle_incoming_proxied_packet(&self.state, &packet) {
                        tracing::debug!(%error, "dropping proxied packet");
                        continue;
                    }
                    if packet.len() > buf.len() {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "short buffer",
                        )));
                    }
                    buf[..packet.len()].copy_from_slice(&packet);
                    return Poll::Ready(Ok(packet.len()));
                }
                Poll::Pending => {
                    if self.is_closed() && self.packets.is_empty() {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "use of closed network connection",
                        )));
                    }
                    return Poll::Pending;
                }
            }
        }
    }
}

fn compose_datagram(b: &[u8]) -> Option<Vec<u8>> {
    if b.is_empty() {
        tracing::debug!("connect-ip: empty packet");
        return None;
    }
    let mut packet = b.to_vec();
    match packet[0] >> 4 {
        4 => {
            if packet.len() < 20 {
                tracing::debug!("connect-ip: IPv4 packet too short");
                return None;
            }
            let hdr_len = usize::from(packet[0] & 0x0f) * 4;
            let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
            if hdr_len < 20 || hdr_len > total_len || total_len > packet.len() {
                tracing::debug!(
                    header_len = hdr_len,
                    total_len,
                    packet_len = packet.len(),
                    "connect-ip: malformed IPv4 header"
                );
                return None;
            }
            let ttl = packet[8];
            if ttl <= 1 {
                tracing::debug!("connect-ip: datagram TTL too small: {ttl}");
                return None;
            }
            packet[8] -= 1;
            let sum = calculateIPv4Checksum(&packet[..hdr_len]);
            packet[10..12].copy_from_slice(&sum.to_be_bytes());
        }
        6 => {
            if packet.len() < 40 {
                tracing::debug!("connect-ip: IPv6 packet too short");
                return None;
            }
            let hop_limit = packet[7];
            if hop_limit <= 1 {
                tracing::debug!("connect-ip: datagram Hop Limit too small: {hop_limit}");
                return None;
            }
            packet[7] -= 1;
        }
        version => {
            tracing::debug!("connect-ip: unknown IP versions: {version}");
            return None;
        }
    }
    Some(packet)
}

fn ip_version(b: &[u8]) -> u8 {
    b[0] >> 4
}

fn handle_incoming_proxied_packet(
    state: &Mutex<State>,
    data: &[u8],
) -> std::result::Result<(), String> {
    if data.is_empty() {
        return Err("connect-ip: empty packet".into());
    }
    let version = ip_version(data);
    let (src, dst, ip_proto) = match version {
        4 => {
            if data.len() < 20 {
                return Err("connect-ip: malformed datagram: too short".into());
            }
            (
                IpAddr::V4(Ipv4Addr::new(data[12], data[13], data[14], data[15])),
                IpAddr::V4(Ipv4Addr::new(data[16], data[17], data[18], data[19])),
                data[9],
            )
        }
        6 => {
            if data.len() < 40 {
                return Err("connect-ip: malformed datagram: too short".into());
            }
            let mut s = [0u8; 16];
            let mut d = [0u8; 16];
            s.copy_from_slice(&data[8..24]);
            d.copy_from_slice(&data[24..40]);
            (
                IpAddr::V6(Ipv6Addr::from(s)),
                IpAddr::V6(Ipv6Addr::from(d)),
                data[6],
            )
        }
        other => {
            return Err(format!("connect-ip: unknown IP versions: {other}"));
        }
    };

    let state = state.lock().expect("connect-ip state");
    if let Some(peers) = &state.peer_addresses
        && !peers.iter().any(|p| p.contains(&src))
    {
        return Err(format!(
            "connect-ip: datagram source address not allowed: {src}"
        ));
    }

    let mut is_allowed_dst = !state.assigned_addresses.is_empty()
        && state.assigned_addresses.iter().any(|p| p.contains(&dst));
    if !is_allowed_dst {
        is_allowed_dst = state.local_routes.iter().any(|r| {
            if r.StartIP.is_ipv4() != dst.is_ipv4() {
                return false;
            }
            if r.StartIP > dst || dst > r.EndIP {
                return false;
            }
            if (version == 4 && ip_proto == ipProtoICMP)
                || (version == 6 && ip_proto == ipProtoICMPv6)
            {
                return true;
            }
            r.IPProtocol == 0 || r.IPProtocol == ip_proto
        });
    }
    if !is_allowed_dst {
        return Err(format!(
            "connect-ip: datagram destination address / protocol not allowed: {dst} (protocol: {ip_proto})"
        ));
    }
    Ok(())
}

/// Strip the HTTP datagram context ID from a raw HTTP/3 datagram payload or
/// DATAGRAM capsule payload.
pub fn strip_context_id(data: &[u8], bare: bool) -> Option<Vec<u8>> {
    if !bare || data.is_empty() || data[0] == 0 {
        let (context_id, n) = parse_varint(data)?;
        if context_id != 0 {
            return None;
        }
        Some(data[n..].to_vec())
    } else {
        Some(data.to_vec())
    }
}

/// A CONNECT-IP tunnel. `Conn` is cloneable; all clones share the same
/// stream and capsule queues.
#[derive(Clone)]
pub struct Conn {
    inner: Arc<Inner>,
}

struct Inner {
    shared: Arc<Shared>,
    assigned_rx: tokio::sync::Mutex<mpsc::Receiver<Vec<AssignedAddress>>>,
    requests_rx: tokio::sync::Mutex<mpsc::Receiver<AddressRequestCapsule>>,
    tasks: Mutex<Vec<JoinHandle<()>>>,
    writer: Mutex<Option<JoinHandle<()>>>,
}

impl Drop for Inner {
    fn drop(&mut self) {
        if let Ok(mut tasks) = self.tasks.lock() {
            for task in tasks.drain(..) {
                task.abort();
            }
        }
        if let Ok(mut writer) = self.writer.lock()
            && let Some(task) = writer.take()
        {
            task.abort();
        }
    }
}

impl Conn {
    pub(crate) fn new(
        mut read: Box<dyn TunnelRead>,
        mut write: Box<dyn TunnelWrite>,
        datagrams: Option<Arc<dyn DatagramIo>>,
        bare: bool,
    ) -> Conn {
        let (out_tx, mut out_rx) = mpsc::unbounded_channel::<OutMsg>();
        let (closed_tx, _closed_rx) = watch::channel(false);
        let shared = Arc::new(Shared {
            state: Mutex::new(State {
                peer_addresses: None,
                assigned_addresses: Vec::new(),
                local_routes: Vec::new(),
                last_address_request_id: 0,
                latest_routes: None,
            }),
            closed: AtomicBool::new(false),
            close_remote: AtomicBool::new(false),
            packets: PacketQueue::default(),
            closed_tx,
            routes_notify: Notify::new(),
            out: out_tx,
            cancel: CancellationToken::new(),
            bare,
            datagrams: datagrams.clone(),
            h3_datagram_warned: AtomicBool::new(false),
        });

        let (assigned_tx, assigned_rx) = mpsc::channel(maxQueuedCapsules);
        let (requests_tx, requests_rx) = mpsc::channel(maxQueuedCapsules);

        let reader_shared = shared.clone();
        let reader_is_h3 = datagrams.is_some();
        let reader_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 16 * 1024];
            let mut decoder = CapsuleDecoder::default();
            loop {
                let read_result = tokio::select! {
                    _ = reader_shared.cancel.cancelled() => return,
                    result = read.read_bytes(&mut buf) => result,
                };
                match read_result {
                    Ok(0) => {
                        reader_shared.close(true, true);
                        return;
                    }
                    Ok(n) => {
                        decoder.feed(&buf[..n]);
                        loop {
                            match decoder.next() {
                                Ok(Some((typ, payload))) => match typ {
                                    capsuleTypeAddressAssign => {
                                        let capsule = match parseAddressAssignCapsule(&payload) {
                                            Ok(capsule) => capsule,
                                            Err(error) => {
                                                tracing::debug!(%error, "connect-ip: invalid ADDRESS_ASSIGN capsule");
                                                reader_shared.close(true, true);
                                                return;
                                            }
                                        };
                                        let prefixes: Vec<IpNet> = capsule
                                            .AssignedAddresses
                                            .iter()
                                            .filter(|a| !a.Rejected())
                                            .map(|a| a.IPPrefix)
                                            .collect();
                                        reader_shared
                                            .state
                                            .lock()
                                            .expect("connect-ip state")
                                            .assigned_addresses = prefixes;
                                        if assigned_tx.try_send(capsule.AssignedAddresses).is_err()
                                        {
                                            tracing::info!(
                                                "connect-ip: capsule limit exceeded: address assignment queue full"
                                            );
                                            reader_shared.close(true, true);
                                            return;
                                        }
                                    }
                                    capsuleTypeAddressRequest => {
                                        let capsule = match parseAddressRequestCapsule(&payload) {
                                            Ok(capsule) => capsule,
                                            Err(error) => {
                                                tracing::debug!(%error, "connect-ip: invalid ADDRESS_REQUEST capsule");
                                                reader_shared.close(true, true);
                                                return;
                                            }
                                        };
                                        if requests_tx.try_send(capsule).is_err() {
                                            tracing::info!(
                                                "connect-ip: capsule limit exceeded: address request queue full"
                                            );
                                            reader_shared.close(true, true);
                                            return;
                                        }
                                    }
                                    capsuleTypeRouteAdvertisement => {
                                        let capsule = match parseRouteAdvertisementCapsule(&payload)
                                        {
                                            Ok(capsule) => capsule,
                                            Err(error) => {
                                                tracing::debug!(%error, "connect-ip: invalid ROUTE_ADVERTISEMENT capsule");
                                                reader_shared.close(true, true);
                                                return;
                                            }
                                        };
                                        {
                                            let mut state = reader_shared
                                                .state
                                                .lock()
                                                .expect("connect-ip state");
                                            state.latest_routes = Some(capsule.IPAddressRanges);
                                        }
                                        reader_shared.routes_notify.notify_one();
                                    }
                                    capsuleTypeDatagram => {
                                        if reader_is_h3 {
                                            if !reader_shared
                                                .h3_datagram_warned
                                                .swap(true, Ordering::SeqCst)
                                            {
                                                xray_common::log::RecordGeneral(
                                                    xray_common::log::Severity::Warning,
                                                    None,
                                                    "connectip",
                                                    "connect-ip: dropping IP packets sent in DATAGRAM capsules, only QUIC DATAGRAM frames are supported",
                                                );
                                            }
                                        } else if let Some(packet) =
                                            strip_context_id(&payload, bare)
                                        {
                                            reader_shared.packets.push(packet);
                                        }
                                    }
                                    _ => {}
                                },
                                Ok(None) => break,
                                Err(error) => {
                                    tracing::debug!(%error, "connect-ip: invalid capsule");
                                    reader_shared.close(true, true);
                                    return;
                                }
                            }
                        }
                    }
                    Err(error) => {
                        if !reader_shared.is_closed() {
                            tracing::debug!(%error, "connect-ip: stream read failed");
                        }
                        reader_shared.close(true, true);
                        return;
                    }
                }
            }
        });

        let mut tasks = vec![reader_task];
        if let Some(datagrams) = datagrams {
            let datagram_shared = shared.clone();
            tasks.push(tokio::spawn(async move {
                loop {
                    let result = tokio::select! {
                        _ = datagram_shared.cancel.cancelled() => return,
                        result = datagrams.recv() => result,
                    };
                    match result {
                        Ok(payload) => {
                            if let Some(packet) = strip_context_id(&payload, bare) {
                                datagram_shared.packets.push(packet);
                            }
                        }
                        Err(_) => {
                            datagram_shared.close(true, true);
                            return;
                        }
                    }
                }
            }));
        }

        let writer_shared = shared.clone();
        let writer_task = tokio::spawn(async move {
            while let Some(msg) = out_rx.recv().await {
                match msg {
                    OutMsg::Bytes(data) => {
                        if let Err(error) = write.write_bytes(&data).await {
                            if !writer_shared.is_closed() {
                                tracing::debug!(%error, "connect-ip: stream write failed");
                            }
                            writer_shared.close(true, true);
                            return;
                        }
                    }
                    OutMsg::Fin => {
                        let _ = write.shutdown().await;
                        return;
                    }
                }
            }
            let _ = write.shutdown().await;
        });

        Conn {
            inner: Arc::new(Inner {
                shared,
                assigned_rx: tokio::sync::Mutex::new(assigned_rx),
                requests_rx: tokio::sync::Mutex::new(requests_rx),
                tasks: Mutex::new(tasks),
                writer: Mutex::new(Some(writer_task)),
            }),
        }
    }

    pub fn is_closed(&self) -> bool {
        self.inner.shared.is_closed()
    }

    pub fn is_remote_closed(&self) -> bool {
        self.inner.shared.close_remote.load(Ordering::SeqCst)
    }

    pub fn Close(&self) -> Result<()> {
        self.inner.shared.close(false, true);
        if let Ok(mut tasks) = self.inner.tasks.lock() {
            for task in tasks.drain(..) {
                task.abort();
            }
        }
        Ok(())
    }

    pub fn AdvertiseRoute(&self, routes: &[IPRoute]) -> Result<()> {
        for (i, route) in routes.iter().enumerate() {
            let mut result = route.validate();
            if result.is_ok() && i > 0 {
                result = super::capsule::check_route_order(&routes[i - 1], route);
            }
            if let Err(error) = result {
                return Err(XrayError::Protocol(format!(
                    "connect-ip: invalid route {i}: {error}"
                )));
            }
        }
        if self.is_closed() {
            return Err(XrayError::Closed);
        }
        let capsule = RouteAdvertisementCapsule {
            IPAddressRanges: routes.to_vec(),
        };
        if self
            .inner
            .shared
            .out
            .send(OutMsg::Bytes(capsule.encode()))
            .is_err()
        {
            let _ = self.Close();
            return Err(XrayError::Closed);
        }
        self.inner
            .shared
            .state
            .lock()
            .expect("connect-ip state")
            .local_routes = routes.to_vec();
        Ok(())
    }

    pub fn RequestAddresses(&self, prefixes: &[IpNet]) -> Result<Vec<AddressRequestID>> {
        if prefixes.is_empty() {
            return Err(XrayError::Protocol(
                "connect-ip: address request must contain at least one prefix".into(),
            ));
        }
        for (i, prefix) in prefixes.iter().enumerate() {
            if prefix.addr() != prefix.network() {
                return Err(XrayError::Protocol(format!(
                    "connect-ip: invalid requested prefix {i}: {prefix}"
                )));
            }
        }
        if self.is_closed() {
            return Err(XrayError::Closed);
        }
        let mut state = self.inner.shared.state.lock().expect("connect-ip state");
        let last = state.last_address_request_id;
        let ids: Vec<AddressRequestID> = (0..prefixes.len())
            .map(|i| last + i as AddressRequestID + 1)
            .collect();
        let capsule = AddressRequestCapsule {
            RequestIDs: ids.clone(),
            Prefixes: prefixes.to_vec(),
        };
        if self
            .inner
            .shared
            .out
            .send(OutMsg::Bytes(capsule.encode()))
            .is_err()
        {
            drop(state);
            let _ = self.Close();
            return Err(XrayError::Closed);
        }
        state.last_address_request_id = *ids.last().expect("non-empty prefix list");
        drop(state);
        Ok(ids)
    }

    pub async fn ReceiveAddressAssignment(&self) -> Result<Vec<AssignedAddress>> {
        let mut rx = self.inner.assigned_rx.lock().await;
        let mut closed = self.inner.shared.closed_tx.subscribe();
        if *closed.borrow() {
            return rx.try_recv().map_err(|_| XrayError::Closed);
        }
        tokio::select! {
            _ = closed.changed() => {
                if let Ok(value) = rx.try_recv() {
                    Ok(value)
                } else {
                    Err(XrayError::Closed)
                }
            }
            value = rx.recv() => value.ok_or(XrayError::Closed),
        }
    }

    pub fn SetAssignedAddresses(&self, prefixes: &[IpNet]) {
        self.inner
            .shared
            .state
            .lock()
            .expect("connect-ip state")
            .assigned_addresses = prefixes.to_vec();
    }

    pub async fn ReceiveAddressRequest(&self) -> Result<AddressRequest> {
        let mut rx = self.inner.requests_rx.lock().await;
        let mut closed = self.inner.shared.closed_tx.subscribe();
        let capsule = if *closed.borrow() {
            rx.try_recv().map_err(|_| XrayError::Closed)?
        } else {
            tokio::select! {
                _ = closed.changed() => match rx.try_recv() {
                    Ok(value) => value,
                    Err(_) => return Err(XrayError::Closed),
                },
                value = rx.recv() => match value {
                    Some(value) => value,
                    None => return Err(XrayError::Closed),
                },
            }
        };
        Ok(new_address_request(self.clone(), &capsule))
    }

    pub fn AssignAddresses(&self, prefixes: &[IpNet]) -> Result<()> {
        let capsule = AddressAssignCapsule {
            AssignedAddresses: prefixes
                .iter()
                .map(|prefix| AssignedAddress {
                    RequestID: 0,
                    IPPrefix: *prefix,
                })
                .collect(),
        };
        self.send_address_assignment(&capsule, true)
    }

    pub(crate) fn send_address_assignment(
        &self,
        capsule: &AddressAssignCapsule,
        restrict_peer: bool,
    ) -> Result<()> {
        if self.is_closed() {
            return Err(XrayError::Closed);
        }
        if self
            .inner
            .shared
            .out
            .send(OutMsg::Bytes(capsule.encode()))
            .is_err()
        {
            let _ = self.Close();
            return Err(XrayError::Closed);
        }
        let prefixes: Vec<IpNet> = capsule
            .AssignedAddresses
            .iter()
            .filter(|a| !a.Rejected())
            .map(|a| a.IPPrefix)
            .collect();
        let mut state = self.inner.shared.state.lock().expect("connect-ip state");
        if !restrict_peer && state.peer_addresses.is_none() {
            return Ok(());
        }
        state.peer_addresses = Some(prefixes);
        Ok(())
    }

    pub async fn Routes(&self) -> Result<Vec<IPRoute>> {
        let mut closed = self.inner.shared.closed_tx.subscribe();
        loop {
            let notified = self.inner.shared.routes_notify.notified();
            if let Some(routes) = self
                .inner
                .shared
                .state
                .lock()
                .expect("connect-ip state")
                .latest_routes
                .take()
            {
                return Ok(routes);
            }
            if *closed.borrow() {
                return Err(XrayError::Closed);
            }
            tokio::select! {
                _ = closed.changed() => {
                    if let Some(routes) = self.inner.shared.state.lock().expect("connect-ip state").latest_routes.take() {
                        return Ok(routes);
                    }
                    return Err(XrayError::Closed);
                }
                _ = notified => {}
            }
        }
    }

    /// Maximum size of an IP packet the tunnel can carry.
    pub fn MaxPacketSize(&self) -> usize {
        if self.is_closed() {
            return 0;
        }
        self.inner.shared.max_datagram_ip_size()
    }

    /// Write an IP packet. Returns an optional ICMP Packet Too Big packet when
    /// the packet exceeds the path MTU.
    pub fn WritePacket(&self, b: &[u8]) -> Result<Option<Vec<u8>>> {
        self.inner.shared.write_packet(b)
    }

    pub fn poll_read_packet(
        &self,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        self.inner.shared.poll_next_packet(cx, buf)
    }

    pub async fn ReadPacket(&self, buf: &mut [u8]) -> Result<usize> {
        std::future::poll_fn(|cx| self.inner.shared.poll_next_packet(cx, buf))
            .await
            .map_err(XrayError::Io)
    }
}

impl AsyncRead for Conn {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut temp = vec![0u8; buf.remaining()];
        match self.poll_read_packet(cx, &mut temp) {
            Poll::Ready(Ok(0)) => Poll::Ready(Ok(())),
            Poll::Ready(Ok(n)) => {
                buf.put_slice(&temp[..n]);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for Conn {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.WritePacket(buf) {
            Ok(_) => Poll::Ready(Ok(buf.len())),
            Err(XrayError::Closed) => {
                Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed")))
            }
            Err(error) => Poll::Ready(Err(io::Error::other(error.to_string()))),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let _ = self.Close();
        Poll::Ready(Ok(()))
    }
}
