//! Per-instance traffic counters, online IPs, and statistics channels.

use crate::policy;
use dashmap::DashMap;
use std::{
    any::Any,
    collections::HashMap,
    io::{self, IoSlice},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicI64, Ordering::Relaxed},
    },
    task::{Context, Poll, ready},
    time::SystemTime,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::broadcast,
};
use xray_common::{
    AsyncStream, BoxedStream, PacketConn, RawBypassHandle, Result, UdpPacket, XrayError,
};
use xray_proxy::SessionContext;

type Counter = Arc<AtomicI64>;

fn sample(counter: &AtomicI64, reset: bool) -> i64 {
    if reset {
        counter.swap(0, Relaxed)
    } else {
        counter.load(Relaxed)
    }
}

#[derive(Default)]
struct Registry {
    counters: DashMap<String, Counter>,
    online: DashMap<String, Arc<OnlineMap>>,
    channels: Mutex<Channels>,
}

/// The zero value corresponds to an absent `stats` section. Use `new` for `{}`.
#[derive(Default)]
pub struct Instance {
    registry: Option<Registry>,
}

impl Instance {
    pub fn NewManager() -> Self {
        Self {
            registry: Some(Registry::default()),
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.registry.is_some()
    }

    /// Register once and share the same atomic across all connections and resets.
    /// A disabled manager returns an unregistered handle, never visible to queries.
    pub fn RegisterCounter(&self, name: &str) -> Arc<AtomicI64> {
        self.GetOrRegisterCounter(name).unwrap_or_default()
    }

    pub fn GetOrRegisterCounter(&self, name: &str) -> Option<Counter> {
        let counters = &self.registry.as_ref()?.counters;
        if let Some(counter) = counters.get(name) {
            return Some(Arc::clone(&counter));
        }
        Some(Arc::clone(&counters.entry(name.to_owned()).or_default()))
    }

    pub fn add(&self, name: &str, delta: i64) {
        let Some(registry) = &self.registry else {
            return;
        };
        if let Some(counter) = registry.counters.get(name) {
            counter.fetch_add(delta, Relaxed);
            return;
        }
        self.RegisterCounter(name).fetch_add(delta, Relaxed);
    }

    pub fn get(&self, name: &str, reset: bool) -> Option<i64> {
        let counter = self.registry.as_ref()?.counters.get(name)?;
        Some(sample(&counter, reset))
    }

    /// Literal substring match, matching Go's `strings.Contains` even when
    /// the pattern contains `*` or `?`. Only matching counters are reset.
    pub fn query(&self, pattern: &str, reset: bool) -> Vec<(String, i64)> {
        let Some(registry) = &self.registry else {
            return Vec::new();
        };
        let mut matches: Vec<_> = registry
            .counters
            .iter()
            .filter(|entry| entry.key().contains(pattern))
            .map(|entry| (entry.key().clone(), sample(entry.value(), reset)))
            .collect();
        matches.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        matches
    }

    fn online_map(&self, email: &str) -> Option<Arc<OnlineMap>> {
        let online = &self.registry.as_ref()?.online;
        if let Some(map) = online.get(email) {
            return Some(Arc::clone(&map));
        }
        Some(Arc::clone(&online.entry(email.to_owned()).or_default()))
    }

    pub fn record_online(&self, email: &str, ip: IpAddr) {
        if let Some(map) = self.online_map(email) {
            map.add(ip.to_canonical());
        }
    }

    pub fn remove_online(&self, email: &str, ip: IpAddr) {
        if let Some(registry) = &self.registry
            && let Some(map) = registry.online.get(email)
        {
            map.remove(ip.to_canonical());
        }
    }

    /// Commander distinguishes an unknown user from a known user with no active IPs.
    pub fn has_online_map(&self, email: &str) -> bool {
        self.registry
            .as_ref()
            .is_some_and(|r| r.online.contains_key(email))
    }

    pub fn online_count(&self, email: &str) -> usize {
        self.registry
            .as_ref()
            .and_then(|r| r.online.get(email))
            .map_or(0, |map| map.count())
    }

    /// Bare emails, not the `user>>>...>>>online` wire names.
    pub fn GetAllOnlineUsers(&self) -> Vec<String> {
        let Some(registry) = &self.registry else {
            return Vec::new();
        };
        let mut users: Vec<_> = registry
            .online
            .iter()
            .filter(|entry| entry.value().count() > 0)
            .map(|entry| entry.key().clone())
            .collect();
        users.sort_unstable();
        users
    }

    /// Active IPs with their last connection time in Unix seconds.
    pub fn online_ips(&self, email: &str) -> Vec<(IpAddr, i64)> {
        let Some(map) = self.registry.as_ref().and_then(|r| r.online.get(email)) else {
            return Vec::new();
        };
        let mut ips: Vec<_> = map
            .0
            .lock()
            .expect("online map poisoned")
            .iter()
            .map(|(&ip, entry)| (ip, entry.last_seen))
            .collect();
        ips.sort_unstable_by_key(|&(ip, _)| ip);
        ips
    }

    fn named_pair(&self, uplink_key: &str, downlink_key: &str) -> SessionStats {
        let mut stats = SessionStats::default();
        if !uplink_key.is_empty() {
            stats.uplink[0] = self.GetOrRegisterCounter(uplink_key);
        }
        if !downlink_key.is_empty() {
            stats.downlink[0] = self.GetOrRegisterCounter(downlink_key);
        }
        stats
    }

    /// Reads count toward uplink and writes toward downlink. Empty keys disable
    /// their respective directions.
    pub fn wrap_stream(
        &self,
        stream: BoxedStream,
        uplink_key: &str,
        downlink_key: &str,
    ) -> BoxedStream {
        self.named_pair(uplink_key, downlink_key)
            .wrap_stream(stream)
    }

    pub fn wrap_packet(
        &self,
        conn: Box<dyn PacketConn>,
        uplink_key: &str,
        downlink_key: &str,
    ) -> Box<dyn PacketConn> {
        self.named_pair(uplink_key, downlink_key).wrap_packet(conn)
    }

    /// Resolve all counter handles once. The stream or packet wrapper owns the
    /// online registration so aborting a dispatch also releases the IP.
    pub fn session(
        &self,
        ctx: &SessionContext,
        outbound_tag: &str,
        policy: &policy::Instance,
    ) -> SessionStats {
        let mut stats = SessionStats::default();
        if !self.is_enabled() {
            return stats;
        }
        let system = policy.ForSystem();
        let level = policy.ForLevel(ctx.user_level);
        let email = ctx.user_email.as_deref().unwrap_or_default();
        let groups = [
            (
                "inbound",
                if ctx.inbound_counted {
                    ""
                } else {
                    ctx.inbound_tag.as_str()
                },
                system.InboundUplink,
                system.InboundDownlink,
            ),
            (
                "outbound",
                outbound_tag,
                system.OutboundUplink,
                system.OutboundDownlink,
            ),
            ("user", email, level.UserUplink, level.UserDownlink),
        ];
        for (i, (kind, tag, up, down)) in groups.into_iter().enumerate() {
            if tag.is_empty() {
                continue;
            }
            if up {
                stats.uplink[i] =
                    self.GetOrRegisterCounter(&format!("{kind}>>>{tag}>>>traffic>>>uplink"));
            }
            if down {
                stats.downlink[i] =
                    self.GetOrRegisterCounter(&format!("{kind}>>>{tag}>>>traffic>>>downlink"));
            }
        }
        if !email.is_empty()
            && level.UserOnline
            && let Some(map) = self.online_map(email)
        {
            let ip = ctx.source.ip().to_canonical();
            if map.add(ip) {
                stats.online = Some(OnlineGuard { map, ip });
            }
        }
        stats
    }

    pub fn Start(&self) {
        if let Some(registry) = &self.registry {
            let mut channels = registry.channels.lock().expect("channel registry poisoned");
            channels.running = true;
            for channel in channels.entries.values() {
                channel.Start();
            }
        }
    }

    pub fn Close(&self) {
        if let Some(registry) = &self.registry {
            registry.online.clear();
            let mut channels = registry.channels.lock().expect("channel registry poisoned");
            channels.running = false;
            for (_, channel) in channels.entries.drain() {
                channel.Close();
            }
        }
    }

    pub fn RegisterChannel(&self, name: &str) -> Result<Arc<ChannelImpl>> {
        let registry = self
            .registry
            .as_ref()
            .ok_or_else(|| XrayError::Unsupported("stats disabled".into()))?;
        let mut channels = registry.channels.lock().expect("channel registry poisoned");
        if channels.entries.contains_key(name) {
            return Err(XrayError::Config(format!(
                "stats channel {name} already registered"
            )));
        }
        let channel = Arc::new(ChannelImpl::default());
        if channels.running {
            channel.Start();
        }
        channels
            .entries
            .insert(name.to_owned(), Arc::clone(&channel));
        Ok(channel)
    }

    pub fn GetChannel(&self, name: &str) -> Option<Arc<ChannelImpl>> {
        self.registry
            .as_ref()?
            .channels
            .lock()
            .expect("channel registry poisoned")
            .entries
            .get(name)
            .cloned()
    }

    pub fn UnregisterChannel(&self, name: &str) {
        if let Some(registry) = &self.registry
            && let Some(channel) = registry
                .channels
                .lock()
                .expect("channel registry poisoned")
                .entries
                .remove(name)
        {
            channel.Close();
        }
    }
}

#[derive(Default)]
struct Channels {
    running: bool,
    entries: HashMap<String, Arc<ChannelImpl>>,
}

pub type StatsEvent = Arc<dyn Any + Send + Sync>;

/// A manager-owned, bounded fan-out channel. Dropping the last sender closes
/// existing subscriptions; a restart creates a fresh set of subscribers.
#[derive(Default)]
pub struct ChannelImpl(Mutex<Option<broadcast::Sender<StatsEvent>>>);

impl ChannelImpl {
    pub fn Running(&self) -> bool {
        self.0.lock().expect("stats channel poisoned").is_some()
    }

    pub fn Start(&self) {
        self.0
            .lock()
            .expect("stats channel poisoned")
            .get_or_insert_with(|| broadcast::channel(64).0);
    }

    pub fn Close(&self) {
        self.0.lock().expect("stats channel poisoned").take();
    }

    pub fn subscriber_count(&self) -> usize {
        self.0
            .lock()
            .expect("stats channel poisoned")
            .as_ref()
            .map_or(0, broadcast::Sender::receiver_count)
    }

    pub fn Subscribe(&self) -> Result<broadcast::Receiver<StatsEvent>> {
        self.0
            .lock()
            .expect("stats channel poisoned")
            .as_ref()
            .map(broadcast::Sender::subscribe)
            .ok_or(XrayError::Closed)
    }

    pub fn Publish(&self, event: StatsEvent) -> usize {
        self.0
            .lock()
            .expect("stats channel poisoned")
            .as_ref()
            .map_or(0, |tx| tx.send(event).unwrap_or_default())
    }
}

#[derive(Default)]
struct OnlineMap(Mutex<HashMap<IpAddr, IpEntry>>);

#[derive(Default)]
struct IpEntry {
    refs: usize,
    last_seen: i64,
}

impl OnlineMap {
    fn add(&self, ip: IpAddr) -> bool {
        if ip == Ipv4Addr::LOCALHOST || ip == Ipv6Addr::LOCALHOST {
            return false;
        }
        let mut ips = self.0.lock().expect("online map poisoned");
        let entry = ips.entry(ip).or_default();
        entry.refs += 1;
        entry.last_seen = SystemTime::UNIX_EPOCH
            .elapsed()
            .unwrap_or_default()
            .as_secs() as i64;
        true
    }

    fn remove(&self, ip: IpAddr) {
        let mut ips = self.0.lock().expect("online map poisoned");
        if let Some(entry) = ips.get_mut(&ip) {
            entry.refs -= 1;
            if entry.refs == 0 {
                ips.remove(&ip);
            }
        }
    }

    fn count(&self) -> usize {
        self.0.lock().expect("online map poisoned").len()
    }
}

struct OnlineGuard {
    map: Arc<OnlineMap>,
    ip: IpAddr,
}

impl Drop for OnlineGuard {
    fn drop(&mut self) {
        self.map.remove(self.ip);
    }
}

#[derive(Default)]
pub struct SessionStats {
    uplink: [Option<Counter>; 3],
    downlink: [Option<Counter>; 3],
    online: Option<OnlineGuard>,
}

impl SessionStats {
    fn enabled(&self) -> bool {
        self.online.is_some()
            || self
                .uplink
                .iter()
                .chain(&self.downlink)
                .any(Option::is_some)
    }

    pub fn wrap_stream(self, stream: BoxedStream) -> BoxedStream {
        if self.enabled() {
            observe_stream(stream, self)
        } else {
            stream
        }
    }

    pub fn wrap_packet(self, conn: Box<dyn PacketConn>) -> Box<dyn PacketConn> {
        if self.enabled() {
            observe_packet(conn, self)
        } else {
            conn
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) enum Direction {
    Uplink,
    Downlink,
}

/// Both traffic accounting and idle timers need the same successful I/O events.
pub(crate) trait TrafficObserver: Send + Sync + Unpin + 'static {
    fn transfer(&self, direction: Direction, bytes: usize);
    fn half_close(&self, _direction: Direction) {}
}

impl TrafficObserver for SessionStats {
    fn transfer(&self, direction: Direction, bytes: usize) {
        let counters = match direction {
            Direction::Uplink => &self.uplink,
            Direction::Downlink => &self.downlink,
        };
        for counter in counters.iter().flatten() {
            counter.fetch_add(bytes as i64, Relaxed);
        }
    }
}

pub(crate) fn observe_stream(stream: BoxedStream, observer: impl TrafficObserver) -> BoxedStream {
    Box::new(StatsStream { stream, observer })
}

struct StatsStream<T> {
    stream: BoxedStream,
    observer: T,
}

impl<T: TrafficObserver> AsyncStream for StatsStream<T> {
    fn raw_bypass_handle(&self) -> Option<RawBypassHandle> {
        self.stream.raw_bypass_handle()
    }
    fn local_addr(&self) -> Option<SocketAddr> {
        self.stream.local_addr()
    }
    fn peer_addr(&self) -> Option<SocketAddr> {
        self.stream.peer_addr()
    }
    fn original_dst(&self) -> Option<SocketAddr> {
        self.stream.original_dst()
    }
    fn alpn(&self) -> Option<&[u8]> {
        self.stream.alpn()
    }
    fn server_name(&self) -> Option<&str> {
        self.stream.server_name()
    }
}

impl<T: TrafficObserver> AsyncRead for StatsStream<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        ready!(Pin::new(&mut self.stream).poll_read(cx, buf))?;
        let n = buf.filled().len() - before;
        if n > 0 {
            self.observer.transfer(Direction::Uplink, n);
        } else if buf.remaining() > 0 {
            self.observer.half_close(Direction::Uplink);
        }
        Poll::Ready(Ok(()))
    }
}

impl<T: TrafficObserver> AsyncWrite for StatsStream<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let n = ready!(Pin::new(&mut self.stream).poll_write(cx, buf))?;
        if n > 0 {
            self.observer.transfer(Direction::Downlink, n);
        }
        Poll::Ready(Ok(n))
    }
    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let n = ready!(Pin::new(&mut self.stream).poll_write_vectored(cx, bufs))?;
        if n > 0 {
            self.observer.transfer(Direction::Downlink, n);
        }
        Poll::Ready(Ok(n))
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.observer.half_close(Direction::Downlink);
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

pub(crate) fn observe_packet(
    conn: Box<dyn PacketConn>,
    observer: impl TrafficObserver,
) -> Box<dyn PacketConn> {
    Box::new(StatsPacketConn { conn, observer })
}

struct StatsPacketConn<T> {
    conn: Box<dyn PacketConn>,
    observer: T,
}

#[async_trait::async_trait]
impl<T: TrafficObserver> PacketConn for StatsPacketConn<T> {
    async fn read_packet(&mut self) -> Result<UdpPacket> {
        let packet = self.conn.read_packet().await?;
        self.observer
            .transfer(Direction::Uplink, packet.payload.len());
        Ok(packet)
    }

    async fn write_packet(&mut self, packet: UdpPacket) -> Result<()> {
        let n = packet.payload.len();
        self.conn.write_packet(packet).await?;
        self.observer.transfer(Direction::Downlink, n);
        Ok(())
    }

    async fn close(&mut self) -> Result<()> {
        self.conn.close().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use std::{
        io,
        net::SocketAddr,
        pin::Pin,
        sync::atomic::Ordering,
        task::{Context as TaskContext, Poll},
    };
    use tokio::{
        io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
        sync::broadcast,
    };
    use xray_common::{
        Address, AsyncStream, Destination, Network, PacketPipe, RawBypassHandle, UdpPacket,
    };
    use xray_config::PolicyConfig;

    fn session_ctx(tag: &str, level: u32, email: Option<&str>, counted: bool) -> SessionContext {
        let destination = Destination {
            Network: Network::TCP,
            Address: Address::Domain("example.com".to_owned()),
            Port: 443,
        };
        let mut ctx = SessionContext::new(
            tag,
            "203.0.113.9:4000".parse().expect("source address"),
            destination,
        );
        ctx.inbound_counted = counted;
        ctx.user_email = email.map(str::to_owned);
        ctx.user_level = level;
        ctx
    }

    fn all_stats_policy(level: u32) -> policy::Instance {
        let cfg: PolicyConfig = serde_json::from_str(&format!(
            r#"{{
                "levels": {{
                    "{level}": {{
                        "statsUserUplink": true,
                        "statsUserDownlink": true,
                        "statsUserOnline": true
                    }}
                }},
                "system": {{
                    "statsInboundUplink": true,
                    "statsInboundDownlink": true,
                    "statsOutboundUplink": true,
                    "statsOutboundDownlink": true
                }}
            }}"#
        ))
        .unwrap();
        policy::Instance::New(&cfg)
    }

    #[test]
    fn disabled_and_enabled_counters_and_queries() {
        let disabled = Instance::default();
        assert!(!disabled.is_enabled());
        disabled.add("counter", 5);
        assert_eq!(disabled.get("counter", false), None);
        assert!(disabled.query("", false).is_empty());
        assert!(disabled.RegisterChannel("channel").is_err());
        assert_eq!(
            disabled.RegisterCounter("counter").load(Ordering::Relaxed),
            0
        );

        let stats = Instance::NewManager();
        assert!(stats.is_enabled());
        stats.add("inbound>>>a>>>traffic>>>uplink", 2);
        stats.add("inbound>>>a>>>traffic>>>uplink", 4);
        stats.add("outbound>>>b>>>traffic>>>uplink", 3);
        assert_eq!(stats.get("inbound>>>a>>>traffic>>>uplink", false), Some(6));
        assert_eq!(stats.get("inbound>>>a>>>traffic>>>uplink", true), Some(6));
        assert_eq!(stats.get("inbound>>>a>>>traffic>>>uplink", false), Some(0));
        assert_eq!(stats.get("missing", false), None);
        assert_eq!(
            stats.query("outbound", false),
            vec![("outbound>>>b>>>traffic>>>uplink".to_owned(), 3)]
        );
        stats.add("x1", 1);
        stats.add("x2", 2);
        stats.add("a*b", 3);
        stats.add("a?b", 4);
        stats.add("axb", 5);
        // Go's QueryStats uses strings.Contains, so wildcard characters are literal.
        assert!(stats.query("x?", true).is_empty());
        assert_eq!(stats.query("a*b", true), vec![("a*b".to_owned(), 3)]);
        assert_eq!(stats.query("a?b", true), vec![("a?b".to_owned(), 4)]);
        assert_eq!(stats.get("a*b", false), Some(0));
        assert_eq!(stats.get("a?b", false), Some(0));
        assert_eq!(stats.get("axb", false), Some(5));
        assert_eq!(stats.get("x1", false), Some(1));
        assert_eq!(stats.get("x2", false), Some(2));
        assert_eq!(stats.query("xb", true), vec![("axb".to_owned(), 5)]);
        assert_eq!(stats.get("axb", false), Some(0));
        assert_eq!(stats.get("x1", false), Some(1));
        assert_eq!(stats.get("x2", false), Some(2));
    }

    #[test]
    fn channel_lifecycle_matches_upstream() {
        let stats = Instance::NewManager();
        let ch1 = stats.RegisterChannel("test.channel.1").unwrap();
        assert!(!ch1.Running());
        assert!(stats.RegisterChannel("test.channel.1").is_err());

        stats.Start();
        assert!(ch1.Running());
        let ch2 = stats.RegisterChannel("test.channel.2").unwrap();
        assert!(ch2.Running());

        let mut sub = ch1.Subscribe().unwrap();
        assert_eq!(ch1.subscriber_count(), 1);
        assert_eq!(ch1.Publish(Arc::new(7u32)), 1);
        let event = sub.try_recv().unwrap();
        assert_eq!(event.downcast_ref::<u32>(), Some(&7));

        ch1.Close();
        assert!(!ch1.Running());
        assert!(matches!(
            sub.try_recv(),
            Err(broadcast::error::TryRecvError::Closed)
        ));
        assert_eq!(ch1.subscriber_count(), 0);

        stats.Close();
        assert!(!ch2.Running());

        let ch3 = stats.RegisterChannel("test.channel.3").unwrap();
        assert!(!ch3.Running());
        ch3.Start();
        stats.UnregisterChannel("test.channel.3");
        assert!(!ch3.Running());
    }

    #[test]
    fn online_maps_filter_localhost_and_refcount_ips() {
        let stats = Instance::NewManager();
        let v4: IpAddr = "10.0.0.1".parse().unwrap();
        let v6: IpAddr = "2001:db8::1".parse().unwrap();
        stats.record_online("alice@example.com", v4);
        stats.record_online("alice@example.com", v4);
        stats.record_online("alice@example.com", "127.0.0.1".parse().unwrap());
        stats.record_online("alice@example.com", "::1".parse().unwrap());
        assert!(stats.has_online_map("alice@example.com"));
        assert_eq!(stats.online_count("alice@example.com"), 1);
        assert_eq!(stats.online_ips("alice@example.com").len(), 1);
        assert_eq!(stats.online_ips("alice@example.com")[0].0, v4);
        assert_eq!(
            stats.GetAllOnlineUsers(),
            vec!["alice@example.com".to_owned()]
        );

        stats.record_online("alice@example.com", v6);
        assert_eq!(stats.online_count("alice@example.com"), 2);
        stats.remove_online("alice@example.com", v4);
        assert_eq!(stats.online_count("alice@example.com"), 2);
        stats.remove_online("alice@example.com", v4);
        assert_eq!(stats.online_count("alice@example.com"), 1);
        stats.remove_online("alice@example.com", v6);
        assert_eq!(stats.online_count("alice@example.com"), 0);
        assert!(stats.has_online_map("alice@example.com"));
        assert!(stats.GetAllOnlineUsers().is_empty());
        assert!(!stats.has_online_map("bob@example.com"));
    }

    #[tokio::test]
    async fn session_counts_tcp_and_udp_by_system_level_and_user_policy() {
        let stats = Instance::NewManager();
        let policy = all_stats_policy(7);

        let (stream, mut peer) = tokio::io::duplex(64);
        let ctx = session_ctx("in", 7, Some("alice@example.com"), false);
        let mut wrapped = stats
            .session(&ctx, "out", &policy)
            .wrap_stream(Box::new(stream));
        assert_eq!(stats.online_count("alice@example.com"), 1);
        peer.write_all(b"hello").await.unwrap();
        let mut buf = [0u8; 5];
        wrapped.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello");
        wrapped.write_all(b"bye").await.unwrap();
        for key in [
            "inbound>>>in>>>traffic>>>uplink",
            "outbound>>>out>>>traffic>>>uplink",
            "user>>>alice@example.com>>>traffic>>>uplink",
        ] {
            assert_eq!(stats.get(key, false), Some(5), "{key}");
        }
        for key in [
            "inbound>>>in>>>traffic>>>downlink",
            "outbound>>>out>>>traffic>>>downlink",
            "user>>>alice@example.com>>>traffic>>>downlink",
        ] {
            assert_eq!(stats.get(key, false), Some(3), "{key}");
        }
        drop(wrapped);
        assert_eq!(stats.online_count("alice@example.com"), 0);
        assert!(stats.has_online_map("alice@example.com"));
        assert!(stats.GetAllOnlineUsers().is_empty());

        let counted_stats = Instance::NewManager();
        let (stream, _peer) = tokio::io::duplex(16);
        let counted_ctx = session_ctx("in-counted", 7, None, true);
        let wrapped = counted_stats
            .session(&counted_ctx, "out-counted", &policy)
            .wrap_stream(Box::new(stream));
        assert_eq!(
            counted_stats.get("inbound>>>in-counted>>>traffic>>>uplink", false),
            None
        );
        assert_eq!(
            counted_stats.get("inbound>>>in-counted>>>traffic>>>downlink", false),
            None
        );
        assert_eq!(
            counted_stats.get("outbound>>>out-counted>>>traffic>>>uplink", false),
            Some(0)
        );
        drop(wrapped);

        let udp_stats = Instance::NewManager();
        let (conn, mut peer_conn) = PacketPipe::pair(2);
        let udp_ctx = session_ctx("udp-in", 7, None, true);
        let mut wrapped = udp_stats
            .session(&udp_ctx, "udp-out", &policy)
            .wrap_packet(Box::new(conn));
        let packet = UdpPacket {
            payload: Bytes::from_static(b"1234"),
            source: None,
            destination: udp_ctx.destination.clone(),
        };
        peer_conn.write_packet(packet).await.unwrap();
        let got = wrapped.read_packet().await.unwrap();
        assert_eq!(got.payload, Bytes::from_static(b"1234"));
        assert_eq!(
            udp_stats.get("outbound>>>udp-out>>>traffic>>>uplink", false),
            Some(4)
        );
        assert_eq!(
            udp_stats.get("inbound>>>udp-in>>>traffic>>>uplink", false),
            None
        );
        assert_eq!(
            udp_stats.get("inbound>>>udp-in>>>traffic>>>downlink", false),
            None
        );
        wrapped
            .write_packet(UdpPacket {
                payload: Bytes::from_static(b"xy"),
                source: None,
                destination: udp_ctx.destination.clone(),
            })
            .await
            .unwrap();
        assert_eq!(
            udp_stats.get("outbound>>>udp-out>>>traffic>>>downlink", false),
            Some(2)
        );
    }

    #[tokio::test]
    async fn wrap_stream_blank_keys_disable_directions() {
        let stats = Instance::NewManager();
        let (stream, mut peer) = tokio::io::duplex(16);
        let mut wrapped = stats.wrap_stream(Box::new(stream), "up", "");
        peer.write_all(b"abcd").await.unwrap();
        let mut buf = [0u8; 4];
        wrapped.read_exact(&mut buf).await.unwrap();
        wrapped.write_all(b"zz").await.unwrap();
        assert_eq!(stats.get("up", false), Some(4));
        assert_eq!(stats.query("", false), vec![("up".to_owned(), 4)]);

        let (stream, _peer) = tokio::io::duplex(4);
        let wrapped = stats.wrap_stream(Box::new(stream), "", "");
        assert_eq!(wrapped.local_addr(), None);
        assert_eq!(stats.query("", false), vec![("up".to_owned(), 4)]);
    }

    struct MetaStream {
        inner: tokio::io::DuplexStream,
        bypass: RawBypassHandle,
        local: SocketAddr,
        peer: SocketAddr,
        original: SocketAddr,
        alpn: &'static [u8],
        server: &'static str,
    }

    impl AsyncRead for MetaStream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut TaskContext<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for MetaStream {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut TaskContext<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.inner).poll_write(cx, buf)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut TaskContext<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    impl AsyncStream for MetaStream {
        fn original_dst(&self) -> Option<SocketAddr> {
            Some(self.original)
        }

        fn raw_bypass_handle(&self) -> Option<RawBypassHandle> {
            Some(self.bypass.clone())
        }

        fn local_addr(&self) -> Option<SocketAddr> {
            Some(self.local)
        }

        fn peer_addr(&self) -> Option<SocketAddr> {
            Some(self.peer)
        }

        fn alpn(&self) -> Option<&[u8]> {
            Some(self.alpn)
        }

        fn server_name(&self) -> Option<&str> {
            Some(self.server)
        }
    }

    #[tokio::test]
    async fn wrapped_stream_delegates_transport_metadata() {
        let stats = Instance::NewManager();
        let bypass = RawBypassHandle {
            is_tls13: true,
            ..Default::default()
        };
        let expected = bypass.clone();
        let stream: BoxedStream = Box::new(MetaStream {
            inner: tokio::io::duplex(8).0,
            bypass,
            local: "192.0.2.1:443".parse().unwrap(),
            peer: "203.0.113.9:4000".parse().unwrap(),
            original: "198.51.100.7:80".parse().unwrap(),
            alpn: b"h2",
            server: "example.com",
        });
        let wrapped = stats.wrap_stream(stream, "uplink", "downlink");
        let handle = wrapped.raw_bypass_handle().expect("bypass handle");
        assert!(handle.is_tls13);
        assert!(Arc::ptr_eq(&handle.read_bypass, &expected.read_bypass));
        assert!(Arc::ptr_eq(&handle.write_bypass, &expected.write_bypass));
        assert_eq!(wrapped.local_addr(), Some("192.0.2.1:443".parse().unwrap()));
        assert_eq!(
            wrapped.peer_addr(),
            Some("203.0.113.9:4000".parse().unwrap())
        );
        assert_eq!(
            wrapped.original_dst(),
            Some("198.51.100.7:80".parse().unwrap())
        );
        assert_eq!(wrapped.alpn(), Some(&b"h2"[..]));
        assert_eq!(wrapped.server_name(), Some("example.com"));
    }
}
