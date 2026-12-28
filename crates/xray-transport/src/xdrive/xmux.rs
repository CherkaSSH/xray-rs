//! XMUX connection pool shared by the network-backed XDrive adapters.
//!
//! Mirrors `transport/internet/xdrive/client.go`'s `connPool` /
//! `sessionTransport` lease handling on top of the `splithttp` XMUX manager.

use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use crate::splithttp::{NewXmuxManager, XmuxClient, XmuxConn, XmuxManager, closeXmuxClients};
use xray_config::XmuxConfig;

/// A leased pool member. Dropping the lease releases its running count so the
/// manager can rotate or close it once the request/body completes.
pub(crate) struct XmuxLease<C: XmuxConn> {
    client: Arc<XmuxClient<C>>,
}

impl<C: XmuxConn> XmuxLease<C> {
    pub fn conn(&self) -> &C {
        &self.client.XmuxConn
    }
}

impl<C: XmuxConn> Drop for XmuxLease<C> {
    fn drop(&mut self) {
        self.client.DoneRunning();
    }
}

struct PoolInner<C: XmuxConn> {
    managers: Vec<XmuxManager<C>>,
    pinned: Mutex<Option<Arc<XmuxClient<C>>>>,
    next_lane: AtomicUsize,
    closed: AtomicBool,
}

impl<C: XmuxConn> Drop for PoolInner<C> {
    fn drop(&mut self) {
        if let Ok(mut pinned) = self.pinned.lock()
            && let Some(client) = pinned.take()
        {
            client.DoneRunning();
        }
        for manager in &self.managers {
            closeXmuxClients(manager.detachClients());
        }
    }
}

pub(crate) struct XmuxPool<C: XmuxConn> {
    inner: Arc<PoolInner<C>>,
}

impl<C: XmuxConn> Clone for XmuxPool<C> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
        }
    }
}

impl<C: XmuxConn> fmt::Debug for XmuxPool<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("XmuxPool")
            .field("lanes", &self.inner.managers.len())
            .field("closed", &self.inner.closed.load(Ordering::Acquire))
            .finish()
    }
}

impl<C: XmuxConn> XmuxPool<C> {
    /// Builds one pinned manager, or `lanes` spread managers when `lanes > 1`
    /// (matching upstream `newConnPool`: spread lanes force `maxConnections`
    /// to 1..1 while inheriting every other XMUX setting).
    pub fn new(
        config: &XmuxConfig,
        open: impl Fn() -> C + Send + Sync + 'static,
        lanes: usize,
    ) -> Self {
        let count = lanes.max(1);
        let open = Arc::new(open);
        let mut managers = Vec::with_capacity(count);
        for _ in 0..count {
            let mut lane_config = config.clone();
            if count > 1 {
                lane_config.MaxConnections.From = 1;
                lane_config.MaxConnections.To = 1;
            }
            let open = open.clone();
            managers.push(NewXmuxManager(&lane_config, move || open.as_ref()()));
        }
        Self {
            inner: Arc::new(PoolInner {
                managers,
                pinned: Mutex::new(None),
                next_lane: AtomicUsize::new(0),
                closed: AtomicBool::new(false),
            }),
        }
    }

    fn stale(client: &Arc<XmuxClient<C>>) -> bool {
        if client.XmuxConn.IsClosed() || client.LeftRequests.load(Ordering::Acquire) <= 0 {
            return true;
        }
        client
            .UnreusableAt
            .lock()
            .map(|at| at.is_some_and(|at| std::time::Instant::now() > at))
            .unwrap_or(false)
    }

    /// Acquires a lease, pinning it for single-lane pools until it becomes
    /// stale (closed, request budget exhausted, or reusable window expired).
    pub fn acquire(&self) -> XmuxLease<C> {
        let spread = self.inner.managers.len() > 1;
        let lane_index = if spread {
            self.inner.next_lane.fetch_add(1, Ordering::Relaxed) % self.inner.managers.len()
        } else {
            0
        };
        let manager = &self.inner.managers[lane_index];
        let mut pinned = self.inner.pinned.lock().unwrap_or_else(|e| e.into_inner());
        let mut client = if spread { None } else { pinned.clone() };
        if client.as_ref().is_none_or(Self::stale) {
            if let Some(old) = client.take() {
                old.DoneRunning();
            }
            let fresh = manager.GetXmuxClient();
            if !spread {
                fresh.AddRunning();
                *pinned = Some(fresh.clone());
            }
            client = Some(fresh);
        }
        let client = client.expect("xmux manager always returns a client");
        client.LeftRequests.fetch_sub(1, Ordering::SeqCst);
        client.AddRunning();
        drop(pinned);
        XmuxLease { client }
    }

    pub fn close(&self) {
        if self.inner.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        let mut pinned = self.inner.pinned.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(client) = pinned.take() {
            client.DoneRunning();
        }
        drop(pinned);
        for manager in &self.inner.managers {
            closeXmuxClients(manager.detachClients());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU64;
    use xray_config::Int32Range;

    struct TestConn {
        id: u64,
        closed: AtomicBool,
    }

    impl XmuxConn for TestConn {
        fn IsClosed(&self) -> bool {
            self.closed.load(Ordering::Acquire)
        }

        fn Close(&self) {
            self.closed.store(true, Ordering::Release);
        }
    }

    fn range(n: i32) -> Int32Range {
        Int32Range { From: n, To: n }
    }

    fn pool(
        config: XmuxConfig,
        created: Arc<AtomicU64>,
        live: Arc<AtomicU64>,
    ) -> XmuxPool<TestConn> {
        XmuxPool::new(
            &config,
            move || {
                let id = created.fetch_add(1, Ordering::SeqCst);
                live.fetch_add(1, Ordering::SeqCst);
                TestConn {
                    id,
                    closed: AtomicBool::new(false),
                }
            },
            1,
        )
    }

    #[test]
    fn reuse_pins_and_rotates_after_request_budget() {
        let created = Arc::new(AtomicU64::new(0));
        let live = Arc::new(AtomicU64::new(0));
        let config = XmuxConfig {
            MaxConnections: range(1),
            HMaxRequestTimes: range(2),
            ..Default::default()
        };
        let pool = pool(config, created.clone(), live);

        let first = pool.acquire();
        assert_eq!(first.conn().id, 0);
        drop(first);
        let second = pool.acquire();
        assert_eq!(second.conn().id, 0);
        drop(second);
        let third = pool.acquire();
        assert_eq!(third.conn().id, 1);
        drop(third);
        assert_eq!(created.load(Ordering::SeqCst), 2);
        pool.close();
        assert!(pool.inner.closed.load(Ordering::Acquire));
    }

    #[test]
    fn close_rotates_pinned_client_and_closes_others() {
        let created = Arc::new(AtomicU64::new(0));
        let live = Arc::new(AtomicU64::new(0));
        let config = XmuxConfig {
            MaxConnections: range(1),
            HMaxRequestTimes: range(1),
            ..Default::default()
        };
        let pool = pool(config, created.clone(), live);
        let lease = pool.acquire();
        let client = lease.client.clone();
        assert!(!client.XmuxConn.IsClosed());
        drop(lease);
        pool.close();
        assert!(client.XmuxConn.IsClosed());
    }
}
