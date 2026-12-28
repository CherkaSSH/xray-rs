use std::{cell::Cell, future::Future, net::SocketAddr, sync::Arc, time::Duration};
use tokio::task::JoinHandle;
use tokio_util::task::TaskTracker;
use xray_common::{BoxedStream, Result, XrayError};

// The protocol handler owns the actual bind calls. Scope each start() rather
// than putting mutable policy and task state in a serialized InboundConfig.
tokio::task_local! {
    static START: ListenerScope;
    static SESSION: Session;
}

type Wrap = Arc<dyn Fn(BoxedStream) -> BoxedStream + Send + Sync>;

#[derive(Clone)]
pub struct ListenerScope {
    listeners: TaskTracker,
    deadline: Duration,
    counter: Option<Wrap>,
}

impl ListenerScope {
    pub fn new(deadline: Duration, counter: Option<Wrap>) -> Self {
        Self {
            listeners: TaskTracker::new(),
            deadline,
            counter,
        }
    }

    pub async fn start<F: Future<Output = Result<()>>>(&self, bind: F) -> Result<()> {
        let result = START.scope(self.clone(), bind).await;
        self.listeners.close();
        result
    }

    /// Cancel the inbound token before waiting for its bound sockets to close.
    pub async fn wait(&self) {
        self.listeners.wait().await;
    }

    pub(super) fn current() -> Self {
        START
            .try_with(Clone::clone)
            .unwrap_or_else(|_| Self::new(Duration::from_secs(60), None))
    }

    pub(super) fn wrap(&self, stream: BoxedStream) -> BoxedStream {
        match &self.counter {
            Some(wrap) => wrap(stream),
            None => stream,
        }
    }

    pub(super) fn session(&self, protocol: &str, local: Option<SocketAddr>) -> Session {
        Session {
            deadline: self.deadline,
            authenticated: Cell::new(false),
            protocol: protocol.to_owned(),
            counted: self.counter.is_some(),
            local,
        }
    }
}

pub fn spawn_listener<F>(future: F) -> JoinHandle<F::Output>
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    ListenerScope::current().listeners.spawn(future)
}

pub(super) struct Session {
    deadline: Duration,
    authenticated: Cell<bool>,
    protocol: String,
    counted: bool,
    local: Option<SocketAddr>,
}

impl Session {
    pub(super) fn run(
        self,
        handler: impl Future<Output = Result<()>>,
    ) -> impl Future<Output = Result<()>> {
        let deadline = self.deadline;
        SESSION.scope(self, async move {
            tokio::pin!(handler);
            match tokio::time::timeout(deadline, &mut handler).await {
                Ok(result) => result,
                // Continue polling the same future: a timeout never restarts I/O.
                Err(_) if SESSION.with(|s| s.authenticated.get()) => handler.await,
                Err(_) => Err(XrayError::Timeout),
            }
        })
    }
}

/// The ordinary dispatch path calls this automatically. Long-lived sessions
/// that handle their own traffic (e.g. reverse) signal completion explicitly.
pub fn handshake_complete() {
    let _ = SESSION.try_with(|s| s.authenticated.set(true));
}

pub(crate) fn protocol() -> String {
    SESSION.try_with(|s| s.protocol.clone()).unwrap_or_default()
}

pub(crate) fn local_addr() -> Option<SocketAddr> {
    SESSION.try_with(|s| s.local).ok().flatten()
}

pub(crate) fn wire_counted() -> bool {
    SESSION.try_with(|s| s.counted).unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{net::TcpListener, sync::oneshot};
    use tokio_util::sync::CancellationToken;

    #[tokio::test]
    async fn handshake_timeout_protects_only_the_header() {
        let scope = ListenerScope::new(Duration::ZERO, None);
        let stalled = scope
            .session("socks", None)
            .run(std::future::pending())
            .await;
        assert!(matches!(stalled, Err(XrayError::Timeout)));
        scope
            .session("socks", None)
            .run(async {
                handshake_complete();
                tokio::time::sleep(Duration::from_millis(5)).await;
                assert_eq!(protocol(), "socks");
                Ok(())
            })
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn removal_releases_the_listening_socket() -> Result<()> {
        let scope = ListenerScope::new(Duration::from_secs(1), None);
        let cancel = CancellationToken::new();
        let stop = cancel.clone();
        let (ready, port) = oneshot::channel();
        scope
            .start(async move {
                let socket = TcpListener::bind("127.0.0.1:0").await?;
                ready.send(socket.local_addr()?).unwrap();
                spawn_listener(async move {
                    stop.cancelled().await;
                    drop(socket);
                });
                Ok(())
            })
            .await?;
        let addr = port.await.unwrap();
        assert!(TcpListener::bind(addr).await.is_err());
        cancel.cancel();
        scope.wait().await;
        let _bound = TcpListener::bind(addr).await?;
        Ok(())
    }
}
