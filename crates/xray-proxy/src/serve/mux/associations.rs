use super::QUEUE;
use crate::{Dispatcher, SessionContext};
use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::sync::mpsc;
use xray_common::{PacketPipe, Result, XrayError};

#[derive(Hash, PartialEq, Eq, Clone)]
struct Key {
    id: [u8; 8],
    user: Option<String>,
    ip: IpAddr,
}

#[derive(Clone, Default)]
pub(super) struct Associations(Arc<Mutex<HashMap<Key, mpsc::Sender<PacketPipe>>>>);

impl Associations {
    pub(super) fn attach(
        &self,
        id: [u8; 8],
        pipe: PacketPipe,
        dispatcher: Arc<dyn Dispatcher>,
        ctx: SessionContext,
    ) -> Result<()> {
        let key = Key {
            id,
            user: ctx.user_email.clone(),
            ip: ctx.source.ip(),
        };
        let (weak, mut rebind) = {
            let mut sessions = self.0.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(active) = sessions.get(&key).filter(|tx| !tx.is_closed()) {
                return active
                    .try_send(pipe)
                    .map_err(|_| XrayError::Protocol("XUDP rebind already pending".into()));
            }
            if sessions.len() >= 4096 {
                return Err(XrayError::Protocol("too many XUDP associations".into()));
            }
            let (tx, rx) = mpsc::channel(1);
            let weak = tx.downgrade();
            sessions.insert(key.clone(), tx);
            (weak, rx)
        };
        let sessions = Arc::downgrade(&self.0);
        tokio::spawn(async move {
            let (mut bridge, app) = PacketPipe::pair(QUEUE);
            let mut active = Some(pipe);
            let forward = async {
                loop {
                    let Some(link) = active.as_mut() else {
                        let Ok(Some(next)) =
                            tokio::time::timeout(Duration::from_secs(60), rebind.recv()).await
                        else {
                            break;
                        };
                        active = Some(next);
                        continue;
                    };
                    tokio::select! {
                        next = rebind.recv() => match next {
                            Some(next) => active = Some(next),
                            None => break,
                        },
                        packet = link.rx.recv() => match packet {
                            Some(p) => if bridge.tx.send(p).await.is_err() { break; },
                            None => active = None,
                        },
                        packet = bridge.rx.recv() => match packet {
                            Some(p) => if link.tx.send(p).await.is_err() { active = None; },
                            None => break,
                        },
                    }
                }
            };
            tokio::select! {
                _ = forward => {},
                result = dispatcher.dispatch_udp(ctx, Box::new(app)) => {
                    if let Err(e) = result { tracing::debug!(error=%e, "XUDP association ended"); }
                }
            }
            if let (Some(sessions), Some(tx)) = (sessions.upgrade(), weak.upgrade()) {
                let mut sessions = sessions.lock().unwrap_or_else(|e| e.into_inner());
                if sessions
                    .get(&key)
                    .is_some_and(|active| active.same_channel(&tx))
                {
                    sessions.remove(&key);
                }
            }
        });
        Ok(())
    }
}
