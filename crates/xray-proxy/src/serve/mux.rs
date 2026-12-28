//! VLESS and VMess use the same physical carrier for native multiplex and XUDP.
//! One reader owns the framing state. Only complete frames enter the writer queue.
use crate::{Dispatcher, SessionContext};
use bytes::{Bytes, BytesMut};
use std::{collections::HashMap, future::Future, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream},
    sync::{Mutex, OwnedSemaphorePermit, Semaphore, mpsc},
    task::{Id, JoinSet},
};
use xray_common::{
    Address, BoxedStream, Destination, Network, PacketConn, PacketPipe, Result, UdpPacket,
    XrayError,
    mux::{FrameMetadata, SessionStatus},
};

mod associations;
#[cfg(test)]
mod tests;
use associations::Associations;

const CHUNK: usize = 8192;
const QUEUE: usize = 8;

/// Separate pools can be configured for TCP and UDP. Opening a physical
/// connection is serialized so simultaneous first requests share a carrier.
pub struct Pool {
    clients: Mutex<Vec<Client>>,
    max_inner: usize,
    max_reuse: u16,
}

impl Pool {
    pub fn new(max_inner: usize, max_reuse: usize) -> Self {
        let reuse = if max_reuse == 0 { 1024 } else { max_reuse };
        Self {
            clients: Mutex::default(),
            max_inner,
            max_reuse: u16::try_from(reuse).unwrap_or(u16::MAX),
        }
    }

    async fn admit<F, Fut>(&self, pending: Pending, open: F) -> Result<()>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<BoxedStream>>,
    {
        let mut clients = self.clients.lock().await;
        clients.retain(|c| !c.tx.is_closed() && c.count < self.max_reuse);
        for client in clients.iter_mut() {
            if let Ok(permit) = client.capacity.clone().try_acquire_owned() {
                return client.admit(pending, permit).await;
            }
        }
        let mut client = Client::new(open().await?, self.max_inner);
        let permit = client.reserve()?;
        client.admit(pending, permit).await?;
        clients.push(client);
        Ok(())
    }

    pub async fn tcp<F, Fut>(&self, dest: &Destination, open: F) -> Result<BoxedStream>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<BoxedStream>>,
    {
        let (local, remote) = tokio::io::duplex(CHUNK * QUEUE);
        self.admit(Pending::tcp(dest.clone(), remote), open).await?;
        Ok(Box::new(local))
    }

    pub async fn udp<F, Fut>(
        &self,
        dest: &Destination,
        global_id: [u8; 8],
        open: F,
    ) -> Result<Box<dyn PacketConn>>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<BoxedStream>>,
    {
        let (local, remote) = PacketPipe::pair(QUEUE);
        self.admit(Pending::udp(dest.clone(), remote, global_id), open)
            .await?;
        Ok(Box::new(local))
    }
}

/// A single established carrier, also used by the public end of VLESS reverse.
pub struct Client {
    tx: mpsc::Sender<Admission>,
    capacity: Arc<Semaphore>,
    count: u16,
}

impl Client {
    pub fn new(stream: BoxedStream, max_inner: usize) -> Self {
        let (tx, rx) = mpsc::channel(QUEUE);
        tokio::spawn(async move {
            if let Err(e) = run(stream, Some(rx), None).await {
                tracing::debug!(error=%e, "multiplex carrier ended");
            }
        });
        let limit = if max_inner == 0 {
            usize::from(u16::MAX)
        } else {
            max_inner
        };
        Self {
            tx,
            capacity: Arc::new(Semaphore::new(limit.min(usize::from(u16::MAX)))),
            count: 0,
        }
    }

    pub fn total(&self) -> u16 {
        self.count
    }
    pub async fn closed(&self) {
        self.tx.closed().await;
    }

    fn reserve(&self) -> Result<OwnedSemaphorePermit> {
        self.capacity
            .clone()
            .try_acquire_owned()
            .map_err(|_| XrayError::Protocol("multiplex carrier at capacity".into()))
    }

    async fn admit(&mut self, pending: Pending, permit: OwnedSemaphorePermit) -> Result<()> {
        self.count = self.count.checked_add(1).ok_or(XrayError::Closed)?;
        self.tx
            .send(Admission {
                id: self.count,
                pending,
                permit,
            })
            .await
            .map_err(|_| XrayError::Closed)
    }

    pub async fn tcp(&mut self, dest: &Destination) -> Result<BoxedStream> {
        let (local, remote) = tokio::io::duplex(CHUNK * QUEUE);
        self.admit(Pending::tcp(dest.clone(), remote), self.reserve()?)
            .await?;
        Ok(Box::new(local))
    }

    pub async fn udp(
        &mut self,
        dest: &Destination,
        global_id: [u8; 8],
    ) -> Result<Box<dyn PacketConn>> {
        let (local, remote) = PacketPipe::pair(QUEUE);
        self.admit(
            Pending::udp(dest.clone(), remote, global_id),
            self.reserve()?,
        )
        .await?;
        Ok(Box::new(local))
    }
}

struct Admission {
    id: u16,
    pending: Pending,
    permit: OwnedSemaphorePermit,
}

/// Share this between all accepted carriers of one inbound. An XUDP flow may
/// attach to a new carrier for up to a minute after losing its old transport.
#[derive(Clone, Default)]
pub struct Server {
    associations: Associations,
}

impl Server {
    pub async fn serve(
        &self,
        stream: BoxedStream,
        dispatcher: Arc<dyn Dispatcher>,
        context: SessionContext,
    ) -> Result<()> {
        self.serve_inner(stream, dispatcher, context, None, false)
            .await
    }

    /// Vision permits XUDP on command 3, not multiplexed TCP streams.
    pub async fn serve_udp_only(
        &self,
        stream: BoxedStream,
        dispatcher: Arc<dyn Dispatcher>,
        context: SessionContext,
    ) -> Result<()> {
        self.serve_inner(stream, dispatcher, context, None, true)
            .await
    }

    /// Forward the reverse control channel to the bridge, not to the router.
    pub async fn serve_reverse(
        &self,
        stream: BoxedStream,
        dispatcher: Arc<dyn Dispatcher>,
        context: SessionContext,
        control: mpsc::Sender<Bytes>,
    ) -> Result<()> {
        self.serve_inner(stream, dispatcher, context, Some(control), false)
            .await
    }

    async fn serve_inner(
        &self,
        stream: BoxedStream,
        dispatcher: Arc<dyn Dispatcher>,
        context: SessionContext,
        control: Option<mpsc::Sender<Bytes>>,
        udp_only: bool,
    ) -> Result<()> {
        super::handshake_complete();
        let incoming = Incoming {
            udp_only,
            dispatcher,
            context,
            associations: self.associations.clone(),
            control,
        };
        run(stream, None, Some(incoming)).await
    }
}

struct Incoming {
    udp_only: bool,
    dispatcher: Arc<dyn Dispatcher>,
    context: SessionContext,
    associations: Associations,
    control: Option<mpsc::Sender<Bytes>>,
}

impl Incoming {
    fn open(&self, frame: &FrameMetadata, workers: &mut JoinSet<()>) -> Result<Pending> {
        let dest = frame
            .Target
            .clone()
            .ok_or_else(|| XrayError::Protocol("multiplex OPEN without a target".into()))?;
        if self.udp_only && dest.Network != Network::UDP {
            return Err(XrayError::Protocol(
                "TCP multiplex is not allowed with Vision".into(),
            ));
        }
        let mut ctx = self.context.clone();
        ctx.destination = dest.clone();
        ctx.raw_bypass = None;
        if self.control.is_some()
            && let Some(src) = frame.Source.as_ref().and_then(Destination::socket_addr)
        {
            ctx.source = src;
            ctx.local = frame.Local.as_ref().and_then(Destination::socket_addr);
        }
        let dispatcher = self.dispatcher.clone();
        match dest.Network {
            Network::TCP => {
                let (local, remote) = tokio::io::duplex(CHUNK * QUEUE);
                workers.spawn(async move {
                    if let Err(e) = dispatcher.dispatch_tcp(ctx, Box::new(local)).await {
                        tracing::debug!(error=%e, "multiplex TCP stream ended");
                    }
                });
                Ok(Pending::tcp(dest, remote))
            }
            Network::UDP => {
                let (mut local, remote) = PacketPipe::pair(QUEUE);
                if let Some(control) = &self.control
                    && matches!(&dest.Address, Address::Domain(name) if name=="reverse")
                {
                    let control = control.clone();
                    workers.spawn(async move {
                        while let Some(p) = local.rx.recv().await {
                            if control.send(p.payload).await.is_err() {
                                break;
                            }
                        }
                    });
                } else if let Some(id) = frame.GlobalID.filter(|id| *id != [0; 8]) {
                    self.associations.attach(id, local, dispatcher, ctx)?;
                } else {
                    workers.spawn(async move {
                        if let Err(e) = dispatcher.dispatch_udp(ctx, Box::new(local)).await {
                            tracing::debug!(error=%e, "multiplex UDP flow ended");
                        }
                    });
                }
                Ok(Pending::udp(dest, remote, [0; 8]))
            }
        }
    }
}

enum Endpoint {
    Tcp(DuplexStream),
    Udp(PacketPipe, [u8; 8]),
}
struct Pending {
    dest: Destination,
    endpoint: Endpoint,
}
impl Pending {
    fn tcp(dest: Destination, stream: DuplexStream) -> Self {
        Self {
            dest,
            endpoint: Endpoint::Tcp(stream),
        }
    }
    fn udp(dest: Destination, pipe: PacketPipe, id: [u8; 8]) -> Self {
        Self {
            dest,
            endpoint: Endpoint::Udp(pipe, id),
        }
    }
}

enum Sink {
    Tcp(mpsc::Sender<Bytes>),
    Udp(mpsc::Sender<UdpPacket>, Destination),
}
impl Sink {
    async fn send(&self, data: Bytes, target: Option<Destination>) -> bool {
        match self {
            Self::Tcp(tx) => tx.send(data).await.is_ok(),
            Self::Udp(tx, dest) => tx
                .send(UdpPacket {
                    payload: data,
                    source: None,
                    destination: target.unwrap_or_else(|| dest.clone()),
                })
                .await
                .is_ok(),
        }
    }
}

struct Carrier {
    writer: mpsc::Sender<FrameMetadata>,
    routes: HashMap<u16, (Id, Sink)>,
    sessions: JoinSet<(u16, Result<()>)>,
    workers: JoinSet<()>,
}

impl Carrier {
    async fn attach(
        &mut self,
        id: u16,
        pending: Pending,
        permit: Option<OwnedSemaphorePermit>,
    ) -> Result<()> {
        let client = permit.is_some();
        let writer = self.writer.clone();
        let (task, sink) = match pending.endpoint {
            Endpoint::Tcp(stream) => {
                if client {
                    let mut frame = FrameMetadata::new(id, SessionStatus::New);
                    frame.Target = Some(pending.dest);
                    writer.send(frame).await.map_err(|_| XrayError::Closed)?;
                }
                let (tx, rx) = mpsc::channel(QUEUE);
                let task = self.sessions.spawn(async move {
                    let _permit = permit;
                    (id, pump_tcp(id, stream, rx, writer).await)
                });
                (task, Sink::Tcp(tx))
            }
            Endpoint::Udp(pipe, global_id) => {
                let task = self.sessions.spawn(async move {
                    let _permit = permit;
                    (id, pump_udp(id, client, global_id, pipe.rx, writer).await)
                });
                (task, Sink::Udp(pipe.tx, pending.dest))
            }
        };
        self.routes.insert(id, (task.id(), sink));
        Ok(())
    }

    async fn end(&self, id: u16, error: bool) -> Result<()> {
        let mut end = FrameMetadata::new(id, SessionStatus::End);
        end.error = error;
        self.writer.send(end).await.map_err(|_| XrayError::Closed)
    }

    async fn receive(&mut self, frame: FrameMetadata, incoming: Option<&Incoming>) -> Result<()> {
        let id = frame.SessionID;
        match frame.SessionStatus {
            SessionStatus::New => {
                let Some(incoming) = incoming else {
                    return Ok(());
                };
                if self.routes.len() >= 4096 {
                    return self.end(id, true).await;
                }
                let pending = incoming.open(&frame, &mut self.workers)?;
                self.attach(id, pending, None).await?;
            }
            SessionStatus::Keep => {}
            SessionStatus::End => {
                self.routes.remove(&id);
                return Ok(());
            }
            SessionStatus::KeepAlive => return Ok(()),
        }
        if let Some(data) = frame.data {
            if let Some((_, sink)) = self.routes.get(&id) {
                if !sink.send(data, frame.Target).await {
                    self.routes.remove(&id);
                    self.end(id, true).await?;
                }
            } else if incoming.is_some() {
                self.end(id, false).await?;
            }
        }
        Ok(())
    }

    async fn drive(
        mut self,
        mut reader: tokio::io::ReadHalf<BoxedStream>,
        mut opens: Option<mpsc::Receiver<Admission>>,
        incoming: Option<Incoming>,
    ) -> Result<()> {
        let reverse = incoming.as_ref().is_some_and(|s| s.control.is_some());
        let idle = Duration::from_secs(if incoming.is_some() { 60 } else { 16 });
        loop {
            // An admission or a completed child must never cancel a partial frame read.
            let read = FrameMetadata::Unmarshal(&mut reader, reverse);
            tokio::pin!(read);
            loop {
                if opens.is_none() && incoming.is_none() && self.routes.is_empty() {
                    return Ok(());
                }
                tokio::select! {
                    frame = &mut read => {
                        match frame {
                            Err(XrayError::Closed) => return Ok(()),
                            other => self.receive(other?, incoming.as_ref()).await?,
                        }
                        break;
                    }
                    admission = async { opens.as_mut()?.recv().await }, if opens.is_some() => {
                        if let Some(a) = admission { self.attach(a.id, a.pending, Some(a.permit)).await?; }
                        else { opens = None; }
                    }
                    Some(result) = self.sessions.join_next_with_id(), if !self.sessions.is_empty() => {
                        let (task, (id, outcome)) = result.map_err(std::io::Error::other)?;
                        if self.routes.get(&id).is_some_and(|(active,_)| *active == task) {
                            self.routes.remove(&id);
                            self.end(id, outcome.is_err()).await?;
                        }
                    }
                    Some(result) = self.workers.join_next(), if !self.workers.is_empty() => { result.map_err(std::io::Error::other)?; }
                    _ = tokio::time::sleep(idle), if self.routes.is_empty() => return Ok(()),
                }
            }
        }
    }
}

async fn run(
    stream: BoxedStream,
    opens: Option<mpsc::Receiver<Admission>>,
    incoming: Option<Incoming>,
) -> Result<()> {
    let (reader, mut writer) = tokio::io::split(stream);
    let (tx, mut rx) = mpsc::channel::<FrameMetadata>(32);
    let carrier = Carrier {
        writer: tx,
        routes: HashMap::new(),
        sessions: JoinSet::new(),
        workers: JoinSet::new(),
    };
    let send = async {
        let mut buf = Vec::with_capacity(CHUNK + 512);
        while let Some(frame) = rx.recv().await {
            buf.clear();
            frame.WriteTo(&mut buf)?;
            writer.write_all(&buf).await?;
            if rx.is_empty() {
                writer.flush().await?;
            }
        }
        writer.shutdown().await?;
        Ok::<(), XrayError>(())
    };
    tokio::try_join!(carrier.drive(reader, opens, incoming), send)?;
    Ok(())
}

async fn pump_tcp(
    id: u16,
    stream: DuplexStream,
    mut rx: mpsc::Receiver<Bytes>,
    tx: mpsc::Sender<FrameMetadata>,
) -> Result<()> {
    let (mut reader, mut writer) = tokio::io::split(stream);
    let outgoing = async {
        loop {
            let mut chunk = BytesMut::with_capacity(CHUNK);
            if reader.read_buf(&mut chunk).await? == 0 {
                return Ok(());
            }
            let mut frame = FrameMetadata::new(id, SessionStatus::Keep);
            frame.data = Some(chunk.freeze());
            tx.send(frame).await.map_err(|_| XrayError::Closed)?;
        }
    };
    let incoming = async {
        while let Some(data) = rx.recv().await {
            writer.write_all(&data).await?;
        }
        Ok(())
    };
    tokio::select! { result = incoming => result, result = outgoing => result }
}

async fn pump_udp(
    id: u16,
    mut first: bool,
    global_id: [u8; 8],
    mut rx: mpsc::Receiver<UdpPacket>,
    tx: mpsc::Sender<FrameMetadata>,
) -> Result<()> {
    while let Some(packet) = rx.recv().await {
        let mut frame = FrameMetadata::new(
            id,
            if first {
                SessionStatus::New
            } else {
                SessionStatus::Keep
            },
        );
        if first && global_id != [0; 8] {
            frame.GlobalID = Some(global_id);
        }
        frame.data = Some(packet.payload);
        frame.Target = Some(packet.destination);
        tx.send(frame).await.map_err(|_| XrayError::Closed)?;
        first = false;
    }
    Ok(())
}
