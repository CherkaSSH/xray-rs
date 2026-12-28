use bytes::Bytes;
use futures_util::{Stream, StreamExt, stream};
use std::{
    collections::BTreeMap,
    io,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU8, Ordering},
    },
};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

pub(super) type Reader = Pin<Box<dyn Stream<Item = io::Result<Bytes>> + Send>>;

enum Upload {
    Packet(u64, Bytes),
    Stream(Reader),
}

const UNBOUND: u8 = 0;
const PACKETS: u8 = 1;
const STREAM: u8 = 2;

#[derive(Clone)]
pub(super) struct UploadQueue {
    mode: Arc<AtomicU8>,
    sender: mpsc::Sender<Upload>,
}

struct Reassembly {
    next: u64,
    pending: BTreeMap<u64, Bytes>,
    receiver: mpsc::Receiver<Upload>,
    body: Option<Reader>,
}

impl Reassembly {
    async fn read(&mut self) -> io::Result<Option<Bytes>> {
        loop {
            if let Some(body) = &mut self.body {
                return match body.next().await {
                    None => Ok(None),
                    Some(Ok(data)) => Ok(Some(data)),
                    Some(Err(err)) => Err(err),
                };
            }
            if let Some(bytes) = self.pending.remove(&self.next) {
                self.next += 1;
                return Ok(Some(bytes));
            }
            match self.receiver.recv().await {
                None => return Ok(None),
                Some(Upload::Stream(body)) => self.body = Some(body),
                Some(Upload::Packet(seq, bytes)) if seq == self.next => {
                    self.next += 1;
                    return Ok(Some(bytes));
                }
                Some(Upload::Packet(seq, bytes)) if seq > self.next => {
                    self.pending.entry(seq).or_insert(bytes);
                    if self.pending.len() > self.receiver.max_capacity() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "xhttp packet reassembly limit exceeded",
                        ));
                    }
                }
                Some(Upload::Packet(..)) => continue, // replay of an already delivered request
            }
        }
    }
}

impl UploadQueue {
    pub(super) fn new(limit: usize, closed: CancellationToken) -> (Self, Reader) {
        let (sender, receiver) = mpsc::channel(limit.max(1));
        let state = Reassembly {
            next: 0,
            pending: BTreeMap::new(),
            receiver,
            body: None,
        };
        let stream = stream::try_unfold(state, |mut state| async move {
            Ok(state.read().await?.map(|data| (data, state)))
        })
        .take_until(closed.cancelled_owned());
        (
            Self {
                mode: Arc::new(AtomicU8::new(UNBOUND)),
                sender,
            },
            Box::pin(stream),
        )
    }

    pub(super) async fn packet(&self, seq: u64, bytes: Bytes) -> Result<(), ()> {
        if self
            .mode
            .compare_exchange(UNBOUND, PACKETS, Ordering::Relaxed, Ordering::Relaxed)
            == Err(STREAM)
        {
            return Err(());
        }
        self.sender
            .send(Upload::Packet(seq, bytes))
            .await
            .map_err(|_| ())
    }

    pub(super) fn bind(&self, reader: Reader) -> Result<(), ()> {
        self.mode
            .compare_exchange(UNBOUND, STREAM, Ordering::Relaxed, Ordering::Relaxed)
            .map_err(|_| ())?;
        self.sender.try_send(Upload::Stream(reader)).map_err(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;
    use tokio_util::io::StreamReader;

    #[tokio::test]
    async fn regression_readzero() {
        let (q, reader) = UploadQueue::new(10, CancellationToken::new());
        q.packet(0, Bytes::from_static(b"x")).await.unwrap();
        let mut buf = [0; 20];
        assert_eq!(StreamReader::new(reader).read(&mut buf).await.unwrap(), 1);
        assert_eq!(buf[0], b'x');
    }

    #[tokio::test]
    async fn out_of_order_partial_reads_and_duplicates() {
        let (q, reader) = UploadQueue::new(8, CancellationToken::new());
        for (seq, text) in [
            (2, "!"),
            (1, "world"),
            (1, "duplicate"),
            (0, "hello "),
            (0, "stale"),
            (3, ""),
            (4, "\n"),
        ] {
            q.packet(seq, Bytes::from_static(text.as_bytes()))
                .await
                .unwrap();
        }
        drop(q);
        let mut reader = StreamReader::new(reader);
        let mut bytes = vec![];
        let mut buf = [0; 3];
        while let n @ 1.. = reader.read(&mut buf).await.unwrap() {
            bytes.extend_from_slice(&buf[..n]);
        }
        assert_eq!(bytes, b"hello world!\n");
    }

    #[tokio::test]
    async fn reassembly_limit_and_cancellation() {
        let (q, mut reader) = UploadQueue::new(1, CancellationToken::new());
        let enqueue = async {
            for i in 1..=2 {
                q.packet(i, Bytes::from_static(b"x")).await.unwrap();
            }
        };
        let (_, data) = tokio::join!(enqueue, reader.next());
        assert_eq!(
            data.unwrap().unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        let closed = CancellationToken::new();
        let (_q, mut reader) = UploadQueue::new(1, closed.clone());
        closed.cancel();
        assert!(reader.next().await.is_none());
    }
}
