use super::{
    KcpSocket, Settings,
    crypto::Masks,
    segment::{Body, MAX_ACK, Segment},
};
use bytes::Bytes;
use std::{
    collections::{HashMap, VecDeque},
    io,
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::{Duration, Instant},
};
use tokio::{
    io::{
        AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf, ReadHalf,
        WriteHalf,
    },
    sync::mpsc,
};
use xray_common::{AsyncStream, BoxedStream, Result};

const STREAM_BUFFER: usize = 128 * 1024;
const MAX_DATAGRAM: usize = 65_536;
const IDLE_TIMEOUT: u32 = 30_000;
const PING_INTERVAL: u32 = 3_000;
const TERMINATE_INTERVAL: u32 = 8_000;
const PEER_TERMINATE_TIMEOUT: u32 = 4_000;
const CLOSE_TIMEOUT: u32 = 15_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Active,
    ReadyToClose,
    PeerClosed,
    Terminating,
    PeerTerminating,
    Terminated,
}

struct KcpStream {
    inner: DuplexStream,
    local: Option<SocketAddr>,
    peer: SocketAddr,
}

impl AsyncRead for KcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for KcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl AsyncStream for KcpStream {
    fn local_addr(&self) -> Option<SocketAddr> {
        self.local
    }

    fn peer_addr(&self) -> Option<SocketAddr> {
        Some(self.peer)
    }
}

struct RoundTrip {
    variation: u32,
    srtt: u32,
    rto: u32,
    min_rtt: u32,
    updated_timestamp: u32,
}

impl RoundTrip {
    fn new(min_rtt: u32) -> Self {
        Self {
            variation: 0,
            srtt: 0,
            rto: 100,
            min_rtt,
            updated_timestamp: 0,
        }
    }

    fn timeout(&self) -> u32 {
        self.rto
    }

    fn update_peer_rto(&mut self, rto: u32, current: u32) {
        if current.wrapping_sub(self.updated_timestamp) < 3_000 {
            return;
        }
        self.updated_timestamp = current;
        self.rto = rto;
    }

    fn update(&mut self, rtt: u32, current: u32) {
        if rtt > 0x7FFF_FFFF {
            return;
        }
        // https://tools.ietf.org/html/rfc6298
        if self.srtt == 0 {
            self.srtt = rtt;
            self.variation = rtt / 2;
        } else {
            let delta = self.srtt.abs_diff(rtt);
            self.variation = self.variation.wrapping_mul(3).wrapping_add(delta) / 4;
            self.srtt = self.srtt.wrapping_mul(7).wrapping_add(rtt) / 8;
            if self.srtt < self.min_rtt {
                self.srtt = self.min_rtt;
            }
        }
        let four_variation = self.variation.wrapping_mul(4);
        let rto = if self.min_rtt < four_variation {
            self.srtt.wrapping_add(four_variation)
        } else {
            self.srtt.wrapping_add(self.variation)
        };
        let rto = rto.min(10_000);
        self.rto = rto * 5 / 4;
        self.updated_timestamp = current;
    }
}

struct Output {
    socket: KcpSocket,
    peer: SocketAddr,
    conv: u16,
    buf: Vec<u8>,
}

impl Output {
    async fn write(&mut self, masks: &Masks, body: Body<'_>, close: bool) {
        let segment = Segment {
            conv: self.conv,
            close,
            body,
        };
        if masks.encode(&segment, &mut self.buf).is_err() {
            return;
        }
        self.socket.send_to_peer(&self.buf, self.peer).await;
    }

    async fn send_ack(
        &mut self,
        masks: &Masks,
        close: bool,
        receiving_window: u32,
        receiving_next: u32,
        numbers: &[u32],
        timestamp: u32,
    ) {
        let mut raw = [0u8; MAX_ACK * 4];
        let count = numbers.len().min(MAX_ACK);
        for (i, number) in numbers[..count].iter().enumerate() {
            raw[i * 4..i * 4 + 4].copy_from_slice(&number.to_be_bytes());
        }
        self.write(
            masks,
            Body::Ack {
                window: receiving_window,
                next: receiving_next,
                timestamp,
                numbers: &raw[..count * 4],
            },
            close,
        )
        .await;
    }

    async fn send_data(
        &mut self,
        masks: &Masks,
        close: bool,
        timestamp: u32,
        number: u32,
        sending_next: u32,
        data: &[u8],
    ) {
        self.write(
            masks,
            Body::Data {
                timestamp,
                number,
                sending_next,
                data,
            },
            close,
        )
        .await;
    }

    async fn send_control(
        &mut self,
        masks: &Masks,
        close: bool,
        terminate: bool,
        sending_next: u32,
        receiving_next: u32,
        rto: u32,
    ) {
        self.write(
            masks,
            Body::Control {
                terminate,
                sending_next,
                receiving_next,
                rto,
            },
            close,
        )
        .await;
    }
}

struct SentSegment {
    number: u32,
    payload: Bytes,
    timeout: u32,
    transmit: u32,
}

struct SendingWorker {
    window: VecDeque<SentSegment>,
    total_in_flight: u32,
    first_unacknowledged: u32,
    next_number: u32,
    remote_next_number: u32,
    control_window: u32,
    window_size: u32,
    first_unacknowledged_updated: bool,
    closed: bool,
}

impl SendingWorker {
    fn new(in_flight: u32, window_size: u32) -> Self {
        Self {
            window: VecDeque::new(),
            total_in_flight: 0,
            first_unacknowledged: 0,
            next_number: 0,
            remote_next_number: 32,
            control_window: in_flight,
            window_size,
            first_unacknowledged_updated: false,
            closed: false,
        }
    }

    fn is_empty(&self) -> bool {
        self.window.is_empty()
    }

    fn first_unacknowledged(&self) -> u32 {
        self.first_unacknowledged
    }

    fn push(&mut self, payload: Bytes) -> bool {
        if self.closed {
            return false;
        }
        if self.window.len() as u32 > self.window_size {
            return false;
        }
        let number = self.next_number;
        self.next_number = self.next_number.wrapping_add(1);
        self.window.push_back(SentSegment {
            number,
            payload,
            timeout: 0,
            transmit: 0,
        });
        true
    }

    fn close_write(&mut self) {
        while let Some(front) = self.window.front() {
            if front.number == u32::MAX {
                break;
            }
            self.window.pop_front();
        }
    }

    fn find_first_unacknowledged(&mut self) {
        let first = self.first_unacknowledged;
        if let Some(segment) = self.window.front() {
            self.first_unacknowledged = segment.number;
        } else {
            self.first_unacknowledged = self.next_number;
        }
        if first != self.first_unacknowledged {
            self.first_unacknowledged_updated = true;
        }
    }

    fn process_receiving_next(&mut self, next_number: u32) {
        while let Some(front) = self.window.front() {
            if front.number >= next_number {
                break;
            }
            self.window.pop_front();
        }
        self.find_first_unacknowledged();
    }

    fn process_ack(&mut self, number: u32) -> bool {
        if number.wrapping_sub(self.first_unacknowledged) > 0x7FFF_FFFF
            || number.wrapping_sub(self.next_number) < 0x7FFF_FFFF
        {
            return false;
        }
        let Some(position) = self
            .window
            .iter()
            .position(|segment| segment.number >= number)
        else {
            return false;
        };
        if self.window[position].number != number {
            return false;
        }
        self.window.remove(position);
        if self.total_in_flight > 0 {
            self.total_in_flight -= 1;
        }
        self.find_first_unacknowledged();
        true
    }

    fn handle_fast_ack(&mut self, number: u32, rto: u32) {
        let decrement = rto / 3;
        for segment in self.window.iter_mut() {
            if number == segment.number || number.wrapping_sub(segment.number) > 0x7FFF_FFFF {
                break;
            }
            if segment.transmit > 0 && segment.timeout > decrement {
                segment.timeout -= decrement;
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn process_ack_segment(
        &mut self,
        round_trip: &mut RoundTrip,
        current: u32,
        receiving_window: u32,
        receiving_next: u32,
        timestamp: u32,
        numbers: &[u8],
        rto: u32,
    ) {
        if self.closed {
            return;
        }
        if self.remote_next_number < receiving_window {
            self.remote_next_number = receiving_window;
        }
        self.process_receiving_next(receiving_next);
        if numbers.is_empty() {
            return;
        }
        let mut max_ack = 0u32;
        let mut max_ack_removed = false;
        for &chunk in numbers.as_chunks::<4>().0 {
            let number = u32::from_be_bytes(chunk);
            let removed = self.process_ack(number);
            if max_ack < number {
                max_ack = number;
                max_ack_removed = removed;
            }
        }
        if max_ack_removed {
            self.handle_fast_ack(max_ack, rto);
            let rtt = current.wrapping_sub(timestamp);
            if rtt < 10_000 {
                round_trip.update(rtt, current);
            }
        }
    }

    fn on_packet_loss(&mut self, loss_rate: u32, burst: u32, rto: u32) {
        if rto == 0 {
            return;
        }
        if loss_rate >= 15 {
            self.control_window = (u64::from(self.control_window) * 3 / 4) as u32;
        }
        if loss_rate <= 5 {
            self.control_window = self.control_window.saturating_add(self.control_window / 4);
        }
        if self.control_window < 16 {
            self.control_window = 16;
        }
        if self.control_window > burst {
            self.control_window = burst;
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn flush(
        &mut self,
        out: &mut Output,
        masks: &Masks,
        current: u32,
        rto: u32,
        burst: u32,
        multiplier: u32,
        close: bool,
    ) -> bool {
        if self.closed {
            return false;
        }
        let mut cwnd = burst;
        let credit = self
            .remote_next_number
            .wrapping_sub(self.first_unacknowledged);
        if cwnd > credit {
            cwnd = credit;
        }
        if cwnd > self.control_window {
            cwnd = self.control_window;
        }
        cwnd = cwnd.wrapping_mul(multiplier);

        if !self.window.is_empty() {
            let mut lost = 0u32;
            let mut in_flight = 0u32;
            let sending_next = self.first_unacknowledged;
            for segment in self.window.iter_mut() {
                if current.wrapping_sub(segment.timeout) >= 0x7FFF_FFFF {
                    continue;
                }
                if segment.transmit == 0 {
                    self.total_in_flight += 1;
                } else {
                    lost += 1;
                }
                segment.timeout = current.wrapping_add(rto);
                segment.transmit = segment.transmit.wrapping_add(1);
                out.send_data(
                    masks,
                    close,
                    current,
                    segment.number,
                    sending_next,
                    &segment.payload,
                )
                .await;
                in_flight += 1;
                if in_flight >= cwnd {
                    break;
                }
            }
            if in_flight > 0 && self.total_in_flight != 0 {
                let rate = lost * 100 / self.total_in_flight;
                self.on_packet_loss(rate, burst, rto);
            }
            self.first_unacknowledged_updated = false;
        }

        let updated = self.first_unacknowledged_updated;
        self.first_unacknowledged_updated = false;
        updated
    }
}

struct AckList {
    timestamps: Vec<u32>,
    numbers: Vec<u32>,
    next_flush: Vec<u32>,
    dirty: bool,
    limit: usize,
}

impl AckList {
    fn new(limit: usize) -> Self {
        Self {
            timestamps: Vec::new(),
            numbers: Vec::new(),
            next_flush: Vec::new(),
            dirty: false,
            limit,
        }
    }

    fn add(&mut self, number: u32, timestamp: u32) {
        self.timestamps.push(timestamp);
        self.numbers.push(number);
        self.next_flush.push(0);
        self.dirty = true;
    }

    fn clear(&mut self, una: u32) {
        let len = self.numbers.len();
        let mut count = 0usize;
        for i in 0..len {
            if self.numbers[i] < una {
                continue;
            }
            if i != count {
                self.numbers[count] = self.numbers[i];
                self.timestamps[count] = self.timestamps[i];
                self.next_flush[count] = self.next_flush[i];
            }
            count += 1;
        }
        if count < len {
            self.numbers.truncate(count);
            self.timestamps.truncate(count);
            self.next_flush.truncate(count);
            self.dirty = true;
        }
    }
}

struct ReceivingWorker {
    window: HashMap<u32, Bytes>,
    acklist: AckList,
    next_number: u32,
    window_size: u32,
}

impl ReceivingWorker {
    fn new(window_size: u32, mtu: u32) -> Self {
        let limit = ((mtu as usize).saturating_sub(17) / 4).clamp(1, MAX_ACK);
        Self {
            window: HashMap::new(),
            acklist: AckList::new(limit),
            next_number: 0,
            window_size,
        }
    }

    fn process_segment(&mut self, number: u32, timestamp: u32, sending_next: u32, data: Bytes) {
        let index = number.wrapping_sub(self.next_number);
        if index >= self.window_size {
            return;
        }
        self.acklist.clear(sending_next);
        self.acklist.add(number, timestamp);
        self.window.entry(number).or_insert(data);
    }

    fn process_sending_next(&mut self, number: u32) {
        self.acklist.clear(number);
    }

    fn is_data_available(&self) -> bool {
        self.window.contains_key(&self.next_number)
    }

    fn next_number(&self) -> u32 {
        self.next_number
    }

    fn read_contiguous(&mut self) -> Option<Bytes> {
        let mut out = Vec::new();
        while let Some(data) = self.window.remove(&self.next_number) {
            self.next_number = self.next_number.wrapping_add(1);
            if !data.is_empty() {
                out.extend_from_slice(&data);
            }
        }
        if out.is_empty() {
            None
        } else {
            Some(Bytes::from(out))
        }
    }

    fn update_necessary(&self) -> bool {
        !self.acklist.numbers.is_empty()
    }

    async fn flush(
        &mut self,
        out: &mut Output,
        masks: &Masks,
        current: u32,
        rto: u32,
        close: bool,
    ) {
        let next = self.next_number;
        let receiving_window = next.wrapping_add(self.window_size);
        let mut flush_candidates = Vec::new();
        let mut numbers = Vec::with_capacity(self.acklist.limit);
        let mut timestamp = 0u32;
        let mut dirty = self.acklist.dirty;
        let count = self.acklist.numbers.len();
        for i in 0..count {
            if self.acklist.next_flush[i] > current {
                if flush_candidates.len() < MAX_ACK {
                    flush_candidates.push(self.acklist.numbers[i]);
                }
                continue;
            }
            numbers.push(self.acklist.numbers[i]);
            put_timestamp(&mut timestamp, self.acklist.timestamps[i]);
            let timeout = (rto / 2).max(20);
            self.acklist.next_flush[i] = current.wrapping_add(timeout);
            if numbers.len() == self.acklist.limit {
                out.send_ack(masks, close, receiving_window, next, &numbers, timestamp)
                    .await;
                numbers.clear();
                timestamp = 0;
                dirty = false;
            }
        }
        if dirty || !numbers.is_empty() {
            for &number in &flush_candidates {
                if numbers.len() == self.acklist.limit {
                    break;
                }
                numbers.push(number);
            }
            out.send_ack(masks, close, receiving_window, next, &numbers, timestamp)
                .await;
        }
        self.acklist.dirty = false;
    }
}

fn put_timestamp(current: &mut u32, value: u32) {
    if value.wrapping_sub(*current) < 0x7FFF_FFFF {
        *current = value;
    }
}

enum Event {
    PacketBytes(Bytes),
    PacketDatagram(usize),
    AppData(usize),
    AppWritten(usize),
    AppEof,
    AppClosed,
    Tick,
    InputClosed,
}

pub(super) struct Session {
    cfg: Arc<Settings>,
    out: Output,
    input_rx: Option<mpsc::Receiver<Bytes>>,
    recv_buf: Vec<u8>,
    from_app: ReadHalf<DuplexStream>,
    to_app: WriteHalf<DuplexStream>,
    app_buf: Vec<u8>,
    staged: Option<Bytes>,
    pending: Option<Bytes>,
    app_eof: bool,
    state: State,
    since: Instant,
    state_begin: u32,
    last_incoming: u32,
    last_ping: u32,
    round_trip: RoundTrip,
    receiving: ReceivingWorker,
    sending: SendingWorker,
}

impl Session {
    pub(super) fn new(
        cfg: Arc<Settings>,
        socket: KcpSocket,
        peer: SocketAddr,
        conv: u16,
        input_rx: Option<mpsc::Receiver<Bytes>>,
    ) -> Result<(BoxedStream, Self)> {
        let (app, engine) = tokio::io::duplex(STREAM_BUFFER);
        let (from_app, to_app) = tokio::io::split(engine);
        let local = socket.local_addr();
        let out = Output {
            socket,
            peer,
            conv,
            buf: Vec::with_capacity(cfg.mtu + cfg.masks.overhead + 16),
        };
        let session = Self {
            from_app,
            to_app,
            recv_buf: vec![0; MAX_DATAGRAM],
            app_buf: vec![0; cfg.mss()],
            staged: None,
            pending: None,
            app_eof: false,
            state: State::Active,
            since: Instant::now(),
            state_begin: 0,
            last_incoming: 0,
            last_ping: 0,
            round_trip: RoundTrip::new(cfg.tti),
            receiving: ReceivingWorker::new(cfg.recv_window, cfg.mtu as u32),
            sending: SendingWorker::new(cfg.burst, cfg.send_window),
            cfg,
            out,
            input_rx,
        };
        let stream = KcpStream {
            inner: app,
            local,
            peer,
        };
        Ok((Box::new(stream), session))
    }

    fn elapsed(&self) -> u32 {
        self.since.elapsed().as_millis() as u32
    }

    fn set_state(&mut self, state: State) {
        self.state = state;
        self.state_begin = self.elapsed();
        match state {
            State::PeerClosed | State::Terminating | State::PeerTerminating | State::Terminated => {
                self.sending.close_write()
            }
            State::Active | State::ReadyToClose => {}
        }
    }

    fn handle_option(&mut self, close: bool) {
        if close {
            match self.state {
                State::ReadyToClose => self.set_state(State::Terminating),
                State::Active => self.set_state(State::PeerClosed),
                _ => {}
            }
        }
    }

    fn close(&mut self) {
        match self.state {
            State::Active => self.set_state(State::ReadyToClose),
            State::PeerClosed => self.set_state(State::Terminating),
            State::PeerTerminating => self.set_state(State::Terminated),
            State::ReadyToClose | State::Terminating | State::Terminated => {}
        }
    }

    fn process_packet(&mut self, mut packet: &[u8]) {
        let current = self.elapsed();
        let mut received = false;
        while let Some(segment) = Segment::parse(&mut packet) {
            if segment.conv != self.out.conv {
                break;
            }
            received = true;
            match segment.body {
                Body::Data {
                    timestamp,
                    number,
                    sending_next,
                    data,
                } => {
                    self.handle_option(segment.close);
                    self.receiving.process_segment(
                        number,
                        timestamp,
                        sending_next,
                        Bytes::copy_from_slice(data),
                    );
                }
                Body::Ack {
                    window,
                    next,
                    timestamp,
                    numbers,
                } => {
                    self.handle_option(segment.close);
                    let rto = self.round_trip.timeout();
                    self.sending.process_ack_segment(
                        &mut self.round_trip,
                        current,
                        window,
                        next,
                        timestamp,
                        numbers,
                        rto,
                    );
                }
                Body::Control {
                    terminate,
                    sending_next,
                    receiving_next,
                    rto,
                } => {
                    self.handle_option(segment.close);
                    if terminate {
                        let next_state = match self.state {
                            State::Active | State::PeerClosed => Some(State::PeerTerminating),
                            State::ReadyToClose => Some(State::Terminating),
                            State::Terminating => Some(State::Terminated),
                            State::PeerTerminating | State::Terminated => None,
                        };
                        if let Some(state) = next_state {
                            self.set_state(state);
                        }
                    }
                    self.sending.process_receiving_next(receiving_next);
                    self.receiving.process_sending_next(sending_next);
                    self.round_trip.update_peer_rto(rto, current);
                }
            }
        }
        if received {
            self.last_incoming = current;
        }
    }

    async fn ping(&mut self, current: u32, terminate: bool) {
        let close = self.state == State::ReadyToClose;
        let sending_next = self.sending.first_unacknowledged();
        let receiving_next = self.receiving.next_number();
        let rto = self.round_trip.timeout();
        self.out
            .send_control(
                &self.cfg.masks,
                close,
                terminate,
                sending_next,
                receiving_next,
                rto,
            )
            .await;
        self.last_ping = current;
    }

    async fn flush(&mut self) {
        let current = self.elapsed();
        if self.state == State::Terminated {
            return;
        }
        if self.state == State::Active && current.wrapping_sub(self.last_incoming) >= IDLE_TIMEOUT {
            self.close();
        }
        if self.state == State::ReadyToClose && self.sending.is_empty() {
            self.set_state(State::Terminating);
        }
        if self.state == State::Terminating {
            self.ping(current, true).await;
            if current.wrapping_sub(self.state_begin) > TERMINATE_INTERVAL {
                self.set_state(State::Terminated);
            }
            return;
        }
        if self.state == State::PeerTerminating
            && current.wrapping_sub(self.state_begin) > PEER_TERMINATE_TIMEOUT
        {
            self.set_state(State::Terminating);
        }
        if self.state == State::ReadyToClose
            && current.wrapping_sub(self.state_begin) > CLOSE_TIMEOUT
        {
            self.set_state(State::Terminating);
        }

        let rto = self.round_trip.timeout();
        let close = self.state == State::ReadyToClose;
        self.receiving
            .flush(&mut self.out, &self.cfg.masks, current, rto, close)
            .await;

        let burst = self.cfg.burst;
        let multiplier = self.cfg.multiplier;
        let ping = self
            .sending
            .flush(
                &mut self.out,
                &self.cfg.masks,
                current,
                rto,
                burst,
                multiplier,
                close,
            )
            .await;
        if ping {
            self.ping(current, false).await;
        }
        if current.wrapping_sub(self.last_ping) >= PING_INTERVAL {
            self.ping(current, false).await;
        }
    }

    fn poll_delay(&self) -> Duration {
        if self.state == State::Terminated {
            return Duration::from_millis(1);
        }
        if self.state == State::Terminating {
            return Duration::from_millis(1_000);
        }
        if !self.sending.is_empty() || self.receiving.update_necessary() {
            return Duration::from_millis(u64::from(self.cfg.tti.max(1)));
        }
        match self.state {
            State::Active => {
                let current = self.elapsed();
                let ping_left = PING_INTERVAL.saturating_sub(current.wrapping_sub(self.last_ping));
                let idle_left =
                    IDLE_TIMEOUT.saturating_sub(current.wrapping_sub(self.last_incoming));
                Duration::from_millis(u64::from(ping_left.min(idle_left).max(1)))
            }
            State::ReadyToClose | State::PeerClosed | State::PeerTerminating => {
                Duration::from_millis(1_000)
            }
            State::Terminating | State::Terminated => Duration::from_millis(1),
        }
    }

    fn can_pull_receive(&self) -> bool {
        !matches!(
            self.state,
            State::ReadyToClose | State::Terminating | State::Terminated
        )
    }

    fn should_eof(&self) -> bool {
        match self.state {
            State::ReadyToClose | State::Terminating | State::Terminated => true,
            State::PeerTerminating => self.pending.is_none() && !self.receiving.is_data_available(),
            _ => false,
        }
    }

    pub(super) async fn run(mut self) {
        loop {
            if self.state == State::Terminated {
                break;
            }

            let mut need_flush = false;
            if let Some(data) = self.staged.take()
                && self.state == State::Active
            {
                if self.sending.push(data.clone()) {
                    need_flush = true;
                } else {
                    self.staged = Some(data);
                }
            }
            if self.pending.is_none()
                && !self.app_eof
                && self.can_pull_receive()
                && let Some(data) = self.receiving.read_contiguous()
            {
                self.pending = Some(data);
            }
            if !self.app_eof && self.should_eof() {
                self.app_eof = true;
                self.pending = None;
                let _ = self.to_app.shutdown().await;
            }
            if need_flush {
                self.flush().await;
                continue;
            }

            let delay = self.poll_delay();
            let can_read_app = self.state == State::Active && self.staged.is_none();
            let can_write_app = self.pending.is_some();
            let mut recv_buf = std::mem::take(&mut self.recv_buf);

            let event = {
                let this = &mut self;
                let Session {
                    out,
                    input_rx,
                    from_app,
                    to_app,
                    app_buf,
                    pending,
                    ..
                } = this;
                let socket = &out.socket;
                tokio::select! {
                    res = async {
                        match input_rx.as_mut() {
                            Some(rx) => rx
                                .recv()
                                .await
                                .map(Event::PacketBytes)
                                .unwrap_or(Event::InputClosed),
                            None => match socket.recv_raw(&mut recv_buf[..]).await {
                                Ok(n) => Event::PacketDatagram(n),
                                Err(_) => Event::InputClosed,
                            },
                        }
                    } => res,
                    res = from_app.read(&mut app_buf[..]), if can_read_app => match res {
                        Ok(0) | Err(_) => Event::AppEof,
                        Ok(n) => Event::AppData(n),
                    },
                    res = to_app.write(pending.as_deref().unwrap_or(&[])), if can_write_app => match res {
                        Ok(n) => Event::AppWritten(n),
                        Err(_) => Event::AppClosed,
                    },
                    () = tokio::time::sleep(delay) => Event::Tick,
                }
            };

            let mut flush_event = false;
            match event {
                Event::PacketBytes(packet) => {
                    self.process_packet(&packet);
                    flush_event = true;
                }
                Event::PacketDatagram(n) => {
                    if let Some(packet) = self.cfg.masks.decode(&mut recv_buf[..n]) {
                        self.process_packet(packet);
                    }
                    flush_event = true;
                }
                Event::AppData(n) => {
                    self.staged = Some(Bytes::copy_from_slice(&self.app_buf[..n]));
                }
                Event::AppEof | Event::AppClosed => {
                    self.close();
                    flush_event = true;
                }
                Event::AppWritten(n) => {
                    if n == 0 {
                        self.close();
                        flush_event = true;
                    } else if let Some(pending) = self.pending.take()
                        && n < pending.len()
                    {
                        self.pending = Some(pending.slice(n..));
                    }
                }
                Event::Tick => flush_event = true,
                Event::InputClosed => break,
            }
            self.recv_buf = recv_buf;
            if flush_event {
                self.flush().await;
            }
        }
        let _ = self.to_app.shutdown().await;
    }
}

#[cfg(test)]
mod tests {
    use super::super::{DialKCP, ListenKCP};
    use super::*;
    use crate::SystemDialer;
    use std::sync::Arc;
    use std::{net::Ipv4Addr, time::Duration};
    use tokio::net::UdpSocket;
    use xray_common::{Address, Destination, Network, XrayError};
    use xray_config::{KCPConfig, SocketConfig};

    #[test]
    fn round_trip_updates_rto() {
        let mut rtt = RoundTrip::new(50);
        assert_eq!(rtt.timeout(), 100);
        rtt.update_peer_rto(250, 2_999);
        assert_eq!(rtt.timeout(), 100);
        rtt.update_peer_rto(250, 3_000);
        assert_eq!(rtt.timeout(), 250);
        rtt.update(100, 4_000);
        assert_eq!(rtt.timeout(), 375);
    }

    #[test]
    fn receiving_reorders_and_skips_empty_segments() {
        let mut worker = ReceivingWorker::new(8, 1350);
        worker.process_segment(1, 10, 0, Bytes::from_static(b"d"));
        worker.process_segment(0, 11, 0, Bytes::from_static(b"abc"));
        worker.process_segment(2, 12, 0, Bytes::new());
        assert!(worker.is_data_available());
        assert_eq!(worker.read_contiguous(), Some(Bytes::from_static(b"abcd")));
        assert_eq!(worker.next_number(), 3);
        assert!(!worker.is_data_available());
        assert_eq!(worker.read_contiguous(), None);
    }

    #[test]
    fn sending_window_tracks_acknowledgements() {
        let mut sending = SendingWorker::new(32, 16);
        for payload in [b"a".as_slice(), b"b".as_slice(), b"c".as_slice()] {
            assert!(sending.push(Bytes::copy_from_slice(payload)));
        }
        assert_eq!(sending.first_unacknowledged(), 0);
        let mut rtt = RoundTrip::new(50);
        sending.process_ack_segment(&mut rtt, 10, 100, 1, 0, &1u32.to_be_bytes(), 100);
        assert_eq!(sending.first_unacknowledged(), 2);
        assert_eq!(sending.window.len(), 1);
        sending.process_receiving_next(3);
        assert_eq!(sending.first_unacknowledged(), 3);
        assert!(sending.is_empty());
    }

    struct LoopbackDialer;

    #[async_trait::async_trait]
    impl SystemDialer for LoopbackDialer {
        async fn DialTCP(
            &self,
            _dest: &Destination,
            _sockopt: Option<&SocketConfig>,
        ) -> Result<BoxedStream> {
            Err(XrayError::Unsupported("kcp test dial_tcp".into()))
        }

        async fn DialUDP(
            &self,
            dest: &Destination,
            _sockopt: Option<&SocketConfig>,
        ) -> Result<UdpSocket> {
            let addr = dest
                .socket_addr()
                .ok_or_else(|| XrayError::Config("kcp test destination is not an IP".into()))?;
            let bind = if addr.is_ipv4() {
                "127.0.0.1:0"
            } else {
                "[::1]:0"
            };
            let socket = UdpSocket::bind(bind).await?;
            socket.connect(addr).await?;
            Ok(socket)
        }
    }

    async fn echo(stream: BoxedStream) {
        let (mut reader, mut writer) = tokio::io::split(stream);
        let mut buf = vec![0u8; 8192];
        loop {
            let n = reader.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            for byte in &mut buf[..n] {
                *byte ^= b'c';
            }
            writer.write_all(&buf[..n]).await.unwrap();
        }
    }

    #[tokio::test]
    async fn dial_and_listen_roundtrip() {
        tokio::time::timeout(Duration::from_secs(15), async {
            let config = KCPConfig {
                CwndMultiplier: 20,
                ..KCPConfig::default()
            };
            let listener = ListenKCP(SocketAddr::from(([127, 0, 0, 1], 0)), &config)
                .await
                .unwrap();
            let addr = listener.Addr().unwrap();
            let server = tokio::spawn(async move {
                let mut handlers = Vec::new();
                for _ in 0..2 {
                    let (stream, _) = listener.Accept().await.unwrap();
                    handlers.push(tokio::spawn(echo(stream)));
                }
                for handler in handlers {
                    handler.await.unwrap();
                }
                drop(listener);
            });

            let dialer = DialKCP(Arc::new(LoopbackDialer), &config, None).unwrap();
            let mut clients = Vec::new();
            for seed in 0u8..2 {
                let dialer = Arc::clone(&dialer);
                clients.push(tokio::spawn(async move {
                    let destination = Destination {
                        Network: Network::UDP,
                        Address: Address::IPv4(Ipv4Addr::LOCALHOST),
                        Port: addr.port(),
                    };
                    let stream = dialer.Dial(&destination).await.unwrap();
                    let (mut reader, mut writer) = tokio::io::split(stream);
                    let payload: Vec<u8> = (0..1024 * 1024)
                        .map(|i| (i as u8).wrapping_add(seed.wrapping_mul(17)))
                        .collect();
                    let expected: Vec<u8> = payload.iter().map(|b| *b ^ b'c').collect();
                    let payload_w = payload.clone();
                    let write_task = tokio::spawn(async move {
                        writer.write_all(&payload_w).await.unwrap();
                        writer
                    });
                    let mut received = vec![0u8; payload.len()];
                    reader.read_exact(&mut received).await.unwrap();
                    assert_eq!(received, expected);
                    let writer = write_task.await.unwrap();
                    drop(reader);
                    drop(writer);
                }));
            }
            for client in clients {
                client.await.unwrap();
            }
            server.await.unwrap();
        })
        .await
        .unwrap();
    }
}
