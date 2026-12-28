use super::{
    inbound::{Server, User},
    protocol::{
        Block, CLIENT, Cipher, Key, Keys, MAX_PADDING, Method, SERVER, TAG, invalid, now, open,
        seal,
    },
};
use crate::{Dispatcher, SessionContext};
use async_trait::async_trait;
use bytes::Bytes;
use rand::{Rng, RngCore, rngs::OsRng};
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    net::UdpSocket,
    sync::mpsc::{self, error::TrySendError},
    task::JoinSet,
};
use tokio_util::sync::CancellationToken;
use xray_common::{
    AddressFamily, Destination, Network, PacketConn, Result, UdpPacket, XrayError, log::Severity,
};

const SESSION_TIMEOUT: Duration = Duration::from_secs(500);
const CLEANUP_INTERVAL: Duration = Duration::from_secs(30);
const SERVER_SESSION_GRACE: u64 = 60;
const MAX_PACKET_SIZE: usize = 8192;
const MIN_PACKET_SIZE: usize = 30;
const QUEUE: usize = 64;

fn too_short() -> XrayError {
    XrayError::Protocol("Shadowsocks 2022 UDP packet too short".into())
}

fn too_large() -> XrayError {
    XrayError::Protocol("Shadowsocks 2022 UDP packet too large".into())
}

/// Matches the sliding replay window from `proxy/shadowsocks_2022/replay.go`.
struct SlidingWindow {
    last: u64,
    ring: [u64; 128],
}

impl Default for SlidingWindow {
    fn default() -> Self {
        Self {
            last: 0,
            ring: [0; 128],
        }
    }
}

impl SlidingWindow {
    fn check(&self, counter: u64) -> bool {
        const SIZE: u64 = (128 - 1) * 64;
        if counter > self.last {
            return true;
        }
        if self.last - counter > SIZE {
            return false;
        }
        let block = ((counter >> 6) as usize) & 127;
        let bit = counter & 63;
        (self.ring[block] >> bit) & 1 == 0
    }

    fn add(&mut self, counter: u64) {
        let mut block = counter >> 6;
        if counter > self.last {
            let mut last_block = self.last >> 6;
            let diff = (block - last_block).min(128);
            for _ in 0..diff {
                last_block = (last_block + 1) & 127;
                self.ring[last_block as usize] = 0;
            }
            self.last = counter;
        }
        block &= 127;
        let bit = counter & 63;
        self.ring[block as usize] |= 1 << bit;
    }

    fn check_and_add(&mut self, counter: u64) -> bool {
        if !self.check(counter) {
            return false;
        }
        self.add(counter);
        true
    }
}

struct Parsed {
    kind: u8,
    client_session_id: u64,
    destination: Destination,
    payload: std::ops::Range<usize>,
}

fn chunk<'a>(data: &'a [u8], pos: &mut usize, len: usize) -> Result<&'a [u8]> {
    let end = pos.checked_add(len).ok_or_else(too_short)?;
    let out = data.get(*pos..end).ok_or_else(too_short)?;
    *pos = end;
    Ok(out)
}

async fn parse_plain(plain: &[u8]) -> Result<Parsed> {
    let mut pos = 0;
    let kind = chunk(plain, &mut pos, 1)?[0];
    if kind != CLIENT && kind != SERVER {
        return Err(XrayError::Auth(
            "bad Shadowsocks 2022 UDP header type".into(),
        ));
    }
    let epoch = u64::from_be_bytes(
        chunk(plain, &mut pos, 8)?
            .try_into()
            .map_err(|_| too_short())?,
    );
    if epoch.abs_diff(now()) > 30 {
        return Err(XrayError::Auth("bad Shadowsocks 2022 UDP timestamp".into()));
    }
    let client_session_id = if kind == SERVER {
        u64::from_be_bytes(
            chunk(plain, &mut pos, 8)?
                .try_into()
                .map_err(|_| too_short())?,
        )
    } else {
        0
    };
    let padding = usize::from(u16::from_be_bytes(
        chunk(plain, &mut pos, 2)?
            .try_into()
            .map_err(|_| too_short())?,
    ));
    chunk(plain, &mut pos, padding)?;
    let mut reader: &[u8] = &plain[pos..];
    let destination =
        Destination::read_from(&mut reader, AddressFamily::SocksStyle, Network::UDP).await?;
    pos = plain.len() - reader.len();
    Ok(Parsed {
        kind,
        client_session_id,
        destination,
        payload: pos..plain.len(),
    })
}

fn decrypt_body(cipher: &Cipher, nonce: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>> {
    let mut data = ciphertext.to_vec();
    let len = {
        let body = open(&**cipher, nonce, &mut data)?;
        body.len()
    };
    data.truncate(len);
    Ok(data)
}

fn decrypt_eih(key: &Key, raw_header: &Block, eih: &Block) -> Result<Block> {
    let mut decrypted = key.header.decrypt(*eih)?;
    for (out, header) in decrypted.iter_mut().zip(raw_header.iter()) {
        *out ^= *header;
    }
    Ok(decrypted)
}

struct ClientServerState {
    session_id: u64,
    window: SlidingWindow,
    cipher: Option<Cipher>,
    last_seen: u64,
}

struct ClientInner {
    client_id: u64,
    next_packet_id: u64,
    client_cipher: Option<Cipher>,
    current: Option<ClientServerState>,
    old: Option<ClientServerState>,
}

impl ClientInner {
    fn new(keys: &Keys) -> Self {
        let client_id = rand::random::<u64>();
        let client_cipher = match keys.user.method {
            Method::ChaCha => None,
            _ => Some(keys.user.session(&client_id.to_be_bytes())),
        };
        Self {
            client_id,
            next_packet_id: 0,
            client_cipher,
            current: None,
            old: None,
        }
    }

    fn find_server_session(&self, session_id: u64, now: u64) -> Result<Option<bool>> {
        if let Some(current) = &self.current
            && current.session_id == session_id
        {
            return Ok(Some(false));
        }
        if let Some(old) = &self.old {
            if old.session_id == session_id {
                if now.saturating_sub(old.last_seen) > SERVER_SESSION_GRACE {
                    return Err(XrayError::Protocol(
                        "old Shadowsocks 2022 server session expired".into(),
                    ));
                }
                return Ok(Some(true));
            }
            // SIP022 §3.2.4: reject newer server sessions while the old session
            // received packets less than one minute ago.
            if now.saturating_sub(old.last_seen) < SERVER_SESSION_GRACE {
                return Err(XrayError::Protocol(
                    "newer Shadowsocks 2022 server session rejected".into(),
                ));
            }
        }
        Ok(None)
    }

    fn transition_server_session(
        &mut self,
        session_id: u64,
        cipher: Option<Cipher>,
        now: u64,
    ) -> Result<bool> {
        if let Some(old) = self.find_server_session(session_id, now)? {
            return Ok(old);
        }
        let new_state = ClientServerState {
            session_id,
            window: SlidingWindow::default(),
            cipher,
            last_seen: now,
        };
        if let Some(current) = self.current.take() {
            self.old = Some(current);
        }
        self.current = Some(new_state);
        Ok(false)
    }
}

fn encode_client(
    inner: &mut ClientInner,
    keys: &Keys,
    destination: &Destination,
    payload: &[u8],
    out: &mut Vec<u8>,
) -> Result<()> {
    out.clear();
    let packet_id = inner.next_packet_id;
    inner.next_packet_id = inner.next_packet_id.wrapping_add(1);
    let padding = if destination.Port == 53 && payload.len() < MAX_PADDING {
        rand::thread_rng().gen_range(1..=MAX_PADDING - payload.len())
    } else {
        0
    };
    match keys.user.method {
        Method::ChaCha => {
            let cipher = keys.user.udp_chacha()?;
            let mut nonce = [0u8; 24];
            OsRng.fill_bytes(&mut nonce);
            out.extend_from_slice(&nonce);
            let start = out.len();
            out.extend_from_slice(&inner.client_id.to_be_bytes());
            out.extend_from_slice(&packet_id.to_be_bytes());
            out.push(CLIENT);
            out.extend_from_slice(&now().to_be_bytes());
            out.extend_from_slice(&(padding as u16).to_be_bytes());
            out.resize(out.len() + padding, 0);
            destination.encode(AddressFamily::SocksStyle, out)?;
            out.extend_from_slice(payload);
            seal(cipher.as_ref(), &nonce, out, start)?;
        }
        _ => {
            let identities = &keys.identities;
            let user = &keys.user;
            let mut raw = [0u8; 16];
            raw[..8].copy_from_slice(&inner.client_id.to_be_bytes());
            raw[8..].copy_from_slice(&packet_id.to_be_bytes());
            if let Some(first) = identities.first() {
                out.extend_from_slice(&first.header.encrypt(raw)?);
                for (index, identity) in identities.iter().enumerate() {
                    let next_hash = identities
                        .get(index + 1)
                        .map_or(user.hash, |next| next.hash);
                    let mut eih = raw;
                    for (out, hash) in eih.iter_mut().zip(next_hash.iter()) {
                        *out ^= *hash;
                    }
                    out.extend_from_slice(&identity.header.encrypt(eih)?);
                }
            } else {
                out.extend_from_slice(&user.header.encrypt(raw)?);
            }
            let start = out.len();
            out.push(CLIENT);
            out.extend_from_slice(&now().to_be_bytes());
            out.extend_from_slice(&(padding as u16).to_be_bytes());
            out.resize(out.len() + padding, 0);
            destination.encode(AddressFamily::SocksStyle, out)?;
            out.extend_from_slice(payload);
            let cipher = inner.client_cipher.as_ref().ok_or_else(invalid)?;
            seal(&**cipher, &raw[4..16], out, start)?;
        }
    }
    if out.len() > MAX_PACKET_SIZE {
        return Err(too_large());
    }
    Ok(())
}

async fn decode_client(
    keys: &Keys,
    state: &Mutex<ClientInner>,
    wire: &[u8],
) -> Result<(Destination, Bytes)> {
    if wire.len() < MIN_PACKET_SIZE {
        return Err(too_short());
    }
    let now = now();
    match keys.user.method {
        Method::ChaCha => {
            if wire.len() < 24 + TAG {
                return Err(too_short());
            }
            let cipher = keys.user.udp_chacha()?;
            let mut plain = wire[24..].to_vec();
            let len = {
                let body = open(cipher.as_ref(), &wire[..24], &mut plain)?;
                body.len()
            };
            plain.truncate(len);
            if plain.len() < 16 + 1 + 8 + 2 {
                return Err(too_short());
            }
            let session_id = u64::from_be_bytes(plain[..8].try_into().map_err(|_| too_short())?);
            let packet_id = u64::from_be_bytes(plain[8..16].try_into().map_err(|_| too_short())?);
            let parsed = parse_plain(&plain[16..]).await?;
            if parsed.kind != SERVER {
                return Err(XrayError::Auth(
                    "bad Shadowsocks 2022 UDP header type".into(),
                ));
            }
            let mut inner = state.lock().unwrap_or_else(|e| e.into_inner());
            if parsed.client_session_id != inner.client_id {
                return Err(XrayError::Auth(
                    "Shadowsocks 2022 client session ID mismatch".into(),
                ));
            }
            if let Some(is_old) = inner.find_server_session(session_id, now)? {
                let existing = if is_old {
                    inner.old.as_ref()
                } else {
                    inner.current.as_ref()
                }
                .expect("found session state");
                if !existing.window.check(packet_id) {
                    return Err(XrayError::Auth(
                        "replayed Shadowsocks 2022 UDP packet".into(),
                    ));
                }
            }
            let is_old = match inner.find_server_session(session_id, now)? {
                Some(flag) => flag,
                None => inner.transition_server_session(session_id, None, now)?,
            };
            let existing = if is_old {
                inner.old.as_mut()
            } else {
                inner.current.as_mut()
            }
            .expect("session state exists");
            if !existing.window.check_and_add(packet_id) {
                return Err(XrayError::Auth(
                    "replayed Shadowsocks 2022 UDP packet".into(),
                ));
            }
            existing.last_seen = now;
            drop(inner);
            let payload =
                Bytes::copy_from_slice(&plain[16 + parsed.payload.start..16 + parsed.payload.end]);
            Ok((parsed.destination, payload))
        }
        _ => {
            if wire.len() < 16 + TAG {
                return Err(too_short());
            }
            let raw: Block = keys
                .user
                .header
                .decrypt(wire[..16].try_into().map_err(|_| too_short())?)?;
            let session_id = u64::from_be_bytes(raw[..8].try_into().map_err(|_| too_short())?);
            let packet_id = u64::from_be_bytes(raw[8..].try_into().map_err(|_| too_short())?);
            let (derived, plain) = {
                let inner = state.lock().unwrap_or_else(|e| e.into_inner());
                let found = inner.find_server_session(session_id, now)?;
                match found {
                    Some(is_old) => {
                        let existing = if is_old {
                            inner.old.as_ref()
                        } else {
                            inner.current.as_ref()
                        }
                        .expect("found session state");
                        if !existing.window.check(packet_id) {
                            return Err(XrayError::Auth(
                                "replayed Shadowsocks 2022 UDP packet".into(),
                            ));
                        }
                        let cipher = existing.cipher.as_ref().ok_or_else(invalid)?;
                        let plain = decrypt_body(cipher, &raw[4..16], &wire[16..])?;
                        (None, plain)
                    }
                    None => {
                        let session_bytes = session_id.to_be_bytes();
                        let cipher = keys.user.session(&session_bytes);
                        let plain = decrypt_body(&cipher, &raw[4..16], &wire[16..])?;
                        (Some(cipher), plain)
                    }
                }
            };
            let parsed = parse_plain(&plain).await?;
            if parsed.kind != SERVER {
                return Err(XrayError::Auth(
                    "bad Shadowsocks 2022 UDP header type".into(),
                ));
            }
            let mut inner = state.lock().unwrap_or_else(|e| e.into_inner());
            if parsed.client_session_id != inner.client_id {
                return Err(XrayError::Auth(
                    "Shadowsocks 2022 client session ID mismatch".into(),
                ));
            }
            let is_old = match inner.find_server_session(session_id, now)? {
                Some(flag) => flag,
                None => inner.transition_server_session(session_id, derived, now)?,
            };
            let existing = if is_old {
                inner.old.as_mut()
            } else {
                inner.current.as_mut()
            }
            .expect("session state exists");
            if !existing.window.check_and_add(packet_id) {
                return Err(XrayError::Auth(
                    "replayed Shadowsocks 2022 UDP packet".into(),
                ));
            }
            existing.last_seen = now;
            drop(inner);
            let payload = Bytes::copy_from_slice(&plain[parsed.payload]);
            Ok((parsed.destination, payload))
        }
    }
}

pub(super) struct Client {
    socket: UdpSocket,
    keys: Arc<Keys>,
    state: Mutex<ClientInner>,
    rx_buf: Vec<u8>,
    tx_buf: Vec<u8>,
}

impl Client {
    pub(super) fn new(socket: UdpSocket, keys: Arc<Keys>) -> Self {
        let inner = ClientInner::new(&keys);
        Self {
            socket,
            keys,
            state: Mutex::new(inner),
            rx_buf: vec![0; 65535],
            tx_buf: Vec::new(),
        }
    }
}

#[async_trait]
impl PacketConn for Client {
    async fn read_packet(&mut self) -> Result<UdpPacket> {
        loop {
            let n = self.socket.recv(&mut self.rx_buf).await?;
            match decode_client(&self.keys, &self.state, &self.rx_buf[..n]).await {
                Ok((destination, payload)) => {
                    return Ok(UdpPacket {
                        payload,
                        source: destination.socket_addr(),
                        destination,
                    });
                }
                Err(_) => continue,
            }
        }
    }

    async fn write_packet(&mut self, packet: UdpPacket) -> Result<()> {
        {
            let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
            encode_client(
                &mut inner,
                &self.keys,
                &packet.destination,
                &packet.payload,
                &mut self.tx_buf,
            )?;
        }
        self.socket.send(&self.tx_buf).await?;
        Ok(())
    }
}

struct ServerState {
    id: u64,
    next_packet_id: u64,
    cipher: Option<Cipher>,
}

struct ServerInner {
    window: SlidingWindow,
    user: Option<Arc<User>>,
    psk: Option<Arc<Key>>,
    server: Option<ServerState>,
    responder: Option<(Arc<UdpSocket>, SocketAddr)>,
    relay_dest: Option<Destination>,
    last_active: u64,
}

struct ServerSession {
    id: u64,
    relay: bool,
    inner: Mutex<ServerInner>,
    tx: mpsc::Sender<UdpPacket>,
    cancel: CancellationToken,
}

impl ServerSession {
    fn set_responder(&self, socket: Arc<UdpSocket>, source: SocketAddr) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.responder = Some((socket, source));
        inner.last_active = now();
    }

    fn try_send(&self, packet: UdpPacket) -> std::result::Result<(), TrySendError<UdpPacket>> {
        self.tx.try_send(packet)
    }

    async fn reply(&self, packet: &UdpPacket) -> Result<()> {
        let client_id = self.id;
        let (encoded, socket, source) = {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            inner.last_active = now();
            let (socket, source) = inner.responder.clone().ok_or(XrayError::Closed)?;
            let encoded = if self.relay {
                None
            } else {
                Some(encode_reply(
                    &mut inner,
                    client_id,
                    &packet.destination,
                    &packet.payload,
                )?)
            };
            (encoded, socket, source)
        };
        let bytes: &[u8] = match &encoded {
            Some(bytes) => bytes,
            None => &packet.payload,
        };
        socket.send_to(bytes, source).await?;
        Ok(())
    }
}

fn encode_reply(
    inner: &mut ServerInner,
    client_id: u64,
    destination: &Destination,
    payload: &[u8],
) -> Result<Vec<u8>> {
    let key = inner.psk.clone().ok_or(XrayError::Closed)?;
    if inner.server.is_none() {
        let mut id = rand::random::<u64>();
        while id == 0 {
            id = rand::random::<u64>();
        }
        let cipher = match key.method {
            Method::ChaCha => None,
            _ => Some(key.session(&id.to_be_bytes())),
        };
        inner.server = Some(ServerState {
            id,
            next_packet_id: 0,
            cipher,
        });
    }
    let state = inner
        .server
        .as_mut()
        .expect("server state was just ensured");
    let packet_id = state.next_packet_id;
    state.next_packet_id = state.next_packet_id.wrapping_add(1);
    let server_id = state.id;
    let mut out = Vec::new();
    match key.method {
        Method::ChaCha => {
            let cipher = key.udp_chacha()?;
            let mut nonce = [0u8; 24];
            OsRng.fill_bytes(&mut nonce);
            out.extend_from_slice(&nonce);
            let start = out.len();
            out.extend_from_slice(&server_id.to_be_bytes());
            out.extend_from_slice(&packet_id.to_be_bytes());
            out.push(SERVER);
            out.extend_from_slice(&now().to_be_bytes());
            out.extend_from_slice(&client_id.to_be_bytes());
            out.extend_from_slice(&0u16.to_be_bytes());
            destination.encode(AddressFamily::SocksStyle, &mut out)?;
            out.extend_from_slice(payload);
            seal(cipher.as_ref(), &nonce, &mut out, start)?;
        }
        _ => {
            let mut raw = [0u8; 16];
            raw[..8].copy_from_slice(&server_id.to_be_bytes());
            raw[8..].copy_from_slice(&packet_id.to_be_bytes());
            out.extend_from_slice(&key.header.encrypt(raw)?);
            let start = out.len();
            out.push(SERVER);
            out.extend_from_slice(&now().to_be_bytes());
            out.extend_from_slice(&client_id.to_be_bytes());
            out.extend_from_slice(&0u16.to_be_bytes());
            destination.encode(AddressFamily::SocksStyle, &mut out)?;
            out.extend_from_slice(payload);
            let cipher = state.cipher.as_ref().ok_or_else(invalid)?;
            seal(&**cipher, &raw[4..16], &mut out, start)?;
        }
    }
    Ok(out)
}

struct Incoming {
    session: Arc<ServerSession>,
    rx: Option<mpsc::Receiver<UdpPacket>>,
    user: Arc<User>,
    destination: Destination,
    payload: Bytes,
}

struct Manager {
    server: Arc<Server>,
    sessions: Mutex<HashMap<u64, Arc<ServerSession>>>,
}

impl Manager {
    fn new(server: Arc<Server>) -> Self {
        Self {
            server,
            sessions: Mutex::new(HashMap::new()),
        }
    }

    fn get_session(&self, session_id: u64) -> Option<Arc<ServerSession>> {
        self.sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&session_id)
            .cloned()
    }

    fn commit_normal(
        &self,
        session_id: u64,
        packet_id: u64,
        user: Arc<User>,
        key: Arc<Key>,
    ) -> Result<(Arc<ServerSession>, Option<mpsc::Receiver<UdpPacket>>)> {
        let now = now();
        let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(session) = sessions.get(&session_id) {
            let mut inner = session.inner.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(existing) = &inner.user {
                if !Arc::ptr_eq(existing, &user) {
                    return Err(XrayError::Auth(
                        "Shadowsocks 2022 UDP session user mismatch".into(),
                    ));
                }
            } else {
                inner.user = Some(user);
                inner.psk = Some(key);
            }
            if !inner.window.check_and_add(packet_id) {
                return Err(XrayError::Auth(
                    "replayed Shadowsocks 2022 UDP packet".into(),
                ));
            }
            inner.last_active = now;
            return Ok((session.clone(), None));
        }
        let (tx, rx) = mpsc::channel(QUEUE);
        let mut window = SlidingWindow::default();
        window.check_and_add(packet_id);
        let session = Arc::new(ServerSession {
            id: session_id,
            relay: false,
            inner: Mutex::new(ServerInner {
                window,
                user: Some(user),
                psk: Some(key),
                server: None,
                responder: None,
                relay_dest: None,
                last_active: now,
            }),
            tx,
            cancel: CancellationToken::new(),
        });
        sessions.insert(session_id, session.clone());
        Ok((session, Some(rx)))
    }

    fn commit_relay(
        &self,
        session_id: u64,
        user: Arc<User>,
        destination: Destination,
    ) -> (
        Arc<ServerSession>,
        Option<mpsc::Receiver<UdpPacket>>,
        Destination,
        Arc<User>,
    ) {
        let now = now();
        let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(session) = sessions.get(&session_id) {
            let mut inner = session.inner.lock().unwrap_or_else(|e| e.into_inner());
            if inner.user.is_none() {
                inner.user = Some(user);
            }
            if inner.relay_dest.is_none() {
                inner.relay_dest = Some(destination);
            }
            inner.last_active = now;
            let route = inner
                .relay_dest
                .clone()
                .expect("relay destination was just ensured");
            let effective_user = inner.user.clone().expect("relay user was just ensured");
            return (session.clone(), None, route, effective_user);
        }
        let (tx, rx) = mpsc::channel(QUEUE);
        let session = Arc::new(ServerSession {
            id: session_id,
            relay: true,
            inner: Mutex::new(ServerInner {
                window: SlidingWindow::default(),
                user: Some(user.clone()),
                psk: None,
                server: None,
                responder: None,
                relay_dest: Some(destination.clone()),
                last_active: now,
            }),
            tx,
            cancel: CancellationToken::new(),
        });
        sessions.insert(session_id, session.clone());
        (session, Some(rx), destination, user)
    }

    async fn decode_normal(&self, wire: &[u8]) -> Result<Incoming> {
        if wire.len() < MIN_PACKET_SIZE {
            return Err(too_short());
        }
        match self.server.master.method {
            Method::ChaCha => {
                if wire.len() < 24 + TAG {
                    return Err(too_short());
                }
                let single = self.server.single.clone().ok_or_else(|| {
                    XrayError::Config("Shadowsocks 2022 ChaCha UDP requires a single user".into())
                })?;
                let key = single.key.clone();
                let cipher = key.udp_chacha()?;
                let mut plain = wire[24..].to_vec();
                let len = {
                    let body = open(cipher.as_ref(), &wire[..24], &mut plain)?;
                    body.len()
                };
                plain.truncate(len);
                if plain.len() < 16 + 1 + 8 + 2 {
                    return Err(too_short());
                }
                let session_id =
                    u64::from_be_bytes(plain[..8].try_into().map_err(|_| too_short())?);
                let packet_id =
                    u64::from_be_bytes(plain[8..16].try_into().map_err(|_| too_short())?);
                let parsed = parse_plain(&plain[16..]).await?;
                if parsed.kind != CLIENT {
                    return Err(XrayError::Auth(
                        "bad Shadowsocks 2022 UDP header type".into(),
                    ));
                }
                let (session, rx) =
                    self.commit_normal(session_id, packet_id, single.clone(), key)?;
                let payload = Bytes::copy_from_slice(
                    &plain[16 + parsed.payload.start..16 + parsed.payload.end],
                );
                Ok(Incoming {
                    session,
                    rx,
                    user: single,
                    destination: parsed.destination,
                    payload,
                })
            }
            _ => {
                let single = self.server.single.as_ref().cloned();
                let multi = single.is_none();
                let body_start = if multi { 32 } else { 16 };
                if wire.len() < body_start + TAG {
                    return Err(too_short());
                }
                let raw: Block = self
                    .server
                    .master
                    .header
                    .decrypt(wire[..16].try_into().map_err(|_| too_short())?)?;
                let session_id = u64::from_be_bytes(raw[..8].try_into().map_err(|_| too_short())?);
                let packet_id = u64::from_be_bytes(raw[8..].try_into().map_err(|_| too_short())?);
                let existing = self.get_session(session_id).and_then(|session| {
                    let inner = session.inner.lock().unwrap_or_else(|e| e.into_inner());
                    if !inner.window.check(packet_id) {
                        return Some(Err(XrayError::Auth(
                            "replayed Shadowsocks 2022 UDP packet".into(),
                        )));
                    }
                    match (&inner.user, &inner.psk) {
                        (Some(user), Some(key)) => Some(Ok((user.clone(), key.clone()))),
                        _ => None,
                    }
                });
                let (user, key) = match existing {
                    Some(Ok(pair)) => pair,
                    Some(Err(error)) => return Err(error),
                    None => match &single {
                        Some(user) => (user.clone(), user.key.clone()),
                        None => {
                            if wire.len() < 32 {
                                return Err(too_short());
                            }
                            let eih: Block = wire[16..32].try_into().map_err(|_| too_short())?;
                            let hash = decrypt_eih(&self.server.master, &raw, &eih)?;
                            let user = self.server.lookup(hash)?;
                            let key = user.key.clone();
                            (user, key)
                        }
                    },
                };
                let cipher = key.session(&raw[..8]);
                let plain = decrypt_body(&cipher, &raw[4..16], &wire[body_start..])?;
                let parsed = parse_plain(&plain).await?;
                if parsed.kind != CLIENT {
                    return Err(XrayError::Auth(
                        "bad Shadowsocks 2022 UDP header type".into(),
                    ));
                }
                let (session, rx) = self.commit_normal(session_id, packet_id, user.clone(), key)?;
                let payload = Bytes::copy_from_slice(&plain[parsed.payload]);
                Ok(Incoming {
                    session,
                    rx,
                    user,
                    destination: parsed.destination,
                    payload,
                })
            }
        }
    }

    async fn decode_relay(&self, wire: &[u8]) -> Result<Incoming> {
        if wire.len() < 2 * 16 {
            return Err(too_short());
        }
        let raw: Block = self
            .server
            .master
            .header
            .decrypt(wire[..16].try_into().map_err(|_| too_short())?)?;
        let eih: Block = wire[16..32].try_into().map_err(|_| too_short())?;
        let hash = decrypt_eih(&self.server.master, &raw, &eih)?;
        let user = self.server.lookup(hash)?;
        let target = user
            .relay
            .clone()
            .ok_or_else(|| XrayError::Auth("Shadowsocks 2022 destination is not relay".into()))?;
        let session_id = u64::from_be_bytes(raw[..8].try_into().map_err(|_| too_short())?);
        let mut destination = target;
        destination.Network = Network::UDP;
        let (session, rx, route, effective_user) =
            self.commit_relay(session_id, user.clone(), destination);
        let new_header = user.key.header.encrypt(raw)?;
        let mut payload = Vec::with_capacity(wire.len() - 16);
        payload.extend_from_slice(&new_header);
        payload.extend_from_slice(&wire[32..]);
        Ok(Incoming {
            session,
            rx,
            user: effective_user,
            destination: route,
            payload: Bytes::from(payload),
        })
    }

    fn remove_if(&self, session: &Arc<ServerSession>) {
        let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        if sessions
            .get(&session.id)
            .is_some_and(|current| Arc::ptr_eq(current, session))
        {
            sessions.remove(&session.id);
            session.cancel.cancel();
        }
    }

    fn cleanup(&self, now: u64) {
        let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        let timeout = SESSION_TIMEOUT.as_secs();
        sessions.retain(|_, session| {
            let inner = session.inner.lock().unwrap_or_else(|e| e.into_inner());
            let expired = now.saturating_sub(inner.last_active) > timeout;
            drop(inner);
            if expired {
                session.cancel.cancel();
            }
            !expired
        });
    }

    fn close_all(&self) {
        let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        for (_, session) in sessions.drain() {
            session.cancel.cancel();
        }
    }
}

struct ServerConn {
    rx: mpsc::Receiver<UdpPacket>,
    session: Arc<ServerSession>,
    cancel: CancellationToken,
}

#[async_trait]
impl PacketConn for ServerConn {
    async fn read_packet(&mut self) -> Result<UdpPacket> {
        tokio::select! {
            biased;
            _ = self.cancel.cancelled() => Err(XrayError::Closed),
            packet = self.rx.recv() => packet.ok_or(XrayError::Closed),
        }
    }

    async fn write_packet(&mut self, packet: UdpPacket) -> Result<()> {
        self.session.reply(&packet).await
    }

    async fn close(&mut self) -> Result<()> {
        self.cancel.cancel();
        Ok(())
    }
}

async fn listen(
    socket: Arc<UdpSocket>,
    manager: Arc<Manager>,
    tag: String,
    dispatcher: Arc<dyn Dispatcher>,
    cancel: CancellationToken,
) {
    let mut tasks: JoinSet<(Arc<ServerSession>, Result<()>)> = JoinSet::new();
    let mut wire = vec![0u8; 65535];
    let mut cleanup = tokio::time::interval(CLEANUP_INTERVAL);
    cleanup.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    cleanup.tick().await;
    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            Some(result) = tasks.join_next(), if !tasks.is_empty() => {
                match result {
                    Ok((session, result)) => {
                        manager.remove_if(&session);
                        if let Err(error) = result {
                            super::inbound::log_general(
                                Severity::Info,
                                &format!("connection ends: {error}"),
                            );
                        }
                    }
                    Err(error) if error.is_cancelled() => {}
                    Err(error) => super::inbound::log_general(
                        Severity::Error,
                        &format!("connection ends: {error}"),
                    ),
                }
            }
            _ = cleanup.tick() => manager.cleanup(now()),
            received = socket.recv_from(&mut wire) => {
                let (size, source) = match received {
                    Ok(result) => result,
                    Err(error) => {
                        super::inbound::log_general(
                            Severity::Warning,
                            &format!("failed to read UDP msg: {error}"),
                        );
                        break;
                    }
                };
                let incoming = if manager.server.relay {
                    manager.decode_relay(&wire[..size]).await
                } else {
                    manager.decode_normal(&wire[..size]).await
                };
                let incoming = match incoming {
                    Ok(incoming) => incoming,
                    Err(error) => {
                        let reason = format!("{error}");
                        super::inbound::log_general(
                            Severity::Info,
                            &format!("dropping invalid UDP packet from: {source}: {reason}"),
                        );
                        super::inbound::reject(source, &reason, "");
                        continue;
                    }
                };
                if incoming.user.removed.is_cancelled() {
                    manager.remove_if(&incoming.session);
                    continue;
                }
                let Incoming { session, rx, user, destination, payload } = incoming;
                session.set_responder(socket.clone(), source);
                let packet = UdpPacket {
                    payload,
                    source: Some(source),
                    destination: destination.clone(),
                };
                if session.try_send(packet).is_err() {
                    if rx.is_some() {
                        session.cancel.cancel();
                        manager.remove_if(&session);
                    }
                    continue;
                }
                if let Some(rx) = rx {
                    super::inbound::log_general(
                        Severity::Info,
                        &format!("tunneling request to {destination}"),
                    );
                    let dispatcher = dispatcher.clone();
                    let tag = tag.clone();
                    let session = session.clone();
                    let session_cancel = session.cancel.clone();
                    let local = socket.local_addr().ok();
                    tasks.spawn(async move {
                        let mut ctx = SessionContext::new(tag, source, destination).with_user(&user.info);
                        ctx.local = local;
                        let conn = ServerConn {
                            rx,
                            session: session.clone(),
                            cancel: session_cancel.clone(),
                        };
                        let result = tokio::select! {
                            biased;
                            _ = session_cancel.cancelled() => Ok(()),
                            _ = user.removed.cancelled() => Ok(()),
                            result = dispatcher.dispatch_udp(ctx, Box::new(conn)) => result,
                        };
                        (session, result)
                    });
                }
            }
        }
    }
    tasks.shutdown().await;
}

pub(super) async fn serve(
    sockets: Vec<Arc<UdpSocket>>,
    server: Arc<Server>,
    tag: String,
    dispatcher: Arc<dyn Dispatcher>,
    cancel: CancellationToken,
) {
    if sockets.is_empty() {
        return;
    }
    let manager = Arc::new(Manager::new(server));
    let mut listeners = JoinSet::new();
    for socket in sockets {
        listeners.spawn(listen(
            socket,
            manager.clone(),
            tag.clone(),
            dispatcher.clone(),
            cancel.clone(),
        ));
    }
    while let Some(result) = listeners.join_next().await {
        if let Err(error) = result {
            super::inbound::log_general(Severity::Error, &format!("connection ends: {error}"));
        }
    }
    manager.close_all();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DnsLookup, ReverseRegistry};
    use async_trait::async_trait;
    use base64::{Engine, engine::general_purpose::STANDARD};
    use xray_common::BoxedStream;
    use xray_config::{ShadowsocksAccount, ShadowsocksServerConfig, ShadowsocksUserConfig};

    fn server(method: &str, password: &str) -> Arc<Server> {
        let settings = ShadowsocksServerConfig {
            account: ShadowsocksAccount {
                Cipher: method.into(),
                Password: password.into(),
                ..Default::default()
            },
            ..Default::default()
        };
        Arc::new(Server::new(settings).unwrap())
    }

    fn multi_server(
        method: &str,
        password: &str,
        users: Vec<ShadowsocksUserConfig>,
    ) -> Arc<Server> {
        let settings = ShadowsocksServerConfig {
            account: ShadowsocksAccount {
                Cipher: method.into(),
                Password: password.into(),
                ..Default::default()
            },
            Users: Some(users),
            ..Default::default()
        };
        Arc::new(Server::new(settings).unwrap())
    }

    #[test]
    fn sliding_window_parity() {
        let mut window = SlidingWindow::default();
        assert!(window.check_and_add(0));
        assert!(!window.check(0));
        assert!(window.check_and_add(100));
        assert!(!window.check_and_add(100));
        assert!(window.check(50));
        assert!(window.check_and_add(50));
        assert!(!window.check_and_add(50));
        assert!(window.check_and_add(9000));
        assert!(!window.check(50));
        assert!(window.check(9001));
    }

    #[tokio::test]
    async fn udp_codec_roundtrip() {
        for (method_name, size) in [
            ("2022-blake3-aes-128-gcm", 16),
            ("2022-blake3-aes-256-gcm", 32),
            ("2022-blake3-chacha20-poly1305", 32),
        ] {
            let raw = vec![0x5a; size];
            let password = STANDARD.encode(&raw);
            let keys =
                Arc::new(Keys::parse(Method::parse(method_name).unwrap(), &password).unwrap());
            let manager = Manager::new(server(method_name, &password));
            let state = Mutex::new(ClientInner::new(&keys));
            let dest = "udp:127.0.0.1:5353".parse().unwrap();
            let dest2 = "udp:127.0.0.2:53".parse().unwrap();
            let payload = b"shadowsocks 2022 udp payload";
            let payload2 = b"second destination payload";

            let mut wire = Vec::new();
            encode_client(&mut state.lock().unwrap(), &keys, &dest, payload, &mut wire).unwrap();
            let first_wire = wire.clone();
            let first = manager.decode_normal(&wire).await.unwrap();
            assert!(first.rx.is_some());
            assert_eq!(first.destination, dest);
            assert_eq!(&first.payload[..], payload);

            encode_client(
                &mut state.lock().unwrap(),
                &keys,
                &dest2,
                payload2,
                &mut wire,
            )
            .unwrap();
            let second = manager.decode_normal(&wire).await.unwrap();
            assert!(second.rx.is_none());
            assert_eq!(second.destination, dest2);
            assert_eq!(&second.payload[..], payload2);
            assert!(Arc::ptr_eq(&first.session, &second.session));

            let reply = {
                let mut inner = first.session.inner.lock().unwrap();
                encode_reply(&mut inner, first.session.id, &dest, b"reply payload").unwrap()
            };
            let (reply_dest, reply_payload) = decode_client(&keys, &state, &reply).await.unwrap();
            assert_eq!(reply_dest, dest);
            assert_eq!(&reply_payload[..], b"reply payload");

            let reply2 = {
                let mut inner = second.session.inner.lock().unwrap();
                encode_reply(&mut inner, second.session.id, &dest2, b"reply two").unwrap()
            };
            let (reply_dest2, reply_payload2) =
                decode_client(&keys, &state, &reply2).await.unwrap();
            assert_eq!(reply_dest2, dest2);
            assert_eq!(&reply_payload2[..], b"reply two");

            // Replaying the first UDP packet must be rejected.
            assert!(manager.decode_normal(&first_wire).await.is_err());
        }
    }

    struct NoReverse;

    #[async_trait]
    impl ReverseRegistry for NoReverse {
        async fn register_portal_session(
            &self,
            _tag: &str,
            _sender: tokio::sync::mpsc::Sender<(Destination, BoxedStream)>,
        ) -> Result<()> {
            Err(XrayError::Unsupported("reverse".into()))
        }

        async fn dial_portal(&self, _tag: &str, _dest: Destination) -> Result<BoxedStream> {
            Err(XrayError::Unsupported("reverse".into()))
        }
    }

    struct EchoDispatcher;

    #[async_trait]
    impl Dispatcher for EchoDispatcher {
        async fn dispatch_tcp(&self, _ctx: SessionContext, _stream: BoxedStream) -> Result<()> {
            Err(XrayError::Unsupported("tcp".into()))
        }

        async fn dispatch_udp(
            &self,
            _ctx: SessionContext,
            mut conn: Box<dyn PacketConn>,
        ) -> Result<()> {
            loop {
                match conn.read_packet().await {
                    Ok(packet) => {
                        let reply = UdpPacket {
                            payload: packet.payload.clone(),
                            source: packet.source,
                            destination: packet.destination,
                        };
                        conn.write_packet(reply).await?;
                    }
                    Err(XrayError::Closed) => return Ok(()),
                    Err(error) => return Err(error),
                }
            }
        }

        async fn dial_outbound_tcp(&self, _tag: &str, _dest: &Destination) -> Result<BoxedStream> {
            Err(XrayError::Unsupported("tcp".into()))
        }

        async fn dial_outbound_udp(
            &self,
            _tag: &str,
            _dest: &Destination,
        ) -> Result<Box<dyn PacketConn>> {
            Err(XrayError::Unsupported("udp".into()))
        }

        fn dns(&self) -> Option<Arc<dyn DnsLookup>> {
            None
        }

        fn reverse(&self) -> Arc<dyn ReverseRegistry> {
            Arc::new(NoReverse)
        }
    }

    #[tokio::test]
    async fn udp_listener_roundtrip_and_release() -> Result<()> {
        let password = STANDARD.encode([9u8; 16]);
        let keys = Arc::new(Keys::parse(
            Method::parse("2022-blake3-aes-128-gcm").unwrap(),
            &password,
        )?);
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await?);
        let server_addr = socket.local_addr()?;
        let cancel = CancellationToken::new();
        let task = tokio::spawn(serve(
            vec![socket],
            server("2022-blake3-aes-128-gcm", &password),
            "ss-udp".into(),
            Arc::new(EchoDispatcher),
            cancel.clone(),
        ));
        let client_socket = UdpSocket::bind("127.0.0.1:0").await?;
        client_socket.connect(server_addr).await?;
        let mut client = Client::new(client_socket, keys);
        let destination: Destination = "udp:127.0.0.1:9999".parse()?;
        let payload = Bytes::from_static(b"roundtrip payload");
        client
            .write_packet(UdpPacket {
                payload: payload.clone(),
                source: None,
                destination: destination.clone(),
            })
            .await?;
        let reply = tokio::time::timeout(Duration::from_secs(5), client.read_packet())
            .await
            .map_err(|_| XrayError::Timeout)??;
        assert_eq!(reply.payload, payload);
        assert_eq!(reply.destination, destination);
        cancel.cancel();
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .map_err(|_| XrayError::Timeout)?
            .map_err(|_| XrayError::Closed)?;
        let _bound = UdpSocket::bind(server_addr).await?;
        Ok(())
    }

    #[tokio::test]
    async fn multi_user_udp_roundtrip() {
        let master = STANDARD.encode([1u8; 16]);
        let user_key = STANDARD.encode([2u8; 16]);
        let server = multi_server(
            "2022-blake3-aes-128-gcm",
            &master,
            vec![ShadowsocksUserConfig {
                account: ShadowsocksAccount {
                    Email: "user@example.com".into(),
                    Password: user_key.clone(),
                    ..Default::default()
                },
                ..Default::default()
            }],
        );
        let password = format!("{master}:{user_key}");
        let keys = Arc::new(
            Keys::parse(Method::parse("2022-blake3-aes-128-gcm").unwrap(), &password).unwrap(),
        );
        let manager = Manager::new(server);
        let state = Mutex::new(ClientInner::new(&keys));
        let dest = "udp:127.0.0.1:5353".parse().unwrap();
        let payload = b"multi user payload";
        let mut wire = Vec::new();
        encode_client(&mut state.lock().unwrap(), &keys, &dest, payload, &mut wire).unwrap();
        let incoming = manager.decode_normal(&wire).await.unwrap();
        assert_eq!(incoming.user.info.Email, "user@example.com");
        assert_eq!(&incoming.payload[..], payload);
        let reply = {
            let mut inner = incoming.session.inner.lock().unwrap();
            encode_reply(&mut inner, incoming.session.id, &dest, b"multi reply").unwrap()
        };
        let (reply_dest, reply_payload) = decode_client(&keys, &state, &reply).await.unwrap();
        assert_eq!(reply_dest, dest);
        assert_eq!(&reply_payload[..], b"multi reply");
    }

    #[tokio::test]
    async fn relay_udp_strips_eih_and_preserves_session() {
        let relay_key = STANDARD.encode([3u8; 16]);
        let dest_key = STANDARD.encode([4u8; 16]);
        let settings = multi_server_settings(
            "2022-blake3-aes-128-gcm",
            &relay_key,
            vec![ShadowsocksUserConfig {
                account: ShadowsocksAccount {
                    Email: "dest@example.com".into(),
                    Password: dest_key.clone(),
                    ..Default::default()
                },
                Address: "127.0.0.1".into(),
                Port: 8388,
            }],
        );
        let relay = Arc::new(Server::new(settings).unwrap());
        assert!(relay.relay);
        let manager = Manager::new(relay);
        let password = format!("{relay_key}:{dest_key}");
        let keys = Arc::new(
            Keys::parse(Method::parse("2022-blake3-aes-128-gcm").unwrap(), &password).unwrap(),
        );
        let state = Mutex::new(ClientInner::new(&keys));
        let dest = "udp:127.0.0.1:8388".parse().unwrap();
        let mut packet1 = Vec::new();
        encode_client(
            &mut state.lock().unwrap(),
            &keys,
            &dest,
            b"relay packet 1",
            &mut packet1,
        )
        .unwrap();
        let mut packet2 = Vec::new();
        encode_client(
            &mut state.lock().unwrap(),
            &keys,
            &dest,
            b"relay packet 2",
            &mut packet2,
        )
        .unwrap();

        let first = manager.decode_relay(&packet1).await.unwrap();
        assert!(first.rx.is_some());
        assert_eq!(first.destination, "udp:127.0.0.1:8388".parse().unwrap());
        let second = manager.decode_relay(&packet2).await.unwrap();
        assert!(second.rx.is_none());
        assert!(Arc::ptr_eq(&first.session, &second.session));

        let downstream = Manager::new(server("2022-blake3-aes-128-gcm", &dest_key));
        let decoded1 = downstream.decode_normal(&first.payload).await.unwrap();
        assert_eq!(&decoded1.payload[..], b"relay packet 1");
        let decoded2 = downstream.decode_normal(&second.payload).await.unwrap();
        assert_eq!(&decoded2.payload[..], b"relay packet 2");
    }

    fn multi_server_settings(
        method: &str,
        password: &str,
        users: Vec<ShadowsocksUserConfig>,
    ) -> ShadowsocksServerConfig {
        ShadowsocksServerConfig {
            account: ShadowsocksAccount {
                Cipher: method.into(),
                Password: password.into(),
                ..Default::default()
            },
            Users: Some(users),
            NetworkList: vec!["tcp".into(), "udp".into()],
            ..Default::default()
        }
    }
}
