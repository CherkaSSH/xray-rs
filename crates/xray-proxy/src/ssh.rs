//! RFC 4251–4254 SSH-2.0 proxy tunnel (`direct-tcpip` inbound & outbound).
//!
//! Wire-faithful SSH-2.0 transport + userauth + connection layer:
//! - Key Exchange: `curve25519-sha256` (RFC 8731)
//! - Host Key: `ssh-ed25519` (RFC 8709, signed & verified via `ring`)
//! - Cipher: `aes256-ctr` (RFC 4344)
//! - MAC: `hmac-sha2-256` (RFC 6668)
//! - Auth: `password` and `publickey` (`ssh-ed25519`)
//! - Multiplexed `direct-tcpip` channels with `CHANNEL_OPEN`, `CHANNEL_DATA`,
//!   `CHANNEL_WINDOW_ADJUST`, `CHANNEL_EOF`, and `CHANNEL_CLOSE`.

use crate::{
    Dispatcher, InboundHandler, OutboundHandler, ProxyBuildContext, SessionContext,
    quic_common::resolve_socket_addr,
    serve,
};
use aes::{
    Aes256,
    cipher::{BlockEncrypt, KeyInit as AesKeyInit, generic_array::GenericArray},
};
use hmac::{Hmac, Mac};
use rand::RngCore;
use ring::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    },
    task::{Context, Poll},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::{TcpListener, TcpStream},
    sync::{Mutex, mpsc, oneshot},
};
use tokio_util::sync::CancellationToken;
use x25519_dalek::{EphemeralSecret, PublicKey};
use xray_common::{Address, AsyncStream, BoxedStream, Destination, Network, Result, XrayError};
use xray_config::{InboundDetourConfig, OutboundDetourConfig, SshClientConfig, SshServerConfig};

type HmacSha256 = Hmac<Sha256>;

const SSH_MSG_DISCONNECT: u8 = 1;
const SSH_MSG_SERVICE_REQUEST: u8 = 5;
const SSH_MSG_SERVICE_ACCEPT: u8 = 6;
const SSH_MSG_KEXINIT: u8 = 20;
const SSH_MSG_NEWKEYS: u8 = 21;
const SSH_MSG_KEX_ECDH_INIT: u8 = 30;
const SSH_MSG_KEX_ECDH_REPLY: u8 = 31;
const SSH_MSG_USERAUTH_REQUEST: u8 = 50;
const SSH_MSG_USERAUTH_FAILURE: u8 = 51;
const SSH_MSG_USERAUTH_SUCCESS: u8 = 52;
const SSH_MSG_CHANNEL_OPEN: u8 = 90;
const SSH_MSG_CHANNEL_OPEN_CONFIRMATION: u8 = 91;
const SSH_MSG_CHANNEL_OPEN_FAILURE: u8 = 92;
const SSH_MSG_CHANNEL_WINDOW_ADJUST: u8 = 93;
const SSH_MSG_CHANNEL_DATA: u8 = 94;
const SSH_MSG_CHANNEL_EOF: u8 = 96;
const SSH_MSG_CHANNEL_CLOSE: u8 = 97;

const INITIAL_WINDOW: u32 = 2 * 1024 * 1024;
const MAX_PACKET: u32 = 32768;

fn put_u32(buf: &mut Vec<u8>, v: u32) {
    buf.extend_from_slice(&v.to_be_bytes());
}

fn put_str(buf: &mut Vec<u8>, s: &[u8]) {
    put_u32(buf, s.len() as u32);
    buf.extend_from_slice(s);
}

fn put_mpint(buf: &mut Vec<u8>, raw: &[u8]) {
    let mut start = 0;
    while start < raw.len() && raw[start] == 0 {
        start += 1;
    }
    let slice = &raw[start..];
    if slice.is_empty() {
        put_u32(buf, 0);
        return;
    }
    if slice[0] & 0x80 != 0 {
        put_u32(buf, (slice.len() + 1) as u32);
        buf.push(0);
        buf.extend_from_slice(slice);
    } else {
        put_u32(buf, slice.len() as u32);
        buf.extend_from_slice(slice);
    }
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn u8(&mut self) -> Result<u8> {
        if self.pos >= self.buf.len() {
            return Err(XrayError::Protocol("ssh truncated u8".into()));
        }
        let v = self.buf[self.pos];
        self.pos += 1;
        Ok(v)
    }

    fn u32(&mut self) -> Result<u32> {
        if self.pos + 4 > self.buf.len() {
            return Err(XrayError::Protocol("ssh truncated u32".into()));
        }
        let v = u32::from_be_bytes(self.buf[self.pos..self.pos + 4].try_into().unwrap());
        self.pos += 4;
        Ok(v)
    }

    fn bytes(&mut self) -> Result<&'a [u8]> {
        let len = self.u32()? as usize;
        if self.pos + len > self.buf.len() {
            return Err(XrayError::Protocol("ssh truncated string".into()));
        }
        let s = &self.buf[self.pos..self.pos + len];
        self.pos += len;
        Ok(s)
    }

    fn string(&mut self) -> Result<String> {
        let b = self.bytes()?;
        String::from_utf8(b.to_vec()).map_err(|_| XrayError::Protocol("ssh non-utf8 string".into()))
    }
}

struct Aes256Ctr {
    cipher: Aes256,
    ctr: [u8; 16],
    ks: [u8; 16],
    pos: usize,
}

impl Aes256Ctr {
    fn new(key: &[u8], iv: &[u8]) -> Result<Self> {
        let cipher = Aes256::new_from_slice(&key[..32])
            .map_err(|_| XrayError::Protocol("ssh aes256 key".into()))?;
        let mut st = Self {
            cipher,
            ctr: iv[..16].try_into().unwrap_or([0u8; 16]),
            ks: [0u8; 16],
            pos: 16,
        };
        st.refill();
        Ok(st)
    }

    fn refill(&mut self) {
        self.ks = self.ctr;
        self.cipher
            .encrypt_block(GenericArray::from_mut_slice(&mut self.ks));
        for b in self.ctr.iter_mut().rev() {
            let (v, carry) = b.overflowing_add(1);
            *b = v;
            if !carry {
                break;
            }
        }
        self.pos = 0;
    }

    fn apply(&mut self, data: &mut [u8]) {
        for b in data.iter_mut() {
            if self.pos == 16 {
                self.refill();
            }
            *b ^= self.ks[self.pos];
            self.pos += 1;
        }
    }
}

struct SshCipherPair {
    ctr: Aes256Ctr,
    mac_key: [u8; 32],
}

fn derive_key(k_mpint: &[u8], h: &[u8; 32], letter: u8, session_id: &[u8; 32], len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len + 32);
    let mut hasher = Sha256::new();
    hasher.update(k_mpint);
    hasher.update(h);
    hasher.update([letter]);
    hasher.update(session_id);
    out.extend_from_slice(&hasher.finalize());
    while out.len() < len {
        let mut h2 = Sha256::new();
        h2.update(k_mpint);
        h2.update(h);
        h2.update(&out);
        out.extend_from_slice(&h2.finalize());
    }
    out.truncate(len);
    out
}

fn build_kexinit() -> Vec<u8> {
    let mut p = Vec::with_capacity(256);
    p.push(SSH_MSG_KEXINIT);
    let mut cookie = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut cookie);
    p.extend_from_slice(&cookie);
    put_str(&mut p, b"curve25519-sha256");
    put_str(&mut p, b"ssh-ed25519");
    put_str(&mut p, b"aes256-ctr");
    put_str(&mut p, b"aes256-ctr");
    put_str(&mut p, b"hmac-sha2-256");
    put_str(&mut p, b"hmac-sha2-256");
    put_str(&mut p, b"none");
    put_str(&mut p, b"none");
    put_str(&mut p, b"");
    put_str(&mut p, b"");
    p.push(0); // first_kex_packet_follows
    put_u32(&mut p, 0);
    p
}

fn encode_ed25519_pubkey_blob(pub_bytes: &[u8]) -> Vec<u8> {
    let mut blob = Vec::with_capacity(64);
    put_str(&mut blob, b"ssh-ed25519");
    put_str(&mut blob, pub_bytes);
    blob
}

fn encode_ed25519_sig_blob(sig_bytes: &[u8]) -> Vec<u8> {
    let mut blob = Vec::with_capacity(96);
    put_str(&mut blob, b"ssh-ed25519");
    put_str(&mut blob, sig_bytes);
    blob
}

#[allow(clippy::too_many_arguments)]
fn compute_exchange_hash(
    v_c: &[u8],
    v_s: &[u8],
    i_c: &[u8],
    i_s: &[u8],
    k_s: &[u8],
    q_c: &[u8],
    q_s: &[u8],
    k_mpint: &[u8],
) -> [u8; 32] {
    let mut h = Sha256::new();
    let mut tmp = Vec::with_capacity(1024);
    put_str(&mut tmp, v_c);
    put_str(&mut tmp, v_s);
    put_str(&mut tmp, i_c);
    put_str(&mut tmp, i_s);
    put_str(&mut tmp, k_s);
    put_str(&mut tmp, q_c);
    put_str(&mut tmp, q_s);
    tmp.extend_from_slice(k_mpint);
    h.update(&tmp);
    h.finalize().into()
}

struct SshPacketWriter<W> {
    w: W,
    seq: u32,
    cipher: Option<SshCipherPair>,
}

impl<W: AsyncWrite + Unpin> SshPacketWriter<W> {
    fn new(w: W) -> Self {
        Self {
            w,
            seq: 0,
            cipher: None,
        }
    }

    async fn send_packet(&mut self, payload: &[u8]) -> Result<()> {
        let block = if self.cipher.is_some() { 16 } else { 8 };
        let mut pad_len = block - ((payload.len() + 5) % block);
        if pad_len < 4 {
            pad_len += block;
        }
        let packet_len = (1 + payload.len() + pad_len) as u32;
        let mut raw = Vec::with_capacity(4 + packet_len as usize + 32);
        raw.extend_from_slice(&packet_len.to_be_bytes());
        raw.push(pad_len as u8);
        raw.extend_from_slice(payload);
        let pad_start = raw.len();
        raw.resize(pad_start + pad_len, 0);
        rand::rngs::OsRng.fill_bytes(&mut raw[pad_start..]);

        if let Some(c) = &mut self.cipher {
            let mut mac = <HmacSha256 as Mac>::new_from_slice(&c.mac_key).expect("hmac key");
            mac.update(&self.seq.to_be_bytes());
            mac.update(&raw);
            let tag = mac.finalize().into_bytes();
            c.ctr.apply(&mut raw);
            raw.extend_from_slice(&tag);
        }
        self.seq = self.seq.wrapping_add(1);
        self.w.write_all(&raw).await?;
        Ok(())
    }
}

struct SshPacketReader<R> {
    r: R,
    seq: u32,
    cipher: Option<SshCipherPair>,
}

impl<R: AsyncRead + Unpin> SshPacketReader<R> {
    fn new(r: R) -> Self {
        Self {
            r,
            seq: 0,
            cipher: None,
        }
    }

    async fn read_packet(&mut self) -> Result<Vec<u8>> {
        let mut hdr = [0u8; 4];
        self.r.read_exact(&mut hdr).await?;
        let mut hdr_plain = hdr;
        if let Some(c) = &mut self.cipher {
            c.ctr.apply(&mut hdr_plain);
        }
        let packet_len = u32::from_be_bytes(hdr_plain) as usize;
        if !(2..=262144).contains(&packet_len) {
            return Err(XrayError::Protocol("ssh invalid packet length".into()));
        }
        let mut body = vec![0u8; packet_len];
        self.r.read_exact(&mut body).await?;
        if let Some(c) = &mut self.cipher {
            c.ctr.apply(&mut body);
            let mut tag = [0u8; 32];
            self.r.read_exact(&mut tag).await?;
            let mut mac = <HmacSha256 as Mac>::new_from_slice(&c.mac_key).expect("hmac key");
            mac.update(&self.seq.to_be_bytes());
            mac.update(&hdr_plain);
            mac.update(&body);
            if mac.finalize().into_bytes().as_slice() != tag {
                return Err(XrayError::Auth("ssh hmac verification failed".into()));
            }
        }
        self.seq = self.seq.wrapping_add(1);
        let pad_len = body[0] as usize;
        if 1 + pad_len > body.len() {
            return Err(XrayError::Protocol("ssh bad padding".into()));
        }
        Ok(body[1..body.len() - pad_len].to_vec())
    }
}

async fn read_banner<R: AsyncRead + Unpin>(r: &mut R) -> Result<String> {
    let mut line = Vec::with_capacity(64);
    let mut b = [0u8; 1];
    loop {
        line.clear();
        while line.len() < 255 {
            r.read_exact(&mut b).await?;
            if b[0] == b'\n' {
                break;
            }
            if b[0] != b'\r' {
                line.push(b[0]);
            }
        }
        let s = String::from_utf8_lossy(&line).to_string();
        if s.starts_with("SSH-2.0-") {
            return Ok(s);
        }
    }
}

fn parse_ed25519_seed(text: &str) -> Option<Ed25519KeyPair> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(raw) = hex::decode(trimmed)
        && raw.len() == 32
    {
        return Ed25519KeyPair::from_seed_unchecked(&raw).ok();
    }
    let clean: String = trimmed
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect();
    if let Ok(raw) = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, clean) {
        if raw.len() == 32 {
            return Ed25519KeyPair::from_seed_unchecked(&raw).ok();
        }
        if let Ok(kp) = Ed25519KeyPair::from_pkcs8(&raw) {
            return Some(kp);
        }
    }
    None
}

fn generate_ephemeral_ed25519() -> Result<Ed25519KeyPair> {
    let mut seed = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut seed);
    Ed25519KeyPair::from_seed_unchecked(&seed)
        .map_err(|_| XrayError::Protocol("ssh ed25519 keygen failed".into()))
}

struct SshClientSession {
    tx: mpsc::Sender<Vec<u8>>,
    next_id: AtomicU32,
    pending_opens: Arc<Mutex<HashMap<u32, oneshot::Sender<Result<u32>>>>>,
    channels: Arc<Mutex<HashMap<u32, mpsc::Sender<Vec<u8>>>>>,
}

impl SshClientSession {
    async fn connect(cfg: &SshClientConfig) -> Result<Arc<Self>> {
        let addr = resolve_socket_addr(&cfg.Address, cfg.Port).await?;
        let tcp = TcpStream::connect(addr).await?;
        let _ = tcp.set_nodelay(true);
        let (mut r_half, mut w_half) = tcp.into_split();

        let v_c = if cfg.ClientVersion.is_empty() {
            "SSH-2.0-XraySSH_1.0".to_owned()
        } else {
            cfg.ClientVersion.clone()
        };
        w_half
            .write_all(format!("{v_c}\r\n").as_bytes())
            .await?;
        let v_s = read_banner(&mut r_half).await?;

        let mut reader = SshPacketReader::new(r_half);
        let mut writer = SshPacketWriter::new(w_half);

        let i_c = build_kexinit();
        writer.send_packet(&i_c).await?;
        let i_s = reader.read_packet().await?;
        if i_s.first().copied() != Some(SSH_MSG_KEXINIT) {
            return Err(XrayError::Protocol("ssh expected KEXINIT".into()));
        }

        let client_secret = EphemeralSecret::random_from_rng(rand::rngs::OsRng);
        let client_pub = PublicKey::from(&client_secret);
        let mut ecdh_init = Vec::with_capacity(40);
        ecdh_init.push(SSH_MSG_KEX_ECDH_INIT);
        put_str(&mut ecdh_init, client_pub.as_bytes());
        writer.send_packet(&ecdh_init).await?;

        let reply = reader.read_packet().await?;
        if reply.first().copied() != Some(SSH_MSG_KEX_ECDH_REPLY) {
            return Err(XrayError::Protocol("ssh expected KEX_ECDH_REPLY".into()));
        }
        let mut rr = Reader::new(&reply[1..]);
        let k_s = rr.bytes()?;
        let q_s = rr.bytes()?;
        let sig_blob = rr.bytes()?;
        if q_s.len() != 32 {
            return Err(XrayError::Protocol("ssh bad server ecdh pubkey".into()));
        }
        let mut q_s_arr = [0u8; 32];
        q_s_arr.copy_from_slice(q_s);
        let shared = client_secret.diffie_hellman(&PublicKey::from(q_s_arr));
        let mut k_mpint = Vec::with_capacity(40);
        put_mpint(&mut k_mpint, shared.as_bytes());

        let h = compute_exchange_hash(
            v_c.as_bytes(),
            v_s.as_bytes(),
            &i_c,
            &i_s,
            k_s,
            client_pub.as_bytes(),
            q_s,
            &k_mpint,
        );

        // Verify host signature
        let mut ks_r = Reader::new(k_s);
        let _alg = ks_r.string()?;
        let host_pub = ks_r.bytes()?;
        let mut sig_r = Reader::new(sig_blob);
        let _sig_alg = sig_r.string()?;
        let sig_raw = sig_r.bytes()?;
        UnparsedPublicKey::new(&ED25519, host_pub)
            .verify(&h, sig_raw)
            .map_err(|_| XrayError::Auth("ssh host signature invalid".into()))?;

        writer.send_packet(&[SSH_MSG_NEWKEYS]).await?;
        let nk = reader.read_packet().await?;
        if nk.first().copied() != Some(SSH_MSG_NEWKEYS) {
            return Err(XrayError::Protocol("ssh expected NEWKEYS".into()));
        }

        let iv_c2s = derive_key(&k_mpint, &h, b'A', &h, 16);
        let iv_s2c = derive_key(&k_mpint, &h, b'B', &h, 16);
        let key_c2s = derive_key(&k_mpint, &h, b'C', &h, 32);
        let key_s2c = derive_key(&k_mpint, &h, b'D', &h, 32);
        let mac_c2s: [u8; 32] = derive_key(&k_mpint, &h, b'E', &h, 32)
            .try_into()
            .unwrap();
        let mac_s2c: [u8; 32] = derive_key(&k_mpint, &h, b'F', &h, 32)
            .try_into()
            .unwrap();
        writer.cipher = Some(SshCipherPair {
            ctr: Aes256Ctr::new(&key_c2s, &iv_c2s)?,
            mac_key: mac_c2s,
        });
        reader.cipher = Some(SshCipherPair {
            ctr: Aes256Ctr::new(&key_s2c, &iv_s2c)?,
            mac_key: mac_s2c,
        });

        // Service request: ssh-userauth
        let mut svc = vec![SSH_MSG_SERVICE_REQUEST];
        put_str(&mut svc, b"ssh-userauth");
        writer.send_packet(&svc).await?;
        let svc_rsp = reader.read_packet().await?;
        if svc_rsp.first().copied() != Some(SSH_MSG_SERVICE_ACCEPT) {
            return Err(XrayError::Protocol("ssh service ssh-userauth rejected".into()));
        }

        // Userauth
        let user = if cfg.User.is_empty() { "root" } else { &cfg.User };
        if let Some(kp) = parse_ed25519_seed(&cfg.PrivateKey) {
            let pk_blob = encode_ed25519_pubkey_blob(kp.public_key().as_ref());
            let mut to_sign = Vec::with_capacity(256);
            put_str(&mut to_sign, &h);
            to_sign.push(SSH_MSG_USERAUTH_REQUEST);
            put_str(&mut to_sign, user.as_bytes());
            put_str(&mut to_sign, b"ssh-connection");
            put_str(&mut to_sign, b"publickey");
            to_sign.push(1);
            put_str(&mut to_sign, b"ssh-ed25519");
            put_str(&mut to_sign, &pk_blob);
            let sig = kp.sign(&to_sign);
            let sig_blob = encode_ed25519_sig_blob(sig.as_ref());

            let mut req = Vec::with_capacity(256);
            req.push(SSH_MSG_USERAUTH_REQUEST);
            put_str(&mut req, user.as_bytes());
            put_str(&mut req, b"ssh-connection");
            put_str(&mut req, b"publickey");
            req.push(1);
            put_str(&mut req, b"ssh-ed25519");
            put_str(&mut req, &pk_blob);
            put_str(&mut req, &sig_blob);
            writer.send_packet(&req).await?;
        } else {
            let mut req = Vec::with_capacity(128);
            req.push(SSH_MSG_USERAUTH_REQUEST);
            put_str(&mut req, user.as_bytes());
            put_str(&mut req, b"ssh-connection");
            put_str(&mut req, b"password");
            req.push(0);
            put_str(&mut req, cfg.Password.as_bytes());
            writer.send_packet(&req).await?;
        }

        let auth_rsp = reader.read_packet().await?;
        if auth_rsp.first().copied() != Some(SSH_MSG_USERAUTH_SUCCESS) {
            return Err(XrayError::Auth("ssh authentication failed".into()));
        }

        let (tx, mut rx_out) = mpsc::channel::<Vec<u8>>(256);
        let pending_opens: Arc<Mutex<HashMap<u32, oneshot::Sender<Result<u32>>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let channels: Arc<Mutex<HashMap<u32, mpsc::Sender<Vec<u8>>>>> =
            Arc::new(Mutex::new(HashMap::new()));

        tokio::spawn(async move {
            while let Some(pkt) = rx_out.recv().await {
                if writer.send_packet(&pkt).await.is_err() {
                    break;
                }
            }
        });

        let pending_r = pending_opens.clone();
        let chans_r = channels.clone();
        let tx_r = tx.clone();
        tokio::spawn(async move {
            while let Ok(pkt) = reader.read_packet().await {
                if pkt.is_empty() {
                    continue;
                }
                let mut r = Reader::new(&pkt[1..]);
                match pkt[0] {
                    SSH_MSG_CHANNEL_OPEN_CONFIRMATION => {
                        if let (Ok(local_id), Ok(remote_id)) = (r.u32(), r.u32())
                            && let Some(waiter) = pending_r.lock().await.remove(&local_id)
                        {
                            let _ = waiter.send(Ok(remote_id));
                        }
                    }
                    SSH_MSG_CHANNEL_OPEN_FAILURE => {
                        if let Ok(local_id) = r.u32()
                            && let Some(waiter) = pending_r.lock().await.remove(&local_id)
                        {
                            let _ = waiter.send(Err(XrayError::Protocol("ssh channel open rejected".into())));
                        }
                    }
                    SSH_MSG_CHANNEL_DATA => {
                        if let (Ok(local_id), Ok(data)) = (r.u32(), r.bytes()) {
                            let len = data.len() as u32;
                            if let Some(ch) = chans_r.lock().await.get(&local_id).cloned() {
                                let _ = ch.send(data.to_vec()).await;
                            }
                            let mut adj = vec![SSH_MSG_CHANNEL_WINDOW_ADJUST];
                            put_u32(&mut adj, local_id);
                            put_u32(&mut adj, len);
                            let _ = tx_r.try_send(adj);
                        }
                    }
                    SSH_MSG_CHANNEL_EOF | SSH_MSG_CHANNEL_CLOSE => {
                        if let Ok(local_id) = r.u32() {
                            chans_r.lock().await.remove(&local_id);
                        }
                    }
                    SSH_MSG_DISCONNECT => break,
                    _ => {}
                }
            }
            chans_r.lock().await.clear();
        });

        Ok(Arc::new(Self {
            tx,
            next_id: AtomicU32::new(1),
            pending_opens,
            channels,
        }))
    }

    async fn open_direct_tcpip(&self, dest: &Destination) -> Result<BoxedStream> {
        let local_id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (open_tx, open_rx) = oneshot::channel();
        let (data_tx, data_rx) = mpsc::channel::<Vec<u8>>(128);
        self.pending_opens.lock().await.insert(local_id, open_tx);
        self.channels.lock().await.insert(local_id, data_tx);

        let host = match &dest.Address {
            Address::Domain(d) => d.clone(),
            Address::IPv4(v4) => v4.to_string(),
            Address::IPv6(v6) => v6.to_string(),
        };
        let mut req = vec![SSH_MSG_CHANNEL_OPEN];
        put_str(&mut req, b"direct-tcpip");
        put_u32(&mut req, local_id);
        put_u32(&mut req, INITIAL_WINDOW);
        put_u32(&mut req, MAX_PACKET);
        put_str(&mut req, host.as_bytes());
        put_u32(&mut req, dest.Port as u32);
        put_str(&mut req, b"127.0.0.1");
        put_u32(&mut req, 0);
        self.tx
            .send(req)
            .await
            .map_err(|_| XrayError::Protocol("ssh session closed".into()))?;

        let remote_id = open_rx
            .await
            .map_err(|_| XrayError::Protocol("ssh open channel dropped".into()))??;

        Ok(bridge_ssh_channel(remote_id, self.tx.clone(), data_rx))
    }
}

fn bridge_ssh_channel(
    remote_id: u32,
    tx_pkt: mpsc::Sender<Vec<u8>>,
    mut rx_data: mpsc::Receiver<Vec<u8>>,
) -> BoxedStream {
    let (mut local, remote) = tokio::io::duplex(64 * 1024);
    tokio::spawn(async move {
        let (mut l_read, mut l_write) = tokio::io::split(&mut local);
        let mut buf = vec![0u8; 16384];
        loop {
            tokio::select! {
                n = l_read.read(&mut buf) => {
                    match n {
                        Ok(0) | Err(_) => {
                            let mut eof = vec![SSH_MSG_CHANNEL_EOF];
                            put_u32(&mut eof, remote_id);
                            let _ = tx_pkt.send(eof).await;
                            let mut close = vec![SSH_MSG_CHANNEL_CLOSE];
                            put_u32(&mut close, remote_id);
                            let _ = tx_pkt.send(close).await;
                            break;
                        }
                        Ok(n) => {
                            let mut pkt = Vec::with_capacity(9 + n);
                            pkt.push(SSH_MSG_CHANNEL_DATA);
                            put_u32(&mut pkt, remote_id);
                            put_str(&mut pkt, &buf[..n]);
                            if tx_pkt.send(pkt).await.is_err() {
                                break;
                            }
                        }
                    }
                }
                chunk = rx_data.recv() => {
                    match chunk {
                        Some(data) => {
                            if l_write.write_all(&data).await.is_err() {
                                break;
                            }
                        }
                        None => {
                            let _ = l_write.shutdown().await;
                            break;
                        }
                    }
                }
            }
        }
    });
    Box::new(SshDuplex(remote))
}

struct SshDuplex(tokio::io::DuplexStream);
impl AsyncRead for SshDuplex {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}
impl AsyncWrite for SshDuplex {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}
impl AsyncStream for SshDuplex {}

pub struct SshOutbound {
    tag: String,
    cfg: SshClientConfig,
    session: Mutex<Option<Arc<SshClientSession>>>,
}

#[async_trait::async_trait]
impl OutboundHandler for SshOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    async fn dial_tcp(&self, dest: &Destination) -> Result<BoxedStream> {
        let mut guard = self.session.lock().await;
        if let Some(sess) = guard.as_ref()
            && let Ok(stream) = sess.open_direct_tcpip(dest).await
        {
            return Ok(stream);
        }
        let sess = SshClientSession::connect(&self.cfg).await?;
        let stream = sess.open_direct_tcpip(dest).await?;
        *guard = Some(sess);
        Ok(stream)
    }
}

pub struct SshInbound {
    inbound: InboundDetourConfig,
    cfg: SshServerConfig,
    host_key: Arc<Ed25519KeyPair>,
}

#[async_trait::async_trait]
impl InboundHandler for SshInbound {
    fn tag(&self) -> &str {
        &self.inbound.Tag
    }

    async fn start(
        &self,
        dispatcher: Arc<dyn Dispatcher>,
        cancel: CancellationToken,
    ) -> Result<()> {
        for addr in serve::listen_addrs(&self.inbound).await? {
            let listener = TcpListener::bind(addr).await?;
            let tag = self.inbound.Tag.clone();
            let cfg = self.cfg.clone();
            let host_key = self.host_key.clone();
            let dispatcher = dispatcher.clone();
            let cancel = cancel.clone();
            serve::spawn_listener(async move {
                loop {
                    tokio::select! {
                        _ = cancel.cancelled() => break,
                        accepted = listener.accept() => {
                            let Ok((tcp, peer)) = accepted else { break };
                            let _ = tcp.set_nodelay(true);
                            let tag = tag.clone();
                            let cfg = cfg.clone();
                            let host_key = host_key.clone();
                            let dispatcher = dispatcher.clone();
                            tokio::spawn(async move {
                                let _ = handle_ssh_server_conn(tcp, peer, tag, cfg, host_key, dispatcher).await;
                            });
                        }
                    }
                }
            });
        }
        Ok(())
    }
}

fn check_password(cfg: &SshServerConfig, user: &str, pass: &str) -> bool {
    if !cfg.Password.is_empty() && cfg.Password == pass && (cfg.User.is_empty() || cfg.User == user)
    {
        return true;
    }
    cfg.Users
        .iter()
        .any(|u| u.Password == pass && (u.Username.is_empty() || u.Username == user))
}

async fn handle_ssh_server_conn(
    tcp: TcpStream,
    peer: SocketAddr,
    tag: String,
    cfg: SshServerConfig,
    host_key: Arc<Ed25519KeyPair>,
    dispatcher: Arc<dyn Dispatcher>,
) -> Result<()> {
    let (mut r_half, mut w_half) = tcp.into_split();
    let v_s = if cfg.ServerVersion.is_empty() {
        "SSH-2.0-XraySSH_1.0".to_owned()
    } else {
        cfg.ServerVersion.clone()
    };
    w_half.write_all(format!("{v_s}\r\n").as_bytes()).await?;
    let v_c = read_banner(&mut r_half).await?;

    let mut reader = SshPacketReader::new(r_half);
    let mut writer = SshPacketWriter::new(w_half);

    let i_s = build_kexinit();
    writer.send_packet(&i_s).await?;
    let i_c = reader.read_packet().await?;
    if i_c.first().copied() != Some(SSH_MSG_KEXINIT) {
        return Err(XrayError::Protocol("ssh server expected KEXINIT".into()));
    }

    let init = reader.read_packet().await?;
    if init.first().copied() != Some(SSH_MSG_KEX_ECDH_INIT) {
        return Err(XrayError::Protocol("ssh server expected KEX_ECDH_INIT".into()));
    }
    let mut ir = Reader::new(&init[1..]);
    let q_c = ir.bytes()?;
    if q_c.len() != 32 {
        return Err(XrayError::Protocol("ssh bad client pubkey".into()));
    }
    let mut q_c_arr = [0u8; 32];
    q_c_arr.copy_from_slice(q_c);

    let server_secret = EphemeralSecret::random_from_rng(rand::rngs::OsRng);
    let server_pub = PublicKey::from(&server_secret);
    let shared = server_secret.diffie_hellman(&PublicKey::from(q_c_arr));
    let mut k_mpint = Vec::with_capacity(40);
    put_mpint(&mut k_mpint, shared.as_bytes());

    let k_s = encode_ed25519_pubkey_blob(host_key.public_key().as_ref());
    let h = compute_exchange_hash(
        v_c.as_bytes(),
        v_s.as_bytes(),
        &i_c,
        &i_s,
        &k_s,
        q_c,
        server_pub.as_bytes(),
        &k_mpint,
    );
    let sig = host_key.sign(&h);
    let sig_blob = encode_ed25519_sig_blob(sig.as_ref());

    let mut reply = vec![SSH_MSG_KEX_ECDH_REPLY];
    put_str(&mut reply, &k_s);
    put_str(&mut reply, server_pub.as_bytes());
    put_str(&mut reply, &sig_blob);
    writer.send_packet(&reply).await?;
    writer.send_packet(&[SSH_MSG_NEWKEYS]).await?;

    let nk = reader.read_packet().await?;
    if nk.first().copied() != Some(SSH_MSG_NEWKEYS) {
        return Err(XrayError::Protocol("ssh server expected NEWKEYS".into()));
    }

    let iv_c2s = derive_key(&k_mpint, &h, b'A', &h, 16);
    let iv_s2c = derive_key(&k_mpint, &h, b'B', &h, 16);
    let key_c2s = derive_key(&k_mpint, &h, b'C', &h, 32);
    let key_s2c = derive_key(&k_mpint, &h, b'D', &h, 32);
    let mac_c2s: [u8; 32] = derive_key(&k_mpint, &h, b'E', &h, 32).try_into().unwrap();
    let mac_s2c: [u8; 32] = derive_key(&k_mpint, &h, b'F', &h, 32).try_into().unwrap();
    reader.cipher = Some(SshCipherPair {
        ctr: Aes256Ctr::new(&key_c2s, &iv_c2s)?,
        mac_key: mac_c2s,
    });
    writer.cipher = Some(SshCipherPair {
        ctr: Aes256Ctr::new(&key_s2c, &iv_s2c)?,
        mac_key: mac_s2c,
    });

    // Service request
    let svc = reader.read_packet().await?;
    if svc.first().copied() != Some(SSH_MSG_SERVICE_REQUEST) {
        return Err(XrayError::Protocol("ssh expected SERVICE_REQUEST".into()));
    }
    let mut accept = vec![SSH_MSG_SERVICE_ACCEPT];
    put_str(&mut accept, b"ssh-userauth");
    writer.send_packet(&accept).await?;

    // Userauth loop
    loop {
        let req = reader.read_packet().await?;
        if req.first().copied() != Some(SSH_MSG_USERAUTH_REQUEST) {
            return Err(XrayError::Auth("ssh expected USERAUTH_REQUEST".into()));
        }
        let mut ur = Reader::new(&req[1..]);
        let user = ur.string()?;
        let _service = ur.string()?;
        let method = ur.string()?;
        let authed = match method.as_str() {
            "password" => {
                let _change = ur.u8()?;
                let pass = ur.string()?;
                check_password(&cfg, &user, &pass)
            }
            "publickey" => {
                let has_sig = ur.u8()? != 0;
                let alg = ur.string()?;
                let pk_blob = ur.bytes()?;
                if has_sig && alg == "ssh-ed25519" {
                    let sig_blob = ur.bytes()?;
                    let mut pk_r = Reader::new(pk_blob);
                    let _ = pk_r.string()?;
                    let pk_raw = pk_r.bytes()?;
                    let mut sig_r = Reader::new(sig_blob);
                    let _ = sig_r.string()?;
                    let sig_raw = sig_r.bytes()?;
                    let mut signed = Vec::with_capacity(256);
                    put_str(&mut signed, &h);
                    signed.push(SSH_MSG_USERAUTH_REQUEST);
                    put_str(&mut signed, user.as_bytes());
                    put_str(&mut signed, b"ssh-connection");
                    put_str(&mut signed, b"publickey");
                    signed.push(1);
                    put_str(&mut signed, b"ssh-ed25519");
                    put_str(&mut signed, pk_blob);
                    let sig_ok = UnparsedPublicKey::new(&ED25519, pk_raw)
                        .verify(&signed, sig_raw)
                        .is_ok();
                    let key_allowed = cfg.AuthorizedKeys.is_empty()
                        || cfg.AuthorizedKeys.iter().any(|k| {
                            let b64 = base64::Engine::encode(
                                &base64::engine::general_purpose::STANDARD,
                                pk_blob,
                            );
                            k.contains(&b64) || k.contains(&hex::encode(pk_raw))
                        });
                    sig_ok && key_allowed
                } else {
                    false
                }
            }
            _ => false,
        };
        if authed {
            writer.send_packet(&[SSH_MSG_USERAUTH_SUCCESS]).await?;
            break;
        } else {
            let mut fail = vec![SSH_MSG_USERAUTH_FAILURE];
            put_str(&mut fail, b"password,publickey");
            fail.push(0);
            writer.send_packet(&fail).await?;
        }
    }

    // Connection layer multiplexing
    let (tx_pkt, mut rx_pkt) = mpsc::channel::<Vec<u8>>(256);
    tokio::spawn(async move {
        while let Some(pkt) = rx_pkt.recv().await {
            if writer.send_packet(&pkt).await.is_err() {
                break;
            }
        }
    });

    let channels: Arc<Mutex<HashMap<u32, mpsc::Sender<Vec<u8>>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let mut next_local: u32 = 1;

    while let Ok(pkt) = reader.read_packet().await {
        if pkt.is_empty() {
            continue;
        }
        let mut r = Reader::new(&pkt[1..]);
        match pkt[0] {
            SSH_MSG_CHANNEL_OPEN => {
                let kind = r.string()?;
                let sender_chan = r.u32()?;
                let _init_win = r.u32()?;
                let _max_pkt = r.u32()?;
                if kind == "direct-tcpip" {
                    let host = r.string()?;
                    let port = r.u32()? as u16;
                    let _orig_ip = r.string()?;
                    let _orig_port = r.u32()?;
                    let local_id = next_local;
                    next_local = next_local.wrapping_add(1);
                    let (data_tx, data_rx) = mpsc::channel(128);
                    channels.lock().await.insert(local_id, data_tx);

                    let mut conf = vec![SSH_MSG_CHANNEL_OPEN_CONFIRMATION];
                    put_u32(&mut conf, sender_chan);
                    put_u32(&mut conf, local_id);
                    put_u32(&mut conf, INITIAL_WINDOW);
                    put_u32(&mut conf, MAX_PACKET);
                    let _ = tx_pkt.send(conf).await;

                    let addr = match host.parse::<IpAddr>() {
                        Ok(IpAddr::V4(v4)) => Address::IPv4(v4),
                        Ok(IpAddr::V6(v6)) => Address::IPv6(v6),
                        Err(_) => Address::Domain(host),
                    };
                    let dest = Destination {
                        Network: Network::TCP,
                        Address: addr,
                        Port: port,
                    };
                    let stream = bridge_ssh_channel(sender_chan, tx_pkt.clone(), data_rx);
                    let ctx = SessionContext::new(tag.clone(), peer, dest);
                    let disp = dispatcher.clone();
                    tokio::spawn(async move {
                        let _ = disp.dispatch_tcp(ctx, stream).await;
                    });
                } else {
                    let mut fail = vec![SSH_MSG_CHANNEL_OPEN_FAILURE];
                    put_u32(&mut fail, sender_chan);
                    put_u32(&mut fail, 3);
                    put_str(&mut fail, b"unsupported channel type");
                    put_str(&mut fail, b"");
                    let _ = tx_pkt.send(fail).await;
                }
            }
            SSH_MSG_CHANNEL_DATA => {
                if let (Ok(local_id), Ok(data)) = (r.u32(), r.bytes())
                    && let Some(ch) = channels.lock().await.get(&local_id).cloned()
                {
                    let _ = ch.send(data.to_vec()).await;
                }
            }
            SSH_MSG_CHANNEL_EOF | SSH_MSG_CHANNEL_CLOSE => {
                if let Ok(local_id) = r.u32() {
                    channels.lock().await.remove(&local_id);
                }
            }
            SSH_MSG_DISCONNECT => break,
            _ => {}
        }
    }
    Ok(())
}

pub fn NewClient(
    cfg: &OutboundDetourConfig,
    _ctx: &ProxyBuildContext,
) -> Result<Arc<dyn OutboundHandler>> {
    let settings: SshClientConfig = cfg.settings_as()?;
    Ok(Arc::new(SshOutbound {
        tag: cfg.Tag.clone(),
        cfg: settings,
        session: Mutex::new(None),
    }))
}

pub fn NewServer(
    cfg: &InboundDetourConfig,
    _ctx: &ProxyBuildContext,
) -> Result<Arc<dyn InboundHandler>> {
    let settings: SshServerConfig = cfg.settings_as()?;
    let host_key = match parse_ed25519_seed(&settings.HostKey) {
        Some(kp) => Arc::new(kp),
        None => Arc::new(generate_ephemeral_ed25519()?),
    };
    Ok(Arc::new(SshInbound {
        inbound: cfg.clone(),
        cfg: settings,
        host_key,
    }))
}
