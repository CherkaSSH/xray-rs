//! VLESS `mlkem768x25519plus` server instance (X25519 / ML-KEM-768 auth, 0-RTT tickets).
use ml_kem::{
    EncapsulationKey, MlKem768, TryKeyInit,
    kem::{Decapsulate, Encapsulate, KeyExport},
};
use rand::{Rng, RngCore, rngs::OsRng};
use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use x25519_dalek::{PublicKey, StaticSecret};
use xray_common::{BoxedStream, Result, XrayError};

use super::common::{
    CommonConn, CommonStream, CreatPadding, DecodeHeader, DecodeLength, EncodeLength, MaxNonce,
    NewAEAD, ParsePadding,
};
use super::xor::{Ctr, NewCTR, NewXorConn};

pub enum NfsSKey {
    X25519(StaticSecret),
    MlKem768(Box<ml_kem::ml_kem_768::DecapsulationKey>),
}

pub struct ServerSession {
    pub PfsKey: Vec<u8>,
    pub NfsKeys: Mutex<HashSet<[u8; 32]>>,
}

#[derive(Default)]
pub struct ServerLock {
    pub Closed: bool,
    pub Lasts: HashMap<i64, [u8; 16]>,
    pub Tickets: Vec<[u8; 16]>,
    pub Sessions: HashMap<[u8; 16], Arc<ServerSession>>,
}

pub struct ServerInstance {
    pub NfsSKeys: Vec<NfsSKey>,
    pub NfsPKeysBytes: Vec<Vec<u8>>,
    pub Hash32s: Vec<[u8; 32]>,
    pub RelaysLength: usize,
    pub XorMode: u32,
    pub SecondsFrom: i64,
    pub SecondsTo: i64,
    pub PaddingLens: Vec<[i64; 3]>,
    pub PaddingGaps: Vec<[i64; 3]>,
    pub RWLock: Mutex<ServerLock>,
}

impl Default for ServerInstance {
    fn default() -> Self {
        Self {
            NfsSKeys: Vec::new(),
            NfsPKeysBytes: Vec::new(),
            Hash32s: Vec::new(),
            RelaysLength: 0,
            XorMode: 0,
            SecondsFrom: 0,
            SecondsTo: 0,
            PaddingLens: Vec::new(),
            PaddingGaps: Vec::new(),
            RWLock: Mutex::new(ServerLock::default()),
        }
    }
}

fn rand_between(from: i64, to: i64) -> i64 {
    let (from, to) = if from > to { (to, from) } else { (from, to) };
    let d = to - from;
    if d == 0 || d == 1 {
        return from;
    }
    from + rand::thread_rng().gen_range(0..d)
}

fn fmt_bytes(bytes: &[u8]) -> String {
    let inner = bytes
        .iter()
        .map(|b| b.to_string())
        .collect::<Vec<_>>()
        .join(" ");
    format!("[{inner}]")
}

impl ServerInstance {
    pub fn Init(
        &mut self,
        nfs_s_keys_bytes: Vec<Vec<u8>>,
        xor_mode: u32,
        seconds_from: i64,
        seconds_to: i64,
        padding: &str,
    ) -> Result<()> {
        if !self.NfsSKeys.is_empty() {
            return Err(XrayError::Config("already initialized".into()));
        }
        let l = nfs_s_keys_bytes.len();
        if l == 0 {
            return Err(XrayError::Config("empty nfsSKeysBytes".into()));
        }
        let mut keys = Vec::with_capacity(l);
        let mut public_keys = Vec::with_capacity(l);
        let mut hash32s = Vec::with_capacity(l);
        let mut relays_length = 0usize;
        for bytes in &nfs_s_keys_bytes {
            if bytes.len() == 32 {
                let mut arr = [0u8; 32];
                arr.copy_from_slice(bytes);
                let secret = StaticSecret::from(arr);
                let public = PublicKey::from(&secret).to_bytes().to_vec();
                keys.push(NfsSKey::X25519(secret));
                public_keys.push(public);
                relays_length += 32 + 32;
            } else if bytes.len() == 64 {
                let seed: &ml_kem::Seed = bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| XrayError::Config("invalid ML-KEM-768 seed".into()))?;
                let dk = ml_kem::ml_kem_768::DecapsulationKey::from_seed(*seed);
                let public = dk.encapsulation_key().to_bytes().as_slice().to_vec();
                keys.push(NfsSKey::MlKem768(Box::new(dk)));
                public_keys.push(public);
                relays_length += 1088 + 32;
            } else {
                return Err(XrayError::Config(format!(
                    "invalid key length {}",
                    bytes.len()
                )));
            }
            hash32s.push(*blake3::hash(public_keys.last().unwrap()).as_bytes());
        }
        relays_length -= 32;
        self.NfsSKeys = keys;
        self.NfsPKeysBytes = public_keys;
        self.Hash32s = hash32s;
        self.RelaysLength = relays_length;
        self.XorMode = xor_mode;
        self.SecondsFrom = seconds_from;
        self.SecondsTo = seconds_to;
        ParsePadding(padding, &mut self.PaddingLens, &mut self.PaddingGaps)
    }

    pub fn Close(&self) -> Result<()> {
        let mut lock = self.RWLock.lock().unwrap();
        lock.Closed = true;
        Ok(())
    }

    fn prune_locked(lock: &mut ServerLock, now_secs: i64) {
        let minute = now_secs / 60;
        let mut due: Vec<(i64, [u8; 16])> = lock
            .Lasts
            .iter()
            .filter(|(scheduled, _)| **scheduled <= minute)
            .map(|(scheduled, last)| (*scheduled, *last))
            .collect();
        if !due.is_empty() {
            due.sort_by_key(|(scheduled, _)| *scheduled);
            lock.Lasts.retain(|scheduled, _| *scheduled > minute);
            for (_, last) in due {
                if last == [0u8; 16] {
                    continue;
                }
                if let Some(pos) = lock.Tickets.iter().position(|ticket| *ticket == last) {
                    let removed: Vec<[u8; 16]> = lock.Tickets.drain(..=pos).collect();
                    for ticket in removed {
                        lock.Sessions.remove(&ticket);
                    }
                } else {
                    for ticket in &lock.Tickets {
                        lock.Sessions.remove(ticket);
                    }
                }
            }
        }
    }

    pub async fn Handshake(
        &self,
        mut conn: BoxedStream,
        mut fallback: Option<&mut Vec<u8>>,
    ) -> Result<CommonConn> {
        if self.NfsSKeys.is_empty() {
            return Err(XrayError::Protocol("uninitialized".into()));
        }
        let mut use_aes = true;
        let iv_and_relays_length = 16 + self.RelaysLength;
        let mut iv_and_relays = vec![0u8; iv_and_relays_length];
        conn.read_exact(&mut iv_and_relays).await?;
        if let Some(fb) = fallback.as_mut() {
            fb.extend_from_slice(&iv_and_relays);
        }
        let mut iv = [0u8; 16];
        iv.copy_from_slice(&iv_and_relays[..16]);

        let mut nfs_key: Vec<u8> = Vec::new();
        let mut last_ctr: Option<Ctr> = None;
        let keys_len = self.NfsSKeys.len();
        let mut offset = 0usize;
        {
            let relays = &mut iv_and_relays[16..];
            for j in 0..keys_len {
                if let Some(ctr) = &mut last_ctr {
                    ctr.XORKeyStream(&mut relays[offset..offset + 32]);
                }
                let index = match &self.NfsSKeys[j] {
                    NfsSKey::X25519(_) => 32,
                    NfsSKey::MlKem768(_) => 1088,
                };
                if self.XorMode > 0 {
                    let mut ctr = NewCTR(&self.NfsPKeysBytes[j], &iv)?;
                    ctr.XORKeyStream(&mut relays[offset..offset + index]);
                }
                match &self.NfsSKeys[j] {
                    NfsSKey::X25519(secret) => {
                        let mut public = [0u8; 32];
                        public.copy_from_slice(&relays[offset..offset + 32]);
                        if public[31] > 127 {
                            return Err(XrayError::Protocol(
                                "the highest bit of the last byte of the peer-sent X25519 public key is not 0"
                                    .into(),
                            ));
                        }
                        let peer = PublicKey::from(public);
                        let shared = secret.diffie_hellman(&peer);
                        if !shared.was_contributory() {
                            return Err(XrayError::Protocol("invalid X25519 shared secret".into()));
                        }
                        nfs_key = shared.as_bytes().to_vec();
                    }
                    NfsSKey::MlKem768(dk) => {
                        let ciphertext: &ml_kem::ml_kem_768::Ciphertext =
                            relays[offset..offset + 1088].try_into().map_err(|_| {
                                XrayError::Protocol("invalid ML-KEM-768 ciphertext".into())
                            })?;
                        let shared = dk.decapsulate(ciphertext);
                        nfs_key = shared.as_slice().to_vec();
                    }
                }
                if j == keys_len - 1 {
                    break;
                }
                offset += index;
                let mut ctr = NewCTR(&nfs_key, &iv)?;
                ctr.XORKeyStream(&mut relays[offset..offset + 32]);
                if relays[offset..offset + 32] != self.Hash32s[j + 1] {
                    return Err(XrayError::Protocol(format!(
                        "unexpected hash32: {}",
                        fmt_bytes(&relays[offset..offset + 32])
                    )));
                }
                offset += 32;
                last_ctr = Some(ctr);
            }
        }

        let mut nfs_aead = NewAEAD(&iv, &nfs_key, use_aes);
        let mut encrypted_length = vec![0u8; 18];
        conn.read_exact(&mut encrypted_length).await?;
        if let Some(fb) = fallback.as_mut() {
            fb.extend_from_slice(&encrypted_length);
        }
        let decrypted_length = match nfs_aead.Open(None, &encrypted_length, &[]) {
            Ok(v) => v,
            Err(_) => {
                use_aes = !use_aes;
                nfs_aead = NewAEAD(&iv, &nfs_key, use_aes);
                nfs_aead.Open(None, &encrypted_length, &[])?
            }
        };
        if let Some(fb) = fallback.as_mut() {
            fb.clear();
        }
        let length = DecodeLength(&decrypted_length);

        if length == 32 {
            if self.SecondsFrom == 0 && self.SecondsTo == 0 {
                return Err(XrayError::Auth("0-RTT is not allowed".into()));
            }
            let mut encrypted_ticket = vec![0u8; 32];
            conn.read_exact(&mut encrypted_ticket).await?;
            let ticket_plain = nfs_aead.Open(None, &encrypted_ticket, &[])?;
            if ticket_plain.len() != 16 {
                return Err(XrayError::Protocol("invalid ticket length".into()));
            }
            let mut ticket = [0u8; 16];
            ticket.copy_from_slice(&ticket_plain);
            let now_secs = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs() as i64;
            let session = {
                let mut lock = self.RWLock.lock().unwrap();
                Self::prune_locked(&mut lock, now_secs);
                lock.Sessions.get(&ticket).cloned()
            };
            let Some(session) = session else {
                let noise_len = rand_between(1279, 2279) as usize;
                let mut noises = vec![0u8; noise_len];
                loop {
                    OsRng.fill_bytes(&mut noises);
                    if DecodeHeader(&noises).is_err() {
                        break;
                    }
                }
                conn.write_all(&noises).await?;
                conn.flush().await?;
                return Err(XrayError::Auth("expired ticket".into()));
            };
            if nfs_key.len() != 32 {
                return Err(XrayError::Protocol("invalid nfs key".into()));
            }
            let mut nfs_arr = [0u8; 32];
            nfs_arr.copy_from_slice(&nfs_key);
            if !session.NfsKeys.lock().unwrap().insert(nfs_arr) {
                return Err(XrayError::Auth("replay detected".into()));
            }
            let mut united_key = session.PfsKey.clone();
            united_key.extend_from_slice(&nfs_key);
            let mut pre_write = vec![0u8; 16];
            OsRng.fill_bytes(&mut pre_write);
            let aead = NewAEAD(&pre_write, &united_key, use_aes);
            let peer_aead = NewAEAD(&encrypted_ticket, &united_key, use_aes);
            let stream = if self.XorMode == 2 {
                CommonStream::Xor(Box::new(NewXorConn(
                    conn,
                    Some(NewCTR(&united_key, &pre_write)?),
                    Some(NewCTR(&united_key, &iv)?),
                    16,
                    0,
                )))
            } else {
                CommonStream::Plain(conn)
            };
            let mut common = CommonConn::new_with_stream(stream, use_aes);
            common.UnitedKey = united_key;
            common.PreWrite = pre_write;
            common.AEAD = Some(aead);
            common.PeerAEAD = Some(peer_aead);
            return Ok(common);
        }

        if length < 1184 + 32 + 16 {
            return Err(XrayError::Protocol("too short length".into()));
        }
        let mut encrypted_pfs_public_key = vec![0u8; length];
        conn.read_exact(&mut encrypted_pfs_public_key).await?;
        let encrypted_pfs_public_key = nfs_aead.Open(None, &encrypted_pfs_public_key, &[])?;
        if encrypted_pfs_public_key.len() < 1184 + 32 {
            return Err(XrayError::Protocol("too short PFS public key".into()));
        }
        let mlkem_ek =
            EncapsulationKey::<MlKem768>::new_from_slice(&encrypted_pfs_public_key[..1184])
                .map_err(|_| XrayError::Protocol("invalid ML-KEM-768 public key".into()))?;
        let (encapsulated_pfs_key, mlkem_key) = mlkem_ek.encapsulate();
        let mut peer_x25519 = [0u8; 32];
        peer_x25519.copy_from_slice(&encrypted_pfs_public_key[1184..1216]);
        let peer_x25519_key = PublicKey::from(peer_x25519);
        let x25519_s_key = StaticSecret::random_from_rng(OsRng);
        let x25519_shared = x25519_s_key.diffie_hellman(&peer_x25519_key);
        if !x25519_shared.was_contributory() {
            return Err(XrayError::Protocol("invalid X25519 shared secret".into()));
        }
        let mut pfs_key = Vec::with_capacity(64);
        pfs_key.extend_from_slice(mlkem_key.as_slice());
        pfs_key.extend_from_slice(x25519_shared.as_bytes());
        let mut pfs_public_key = Vec::with_capacity(1088 + 32);
        pfs_public_key.extend_from_slice(encapsulated_pfs_key.as_slice());
        pfs_public_key.extend_from_slice(PublicKey::from(&x25519_s_key).as_bytes());

        let mut united_key = pfs_key.clone();
        united_key.extend_from_slice(&nfs_key);
        let mut aead = NewAEAD(&pfs_public_key, &united_key, use_aes);
        let peer_aead = NewAEAD(&encrypted_pfs_public_key[..1216], &united_key, use_aes);

        let mut ticket = [0u8; 16];
        OsRng.fill_bytes(&mut ticket);
        let seconds = if self.SecondsTo == 0 {
            self.SecondsFrom * rand_between(50, 100) / 100
        } else {
            rand_between(self.SecondsFrom, self.SecondsTo)
        };
        ticket[..2].copy_from_slice(&EncodeLength(seconds.max(0) as usize));
        if seconds > 0 {
            let now_secs = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs() as i64;
            let mut lock = self.RWLock.lock().unwrap();
            let expire_minute = (now_secs + self.SecondsFrom.max(self.SecondsTo)) / 60 + 2;
            lock.Lasts.insert(expire_minute, ticket);
            lock.Tickets.push(ticket);
            lock.Sessions.insert(
                ticket,
                Arc::new(ServerSession {
                    PfsKey: pfs_key,
                    NfsKeys: Mutex::new(HashSet::new()),
                }),
            );
        }

        let pfs_key_exchange_length = 1088 + 32 + 16;
        let encrypted_ticket_length = 32;
        let (padding_length, mut padding_lens, padding_gaps) =
            CreatPadding(&self.PaddingLens, &self.PaddingGaps);
        if padding_length < 34 {
            return Err(XrayError::Config("invalid padding length".into()));
        }
        let mut server_hello =
            vec![0u8; pfs_key_exchange_length + encrypted_ticket_length + padding_length];
        let encrypted_pfs = nfs_aead.Seal(Some(MaxNonce), &pfs_public_key, &[]);
        server_hello[..pfs_key_exchange_length].copy_from_slice(&encrypted_pfs);
        let encrypted_ticket = aead.Seal(None, &ticket, &[]);
        server_hello[pfs_key_exchange_length..pfs_key_exchange_length + encrypted_ticket_length]
            .copy_from_slice(&encrypted_ticket);
        let padding_offset = pfs_key_exchange_length + encrypted_ticket_length;
        let encrypted_padding_length = aead.Seal(None, &EncodeLength(padding_length - 18), &[]);
        server_hello[padding_offset..padding_offset + 18]
            .copy_from_slice(&encrypted_padding_length);
        let padding_plain = vec![0u8; padding_length - 34];
        let encrypted_padding = aead.Seal(None, &padding_plain, &[]);
        server_hello[padding_offset + 18..padding_offset + padding_length]
            .copy_from_slice(&encrypted_padding);

        padding_lens[0] += padding_offset;
        let mut sent = 0usize;
        for (i, l) in padding_lens.iter().enumerate() {
            if *l > 0 {
                let end = sent
                    .checked_add(*l)
                    .filter(|end| *end <= server_hello.len())
                    .ok_or_else(|| XrayError::Protocol("invalid padding length".into()))?;
                conn.write_all(&server_hello[sent..end]).await?;
                sent = end;
            }
            if let Some(gap) = padding_gaps.get(i)
                && !gap.is_zero()
            {
                tokio::time::sleep(*gap).await;
            }
        }
        conn.flush().await?;

        let mut client_padding_length = vec![0u8; 18];
        conn.read_exact(&mut client_padding_length).await?;
        let client_padding_length = nfs_aead.Open(None, &client_padding_length, &[])?;
        let padding_len = DecodeLength(&client_padding_length);
        let mut encrypted_padding = vec![0u8; padding_len];
        conn.read_exact(&mut encrypted_padding).await?;
        let _ = nfs_aead.Open(None, &encrypted_padding, &[])?;

        let stream = if self.XorMode == 2 {
            CommonStream::Xor(Box::new(NewXorConn(
                conn,
                Some(NewCTR(&united_key, &ticket)?),
                Some(NewCTR(&united_key, &iv)?),
                0,
                0,
            )))
        } else {
            CommonStream::Plain(conn)
        };
        let mut common = CommonConn::new_with_stream(stream, use_aes);
        common.UnitedKey = united_key;
        common.AEAD = Some(aead);
        common.PeerAEAD = Some(peer_aead);
        Ok(common)
    }
}
