//! VLESS `mlkem768x25519plus` client instance (ticket cache + 0-RTT / 1-RTT).
use ml_kem::{
    EncapsulationKey, MlKem768, TryKeyInit,
    kem::{Decapsulate, Encapsulate, Kem, KeyExport},
};
use rand::{RngCore, rngs::OsRng};
use std::{
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use x25519_dalek::{PublicKey, StaticSecret};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use xray_common::{BoxedStream, Result, XrayError};

use super::common::{
    CommonConn, CommonStream, CreatPadding, DecodeLength, EncodeLength, MaxNonce, NewAEAD,
    ParsePadding, has_aes_gcm_hardware_support,
};
use super::xor::{Ctr, NewCTR, NewXorConn};

pub enum NfsPKey {
    X25519(PublicKey),
    MlKem768(Box<EncapsulationKey<MlKem768>>),
}

pub struct ClientLock {
    pub Expire: SystemTime,
    pub PfsKey: Vec<u8>,
    pub Ticket: Vec<u8>,
}

impl Default for ClientLock {
    fn default() -> Self {
        Self {
            Expire: UNIX_EPOCH,
            PfsKey: Vec::new(),
            Ticket: Vec::new(),
        }
    }
}

pub struct ClientInstance {
    pub NfsPKeys: Vec<NfsPKey>,
    pub NfsPKeysBytes: Vec<Vec<u8>>,
    pub Hash32s: Vec<[u8; 32]>,
    pub RelaysLength: usize,
    pub XorMode: u32,
    pub Seconds: u32,
    pub PaddingLens: Vec<[i64; 3]>,
    pub PaddingGaps: Vec<[i64; 3]>,
    pub RWLock: Mutex<ClientLock>,
}

impl Default for ClientInstance {
    fn default() -> Self {
        Self {
            NfsPKeys: Vec::new(),
            NfsPKeysBytes: Vec::new(),
            Hash32s: Vec::new(),
            RelaysLength: 0,
            XorMode: 0,
            Seconds: 0,
            PaddingLens: Vec::new(),
            PaddingGaps: Vec::new(),
            RWLock: Mutex::new(ClientLock {
                Expire: UNIX_EPOCH,
                PfsKey: Vec::new(),
                Ticket: Vec::new(),
            }),
        }
    }
}

impl ClientInstance {
    pub fn Init(
        &mut self,
        nfs_p_keys_bytes: Vec<Vec<u8>>,
        xor_mode: u32,
        seconds: u32,
        padding: &str,
    ) -> Result<()> {
        if !self.NfsPKeys.is_empty() {
            return Err(XrayError::Config("already initialized".into()));
        }
        let l = nfs_p_keys_bytes.len();
        if l == 0 {
            return Err(XrayError::Config("empty nfsPKeysBytes".into()));
        }
        let mut keys = Vec::with_capacity(l);
        let mut hash32s = Vec::with_capacity(l);
        let mut relays_length = 0usize;
        for k in &nfs_p_keys_bytes {
            if k.len() == 32 {
                let mut arr = [0u8; 32];
                arr.copy_from_slice(k);
                keys.push(NfsPKey::X25519(PublicKey::from(arr)));
                relays_length += 32 + 32;
            } else {
                let ek = EncapsulationKey::<MlKem768>::new_from_slice(k).map_err(|_| {
                    XrayError::Config("invalid ML-KEM-768 encapsulation key".into())
                })?;
                keys.push(NfsPKey::MlKem768(Box::new(ek)));
                relays_length += 1088 + 32;
            }
            hash32s.push(*blake3::hash(k).as_bytes());
        }
        relays_length -= 32;
        self.NfsPKeys = keys;
        self.NfsPKeysBytes = nfs_p_keys_bytes;
        self.Hash32s = hash32s;
        self.RelaysLength = relays_length;
        self.XorMode = xor_mode;
        self.Seconds = seconds;
        ParsePadding(padding, &mut self.PaddingLens, &mut self.PaddingGaps)
    }

    pub async fn Handshake(self: &Arc<Self>, mut conn: BoxedStream) -> Result<CommonConn> {
        if self.NfsPKeys.is_empty() {
            return Err(XrayError::Protocol("uninitialized".into()));
        }
        let use_aes = has_aes_gcm_hardware_support();
        let iv_and_relays_length = 16 + self.RelaysLength;
        let pfs_key_exchange_length = 18 + 1184 + 32 + 16;
        let (padding_length, mut padding_lens, padding_gaps) =
            CreatPadding(&self.PaddingLens, &self.PaddingGaps);
        let total = iv_and_relays_length + pfs_key_exchange_length + padding_length;
        let mut client_hello = vec![0u8; total];

        let mut iv = [0u8; 16];
        OsRng.fill_bytes(&mut iv);
        client_hello[..16].copy_from_slice(&iv);

        let mut nfs_key: Vec<u8> = Vec::new();
        let mut last_ctr: Option<Ctr> = None;
        let keys_len = self.NfsPKeys.len();
        let mut offset = 16usize;
        for j in 0..keys_len {
            let index;
            match &self.NfsPKeys[j] {
                NfsPKey::X25519(pk) => {
                    index = 32;
                    let private_key = StaticSecret::random_from_rng(OsRng);
                    let public = PublicKey::from(&private_key);
                    client_hello[offset..offset + 32].copy_from_slice(public.as_bytes());
                    let shared = private_key.diffie_hellman(pk);
                    if !shared.was_contributory() {
                        return Err(XrayError::Protocol("invalid X25519 shared secret".into()));
                    }
                    nfs_key = shared.as_bytes().to_vec();
                }
                NfsPKey::MlKem768(ek) => {
                    index = 1088;
                    let (ciphertext, shared) = ek.encapsulate();
                    client_hello[offset..offset + 1088].copy_from_slice(ciphertext.as_slice());
                    nfs_key = shared.as_slice().to_vec();
                }
            }
            if self.XorMode > 0 {
                let mut ctr = NewCTR(&self.NfsPKeysBytes[j], &iv)?;
                ctr.XORKeyStream(&mut client_hello[offset..offset + index]);
            }
            if let Some(ctr) = &mut last_ctr {
                ctr.XORKeyStream(&mut client_hello[offset..offset + 32]);
            }
            if j == keys_len - 1 {
                break;
            }
            offset += index;
            let mut ctr = NewCTR(&nfs_key, &iv)?;
            client_hello[offset..offset + 32].copy_from_slice(&self.Hash32s[j + 1]);
            ctr.XORKeyStream(&mut client_hello[offset..offset + 32]);
            offset += 32;
            last_ctr = Some(ctr);
        }

        let mut nfs_aead = NewAEAD(&iv, &nfs_key, use_aes);

        if self.Seconds > 0 {
            let lock = self.RWLock.lock().unwrap();
            if SystemTime::now() < lock.Expire {
                let pfs_key = lock.PfsKey.clone();
                let ticket = lock.Ticket.clone();
                drop(lock);

                let encrypted_length = nfs_aead.Seal(None, &EncodeLength(32), &[]);
                client_hello[iv_and_relays_length..iv_and_relays_length + 18]
                    .copy_from_slice(&encrypted_length);
                let encrypted_ticket = nfs_aead.Seal(None, &ticket, &[]);
                client_hello[iv_and_relays_length + 18..iv_and_relays_length + 50]
                    .copy_from_slice(&encrypted_ticket);

                let mut united_key = pfs_key;
                united_key.extend_from_slice(&nfs_key);
                let pre_write = client_hello[..iv_and_relays_length + 50].to_vec();
                let aead = NewAEAD(&encrypted_ticket, &united_key, use_aes);
                let stream = if self.XorMode == 2 {
                    CommonStream::Xor(Box::new(NewXorConn(
                        conn,
                        Some(NewCTR(&united_key, &iv)?),
                        None,
                        pre_write.len(),
                        16,
                    )))
                } else {
                    CommonStream::Plain(conn)
                };
                let mut common = CommonConn::new_with_stream(stream, use_aes);
                common.Client = Some(Arc::clone(self));
                common.UnitedKey = united_key;
                common.PreWrite = pre_write;
                common.AEAD = Some(aead);
                return Ok(common);
            }
        }

        // 1-RTT key exchange.
        let pfs_offset = iv_and_relays_length;
        let encrypted_length =
            nfs_aead.Seal(None, &EncodeLength(pfs_key_exchange_length - 18), &[]);
        client_hello[pfs_offset..pfs_offset + 18].copy_from_slice(&encrypted_length);

        let (mlkem_dk, mlkem_ek) = MlKem768::generate_keypair();
        let x25519_s_key = StaticSecret::random_from_rng(OsRng);
        let mut pfs_public_key = Vec::with_capacity(1184 + 32);
        pfs_public_key.extend_from_slice(mlkem_ek.to_bytes().as_slice());
        pfs_public_key.extend_from_slice(PublicKey::from(&x25519_s_key).as_bytes());
        let encrypted_pfs = nfs_aead.Seal(None, &pfs_public_key, &[]);
        client_hello[pfs_offset + 18..pfs_offset + pfs_key_exchange_length]
            .copy_from_slice(&encrypted_pfs);

        if padding_length < 34 {
            return Err(XrayError::Config("invalid padding length".into()));
        }
        let padding_offset = pfs_offset + pfs_key_exchange_length;
        let encrypted_padding_length = nfs_aead.Seal(None, &EncodeLength(padding_length - 18), &[]);
        client_hello[padding_offset..padding_offset + 18]
            .copy_from_slice(&encrypted_padding_length);
        let padding_plain = vec![0u8; padding_length - 34];
        let encrypted_padding = nfs_aead.Seal(None, &padding_plain, &[]);
        client_hello[padding_offset + 18..padding_offset + padding_length]
            .copy_from_slice(&encrypted_padding);

        padding_lens[0] += padding_offset;
        let mut sent = 0usize;
        for (i, l) in padding_lens.iter().enumerate() {
            if *l > 0 {
                let end = sent
                    .checked_add(*l)
                    .filter(|end| *end <= client_hello.len())
                    .ok_or_else(|| XrayError::Protocol("invalid padding length".into()))?;
                conn.write_all(&client_hello[sent..end]).await?;
                sent = end;
            }
            if let Some(gap) = padding_gaps.get(i)
                && !gap.is_zero()
            {
                tokio::time::sleep(*gap).await;
            }
        }
        conn.flush().await?;

        let mut encrypted_pfs_public_key = vec![0u8; 1088 + 32 + 16];
        conn.read_exact(&mut encrypted_pfs_public_key).await?;
        let server_pfs_public_key =
            nfs_aead.Open(Some(MaxNonce), &encrypted_pfs_public_key, &[])?;
        if server_pfs_public_key.len() != 1088 + 32 {
            return Err(XrayError::Protocol(
                "invalid server PFS public key length".into(),
            ));
        }
        let mlkem_ciphertext: &ml_kem::ml_kem_768::Ciphertext = server_pfs_public_key[..1088]
            .try_into()
            .map_err(|_| XrayError::Protocol("invalid ML-KEM-768 ciphertext".into()))?;
        let mlkem_shared = mlkem_dk.decapsulate(mlkem_ciphertext);
        let mut peer_x25519 = [0u8; 32];
        peer_x25519.copy_from_slice(&server_pfs_public_key[1088..1120]);
        let peer_x25519_key = PublicKey::from(peer_x25519);
        let x25519_shared = x25519_s_key.diffie_hellman(&peer_x25519_key);
        if !x25519_shared.was_contributory() {
            return Err(XrayError::Protocol("invalid X25519 shared secret".into()));
        }
        let mut pfs_key = Vec::with_capacity(64);
        pfs_key.extend_from_slice(mlkem_shared.as_slice());
        pfs_key.extend_from_slice(x25519_shared.as_bytes());
        let mut united_key = pfs_key.clone();
        united_key.extend_from_slice(&nfs_key);

        let mut encrypted_ticket = vec![0u8; 32];
        conn.read_exact(&mut encrypted_ticket).await?;
        let mut peer_aead = NewAEAD(&server_pfs_public_key, &united_key, use_aes);
        let ticket = peer_aead.Open(None, &encrypted_ticket, &[])?;
        if ticket.len() < 16 {
            return Err(XrayError::Protocol("invalid PFS ticket".into()));
        }
        let seconds = DecodeLength(&ticket[..2]) as u64;
        if self.Seconds > 0 && seconds > 0 {
            let mut lock = self.RWLock.lock().unwrap();
            lock.Expire = SystemTime::now() + Duration::from_secs(seconds);
            lock.PfsKey = pfs_key;
            lock.Ticket = ticket.clone();
        }

        let mut encrypted_length = vec![0u8; 18];
        conn.read_exact(&mut encrypted_length).await?;
        let decrypted_length = peer_aead.Open(None, &encrypted_length, &[])?;
        let length = DecodeLength(&decrypted_length);
        let aead = NewAEAD(&pfs_public_key, &united_key, use_aes);
        let stream = if self.XorMode == 2 {
            let mut ticket_seed = [0u8; 16];
            ticket_seed.copy_from_slice(&ticket[..16]);
            CommonStream::Xor(Box::new(NewXorConn(
                conn,
                Some(NewCTR(&united_key, &iv)?),
                Some(NewCTR(&united_key, &ticket_seed)?),
                0,
                length,
            )))
        } else {
            CommonStream::Plain(conn)
        };
        let mut common = CommonConn::new_with_stream(stream, use_aes);
        common.UnitedKey = united_key;
        common.AEAD = Some(aead);
        common.PeerAEAD = Some(peer_aead);
        common.PeerPadding = Some(vec![0u8; length]);
        Ok(common)
    }
}
