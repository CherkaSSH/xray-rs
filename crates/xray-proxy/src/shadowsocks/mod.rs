//! Classic Shadowsocks. SIP022 uses a different handshake and is handled separately.
mod cipher;
mod inbound;
mod outbound;

use std::{sync::Arc, time::Duration};

use bytes::Bytes;
use tokio_util::sync::CancellationToken;
use xray_common::{
    AddressFamily, Destination, MemoryUser, Network, Result, UdpPacket, UserAccount, XrayError,
    antireplay::ReplayFilter,
};
use xray_config::{InboundDetourConfig, OutboundDetourConfig, ShadowsocksAccount};

use self::cipher::{Key, TAG};
use crate::{InboundHandler, OutboundHandler, ProxyBuildContext};

pub fn NewServer(
    cfg: &InboundDetourConfig,
    _ctx: &ProxyBuildContext,
) -> Result<Arc<dyn InboundHandler>> {
    Ok(Arc::new(inbound::Server::new(cfg)?))
}

pub fn NewClient(
    cfg: &OutboundDetourConfig,
    ctx: &ProxyBuildContext,
) -> Result<Arc<dyn OutboundHandler>> {
    Ok(Arc::new(outbound::Client::new(cfg, ctx)?))
}

struct User {
    info: MemoryUser,
    key: Key,
    salts: ReplayFilter,
    removed: CancellationToken,
}

impl User {
    fn from_config(account: ShadowsocksAccount) -> Result<Arc<Self>> {
        Self::new(MemoryUser {
            Email: account.Email,
            Level: account.Level,
            Account: UserAccount::Shadowsocks {
                method: account.Cipher,
                password: account.Password,
            },
        })
    }

    fn new(info: MemoryUser) -> Result<Arc<Self>> {
        let UserAccount::Shadowsocks { method, password } = &info.Account else {
            return Err(XrayError::Config("expected Shadowsocks account".into()));
        };
        let key = Key::new(method, password)?;
        Ok(Arc::new(Self {
            info,
            key,
            salts: ReplayFilter::NewMapFilter(Duration::from_secs(60)),
            removed: CancellationToken::new(),
        }))
    }

    fn check_salt(&self, salt: &[u8]) -> std::io::Result<()> {
        if self.salts.Check(salt) {
            Ok(())
        } else {
            Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "replayed Shadowsocks salt",
            ))
        }
    }

    fn encode_udp(&self, packet: &UdpPacket, wire: &mut Vec<u8>) -> Result<()> {
        wire.clear();
        let n = self.key.salt_len();
        wire.reserve(n + 19 + packet.payload.len() + TAG);
        if n != 0 {
            self.write_salt(wire)?;
        }
        packet.destination.encode(AddressFamily::SocksStyle, wire)?;
        wire.extend_from_slice(&packet.payload);
        if n != 0 {
            self.key.session(&wire[..n]).seal(wire, n)?;
        }
        Ok(())
    }
}

async fn decode_udp(users: &[Arc<User>], wire: &[u8]) -> Result<(Arc<User>, UdpPacket)> {
    let mut plain = Vec::new();
    for user in users {
        let n = user.key.salt_len();
        if n == 0 {
            plain.extend_from_slice(wire);
        } else {
            if wire.len() <= n + TAG {
                continue;
            }
            let (salt, ciphertext) = wire.split_at(n);
            // A failed in-place decryption need not preserve its input for the next key.
            plain.clear();
            plain.extend_from_slice(ciphertext);
            if user.key.session(salt).open(&mut plain).is_err() {
                continue;
            }
            user.check_salt(salt)?;
            plain.truncate(plain.len() - TAG);
        }
        let Some(ty) = plain.first_mut() else {
            break;
        };
        *ty &= 0x0f;
        let mut data = &plain[..];
        let destination =
            Destination::read_from(&mut data, AddressFamily::SocksStyle, Network::UDP).await?;
        let offset = plain.len() - data.len();
        let payload = Bytes::from(plain).slice(offset..);
        return Ok((
            user.clone(),
            UdpPacket {
                payload,
                source: None,
                destination,
            },
        ));
    }
    Err(XrayError::Auth("invalid Shadowsocks datagram".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(super) fn account(method: &str, password: &str) -> Arc<User> {
        User::from_config(ShadowsocksAccount {
            Cipher: method.into(),
            Password: password.into(),
            Email: "love@example.com".into(),
            Level: 2,
        })
        .unwrap()
    }

    #[tokio::test]
    async fn udp_encoding_decoding() -> Result<()> {
        let sender = account("aes-128-gcm", "password");
        let receiver = account("aes-128-gcm", "password");
        let packet = UdpPacket {
            payload: Bytes::from_static(b"test string"),
            source: None,
            destination: "udp:127.0.0.1:1234".parse()?,
        };
        let mut wire = vec![];
        sender.encode_udp(&packet, &mut wire)?;
        let users = [account("aes-128-gcm", "other"), receiver.clone()];
        let mut corrupt = wire.clone();
        *corrupt.last_mut().unwrap() ^= 1;
        assert!(decode_udp(&users, &corrupt).await.is_err());
        let (user, decoded) = decode_udp(&users, &wire).await?;
        assert!(Arc::ptr_eq(&user, &receiver));
        assert_eq!(decoded.payload, packet.payload);
        assert_eq!(decoded.destination, packet.destination);
        assert!(decode_udp(&users, &wire).await.is_err());
        Ok(())
    }

    #[tokio::test]
    async fn udp_decoding_with_payload_too_short() {
        let users = [
            account("aes-128-gcm", "password"),
            account("aes-256-gcm", "password"),
        ];
        assert!(decode_udp(&users, b"short payload").await.is_err());
        for n in 0..=48 {
            assert!(decode_udp(&users, &[0; 48][..n]).await.is_err());
        }
    }
}
