use rand::{RngCore, rngs::OsRng};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt};
use xray_common::{Address, AddressFamily, Destination, Network, Result, UserAccount, XrayError};

use super::{
    aead::{self, Key},
    validator::{Account, Validator},
};

pub(super) const CHUNK: u8 = 1;
pub(super) const MASK: u8 = 4;
pub(super) const PADDING: u8 = 8;
pub(super) const AUTH_LENGTH: u8 = 16;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Security {
    Aes,
    ChaCha,
    None,
    Zero,
}

impl Security {
    pub fn from_config(name: &str, legacy: bool) -> Self {
        match name.to_ascii_lowercase().as_str() {
            "aes-128-gcm" => Self::Aes,
            "chacha20-poly1305" => Self::ChaCha,
            "none" if legacy => Self::None,
            "zero" if legacy => Self::Zero,
            _ => {
                // Current Xray maps any unrecognized name to auto, including none/zero.
                #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
                if std::is_x86_feature_detected!("aes")
                    && std::is_x86_feature_detected!("pclmulqdq")
                    && std::is_x86_feature_detected!("sse4.1")
                    && std::is_x86_feature_detected!("ssse3")
                {
                    return Self::Aes;
                }
                #[cfg(target_arch = "aarch64")]
                if std::arch::is_aarch64_feature_detected!("aes") {
                    return Self::Aes;
                }
                Self::ChaCha
            }
        }
    }

    fn code(self) -> u8 {
        match self {
            Self::Aes => 3,
            Self::ChaCha => 4,
            Self::None | Self::Zero => 5,
        }
    }

    fn decode(
        code: u8,
        options: u8,
        command: Command,
        account: &Account,
        disable_insecure: bool,
    ) -> Result<Self> {
        match code {
            3 => Ok(Self::Aes),
            4 => Ok(Self::ChaCha),
            5 if !disable_insecure => {
                let UserAccount::Vmess { security, .. } = &account.user.Account else {
                    unreachable!("validated VMess account")
                };
                let configured = Self::from_config(security, true);
                let requested = if command == Command::Udp || options & CHUNK != 0 {
                    Self::None
                } else {
                    Self::Zero
                };
                let zero_datagram = command == Command::Udp && configured == Self::Zero;
                if (!zero_datagram && configured != requested) || options & AUTH_LENGTH != 0 {
                    return Err(XrayError::Auth("unapproved legacy VMess mode".into()));
                }
                Ok(requested)
            }
            _ => Err(XrayError::Protocol("unsupported VMess security".into())),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub(super) enum Command {
    Tcp = 1,
    Udp = 2,
    Mux = 3,
}

pub(super) struct Material {
    pub key: Key,
    pub iv: Key,
}

pub(super) struct Session {
    pub request: Material,
    pub response: Material,
    pub check: u8,
    pub security: Security,
    pub options: u8,
}

impl Session {
    fn new(request: Material, check: u8, security: Security, options: u8) -> Self {
        fn derive(bytes: &Key) -> Key {
            Sha256::digest(bytes)[..16]
                .try_into()
                .expect("SHA-256 prefix")
        }
        let response = Material {
            key: derive(&request.key),
            iv: derive(&request.iv),
        };
        Self {
            request,
            response,
            check,
            security,
            options,
        }
    }

    pub fn client(security: Security, authenticated: bool, command: Command) -> Self {
        let options = match security {
            Security::Aes | Security::ChaCha => {
                CHUNK | MASK | PADDING | if authenticated { AUTH_LENGTH } else { 0 }
            }
            Security::None => CHUNK | MASK,
            Security::Zero if command == Command::Udp => CHUNK,
            Security::Zero => 0,
        };
        let mut bytes = [0; 33];
        OsRng.fill_bytes(&mut bytes);
        let request = Material {
            iv: bytes[..16].try_into().expect("IV"),
            key: bytes[16..32].try_into().expect("key"),
        };
        Self::new(request, bytes[32], security, options)
    }

    pub fn encode(&self, key: &Key, command: Command, dest: &Destination) -> Result<Vec<u8>> {
        let mut buf = Vec::with_capacity(aead::PREFIX + 38 + 259 + 15 + 4 + aead::TAG);
        buf.resize(aead::PREFIX, 0);
        let padding = (OsRng.next_u32() & 15) as u8;
        buf.push(1);
        buf.extend_from_slice(&self.request.iv);
        buf.extend_from_slice(&self.request.key);
        buf.extend_from_slice(&[
            self.check,
            self.options,
            padding << 4 | self.security.code(),
            0,
            command as u8,
        ]);
        if command != Command::Mux {
            dest.encode(AddressFamily::VlessStyle, &mut buf)?;
        }
        let start = buf.len();
        buf.resize(start + usize::from(padding), 0);
        OsRng.fill_bytes(&mut buf[start..]);
        buf.extend_from_slice(&checksum(&buf[aead::PREFIX..]).to_be_bytes());
        aead::seal_request(key, &mut buf)?;
        Ok(buf)
    }

    pub fn response_header(&self) -> Result<[u8; aead::LEN + 4 + aead::TAG]> {
        aead::response(&self.response.key, &self.response.iv, self.check)
    }
}

fn checksum(data: &[u8]) -> u32 {
    data.iter().fold(0x811c9dc5, |hash, &b| {
        (hash ^ u32::from(b)).wrapping_mul(0x01000193)
    })
}

pub(super) struct Request {
    pub account: Arc<Account>,
    pub session: Session,
    pub command: Command,
    pub dest: Destination,
}

pub(super) async fn read_request(
    reader: &mut (impl AsyncRead + Unpin + ?Sized),
    users: &Validator,
    disable_insecure: bool,
) -> Result<Request> {
    let mut id = [0; 16];
    reader.read_exact(&mut id).await?;
    let account = users.authenticate(id, aead::now()?)?;
    let buf = aead::open_request(&account.key, &id, reader).await?;
    if buf.len() < 42 || buf[0] != 1 {
        return Err(XrayError::Protocol("invalid VMess request header".into()));
    }
    let (data, hash) = buf.split_at(buf.len() - 4);
    if checksum(data).to_be_bytes() != hash {
        return Err(XrayError::Auth("VMess checksum mismatch".into()));
    }
    let options = data[34];
    if options & PADDING != 0 && options & MASK == 0 {
        return Err(XrayError::Protocol(
            "VMess padding requires length masking".into(),
        ));
    }
    let mut tail = &data[38..];
    let (command, dest) = match data[37] {
        1 | 2 => {
            let (command, network) = if data[37] == 1 {
                (Command::Tcp, Network::TCP)
            } else {
                (Command::Udp, Network::UDP)
            };
            let dest =
                Destination::read_from(&mut tail, AddressFamily::VlessStyle, network).await?;
            (command, dest)
        }
        3 => (
            Command::Mux,
            Destination {
                Network: Network::TCP,
                Address: Address::Domain("v1.mux.cool".into()),
                Port: 0,
            },
        ),
        _ => return Err(XrayError::Protocol("unknown VMess command".into())),
    };
    if tail.len() != usize::from(data[35] >> 4) {
        return Err(XrayError::Protocol("invalid VMess header padding".into()));
    }
    let security = Security::decode(data[35] & 15, options, command, &account, disable_insecure)?;
    users.check_session(&account, &data[1..33])?;
    let request = Material {
        iv: data[1..17].try_into().expect("IV"),
        key: data[17..33].try_into().expect("key"),
    };
    let session = Session::new(request, data[33], security, options);
    Ok(Request {
        account,
        session,
        command,
        dest,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use xray_common::{
        MemoryUser,
        crypto::{ParseString, vmess_cmd_key},
    };

    fn users(security: &str) -> Result<(Validator, Key)> {
        let users = Validator::new();
        let id = ParseString("test-user")?;
        users.add(MemoryUser {
            Email: "test@example.com".into(),
            Level: 2,
            Account: UserAccount::Vmess {
                id,
                alter_id: 0,
                security: security.into(),
            },
        })?;
        Ok((users, vmess_cmd_key(&id)))
    }

    #[tokio::test]
    async fn request_serialization_and_replay() -> Result<()> {
        let (users, key) = users("auto")?;
        for (command, addr) in [
            (Command::Tcp, "tcp:www.example.com:443"),
            (Command::Udp, "udp:[::1]:53"),
            (Command::Mux, "tcp:v1.mux.cool:0"),
        ] {
            let dest = addr.parse()?;
            let session = Session::client(Security::Aes, false, command);
            let data = session.encode(&key, command, &dest)?;
            let request = read_request(&mut &data[..], &users, false).await?;
            assert_eq!(request.account.user.Email, "test@example.com");
            assert_eq!(request.account.user.Level, 2);
            assert_eq!(request.dest, dest);
            assert_eq!(request.command, command);
            assert_eq!(request.session.security, Security::Aes);
            assert_eq!(request.session.request.key, session.request.key);
            assert_eq!(request.session.request.iv, session.request.iv);
            assert_eq!(request.session.check, session.check);
            assert!(matches!(
                read_request(&mut &data[..], &users, false).await,
                Err(XrayError::Auth(_))
            ));
            let resealed = session.encode(&key, command, &dest)?;
            assert!(matches!(
                read_request(&mut &resealed[..], &users, false).await,
                Err(XrayError::Auth(_))
            ));
        }
        Ok(())
    }

    #[tokio::test]
    async fn invalid_request() -> Result<()> {
        let (users, key) = users("auto")?;
        for (cmd, checksum_valid) in [(100, true), (3, false)] {
            let mut buf = vec![0; aead::PREFIX + 38];
            let header = &mut buf[aead::PREFIX..];
            header[0] = 1;
            header[35] = 3;
            header[37] = cmd;
            let hash = checksum(header) ^ u32::from(!checksum_valid);
            buf.extend_from_slice(&hash.to_be_bytes());
            aead::seal_request(&key, &mut buf)?;
            let result = read_request(&mut &buf[..], &users, false).await;
            if checksum_valid {
                assert!(matches!(result, Err(XrayError::Protocol(_))));
            } else {
                assert!(matches!(result, Err(XrayError::Auth(_))));
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn legacy_security_requires_explicit_account_opt_in() -> Result<()> {
        let (default_users, key) = users("auto")?;
        let dest = "tcp:127.0.0.1:80".parse()?;
        for (name, mode) in [("none", Security::None), ("zero", Security::Zero)] {
            assert!(matches!(
                Security::from_config(name, false),
                Security::Aes | Security::ChaCha
            ));
            let session = Session::client(mode, false, Command::Tcp);
            let (allowed, _) = users(name)?;
            let request = || session.encode(&key, Command::Tcp, &dest);
            assert!(
                read_request(&mut &request()?[..], &default_users, false)
                    .await
                    .is_err()
            );
            assert!(
                read_request(&mut &request()?[..], &allowed, true)
                    .await
                    .is_err()
            );
            assert_eq!(
                read_request(&mut &request()?[..], &allowed, false)
                    .await?
                    .session
                    .security,
                mode
            );
        }
        Ok(())
    }
}
