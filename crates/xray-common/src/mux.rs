//! mux.cool frames shared by VMess, VLESS multiplex, reverse and XUDP.

use bytes::{BufMut, Bytes};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::{AddressFamily, Destination, Network, Result, XrayError, xudp::GlobalID};

const MAX_METADATA: usize = 512;
pub const MAX_PACKET_SIZE: usize = 8192;
const DATA: u8 = 1;
const ERROR: u8 = 2;
const TCP: u8 = 1;
const UDP: u8 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SessionStatus {
    New = 1,
    Keep = 2,
    End = 3,
    KeepAlive = 4,
}

impl TryFrom<u8> for SessionStatus {
    type Error = XrayError;

    fn try_from(value: u8) -> Result<Self> {
        match value {
            1 => Ok(Self::New),
            2 => Ok(Self::Keep),
            3 => Ok(Self::End),
            4 => Ok(Self::KeepAlive),
            _ => Err(XrayError::Protocol(format!("unknown mux status {value}"))),
        }
    }
}

/// The two optional tails of a NEW frame share a wire position. Reverse carriers
/// parse source/local endpoints there; regular UDP carriers parse a global ID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameMetadata {
    pub SessionID: u16,
    pub SessionStatus: SessionStatus,
    pub Target: Option<Destination>,
    pub GlobalID: Option<GlobalID>,
    pub Source: Option<Destination>,
    pub Local: Option<Destination>,
    pub error: bool,
    /// `None` omits the data length. `Some(Bytes::new())` writes a zero length.
    pub data: Option<Bytes>,
}

fn put_destination(out: &mut Vec<u8>, dest: &Destination) -> Result<()> {
    out.push(match dest.Network {
        Network::TCP => TCP,
        Network::UDP => UDP,
    });
    dest.encode(AddressFamily::VlessStyle, out)
}

async fn destination(buf: &mut &[u8]) -> Result<Destination> {
    let network = match buf.read_u8().await? {
        TCP => Network::TCP,
        UDP => Network::UDP,
        n => return Err(XrayError::Protocol(format!("unknown mux network {n}"))),
    };
    Destination::read_from(buf, AddressFamily::VlessStyle, network).await
}

impl FrameMetadata {
    pub fn new(SessionID: u16, SessionStatus: SessionStatus) -> Self {
        Self {
            SessionID,
            SessionStatus,
            Target: None,
            GlobalID: None,
            Source: None,
            Local: None,
            error: false,
            data: None,
        }
    }

    fn encode_header(&self, out: &mut Vec<u8>) -> Result<()> {
        let prefix = out.len();
        out.put_u16(0);
        out.put_u16(self.SessionID);
        out.push(self.SessionStatus as u8);
        out.push((u8::from(self.data.is_some()) * DATA) | (u8::from(self.error) * ERROR));
        if self.SessionStatus == SessionStatus::New {
            let dest = self
                .Target
                .as_ref()
                .ok_or_else(|| XrayError::Protocol("mux NEW requires a target".into()))?;
            put_destination(out, dest)?;
            if let Some(id) = self.GlobalID {
                if dest.Network != Network::UDP
                    || self.data.is_none()
                    || self.Source.is_some()
                    || self.Local.is_some()
                {
                    return Err(XrayError::Protocol(
                        "invalid XUDP association metadata".into(),
                    ));
                }
                out.extend_from_slice(&id);
            } else if let Some(source) = &self.Source {
                put_destination(out, source)?;
                if let Some(local) = &self.Local {
                    put_destination(out, local)?;
                }
            } else if self.Local.is_some() {
                return Err(XrayError::Protocol(
                    "mux local endpoint requires source".into(),
                ));
            }
        } else if let Some(dest) = &self.Target
            && self.SessionStatus == SessionStatus::Keep
            && dest.Network == Network::UDP
        {
            put_destination(out, dest)?;
        }
        let meta_len = out.len() - prefix - 2;
        if meta_len > MAX_METADATA {
            return Err(XrayError::Protocol("mux metadata exceeds 512 bytes".into()));
        }
        out[prefix..prefix + 2].copy_from_slice(&(meta_len as u16).to_be_bytes());
        if let Some(data) = &self.data {
            self.check_size(data.len())?;
            out.put_u16(
                u16::try_from(data.len())
                    .map_err(|_| XrayError::Protocol("mux data exceeds 65535 bytes".into()))?,
            );
        }
        Ok(())
    }

    fn check_size(&self, size: usize) -> Result<()> {
        if size > MAX_PACKET_SIZE
            && self
                .Target
                .as_ref()
                .is_some_and(|t| t.Network == Network::UDP)
        {
            return Err(XrayError::Protocol("oversized mux datagram".into()));
        }
        Ok(())
    }

    /// Append a complete frame, preserving any earlier frames on failure.
    pub fn WriteTo(&self, out: &mut Vec<u8>) -> Result<()> {
        let prefix = out.len();
        if let Err(e) = self.encode_header(out) {
            out.truncate(prefix);
            return Err(e);
        }
        if let Some(data) = &self.data {
            out.extend_from_slice(data);
        }
        Ok(())
    }

    pub async fn write_to(&self, w: &mut (impl AsyncWrite + Unpin + ?Sized)) -> Result<()> {
        let mut header = Vec::with_capacity(32);
        self.encode_header(&mut header)?;
        w.write_all(&header).await?;
        if let Some(data) = &self.data {
            w.write_all(data).await?;
        }
        Ok(())
    }

    /// Read exactly one frame. A clean EOF between frames is `Closed`, while a
    /// partial length, endpoint or payload is an I/O error. Do not cancel mid-frame.
    pub async fn Unmarshal(
        r: &mut (impl AsyncRead + Unpin + ?Sized),
        reverse: bool,
    ) -> Result<Self> {
        let mut prefix = [0; 2];
        match r.read(&mut prefix).await? {
            0 => return Err(XrayError::Closed),
            1 => prefix[1] = r.read_u8().await?,
            _ => {}
        }
        let len = usize::from(u16::from_be_bytes(prefix));
        if !(4..=MAX_METADATA).contains(&len) {
            return Err(XrayError::Protocol(format!(
                "invalid mux metadata length {len}"
            )));
        }
        let mut storage = [0; MAX_METADATA];
        r.read_exact(&mut storage[..len]).await?;
        let mut meta = &storage[..len];
        let id = meta.read_u16().await?;
        let status = SessionStatus::try_from(meta.read_u8().await?)?;
        let options = meta.read_u8().await?;
        let has_data = options & DATA != 0;
        let mut frame = Self::new(id, status);
        frame.error = options & ERROR != 0;
        if status == SessionStatus::New {
            let target = destination(&mut meta).await?;
            if reverse {
                for field in [&mut frame.Source, &mut frame.Local] {
                    if meta.is_empty() || meta[0] == 0 {
                        break;
                    }
                    *field = Some(destination(&mut meta).await?);
                }
            } else if has_data && target.Network == Network::UDP {
                frame.GlobalID = meta.first_chunk().copied();
            }
            frame.Target = Some(target);
        } else if status == SessionStatus::Keep && meta.first() == Some(&UDP) {
            // Some peers append zero padding even when the frame has no address.
            frame.Target = Some(destination(&mut meta).await?);
        }
        if has_data {
            let len = usize::from(r.read_u16().await?);
            frame.check_size(len)?;
            let mut data = vec![0; len];
            r.read_exact(&mut data).await?;
            frame.data = Some(data.into());
        }
        Ok(frame)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn frame_endpoints() -> Result<()> {
        // proxy/vless/multiplex/frame_test.go: TestFrameEndpoints.
        let target = "000701000101bb020c6578616d706c652e74657374";
        let source = "010805017f000001";
        let local = "0213c40300000000000000000000000000000001";
        let mut frame = FrameMetadata::new(7, SessionStatus::New);
        frame.Target = Some("tcp:example.test:443".parse()?);
        for (i, expected) in [
            format!("0015{target}"),
            format!("001d{target}{source}"),
            format!("0031{target}{source}{local}"),
        ]
        .into_iter()
        .enumerate()
        {
            if i == 1 {
                frame.Source = Some("tcp:127.0.0.1:2053".parse()?);
            }
            if i == 2 {
                frame.Local = Some("udp:[::1]:5060".parse()?);
            }
            let mut bytes = vec![];
            frame.WriteTo(&mut bytes)?;
            assert_eq!(hex::encode(&bytes), expected);
            bytes.extend_from_slice(b"payload");
            let mut reader = &bytes[..];
            assert_eq!(FrameMetadata::Unmarshal(&mut reader, true).await?, frame);
            assert_eq!(reader, b"payload");
        }
        Ok(())
    }

    #[tokio::test]
    async fn interleaved_streams() -> Result<()> {
        let mut first = FrameMetadata::new(1, SessionStatus::New);
        first.Target = Some("tcp:example.com:80".parse()?);
        first.data = Some(Bytes::from_static(b"abcd"));
        let mut second = FrameMetadata::new(2, SessionStatus::New);
        second.Target = Some("tcp:127.0.0.1:8080".parse()?);
        let mut more = FrameMetadata::new(1, SessionStatus::Keep);
        more.data = Some(Bytes::from_static(b"efg"));
        let mut end = FrameMetadata::new(2, SessionStatus::End);
        end.error = true;
        let frames = [
            first,
            second,
            more,
            end,
            FrameMetadata::new(1, SessionStatus::End),
        ];
        let mut buf = vec![];
        for f in &frames {
            f.write_to(&mut buf).await?;
        }
        let mut reader = &buf[..];
        for expected in frames {
            assert_eq!(
                FrameMetadata::Unmarshal(&mut reader, false).await?,
                expected
            );
        }
        assert!(matches!(
            FrameMetadata::Unmarshal(&mut reader, false).await,
            Err(XrayError::Closed)
        ));
        Ok(())
    }

    #[tokio::test]
    async fn truncation_and_bad_metadata() {
        let bytes = b"\x00\x04\x00\x09\x02\x01\x00\x03abc";
        for n in 1..bytes.len() {
            assert!(
                matches!(FrameMetadata::Unmarshal(&mut &bytes[..n], false).await,
                Err(XrayError::Io(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof)
            );
        }
        for mut bad in [
            &b"\x02\x01"[..],
            b"\0\x03\0\0\0",
            b"\0\x04\0\0\x05\0",
            b"\0\x05\0\0\x01\0\x09",
            b"\0\x05\0\0\x02\0\x02",
        ] {
            assert!(FrameMetadata::Unmarshal(&mut bad, false).await.is_err());
        }
        let mut buf = vec![42];
        let invalid = FrameMetadata::new(1, SessionStatus::New);
        assert!(invalid.WriteTo(&mut buf).is_err());
        assert_eq!(buf, [42]);
    }
}
