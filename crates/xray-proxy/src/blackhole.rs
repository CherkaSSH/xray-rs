//! Legacy blackhole is a zero-delay, unconditional Freedom block in Xray 26.
use crate::{
    OutboundHandler, ProxyBuildContext, SessionContext,
    loopback::{tcp_pipe, udp_pipe},
};
use async_trait::async_trait;
use base64::{Engine, engine::general_purpose::STANDARD};
use bytes::Bytes;
use rand::Rng;
use std::{sync::Arc, time::Duration};
use tokio::{
    io::{self, AsyncWriteExt},
    time::{sleep, timeout},
};
use xray_common::{
    BoxedStream, Destination, PacketConn, Result, UdpPacket, XrayError,
    log::{FormatGoDuration, RecordGeneral, Severity},
};
use xray_config::{BlackholeConfig, Int32Range, OutboundDetourConfig, ReplyConfig};

const HTTP_403: &[u8] = b"HTTP/1.1 403 Forbidden\r\nCache-Control: max-age=3600, public\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";

pub fn build_outbound(
    cfg: &OutboundDetourConfig,
    _: &ProxyBuildContext,
) -> Result<Arc<dyn OutboundHandler>> {
    let settings: BlackholeConfig = cfg.settings_as()?;
    Ok(Arc::new(Blackhole {
        tag: cfg.Tag.clone(),
        block: Block::new(Some(Int32Range::default()), "none", settings.Response)?,
    }))
}

struct Blackhole {
    tag: String,
    block: Block,
}

#[derive(Clone, Copy)]
enum Level {
    None,
    Debug,
    Info,
    Warning,
    Error,
}

#[derive(Clone)]
pub(super) struct Block {
    delay: Int32Range,
    level: Level,
    reply: Bytes,
}

impl Block {
    pub(super) fn new(
        delay: Option<Int32Range>,
        level: &str,
        reply: Option<ReplyConfig>,
    ) -> Result<Self> {
        let delay = delay.unwrap_or(Int32Range { From: 30, To: 90 });
        if delay.From < 0 {
            return Err(XrayError::Config("negative firewall delay".into()));
        }
        let level = match level.to_ascii_lowercase().as_str() {
            "none" => Level::None,
            "debug" => Level::Debug,
            "" | "info" => Level::Info,
            "warning" => Level::Warning,
            "error" => Level::Error,
            _ => return Err(XrayError::Config("invalid firewall log level".into())),
        };
        let reply = reply.unwrap_or_default();
        let reply = match reply.Type.to_ascii_lowercase().as_str() {
            "" | "none" => Bytes::new(),
            "http" => Bytes::from_static(HTTP_403),
            "custom" => STANDARD
                .decode(reply.CustomResponseData)
                .map_err(|e| XrayError::Config(format!("invalid custom reply: {e}")))?
                .into(),
            _ => return Err(XrayError::Config("invalid firewall reply".into())),
        };
        Ok(Self {
            delay,
            level,
            reply,
        })
    }

    fn duration(&self, dest: &Destination) -> Duration {
        let seconds = rand::thread_rng().gen_range(self.delay.From..=self.delay.To);
        let duration = Duration::from_secs(seconds as u64);
        let severity = match self.level {
            Level::None => None,
            Level::Debug => Some(Severity::Debug),
            Level::Info => Some(Severity::Info),
            Level::Warning => Some(Severity::Warning),
            Level::Error => Some(Severity::Error),
        };
        if let Some(severity) = severity {
            RecordGeneral(
                severity,
                xray_common::log::CurrentSessionID(),
                "proxy/blackhole",
                &format!(
                    "target blocked by a firewall rule: {dest}, blackholing connection for {}",
                    FormatGoDuration(duration)
                ),
            );
        }
        duration
    }

    pub(super) async fn tcp(&self, dest: &Destination, mut stream: BoxedStream) -> Result<()> {
        let duration = self.duration(dest);
        if !self.reply.is_empty() {
            stream.write_all(&self.reply).await?;
            stream.flush().await?;
            sleep(Duration::from_secs(1)).await;
        }
        if !duration.is_zero() {
            let _ = timeout(duration, io::copy(&mut stream, &mut io::sink())).await;
        }
        stream.shutdown().await?;
        Ok(())
    }

    pub(super) async fn udp(
        &self,
        dest: &Destination,
        mut conn: Box<dyn PacketConn>,
    ) -> Result<()> {
        let duration = self.duration(dest);
        if !self.reply.is_empty() {
            conn.write_packet(UdpPacket {
                payload: self.reply.clone(),
                source: dest.socket_addr(),
                destination: dest.clone(),
            })
            .await?;
            sleep(Duration::from_secs(1)).await;
        }
        if !duration.is_zero() {
            let _ = timeout(duration, async {
                while conn.read_packet().await.is_ok() {}
            })
            .await;
        }
        conn.close().await
    }

    pub(super) fn tcp_endpoint(&self, dest: Destination) -> BoxedStream {
        let block = self.clone();
        tcp_pipe(move |stream| async move { block.tcp(&dest, stream).await })
    }

    pub(super) fn udp_endpoint(&self, dest: Destination) -> Box<dyn PacketConn> {
        let block = self.clone();
        udp_pipe(move |conn| async move { block.udp(&dest, conn).await })
    }
}

#[async_trait]
impl OutboundHandler for Blackhole {
    fn tag(&self) -> &str {
        &self.tag
    }
    async fn handle_tcp(&self, ctx: SessionContext, stream: BoxedStream) -> Result<()> {
        self.block.tcp(&ctx.destination, stream).await
    }
    async fn handle_udp(&self, ctx: SessionContext, conn: Box<dyn PacketConn>) -> Result<()> {
        self.block.udp(&ctx.destination, conn).await
    }
    async fn dial_tcp(&self, dest: &Destination) -> Result<BoxedStream> {
        Ok(self.block.tcp_endpoint(dest.clone()))
    }
    async fn dial_udp(&self, dest: &Destination) -> Result<Box<dyn PacketConn>> {
        Ok(self.block.udp_endpoint(dest.clone()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    #[tokio::test]
    async fn block_delay_keeps_the_stream_open_but_exits_on_peer_eof() -> Result<()> {
        let dest = "tcp:blocked.invalid:443".parse()?;
        let block = Block::new(Some(Int32Range { From: 1, To: 1 }), "none", None)?;
        let mut io = block.tcp_endpoint(dest);
        io.write_all(b"discarded").await?;
        assert!(
            timeout(Duration::from_millis(20), io.read_u8())
                .await
                .is_err()
        );
        io.shutdown().await?;
        assert_eq!(
            timeout(Duration::from_millis(500), io.read(&mut [0]))
                .await
                .unwrap()?,
            0
        );
        Ok(())
    }

    #[tokio::test]
    async fn firewall_reply() -> Result<()> {
        let dest: Destination = "tcp:127.0.0.1:80".parse()?;
        let custom = "custom response".repeat(8192);
        for (kind, expected) in [
            ("", &b""[..]),
            ("none", b""),
            ("http", HTTP_403),
            ("custom", custom.as_bytes()),
        ] {
            let reply = (!kind.is_empty()).then(|| ReplyConfig {
                Type: kind.into(),
                CustomResponseData: STANDARD.encode(custom.as_bytes()),
            });
            let mut stream =
                Block::new(Some(Int32Range::default()), "none", reply)?.tcp_endpoint(dest.clone());
            if expected.is_empty() {
                assert_eq!(stream.read(&mut [0]).await?, 0);
            } else {
                let mut actual = vec![0; expected.len()];
                stream.read_exact(&mut actual).await?;
                assert_eq!(actual, expected);
                if kind == "http" {
                    assert!(actual.starts_with(b"HTTP/1.1 403 Forbidden\r\n"));
                }
            }
        }
        Ok(())
    }
}
