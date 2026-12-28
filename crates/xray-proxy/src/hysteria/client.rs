#![allow(non_snake_case, non_camel_case_types, non_upper_case_globals)]
use async_trait::async_trait;
use std::sync::Arc;

use tokio::io::AsyncWriteExt;
use xray_common::{
    Address, BoxedStream, Destination, Network, PacketConn, Result, XrayError,
    log::{CurrentSessionID, RecordGeneral, Severity},
};
use xray_transport::Dialer;

use super::protocol::{ReadTCPResponse, UDPReader, UDPWriter, UdpTunnelConn, WriteTCPRequest};
use crate::{OutboundHandler, SessionContext};

pub struct Client {
    tag: String,
    address: Address,
    port: u16,
    transport: Arc<dyn Dialer>,
}

impl Client {
    pub(super) fn new(
        tag: String,
        address: Address,
        port: u16,
        transport: Arc<dyn Dialer>,
    ) -> Self {
        Self {
            tag,
            address,
            port,
            transport,
        }
    }

    fn server(&self, network: Network) -> Destination {
        Destination {
            Network: network,
            Address: self.address.clone(),
            Port: self.port,
        }
    }
}

fn log_general(severity: Severity, caller: &str, content: &str) {
    RecordGeneral(severity, CurrentSessionID(), caller, content);
}

#[async_trait]
impl OutboundHandler for Client {
    fn tag(&self) -> &str {
        &self.tag
    }

    async fn handle_tcp(&self, ctx: SessionContext, mut stream: BoxedStream) -> Result<()> {
        let target = &ctx.destination;
        let net = match target.Network {
            Network::TCP => "tcp",
            Network::UDP => "udp",
        };
        log_general(
            Severity::Info,
            "proxy/hysteria/client",
            &format!(
                "tunneling request to {target} via {net}:{}",
                self.server(Network::TCP).NetAddr()
            ),
        );
        let mut remote = self.dial_tcp(&ctx.destination).await?;
        xray_common::copy_bidirectional_adaptive(&mut stream, &mut remote).await?;
        Ok(())
    }

    async fn dial_tcp(&self, dest: &Destination) -> Result<BoxedStream> {
        let server = self.server(Network::TCP);
        let mut stream = self.transport.Dial(&server).await?;
        WriteTCPRequest(&mut stream, &dest.NetAddr()).await?;
        stream.flush().await?;
        let (ok, msg) = ReadTCPResponse(&mut stream).await?;
        if !ok {
            return Err(XrayError::Protocol(if msg.is_empty() {
                "connection rejected".into()
            } else {
                msg
            }));
        }
        Ok(stream)
    }

    async fn dial_udp(&self, dest: &Destination) -> Result<Box<dyn PacketConn>> {
        let server = self.server(Network::UDP);
        let stream = self.transport.Dial(&server).await?;
        let (read_half, write_half) = tokio::io::split(stream);
        Ok(Box::new(UdpTunnelConn::new(
            UDPReader::new(read_half),
            UDPWriter::new(write_half, dest.NetAddr()),
            None,
        )))
    }
}
