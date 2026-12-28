//! Trojan over the configured stream transport. UDP datagrams share one stream.
mod inbound;
mod outbound;
mod protocol;

use crate::{InboundHandler, OutboundHandler, ProxyBuildContext};
use std::sync::Arc;
use xray_common::Result;
use xray_config::{InboundDetourConfig, OutboundDetourConfig};

pub fn NewServer(
    cfg: &InboundDetourConfig,
    _ctx: &ProxyBuildContext,
) -> Result<Arc<dyn InboundHandler>> {
    Ok(Arc::new(inbound::Inbound::new(cfg)?))
}

pub fn NewClient(
    cfg: &OutboundDetourConfig,
    ctx: &ProxyBuildContext,
) -> Result<Arc<dyn OutboundHandler>> {
    Ok(Arc::new(outbound::Outbound::new(cfg, ctx)?))
}
