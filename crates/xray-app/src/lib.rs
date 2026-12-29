#[cfg(feature = "singbox")]
pub mod clash_api;
#[cfg(feature = "commander")]
pub mod commander;
pub mod dispatcher;
pub mod dns;
#[cfg(feature = "lua")]
pub mod dns_lua;
pub mod fakedns;
#[cfg(feature = "extra-apps")]
pub mod geodata;
pub mod instance;
pub mod log;
#[cfg(feature = "extra-apps")]
pub mod metrics;
#[cfg(feature = "extra-apps")]
pub mod observatory;
#[cfg(not(feature = "extra-apps"))]
pub mod observatory {
    use std::sync::Arc;
    use tokio_util::sync::CancellationToken;
    use xray_common::{Result, XrayError};
    use xray_config::{BurstObservatoryConfig, ObservatoryConfig};
    use xray_proxy::Dispatcher;

    #[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
    pub struct HealthPingMeasurementResult {
        pub All: u64,
        pub Fail: u64,
        pub Deviation: u64,
        pub Average: u64,
        pub Max: u64,
        pub Min: u64,
    }

    #[derive(Default)]
    pub struct Observer(());

    impl Observer {
        pub fn set_tags(&self, _tags: Arc<[String]>) {}

        pub fn measurement(&self, _tag: &str) -> Option<(bool, u64, Option<HealthPingMeasurementResult>)> {
            None
        }

        pub fn delay_ms(&self, _tag: &str) -> Option<u64> {
            None
        }

        pub fn Start(
            self: &Arc<Self>,
            _cfg: &ObservatoryConfig,
            _dialer: Arc<dyn Dispatcher>,
            _cancel: CancellationToken,
        ) -> Result<()> {
            Err(XrayError::Unsupported(
                "observatory disabled in minimal router build".into(),
            ))
        }

        pub fn start_burst(
            self: &Arc<Self>,
            _cfg: &BurstObservatoryConfig,
            _dialer: Arc<dyn Dispatcher>,
            _cancel: CancellationToken,
        ) -> Result<()> {
            Err(XrayError::Unsupported(
                "burstObservatory disabled in minimal router build".into(),
            ))
        }
    }
}
pub mod policy;
pub mod registry;
pub mod router;
pub mod router_lua;
pub mod stats;

pub use dns::DNS;
pub use fakedns::HolderMulti;
pub use instance::Instance;
#[cfg(feature = "extra-apps")]
pub use metrics::MetricsHandler;
pub use observatory::Observer;
pub use router::Router;
use xray_common::{MemoryUser, Result};
use xray_config::{InboundDetourConfig, OutboundDetourConfig};

#[derive(Clone, Debug)]
pub struct InboundSummary {
    pub tag: String,
    pub protocol: String,
    pub config: InboundDetourConfig,
}
#[async_trait::async_trait]
pub trait CommanderControl: Send + Sync + 'static {
    async fn add_inbound(&self, cfg: InboundDetourConfig) -> Result<()>;
    async fn remove_inbound(&self, tag: &str) -> Result<()>;
    async fn list_inbounds(&self, only_user_inbounds: bool) -> Vec<InboundSummary>;
    async fn add_outbound(&self, cfg: OutboundDetourConfig) -> Result<()>;
    async fn remove_outbound(&self, tag: &str) -> Result<()>;
    async fn list_outbounds(&self) -> Vec<String>;
    /// ListOutbounds carries typed sender and proxy settings, not just tags.
    async fn outbound_configs(&self) -> Vec<OutboundDetourConfig>;
    async fn restart_logger(&self) -> Result<()>;
    async fn alter_inbound_add_user(&self, tag: &str, user: MemoryUser) -> Result<()>;
    async fn alter_inbound_remove_user(&self, tag: &str, email: &str) -> Result<()>;
    async fn inbound_users(&self, tag: &str) -> Result<Vec<MemoryUser>>;
}
