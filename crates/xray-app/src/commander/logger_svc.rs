use super::{
    Rpc, Services, failure,
    proto::{RestartLoggerRequest, RestartLoggerResponse},
};

impl Services {
    pub(super) async fn restart_logger(
        &self,
        _: RestartLoggerRequest,
    ) -> Rpc<RestartLoggerResponse> {
        self.control.restart_logger().await.map_err(failure)?;
        Ok(RestartLoggerResponse {})
    }
}
