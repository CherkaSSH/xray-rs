use tonic::Status;

use super::{Rpc, Services, proto::*};

fn convert_health_ping(
    value: crate::observatory::HealthPingMeasurementResult,
) -> HealthPingMeasurementResult {
    HealthPingMeasurementResult {
        all: value.All as i64,
        fail: value.Fail as i64,
        deviation: value.Deviation as i64,
        average: value.Average as i64,
        max: value.Max as i64,
        min: value.Min as i64,
    }
}

impl Services {
    pub(super) async fn get_outbound_status(
        &self,
        _: GetOutboundStatusRequest,
    ) -> Rpc<GetOutboundStatusResponse> {
        let observatory = self.observatory.as_ref().ok_or_else(|| {
            Box::new(Status::failed_precondition(
                "observatory service requires an observatory",
            ))
        })?;
        let status = observatory
            .snapshot()
            .into_values()
            .map(|status| OutboundStatus {
                alive: status.Alive,
                delay: status.Delay as i64,
                last_error_reason: status.LastErrorReason,
                outbound_tag: status.OutboundTag,
                last_seen_time: status.LastSeenTime as i64,
                last_try_time: status.LastTryTime as i64,
                health_ping: status.HealthPing.map(convert_health_ping),
            })
            .collect();
        Ok(GetOutboundStatusResponse {
            status: Some(ObservationResult { status }),
        })
    }
}
