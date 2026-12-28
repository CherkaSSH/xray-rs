use super::{Rpc, Services, proto::*};
use tonic::Status;

fn not_found(name: &str) -> Box<Status> {
    Box::new(Status::not_found(format!("{name} not found.")))
}

impl Services {
    pub(super) async fn get_stats(&self, req: GetStatsRequest) -> Rpc<GetStatsResponse> {
        let value = self
            .stats
            .get(&req.name, req.reset)
            .ok_or_else(|| not_found(&req.name))?;
        Ok(GetStatsResponse {
            stat: Some(Stat {
                name: req.name,
                value,
            }),
        })
    }
    pub(super) async fn query_stats(&self, req: QueryStatsRequest) -> Rpc<QueryStatsResponse> {
        let stat = self
            .stats
            .query(&req.pattern, req.reset)
            .into_iter()
            .map(|(name, value)| Stat { name, value })
            .collect();
        Ok(QueryStatsResponse { stat })
    }
    fn online_email<'a>(&self, name: &'a str) -> Rpc<&'a str> {
        name.strip_prefix("user>>>")
            .and_then(|s| s.strip_suffix(">>>online"))
            .filter(|email| self.stats.has_online_map(email))
            .ok_or_else(|| not_found(name))
    }
    pub(super) async fn online(&self, req: GetStatsRequest) -> Rpc<GetStatsResponse> {
        let value = self.stats.online_count(self.online_email(&req.name)?) as i64;
        Ok(GetStatsResponse {
            stat: Some(Stat {
                name: req.name,
                value,
            }),
        })
    }
    pub(super) async fn online_ips(
        &self,
        req: GetStatsRequest,
    ) -> Rpc<GetStatsOnlineIpListResponse> {
        let ips = self
            .stats
            .online_ips(self.online_email(&req.name)?)
            .into_iter()
            .map(|(ip, t)| (ip.to_string(), t))
            .collect();
        Ok(GetStatsOnlineIpListResponse {
            name: req.name,
            ips,
        })
    }
    pub(super) async fn online_users(
        &self,
        _: GetAllOnlineUsersRequest,
    ) -> Rpc<GetAllOnlineUsersResponse> {
        Ok(GetAllOnlineUsersResponse {
            users: self
                .stats
                .GetAllOnlineUsers()
                .into_iter()
                .map(|email| format!("user>>>{email}>>>online"))
                .collect(),
        })
    }
    pub(super) async fn users_stats(
        &self,
        req: GetUsersStatsRequest,
    ) -> Rpc<GetUsersStatsResponse> {
        let mut users = Vec::new();
        for email in self.stats.GetAllOnlineUsers() {
            let addresses = self.stats.online_ips(&email);
            if addresses.is_empty() {
                continue;
            }
            let ips = addresses
                .into_iter()
                .map(|(ip, last_seen)| OnlineIpEntry {
                    ip: ip.to_string(),
                    last_seen,
                })
                .collect();
            let traffic = req.include_traffic.then(|| {
                let counter = |dir| {
                    self.stats
                        .get(&format!("user>>>{email}>>>traffic>>>{dir}"), req.reset)
                        .unwrap_or_default()
                };
                TrafficUserStat {
                    uplink: counter("uplink"),
                    downlink: counter("downlink"),
                }
            });
            users.push(UserStat {
                email,
                ips,
                traffic,
            });
        }
        Ok(GetUsersStatsResponse { users })
    }
    pub(super) async fn sys_stats(&self, _: SysStatsRequest) -> Rpc<SysStatsResponse> {
        let memory = crate::metrics::process_memory();
        let runtime = tokio::runtime::Handle::current().metrics();
        // Rust has no GC: NumGC and PauseTotalNs stay zero. Cumulative
        // TotalAlloc/Mallocs/Frees/LiveObjects have no /proc equivalent.
        Ok(SysStatsResponse {
            num_goroutine: runtime.num_alive_tasks().try_into().unwrap_or(u32::MAX),
            num_gc: 0,
            alloc: memory.rss,
            total_alloc: 0,
            sys: memory.vsize,
            mallocs: 0,
            frees: 0,
            live_objects: 0,
            pause_total_ns: 0,
            uptime: self
                .started
                .elapsed()
                .as_secs()
                .try_into()
                .unwrap_or(u32::MAX),
        })
    }
}
