#![allow(non_snake_case, non_camel_case_types, non_upper_case_globals)]
//! ADDRESS_REQUEST handling. Ported from `connectip/address.go`.

use super::capsule::{
    AddressAssignCapsule, AddressRequestCapsule, AddressRequestID, AssignedAddress, rejected_prefix,
};
use super::conn::Conn;
use ipnet::IpNet;
use std::sync::atomic::{AtomicBool, Ordering};
use xray_common::{Result, XrayError};

#[derive(Clone)]
pub struct AddressRequest {
    pub Prefixes: Vec<IpNet>,
    ids: Vec<AddressRequestID>,
    conn: Conn,
    responded: std::sync::Arc<AtomicBool>,
}

pub(crate) fn new_address_request(conn: Conn, requested: &AddressRequestCapsule) -> AddressRequest {
    AddressRequest {
        Prefixes: requested.Prefixes.clone(),
        ids: requested.RequestIDs.clone(),
        conn,
        responded: std::sync::Arc::new(AtomicBool::new(false)),
    }
}

fn err(msg: impl Into<String>) -> XrayError {
    XrayError::Protocol(msg.into())
}

impl AddressRequest {
    /// Answer the peer's address request. `None` assignments are represented as
    /// the rejected all-zero prefix of the requested address family.
    pub fn Respond(&self, assignments: &[Option<IpNet>], additional: &[IpNet]) -> Result<()> {
        if assignments.len() != self.ids.len() {
            return Err(err(format!(
                "connect-ip: expected {} address assignments, got {}",
                self.ids.len(),
                assignments.len()
            )));
        }
        let mut capsule = AddressAssignCapsule {
            AssignedAddresses: Vec::with_capacity(assignments.len() + additional.len()),
        };
        for (i, assignment) in assignments.iter().enumerate() {
            let prefix = match assignment {
                Some(prefix) => {
                    if prefix.addr() != prefix.network() {
                        return Err(err(format!(
                            "connect-ip: invalid assigned prefix {i}: {prefix}"
                        )));
                    }
                    *prefix
                }
                None => rejected_prefix(self.Prefixes[i].addr().is_ipv4()),
            };
            capsule.AssignedAddresses.push(AssignedAddress {
                RequestID: self.ids[i],
                IPPrefix: prefix,
            });
        }
        for (i, prefix) in additional.iter().enumerate() {
            if prefix.addr() != prefix.network() {
                return Err(err(format!(
                    "connect-ip: invalid additional prefix {i}: {prefix}"
                )));
            }
            capsule.AssignedAddresses.push(AssignedAddress {
                RequestID: 0,
                IPPrefix: *prefix,
            });
        }
        if self.responded.swap(true, Ordering::SeqCst) {
            return Err(err("connect-ip: address request already answered"));
        }
        let restrict_peer = capsule.AssignedAddresses.iter().any(|a| !a.Rejected());
        if let Err(error) = self.conn.send_address_assignment(&capsule, restrict_peer) {
            self.responded.store(false, Ordering::SeqCst);
            return Err(error);
        }
        Ok(())
    }
}
