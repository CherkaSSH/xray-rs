#![allow(non_snake_case, non_camel_case_types, non_upper_case_globals)]
//! IPv4 header checksum helper.

/// Calculate the IPv4 header checksum over `header`, skipping the checksum field.
pub fn calculateIPv4Checksum(header: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < header.len() {
        if i != 10 {
            sum += u32::from(u16::from_be_bytes([header[i], header[i + 1]]));
        }
        i += 2;
    }
    while (sum >> 16) > 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}
