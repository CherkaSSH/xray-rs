use bytes::{Buf, BufMut};

pub(super) const DATA_HEADER: usize = 18;
pub(super) const MAX_ACK: usize = 128;

#[derive(Debug, PartialEq)]
pub(super) struct Segment<'a> {
    pub conv: u16,
    pub close: bool,
    pub body: Body<'a>,
}

#[derive(Debug, PartialEq, Clone, Copy)]
pub(super) enum Body<'a> {
    Ack {
        window: u32,
        next: u32,
        timestamp: u32,
        // Network-order u32s. Borrow the list directly from the datagram.
        numbers: &'a [u8],
    },
    Data {
        timestamp: u32,
        number: u32,
        sending_next: u32,
        data: &'a [u8],
    },
    Control {
        terminate: bool,
        sending_next: u32,
        receiving_next: u32,
        rto: u32,
    },
}

impl<'a> Segment<'a> {
    // Xray permits several segments in a datagram. Malformed trailing data
    // must not invalidate an already decoded segment.
    pub fn parse(packet: &mut &'a [u8]) -> Option<Self> {
        let mut b = *packet;
        if b.len() < 4 {
            return None;
        }
        let conv = b.get_u16();
        let cmd = b.get_u8();
        let close = b.get_u8() & 1 != 0;
        let body = match cmd {
            0 if b.len() >= 13 => {
                let window = b.get_u32();
                let next = b.get_u32();
                let timestamp = b.get_u32();
                let len = usize::from(b.get_u8()) * 4;
                let numbers = b.split_off(..len)?;
                Body::Ack {
                    window,
                    next,
                    timestamp,
                    numbers,
                }
            }
            1 if b.len() >= 15 => {
                let timestamp = b.get_u32();
                let number = b.get_u32();
                let sending_next = b.get_u32();
                let len = usize::from(b.get_u16());
                let data = b.split_off(..len)?;
                Body::Data {
                    timestamp,
                    number,
                    sending_next,
                    data,
                }
            }
            2 | 3 if b.len() >= 12 => Body::Control {
                terminate: cmd == 2,
                sending_next: b.get_u32(),
                receiving_next: b.get_u32(),
                rto: b.get_u32(),
            },
            _ => return None,
        };
        *packet = b;
        Some(Self { conv, close, body })
    }

    pub fn write(&self, out: &mut Vec<u8>) {
        out.put_u16(self.conv);
        out.put_u8(match self.body {
            Body::Ack { .. } => 0,
            Body::Data { .. } => 1,
            Body::Control {
                terminate: true, ..
            } => 2,
            Body::Control {
                terminate: false, ..
            } => 3,
        });
        out.put_u8(u8::from(self.close));
        match self.body {
            Body::Ack {
                window,
                next,
                timestamp,
                numbers,
            } => {
                out.put_u32(window);
                out.put_u32(next);
                out.put_u32(timestamp);
                out.put_u8((numbers.len() / 4) as u8);
                out.extend_from_slice(numbers);
            }
            Body::Data {
                timestamp,
                number,
                sending_next,
                data,
            } => {
                out.put_u32(timestamp);
                out.put_u32(number);
                out.put_u32(sending_next);
                out.put_u16(data.len() as u16);
                out.extend_from_slice(data);
            }
            Body::Control {
                sending_next,
                receiving_next,
                rto,
                ..
            } => {
                out.put_u32(sending_next);
                out.put_u32(receiving_next);
                out.put_u32(rto);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(segment: Segment<'_>, wire: &[u8]) {
        let mut encoded = vec![];
        segment.write(&mut encoded);
        assert_eq!(encoded, wire);
        let mut input = wire;
        assert_eq!(Segment::parse(&mut input), Some(segment));
        assert!(input.is_empty());
        for end in 0..wire.len() {
            assert!(Segment::parse(&mut &wire[..end]).is_none());
        }
    }

    #[test]
    fn data_and_one_byte_data() {
        for data in [b"abcd".as_slice(), b"a"] {
            let mut wire = vec![
                0,
                1,
                1,
                0,
                0,
                0,
                0,
                3,
                0,
                0,
                0,
                4,
                0,
                0,
                0,
                5,
                0,
                data.len() as u8,
            ];
            wire.extend_from_slice(data);
            check(
                Segment {
                    conv: 1,
                    close: false,
                    body: Body::Data {
                        timestamp: 3,
                        number: 4,
                        sending_next: 5,
                        data,
                    },
                },
                &wire,
            );
        }
    }

    #[test]
    fn ack_and_command() {
        let ack = [
            0, 1, 0, 0, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 10, 5, 0, 0, 0, 1, 0, 0, 0, 3, 0, 0, 0, 5,
            0, 0, 0, 7, 0, 0, 0, 9,
        ];
        check(
            Segment {
                conv: 1,
                close: false,
                body: Body::Ack {
                    window: 2,
                    next: 3,
                    timestamp: 10,
                    numbers: &ack[17..],
                },
            },
            &ack,
        );
        check(
            Segment {
                conv: 1,
                close: true,
                body: Body::Control {
                    terminate: false,
                    sending_next: 11,
                    receiving_next: 13,
                    rto: 15,
                },
            },
            &[0, 1, 3, 1, 0, 0, 0, 11, 0, 0, 0, 13, 0, 0, 0, 15],
        );
    }

    #[test]
    fn packet_reader() {
        for mut invalid in [&[][..], &[1][..]] {
            assert!(Segment::parse(&mut invalid).is_none());
        }
        let mut wire = vec![];
        for conv in [7, 9] {
            Segment {
                conv,
                close: false,
                body: Body::Control {
                    terminate: true,
                    sending_next: 0,
                    receiving_next: 0,
                    rto: 100,
                },
            }
            .write(&mut wire);
        }
        wire.push(0);
        let mut packet = wire.as_slice();
        assert_eq!(Segment::parse(&mut packet).unwrap().conv, 7);
        assert_eq!(Segment::parse(&mut packet).unwrap().conv, 9);
        assert!(Segment::parse(&mut packet).is_none());
    }
}
