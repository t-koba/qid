//! EAP-TLS (Type 13) method data and fragmentation.

use qid_core::error::{QidError, QidResult};

use crate::{EapCode, EapFrame, EapMethod};

const LENGTH_INCLUDED: u8 = 0x80;
const MORE_FRAGMENTS: u8 = 0x40;
const START: u8 = 0x20;
const EAP_TYPE_HEADER_LEN: usize = 5;
const FLAGS_FRAME_LEN: usize = EAP_TYPE_HEADER_LEN + 1;
const TOTAL_LEN_SIZE: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EapTlsPacket<'a> {
    Start,
    Ack,
    Data {
        total_len: Option<u32>,
        more_fragments: bool,
        data: &'a [u8],
    },
}

impl<'a> EapTlsPacket<'a> {
    pub fn parse(frame: &'a EapFrame, max_frame_size: usize) -> QidResult<Self> {
        let len = usize::from(frame.length);
        if len > max_frame_size
            || len.checked_sub(EAP_TYPE_HEADER_LEN) != Some(frame.method_data.len())
        {
            return Err(bad_request("invalid EAP-TLS frame length"));
        }
        if frame.method != Some(EapMethod::Tls) {
            return Err(bad_request("expected EAP-TLS Type 13"));
        }
        let (&flags, mut data) = frame
            .method_data
            .split_first()
            .ok_or_else(|| bad_request("missing EAP-TLS flags"))?;
        let packet = match flags {
            START if data.is_empty() => Self::Start,
            0 if data.is_empty() => Self::Ack,
            _ if flags & !(LENGTH_INCLUDED | MORE_FRAGMENTS) == 0 => {
                let total_len = if flags & LENGTH_INCLUDED != 0 {
                    let (length, rest) = data
                        .split_first_chunk::<TOTAL_LEN_SIZE>()
                        .ok_or_else(|| bad_request("missing EAP-TLS total length"))?;
                    data = rest;
                    Some(u32::from_be_bytes(*length))
                } else {
                    None
                };
                Self::Data {
                    total_len,
                    more_fragments: flags & MORE_FRAGMENTS != 0,
                    data,
                }
            }
            _ => return Err(bad_request("invalid EAP-TLS flags or Start payload")),
        };
        packet.validate(frame.code)?;
        Ok(packet)
    }

    pub fn encode(
        self,
        code: EapCode,
        identifier: u8,
        max_frame_size: usize,
    ) -> QidResult<EapFrame> {
        self.validate(code)?;
        let (mut flags, total_len, data) = match self {
            Self::Start => (START, None, &[][..]),
            Self::Ack => (0, None, &[][..]),
            Self::Data {
                total_len,
                more_fragments,
                data,
            } => (
                if more_fragments { MORE_FRAGMENTS } else { 0 },
                total_len,
                data,
            ),
        };
        if total_len.is_some() {
            flags |= LENGTH_INCLUDED;
        }
        let len = FLAGS_FRAME_LEN + TOTAL_LEN_SIZE * usize::from(total_len.is_some()) + data.len();
        let length = u16::try_from(len)
            .ok()
            .filter(|_| len <= max_frame_size)
            .ok_or_else(|| bad_request("EAP-TLS frame exceeds size limit"))?;
        let mut method_data = Vec::with_capacity(len - EAP_TYPE_HEADER_LEN);
        method_data.push(flags);
        if let Some(total_len) = total_len {
            method_data.extend_from_slice(&total_len.to_be_bytes());
        }
        method_data.extend_from_slice(data);
        Ok(EapFrame {
            code,
            identifier,
            length,
            method: Some(EapMethod::Tls),
            method_data,
        })
    }

    fn validate(self, code: EapCode) -> QidResult<()> {
        if !matches!(code, EapCode::Request | EapCode::Response) {
            return Err(bad_request("EAP-TLS requires Request or Response code"));
        }
        match self {
            Self::Start if code != EapCode::Request => {
                Err(bad_request("EAP-TLS Start requires Request code"))
            }
            Self::Data {
                total_len,
                more_fragments,
                data,
            } => {
                if data.is_empty() {
                    return Err(bad_request("empty EAP-TLS data fragment"));
                }
                if let Some(total_len) = total_len {
                    validate_length(data.len(), total_len as usize, more_fragments)?;
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }
}

/// Split nonempty TLS data into packets. The limit includes the whole EAP frame;
/// the caller assigns identifiers and paces the fragments using EAP ACKs.
pub fn fragment_message(
    message: &[u8],
    max_message_len: usize,
    max_frame_size: usize,
) -> QidResult<impl Iterator<Item = EapTlsPacket<'_>>> {
    if message.is_empty() || message.len() > max_message_len {
        return Err(bad_request("invalid EAP-TLS message size"));
    }
    let capacity = max_frame_size
        .min(usize::from(u16::MAX))
        .saturating_sub(FLAGS_FRAME_LEN);
    let mut total_len = if message.len() > capacity {
        if capacity <= TOTAL_LEN_SIZE {
            return Err(bad_request("EAP-TLS frame cannot fit a first fragment"));
        }
        Some(
            u32::try_from(message.len())
                .map_err(|_| bad_request("EAP-TLS total length overflow"))?,
        )
    } else {
        None
    };
    let mut rest = message;
    Ok(std::iter::from_fn(move || {
        if rest.is_empty() {
            return None;
        }
        let total_len = total_len.take();
        let overhead = TOTAL_LEN_SIZE * usize::from(total_len.is_some());
        let (data, tail) = rest.split_at(rest.len().min(capacity - overhead));
        rest = tail;
        Some(EapTlsPacket::Data {
            total_len,
            more_fragments: !rest.is_empty(),
            data,
        })
    }))
}

#[derive(Debug, PartialEq, Eq)]
pub enum EapTlsReassembly {
    Start,
    Ack,
    NeedAck,
    Message(Vec<u8>),
}

/// Reassembles one direction of an exchange. The caller handles identifiers,
/// retransmissions, and ACKs traveling in the opposite direction.
pub struct EapTlsReassembler {
    max_message_len: usize,
    max_frame_size: usize,
    pending: Option<PartialMessage>,
}

struct PartialMessage {
    code: EapCode,
    total_len: usize,
    data: Vec<u8>,
}

impl EapTlsReassembler {
    pub fn new(max_message_len: usize, max_frame_size: usize) -> Self {
        Self {
            max_message_len,
            max_frame_size,
            pending: None,
        }
    }

    /// An error discards the pending message; the caller must abort the exchange.
    pub fn push(&mut self, frame: &EapFrame) -> QidResult<EapTlsReassembly> {
        use EapTlsReassembly::{Ack, Message, NeedAck, Start};

        let pending = self.pending.take();
        let (total_len, more_fragments, data) =
            match EapTlsPacket::parse(frame, self.max_frame_size)? {
                EapTlsPacket::Start if pending.is_none() => return Ok(Start),
                EapTlsPacket::Ack if pending.is_none() => return Ok(Ack),
                EapTlsPacket::Data {
                    total_len,
                    more_fragments,
                    data,
                } => (total_len, more_fragments, data),
                _ => return Err(bad_request("expected an EAP-TLS continuation fragment")),
            };
        let mut pending = match pending {
            Some(pending) if total_len.is_none() && frame.code == pending.code => pending,
            Some(_) => return Err(bad_request("invalid EAP-TLS continuation fragment")),
            None if !more_fragments => {
                if data.len() > self.max_message_len {
                    return Err(bad_request("EAP-TLS message exceeds size limit"));
                }
                return Ok(Message(data.to_vec()));
            }
            None => {
                let total_len = total_len
                    .ok_or_else(|| bad_request("first EAP-TLS fragment requires total length"))?
                    as usize;
                if total_len > self.max_message_len {
                    return Err(bad_request("EAP-TLS message exceeds size limit"));
                }
                PartialMessage {
                    code: frame.code,
                    total_len,
                    data: Vec::new(),
                }
            }
        };
        let len = pending
            .data
            .len()
            .checked_add(data.len())
            .ok_or_else(|| bad_request("EAP-TLS data exceeds declared length"))?;
        validate_length(len, pending.total_len, more_fragments)?;
        if len > pending.data.capacity() {
            // Grow on received bytes, not on the peer's declaration alone.
            let capacity = (pending.data.capacity().saturating_mul(2))
                .max(len)
                .min(pending.total_len);
            pending
                .data
                .try_reserve_exact(capacity - pending.data.len())
                .map_err(|_| QidError::Internal {
                    message: "could not allocate EAP-TLS reassembly buffer".to_string(),
                })?;
        }
        pending.data.extend_from_slice(data);
        if more_fragments {
            self.pending = Some(pending);
            Ok(NeedAck)
        } else {
            Ok(Message(pending.data))
        }
    }
}

fn validate_length(len: usize, total_len: usize, more_fragments: bool) -> QidResult<()> {
    if (more_fragments && len < total_len) || (!more_fragments && len == total_len) {
        Ok(())
    } else {
        Err(bad_request("EAP-TLS data does not match declared length"))
    }
}

fn bad_request(message: &str) -> QidError {
    QidError::BadRequest {
        message: message.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse_eap_frame;
    use EapCode::{Request, Response};
    use EapTlsReassembly::{Message, NeedAck};

    fn frame(code: EapCode, method_data: &[u8]) -> EapFrame {
        EapFrame {
            code,
            identifier: 42,
            length: (EAP_TYPE_HEADER_LEN + method_data.len()) as u16,
            method: Some(EapMethod::Tls),
            method_data: method_data.to_vec(),
        }
    }

    #[test]
    fn start_and_ack_are_distinct_from_data() -> QidResult<()> {
        let mut receiver = EapTlsReassembler::new(0, 6);
        let start = EapTlsPacket::Start.encode(Request, 42, 6)?;
        assert_eq!(start, parse_eap_frame(&[1, 42, 0, 6, 13, 0x20])?);
        assert_eq!(receiver.push(&start)?, EapTlsReassembly::Start);
        assert!(EapTlsPacket::Start.encode(Response, 42, 6).is_err());
        for code in [Request, Response] {
            let ack = EapTlsPacket::Ack.encode(code, 42, 6)?;
            assert_eq!(ack, frame(code, &[0]));
            assert_eq!(receiver.push(&ack)?, EapTlsReassembly::Ack);
        }
        Ok(())
    }

    #[test]
    fn unfragmented_data_accepts_both_length_forms() -> QidResult<()> {
        let mut receiver = EapTlsReassembler::new(3, 13);
        for (total_len, wire) in [
            (None, &b"\x00abc"[..]),
            (Some(3), &b"\x80\0\0\0\x03abc"[..]),
        ] {
            let packet = EapTlsPacket::Data {
                total_len,
                more_fragments: false,
                data: b"abc",
            };
            let frame = frame(Response, wire);
            assert_eq!(packet.encode(Response, 42, 13)?, frame);
            assert_eq!(EapTlsPacket::parse(&frame, 13)?, packet);
            assert_eq!(receiver.push(&frame)?, Message(b"abc".to_vec()));
        }
        let frames = fragment_message(b"abc", 3, 9)?
            .map(|packet| packet.encode(Response, 42, 9))
            .collect::<QidResult<Vec<_>>>()?;
        assert_eq!(frames, [frame(Response, b"\x00abc")]);
        Ok(())
    }

    #[test]
    fn fragmented_round_trip_sets_length_and_more_only_when_needed() -> QidResult<()> {
        let data = b"abcdefghijklmn";
        let mut receiver = EapTlsReassembler::new(data.len(), 12);
        let frames = fragment_message(data, data.len(), 12)?
            .enumerate()
            .map(|(i, packet)| packet.encode(Request, i as u8, 12))
            .collect::<QidResult<Vec<_>>>()?;
        assert_eq!(frames.len(), 3);
        for (frame, payload) in frames.iter().zip([
            &b"\xc0\0\0\0\x0eab"[..],
            &b"\x40cdefgh"[..],
            &b"\x00ijklmn"[..],
        ]) {
            assert_eq!(frame.length, 12);
            assert_eq!(frame.method_data, payload);
        }
        assert_eq!(receiver.push(&frames[0])?, NeedAck);
        assert_eq!(receiver.push(&frames[1])?, NeedAck);
        assert_eq!(receiver.push(&frames[2])?, Message(data.to_vec()));
        Ok(())
    }

    #[test]
    fn rejects_invalid_frame_envelopes_and_packet_shapes() {
        let ack = frame(Request, &[0]);
        for invalid in [
            EapFrame {
                code: EapCode::Success,
                ..ack.clone()
            },
            EapFrame {
                method: Some(EapMethod::Identity),
                ..ack.clone()
            },
            EapFrame {
                length: 7,
                ..ack.clone()
            },
            EapFrame { length: 5, ..ack },
            frame(Response, &[0x20]),
        ] {
            assert!(EapTlsPacket::parse(&invalid, 32).is_err(), "{invalid:?}");
        }
        for payload in [
            &b""[..],            // no flags
            b"\x01",             // reserved
            b"\x20a",            // Start with data
            b"\x60",             // Start and M
            b"\xa0\0\0\0\0",     // Start and L
            b"\x80\0\0\0",       // truncated length
            b"\x40",             // empty M fragment
            b"\xc0\0\0\0\x01",   // empty L+M fragment
            b"\x80\0\0\0\0",     // not an ACK
            b"\x80\0\0\0\x02a",  // shorter than declared
            b"\x80\0\0\0\x01ab", // longer than declared
            b"\xc0\0\0\0\x01a",  // M but already at declared length
        ] {
            assert!(
                EapTlsPacket::parse(&frame(Request, payload), 32).is_err(),
                "{payload:?}"
            );
        }
        assert!(EapTlsPacket::Ack.encode(EapCode::Failure, 42, 6).is_err());
    }

    #[test]
    fn rejects_invalid_fragment_sequence() -> QidResult<()> {
        let mut receiver = EapTlsReassembler::new(4, 32);
        assert!(receiver.push(&frame(Request, b"\x40a")).is_err()); // first lacks L
        let first = frame(Request, b"\xc0\0\0\0\x04a");
        for invalid in [
            first.clone(),                        // repeated L+M
            frame(Request, b"\x80\0\0\0\x03bcd"), // repeated L on final
            frame(Request, b"\x00"),              // ACK instead of data
            frame(Request, b"\x20"),              // Start instead of data
            frame(Request, b"\x40"),              // no progress
            frame(Request, b"\x00bc"),            // short final
            frame(Request, b"\x00bcde"),          // overlong final
            frame(Request, b"\x40bcd"),           // exact length but M still set
            frame(Response, b"\x00bcd"),          // different direction
        ] {
            assert_eq!(receiver.push(&first)?, NeedAck);
            assert!(receiver.push(&invalid).is_err(), "{invalid:?}");
        }
        Ok(())
    }

    #[test]
    fn enforces_message_and_frame_limits_independently() -> QidResult<()> {
        let mut receiver = EapTlsReassembler::new(4, 11);
        let first = frame(Request, b"\xc0\0\0\0\x04a");
        assert_eq!(receiver.push(&first)?, NeedAck);
        assert_eq!(
            receiver.push(&frame(Request, b"\x00bcd"))?,
            Message(b"abcd".to_vec())
        );
        // Same frame size, but the declared message is one byte too large.
        assert!(receiver.push(&frame(Request, b"\xc0\0\0\0\x05a")).is_err());
        assert!(receiver.push(&frame(Request, b"\x00abcde")).is_err());
        assert!(receiver.push(&frame(Request, b"\x80\0\0\0\x02ab")).is_err());
        assert!(fragment_message(b"abcde", 4, 11).is_err());
        assert!(fragment_message(b"", 4, 11).is_err());
        assert!(fragment_message(b"abcde", 5, 10).is_err());
        let frames = fragment_message(b"abcdef", 6, 11)?
            .map(|packet| packet.encode(Request, 42, 11))
            .collect::<QidResult<Vec<_>>>()?;
        assert_eq!(
            frames,
            [
                frame(Request, b"\xc0\0\0\0\x06a"),
                frame(Request, b"\x00bcdef")
            ]
        );
        assert!(EapTlsPacket::Ack.encode(Request, 42, 5).is_err());
        Ok(())
    }

    #[test]
    fn eap_length_field_limits_frames_even_with_a_larger_caller_limit() -> QidResult<()> {
        let limit = usize::from(u16::MAX) + 1;
        let message = vec![0xab; limit - FLAGS_FRAME_LEN];
        assert!(
            EapTlsPacket::Data {
                total_len: None,
                more_fragments: false,
                data: &message
            }
            .encode(Response, 42, limit)
            .is_err()
        );
        let frames = fragment_message(&message, message.len(), limit)?
            .map(|packet| packet.encode(Response, 42, limit))
            .collect::<QidResult<Vec<_>>>()?;
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0].length, u16::MAX);
        Ok(())
    }
}
