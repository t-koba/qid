//! qid-network: Network-AAA profile (RADIUS / EAP / TACACS+).
#![forbid(unsafe_code)]
//!
//! Implements the request/response packet format and message
//! authentication for the three protocols called out in INTEROP §3's
//! network-aaa profile:
//!
//!   * RADIUS (RFC 2865) — UDP transport, shared-secret authenticators.
//!   * EAP (RFC 3748) — generic frame used inside RADIUS (RFC 3579).
//!   * TACACS+ (RFC 8907) — TCP transport, per-session MD5 hashing.
//!
//! This crate is intentionally implementation-light: it provides the
//! wire format, MAC computation, and request encoding helpers needed by
//! the network-aaa adapter. The UDP/TCP transport itself is owned by
//! the calling adapter so the connector can be plumbed into the
//! existing `qid-worker` and `qid-proxy` infrastructure.

use hmac::{Hmac, Mac};
use md5::{Digest, Md5};
use qid_core::error::{QidError, QidResult};

#[cfg(feature = "quic")]
pub mod quic;

pub mod capport;
#[cfg(feature = "radius-tls")]
pub mod eap_tls;
#[cfg(feature = "radius-tls")]
pub mod radius_eap_tls;
pub mod radius_tls;
pub mod radius_udp;
pub mod radius_v11;
pub mod server;
pub mod tacacs;
pub use server::{AccountingLineSink, StdoutAccountingLineSink};
pub use tacacs::{
    TacacsAccountingReply, TacacsAccountingRequest, TacacsAuthenticationContinue,
    TacacsAuthenticationReply, TacacsAuthenticationStart, TacacsAuthorizationReply,
    TacacsAuthorizationRequest, TacacsHeader, TacacsType, encode_tacacs_accounting_reply,
    encode_tacacs_accounting_request, encode_tacacs_authentication_continue,
    encode_tacacs_authentication_reply, encode_tacacs_authentication_start,
    encode_tacacs_authorization_reply, encode_tacacs_authorization_request, encode_tacacs_header,
    parse_tacacs_accounting_reply, parse_tacacs_accounting_request,
    parse_tacacs_authentication_continue, parse_tacacs_authentication_reply,
    parse_tacacs_authentication_start, parse_tacacs_authorization_reply,
    parse_tacacs_authorization_request, parse_tacacs_header, split_tacacs_argument,
    tacacs_deobfuscate_body, tacacs_obfuscate_body, tacacs_packet_checksum, tacacs_reply_header,
};
#[cfg(feature = "radius-tls")]
pub mod tls_crl;

const RADIUS_HEADER_LEN: usize = 20;
/// Maximum RADIUS packet length in bytes (RFC 2865 §3).
pub const RADIUS_MAX_PACKET_LEN: usize = 4096;
/// Maximum value length of a RADIUS attribute (RFC 2865 §5).
pub const RADIUS_MAX_ATTRIBUTE_VALUE_LEN: usize = 253;

/// RADIUS (RFC 2865) packet codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RadiusCode {
    AccessRequest,
    AccessAccept,
    AccessReject,
    AccessChallenge,
    AccountingRequest,
    AccountingResponse,
    CoARequest,
    CoAACK,
    CoANAK,
    DisconnectRequest,
    DisconnectACK,
    DisconnectNAK,
    /// Protocol-Error (RFC 7930).
    ProtocolError,
    Other(u8),
}

impl RadiusCode {
    pub fn as_byte(self) -> u8 {
        match self {
            Self::AccessRequest => 1,
            Self::AccessAccept => 2,
            Self::AccessReject => 3,
            Self::AccessChallenge => 11,
            Self::AccountingRequest => 4,
            Self::AccountingResponse => 5,
            Self::CoARequest => 43,
            Self::CoAACK => 44,
            Self::CoANAK => 45,
            Self::DisconnectRequest => 40,
            Self::DisconnectACK => 41,
            Self::DisconnectNAK => 42,
            Self::ProtocolError => 52,
            Self::Other(code) => code,
        }
    }

    pub fn from_byte(byte: u8) -> Self {
        match byte {
            1 => Self::AccessRequest,
            2 => Self::AccessAccept,
            3 => Self::AccessReject,
            4 => Self::AccountingRequest,
            5 => Self::AccountingResponse,
            11 => Self::AccessChallenge,
            43 => Self::CoARequest,
            44 => Self::CoAACK,
            45 => Self::CoANAK,
            40 => Self::DisconnectRequest,
            41 => Self::DisconnectACK,
            42 => Self::DisconnectNAK,
            52 => Self::ProtocolError,
            other => Self::Other(other),
        }
    }
}

/// Decoded RADIUS packet.
#[derive(Debug, Clone)]
pub struct RadiusPacket<'a> {
    pub code: RadiusCode,
    pub identifier: u8,
    pub authenticator: [u8; 16],
    pub attributes: Vec<RadiusAttribute<'a>>,
}

/// RADIUS attribute (TLV).
#[derive(Debug, Clone)]
pub struct RadiusAttribute<'a> {
    pub kind: u8,
    pub value: &'a [u8],
}

/// Parse a RADIUS packet, ignoring padding beyond the declared Length.
pub fn parse_radius_packet(bytes: &[u8]) -> QidResult<RadiusPacket<'_>> {
    parse_radius_packet_with_wire(bytes).map(|(packet, _)| packet)
}

fn parse_radius_packet_with_wire(bytes: &[u8]) -> QidResult<(RadiusPacket<'_>, &[u8])> {
    let (bytes, attributes) = parse_radius_wire(bytes)?;
    let mut authenticator = [0u8; 16];
    authenticator.copy_from_slice(&bytes[4..RADIUS_HEADER_LEN]);
    Ok((
        RadiusPacket {
            code: RadiusCode::from_byte(bytes[0]),
            identifier: bytes[1],
            authenticator,
            attributes,
        },
        bytes,
    ))
}

fn parse_radius_wire(bytes: &[u8]) -> QidResult<(&[u8], Vec<RadiusAttribute<'_>>)> {
    if bytes.len() < RADIUS_HEADER_LEN {
        return Err(QidError::BadRequest {
            message: "RADIUS packet is shorter than 20 bytes".to_string(),
        });
    }
    let length = u16::from_be_bytes([bytes[2], bytes[3]]) as usize;
    if !(RADIUS_HEADER_LEN..=RADIUS_MAX_PACKET_LEN).contains(&length) || length > bytes.len() {
        return Err(QidError::BadRequest {
            message: format!("invalid RADIUS packet length {length}"),
        });
    }
    let bytes = &bytes[..length];
    let mut attributes = Vec::new();
    let mut cursor = RADIUS_HEADER_LEN;
    while cursor < length {
        if cursor + 2 > length {
            return Err(QidError::BadRequest {
                message: "RADIUS attribute header extends past packet length".to_string(),
            });
        }
        let kind = bytes[cursor];
        let attr_len = bytes[cursor + 1] as usize;
        if attr_len < 2 || cursor + attr_len > length {
            return Err(QidError::BadRequest {
                message: "RADIUS attribute length exceeds packet length".to_string(),
            });
        }
        let value = &bytes[cursor + 2..cursor + attr_len];
        attributes.push(RadiusAttribute { kind, value });
        cursor += attr_len;
    }
    Ok((bytes, attributes))
}

/// Encode a RADIUS packet (header + authenticator + attributes).
pub fn encode_radius_packet(packet: &RadiusPacket<'_>) -> Vec<u8> {
    let body_len: usize = packet
        .attributes
        .iter()
        .map(|attr| attr.value.len() + 2)
        .sum();
    let total_len = RADIUS_HEADER_LEN + body_len;
    let mut buf = Vec::with_capacity(total_len);
    buf.push(packet.code.as_byte());
    buf.push(packet.identifier);
    buf.extend_from_slice(&(total_len as u16).to_be_bytes());
    buf.extend_from_slice(&packet.authenticator);
    encode_radius_attributes(&mut buf, &packet.attributes);
    buf
}

fn encode_radius_attributes(buf: &mut Vec<u8>, attributes: &[RadiusAttribute<'_>]) {
    for attr in attributes {
        buf.push(attr.kind);
        buf.push((attr.value.len() + 2) as u8);
        buf.extend_from_slice(attr.value);
    }
}

/// RFC 2865 §3, RFC 2866 §4.1–4.2, and RFC 5176 §2.3.
/// Substitute zeros for a signed request, or the original authenticator for a response.
fn radius_authenticator(secret: &[u8], packet: &[u8], header_authenticator: &[u8; 16]) -> [u8; 16] {
    let mut md5 = Md5::new();
    md5.update(&packet[..4]);
    md5.update(header_authenticator);
    md5.update(&packet[RADIUS_HEADER_LEN..]);
    md5.update(secret);
    md5.finalize().into()
}

/// RFC 3579 §3.2: HMAC-MD5 with a zeroed Message-Authenticator value.
/// A response substitutes the original Request Authenticator in the header.
fn radius_message_authenticator(
    secret: &[u8],
    packet: &[u8],
    header_authenticator: &[u8; 16],
    offset: usize,
) -> QidResult<[u8; 16]> {
    let mut mac = Hmac::<Md5>::new_from_slice(secret).map_err(|_| QidError::Internal {
        message: "HMAC initialization failed".into(),
    })?;
    mac.update(&packet[..4]);
    mac.update(header_authenticator);
    mac.update(&packet[RADIUS_HEADER_LEN..offset]);
    mac.update(&[0; 16]);
    mac.update(&packet[offset + 16..]);
    Ok(mac.finalize().into_bytes().into())
}

/// RADIUS attribute numbers used by qid-network.
pub mod attrs {
    pub const USER_NAME: u8 = 1;
    pub const USER_PASSWORD: u8 = 2;
    pub const CHAP_PASSWORD: u8 = 3;
    pub const NAS_IP_ADDRESS: u8 = 4;
    pub const NAS_PORT: u8 = 5;
    pub const SERVICE_TYPE: u8 = 6;
    pub const REPLY_MESSAGE: u8 = 18;
    pub const STATE: u8 = 24;
    pub const PROXY_STATE: u8 = 33;
    pub const VENDOR_SPECIFIC: u8 = 26;
    pub const SESSION_TIMEOUT: u8 = 27;
    pub const CALLED_STATION_ID: u8 = 30;
    pub const CALLING_STATION_ID: u8 = 31;
    pub const EAP_MESSAGE: u8 = 79;
    pub const MESSAGE_AUTHENTICATOR: u8 = 80;
    pub const ERROR_CAUSE: u8 = 101;
}

/// EAP (RFC 3748) frame decoder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EapFrame {
    pub code: EapCode,
    pub identifier: u8,
    pub length: u16,
    pub method: Option<EapMethod>,
    pub method_data: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EapCode {
    Request,
    Response,
    Success,
    Failure,
    Other(u8),
}

impl EapCode {
    pub fn as_byte(self) -> u8 {
        match self {
            Self::Request => 1,
            Self::Response => 2,
            Self::Success => 3,
            Self::Failure => 4,
            Self::Other(c) => c,
        }
    }
    pub fn from_byte(byte: u8) -> Self {
        match byte {
            1 => Self::Request,
            2 => Self::Response,
            3 => Self::Success,
            4 => Self::Failure,
            other => Self::Other(other),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EapMethod {
    Identity,
    Notification,
    Nak,
    Md5Challenge,
    Tls,
    Ttls,
    Aka,
    AkaPrime,
    Teap,
    Other(u8),
}

impl EapMethod {
    pub fn as_byte(self) -> u8 {
        match self {
            Self::Identity => 1,
            Self::Notification => 2,
            Self::Nak => 3,
            Self::Md5Challenge => 4,
            Self::Tls => 13,
            Self::Ttls => 21,
            Self::Aka => 23,
            Self::AkaPrime => 50,
            Self::Teap => 55,
            Self::Other(c) => c,
        }
    }
    pub fn from_byte(byte: u8) -> Self {
        match byte {
            1 => Self::Identity,
            2 => Self::Notification,
            3 => Self::Nak,
            4 => Self::Md5Challenge,
            13 => Self::Tls,
            21 => Self::Ttls,
            23 => Self::Aka,
            50 => Self::AkaPrime,
            55 => Self::Teap,
            other => Self::Other(other),
        }
    }
}

pub fn parse_eap_frame(bytes: &[u8]) -> QidResult<EapFrame> {
    if bytes.len() < 4 {
        return Err(QidError::BadRequest {
            message: "EAP frame is shorter than 4 bytes".to_string(),
        });
    }
    let length = u16::from_be_bytes([bytes[2], bytes[3]]);
    if length < 4 || bytes.len() < length as usize {
        return Err(QidError::BadRequest {
            message: "EAP frame length mismatch".to_string(),
        });
    }
    let (method, method_data) = match EapCode::from_byte(bytes[0]) {
        EapCode::Request | EapCode::Response => {
            if length < 5 {
                return Err(QidError::BadRequest {
                    message: "EAP Request/Response frame is missing Type field".to_string(),
                });
            }
            let method = EapMethod::from_byte(bytes[4]);
            let data = bytes[5..length as usize].to_vec();
            (Some(method), data)
        }
        _ => (None, Vec::new()),
    };
    Ok(EapFrame {
        code: EapCode::from_byte(bytes[0]),
        identifier: bytes[1],
        length,
        method,
        method_data,
    })
}

/// Network Access Identifier (NAI) per RFC 7542.
///
/// An NAI has the form `user@realm` or simply `user` when no realm
/// is present.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Nai<'a> {
    pub user: &'a str,
    pub realm: Option<&'a str>,
}

/// Parse a Network Access Identifier (RFC 7542 §2).
pub fn parse_nai(input: &str) -> Nai<'_> {
    let input = input.trim();
    if let Some(at) = input.rfind('@') {
        let user = &input[..at];
        let realm = if at + 1 < input.len() {
            Some(&input[at + 1..])
        } else {
            None
        };
        Nai { user, realm }
    } else {
        Nai {
            user: input,
            realm: None,
        }
    }
}

/// RADIUS typed attribute constants from RFC 2865 and RFC 8044.
///
/// Extended attribute numbers beyond the base `attrs` set (re-exported as
/// `server::attrs` for the response encoder).
pub mod radius_attrs {
    // RFC 2865 (base attributes)
    pub const USER_NAME: u8 = 1;
    pub const USER_PASSWORD: u8 = 2;
    pub const CHAP_PASSWORD: u8 = 3;
    pub const NAS_IP_ADDRESS: u8 = 4;
    pub const NAS_PORT: u8 = 5;
    pub const SERVICE_TYPE: u8 = 6;
    pub const FRAMED_PROTOCOL: u8 = 7;
    pub const NAS_PORT_TYPE: u8 = 61;
    pub const TUNNEL_TYPE: u8 = 64;
    pub const TUNNEL_MEDIUM_TYPE: u8 = 65;
    pub const EAP_MESSAGE: u8 = 79;
    pub const MESSAGE_AUTHENTICATOR: u8 = 80;

    // RFC 8044 (extended attributes for network-AAA)
    pub const OPERATOR_NAME: u8 = 126;
    pub const LOCATION_DATA: u8 = 128;
    pub const LOCATION_CAPABLE: u8 = 131;
    pub const NAS_ACCESS_GROUP: u8 = 135;
    pub const OPERATOR_ID: u8 = 137;
    pub const OPERATOR_REALM: u8 = 138;

    // RFC 2866 (accounting)
    pub const FRAMED_IP_ADDRESS: u8 = 8;
    pub const NAS_IDENTIFIER: u8 = 32;
    pub const ACCT_STATUS_TYPE: u8 = 40;
    pub const ACCT_DELAY_TIME: u8 = 41;
    pub const ACCT_INPUT_OCTETS: u8 = 42;
    pub const ACCT_OUTPUT_OCTETS: u8 = 43;
    pub const ACCT_SESSION_ID: u8 = 44;
    pub const ACCT_SESSION_TIME: u8 = 46;
    pub const ACCT_INPUT_PACKETS: u8 = 47;
    pub const ACCT_OUTPUT_PACKETS: u8 = 48;
    pub const ACCT_MULTI_SESSION_ID: u8 = 50;
    pub const ACCT_AUTHENTIC: u8 = 45;
    pub const ACCT_LINK_COUNT: u8 = 51;
    pub const TUNNEL_CLIENT_ENDPOINT: u8 = 66;
    pub const TUNNEL_SERVER_ENDPOINT: u8 = 67;
    pub const TUNNEL_PRIVATE_GROUP_ID: u8 = 77;
    pub const ACCT_INPUT_GIGAWORDS: u8 = 52;
    pub const ACCT_OUTPUT_GIGAWORDS: u8 = 53;
    pub const NAS_PORT_ID: u8 = 87;

    /// Look up a human-readable name for a RADIUS attribute type.
    pub fn attr_name(kind: u8) -> &'static str {
        match kind {
            1 => "User-Name",
            2 => "User-Password",
            3 => "CHAP-Password",
            4 => "NAS-IP-Address",
            5 => "NAS-Port",
            6 => "Service-Type",
            7 => "Framed-Protocol",
            40 => "Acct-Status-Type",
            42 => "Acct-Input-Octets",
            43 => "Acct-Output-Octets",
            44 => "Acct-Session-Id",
            47 => "Acct-Input-Packets",
            48 => "Acct-Output-Packets",
            61 => "NAS-Port-Type",
            64 => "Tunnel-Type",
            65 => "Tunnel-Medium-Type",
            79 => "EAP-Message",
            80 => "Message-Authenticator",
            87 => "NAS-Port-Id",
            126 => "Operator-Name",
            128 => "Location-Data",
            131 => "Location-Capable",
            135 => "NAS-Access-Group",
            137 => "Operator-Id",
            138 => "Operator-Realm",
            _ => "Unknown",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn radius_round_trip() {
        let attributes = vec![RadiusAttribute {
            kind: attrs::USER_NAME,
            value: b"alice",
        }];
        let packet = RadiusPacket {
            code: RadiusCode::AccessRequest,
            identifier: 1,
            authenticator: [0u8; 16],
            attributes,
        };
        let encoded = encode_radius_packet(&packet);
        let parsed = parse_radius_packet(&encoded).unwrap();
        assert_eq!(parsed.code, RadiusCode::AccessRequest);
        assert_eq!(parsed.attributes[0].value, b"alice");
    }

    #[test]
    fn eap_parses_identity() {
        // Code=1 (Request), Identifier=5, Length=6, Type=1 (Identity), Data="a"
        let frame = parse_eap_frame(&[1, 5, 0, 6, 1, b'a']).unwrap();
        assert_eq!(frame.code, EapCode::Request);
        assert_eq!(frame.method, Some(EapMethod::Identity));
    }

    #[test]
    fn tacacs_header_version_round_trip() {
        for version in [0xc0u8, 0xc1u8] {
            let header = TacacsHeader {
                version,
                tacacs_type: TacacsType::Authentication,
                sequence_number: 1,
                flags: 0,
                session_id: 7,
                length: 0,
            };
            let encoded = encode_tacacs_header(&header);
            assert_eq!(encoded[0], version);
            assert_eq!(parse_tacacs_header(&encoded).unwrap(), header);
        }
    }

    #[test]
    fn tacacs_header_rejects_bad_versions() {
        for version in [0xb1u8, 0xc2u8, 0xd0u8, 0x00u8] {
            let bytes = vec![version, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0];
            assert!(parse_tacacs_header(&bytes).is_err());
        }
        // Too short still fails even with a good version.
        assert!(parse_tacacs_header(&[0xc0, 1, 1]).is_err());
    }

    #[test]
    fn tacacs_authentication_start_exact_bytes() {
        // Fixed part is action/priv/type/service plus four lengths (RFC 8907 §5.1);
        // this pins the layout instead of only round-tripping it.
        let start = TacacsAuthenticationStart {
            action: tacacs::AUTHEN_ACTION_LOGIN,
            privilege_level: 1,
            authentication_type: tacacs::AUTHEN_TYPE_ASCII,
            authentication_service: tacacs::AUTHEN_SVC_LOGIN,
            user: "alice".to_string(),
            port: "tty0".to_string(),
            remote_address: "host".to_string(),
            data: b"extra".to_vec(),
        };
        let body = encode_tacacs_authentication_start(&start).unwrap();
        let expected: Vec<u8> = vec![
            0x01, 0x01, 0x01, 0x01, 0x05, 0x04, 0x04, 0x05, b'a', b'l', b'i', b'c', b'e', b't',
            b't', b'y', b'0', b'h', b'o', b's', b't', b'e', b'x', b't', b'r', b'a',
        ];
        assert_eq!(body, expected);
        assert_eq!(parse_tacacs_authentication_start(&body).unwrap(), start);
    }

    #[test]
    fn tacacs_authentication_start_round_trip() {
        let start = TacacsAuthenticationStart {
            action: tacacs::AUTHEN_ACTION_CHPASS,
            privilege_level: tacacs::PRIV_LVL_ROOT,
            authentication_type: tacacs::AUTHEN_TYPE_CHAP,
            authentication_service: tacacs::AUTHEN_SVC_PPP,
            user: String::new(),
            port: "console".to_string(),
            remote_address: "198.51.100.7".to_string(),
            data: b"challenge".to_vec(),
        };
        let body = encode_tacacs_authentication_start(&start).unwrap();
        assert_eq!(parse_tacacs_authentication_start(&body).unwrap(), start);
    }

    #[test]
    fn tacacs_authentication_continue_round_trip() {
        let msg = TacacsAuthenticationContinue {
            user_msg: "Password: ".to_string(),
            data: vec![0xff, 0x00, b'p', b'w'],
            flags: 0,
        };
        let body = encode_tacacs_authentication_continue(&msg).unwrap();
        // Lengths come first, flags after them (RFC 8907 §5.3).
        assert_eq!(body[0..2], [0x00, 0x0a]);
        assert_eq!(body[2..4], [0x00, 0x04]);
        assert_eq!(body[4], 0);
        assert_eq!(parse_tacacs_authentication_continue(&body).unwrap(), msg);
        // Flags byte round-trips in position 4.
        let aborted = TacacsAuthenticationContinue {
            flags: tacacs::CONTINUE_FLAG_ABORT,
            ..msg.clone()
        };
        let aborted_body = encode_tacacs_authentication_continue(&aborted).unwrap();
        assert_eq!(aborted_body[4], tacacs::CONTINUE_FLAG_ABORT);
        assert_eq!(
            parse_tacacs_authentication_continue(&aborted_body).unwrap(),
            aborted
        );
    }

    #[test]
    fn tacacs_authentication_reply_round_trip() {
        let reply = TacacsAuthenticationReply {
            status: tacacs::AUTHEN_STATUS_GETPASS,
            flags: tacacs::AUTHEN_FLAG_NOECHO,
            msg: "enter password".to_string(),
            data: vec![1, 2, 3],
        };
        let body = encode_tacacs_authentication_reply(&reply).unwrap();
        assert_eq!(parse_tacacs_authentication_reply(&body).unwrap(), reply);
    }

    #[test]
    fn tacacs_authorization_round_trip() {
        let request = TacacsAuthorizationRequest {
            authentication_method: tacacs::AUTHOR_METH_TACACSPLUS,
            privilege_level: tacacs::PRIV_LVL_USER,
            authentication_type: tacacs::AUTHEN_TYPE_ASCII,
            authentication_service: tacacs::AUTHEN_SVC_LOGIN,
            user: "shell".to_string(),
            port: "tty0".to_string(),
            remote_address: "203.0.113.9".to_string(),
            arguments: vec![
                "service=shell".to_string(),
                "cmd=show running-config".to_string(),
            ],
        };
        let body = encode_tacacs_authorization_request(&request).unwrap();
        // Fixed part is 4 method bytes + 3 string lengths + arg_cnt + 2 arg lengths.
        assert_eq!(body[0..8], [0x06, 0x01, 0x01, 0x01, 0x05, 0x04, 0x0b, 0x02]);
        assert_eq!(body[8..10], [13, 23]);
        assert_eq!(parse_tacacs_authorization_request(&body).unwrap(), request);
        let empty = TacacsAuthorizationRequest {
            arguments: Vec::new(),
            ..request.clone()
        };
        let empty_body = encode_tacacs_authorization_request(&empty).unwrap();
        assert_eq!(empty_body[7], 0);
        assert_eq!(
            parse_tacacs_authorization_request(&empty_body).unwrap(),
            empty
        );
    }

    #[test]
    fn tacacs_authorization_reply_round_trip() {
        let reply = TacacsAuthorizationReply {
            status: tacacs::AUTHOR_STATUS_PASS_ADD,
            server_msg: "welcome".to_string(),
            data: vec![1, 2],
            arguments: vec!["service=shell".to_string(), "priv-lvl=15".to_string()],
        };
        let body = encode_tacacs_authorization_reply(&reply).unwrap();
        // status, arg_cnt, server_msg_len=7, data_len=2, arg lengths, then payloads.
        assert_eq!(
            &body[0..6],
            &[tacacs::AUTHOR_STATUS_PASS_ADD, 0x02, 0, 7, 0, 2]
        );
        assert_eq!(&body[6..8], &[13, 11]);
        assert_eq!(parse_tacacs_authorization_reply(&body).unwrap(), reply);
        // Empty server_msg/data still round-trips.
        let empty = TacacsAuthorizationReply {
            status: tacacs::AUTHOR_STATUS_PASS_REPL,
            server_msg: String::new(),
            data: Vec::new(),
            arguments: vec!["a=bcd".to_string()],
        };
        let empty_body = encode_tacacs_authorization_reply(&empty).unwrap();
        assert_eq!(
            &empty_body[0..6],
            &[tacacs::AUTHOR_STATUS_PASS_REPL, 0x01, 0, 0, 0, 0]
        );
        assert_eq!(
            parse_tacacs_authorization_reply(&empty_body).unwrap(),
            empty
        );
    }

    #[test]
    fn tacacs_authorization_reply_rejects_trailing_bytes() {
        let reply = TacacsAuthorizationReply {
            status: tacacs::AUTHOR_STATUS_PASS_REPL,
            server_msg: "ok".to_string(),
            data: vec![0xAA, 0xBB, 0xCC],
            arguments: vec!["a=bcd".to_string()],
        };
        let mut body = encode_tacacs_authorization_reply(&reply).unwrap();
        assert_eq!(parse_tacacs_authorization_reply(&body).unwrap(), reply);
        body.push(0x00);
        assert!(parse_tacacs_authorization_reply(&body).is_err());
    }

    #[test]
    fn tacacs_accounting_round_trip() {
        let request = TacacsAccountingRequest {
            flags: tacacs::ACCT_FLAG_START,
            authentication_method: tacacs::AUTHOR_METH_TACACSPLUS,
            privilege_level: tacacs::PRIV_LVL_USER,
            authentication_type: tacacs::AUTHEN_TYPE_ASCII,
            authentication_service: tacacs::AUTHEN_SVC_LOGIN,
            user: "shell".to_string(),
            port: "tty0".to_string(),
            remote_address: "203.0.113.9".to_string(),
            arguments: vec!["task=login".to_string(), "priv-lvl=1".to_string()],
        };
        let body = encode_tacacs_accounting_request(&request).unwrap();
        assert_eq!(
            body[0..9],
            [
                tacacs::ACCT_FLAG_START,
                tacacs::AUTHOR_METH_TACACSPLUS,
                0x01,
                0x01,
                0x01,
                0x05,
                0x04,
                0x0b,
                0x02
            ]
        );
        assert_eq!(body[9..11], [10, 10]);
        assert_eq!(parse_tacacs_accounting_request(&body).unwrap(), request);
    }

    #[test]
    fn tacacs_accounting_reply_exact_bytes() {
        // Layout pins the status byte right after the two lengths (RFC 8907 §7.2).
        let reply = TacacsAccountingReply {
            status: tacacs::ACCT_STATUS_SUCCESS,
            server_msg: "ok".to_string(),
            data: vec![0xAA, 0xBB],
        };
        let body = encode_tacacs_accounting_reply(&reply).unwrap();
        assert_eq!(
            body,
            vec![0x00, 0x02, 0x00, 0x02, 0x01, b'o', b'k', 0xAA, 0xBB]
        );
        assert_eq!(parse_tacacs_accounting_reply(&body).unwrap(), reply);
        // Empty data still carries the status octet.
        let nodata = TacacsAccountingReply {
            status: tacacs::ACCT_STATUS_ERROR,
            server_msg: String::new(),
            data: Vec::new(),
        };
        let nodata_body = encode_tacacs_accounting_reply(&nodata).unwrap();
        assert_eq!(nodata_body, vec![0x00, 0x00, 0x00, 0x00, 0x02]);
        assert_eq!(parse_tacacs_accounting_reply(&nodata_body).unwrap(), nodata);
    }

    #[test]
    fn tacacs_split_argument_cases() {
        assert_eq!(
            split_tacacs_argument("a=b"),
            Some(("a".to_string(), "b".to_string(), true))
        );
        assert_eq!(
            split_tacacs_argument("a*b"),
            Some(("a".to_string(), "b".to_string(), false))
        );
        assert_eq!(
            split_tacacs_argument("a="),
            Some(("a".to_string(), String::new(), true))
        );
        assert_eq!(
            split_tacacs_argument("a*b=c"),
            Some(("a".to_string(), "b=c".to_string(), false))
        );
        assert_eq!(
            split_tacacs_argument("a=b*c"),
            Some(("a".to_string(), "b*c".to_string(), true))
        );
        assert_eq!(split_tacacs_argument("noseparator"), None);
        assert_eq!(split_tacacs_argument("=x"), None);
        assert_eq!(split_tacacs_argument(""), None);
    }

    #[test]
    fn tacacs_strings_decode_lossy_but_data_stays_bytes() {
        // Non-UTF8 port bytes still decode with replacement, without an error.
        let body = vec![0x01, 0x01, 0x01, 0x01, 0x00, 0x02, 0x00, 0x00, 0xff, b'a'];
        let parsed = parse_tacacs_authentication_start(&body).unwrap();
        assert_eq!(parsed.port, "\u{fffd}a");
        // Password-bearing continue data keeps its raw bytes.
        let mut cont = vec![0x00, 0x00, 0x00, 0x02, 0x00, 0xff, 0xfe];
        let parsed_cont = parse_tacacs_authentication_continue(&cont).unwrap();
        assert_eq!(parsed_cont.data, vec![0xff, 0xfe]);
        let mut trailing = body.clone();
        trailing.push(0x00);
        assert!(parse_tacacs_authentication_start(&trailing).is_err());
        cont.push(0x00);
        assert!(parse_tacacs_authentication_continue(&cont).is_err());
    }

    #[test]
    fn tacacs_authentication_start_data_round_trips_binary() {
        // CHAP/MSCHAP START data is binary and must survive byte-identical.
        let start = TacacsAuthenticationStart {
            action: tacacs::AUTHEN_ACTION_LOGIN,
            privilege_level: 1,
            authentication_type: tacacs::AUTHEN_TYPE_CHAP,
            authentication_service: tacacs::AUTHEN_SVC_PPP,
            user: "alice".to_string(),
            port: "tty0".to_string(),
            remote_address: "host".to_string(),
            data: vec![0x01, 0xff, 0x00, 0xfe, b'c'],
        };
        let body = encode_tacacs_authentication_start(&start).unwrap();
        assert_eq!(parse_tacacs_authentication_start(&body).unwrap(), start);
        assert_eq!(
            parse_tacacs_authentication_start(&body).unwrap().data,
            vec![0x01, 0xff, 0x00, 0xfe, b'c']
        );
    }

    #[test]
    fn tacacs_start_rejects_non_utf8_user() {
        // Hand-built START body with non-UTF-8 user bytes.
        let body = vec![0x01, 0x01, 0x01, 0x01, 0x02, 0x00, 0x00, 0x00, 0xff, b'a'];
        let error = parse_tacacs_authentication_start(&body).unwrap_err();
        assert!(
            matches!(&error, QidError::BadRequest { message }
                if message == "TACACS+ authentication start user is not valid UTF-8"),
            "unexpected error: {error:?}"
        );
    }

    #[test]
    fn tacacs_authorization_request_rejects_non_utf8_user() {
        let request = TacacsAuthorizationRequest {
            authentication_method: tacacs::AUTHOR_METH_TACACSPLUS,
            privilege_level: tacacs::PRIV_LVL_USER,
            authentication_type: tacacs::AUTHEN_TYPE_ASCII,
            authentication_service: tacacs::AUTHEN_SVC_LOGIN,
            user: "shell".to_string(),
            port: "tty0".to_string(),
            remote_address: "203.0.113.9".to_string(),
            arguments: Vec::new(),
        };
        let mut body = encode_tacacs_authorization_request(&request).unwrap();
        // Corrupt the first user byte to non-UTF-8.
        body[8] = 0xff;
        let error = parse_tacacs_authorization_request(&body).unwrap_err();
        assert!(
            matches!(&error, QidError::BadRequest { message }
                if message == "TACACS+ authorization request user is not valid UTF-8"),
            "unexpected error: {error:?}"
        );
    }

    #[test]
    fn tacacs_rejects_truncated_and_malformed_bodies() {
        assert!(parse_tacacs_authentication_start(&[]).is_err());
        assert!(parse_tacacs_authentication_start(&[1, 2, 3]).is_err());
        // Declared user length exceeds the body.
        assert!(parse_tacacs_authentication_start(&[1, 1, 1, 1, 5, 0, 0, 0, b'a', b'b']).is_err());
        // Trailing bytes after the declared strings.
        let mut start = encode_tacacs_authentication_start(&TacacsAuthenticationStart {
            action: 1,
            privilege_level: 1,
            authentication_type: 1,
            authentication_service: 1,
            user: "s".to_string(),
            port: String::new(),
            remote_address: String::new(),
            data: Vec::new(),
        })
        .unwrap();
        start.push(0x00);
        assert!(parse_tacacs_authentication_start(&start).is_err());

        assert!(parse_tacacs_authentication_continue(&[]).is_err());
        assert!(parse_tacacs_authentication_continue(&[0, 1, 0, 0]).is_err());
        assert!(parse_tacacs_authentication_continue(&[0, 5, 0, 0, 0, b'a']).is_err());

        assert!(parse_tacacs_authentication_reply(&[]).is_err());
        assert!(parse_tacacs_authentication_reply(&[1, 0, 0, 2, 0, 0, b'a']).is_err());

        assert!(parse_tacacs_authorization_request(&[]).is_err());
        // arg_cnt says 2 but only one length octet follows.
        assert!(parse_tacacs_authorization_request(&[6, 1, 1, 1, 0, 0, 0, 2, 3]).is_err());
        // Declared argument bytes are missing.
        assert!(parse_tacacs_authorization_request(&[6, 1, 1, 1, 0, 0, 0, 1, 9, b'a']).is_err());

        assert!(parse_tacacs_authorization_reply(&[]).is_err());
        assert!(parse_tacacs_authorization_reply(&[1, 1, 0, 0, 0, 0, 3]).is_err());

        assert!(parse_tacacs_accounting_request(&[]).is_err());
        assert!(parse_tacacs_accounting_request(&[2, 6, 1, 1, 1, 9, 0, 0, 0]).is_err());

        assert!(parse_tacacs_accounting_reply(&[]).is_err());
        assert!(parse_tacacs_accounting_reply(&[0, 0, 0, 0]).is_err());

        // Encoders reject strings that do not fit their length fields.
        let too_long = "x".repeat(256);
        assert!(
            encode_tacacs_authentication_start(&TacacsAuthenticationStart {
                action: 1,
                privilege_level: 1,
                authentication_type: 1,
                authentication_service: 1,
                user: too_long.clone(),
                port: String::new(),
                remote_address: String::new(),
                data: Vec::new(),
            })
            .is_err()
        );
        assert!(
            encode_tacacs_authorization_request(&TacacsAuthorizationRequest {
                authentication_method: 6,
                privilege_level: 1,
                authentication_type: 1,
                authentication_service: 1,
                user: String::new(),
                port: String::new(),
                remote_address: String::new(),
                arguments: vec![too_long.clone()],
            })
            .is_err()
        );
        assert!(
            encode_tacacs_accounting_request(&TacacsAccountingRequest {
                flags: 2,
                authentication_method: 6,
                privilege_level: 1,
                authentication_type: 1,
                authentication_service: 1,
                user: String::new(),
                port: String::new(),
                remote_address: String::new(),
                arguments: vec![too_long],
            })
            .is_err()
        );
    }

    #[test]
    fn tacacs_obfuscation_round_trip() {
        let body: Vec<u8> = (0u8..48).collect();
        let key = b"secret";
        let obfuscated = tacacs_obfuscate_body(&body, key, 1, 0xc1, 1).unwrap();
        assert_ne!(obfuscated, body);
        let deobfuscated = tacacs_deobfuscate_body(&obfuscated, key, 1, 0xc1, 1).unwrap();
        assert_eq!(deobfuscated, body);
    }

    #[test]
    fn tacacs_obfuscation_known_answer() {
        // 40-byte body spans three 16-byte pad blocks, so this exercises
        // the §4.4 chaining. Pads are hand-computed with one-shot MD5
        // digests, independent of the chaining loop under test.
        let key = b"shared-secret";
        let session_id = 0x01020304u32;
        let version = 0xc1u8;
        let sequence_number = 0x03u8;
        let body: Vec<u8> = (0u8..40).collect();
        let mut prefix = Vec::new();
        prefix.extend_from_slice(&session_id.to_be_bytes());
        prefix.extend_from_slice(key);
        prefix.push(version);
        prefix.push(sequence_number);
        let pad1 = Md5::digest(&prefix);
        let mut second = prefix.clone();
        second.extend_from_slice(&pad1);
        let pad2 = Md5::digest(&second);
        let mut third = prefix.clone();
        third.extend_from_slice(&pad2);
        let pad3 = Md5::digest(&third);
        let mut pad = Vec::new();
        pad.extend_from_slice(&pad1);
        pad.extend_from_slice(&pad2);
        pad.extend_from_slice(&pad3);
        pad.truncate(body.len());
        let expected: Vec<u8> = body.iter().zip(pad.iter()).map(|(a, b)| a ^ b).collect();
        assert_eq!(
            tacacs_obfuscate_body(&body, key, session_id, version, sequence_number).unwrap(),
            expected
        );
        // The old chaining (MD5 over the previous pad alone) must differ,
        // proving this test catches that ordering bug.
        let buggy_pad2 = Md5::digest(pad1);
        assert_ne!(pad2.as_slice(), buggy_pad2.as_slice());
    }

    #[test]
    fn tacacs_reply_header_echoes_request() {
        let request = TacacsHeader {
            version: 0xc1,
            tacacs_type: TacacsType::Authentication,
            sequence_number: 1,
            flags: tacacs::FLAG_SINGLE_CONNECT,
            session_id: 42,
            length: 10,
        };
        let reply = tacacs_reply_header(&request, 20);
        assert_eq!(reply.version, 0xc1);
        assert_eq!(reply.tacacs_type, TacacsType::Authentication);
        assert_eq!(reply.sequence_number, 2);
        assert_eq!(reply.flags, tacacs::FLAG_SINGLE_CONNECT);
        assert_eq!(reply.session_id, 42);
        assert_eq!(reply.length, 20);
        let wrapping = TacacsHeader {
            sequence_number: 0xff,
            ..request
        };
        assert_eq!(tacacs_reply_header(&wrapping, 0).sequence_number, 0x00);
        // The ASCII minor version echoes too.
        let ascii = TacacsHeader {
            version: 0xc0,
            ..request
        };
        assert_eq!(tacacs_reply_header(&ascii, 5).version, 0xc0);
    }

    #[test]
    fn nai_parses_user_realm() {
        let nai = parse_nai("alice@example.com");
        assert_eq!(nai.user, "alice");
        assert_eq!(nai.realm, Some("example.com"));
    }

    #[test]
    fn nai_parses_user_only() {
        let nai = parse_nai("bob");
        assert_eq!(nai.user, "bob");
        assert_eq!(nai.realm, None);
    }

    #[test]
    fn nai_parses_user_empty_realm() {
        let nai = parse_nai("alice@");
        assert_eq!(nai.user, "alice");
        assert_eq!(nai.realm, None);
    }

    #[test]
    fn radius_attrs_name_lookup() {
        assert_eq!(radius_attrs::attr_name(1), "User-Name");
        assert_eq!(radius_attrs::attr_name(126), "Operator-Name");
        assert_eq!(radius_attrs::attr_name(255), "Unknown");
    }
}
