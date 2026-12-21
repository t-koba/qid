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
    pub const NAS_IP_ADDRESS: u8 = 4;
    pub const NAS_PORT: u8 = 5;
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
    pub const NAS_IP_ADDRESS: u8 = 4;
    pub const NAS_PORT: u8 = 5;
    pub const NAS_PORT_TYPE: u8 = 61;
    pub const TUNNEL_TYPE: u8 = 64;
    pub const TUNNEL_MEDIUM_TYPE: u8 = 65;
    pub const EAP_MESSAGE: u8 = 79;
    pub const MESSAGE_AUTHENTICATOR: u8 = 80;

    // RFC 8044 (extended attributes for network-AAA)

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
mod tests;
