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
pub use server::{AccountingLineSink, StdoutAccountingLineSink};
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

/// TACACS+ (RFC 8907) packet header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TacacsHeader {
    pub version: u8,
    pub tacacs_type: TacacsType,
    pub sequence_number: u8,
    pub flags: u8,
    pub session_id: u32,
    pub length: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TacacsType {
    Authentication,
    Authorization,
    Accounting,
    Other(u8),
}

impl TacacsType {
    pub fn as_byte(self) -> u8 {
        match self {
            Self::Authentication => 1,
            Self::Authorization => 2,
            Self::Accounting => 3,
            Self::Other(c) => c,
        }
    }
    pub fn from_byte(byte: u8) -> Self {
        match byte {
            1 => Self::Authentication,
            2 => Self::Authorization,
            3 => Self::Accounting,
            other => Self::Other(other),
        }
    }
}

const TACACS_HEADER_LEN: usize = 12;

pub fn parse_tacacs_header(bytes: &[u8]) -> QidResult<TacacsHeader> {
    if bytes.len() < TACACS_HEADER_LEN {
        return Err(QidError::BadRequest {
            message: "TACACS+ header is shorter than 12 bytes".to_string(),
        });
    }
    if bytes[0] & 0xf0 != 0xc0 || bytes[0] & 0x0f > 1 {
        return Err(QidError::BadRequest {
            message: format!("unsupported TACACS+ version byte 0x{:02x}", bytes[0]),
        });
    }
    let tacacs_type = TacacsType::from_byte(bytes[1]);
    let sequence_number = bytes[2];
    let flags = bytes[3];
    let session_id = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    let length = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    if bytes.len() < TACACS_HEADER_LEN + length as usize {
        return Err(QidError::BadRequest {
            message: "TACACS+ body is shorter than declared length".to_string(),
        });
    }
    Ok(TacacsHeader {
        version: bytes[0],
        tacacs_type,
        sequence_number,
        flags,
        session_id,
        length,
    })
}

pub fn encode_tacacs_header(header: &TacacsHeader) -> Vec<u8> {
    let mut buf = Vec::with_capacity(TACACS_HEADER_LEN);
    buf.push(header.version);
    buf.push(header.tacacs_type.as_byte());
    buf.push(header.sequence_number);
    buf.push(header.flags);
    buf.extend_from_slice(&header.session_id.to_be_bytes());
    buf.extend_from_slice(&header.length.to_be_bytes());
    buf
}

/// TACACS+ protocol constants (RFC 8907).
///
/// Values are the on-the-wire octets used by the authentication,
/// authorization and accounting bodies below.
pub mod tacacs {
    /// Authentication types (`authen_type` in the START body, §4.5.1).
    pub const AUTHEN_TYPE_NOT_SET: u8 = 0x00;
    pub const AUTHEN_TYPE_ASCII: u8 = 0x01;
    pub const AUTHEN_TYPE_PAP: u8 = 0x02;
    pub const AUTHEN_TYPE_CHAP: u8 = 0x03;
    pub const AUTHEN_TYPE_ARAP: u8 = 0x04;
    pub const AUTHEN_TYPE_MSCHAP: u8 = 0x05;
    pub const AUTHEN_TYPE_MSCHAPV2: u8 = 0x06;

    /// Authentication actions (`action` in the START body, §4.5.1).
    pub const AUTHEN_ACTION_LOGIN: u8 = 0x01;
    pub const AUTHEN_ACTION_CHPASS: u8 = 0x02;
    pub const AUTHEN_ACTION_SENDPASS: u8 = 0x03;
    pub const AUTHEN_ACTION_SENDAUTH: u8 = 0x04;

    /// Authentication services (`authen_service` in the AUTHORIZATION and
    /// ACCOUNTING request bodies, §§4.5.3, 4.6.1).
    pub const AUTHEN_SVC_NONE: u8 = 0x00;
    pub const AUTHEN_SVC_LOGIN: u8 = 0x01;
    pub const AUTHEN_SVC_ENABLE: u8 = 0x02;
    pub const AUTHEN_SVC_PPP: u8 = 0x03;
    pub const AUTHEN_SVC_ARAP: u8 = 0x04;
    pub const AUTHEN_SVC_PT: u8 = 0x05;
    pub const AUTHEN_SVC_RCMD: u8 = 0x06;
    pub const AUTHEN_SVC_X25: u8 = 0x07;
    pub const AUTHEN_SVC_NASI: u8 = 0x08;
    pub const AUTHEN_SVC_FWPROXY: u8 = 0x09;

    /// Authentication reply statuses (`status` in the REPLY body, §4.5.4).
    pub const AUTHEN_STATUS_PASS: u8 = 0x01;
    pub const AUTHEN_STATUS_FAIL: u8 = 0x02;
    pub const AUTHEN_STATUS_GETDATA: u8 = 0x03;
    pub const AUTHEN_STATUS_GETUSER: u8 = 0x04;
    pub const AUTHEN_STATUS_GETPASS: u8 = 0x05;
    pub const AUTHEN_STATUS_RESTART: u8 = 0x06;
    pub const AUTHEN_STATUS_ERROR: u8 = 0x07;
    pub const AUTHEN_STATUS_FOLLOW: u8 = 0x21;

    /// Authentication reply flags (`flags` in the REPLY body, §4.5.4).
    pub const AUTHEN_FLAG_NOECHO: u8 = 0x01;

    /// Authentication continue flags (`flags` in the CONTINUE body, §4.5.2).
    pub const CONTINUE_FLAG_ABORT: u8 = 0x01;

    /// Authorization methods (`authen_method` in the REQUEST body, §4.5.3).
    pub const AUTHOR_METH_NOT_SET: u8 = 0x00;
    pub const AUTHOR_METH_NONE: u8 = 0x01;
    pub const AUTHOR_METH_KRB5: u8 = 0x02;
    pub const AUTHOR_METH_LINE: u8 = 0x03;
    pub const AUTHOR_METH_ENABLE: u8 = 0x04;
    pub const AUTHOR_METH_LOCAL: u8 = 0x05;
    pub const AUTHOR_METH_TACACSPLUS: u8 = 0x06;
    pub const AUTHOR_METH_GUEST: u8 = 0x08;
    pub const AUTHOR_METH_RADIUS: u8 = 0x10;
    pub const AUTHOR_METH_KRB4: u8 = 0x11;
    pub const AUTHOR_METH_RCMD: u8 = 0x20;

    /// Authorization response statuses (`status` in the RESPONSE body, §4.5.5).
    pub const AUTHOR_STATUS_PASS_ADD: u8 = 0x01;
    pub const AUTHOR_STATUS_PASS_REPL: u8 = 0x02;
    pub const AUTHOR_STATUS_FAIL: u8 = 0x10;
    pub const AUTHOR_STATUS_ERROR: u8 = 0x11;
    pub const AUTHOR_STATUS_FOLLOW: u8 = 0x21;

    /// Accounting flags (`flags` in the REQUEST body, §4.6.1).
    pub const ACCT_FLAG_MORE: u8 = 0x01;
    pub const ACCT_FLAG_START: u8 = 0x02;
    pub const ACCT_FLAG_STOP: u8 = 0x04;
    pub const ACCT_FLAG_WATCHDOG: u8 = 0x08;

    /// Accounting reply statuses (`status` in the REPLY body, §7.2).
    pub const ACCT_STATUS_SUCCESS: u8 = 0x01;
    pub const ACCT_STATUS_ERROR: u8 = 0x02;
    pub const ACCT_STATUS_FOLLOW: u8 = 0x21;

    /// Privilege levels shared by the request bodies.
    pub const PRIV_LVL_MIN: u8 = 0x00;
    pub const PRIV_LVL_USER: u8 = 0x01;
    pub const PRIV_LVL_ROOT: u8 = 0x0f;
    pub const PRIV_LVL_MAX: u8 = 0x0f;

    /// Header flags (see [`crate::TacacsHeader::flags`]).
    pub const FLAG_UNENCRYPTED: u8 = 0x01;
    pub const FLAG_SINGLE_CONNECT: u8 = 0x04;
}

/// Take exactly `len` bytes at `offset`, or a `BadRequest` naming `what`.
fn tacacs_take<'b>(body: &'b [u8], offset: usize, len: usize, what: &str) -> QidResult<&'b [u8]> {
    let end = offset
        .checked_add(len)
        .ok_or_else(|| QidError::BadRequest {
            message: format!("TACACS+ {what} overruns body of {} bytes", body.len()),
        })?;
    if end > body.len() {
        return Err(QidError::BadRequest {
            message: format!("TACACS+ {what} overruns body of {} bytes", body.len()),
        });
    }
    Ok(&body[offset..end])
}

/// Decode a wire string. String fields may carry non-UTF8 bytes, so they
/// decode with `String::from_utf8_lossy`. Password-bearing blobs (`data`
/// in CONTINUE and REPLY bodies) stay `Vec<u8>` instead.
fn tacacs_string(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// Decode an identity string. Usernames stay strict UTF-8 so distinct
/// non-UTF-8 identities never collapse through lossy decoding.
fn tacacs_user(bytes: &[u8], what: &str) -> QidResult<String> {
    std::str::from_utf8(bytes)
        .map(str::to_owned)
        .map_err(|_| QidError::BadRequest {
            message: format!("TACACS+ {what} is not valid UTF-8"),
        })
}

/// Check a string length against a one-octet length field.
fn tacacs_u8_len(len: usize, what: &str) -> QidResult<u8> {
    u8::try_from(len).map_err(|_| QidError::BadRequest {
        message: format!("TACACS+ {what} length {len} exceeds 255 bytes"),
    })
}

/// Check a string length against a two-octet (u16 BE) length field.
fn tacacs_u16_len(len: usize, what: &str) -> QidResult<u16> {
    u16::try_from(len).map_err(|_| QidError::BadRequest {
        message: format!("TACACS+ {what} length {len} exceeds 65535 bytes"),
    })
}

/// Reject trailing bytes left over after the declared fields.
fn tacacs_no_trailing(body_len: usize, offset: usize, what: &str) -> QidResult<()> {
    if offset != body_len {
        return Err(QidError::BadRequest {
            message: format!(
                "TACACS+ {what} has {} trailing bytes after declared fields",
                body_len - offset
            ),
        });
    }
    Ok(())
}

/// TACACS+ Authentication START body (RFC 8907 §5.1).
///
/// Wire order: `action`, `priv_lvl`, `authen_type`, `authen_service`, four
/// one-octet lengths, then the `user`, `port`, `rem_addr` and `data`
/// fields in order. `data` stays raw bytes: CHAP/MSCHAP START data is
/// binary (PPP id + challenge + response).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TacacsAuthenticationStart {
    pub action: u8,
    pub privilege_level: u8,
    pub authentication_type: u8,
    pub authentication_service: u8,
    pub user: String,
    pub port: String,
    pub remote_address: String,
    pub data: Vec<u8>,
}

/// Encode an Authentication START body (without the 12-byte header).
pub fn encode_tacacs_authentication_start(start: &TacacsAuthenticationStart) -> QidResult<Vec<u8>> {
    let user = start.user.as_bytes();
    let port = start.port.as_bytes();
    let remote_address = start.remote_address.as_bytes();
    let data: &[u8] = &start.data;
    let mut body =
        Vec::with_capacity(8 + user.len() + port.len() + remote_address.len() + data.len());
    body.push(start.action);
    body.push(start.privilege_level);
    body.push(start.authentication_type);
    body.push(start.authentication_service);
    body.push(tacacs_u8_len(user.len(), "authentication start user")?);
    body.push(tacacs_u8_len(port.len(), "authentication start port")?);
    body.push(tacacs_u8_len(
        remote_address.len(),
        "authentication start rem_addr",
    )?);
    body.push(tacacs_u8_len(data.len(), "authentication start data")?);
    body.extend_from_slice(user);
    body.extend_from_slice(port);
    body.extend_from_slice(remote_address);
    body.extend_from_slice(data);
    Ok(body)
}

/// Parse an Authentication START body (RFC 8907 §5.1).
pub fn parse_tacacs_authentication_start(body: &[u8]) -> QidResult<TacacsAuthenticationStart> {
    if body.len() < 8 {
        return Err(QidError::BadRequest {
            message: format!(
                "TACACS+ authentication start body of {} bytes is shorter than 8-byte fixed part",
                body.len()
            ),
        });
    }
    let user_len = body[4] as usize;
    let port_len = body[5] as usize;
    let rem_addr_len = body[6] as usize;
    let data_len = body[7] as usize;
    let mut offset = 8;
    let user = tacacs_take(body, offset, user_len, "authentication start user")?;
    offset += user_len;
    let port = tacacs_take(body, offset, port_len, "authentication start port")?;
    offset += port_len;
    let remote_address = tacacs_take(body, offset, rem_addr_len, "authentication start rem_addr")?;
    offset += rem_addr_len;
    let data = tacacs_take(body, offset, data_len, "authentication start data")?;
    offset += data_len;
    tacacs_no_trailing(body.len(), offset, "authentication start body")?;
    Ok(TacacsAuthenticationStart {
        action: body[0],
        privilege_level: body[1],
        authentication_type: body[2],
        authentication_service: body[3],
        user: tacacs_user(user, "authentication start user")?,
        port: tacacs_string(port),
        remote_address: tacacs_string(remote_address),
        data: data.to_vec(),
    })
}

/// TACACS+ Authentication CONTINUE body (RFC 8907 §5.3).
///
/// Wire order: `user_msg_len` and `data_len` (u16 BE), `flags`, then
/// `user_msg` and `data`. `data` stays raw bytes: it may carry a password.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TacacsAuthenticationContinue {
    pub user_msg: String,
    pub data: Vec<u8>,
    pub flags: u8,
}

/// Encode an Authentication CONTINUE body (without the 12-byte header).
pub fn encode_tacacs_authentication_continue(
    msg: &TacacsAuthenticationContinue,
) -> QidResult<Vec<u8>> {
    let user_msg = msg.user_msg.as_bytes();
    let user_msg_len = tacacs_u16_len(user_msg.len(), "authentication continue user_msg")?;
    let data_len = tacacs_u16_len(msg.data.len(), "authentication continue data")?;
    let mut body = Vec::with_capacity(5 + user_msg.len() + msg.data.len());
    body.extend_from_slice(&user_msg_len.to_be_bytes());
    body.extend_from_slice(&data_len.to_be_bytes());
    body.push(msg.flags);
    body.extend_from_slice(user_msg);
    body.extend_from_slice(&msg.data);
    Ok(body)
}

/// Parse an Authentication CONTINUE body (RFC 8907 §5.3).
pub fn parse_tacacs_authentication_continue(
    body: &[u8],
) -> QidResult<TacacsAuthenticationContinue> {
    if body.len() < 5 {
        return Err(QidError::BadRequest {
            message: format!(
                "TACACS+ authentication continue body of {} bytes is shorter than 5-byte fixed part",
                body.len()
            ),
        });
    }
    let user_msg_len = u16::from_be_bytes([body[0], body[1]]) as usize;
    let data_len = u16::from_be_bytes([body[2], body[3]]) as usize;
    let flags = body[4];
    let user_msg = tacacs_take(body, 5, user_msg_len, "authentication continue user_msg")?;
    let data = tacacs_take(
        body,
        5 + user_msg_len,
        data_len,
        "authentication continue data",
    )?;
    tacacs_no_trailing(
        body.len(),
        5 + user_msg_len + data_len,
        "authentication continue body",
    )?;
    Ok(TacacsAuthenticationContinue {
        user_msg: tacacs_string(user_msg),
        data: data.to_vec(),
        flags,
    })
}

/// TACACS+ Authentication REPLY body (RFC 8907 §5.2).
///
/// Wire order: `status`, `flags`, `server_msg_len` and `data_len` (u16 BE),
/// then `server_msg` and `data`. `data` stays raw bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TacacsAuthenticationReply {
    pub status: u8,
    pub flags: u8,
    pub msg: String,
    pub data: Vec<u8>,
}

/// Encode an Authentication REPLY body (without the 12-byte header).
pub fn encode_tacacs_authentication_reply(reply: &TacacsAuthenticationReply) -> QidResult<Vec<u8>> {
    let msg = reply.msg.as_bytes();
    let msg_len = tacacs_u16_len(msg.len(), "authentication reply server_msg")?;
    let data_len = tacacs_u16_len(reply.data.len(), "authentication reply data")?;
    let mut body = Vec::with_capacity(6 + msg.len() + reply.data.len());
    body.push(reply.status);
    body.push(reply.flags);
    body.extend_from_slice(&msg_len.to_be_bytes());
    body.extend_from_slice(&data_len.to_be_bytes());
    body.extend_from_slice(msg);
    body.extend_from_slice(&reply.data);
    Ok(body)
}

/// Parse an Authentication REPLY body (RFC 8907 §5.2).
pub fn parse_tacacs_authentication_reply(body: &[u8]) -> QidResult<TacacsAuthenticationReply> {
    if body.len() < 6 {
        return Err(QidError::BadRequest {
            message: format!(
                "TACACS+ authentication reply body of {} bytes is shorter than 6-byte fixed part",
                body.len()
            ),
        });
    }
    let status = body[0];
    let flags = body[1];
    let msg_len = u16::from_be_bytes([body[2], body[3]]) as usize;
    let data_len = u16::from_be_bytes([body[4], body[5]]) as usize;
    let msg = tacacs_take(body, 6, msg_len, "authentication reply server_msg")?;
    let data = tacacs_take(body, 6 + msg_len, data_len, "authentication reply data")?;
    tacacs_no_trailing(
        body.len(),
        6 + msg_len + data_len,
        "authentication reply body",
    )?;
    Ok(TacacsAuthenticationReply {
        status,
        flags,
        msg: tacacs_string(msg),
        data: data.to_vec(),
    })
}

/// TACACS+ Authorization REQUEST body (RFC 8907 §6.1).
///
/// Wire order: `authen_method`, `priv_lvl`, `authen_type`,
/// `authen_service`, one-octet `user`/`port`/`rem_addr` lengths plus
/// `arg_cnt`, one one-octet length per argument, then the strings and the
/// `arg_cnt` arguments in order. Arguments are plain strings: each is
/// carried as one length octet followed by its bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TacacsAuthorizationRequest {
    pub authentication_method: u8,
    pub privilege_level: u8,
    pub authentication_type: u8,
    pub authentication_service: u8,
    pub user: String,
    pub port: String,
    pub remote_address: String,
    pub arguments: Vec<String>,
}

/// Encode an Authorization REQUEST body (without the 12-byte header).
pub fn encode_tacacs_authorization_request(
    request: &TacacsAuthorizationRequest,
) -> QidResult<Vec<u8>> {
    let user = request.user.as_bytes();
    let port = request.port.as_bytes();
    let remote_address = request.remote_address.as_bytes();
    let arguments: Vec<&[u8]> = request.arguments.iter().map(|arg| arg.as_bytes()).collect();
    let arg_cnt = tacacs_u8_len(arguments.len(), "authorization request arg_cnt")?;
    for (i, arg) in arguments.iter().enumerate() {
        tacacs_u8_len(arg.len(), &format!("authorization request argument {i}"))?;
    }
    let mut body = Vec::with_capacity(
        8 + arguments.len()
            + user.len()
            + port.len()
            + remote_address.len()
            + arguments.iter().map(|arg| arg.len()).sum::<usize>(),
    );
    body.push(request.authentication_method);
    body.push(request.privilege_level);
    body.push(request.authentication_type);
    body.push(request.authentication_service);
    body.push(tacacs_u8_len(user.len(), "authorization request user")?);
    body.push(tacacs_u8_len(port.len(), "authorization request port")?);
    body.push(tacacs_u8_len(
        remote_address.len(),
        "authorization request rem_addr",
    )?);
    body.push(arg_cnt);
    for arg in &arguments {
        body.push(arg.len() as u8);
    }
    body.extend_from_slice(user);
    body.extend_from_slice(port);
    body.extend_from_slice(remote_address);
    for arg in &arguments {
        body.extend_from_slice(arg);
    }
    Ok(body)
}

/// Parse an Authorization REQUEST body (RFC 8907 §6.1).
pub fn parse_tacacs_authorization_request(body: &[u8]) -> QidResult<TacacsAuthorizationRequest> {
    if body.len() < 8 {
        return Err(QidError::BadRequest {
            message: format!(
                "TACACS+ authorization request body of {} bytes is shorter than 8-byte fixed part",
                body.len()
            ),
        });
    }
    let user_len = body[4] as usize;
    let port_len = body[5] as usize;
    let rem_addr_len = body[6] as usize;
    let arg_cnt = body[7] as usize;
    let arg_lens = tacacs_take(body, 8, arg_cnt, "authorization request argument lengths")?;
    let mut offset = 8 + arg_cnt;
    let user = tacacs_take(body, offset, user_len, "authorization request user")?;
    offset += user_len;
    let port = tacacs_take(body, offset, port_len, "authorization request port")?;
    offset += port_len;
    let remote_address = tacacs_take(body, offset, rem_addr_len, "authorization request rem_addr")?;
    offset += rem_addr_len;
    let mut arguments = Vec::with_capacity(arg_cnt);
    for (i, &len) in arg_lens.iter().enumerate() {
        let what = format!("authorization request argument {i}");
        let arg = tacacs_take(body, offset, len as usize, &what)?;
        offset += len as usize;
        arguments.push(tacacs_string(arg));
    }
    tacacs_no_trailing(body.len(), offset, "authorization request body")?;
    Ok(TacacsAuthorizationRequest {
        authentication_method: body[0],
        privilege_level: body[1],
        authentication_type: body[2],
        authentication_service: body[3],
        user: tacacs_user(user, "authorization request user")?,
        port: tacacs_string(port),
        remote_address: tacacs_string(remote_address),
        arguments,
    })
}

/// TACACS+ Authorization REPLY body (RFC 8907 §6.2).
///
/// Wire order: `status`, `arg_cnt`, `server_msg_len` and `data_len`
/// (u16 BE), one one-octet length per argument, then `server_msg`, `data`
/// and the `arg_cnt` arguments. `data` stays raw bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TacacsAuthorizationReply {
    pub status: u8,
    pub server_msg: String,
    pub data: Vec<u8>,
    pub arguments: Vec<String>,
}

/// Encode an Authorization REPLY body (without the 12-byte header).
pub fn encode_tacacs_authorization_reply(reply: &TacacsAuthorizationReply) -> QidResult<Vec<u8>> {
    let server_msg = reply.server_msg.as_bytes();
    let msg_len = tacacs_u16_len(server_msg.len(), "authorization reply server_msg")?;
    let data_len = tacacs_u16_len(reply.data.len(), "authorization reply data")?;
    let arguments: Vec<&[u8]> = reply.arguments.iter().map(|arg| arg.as_bytes()).collect();
    let arg_cnt = tacacs_u8_len(arguments.len(), "authorization reply arg_cnt")?;
    for (i, arg) in arguments.iter().enumerate() {
        tacacs_u8_len(arg.len(), &format!("authorization reply argument {i}"))?;
    }
    let mut body = Vec::with_capacity(
        6 + arguments.len()
            + server_msg.len()
            + reply.data.len()
            + arguments.iter().map(|arg| arg.len()).sum::<usize>(),
    );
    body.push(reply.status);
    body.push(arg_cnt);
    body.extend_from_slice(&msg_len.to_be_bytes());
    body.extend_from_slice(&data_len.to_be_bytes());
    for arg in &arguments {
        body.push(arg.len() as u8);
    }
    body.extend_from_slice(server_msg);
    body.extend_from_slice(&reply.data);
    for arg in &arguments {
        body.extend_from_slice(arg);
    }
    Ok(body)
}

/// Parse an Authorization REPLY body (RFC 8907 §6.2).
pub fn parse_tacacs_authorization_reply(body: &[u8]) -> QidResult<TacacsAuthorizationReply> {
    if body.len() < 6 {
        return Err(QidError::BadRequest {
            message: format!(
                "TACACS+ authorization reply body of {} bytes is shorter than 6-byte fixed part",
                body.len()
            ),
        });
    }
    let status = body[0];
    let arg_cnt = body[1] as usize;
    let server_msg_len = u16::from_be_bytes([body[2], body[3]]) as usize;
    let data_len = u16::from_be_bytes([body[4], body[5]]) as usize;
    let arg_lens = tacacs_take(body, 6, arg_cnt, "authorization reply argument lengths")?;
    let mut offset = 6 + arg_cnt;
    let server_msg = tacacs_take(
        body,
        offset,
        server_msg_len,
        "authorization reply server_msg",
    )?;
    offset += server_msg_len;
    let data = tacacs_take(body, offset, data_len, "authorization reply data")?;
    offset += data_len;
    let mut arguments = Vec::with_capacity(arg_cnt);
    for (i, &len) in arg_lens.iter().enumerate() {
        let what = format!("authorization reply argument {i}");
        let arg = tacacs_take(body, offset, len as usize, &what)?;
        offset += len as usize;
        arguments.push(tacacs_string(arg));
    }
    tacacs_no_trailing(body.len(), offset, "authorization reply body")?;
    Ok(TacacsAuthorizationReply {
        status,
        server_msg: tacacs_string(server_msg),
        data: data.to_vec(),
        arguments,
    })
}

/// TACACS+ Accounting REQUEST body (RFC 8907 §7.1).
///
/// Wire order: `flags`, `authen_method`, `priv_lvl`, `authen_type`,
/// `authen_service`, one-octet `user`/`port`/`rem_addr` lengths plus
/// `arg_cnt`, one one-octet length per argument, then the strings and the
/// `arg_cnt` arguments in order. Use [`split_tacacs_argument`] to split
/// one argument into its name, value and mandatory flag.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TacacsAccountingRequest {
    pub flags: u8,
    pub authentication_method: u8,
    pub privilege_level: u8,
    pub authentication_type: u8,
    pub authentication_service: u8,
    pub user: String,
    pub port: String,
    pub remote_address: String,
    pub arguments: Vec<String>,
}

/// Encode an Accounting REQUEST body (without the 12-byte header).
pub fn encode_tacacs_accounting_request(request: &TacacsAccountingRequest) -> QidResult<Vec<u8>> {
    let user = request.user.as_bytes();
    let port = request.port.as_bytes();
    let remote_address = request.remote_address.as_bytes();
    let arguments: Vec<&[u8]> = request.arguments.iter().map(|arg| arg.as_bytes()).collect();
    let arg_cnt = tacacs_u8_len(arguments.len(), "accounting request arg_cnt")?;
    for (i, arg) in arguments.iter().enumerate() {
        tacacs_u8_len(arg.len(), &format!("accounting request argument {i}"))?;
    }
    let mut body = Vec::with_capacity(
        9 + arguments.len()
            + user.len()
            + port.len()
            + remote_address.len()
            + arguments.iter().map(|arg| arg.len()).sum::<usize>(),
    );
    body.push(request.flags);
    body.push(request.authentication_method);
    body.push(request.privilege_level);
    body.push(request.authentication_type);
    body.push(request.authentication_service);
    body.push(tacacs_u8_len(user.len(), "accounting request user")?);
    body.push(tacacs_u8_len(port.len(), "accounting request port")?);
    body.push(tacacs_u8_len(
        remote_address.len(),
        "accounting request rem_addr",
    )?);
    body.push(arg_cnt);
    for arg in &arguments {
        body.push(arg.len() as u8);
    }
    body.extend_from_slice(user);
    body.extend_from_slice(port);
    body.extend_from_slice(remote_address);
    for arg in &arguments {
        body.extend_from_slice(arg);
    }
    Ok(body)
}

/// Parse an Accounting REQUEST body (RFC 8907 §7.1).
pub fn parse_tacacs_accounting_request(body: &[u8]) -> QidResult<TacacsAccountingRequest> {
    if body.len() < 9 {
        return Err(QidError::BadRequest {
            message: format!(
                "TACACS+ accounting request body of {} bytes is shorter than 9-byte fixed part",
                body.len()
            ),
        });
    }
    let user_len = body[5] as usize;
    let port_len = body[6] as usize;
    let rem_addr_len = body[7] as usize;
    let arg_cnt = body[8] as usize;
    let arg_lens = tacacs_take(body, 9, arg_cnt, "accounting request argument lengths")?;
    let mut offset = 9 + arg_cnt;
    let user = tacacs_take(body, offset, user_len, "accounting request user")?;
    offset += user_len;
    let port = tacacs_take(body, offset, port_len, "accounting request port")?;
    offset += port_len;
    let remote_address = tacacs_take(body, offset, rem_addr_len, "accounting request rem_addr")?;
    offset += rem_addr_len;
    let mut arguments = Vec::with_capacity(arg_cnt);
    for (i, &len) in arg_lens.iter().enumerate() {
        let what = format!("accounting request argument {i}");
        let arg = tacacs_take(body, offset, len as usize, &what)?;
        offset += len as usize;
        arguments.push(tacacs_string(arg));
    }
    tacacs_no_trailing(body.len(), offset, "accounting request body")?;
    Ok(TacacsAccountingRequest {
        flags: body[0],
        authentication_method: body[1],
        privilege_level: body[2],
        authentication_type: body[3],
        authentication_service: body[4],
        user: tacacs_user(user, "accounting request user")?,
        port: tacacs_string(port),
        remote_address: tacacs_string(remote_address),
        arguments,
    })
}

/// Split one authorization/accounting argument (RFC 8907 §§6.1, 8) at its
/// first `=` (mandatory) or `*` (optional) separator into `(name, value,
/// mandatory)`. The value may be empty. Returns `None` when the argument
/// carries no separator or its name is empty.
pub fn split_tacacs_argument(arg: &str) -> Option<(String, String, bool)> {
    let eq = arg.find('=');
    let star = arg.find('*');
    let (pos, mandatory) = match (eq, star) {
        (None, None) => return None,
        (Some(e), None) => (e, true),
        (None, Some(s)) => (s, false),
        (Some(e), Some(s)) => {
            if s < e {
                (s, false)
            } else {
                (e, true)
            }
        }
    };
    let name = &arg[..pos];
    if name.is_empty() {
        return None;
    }
    let value = &arg[pos + 1..];
    Some((name.to_string(), value.to_string(), mandatory))
}

/// TACACS+ Accounting REPLY body (RFC 8907 §7.2).
///
/// Wire order: `server_msg_len` and `data_len` (u16 BE), `status`, then
/// `server_msg` and `data`. `data` stays raw bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TacacsAccountingReply {
    pub status: u8,
    pub server_msg: String,
    pub data: Vec<u8>,
}

/// Encode an Accounting REPLY body (without the 12-byte header).
pub fn encode_tacacs_accounting_reply(reply: &TacacsAccountingReply) -> QidResult<Vec<u8>> {
    let server_msg = reply.server_msg.as_bytes();
    let msg_len = tacacs_u16_len(server_msg.len(), "accounting reply server_msg")?;
    let data_len = tacacs_u16_len(reply.data.len(), "accounting reply data")?;
    let mut body = Vec::with_capacity(5 + server_msg.len() + reply.data.len());
    body.extend_from_slice(&msg_len.to_be_bytes());
    body.extend_from_slice(&data_len.to_be_bytes());
    body.push(reply.status);
    body.extend_from_slice(server_msg);
    body.extend_from_slice(&reply.data);
    Ok(body)
}

/// Parse an Accounting REPLY body (RFC 8907 §7.2).
pub fn parse_tacacs_accounting_reply(body: &[u8]) -> QidResult<TacacsAccountingReply> {
    if body.len() < 5 {
        return Err(QidError::BadRequest {
            message: format!(
                "TACACS+ accounting reply body of {} bytes is shorter than 5-byte fixed part",
                body.len()
            ),
        });
    }
    let server_msg_len = u16::from_be_bytes([body[0], body[1]]) as usize;
    let data_len = u16::from_be_bytes([body[2], body[3]]) as usize;
    let status = body[4];
    let server_msg = tacacs_take(body, 5, server_msg_len, "accounting reply server_msg")?;
    let data = tacacs_take(body, 5 + server_msg_len, data_len, "accounting reply data")?;
    tacacs_no_trailing(
        body.len(),
        5 + server_msg_len + data_len,
        "accounting reply body",
    )?;
    Ok(TacacsAccountingReply {
        status,
        server_msg: tacacs_string(server_msg),
        data: data.to_vec(),
    })
}

/// Build the header for a reply to `request`: same version, type, flags and
/// session, sequence number incremented by one, `length` set to the reply
/// body length. Body obfuscation still uses the reply's own sequence number.
pub fn tacacs_reply_header(request: &TacacsHeader, body_len: u32) -> TacacsHeader {
    TacacsHeader {
        version: request.version,
        tacacs_type: request.tacacs_type,
        sequence_number: request.sequence_number.wrapping_add(1),
        flags: request.flags,
        session_id: request.session_id,
        length: body_len,
    }
}

/// TACACS+ body obfuscation (RFC 8907 §4.4): the body is XORed against a
/// pseudo-random pad derived from the shared secret, the session id, the
/// version and the sequence number. `pad_1 = MD5(session_id || key ||
/// version || seq_no)` and each further 16-octet block chains the previous
/// digest back in: `pad_n = MD5(session_id || key || version || seq_no ||
/// pad_{n-1})`.
pub fn tacacs_obfuscate_body(
    body: &[u8],
    key: &[u8],
    session_id: u32,
    version: u8,
    sequence_number: u8,
) -> QidResult<Vec<u8>> {
    if body.len() > 65535 {
        return Err(QidError::Crypto {
            message: format!("TACACS+ body length {} exceeds maximum 65535", body.len()),
        });
    }
    let mut prefix = Vec::with_capacity(6 + key.len());
    prefix.extend_from_slice(&session_id.to_be_bytes());
    prefix.extend_from_slice(key);
    prefix.push(version);
    prefix.push(sequence_number);
    let mut pad = Vec::with_capacity(body.len());
    let mut previous = Md5::digest(&prefix);
    pad.extend_from_slice(&previous);
    while pad.len() < body.len() {
        let mut next_input = Vec::with_capacity(prefix.len() + previous.len());
        next_input.extend_from_slice(&prefix);
        next_input.extend_from_slice(&previous);
        previous = Md5::digest(&next_input);
        pad.extend_from_slice(&previous);
    }
    pad.truncate(body.len());
    Ok(body.iter().zip(pad.iter()).map(|(a, b)| a ^ b).collect())
}

/// Reverse of [`tacacs_obfuscate_body`].
pub fn tacacs_deobfuscate_body(
    body: &[u8],
    key: &[u8],
    session_id: u32,
    version: u8,
    sequence_number: u8,
) -> QidResult<Vec<u8>> {
    tacacs_obfuscate_body(body, key, session_id, version, sequence_number)
}

/// Compute the TACACS+ per-packet checksum per RFC 8907 §4.3.
///
/// The checksum is the MD5 hash of:
///   session_id (4 octets) || version (1 octet) || seq_no (1 octet)
///   || shared_secret || padded_body
/// where padded_body is the body padded with NUL bytes to a multiple of 16.
pub fn tacacs_packet_checksum(
    body: &[u8],
    key: &[u8],
    session_id: u32,
    version: u8,
    sequence_number: u8,
) -> [u8; 16] {
    let pad_len = (16 - (body.len() % 16)) % 16;
    let mut input = Vec::with_capacity(6 + key.len() + body.len() + pad_len);
    input.extend_from_slice(&session_id.to_be_bytes());
    input.push(version);
    input.push(sequence_number);
    input.extend_from_slice(key);
    input.extend_from_slice(body);
    input.resize(input.len() + pad_len, 0);
    let digest = Md5::digest(&input);
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest);
    out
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
