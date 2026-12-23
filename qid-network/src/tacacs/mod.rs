//! TACACS+ (RFC 8907) wire protocol types, codecs, and constants.

use md5::{Digest, Md5};
use qid_core::error::{QidError, QidResult};

mod accounting;
mod authentication;
mod authorization;
mod packet;

pub use {accounting::*, authentication::*, authorization::*, packet::*};

/// Authentication types (`authen_type` in the START body, §4.5.1).
pub const AUTHEN_TYPE_ASCII: u8 = 0x01;
pub const AUTHEN_TYPE_PAP: u8 = 0x02;
pub const AUTHEN_TYPE_CHAP: u8 = 0x03;

/// Authentication actions (`action` in the START body, §4.5.1).
pub const AUTHEN_ACTION_LOGIN: u8 = 0x01;
pub const AUTHEN_ACTION_CHPASS: u8 = 0x02;

/// Authentication services (`authen_service` in the AUTHORIZATION and
/// ACCOUNTING request bodies, §§4.5.3, 4.6.1).
pub const AUTHEN_SVC_LOGIN: u8 = 0x01;
pub const AUTHEN_SVC_PPP: u8 = 0x03;

/// Authentication reply statuses (`status` in the REPLY body, §4.5.4).
pub const AUTHEN_STATUS_PASS: u8 = 0x01;
pub const AUTHEN_STATUS_FAIL: u8 = 0x02;
pub const AUTHEN_STATUS_GETDATA: u8 = 0x03;
pub const AUTHEN_STATUS_GETUSER: u8 = 0x04;
pub const AUTHEN_STATUS_GETPASS: u8 = 0x05;

/// Authentication reply flags (`flags` in the REPLY body, §4.5.4).
pub const AUTHEN_FLAG_NOECHO: u8 = 0x01;

/// Authentication continue flags (`flags` in the CONTINUE body, §4.5.2).
pub const CONTINUE_FLAG_ABORT: u8 = 0x01;

/// Authorization methods (`authen_method` in the REQUEST body, §4.5.3).
pub const AUTHOR_METH_TACACSPLUS: u8 = 0x06;

/// Authorization response statuses (`status` in the RESPONSE body, §4.5.5).
pub const AUTHOR_STATUS_PASS_ADD: u8 = 0x01;
pub const AUTHOR_STATUS_PASS_REPL: u8 = 0x02;
pub const AUTHOR_STATUS_FAIL: u8 = 0x10;

/// Accounting flags (`flags` in the REQUEST body, §4.6.1).
pub const ACCT_FLAG_START: u8 = 0x02;

/// Accounting reply statuses (`status` in the REPLY body, §7.2).
pub const ACCT_STATUS_SUCCESS: u8 = 0x01;
pub const ACCT_STATUS_ERROR: u8 = 0x02;

/// Privilege levels shared by the request bodies.
pub const PRIV_LVL_USER: u8 = 0x01;
pub const PRIV_LVL_ROOT: u8 = 0x0f;

/// Header flags (see [`crate::TacacsHeader::flags`]).
pub const FLAG_UNENCRYPTED: u8 = 0x01;
pub const FLAG_SINGLE_CONNECT: u8 = 0x04;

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
