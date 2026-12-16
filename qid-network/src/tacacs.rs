//! TACACS+ (RFC 8907) wire protocol types, codecs, and constants.

use md5::{Digest, Md5};
use qid_core::error::{QidError, QidResult};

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
