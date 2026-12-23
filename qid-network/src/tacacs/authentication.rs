use super::*;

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
