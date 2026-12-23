use super::*;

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
