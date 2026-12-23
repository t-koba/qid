use super::*;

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
