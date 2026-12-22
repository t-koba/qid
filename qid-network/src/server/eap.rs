use super::*;

pub(crate) fn eap_request_frame(attributes: &[RadiusAttribute<'_>]) -> QidResult<Option<EapFrame>> {
    let mut eap = Vec::new();
    let mut found_eap = false;
    let mut ended_eap = false;
    for attribute in attributes {
        if attribute.kind == attrs::EAP_MESSAGE {
            if attribute.value.is_empty() {
                return Err(QidError::BadRequest {
                    message: "empty EAP-Message fragment in Access-Request".into(),
                });
            }
            if ended_eap {
                return Err(QidError::BadRequest {
                    message: "EAP-Message attributes must be consecutive".to_string(),
                });
            }
            found_eap = true;
            eap.extend_from_slice(attribute.value);
        } else if found_eap {
            ended_eap = true;
        }
    }
    if !found_eap {
        return Ok(None);
    }
    Ok(Some(parse_complete_eap_frame(&eap)?))
}

pub(super) fn parse_complete_eap_frame(eap: &[u8]) -> QidResult<EapFrame> {
    let frame = parse_eap_frame(eap)?;
    if usize::from(frame.length) != eap.len() {
        return Err(QidError::BadRequest {
            message: "EAP-Message contains bytes beyond its declared frame".to_string(),
        });
    }
    Ok(frame)
}

pub(super) type RadiusResponse = (RadiusCode, Vec<(u8, Vec<u8>)>);

pub(super) async fn decide_radius_response<'a>(
    user_name: &'a str,
    eap_identifier: Option<u8>,
    authorizer: impl FnOnce(&'a str) -> RadiusAccessFuture<'a>,
) -> QidResult<RadiusResponse> {
    let decision = if user_name.is_empty() && eap_identifier.is_none() {
        RadiusAccessDecision::Reject {
            reply_message: "missing user-name".to_string(),
        }
    } else {
        authorizer(user_name).await
    };
    let (code, mut attributes, eap_code, reply_message) = match decision {
        RadiusAccessDecision::Accept {
            reply_message,
            session_timeout_seconds,
        } => {
            let mut attributes = Vec::new();
            if let Some(timeout) = session_timeout_seconds {
                // RFC 2865 §5.27: Session-Timeout is a 4-octet unsigned integer.
                attributes.push((attrs::SESSION_TIMEOUT, timeout.to_be_bytes().to_vec()));
            }
            (
                RadiusCode::AccessAccept,
                attributes,
                EapCode::Success,
                reply_message,
            )
        }
        RadiusAccessDecision::Reject { reply_message } => (
            RadiusCode::AccessReject,
            Vec::new(),
            EapCode::Failure,
            reply_message,
        ),
        RadiusAccessDecision::Challenge { attributes } => {
            if eap_identifier.is_some()
                && !attributes
                    .iter()
                    .any(|(kind, _)| *kind == attrs::EAP_MESSAGE)
            {
                return Err(QidError::BadRequest {
                    message: "Access-Challenge for an EAP request requires EAP-Message".to_string(),
                });
            }
            return Ok((RadiusCode::AccessChallenge, attributes));
        }
    };
    // RFC 3579 §3.1: send the EAP outcome instead of Reply-Message.
    attributes.push(match eap_identifier {
        Some(identifier) => (
            attrs::EAP_MESSAGE,
            vec![eap_code.as_byte(), identifier, 0, 4],
        ),
        None => (attrs::REPLY_MESSAGE, reply_message.into_bytes()),
    });
    Ok((code, attributes))
}

pub(super) fn validate_access_challenge_state(attributes: &[(u8, Vec<u8>)]) -> QidResult<()> {
    let mut seen = false;
    for (kind, value) in attributes {
        if *kind != attrs::STATE {
            continue;
        }
        if seen {
            return Err(QidError::BadRequest {
                message: "duplicate State attribute in Access-Challenge".to_string(),
            });
        }
        if value.is_empty() {
            return Err(QidError::BadRequest {
                message: "empty State attribute in Access-Challenge".to_string(),
            });
        }
        seen = true;
    }
    Ok(())
}

pub(super) fn validate_eap_challenge(attributes: &[(u8, Vec<u8>)]) -> QidResult<()> {
    let mut eap = Vec::new();
    let mut fragments = attributes
        .iter()
        .skip_while(|(kind, _)| *kind != attrs::EAP_MESSAGE);
    for (kind, fragment) in fragments.by_ref() {
        if *kind != attrs::EAP_MESSAGE {
            break;
        }
        if fragment.is_empty() {
            return Err(QidError::BadRequest {
                message: "empty EAP-Message fragment in Access-Challenge".to_string(),
            });
        }
        eap.extend_from_slice(fragment);
    }
    // RFC 3579 §3.1: EAP-Message fragments must be consecutive.
    if fragments.any(|(kind, _)| *kind == attrs::EAP_MESSAGE) {
        return Err(QidError::BadRequest {
            message: "non-consecutive EAP-Message fragments in Access-Challenge".to_string(),
        });
    }
    if parse_complete_eap_frame(&eap)?.code != EapCode::Request {
        return Err(QidError::BadRequest {
            message: "Access-Challenge EAP-Message must contain an EAP-Request".to_string(),
        });
    }
    Ok(())
}

/// Encode a RADIUS/1.1 response without a Message-Authenticator.
pub fn encode_radius_v11_response(
    token: [u8; 4],
    code: RadiusCode,
    mut attributes: Vec<(u8, Vec<u8>)>,
) -> QidResult<Vec<u8>> {
    attributes.retain(|(kind, _)| *kind != attrs::MESSAGE_AUTHENTICATOR);
    let encoded = (|| {
        if code == RadiusCode::AccessChallenge && prepare_access_challenge(&mut attributes)? {
            validate_eap_challenge(&attributes)?;
        }
        encode_radius_v11_packet(&RadiusV11Packet {
            code,
            token,
            attributes: attributes
                .iter()
                .map(|(kind, value)| RadiusAttribute { kind: *kind, value })
                .collect(),
        })
    })();
    // RADIUS/1.1 Vendor-Specific Attributes can carry raw MPPE keys.
    for (kind, value) in &mut attributes {
        if *kind == attrs::VENDOR_SPECIFIC {
            value.zeroize();
        }
    }
    encoded
}

pub(super) fn prepare_access_challenge(attributes: &mut Vec<(u8, Vec<u8>)>) -> QidResult<bool> {
    validate_access_challenge_state(attributes)?;
    if attributes.is_empty() {
        return Err(QidError::BadRequest {
            message: "Access-Challenge requires at least one attribute".to_string(),
        });
    }
    let has_eap = attributes
        .iter()
        .any(|(kind, _)| *kind == attrs::EAP_MESSAGE);
    if has_eap {
        attributes.retain(|(kind, _)| *kind != attrs::REPLY_MESSAGE);
    }
    Ok(has_eap)
}
