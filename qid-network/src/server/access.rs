use super::eap::*;
use super::encoding::*;
use super::*;

pub(super) async fn unconfigured_access_decision() -> RadiusAccessDecision {
    RadiusAccessDecision::Reject {
        reply_message: "RADIUS access policy is not configured".to_string(),
    }
}

pub async fn handle_radius_access_request_with_authorizer(
    socket: &tokio::net::UdpSocket,
    peer: SocketAddr,
    request_bytes: Vec<u8>,
    shared_secret: &[u8],
    authorizer: &RadiusAccessCallback<'_>,
) -> QidResult<()> {
    let encoded = handle_radius_access_request_bytes_with_authorizer(
        &request_bytes,
        shared_secret,
        RadiusAccessRequestContext::Udp(peer),
        authorizer,
    )
    .await?;
    socket
        .send_to(&encoded, peer)
        .await
        .map_err(|e| QidError::Internal {
            message: format!("RADIUS send_to failed: {e}"),
        })?;
    Ok(())
}

/// Validate and answer a RADIUS Access-Request with its supplied transport context.
/// The authorizer is called only after Message-Authenticator verification.
pub async fn handle_radius_access_request_bytes_with_authorizer(
    request_bytes: &[u8],
    shared_secret: &[u8],
    context: RadiusAccessRequestContext,
    authorizer: &RadiusAccessCallback<'_>,
) -> QidResult<Vec<u8>> {
    process_radius_access_request(request_bytes, shared_secret, |user_name, request| {
        authorizer(context, user_name, RadiusAccessRequest::Legacy(request))
    })
    .await
}

pub(super) async fn process_radius_access_request(
    request_bytes: &[u8],
    shared_secret: &[u8],
    authorizer: impl for<'a> FnOnce(&'a str, &'a RadiusPacket<'a>) -> RadiusAccessFuture<'a>,
) -> QidResult<Vec<u8>> {
    let (request, _) = verify_radius_access_request(request_bytes, shared_secret)?;
    let (code, mut attributes) = access_response(
        &request.attributes,
        |user_name| authorizer(user_name, &request),
        std::convert::identity,
    )
    .await?;
    preserve_radius_proxy_state(&request.attributes, &mut attributes);
    encode_radius_response(
        request.identifier,
        &request.authenticator,
        code,
        attributes,
        shared_secret,
    )
}

/// Answer a RADIUS/1.1 Access-Request from an authenticated, pinned TLS peer.
pub async fn handle_radius_v11_access_request_with_authorizer(
    mut request: RadiusV11Packet<'_>,
    context: RadiusAccessRequestContext,
    authorizer: &RadiusAccessCallback<'_>,
) -> QidResult<Vec<u8>> {
    require_radius_v11_access_request(request.code, context)?;
    request.ignore_message_authenticator();
    let response_error = |error| QidError::Internal {
        message: format!("unable to build RADIUS/1.1 Access-Request reply: {error}"),
    };
    let (code, mut attributes) = access_response(
        &request.attributes,
        |user_name| authorizer(context, user_name, RadiusAccessRequest::V11(&request)),
        response_error,
    )
    .await?;
    preserve_radius_proxy_state(&request.attributes, &mut attributes);
    encode_radius_v11_response(request.token, code, attributes).map_err(response_error)
}

pub(crate) fn require_radius_v11_access_request(
    code: RadiusCode,
    context: RadiusAccessRequestContext,
) -> QidResult<()> {
    if code != RadiusCode::AccessRequest
        || !matches!(context, RadiusAccessRequestContext::Tls { .. })
    {
        return Err(QidError::BadRequest {
            message: "expected a RADIUS/1.1 Access-Request over TLS".into(),
        });
    }
    Ok(())
}

/// Copy the request's hop-by-hop Proxy-State values into its Access response.
/// RFC 2865 §2 requires them unchanged and in order; policy cannot choose these values.
pub fn preserve_radius_proxy_state(
    request_attributes: &[RadiusAttribute<'_>],
    response_attributes: &mut Vec<(u8, Vec<u8>)>,
) {
    response_attributes.retain(|(kind, _)| *kind != attrs::PROXY_STATE);
    response_attributes.extend(
        request_attributes
            .iter()
            .filter(|attribute| attribute.kind == attrs::PROXY_STATE)
            .map(|attribute| (attrs::PROXY_STATE, attribute.value.to_vec())),
    );
}

pub(super) async fn access_response<'a>(
    attributes: &[RadiusAttribute<'a>],
    authorizer: impl FnOnce(&'a str) -> RadiusAccessFuture<'a>,
    response_error: impl FnOnce(QidError) -> QidError,
) -> QidResult<RadiusResponse> {
    let eap_frame = eap_request_frame(attributes)?;
    let eap_identifier = match eap_frame {
        Some(frame) if frame.code == EapCode::Request => {
            // RFC 3579 §2.6.2: role reversal is unsupported. Return the
            // recommended EAP-Response/Nak with no preferred method.
            let nak = vec![
                EapCode::Response.as_byte(),
                frame.identifier,
                0,
                6,
                crate::EapMethod::Nak.as_byte(),
                0,
            ];
            return Ok((RadiusCode::AccessReject, vec![(attrs::EAP_MESSAGE, nak)]));
        }
        Some(frame) if frame.code == EapCode::Response => Some(frame.identifier),
        Some(_) => {
            return Err(QidError::BadRequest {
                message: "Access-Request EAP-Message must contain EAP-Response".to_string(),
            });
        }
        None => None,
    };
    let user_name = attributes
        .iter()
        .find(|attr| attr.kind == attrs::USER_NAME)
        .and_then(|attr| std::str::from_utf8(attr.value).ok())
        .unwrap_or("");
    decide_radius_response(user_name, eap_identifier, authorizer)
        .await
        .map_err(response_error)
}

// Shared byte-entry gate: neither policy nor an EAP method sees an unverified request.
pub(crate) fn verify_radius_access_request<'a>(
    request_bytes: &'a [u8],
    shared_secret: &[u8],
) -> QidResult<(RadiusPacket<'a>, &'a [u8])> {
    let (request, wire) = parse_radius_packet_with_wire(request_bytes)?;
    if request.code != RadiusCode::AccessRequest {
        return Err(QidError::BadRequest {
            message: "not an Access-Request packet".to_string(),
        });
    }
    // RFC 2865 §4.1: the Access-Request Authenticator is a client nonce, not a MAC.
    verify_request_message_authenticator(
        shared_secret,
        wire,
        &request,
        &request.authenticator,
        true,
    )?;
    Ok((request, wire))
}
