use super::encoding::*;
use super::*;

/// Build the CoA-NAK / Disconnect-NAK for a RADIUS CoA-Request /
/// Disconnect-Request packet (code 43/40).
/// Validates authenticators and returns the encoded NAK with Error-Cause 406.
pub fn build_radius_coa_response(request_bytes: &[u8], shared_secret: &[u8]) -> QidResult<Vec<u8>> {
    let (request, wire) = parse_radius_packet_with_wire(request_bytes)?;
    if request.code != RadiusCode::CoARequest && request.code != RadiusCode::DisconnectRequest {
        return Err(QidError::BadRequest {
            message: "not a CoA/Disconnect-Request packet".to_string(),
        });
    }
    // RFC 5176 §3.4: Message-Authenticator is optional in CoA/Disconnect-Request.
    // When present it is HMAC-MD5 over the packet with both the Authenticator
    // field and the attribute value zeroed; it is inserted before the MD5
    // Request Authenticator is computed, so validate it before the MD5 check.
    verify_request_message_authenticator(shared_secret, wire, &request, &[0; 16], false)?;
    verify_signed_request(shared_secret, wire, &request)?;
    let response_code = match request.code {
        RadiusCode::CoARequest => RadiusCode::CoANAK,
        RadiusCode::DisconnectRequest => RadiusCode::DisconnectNAK,
        _ => unreachable!("request code was validated above"),
    };
    let error_cause = 406u32.to_be_bytes(); // RFC 5176: Unsupported Extension.
    let mut response_attributes: Vec<_> = request
        .attributes
        .iter()
        .filter(|attribute| {
            attribute.kind == attrs::PROXY_STATE
                || (request.code == RadiusCode::CoARequest && attribute.kind == attrs::STATE)
        })
        .map(|attribute| (attribute.kind, attribute.value.to_vec()))
        .collect();
    response_attributes.push((attrs::ERROR_CAUSE, error_cause.to_vec()));
    encode_radius_response(
        request.identifier,
        &request.authenticator,
        response_code,
        response_attributes,
        shared_secret,
    )
}

/// Handle a single RADIUS CoA-Request / Disconnect-Request packet
/// (RFC 5176) via the shared [`build_radius_coa_response`] builder.
/// Validate authenticators, then return a NAK with Error-Cause 406
/// because this server has no session-action handler. Preserve required
/// Proxy-State attributes and CoA State attributes unchanged.
pub async fn handle_radius_coa_request(
    socket: &tokio::net::UdpSocket,
    peer: std::net::SocketAddr,
    request_bytes: Vec<u8>,
    shared_secret: &[u8],
) -> QidResult<()> {
    let encoded = build_radius_coa_response(&request_bytes, shared_secret)?;
    socket
        .send_to(&encoded, peer)
        .await
        .map_err(|e| QidError::Internal {
            message: format!("RADIUS CoA send_to failed: {e}"),
        })?;
    Ok(())
}
