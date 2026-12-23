use super::access::{TEST_SECRET, signed_access_request};
use super::*;

#[tokio::test]
async fn accounting_response_builder_round_trips_with_request_authenticator() -> QidResult<()> {
    let request = signed_accounting_request(
        7,
        vec![RadiusAttribute {
            kind: attrs::USER_NAME,
            value: b"alice",
        }],
    )?;
    let (request_packet, _) = parse_radius_packet_with_wire(&request)?;
    let request_authenticator = request_packet.authenticator;
    let sink = CapturingSink::new();
    let answer = build_radius_accounting_response(&request, TEST_SECRET, &sink).await?;
    let (response, wire) = parse_radius_packet_with_wire(&answer)?;
    assert_eq!(response.code, RadiusCode::AccountingResponse);
    assert_eq!(response.identifier, 7);
    assert!(response.attributes.is_empty());
    assert_eq!(
        response.authenticator,
        radius_authenticator(TEST_SECRET, wire, &request_authenticator)
    );
    Ok(())
}

#[tokio::test]
async fn accounting_response_builder_copies_proxy_state_in_order() {
    // Two Proxy-State attributes with distinct values (plus an
    // unrelated attribute between them): the response must carry
    // exactly the two Proxy-State values, in request order, and its
    // authenticator must verify with the shared secret.
    let request = signed_accounting_request(
        9,
        vec![
            RadiusAttribute {
                kind: attrs::PROXY_STATE,
                value: b"first-proxy-state",
            },
            RadiusAttribute {
                kind: 40, // Acct-Status-Type
                value: &[1, 0, 0, 0],
            },
            RadiusAttribute {
                kind: attrs::PROXY_STATE,
                value: b"second!",
            },
        ],
    )
    .unwrap();
    let (request_packet, _) = parse_radius_packet_with_wire(&request).unwrap();
    let request_authenticator = request_packet.authenticator;
    let sink = CapturingSink::new();
    let response = build_radius_accounting_response(&request, TEST_SECRET, &sink)
        .await
        .unwrap();
    let (parsed, wire) = parse_radius_packet_with_wire(&response).unwrap();
    assert_eq!(parsed.code, RadiusCode::AccountingResponse);
    assert_eq!(parsed.identifier, 9);
    let proxy_values: Vec<&[u8]> = parsed
        .attributes
        .iter()
        .filter(|attr| attr.kind == attrs::PROXY_STATE)
        .map(|attr| attr.value)
        .collect();
    assert_eq!(
        proxy_values,
        vec![b"first-proxy-state".as_slice(), b"second!".as_slice()],
        "Proxy-State attributes copied unmodified and in order"
    );
    assert_eq!(
        parsed.authenticator,
        radius_authenticator(TEST_SECRET, wire, &request_authenticator),
        "response authenticator verifies with the shared secret"
    );
}

#[tokio::test]
async fn accounting_response_builder_rejects_invalid_requests() -> QidResult<()> {
    let request = signed_accounting_request(
        7,
        vec![RadiusAttribute {
            kind: attrs::USER_NAME,
            value: b"alice",
        }],
    )?;
    let sink = CapturingSink::new();
    let error = build_radius_accounting_response(&request, b"wrong secret", &sink)
        .await
        .unwrap_err();
    assert!(
        matches!(&error, QidError::Unauthorized { message }
            if message == "RADIUS request authenticator mismatch"),
        "unexpected error: {error:?}"
    );
    let mut with_mac = signed_accounting_request(
        7,
        vec![
            RadiusAttribute {
                kind: attrs::USER_NAME,
                value: b"alice",
            },
            RadiusAttribute {
                kind: attrs::MESSAGE_AUTHENTICATOR,
                value: &[0; 16],
            },
        ],
    )?;
    // Re-sign over the Message-Authenticator bytes; the builder rejects
    // its presence before the MD5 check.
    let authenticator = radius_authenticator(TEST_SECRET, &with_mac, &[0; 16]);
    with_mac[4..20].copy_from_slice(&authenticator);
    let error = build_radius_accounting_response(&with_mac, TEST_SECRET, &sink)
        .await
        .unwrap_err();
    assert!(
        matches!(&error, QidError::BadRequest { message }
            if message == "Message-Authenticator is not permitted in Accounting-Request"),
        "unexpected error: {error:?}"
    );
    let access = signed_access_request(None)?;
    let error = build_radius_accounting_response(&access, TEST_SECRET, &sink)
        .await
        .unwrap_err();
    assert!(
        matches!(&error, QidError::BadRequest { message }
            if message == "not an Accounting-Request packet"),
        "unexpected error: {error:?}"
    );
    Ok(())
}

#[test]
fn coa_response_builder_preserves_proxy_state_and_state_in_order() -> QidResult<()> {
    let request = signed_coa_request(
        RadiusCode::CoARequest,
        vec![
            RadiusAttribute {
                kind: attrs::PROXY_STATE,
                value: b"first-proxy",
            },
            RadiusAttribute {
                kind: attrs::USER_NAME,
                value: b"alice",
            },
            RadiusAttribute {
                kind: attrs::STATE,
                value: b"opaque state",
            },
            RadiusAttribute {
                kind: attrs::PROXY_STATE,
                value: b"second-proxy",
            },
        ],
        false,
    )?;
    let (request_packet, _) = parse_radius_packet_with_wire(&request)?;
    let request_authenticator = request_packet.authenticator;
    let answer = build_radius_coa_response(&request, TEST_SECRET)?;
    let (response, wire) = parse_radius_packet_with_wire(&answer)?;
    assert_eq!(response.code, RadiusCode::CoANAK);
    assert_eq!(response.identifier, 7);
    let kinds: Vec<u8> = response.attributes.iter().map(|attr| attr.kind).collect();
    assert_eq!(
        kinds,
        vec![
            attrs::PROXY_STATE,
            attrs::STATE,
            attrs::PROXY_STATE,
            attrs::ERROR_CAUSE
        ]
    );
    assert_eq!(response.attributes[0].value, b"first-proxy");
    assert_eq!(response.attributes[1].value, b"opaque state");
    assert_eq!(response.attributes[2].value, b"second-proxy");
    assert_eq!(response.attributes[3].value, 406u32.to_be_bytes());
    assert!(
        response
            .attributes
            .iter()
            .all(|attr| attr.kind != attrs::USER_NAME),
        "User-Name must not be echoed"
    );
    assert_eq!(
        response.authenticator,
        radius_authenticator(TEST_SECRET, wire, &request_authenticator)
    );
    Ok(())
}

#[test]
fn disconnect_response_builder_drops_state() -> QidResult<()> {
    let request = signed_coa_request(
        RadiusCode::DisconnectRequest,
        vec![
            RadiusAttribute {
                kind: attrs::PROXY_STATE,
                value: b"proxy",
            },
            RadiusAttribute {
                kind: attrs::STATE,
                value: b"opaque state",
            },
            RadiusAttribute {
                kind: attrs::USER_NAME,
                value: b"alice",
            },
        ],
        true,
    )?;
    let (request_packet, _) = parse_radius_packet_with_wire(&request)?;
    let request_authenticator = request_packet.authenticator;
    let answer = build_radius_coa_response(&request, TEST_SECRET)?;
    let (response, wire) = parse_radius_packet_with_wire(&answer)?;
    assert_eq!(response.code, RadiusCode::DisconnectNAK);
    let kinds: Vec<u8> = response.attributes.iter().map(|attr| attr.kind).collect();
    assert_eq!(kinds, vec![attrs::PROXY_STATE, attrs::ERROR_CAUSE]);
    assert_eq!(response.attributes[0].value, b"proxy");
    assert_eq!(response.attributes[1].value, 406u32.to_be_bytes());
    assert_eq!(
        response.authenticator,
        radius_authenticator(TEST_SECRET, wire, &request_authenticator)
    );
    Ok(())
}

#[test]
fn coa_response_builder_rejects_invalid_requests() -> QidResult<()> {
    let request = signed_coa_request(
        RadiusCode::CoARequest,
        vec![RadiusAttribute {
            kind: attrs::USER_NAME,
            value: b"alice",
        }],
        false,
    )?;
    let mut tampered = request.clone();
    tampered[4] ^= 1;
    assert!(build_radius_coa_response(&tampered, TEST_SECRET).is_err());
    let error = build_radius_coa_response(&request, b"wrong secret").unwrap_err();
    assert!(
        matches!(&error, QidError::Unauthorized { .. }),
        "unexpected error: {error:?}"
    );
    let access = signed_access_request(None)?;
    let error = build_radius_coa_response(&access, TEST_SECRET).unwrap_err();
    assert!(
        matches!(&error, QidError::BadRequest { message }
            if message == "not a CoA/Disconnect-Request packet"),
        "unexpected error: {error:?}"
    );
    Ok(())
}
