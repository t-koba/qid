use super::*;

#[tokio::test]
async fn eap_access_challenge_round_trips_with_state_and_authenticators() -> QidResult<()> {
    let request = signed_access_request(Some(EAP_RESPONSE))?;
    let eap = [1, 10, 0, 6, 13, 0x20]; // EAP-Request with EAP-TLS Start flag.
    let state = b"opaque state";
    let answer = handle_radius_access_request_bytes_with_authorizer(
        &request,
        TEST_SECRET,
        TEST_CONTEXT,
        &|_, user, _| {
            assert_eq!(user, "alice");
            Box::pin(std::future::ready(RadiusAccessDecision::Challenge {
                attributes: vec![
                    (attrs::EAP_MESSAGE, eap[..2].to_vec()),
                    (attrs::EAP_MESSAGE, eap[2..].to_vec()),
                    (attrs::STATE, state.to_vec()),
                    (attrs::REPLY_MESSAGE, b"not sent with EAP".to_vec()),
                ],
            }))
        },
    )
    .await?;
    let (packet, wire) = parse_radius_packet_with_wire(&answer)?;
    assert_eq!(packet.code, RadiusCode::AccessChallenge);
    assert_eq!(packet.identifier, request[1]);
    let kinds: Vec<_> = packet.attributes.iter().map(|attr| attr.kind).collect();
    assert_eq!(
        kinds,
        [
            attrs::MESSAGE_AUTHENTICATOR,
            attrs::EAP_MESSAGE,
            attrs::EAP_MESSAGE,
            attrs::STATE
        ]
    );
    let reassembled = [packet.attributes[1].value, packet.attributes[2].value].concat();
    assert_eq!(reassembled, eap);
    assert_eq!(packet.attributes[3].value, state);

    let request_authenticator = [0x42; 16];
    verify_request_message_authenticator(TEST_SECRET, wire, &packet, &request_authenticator, true)?;
    assert_eq!(
        packet.authenticator,
        radius_authenticator(TEST_SECRET, wire, &request_authenticator)
    );
    Ok(())
}

#[tokio::test]
async fn eap_access_request_without_username_reaches_authorizer() -> QidResult<()> {
    for attributes in [
        vec![RadiusAttribute {
            kind: attrs::EAP_MESSAGE,
            value: EAP_RESPONSE,
        }],
        vec![
            RadiusAttribute {
                kind: attrs::USER_NAME,
                value: &[0xff],
            },
            RadiusAttribute {
                kind: attrs::EAP_MESSAGE,
                value: EAP_RESPONSE,
            },
        ],
    ] {
        let request = signed_access_request_with_attributes(attributes)?;
        let answer = handle_radius_access_request_bytes_with_authorizer(
            &request,
            TEST_SECRET,
            TEST_CONTEXT,
            &|_, user, _| {
                assert!(user.is_empty());
                Box::pin(std::future::ready(RadiusAccessDecision::Challenge {
                    attributes: vec![(attrs::EAP_MESSAGE, vec![1, 9, 0, 6, 13, 0x20])],
                }))
            },
        )
        .await?;
        let response = crate::parse_radius_packet(&answer)?;
        assert_eq!(response.code, RadiusCode::AccessChallenge);
        assert_eq!(response.attributes[0].kind, attrs::MESSAGE_AUTHENTICATOR);
        assert_eq!(response.attributes[1].kind, attrs::EAP_MESSAGE);
        assert_eq!(response.attributes[1].value, [1, 9, 0, 6, 13, 0x20]);
    }
    Ok(())
}

#[tokio::test]
async fn incoming_eap_message_attributes_must_be_consecutive() -> QidResult<()> {
    let first = &EAP_RESPONSE[..4];
    let second = &EAP_RESPONSE[4..];
    let consecutive = signed_access_request_with_attributes(vec![
        RadiusAttribute {
            kind: attrs::USER_NAME,
            value: b"alice",
        },
        RadiusAttribute {
            kind: attrs::EAP_MESSAGE,
            value: first,
        },
        RadiusAttribute {
            kind: attrs::EAP_MESSAGE,
            value: second,
        },
    ])?;
    let answer = handle_radius_access_request_bytes_with_authorizer(
        &consecutive,
        TEST_SECRET,
        TEST_CONTEXT,
        &|_, user, _| {
            assert_eq!(user, "alice");
            Box::pin(std::future::ready(RadiusAccessDecision::Reject {
                reply_message: "not authorized".to_string(),
            }))
        },
    )
    .await?;
    let response = crate::parse_radius_packet(&answer)?;
    assert_eq!(response.code, RadiusCode::AccessReject);
    assert_eq!(response.attributes[0].kind, attrs::MESSAGE_AUTHENTICATOR);
    assert_eq!(response.attributes[1].kind, attrs::EAP_MESSAGE);
    assert_eq!(response.attributes[1].value, [4, 9, 0, 4]);

    let interleaved = signed_access_request_with_attributes(vec![
        RadiusAttribute {
            kind: attrs::EAP_MESSAGE,
            value: first,
        },
        RadiusAttribute {
            kind: attrs::USER_NAME,
            value: b"alice",
        },
        RadiusAttribute {
            kind: attrs::EAP_MESSAGE,
            value: second,
        },
    ])?;
    let result = handle_radius_access_request_bytes_with_authorizer(
        &interleaved,
        TEST_SECRET,
        TEST_CONTEXT,
        &|_, _, _| panic!("interleaved EAP attributes must not reach the authorizer"),
    )
    .await;
    assert!(matches!(result, Err(QidError::BadRequest { .. })));
    Ok(())
}

#[tokio::test]
async fn eap_request_role_reversal_gets_authenticated_no_preference_nak() -> QidResult<()> {
    let eap_request = [1, 31, 0, 5, 1];
    let request = signed_access_request_with_attributes(vec![RadiusAttribute {
        kind: attrs::EAP_MESSAGE,
        value: &eap_request,
    }])?;
    let answer = handle_radius_access_request_bytes_with_authorizer(
        &request,
        TEST_SECRET,
        TEST_CONTEXT,
        &|_, _, _| panic!("role reversal must not reach the authorizer"),
    )
    .await?;
    let (response, wire) = parse_radius_packet_with_wire(&answer)?;
    assert_eq!(response.code, RadiusCode::AccessReject);
    assert_eq!(response.attributes[0].kind, attrs::MESSAGE_AUTHENTICATOR);
    assert_eq!(response.attributes[1].kind, attrs::EAP_MESSAGE);
    assert_eq!(response.attributes[1].value, [2, 31, 0, 6, 3, 0]);
    verify_request_message_authenticator(TEST_SECRET, wire, &response, &[0x42; 16], true)?;
    assert_eq!(
        response.authenticator,
        radius_authenticator(TEST_SECRET, wire, &[0x42; 16])
    );
    Ok(())
}

#[tokio::test]
async fn eap_outcomes_are_not_valid_access_request_input() -> QidResult<()> {
    for frame in [[3, 31, 0, 4], [4, 31, 0, 4]] {
        let request = signed_access_request_with_attributes(vec![RadiusAttribute {
            kind: attrs::EAP_MESSAGE,
            value: &frame,
        }])?;
        let result = handle_radius_access_request_bytes_with_authorizer(
            &request,
            TEST_SECRET,
            TEST_CONTEXT,
            &|_, _, _| panic!("EAP outcome must not reach the authorizer"),
        )
        .await;
        assert!(matches!(result, Err(QidError::BadRequest { .. })));
    }
    Ok(())
}
