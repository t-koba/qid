use super::*;

#[tokio::test]
async fn radius_v11_access_ignores_message_authenticators_before_policy() -> QidResult<()> {
    use crate::radius_v11::parse_radius_v11_packet;

    let context = RadiusAccessRequestContext::Tls {
        peer_fingerprint: [0xaf; 32],
    };
    let token = [0x69, 0, 0xff, 0x80];
    let user_name = RadiusAttribute {
        kind: attrs::USER_NAME,
        value: b"alice",
    };
    for attributes in [
        vec![user_name.clone()],
        vec![
            RadiusAttribute {
                kind: attrs::MESSAGE_AUTHENTICATOR,
                value: &[0x42; 16],
            },
            user_name,
            RadiusAttribute {
                kind: attrs::MESSAGE_AUTHENTICATOR,
                value: b"wrong size",
            },
        ],
    ] {
        let request = RadiusV11Packet {
            code: RadiusCode::AccessRequest,
            token,
            attributes,
        };
        let response = handle_radius_v11_access_request_with_authorizer(
            request,
            context,
            &|peer, subject, request| {
                assert_eq!(peer, context);
                assert_eq!(subject, "alice");
                assert!(matches!(request, RadiusAccessRequest::V11(_)));
                assert_eq!(request.attributes().len(), 1);
                assert_eq!(request.attributes()[0].kind, attrs::USER_NAME);
                Box::pin(std::future::ready(RadiusAccessDecision::Accept {
                    reply_message: "ok".into(),
                    session_timeout_seconds: None,
                }))
            },
        )
        .await?;
        let response = parse_radius_v11_packet(&response)?;
        assert_eq!(response.code, RadiusCode::AccessAccept);
        assert_eq!(response.token, token);
        assert_eq!(response.attributes.len(), 1);
        assert_eq!(response.attributes[0].kind, attrs::REPLY_MESSAGE);
    }
    Ok(())
}

#[tokio::test]
async fn access_responses_echo_proxy_state_in_order_for_every_outcome() -> QidResult<()> {
    use crate::radius_v11::{RadiusV11Packet, parse_radius_v11_packet};

    let challenge = [1, 10, 0, 6, 13, 0x20];
    let cases = [
        (
            RadiusCode::AccessAccept,
            RadiusAccessDecision::Accept {
                reply_message: "accepted".into(),
                session_timeout_seconds: None,
            },
        ),
        (
            RadiusCode::AccessReject,
            RadiusAccessDecision::Reject {
                reply_message: "rejected".into(),
            },
        ),
        (
            RadiusCode::AccessChallenge,
            RadiusAccessDecision::Challenge {
                attributes: vec![
                    (attrs::EAP_MESSAGE, challenge[..2].to_vec()),
                    (attrs::EAP_MESSAGE, challenge[2..].to_vec()),
                    (attrs::STATE, b"opaque state".to_vec()),
                    (attrs::PROXY_STATE, b"policy value".to_vec()),
                ],
            },
        ),
    ];
    let request_attributes = || {
        vec![
            RadiusAttribute {
                kind: attrs::PROXY_STATE,
                value: b"first proxy",
            },
            RadiusAttribute {
                kind: attrs::USER_NAME,
                value: b"alice",
            },
            RadiusAttribute {
                kind: attrs::EAP_MESSAGE,
                value: EAP_RESPONSE,
            },
            RadiusAttribute {
                kind: attrs::PROXY_STATE,
                value: b"second proxy",
            },
        ]
    };
    let tls_context = RadiusAccessRequestContext::Tls {
        peer_fingerprint: [0x65; 32],
    };
    let token = [0x01, 0x23, 0x45, 0x67];

    for (expected_code, decision) in cases {
        let request = signed_access_request_with_attributes(request_attributes())?;
        let answer = handle_radius_access_request_bytes_with_authorizer(
            &request,
            TEST_SECRET,
            TEST_CONTEXT,
            &|_, _, _| Box::pin(std::future::ready(decision.clone())),
        )
        .await?;
        let (response, wire) = parse_radius_packet_with_wire(&answer)?;
        assert_eq!(response.code, expected_code);
        let proxy_state: Vec<_> = response
            .attributes
            .iter()
            .filter(|attribute| attribute.kind == attrs::PROXY_STATE)
            .map(|attribute| attribute.value)
            .collect();
        assert_eq!(proxy_state, [b"first proxy".as_slice(), b"second proxy"]);
        verify_request_message_authenticator(TEST_SECRET, wire, &response, &[0x42; 16], true)?;
        assert_eq!(
            response.authenticator,
            radius_authenticator(TEST_SECRET, wire, &[0x42; 16])
        );

        let request = RadiusV11Packet {
            code: RadiusCode::AccessRequest,
            token,
            attributes: request_attributes(),
        };
        let answer =
            handle_radius_v11_access_request_with_authorizer(request, tls_context, &|_, _, _| {
                Box::pin(std::future::ready(decision.clone()))
            })
            .await?;
        let response = parse_radius_v11_packet(&answer)?;
        assert_eq!(response.code, expected_code);
        assert_eq!(response.token, token);
        let proxy_state: Vec<_> = response
            .attributes
            .iter()
            .filter(|attribute| attribute.kind == attrs::PROXY_STATE)
            .map(|attribute| attribute.value)
            .collect();
        assert_eq!(proxy_state, [b"first proxy".as_slice(), b"second proxy"]);
    }
    Ok(())
}

#[test]
fn all_access_responses_have_first_valid_message_authenticator() -> QidResult<()> {
    let request_authenticator = [0x73; 16];
    for (code, attributes) in [
        (
            RadiusCode::AccessAccept,
            vec![(attrs::REPLY_MESSAGE, b"accepted".to_vec())],
        ),
        (
            RadiusCode::AccessReject,
            vec![
                (attrs::REPLY_MESSAGE, b"rejected".to_vec()),
                (attrs::MESSAGE_AUTHENTICATOR, vec![0xa5; 16]),
            ],
        ),
        (
            RadiusCode::AccessChallenge,
            vec![(attrs::STATE, b"opaque state".to_vec())],
        ),
    ] {
        let answer =
            encode_radius_response(31, &request_authenticator, code, attributes, TEST_SECRET)?;
        let (response, wire) = parse_radius_packet_with_wire(&answer)?;
        assert_eq!(response.code, code);
        assert_eq!(
            response.attributes.first().map(|attribute| attribute.kind),
            Some(attrs::MESSAGE_AUTHENTICATOR)
        );
        assert_eq!(
            response
                .attributes
                .iter()
                .filter(|attribute| attribute.kind == attrs::MESSAGE_AUTHENTICATOR)
                .count(),
            1
        );
        verify_request_message_authenticator(
            TEST_SECRET,
            wire,
            &response,
            &request_authenticator,
            true,
        )?;
        assert_eq!(
            response.authenticator,
            radius_authenticator(TEST_SECRET, wire, &request_authenticator)
        );
    }
    Ok(())
}
