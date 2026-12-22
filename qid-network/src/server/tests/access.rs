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

const TEST_CONTEXT: RadiusAccessRequestContext = RadiusAccessRequestContext::Udp(SocketAddr::new(
    std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1)),
    18120,
));
pub(super) const TEST_SECRET: &[u8] = b"synthetic-radius-challenge-test";
const EAP_RESPONSE: &[u8] = &[2, 9, 0, 10, 1, b'a', b'l', b'i', b'c', b'e'];

pub(super) fn signed_access_request(eap: Option<&[u8]>) -> QidResult<Vec<u8>> {
    let mut attributes = vec![RadiusAttribute {
        kind: attrs::USER_NAME,
        value: b"alice",
    }];
    if let Some(eap) = eap {
        attributes.push(RadiusAttribute {
            kind: attrs::EAP_MESSAGE,
            value: eap,
        });
    }
    signed_access_request_with_attributes(attributes)
}

fn signed_access_request_with_attributes(
    mut attributes: Vec<RadiusAttribute<'_>>,
) -> QidResult<Vec<u8>> {
    let authenticator = [0x42; 16];
    attributes.push(RadiusAttribute {
        kind: attrs::MESSAGE_AUTHENTICATOR,
        value: &[0; 16],
    });
    let mut wire = encode_radius_packet(&RadiusPacket {
        code: RadiusCode::AccessRequest,
        identifier: 17,
        authenticator,
        attributes,
    });
    let offset = wire.len() - 16;
    let mac = radius_message_authenticator(TEST_SECRET, &wire, &authenticator, offset)?;
    wire[offset..].copy_from_slice(&mac);
    Ok(wire)
}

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

#[tokio::test]
async fn non_eap_access_challenge_preserves_reply_message() -> QidResult<()> {
    let request = signed_access_request(None)?;
    let answer = handle_radius_access_request_bytes_with_authorizer(
        &request,
        TEST_SECRET,
        TEST_CONTEXT,
        &|_, _, _| {
            Box::pin(std::future::ready(RadiusAccessDecision::Challenge {
                attributes: vec![(attrs::REPLY_MESSAGE, b"Enter passcode".to_vec())],
            }))
        },
    )
    .await?;
    let packet = crate::parse_radius_packet(&answer)?;
    assert_eq!(packet.code, RadiusCode::AccessChallenge);
    assert_eq!(packet.attributes.len(), 2);
    assert_eq!(packet.attributes[0].kind, attrs::MESSAGE_AUTHENTICATOR);
    assert_eq!(packet.attributes[1].kind, attrs::REPLY_MESSAGE);
    assert_eq!(packet.attributes[1].value, b"Enter passcode");
    Ok(())
}

#[tokio::test]
async fn malformed_access_challenges_fail_closed() -> QidResult<()> {
    let request = signed_access_request(Some(EAP_RESPONSE))?;
    let eap = |value: &[u8]| (attrs::EAP_MESSAGE, value.to_vec());
    for (case, attributes) in [
        ("missing EAP-Message", vec![(attrs::STATE, vec![1])]),
        ("empty fragment", vec![eap(&[]), eap(&[1, 10, 0, 5, 1])]),
        ("truncated frame", vec![eap(&[1, 10, 0]), eap(&[6, 1])]),
        ("trailing bytes", vec![eap(&[1, 10, 0, 5, 1]), eap(&[0])]),
        ("missing Type", vec![eap(&[1, 10, 0, 4])]),
        ("not an EAP-Request", vec![eap(EAP_RESPONSE)]),
        (
            "empty State",
            vec![eap(&[1, 10, 0, 6, 13, 0x20]), (attrs::STATE, Vec::new())],
        ),
        (
            "duplicate State",
            vec![
                eap(&[1, 10, 0, 6, 13, 0x20]),
                (attrs::STATE, vec![1]),
                (attrs::STATE, vec![2]),
            ],
        ),
        (
            "non-consecutive fragments",
            vec![eap(&[1, 10]), (attrs::STATE, vec![1]), eap(&[0, 5, 1])],
        ),
    ] {
        let result = handle_radius_access_request_bytes_with_authorizer(
            &request,
            TEST_SECRET,
            TEST_CONTEXT,
            &|_, _, _| {
                Box::pin(std::future::ready(RadiusAccessDecision::Challenge {
                    attributes: attributes.clone(),
                }))
            },
        )
        .await;
        assert!(matches!(result, Err(QidError::BadRequest { .. })), "{case}");
    }
    let request = signed_access_request(None)?;
    let result = handle_radius_access_request_bytes_with_authorizer(
        &request,
        TEST_SECRET,
        TEST_CONTEXT,
        &|_, _, _| {
            Box::pin(std::future::ready(RadiusAccessDecision::Challenge {
                attributes: Vec::new(),
            }))
        },
    )
    .await;
    assert!(
        matches!(result, Err(QidError::BadRequest { .. })),
        "no challenge attributes"
    );
    Ok(())
}

#[tokio::test]
async fn empty_username_is_rejected() -> QidResult<()> {
    let (code, attributes) = decide_radius_response("", None, |_| {
        panic!("missing user-name must not reach the authorizer")
    })
    .await?;
    assert_eq!(code, RadiusCode::AccessReject);
    assert_eq!(attributes[0].0, attrs::REPLY_MESSAGE);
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

#[tokio::test]
async fn named_user_is_rejected_without_authorizer_approval() -> QidResult<()> {
    let (code, attributes) = decide_radius_response("alice", None, |_| {
        Box::pin(std::future::ready(RadiusAccessDecision::Reject {
            reply_message: "not authorized".to_string(),
        }))
    })
    .await?;
    assert_eq!(code, RadiusCode::AccessReject);
    assert!(
        attributes
            .iter()
            .any(|(kind, _)| *kind == attrs::REPLY_MESSAGE)
    );
    Ok(())
}

#[tokio::test]
async fn named_user_is_accepted_with_authorizer_approval() -> QidResult<()> {
    let (code, attributes) = decide_radius_response("alice", None, |_| {
        Box::pin(std::future::ready(RadiusAccessDecision::Accept {
            reply_message: "accepted".to_string(),
            session_timeout_seconds: Some(3600),
        }))
    })
    .await?;
    assert_eq!(code, RadiusCode::AccessAccept);
    assert!(
        attributes
            .iter()
            .any(|(kind, _)| *kind == attrs::SESSION_TIMEOUT)
    );
    Ok(())
}

#[tokio::test]
async fn session_timeout_encodes_as_four_octet_big_endian() -> QidResult<()> {
    let (_, attributes) = decide_radius_response("alice", None, |_| {
        Box::pin(std::future::ready(RadiusAccessDecision::Accept {
            reply_message: "accepted".to_string(),
            session_timeout_seconds: Some(3600),
        }))
    })
    .await?;
    let value = attributes
        .iter()
        .find(|(kind, _)| *kind == attrs::SESSION_TIMEOUT)
        .map(|(_, value)| value.clone())
        .expect("Session-Timeout present");
    // RFC 2865 §5.27: 3600 is 0x00000E10, not ASCII "3600".
    assert_eq!(value, 3600u32.to_be_bytes().to_vec());
    Ok(())
}
