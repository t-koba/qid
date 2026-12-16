use super::*;
use std::sync::Mutex;

struct CapturingSink {
    records: Arc<std::sync::Mutex<Vec<String>>>,
}

impl CapturingSink {
    fn new() -> Self {
        Self {
            records: Arc::default(),
        }
    }
}

impl AccountingLineSink for CapturingSink {
    fn record(
        &self,
        line: String,
    ) -> std::pin::Pin<Box<dyn Future<Output = qid_core::QidResult<()>> + Send + '_>> {
        self.records
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(line);
        Box::pin(std::future::ready(Ok(())))
    }
}

struct FailingSink;

impl AccountingLineSink for FailingSink {
    fn record(
        &self,
        _: String,
    ) -> std::pin::Pin<Box<dyn Future<Output = qid_core::QidResult<()>> + Send + '_>> {
        Box::pin(std::future::ready(Err(qid_core::QidError::Internal {
            message: "test sink failure".into(),
        })))
    }
}

struct VecWriter {
    shared: std::sync::Arc<Mutex<Vec<u8>>>,
}

impl std::io::Write for VecWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self.shared.lock() {
            Ok(mut shared) => shared.extend_from_slice(buf),
            Err(_) => return Err(std::io::Error::other("test writer lock poisoned")),
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

struct FailingWriter;

impl std::io::Write for FailingWriter {
    fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
        Err(std::io::Error::other("test write failure"))
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Err(std::io::Error::other("test flush failure"))
    }
}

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
const TEST_SECRET: &[u8] = b"synthetic-radius-challenge-test";
const EAP_RESPONSE: &[u8] = &[2, 9, 0, 10, 1, b'a', b'l', b'i', b'c', b'e'];

fn signed_access_request(eap: Option<&[u8]>) -> QidResult<Vec<u8>> {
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

#[tokio::test]
async fn unsupported_coa_and_disconnect_nak_with_error_cause_and_context() {
    let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let peer_addr = peer.local_addr().unwrap();
    let cases = [
        (RadiusCode::CoARequest, RadiusCode::CoANAK, true),
        (
            RadiusCode::DisconnectRequest,
            RadiusCode::DisconnectNAK,
            false,
        ),
    ];

    for (request_code, response_code, include_state) in cases {
        for include_message_authenticator in [false, true] {
            let mut attributes = vec![RadiusAttribute {
                kind: attrs::PROXY_STATE,
                value: b"first proxy",
            }];
            if include_state {
                attributes.push(RadiusAttribute {
                    kind: attrs::STATE,
                    value: b"opaque state",
                });
            }
            attributes.push(RadiusAttribute {
                kind: attrs::PROXY_STATE,
                value: b"second proxy",
            });
            let request =
                signed_coa_request(request_code, attributes, include_message_authenticator)
                    .unwrap();
            let (request_packet, _) = parse_radius_packet_with_wire(&request).unwrap();
            let request_authenticator = request_packet.authenticator;

            handle_radius_coa_request(&server, peer_addr, request, TEST_SECRET)
                .await
                .unwrap();

            let mut response_buffer = [0u8; RADIUS_MAX_PACKET_LEN];
            let (response_len, _) = tokio::time::timeout(
                std::time::Duration::from_secs(1),
                peer.recv_from(&mut response_buffer),
            )
            .await
            .expect("CoA NAK response should arrive within one second")
            .unwrap();
            let (response, response_wire) =
                parse_radius_packet_with_wire(&response_buffer[..response_len]).unwrap();
            assert_eq!(response.code, response_code);
            assert_eq!(response.identifier, 7);
            assert_eq!(
                response.authenticator,
                radius_authenticator(TEST_SECRET, response_wire, &request_authenticator)
            );
            assert_eq!(
                response
                    .attributes
                    .iter()
                    .filter(|attribute| attribute.kind == attrs::ERROR_CAUSE)
                    .map(|attribute| attribute.value)
                    .collect::<Vec<_>>(),
                [406u32.to_be_bytes().as_slice()]
            );
            assert_eq!(
                response
                    .attributes
                    .iter()
                    .filter(|attribute| {
                        attribute.kind == attrs::PROXY_STATE
                            || (include_state && attribute.kind == attrs::STATE)
                    })
                    .map(|attribute| (attribute.kind, attribute.value))
                    .collect::<Vec<_>>(),
                if include_state {
                    vec![
                        (attrs::PROXY_STATE, b"first proxy".as_slice()),
                        (attrs::STATE, b"opaque state".as_slice()),
                        (attrs::PROXY_STATE, b"second proxy".as_slice()),
                    ]
                } else {
                    vec![
                        (attrs::PROXY_STATE, b"first proxy".as_slice()),
                        (attrs::PROXY_STATE, b"second proxy".as_slice()),
                    ]
                }
            );
        }
    }

    for corrupt_message_authenticator in [false, true] {
        let mut invalid = signed_coa_request(
            RadiusCode::CoARequest,
            vec![RadiusAttribute {
                kind: attrs::PROXY_STATE,
                value: b"proxy",
            }],
            true,
        )
        .unwrap();
        if corrupt_message_authenticator {
            let authenticator_offset = invalid.len() - 16;
            invalid[authenticator_offset] ^= 1;
        } else {
            invalid[4] ^= 1;
        }
        assert!(
            handle_radius_coa_request(&server, peer_addr, invalid, TEST_SECRET)
                .await
                .is_err()
        );
        let mut response_buffer = [0u8; RADIUS_MAX_PACKET_LEN];
        assert!(peer.try_recv(&mut response_buffer).is_err());
    }
}

#[tokio::test]
async fn udp_shutdown_drains_authorization_and_accounting() {
    use tokio::{net::UdpSocket, sync::Notify};

    #[derive(Default)]
    struct Gate {
        entered: Notify,
        release: Notify,
    }
    impl AccountingLineSink for Gate {
        fn record(&self, _: String) -> Pin<Box<dyn Future<Output = QidResult<()>> + Send + '_>> {
            Box::pin(async {
                self.entered.notify_one();
                self.release.notified().await;
                Ok(())
            })
        }
    }

    for (request, expected) in [
        (
            signed_access_request(None).unwrap(),
            RadiusCode::AccessReject,
        ),
        (
            signed_accounting_request(7, vec![]).unwrap(),
            RadiusCode::AccountingResponse,
        ),
    ] {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.connect(socket.local_addr().unwrap()).await.unwrap();
        let gate = Arc::new(Gate::default());
        let handler = gate.clone();
        let (stop, shutdown) = oneshot::channel();
        let listener = async move {
            if expected == RadiusCode::AccountingResponse {
                run_radius_accounting_server_with_socket(
                    socket,
                    TEST_SECRET.to_vec(),
                    handler,
                    shutdown,
                )
                .await
            } else {
                let authorize: RadiusAccessAuthorizer = Arc::new(move |_, _, _| {
                    let gate = handler.clone();
                    Box::pin(async move {
                        gate.entered.notify_one();
                        gate.release.notified().await;
                        unconfigured_access_decision().await
                    })
                });
                run_radius_server_with_socket(socket, TEST_SECRET.to_vec(), authorize, shutdown)
                    .await
            }
        };
        tokio::pin!(listener);
        client.send(&request).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            tokio::select! {
                _ = &mut listener => panic!("listener exited early"),
                _ = gate.entered.notified() => {}
            }
            stop.send(()).unwrap();
            // Poll shutdown before releasing the handler, without a timing race.
            tokio::select! {
                biased;
                _ = &mut listener => panic!("listener detached its handler"),
                _ = std::future::ready(()) => {}
            }
            gate.release.notify_one();
            listener.await.unwrap();
            let mut response = [0; RADIUS_MAX_PACKET_LEN];
            let n = client.recv(&mut response).await.unwrap();
            assert_eq!(
                parse_radius_packet_with_wire(&response[..n])
                    .unwrap()
                    .0
                    .code,
                expected
            );
        })
        .await
        .unwrap();
    }
}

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

#[test]
fn radius_accounting_record_extracts_fields() {
    use crate::radius_attrs;
    let attributes = vec![
        RadiusAttribute {
            kind: attrs::USER_NAME,
            value: b"alice",
        },
        RadiusAttribute {
            kind: radius_attrs::ACCT_STATUS_TYPE,
            value: &[0, 0, 0, 2],
        },
        RadiusAttribute {
            kind: radius_attrs::ACCT_SESSION_ID,
            value: b"sess-123",
        },
        RadiusAttribute {
            kind: attrs::PROXY_STATE,
            value: b"first-proxy",
        },
        RadiusAttribute {
            kind: attrs::PROXY_STATE,
            value: b"second-proxy",
        },
        RadiusAttribute {
            kind: attrs::REPLY_MESSAGE,
            value: b"unrelated",
        },
        RadiusAttribute {
            kind: 46,
            value: &[0, 0, 0, 90],
        },
        RadiusAttribute {
            kind: radius_attrs::ACCT_INPUT_OCTETS,
            value: &[0, 0, 16, 0],
        },
    ];
    let record = radius_accounting_record(&attributes);
    assert_eq!(record.user_name.as_deref(), Some("alice"));
    assert_eq!(record.acct_status_type, Some(2));
    assert_eq!(record.acct_session_id.as_deref(), Some("sess-123"));
    assert_eq!(record.proxy_state_count, 2);
    assert_eq!(record.attribute_count, 8);
    // Every request attribute survives verbatim, in wire order.
    assert_eq!(
        record.attributes,
        vec![
            (attrs::USER_NAME, b"alice".to_vec()),
            (radius_attrs::ACCT_STATUS_TYPE, vec![0, 0, 0, 2]),
            (radius_attrs::ACCT_SESSION_ID, b"sess-123".to_vec()),
            (attrs::PROXY_STATE, b"first-proxy".to_vec()),
            (attrs::PROXY_STATE, b"second-proxy".to_vec()),
            (attrs::REPLY_MESSAGE, b"unrelated".to_vec()),
            (46u8, vec![0, 0, 0, 90]),
            (radius_attrs::ACCT_INPUT_OCTETS, vec![0, 0, 16, 0]),
        ]
    );
    // Two Stop records differing only in usage values stay distinct.
    let mut varied = attributes.clone();
    varied[6] = RadiusAttribute {
        kind: 46,
        value: &[0, 0, 0, 91],
    };
    let varied_record = radius_accounting_record(&varied);
    assert_ne!(record, varied_record);
    // First occurrence wins for singular fields.
    let duplicates = vec![
        RadiusAttribute {
            kind: attrs::USER_NAME,
            value: b"alice",
        },
        RadiusAttribute {
            kind: attrs::USER_NAME,
            value: b"bob",
        },
        RadiusAttribute {
            kind: radius_attrs::ACCT_STATUS_TYPE,
            value: &[0, 0, 0, 2],
        },
        RadiusAttribute {
            kind: radius_attrs::ACCT_STATUS_TYPE,
            value: &[0, 0, 0, 1],
        },
    ];
    let record = radius_accounting_record(&duplicates);
    assert_eq!(record.user_name.as_deref(), Some("alice"));
    assert_eq!(record.acct_status_type, Some(2));
}

#[test]
fn accounting_log_rendering_redacts_opaque_attributes() {
    let record = radius_accounting_record(&[
        RadiusAttribute {
            kind: attrs::USER_NAME,
            value: b"alice",
        },
        RadiusAttribute {
            kind: crate::radius_attrs::ACCT_SESSION_TIME,
            value: &[0, 0, 0, 90],
        },
        RadiusAttribute {
            kind: crate::radius_attrs::ACCT_INPUT_OCTETS,
            value: &[0, 0, 16, 0],
        },
        // Class (25) carrying a bearer-style token, a vendor-specific
        // attribute (26), and Proxy-State (33): opaque bytes must not
        // reach the rendered log form.
        RadiusAttribute {
            kind: 25,
            value: b"secret-token",
        },
        RadiusAttribute {
            kind: 26,
            value: b"vendor-bytes",
        },
        RadiusAttribute {
            kind: attrs::PROXY_STATE,
            value: b"proxysecret",
        },
        // High-order counters (RFC 2869): Input-Octets wraps at 4 GiB;
        // Gigawords carries the high 32 bits and is a plain numeric
        // accounting field, not opaque data.
        RadiusAttribute {
            kind: crate::radius_attrs::ACCT_INPUT_GIGAWORDS,
            value: &[0, 0, 0, 1],
        },
        RadiusAttribute {
            kind: crate::radius_attrs::ACCT_OUTPUT_GIGAWORDS,
            value: &[0, 0, 0, 2],
        },
        // RFC 2868 tagged tunnels: Tunnel-Type tag 1 (L2TP) value 3;
        // Tunnel-Client-Endpoint tag 1 + address text.
        RadiusAttribute {
            kind: crate::radius_attrs::TUNNEL_TYPE,
            value: &[1, 0, 0, 3],
        },
        RadiusAttribute {
            kind: crate::radius_attrs::TUNNEL_CLIENT_ENDPOINT,
            value: b"\x01192.0.0.1",
        },
        RadiusAttribute {
            kind: crate::radius_attrs::TUNNEL_SERVER_ENDPOINT,
            value: b"192.0.0.2",
        },
    ]);
    let rendered = rendered_accounting_attributes(&record);
    let joined = format!("{rendered:?}");
    assert!(
        !joined.contains("secret"),
        "Class bytes must be redacted: {joined}"
    );
    assert!(
        !joined.contains("vendor"),
        "VSA bytes must be redacted: {joined}"
    );
    assert!(
        !joined.contains("proxysecret"),
        "Proxy-State bytes must be redacted: {joined}"
    );
    assert!(
        rendered.contains(&(46, "90".to_string())),
        "session time renders decimal: {rendered:?}"
    );
    assert!(
        rendered.contains(&(42, "4096".to_string())),
        "octet counter renders decimal: {rendered:?}"
    );
    assert!(rendered.contains(&(1, "alice".to_string())));
    assert!(rendered.contains(&(25, "<redacted 12 bytes>".to_string())));
    assert!(rendered.contains(&(33, "<redacted 11 bytes>".to_string())));
    assert!(
        rendered.contains(&(52, "1".to_string())),
        "input gigawords renders decimal, not redacted: {rendered:?}"
    );
    assert!(rendered.contains(&(53, "2".to_string())));
    assert!(
        rendered.contains(&(64, "tag=1:3".to_string())),
        "tagged Tunnel-Type renders tag and 3-byte value: {rendered:?}"
    );
    assert!(
        rendered.contains(&(66, "tag=1:192.0.0.1".to_string())),
        "tagged endpoint renders tag and address: {rendered:?}"
    );
    assert!(rendered.contains(&(67, "192.0.0.2".to_string())));
    // The record itself still retains the verbatim bytes in-process.
    assert_eq!(record.attributes[3].1, b"secret-token");
}

#[test]
fn radius_accounting_record_absent_fields_are_none() {
    use crate::radius_attrs;
    let attributes = vec![RadiusAttribute {
        kind: attrs::REPLY_MESSAGE,
        value: b"unrelated",
    }];
    let record = radius_accounting_record(&attributes);
    assert_eq!(record.user_name, None);
    assert_eq!(record.acct_status_type, None);
    assert_eq!(record.acct_session_id, None);
    assert_eq!(record.proxy_state_count, 0);
    assert_eq!(record.attribute_count, 1);
    // Truncated Acct-Status-Type carries no status value.
    let truncated = vec![RadiusAttribute {
        kind: radius_attrs::ACCT_STATUS_TYPE,
        value: &[0, 2],
    }];
    let record = radius_accounting_record(&truncated);
    assert_eq!(record.acct_status_type, None);
    assert_eq!(record.attribute_count, 1);
}

#[tokio::test]
async fn accounting_sink_huge_capacity_constructs_without_preallocation() {
    // The queue grows only with enqueued jobs, so construction with
    // the largest representable capacity must not allocate for it.
    let sink = StdoutAccountingLineSink::spawned_with(
        std::io::empty(),
        usize::MAX,
        Duration::from_secs(5),
    );
    drop(sink);
}

#[tokio::test]
async fn accounting_sink_receives_record_before_response() -> QidResult<()> {
    let request = signed_accounting_request(
        7,
        vec![
            RadiusAttribute {
                kind: attrs::USER_NAME,
                value: b"alice",
            },
            RadiusAttribute {
                kind: crate::radius_attrs::ACCT_SESSION_ID,
                value: b"sess-1",
            },
        ],
    )?;
    let sink = CapturingSink::new();
    let answer = build_radius_accounting_response(&request, TEST_SECRET, &sink).await?;
    let records = sink.records.lock().unwrap();
    assert_eq!(records.len(), 1);
    let value: serde_json::Value =
        serde_json::from_str(&records[0]).unwrap_or_else(|e| panic!("invalid JSON: {e}"));
    assert_eq!(value["user_name"], "alice");
    assert_eq!(value["acct_session_id"], "sess-1");
    let (response, _) = parse_radius_packet_with_wire(&answer)?;
    assert_eq!(response.code, RadiusCode::AccountingResponse);
    Ok(())
}

#[tokio::test]
async fn accounting_sink_failure_withholds_response() -> QidResult<()> {
    let request = signed_accounting_request(
        7,
        vec![RadiusAttribute {
            kind: attrs::USER_NAME,
            value: b"alice",
        }],
    )?;
    let sink = FailingSink;
    let error = build_radius_accounting_response(&request, TEST_SECRET, &sink)
        .await
        .unwrap_err();
    assert!(matches!(error, QidError::Internal { .. }));
    Ok(())
}

#[tokio::test]
async fn blocked_writer_times_out_and_rejects_overflow() {
    use std::sync::Condvar;
    struct GatedWriter {
        gate: Arc<(Mutex<bool>, Condvar)>,
        entered: Option<oneshot::Sender<()>>,
    }
    impl Write for GatedWriter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if let Some(entered) = self.entered.take() {
                let _ = entered.send(());
            }
            let (lock, signal) = &*self.gate;
            let open = lock.lock().unwrap_or_else(|e| e.into_inner());
            // Bound cleanup even if the executor stalls or an assertion fails.
            let (open, _) = signal
                .wait_timeout_while(open, Duration::from_secs(1), |open| !*open)
                .unwrap_or_else(|e| e.into_inner());
            if !*open {
                return Err(std::io::ErrorKind::TimedOut.into());
            }
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let gate = Arc::new((Mutex::new(false), Condvar::new()));
    let (entered, started) = oneshot::channel();
    let writer = GatedWriter {
        gate: gate.clone(),
        entered: Some(entered),
    };
    let sink = Arc::new(StdoutAccountingLineSink::spawned_with(
        writer,
        1,
        Duration::from_millis(100),
    ));
    let first = sink.clone();
    let blocked = tokio::spawn(async move { first.record("A".into()).await });
    assert!(started.await.is_ok());
    let mut queued = sink.record("B".into());
    tokio::select! {
        biased;
        result = &mut queued => panic!("queued record completed early: {result:?}"),
        () = std::future::ready(()) => {}
    }
    let overflow = tokio::time::timeout(Duration::from_millis(50), sink.record("C".into())).await;
    assert!(
        matches!(overflow, Ok(Err(QidError::Internal { message })) if message == "accounting sink queue full")
    );
    assert!(
        matches!(blocked.await, Ok(Err(QidError::Internal { message })) if message == "accounting sink timed out")
    );
    assert!(
        matches!(queued.await, Err(QidError::Internal { message }) if message == "accounting sink timed out")
    );
    *gate.0.lock().unwrap_or_else(|e| e.into_inner()) = true;
    gate.1.notify_all();
    drop(sink);
}

#[test]
fn stalled_accounting_writer_does_not_trap_runtime_shutdown() {
    use std::sync::Condvar;
    use std::time::Instant;
    struct StalledWriter {
        gate: Arc<(Mutex<bool>, Condvar)>,
        entered: Option<oneshot::Sender<()>>,
    }
    impl Write for StalledWriter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if let Some(entered) = self.entered.take() {
                let _ = entered.send(());
            }
            let (lock, signal) = &*self.gate;
            let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            // Block until the test opens the gate; bounded so a failed
            // test cannot leak this thread forever.
            let (open, _spent) = signal
                .wait_timeout_while(guard, Duration::from_secs(5), |open| !*open)
                .unwrap_or_else(|e| e.into_inner());
            if !*open {
                return Err(std::io::ErrorKind::TimedOut.into());
            }
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => panic!("test runtime build failed: {error}"),
    };
    let gate = Arc::new((Mutex::new(false), Condvar::new()));
    let (entered_tx, entered_rx) = oneshot::channel();
    let writer = StalledWriter {
        gate: gate.clone(),
        entered: Some(entered_tx),
    };
    let sink = Arc::new(StdoutAccountingLineSink::spawned_with(
        writer,
        1,
        Duration::from_millis(100),
    ));
    runtime.block_on(async {
        let task_sink = sink.clone();
        let pending =
            tokio::spawn(async move { task_sink.record("stalled".to_string()).await });
        let entered = tokio::time::timeout(Duration::from_secs(2), entered_rx).await;
        assert!(
            matches!(entered, Ok(Ok(()))),
            "writer thread did not block in write"
        );
        let outcome = pending.await;
        assert!(
            matches!(outcome, Ok(Err(QidError::Internal { ref message })) if message == "accounting sink timed out"),
            "record did not time out while the writer was stalled: {outcome:?}"
        );
    });
    // Dropping the runtime must not wait for the stalled writer thread,
    // which lives outside the runtime. The gate stays closed here.
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let shutdown_gate = gate.clone();
    std::thread::spawn(move || {
        let started = Instant::now();
        drop(runtime);
        drop(sink);
        drop(shutdown_gate);
        let _ = done_tx.send(started.elapsed());
    });
    let shutdown = done_rx.recv_timeout(Duration::from_secs(2));
    assert!(
        shutdown.is_ok(),
        "runtime shutdown trapped by stalled stdout writer"
    );
    *gate.0.lock().unwrap_or_else(|e| e.into_inner()) = true;
    gate.1.notify_all();
}

#[tokio::test]
async fn stdout_sink_writes_one_flushed_json_line() -> QidResult<()> {
    let record = radius_accounting_record(&[
        RadiusAttribute {
            kind: attrs::USER_NAME,
            value: b"alice",
        },
        RadiusAttribute {
            kind: crate::radius_attrs::ACCT_SESSION_ID,
            value: b"sess-1",
        },
    ]);
    let shared = std::sync::Arc::new(Mutex::new(Vec::<u8>::new()));
    let sink = StdoutAccountingLineSink::spawned(VecWriter {
        shared: shared.clone(),
    });
    sink.record(record.line()).await?;
    let bytes = shared.lock().unwrap().clone();
    assert_eq!(bytes.iter().filter(|b| **b == b'\n').count(), 1);
    assert!(bytes.ends_with(b"\n"));
    let value: serde_json::Value =
        serde_json::from_slice(&bytes[..bytes.len() - 1]).expect("valid JSON line");
    assert_eq!(value["user_name"], serde_json::json!("alice"));
    assert_eq!(value["acct_session_id"], serde_json::json!("sess-1"));
    assert_eq!(value["proxy_state_count"], serde_json::json!(0));
    assert_eq!(value["attribute_count"], serde_json::json!(2));
    assert!(value["attributes"].is_array());
    Ok(())
}

#[tokio::test]
async fn stdout_sink_write_failure_returns_internal() {
    let record = radius_accounting_record(&[RadiusAttribute {
        kind: attrs::USER_NAME,
        value: b"alice",
    }]);
    let sink = StdoutAccountingLineSink::spawned(FailingWriter);
    assert!(matches!(
        sink.record(record.line()).await,
        Err(QidError::Internal { .. })
    ));
}

fn signed_accounting_request(
    identifier: u8,
    attributes: Vec<RadiusAttribute<'_>>,
) -> QidResult<Vec<u8>> {
    let mut wire = encode_radius_packet(&RadiusPacket {
        code: RadiusCode::AccountingRequest,
        identifier,
        authenticator: [0; 16],
        attributes,
    });
    let authenticator = radius_authenticator(TEST_SECRET, &wire, &[0; 16]);
    wire[4..20].copy_from_slice(&authenticator);
    Ok(wire)
}

fn signed_coa_request(
    code: RadiusCode,
    mut attributes: Vec<RadiusAttribute<'_>>,
    include_message_authenticator: bool,
) -> QidResult<Vec<u8>> {
    if include_message_authenticator {
        attributes.push(RadiusAttribute {
            kind: attrs::MESSAGE_AUTHENTICATOR,
            value: &[0; 16],
        });
    }
    let mut wire = encode_radius_packet(&RadiusPacket {
        code,
        identifier: 7,
        authenticator: [0; 16],
        attributes,
    });
    if include_message_authenticator {
        let offset = wire.len() - 16;
        let message_authenticator =
            radius_message_authenticator(TEST_SECRET, &wire, &[0; 16], offset)?;
        wire[offset..].copy_from_slice(&message_authenticator);
    }
    let request_authenticator = radius_authenticator(TEST_SECRET, &wire, &[0; 16]);
    wire[4..20].copy_from_slice(&request_authenticator);
    Ok(wire)
}
