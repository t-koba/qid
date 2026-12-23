use super::*;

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
