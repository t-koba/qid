use super::*;

#[tokio::test]
async fn digest_header_must_be_present_and_covered() {
    let fixture = fixture().await;
    let now = qid_core::util::now_seconds();
    let body = serde_json::json!({
        "resource": RESOURCE,
        "capabilities": ["interaction"],
    });
    let digest = content_digest_value(&serde_json::to_vec(&body).expect("json body"));
    // A four-component POST signature without a digest header, and a
    // digest header the signature does not cover, both fail before the
    // body is parsed or stored.
    for (label, add_digest, expected) in [
        ("no-digest", false, "invalid_request"),
        ("uncovered-digest", true, "invalid_input"),
    ] {
        let created = if add_digest { now } else { now + 1 };
        let mut headers = signed_headers(
            "POST",
            PERSON_TOKEN_PATH,
            &fixture.public_jwk,
            &fixture.private_pem,
            created,
            label,
        );
        if add_digest {
            headers.insert("content-digest", digest.parse().expect("content-digest"));
        }
        let (status, _, json) = send(
            fixture.app.clone(),
            Method::POST,
            PERSON_TOKEN_PATH,
            headers,
            Some(body.clone()),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{label}: {json}");
        assert_eq!(json["error"], expected, "{label}");
    }
    fixture.close().await;
}

#[tokio::test]
async fn duplicate_body_members_stay_rejected() {
    let fixture = fixture().await;
    let now = qid_core::util::now_seconds();
    let raw = format!(
            "{{\"resource\":\"{RESOURCE}\",\"resource\":\"https://evil.example.com\",\"capabilities\":[\"interaction\"]}}"
        )
        .into_bytes();
    let digest = content_digest_value(&raw);
    let key = hwk(&fixture.public_jwk);
    let comps = post_components();
    let signature_input = input("dup", &comps, now, Some("EdDSA"));
    let params_text = signature_input[signature_input.find('(').unwrap()..].to_owned();
    let base = hand_base(
        "POST",
        "ps.example.com",
        PERSON_TOKEN_PATH,
        &key,
        &digest,
        &params_text,
        &comps,
    );
    let mut headers = HeaderMap::new();
    headers.insert("host", HeaderValue::from_static("ps.example.com"));
    headers.insert("signature-key", key.parse().expect("signature-key"));
    headers.insert(
        "signature-input",
        signature_input.parse().expect("signature-input"),
    );
    headers.insert(
        "signature",
        sig("dup", &ed_sign(&fixture.private_pem, &base))
            .parse()
            .expect("signature"),
    );
    headers.insert("content-digest", digest.parse().expect("content-digest"));
    let (status, _, json) = send_raw(
        fixture.app.clone(),
        Method::POST,
        PERSON_TOKEN_PATH,
        headers,
        raw,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
    assert_eq!(json["error"], "invalid_request");
    fixture.close().await;
}

#[tokio::test]
async fn active_grant_issuance_is_bounded_by_enrollment_and_grant_expiry() {
    // Shorten the enrollment below the grant, then extend it past the
    // grant: the token must stop at whichever bound is nearer.
    for (label, shorten) in [("enrollment", true), ("grant", false)] {
        let fixture = fixture().await;
        let now = qid_core::util::now_seconds();
        let grant = approve_fixture_grant(&fixture, now, label).await;
        let bound = if shorten {
            let short = qid_core::util::now_seconds() + 900;
            assert!(
                short < grant.expires_at,
                "fixture must allow the enrollment bound"
            );
            short
        } else {
            let long = qid_core::util::now_seconds() + 7200;
            assert!(
                grant.expires_at < long,
                "fixture must allow the grant bound"
            );
            long
        };
        reenroll_with_expiry(&fixture, bound).await;
        let (status, headers, json) = post_with_grant(&fixture, now + 5, "issue").await;
        assert_eq!(status, StatusCode::OK, "{label}: {json}");
        assert_eq!(
            headers
                .get("cache-control")
                .expect("cache")
                .to_str()
                .expect("ascii"),
            "no-store"
        );
        assert_person_token(&fixture, &json, &grant, bound);
        fixture.close().await;
    }
}
