use super::*;

#[tokio::test]
async fn approve_flow_grants_consent_and_issues_person_token() {
    let fixture = fixture().await;
    let now = qid_core::util::now_seconds();
    let (id, code) = open_interaction(
        &fixture,
        now,
        "open",
        serde_json::json!({
            "resource": RESOURCE,
            "capabilities": ["interaction", "token"],
        }),
    )
    .await;
    let host = {
        let mut headers = HeaderMap::new();
        headers.insert("host", HeaderValue::from_static("ps.example.com"));
        headers
    };
    let (status, _, json) = send(
        fixture.app.clone(),
        Method::POST,
        PERSON_TOKEN_INTERACTION_PATH,
        with_session(host.clone(), OWNER_SESSION),
        Some(serde_json::json!({"code": code, "decision": "approve"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["status"], "approved");
    assert!(
        json.get("grant_expires_at")
            .and_then(|v| v.as_u64())
            .is_some()
    );

    let thumbprint = qid_core::aauth::jwk_thumbprint(&fixture.public_jwk).expect("thumbprint");
    let grant = fixture
        .state
        .repo
        .aauth_person_token_consent_grant(
            &realm_id(),
            ISSUER,
            AGENT,
            &thumbprint,
            OWNER,
            RESOURCE,
            now + 2,
        )
        .await
        .expect("grant lookup")
        .expect("active grant");
    assert!(grant.is_active_at(now + 2));

    // The agent poll observes approval without any token.
    let poll = format!("/person-token/pending/{id}");
    let (status, _, json) = send(
        fixture.app.clone(),
        Method::GET,
        &poll,
        signed_headers(
            "GET",
            &poll,
            &fixture.public_jwk,
            &fixture.private_pem,
            now + 3,
            "poll",
        ),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["status"], "approved");
    assert!(json.get("token").is_none());

    // The owner's own grants list the consent.
    let (status, _, json) = send(
        fixture.app.clone(),
        Method::GET,
        PERSON_TOKEN_CONSENTS_PATH,
        with_session(host.clone(), OWNER_SESSION),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    let consents = json["consents"].as_array().expect("consents");
    assert_eq!(consents.len(), 1);
    assert_eq!(consents[0]["agent_id"], AGENT);
    assert_eq!(consents[0]["active"], true);

    // With an active grant the agent is issued a person token, not a new
    // interaction.
    let again_body = serde_json::json!({
        "resource": RESOURCE,
        "capabilities": ["interaction"],
    });
    let (status, headers, json) = send(
        fixture.app.clone(),
        Method::POST,
        PERSON_TOKEN_PATH,
        signed_post_headers(
            &fixture.public_jwk,
            &fixture.private_pem,
            now + 4,
            "again",
            &again_body,
        ),
        Some(again_body),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(
        headers
            .get("cache-control")
            .expect("cache")
            .to_str()
            .expect("ascii"),
        "no-store"
    );
    assert_person_token(
        &fixture,
        &json,
        &grant,
        fixture
            .state
            .repo
            .aauth_agent_enrollment_by_thumbprint(&realm_id(), ISSUER, &thumbprint)
            .await
            .expect("enrollment lookup")
            .expect("enrollment")
            .expires_at_epoch_seconds,
    );

    // Reusing the code is gone.
    let (status, _, json) = send(
        fixture.app.clone(),
        Method::POST,
        PERSON_TOKEN_INTERACTION_PATH,
        with_session(host, OWNER_SESSION),
        Some(serde_json::json!({"code": code, "decision": "approve"})),
    )
    .await;
    assert_eq!(status, StatusCode::GONE, "{json}");
    fixture.close().await;
}

#[tokio::test]
async fn post_validates_body_host_and_signature() {
    let fixture = fixture().await;
    let now = qid_core::util::now_seconds();
    let sign = |label: &str, created: u64, body: serde_json::Value| {
        let headers = signed_post_headers(
            &fixture.public_jwk,
            &fixture.private_pem,
            created,
            label,
            &body,
        );
        send(
            fixture.app.clone(),
            Method::POST,
            PERSON_TOKEN_PATH,
            headers,
            Some(body),
        )
    };

    // Unknown host.
    let mut foreign = signed_headers(
        "POST",
        PERSON_TOKEN_PATH,
        &fixture.public_jwk,
        &fixture.private_pem,
        now,
        "foreign",
    );
    foreign.insert("host", HeaderValue::from_static("other.example.com"));
    let (status, _, _) = send(
        fixture.app.clone(),
        Method::POST,
        PERSON_TOKEN_PATH,
        foreign,
        Some(serde_json::json!({"resource": RESOURCE, "capabilities": ["interaction"]})),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Unsigned.
    let mut bare = HeaderMap::new();
    bare.insert("host", HeaderValue::from_static("ps.example.com"));
    let (status, _, json) = send(
        fixture.app.clone(),
        Method::POST,
        PERSON_TOKEN_PATH,
        bare,
        Some(serde_json::json!({"resource": RESOURCE, "capabilities": ["interaction"]})),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{json}");

    // Missing capabilities and capabilities without interaction.
    for (index, (label, body)) in [
        ("no-caps", serde_json::json!({"resource": RESOURCE})),
        (
            "other-caps",
            serde_json::json!({"resource": RESOURCE, "capabilities": ["token"]}),
        ),
    ]
    .into_iter()
    .enumerate()
    {
        // Distinct `created` values: identical signatures would replay.
        let (status, _, json) = sign(label, now + 10 + index as u64, body).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{json}");
        assert_eq!(json["error"], "user_unreachable");
    }

    // Invalid resource and malformed bodies.
    for (index, (label, body)) in [
            ("bad-origin", serde_json::json!({"resource": "not-an-origin", "capabilities": ["interaction"]})),
            ("http-origin", serde_json::json!({"resource": "http://api.example.com", "capabilities": ["interaction"]})),
            ("unknown-field", serde_json::json!({"resource": RESOURCE, "capabilities": ["interaction"], "extra": 1})),
            ("subagent", serde_json::json!({"resource": RESOURCE, "capabilities": ["interaction"], "subagent_token": "x"})),
            ("bad-caps", serde_json::json!({"resource": RESOURCE, "capabilities": "interaction"})),
        ]
        .into_iter()
        .enumerate()
        {
            let (status, _, json) = sign(label, now + 20 + index as u64, body).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
            assert_eq!(json["error"], "invalid_request");
        }

    // Bad decision shape and unknown code on the decision endpoint.
    let host = {
        let mut headers = HeaderMap::new();
        headers.insert("host", HeaderValue::from_static("ps.example.com"));
        headers
    };
    let (status, _, json) = send(
        fixture.app.clone(),
        Method::POST,
        PERSON_TOKEN_INTERACTION_PATH,
        with_session(host.clone(), OWNER_SESSION),
        Some(serde_json::json!({"code": "XXXX-XXXX-XXXX-XXXX", "decision": "maybe"})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
    let (status, _, json) = send(
        fixture.app.clone(),
        Method::POST,
        PERSON_TOKEN_INTERACTION_PATH,
        with_session(host, OWNER_SESSION),
        Some(serde_json::json!({"code": "XXXX-XXXX-XXXX-XXXX", "decision": "approve"})),
    )
    .await;
    assert_eq!(status, StatusCode::GONE, "{json}");
    assert_eq!(json["error"], "invalid_code");
    fixture.close().await;
}

#[tokio::test]
async fn revoke_own_consent_then_agent_gets_new_interaction() {
    let fixture = fixture().await;
    let now = qid_core::util::now_seconds();
    let (_, code) = open_interaction(
        &fixture,
        now,
        "open",
        serde_json::json!({
            "resource": RESOURCE,
            "capabilities": ["interaction"],
        }),
    )
    .await;
    let host = {
        let mut headers = HeaderMap::new();
        headers.insert("host", HeaderValue::from_static("ps.example.com"));
        headers
    };
    let (status, _, _) = send(
        fixture.app.clone(),
        Method::POST,
        PERSON_TOKEN_INTERACTION_PATH,
        with_session(host.clone(), OWNER_SESSION),
        Some(serde_json::json!({"code": code, "decision": "approve"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let thumbprint = qid_core::aauth::jwk_thumbprint(&fixture.public_jwk).expect("thumbprint");
    let revoke = serde_json::json!({
        "agent_id": AGENT,
        "agent_key_thumbprint": thumbprint,
        "resource": RESOURCE,
    });
    // Unknown grant.
    let (status, _, _) = send(
        fixture.app.clone(),
        Method::POST,
        PERSON_TOKEN_CONSENT_REVOKE_PATH,
        with_session(host.clone(), OTHER_SESSION),
        Some(serde_json::json!({
            "agent_id": AGENT,
            "agent_key_thumbprint": thumbprint,
            "resource": RESOURCE,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _, json) = send(
        fixture.app.clone(),
        Method::POST,
        PERSON_TOKEN_CONSENT_REVOKE_PATH,
        with_session(host.clone(), OWNER_SESSION),
        Some(revoke),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["revoked"], true);

    // The revoked grant no longer blocks the agent: a new interaction opens.
    let reopen_body = serde_json::json!({
        "resource": RESOURCE,
        "capabilities": ["interaction"],
    });
    let (status, headers, _) = send(
        fixture.app.clone(),
        Method::POST,
        PERSON_TOKEN_PATH,
        signed_post_headers(
            &fixture.public_jwk,
            &fixture.private_pem,
            now + 5,
            "reopen",
            &reopen_body,
        ),
        Some(reopen_body),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    assert!(headers.get("aauth-requirement").is_some());
    fixture.close().await;
}
