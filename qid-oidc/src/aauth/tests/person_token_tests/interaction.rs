use super::*;

#[tokio::test]
async fn signed_post_without_grant_opens_interaction() {
    let fixture = fixture().await;
    let now = qid_core::util::now_seconds();
    let (id, code) = open_interaction(
        &fixture,
        now,
        "open",
        serde_json::json!({
            "resource": RESOURCE,
            "capabilities": ["interaction"],
            "justification": "demo",
        }),
    )
    .await;
    let stored = fixture
        .state
        .repo
        .aauth_person_token_interaction_by_id(&realm_id(), ISSUER, &id)
        .await
        .expect("lookup")
        .expect("stored interaction");
    assert_eq!(stored.agent_id, AGENT);
    assert_eq!(stored.user_id, OWNER);
    assert_eq!(stored.resource, RESOURCE);
    // The stored hash must never equal the raw code in either form.
    assert_ne!(stored.code_hash, code);
    assert_ne!(stored.code_hash, code.replace('-', ""));
    assert_eq!(stored.expires_at - stored.created_at, 600);
    fixture.close().await;
}

#[tokio::test]
async fn failed_body_digest_is_rejected_without_replay_or_grant() {
    // A wrong body with valid headers must fail the digest check before
    // recording the replay entry or creating any grant, so the genuine
    // request with the same headers still verifies once and only its
    // immediate repeat is rejected as a replay.
    let fixture = fixture().await;
    let now = qid_core::util::now_seconds();
    let body = serde_json::json!({
        "resource": RESOURCE,
        "capabilities": ["interaction"],
    });
    let body_bytes = serde_json::to_vec(&body).expect("json body");
    let headers = signed_post_headers(
        &fixture.public_jwk,
        &fixture.private_pem,
        now,
        "digest-defer",
        &body,
    );
    let wrong = serde_json::json!({
        "resource": "https://evil.example.com",
        "capabilities": ["interaction"],
    });
    let wrong_bytes = serde_json::to_vec(&wrong).expect("json body");
    let (status, response_headers, json) = send_raw(
        fixture.app.clone(),
        Method::POST,
        PERSON_TOKEN_PATH,
        headers.clone(),
        wrong_bytes,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{json}");
    assert_eq!(json["error"], "invalid_signature");
    assert!(response_headers.get("location").is_none());
    assert!(response_headers.get("aauth-requirement").is_none());
    // No grant was created for either resource.
    let thumbprint = qid_core::aauth::jwk_thumbprint(&fixture.public_jwk).expect("thumbprint");
    for resource in [RESOURCE, "https://evil.example.com"] {
        let grant = fixture
            .state
            .repo
            .aauth_person_token_consent_grant(
                &realm_id(),
                ISSUER,
                AGENT,
                &thumbprint,
                OWNER,
                resource,
                now + 1,
            )
            .await
            .expect("grant lookup");
        assert!(grant.is_none(), "{resource}");
    }
    // Genuine body with the same captured headers is accepted (a pending
    // interaction is opened) because the failed attempt consumed nothing.
    let (status, _, json) = send_raw(
        fixture.app.clone(),
        Method::POST,
        PERSON_TOKEN_PATH,
        headers.clone(),
        body_bytes.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{json}");
    // Immediate repeat of the genuine request replays.
    let (status, _, json) = send_raw(
        fixture.app.clone(),
        Method::POST,
        PERSON_TOKEN_PATH,
        headers,
        body_bytes,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{json}");
    assert_eq!(json["error"], "invalid_signature");
    fixture.close().await;
}

#[tokio::test]
async fn interaction_lookup_needs_session_and_binding() {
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
    let uri = format!("{PERSON_TOKEN_INTERACTION_PATH}?code={code}");
    // Unknown host never reaches the session check.
    let bare = HeaderMap::new();
    let (status, _, json) = send(fixture.app.clone(), Method::GET, &uri, bare, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{json}");

    let host = {
        let mut headers = HeaderMap::new();
        headers.insert("host", HeaderValue::from_static("ps.example.com"));
        headers
    };
    let (status, _, json) = send(fixture.app.clone(), Method::GET, &uri, host.clone(), None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{json}");

    // Wrong user.
    let (status, _, json) = send(
        fixture.app.clone(),
        Method::GET,
        &uri,
        with_session(host.clone(), OTHER_SESSION),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::GONE, "{json}");
    assert_eq!(json["error"], "invalid_code");

    // Bound session, with separator/case folding.
    let folded = code.replace('-', " ").to_lowercase();
    let folded_uri = format!(
        "{PERSON_TOKEN_INTERACTION_PATH}?code={}",
        folded.replace(' ', "%20")
    );
    let (status, headers, json) = send(
        fixture.app.clone(),
        Method::GET,
        &folded_uri,
        with_session(host, OWNER_SESSION),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["status"], "pending");
    assert_eq!(json["agent_id"], AGENT);
    assert_eq!(json["resource"], RESOURCE);
    assert!(
        json.get("interaction_id")
            .and_then(|v| v.as_str())
            .is_some()
    );
    assert!(json.get("code_hash").is_none());
    assert_eq!(
        headers
            .get("cache-control")
            .expect("cache")
            .to_str()
            .expect("ascii"),
        "no-store"
    );
    fixture.close().await;
}

#[tokio::test]
async fn interaction_states_report_outcomes_and_terminal_codes_reject_reuse() {
    let fixture = fixture().await;
    let now = qid_core::util::now_seconds();
    let host = {
        let mut headers = HeaderMap::new();
        headers.insert("host", HeaderValue::from_static("ps.example.com"));
        headers
    };

    let (id, code) = open_interaction(
        &fixture,
        now,
        "open",
        serde_json::json!({
            "resource": RESOURCE,
            "capabilities": ["interaction"],
        }),
    )
    .await;
    let (other_jwk, other_private) = enroll_second_agent(&fixture).await;
    // A foreign agent cannot observe the pending interaction.
    let poll = format!("/person-token/pending/{id}");
    let (status, _, json) = send(
        fixture.app.clone(),
        Method::GET,
        &poll,
        signed_headers("GET", &poll, &other_jwk, &other_private, now + 1, "poll"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{json}");
    // A mismatched session cannot decide.
    let (status, _, _) = send(
        fixture.app.clone(),
        Method::POST,
        PERSON_TOKEN_INTERACTION_PATH,
        with_session(host.clone(), OTHER_SESSION),
        Some(serde_json::json!({"code": code, "decision": "approve"})),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    // Deny as the bound user.
    let (status, _, json) = send(
        fixture.app.clone(),
        Method::POST,
        PERSON_TOKEN_INTERACTION_PATH,
        with_session(host.clone(), OWNER_SESSION),
        Some(serde_json::json!({"code": code, "decision": "deny"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["status"], "denied");

    // The bound agent observes the denial.
    let (status, _, json) = send(
        fixture.app.clone(),
        Method::GET,
        &poll,
        signed_headers(
            "GET",
            &poll,
            &fixture.public_jwk,
            &fixture.private_pem,
            now + 1,
            "poll",
        ),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{json}");
    assert_eq!(json["error"], "denied");
    assert_eq!(json["status"], "denied");

    // An expired interaction is reported as expired on lookup...
    let (grouped, normalized) = generate_interaction_code();
    let thumbprint = qid_core::aauth::jwk_thumbprint(&fixture.public_jwk).expect("thumbprint");
    fixture
        .state
        .repo
        .put_aauth_person_token_interaction(&qid_core::aauth::PersonTokenInteraction {
            id: ulid::Ulid::new().to_string(),
            code_hash: interaction_code_hash(&normalized),
            realm_id: REALM.into(),
            person_server_issuer: ISSUER.into(),
            agent_id: AGENT.into(),
            agent_key_thumbprint: thumbprint,
            user_id: OWNER.into(),
            resource: "https://expired.example.com".into(),
            status: qid_core::aauth::PersonTokenInteractionStatus::Pending,
            created_at: now - 700,
            expires_at: now - 100,
            decided_at: None,
        })
        .await
        .expect("store expired interaction");
    let uri = format!(
        "{PERSON_TOKEN_INTERACTION_PATH}?code={}",
        grouped.replace('-', "%2D")
    );
    let (status, _, json) = send(
        fixture.app.clone(),
        Method::GET,
        &uri,
        with_session(host.clone(), OWNER_SESSION),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::REQUEST_TIMEOUT, "{json}");
    assert_eq!(json["error"], "expired");

    // ...and terminal codes cannot be decided again.
    for (name, code, expected_status, expected_error) in [
        ("denied", code.as_str(), StatusCode::GONE, "invalid_code"),
        (
            "expired",
            grouped.as_str(),
            StatusCode::CONFLICT,
            "interaction_unavailable",
        ),
    ] {
        let (status, _, json) = send(
            fixture.app.clone(),
            Method::POST,
            PERSON_TOKEN_INTERACTION_PATH,
            with_session(host.clone(), OWNER_SESSION),
            Some(serde_json::json!({"code": code, "decision": "approve"})),
        )
        .await;
        assert_eq!(status, expected_status, "{name}: {json}");
        assert_eq!(json["error"], expected_error, "{name}");
    }
    fixture.close().await;
}
