use super::*;

#[tokio::test]
async fn verified_claims_handoff_is_explicit_and_rechecks_policy() {
    let mut config = test_helpers::test_config();
    let ciam = &mut config.realms[0].protocols.ciam;
    ciam.identity_proofing = true;
    ciam.consent = true;
    ciam.attestation.release_client_ids = vec!["par-client".into()];
    ciam.attestation.allowed_frameworks = vec!["local".into()];
    ciam.attestation.allowed_claims = vec!["name".into()];
    let (app, state) = setup_with_config(config.clone()).await;
    let raw = r#"{"id_token":{"verified_claims":{"verification":{},"claims":{}}},"userinfo":{"verified_claims":{"verification":{"trust_framework":{"values":["local","other"]},"time":{"max_age":42}},"claims":{"name":{"value":"Example"},"other":null}}}}"#;
    let query =
        |doc: &str| authorize_query(&state, format!("&claims={}", urlencoding::encode(doc)));
    for url in [
        query(raw).replace("&scope=openid", ""),
        query(&raw.replace("42", "1,\"max_age\":42")),
    ] {
        let code = login_and_extract_code(app.clone(), url).await;
        let stored = state
            .repo
            .get_authorization_code(&util::sha256_base64url(&code))
            .await
            .unwrap()
            .unwrap();
        assert!(
            stored.id_token_verified_claims.is_none() && stored.userinfo_verified_claims.is_none()
        );
    }
    let code =
        login_and_extract_code(app.clone(), query(&raw.replace("\"time\"", "\"evidence\""))).await;
    let stored = state
        .repo
        .get_authorization_code(&util::sha256_base64url(&code))
        .await
        .unwrap()
        .unwrap();
    assert!(stored.id_token_verified_claims.is_some() && stored.userinfo_verified_claims.is_none());

    config.realms[0]
        .protocols
        .ciam
        .attestation
        .release_client_ids
        .clear();
    let disabled = Arc::new(
        SharedState::new(
            config,
            state.repo.clone(),
            state.signer.clone(),
            serde_json::json!({}),
        )
        .unwrap(),
    );
    let disabled_app = qid_oauth::routes(
        &disabled.paths,
        disabled.config.server.max_dcr_request_bytes,
    )
    .with_state(disabled);
    // The second request carries the selector only inside a pushed signed request.
    let jar = signed_request_object(
        &state,
        "ida",
        "ida-key",
        HashMap::from([
            ("client_id".into(), serde_json::json!("par-client")),
            ("response_type".into(), serde_json::json!("code")),
            (
                "redirect_uri".into(),
                serde_json::json!("https://app.example.com/callback"),
            ),
            ("scope".into(), serde_json::json!("openid")),
            ("state".into(), serde_json::json!("s")),
            ("nonce".into(), serde_json::json!("n")),
            (
                "code_challenge".into(),
                serde_json::json!(util::sha256_base64url(PKCE_VERIFIER)),
            ),
            ("code_challenge_method".into(), serde_json::json!("S256")),
            ("claims".into(), serde_json::from_str(raw).unwrap()),
        ]),
    )
    .await;
    let uri = "urn:ietf:params:oauth:request_uri:ida";
    store_par_request(
        &state,
        uri,
        serde_json::json!({"client_id":"par-client","request":jar}),
    )
    .await;
    let pushed = authorize_query(&state, format!("&request_uri={}", urlencoding::encode(uri)));
    for (url, redeemer, enabled) in [
        (query(raw), app.clone(), true),
        (pushed, disabled_app, false),
    ] {
        let code = login_and_extract_code(app.clone(), url).await;
        let stored = state
            .repo
            .get_authorization_code(&util::sha256_base64url(&code))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            serde_json::to_value(stored.id_token_verified_claims).unwrap(),
            serde_json::json!({"verification":{},"claims":{}})
        );
        assert_eq!(
            serde_json::to_value(&stored.userinfo_verified_claims).unwrap(),
            serde_json::json!({"verification":{"trust_framework":{"values":["local"]},"time":{"max_age":42}},"claims":{"name":{"value":"Example"}}})
        );
        let tokens = redeem_code(redeemer, state.paths.token.clone(), &code, PKCE_VERIFIER).await;
        let decode = |key: &str| {
            state
                .signer
                .decode_signature_only(tokens[key].as_str().unwrap())
                .unwrap()
                .claims
        };
        for key in ["access_token", "id_token", "refresh_token"] {
            assert!(!decode(key).extra.contains_key("verified_claims"));
        }
        let refresh = decode("refresh_token");
        let family = state
            .repo
            .get_token_family(refresh.extra["family_id"].as_str().unwrap())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            family.userinfo_verified_claims,
            stored.userinfo_verified_claims.filter(|_| enabled)
        );
    }
}

#[tokio::test]
async fn verified_claims_release_in_id_token_and_userinfo() {
    let (app, state) = setup_with_config(verified_release_config()).await;
    seed_verified_release(&state, "grant-release").await;
    let tokens = redeem_with_claims(app.clone(), &state, &verified_claims_doc()).await;
    let id_claims = state
        .signer
        .decode_signature_only(tokens["id_token"].as_str().unwrap())
        .unwrap()
        .claims;
    let envelope = decode_verified(&serde_json::to_value(&id_claims.extra).unwrap())
        .expect("ID token must carry verified_claims")
        .clone();
    assert_eq!(envelope["verification"]["trust_framework"], "local");
    assert!(envelope["verification"]["time"].is_string());
    assert_eq!(envelope["claims"]["given_name"], "Example");

    let access_claims = state
        .signer
        .decode_signature_only(tokens["access_token"].as_str().unwrap())
        .unwrap()
        .claims;
    assert!(!access_claims.extra.contains_key("verified_claims"));
    let refresh_claims = state
        .signer
        .decode_signature_only(tokens["refresh_token"].as_str().unwrap())
        .unwrap()
        .claims;
    assert!(!refresh_claims.extra.contains_key("verified_claims"));

    let userinfo = userinfo_with(
        app.clone(),
        &state,
        tokens["access_token"].as_str().unwrap(),
    )
    .await;
    assert_eq!(userinfo["verified_claims"], envelope);

    // Discovery advertises the profile while configured.
    let metadata = get_json(
        app.clone(),
        "/realms/test/.well-known/openid-configuration".to_string(),
        None,
    )
    .await;
    assert_eq!(
        metadata["trust_frameworks_supported"],
        serde_json::json!(["local"])
    );
    assert_eq!(
        metadata["claims_in_verified_claims_supported"],
        serde_json::json!(["given_name"])
    );
}

#[tokio::test]
async fn verified_claims_proofing_only_returns_empty_claims() {
    let (app, state) = setup_with_config(verified_release_config()).await;
    seed_verified_release(&state, "grant-proofing").await;
    let tokens = redeem_with_claims(app.clone(), &state, &proofing_only_doc()).await;
    let id_claims = state
        .signer
        .decode_signature_only(tokens["id_token"].as_str().unwrap())
        .unwrap()
        .claims;
    let envelope = decode_verified(&serde_json::to_value(&id_claims.extra).unwrap())
        .expect("proofing-only must still release an envelope")
        .clone();
    assert_eq!(envelope["claims"], serde_json::json!({}));
    let userinfo = userinfo_with(app, &state, tokens["access_token"].as_str().unwrap()).await;
    assert_eq!(userinfo["verified_claims"]["claims"], serde_json::json!({}));
}

#[tokio::test]
async fn verified_claims_partial_consent_omits_unconsented_claim() {
    let (app, state) = setup_with_config(verified_release_config()).await;
    let now = util::now_seconds();
    state
        .repo
        .store_ciam_consent_grant(&qid_core::models::CiamConsentGrant {
            client_registration_id: Some("par-client-id".into()),
            id: "grant-partial".to_string(),
            realm_id: "test".to_string(),
            user_id: "par-user".to_string(),
            client_id: "par-client".to_string(),
            granted_claims: vec![
                "verified_claims".to_string(),
                "verified_claims.time".to_string(),
            ],
            terms_version: None,
            granted_at_epoch_seconds: now,
            revoked: false,
        })
        .await
        .unwrap();
    let snapshot = qid_core::identity_assurance::Attestation {
        realm_id: "test".to_string(),
        user_id: "par-user".to_string(),
        trust_framework: "local".to_string(),
        verified_at_epoch_seconds: now.saturating_sub(10),
        expires_at_epoch_seconds: now + 3600,
        claims: [("given_name".to_string(), "Example".to_string())].into(),
    };
    let audit = qid_core::models::AuditEvent {
        id: "audit-partial".to_string(),
        realm_id: Some("test".to_string()),
        actor: "admin-1".to_string(),
        action: "ciam.attestation.put".to_string(),
        target_type: "user".to_string(),
        target_id: "par-user".to_string(),
        reason: String::new(),
        metadata_json: serde_json::json!({}),
        created_at: now,
        previous_hash: None,
        event_hash: None,
    };
    state
        .repo
        .put_ciam_attestation(&snapshot, now, &audit)
        .await
        .unwrap();
    let tokens = redeem_with_claims(app.clone(), &state, &verified_claims_doc()).await;
    let id_claims = state
        .signer
        .decode_signature_only(tokens["id_token"].as_str().unwrap())
        .unwrap()
        .claims;
    let envelope = decode_verified(&serde_json::to_value(&id_claims.extra).unwrap())
        .expect("framework with time consent must still release")
        .clone();
    assert!(envelope["claims"].get("given_name").is_none());
    let userinfo = userinfo_with(app, &state, tokens["access_token"].as_str().unwrap()).await;
    assert!(
        userinfo["verified_claims"]["claims"]
            .get("given_name")
            .is_none()
    );

    // No consent at all omits entirely.
    let (app2, state2) = setup_with_config(verified_release_config()).await;
    let now2 = util::now_seconds();
    let snapshot2 = qid_core::identity_assurance::Attestation {
        realm_id: "test".to_string(),
        user_id: "par-user".to_string(),
        trust_framework: "local".to_string(),
        verified_at_epoch_seconds: now2.saturating_sub(10),
        expires_at_epoch_seconds: now2 + 3600,
        claims: [("given_name".to_string(), "Example".to_string())].into(),
    };
    let audit2 = qid_core::models::AuditEvent {
        id: "audit-noconsent".to_string(),
        realm_id: Some("test".to_string()),
        actor: "admin-1".to_string(),
        action: "ciam.attestation.put".to_string(),
        target_type: "user".to_string(),
        target_id: "par-user".to_string(),
        reason: String::new(),
        metadata_json: serde_json::json!({}),
        created_at: now2,
        previous_hash: None,
        event_hash: None,
    };
    state2
        .repo
        .put_ciam_attestation(&snapshot2, now2, &audit2)
        .await
        .unwrap();
    let tokens2 = redeem_with_claims(app2.clone(), &state2, &verified_claims_doc()).await;
    let id2 = state2
        .signer
        .decode_signature_only(tokens2["id_token"].as_str().unwrap())
        .unwrap()
        .claims;
    assert!(!id2.extra.contains_key("verified_claims"));
    let userinfo2 = userinfo_with(app2, &state2, tokens2["access_token"].as_str().unwrap()).await;
    assert!(userinfo2.get("verified_claims").is_none());
}

#[tokio::test]
async fn verified_claims_revoked_attestation_silently_omits() {
    let (app, state) = setup_with_config(verified_release_config()).await;
    seed_verified_release(&state, "grant-revoke").await;
    let now = util::now_seconds();
    let revoke = qid_core::models::AuditEvent {
        id: "audit-revoke".to_string(),
        realm_id: Some("test".to_string()),
        actor: "admin-1".to_string(),
        action: "ciam.attestation.revoke".to_string(),
        target_type: "user".to_string(),
        target_id: "par-user".to_string(),
        reason: String::new(),
        metadata_json: serde_json::json!({}),
        created_at: now,
        previous_hash: None,
        event_hash: None,
    };
    state
        .repo
        .revoke_ciam_attestation(&"test".into(), "par-user", &revoke)
        .await
        .unwrap();
    let tokens = redeem_with_claims(app.clone(), &state, &verified_claims_doc()).await;
    let id_claims = state
        .signer
        .decode_signature_only(tokens["id_token"].as_str().unwrap())
        .unwrap()
        .claims;
    assert!(!id_claims.extra.contains_key("verified_claims"));
    let userinfo = userinfo_with(app, &state, tokens["access_token"].as_str().unwrap()).await;
    assert!(userinfo.get("verified_claims").is_none());
}

#[tokio::test]
async fn verified_claims_withdrawn_policy_silently_omits_and_hides_discovery() {
    let mut config = verified_release_config();
    let (app, state) = setup_with_config(config.clone()).await;
    seed_verified_release(&state, "grant-withdraw").await;
    config.realms[0]
        .protocols
        .ciam
        .attestation
        .release_client_ids
        .clear();
    let withdrawn = Arc::new(
        SharedState::new(
            config,
            state.repo.clone(),
            state.signer.clone(),
            serde_json::json!({}),
        )
        .unwrap(),
    );
    let withdrawn_app = qid_oauth::routes(
        &withdrawn.paths,
        withdrawn.config.server.max_dcr_request_bytes,
    )
    .merge(qid_oidc::routes(&withdrawn.paths))
    .with_state(withdrawn.clone());
    // Code authorized under the releasing profile redeems silently without release once withdrawn.
    let url = authorize_query(
        &state,
        format!("&claims={}", urlencoding::encode(&verified_claims_doc())),
    );
    let code = login_and_extract_code(app, url).await;
    let tokens = redeem_code(
        withdrawn_app.clone(),
        withdrawn.paths.token.clone(),
        &code,
        PKCE_VERIFIER,
    )
    .await;
    let id_claims = withdrawn
        .signer
        .decode_signature_only(tokens["id_token"].as_str().unwrap())
        .unwrap()
        .claims;
    assert!(!id_claims.extra.contains_key("verified_claims"));
    let metadata = get_json(
        withdrawn_app,
        "/realms/test/.well-known/openid-configuration".to_string(),
        None,
    )
    .await;
    assert!(metadata.get("trust_frameworks_supported").is_none());
    assert!(
        metadata
            .get("claims_in_verified_claims_supported")
            .is_none()
    );
}

#[tokio::test]
async fn verified_claims_requires_explicit_openid_and_listed_client() {
    let (app, state) = setup_with_config(verified_release_config()).await;
    seed_verified_release(&state, "grant-openid").await;
    // No explicit openid scope: selector is dropped and nothing releases.
    let url = format!(
        "{}?client_id=par-client&response_type=code&redirect_uri={}&state=s&nonce=n&code_challenge={}&code_challenge_method=S256&scope=profile&claims={}",
        state.paths.authorize,
        urlencoding::encode("https://app.example.com/callback"),
        util::sha256_base64url(PKCE_VERIFIER),
        urlencoding::encode(&verified_claims_doc()),
    );
    let code = login_and_extract_code(app.clone(), url).await;
    let tokens = redeem_code(app.clone(), state.paths.token.clone(), &code, PKCE_VERIFIER).await;
    let id_claims = state
        .signer
        .decode_signature_only(tokens["id_token"].as_str().unwrap())
        .unwrap()
        .claims;
    assert!(!id_claims.extra.contains_key("verified_claims"));

    // Client not in release_client_ids: same silent omission.
    let mut config = verified_release_config();
    config.realms[0]
        .protocols
        .ciam
        .attestation
        .release_client_ids = vec!["other-client".to_string()];
    let (app2, state2) = setup_with_config(config).await;
    seed_verified_release(&state2, "grant-other-client").await;
    let tokens2 = redeem_with_claims(app2.clone(), &state2, &verified_claims_doc()).await;
    let id2 = state2
        .signer
        .decode_signature_only(tokens2["id_token"].as_str().unwrap())
        .unwrap()
        .claims;
    assert!(!id2.extra.contains_key("verified_claims"));
    let userinfo2 = userinfo_with(app2, &state2, tokens2["access_token"].as_str().unwrap()).await;
    assert!(userinfo2.get("verified_claims").is_none());
}

#[tokio::test]
async fn verified_claims_refresh_keeps_family_binding_for_userinfo() {
    let (app, state) = setup_with_config(verified_release_config()).await;
    seed_verified_release(&state, "grant-refresh").await;
    {
        let realm_id: qid_core::tenant::RealmId = "test".into();
        let mut client = state
            .repo
            .get_client_by_client_id(&realm_id, "par-client")
            .await
            .unwrap()
            .unwrap();
        if !client.grant_types.iter().any(|g| g == "refresh_token") {
            client.grant_types.push("refresh_token".to_string());
            state.repo.update_client(&client).await.unwrap();
        }
    }
    let doc = verified_claims_doc();
    let base = authorize_query(&state, format!("&claims={}", urlencoding::encode(&doc)));
    // Widen the grant so a narrowed refresh without openid stays a valid subset.
    let url = base.replacen("scope=openid", "scope=openid%20profile", 1);
    let code = login_and_extract_code(app.clone(), url).await;
    let tokens = redeem_code(app.clone(), state.paths.token.clone(), &code, PKCE_VERIFIER).await;
    let before = userinfo_with(
        app.clone(),
        &state,
        tokens["access_token"].as_str().unwrap(),
    )
    .await;
    assert!(before.get("verified_claims").is_some());

    let body = format!(
        "grant_type=refresh_token&refresh_token={}&client_id=par-client",
        urlencoding::encode(tokens["refresh_token"].as_str().unwrap()),
    );
    let response = post_form(app.clone(), state.paths.token.clone(), &body).await;
    assert_eq!(response.status(), StatusCode::OK);
    let refreshed = json_body(response).await;
    let after = userinfo_with(
        app.clone(),
        &state,
        refreshed["access_token"].as_str().unwrap(),
    )
    .await;
    assert_eq!(after["verified_claims"], before["verified_claims"]);

    // Narrowed refresh scopes without openid release nothing.
    let narrow_body = format!(
        "grant_type=refresh_token&refresh_token={}&client_id=par-client&scope=profile",
        urlencoding::encode(refreshed["refresh_token"].as_str().unwrap()),
    );
    let narrow_response = post_form(app.clone(), state.paths.token.clone(), &narrow_body).await;
    assert_eq!(narrow_response.status(), StatusCode::OK);
    let narrowed = json_body(narrow_response).await;
    let narrow_userinfo_response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(state.paths.userinfo.clone())
                .header(
                    "Authorization",
                    format!("Bearer {}", narrowed["access_token"].as_str().unwrap()),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    // Profile-only scope is not valid for the ordinary OIDC audience in this deployment,
    // so either an invalid_token or a response without verified_claims satisfies the requirement.
    if narrow_userinfo_response.status() == StatusCode::OK {
        let narrow_userinfo = json_body(narrow_userinfo_response).await;
        assert!(narrow_userinfo.get("verified_claims").is_none());
    } else {
        assert_eq!(narrow_userinfo_response.status(), StatusCode::UNAUTHORIZED);
    }

    // Access and refresh JWTs never carry the envelope or selectors.
    for key in ["access_token", "refresh_token"] {
        for token_set in [&tokens, &refreshed, &narrowed] {
            let Some(token) = token_set.get(key).and_then(|v| v.as_str()) else {
                continue;
            };
            let claims = state.signer.decode_signature_only(token).unwrap().claims;
            assert!(!claims.extra.contains_key("verified_claims"));
            assert!(
                !serde_json::to_value(&claims.extra)
                    .unwrap()
                    .to_string()
                    .contains("given_name")
            );
        }
    }
    // Introspection never discloses verified data.
    let introspect_body = format!(
        "token={}&client_id=par-client&client_secret=unused",
        urlencoding::encode(tokens["access_token"].as_str().unwrap()),
    );
    let introspect_response =
        post_form(app, state.paths.introspect.clone(), &introspect_body).await;
    let introspect_text = String::from_utf8(
        introspect_response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(!introspect_text.contains("verified_claims"));
}
