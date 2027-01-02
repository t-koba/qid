use super::*;

pub(super) async fn issue_userinfo_token(
    state: &SharedState<SqlRepository>,
    claims: qid_oauth::endpoints::TokenIssueClaims<'_>,
) -> String {
    let user = state
        .repo
        .get_user_by_id("par-user")
        .await
        .unwrap()
        .unwrap();
    let (token, _) = qid_oauth::endpoints::issue_access_token(
        state,
        &state.config.realms[0].issuer,
        &user,
        "par-client",
        "test",
        &["openid".into(), "email".into(), "profile".into()],
        claims,
        None,
        Some("par-client-id"),
    )
    .await
    .unwrap();
    token
}

pub(super) async fn issue_pairwise_userinfo_tokens(
    state: &SharedState<SqlRepository>,
    client: &Client,
) -> (String, String, String) {
    let code = format!("userinfo-code-{}", client.client_id);
    let verifier = PKCE_VERIFIER;
    let redirect_uri = client.redirect_uris[0].clone();
    let created_at = util::now_seconds();
    state
        .repo
        .create_authorization_code(&AuthorizationCode {
            client_registration_id: Some(client.id.clone()),
            id_token_verified_claims: None,
            userinfo_verified_claims: None,
            code_hash: util::sha256_base64url(&code),
            client_id: client.client_id.clone(),
            user_id: "par-user".to_string(),
            realm_id: "test".to_string(),
            redirect_uri: redirect_uri.clone(),
            state: None,
            nonce: None,
            auth_time: Some(created_at),
            acr: None,
            amr: vec!["pwd".to_string()],
            code_challenge: Some(util::sha256_base64url(verifier)),
            code_challenge_method: Some("S256".to_string()),
            scopes: vec![
                "openid".to_string(),
                "email".to_string(),
                "profile".to_string(),
            ],
            resource: Vec::new(),
            authorization_details: None,
            expires_at: created_at + 3600,
            used: false,
            redemption: None,
            created_at,
            session_id: None,
            dpop_jkt: None,
        })
        .await
        .unwrap();
    let tokens = qid_oauth::endpoints::authorization_code_grant(
        state,
        &qid_oauth::endpoints::TokenRequest {
            grant_type: "authorization_code".to_string(),
            code: Some(code),
            redirect_uri: Some(redirect_uri),
            code_verifier: Some(verifier.to_string()),
            ..Default::default()
        },
        client,
        None,
    )
    .await
    .unwrap();
    (
        tokens.access_token,
        tokens.id_token.expect("authorization code issues ID token"),
        tokens
            .refresh_token
            .expect("authorization code issues refresh token"),
    )
}

pub(super) async fn seed_ssf_source(repo: &SqlRepository, realm: &str, subject: &str, id: &str) {
    let now = qid_core::util::now_seconds();
    repo.create_user(&User {
        id: subject.into(),
        realm_id: realm.into(),
        email: None,
        email_verified: false,
        display_name: None,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    })
    .await
    .unwrap();
    repo.create_session(&Session {
        id: id.into(),
        realm_id: realm.into(),
        user_id: subject.into(),
        auth_time: now,
        acr: Some("phr".into()),
        amr: vec!["webauthn".into()],
        idle_expires_at: now + 600,
        absolute_expires_at: now + 600,
        revoked: false,
        created_at: now,
        cnf: None,
    })
    .await
    .unwrap();
}

pub(super) async fn seed_verified_release(state: &Arc<SharedState<SqlRepository>>, grant_id: &str) {
    let now = util::now_seconds();
    state
        .repo
        .store_ciam_consent_grant(&qid_core::models::CiamConsentGrant {
            client_registration_id: Some("par-client-id".into()),
            id: grant_id.to_string(),
            realm_id: "test".to_string(),
            user_id: "par-user".to_string(),
            client_id: "par-client".to_string(),
            granted_claims: vec![
                "verified_claims".to_string(),
                "verified_claims.time".to_string(),
                "verified_claims.given_name".to_string(),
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
        id: format!("audit-{grant_id}"),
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
}

pub(super) async fn redeem_with_claims(
    app: Router,
    state: &Arc<SharedState<SqlRepository>>,
    doc: &str,
) -> serde_json::Value {
    let url = authorize_query(state, format!("&claims={}", urlencoding::encode(doc)));
    let code = login_and_extract_code(app.clone(), url).await;
    redeem_code(app, state.paths.token.clone(), &code, PKCE_VERIFIER).await
}

pub(super) async fn userinfo_with(
    app: Router,
    state: &Arc<SharedState<SqlRepository>>,
    access: &str,
) -> serde_json::Value {
    let response = app
        .oneshot(
            Request::builder()
                .uri(state.paths.userinfo.clone())
                .header("Authorization", format!("Bearer {access}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    json_body(response).await
}

pub(super) fn verified_claims_doc() -> String {
    serde_json::json!({
        "id_token": {"verified_claims": {"verification": {"trust_framework": {"value": "local"}, "time": {"max_age": 3600}}, "claims": {"given_name": {"value": "Example"}}}},
        "userinfo": {"verified_claims": {"verification": {"trust_framework": {"value": "local"}, "time": {"max_age": 3600}}, "claims": {"given_name": {"value": "Example"}}}}
    })
    .to_string()
}

pub(super) fn proofing_only_doc() -> String {
    serde_json::json!({
        "id_token": {"verified_claims": {"verification": {}, "claims": {}}},
        "userinfo": {"verified_claims": {"verification": {}, "claims": {}}}
    })
    .to_string()
}
