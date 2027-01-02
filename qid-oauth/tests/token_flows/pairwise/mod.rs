use super::common::*;

const PAIRWISE_TEST_SECRET: &str = "0123456789abcdef0123456789abcdef";

const PAIRWISE_USER: &str = "pairwise-user";

const PAIRWISE_REDIRECT: &str = "https://app.example.com/callback";

async fn pairwise_code_app(config: QidConfig) -> (Router, Arc<SharedState<SqlRepository>>) {
    let (app, _, state) = setup_with_config(config).await;
    state
        .repo
        .create_user(&verified_user(PAIRWISE_USER, "pairwise-user@example.com"))
        .await
        .unwrap();
    (app, state)
}

async fn redeem_pairwise_code(
    app: &Router,
    state: &SharedState<SqlRepository>,
    client_id: &str,
) -> axum::response::Response {
    let code = format!("pairwise-code-{client_id}");
    let verifier = "9102a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8";
    state
        .repo
        .create_authorization_code(&AuthorizationCode {
            client_registration_id: Some(
                state
                    .repo
                    .get_client_by_client_id(&RealmId::from("test"), client_id)
                    .await
                    .unwrap()
                    .unwrap()
                    .id,
            ),
            id_token_verified_claims: None,
            userinfo_verified_claims: None,
            code_hash: util::sha256_base64url(&code),
            client_id: client_id.into(),
            user_id: PAIRWISE_USER.into(),
            realm_id: "test".into(),
            redirect_uri: PAIRWISE_REDIRECT.into(),
            state: None,
            nonce: None,
            auth_time: None,
            acr: None,
            amr: vec![],
            code_challenge: Some(util::sha256_base64url(verifier)),
            code_challenge_method: Some("S256".into()),
            scopes: vec!["openid".into()],
            resource: vec![],
            authorization_details: None,
            expires_at: util::now_seconds() + 300,
            used: false,
            redemption: None,
            created_at: util::now_seconds(),
            session_id: None,
            dpop_jkt: None,
        })
        .await
        .unwrap();
    post_form(
        app.clone(),
        &state.paths.token,
        format!(
            "grant_type=authorization_code&code={code}&redirect_uri={}&client_id={client_id}&code_verifier={verifier}",
            urlencoding::encode(PAIRWISE_REDIRECT),
        ),
    )
    .await
}

/// Persist metadata directly to exercise issuance independently of DCR.
async fn persisted_subject_code_token(
    config: QidConfig,
    subject_type: &str,
    sector_uri: Option<&str>,
) -> (axum::response::Response, Arc<SharedState<SqlRepository>>) {
    let (app, state) = pairwise_code_app(config).await;
    let mut client = state
        .repo
        .get_client_by_client_id(&RealmId::from("test"), "test-client")
        .await
        .unwrap()
        .unwrap();
    client.subject_type = Some(subject_type.into());
    client.sector_identifier_uri = sector_uri.map(str::to_owned);
    state.repo.update_client(&client).await.unwrap();
    let response = redeem_pairwise_code(&app, &state, &client.client_id).await;
    (response, state)
}

async fn pairwise_ciba_token(
    secret: Option<&str>,
    binding: Option<&str>,
) -> (axum::response::Response, Arc<SharedState<SqlRepository>>) {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.ciba.enabled = true;
    if let Some(secret) = secret {
        config.realms[0].pairwise_subject_secret =
            Some(qid_core::config::PairwiseSubjectSecret::new(secret));
    }
    if let Some(host) = binding {
        // Record id for seeded `ciba-client` is `client-ciba-client`.
        config.realms[0]
            .pairwise_sector_memberships
            .insert("client-ciba-client".into(), host.into());
    }
    let (app, token_path, state) = setup_with_config(config).await;
    let mut client = state
        .repo
        .get_client_by_client_id(&RealmId::from("test"), "ciba-client")
        .await
        .unwrap()
        .unwrap();
    client.subject_type = Some("pairwise".to_string());
    client.sector_identifier_uri = Some("https://rp.example.com/callback".to_string());
    state.repo.update_client(&client).await.unwrap();
    state
        .repo
        .create_user(&verified_user(
            "ciba-pairwise-user",
            "ciba-pairwise@example.com",
        ))
        .await
        .unwrap();
    let now = util::now_seconds();
    state
        .repo
        .store_backchannel_authentication_grant(&BackchannelAuthenticationGrant {
            client_registration_id: Some("client-ciba-client".into()),
            auth_req_id_hash: util::sha256_base64url("ciba-pairwise-request"),
            client_id: "ciba-client".to_string(),
            realm_id: "test".to_string(),
            login_hint: "ciba-pairwise@example.com".to_string(),
            binding_message: None,
            scopes: vec!["openid".to_string()],
            resource: vec![],
            audience: vec![],
            user_id: Some("ciba-pairwise-user".to_string()),
            expires_at: now + 300,
            approved_at: Some(now),
            denied_at: None,
            consumed: false,
            last_poll_at: None,
            poll_interval_seconds: 5,
            client_notification_token: None,
            created_at: now,
        })
        .await
        .unwrap();
    let response = post_form(
        app,
        &token_path,
        "grant_type=urn:openid:params:grant-type:ciba&client_id=ciba-client&client_secret=secret&auth_req_id=ciba-pairwise-request",
    )
    .await;
    (response, state)
}

mod issuance;
mod registration;
