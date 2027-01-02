use super::*;

// Observe the actual authorization-code grant's storage write, without
// replacing the grant logic.
thread_local! {
    static AUTH_CODE_PROBE: std::cell::RefCell<Option<AuthCodeProbe>> = const {
        std::cell::RefCell::new(None)
    };
}

#[derive(Clone, Copy)]
enum AuthCodeAction {
    Consume,
    StaleRealm,
    StaleClient,
    StaleUser,
    ReturnNotFound,
}

struct AuthCodeProbe {
    action: AuthCodeAction,
    calls: Vec<(String, String, String, String)>,
}

pub(crate) struct ObservedAuthCode<'a, R>(pub &'a R);
impl<R: TokenRepository> ObservedAuthCode<'_, R> {
    pub async fn claim_authorization_code(
        &self,
        code: &AuthorizationCode,
        now: u64,
    ) -> QidResult<AuthorizationCodeClaimResult> {
        let action = AUTH_CODE_PROBE.with(|probe| {
            probe.borrow_mut().as_mut().map(|probe| {
                probe.calls.push((
                    code.code_hash.clone(),
                    code.realm_id.clone(),
                    code.client_id.clone(),
                    code.user_id.clone(),
                ));
                probe.action
            })
        });
        match action {
            Some(AuthCodeAction::ReturnNotFound) => Err(QidError::NotFound {
                resource: format!("authorization code {}", code.code_hash),
            }),
            Some(
                action @ (AuthCodeAction::StaleRealm
                | AuthCodeAction::StaleClient
                | AuthCodeAction::StaleUser),
            ) => {
                let mut replacement = self
                    .0
                    .get_authorization_code(&code.code_hash)
                    .await?
                    .unwrap();
                match action {
                    AuthCodeAction::StaleRealm => replacement.realm_id = "other-realm".into(),
                    AuthCodeAction::StaleClient => replacement.client_id = "other-client".into(),
                    _ => replacement.user_id = "other-user".into(),
                }
                self.0.claim_authorization_code(&replacement, now).await
            }
            _ => self.0.claim_authorization_code(code, now).await,
        }
    }
}

#[tokio::test]
async fn authorization_code_grant_observes_validated_owner_and_rejects_stale_writes() {
    for action in [
        AuthCodeAction::Consume,
        AuthCodeAction::StaleRealm,
        AuthCodeAction::StaleClient,
        AuthCodeAction::StaleUser,
        AuthCodeAction::ReturnNotFound,
    ] {
        let (state, repo) = setup_state().await;
        let now = util::now_seconds();
        let client = refresh_test_client(
            "auth-code-id",
            "auth-code-client",
            ClientType::Public,
            "none",
        );
        repo.create_client(&client).await.unwrap();
        let user = refresh_test_user("auth-code-user");
        repo.create_user(&user).await.unwrap();
        let code = "auth-code-value";
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let mut expected = AuthorizationCode {
            client_registration_id: Some(client.id.clone()),
            id_token_verified_claims: None,
            userinfo_verified_claims: None,
            code_hash: util::sha256_base64url(code),
            client_id: client.client_id.clone(),
            user_id: user.id.clone(),
            realm_id: "test".to_string(),
            redirect_uri: "https://app.example.com/callback".to_string(),
            state: None,
            nonce: None,
            auth_time: None,
            acr: None,
            amr: Vec::new(),
            code_challenge: Some(util::sha256_base64url(verifier)),
            code_challenge_method: Some("S256".to_string()),
            scopes: vec!["openid".to_string()],
            resource: Vec::new(),
            authorization_details: None,
            expires_at: now + 3600,
            used: false,
            redemption: None,
            created_at: now,
            session_id: None,
            dpop_jkt: None,
        };
        repo.create_authorization_code(&expected).await.unwrap();
        AUTH_CODE_PROBE.with(|probe| {
            assert!(probe.borrow().is_none());
            *probe.borrow_mut() = Some(AuthCodeProbe {
                action,
                calls: vec![],
            });
        });
        let req = TokenRequest {
            grant_type: "authorization_code".to_string(),
            code: Some(code.to_string()),
            redirect_uri: Some("https://app.example.com/callback".to_string()),
            code_verifier: Some(verifier.to_string()),
            ..Default::default()
        };
        let result = authorization_code_grant(&state, &req, &client, None).await;
        let probe = AUTH_CODE_PROBE.with(|probe| probe.borrow_mut().take().unwrap());
        assert_eq!(
            probe.calls,
            vec![(
                expected.code_hash.clone(),
                "test".to_string(),
                "auth-code-client".to_string(),
                "auth-code-user".to_string(),
            )]
        );
        let stored = repo
            .get_authorization_code(&expected.code_hash)
            .await
            .unwrap()
            .unwrap();
        match action {
            AuthCodeAction::Consume => {
                let response = result.unwrap();
                assert!(!response.access_token.is_empty());
                let refresh = response.refresh_token.unwrap();
                let claims = state.signer.decode_signature_only(&refresh).unwrap().claims;
                let family_id = claims.extra["family_id"].as_str().unwrap().to_string();
                expected.used = true;
                expected.redemption =
                    Some(AuthorizationCodeRedemption::TokenFamily { id: family_id });
            }
            AuthCodeAction::StaleRealm
            | AuthCodeAction::StaleClient
            | AuthCodeAction::StaleUser => {
                assert!(
                    matches!(result, Err(QidError::NotFound { .. })),
                    "stale owner must not issue tokens, got {result:?}"
                );
                // The incumbent keeps its original owner and `used: false`.
            }
            AuthCodeAction::ReturnNotFound => {
                assert!(
                    matches!(result, Err(QidError::NotFound { .. })),
                    "storage NotFound must not issue tokens, got {result:?}"
                );
            }
        }
        assert_eq!(
            serde_json::to_value(stored).unwrap(),
            serde_json::to_value(expected).unwrap()
        );
    }
}

#[tokio::test]
async fn failed_verifier_spends_the_code_and_public_unbound_codes_are_rejected() {
    let (state, repo) = setup_state().await;
    let now = util::now_seconds();
    let client = refresh_test_client(
        "pkce-spend-id",
        "pkce-spend-client",
        ClientType::Public,
        "none",
    );
    repo.create_client(&client).await.unwrap();
    let user = refresh_test_user("pkce-spend-user");
    repo.create_user(&user).await.unwrap();
    let code = "pkce-spend-code";
    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let auth_code = AuthorizationCode {
        client_registration_id: Some(client.id.clone()),
        id_token_verified_claims: None,
        userinfo_verified_claims: None,
        code_hash: util::sha256_base64url(code),
        client_id: client.client_id.clone(),
        user_id: user.id.clone(),
        realm_id: "test".to_string(),
        redirect_uri: "https://app.example.com/callback".to_string(),
        state: None,
        nonce: None,
        auth_time: None,
        acr: None,
        amr: Vec::new(),
        code_challenge: Some(util::sha256_base64url(verifier)),
        code_challenge_method: Some("S256".to_string()),
        scopes: vec!["openid".to_string()],
        resource: Vec::new(),
        authorization_details: None,
        expires_at: now + 3600,
        used: false,
        redemption: None,
        created_at: now,
        session_id: None,
        dpop_jkt: None,
    };
    repo.create_authorization_code(&auth_code).await.unwrap();

    let request = TokenRequest {
        grant_type: "authorization_code".to_string(),
        code: Some(code.to_string()),
        redirect_uri: Some("https://app.example.com/callback".to_string()),
        code_verifier: Some("A".repeat(43)),
        ..Default::default()
    };
    let result = authorization_code_grant(&state, &request, &client, None).await;
    assert!(
        matches!(&result, Err(QidError::Unauthorized { message }) if message == "invalid code_verifier"),
        "wrong verifier must be refused: {result:?}"
    );
    let stored = repo
        .get_authorization_code(&auth_code.code_hash)
        .await
        .unwrap()
        .unwrap();
    assert!(stored.used, "a failed guess must spend the code");
    let replay = authorization_code_grant(
        &state,
        &TokenRequest {
            code_verifier: Some(verifier.to_string()),
            ..request
        },
        &client,
        None,
    )
    .await;
    assert!(
        matches!(&replay, Err(QidError::Unauthorized { message }) if message == "invalid code"),
        "spent code must not accept a later correct verifier: {replay:?}"
    );

    let public_code = "public-code-without-pkce";
    let mut unbound = auth_code.clone();
    unbound.code_hash = util::sha256_base64url(public_code);
    unbound.code_challenge = None;
    unbound.code_challenge_method = None;
    repo.create_authorization_code(&unbound).await.unwrap();
    let public_redemption = authorization_code_grant(
        &state,
        &TokenRequest {
            code: Some(public_code.to_string()),
            redirect_uri: Some(unbound.redirect_uri.clone()),
            ..Default::default()
        },
        &client,
        None,
    )
    .await;
    assert!(
        matches!(public_redemption, Err(QidError::Unauthorized { .. })),
        "public client redeemed a code not bound to PKCE: {public_redemption:?}"
    );
}

#[tokio::test]
async fn valid_authorization_code_replay_revokes_issued_tokens_but_bad_proof_does_not() {
    let (state, repo) = setup_state().await;
    let now = util::now_seconds();
    let client = refresh_test_client(
        "replay-client-id",
        "replay-client",
        ClientType::Public,
        "none",
    );
    repo.create_client(&client).await.unwrap();
    let user = refresh_test_user("replay-user");
    repo.create_user(&user).await.unwrap();
    let code = "replay-protected-code";
    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let auth_code = AuthorizationCode {
        client_registration_id: Some(client.id.clone()),
        id_token_verified_claims: None,
        userinfo_verified_claims: None,
        code_hash: util::sha256_base64url(code),
        client_id: client.client_id.clone(),
        user_id: user.id,
        realm_id: "test".to_string(),
        redirect_uri: "https://app.example.com/callback".to_string(),
        state: None,
        nonce: None,
        auth_time: None,
        acr: None,
        amr: Vec::new(),
        code_challenge: Some(util::sha256_base64url(verifier)),
        code_challenge_method: Some("S256".to_string()),
        scopes: vec!["openid".to_string()],
        resource: Vec::new(),
        authorization_details: None,
        expires_at: now + 3600,
        used: false,
        redemption: None,
        created_at: now,
        session_id: None,
        dpop_jkt: None,
    };
    repo.create_authorization_code(&auth_code).await.unwrap();
    let request = |redirect_uri: &str, code_verifier: &str| TokenRequest {
        grant_type: "authorization_code".to_string(),
        code: Some(code.to_string()),
        redirect_uri: Some(redirect_uri.to_string()),
        code_verifier: Some(code_verifier.to_string()),
        ..Default::default()
    };
    let issued = authorization_code_grant(
        &state,
        &request(&auth_code.redirect_uri, verifier),
        &client,
        None,
    )
    .await
    .unwrap();
    let access_claims = state
        .signer
        .decode_signature_only(&issued.access_token)
        .unwrap()
        .claims;
    let access_jti = access_claims.jti.unwrap();
    let refresh = issued.refresh_token.unwrap();
    let family_claims = state.signer.decode_signature_only(&refresh).unwrap().claims;
    let family_id = family_claims.extra["family_id"].as_str().unwrap();

    // Bad redirect and bad PKCE remain denial-only after successful issuance.
    assert!(
        authorization_code_grant(
            &state,
            &request("https://attacker.example/callback", verifier),
            &client,
            None,
        )
        .await
        .is_err()
    );
    assert!(
        authorization_code_grant(
            &state,
            &request(&auth_code.redirect_uri, &"A".repeat(43)),
            &client,
            None,
        )
        .await
        .is_err()
    );
    assert!(
        !repo
            .get_token_family(family_id)
            .await
            .unwrap()
            .unwrap()
            .revoked
    );
    assert!(
        !repo
            .get_access_token(&access_jti)
            .await
            .unwrap()
            .unwrap()
            .revoked
    );

    let replay = authorization_code_grant(
        &state,
        &request(&auth_code.redirect_uri, verifier),
        &client,
        None,
    )
    .await;
    assert!(
        matches!(&replay, Err(QidError::Unauthorized { message }) if message == "invalid code"),
        "valid replay remains denied: {replay:?}"
    );
    assert!(
        repo.get_token_family(family_id)
            .await
            .unwrap()
            .unwrap()
            .revoked
    );
    assert!(
        repo.get_access_token(&access_jti)
            .await
            .unwrap()
            .unwrap()
            .revoked
    );
}

#[tokio::test]
async fn concurrent_valid_code_redemption_never_leaves_active_tokens() {
    let (state, repo) = setup_state().await;
    let now = util::now_seconds();
    let client = refresh_test_client(
        "concurrent-replay-client-id",
        "concurrent-replay-client",
        ClientType::Public,
        "none",
    );
    repo.create_client(&client).await.unwrap();
    let user = refresh_test_user("concurrent-replay-user");
    repo.create_user(&user).await.unwrap();
    let code = "concurrent-replay-code";
    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let auth_code = AuthorizationCode {
        client_registration_id: Some(client.id.clone()),
        id_token_verified_claims: None,
        userinfo_verified_claims: None,
        code_hash: util::sha256_base64url(code),
        client_id: client.client_id.clone(),
        user_id: user.id.clone(),
        realm_id: "test".to_string(),
        redirect_uri: "https://app.example.com/callback".to_string(),
        state: None,
        nonce: None,
        auth_time: None,
        acr: None,
        amr: Vec::new(),
        code_challenge: Some(util::sha256_base64url(verifier)),
        code_challenge_method: Some("S256".to_string()),
        scopes: vec!["openid".to_string()],
        resource: Vec::new(),
        authorization_details: None,
        expires_at: now + 3600,
        used: false,
        redemption: None,
        created_at: now,
        session_id: None,
        dpop_jkt: None,
    };
    repo.create_authorization_code(&auth_code).await.unwrap();
    let request = TokenRequest {
        grant_type: "authorization_code".to_string(),
        code: Some(code.to_string()),
        redirect_uri: Some(auth_code.redirect_uri.clone()),
        code_verifier: Some(verifier.to_string()),
        ..Default::default()
    };
    let (first, second) = tokio::join!(
        authorization_code_grant(&state, &request, &client, None),
        authorization_code_grant(&state, &request, &client, None)
    );
    let mut issued_targets = Vec::new();
    for response in [first, second].into_iter().flatten() {
        let access = state
            .signer
            .decode_signature_only(&response.access_token)
            .unwrap()
            .claims;
        let refresh = state
            .signer
            .decode_signature_only(response.refresh_token.as_deref().unwrap())
            .unwrap()
            .claims;
        issued_targets.push((
            refresh.extra["family_id"].as_str().unwrap().to_string(),
            access.jti.unwrap(),
        ));
    }
    assert!(issued_targets.len() <= 1, "one code cannot issue twice");
    for (family_id, jti) in issued_targets {
        assert!(
            repo.get_token_family(&family_id)
                .await
                .unwrap()
                .unwrap()
                .revoked
        );
        assert!(repo.get_access_token(&jti).await.unwrap().unwrap().revoked);
    }
    let families = repo
        .list_token_families("test", Some(&user.id), Some(&client.client_id))
        .await
        .unwrap();
    assert!(families.iter().all(|family| family.revoked));
    let stored = repo
        .get_authorization_code(&auth_code.code_hash)
        .await
        .unwrap()
        .unwrap();
    assert!(stored.used);
}

#[tokio::test]
async fn code_without_pkce_rejects_unbound_verifier_but_confidential_redemption_remains_available()
{
    let mut config = test_helpers::test_config();
    config.realms[0]
        .protocols
        .oidc
        .authorization_code
        .pkce_required = false;
    let (state, repo) = state_with_config(config).await;
    create_test_realm(&repo, "test", "https://id.example.com").await;
    let now = util::now_seconds();
    let client = refresh_test_client(
        "optional-pkce-id",
        "optional-pkce-client",
        ClientType::Confidential,
        "client_secret_basic",
    );
    repo.create_client(&client).await.unwrap();
    let user = refresh_test_user("optional-pkce-user");
    repo.create_user(&user).await.unwrap();
    let code = "optional-pkce-code";
    let auth_code = AuthorizationCode {
        client_registration_id: Some(client.id.clone()),
        id_token_verified_claims: None,
        userinfo_verified_claims: None,
        code_hash: util::sha256_base64url(code),
        client_id: client.client_id.clone(),
        user_id: user.id.clone(),
        realm_id: "test".to_string(),
        redirect_uri: "https://app.example.com/callback".to_string(),
        state: None,
        nonce: None,
        auth_time: None,
        acr: None,
        amr: Vec::new(),
        code_challenge: None,
        code_challenge_method: None,
        scopes: vec!["openid".to_string()],
        resource: Vec::new(),
        authorization_details: None,
        expires_at: now + 3600,
        used: false,
        redemption: None,
        created_at: now,
        session_id: None,
        dpop_jkt: None,
    };
    repo.create_authorization_code(&auth_code).await.unwrap();

    let invalid = authorization_code_grant(
        &state,
        &TokenRequest {
            grant_type: "authorization_code".to_string(),
            code: Some(code.to_string()),
            redirect_uri: Some(auth_code.redirect_uri.clone()),
            code_verifier: Some("unexpected-verifier".to_string()),
            ..Default::default()
        },
        &client,
        None,
    )
    .await;
    assert!(
        matches!(&invalid, Err(QidError::Unauthorized { message }) if message == "invalid code_verifier"),
        "unbound verifier must be refused: {invalid:?}"
    );
    assert!(
        !repo
            .get_authorization_code(&auth_code.code_hash)
            .await
            .unwrap()
            .unwrap()
            .used,
        "a verifier sent without a challenge must not spend an otherwise valid code"
    );

    let redeemed = authorization_code_grant(
        &state,
        &TokenRequest {
            grant_type: "authorization_code".to_string(),
            code: Some(code.to_string()),
            redirect_uri: Some(auth_code.redirect_uri.clone()),
            ..Default::default()
        },
        &client,
        None,
    )
    .await;
    assert!(
        redeemed.is_ok(),
        "no-PKCE confidential redemption failed: {redeemed:?}"
    );
}

#[tokio::test]
async fn cimd_rejects_stale_grants_and_registration_transitions() {
    use crate::client_metadata;
    use axum::{Form, extract::State, http::HeaderMap};
    const ID: &str = "https://app.example.com/client.json";
    const URI: &str = "https://app.example.com/callback";
    const DOC: &[u8] = br#"{"client_id":"https://app.example.com/client.json","redirect_uris":["https://app.example.com/callback"]}"#;
    let mut config = test_helpers::test_config();
    let realm = &mut config.realms[0];
    assert!(!client_metadata::supported(realm));
    realm.protocols.oauth.resource_servers.push(
        serde_json::from_value(serde_json::json!({
            "audience":"api", "resources":["https://api.example.com/"]
        }))
        .unwrap(),
    );
    realm.protocols.oauth.cimd_clients.push(
        serde_json::from_value(serde_json::json!({
            "client_id":ID,"resource":"https://api.example.com/","allowed_scopes":["read"],
            "timeout_seconds":1,"max_bytes":1024,"address":"8.8.8.8"
        }))
        .unwrap(),
    );
    realm.protocols.oauth.require_pushed_authorization_requests = true;
    assert!(!client_metadata::supported(realm));
    realm.protocols.oauth.require_pushed_authorization_requests = false;
    realm
        .protocols
        .oidc
        .authorization_code
        .require_signed_request_object = true;
    assert!(!client_metadata::supported(realm));
    realm
        .protocols
        .oidc
        .authorization_code
        .require_signed_request_object = false;
    assert!(client_metadata::supported(realm));
    let (state, repo) = state_with_config(config).await;
    create_test_realm(&repo, "test", "https://id.example.com").await;
    let user = refresh_test_user("cimd-user");
    repo.create_user(&user).await.unwrap();
    let verifier = "a".repeat(48);
    let now = util::now_seconds();
    let code = format!("{}test", client_metadata::CODE_PREFIX);
    let mut grant = AuthorizationCode {
        client_registration_id: None,
        id_token_verified_claims: None,
        userinfo_verified_claims: None,
        code_hash: util::sha256_base64url(&code),
        client_id: ID.into(),
        user_id: user.id,
        realm_id: "test".into(),
        redirect_uri: URI.into(),
        state: None,
        nonce: None,
        auth_time: None,
        acr: None,
        amr: vec![],
        code_challenge: Some(util::sha256_base64url(&verifier)),
        code_challenge_method: Some("S256".into()),
        scopes: vec!["read".into()],
        resource: vec!["https://api.example.com/".into()],
        authorization_details: None,
        expires_at: now + 300,
        used: false,
        redemption: None,
        created_at: now,
        session_id: None,
        dpop_jkt: None,
    };
    repo.create_cimd_authorization_code(&grant).await.unwrap();
    let redeem = |value: &str| {
        client_metadata::with_document(
            state.clone(),
            ID,
            Ok(DOC),
            crate::endpoints::token(
                State(state.clone()),
                HeaderMap::new(),
                Ok(Form(TokenRequest {
                    grant_type: "authorization_code".into(),
                    client_id: Some(ID.into()),
                    code: Some(value.into()),
                    redirect_uri: Some(URI.into()),
                    code_verifier: Some(verifier.clone()),
                    ..Default::default()
                })),
            ),
        )
    };
    // The original resource is bound to the code; redemption need not repeat it.
    grant.code_hash = util::sha256_base64url("cimd_ac_implicit");
    repo.create_cimd_authorization_code(&grant).await.unwrap();
    let first_cimd_response = redeem("cimd_ac_implicit").await;
    assert_eq!(first_cimd_response.status(), 200);
    let body = axum::body::to_bytes(first_cimd_response.into_body(), 4096)
        .await
        .unwrap();
    let issued: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let access = issued["access_token"].as_str().unwrap();
    let access_jti = state
        .signer
        .decode_signature_only(access)
        .unwrap()
        .claims
        .jti
        .unwrap();
    let replay_response = redeem("cimd_ac_implicit").await;
    assert_eq!(replay_response.status(), 400);
    assert!(
        repo.get_access_token(&access_jti)
            .await
            .unwrap()
            .unwrap()
            .revoked
    );
    // An access-only grant has no refresh family to enforce logout linkage.
    seed_linked_session(&repo, "cimd", &grant.user_id, now + 300).await;
    grant.session_id = Some("cimd-session".into());
    grant.code_hash = util::sha256_base64url("cimd_ac_logout");
    repo.create_cimd_authorization_code(&grant).await.unwrap();
    assert!(
        repo.revoke_session("cimd-session", Some("test"))
            .await
            .unwrap()
    );
    let response = redeem("cimd_ac_logout").await;
    assert_eq!(response.status(), 400);
    let body = axum::body::to_bytes(response.into_body(), 4096)
        .await
        .unwrap();
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&body).unwrap()["error"],
        "invalid_grant"
    );
    grant.session_id = None;
    grant.code_hash = util::sha256_base64url("ac_old");
    repo.create_cimd_authorization_code(&grant).await.unwrap();
    assert!(!redeem("ac_old").await.status().is_success());
    grant.code_hash = util::sha256_base64url("cimd_ac_stale");
    grant.scopes.push("write".into());
    repo.create_cimd_authorization_code(&grant).await.unwrap();
    assert_eq!(redeem("cimd_ac_stale").await.status(), 400);
    grant.scopes.pop();
    grant.code_hash = util::sha256_base64url("cimd_ac_old");
    repo.create_cimd_authorization_code(&grant).await.unwrap();
    let mut registered = refresh_test_client("registered", ID, ClientType::Public, "none");
    registered.grant_types = vec!["authorization_code".into()];
    repo.create_client(&registered).await.unwrap();
    assert_eq!(redeem(&code).await.status(), 401);
    // The reverse transition cannot redeem a CIMD code as a registered client.
    let mut state = state;
    Arc::get_mut(&mut state).unwrap().config.realms[0]
        .protocols
        .oauth
        .cimd_clients
        .clear();
    let req = TokenRequest {
        grant_type: "authorization_code".into(),
        client_id: Some(ID.into()),
        code: Some("cimd_ac_old".into()),
        redirect_uri: Some(URI.into()),
        code_verifier: Some(verifier),
        ..Default::default()
    };
    assert!(
        authorization_code_grant(&state, &req, &registered, None)
            .await
            .is_err()
    );
}
