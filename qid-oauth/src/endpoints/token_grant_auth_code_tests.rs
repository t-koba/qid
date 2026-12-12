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

pub(super) struct ObservedAuthCode<'a, R>(pub &'a R);
impl<R: TokenRepository> ObservedAuthCode<'_, R> {
    pub async fn mark_authorization_code_used(&self, code: &AuthorizationCode) -> QidResult<()> {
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
            Some(AuthCodeAction::ReturnNotFound) => {
                // Simulate the storage returning NotFound; the backend contract below
                // independently proves missing rows return NotFound, not Conflict.
                Err(QidError::NotFound {
                    resource: format!("authorization code {}", code.code_hash),
                })
            }
            Some(
                action @ (AuthCodeAction::StaleRealm
                | AuthCodeAction::StaleClient
                | AuthCodeAction::StaleUser),
            ) => {
                // The incumbent keeps its owner; a stale owner object must be refused
                // without being marked used.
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
                self.0.mark_authorization_code_used(&replacement).await
            }
            _ => self.0.mark_authorization_code_used(code).await,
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
                assert!(response.refresh_token.is_some());
                expected.used = true;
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
async fn failed_verifier_spends_the_authorization_code() {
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
}

#[tokio::test]
async fn cimd_redemption_refreshes_metadata_before_spending_and_only_issues_access() {
    use crate::client_metadata::{self, DOCUMENT, MetadataError};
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
        created_at: now,
        session_id: None,
        dpop_jkt: None,
    };
    repo.create_authorization_code(&grant).await.unwrap();
    let redeem = |value: &str, doc| {
        DOCUMENT.scope(
            doc,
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
    assert_eq!(
        redeem(&code, Err(MetadataError::Transient)).await.status(),
        503
    );
    assert_eq!(redeem(&code, Ok(b"{}")).await.status(), 401);
    let changed = br#"{"client_id":"https://app.example.com/client.json","redirect_uris":["https://app.example.com/new"]}"#;
    assert!(!redeem(&code, Ok(changed)).await.status().is_success());
    assert!(
        !repo
            .get_authorization_code(&grant.code_hash)
            .await
            .unwrap()
            .unwrap()
            .used
    );
    grant.code_hash = util::sha256_base64url("ac_old");
    repo.create_authorization_code(&grant).await.unwrap();
    assert!(!redeem("ac_old", Ok(DOC)).await.status().is_success());
    grant.code_hash = util::sha256_base64url("cimd_ac_stale");
    grant.scopes.push("write".into());
    repo.create_authorization_code(&grant).await.unwrap();
    assert_eq!(redeem("cimd_ac_stale", Ok(DOC)).await.status(), 400);
    grant.scopes.pop();
    let response = redeem(&code, Ok(DOC)).await;
    assert_eq!(response.status(), 200);
    let body: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(response.into_body(), 65536)
            .await
            .unwrap(),
    )
    .unwrap();
    let access =
        crate::endpoints::decode_access_token(&state, body["access_token"].as_str().unwrap())
            .await
            .unwrap();
    assert_eq!(access.aud, ["api"]);
    assert_eq!(access.resource, grant.resource);
    assert_eq!(body["scope"], "read");
    assert!(body.get("refresh_token").is_none() && body.get("id_token").is_none());
    assert!(!redeem(&code, Ok(DOC)).await.status().is_success());
    let mut registered = refresh_test_client("registered", ID, ClientType::Public, "none");
    registered.grant_types = vec!["authorization_code".into()];
    repo.create_client(&registered).await.unwrap();
    assert_eq!(redeem(&code, Ok(DOC)).await.status(), 401);
    // The reverse transition cannot redeem a CIMD code as a registered client.
    let mut state = state;
    Arc::get_mut(&mut state).unwrap().config.realms[0]
        .protocols
        .oauth
        .cimd_clients
        .clear();
    grant.code_hash = util::sha256_base64url("cimd_ac_old");
    repo.create_authorization_code(&grant).await.unwrap();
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
