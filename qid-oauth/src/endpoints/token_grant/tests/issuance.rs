use super::*;

fn pkce_pair() -> (String, String) {
    let verifier = "A".repeat(43);
    (util::sha256_base64url(&verifier), verifier)
}

#[tokio::test]
async fn refresh_rejects_expired_or_misbound_credentials_without_consuming() {
    // RFC 6749 section 6: only the owning client may redeem its family.
    // A foreign caller must fail before mutation so the owner's token
    // stays usable.
    let (state, repo) = setup_state().await;
    let now = util::now_seconds();
    let owner = refresh_test_client("owner-id", "owner-client", ClientType::Public, "none");
    let foreign = refresh_test_client("foreign-id", "foreign-client", ClientType::Public, "none");
    repo.create_client(&owner).await.unwrap();
    repo.create_client(&foreign).await.unwrap();
    let user = refresh_test_user("owner-user");
    repo.create_user(&user).await.unwrap();
    let family = refresh_test_family(
        "owner-family",
        &user.id,
        &owner,
        "owner-jti-1",
        &["openid"],
        now,
        now + 86_400,
    );
    repo.create_token_family(&family, None).await.unwrap();

    // A shorter signed lifetime is authoritative even inside JWT leeway.
    // A foreign subject with a stale JTI must not revoke this family either.
    let expired = super::super::sign_refresh_token(
        &state,
        "https://id.example.com",
        "owner-jti-1",
        &family,
        now - 10,
        now,
    )
    .unwrap();
    let mut other = family.clone();
    other.user_id = "other".into();
    let mismatched = signed_refresh(&state, &other, "unrelated-jti");
    for token in [expired, mismatched] {
        assert!(matches!(
            grant_refresh(&state, token, &owner, None, None).await,
            Err(QidError::Unauthorized { .. })
        ));
    }
    let stolen = signed_refresh(&state, &family, "owner-jti-1");
    let before = family_hash(&repo, &family.id).await;
    let err = grant_refresh(&state, stolen.clone(), &foreign, None, None)
        .await
        .unwrap_err();
    assert!(
        matches!(err, QidError::Unauthorized { .. }),
        "foreign caller must be rejected, got {err:?}"
    );
    let after = family_hash(&repo, &family.id).await;
    assert_eq!(before, after, "foreign attempt must not consume refresh");
    let ok = grant_refresh(&state, stolen, &owner, None, None).await;
    assert!(ok.is_ok(), "owner must still succeed: {ok:?}");
}

#[tokio::test]
async fn non_first_realm_client_credentials() {
    let mut config = test_helpers::test_config();
    config.realms[0].issuer = "https://id.example.com/realms/test".to_string();
    let mut realm_b = config.realms[0].clone();
    realm_b.id = "realm-b".to_string();
    realm_b.issuer = "https://id.example.com/realms/realm-b".to_string();
    realm_b.protocols.oauth.tokens.access_token_ttl_seconds = 123;
    config.realms.push(realm_b);

    let (state, repo) = state_with_config(config).await;
    create_test_realm(&repo, "test", "https://id.example.com").await;
    create_test_realm(&repo, "realm-b", "https://id.example.com/realms/realm-b").await;

    let mut client = refresh_test_client(
        "realm-b-client-id",
        "client-in-realm-b",
        ClientType::Confidential,
        "client_secret_basic",
    );
    client.realm_id = "realm-b".to_string();
    client.grant_types = vec!["client_credentials".to_string()];
    repo.create_client(&client).await.unwrap();

    let req = TokenRequest {
        grant_type: "client_credentials".to_string(),
        client_id: Some("client-in-realm-b".to_string()),
        scope: Some("api".to_string()),
        ..Default::default()
    };

    let resolved = crate::endpoints::find_client_across_realms(&state, "client-in-realm-b")
        .await
        .expect("the client of the other realm must resolve");
    let result = client_credentials_grant(&state, &req, &resolved, None).await;
    assert!(
        result.is_ok(),
        "client_credentials_grant should succeed: {:?}",
        result
    );

    let resp = result.unwrap();
    let token_data = state
        .signer
        .decode_signature_only(&resp.access_token)
        .unwrap();
    assert_eq!(
        token_data.claims.iss.as_deref(),
        Some("https://id.example.com/realms/realm-b"),
        "token issuer should be realm-b, not the first realm"
    );
    assert_eq!(
        assert_access_lifetime(&state, &resp).await,
        token_data.claims.iat.unwrap() as u64 + 123
    );
}

#[tokio::test]
async fn authorization_code_carries_session_into_family() {
    // Provenance: a code issued to a browser session links the minted
    // family, so logout reaches it.
    let (state, repo) = setup_state().await;
    let now = util::now_seconds();
    let (challenge, verifier) = pkce_pair();
    let client = refresh_test_client(
        "code-sess-id",
        "code-sess-client",
        ClientType::Public,
        "none",
    );
    repo.create_client(&client).await.unwrap();
    let user = refresh_test_user("code-sess-user");
    repo.create_user(&user).await.unwrap();
    seed_linked_session(&repo, "code-sess", &user.id, now + 3600).await;
    let code = "code-sess-code-1";
    repo.create_authorization_code(&AuthorizationCode {
        client_registration_id: Some(client.id.clone()),
        id_token_verified_claims: None,
        userinfo_verified_claims: None,
        code_hash: util::sha256_base64url(code),
        client_id: "code-sess-client".to_string(),
        user_id: user.id.clone(),
        realm_id: "test".to_string(),
        redirect_uri: "https://app.example.com/callback".to_string(),
        state: None,
        nonce: None,
        auth_time: None,
        acr: None,
        amr: Vec::new(),
        code_challenge: Some(challenge),
        code_challenge_method: Some("S256".to_string()),
        scopes: vec!["openid".to_string()],
        resource: Vec::new(),
        authorization_details: None,
        expires_at: now + 300,
        used: false,
        redemption: None,
        created_at: now,
        session_id: Some("code-sess-session".to_string()),
        dpop_jkt: None,
    })
    .await
    .unwrap();
    let req = TokenRequest {
        grant_type: "authorization_code".to_string(),
        code: Some(code.to_string()),
        redirect_uri: Some("https://app.example.com/callback".to_string()),
        code_verifier: Some(verifier),
        ..Default::default()
    };
    let issued = authorization_code_grant(&state, &req, &client, None)
        .await
        .unwrap();
    let family_id = state
        .signer
        .decode_signature_only(issued.refresh_token.as_ref().unwrap())
        .unwrap()
        .claims
        .extra["family_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(
        get_family(&repo, &family_id).await.session_id,
        Some("code-sess-session".to_string())
    );
}

#[tokio::test]
async fn initial_issuance_caps_access_at_family_deadline() {
    // Access TTL longer than refresh TTL must not let the first access
    // token outlive the family deadline: the family record and JWT share
    // the issued-plus-refresh-TTL deadline, and expires_in reports the remainder.
    let mut config = test_helpers::test_config();
    config.realms[0]
        .protocols
        .oauth
        .tokens
        .access_token_ttl_seconds = 100_000;
    config.realms[0]
        .protocols
        .oauth
        .tokens
        .refresh_token_ttl_seconds = 3600;
    let (state, repo) = state_with_config(config).await;
    create_test_realm(&repo, "test", "https://id.example.com").await;
    let now = util::now_seconds();
    let (challenge, verifier) = pkce_pair();
    let client = refresh_test_client("cap-id", "cap-client", ClientType::Public, "none");
    repo.create_client(&client).await.unwrap();
    let user = refresh_test_user("cap-user");
    repo.create_user(&user).await.unwrap();
    let code = "cap-code-1";
    repo.create_authorization_code(&AuthorizationCode {
        client_registration_id: Some(client.id.clone()),
        id_token_verified_claims: None,
        userinfo_verified_claims: None,
        code_hash: util::sha256_base64url(code),
        client_id: "cap-client".to_string(),
        user_id: user.id.clone(),
        realm_id: "test".to_string(),
        redirect_uri: "https://app.example.com/callback".to_string(),
        state: None,
        nonce: None,
        auth_time: None,
        acr: None,
        amr: Vec::new(),
        code_challenge: Some(challenge),
        code_challenge_method: Some("S256".to_string()),
        scopes: vec!["openid".to_string()],
        resource: Vec::new(),
        authorization_details: None,
        expires_at: now + 300,
        used: false,
        redemption: None,
        created_at: now,
        session_id: None,
        dpop_jkt: None,
    })
    .await
    .unwrap();
    let req = TokenRequest {
        grant_type: "authorization_code".to_string(),
        code: Some(code.to_string()),
        redirect_uri: Some("https://app.example.com/callback".to_string()),
        code_verifier: Some(verifier),
        ..Default::default()
    };
    let issued = authorization_code_grant(&state, &req, &client, None)
        .await
        .unwrap();
    let stored = get_family(
        &repo,
        state
            .signer
            .decode_signature_only(issued.refresh_token.as_ref().unwrap())
            .unwrap()
            .claims
            .extra["family_id"]
            .as_str()
            .unwrap(),
    )
    .await;
    let deadline = stored.refresh_expires_at;
    assert_eq!(deadline, stored.issued_at + 3600);
    assert_eq!(assert_access_lifetime(&state, &issued).await, deadline);
}

#[tokio::test]
async fn initial_issuance_reports_refresh_expiration_values() {
    // draft-ietf-oauth-refresh-token-expiration-03: initial issuance
    // carries both values equal to the configured refresh TTL, since
    // the family deadline is now + TTL at issuance.
    let (state, repo) = setup_state().await;
    let ttl = state.config.realms[0]
        .protocols
        .oauth
        .tokens
        .refresh_token_ttl_seconds;
    let now = util::now_seconds();
    let (challenge, verifier) = pkce_pair();
    let client = refresh_test_client("exp-id", "exp-client", ClientType::Public, "none");
    repo.create_client(&client).await.unwrap();
    let user = refresh_test_user("exp-user");
    repo.create_user(&user).await.unwrap();
    let code = "exp-code-1";
    repo.create_authorization_code(&AuthorizationCode {
        client_registration_id: Some(client.id.clone()),
        id_token_verified_claims: None,
        userinfo_verified_claims: None,
        code_hash: util::sha256_base64url(code),
        client_id: "exp-client".to_string(),
        user_id: user.id.clone(),
        realm_id: "test".to_string(),
        redirect_uri: "https://app.example.com/callback".to_string(),
        state: None,
        nonce: None,
        auth_time: None,
        acr: None,
        amr: Vec::new(),
        code_challenge: Some(challenge),
        code_challenge_method: Some("S256".to_string()),
        scopes: vec!["openid".to_string()],
        resource: Vec::new(),
        authorization_details: None,
        expires_at: now + 300,
        used: false,
        redemption: None,
        created_at: now,
        session_id: None,
        dpop_jkt: None,
    })
    .await
    .unwrap();
    let req = TokenRequest {
        grant_type: "authorization_code".to_string(),
        code: Some(code.to_string()),
        redirect_uri: Some("https://app.example.com/callback".to_string()),
        code_verifier: Some(verifier),
        ..Default::default()
    };
    // Durations are sampled at response generation, so a seconds
    // boundary crossed during issuance legitimately reports TTL minus
    // the elapsed measured time. Bound against the measured window
    // instead of exact equality to keep the test clock-boundary safe.
    let before = util::now_seconds();
    let issued = authorization_code_grant(&state, &req, &client, None)
        .await
        .unwrap();
    let after = util::now_seconds();
    let elapsed = after.saturating_sub(before);
    assert!(issued.refresh_token.is_some());
    for value in [
        issued.refresh_token_timeout,
        issued.authorization_expires_in,
    ] {
        let value = value.unwrap();
        assert!(value <= ttl, "duration {value} exceeds TTL {ttl}");
        assert!(
            value >= ttl.saturating_sub(elapsed),
            "duration {value} below TTL {ttl} minus measured elapsed {elapsed}"
        );
    }
    // The signed refresh token exp matches the reported idle window
    // and the stored family deadline.
    let family_id = state
        .signer
        .decode_signature_only(issued.refresh_token.as_ref().unwrap())
        .unwrap()
        .claims
        .extra["family_id"]
        .as_str()
        .unwrap()
        .to_string();
    let stored = get_family(&repo, &family_id).await;
    let deadline = stored.refresh_expires_at;
    assert_eq!(deadline, stored.issued_at + ttl);
    assert_eq!(
        decode_exp(&state, issued.refresh_token.as_ref().unwrap()),
        deadline as usize
    );
    assert_access_lifetime(&state, &issued).await;
}
