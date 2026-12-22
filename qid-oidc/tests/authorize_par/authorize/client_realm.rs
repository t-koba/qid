use super::super::*;

#[tokio::test]
async fn authorize_refuses_a_client_of_a_realm_the_deployment_does_not_configure() {
    let (app, state) = setup().await;
    state
        .repo
        .create_realm(
            &"tenant-1".into(),
            &"other".into(),
            "https://id.example.com/other",
            Some("Other Realm"),
        )
        .await
        .unwrap();
    state
        .repo
        .create_client(&Client {
            id: "hidden-client-id".to_string(),
            realm_id: "other".to_string(),
            client_id: "hidden-client".to_string(),
            ..test_client()
        })
        .await
        .unwrap();

    // A configured default realm must never supply a challenge for this client,
    // including when prompt=login bypasses browser-session reuse.
    for prompt in ["", "&prompt=login"] {
        let response = get_uri(
            app.clone(),
            format!(
                "{}?client_id=hidden-client&response_type=code&redirect_uri={}&scope=openid&code_challenge={}&code_challenge_method=S256{prompt}",
                state.paths.authorize,
                urlencoding::encode("https://app.example.com/callback"),
                util::sha256_base64url(PKCE_VERIFIER)
            ),
            None,
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert!(response.headers().get("location").is_none());
        let body = json_body(response).await;
        assert!(body.get("authentication_methods").is_none());
        assert!(body.get("challenge").is_none());
    }
}

#[tokio::test]
async fn authorize_refuses_a_client_id_that_names_two_configured_realms() {
    let mut config = test_helpers::test_config();
    let mut realm_b = config.realms[0].clone();
    realm_b.id = "realm-b".to_string();
    realm_b.issuer = "https://id.example.com/realms/realm-b".to_string();
    config.realms.push(realm_b);
    let (app, state) = setup_with_config(config).await;
    state
        .repo
        .create_realm(
            &"tenant-1".into(),
            &"realm-b".into(),
            "https://id.example.com/realms/realm-b",
            Some("Realm B"),
        )
        .await
        .unwrap();
    state
        .repo
        .create_client(&Client {
            id: "par-client-id-b".to_string(),
            realm_id: "realm-b".to_string(),
            ..test_client()
        })
        .await
        .unwrap();

    let response = get_uri(
        app,
        format!(
            "{}?client_id=par-client&response_type=code&redirect_uri={}&scope=openid&code_challenge={}&code_challenge_method=S256",
            state.paths.authorize,
            urlencoding::encode("https://app.example.com/callback"),
            util::sha256_base64url(PKCE_VERIFIER)
        ),
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}
