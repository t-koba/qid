use super::super::*;

#[tokio::test]
async fn bff_server_side_contracts_for_confidential_code_flow() {
    const REDIRECT_URI: &str = "https://app.example.com/bff-callback";
    const CLIENT_SECRET: &str = "bff-backend-secret";
    let (app, state) = setup().await;
    state
        .repo
        .create_client(&Client {
            id: "bff-client-id".to_string(),
            client_id: "bff-client".to_string(),
            client_type: ClientType::Confidential,
            token_endpoint_auth_method: "client_secret_post".to_string(),
            client_secret_hash: Some(util::client_secret_hash(CLIENT_SECRET)),
            redirect_uris: vec![REDIRECT_URI.to_string()],
            grant_types: vec![
                "authorization_code".to_string(),
                "refresh_token".to_string(),
            ],
            post_logout_redirect_uris: vec![REDIRECT_URI.to_string()],
            ..test_client()
        })
        .await
        .unwrap();

    let challenge = util::sha256_base64url(PKCE_VERIFIER);
    let authorize = |response_type: &str, redirect_uri: &str| {
        format!(
            "{}?client_id=bff-client&response_type={}&redirect_uri={}&scope=openid&state=bff-state&nonce=bff-nonce&code_challenge={}&code_challenge_method=S256",
            state.paths.authorize,
            response_type,
            urlencoding::encode(redirect_uri),
            challenge,
        )
    };

    // An unregistered redirect is refused before any login surface, with no
    // code and no token material.
    let unregistered = get_uri(
        app.clone(),
        authorize("code", "https://evil.example.com/callback"),
        None,
    )
    .await;
    assert_eq!(unregistered.status(), StatusCode::UNAUTHORIZED);
    assert!(unregistered.headers().get("location").is_none());
    let body = json_body(unregistered).await;
    assert!(body.get("code").is_none(), "{body}");
    for key in ["access_token", "id_token", "refresh_token"] {
        assert!(body.get(key).is_none(), "{body}");
    }

    // The browser authorize leg answers with a login challenge, not tokens.
    let challenge_response = get_uri(app.clone(), authorize("code", REDIRECT_URI), None).await;
    assert_login_challenge(challenge_response).await;

    // The login POST redirects to the exact registered URI carrying only
    // code (+iss/+state): no token material ever appears browser-side.
    let login = post_form(app.clone(), authorize("code", REDIRECT_URI), LOGIN_FORM).await;
    assert_eq!(login.status(), StatusCode::TEMPORARY_REDIRECT);
    let location = redirect_location(&login);
    assert!(
        location.starts_with(&format!("{REDIRECT_URI}?")),
        "{location}"
    );
    let url = reqwest::Url::parse(&location).unwrap();
    let query: Vec<_> = url.query_pairs().into_owned().collect();
    assert!(query.iter().any(|(key, _)| key == "code"), "{location}");
    for (key, _) in &query {
        assert!(
            !["access_token", "id_token", "refresh_token"].contains(&key.as_str()),
            "{location}"
        );
    }
    assert_eq!(
        extract_query_param(&location, "state").as_deref(),
        Some("bff-state"),
        "{location}"
    );
    let code = extract_query_param(&location, "code").expect("redirect should include code");

    // Client-shape rejections in the same realm: implicit is not served and
    // the password grant does not exist.
    let implicit = get_uri(app.clone(), authorize("token", REDIRECT_URI), None).await;
    assert_eq!(implicit.status(), StatusCode::BAD_REQUEST);
    assert!(implicit.headers().get("location").is_none());
    assert!(
        json_body(implicit).await["error"]
            .as_str()
            .is_some_and(|error| error.contains("unsupported response_type"))
    );
    let password = post_form(
        app.clone(),
        &state.paths.token,
        &format!(
            "grant_type=password&client_id=bff-client&client_secret={CLIENT_SECRET}&username=par%40example.com&password=correct-password"
        ),
    )
    .await;
    assert_eq!(password.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_body(password).await["error"], "unsupported_grant_type");

    let exchange = |secret: Option<&str>, code: &str| {
        let mut body = format!(
            "grant_type=authorization_code&client_id=bff-client&code={}&redirect_uri={}&code_verifier={PKCE_VERIFIER}",
            urlencoding::encode(code),
            urlencoding::encode(REDIRECT_URI),
        );
        if let Some(secret) = secret {
            body.push_str(&format!("&client_secret={}", urlencoding::encode(secret)));
        }
        post_token_form(app.clone(), state.paths.token.clone(), body)
    };

    // The server-side exchange requires backend authentication; rejected
    // attempts leave the code unspent.
    for secret in [None, Some("wrong-secret")] {
        let denied = exchange(secret, &code).await;
        assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(json_body(denied).await["error"], "invalid_client");
    }

    // The confidential backend redeems the code server-side: tokens appear
    // only here, never in a browser-facing response.
    let redeemed = exchange(Some(CLIENT_SECRET), &code).await;
    assert_eq!(redeemed.status(), StatusCode::OK);
    let tokens = json_body(redeemed).await;
    for key in ["access_token", "id_token", "refresh_token"] {
        assert!(tokens[key].is_string(), "{tokens}");
    }
    let first_refresh = tokens["refresh_token"].as_str().unwrap().to_string();

    // Server-side refresh rotates; replaying the spent token then fails and
    // revokes the family, so the rotated token fails too.
    let refresh = |refresh_token: &str| {
        post_token_form(
            app.clone(),
            state.paths.token.clone(),
            format!(
                "grant_type=refresh_token&client_id=bff-client&client_secret={CLIENT_SECRET}&refresh_token={}",
                urlencoding::encode(refresh_token)
            ),
        )
    };
    let rotated = refresh(&first_refresh).await;
    assert_eq!(rotated.status(), StatusCode::OK);
    let rotated_tokens = json_body(rotated).await;
    let second_refresh = rotated_tokens["refresh_token"]
        .as_str()
        .unwrap()
        .to_string();
    assert_ne!(second_refresh, first_refresh);
    assert!(rotated_tokens["access_token"].is_string());

    let reuse = refresh(&first_refresh).await;
    assert_eq!(reuse.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_body(reuse).await["error"], "invalid_grant");

    let family_id = state
        .signer
        .decode_signature_only(&second_refresh)
        .unwrap()
        .claims
        .extra["family_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(
        state
            .repo
            .get_token_family(&family_id)
            .await
            .unwrap()
            .unwrap()
            .revoked
    );
    let after_revocation = refresh(&second_refresh).await;
    assert_eq!(after_revocation.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_body(after_revocation).await["error"], "invalid_grant");

    // The code remains single-use after the refresh-family contract checks.
    // Replaying it here cannot invalidate a family before refresh rotation.
    let replay = exchange(Some(CLIENT_SECRET), &code).await;
    assert_eq!(replay.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_body(replay).await["error"], "invalid_grant");
}
