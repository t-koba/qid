use super::common::*;

#[tokio::test]
async fn jwt_bearer_does_not_inherit_client_asserted_auth_context() {
    // A client-signed assertion proves the client's identity; it is not a user
    // authentication event, so none of its auth_time/acr/amr context is inherited.
    let (app, token_path, state) = setup_with_oauth(|oauth| {
        oauth.resource_servers = vec![
            unrestricted_server("api://workload", &[]),
            unrestricted_server("api://payments", &["https://api.example.com/payments"]),
        ]
    })
    .await;
    let now = util::now_seconds();
    let token_url = format!("https://id.example.com{token_path}");
    let (private_pem, jwk) = dpop_private_pem_and_jwk();
    let assertion = |iss: &str, jti: &str, iat: Option<u64>, auth_time: Option<u64>| {
        let mut payload = serde_json::json!({
            "iss": iss,
            "sub": "workload-123",
            "aud": token_url,
            "exp": now + 300,
            "jti": jti,
        });
        if let Some(iat) = iat {
            payload["iat"] = serde_json::json!(iat);
        }
        if let Some(auth_time) = auth_time {
            payload["auth_time"] = serde_json::json!(auth_time);
        }
        sign_es256_jwt_with_jwk_header(private_pem.as_bytes(), &jwk, "JWT", &payload).unwrap()
    };
    let token_for = |assertion: String| {
        post_token_json(
            app.clone(),
            &token_path,
            format!(
                "grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&client_id=jwt-bearer-client&client_secret=secret&assertion={}&audience=api://workload&scope=workload",
                urlencoding::encode(&assertion)
            ),
        )
    };
    // Even an explicit auth_time from the client assertion is not inherited.
    let json = token_for(assertion(
        "jwt-bearer-client",
        "auth-time-old",
        Some(now),
        Some(now - 3600),
    ))
    .await;
    let claims = decode_claims(&state, json["access_token"].as_str().unwrap());
    assert!(
        !claims.extra.contains_key("auth_time"),
        "client-asserted auth_time must not be inherited"
    );
    // Present iat without auth_time, and neither claim, both omit auth_time.
    for (jti, iat) in [
        ("auth-time-no-time", Some(now)),
        ("auth-time-no-claims", None),
    ] {
        let json = token_for(assertion("jwt-bearer-client", jti, iat, None)).await;
        let claims = decode_claims(&state, json["access_token"].as_str().unwrap());
        assert!(
            !claims.extra.contains_key("auth_time"),
            "{jti} must omit auth_time"
        );
    }
    // The shared JWT-as-subject exchange path is also client-controlled.
    let exchange_assertion = assertion(
        "exchange-client",
        "auth-time-exchange",
        Some(now),
        Some(now - 3600),
    );
    let json = post_token_json(
        app.clone(),
        &token_path,
        format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&client_id=exchange-client&client_secret=secret&subject_token_type=urn:ietf:params:oauth:token-type:jwt&subject_token={}&audience=api://payments&resource=https%3A%2F%2Fapi.example.com%2Fpayments&scope=payments",
            urlencoding::encode(&exchange_assertion)
        ),
    )
    .await;
    let claims = decode_claims(&state, json["access_token"].as_str().unwrap());
    assert!(
        !claims.extra.contains_key("auth_time"),
        "client-asserted auth_time must not be inherited by token exchange"
    );
}

#[tokio::test]
async fn jwt_bearer_client_assertion_cannot_supply_phishing_resistant_context() {
    let (app, token_path, state) = setup_with_oauth(|oauth| {
        oauth.resource_servers = vec![unrestricted_server("api://workload", &[])]
    })
    .await;
    let now = util::now_seconds();
    let token_url = format!("https://id.example.com{token_path}");
    let (private_pem, jwk) = dpop_private_pem_and_jwk();
    let payload = serde_json::json!({
        "iss": "jwt-bearer-client",
        "sub": "workload-123",
        "aud": token_url,
        "exp": now + 300,
        "iat": now,
        "jti": "jwt-bearer-phr-context",
        "auth_time": now - 3600,
        "acr": "phr",
        "amr": ["webauthn"],
    });
    let assertion =
        sign_es256_jwt_with_jwk_header(private_pem.as_bytes(), &jwk, "JWT", &payload).unwrap();
    let body = format!(
        "grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&client_id=jwt-bearer-client&client_secret=secret&assertion={}&audience=api://workload&scope=workload",
        urlencoding::encode(&assertion)
    );
    let json = post_token_json(app.clone(), &token_path, body).await;
    let access_token = json["access_token"].as_str().unwrap();
    let claims = decode_claims(&state, access_token);
    assert!(!claims.extra.contains_key("auth_time"));
    assert!(!claims.extra.contains_key("acr"));
    assert!(!claims.extra.contains_key("amr"));
    let jti = claims.jti.as_deref().expect("access token jti");
    let record = state.repo.get_access_token(jti).await.unwrap().unwrap();
    assert!(record.acr.is_none());
    assert!(record.amr.is_empty());
    // The challenge inspects the stored record; a client-asserted `phr` cannot
    // satisfy the default phishing-resistant requirement.
    let (status, body) = post_json(
        app,
        "/oauth2/challenge",
        serde_json::json!({ "access_token": access_token }),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "insufficient_auth_strength");
}

#[tokio::test]
async fn jwt_bearer_grant_validates_assertion_and_uses_subject() {
    let (app, token_path, state) = setup_with_oauth(|oauth| {
        oauth.resource_servers = vec![unrestricted_server("api://workload", &[])]
    })
    .await;
    let now = util::now_seconds();
    let token_url = format!("https://id.example.com{token_path}");
    let mut extra = HashMap::new();
    extra.insert("acr".to_string(), serde_json::json!("urn:qid:acr:workload"));
    extra.insert("amr".to_string(), serde_json::json!(["jwt"]));
    extra.insert(
        "cnf".to_string(),
        serde_json::json!({ "jkt": "workload-key-thumbprint" }),
    );
    let (private_pem, jwk) = dpop_private_pem_and_jwk();
    let payload = serde_json::json!({
        "iss": "jwt-bearer-client",
        "sub": "workload-123",
        "aud": token_url,
        "exp": now + 300,
        "nbf": now - 1,
        "iat": now,
        "jti": "jwt-bearer-valid",
        "acr": extra["acr"],
        "amr": extra["amr"],
        "cnf": extra["cnf"],
    });
    let assertion =
        sign_es256_jwt_with_jwk_header(private_pem.as_bytes(), &jwk, "JWT", &payload).unwrap();

    let body = format!(
        "grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&client_id=jwt-bearer-client&client_secret=secret&assertion={}&audience=api://workload&scope=workload",
        urlencoding::encode(&assertion)
    );
    let response = post_form(app, &token_path, body).await;
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(
        status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&bytes)
    );
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let access_token = json["access_token"].as_str().unwrap();
    let claims = decode_claims(&state, access_token);
    assert!(claims.sub.as_deref().unwrap().starts_with("jwt:v1:"));
    assert_eq!(claims.aud_primary(), Some("api://workload"));
    assert_eq!(claims.extra["client_id"], "jwt-bearer-client");
    assert_eq!(claims.extra["scope"], "workload");
    assert!(!claims.extra.contains_key("acr"));
    assert!(!claims.extra.contains_key("amr"));
    assert_eq!(
        claims.extra["cnf"],
        serde_json::json!({ "jkt": "workload-key-thumbprint" })
    );
}

#[tokio::test]
async fn jwt_bearer_grant_rejects_assertion_with_duplicate_header_member() {
    let (app, token_path, _) = setup_with_oauth(|oauth| {
        oauth.resource_servers = vec![unrestricted_server("api://workload", &[])]
    })
    .await;
    let now = util::now_seconds();
    let (private_pem, jwk) = dpop_private_pem_and_jwk();
    let payload = serde_json::json!({
        "iss": "jwt-bearer-client",
        "sub": "workload-123",
        "aud": format!("https://id.example.com{token_path}"),
        "exp": now + 300,
        "jti": "jwt-bearer-duplicate-header",
    });
    let signed =
        sign_es256_jwt_with_jwk_header(private_pem.as_bytes(), &jwk, "JWT", &payload).unwrap();
    let (header, rest) = signed.split_once('.').unwrap();
    let header_json = String::from_utf8(
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(header)
            .unwrap(),
    )
    .unwrap();
    // The last `alg` would still verify: without the strict pre-check, the
    // competing first value would be silently discarded.
    let duplicate =
        header_json.replacen("\"alg\":\"ES256\"", "\"alg\":\"none\",\"alg\":\"ES256\"", 1);
    assert_ne!(duplicate, header_json, "signed header must carry an alg");
    let duplicate_header =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(duplicate.as_bytes());
    let assertion = format!("{duplicate_header}.{rest}");
    let body = format!(
        "grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&client_id=jwt-bearer-client&client_secret=secret&assertion={}&audience=api://workload&scope=workload",
        urlencoding::encode(&assertion)
    );
    let response = post_form(app, &token_path, body).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_body(response).await["error"], "invalid_grant");
}

#[tokio::test]
async fn jwt_bearer_grant_rejects_empty_cnf_for_sender_constrained_audience() {
    let (app, token_path, _) = setup_with_oauth(|oauth| {
        let mut target = test_server("api://workload", &["workload"], "unused");
        target.require_sender_constraint = true;
        oauth.resource_servers = vec![target];
    })
    .await;

    let assertion_for = |cnf: serde_json::Value, jti: &str| {
        let now = util::now_seconds();
        let token_url = format!("https://id.example.com{token_path}");
        let (private_pem, jwk) = dpop_private_pem_and_jwk();
        let payload = serde_json::json!({
            "iss": "jwt-bearer-client",
            "sub": "workload-123",
            "aud": token_url,
            "exp": now + 300,
            "nbf": now - 1,
            "iat": now,
            "jti": jti,
            "cnf": cnf,
        });
        sign_es256_jwt_with_jwk_header(private_pem.as_bytes(), &jwk, "JWT", &payload).unwrap()
    };
    let form = |assertion: String| {
        format!(
            "grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&client_id=jwt-bearer-client&client_secret=secret&assertion={}&audience=api://workload&scope=workload",
            urlencoding::encode(&assertion)
        )
    };

    let empty_cnf = assertion_for(serde_json::json!({}), "jwt-bearer-empty-cnf");
    let response = post_form(app.clone(), &token_path, form(empty_cnf)).await;
    let status = response.status();
    let body = json_body(response).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert!(body["error"].as_str().is_some());
    assert!(body.get("access_token").is_none());

    let usable_cnf = assertion_for(
        serde_json::json!({ "jkt": "workload-key-thumbprint" }),
        "jwt-bearer-constrained-cnf",
    );
    let response = post_form(app, &token_path, form(usable_cnf)).await;
    let status = response.status();
    assert_eq!(status, StatusCode::OK);
    let body = json_body(response).await;
    assert!(body["access_token"].as_str().is_some());
}

#[tokio::test]
async fn jwt_bearer_grant_rejects_wrong_audience() {
    let (app, token_path, state) = setup().await;
    let now = util::now_seconds();
    let assertion = state
        .signer
        .sign(&JwtClaims {
            iss: Some("https://issuer.example.com".to_string()),
            sub: Some("workload-123".to_string()),
            aud: Some(Audience::single(
                "https://id.example.com/not-token".to_string(),
            )),
            exp: Some((now + 300) as usize),
            nbf: Some(now as usize),
            iat: Some(now as usize),
            jti: Some("jwt-bearer-wrong-aud".to_string()),
            extra: HashMap::new(),
        })
        .unwrap();

    let body = format!(
        "grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&client_id=jwt-bearer-client&client_secret=secret&assertion={}",
        urlencoding::encode(&assertion)
    );
    let response = post_form(app, &token_path, body).await;
    let status = response.status();
    let body = json_body(response).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "invalid_grant");
}
