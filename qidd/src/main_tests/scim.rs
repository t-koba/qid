use super::*;

#[test]
fn scim_search_post_uses_read_scope_while_create_post_uses_write_scope() {
    let read = HashSet::from(["scim.read"]);
    let write = HashSet::from(["scim.write"]);
    let general = HashSet::from(["scim"]);

    for path in [
        "/scim/v2/.search",
        "/scim/v2/Users/.search",
        "/scim/v2/Groups/.search",
        "/scim/v2/Devices/.search",
        "/scim/v2/EventSubscriptions/.search",
    ] {
        assert_eq!(
            scim_scope_denial(&axum::http::Method::POST, path, &read),
            None
        );
        assert_eq!(
            scim_scope_denial(&axum::http::Method::POST, path, &write),
            Some(ScimScopeDenial::Read)
        );
    }
    assert_eq!(
        scim_scope_denial(&axum::http::Method::POST, "/scim/v2/Users", &read),
        Some(ScimScopeDenial::Write)
    );
    assert_eq!(
        scim_scope_denial(&axum::http::Method::POST, "/scim/v2/Users", &write),
        None
    );
    assert_eq!(
        scim_scope_denial(
            &axum::http::Method::POST,
            "/scim/v2/Users/.search",
            &general,
        ),
        None
    );
}

#[tokio::test]
async fn scim_auth_rejections_use_scim_errors_before_accept_or_body_validation() {
    use axum::{
        body::{Body, to_bytes},
        http::{Method, Request, StatusCode, header},
    };
    use qid_oauth::endpoints::encode_opaque_access_token;
    use tower::ServiceExt;

    let config = scim_auth_test_config();
    let realm = &config.realms[0];

    let (_state_dir, repo) = test_repo("scim-auth-error").await;
    let now = qid_core::util::now_seconds();
    for (jti, scope, audience) in [
        ("read-only", "scim.read", "scim-api"),
        ("write-only", "scim.write", "scim-api"),
        ("non-scim", "openid", "scim-api"),
        ("unbound", "scim.read", "another-api"),
        ("unbound-openid", "openid", "another-api"),
    ] {
        let token = scim_test_access_token(jti, &realm.id, &[scope], audience, now, 60);
        repo.create_access_token(&token).await.unwrap();
    }
    let signer = Arc::new(qid_crypto::LocalSigner::from_secret("test", b"test-secret"));
    let state = Arc::new(SharedState::new(config.clone(), repo, signer, json!({})).unwrap());
    let app = merge_optional_protocol_routes(Router::new(), &config, &state).with_state(state);

    let bearer = |jti| format!("Bearer {}", encode_opaque_access_token(jti));
    let read_bearer = bearer("read-only");
    for (method, credential, accept, media_type, status, challenge) in [
        (
            Method::POST,
            None,
            Some("text/html"),
            "application/scim+json",
            StatusCode::UNAUTHORIZED,
            Some(r#"Bearer realm="qid""#),
        ),
        (
            Method::POST,
            Some("Basic dGVzdDp0ZXN0".into()),
            None,
            "application/scim+json",
            StatusCode::UNAUTHORIZED,
            Some(r#"Bearer realm="qid""#),
        ),
        (
            Method::POST,
            Some(bearer("unknown")),
            None,
            "application/scim+json",
            StatusCode::UNAUTHORIZED,
            Some(
                r#"Bearer realm="qid", error="invalid_token", error_description="unauthorized: token not found""#,
            ),
        ),
        (
            Method::POST,
            Some("Bearer malformed".into()),
            Some("application/scim+json"),
            "application/scim+json",
            StatusCode::BAD_REQUEST,
            None,
        ),
        (
            Method::POST,
            Some(read_bearer.clone()),
            Some("application/scim+json;q=0.5, application/json"),
            "application/json",
            StatusCode::FORBIDDEN,
            Some(r#"Bearer realm="qid", error="insufficient_scope", scope="scim.write""#),
        ),
        (
            Method::GET,
            Some(bearer("write-only")),
            None,
            "application/scim+json",
            StatusCode::FORBIDDEN,
            Some(r#"Bearer realm="qid", error="insufficient_scope", scope="scim.read""#),
        ),
        (
            Method::GET,
            Some(bearer("non-scim")),
            Some("text/html"),
            "application/scim+json",
            StatusCode::FORBIDDEN,
            Some(r#"Bearer realm="qid", error="insufficient_scope""#),
        ),
        (
            Method::GET,
            Some(bearer("unbound")),
            None,
            "application/scim+json",
            StatusCode::UNAUTHORIZED,
            Some(
                r#"Bearer realm="qid", error="invalid_token", error_description="unauthorized: SCIM token is not bound to a configured SCIM resource server""#,
            ),
        ),
        (
            Method::POST,
            Some(bearer("unbound")),
            None,
            "application/scim+json",
            StatusCode::UNAUTHORIZED,
            Some(
                r#"Bearer realm="qid", error="invalid_token", error_description="unauthorized: SCIM token is not bound to a configured SCIM resource server""#,
            ),
        ),
        (
            Method::GET,
            Some(bearer("unbound-openid")),
            None,
            "application/scim+json",
            StatusCode::UNAUTHORIZED,
            Some(
                r#"Bearer realm="qid", error="invalid_token", error_description="unauthorized: SCIM token is not bound to a configured SCIM resource server""#,
            ),
        ),
    ] {
        let mut request = Request::builder().method(method).uri("/scim/v2/Users");
        if let Some(credential) = credential {
            request = request.header(header::AUTHORIZATION, credential);
        }
        if let Some(accept) = accept {
            request = request.header(header::ACCEPT, accept);
        }
        let response = app
            .clone()
            .oneshot(request.body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), status);
        assert_eq!(response.headers()[header::CONTENT_TYPE], media_type);
        assert_eq!(response.headers()[header::VARY], "Accept");
        assert_eq!(
            response
                .headers()
                .get(header::WWW_AUTHENTICATE)
                .map(|value| value.to_str().unwrap()),
            challenge
        );
        let body: serde_json::Value =
            serde_json::from_slice(&to_bytes(response.into_body(), 1024).await.unwrap()).unwrap();
        assert_eq!(
            body,
            json!({
                "schemas": ["urn:ietf:params:scim:api:messages:2.0:Error"],
                "status": status.as_str(),
                "detail": "SCIM authorization failed",
            })
        );
    }

    let authorized_read = Request::get("/scim/v2/Users")
        .header(header::AUTHORIZATION, read_bearer)
        .header(header::ACCEPT, "text/html")
        .body(Body::empty())
        .unwrap();
    let response = app.oneshot(authorized_read).await.unwrap();
    assert_eq!(response.status(), StatusCode::NOT_ACCEPTABLE);
}

#[tokio::test]
async fn scim_valid_bearer_requests_are_bound_to_token_realm() {
    use axum::{
        body::{Body, to_bytes},
        http::{Request, StatusCode, header},
    };
    use qid_oauth::endpoints::encode_opaque_access_token;
    use tower::ServiceExt;

    let mut config = scim_auth_test_config();
    let mut partner = config.realms[0].clone();
    partner.id = "partner".to_string();
    partner.issuer = "https://id.example.com/realms/partner".to_string();
    config.realms.push(partner);

    let (_state_dir, repo) = test_repo("scim-auth-realm").await;
    let tenant_id = TenantId::from("default");
    for realm in &config.realms {
        let realm_id = RealmId::from(realm.id.clone());
        repo.create_realm(&tenant_id, &realm_id, &realm.issuer, None)
            .await
            .unwrap();
    }

    let now = qid_core::util::now_seconds();
    for (jti, realm_id) in [("scim-corp", "corp"), ("scim-partner", "partner")] {
        let token = scim_test_access_token(
            jti,
            realm_id,
            &["scim.read", "scim.write"],
            "scim-api",
            now,
            3600,
        );
        repo.create_access_token(&token).await.unwrap();
    }

    let signer = Arc::new(qid_crypto::LocalSigner::from_secret("test", b"test-secret"));
    let state = Arc::new(SharedState::new(config.clone(), repo, signer, json!({})).unwrap());
    let app = merge_optional_protocol_routes(Router::new(), &config, &state).with_state(state);
    let bearer = |jti| format!("Bearer {}", encode_opaque_access_token(jti));
    let create = Request::post("/scim/v2/Users")
        .header(header::AUTHORIZATION, bearer("scim-corp"))
        .header(header::CONTENT_TYPE, "application/scim+json")
        .header(header::ACCEPT, "application/scim+json")
        .body(Body::from(
            json!({"userName": "realm-bound@example.test"}).to_string(),
        ))
        .unwrap();
    let response = app.clone().oneshot(create).await.unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);
    let created: serde_json::Value =
        serde_json::from_slice(&to_bytes(response.into_body(), 8192).await.unwrap()).unwrap();
    assert_eq!(created["userName"], "realm-bound@example.test");
    let user_id = created["id"].as_str().expect("created user id");

    for (jti, expected_status) in [
        ("scim-corp", StatusCode::OK),
        ("scim-partner", StatusCode::NOT_FOUND),
    ] {
        let request = Request::get(format!("/scim/v2/Users/{user_id}"))
            .header(header::AUTHORIZATION, bearer(jti))
            .header(header::ACCEPT, "application/scim+json")
            .body(Body::empty())
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), expected_status, "token realm: {jti}");
        if expected_status == StatusCode::OK {
            let body: serde_json::Value =
                serde_json::from_slice(&to_bytes(response.into_body(), 8192).await.unwrap())
                    .unwrap();
            assert_eq!(body["id"], user_id);
            assert_eq!(body["userName"], "realm-bound@example.test");
        }
    }
}

#[tokio::test]
async fn scim_root_search_uses_bearer_read_scope_and_token_realm() {
    use axum::{
        body::{Body, to_bytes},
        http::{Request, StatusCode, header},
    };
    use qid_oauth::endpoints::encode_opaque_access_token;
    use tower::ServiceExt;

    let mut config = scim_auth_test_config();
    let mut partner = config.realms[0].clone();
    partner.id = "partner".to_string();
    partner.issuer = "https://id.example.com/realms/partner".to_string();
    config.realms.push(partner);

    let (_state_dir, repo) = test_repo("scim-root-search-auth").await;
    let tenant_id = TenantId::from("default");
    for realm in &config.realms {
        let realm_id = RealmId::from(realm.id.clone());
        repo.create_realm(&tenant_id, &realm_id, &realm.issuer, None)
            .await
            .unwrap();
    }

    let now = qid_core::util::now_seconds();
    for (jti, realm_id, scope) in [
        ("corp-write", "corp", "scim.write"),
        ("corp-read", "corp", "scim.read"),
        ("partner-write", "partner", "scim.write"),
        ("partner-read", "partner", "scim.read"),
    ] {
        let token = scim_test_access_token(jti, realm_id, &[scope], "scim-api", now, 3600);
        repo.create_access_token(&token).await.unwrap();
    }

    let signer = Arc::new(qid_crypto::LocalSigner::from_secret("test", b"test-secret"));
    let state = Arc::new(SharedState::new(config.clone(), repo, signer, json!({})).unwrap());
    let app = merge_optional_protocol_routes(Router::new(), &config, &state).with_state(state);
    let bearer = |jti| format!("Bearer {}", encode_opaque_access_token(jti));

    for (jti, path, body) in [
        (
            "corp-write",
            "/scim/v2/Users",
            json!({"userName": "corp-root-search@example.test"}),
        ),
        (
            "corp-write",
            "/scim/v2/Groups",
            json!({"displayName": "corp-search-group"}),
        ),
        (
            "partner-write",
            "/scim/v2/Users",
            json!({"userName": "partner-root-search@example.test"}),
        ),
    ] {
        let request = Request::post(path)
            .header(header::AUTHORIZATION, bearer(jti))
            .header(header::CONTENT_TYPE, "application/scim+json")
            .header(header::ACCEPT, "application/scim+json")
            .body(Body::from(body.to_string()))
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::CREATED, "create via {jti}");
    }

    let search_body = json!({
        "schemas": ["urn:ietf:params:scim:api:messages:2.0:SearchRequest"],
        "count": 100
    })
    .to_string();
    for (jti, requested_realm, expected_total, expected_user, expected_group) in [
        (
            "corp-read",
            "partner",
            2,
            "corp-root-search@example.test",
            Some("corp-search-group"),
        ),
        (
            "partner-read",
            "corp",
            1,
            "partner-root-search@example.test",
            None,
        ),
    ] {
        let request = Request::post(format!("/scim/v2/.search?realm={requested_realm}"))
            .header(header::AUTHORIZATION, bearer(jti))
            .header(header::CONTENT_TYPE, "application/scim+json")
            .header(header::ACCEPT, "application/scim+json")
            .body(Body::from(search_body.clone()))
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK, "search via {jti}");
        let body: serde_json::Value =
            serde_json::from_slice(&to_bytes(response.into_body(), 8192).await.unwrap()).unwrap();
        assert_eq!(body["totalResults"], expected_total);
        let resources = body["Resources"].as_array().expect("SCIM resources");
        let users = resources
            .iter()
            .filter_map(|resource| resource["userName"].as_str())
            .collect::<HashSet<_>>();
        let groups = resources
            .iter()
            .filter_map(|resource| resource["displayName"].as_str())
            .collect::<HashSet<_>>();
        assert_eq!(users, HashSet::from([expected_user]));
        assert_eq!(groups, expected_group.into_iter().collect());
    }

    for credential in [None, Some(bearer("unknown"))] {
        let mut request = Request::post("/scim/v2/.search");
        if let Some(credential) = credential {
            request = request.header(header::AUTHORIZATION, credential);
        }
        let request = request
            .header(header::CONTENT_TYPE, "application/scim+json")
            .header(header::ACCEPT, "application/scim+json")
            .body(Body::from(search_body.clone()))
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    let filtered_body = json!({
        "schemas": ["urn:ietf:params:scim:api:messages:2.0:SearchRequest"],
        "filter": "meta.resourceType eq \"Group\"",
    })
    .to_string();
    let request = Request::post("/scim/v2/.search?realm=partner")
        .header(header::AUTHORIZATION, bearer("corp-read"))
        .header(header::CONTENT_TYPE, "application/scim+json")
        .header(header::ACCEPT, "application/scim+json")
        .body(Body::from(filtered_body))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value =
        serde_json::from_slice(&to_bytes(response.into_body(), 8192).await.unwrap()).unwrap();
    assert_eq!(body["totalResults"], 1);
    let resources = body["Resources"].as_array().expect("SCIM resources");
    assert_eq!(resources.len(), 1);
    assert_eq!(resources[0]["displayName"], "corp-search-group");

    let denied_search = Request::post("/scim/v2/.search")
        .header(header::AUTHORIZATION, bearer("corp-write"))
        .header(header::CONTENT_TYPE, "application/scim+json")
        .header(header::ACCEPT, "application/scim+json")
        .body(Body::from(search_body))
        .unwrap();
    let response = app.oneshot(denied_search).await.unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        response.headers()[header::WWW_AUTHENTICATE],
        r#"Bearer realm="qid", error="insufficient_scope", scope="scim.read""#
    );
}

fn scim_auth_test_config() -> QidConfig {
    let mut config = minimal_config();
    let realm = &mut config.realms[0];
    realm.protocols.scim.enabled = true;
    realm.protocols.scim.cursor_secret = Some("0123456789abcdef0123456789abcdef".into());
    realm.protocols.oauth.resource_servers = vec![
        serde_json::from_value(json!({
            "audience": "scim-api",
            "scopes": ["scim.read", "scim.write"],
        }))
        .unwrap(),
    ];
    config
}

fn scim_test_access_token(
    jti: &str,
    realm_id: &str,
    scopes: &[&str],
    audience: &str,
    now: u64,
    lifetime_seconds: u64,
) -> AccessToken {
    AccessToken {
        jti: jti.into(),
        family_id: None,
        user_id: "test-user".into(),
        client_id: "test-client".into(),
        client_registration_id: None,
        realm_id: realm_id.into(),
        pairwise_subject: None,
        scopes: scopes.iter().map(|scope| (*scope).into()).collect(),
        audience: vec![audience.into()],
        resource: Vec::new(),
        authorization_details: None,
        cnf: None,
        auth_time: None,
        acr: None,
        amr: Vec::new(),
        nonce: None,
        sender_constraint: None,
        token_format: TokenFormat::Opaque,
        expires_at: now + lifetime_seconds,
        revoked: false,
        issued_at: now,
    }
}
