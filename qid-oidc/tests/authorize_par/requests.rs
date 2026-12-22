use super::*;

pub(super) async fn get_uri(
    app: Router,
    uri: impl Into<String>,
    cookie: Option<&str>,
) -> axum::response::Response {
    let mut builder = Request::builder().method(Method::GET).uri(uri.into());
    if let Some(cookie) = cookie {
        builder = builder.header("Cookie", cookie);
    }
    app.oneshot(builder.body(Body::empty()).unwrap())
        .await
        .unwrap()
}

pub(super) async fn get_json(
    app: Router,
    uri: impl Into<String>,
    cookie: Option<&str>,
) -> serde_json::Value {
    let response = get_uri(app, uri, cookie).await;
    assert_eq!(response.status(), StatusCode::OK);
    json_body(response).await
}

pub(super) async fn post_form(
    app: Router,
    uri: impl Into<String>,
    body: &str,
) -> axum::response::Response {
    app.oneshot(
        Request::builder()
            .method(Method::POST)
            .uri(uri.into())
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body(Body::from(body.to_string()))
            .unwrap(),
    )
    .await
    .unwrap()
}

pub(super) async fn post_logout(
    app: Router,
    uri: String,
    cookie: &str,
    body: &str,
) -> axum::response::Response {
    app.oneshot(
        Request::builder()
            .method(Method::POST)
            .uri(uri)
            .header("Content-Type", "application/x-www-form-urlencoded")
            .header("Cookie", cookie)
            .body(Body::from(body.to_string()))
            .unwrap(),
    )
    .await
    .unwrap()
}

pub(super) async fn post_token_form(
    app: Router,
    uri: String,
    body: String,
) -> axum::response::Response {
    post_form(app, uri, &body).await
}

pub(super) async fn signed_request_object(
    state: &Arc<SharedState<SqlRepository>>,
    jti: &str,
    key: &str,
    extra: HashMap<String, serde_json::Value>,
) -> String {
    let generated = generate_es256(key).unwrap();
    let mut client = state
        .repo
        .get_client_by_client_id(&"test".into(), "par-client")
        .await
        .unwrap()
        .unwrap();
    client.jwks = serde_json::json!({
        "keys": [serde_json::to_value(&generated.public_jwk).unwrap()]
    });
    state.repo.update_client(&client).await.unwrap();
    let mut payload = serde_json::json!({
        "iss": "par-client",
        "sub": "par-client",
        "aud": "https://id.example.com",
        "exp": util::now_seconds() + 60,
        "nbf": util::now_seconds(),
        "iat": util::now_seconds(),
        "jti": jti,
    });
    for (name, value) in extra {
        payload[name] = value;
    }
    sign_es256_jwt_with_jwk_header(
        generated.private_pem.as_bytes(),
        &generated.public_jwk,
        "oauth-authz-req+jwt",
        &payload,
    )
    .unwrap()
}

pub(super) async fn redeem_code(
    app: Router,
    token_path: String,
    code: &str,
    verifier: &str,
) -> serde_json::Value {
    let body = format!(
        "grant_type=authorization_code&client_id=par-client&code={}&redirect_uri={}&code_verifier={verifier}",
        urlencoding::encode(code),
        urlencoding::encode("https://app.example.com/callback")
    );
    let response = post_form(app, token_path, &body).await;
    assert_eq!(response.status(), StatusCode::OK);
    json_body(response).await
}

pub(super) fn par_authorize_url(
    state: &Arc<SharedState<SqlRepository>>,
    request_uri: &str,
) -> String {
    format!(
        "{}?request_uri={}",
        state.paths.authorize,
        urlencoding::encode(request_uri)
    )
}

pub(super) async fn get_par_request(
    app: Router,
    state: &Arc<SharedState<SqlRepository>>,
    request_uri: &str,
    cookie: Option<&str>,
) -> axum::response::Response {
    get_uri(app, par_authorize_url(state, request_uri), cookie).await
}

pub(super) async fn store_par_request(
    state: &Arc<SharedState<SqlRepository>>,
    request_uri: &str,
    params_json: serde_json::Value,
) {
    state
        .repo
        .store_par_request(&ParRequest {
            client_registration_id: Some("par-client-id".into()),
            request_uri: request_uri.to_string(),
            client_id: "par-client".to_string(),
            realm_id: "test".to_string(),
            params_json,
            expires_at: util::now_seconds() + 60,
            used: false,
            created_at: util::now_seconds(),
        })
        .await
        .unwrap();
}

pub(super) async fn create_browser_session(
    state: &Arc<SharedState<SqlRepository>>,
    session_id: &str,
) -> u64 {
    let auth_time = util::now_seconds() - 60;
    state
        .repo
        .create_session(&Session {
            id: session_id.to_string(),
            realm_id: "test".to_string(),
            user_id: "par-user".to_string(),
            auth_time,
            acr: Some("urn:qid:acr:phishing-resistant".to_string()),
            amr: vec!["pwd".to_string(), "hwk".to_string()],
            idle_expires_at: util::now_seconds() + 300,
            absolute_expires_at: util::now_seconds() + 3600,
            revoked: false,
            created_at: auth_time,
            cnf: None,
        })
        .await
        .unwrap();
    auth_time
}

pub(super) async fn register_query_bearing_redirect_uri(
    state: &Arc<SharedState<SqlRepository>>,
    redirect_uri: &str,
) {
    let mut client = state
        .repo
        .get_client_by_client_id(&"test".into(), "par-client")
        .await
        .unwrap()
        .unwrap();
    client.redirect_uris = vec![redirect_uri.to_string()];
    state.repo.update_client(&client).await.unwrap();
}

pub(super) fn strict_authorize_query(state: &Arc<SharedState<SqlRepository>>) -> String {
    format!(
        "{}?client_id=strict-client&response_type=code&redirect_uri={}&scope=openid&state=s&nonce=n&code_challenge={}&code_challenge_method=S256",
        state.paths.authorize,
        urlencoding::encode("https://strict.example.com/callback"),
        util::sha256_base64url(PKCE_VERIFIER),
    )
}

pub(super) fn authorize_query(
    state: &Arc<SharedState<SqlRepository>>,
    extra: impl Into<String>,
) -> String {
    format!(
        "{}?client_id=par-client&response_type=code&redirect_uri={}&scope=openid&state=s&nonce=n&code_challenge={}&code_challenge_method=S256{}",
        state.paths.authorize,
        urlencoding::encode("https://app.example.com/callback"),
        util::sha256_base64url(PKCE_VERIFIER),
        extra.into(),
    )
}

pub(super) fn essential_acr_query(
    state: &Arc<SharedState<SqlRepository>>,
    fragment: &str,
) -> String {
    let raw = format!("{{\"id_token\":{{\"acr\":{{\"essential\":true,{fragment}}}}}}}");
    authorize_query(state, format!("&claims={}", urlencoding::encode(&raw)))
}

pub(super) fn named_authorize_query(
    state: &Arc<SharedState<SqlRepository>>,
    client_id: &str,
    callback: &str,
) -> String {
    format!(
        "{}?client_id={}&response_type=code&redirect_uri={}&scope=openid&state=s&nonce=n&code_challenge={}&code_challenge_method=S256",
        state.paths.authorize,
        client_id,
        urlencoding::encode(callback),
        util::sha256_base64url(PKCE_VERIFIER),
    )
}

pub(super) async fn setup_with_a_par_realm() -> (Router, Arc<SharedState<SqlRepository>>) {
    let mut config = test_helpers::test_config();
    config.realms[0].issuer = "https://id.example.com/realms/test".to_string();
    let mut strict = config.realms[0].clone();
    strict.id = "strict".to_string();
    strict.issuer = "https://id.example.com/realms/strict".to_string();
    strict.protocols.oauth.par.enabled = true;
    strict.protocols.oauth.require_pushed_authorization_requests = true;
    config.realms.push(strict);
    let (app, state) = setup_with_config(config).await;
    state
        .repo
        .create_realm(
            &"tenant-strict".into(),
            &"strict".into(),
            "https://id.example.com/realms/strict",
            Some("Strict Realm"),
        )
        .await
        .unwrap();
    state
        .repo
        .create_client(&Client {
            id: "strict-client-id".to_string(),
            realm_id: "strict".to_string(),
            client_id: "strict-client".to_string(),
            redirect_uris: vec!["https://strict.example.com/callback".to_string()],
            post_logout_redirect_uris: vec!["https://strict.example.com/callback".to_string()],
            ..test_client()
        })
        .await
        .unwrap();
    (app, state)
}

pub(super) async fn setup_with_a_duplicate_client_id() -> (Router, Arc<SharedState<SqlRepository>>)
{
    let mut config = test_helpers::test_config();
    let mut other = config.realms[0].clone();
    other.id = "other".to_string();
    other.issuer = "https://id.example.com/realms/other".to_string();
    config.realms.push(other);
    let (app, state) = setup_with_config(config).await;
    state
        .repo
        .create_realm(
            &"tenant-other".into(),
            &"other".into(),
            "https://id.example.com/realms/other",
            Some("Other Realm"),
        )
        .await
        .unwrap();
    state
        .repo
        .create_client(&Client {
            id: "other-client-id".to_string(),
            realm_id: "other".to_string(),
            redirect_uris: vec!["https://other.example.com/callback".to_string()],
            post_logout_redirect_uris: Vec::new(),
            ..test_client()
        })
        .await
        .unwrap();
    (app, state)
}

pub(super) async fn setup_with_a_per_client_par_flag() -> (Router, Arc<SharedState<SqlRepository>>)
{
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.par.enabled = true;
    let (app, state) = setup_with_config(config).await;
    for (id, client_id, callback, flagged) in [
        (
            "par-flagged-id",
            "par-flagged-client",
            "https://flagged.example.com/callback",
            true,
        ),
        (
            "par-plain-id",
            "par-plain-client",
            "https://plain.example.com/callback",
            false,
        ),
    ] {
        state
            .repo
            .create_client(&Client {
                id: id.to_string(),
                client_id: client_id.to_string(),
                redirect_uris: vec![callback.to_string()],
                post_logout_redirect_uris: vec![callback.to_string()],
                require_pushed_authorization_requests: flagged,
                ..test_client()
            })
            .await
            .unwrap();
    }
    (app, state)
}
