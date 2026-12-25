use super::super::*;

#[test]
fn csrf_exempt_paths_cover_oauth_backchannel_but_not_approvals_or_sessions() {
    use qid_core::config::ServerPaths;

    let paths = ServerPaths::default();
    assert!(is_csrf_exempt_path(&paths.token, &paths));
    assert!(is_csrf_exempt_path(&paths.introspect, &paths));
    assert!(is_csrf_exempt_path(&paths.revoke, &paths));
    assert!(is_csrf_exempt_path(&paths.par, &paths));
    assert!(is_csrf_exempt_path(&paths.device_authorization, &paths));
    assert!(is_csrf_exempt_path(
        &paths.backchannel_authentication,
        &paths
    ));
    assert!(is_csrf_exempt_path(
        &paths.dynamic_client_registration,
        &paths
    ));
    assert!(is_csrf_exempt_path("/oauth2/challenge", &paths));
    assert!(is_csrf_exempt_path("/oauth2/register/my-client", &paths));
    // Nested paths under the management prefix stay protected; only a
    // single concrete `:client_id` segment is exempt.
    assert!(!is_csrf_exempt_path("/oauth2/register/foo/bar", &paths));
    assert!(!is_csrf_exempt_path("/oauth2/register/", &paths));

    let device_approve = format!("{}/approve", paths.device_authorization);
    assert!(!is_csrf_exempt_path(&device_approve, &paths));
    let ciba_approve = format!("{}/approve", paths.backchannel_authentication);
    assert!(!is_csrf_exempt_path(&ciba_approve, &paths));

    assert!(!is_csrf_exempt_path(&paths.auth_session_refresh, &paths));
    assert!(!is_csrf_exempt_path(&paths.auth_password, &paths));
    assert!(!is_csrf_exempt_path(
        &paths.auth_email_magic_link_send,
        &paths
    ));
    assert!(!is_csrf_exempt_path(
        &paths.auth_email_magic_link_verify,
        &paths
    ));
    // The AAuth person-token agent entrypoint is exempt as a
    // signature-authenticated route, while the browser-session
    // interaction and consent routes stay under CSRF protection.
    assert!(is_csrf_exempt_path("/person-token", &paths));
    assert!(!is_csrf_exempt_path("/person-token/interaction", &paths));
    assert!(!is_csrf_exempt_path("/person-token/pending/abc", &paths));
    assert!(!is_csrf_exempt_path("/person-token/consents", &paths));
    assert!(!is_csrf_exempt_path(
        "/person-token/consents/revoke",
        &paths
    ));
    assert!(!is_csrf_exempt_path(&paths.authorize, &paths));
    assert!(!is_csrf_exempt_path(&paths.logout, &paths));

    let mut custom = paths.clone();
    custom.token = "/custom/token".to_string();
    assert!(is_csrf_exempt_path("/custom/token", &custom));
    assert!(!is_csrf_exempt_path("/oauth2/token", &custom));
}
#[test]
fn csrf_exempt_dcr_management_matches_template_segment_wise() {
    use qid_core::config::ServerPaths;

    let paths = ServerPaths {
        dynamic_client_registration: "/api/clients".to_string(),
        dynamic_client_registration_management: "/api/:realm/register/:client_id".to_string(),
        ..ServerPaths::default()
    };

    // Concrete management instance is exempt.
    assert!(is_csrf_exempt_path(
        "/api/customers/register/my-client",
        &paths
    ));
    // Unrelated paths sharing the leading `/api` prefix stay protected,
    // including the session route from the failing scenario.
    assert!(!is_csrf_exempt_path(
        "/api/v1/customers/auth/session/refresh",
        &paths
    ));
    assert!(!is_csrf_exempt_path(
        "/api/customers/auth/session/refresh",
        &paths
    ));
    // Wrong segment count or empty param stays protected.
    assert!(!is_csrf_exempt_path(
        "/api/customers/register/my-client/extra",
        &paths
    ));
    assert!(!is_csrf_exempt_path("/api/customers/register/", &paths));
    assert!(!is_csrf_exempt_path("/api/customers/register", &paths));
    assert!(!is_csrf_exempt_path("/api/other/register", &paths));

    // Non-templated management path requires an exact match.
    let exact = ServerPaths {
        dynamic_client_registration_management: "/custom/register/manage".to_string(),
        ..ServerPaths::default()
    };
    assert!(is_csrf_exempt_path("/custom/register/manage", &exact));
    assert!(!is_csrf_exempt_path(
        "/custom/register/manage/extra",
        &exact
    ));
    assert!(!is_csrf_exempt_path("/custom/register", &exact));
}
#[tokio::test]
async fn composed_router_allows_spa_token_but_protects_session() {
    use axum::Router;
    use axum::body::Body;
    use axum::http::{HeaderMap, Request, StatusCode};
    use axum::routing::post;
    use tower::ServiceExt;

    use qid_core::config::{CorsConfig, HstsConfig, ServerPaths};

    // Mirrors config/usecases/01-getting-started/oidc-spa-pkce.yaml CORS.
    let paths = ServerPaths::default();
    let cors = CorsConfig {
        allowed_origins: vec!["https://spa.example.com".to_string()],
        allowed_methods: vec!["GET".to_string(), "POST".to_string(), "OPTIONS".to_string()],
        allowed_headers: vec![
            "authorization".to_string(),
            "content-type".to_string(),
            "dpop".to_string(),
        ],
        allow_credentials: true,
    };
    let token_path = paths.token.clone();
    let session_template = paths.auth_session_refresh.clone();
    let session_concrete = session_template.replace(":realm", "customers");
    let token_uri = format!("https://id.example.com{token_path}");
    let session_uri = format!("https://id.example.com{session_concrete}");

    // Daemon layer order (inner to outer): CSRF, CSP, 0-RTT, HSTS,
    // security headers, CORS. Request-ID/metrics/mTLS are omitted here;
    // they do not affect the CORS/CSRF composition.
    let app = Router::new()
        .route(&token_path, post(|| async { "token-ok" }))
        .route(&session_template, post(|| async { "session-ok" }))
        .layer(axum::middleware::from_fn_with_state(
            CsrfConfig::new(paths.clone(), "https", ["__Host-qid"]),
            csrf_protection_layer,
        ))
        .layer(axum::middleware::from_fn(csp_headers_layer))
        .layer(axum::middleware::from_fn(zero_rtt_rejection_layer))
        .layer(axum::middleware::from_fn_with_state(
            HstsConfig::default(),
            hsts_layer,
        ))
        .layer(axum::middleware::from_fn(security_headers_middleware))
        .layer(cors_layer(&cors));

    async fn send(
        app: Router,
        method: &str,
        uri: &str,
        origin: Option<&str>,
        extra: &[(&str, &str)],
    ) -> (StatusCode, HeaderMap) {
        let mut builder = Request::builder().method(method).uri(uri);
        builder = builder.header("host", "id.example.com");
        if let Some(origin) = origin {
            builder = builder.header("origin", origin);
        }
        for (name, value) in extra {
            builder = builder.header(*name, *value);
        }
        let req = builder.body(Body::empty()).unwrap();
        let res = app.oneshot(req).await.unwrap();
        (res.status(), res.headers().clone())
    }

    fn allow_origin(headers: &HeaderMap) -> Option<String> {
        headers
            .get("access-control-allow-origin")
            .and_then(|v| v.to_str().ok())
            .map(ToOwned::to_owned)
    }

    // Preflight from the configured SPA origin succeeds with ACAO.
    let (status, headers) = send(
        app.clone(),
        "OPTIONS",
        &token_uri,
        Some("https://spa.example.com"),
        &[
            ("access-control-request-method", "POST"),
            ("access-control-request-headers", "content-type"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        allow_origin(&headers).as_deref(),
        Some("https://spa.example.com")
    );

    // Configured SPA origin reaches the token handler with ACAO.
    let (status, headers) = send(
        app.clone(),
        "POST",
        &token_uri,
        Some("https://spa.example.com"),
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        allow_origin(&headers).as_deref(),
        Some("https://spa.example.com")
    );

    // Denied origin still reaches the token handler (no cookie to protect)
    // but CORS withholds ACAO so the browser blocks the read.
    let (status, headers) = send(
        app.clone(),
        "POST",
        &token_uri,
        Some("https://evil.example.com"),
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(allow_origin(&headers).is_none());

    // Same-origin and machine token posts succeed.
    let (status, _) = send(
        app.clone(),
        "POST",
        &token_uri,
        Some("https://id.example.com"),
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = send(app.clone(), "POST", &token_uri, None, &[]).await;
    assert_eq!(status, StatusCode::OK);

    // Session operations stay fail-closed even for the allowed CORS origin.
    let (status, headers) = send(
        app.clone(),
        "POST",
        &session_uri,
        Some("https://spa.example.com"),
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(
        allow_origin(&headers).as_deref(),
        Some("https://spa.example.com")
    );

    // Denied session origin is also forbidden.
    let (status, _) = send(
        app.clone(),
        "POST",
        &session_uri,
        Some("https://evil.example.com"),
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Same-origin session post reaches the handler.
    let (status, _) = send(
        app.clone(),
        "POST",
        &session_uri,
        Some("https://id.example.com"),
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}
