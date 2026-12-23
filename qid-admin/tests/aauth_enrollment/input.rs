use super::*;

#[tokio::test]
async fn aauth_enrollment_rejects_bad_input_and_unknown_bindings() {
    let (app, _state, db) = setup().await;

    // Private JWK material.
    let private = app
        .clone()
        .oneshot(post_request(
            "/admin/api/v1/realm-saas/aauth/enrollments".to_string(),
            "security-admin-session",
            enroll_body(
                "aauth:alice@example.com",
                "owner",
                serde_json::json!({"kty": "RSA", "n": "x", "e": "AQAB", "d": "secret"}),
                None,
            ),
        ))
        .await
        .unwrap();
    assert_eq!(private.status(), StatusCode::BAD_REQUEST);

    // Unsupported key type can never authenticate.
    let unknown_kty = app
        .clone()
        .oneshot(post_request(
            "/admin/api/v1/realm-saas/aauth/enrollments".to_string(),
            "security-admin-session",
            enroll_body(
                "aauth:alice@example.com",
                "owner",
                serde_json::json!({"kty": "unknown", "x": "y"}),
                None,
            ),
        ))
        .await
        .unwrap();
    assert_eq!(unknown_kty.status(), StatusCode::BAD_REQUEST);

    // Unknown user.
    let ghost = app
        .clone()
        .oneshot(post_request(
            "/admin/api/v1/realm-saas/aauth/enrollments".to_string(),
            "security-admin-session",
            enroll_body("aauth:ghost@example.com", "ghost", jwk_alice(), None),
        ))
        .await
        .unwrap();
    assert_eq!(ghost.status(), StatusCode::NOT_FOUND);

    // Malformed issuer shape (storage validation rejects non-https origins).
    let bad_issuer = app
        .clone()
        .oneshot(post_request(
            "/admin/api/v1/realm-saas/aauth/enrollments".to_string(),
            "security-admin-session",
            serde_json::json!({
                "issuer": "http://ps.example.com",
                "agent_id": "aauth:alice@example.com",
                "user_id": "owner",
                "public_jwk": jwk_alice(),
            }),
        ))
        .await
        .unwrap();
    assert_eq!(bad_issuer.status(), StatusCode::BAD_REQUEST);

    // Issuer query parameter is required for listing.
    let missing_issuer = app
        .clone()
        .oneshot(get_request(
            "/admin/api/v1/realm-saas/aauth/enrollments".to_string(),
            "security-admin-session",
        ))
        .await
        .unwrap();
    assert_eq!(missing_issuer.status(), StatusCode::BAD_REQUEST);

    // Revoking an unknown binding is 404 and records no revocation audit.
    let missing = app
        .clone()
        .oneshot(post_request(
            "/admin/api/v1/realm-saas/aauth/enrollments/aauth:ghost@example.com/revoke".to_string(),
            "security-admin-session",
            serde_json::json!({"issuer": ISSUER}),
        ))
        .await
        .unwrap();
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);
    db.close().await;
}
