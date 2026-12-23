use super::*;

#[tokio::test]
async fn aauth_enrollment_rejects_unauthenticatable_key_shapes() {
    let (app, _state, db) = setup().await;

    async fn post_status(
        app: &Router,
        agent: &str,
        jwk: serde_json::Value,
    ) -> axum::http::StatusCode {
        let response = app
            .clone()
            .oneshot(post_request(
                "/admin/api/v1/realm-saas/aauth/enrollments".to_string(),
                "security-admin-session",
                enroll_body(agent, "owner", jwk, None),
            ))
            .await
            .unwrap();
        response.status()
    }

    async fn listed_len(app: &Router) -> usize {
        let listed = app
            .clone()
            .oneshot(get_request(
                format!("/admin/api/v1/realm-saas/aauth/enrollments?issuer={ISSUER}"),
                "security-admin-session",
            ))
            .await
            .unwrap();
        assert_eq!(listed.status(), StatusCode::OK);
        response_json(listed).await.as_array().unwrap().len()
    }

    // RSA keys can never authenticate (verifier supports Ed25519/P-256 only).
    assert_eq!(
        post_status(
            &app,
            "aauth:rsa@example.com",
            serde_json::json!({"kty": "RSA", "n": "test-modulus", "e": "AQAB"}),
        )
        .await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(listed_len(&app).await, 0);

    // Ed25519 with a short coordinate.
    assert_eq!(
        post_status(
            &app,
            "aauth:short@example.com",
            serde_json::json!({"kty": "OKP", "crv": "Ed25519", "x": "YWJj"}),
        )
        .await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(listed_len(&app).await, 0);

    // P-384 is unsupported.
    assert_eq!(
        post_status(
            &app,
            "aauth:p384@example.com",
            serde_json::json!({
                "kty": "EC",
                "crv": "P-384",
                "x": "axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY",
                "y": "T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU"
            }),
        )
        .await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(listed_len(&app).await, 0);

    // P-256 with an off-curve coordinate (x of G, all-zero y).
    assert_eq!(
        post_status(
            &app,
            "aauth:offcurve@example.com",
            serde_json::json!({
                "kty": "EC",
                "crv": "P-256",
                "x": "axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY",
                "y": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
            }),
        )
        .await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(listed_len(&app).await, 0);

    // P-256 with a short y coordinate.
    assert_eq!(
        post_status(
            &app,
            "aauth:shorty@example.com",
            serde_json::json!({
                "kty": "EC",
                "crv": "P-256",
                "x": "axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY",
                "y": "YWJj"
            }),
        )
        .await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(listed_len(&app).await, 0);

    // Private-field JWK: valid Ed25519 x plus `d`.
    assert_eq!(
        post_status(
            &app,
            "aauth:private@example.com",
            serde_json::json!({
                "kty": "OKP",
                "crv": "Ed25519",
                "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
                "d": "secret"
            }),
        )
        .await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(listed_len(&app).await, 0);

    db.close().await;
}

#[tokio::test]
async fn aauth_enrollment_accepts_p256_key() {
    let (app, _state, db) = setup().await;
    let created = app
        .clone()
        .oneshot(post_request(
            "/admin/api/v1/realm-saas/aauth/enrollments".to_string(),
            "security-admin-session",
            enroll_body("aauth:carol@example.com", "owner", jwk_p256(), None),
        ))
        .await
        .unwrap();
    assert_eq!(created.status(), StatusCode::CREATED);
    let view = response_json(created).await;
    assert_eq!(view["agent_id"], "aauth:carol@example.com");
    assert_eq!(
        view["thumbprint"].as_str().unwrap(),
        qid_core::aauth::jwk_thumbprint(&jwk_p256()).unwrap()
    );
    db.close().await;
}
