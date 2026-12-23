use super::*;

#[tokio::test]
async fn aauth_enrollment_rejects_unauthenticated_and_wrong_role() {
    let (app, _state, db) = setup().await;
    let uri =
        "/admin/api/v1/realm-saas/aauth/enrollments?issuer=https://ps.example.com".to_string();

    // No session elevation at all.
    let missing = Request::builder()
        .method(Method::GET)
        .uri(&uri)
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        app.clone().oneshot(missing).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );

    // Unknown session id.
    assert_eq!(
        app.clone()
            .oneshot(get_request(uri.clone(), "no-such-session"))
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );

    // Authenticated but wrong role: auditor may read audits, not enroll agents.
    assert_eq!(
        app.clone()
            .oneshot(get_request(uri.clone(), "auditor-session"))
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    let create = enroll_body("aauth:alice@example.com", "owner", jwk_alice(), None);
    assert_eq!(
        app.clone()
            .oneshot(post_request(
                "/admin/api/v1/realm-saas/aauth/enrollments".to_string(),
                "auditor-session",
                create,
            ))
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    db.close().await;
}
