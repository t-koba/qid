use super::*;

#[tokio::test]
async fn aauth_enrollment_create_list_revoke_roundtrip() {
    let (app, state, db) = setup().await;
    let now = qid_core::util::now_seconds();
    let expires = now + 3600;

    let created = app
        .clone()
        .oneshot(post_request(
            "/admin/api/v1/realm-saas/aauth/enrollments".to_string(),
            "security-admin-session",
            enroll_body(
                "aauth:alice@example.com",
                "owner",
                jwk_alice(),
                Some(expires),
            ),
        ))
        .await
        .unwrap();
    assert_eq!(created.status(), StatusCode::CREATED);
    let view = response_json(created).await;
    assert_eq!(view["realm"], "realm-saas");
    assert_eq!(view["issuer"], ISSUER);
    assert_eq!(view["agent_id"], "aauth:alice@example.com");
    assert_eq!(view["user_id"], "owner");
    assert_eq!(
        view["thumbprint"].as_str().unwrap(),
        qid_core::aauth::jwk_thumbprint(&jwk_alice()).unwrap()
    );
    assert_eq!(view["revoked"], false);
    assert!(view.get("public_jwk").is_none());
    assert!(view.get("public_key_jwk").is_none());
    assert_eq!(view["expires_at"], expires);

    // Default expiry when omitted: one year after creation.
    let defaulted = app
        .clone()
        .oneshot(post_request(
            "/admin/api/v1/realm-saas/aauth/enrollments".to_string(),
            "security-admin-session",
            enroll_body("aauth:bob@example.com", "owner", jwk_bob(), None),
        ))
        .await
        .unwrap();
    assert_eq!(defaulted.status(), StatusCode::CREATED);
    let default_view = response_json(defaulted).await;
    assert_eq!(
        default_view["expires_at"].as_u64().unwrap(),
        default_view["created_at"].as_u64().unwrap() + 365 * 24 * 60 * 60
    );

    // Issuer-wide list shows both tuples in (user_id, agent_id) order.
    let listed = app
        .clone()
        .oneshot(get_request(
            format!("/admin/api/v1/realm-saas/aauth/enrollments?issuer={ISSUER}"),
            "security-admin-session",
        ))
        .await
        .unwrap();
    assert_eq!(listed.status(), StatusCode::OK);
    let items = response_json(listed).await;
    assert_eq!(
        items
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item["agent_id"].as_str().unwrap().to_string())
            .collect::<Vec<_>>(),
        vec![
            "aauth:alice@example.com".to_string(),
            "aauth:bob@example.com".to_string()
        ]
    );

    // Per-user list filters to one row.
    let filtered = app
        .clone()
        .oneshot(get_request(
            format!("/admin/api/v1/realm-saas/aauth/enrollments?issuer={ISSUER}&user_id=owner"),
            "security-admin-session",
        ))
        .await
        .unwrap();
    assert_eq!(filtered.status(), StatusCode::OK);
    assert_eq!(response_json(filtered).await.as_array().unwrap().len(), 2);

    // Revoke alice.
    let revoked = app
        .clone()
        .oneshot(post_request(
            "/admin/api/v1/realm-saas/aauth/enrollments/aauth:alice@example.com/revoke".to_string(),
            "security-admin-session",
            serde_json::json!({"issuer": ISSUER}),
        ))
        .await
        .unwrap();
    assert_eq!(revoked.status(), StatusCode::NO_CONTENT);

    let listed = app
        .clone()
        .oneshot(get_request(
            format!("/admin/api/v1/realm-saas/aauth/enrollments?issuer={ISSUER}"),
            "security-admin-session",
        ))
        .await
        .unwrap();
    let items = response_json(listed).await;
    let alice = items
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["agent_id"] == "aauth:alice@example.com")
        .unwrap();
    assert_eq!(alice["revoked"], true);
    assert!(alice["revoked_at"].as_u64().is_some());

    // Both writes were audited with the storage-required actions and the
    // bound user as target.
    let events = state
        .repo
        .list_audit_events(Some(&RealmId::from("realm-saas".to_string())), 50)
        .await
        .unwrap();
    let put = events
        .iter()
        .find(|event| {
            event.action == "aauth.agent_enrollment.put"
                && event.target_id == "owner"
                && event.metadata_json["operation"]["agent_id"] == "aauth:alice@example.com"
        })
        .expect("enrollment put must be audited");
    assert_eq!(put.target_type, "user");
    let revoke = events
        .iter()
        .find(|event| {
            event.action == "aauth.agent_enrollment.revoke"
                && event.target_id == "owner"
                && event.metadata_json["operation"]["agent_id"] == "aauth:alice@example.com"
        })
        .expect("enrollment revoke must be audited");
    assert_eq!(revoke.target_type, "user");

    // Revoking again is idempotent.
    let again = app
        .clone()
        .oneshot(post_request(
            "/admin/api/v1/realm-saas/aauth/enrollments/aauth:alice@example.com/revoke".to_string(),
            "security-admin-session",
            serde_json::json!({"issuer": ISSUER}),
        ))
        .await
        .unwrap();
    assert_eq!(again.status(), StatusCode::NO_CONTENT);
    db.close().await;
}
