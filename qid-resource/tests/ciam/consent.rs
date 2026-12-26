use super::*;

#[tokio::test]
async fn ciam_consent_grant_id_is_bound_to_owner() {
    let (app, state) = setup().await;
    state
        .repo
        .create_client(&test_helpers::sample_cross_realm_client(
            "ciam-id",
            "test",
            "client-ciam",
        ))
        .await
        .unwrap();
    state
        .repo
        .create_user(&User {
            id: "user-attacker".to_string(),
            realm_id: "test".to_string(),
            email: Some("attacker@example.com".to_string()),
            email_verified: false,
            display_name: Some("Attacker".to_string()),
            failed_login_attempts: 0,
            locked_until: None,
            org: None,
        })
        .await
        .unwrap();
    let victim_cookie = add_session(&state, "user-ciam").await;
    let attacker_cookie = add_session(&state, "user-attacker").await;

    let grant = consent_grant(
        "consent-owner-route",
        "user-ciam",
        "client-ciam",
        &["email"],
    );
    let response = send(
        &app,
        Method::POST,
        "/api/v1/test/ciam/consent/grants",
        Some(&victim_cookie),
        Some(&grant),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CREATED);

    let grant = consent_grant(
        "consent-owner-route",
        "user-attacker",
        "client-ciam",
        &["phone"],
    );
    let response = send(
        &app,
        Method::POST,
        "/api/v1/test/ciam/consent/grants",
        Some(&attacker_cookie),
        Some(&grant),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CONFLICT);

    let response = send(
        &app,
        Method::GET,
        "/api/v1/test/ciam/privacy/user-ciam",
        Some(&victim_cookie),
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let dashboard = json(response).await;
    assert_eq!(dashboard["consents"].as_array().map(Vec::len), Some(1));
    assert_eq!(dashboard["consents"][0]["id"], "consent-owner-route");
    assert_eq!(
        dashboard["consents"][0]["granted_claims"],
        serde_json::json!(["email"])
    );
    assert_eq!(dashboard["identity_links"], serde_json::json!([]));

    // A stored grant is visible to the account but not effective before its grant time.
    let mut future: serde_json::Value = serde_json::from_str(&consent_grant(
        "future",
        "user-ciam",
        "client-ciam",
        &["phone"],
    ))
    .unwrap();
    future["granted_at_epoch_seconds"] = (qid_core::util::now_seconds() + 3600).into();
    let response = send(
        &app,
        Method::POST,
        "/api/v1/test/ciam/consent/grants",
        Some(&victim_cookie),
        Some(&future.to_string()),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CREATED);

    let body = consent_evaluate(
        "user-ciam",
        "client-ciam",
        &["sub", "email", "phone"],
        &["email", "phone"],
    );
    let response = send(
        &app,
        Method::POST,
        "/api/v1/test/ciam/consent/evaluate",
        Some(&victim_cookie),
        Some(&body),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let evaluated = json(response).await;
    assert_eq!(
        evaluated["evaluation"]["released_claims"],
        serde_json::json!(["email", "sub"])
    );
    assert_eq!(
        evaluated["evaluation"]["denied_claims"],
        serde_json::json!(["phone"])
    );

    let response = send(
        &app,
        Method::GET,
        "/api/v1/test/ciam/privacy/user-attacker",
        Some(&attacker_cookie),
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let attacker_view = json(response).await;
    assert_eq!(attacker_view["consents"], serde_json::json!([]));
}

#[tokio::test]
async fn ciam_identity_link_id_cannot_be_reused_by_a_foreign_realm_user() {
    let (app, state) = setup().await;
    state
        .repo
        .create_realm(
            &"tenant-1".into(),
            &"victim-realm".into(),
            "https://victim.example.com",
            None,
        )
        .await
        .unwrap();
    state
        .repo
        .create_user(&User {
            id: "victim-user".to_string(),
            realm_id: "victim-realm".to_string(),
            email: Some("victim@example.com".to_string()),
            email_verified: false,
            display_name: None,
            failed_login_attempts: 0,
            locked_until: None,
            org: None,
        })
        .await
        .unwrap();
    let victim = qid_core::models::CiamIdentityLink {
        id: "link-victim".to_string(),
        realm_id: "victim-realm".to_string(),
        user_id: "victim-user".to_string(),
        provider: "google".to_string(),
        external_subject: "victim-subject".to_string(),
        external_email: Some("victim@example.com".to_string()),
        profile_json: serde_json::json!({"name": "Victim"}),
        linked_at_epoch_seconds: 1_800_000_000,
        verified: true,
    };
    state.repo.store_ciam_identity_link(&victim).await.unwrap();

    let cookie = add_session(&state, "user-ciam").await;
    let mut collision = victim.clone();
    collision.realm_id = "test".to_string();
    collision.user_id = "user-ciam".to_string();
    collision.external_email = Some("attacker@example.com".to_string());
    collision.profile_json = serde_json::json!({"name": "Attacker"});
    collision.verified = false;
    let body = serde_json::to_string(&collision).unwrap();
    let response = send(
        &app,
        Method::POST,
        "/api/v1/test/ciam/identity-links",
        Some(&cookie),
        Some(&body),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        state
            .repo
            .get_ciam_identity_link(&"victim-realm".into(), &victim.id)
            .await
            .unwrap(),
        Some(victim.clone())
    );
    assert_eq!(
        state
            .repo
            .list_ciam_identity_links(&"victim-realm".into(), "victim-user")
            .await
            .unwrap(),
        vec![victim]
    );
    assert!(
        state
            .repo
            .list_ciam_identity_links(&"test".into(), "user-ciam")
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn ciam_session_cannot_assert_external_identity_links() {
    let (app, state) = setup().await;
    let cookie = add_session(&state, "user-ciam").await;
    let realm = RealmId("test".to_string());
    let incumbent = qid_core::models::CiamIdentityLink {
        id: "trusted-link".to_string(),
        realm_id: realm.0.clone(),
        user_id: "user-ciam".to_string(),
        provider: "google".to_string(),
        external_subject: "trusted-subject".to_string(),
        external_email: None,
        profile_json: serde_json::json!({}),
        linked_at_epoch_seconds: 1_800_000_400,
        verified: true,
    };
    state
        .repo
        .store_ciam_identity_link(&incumbent)
        .await
        .unwrap();
    let audits_before = serde_json::to_value(
        state
            .repo
            .list_audit_events(Some(&realm), 10)
            .await
            .unwrap(),
    )
    .unwrap();
    for verified in [true, false] {
        for id in ["new-link", "trusted-link"] {
            let mut submitted = incumbent.clone();
            submitted.id = id.to_string();
            submitted.verified = verified;
            submitted.profile_json = serde_json::json!({"name": "Untrusted update"});
            let body = serde_json::to_string(&submitted).unwrap();
            // Authentication must still run before the proof-required rejection.
            let unauthenticated = send(
                &app,
                Method::POST,
                "/api/v1/test/ciam/identity-links",
                None,
                Some(&body),
            )
            .await;
            assert_eq!(unauthenticated.status(), StatusCode::UNAUTHORIZED);
            let response = send(
                &app,
                Method::POST,
                "/api/v1/test/ciam/identity-links",
                Some(&cookie),
                Some(&body),
            )
            .await;
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
            assert_eq!(
                state
                    .repo
                    .list_ciam_identity_links(&realm, "user-ciam")
                    .await
                    .unwrap(),
                vec![incumbent.clone()]
            );
            assert_eq!(
                serde_json::to_value(
                    state
                        .repo
                        .list_audit_events(Some(&realm), 10)
                        .await
                        .unwrap()
                )
                .unwrap(),
                audits_before
            );
        }
    }
}

#[tokio::test]
async fn ciam_trusted_identity_links_are_listed_lookupable_and_deletions_audited() {
    let (app, state) = setup().await;
    let cookie = add_session(&state, "user-ciam").await;
    // Only a trusted provider-validated writer can establish this mapping.
    let link = qid_core::models::CiamIdentityLink {
        id: "link-route-1".to_string(),
        realm_id: "test".to_string(),
        user_id: "user-ciam".to_string(),
        provider: "google".to_string(),
        external_subject: "google-subject-1".to_string(),
        external_email: Some("social@example.com".to_string()),
        profile_json: serde_json::json!({"name": "Social User"}),
        linked_at_epoch_seconds: 1_800_000_400,
        verified: true,
    };
    state.repo.store_ciam_identity_link(&link).await.unwrap();

    let list_response = get(
        &app,
        "/api/v1/test/ciam/users/user-ciam/identity-links",
        &cookie,
    )
    .await;
    assert_eq!(list_response.status(), StatusCode::OK);
    let links = json(list_response).await;
    assert_eq!(links[0]["provider"], "google");

    let lookup_response = post(
        &app,
        "/api/v1/test/ciam/identity-links/lookup",
        Some(&cookie),
        r#"{
            "provider":"google",
            "external_subject":"google-subject-1"
        }"#,
    )
    .await;
    assert_eq!(lookup_response.status(), StatusCode::OK);
    let lookup = json(lookup_response).await;
    assert_eq!(lookup["id"], "link-route-1");

    let dashboard_response = get(&app, "/api/v1/test/ciam/privacy/user-ciam", &cookie).await;
    assert_eq!(dashboard_response.status(), StatusCode::OK);
    let dashboard = json(dashboard_response).await;
    assert_eq!(dashboard["identity_links"][0]["id"], "link-route-1");

    let delete_request = with_cookie(
        Request::builder()
            .method(Method::DELETE)
            .uri("/api/v1/test/ciam/identity-links/link-route-1")
            .body(Body::empty())
            .unwrap(),
        &cookie,
    );
    let delete_response = app.oneshot(delete_request).await.unwrap();
    assert_eq!(delete_response.status(), StatusCode::NO_CONTENT);

    let realm_id = RealmId("test".to_string());
    let audits = state
        .repo
        .list_audit_events(Some(&realm_id), 10)
        .await
        .unwrap();
    let actions = audits
        .iter()
        .map(|event| event.action.as_str())
        .collect::<Vec<_>>();
    assert!(!actions.contains(&"ciam.identity_link.create"));
    assert!(actions.contains(&"ciam.identity_link.delete"));
    assert!(
        audits
            .iter()
            .all(|event| event.metadata_json.get("external_subject").is_none())
    );
}
