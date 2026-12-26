use super::*;

#[tokio::test]
async fn send_is_generic_with_stable_binding_across_all_suppressions() {
    let f = Fixture::new(|_| {}, true).await;
    let (cookie, _, expected) = f.issue(None).await;
    let (same_cookie, _, _) = f.issue(Some(&cookie)).await;
    assert_eq!(same_cookie, cookie);
    f.state
        .repo
        .update_user(
            "test",
            "alice",
            qid_storage::UserPatch {
                email_verified: Some(false),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    for (realm, email) in [
        ("test", "Stored.Address@example.com"),
        ("test", "unknown@example.com"),
        ("unknown", "Stored.Address@example.com"),
    ] {
        let response = post(
            &f.app,
            &format!("/api/v1/{realm}/auth/email-magic-link/send"),
            Some(&cookie),
            json!({"email":email}),
        )
        .await;
        assert_eq!(response.status(), StatusCode::ACCEPTED);
        assert_eq!(cookie_value(&response), cookie);
        assert_eq!(body(response).await, expected);
    }
    f.state
        .repo
        .update_user("test", "alice", qid_storage::UserPatch::mailbox(None, None))
        .await
        .unwrap();
    let response = post(
        &f.app,
        "/api/v1/test/auth/email-magic-link/send",
        Some(&cookie),
        json!({"email":"Stored.Address@example.com"}),
    )
    .await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    assert_eq!(body(response).await, expected);
    assert_eq!(f.delivery.requests.lock().unwrap().len(), 2);
    for configure in [0, 1, 2, 3] {
        let f = Fixture::new(
            |c| {
                if configure == 0 {
                    c.realms[0].authentication.email_magic_link.enabled = false;
                }
                if configure == 1 {
                    c.server.notification = None;
                }
            },
            configure != 2,
        )
        .await;
        let _capacity = if configure == 3 {
            Some(f.state.notification_delivery_slots.acquire().await.unwrap())
        } else {
            None
        };
        let response = post(
            &f.app,
            "/api/v1/test/auth/email-magic-link/send",
            None,
            json!({"email":user().email}),
        )
        .await;
        assert_eq!(response.status(), StatusCode::ACCEPTED);
        cookie_value(&response);
        assert_eq!(body(response).await, expected);
        assert!(f.delivery.requests.lock().unwrap().is_empty());
    }
    let budget = Fixture::new(
        |c| {
            c.realms[0]
                .authentication
                .email_magic_link
                .max_issuances_per_window = 1
        },
        true,
    )
    .await;
    let (cookie, _, _) = budget.issue(None).await;
    let response = post(
        &budget.app,
        "/api/v1/test/auth/email-magic-link/send",
        Some(&cookie),
        json!({"email":user().email}),
    )
    .await;
    assert_eq!(body(response).await, expected);
    budget.drain().await;
    assert_eq!(budget.delivery.requests.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn malformed_selector_or_extra_destination_is_not_accepted() {
    let f = Fixture::new(|_| {}, true).await;
    for request in [
        json!({"email":user().email, "redirect_url":"https://untrusted.example"}),
        json!({"email":user().email, "recipient":"untrusted@example.com"}),
        json!({"user_id":"alice"}),
    ] {
        let response = post(
            &f.app,
            "/api/v1/test/auth/email-magic-link/send",
            None,
            request,
        )
        .await;
        // Strict intake reports unknown/extra members as a bad request before
        // any delivery work; the previous axum extractor used 422.
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }
    assert!(f.delivery.requests.lock().unwrap().is_empty());
}
