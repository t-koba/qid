use super::*;

#[tokio::test]
async fn signed_denial_and_invalid_device_proofs_never_create_sessions() {
    let f = fixture(true, true, false).await;
    let key = enroll(&f).await;
    let (cookie, d) = pending(&f).await;
    let mut substituted = decision_body(&f, &key, &d, PushDecision::Deny).await;
    substituted["decision"] = json!("approve");
    refused(&post(&f, &format!("{BASE}/push/decision"), None, substituted).await);
    assert_eq!(challenge(&f, &d).await.attempt_count, 1);
    assert_eq!(
        decide(&f, &key, &d, PushDecision::Deny).await.status(),
        StatusCode::NO_CONTENT
    );
    refused(&finish(&f, Some(&cookie), &d).await);
    refused(&decide(&f, &key, &d, PushDecision::Approve).await);
    no_sessions(&f).await;
    let (cookie, d) = pending(&f).await;
    let wrong_key = device_key();
    for _ in 0..2 {
        refused(&decide(&f, &wrong_key, &d, PushDecision::Approve).await);
    }
    assert_eq!(challenge(&f, &d).await.attempt_count, 2);
    refused(&decide(&f, &key, &d, PushDecision::Approve).await);
    refused(&finish(&f, Some(&cookie), &d).await);
    refused(&resend(&f, Some(&cookie), &d).await);
    no_sessions(&f).await;
}

#[tokio::test]
async fn request_methods_and_wrong_realms_cannot_substitute_for_device_proof() {
    let f = fixture(true, true, false).await;
    let key = enroll(&f).await;
    let (cookie, d) = pending(&f).await;
    let mut req = decision_body(&f, &key, &d, PushDecision::Approve).await;
    req["realm_id"] = json!("other-realm");
    refused(&post(&f, &format!("{BASE}/push/decision"), None, req).await);
    assert_eq!(challenge(&f, &d).await.attempt_count, 0);
    let mut req = completion(&d);
    req["amr"] = json!(["pwd", "push"]);
    refused(&post(&f, &format!("{BASE}/push/complete"), Some(&cookie), req).await);
    let wrong_path = BASE.replace("corp", "other-realm");
    refused(
        &post(
            &f,
            &format!("{wrong_path}/push/complete"),
            Some(&cookie),
            completion(&d),
        )
        .await,
    );
    no_sessions(&f).await;
}

#[tokio::test]
async fn duplicate_json_members_never_record_a_decision_or_establish_a_session() {
    let f = fixture(true, true, false).await;
    let key = enroll(&f).await;
    let (cookie, d) = pending(&f).await;
    let approve = decision_body(&f, &key, &d, PushDecision::Approve).await;
    let decision_path = format!("{BASE}/push/decision");
    // Both bodies carry a later member of the same name; the shared extractor
    // must reject them before any device decision is recorded.
    for raw in [
        with_duplicate_member(&approve, "decision", json!("deny")),
        with_duplicate_member(&approve, "user_id", json!("user-1")),
    ] {
        refused_duplicate(post_raw(&f, &decision_path, None, &raw).await).await;
    }
    assert_eq!(challenge(&f, &d).await.decision, None);

    let complete = completion(&d);
    refused_duplicate(
        post_raw(
            &f,
            &format!("{BASE}/push/complete"),
            Some(&cookie),
            &with_duplicate_member(&complete, "user_id", json!("user-1")),
        )
        .await,
    )
    .await;
    no_sessions(&f).await;
    refused_duplicate(
        post_raw(
            &f,
            &format!("{BASE}/push/resend"),
            Some(&cookie),
            &with_duplicate_member(&complete, "challenge_id", complete["challenge_id"].clone()),
        )
        .await,
    )
    .await;
    assert_eq!(f.delivery.requests.lock().unwrap().len(), 1);

    // No duplicate was allowed to spend the challenge or its original nonce.
    assert_eq!(
        decide(&f, &key, &d, PushDecision::Approve).await.status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(finish(&f, Some(&cookie), &d).await.status(), StatusCode::OK);
    assert_eq!(
        f.state
            .repo
            .list_sessions("corp", Some("user-1"))
            .await
            .unwrap()
            .len(),
        1
    );
    refused(&finish(&f, Some(&cookie), &d).await);
}
