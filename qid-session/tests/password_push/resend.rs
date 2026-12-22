use super::*;

#[tokio::test]
async fn resend_rotates_only_nonce_and_requires_same_browser_then_signed_completion() {
    let f = fixture_policy(true, true, false, false, 5, 5, 1).await;
    let key = enroll(&f).await;
    let (cookie, old) = pending(&f).await;
    let old_approve = decision_body(&f, &key, &old, PushDecision::Approve).await;
    let old_deny = decision_body(&f, &key, &old, PushDecision::Deny).await;
    let before = challenge(&f, &old).await;
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    refused(&resend(&f, None, &old).await);
    refused(&resend(&f, Some("__Host-qid-password-push=invalid"), &old).await);
    let other = cookie.replace("password-push", "oidc-push");
    refused(&resend(&f, Some(&other), &old).await);
    for field in ["user_id", "challenge_id"] {
        let mut wrong = completion(&old);
        wrong[field] = json!("wrong");
        refused(&post(&f, &format!("{BASE}/push/resend"), Some(&cookie), wrong).await);
    }
    let response = resend(&f, Some(&cookie), &old).await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    let response = body(response).await;
    let new = f.delivery.requests.lock().unwrap().last().unwrap().clone();
    assert_eq!(
        response["transaction_number"],
        old.data_json["transaction_number"]
    );
    assert_eq!(
        response["transaction_number"],
        new.data_json["transaction_number"]
    );
    assert_eq!(response["challenge_id"], old.data_json["challenge_id"]);
    assert_ne!(new.data_json["nonce"], old.data_json["nonce"]);
    let after = challenge(&f, &new).await;
    assert_eq!(after.created_at, before.created_at);
    assert_eq!(after.expires_at, before.expires_at);
    assert_eq!(after.attempt_count, before.attempt_count);
    assert_eq!(
        after.browser_binding_verifier,
        before.browser_binding_verifier
    );
    assert_eq!(after.resend_admitted_at.len(), 1);
    refused(&post(&f, &format!("{BASE}/push/decision"), None, old_approve).await);
    refused(&post(&f, &format!("{BASE}/push/decision"), None, old_deny).await);
    no_sessions(&f).await;
    // Display context cannot replace the signed nonce, even with a real proof.
    let mut number_as_nonce = decision_body(&f, &key, &new, PushDecision::Approve).await;
    number_as_nonce["nonce"] = new.data_json["transaction_number"].clone();
    refused(&post(&f, &format!("{BASE}/push/decision"), None, number_as_nonce).await);
    assert_eq!(
        decide(&f, &key, &new, PushDecision::Approve).await.status(),
        StatusCode::NO_CONTENT
    );
    refused(&resend(&f, Some(&cookie), &new).await);
    assert_eq!(
        finish(&f, Some(&cookie), &new).await.status(),
        StatusCode::OK
    );
    refused(&finish(&f, Some(&cookie), &new).await);
}
