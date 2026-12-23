use super::super::*;
use super::support::*;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use qid_core::models::*;
use serde_json::json;

#[tokio::test]
async fn denial_and_revocation_never_complete() {
    let (app, state, delivery) = fixture(true).await;
    let key = enroll(&state).await;
    let (cookie, sent) = pending(app.clone(), &state, &delivery, authorize_query(&state, "")).await;
    assert_eq!(
        decide(app.clone(), &state, &key, &sent, PushDecision::Deny)
            .await
            .status(),
        StatusCode::NO_CONTENT
    );
    refused(&finish(app.clone(), &state, Some(&cookie), completion(&sent)).await);
    refused(&decide(app.clone(), &state, &key, &sent, PushDecision::Approve).await);
    let (cookie, sent) = pending(app.clone(), &state, &delivery, authorize_query(&state, "")).await;
    assert_eq!(
        decide(app.clone(), &state, &key, &sent, PushDecision::Approve)
            .await
            .status(),
        StatusCode::NO_CONTENT
    );
    assert!(
        state
            .repo
            .revoke_push_authenticator(
                &"test".into(),
                "par-user",
                "push-device",
                util::now_seconds()
            )
            .await
            .unwrap()
    );
    refused(&finish(app, &state, Some(&cookie), completion(&sent)).await);
}

#[tokio::test]
async fn duplicate_json_members_never_record_a_decision_or_issue_a_code() {
    let (app, state, delivery) = fixture(true).await;
    let key = enroll(&state).await;
    let uri = "urn:ietf:params:oauth:request_uri:push-duplicate-members";
    store_par_request(&state, uri, json!({"client_id": "par-client", "response_type": "code", "redirect_uri": "https://app.example.com/callback", "scope": "openid profile", "state": "duplicate-state", "nonce": "duplicate-nonce", "code_challenge": util::sha256_base64url("verifier"), "code_challenge_method": "S256"})).await;
    let authorize = format!(
        "{}?request_uri={}",
        state.paths.authorize,
        urlencoding::encode(uri)
    );
    let (cookie, sent) = pending(app.clone(), &state, &delivery, authorize).await;
    let req = completion(&sent);
    let id = sent.data_json["challenge_id"].as_str().unwrap();
    let c = state
        .repo
        .get_push_login(&"test".into(), "par-user", id)
        .await
        .unwrap()
        .unwrap();
    let nonce = sent.data_json["nonce"].as_str().unwrap();
    let proof = sign(
        &key,
        qid_mfa::push::login_payload(&c, nonce, PushDecision::Approve).unwrap(),
    );
    let approve = json!({"realm_id": "test", "user_id": "par-user", "client_id": "par-client",
        "challenge_id": id, "nonce": nonce, "decision": "approve",
        "proof": URL_SAFE_NO_PAD.encode(proof)});
    let decision_path = format!("{}/push/decision", state.paths.authorize);
    // A later member of the same name must be rejected before any decision is
    // recorded, regardless of which value a last-wins parser would choose.
    for raw in [
        with_duplicate_member(&approve, "decision", json!("deny")),
        with_duplicate_member(&approve, "realm_id", json!("test")),
    ] {
        refused_duplicate(post_raw(app.clone(), decision_path.clone(), None, &raw).await).await;
    }
    assert!(
        state
            .repo
            .get_push_login(&"test".into(), "par-user", id)
            .await
            .unwrap()
            .unwrap()
            .decision
            .is_none()
    );

    refused_duplicate(
        post_raw(
            app.clone(),
            format!("{}/push/complete", state.paths.authorize),
            Some(&cookie),
            &with_duplicate_member(&req, "user_id", json!("par-user")),
        )
        .await,
    )
    .await;
    refused_duplicate(
        post_raw(
            app.clone(),
            format!("{}/push/resend", state.paths.authorize),
            Some(&cookie),
            &with_duplicate_member(&req, "client_id", json!("par-client")),
        )
        .await,
    )
    .await;
    assert_eq!(delivery.0.lock().unwrap().len(), 1);

    // Nothing was consumed: the original approval still issues exactly one code.
    assert_eq!(
        decide(app.clone(), &state, &key, &sent, PushDecision::Approve)
            .await
            .status(),
        StatusCode::NO_CONTENT
    );
    let response = finish(app.clone(), &state, Some(&cookie), req.clone()).await;
    assert_code_issued(&response);
    let location = redirect_location(&response);
    assert!(location.contains("state=duplicate-state"));
    let code = extract_query_param(&location, "code").unwrap();
    let stored = state
        .repo
        .get_authorization_code(&util::sha256_base64url(&code))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.nonce.as_deref(), Some("duplicate-nonce"));
    assert_eq!(stored.amr, vec!["pwd", "push"]);
    refused(&finish(app, &state, Some(&cookie), req).await);
}
