use super::super::*;
use super::support::*;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use p256::ecdsa::SigningKey;
use qid_core::{models::*, notification::*};
use serde_json::json;

#[tokio::test]
async fn par_resume_requires_device_and_exact_browser_then_issues_once() {
    let (app, state, delivery) = fixture(true).await;
    let key = enroll(&state).await;
    let uri = "urn:ietf:params:oauth:request_uri:push";
    let pkce = util::sha256_base64url("verifier");
    store_par_request(&state, uri, json!({"client_id": "par-client", "response_type": "code", "redirect_uri": "https://app.example.com/callback", "scope": "openid profile", "state": "par-push-state", "nonce": "par-push-nonce", "code_challenge": pkce, "code_challenge_method": "S256", "max_age": 0, "prompt": "login"})).await;
    let authorize = format!(
        "{}?request_uri={}",
        state.paths.authorize,
        urlencoding::encode(uri)
    );
    let (cookie, sent) = pending(app.clone(), &state, &delivery, authorize.clone()).await;
    let req = completion(&sent);
    // Delivery acceptance alone is not approval, and PAR is already spent.
    refused(&finish(app.clone(), &state, Some(&cookie), req.clone()).await);
    refused(&post_form(app.clone(), authorize, LOGIN_FORM).await);
    let bad_key = SigningKey::from_slice(&[9; 32]).unwrap();
    refused(&decide(app.clone(), &state, &bad_key, &sent, PushDecision::Approve).await);
    assert_eq!(
        decide(app.clone(), &state, &key, &sent, PushDecision::Approve)
            .await
            .status(),
        StatusCode::NO_CONTENT
    );
    refused(&decide(app.clone(), &state, &key, &sent, PushDecision::Approve).await);
    refused(&finish(app.clone(), &state, None, req.clone()).await);
    let other_cookie = format!("__Host-qid-oidc-push={}", URL_SAFE_NO_PAD.encode([42; 32]));
    refused(&finish(app.clone(), &state, Some(&other_cookie), req.clone()).await);
    for field in ["realm_id", "user_id", "client_id", "challenge_id"] {
        let mut substituted = req.clone();
        substituted[field] = json!("another-request");
        refused(&finish(app.clone(), &state, Some(&cookie), substituted).await);
    }
    let (first, second) = tokio::join!(
        finish(app.clone(), &state, Some(&cookie), req.clone()),
        finish(app.clone(), &state, Some(&cookie), req.clone())
    );
    let success = if first.status() == StatusCode::TEMPORARY_REDIRECT {
        refused(&second);
        first
    } else {
        refused(&first);
        second
    };
    assert_code_issued(&success);
    let location = redirect_location(&success);
    assert!(location.contains("state=par-push-state"));
    let code = extract_query_param(&location, "code").unwrap();
    let stored = state
        .repo
        .get_authorization_code(&util::sha256_base64url(&code))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.nonce.as_deref(), Some("par-push-nonce"));
    assert_eq!(stored.code_challenge.as_deref(), Some(pkce.as_str()));
    assert_eq!(stored.code_challenge_method.as_deref(), Some("S256"));
    assert_eq!(stored.scopes, vec!["openid", "profile"]);
    assert_eq!(stored.amr, vec!["pwd", "push"]);
    assert_eq!(stored.session_id, None);
    refused(&finish(app, &state, Some(&cookie), req).await);
}

#[tokio::test]
async fn two_pending_requests_cannot_exchange_browser_binding_or_device_signature() {
    let (app, state, delivery) = fixture(true).await;
    let key = enroll(&state).await;
    let (cookie1, sent1) =
        pending(app.clone(), &state, &delivery, authorize_query(&state, "")).await;
    let (cookie2, sent2) = pending(
        app.clone(),
        &state,
        &delivery,
        authorize_query(&state, "&resource=https%3A%2F%2Fapi.example.com"),
    )
    .await;
    let first = state
        .repo
        .get_push_login(
            &"test".into(),
            "par-user",
            sent1.data_json["challenge_id"].as_str().unwrap(),
        )
        .await
        .unwrap()
        .unwrap();
    let nonce1 = sent1.data_json["nonce"].as_str().unwrap();
    let proof1 = sign(
        &key,
        qid_mfa::push::login_payload(&first, nonce1, PushDecision::Approve).unwrap(),
    );
    refused(&post_json(app.clone(), format!("{}/push/decision", state.paths.authorize), None, json!({"realm_id": "test", "user_id": "par-user", "challenge_id": sent2.data_json["challenge_id"], "nonce": nonce1, "decision": "approve", "proof": URL_SAFE_NO_PAD.encode(proof1)})).await);
    assert_eq!(
        decide(app.clone(), &state, &key, &sent1, PushDecision::Approve)
            .await
            .status(),
        StatusCode::NO_CONTENT
    );
    refused(&finish(app.clone(), &state, Some(&cookie2), completion(&sent1)).await);
    refused(&finish(app.clone(), &state, Some(&cookie1), completion(&sent2)).await);
    refused(&finish(app.clone(), &state, Some(&cookie2), completion(&sent2)).await);
    assert_code_issued(&finish(app, &state, Some(&cookie1), completion(&sent1)).await);
}

#[tokio::test]
async fn expired_continuation_cannot_resume_even_with_current_signed_approval() {
    use sha2::{Digest, Sha256};
    let (app, state, _) = fixture(true).await;
    let key = enroll(&state).await;
    let now = util::now_seconds();
    let nonce = URL_SAFE_NO_PAD.encode([31; 32]);
    let binding = URL_SAFE_NO_PAD.encode([32; 32]);
    let challenge = PushLoginChallenge {
        id: "expired-oidc".into(),
        realm_id: "test".into(),
        user_id: "par-user".into(),
        authenticator_id: "push-device".into(),
        purpose: PushPurpose::PasswordLogin,
        nonce_verifier: util::sha256_hex(nonce.as_bytes()),
        browser_binding_verifier: util::sha256_hex(
            json!(["qid:oidc:push:v1", "par-client", binding])
                .to_string()
                .as_bytes(),
        ),
        resend_admitted_at: Vec::new(),
        created_at: now,
        expires_at: now + 300,
        max_attempts: 5,
        attempt_count: 0,
        decision: None,
        decided_at: None,
        consumed_at: None,
    };
    assert!(
        state
            .repo
            .try_issue_push_login(&challenge, 5, 3600)
            .await
            .unwrap()
    );
    // Seed an already expired continuation without a wall-clock sleep. Storage
    // accepts historical server timestamps; HTTP must still refuse to consume it.
    state
        .repo
        .create_oidc_continuation(
            &OidcAuthorizationContinuation {
                id: challenge.id.clone(),
                realm_id: "test".into(),
                user_id: "par-user".into(),
                client_id: "par-client".into(),
                context_json: r#"{"version":1}"#.into(),
                browser_binding_sha256: Sha256::digest(binding.as_bytes()).into(),
                created_at: now - 10,
                expires_at: now - 1,
            },
            now - 10,
        )
        .await
        .unwrap();
    let delivery = NotificationRequest {
        channel: NotificationChannel::Push,
        provider: String::new(),
        recipient: String::new(),
        subject: None,
        body: String::new(),
        template_id: None,
        data_json: json!({"challenge_id": challenge.id, "nonce": nonce}),
    };
    assert_eq!(
        decide(app.clone(), &state, &key, &delivery, PushDecision::Approve)
            .await
            .status(),
        StatusCode::NO_CONTENT
    );
    refused(
        &finish(
            app,
            &state,
            Some(&format!("__Host-qid-oidc-push={binding}")),
            completion(&delivery),
        )
        .await,
    );
}
