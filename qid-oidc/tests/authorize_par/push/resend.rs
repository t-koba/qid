use super::super::*;
use super::support::*;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use qid_core::models::*;
use serde_json::json;

#[tokio::test]
async fn resend_keeps_par_continuation_and_number_but_invalidates_old_signed_prompts() {
    let (app, state, delivery) = fixture(true).await;
    let key = enroll(&state).await;
    let uri = "urn:ietf:params:oauth:request_uri:push-resend";
    let pkce = util::sha256_base64url("resend-verifier");
    store_par_request(&state, uri, json!({"client_id": "par-client", "response_type": "code", "redirect_uri": "https://app.example.com/callback", "scope": "openid profile", "state": "resend-state", "nonce": "resend-nonce", "code_challenge": pkce, "code_challenge_method": "S256", "response_mode": "query"})).await;
    let authorize = format!(
        "{}?request_uri={}",
        state.paths.authorize,
        urlencoding::encode(uri)
    );
    let (cookie, old) = pending(app.clone(), &state, &delivery, authorize.clone()).await;
    let req = completion(&old);
    let old_c = state
        .repo
        .get_push_login(
            &"test".into(),
            "par-user",
            old.data_json["challenge_id"].as_str().unwrap(),
        )
        .await
        .unwrap()
        .unwrap();
    let old_nonce = old.data_json["nonce"].as_str().unwrap();
    let old_proofs: Vec<_> = [PushDecision::Approve, PushDecision::Deny]
        .into_iter()
        .map(|decision| {
            let proof = sign(
                &key,
                qid_mfa::push::login_payload(&old_c, old_nonce, decision).unwrap(),
            );
            json!({"realm_id": "test", "user_id": "par-user", "challenge_id": old_c.id,
            "nonce": old_nonce, "decision": decision, "proof": URL_SAFE_NO_PAD.encode(proof)})
        })
        .collect();
    let path = format!("{}/push/resend", state.paths.authorize);
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    refused(&post_json(app.clone(), path.clone(), None, req.clone()).await);
    let wrong_cookie = format!("__Host-qid-oidc-push={}", URL_SAFE_NO_PAD.encode([42; 32]));
    refused(&post_json(app.clone(), path.clone(), Some(&wrong_cookie), req.clone()).await);
    let direct_cookie = cookie.replace("oidc-push", "password-push");
    refused(&post_json(app.clone(), path.clone(), Some(&direct_cookie), req.clone()).await);
    for field in ["realm_id", "user_id", "client_id", "challenge_id"] {
        let mut wrong = req.clone();
        wrong[field] = json!("other");
        refused(&post_json(app.clone(), path.clone(), Some(&cookie), wrong).await);
    }
    assert_eq!(delivery.0.lock().unwrap().len(), 1);
    let response = post_json(app.clone(), path.clone(), Some(&cookie), req.clone()).await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    let response = json_body(response).await;
    let new = delivery.0.lock().unwrap().last().unwrap().clone();
    assert_eq!(
        response["transaction_number"],
        old.data_json["transaction_number"]
    );
    assert_eq!(
        response["transaction_number"],
        new.data_json["transaction_number"]
    );
    assert_eq!(new.data_json["challenge_id"], old.data_json["challenge_id"]);
    assert_eq!(new.data_json["expires_at"], old.data_json["expires_at"]);
    assert_ne!(new.data_json["nonce"], old.data_json["nonce"]);
    for proof in old_proofs {
        refused(
            &post_json(
                app.clone(),
                format!("{}/push/decision", state.paths.authorize),
                None,
                proof,
            )
            .await,
        );
    }
    refused(&finish(app.clone(), &state, Some(&cookie), req.clone()).await);
    refused(&post_form(app.clone(), authorize, LOGIN_FORM).await); // PAR remains one-use
    assert_eq!(
        decide(app.clone(), &state, &key, &new, PushDecision::Approve)
            .await
            .status(),
        StatusCode::NO_CONTENT
    );
    refused(&post_json(app.clone(), path, Some(&cookie), req.clone()).await);
    let response = finish(app.clone(), &state, Some(&cookie), req.clone()).await;
    assert_code_issued(&response);
    let location = redirect_location(&response);
    assert!(location.contains("state=resend-state"));
    let code = extract_query_param(&location, "code").unwrap();
    let stored = state
        .repo
        .get_authorization_code(&util::sha256_base64url(&code))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.nonce.as_deref(), Some("resend-nonce"));
    assert_eq!(stored.code_challenge.as_deref(), Some(pkce.as_str()));
    assert_eq!(stored.code_challenge_method.as_deref(), Some("S256"));
    assert_eq!(stored.amr, vec!["pwd", "push"]);
    refused(&finish(app, &state, Some(&cookie), req).await);
}
