use super::super::common::*;
use super::*;

#[tokio::test]
async fn token_exchange_rejects_dpop_bound_subject_without_proof() {
    let (app, token_path, _) = setup_with_oauth(|oauth| oauth.dpop.enabled = true).await;
    let subject = mint_dpop_bound_subject(
        app.clone(),
        &token_path,
        &build_dpop_proof("exchange-subject-noproof"),
    )
    .await;
    let response = post_form(
        app,
        &token_path,
        exchange_subject_form(&subject, Some("api")),
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn token_exchange_rejects_dpop_bound_subject_with_different_key() {
    let (app, token_path, _) = setup_with_oauth(|oauth| oauth.dpop.enabled = true).await;
    let subject_proof = build_dpop_proof("exchange-subject-key");
    let subject = mint_dpop_bound_subject(app.clone(), &token_path, &subject_proof).await;
    let generated = generate_es256("exchange-other-key").unwrap();
    let other_key = (generated.private_pem, generated.public_jwk);
    let other_proof = sign_dpop_proof("exchange-other-key-proof", None, &other_key);
    assert_ne!(
        qid_oauth::dpop::dpop_jkt_from_proof(&other_proof).unwrap(),
        qid_oauth::dpop::dpop_jkt_from_proof(&subject_proof).unwrap()
    );

    let request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("DPoP", other_proof)
        .body(Body::from(exchange_subject_form(&subject, Some("api"))))
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn token_exchange_with_matching_dpop_proof_preserves_binding() {
    let (app, token_path, state) = setup_with_oauth(|oauth| oauth.dpop.enabled = true).await;
    let subject_proof = build_dpop_proof("exchange-matching-subject");
    let subject = mint_dpop_bound_subject(app.clone(), &token_path, &subject_proof).await;
    let expected_jkt = qid_oauth::dpop::dpop_jkt_from_proof(&subject_proof).unwrap();

    let request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("DPoP", build_dpop_proof("exchange-matching-request"))
        .body(Body::from(exchange_subject_form(&subject, Some("api"))))
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let json = json_body(response).await;
    assert_eq!(json["token_type"], "DPoP");
    let claims = decode_claims(&state, json["access_token"].as_str().unwrap());
    assert_eq!(
        claims.extra["cnf"],
        serde_json::json!({"jkt": expected_jkt})
    );
    assert_eq!(claims.extra["scope"], "api");
}

#[tokio::test]
async fn token_exchange_allows_unconstrained_subject_to_bind_new_dpop_proof() {
    let (app, token_path, state) = setup_with_oauth(|oauth| oauth.dpop.enabled = true).await;
    let subject = mint_access_token(
        app.clone(),
        &token_path,
        "grant_type=client_credentials&client_id=exchange-client&client_secret=secret&scope=api",
    )
    .await;
    assert!(!decode_claims(&state, &subject).extra.contains_key("cnf"));
    let proof = build_dpop_proof("exchange-unconstrained-proof");
    let expected_jkt = qid_oauth::dpop::dpop_jkt_from_proof(&proof).unwrap();

    let request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("DPoP", proof)
        .body(Body::from(exchange_subject_form(&subject, Some("api"))))
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let json = json_body(response).await;
    assert_eq!(json["token_type"], "DPoP");
    let claims = decode_claims(&state, json["access_token"].as_str().unwrap());
    assert_eq!(
        claims.extra["cnf"],
        serde_json::json!({"jkt": expected_jkt})
    );
}
