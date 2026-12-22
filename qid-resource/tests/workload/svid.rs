use super::csr::{assert_certificate_lifetime, custom_lifetimes};
use super::*;

#[tokio::test]
async fn fetch_x509_svid_issues_private_key_certificate_and_bundle_from_qid_ca() {
    let (app, state, token) = setup_with_workload_policy(custom_lifetimes()).await;

    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/api/v1/test/spiffe/workload-api/x509-svid?spiffe_id={}",
                    urlencoding::encode(WORKLOAD_SPIFFE_ID)
                ))
                .header(axum::http::header::AUTHORIZATION, &token)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let body = json(response).await;
    let svid = &body["svids"][0];
    assert_eq!(svid["spiffe_id"], WORKLOAD_SPIFFE_ID);
    assert_certificate_lifetime(svid["certificate_chain"][0].as_str().unwrap(), 120);
    assert!(
        svid["private_key"]
            .as_str()
            .unwrap()
            .contains("BEGIN PRIVATE KEY")
    );
    assert!(
        svid["certificate_chain"][0]
            .as_str()
            .unwrap()
            .contains("BEGIN CERTIFICATE")
    );

    assert_svid_chain(
        svid,
        &state.workload_cas["test"].certificate_pem,
        &state.workload_cas["second"].certificate_pem,
    );
    let now = qid_core::util::now_seconds();
    let second_token = state
        .signer
        .sign(&JwtClaims {
            iss: Some("https://second.example".into()),
            sub: Some(WORKLOAD_SPIFFE_ID.into()),
            aud: Some(Audience::single("qid-workload-api")),
            exp: Some((now + 3600) as usize),
            nbf: None,
            iat: Some(now as usize),
            jti: Some("second-svid".into()),
            extra: Default::default(),
        })
        .unwrap();
    let second_response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/second/spiffe/workload-api/x509-svid")
                .header(
                    axum::http::header::AUTHORIZATION,
                    format!("Bearer {second_token}"),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(second_response.status(), StatusCode::OK);
    let second_body = json(second_response).await;
    assert_certificate_lifetime(
        second_body["svids"][0]["certificate_chain"][0]
            .as_str()
            .unwrap(),
        3600,
    );
    assert_svid_chain(
        &second_body["svids"][0],
        &state.workload_cas["second"].certificate_pem,
        &state.workload_cas["test"].certificate_pem,
    );
    let cross_realm = app
        .oneshot(
            Request::builder()
                .uri("/api/v1/second/spiffe/workload-api/x509-svid")
                .header(axum::http::header::AUTHORIZATION, &token)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cross_realm.status(), StatusCode::UNAUTHORIZED);

    let stored = state
        .repo
        .list_workload_certificates(&"test".into(), None)
        .await
        .unwrap();
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].spiffe_id, WORKLOAD_SPIFFE_ID);
    assert_eq!(stored[0].issuer_key_ref, "test-ca");

    let bundle_response = qid_resource::workload_routes()
        .merge(qid_resource::spiffe_routes(&state.config.server.paths))
        .with_state(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/.well-known/spiffe-bundle")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bundle_response.status(), StatusCode::OK);
    let bundle = json(bundle_response).await;
    assert_eq!(
        bundle["bundles"]["id.example.com"],
        serde_json::json!([state.workload_cas["test"].certificate_pem])
    );
    assert_eq!(
        bundle["bundles"]["second.example"],
        serde_json::json!([state.workload_cas["second"].certificate_pem])
    );
    assert!(
        bundle["bundles"]["id.example.com"][0]
            .as_str()
            .unwrap()
            .contains("BEGIN CERTIFICATE")
    );
}
