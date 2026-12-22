use super::super::*;

#[tokio::test]
async fn oid4vci_nonce_endpoint_issues_unpredictable_single_use_nonce() {
    let (app, state, _user, db) = setup_es256_issuer_app().await;

    // Metadata advertises a stable per-issuer nonce endpoint only for jwt_vc_json issuers.
    let metadata_request = Request::builder()
        .method(Method::GET)
        .uri("/.well-known/openid-credential-issuer")
        .body(Body::empty())
        .unwrap();
    let metadata_response = app.clone().oneshot(metadata_request).await.unwrap();
    assert_eq!(metadata_response.status(), StatusCode::OK);
    let metadata_bytes = metadata_response
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    let metadata: serde_json::Value = serde_json::from_slice(&metadata_bytes).unwrap();
    assert_eq!(
        metadata["nonce_endpoint"],
        serde_json::json!("https://id.example.com/vc/v1/nonce")
    );

    // The endpoint is unauthenticated and returns JSON with Cache-Control: no-store.
    let (first, expires_in) = fetch_c_nonce(&app, "/vc/v1/nonce").await;
    assert_eq!(expires_in, qid_vc::OID4VCI_NONCE_TTL_SECONDS);
    assert!(expires_in > 0 && expires_in <= 600);
    let (second, second_expires) = fetch_c_nonce(&app, "/vc/v1/nonce").await;
    assert_eq!(second_expires, qid_vc::OID4VCI_NONCE_TTL_SECONDS);
    assert_ne!(first, second, "c_nonce values must be unpredictable");
    assert!(first.len() >= 16 && second.len() >= 16);

    // Unknown nonce paths fail closed without issuing a nonce.
    let unknown = Request::builder()
        .method(Method::POST)
        .uri("/vc/v1/nonce/unknown-realm-path")
        .body(Body::empty())
        .unwrap();
    let unknown_response = app.clone().oneshot(unknown).await.unwrap();
    assert_eq!(unknown_response.status(), StatusCode::BAD_REQUEST);

    // GET is not the nonce endpoint method.
    let get = Request::builder()
        .method(Method::GET)
        .uri("/vc/v1/nonce")
        .body(Body::empty())
        .unwrap();
    let get_response = app.clone().oneshot(get).await.unwrap();
    assert_ne!(get_response.status(), StatusCode::OK);

    // Keys are scoped to the issuing realm: the same nonce string under a
    // different realm id is a different cache entry.
    assert_ne!(
        qid_vc::oid4vci_nonce_key("test", &first),
        qid_vc::oid4vci_nonce_key("other", &first)
    );
    assert!(
        state
            .shared_cache
            .get(&qid_vc::oid4vci_nonce_key("other", &first))
            .is_none()
    );
    db.close().await;
}
