use super::super::*;

#[tokio::test]
async fn credential_issuer_metadata_advertises_supported_configuration() {
    let (app, _, _, db) = setup().await;
    let request = Request::builder()
        .method(Method::GET)
        .uri("/.well-known/openid-credential-issuer")
        .body(Body::empty())
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();

    assert_eq!(body["credential_issuer"], "https://id.example.com");
    assert_eq!(
        body["credential_configurations_supported"]["qid_identity_sd_jwt"]["scope"],
        "openid qid_identity"
    );
    assert_eq!(
        body["credential_configurations_supported"]["qid_identity_sd_jwt"]["format"],
        "qid_sd_jwt_vc"
    );
    db.close().await;
}

#[tokio::test]
async fn single_realm_metadata_path_matches_exact_issuer_identifier() {
    let (app, state, _, db) = setup().await;
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/.well-known/openid-credential-issuer")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value =
        serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(body["credential_issuer"], "https://id.example.com");
    assert_eq!(
        app.clone()
            .oneshot(
                Request::builder()
                    .uri("/.well-known/openid-credential-issuer/")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );
    drop(app);

    let mut state = Arc::try_unwrap(state).ok().unwrap();
    state.config.realms[0].issuer = "https://id.example.com/credentials/corp//".into();
    state.config.realms[0].display_name = None;
    state.plan = qid_core::plan::RuntimePlan::from_config(&state.config).unwrap();
    let app = qid_vc::vc_routes::<SqlRepository>().with_state(Arc::new(state));
    for (path, expected) in [
        ("/.well-known/openid-credential-issuer", false),
        ("/.well-known/openid-credential-issuer/", false),
        ("/.well-known/openid-credential-issuer/realms/test/", false),
        (
            "/.well-known/openid-credential-issuer/credentials/corp/",
            false,
        ),
        (
            "/.well-known/openid-credential-issuer/credentials/corp//",
            true,
        ),
    ] {
        let response = app
            .clone()
            .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status() == StatusCode::OK, expected, "{path}");
        if expected {
            let body: serde_json::Value =
                serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes())
                    .unwrap();
            assert_eq!(
                body["credential_issuer"],
                "https://id.example.com/credentials/corp//"
            );
            assert_eq!(body["display"][0]["name"], "test");
        }
    }
    db.close().await;
}
