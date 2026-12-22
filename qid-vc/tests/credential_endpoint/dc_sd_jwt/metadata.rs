use super::super::*;

#[tokio::test]
async fn dc_sd_jwt_metadata_and_type_document_share_stable_vct() {
    let (app, _, _, db) = setup_es256_issuer_app().await;
    let metadata_request = Request::builder()
        .method(Method::GET)
        .uri("/.well-known/openid-credential-issuer")
        .body(Body::empty())
        .unwrap();
    let metadata_response = app.clone().oneshot(metadata_request).await.unwrap();
    assert_eq!(metadata_response.status(), StatusCode::OK);
    let bytes = metadata_response
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    let metadata: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let config_id = "qid_identity_dc_sd_jwt";
    let config = &metadata["credential_configurations_supported"][config_id];
    assert!(config.is_object(), "dc+sd-jwt config must be advertised");
    assert_eq!(config["format"], "dc+sd-jwt");
    assert_eq!(config["scope"], "qid_identity");
    assert_eq!(
        config["cryptographic_binding_methods_supported"],
        serde_json::json!(["jwk"])
    );
    let signing = config["credential_signing_alg_values_supported"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect::<Vec<_>>();
    assert_eq!(signing, vec!["ES256"]);
    let proof_algs = config["proof_types_supported"]["jwt"]["proof_signing_alg_values_supported"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect::<Vec<_>>();
    for expected in ["ES256", "EdDSA", "RS256"] {
        assert!(proof_algs.contains(&expected));
    }
    let vct = config["vct"].as_str().expect("vct must be advertised");
    assert_eq!(vct, "https://id.example.com/vc/v1/types/qid_identity/v1");
    assert_eq!(vct, qid_vc::dc_sd_jwt_vct("https://id.example.com"));
    assert_eq!(vct, qid_vc::dc_sd_jwt_vct("https://id.example.com/"));
    // OID4VCI: config-top-level vct only; credential_metadata carries claim
    // path/display(name/locale) with no nested vct and no draft sd.
    let credential_metadata = &config["credential_metadata"];
    assert!(
        credential_metadata.get("vct").is_none(),
        "credential_metadata must not nest vct"
    );
    for claim in credential_metadata["claims"].as_array().unwrap() {
        assert!(claim.get("path").is_some());
        assert!(claim.get("mandatory").is_some());
        assert!(
            claim.get("sd").is_none(),
            "OID4VCI credential_metadata must not carry draft sd"
        );
        for display in claim["display"].as_array().unwrap() {
            assert!(display.get("name").is_some());
            assert!(display.get("label").is_none());
        }
    }
    let paths = credential_metadata["claims"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|c| c["path"][0].as_str().map(str::to_string))
        .collect::<Vec<_>>();
    for expected in ["sub", "email", "name", "qid_status"] {
        assert!(paths.contains(&expected.to_string()), "missing {expected}");
    }
    // Type Metadata document shares the same stable vct.
    for uri in [
        "/vc/v1/types/qid_identity/v1",
        "/vc/v1/types/qid_identity/v1/",
    ] {
        let type_request = Request::builder()
            .method(Method::GET)
            .uri(uri)
            .body(Body::empty())
            .unwrap();
        let type_response = app.clone().oneshot(type_request).await.unwrap();
        assert_eq!(type_response.status(), StatusCode::OK);
        let type_bytes = type_response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes();
        let type_doc: serde_json::Value = serde_json::from_slice(&type_bytes).unwrap();
        assert_eq!(type_doc["vct"], vct);
        assert_eq!(type_doc["name"], "Qid Identity");
        assert!(type_doc.get("description").is_some());
        // Draft-28: claim display uses label/locale, never name.
        for claim in type_doc["claims"].as_array().unwrap() {
            assert!(claim.get("path").is_some());
            assert!(claim.get("sd").is_some());
            assert!(claim.get("mandatory").is_some());
            for display in claim["display"].as_array().unwrap() {
                assert!(display.get("label").is_some());
                assert!(display.get("name").is_none());
            }
        }
        let type_paths = type_doc["claims"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|c| c["path"][0].as_str().map(str::to_string))
            .collect::<Vec<_>>();
        assert_eq!(type_paths, paths);
        let by_path = |name: &str| {
            type_doc["claims"]
                .as_array()
                .unwrap()
                .iter()
                .find(|c| c["path"][0] == name)
                .unwrap()
                .clone()
        };
        assert_eq!(by_path("sub")["sd"], "always");
        assert_eq!(by_path("sub")["mandatory"], true);
        assert_eq!(by_path("email")["sd"], "always");
        assert_eq!(by_path("email")["mandatory"], false);
        assert_eq!(by_path("name")["sd"], "always");
        assert_eq!(by_path("name")["mandatory"], false);
        assert_eq!(by_path("qid_status")["sd"], "never");
    }
    // Symmetric issuers must hide the opt-in config while keeping the private one.
    let (sym_app, sym_state, _, sym_db) = setup().await;
    assert_eq!(sym_state.vc_issuer_signers["test"].algorithm(), "HS256");
    let sym_request = Request::builder()
        .method(Method::GET)
        .uri("/.well-known/openid-credential-issuer")
        .body(Body::empty())
        .unwrap();
    let sym_response = sym_app.oneshot(sym_request).await.unwrap();
    assert_eq!(sym_response.status(), StatusCode::OK);
    let sym_bytes = sym_response.into_body().collect().await.unwrap().to_bytes();
    let sym_metadata: serde_json::Value = serde_json::from_slice(&sym_bytes).unwrap();
    assert!(
        sym_metadata["credential_configurations_supported"]
            .get(config_id)
            .is_none()
    );
    assert_eq!(
        sym_metadata["credential_configurations_supported"]["qid_identity_sd_jwt"]["format"],
        "qid_sd_jwt_vc"
    );
    db.close().await;
    sym_db.close().await;
}

#[test]
fn dc_sd_jwt_configuration_uses_no_example_vct() {
    let canonical = qid_vc::dc_sd_jwt_configuration("https://id.example.com", "ES256");
    let serialized = serde_json::to_string(&canonical).unwrap();
    assert!(!serialized.contains("example.com/vc") || serialized.contains("id.example.com/vc"));
    // The canonical builder derives vct from the deployment base URL.
    assert_eq!(
        canonical.vct.as_deref().unwrap(),
        "https://id.example.com/vc/v1/types/qid_identity/v1"
    );
    let default = qid_vc::default_credential_configurations();
    assert!(
        !serde_json::to_string(&default)
            .unwrap()
            .contains("https://example.com"),
        "default helpers must not embed fake example VCTs"
    );
}

#[tokio::test]
async fn http_base_hides_dc_sd_jwt_routes_but_keeps_other_formats() {
    const HTTP_BASE: &str = "http://id.example.com:8080";
    // Start from the ES256 issuer app, then set only the public base to http.
    let (app, state, user, db) = setup_es256_issuer_app().await;
    drop(app);
    let mut state_mut = Arc::try_unwrap(state).ok().expect("exclusive test state");
    state_mut.plan.public_base_url = HTTP_BASE.to_string();
    let state = Arc::new(state_mut);
    let app = Router::new()
        .route(&state.paths.jwks, get(test_jwks))
        .merge(qid_vc::vc_routes::<SqlRepository>())
        .with_state(state.clone());

    // OID4VCI issuer metadata still advertises the standard and private
    // formats, but hides the opt-in dc+sd-jwt configuration on an http base.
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
    let supported = &metadata["credential_configurations_supported"];
    assert!(
        supported.get("qid_identity_dc_sd_jwt").is_none(),
        "http base must not advertise dc+sd-jwt"
    );
    let jwt_vc_json = &supported["qid_identity_jwt_vc_json"];
    assert!(jwt_vc_json.is_object(), "http base retains jwt_vc_json");
    assert_eq!(jwt_vc_json["format"], "jwt_vc_json");
    let signing = jwt_vc_json["credential_signing_alg_values_supported"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|value| value.as_str())
        .collect::<Vec<_>>();
    assert_eq!(signing, vec!["ES256"]);
    let private = &supported["qid_identity_sd_jwt"];
    assert!(private.is_object(), "http base retains private format");
    assert_eq!(private["format"], "qid_sd_jwt_vc");
    // No advertised configuration carries the http Type Metadata URL as a vct;
    // the http base itself remains in operational endpoints (credential,
    // jwks, nonce) and is not treated as a leak.
    assert!(
        !serde_json::to_string(supported)
            .unwrap()
            .contains(&format!("{HTTP_BASE}/vc/v1/types/qid_identity/v1")),
        "http base must not advertise an http vct"
    );

    // Type Metadata is hidden with a sanitized 404, not a 400
    // malformed-client-request, and never reveals the configured base URL.
    for uri in [
        "/vc/v1/types/qid_identity/v1",
        "/vc/v1/types/qid_identity/v1/",
    ] {
        let type_request = Request::builder()
            .method(Method::GET)
            .uri(uri)
            .body(Body::empty())
            .unwrap();
        let type_response = app.clone().oneshot(type_request).await.unwrap();
        assert_eq!(
            type_response.status(),
            StatusCode::NOT_FOUND,
            "http base must hide Type Metadata with 404 for {uri}"
        );
        let type_bytes = type_response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes();
        let type_body: serde_json::Value = serde_json::from_slice(&type_bytes).unwrap();
        assert_eq!(type_body["error"], "invalid_request");
        let raw = serde_json::to_string(&type_body).unwrap();
        assert!(
            !raw.contains(HTTP_BASE),
            "Type Metadata 404 must stay sanitized for {uri}"
        );
        assert!(
            !raw.contains("id.example.com:8080"),
            "Type Metadata 404 must not leak host and port for {uri}"
        );
    }

    // A syntactically valid dc+sd-jwt credential request is rejected before
    // credentials are minted, with a sanitized error that hides the base URL.
    let holder = generate_es256("http-base-dc-sd-jwt-holder").unwrap();
    let stripped_jwk = stripped_public_jwk(&holder.public_jwk);
    let (nonce, _) = fetch_c_nonce(&app, "/vc/v1/nonce").await;
    let proof = sign_standard_proof_with_header_jwk(
        &holder.private_pem,
        stripped_jwk,
        None,
        &serde_json::json!({
            "iss": "vc-client",
            "aud": "https://id.example.com",
            "iat": util::now_seconds(),
            "nonce": nonce,
            "jti": format!("proof-{}", ulid::Ulid::new()),
        }),
    );
    let access_token =
        issue_access_token_with_scopes(&state, &user, &["qid_identity".to_string()]).await;
    let dc_request = Request::builder()
        .method(Method::POST)
        .uri("/vc/v1/credential")
        .header("authorization", format!("Bearer {access_token}"))
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "credential_configuration_id": "qid_identity_dc_sd_jwt",
                "proofs": { "jwt": [proof] }
            })
            .to_string(),
        ))
        .unwrap();
    let dc_response = app.clone().oneshot(dc_request).await.unwrap();
    assert_eq!(
        dc_response.status(),
        StatusCode::BAD_REQUEST,
        "http base must reject dc+sd-jwt issuance"
    );
    let dc_bytes = dc_response.into_body().collect().await.unwrap().to_bytes();
    let dc_body: serde_json::Value = serde_json::from_slice(&dc_bytes).unwrap();
    assert_eq!(dc_body["error"], "invalid_request");
    let dc_raw = serde_json::to_string(&dc_body).unwrap();
    assert!(
        !dc_raw.contains(HTTP_BASE),
        "dc+sd-jwt rejection must stay sanitized"
    );
    assert!(
        !dc_raw.contains("id.example.com:8080"),
        "dc+sd-jwt rejection must not leak host and port"
    );

    // The gate must not disable other formats: jwt_vc_json still issues on
    // the same http base with a fresh nonce.
    let jwt_holder = generate_es256("http-base-jwt-vc-json-holder").unwrap();
    let jwt_stripped = stripped_public_jwk(&jwt_holder.public_jwk);
    let jwt_proof = sign_proof_with_fresh_nonce(
        &app,
        &jwt_holder.private_pem,
        jwt_stripped,
        None,
        serde_json::json!({
            "iss": "vc-client",
            "aud": "https://id.example.com",
            "iat": util::now_seconds(),
            "jti": format!("proof-{}", ulid::Ulid::new()),
        }),
    )
    .await;
    let jwt_request = Request::builder()
        .method(Method::POST)
        .uri("/vc/v1/credential")
        .header("authorization", format!("Bearer {access_token}"))
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "credential_configuration_id": "qid_identity_jwt_vc_json",
                "proofs": { "jwt": [jwt_proof] }
            })
            .to_string(),
        ))
        .unwrap();
    let jwt_response = app.clone().oneshot(jwt_request).await.unwrap();
    assert_eq!(
        jwt_response.status(),
        StatusCode::OK,
        "http base must keep jwt_vc_json issuance working"
    );
    let jwt_bytes = jwt_response.into_body().collect().await.unwrap().to_bytes();
    let jwt_body: serde_json::Value = serde_json::from_slice(&jwt_bytes).unwrap();
    assert!(
        jwt_body["credentials"][0]["credential"].as_str().is_some(),
        "jwt_vc_json credential must be minted on http base"
    );

    db.close().await;
}
