use super::*;

#[tokio::test]
async fn csr_route_rejects_invalid_envelopes_and_signatures_without_storage_or_audit() {
    use base64::Engine;
    let (app, state, token) = setup_with_workload_ca().await;
    let (_, csr) = spoofed_csr();
    let pem = csr.pem().unwrap();
    let encode = |der: &[u8]| {
        format!(
            "-----BEGIN CERTIFICATE REQUEST-----\n{}\n-----END CERTIFICATE REQUEST-----\n",
            base64::engine::general_purpose::STANDARD.encode(der)
        )
    };
    let mut bad_signature = csr.der().to_vec();
    *bad_signature.last_mut().unwrap() ^= 1;
    let mut trailing_der = csr.der().to_vec();
    trailing_der.extend_from_slice(&[0, 0]);
    let doubled_der = [csr.der().as_ref(), csr.der().as_ref()].concat();
    let invalid = vec![
        String::new(),
        "not PEM".into(),
        format!("prefix{pem}"),
        format!("{pem}suffix"),
        format!("{pem}{pem}"),
        format!("-----BEGIN CERTIFICATE REQUEST-----\n{pem}"),
        pem.replace("CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST"),
        pem.replace("CERTIFICATE REQUEST", "CERTIFICATE"),
        format!("\u{a0}{pem}"),
        format!("{pem}\u{a0}"),
        "-----BEGIN CERTIFICATE REQUEST-----\n!!!!\n-----END CERTIFICATE REQUEST-----".into(),
        encode(b"invalid DER"),
        encode(&trailing_der),
        encode(&doubled_der),
        encode(&bad_signature),
        pem.replace(
            "-----END CERTIFICATE REQUEST-----",
            "-----END CERTIFICATE REQUEST-----garbage",
        ),
    ];
    for (index, pem) in invalid.iter().enumerate() {
        let response = post_csr(&app, &token, pem).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "case {index}");
        let body = json(response).await;
        assert_eq!(
            body,
            serde_json::json!({"error": "bad request: invalid workload CSR"}),
            "case {index}"
        );
    }
    for field in ["workload_id", "spiffe_id", "ttl_seconds", "id"] {
        let mut body = serde_json::json!({"csr_pem": pem});
        body[field] = "spoofed".into();
        let response = app
            .clone()
            .oneshot(json_request(
                Method::POST,
                CSR_ROUTE,
                body.to_string(),
                &token,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }
    assert!(
        state
            .repo
            .list_workload_certificates(&"test".into(), None)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        state
            .repo
            .list_audit_events(Some(&"test".into()), 10)
            .await
            .unwrap()
            .is_empty()
    );
    state.repo.as_ref().clone().close().await;
}

#[tokio::test]
async fn csr_route_requires_workload_authentication_and_realm_ca() {
    let (app, state, token) = setup_with_workload_ca().await;
    let (_, csr) = spoofed_csr();
    let pem = csr.pem().unwrap();
    let request = Request::builder()
        .method(Method::POST)
        .uri(CSR_ROUTE)
        .header("content-type", "application/json")
        .body(Body::from(serde_json::json!({"csr_pem": pem}).to_string()))
        .unwrap();
    assert_eq!(
        app.clone().oneshot(request).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
    let mut claims = state
        .signer
        .decode_with_aud(token.strip_prefix("Bearer ").unwrap(), "qid-workload-api")
        .unwrap()
        .claims;
    claims.sub = Some("spiffe://prod.example/unregistered".into());
    let unregistered = format!("Bearer {}", state.signer.sign(&claims).unwrap());
    assert_eq!(
        post_csr(&app, &unregistered, &pem).await.status(),
        StatusCode::UNAUTHORIZED
    );
    let provisioning = provisioning_token(&state, WORKLOAD_SPIFFE_ID, "test", "tenant-1");
    assert_eq!(
        post_csr(&app, &provisioning, &pem).await.status(),
        StatusCode::UNAUTHORIZED
    );
    let response = app
        .clone()
        .oneshot(json_request(
            Method::POST,
            "/api/v1/second/workload-certificates/csr",
            serde_json::json!({"csr_pem": pem}).to_string(),
            &token,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    state.repo.as_ref().clone().close().await;
    let (app, state, token) = setup().await;
    assert_eq!(
        post_csr(&app, &token, &pem).await.status(),
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert!(
        state
            .repo
            .list_workload_certificates(&"test".into(), None)
            .await
            .unwrap()
            .is_empty()
    );
    state.repo.as_ref().clone().close().await;
}

#[tokio::test]
async fn csr_route_enforces_exact_byte_limit_and_zero_disables() {
    let (_, csr) = spoofed_csr();
    let pem = csr.pem().unwrap();
    for (limit, expected) in [
        (pem.len(), StatusCode::CREATED),
        (pem.len() - 1, StatusCode::BAD_REQUEST),
        (0, StatusCode::BAD_REQUEST),
    ] {
        let (app, state, token) = setup_with_workload_ca_limit(limit).await;
        let response = post_csr(&app, &token, &pem).await;
        assert_eq!(response.status(), expected, "limit {limit}");
        state.repo.as_ref().clone().close().await;
    }
}
