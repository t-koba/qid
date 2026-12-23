use super::*;

#[tokio::test]
async fn jwt_svid_lifetimes_follow_realm_policy() {
    for policy in [WorkloadProtocolConfig::default(), custom_lifetimes()] {
        let (app, state, token) = setup_with_workload_policy(policy.clone()).await;
        for (requested, expected) in [
            (None, policy.jwt_svid_default_ttl_seconds),
            (Some(0), policy.jwt_svid_min_ttl_seconds),
            (Some(1800), 1800),
            (Some(u64::MAX), policy.jwt_svid_max_ttl_seconds),
        ] {
            let ttl = requested
                .map(|ttl| format!("&ttl_seconds={ttl}"))
                .unwrap_or_default();
            let response = app
                .clone()
                .oneshot(json_request(
                    Method::GET,
                    &format!(
                        "/api/v1/test/spiffe/workload-api/jwt-svid?spiffe_id={}&audience=peer{ttl}",
                        urlencoding::encode(WORKLOAD_SPIFFE_ID)
                    ),
                    String::new(),
                    &token,
                ))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let body = json(response).await;
            assert_eq!(body["ttl_seconds"], expected);
            let claims = state
                .signer
                .decode_signature_only(body["token"].as_str().unwrap())
                .unwrap()
                .claims;
            assert_eq!(claims.exp.unwrap() - claims.iat.unwrap(), expected as usize);
            assert_eq!(
                claims.iat.unwrap() as u64,
                body["issued_at"].as_u64().unwrap()
            );
        }
        let mut claims = state
            .signer
            .decode_signature_only(token.strip_prefix("Bearer ").unwrap())
            .unwrap()
            .claims;
        claims.iss = Some("https://second.example".into());
        let second_token = format!("Bearer {}", state.signer.sign(&claims).unwrap());
        let response = app
            .oneshot(json_request(
                Method::GET,
                &format!(
                    "/api/v1/second/spiffe/workload-api/jwt-svid?spiffe_id={}&audience=peer",
                    urlencoding::encode(WORKLOAD_SPIFFE_ID)
                ),
                String::new(),
                &second_token,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(json(response).await["ttl_seconds"], 3600);
    }
}

#[tokio::test]
async fn x509_lifetimes_follow_realm_policy_for_all_issuance_paths() {
    for policy in [WorkloadProtocolConfig::default(), custom_lifetimes()] {
        let (app, state, token) = setup_with_workload_policy(policy.clone()).await;
        for (requested, expected) in [
            (None, policy.x509_default_ttl_seconds),
            (Some(0), policy.x509_min_ttl_seconds),
            (Some(1800), 1800),
            (Some(u64::MAX), policy.x509_max_ttl_seconds),
        ] {
            let mut request =
                serde_json::json!({"workload_id": "workload-api", "spiffe_id": WORKLOAD_SPIFFE_ID});
            if let Some(ttl) = requested {
                request["ttl_seconds"] = ttl.into();
            }
            let response = app
                .clone()
                .oneshot(json_request(
                    Method::POST,
                    "/api/v1/test/workload-certificates",
                    request.to_string(),
                    &token,
                ))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::CREATED);
            let body = json(response).await;
            let cert = &body["certificate"];
            assert_eq!(
                cert["not_after"].as_u64().unwrap() - cert["not_before"].as_u64().unwrap(),
                expected
            );
            assert_certificate_lifetime(cert["certificate_pem"].as_str().unwrap(), expected);
        }
        let (_, csr) = spoofed_csr();
        let response = post_csr(&app, &token, &csr.pem().unwrap()).await;
        assert_eq!(response.status(), StatusCode::CREATED);
        let body = json(response).await;
        assert_certificate_lifetime(
            body["certificate"]["certificate_pem"].as_str().unwrap(),
            policy.x509_default_ttl_seconds,
        );
        let response = app
            .oneshot(json_request(
                Method::GET,
                "/api/v1/test/spiffe/workload-api/x509-svid",
                String::new(),
                &token,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = json(response).await;
        assert_certificate_lifetime(
            body["svids"][0]["certificate_chain"][0].as_str().unwrap(),
            policy.x509_default_ttl_seconds,
        );
        let stored = state
            .repo
            .list_workload_certificates(&"test".into(), None)
            .await
            .unwrap();
        assert_eq!(stored.len(), 6);
    }
}

#[tokio::test]
async fn unrepresentable_jwt_expiry_fails_without_storing_certificates() {
    let (app, state, token) = setup_with_workload_policy(WorkloadProtocolConfig {
        jwt_svid_default_ttl_seconds: u64::MAX,
        jwt_svid_max_ttl_seconds: u64::MAX,
        ..Default::default()
    })
    .await;
    let response = app
        .clone()
        .oneshot(json_request(
            Method::GET,
            &format!(
                "/api/v1/test/spiffe/workload-api/jwt-svid?spiffe_id={}&audience=peer",
                urlencoding::encode(WORKLOAD_SPIFFE_ID)
            ),
            String::new(),
            &token,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(json(response).await.to_string().contains("timestamp"));
    assert!(
        state
            .repo
            .list_workload_certificates(&"test".into(), None)
            .await
            .unwrap()
            .is_empty()
    );
}
