use super::*;

#[tokio::test]
async fn csr_issuance_honors_a_lifetime_over_one_day() {
    use x509_parser::prelude::*;
    // Deployment policy may set X.509 lifetimes above one day; issuance
    // (including the post-signing record validation) must honor it rather
    // than failing on a product-imposed ceiling.
    let (app, _state, token) = setup_with_workload_policy(WorkloadProtocolConfig {
        x509_default_ttl_seconds: 90_000,
        x509_min_ttl_seconds: 60,
        x509_max_ttl_seconds: 172_800,
        ..Default::default()
    })
    .await;
    let (_key, csr) = spoofed_csr();
    let response = post_csr(&app, &token, &csr.pem().unwrap()).await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let body = json(response).await;
    let cert: WorkloadCertificate = serde_json::from_value(body["certificate"].clone()).unwrap();
    assert_eq!(cert.not_after - cert.not_before, 90_000);
    let chain: Vec<_> = Pem::iter_from_buffer(cert.certificate_pem.as_bytes())
        .map(Result::unwrap)
        .collect();
    let (_, leaf) = parse_x509_certificate(&chain[0].contents).unwrap();
    assert_eq!(
        leaf.validity().not_after.timestamp() - leaf.validity().not_before.timestamp(),
        90_000
    );
}

#[tokio::test]
async fn csr_issuance_uses_only_authenticated_identity_and_policy() {
    use x509_parser::{extensions::GeneralName, prelude::*};
    let (app, state, token) = setup_with_workload_ca().await;
    let (key, csr) = spoofed_csr();
    let pem = format!(" \t\r\n{}\n\t ", csr.pem().unwrap());
    let response = post_csr(&app, &token, &pem).await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let body = json(response).await;
    assert_eq!(body.as_object().unwrap().len(), 1);
    assert!(body.get("private_key_pem").is_none());
    assert!(!body.to_string().contains("PRIVATE KEY"));
    let cert: WorkloadCertificate = serde_json::from_value(body["certificate"].clone()).unwrap();
    assert!(cert.id.starts_with("wcert_"));
    assert_eq!(cert.realm_id, "test");
    assert_eq!(cert.workload_id, "workload-api");
    assert_eq!(cert.spiffe_id, WORKLOAD_SPIFFE_ID);
    assert_eq!(
        cert.csr_sha256,
        Some(qid_core::util::sha256_hex(pem.as_bytes()))
    );
    assert_eq!(cert.not_after - cert.not_before, 3600);
    assert_eq!(cert.issued_at, cert.not_before);
    let chain: Vec<_> = Pem::iter_from_buffer(cert.certificate_pem.as_bytes())
        .map(Result::unwrap)
        .collect();
    assert_eq!(chain.len(), 2);
    let (_, leaf) = parse_x509_certificate(&chain[0].contents).unwrap();
    let (_, ca) = parse_x509_certificate(&chain[1].contents).unwrap();
    leaf.verify_signature(Some(ca.public_key())).unwrap();
    assert_eq!(
        leaf.subject()
            .iter_common_name()
            .next()
            .unwrap()
            .as_str()
            .unwrap(),
        WORKLOAD_SPIFFE_ID
    );
    assert_eq!(leaf.subject().iter().count(), 1);
    assert_eq!(
        leaf.subject_alternative_name()
            .unwrap()
            .unwrap()
            .value
            .general_names,
        vec![GeneralName::URI(WORKLOAD_SPIFFE_ID)]
    );
    assert_eq!(leaf.public_key().raw, key.public_key_der());
    assert_eq!(
        cert.public_key_sha256,
        qid_core::util::sha256_hex(leaf.public_key().raw)
    );
    assert_eq!(
        cert.x5t_s256,
        qid_core::util::sha256_hex(&chain[0].contents)
    );
    assert_eq!(
        leaf.validity().not_after.timestamp() - leaf.validity().not_before.timestamp(),
        3600
    );
    assert!(!leaf.is_ca());
    assert!(
        leaf.basic_constraints()
            .unwrap()
            .is_none_or(|ext| !ext.value.ca)
    );
    assert_eq!(leaf.key_usage().unwrap().unwrap().value.flags, 1);
    let eku = leaf.extended_key_usage().unwrap().unwrap().value;
    assert!(eku.client_auth);
    assert!(
        !eku.server_auth
            && !eku.any
            && !eku.code_signing
            && !eku.email_protection
            && !eku.time_stamping
            && !eku.ocsp_signing
            && eku.other.is_empty()
    );
    assert_eq!(cert.issuer_key_ref, "test-ca");
    assert_eq!(
        chain[1].contents,
        x509_parser::pem::parse_x509_pem(state.workload_cas["test"].certificate_pem.as_bytes())
            .unwrap()
            .1
            .contents
    );
    let stored = state
        .repo
        .list_workload_certificates(&"test".into(), Some("workload-api"))
        .await
        .unwrap();
    assert_eq!(stored, vec![cert.clone()]);
    let events = state
        .repo
        .list_audit_events(Some(&"test".into()), 10)
        .await
        .unwrap();
    assert_eq!(events.len(), 1);
    let event = &events[0];
    assert_eq!(event.actor, "workload-api");
    assert_eq!(event.realm_id.as_deref(), Some("test"));
    assert_eq!(event.target_id, cert.id);
    assert_eq!(
        event.metadata_json["csr_sha256"],
        cert.csr_sha256.as_deref().unwrap()
    );
    assert_eq!(event.metadata_json["spiffe_id"], WORKLOAD_SPIFFE_ID);
    assert!(
        !serde_json::to_string(event)
            .unwrap()
            .contains("CERTIFICATE REQUEST")
    );

    state
        .repo
        .create_workload_identity(&WorkloadIdentity {
            id: "workload-other".into(),
            realm_id: "test".into(),
            spiffe_id: "spiffe://prod.example/ns/default/sa/other".into(),
            trust_domain: "prod.example".into(),
            description: None,
            authorities_json: serde_json::Value::Null,
        })
        .await
        .unwrap();
    let mut other_claims = state
        .signer
        .decode_with_aud(token.trim_start_matches("Bearer "), "qid-workload-api")
        .unwrap()
        .claims;
    other_claims.sub = Some("spiffe://prod.example/ns/default/sa/other".into());
    let other_token = format!("Bearer {}", state.signer.sign(&other_claims).unwrap());
    for (realm, caller_token) in [("test", &other_token), ("second", &token)] {
        let response = app
            .clone()
            .oneshot(json_request(
                Method::POST,
                &format!("/api/v1/{realm}/workload-certificates/{}/revoke", cert.id),
                serde_json::json!({"revoked_at": cert.issued_at}).to_string(),
                caller_token,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        let events = state.repo.list_audit_events(None, 10).await.unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].id, event.id);
        assert_eq!(
            state
                .repo
                .list_workload_certificates(&"test".into(), Some("workload-api"))
                .await
                .unwrap(),
            vec![cert.clone()]
        );
    }

    // Each successful request is audited, including repeated timestamp updates.
    let now = qid_core::util::now_seconds();
    let mut previous_hash = event.event_hash.clone();
    for (index, revoked_at) in [now, now + 1].into_iter().enumerate() {
        let response = app
            .clone()
            .oneshot(json_request(
                Method::POST,
                &format!("/api/v1/test/workload-certificates/{}/revoke", cert.id),
                serde_json::json!({"revoked_at": revoked_at}).to_string(),
                &token,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        let events = state.repo.list_audit_events(None, 10).await.unwrap();
        assert_eq!(events.len(), index + 2);
        let event = events
            .iter()
            .find(|event| event.previous_hash == previous_hash)
            .unwrap();
        assert_eq!(event.action, "workload_certificate.revoke");
        assert_eq!(event.actor, "workload-api");
        assert_eq!(event.realm_id.as_deref(), Some("test"));
        assert_eq!(event.target_id, cert.id);
        assert_eq!(event.target_type, "workload_certificate");
        assert_eq!(
            event.reason,
            "Authenticated workload certificate revocation"
        );
        assert_eq!(
            event.metadata_json,
            serde_json::json!({
                "spiffe_id": cert.spiffe_id,
                "public_key_sha256": cert.public_key_sha256,
                "x5t_s256": cert.x5t_s256,
            })
        );
        assert!((now..=qid_core::util::now_seconds()).contains(&event.created_at));
        assert!(event.event_hash.is_some());
        previous_hash = event.event_hash.clone();
        let serialized = serde_json::to_string(event).unwrap();
        for secret in [
            "-----BEGIN",
            "private_key",
            "csr_pem",
            "certificate_pem",
            "test-secret-for-tests",
            token.as_str(),
            pem.as_str(),
            cert.certificate_pem.as_str(),
        ] {
            assert!(!serialized.contains(secret));
        }
    }
    assert!(
        state
            .repo
            .verify_audit_chain(Some(&"test".into()))
            .await
            .unwrap()
            .valid
    );
    let mut revoked = state
        .repo
        .list_workload_certificates(&"test".into(), Some("workload-api"))
        .await
        .unwrap();
    assert_eq!(revoked.remove(0).revoked_at, Some(now + 1));
    state.repo.as_ref().clone().close().await;
}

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

pub(super) fn custom_lifetimes() -> WorkloadProtocolConfig {
    WorkloadProtocolConfig {
        jwt_svid_default_ttl_seconds: 7200,
        jwt_svid_min_ttl_seconds: 90,
        jwt_svid_max_ttl_seconds: 172_800,
        x509_default_ttl_seconds: 120,
        x509_min_ttl_seconds: 10,
        x509_max_ttl_seconds: 7200,
        ..Default::default()
    }
}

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

pub(super) fn assert_certificate_lifetime(pem: &str, expected: u64) {
    let (_, pem) = x509_parser::pem::parse_x509_pem(pem.as_bytes()).unwrap();
    let (_, leaf) = x509_parser::parse_x509_certificate(&pem.contents).unwrap();
    assert_eq!(
        leaf.validity().not_after.timestamp() - leaf.validity().not_before.timestamp(),
        expected as i64
    );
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
