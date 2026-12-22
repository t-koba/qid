use super::*;

#[tokio::test]
async fn issued_certificate_reports_spki_digest_not_a_missing_csr_digest() {
    let (app, state, token) = setup_with_workload_ca().await;
    let response = app
        .oneshot(json_request(
            Method::POST,
            "/api/v1/test/workload-certificates",
            format!(r#"{{"workload_id":"workload-api","spiffe_id":"{WORKLOAD_SPIFFE_ID}"}}"#),
            &token,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);
    let body = json(response).await;
    let certificate = &body["certificate"];
    let private_key = rcgen::KeyPair::from_pem(body["private_key_pem"].as_str().unwrap()).unwrap();
    let expected = qid_core::util::sha256_hex(private_key.public_key_der());
    assert_eq!(certificate["public_key_sha256"], expected);
    assert!(certificate.get("csr_sha256").is_none());
    let stored = state
        .repo
        .list_workload_certificates(&"test".into(), Some("workload-api"))
        .await
        .unwrap();
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].public_key_sha256, expected);
}

#[tokio::test]
async fn workload_certificate_lifecycle_requires_bound_workload_svid() {
    let (app, state, token) = setup().await;
    let workload_id = state
        .repo
        .get_workload_identity_by_spiffe(&"test".into(), WORKLOAD_SPIFFE_ID)
        .await
        .unwrap()
        .unwrap()
        .id;

    let certificate_pem =
        "-----BEGIN CERTIFICATE-----\\nZmFrZS1jZXJ0LWJ5dGVz\\n-----END CERTIFICATE-----";
    let issue_body = format!(
        r#"{{
            "workload_id":"{workload_id}",
            "spiffe_id":"spiffe://prod.example/ns/default/sa/api",
            "serial_number":"01",
            "x5t_s256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "public_key_sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "certificate_pem":"{certificate_pem}",
            "issuer_key_ref":"kms://workload-ca/prod",
            "issued_at":1800000000,
            "not_before":1800000000,
            "not_after":1800003600
        }}"#
    );
    let issue_response = app
        .clone()
        .oneshot(json_request(
            Method::POST,
            "/api/v1/test/workload-certificates",
            issue_body,
            &token,
        ))
        .await
        .unwrap();
    assert_eq!(issue_response.status(), StatusCode::UNPROCESSABLE_ENTITY);

    let certificate_id = "workload-cert-1";
    state
        .repo
        .store_workload_certificate(&WorkloadCertificate {
            id: certificate_id.to_string(),
            realm_id: "test".to_string(),
            workload_id: workload_id.clone(),
            spiffe_id: WORKLOAD_SPIFFE_ID.to_string(),
            serial_number: "01".to_string(),
            x5t_s256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                .to_string(),
            public_key_sha256: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                .to_string(),
            csr_sha256: None,
            certificate_pem: certificate_pem.replace("\\n", "\n"),
            issuer_key_ref: "qid-ca://workload/test".to_string(),
            issued_at: 1_800_000_000,
            not_before: 1_800_000_000,
            not_after: 1_800_003_600,
            revoked_at: None,
        })
        .await
        .expect("store CA-issued workload certificate failed");

    let list_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/api/v1/test/workload-certificates?workload_id={workload_id}"
                ))
                .header(axum::http::header::AUTHORIZATION, &token)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list_response.status(), StatusCode::OK);
    let listed = json(list_response).await;
    let listed_certificate = listed["certificates"]
        .as_array()
        .unwrap()
        .iter()
        .find(|certificate| certificate["id"] == certificate_id)
        .expect("issued certificate missing");
    assert_eq!(listed_certificate["revoked_at"], serde_json::Value::Null);

    let revoke_response = app
        .clone()
        .oneshot(json_request(
            Method::POST,
            &format!("/api/v1/test/workload-certificates/{certificate_id}/revoke"),
            r#"{"revoked_at":1800000100}"#.to_string(),
            &token,
        ))
        .await
        .unwrap();
    assert_eq!(revoke_response.status(), StatusCode::NO_CONTENT);

    let list_response = app
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/api/v1/test/workload-certificates?workload_id={workload_id}"
                ))
                .header(axum::http::header::AUTHORIZATION, &token)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let listed = json(list_response).await;
    let listed_certificate = listed["certificates"]
        .as_array()
        .unwrap()
        .iter()
        .find(|certificate| certificate["id"] == certificate_id)
        .expect("revoked certificate missing");
    assert_eq!(listed_certificate["revoked_at"], 1_800_000_100);
}

#[tokio::test]
async fn workload_certificate_access_does_not_follow_reused_record_id() {
    let (app, state, _) = setup().await;
    let workload_id = "workload-api";
    let certificate_id = "workload-retained-cert";
    let certificate = WorkloadCertificate {
        id: certificate_id.to_string(),
        realm_id: "test".to_string(),
        workload_id: workload_id.to_string(),
        spiffe_id: WORKLOAD_SPIFFE_ID.to_string(),
        serial_number: "01".to_string(),
        x5t_s256: "a".repeat(64),
        public_key_sha256: "b".repeat(64),
        csr_sha256: None,
        certificate_pem: "-----BEGIN CERTIFICATE-----\\nZmFrZQ==\\n-----END CERTIFICATE-----"
            .to_string(),
        issuer_key_ref: "qid-ca://workload/test".to_string(),
        issued_at: 1_800_000_000,
        not_before: 1_800_000_000,
        not_after: 1_800_003_600,
        revoked_at: None,
    };
    state
        .repo
        .store_workload_certificate(&certificate)
        .await
        .unwrap();
    state
        .repo
        .delete_workload_identity(&"test".into(), workload_id)
        .await
        .unwrap();
    let replacement_spiffe = "spiffe://prod.example/ns/default/sa/reassigned";
    state
        .repo
        .create_workload_identity(&WorkloadIdentity {
            id: workload_id.to_string(),
            realm_id: "test".to_string(),
            spiffe_id: replacement_spiffe.to_string(),
            trust_domain: "prod.example".to_string(),
            description: Some("Reassigned workload".to_string()),
            authorities_json: serde_json::Value::Null,
        })
        .await
        .unwrap();
    let now = qid_core::util::now_seconds();
    let token = state
        .signer
        .sign(&JwtClaims {
            iss: Some("https://id.example.com".to_string()),
            sub: Some(replacement_spiffe.to_string()),
            aud: Some(Audience::single("qid-workload-api".to_string())),
            exp: Some((now + 3600) as usize),
            nbf: Some((now - 10) as usize),
            iat: Some(now as usize),
            jti: Some("workload-reassigned-svid".to_string()),
            extra: std::collections::HashMap::new(),
        })
        .unwrap();
    let token = format!("Bearer {token}");
    let listed = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/api/v1/test/workload-certificates?workload_id={workload_id}"
                ))
                .header(axum::http::header::AUTHORIZATION, &token)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(listed.status(), StatusCode::OK);
    assert!(
        json(listed).await["certificates"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    let revoked = app
        .oneshot(json_request(
            Method::POST,
            &format!("/api/v1/test/workload-certificates/{certificate_id}/revoke"),
            r#"{"revoked_at":1800000100}"#.to_string(),
            &token,
        ))
        .await
        .unwrap();
    assert_eq!(revoked.status(), StatusCode::UNAUTHORIZED);
    let retained = state
        .repo
        .list_workload_certificates(&"test".into(), None)
        .await
        .unwrap();
    assert_eq!(retained, vec![certificate]);
    assert!(
        state
            .repo
            .list_audit_events(None, 10)
            .await
            .unwrap()
            .is_empty()
    );
}
