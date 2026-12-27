use super::fixtures::*;
use super::*;

#[tokio::test]
async fn federation_route_returns_signed_entity_statement_jwt() {
    let repo = test_repository("route").await;
    repo.create_realm(
        &"tenant-1".into(),
        &"test".into(),
        "https://id.example.com",
        Some("Test Realm"),
    )
    .await
    .expect("realm creation failed");
    let pair = qid_crypto::jwk::generate_es256("fed-route-test").expect("route ES256 key");
    let signer = Arc::new(
        LocalSigner::from_ec_pem("fed-route-test", pair.private_pem.as_bytes())
            .expect("route ES256 signer"),
    );
    let route_jwks = serde_json::json!({ "keys": [pair.public_jwk] });
    let state = Arc::new(
        SharedState::new(
            test_helpers::test_config(),
            repo,
            signer.clone(),
            route_jwks.clone(),
        )
        .unwrap(),
    );
    let app = federation_routes::<FileRepository>().with_state(state);
    let request = Request::builder()
        .method(Method::GET)
        .uri("/.well-known/openid-federation")
        .body(Body::empty())
        .unwrap();

    let response = app.oneshot(request).await.unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers()["content-type"],
        "application/entity-statement+jwt"
    );
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let token = std::str::from_utf8(&body).unwrap().to_string();
    let anchors = vec![TrustAnchor {
        entity_id: "https://id.example.com".to_string(),
        jwks: Some(route_jwks.clone()),
        ..trust_anchor()
    }];
    let validation = validate_signed_trust_chain(
        "https://id.example.com",
        std::slice::from_ref(&token),
        &anchors,
        util::now_seconds(),
        5,
    )
    .unwrap();
    assert_eq!(validation.trust_anchor, "https://id.example.com");
    // The Entity Configuration publishes the served JWKS as its `jwks`
    // claim so a superior can bind this entity's keys from the EC itself.
    let payload_part = token.split('.').nth(1).unwrap();
    let claims = qid_core::jwt::decode_jwt_json_part(payload_part).unwrap();
    assert_eq!(claims["jwks"], route_jwks);
}

fn signed_trust_chain_validation_request_body(now: u64) -> serde_json::Value {
    // One test key signs every statement here; every statement embeds that
    // key's JWKS as its subject keys and the anchor config binds the same JWKS.
    let (signer, jwks) = es256_issuer("fed-validation-route");
    let mut leaf = leaf_ec();
    let mut about_leaf = intermediate_statement_about_leaf();
    let mut about_intermediate = anchor_statement_about_intermediate();
    let mut anchor = anchor_ec();
    for statement in [
        &mut leaf,
        &mut about_leaf,
        &mut about_intermediate,
        &mut anchor,
    ] {
        statement.iat = now - 10;
        statement.exp = now + 1000;
        statement.jwks = Some(jwks.clone());
    }
    // The leaf mark is issued by the anchor; mint its JWT with the chain key
    // so the route fixture passes signed trust-mark verification.
    leaf.trust_marks[0].trust_mark = mint_trust_mark(
        &signer,
        "https://anchor.example",
        "https://rp.example",
        "https://trust.example/marks/verified",
        now - 10,
        Some(now + 1000),
    );
    let signed_chain = vec![leaf, about_leaf, about_intermediate, anchor]
        .into_iter()
        .map(|statement| sign_entity_statement(&signer, &statement).unwrap())
        .collect::<Vec<_>>();
    serde_json::json!({
        "subject": "https://rp.example",
        "signed_trust_chain": signed_chain,
        "trust_anchors": [{
            "entity_id": "https://anchor.example",
            "jwks": jwks,
            "required_trust_marks": ["https://trust.example/marks/verified"],
            "trusted_trust_mark_issuers": [],
            "allowed_redirect_hosts": ["rp.example"]
        }],
        "now_epoch_seconds": now,
        "actor": "federation-admin",
        "reason": "test federation onboarding"
    })
}

#[tokio::test]
async fn trust_chain_validation_route_validates_signed_chain_and_records_audit() {
    let repo = test_repository("validation-route").await;
    let signer = Arc::new(LocalSigner::from_secret(
        "fed-validation-test",
        b"federation-validation-secret",
    ));
    let mut config = test_helpers::test_config();
    let mut other = config.realms[0].clone();
    other.id = "other".into();
    other.issuer = "https://other.example.com".into();
    other.protocols.federation.transaction_ttl_seconds = 60;
    config.realms.push(other);
    let request_body = signed_trust_chain_validation_request_body(util::now_seconds());
    for _ in 0..2 {
        config.realms.reverse();
        for (depth, expected) in [(2, StatusCode::BAD_REQUEST), (6, StatusCode::OK)] {
            config.server.trust_chain_max_depth = depth;
            let state = Arc::new(
                SharedState::new(
                    config.clone(),
                    repo.clone(),
                    signer.clone(),
                    serde_json::json!({}),
                )
                .unwrap(),
            );
            let app = federation_routes::<FileRepository>().with_state(state);
            let request = Request::builder()
                .method(Method::POST)
                .uri("/federation/v1/trust-chain/validate")
                .header("content-type", "application/json")
                .body(Body::from(request_body.to_string()))
                .unwrap();

            let response = app.oneshot(request).await.unwrap();

            assert_eq!(response.status(), expected);
            let body = response.into_body().collect().await.unwrap().to_bytes();
            let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
            if expected == StatusCode::BAD_REQUEST {
                assert_eq!(body["error"], "trust_chain_too_deep");
                continue;
            }
            assert_eq!(body["validation"]["trust_anchor"], "https://anchor.example");
            assert_eq!(body["validation"]["automatic_client_trust"], true);
        }
    }
    let audit_events = repo
        .list_audit_events(None, 10)
        .await
        .expect("list audit events failed");
    assert_eq!(audit_events.len(), 4);
    let validated: Vec<_> = audit_events
        .iter()
        .filter(|e| e.action == "federation.trust_chain.validate")
        .collect();
    assert_eq!(validated.len(), 2);
    for event in validated {
        assert_eq!(event.actor, "federation-api");
        assert_eq!(
            event.metadata_json["trust_anchor"],
            "https://anchor.example"
        );
    }
}

#[tokio::test]
async fn trust_chain_identical_requests_get_distinct_audit_ids_under_fixed_server_time() {
    let repo = test_repository("trust-chain-dedup").await;
    let signer = Arc::new(LocalSigner::from_secret(
        "fed-dedup-test",
        b"federation-dedup-secret",
    ));
    let state = Arc::new(
        SharedState::new(
            test_helpers::test_config(),
            repo.clone(),
            signer.clone(),
            serde_json::json!({}),
        )
        .unwrap(),
    );
    // One explicitly fixed server timestamp governs both requests.
    let server_now = util::now_seconds();
    let mut request_body = signed_trust_chain_validation_request_body(server_now);
    // The client clock must not govern validation: a stale client timestamp
    // would reject the chain if trusted (statements start at server_now - 10).
    request_body["now_epoch_seconds"] = serde_json::json!(0);
    let first: crate::routes::trust_chain::TrustChainValidationRequest =
        serde_json::from_value(request_body.clone()).expect("valid trust-chain request");
    let second: crate::routes::trust_chain::TrustChainValidationRequest =
        serde_json::from_value(request_body.clone()).expect("valid trust-chain request");

    let response =
        crate::routes::trust_chain::handle_trust_chain_validation(state.clone(), first, server_now)
            .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let first_body: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        first_body["validation"]["trust_anchor"],
        "https://anchor.example"
    );
    assert_eq!(first_body["validation"]["automatic_client_trust"], true);
    let first_id = first_body["audit_event_id"].as_str().unwrap().to_string();

    let response = crate::routes::trust_chain::handle_trust_chain_validation(
        state.clone(),
        second,
        server_now,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let second_body: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        second_body["validation"]["trust_anchor"],
        "https://anchor.example"
    );
    assert_eq!(second_body["validation"]["automatic_client_trust"], true);
    let second_id = second_body["audit_event_id"].as_str().unwrap().to_string();

    assert!(first_id.starts_with("fed_audit_"), "{first_id}");
    assert!(second_id.starts_with("fed_audit_"), "{second_id}");
    assert_ne!(first_id, second_id);

    let audit_events = repo
        .list_audit_events(None, 10)
        .await
        .expect("list audit events failed");
    assert_eq!(audit_events.len(), 2);
    for event in &audit_events {
        assert_eq!(event.action, "federation.trust_chain.validate");
        assert_eq!(event.created_at, server_now);
    }
    let persisted_ids = audit_events
        .iter()
        .map(|event| event.id.clone())
        .collect::<std::collections::HashSet<_>>();
    assert!(persisted_ids.contains(&first_id));
    assert!(persisted_ids.contains(&second_id));
}

struct FailingTrustChainAuditRepo {
    marker: String,
}

#[async_trait]
impl AuditRepository for FailingTrustChainAuditRepo {
    async fn append_audit_event(
        &self,
        _event: &qid_core::models::AuditEvent,
    ) -> qid_core::QidResult<()> {
        Err(qid_core::QidError::Storage {
            message: format!("injected audit failure {}", self.marker),
        })
    }

    async fn list_audit_events(
        &self,
        _realm_id: Option<&qid_core::tenant::RealmId>,
        _limit: usize,
    ) -> qid_core::QidResult<Vec<qid_core::models::AuditEvent>> {
        unreachable!("not used by trust-chain validation")
    }

    async fn count_audit_events(
        &self,
        _realm_id: &qid_core::tenant::RealmId,
    ) -> qid_core::QidResult<u64> {
        unreachable!("not used by trust-chain validation")
    }

    async fn audit_retention_snapshot(
        &self,
        _realm_id: Option<&qid_core::tenant::RealmId>,
    ) -> qid_core::QidResult<Vec<qid_core::models::AuditEvent>> {
        unreachable!("not used by trust-chain validation")
    }

    async fn verify_audit_chain(
        &self,
        _realm_id: Option<&qid_core::tenant::RealmId>,
    ) -> qid_core::QidResult<qid_core::models::AuditChainVerification> {
        unreachable!("not used by trust-chain validation")
    }

    async fn set_audit_retention_config(
        &self,
        _config: &qid_core::models::AuditRetentionConfig,
    ) -> qid_core::QidResult<()> {
        unreachable!("not used by trust-chain validation")
    }

    async fn get_audit_retention_config(
        &self,
        _realm_id: Option<&qid_core::tenant::RealmId>,
    ) -> qid_core::QidResult<Option<qid_core::models::AuditRetentionConfig>> {
        unreachable!("not used by trust-chain validation")
    }

    async fn plan_audit_retention(
        &self,
        _realm_id: Option<&qid_core::tenant::RealmId>,
        _now_epoch: u64,
    ) -> qid_core::QidResult<Option<qid_core::models::AuditRetentionEnforcementPlan>> {
        unreachable!("not used by trust-chain validation")
    }
}

#[tokio::test]
async fn trust_chain_audit_append_failure_returns_safe_500_without_marker() {
    let marker = "SYNTHETIC_AUDIT_MARKER_7f3a9c1e";
    let repo = Arc::new(FailingTrustChainAuditRepo {
        marker: marker.to_string(),
    });

    let probe = qid_core::models::AuditEvent {
        id: "probe".to_string(),
        realm_id: None,
        actor: "federation-api".to_string(),
        action: "federation.trust_chain.validate".to_string(),
        target_type: "federation_trust_chain".to_string(),
        target_id: "https://rp.example".to_string(),
        reason: "probe".to_string(),
        metadata_json: serde_json::json!({}),
        created_at: util::now_seconds(),
        previous_hash: None,
        event_hash: None,
    };
    let forced = repo
        .append_audit_event(&probe)
        .await
        .expect_err("failing audit append must error");
    assert!(
        forced.to_string().contains(marker),
        "synthetic marker must be in the forced audit error"
    );

    let signer = Arc::new(LocalSigner::from_secret(
        "fed-validation-test",
        b"federation-validation-secret",
    ));
    let state = Arc::new(
        SharedState::new(
            test_helpers::test_config(),
            Arc::clone(&repo),
            signer.clone(),
            serde_json::json!({}),
        )
        .unwrap(),
    );
    let now = util::now_seconds();
    let request_body = signed_trust_chain_validation_request_body(now);
    let app = axum::Router::new()
        .route(
            "/federation/v1/trust-chain/validate",
            axum::routing::post(
                crate::routes::trust_chain::validate_trust_chain_endpoint::<
                    FailingTrustChainAuditRepo,
                >,
            ),
        )
        .with_state(state);
    let request = Request::builder()
        .method(Method::POST)
        .uri("/federation/v1/trust-chain/validate")
        .header("content-type", "application/json")
        .body(Body::from(request_body.to_string()))
        .unwrap();

    let response = app.oneshot(request).await.unwrap();

    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(body["error"], "audit_write_failed");
    assert_eq!(
        body["error_description"],
        "failed to record trust-chain audit event"
    );
    assert!(
        body.get("validation").is_none(),
        "audit failure must not return success"
    );
    let serialized = serde_json::to_string(&body).unwrap();
    assert!(
        !serialized.contains(marker),
        "audit diagnostic must not leak into the response"
    );
}
