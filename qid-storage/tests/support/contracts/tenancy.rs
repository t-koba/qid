//! Tenancy contracts: SSF streams, custom domains, marketplace connectors and usage billing events.

use qid_core::models::{
    CustomDomain, MarketplaceConnector, MarketplaceConnectorType, UsageBillingEvent,
};
use qid_core::tenant::{RealmId, TenantId};
use qid_storage::{SsfStreamRecord, prelude::*};

/// SSF stream IDs are namespaced by realm: same-realm upserts replace the
/// incumbent, while updates and deletes in one realm leave another realm's
/// stream with the same ID unchanged.
pub async fn assert_ssf_stream_realm_ownership<R>(repo: &R)
where
    R: RealmRepository + SsfRepository,
{
    let realm_a = RealmId("realm-ssf-stream-owner-a".to_string());
    repo.create_realm(
        &TenantId("tenant-ssf-stream-owner-a".to_string()),
        &realm_a,
        "https://ssf-stream-owner-a.example.com",
        Some("SSF stream owner A"),
    )
    .await
    .expect("create SSF stream owner A realm failed");
    let realm_b = RealmId("realm-ssf-stream-owner-b".to_string());
    repo.create_realm(
        &TenantId("tenant-ssf-stream-owner-b".to_string()),
        &realm_b,
        "https://ssf-stream-owner-b.example.com",
        Some("SSF stream owner B"),
    )
    .await
    .expect("create SSF stream owner B realm failed");

    let stream_a = SsfStreamRecord {
        outbound_transmission: true,
        realm_id: realm_a.0.clone(),
        stream_id: "shared-stream-id".to_string(),
        delivery_json: serde_json::json!({"url": "https://owner-a.example.com/ssf"}),
        events_requested: vec!["session-revoked".to_string()],
        transmitter_issuer: "https://transmitter.example.com".to_string(),
        transmitter_jwks_json: serde_json::json!({"keys": []}),
        transmitter_alg: "ES256".to_string(),
        audience: "owner-a".to_string(),
        status: "active".to_string(),
        created_at: 1,
        updated_at: 1,
    };
    let stream_b = SsfStreamRecord {
        realm_id: realm_b.0.clone(),
        delivery_json: serde_json::json!({"url": "https://owner-b.example.com/ssf"}),
        audience: "owner-b".to_string(),
        ..stream_a.clone()
    };
    repo.upsert_ssf_stream(&stream_a)
        .await
        .expect("create SSF stream for owner A failed");
    repo.upsert_ssf_stream(&stream_b)
        .await
        .expect("same stream ID in owner B must be independent");

    assert_eq!(
        repo.get_ssf_stream(&realm_a.0, &stream_a.stream_id)
            .await
            .expect("get SSF stream for owner A failed"),
        Some(stream_a.clone()),
        "creating owner B's same-ID stream changed owner A's stream"
    );
    assert_eq!(
        repo.get_ssf_stream(&realm_b.0, &stream_b.stream_id)
            .await
            .expect("get SSF stream for owner B failed"),
        Some(stream_b.clone())
    );

    let updated_a = SsfStreamRecord {
        outbound_transmission: false,
        audience: "owner-a-updated".to_string(),
        status: "disabled".to_string(),
        updated_at: 2,
        ..stream_a.clone()
    };
    repo.upsert_ssf_stream(&updated_a)
        .await
        .expect("same-owner SSF stream upsert failed");
    assert_eq!(
        repo.get_ssf_stream(&realm_a.0, &stream_a.stream_id)
            .await
            .expect("get updated SSF stream for owner A failed"),
        Some(updated_a)
    );
    assert_eq!(
        repo.get_ssf_stream(&realm_b.0, &stream_b.stream_id)
            .await
            .expect("get SSF stream for owner B after owner A update failed"),
        Some(stream_b.clone()),
        "owner A's upsert changed owner B's stream"
    );

    assert!(
        repo.delete_ssf_stream(&realm_a.0, &stream_a.stream_id)
            .await
            .expect("delete SSF stream for owner A failed"),
        "owner A's stream should be deleted"
    );
    assert_eq!(
        repo.get_ssf_stream(&realm_a.0, &stream_a.stream_id)
            .await
            .expect("get deleted SSF stream for owner A failed"),
        None
    );
    assert_eq!(
        repo.get_ssf_stream(&realm_b.0, &stream_b.stream_id)
            .await
            .expect("get SSF stream for owner B after owner A deletion failed"),
        Some(stream_b),
        "owner A's delete removed owner B's stream"
    );
}

/// SSF SET replay identity is scoped by realm and stream, with entries
/// becoming reusable at their expiry boundary.
pub async fn assert_ssf_set_jti_replay_key<R>(repo: &R)
where
    R: RealmRepository + SsfRepository,
{
    let realm_a = RealmId("realm-ssf-jti-owner-a".to_string());
    repo.create_realm(
        &TenantId("tenant-ssf-jti-owner-a".to_string()),
        &realm_a,
        "https://ssf-jti-owner-a.example.com",
        Some("SSF JTI owner A"),
    )
    .await
    .expect("create SSF JTI owner A realm failed");
    let realm_b = RealmId("realm-ssf-jti-owner-b".to_string());
    repo.create_realm(
        &TenantId("tenant-ssf-jti-owner-b".to_string()),
        &realm_b,
        "https://ssf-jti-owner-b.example.com",
        Some("SSF JTI owner B"),
    )
    .await
    .expect("create SSF JTI owner B realm failed");

    let issuer = "https://transmitter.example.com";
    let stream_id = "shared-stream";
    let jti = "shared-jti";
    assert!(
        repo.record_ssf_set_jti(&realm_a.0, issuer, stream_id, jti, 10, 1)
            .await
            .expect("admit initial SSF SET JTI failed")
    );
    assert!(
        !repo
            .record_ssf_set_jti(&realm_a.0, issuer, stream_id, jti, 10, 2)
            .await
            .expect("check exact SSF SET JTI replay failed")
    );

    assert!(
        repo.record_ssf_set_jti(&realm_b.0, issuer, stream_id, jti, 10, 2)
            .await
            .expect("same SSF SET JTI in another realm must be independent")
    );
    assert!(
        repo.record_ssf_set_jti(&realm_a.0, issuer, "other-stream", jti, 10, 2)
            .await
            .expect("same SSF SET JTI in another stream must be independent")
    );

    assert!(
        repo.record_ssf_set_jti(&realm_a.0, issuer, stream_id, jti, 20, 10)
            .await
            .expect("expired SSF SET JTI must be reusable at its expiry boundary")
    );
    assert!(
        !repo
            .record_ssf_set_jti(&realm_a.0, issuer, stream_id, jti, 20, 10)
            .await
            .expect("check replay after SSF SET JTI renewal failed")
    );

    for expires_at in [i64::MAX as u64, u64::MAX] {
        let jti = expires_at.to_string();
        assert!(
            repo.record_ssf_set_jti(&realm_a.0, issuer, stream_id, &jti, expires_at, 20)
                .await
                .expect("admit SSF SET JTI with maximum expiration failed")
        );
        for now in [21, i64::MAX as u64 - 1] {
            assert!(
                !repo
                    .record_ssf_set_jti(&realm_a.0, issuer, stream_id, &jti, expires_at, now)
                    .await
                    .expect("maximum expiration must not re-enable SSF SET JTI replay")
            );
        }
        assert!(
            repo.record_ssf_set_jti(
                &realm_a.0,
                issuer,
                stream_id,
                &jti,
                expires_at,
                i64::MAX as u64
            )
            .await
            .expect("SSF SET JTI expiration must clamp to the maximum signed timestamp")
        );
    }
}

pub async fn assert_custom_domain_tenant_ownership<R>(repo: &R)
where
    R: SaasRepository + RealmRepository,
{
    let tenant_a = "tenant-custom-domain-owner-a";
    let tenant_b = "tenant-custom-domain-owner-b";
    let realm_a = "realm-custom-domain-owner-a";
    let realm_b = "realm-custom-domain-owner-b";
    let realm_a_second = "realm-custom-domain-owner-a-second";
    for (tenant, realm, issuer) in [
        (
            tenant_a,
            realm_a,
            "https://custom-domain-owner-a.example.com",
        ),
        (
            tenant_b,
            realm_b,
            "https://custom-domain-owner-b.example.com",
        ),
        (
            tenant_a,
            realm_a_second,
            "https://custom-domain-owner-a-second.example.com",
        ),
    ] {
        repo.create_realm(
            &TenantId::from(tenant),
            &RealmId::from(realm),
            issuer,
            Some("Custom-domain ownership realm"),
        )
        .await
        .expect("create custom-domain ownership realm failed");
    }

    let domain = CustomDomain {
        id: "custom-domain-owner-shared-id".to_string(),
        tenant_id: tenant_a.to_string(),
        realm_id: realm_a.to_string(),
        hostname: "login.custom-domain-owner-a.example.com".to_string(),
        certificate_ref: "kms://certificates/custom-domain-owner-a".to_string(),
        verified: true,
        verification_status: "active".to_string(),
        dns_challenge_name: Some("_qid.login.custom-domain-owner-a.example.com".to_string()),
        dns_challenge_value: Some("custom-domain-owner-proof".to_string()),
        certificate_expires_at: Some(1_900_000_000),
        certificate_renew_after: Some(1_880_000_000),
        last_verified_at: Some(1_800_000_000),
    };
    repo.store_custom_domain(&domain)
        .await
        .expect("store custom domain failed");
    let mut updated = domain.clone();
    updated.certificate_ref = "kms://certificates/custom-domain-owner-a-renewed".to_string();
    updated.last_verified_at = Some(1_810_000_000);
    repo.store_custom_domain(&updated)
        .await
        .expect("same-tenant custom-domain update failed");
    assert_eq!(
        repo.list_custom_domains(tenant_a)
            .await
            .expect("list updated custom domain failed"),
        vec![updated.clone()]
    );

    let rebinding = CustomDomain {
        realm_id: realm_a_second.to_string(),
        hostname: "login.custom-domain-owner-a-updated.example.com".to_string(),
        certificate_ref: "kms://certificates/custom-domain-owner-a-rebinding".to_string(),
        verified: false,
        verification_status: "pending".to_string(),
        dns_challenge_name: Some(
            "_qid.login.custom-domain-owner-a-updated.example.com".to_string(),
        ),
        dns_challenge_value: Some("custom-domain-owner-updated-proof".to_string()),
        certificate_expires_at: Some(1_920_000_000),
        certificate_renew_after: Some(1_900_000_000),
        last_verified_at: Some(1_820_000_000),
        ..updated.clone()
    };
    repo.store_custom_domain(&rebinding)
        .await
        .expect("same-tenant custom-domain rebinding update failed");
    updated = CustomDomain {
        realm_id: realm_a.to_string(),
        ..rebinding
    };
    assert_eq!(
        repo.list_custom_domains(tenant_a)
            .await
            .expect("list custom domain after rebinding attempt failed"),
        vec![updated.clone()]
    );

    let collision = CustomDomain {
        tenant_id: tenant_b.to_string(),
        realm_id: realm_b.to_string(),
        hostname: "login.custom-domain-owner-b.example.com".to_string(),
        certificate_ref: "kms://certificates/custom-domain-owner-b".to_string(),
        ..updated.clone()
    };
    let error = repo
        .store_custom_domain(&collision)
        .await
        .expect_err("cross-tenant custom-domain ID collision must conflict");
    assert!(
        matches!(error, qid_core::error::QidError::Conflict { .. }),
        "custom-domain ID collision must return Conflict, got {error:?}"
    );
    assert_eq!(
        repo.list_custom_domains(tenant_a)
            .await
            .expect("list incumbent after collision failed"),
        vec![updated.clone()]
    );
    assert!(
        repo.list_custom_domains(tenant_b)
            .await
            .expect("list foreign tenant custom domains failed")
            .is_empty()
    );

    repo.delete_custom_domain(tenant_b, &domain.id)
        .await
        .expect("foreign-tenant custom-domain delete failed");
    assert_eq!(
        repo.list_custom_domains(tenant_a)
            .await
            .expect("list incumbent after foreign-tenant delete failed"),
        vec![updated]
    );
}

/// Marketplace connector IDs are create-only and remain tenant-owned on delete.
pub async fn assert_marketplace_connector_tenant_ownership<R: SaasRepository>(repo: &R) {
    let suffix = ulid::Ulid::new();
    let tenant_a = format!("tenant-marketplace-connector-a-{suffix}");
    let tenant_b = format!("tenant-marketplace-connector-b-{suffix}");
    let connector = MarketplaceConnector {
        id: format!("marketplace-connector-shared-{suffix}"),
        tenant_id: tenant_a.clone(),
        provider: "example-crm".to_string(),
        connector_type: MarketplaceConnectorType::Scim,
        config_json: serde_json::json!({
            "base_url": "https://crm.example.com/scim/v2",
            "token_ref": "kms://secrets/crm-scim-token"
        }),
        enabled: true,
    };
    repo.store_marketplace_connector(&connector)
        .await
        .expect("store marketplace connector failed");
    assert_eq!(
        repo.list_marketplace_connectors(&tenant_a)
            .await
            .expect("list created marketplace connector failed"),
        vec![connector.clone()]
    );

    for tenant in [&tenant_a, &tenant_b] {
        let duplicate = MarketplaceConnector {
            tenant_id: tenant.clone(),
            provider: "changed-crm".to_string(),
            config_json: serde_json::json!({
                "base_url": "https://changed.example.com/scim/v2",
                "token_ref": "kms://secrets/changed-scim-token"
            }),
            enabled: false,
            ..connector.clone()
        };
        let error = repo
            .store_marketplace_connector(&duplicate)
            .await
            .expect_err("same-tenant or cross-tenant marketplace connector ID reuse must conflict");
        assert!(
            matches!(error, qid_core::error::QidError::Conflict { .. }),
            "marketplace connector ID reuse for {tenant} must return Conflict, got {error:?}"
        );
        assert_eq!(
            repo.list_marketplace_connectors(&tenant_a)
                .await
                .expect("list incumbent after connector ID reuse failed"),
            vec![connector.clone()]
        );
        assert!(
            repo.list_marketplace_connectors(&tenant_b)
                .await
                .expect("list foreign tenant marketplace connectors failed")
                .is_empty()
        );
    }

    repo.delete_marketplace_connector(&tenant_b, &connector.id)
        .await
        .expect("foreign-tenant marketplace connector delete failed");
    assert_eq!(
        repo.list_marketplace_connectors(&tenant_a)
            .await
            .expect("list incumbent after foreign-tenant connector delete failed"),
        vec![connector]
    );
}

/// Usage event IDs are globally create-only; idempotency keys are tenant-scoped.
pub async fn assert_usage_billing_event_tenant_ownership<R: SaasRepository>(repo: &R) {
    let suffix = ulid::Ulid::new();
    let tenant_a = format!("tenant-usage-event-a-{suffix}");
    let tenant_b = format!("tenant-usage-event-b-{suffix}");
    let sample_event = |name: &str, occurred_at| UsageBillingEvent {
        id: format!("usage-{name}-{suffix}"),
        tenant_id: tenant_a.clone(),
        meter: "active_users".to_string(),
        quantity: 42,
        occurred_at,
        idempotency_key: format!("{tenant_a}:{name}:{suffix}"),
        dimensions: std::collections::BTreeMap::from([(
            "realm".to_string(),
            "realm-saas".to_string(),
        )]),
    };
    let older = sample_event("a-older", 100);
    let newer = sample_event("z-newer", 200);
    repo.store_usage_billing_event(&older)
        .await
        .expect("store older usage billing event failed");
    repo.store_usage_billing_event(&newer)
        .await
        .expect("store newer usage billing event failed");
    let history = vec![newer.clone(), older];
    assert_eq!(
        repo.list_usage_billing_events(&tenant_a, 10)
            .await
            .expect("list ordered usage history failed"),
        history
    );

    let duplicate_key = UsageBillingEvent {
        idempotency_key: newer.idempotency_key.clone(),
        ..sample_event("duplicate-key", 300)
    };
    let error = repo
        .store_usage_billing_event(&duplicate_key)
        .await
        .expect_err("duplicate tenant idempotency key must be rejected");
    assert!(
        matches!(error, qid_core::error::QidError::Storage { .. }),
        "duplicate tenant idempotency key must return Storage, got {error:?}"
    );
    assert_eq!(
        repo.list_usage_billing_events(&tenant_a, 10)
            .await
            .expect("list usage history after idempotency key reuse failed"),
        history
    );

    let cross_tenant_same_key = UsageBillingEvent {
        id: format!("usage-cross-tenant-same-key-{suffix}"),
        tenant_id: tenant_b.clone(),
        idempotency_key: newer.idempotency_key.clone(),
        occurred_at: 150,
        ..newer.clone()
    };
    repo.store_usage_billing_event(&cross_tenant_same_key)
        .await
        .expect("the same idempotency key should be reusable in another tenant");
    let tenant_b_history = vec![cross_tenant_same_key.clone()];
    assert_eq!(
        repo.list_usage_billing_events(&tenant_a, 10)
            .await
            .expect("list tenant-A history after cross-tenant key reuse failed"),
        history
    );
    assert_eq!(
        repo.list_usage_billing_events(&tenant_b, 10)
            .await
            .expect("list tenant-B history after cross-tenant key reuse failed"),
        tenant_b_history
    );

    let same_tenant_duplicate = UsageBillingEvent {
        quantity: 999,
        ..newer.clone()
    };
    let error = repo
        .store_usage_billing_event(&same_tenant_duplicate)
        .await
        .expect_err("same-tenant usage billing event ID reuse must conflict");
    assert!(
        matches!(error, qid_core::error::QidError::Conflict { .. }),
        "same-tenant usage billing event ID reuse must return Conflict, got {error:?}"
    );
    assert_eq!(
        repo.list_usage_billing_events(&tenant_a, 10)
            .await
            .expect("list usage history after same-tenant ID reuse failed"),
        history
    );

    let cross_tenant_collision = UsageBillingEvent {
        tenant_id: tenant_b.clone(),
        idempotency_key: format!("{tenant_b}:collision:{suffix}"),
        ..same_tenant_duplicate
    };
    let error = repo
        .store_usage_billing_event(&cross_tenant_collision)
        .await
        .expect_err("cross-tenant usage billing event ID reuse must conflict");
    assert!(
        matches!(error, qid_core::error::QidError::Conflict { .. }),
        "cross-tenant usage billing event ID reuse must return Conflict, got {error:?}"
    );
    assert_eq!(
        repo.list_usage_billing_events(&tenant_a, 10)
            .await
            .expect("list incumbent usage history after cross-tenant ID reuse failed"),
        history
    );
    assert_eq!(
        repo.list_usage_billing_events(&tenant_b, 10)
            .await
            .expect("list foreign tenant usage history failed"),
        tenant_b_history
    );
}
