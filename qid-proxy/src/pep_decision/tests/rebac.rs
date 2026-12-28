use super::super::policy::load_effective_policy;
use super::*;

pub(super) fn rebac_test_config() -> QidConfig {
    serde_json::from_value(serde_json::json!({
        "server": {"listen": "127.0.0.1:1", "public_base_url": "https://proxy.example.com"},
        "realms": [
            {"id": "realm-a", "issuer": "https://proxy.example.com/realm-a", "tenant_id": "tenant-a",
             "policy": {"default_decision": "step_up"}},
            {"id": "realm-b", "issuer": "https://proxy.example.com/realm-b"},
            {"id": "realm-c", "issuer": "https://proxy.example.com/realm-c",
             "policy": {"default_decision": "bogus"}}
        ]
    }))
    .expect("test config must deserialize")
}

#[tokio::test]
pub(super) async fn rebac_tenant_tuples_drive_pep_decisions_without_cross_tenant_leak() {
    let config = rebac_test_config();
    let store = temp_file_repository().await;
    let repo = store.repo.clone();

    repo.create_realm(
        &qid_core::tenant::TenantId::from("tenant-a"),
        &qid_core::tenant::RealmId::from("realm-a"),
        "https://proxy.example.com/realm-a",
        None,
    )
    .await
    .expect("explicitly scoped realm stored");
    repo.create_realm(
        &qid_core::tenant::TenantId::from("default"),
        &qid_core::tenant::RealmId::from("realm-b"),
        "https://proxy.example.com/realm-b",
        None,
    )
    .await
    .expect("implicit realm stored under default tenant");

    // Tuple as stored by the tenant-scoped admin API (`{tenant}::{namespace}`).
    qid_iga::write_tuples(
        &repo,
        &[qid_core::models::RelationshipTuple {
            namespace: "tenant-a::document".to_string(),
            object_id: "doc-1".to_string(),
            relation: "viewer".to_string(),
            subject_namespace: "tenant-a::user".to_string(),
            subject_id: "alice".to_string(),
            subject_relation: String::new(),
            created_at_epoch_seconds: qid_core::util::now_seconds(),
        }],
    )
    .await
    .expect("relationship tuple write");

    // Same unscoped ReBAC allow rule for both realms; only the tenant scope differs.
    let compiled = serde_json::json!({
        "version": "1",
        "default_decision": "deny",
        "rules": [{
            "name": "rebac-viewer",
            "type": "allow",
            "action": "*",
            "expression": {
                "namespace": "document",
                "object_id": "doc-1",
                "relation": "viewer",
                "subject_namespace": "user"
            }
        }]
    });
    for (realm_id, id) in [("realm-a", "bundle-a"), ("realm-b", "bundle-b")] {
        repo.create_policy_bundle(&qid_core::models::PolicyBundle {
            id: id.to_string(),
            realm_id: realm_id.to_string(),
            name: "rebac-bundle".to_string(),
            source_hash: "sha256:test".to_string(),
            compiled_json: compiled.clone(),
            version: 1,
            active: true,
        })
        .await
        .expect("policy bundle stored");
    }

    let signer = Arc::new(qid_crypto::LocalSigner::from_secret(
        "test",
        b"test-secret-for-rebac-tenant-isolation",
    ));
    let state = SharedState::new(config, Arc::new(repo), signer, serde_json::json!({}))
        .expect("shared state");

    let ctx = PolicyContext {
        subject_id: Some("alice".to_string()),
        resource_action: Some("document.read".to_string()),
        ..PolicyContext::default()
    };

    // Both the cold DB path and the cached path must attach the evaluator.
    for realm in ["realm-a", "realm-b"] {
        let expected = if realm == "realm-a" {
            Decision::Allow
        } else {
            Decision::Deny
        };
        for _ in 0..2 {
            let snapshot = load_effective_policy(&state, realm)
                .await
                .expect("policy loads");
            assert_eq!(
                snapshot.engine.decide(&ctx).await.decision,
                expected,
                "{realm} stays isolated"
            );
        }
    }
}

#[tokio::test]
pub(super) async fn pep_decisions_use_per_realm_revisions_and_cached_fallbacks() {
    let config: QidConfig = serde_json::from_value(serde_json::json!({
        "server": {"listen": "127.0.0.1:1", "public_base_url": "https://proxy.example.com"},
        "realms": [
            {"id": "realm-a", "issuer": "https://proxy.example.com/realm-a", "tenant_id": "tenant-a"},
            {"id": "realm-b", "issuer": "https://proxy.example.com/realm-b", "tenant_id": "tenant-b",
             "policy": {"default_decision": "step_up"}}
        ]
    }))
    .expect("test config must deserialize");
    let store = temp_file_repository().await;
    store
        .repo
        .create_realm(
            &qid_core::tenant::TenantId::from("tenant-a"),
            &qid_core::tenant::RealmId::from("realm-a"),
            "https://proxy.example.com/realm-a",
            None,
        )
        .await
        .expect("realm A binding stored");
    store
        .repo
        .create_realm(
            &qid_core::tenant::TenantId::from("tenant-b"),
            &qid_core::tenant::RealmId::from("realm-b"),
            "https://proxy.example.com/realm-b",
            None,
        )
        .await
        .expect("realm B binding stored");
    store
        .repo
        .create_policy_bundle(&qid_core::models::PolicyBundle {
            id: "bundle-a".to_string(),
            realm_id: "realm-a".to_string(),
            name: "bundle-a".to_string(),
            source_hash: "sha256:test".to_string(),
            compiled_json: serde_json::json!({
                "version": "1",
                "default_decision": "allow",
                "rules": []
            }),
            version: 1,
            active: true,
        })
        .await
        .expect("policy bundle stored");
    let signer = Arc::new(qid_crypto::LocalSigner::from_secret(
        "test",
        b"test-secret-for-per-realm-policy-revisions",
    ));
    let state = SharedState::new(
        config,
        Arc::new(store.repo.clone()),
        signer,
        serde_json::json!({}),
    )
    .expect("shared state");

    let mut req_a = request();
    req_a.adapter_realm_id = Some("realm-a".to_string());
    req_a.adapter_tenant_id = Some("tenant-a".to_string());
    let mut req_b = request();
    req_b.adapter_realm_id = Some("realm-b".to_string());
    req_b.adapter_tenant_id = Some("tenant-b".to_string());
    req_b.adapter_capabilities.insert("challenge".to_string());

    let a1 = do_check(&state, &req_a).await.expect("realm A decision");
    let b1 = do_check(&state, &req_b)
        .await
        .expect("realm B fallback decision");
    let a2 = do_check(&state, &req_a)
        .await
        .expect("realm A cached decision");
    let b2 = do_check(&state, &req_b)
        .await
        .expect("realm B cached fallback decision");

    assert_eq!(a1.decision, "allow");
    assert_eq!(
        b1.decision, "challenge",
        "step_up reaches the wire as challenge"
    );
    assert!(!a1.policy_revision.is_empty());
    assert!(!b1.policy_revision.is_empty());
    assert_ne!(a1.policy_revision, b1.policy_revision);
    assert_eq!(a1.policy_revision, a2.policy_revision);
    assert_eq!(b1.policy_revision, b2.policy_revision);
    assert_eq!(b2.decision, "challenge");
}

#[tokio::test]
pub(super) async fn implicit_realm_uses_stored_default_tenant_for_admin_written_policy_tuples() {
    use axum::{
        body::Body,
        http::{Method, Request, StatusCode},
    };
    use qid_core::{
        models::{Admin, AdminElevation, PolicyBundle, Session, User},
        tenant::{RealmId, TenantId},
    };
    use tower::ServiceExt;

    let config: QidConfig = serde_json::from_value(serde_json::json!({
        "server": {"listen": "127.0.0.1:1", "public_base_url": "https://proxy.example.com"},
        "realms": [{
            "id": "ordinary-realm",
            "issuer": "https://proxy.example.com/ordinary-realm",
            "policy": {
                "bundles": [{"name": "rebac", "source": "policy.json"}]
            }
        }]
    }))
    .expect("realm without explicit tenant config");
    assert!(config.realms[0].tenant_id.is_none());
    let store = temp_file_repository().await;
    let repo = &store.repo;
    repo.create_realm(
        &TenantId::from("default"),
        &RealmId::from("ordinary-realm"),
        "https://proxy.example.com/ordinary-realm",
        None,
    )
    .await
    .expect("configured-state default tenant binding");

    let now = qid_core::util::now_seconds();
    let admin = Admin {
        id: "default-admin".to_string(),
        tenant_id: "default".to_string(),
        subject: "operator".to_string(),
        roles: vec!["security.admin".to_string()],
        created_at: now,
    };
    repo.create_user(&User {
        id: admin.subject.clone(),
        realm_id: "ordinary-realm".to_string(),
        email: Some("operator@example.com".to_string()),
        email_verified: true,
        display_name: None,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    })
    .await
    .expect("admin user");
    repo.create_session(&Session {
        id: "source-session".to_string(),
        realm_id: "ordinary-realm".to_string(),
        user_id: admin.subject.clone(),
        auth_time: now,
        acr: Some("phr".to_string()),
        amr: vec!["webauthn".to_string()],
        idle_expires_at: now + 600,
        absolute_expires_at: now + 600,
        revoked: false,
        created_at: now,
        cnf: None,
    })
    .await
    .expect("source session");
    repo.upsert_admin(&admin).await.expect("admin binding");
    repo.store_admin_elevation(&AdminElevation {
        id: "elevated-admin-session".to_string(),
        tenant_id: "default".to_string(),
        admin_id: admin.id.clone(),
        source_session_id: Some("source-session".to_string()),
        acr: Some("phr".to_string()),
        amr: vec!["webauthn".to_string()],
        elevation_expires_at: now + 300,
        created_at: now,
    })
    .await
    .expect("admin elevation");

    let compiled = serde_json::json!({
        "version": "1",
        "default_decision": "deny",
        "rules": [{
            "name": "default-tenant-viewer",
            "type": "allow",
            "action": "document.read",
            "expression": {
                "namespace": "document",
                "object_id": "doc-1",
                "relation": "viewer",
                "subject_namespace": "user"
            }
        }]
    });
    repo.create_policy_bundle(&PolicyBundle {
        id: "ordinary-realm:rebac".to_string(),
        realm_id: "ordinary-realm".to_string(),
        name: "rebac".to_string(),
        source_hash: "sha256:test".to_string(),
        compiled_json: compiled,
        version: 1,
        active: true,
    })
    .await
    .expect("active ReBAC policy");

    let state = Arc::new(
        SharedState::new(
            config,
            Arc::new(repo.clone()),
            Arc::new(qid_crypto::LocalSigner::from_secret(
                "test",
                b"test-secret-for-default-tenant-rebac",
            )),
            serde_json::json!({}),
        )
        .expect("shared state"),
    );
    let app = qid_iga::iga_routes().with_state(state.clone());
    let write = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/iga/v1/rebac/tuples")
                .header("content-type", "application/json")
                .header("x-qid-admin-session-id", "elevated-admin-session")
                .body(Body::from(
                    serde_json::json!({
                        "tuples": [{
                            "namespace": "document",
                            "object_id": "doc-1",
                            "relation": "viewer",
                            "subject_namespace": "user",
                            "subject_id": "alice",
                            "subject_relation": ""
                        }]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(write.status(), StatusCode::OK);
    let stored = repo
        .list_relationship_tuples_bounded("default::document", "doc-1", Some("viewer"), 10)
        .await
        .expect("tenant-scoped tuple");
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].namespace, "default::document");

    let first = load_effective_policy(&state, "ordinary-realm")
        .await
        .expect("effective policy with stored default tenant");
    assert_eq!(first.rebac_scope, "default");
    let context = PolicyContext {
        subject_id: Some("alice".to_string()),
        resource_action: Some("document.read".to_string()),
        ..PolicyContext::default()
    };
    assert_eq!(
        first.engine.decide(&context).await.decision,
        Decision::Allow
    );
    // Exercise the cached route as well; it must preserve the authoritative scope.
    let cached = load_effective_policy(&state, "ordinary-realm")
        .await
        .expect("cached effective policy");
    assert_eq!(cached.rebac_scope, "default");
    assert_eq!(
        cached.engine.decide(&context).await.decision,
        Decision::Allow
    );
}
