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
