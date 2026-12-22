use super::super::policy::{fallback_bundle_for_realm, load_policy_engine, rebac_scope_for_realm};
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

#[test]
pub(super) fn rebac_scope_uses_the_realm_tenant_and_falls_back_to_the_realm_id() {
    let config = rebac_test_config();
    for (realm, expected) in [
        ("realm-a", "tenant-a"),
        ("realm-b", "realm-b"),
        ("unknown-realm", "unknown-realm"),
    ] {
        assert_eq!(rebac_scope_for_realm(&config, realm), expected, "{realm}");
    }
}

#[test]
pub(super) fn fallback_bundle_uses_realm_default_decision() {
    let config = rebac_test_config();
    let bundle = fallback_bundle_for_realm(&config, "realm-a").unwrap();
    assert!(bundle.rules.is_empty());
    assert_eq!(
        bundle.default_decision,
        qid_policy::Decision::StepUp,
        "realm default must be honored, not silently denied"
    );
    let plain = fallback_bundle_for_realm(&config, "realm-b").unwrap();
    assert_eq!(plain.default_decision, qid_policy::Decision::Deny);
    let unknown = fallback_bundle_for_realm(&config, "unknown-realm").unwrap();
    assert_eq!(unknown.default_decision, qid_policy::Decision::Deny);
    assert!(
        fallback_bundle_for_realm(&config, "realm-c").is_err(),
        "unknown default_decision values must fail loudly"
    );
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
            let engine = load_policy_engine(&state, realm)
                .await
                .expect("engine loads");
            assert_eq!(
                engine.decide(&ctx).await.decision,
                expected,
                "{realm} stays isolated"
            );
        }
    }
}
