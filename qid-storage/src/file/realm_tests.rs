use super::persistence_tests::{
    TestFile, assert_pending, complete, fail_next_flush, pause_after_rename, pause_next_write,
};
use super::*;
use serde_json::Value;

const RETAINED: &[&str] = &[
    "audit_events",
    "audit_retention_configs",
    "siem_deliveries",
    "marketplace_connectors",
    "relationship_tuples",
];

#[test]
fn legacy_scim_device_record_defaults_active_without_losing_optional_fields() {
    let legacy = fixture("realm")["scim_devices"]["realm-record"].clone();
    let device: ScimDeviceRecord = serde_json::from_value(legacy).unwrap();
    assert!(device.active);
    assert_eq!(device.display_name.as_deref(), Some("test"));
    assert_eq!(device.external_id, None);
    assert_eq!(device.mud_url, None);
    assert_eq!(device.manufacturer, None);
}

fn fixture(realm: &str) -> Value {
    fn replace_values(value: &mut Value, realm: &str) {
        match value {
            Value::String(text) => *text = text.replace("realm", realm),
            Value::Object(fields) => {
                for value in fields.values_mut() {
                    replace_values(value, realm);
                }
            }
            Value::Array(values) => {
                for value in values {
                    replace_values(value, realm);
                }
            }
            _ => {}
        }
    }
    let mut fixture: Value =
        serde_json::from_str(include_str!("../../tests/fixtures/realm_store.json")).unwrap();
    for records in fixture.as_object_mut().unwrap().values_mut() {
        if let Value::Object(entries) = records {
            *entries = std::mem::take(entries)
                .into_iter()
                .map(|(key, mut value)| {
                    replace_values(&mut value, realm);
                    (key.replace("realm", realm), value)
                })
                .collect();
        } else {
            replace_values(records, realm);
        }
    }
    fixture
}

#[test]
fn legacy_workload_csr_digest_deserializes_as_public_key_digest() {
    let legacy = fixture("realm")["workload_certificates"]["realm-record"].clone();
    let certificate: qid_core::models::WorkloadCertificate =
        serde_json::from_value(legacy).expect("read legacy workload certificate");
    assert_eq!(certificate.public_key_sha256, "test");
    assert_eq!(certificate.csr_sha256, None);
    let serialized = serde_json::to_value(certificate).expect("write current workload certificate");
    assert_eq!(serialized["public_key_sha256"], "test");
    assert!(serialized.get("csr_sha256").is_none());
}

#[tokio::test]
async fn legacy_workload_digest_survives_file_rewrite_and_reopen() {
    let (file, repo) = TestFile::new().await;
    drop(repo);
    let mut legacy = serde_json::to_value(Store::default()).unwrap();
    merge(&mut legacy, fixture("realm"), false);
    let legacy_path = file.0.with_added_extension("legacy.json");
    std::fs::write(&legacy_path, serde_json::to_vec(&legacy).unwrap()).unwrap();
    migrate_legacy_file_store(&legacy_path, &file.0).unwrap();
    let repo = file.reopen().await;
    let certificates = repo
        .list_workload_certificates(&RealmId::from("realm"), None)
        .await
        .unwrap();
    assert_eq!(certificates.len(), 1);
    assert_eq!(certificates[0].public_key_sha256, "test");
    assert_eq!(certificates[0].csr_sha256, None);
    drop(repo);
    let persisted: Value = serde_json::from_slice(&std::fs::read(&file.0).unwrap()).unwrap();
    let record = &persisted["store"]["workload_certificates"]["realm-record"];
    assert_eq!(record["public_key_sha256"], "test");
    assert!(record.get("csr_sha256").is_none());
    let reopened = file.reopen().await;
    assert_eq!(
        reopened
            .list_workload_certificates(&RealmId::from("realm"), None)
            .await
            .unwrap(),
        certificates
    );
}

fn merge(store: &mut Value, fixture: Value, only_retained: bool) {
    for (field, value) in fixture.as_object().unwrap() {
        if only_retained && !RETAINED.contains(&field.as_str()) {
            continue;
        }
        match value {
            Value::Object(entries) => store[field]
                .as_object_mut()
                .unwrap()
                .extend(entries.clone()),
            Value::Array(entries) => store[field].as_array_mut().unwrap().extend(entries.clone()),
            _ => panic!("unexpected fixture field {field}"),
        }
    }
}

fn seeded_store(deleted: bool) -> Store {
    let mut value = serde_json::to_value(Store::default()).unwrap();
    merge(&mut value, fixture("realm-peer"), false);
    merge(&mut value, fixture("realm"), deleted);
    let mut store: Store = serde_json::from_value(value).unwrap();
    rekey_records(
        &mut store.ciam_profiles,
        |p| scoped_record_key(&p.realm_id, &p.user_id),
        "CIAM progressive profile owners",
    )
    .unwrap();
    rekey_records(
        &mut store.audit_retention_configs,
        |c| crate::domain::audit_retention_stream_id(c.realm_id.as_deref()),
        "audit retention streams",
    )
    .unwrap();
    rekey_records(
        &mut store.iga_entitlements,
        |e| scoped_record_key(&e.tenant_id, &e.id),
        "IGA entitlement owners",
    )
    .unwrap();
    rekey_records(
        &mut store.iga_access_packages,
        |p| scoped_record_key(&p.tenant_id, &p.id),
        "IGA access package owners",
    )
    .unwrap();
    // Non-user tokens outside the deleted realm have no user ownership link.
    for subject in ["service", "workload"] {
        let mut token = store.access_tokens["realm-peer-record"].clone();
        token.jti = subject.into();
        token.user_id = subject.into();
        token.family_id = None;
        store.access_tokens.insert(subject.into(), token);
    }
    if !deleted {
        // Cross-realm direct owners do not make a deleted session's children
        // independent. Exercise both session and family links and user subjects.
        let mut family = store.token_families["realm-peer-record"].clone();
        family.id = "linked-family".into();
        family.session_id = Some("realm-record".into());
        store.token_families.insert(family.id.clone(), family);
        let mut code = store.authorization_codes["realm-peer-record"].clone();
        code.code_hash = "linked-code".into();
        code.session_id = Some("realm-record".into());
        store
            .authorization_codes
            .insert(code.code_hash.clone(), code);
        for (id, subject, family, realm) in [
            (
                "linked-token",
                "service",
                Some("linked-family"),
                "realm-peer",
            ),
            ("user-token", "realm-user", None, "realm-peer"),
            ("realm-service-token", "service", None, "realm"),
        ] {
            let mut token = store.access_tokens["service"].clone();
            token.jti = id.into();
            token.user_id = subject.into();
            token.family_id = family.map(String::from);
            token.realm_id = realm.into();
            store.access_tokens.insert(id.into(), token);
        }
    }
    store
}

async fn snapshot(repo: &FileRepository) -> Value {
    serde_json::to_value(&*repo.store.read().await).unwrap()
}

#[tokio::test]
async fn realm_deletion_immediate_is_atomic_and_survives_reopen_and_recreation() {
    let (file, repo) = TestFile::new().await;
    *repo.store.write().await = seeded_store(false);
    repo.save().await.unwrap();
    let before = snapshot(&repo).await;

    // Deterministically pause/fail persistence. While paused neither readers
    // nor another save can observe/persist the tentative deletion.
    let (reached, resume) = fail_next_flush(&repo);
    let realm: RealmId = "realm".into();
    let tenant: TenantId = "tenant".into();
    let mut deletion = Box::pin(repo.delete_realm(&realm, &tenant));
    assert_pending(deletion.as_mut()).await;
    complete(reached).await.unwrap();
    assert!(repo.store.try_read().is_err());
    assert!(repo.save_lock.try_lock().is_err());
    resume.send(()).unwrap();
    assert!(complete(deletion).await.is_err());
    assert_eq!(snapshot(&repo).await, before);
    drop(repo);

    let repo = file.reopen().await;
    assert_eq!(snapshot(&repo).await, before);
    // An actual filesystem write failure also restores all memory and disk.
    {
        let stage = file.0.with_added_extension("stage");
        let _ = tokio::fs::remove_dir_all(&stage).await;
        tokio::fs::write(&stage, b"block").await.unwrap();
    }
    assert!(repo.delete_realm(&realm, &"tenant".into()).await.is_err());
    assert_eq!(snapshot(&repo).await, before);
    tokio::fs::remove_file(file.0.with_added_extension("stage"))
        .await
        .unwrap();
    drop(repo);
    let repo = file.reopen().await;
    assert_eq!(snapshot(&repo).await, before);

    repo.delete_realm(&realm, &"tenant".into()).await.unwrap();
    let expected = serde_json::to_value(seeded_store(true)).unwrap();
    assert_eq!(snapshot(&repo).await, expected);
    repo.delete_realm(&realm, &"tenant".into()).await.unwrap();
    assert_eq!(snapshot(&repo).await, expected);
    drop(repo);
    let repo = file.reopen().await;
    assert_eq!(snapshot(&repo).await, expected);
    repo.create_realm(
        &"new-tenant".into(),
        &realm,
        "https://new.example.com",
        None,
    )
    .await
    .unwrap();
    let mut expected = seeded_store(true);
    expected
        .realm_tenants
        .insert("realm".into(), "new-tenant".into());
    expected
        .realm_issuers
        .insert("realm".into(), "https://new.example.com".into());
    assert_eq!(
        snapshot(&repo).await,
        serde_json::to_value(expected).unwrap()
    );
    drop(repo);
}

#[tokio::test]
async fn realm_deletion_waits_for_save_lock_before_mutating_store() {
    let (_file, repo) = TestFile::new().await;
    *repo.store.write().await = seeded_store(false);
    let before = snapshot(&repo).await;
    let guard = repo.save_lock.lock().await;
    let realm: RealmId = "realm".into();
    let tenant: TenantId = "tenant".into();
    let mut deletion = Box::pin(repo.delete_realm(&realm, &tenant));
    assert_pending(deletion.as_mut()).await;
    assert_eq!(snapshot(&repo).await, before);
    drop(guard);
    complete(deletion).await.unwrap();
}

#[tokio::test]
async fn realm_deletion_interval_keeps_accepted_cleanup_dirty_until_flush_succeeds() {
    // Set the mode directly to avoid starting a background task that retains
    // the file/process lock beyond the lifetime of this deterministic test.
    let (file, mut repo) = TestFile::new().await;
    *repo.store.write().await = seeded_store(false);
    repo.save().await.unwrap();
    repo.flush_mode = FileFlushMode::Interval(Duration::from_secs(60));
    repo.delete_realm(&"realm".into(), &"tenant".into())
        .await
        .unwrap();
    let expected = serde_json::to_value(seeded_store(true)).unwrap();
    assert_eq!(snapshot(&repo).await, expected);
    assert!(repo.dirty.load(Ordering::Acquire));
    {
        let stage = file.0.with_added_extension("stage");
        let _ = tokio::fs::remove_dir_all(&stage).await;
        tokio::fs::write(&stage, b"block").await.unwrap();
    }
    assert!(repo.flush().await.is_err());
    assert!(repo.dirty.load(Ordering::Acquire));
    assert_eq!(snapshot(&repo).await, expected);
    tokio::fs::remove_file(file.0.with_added_extension("stage"))
        .await
        .unwrap();
    repo.flush().await.unwrap();
    assert!(!repo.dirty.load(Ordering::Acquire));
    drop(repo);
    let repo = file.reopen().await;
    assert_eq!(snapshot(&repo).await, expected);
}

#[tokio::test]
async fn realm_creation_clears_file_orphans_only_after_claiming_absent_id() {
    let (file, repo) = TestFile::new().await;
    let mut store = seeded_store(false);
    store.realm_issuers.remove("realm");
    store.realm_tenants.remove("realm");
    let before = serde_json::to_value(&store).unwrap();
    *repo.store.write().await = store;
    repo.delete_realm(&"realm".into(), &"tenant".into())
        .await
        .unwrap();
    assert_eq!(snapshot(&repo).await, before);
    assert!(
        repo.get_service_account_by_client_id("realm", "realm-client")
            .await
            .unwrap()
            .is_some()
    );
    // Neither a duplicate ID nor a duplicate issuer may clean live records.
    let peer_issuer = repo
        .get_realm_issuer(&"realm-peer".into())
        .await
        .unwrap()
        .unwrap();
    for (id, issuer) in [
        ("realm-peer", "https://unused.example.com"),
        ("realm", peer_issuer.as_str()),
    ] {
        assert!(matches!(
            repo.create_realm(&"tenant-b".into(), &id.into(), issuer, None)
                .await,
            Err(QidError::Conflict { .. })
        ));
        assert_eq!(snapshot(&repo).await, before);
    }
    repo.create_realm(
        &"tenant-b".into(),
        &"realm".into(),
        "https://new.example.com",
        None,
    )
    .await
    .unwrap();
    assert!(
        repo.get_service_account_by_client_id("realm", "realm-client")
            .await
            .unwrap()
            .is_none()
    );
    let mut expected = serde_json::to_value(seeded_store(true)).unwrap();
    expected["realm_tenants"]["realm"] = "tenant-b".into();
    expected["realm_issuers"]["realm"] = "https://new.example.com".into();
    // Full snapshot covers all live categories, unrelated realm and history.
    assert_eq!(snapshot(&repo).await, expected);
    drop(repo);
    assert_eq!(snapshot(&file.reopen().await).await, expected);
}

#[tokio::test]
async fn realm_creation_immediate_failure_leaves_orphans_untouched_until_retry() {
    let (file, repo) = TestFile::new().await;
    let mut store = seeded_store(false);
    store.realm_issuers.remove("realm");
    store.realm_tenants.remove("realm");
    let before = serde_json::to_value(&store).unwrap();
    *repo.store.write().await = store;
    repo.save().await.unwrap();
    assert_eq!(snapshot(&repo).await, before);
    // Fail persistence while holding both locks; no tentative realm or cleanup
    // may become visible in memory or on disk.
    let (reached, resume) = fail_next_flush(&repo);
    let tenant_b: TenantId = "tenant-b".into();
    let realm_id: RealmId = "realm".into();
    let mut creation =
        Box::pin(repo.create_realm(&tenant_b, &realm_id, "https://new.example.com", None));
    assert_pending(creation.as_mut()).await;
    complete(reached).await.unwrap();
    assert!(repo.store.try_read().is_err());
    assert!(repo.save_lock.try_lock().is_err());
    resume.send(()).unwrap();
    assert!(complete(creation).await.is_err());
    assert_eq!(snapshot(&repo).await, before);
    assert!(
        repo.get_realm_issuer(&"realm".into())
            .await
            .unwrap()
            .is_none()
    );
    drop(repo);
    let repo = file.reopen().await;
    assert_eq!(snapshot(&repo).await, before);
    assert!(
        repo.get_service_account_by_client_id("realm", "realm-client")
            .await
            .unwrap()
            .is_some()
    );
    repo.create_realm(
        &"tenant-b".into(),
        &"realm".into(),
        "https://new.example.com",
        None,
    )
    .await
    .unwrap();
    assert!(
        repo.get_service_account_by_client_id("realm", "realm-client")
            .await
            .unwrap()
            .is_none()
    );
    let mut expected = serde_json::to_value(seeded_store(true)).unwrap();
    expected["realm_tenants"]["realm"] = "tenant-b".into();
    expected["realm_issuers"]["realm"] = "https://new.example.com".into();
    assert_eq!(snapshot(&repo).await, expected);
    drop(repo);
    assert_eq!(snapshot(&file.reopen().await).await, expected);
}

#[tokio::test]
async fn cancelled_immediate_realm_creation_finishes_persist_and_commit() {
    let (file, repo) = TestFile::new().await;
    let mut store = seeded_store(false);
    store.realm_issuers.remove("realm");
    store.realm_tenants.remove("realm");
    *repo.store.write().await = store;
    repo.save().await.unwrap();
    let (reached, resume) = pause_after_rename(&repo);
    let tenant: TenantId = "tenant-b".into();
    let realm: RealmId = "realm".into();
    let mut creation =
        Box::pin(repo.create_realm(&tenant, &realm, "https://new.example.com", None));
    assert_pending(creation.as_mut()).await;
    complete(reached).await.unwrap();
    assert!(repo.store.try_read().is_err());
    assert!(repo.save_lock.try_lock().is_err());
    let disk = decode_current_store_bytes(&tokio::fs::read(&file.0).await.unwrap());
    let mut expected = serde_json::to_value(seeded_store(true)).unwrap();
    expected["realm_tenants"]["realm"] = "tenant-b".into();
    expected["realm_issuers"]["realm"] = "https://new.example.com".into();
    assert_eq!(serde_json::to_value(disk).unwrap(), expected);
    drop(creation);
    resume.send(()).unwrap();
    drop(complete(repo.save_lock.lock()).await);
    assert_eq!(snapshot(&repo).await, expected);
    repo.save().await.unwrap();
    drop(repo);
    assert_eq!(snapshot(&file.reopen().await).await, expected);
}

#[tokio::test]
async fn cancelled_immediate_realm_deletion_finishes_persist_or_rollback() {
    for fail in [false, true] {
        let (file, repo) = TestFile::new().await;
        *repo.store.write().await = seeded_store(false);
        repo.save().await.unwrap();
        let before = serde_json::to_value(seeded_store(false)).unwrap();
        let (reached, resume) = pause_next_write(&repo, fail);
        let realm: RealmId = "realm".into();
        let tenant: TenantId = "tenant".into();
        let mut deletion = Box::pin(repo.delete_realm(&realm, &tenant));
        assert_pending(deletion.as_mut()).await;
        complete(reached).await.unwrap();
        let temp = decode_current_store_bytes(
            &tokio::fs::read(file.0.with_added_extension("stage").join("current.tmp"))
                .await
                .unwrap(),
        );
        assert_eq!(
            serde_json::to_value(temp).unwrap(),
            serde_json::to_value(seeded_store(true)).unwrap()
        );
        drop(deletion);
        assert!(repo.store.try_read().is_err());
        assert!(repo.save_lock.try_lock().is_err());
        resume.send(()).unwrap();
        drop(complete(repo.save_lock.lock()).await);
        let expected = if fail {
            before
        } else {
            serde_json::to_value(seeded_store(true)).unwrap()
        };
        assert_eq!(snapshot(&repo).await, expected);
        drop(repo);
        let repo = file.reopen().await;
        assert_eq!(snapshot(&repo).await, expected);
        if fail {
            repo.delete_realm(&realm, &"tenant".into()).await.unwrap();
            let deleted = serde_json::to_value(seeded_store(true)).unwrap();
            assert_eq!(snapshot(&repo).await, deleted);
        }
        drop(repo);
    }
}

#[tokio::test]
async fn realm_deletion_file_rechecks_tenant_under_lock_after_id_reuse() {
    let (file, repo) = TestFile::new().await;
    *repo.store.write().await = seeded_store(false);
    repo.delete_realm(&"realm".into(), &"tenant".into())
        .await
        .unwrap();
    repo.create_realm(
        &"tenant-b".into(),
        &"realm".into(),
        "https://replacement.example",
        None,
    )
    .await
    .unwrap();
    // Seed the full live-state inventory for B, not just the replacement root.
    let mut replacement = seeded_store(false);
    replacement
        .realm_tenants
        .insert("realm".into(), "tenant-b".into());
    replacement
        .realm_issuers
        .insert("realm".into(), "https://replacement.example".into());
    *repo.store.write().await = replacement;
    repo.save().await.unwrap();
    let before = snapshot(&repo).await;
    // Queue a stale A request behind the exclusive save lock. A must validate
    // the tenant inside the critical section, before any removal or flush.
    let guard = repo.save_lock.lock().await;
    let realm = "realm".into();
    let tenant = "tenant".into();
    let mut stale = Box::pin(repo.delete_realm(&realm, &tenant));
    assert_pending(stale.as_mut()).await;
    drop(guard);
    complete(stale).await.unwrap();
    assert_eq!(snapshot(&repo).await, before);
    drop(repo);
    let repo = file.reopen().await;
    assert_eq!(snapshot(&repo).await, before);
    repo.delete_realm(&realm, &"tenant-b".into()).await.unwrap();
    assert_eq!(
        snapshot(&repo).await,
        serde_json::to_value(seeded_store(true)).unwrap()
    );
}

#[tokio::test]
async fn workload_lookup_fails_closed_on_legacy_duplicate_spiffe_bindings() {
    let (file, repo) = TestFile::new().await;
    let spiffe_id = "spiffe://corp.example/workload/worker";
    let mut store = Store::default();
    for id in ["workload-a", "workload-b"] {
        store.workload_identities.insert(
            id.to_string(),
            WorkloadIdentity {
                id: id.to_string(),
                realm_id: "realm".to_string(),
                spiffe_id: spiffe_id.to_string(),
                description: None,
                trust_domain: "corp.example".to_string(),
                authorities_json: serde_json::json!([]),
            },
        );
    }
    *repo.store.write().await = store;
    repo.save().await.unwrap();
    drop(repo);

    let repo = file.reopen().await;
    let before = tokio::fs::read(&file.0).await.unwrap();
    let err = repo
        .get_workload_identity_by_spiffe(&RealmId::from("realm"), spiffe_id)
        .await
        .expect_err("an ambiguous legacy SPIFFE binding must fail closed");
    assert!(matches!(err, QidError::Internal { .. }));
    assert!(err.message().contains("repair file store, then retry"));
    assert_eq!(tokio::fs::read(&file.0).await.unwrap(), before);
    let identities = repo
        .list_workload_identities(&RealmId::from("realm"))
        .await
        .unwrap();
    assert_eq!(identities.len(), 2, "ambiguous records must be preserved");
    drop(repo);

    let mut repaired: Value = serde_json::from_slice(&before).unwrap();
    repaired["store"]["workload_identities"]
        .as_object_mut()
        .unwrap()
        .remove("workload-b");
    tokio::fs::write(&file.0, serde_json::to_vec(&repaired).unwrap())
        .await
        .unwrap();
    let repo = file.reopen().await;
    let identity = repo
        .get_workload_identity_by_spiffe(&RealmId::from("realm"), spiffe_id)
        .await
        .unwrap()
        .expect("lookup succeeds after explicit repair");
    assert_eq!(identity.id, "workload-a");
}

#[tokio::test]
async fn ciam_external_subject_lookup_rejects_legacy_ambiguity_without_rewriting() {
    let (file, repo) = TestFile::new().await;
    let link = |id: &str, verified| CiamIdentityLink {
        id: id.to_string(),
        realm_id: "realm".to_string(),
        user_id: "user".to_string(),
        provider: "google".to_string(),
        external_subject: "subject".to_string(),
        external_email: None,
        profile_json: serde_json::json!({}),
        linked_at_epoch_seconds: 1,
        verified,
    };
    let mut store = Store::default();
    for record in [
        link("link-a", true),
        link("link-b", true),
        link("link-unverified", false),
    ] {
        store.ciam_identity_links.insert(record.id.clone(), record);
    }
    *repo.store.write().await = store;
    repo.save().await.unwrap();
    drop(repo);

    let repo = file.reopen().await;
    let before = tokio::fs::read(&file.0).await.unwrap();
    let err = repo
        .get_ciam_identity_link_by_external_subject(&RealmId::from("realm"), "google", "subject")
        .await
        .expect_err("ambiguous legacy verified subject must fail closed");
    assert!(matches!(err, QidError::Conflict { .. }));
    assert_eq!(tokio::fs::read(&file.0).await.unwrap(), before);
    assert_eq!(
        repo.list_ciam_identity_links(&RealmId::from("realm"), "user")
            .await
            .unwrap()
            .len(),
        3,
        "ambiguous legacy records must be preserved"
    );
    drop(repo);

    let mut repaired: Value = serde_json::from_slice(&before).unwrap();
    repaired["store"]["ciam_identity_links"]
        .as_object_mut()
        .unwrap()
        .remove("link-b");
    tokio::fs::write(&file.0, serde_json::to_vec(&repaired).unwrap())
        .await
        .unwrap();
    let repo = file.reopen().await;
    assert_eq!(
        repo.get_ciam_identity_link_by_external_subject(
            &RealmId::from("realm"),
            "google",
            "subject"
        )
        .await
        .unwrap()
        .unwrap()
        .id,
        "link-a",
        "an unverified duplicate must not make the verified subject ambiguous"
    );
    assert!(
        repo.get_ciam_identity_link_by_external_subject(
            &RealmId::from("realm"),
            "google",
            "missing"
        )
        .await
        .unwrap()
        .is_none()
    );
}
