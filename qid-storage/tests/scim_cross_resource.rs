#![cfg(test)]

//! Cross-resource SCIM paging contract.
//!
//! File and SQLite cover stable User/Group/Device/EventSubscription order,
//! realm isolation, zero/out-of-range pages, tie IDs and snapshot-consistent
//! churn. PostgreSQL uses the same snapshot transaction
//! (`REPEATABLE READ READ ONLY`) but has no local database here, so no
//! PostgreSQL coverage is claimed.

use qid_core::{
    models::{ScimGroup, ScimUser},
    tenant::{RealmId, TenantId},
};
use qid_storage::{
    AnyRepository, RealmRepository, ScimDeviceRecord, ScimEventSubscriptionRecord, ScimRepository,
    ScimResource,
};
use std::sync::Arc;

fn user(id: &str, realm: &str, name: &str) -> ScimUser {
    ScimUser {
        id: id.into(),
        realm_id: realm.into(),
        external_id: None,
        user_name: name.into(),
        name_json: serde_json::json!({}),
        emails_json: serde_json::json!([]),
        enterprise_json: serde_json::json!({}),
        custom_attributes: Default::default(),
        directory_provider_id: None,
        deprovisioned_at: None,
        active: true,
    }
}

fn group(id: &str, realm: &str, name: &str) -> ScimGroup {
    ScimGroup {
        external_id: None,
        id: id.into(),
        realm_id: realm.into(),
        display_name: name.into(),
        members_json: serde_json::json!([]),
    }
}

fn device(id: &str, realm: &str) -> ScimDeviceRecord {
    ScimDeviceRecord {
        id: id.into(),
        realm_id: realm.into(),
        active: true,
        external_id: None,
        display_name: None,
        mud_url: None,
        manufacturer: None,
        model: None,
        os: None,
        os_version: None,
        last_seen: None,
    }
}

fn subscription(id: &str, realm: &str) -> ScimEventSubscriptionRecord {
    ScimEventSubscriptionRecord {
        id: id.into(),
        realm_id: realm.into(),
        callback_url: "https://example.com/hook".into(),
        event_types: vec!["user.created".into()],
        enabled: true,
        created_at: 1,
    }
}

fn kind_rank(resource: &ScimResource) -> u8 {
    match resource {
        ScimResource::User(_) => 0,
        ScimResource::Group(_) => 1,
        ScimResource::Device(_) => 2,
        ScimResource::EventSubscription(_) => 3,
    }
}

fn assert_global_order(page: &[ScimResource]) {
    let mut last = (0u8, String::new());
    let mut first = true;
    for resource in page {
        let key = (kind_rank(resource), resource.id().to_owned());
        if !first {
            assert!(last <= key, "cross-resource page is not in stable order");
        }
        first = false;
        last = key;
    }
}

async fn exercise_cross_resource(repo: &AnyRepository, prefix: &str) {
    let tenant = TenantId::from(format!("{prefix}-tenant").as_str());
    let realm_a = RealmId::from(format!("{prefix}-corp").as_str());
    let realm_b = RealmId::from(format!("{prefix}-other").as_str());
    for realm in [&realm_a, &realm_b] {
        repo.create_realm(
            &tenant,
            realm,
            &format!("https://id.example.com/{}", realm.0),
            None,
        )
        .await
        .unwrap();
    }
    let (a, b) = (realm_a.0.as_str(), realm_b.0.as_str());
    // Same suffix across types proves tie IDs stay separate and order by type.
    for suffix in ["a", "b"] {
        repo.create_scim_user(&user(
            &format!("{prefix}-u-{suffix}"),
            a,
            &format!("user-{suffix}"),
        ))
        .await
        .unwrap();
        repo.create_scim_group(&group(
            &format!("{prefix}-g-{suffix}"),
            a,
            &format!("group-{suffix}"),
        ))
        .await
        .unwrap();
        repo.create_scim_device(&device(&format!("{prefix}-d-{suffix}"), a))
            .await
            .unwrap();
        repo.create_scim_event_subscription(&subscription(&format!("{prefix}-s-{suffix}"), a))
            .await
            .unwrap();
    }
    for kind in ["u", "g", "d", "s"] {
        let id = format!("{prefix}-tie");
        match kind {
            "u" => repo
                .create_scim_user(&user(&id, a, "tie-user"))
                .await
                .unwrap(),
            "g" => repo
                .create_scim_group(&group(&id, a, "tie-group"))
                .await
                .unwrap(),
            "d" => repo.create_scim_device(&device(&id, a)).await.unwrap(),
            _ => repo
                .create_scim_event_subscription(&subscription(&id, a))
                .await
                .unwrap(),
        }
    }
    // Other-realm noise must never leak into realm-only totals/pages.
    repo.create_scim_user(&user(&format!("{prefix}-u-x"), b, "user-x"))
        .await
        .unwrap();
    repo.create_scim_group(&group(&format!("{prefix}-g-x"), b, "group-x"))
        .await
        .unwrap();
    repo.create_scim_device(&device(&format!("{prefix}-d-x"), b))
        .await
        .unwrap();
    repo.create_scim_event_subscription(&subscription(&format!("{prefix}-s-x"), b))
        .await
        .unwrap();

    let (total, full) = repo
        .query_scim_resources_page(&realm_a, 0, usize::MAX)
        .await
        .unwrap();
    assert_eq!(total, 12);
    assert_eq!(full.len(), 12);
    assert!(full.iter().all(|r| r.realm_id() == a));
    assert_global_order(&full);
    // Type-major blocks with ascending IDs inside each type.
    let kinds: Vec<u8> = full.iter().map(kind_rank).collect();
    assert_eq!(kinds, vec![0, 0, 0, 1, 1, 1, 2, 2, 2, 3, 3, 3]);
    for window in full.windows(2) {
        if kind_rank(&window[0]) == kind_rank(&window[1]) {
            assert!(window[0].id() < window[1].id());
        }
    }
    // Tie ID appears once per type, in type order.
    let ties: Vec<_> = full
        .iter()
        .filter(|r| r.id() == format!("{prefix}-tie"))
        .collect();
    assert_eq!(ties.len(), 4);
    assert!(matches!(ties[0], ScimResource::User(_)));
    assert!(matches!(ties[1], ScimResource::Group(_)));
    assert!(matches!(ties[2], ScimResource::Device(_)));
    assert!(matches!(ties[3], ScimResource::EventSubscription(_)));

    // Every slice of the full order is addressable, including across boundaries.
    for (offset, limit) in [(0, 5), (2, 6), (5, 4), (11, 5), (3, 1), (0, 12)] {
        let (paged_total, page) = repo
            .query_scim_resources_page(&realm_a, offset, limit)
            .await
            .unwrap();
        assert_eq!(paged_total, total);
        assert_eq!(page, full[offset..(offset + limit).min(full.len())]);
    }
    // Zero limit and out-of-range offsets return the exact total and no rows.
    for offset in [0, total, total + 10] {
        let (t, page) = repo
            .query_scim_resources_page(&realm_a, offset, 0)
            .await
            .unwrap();
        assert_eq!((t, page.len()), (total, 0));
    }
    for offset in [total, total + 7] {
        let (t, page) = repo
            .query_scim_resources_page(&realm_a, offset, 5)
            .await
            .unwrap();
        assert_eq!((t, page.len()), (total, 0));
    }
    let (other_total, other) = repo
        .query_scim_resources_page(&realm_b, 0, usize::MAX)
        .await
        .unwrap();
    assert_eq!(other_total, 4);
    assert_eq!(other.len(), 4);
    assert_global_order(&other);
    let (missing_total, missing) = repo
        .query_scim_resources_page(&RealmId::from("missing"), 0, usize::MAX)
        .await
        .unwrap();
    assert_eq!((missing_total, missing.len()), (0, 0));
}

// Deterministic churn: writers only insert; each read asserts its own
// snapshot is exact and ordered, and the quiesced total is exact.
async fn exercise_churn(repo: Arc<AnyRepository>, prefix: &str) {
    let realm = RealmId::from(format!("{prefix}-corp").as_str());
    let (initial, _) = repo
        .query_scim_resources_page(&realm, 0, usize::MAX)
        .await
        .unwrap();
    let writers = (0..4).map(|worker| {
        let repo = Arc::clone(&repo);
        let realm = realm.clone();
        let prefix = prefix.to_owned();
        tokio::spawn(async move {
            for i in 0..5 {
                let id = format!("{prefix}-churn-{worker}-{i}");
                match worker {
                    0 => repo
                        .create_scim_user(&user(&id, &realm.0, &format!("churn-{worker}-{i}")))
                        .await
                        .unwrap(),
                    1 => repo
                        .create_scim_group(&group(&id, &realm.0, &format!("churn-{worker}-{i}")))
                        .await
                        .unwrap(),
                    2 => repo
                        .create_scim_device(&device(&id, &realm.0))
                        .await
                        .unwrap(),
                    _ => repo
                        .create_scim_event_subscription(&subscription(&id, &realm.0))
                        .await
                        .unwrap(),
                }
            }
        })
    });
    // Concurrent reads: every response is internally exact, whatever interleaves.
    for _ in 0..20 {
        let (total, full) = repo
            .query_scim_resources_page(&realm, 0, usize::MAX)
            .await
            .unwrap();
        assert_eq!(full.len(), total);
        assert!(total >= initial);
        assert_global_order(&full);
        let (page_total, page) = repo.query_scim_resources_page(&realm, 1, 3).await.unwrap();
        assert_eq!(page.len(), page_total.saturating_sub(1).min(3));
        assert_global_order(&page);
    }
    for writer in writers {
        writer.await.unwrap();
    }
    let (total, full) = repo
        .query_scim_resources_page(&realm, 0, usize::MAX)
        .await
        .unwrap();
    assert_eq!(total, initial + 20);
    assert_eq!(full.len(), total);
    assert_global_order(&full);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn file_scim_cross_resource_pages_across_types() {
    let dir = std::env::temp_dir().join(format!("qid-scim-cross-{}", ulid::Ulid::new()));
    let repo = Arc::new(
        AnyRepository::connect(dir.join("store.json").to_str().unwrap())
            .await
            .unwrap(),
    );
    let prefix = format!("file-{}", ulid::Ulid::new());
    exercise_cross_resource(&repo, &prefix).await;
    exercise_churn(Arc::clone(&repo), &prefix).await;
    drop(repo);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sqlite_scim_cross_resource_pages_across_types() {
    let dir = std::env::temp_dir().join(format!("qid-scim-cross-{}", ulid::Ulid::new()));
    std::fs::create_dir_all(&dir).unwrap();
    let repo = Arc::new(
        AnyRepository::connect(&format!("sqlite:{}", dir.join("store.db").display()))
            .await
            .unwrap(),
    );
    let prefix = format!("sqlite-{}", ulid::Ulid::new());
    exercise_cross_resource(&repo, &prefix).await;
    exercise_churn(Arc::clone(&repo), &prefix).await;
    let repo = match Arc::try_unwrap(repo) {
        Ok(repo) => repo,
        Err(_) => panic!("repository tasks remain after race tests"),
    };
    if let AnyRepository::Sql(repo) = repo {
        repo.close().await;
    }
    std::fs::remove_dir_all(dir).unwrap();
}
