#![cfg(test)]

//! Cross-resource SCIM paging contract.
//!
//! File and SQLite cover default resource-type-then-ID order, global
//! ID-ascending order with type rank tie-break, exact `id eq` filtering,
//! cross-type same-ID ties, offset/count boundaries, cross-realm isolation and
//! snapshot-consistent churn. PostgreSQL uses the same snapshot transaction
//! (`REPEATABLE READ READ ONLY`) but has no local database here, so no
//! PostgreSQL coverage is claimed.

use qid_core::{
    models::{ScimGroup, ScimUser},
    tenant::{RealmId, TenantId},
};
use qid_storage::{
    AnyRepository, RealmRepository, ScimDeviceRecord, ScimEventSubscriptionRecord, ScimRepository,
    ScimResource, ScimResourceFilter, ScimResourceSort,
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
    resource.resource_type_rank()
}

fn assert_default_order(page: &[ScimResource]) {
    let mut last = (0u8, String::new());
    let mut first = true;
    for resource in page {
        let key = (kind_rank(resource), resource.id().to_owned());
        if !first {
            assert!(last <= key, "default page is not in type-then-ID order");
        }
        first = false;
        last = key;
    }
}

fn assert_id_order(page: &[ScimResource]) {
    let mut last = (String::new(), 255u8);
    let mut first = true;
    for resource in page {
        let key = (resource.id().to_owned(), kind_rank(resource));
        if !first {
            assert!(last <= key, "global page is not in (id, rank) order");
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

    // Default resource-type-then-ID order.
    let (total, full) = repo
        .query_scim_resources_page(&realm_a, ScimResourceSort::TypeThenId, None, 0, usize::MAX)
        .await
        .unwrap();
    assert_eq!(total, 12);
    assert_eq!(full.len(), 12);
    assert!(full.iter().all(|r| r.realm_id() == a));
    assert_default_order(&full);
    let kinds: Vec<u8> = full.iter().map(kind_rank).collect();
    assert_eq!(kinds, vec![0, 0, 0, 1, 1, 1, 2, 2, 2, 3, 3, 3]);
    for window in full.windows(2) {
        if kind_rank(&window[0]) == kind_rank(&window[1]) {
            assert!(window[0].id() < window[1].id());
        }
    }
    let ties: Vec<_> = full
        .iter()
        .filter(|r| r.id() == format!("{prefix}-tie"))
        .collect();
    assert_eq!(ties.len(), 4);
    assert!(matches!(ties[0], ScimResource::User(_)));
    assert!(matches!(ties[1], ScimResource::Group(_)));
    assert!(matches!(ties[2], ScimResource::Device(_)));
    assert!(matches!(ties[3], ScimResource::EventSubscription(_)));

    for (offset, limit) in [(0, 5), (2, 6), (5, 4), (11, 5), (3, 1), (0, 12)] {
        let (paged_total, page) = repo
            .query_scim_resources_page(&realm_a, ScimResourceSort::TypeThenId, None, offset, limit)
            .await
            .unwrap();
        assert_eq!(paged_total, total);
        assert_eq!(page, full[offset..(offset + limit).min(full.len())]);
    }
    for offset in [0, total, total + 10] {
        let (t, page) = repo
            .query_scim_resources_page(&realm_a, ScimResourceSort::TypeThenId, None, offset, 0)
            .await
            .unwrap();
        assert_eq!((t, page.len()), (total, 0));
    }
    for offset in [total, total + 7] {
        let (t, page) = repo
            .query_scim_resources_page(&realm_a, ScimResourceSort::TypeThenId, None, offset, 5)
            .await
            .unwrap();
        assert_eq!((t, page.len()), (total, 0));
    }
    let (other_total, other) = repo
        .query_scim_resources_page(&realm_b, ScimResourceSort::TypeThenId, None, 0, usize::MAX)
        .await
        .unwrap();
    assert_eq!(other_total, 4);
    assert_eq!(other.len(), 4);
    assert_default_order(&other);
    let (missing_total, missing) = repo
        .query_scim_resources_page(
            &RealmId::from("missing"),
            ScimResourceSort::TypeThenId,
            None,
            0,
            usize::MAX,
        )
        .await
        .unwrap();
    assert_eq!((missing_total, missing.len()), (0, 0));

    // Global ID-ascending order with type rank tie-break.
    let (id_total, id_full) = repo
        .query_scim_resources_page(&realm_a, ScimResourceSort::Id, None, 0, usize::MAX)
        .await
        .unwrap();
    assert_eq!(id_total, total);
    assert_eq!(id_full.len(), total);
    assert!(id_full.iter().all(|r| r.realm_id() == a));
    assert_id_order(&id_full);
    // Same multiset as the default order, sorted globally.
    let mut by_default: Vec<(String, u8)> = full
        .iter()
        .map(|r| (r.id().to_owned(), kind_rank(r)))
        .collect();
    by_default.sort();
    let by_global: Vec<(String, u8)> = id_full
        .iter()
        .map(|r| (r.id().to_owned(), kind_rank(r)))
        .collect();
    assert_eq!(by_global, by_default);
    // Tie ID still appears once per type in rank order.
    let id_ties: Vec<_> = id_full
        .iter()
        .filter(|r| r.id() == format!("{prefix}-tie"))
        .collect();
    assert_eq!(id_ties.len(), 4);
    assert!(matches!(id_ties[0], ScimResource::User(_)));
    assert!(matches!(id_ties[1], ScimResource::Group(_)));
    assert!(matches!(id_ties[2], ScimResource::Device(_)));
    assert!(matches!(id_ties[3], ScimResource::EventSubscription(_)));
    for (offset, limit) in [(0, 5), (2, 6), (5, 4), (11, 5), (3, 1), (0, 12)] {
        let (paged_total, page) = repo
            .query_scim_resources_page(&realm_a, ScimResourceSort::Id, None, offset, limit)
            .await
            .unwrap();
        assert_eq!(paged_total, total);
        assert_eq!(page, id_full[offset..(offset + limit).min(id_full.len())]);
    }
    for offset in [0, total, total + 10] {
        let (t, page) = repo
            .query_scim_resources_page(&realm_a, ScimResourceSort::Id, None, offset, 0)
            .await
            .unwrap();
        assert_eq!((t, page.len()), (total, 0));
    }
    for offset in [total, total + 7] {
        let (t, page) = repo
            .query_scim_resources_page(&realm_a, ScimResourceSort::Id, None, offset, 5)
            .await
            .unwrap();
        assert_eq!((t, page.len()), (total, 0));
    }
    let (other_id_total, other_id) = repo
        .query_scim_resources_page(&realm_b, ScimResourceSort::Id, None, 0, usize::MAX)
        .await
        .unwrap();
    assert_eq!(other_id_total, 4);
    assert_id_order(&other_id);

    // Exact `id eq` filtering.
    let tie = format!("{prefix}-tie");
    let tie_filter = ScimResourceFilter::Id(tie.clone());
    for sort in [ScimResourceSort::TypeThenId, ScimResourceSort::Id] {
        let (t, page) = repo
            .query_scim_resources_page(&realm_a, sort, Some(&tie_filter), 0, usize::MAX)
            .await
            .unwrap();
        assert_eq!(t, 4, "tie filter total for {sort:?}");
        assert_eq!(page.len(), 4);
        assert!(matches!(page[0], ScimResource::User(_)));
        assert!(matches!(page[1], ScimResource::Group(_)));
        assert!(matches!(page[2], ScimResource::Device(_)));
        assert!(matches!(page[3], ScimResource::EventSubscription(_)));
        if sort == ScimResourceSort::Id {
            assert_id_order(&page);
        } else {
            assert_default_order(&page);
        }
        // Offset/count boundaries on the filtered view.
        let (ft, fp) = repo
            .query_scim_resources_page(&realm_a, sort, Some(&tie_filter), 1, 2)
            .await
            .unwrap();
        assert_eq!((ft, fp.len()), (4, 2));
        assert_eq!(fp, page[1..3]);
        let (ft, fp) = repo
            .query_scim_resources_page(&realm_a, sort, Some(&tie_filter), 4, 5)
            .await
            .unwrap();
        assert_eq!((ft, fp.len()), (4, 0));
        let (ft, fp) = repo
            .query_scim_resources_page(&realm_a, sort, Some(&tie_filter), 0, 0)
            .await
            .unwrap();
        assert_eq!((ft, fp.len()), (4, 0));
    }
    // Single-type hit.
    let single = format!("{prefix}-u-a");
    let single_filter = ScimResourceFilter::Id(single.clone());
    for sort in [ScimResourceSort::TypeThenId, ScimResourceSort::Id] {
        let (t, page) = repo
            .query_scim_resources_page(&realm_a, sort, Some(&single_filter), 0, usize::MAX)
            .await
            .unwrap();
        assert_eq!((t, page.len()), (1, 1));
        assert!(matches!(page[0], ScimResource::User(_)));
        assert_eq!(page[0].id(), single);
    }
    // Missing ID and cross-realm isolation for the filter.
    let missing_filter = ScimResourceFilter::Id("no-such-id".to_owned());
    for sort in [ScimResourceSort::TypeThenId, ScimResourceSort::Id] {
        let (t, page) = repo
            .query_scim_resources_page(&realm_a, sort, Some(&missing_filter), 0, usize::MAX)
            .await
            .unwrap();
        assert_eq!((t, page.len()), (0, 0));
        // Other-realm ID must not leak into this realm.
        let other_id = format!("{prefix}-u-x");
        let other_filter = ScimResourceFilter::Id(other_id.clone());
        let (t, page) = repo
            .query_scim_resources_page(&realm_a, sort, Some(&other_filter), 0, usize::MAX)
            .await
            .unwrap();
        assert_eq!((t, page.len()), (0, 0));
        // ... but it is visible in its own realm.
        let (t, page) = repo
            .query_scim_resources_page(&realm_b, sort, Some(&other_filter), 0, usize::MAX)
            .await
            .unwrap();
        assert_eq!((t, page.len()), (1, 1));
        assert!(matches!(page[0], ScimResource::User(_)));
        // Same-ID-different-type isolation: the tie exists in realm A only.
        let (t, _) = repo
            .query_scim_resources_page(&realm_b, sort, Some(&tie_filter), 0, usize::MAX)
            .await
            .unwrap();
        assert_eq!(t, 0);
    }

    // Interleaved IDs prove global order differs from type-major order.
    let inter = RealmId::from(format!("{prefix}-inter").as_str());
    repo.create_realm(
        &tenant,
        &inter,
        &format!("https://id.example.com/{}", inter.0),
        None,
    )
    .await
    .unwrap();
    let ri = inter.0.as_str();
    repo.create_scim_user(&user(&format!("{prefix}-i-a"), ri, "i-user"))
        .await
        .unwrap();
    repo.create_scim_group(&group(&format!("{prefix}-i-A"), ri, "i-group"))
        .await
        .unwrap();
    repo.create_scim_device(&device(&format!("{prefix}-i-_"), ri))
        .await
        .unwrap();
    repo.create_scim_event_subscription(&subscription(&format!("{prefix}-i-0"), ri))
        .await
        .unwrap();
    let (_, default_page) = repo
        .query_scim_resources_page(&inter, ScimResourceSort::TypeThenId, None, 0, usize::MAX)
        .await
        .unwrap();
    assert_eq!(
        default_page
            .iter()
            .map(|r| r.id().to_owned())
            .collect::<Vec<_>>(),
        vec![
            format!("{prefix}-i-a"),
            format!("{prefix}-i-A"),
            format!("{prefix}-i-_"),
            format!("{prefix}-i-0"),
        ]
    );
    let (_, global_page) = repo
        .query_scim_resources_page(&inter, ScimResourceSort::Id, None, 0, usize::MAX)
        .await
        .unwrap();
    assert_eq!(
        global_page
            .iter()
            .map(|r| r.id().to_owned())
            .collect::<Vec<_>>(),
        vec![
            format!("{prefix}-i-0"),
            format!("{prefix}-i-A"),
            format!("{prefix}-i-_"),
            format!("{prefix}-i-a"),
        ]
    );
    assert!(matches!(global_page[0], ScimResource::EventSubscription(_)));
    assert!(matches!(global_page[1], ScimResource::Group(_)));
    assert!(matches!(global_page[2], ScimResource::Device(_)));
    assert!(matches!(global_page[3], ScimResource::User(_)));
    // Filtered single hit in the interleaved realm.
    let inter_filter = ScimResourceFilter::Id(format!("{prefix}-i-A"));
    let (t, page) = repo
        .query_scim_resources_page(
            &inter,
            ScimResourceSort::Id,
            Some(&inter_filter),
            0,
            usize::MAX,
        )
        .await
        .unwrap();
    assert_eq!((t, page.len()), (1, 1));
    assert!(matches!(page[0], ScimResource::Group(_)));
}

// Deterministic churn: writers only insert; each read asserts its own
// snapshot is exact and ordered, and the quiesced total is exact.
async fn exercise_churn(repo: Arc<AnyRepository>, prefix: &str) {
    let realm = RealmId::from(format!("{prefix}-corp").as_str());
    let (initial, _) = repo
        .query_scim_resources_page(&realm, ScimResourceSort::TypeThenId, None, 0, usize::MAX)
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
            .query_scim_resources_page(&realm, ScimResourceSort::TypeThenId, None, 0, usize::MAX)
            .await
            .unwrap();
        assert_eq!(full.len(), total);
        assert!(total >= initial);
        assert_default_order(&full);
        let (page_total, page) = repo
            .query_scim_resources_page(&realm, ScimResourceSort::TypeThenId, None, 1, 3)
            .await
            .unwrap();
        assert_eq!(page.len(), page_total.saturating_sub(1).min(3));
        assert_default_order(&page);
        let (id_total, id_full) = repo
            .query_scim_resources_page(&realm, ScimResourceSort::Id, None, 0, usize::MAX)
            .await
            .unwrap();
        assert_eq!(id_full.len(), id_total);
        assert_id_order(&id_full);
        assert_eq!(id_total, total);
    }
    for writer in writers {
        writer.await.unwrap();
    }
    let (total, full) = repo
        .query_scim_resources_page(&realm, ScimResourceSort::TypeThenId, None, 0, usize::MAX)
        .await
        .unwrap();
    assert_eq!(total, initial + 20);
    assert_eq!(full.len(), total);
    assert_default_order(&full);
    let (id_total, id_full) = repo
        .query_scim_resources_page(&realm, ScimResourceSort::Id, None, 0, usize::MAX)
        .await
        .unwrap();
    assert_eq!(id_total, total);
    assert_eq!(id_full.len(), total);
    assert_id_order(&id_full);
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
