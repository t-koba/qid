use super::super::persistence_tests::TestFile;
use super::*;
use crate::{RealmRepository, ScimRepository};

fn user(id: &str, realm: &str) -> ScimUser {
    ScimUser {
        id: id.to_owned(),
        realm_id: realm.to_owned(),
        external_id: None,
        user_name: format!("user-{id}"),
        name_json: serde_json::json!({}),
        emails_json: serde_json::json!([]),
        enterprise_json: serde_json::json!({}),
        custom_attributes: Default::default(),
        directory_provider_id: None,
        deprovisioned_at: None,
        active: true,
    }
}

#[test]
fn primary_id_pages_are_realm_local_and_indexes_rebuild() {
    let mut rows = ScimRows::<ScimUser>::default();
    for (id, realm) in [
        ("u3", "realm-a"),
        ("u1", "realm-a"),
        ("v2", "realm-b"),
        ("u2", "realm-a"),
    ] {
        rows.insert_record(id.to_owned(), user(id, realm));
    }

    let (total, page) = rows.id_page("realm-a", 0, 2);
    assert_eq!(total, 3);
    assert_eq!(
        page.iter().map(|row| row.id.as_str()).collect::<Vec<_>>(),
        ["u1", "u2"]
    );
    let (total, page) = rows.id_page("realm-a", 2, 2);
    assert_eq!(total, 3);
    assert_eq!(page[0].id, "u3");
    assert_eq!(rows.id_page("realm-a", 0, 0), (3, Vec::new()));
    assert_eq!(rows.id_page("missing", 0, 10), (0, Vec::new()));
    assert_eq!(rows.id_page("realm-a", 10, 1), (3, Vec::new()));

    // Derived indexes stay out of the persisted, ID-keyed map and rebuild
    // when a store is reopened.
    let persisted = serde_json::to_value(&rows).unwrap();
    assert_eq!(persisted.as_object().unwrap().len(), 4);
    let mut restored: ScimRows<ScimUser> = serde_json::from_value(persisted).unwrap();
    assert_eq!(restored.realm_count("realm-b"), 1);
    assert_eq!(restored.id_page("realm-a", 1, 1).1[0].id, "u2");

    // Replacement removes/reinserts the ID, and deletion updates the count.
    let mut replacement = user("u2", "realm-a");
    replacement.user_name = "renamed".to_owned();
    restored.insert_record("u2".to_owned(), replacement);
    assert_eq!(restored.id_page("realm-a", 1, 1).1[0].user_name, "renamed");
    assert_eq!(restored.remove("u1").unwrap().id, "u1");
    assert_eq!(restored.realm_count("realm-a"), 2);

    restored.delete_realm("realm-a");
    assert_eq!(restored.realm_count("realm-a"), 0);
    assert_eq!(restored.id_page("realm-a", 0, 10), (0, Vec::new()));
    assert_eq!(restored.id_page("realm-b", 0, 10).1[0].id, "v2");
}

fn device(id: &str, realm: &str) -> ScimDeviceRecord {
    ScimDeviceRecord {
        id: id.to_owned(),
        realm_id: realm.to_owned(),
        active: true,
        external_id: None,
        display_name: Some(format!("dev-{id}")),
        mud_url: None,
        manufacturer: None,
        model: None,
        os: None,
        os_version: None,
        last_seen: None,
    }
}

fn subscription(id: &str, realm: &str, created_at: u64) -> ScimEventSubscriptionRecord {
    ScimEventSubscriptionRecord {
        id: id.to_owned(),
        realm_id: realm.to_owned(),
        callback_url: "https://example.com/hook".to_owned(),
        event_types: vec!["urn:ietf:params:scim:event:create".to_owned()],
        enabled: true,
        created_at,
    }
}

#[tokio::test]
async fn aux_pages_are_id_ordered_with_total_and_realm_isolation() {
    let (_file, repo) = TestFile::new().await;
    let a: RealmId = "realm-a".into();
    let b: RealmId = "realm-b".into();
    for id in ["d3", "d1", "d2"] {
        repo.create_scim_device(&device(id, "realm-a"))
            .await
            .unwrap();
    }
    for id in ["e2", "e1"] {
        repo.create_scim_device(&device(id, "realm-b"))
            .await
            .unwrap();
    }
    for (id, created_at) in [("s3", 3), ("s1", 1), ("s2", 2)] {
        repo.create_scim_event_subscription(&subscription(id, "realm-a", created_at))
            .await
            .unwrap();
    }
    repo.create_scim_event_subscription(&subscription("t1", "realm-b", 9))
        .await
        .unwrap();

    let (total, page) = repo.list_scim_devices_page(&a, 0, 10).await.unwrap();
    assert_eq!(total, 3);
    assert_eq!(
        page.iter().map(|d| d.id.as_str()).collect::<Vec<_>>(),
        ["d1", "d2", "d3"]
    );
    let (total, first) = repo.list_scim_devices_page(&a, 0, 2).await.unwrap();
    assert_eq!(total, 3);
    assert_eq!(
        first.iter().map(|d| d.id.as_str()).collect::<Vec<_>>(),
        ["d1", "d2"]
    );
    let (total, second) = repo.list_scim_devices_page(&a, 2, 2).await.unwrap();
    assert_eq!(total, 3);
    assert_eq!(
        second.iter().map(|d| d.id.as_str()).collect::<Vec<_>>(),
        ["d3"]
    );
    let (total, empty) = repo.list_scim_devices_page(&a, 3, 2).await.unwrap();
    assert_eq!((total, empty.len()), (3, 0));
    let (total, empty) = repo.list_scim_devices_page(&a, 0, 0).await.unwrap();
    assert_eq!((total, empty.len()), (3, 0));

    let (total, page) = repo.list_scim_devices_page(&b, 0, 10).await.unwrap();
    assert_eq!(total, 2);
    assert_eq!(
        page.iter().map(|d| d.id.as_str()).collect::<Vec<_>>(),
        ["e1", "e2"]
    );

    let (total, page) = repo
        .list_scim_event_subscriptions_page(&a, 0, 10)
        .await
        .unwrap();
    assert_eq!(total, 3);
    assert_eq!(
        page.iter().map(|d| d.id.as_str()).collect::<Vec<_>>(),
        ["s1", "s2", "s3"]
    );
    let (total, page) = repo
        .list_scim_event_subscriptions_page(&a, 1, 1)
        .await
        .unwrap();
    assert_eq!(total, 3);
    assert_eq!(
        page.iter().map(|d| d.id.as_str()).collect::<Vec<_>>(),
        ["s2"]
    );
    let (total, page) = repo
        .list_scim_event_subscriptions_page(&b, 0, 10)
        .await
        .unwrap();
    assert_eq!(total, 1);
    assert_eq!(page[0].id, "t1");
    let (total, page) = repo
        .list_scim_event_subscriptions_page(&"missing".into(), 0, 10)
        .await
        .unwrap();
    assert_eq!((total, page.len()), (0, 0));
}

#[tokio::test]
async fn aux_mutation_and_delete_update_index() {
    let (_file, repo) = TestFile::new().await;
    let realm: RealmId = "realm-a".into();
    for id in ["d1", "d2", "d3"] {
        repo.create_scim_device(&device(id, "realm-a"))
            .await
            .unwrap();
    }
    for (id, created_at) in [("s1", 1), ("s2", 2)] {
        repo.create_scim_event_subscription(&subscription(id, "realm-a", created_at))
            .await
            .unwrap();
    }

    let mut replacement = device("d2", "realm-a");
    replacement.display_name = Some("renamed".to_owned());
    let result = repo
        .mutate_scim_device(
            "d2",
            Box::new(move |_| Ok(ScimMutation::Replace(replacement))),
        )
        .await
        .unwrap()
        .unwrap();
    assert!(result.changed);
    assert_eq!(result.resource.display_name.as_deref(), Some("renamed"));
    let (total, page) = repo.list_scim_devices_page(&realm, 0, 10).await.unwrap();
    assert_eq!(total, 3);
    assert_eq!(
        page.iter().map(|d| d.id.as_str()).collect::<Vec<_>>(),
        ["d1", "d2", "d3"]
    );

    let deleted = repo
        .mutate_scim_device("d1", Box::new(|_| Ok(ScimMutation::Delete)))
        .await
        .unwrap()
        .unwrap();
    assert!(deleted.changed);
    assert_eq!(deleted.resource.id, "d1");
    let (total, page) = repo.list_scim_devices_page(&realm, 0, 10).await.unwrap();
    assert_eq!(total, 2);
    assert_eq!(
        page.iter().map(|d| d.id.as_str()).collect::<Vec<_>>(),
        ["d2", "d3"]
    );

    assert!(
        repo.delete_scim_device("d3", Some("realm-a"))
            .await
            .unwrap()
    );
    let (total, page) = repo.list_scim_devices_page(&realm, 0, 10).await.unwrap();
    assert_eq!(total, 1);
    assert_eq!(page[0].id, "d2");

    let mut upserted = device("d2", "realm-a");
    upserted.display_name = Some("upserted".to_owned());
    repo.upsert_scim_device(&upserted).await.unwrap();
    let (total, page) = repo.list_scim_devices_page(&realm, 0, 10).await.unwrap();
    assert_eq!(total, 1);
    assert_eq!(page[0].display_name.as_deref(), Some("upserted"));
    let fresh = device("d9", "realm-a");
    repo.upsert_scim_device(&fresh).await.unwrap();
    let (total, page) = repo.list_scim_devices_page(&realm, 0, 10).await.unwrap();
    assert_eq!(total, 2);
    assert_eq!(
        page.iter().map(|d| d.id.as_str()).collect::<Vec<_>>(),
        ["d2", "d9"]
    );

    let mut updated = subscription("s1", "realm-a", 1);
    updated.callback_url = "https://example.com/changed".to_owned();
    let result = repo
        .mutate_scim_event_subscription("s1", Box::new(move |_| Ok(ScimMutation::Replace(updated))))
        .await
        .unwrap()
        .unwrap();
    assert!(result.changed);
    assert_eq!(result.resource.callback_url, "https://example.com/changed");
    let mut upserted_sub = subscription("s1", "realm-a", 99);
    upserted_sub.callback_url = "https://example.com/upserted".to_owned();
    repo.upsert_scim_event_subscription(&upserted_sub)
        .await
        .unwrap();
    let stored = repo
        .get_scim_event_subscription("s1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.created_at, 1);
    assert_eq!(stored.callback_url, "https://example.com/upserted");
    assert!(
        repo.delete_scim_event_subscription("s2", Some("realm-a"))
            .await
            .unwrap()
    );
    let (total, page) = repo
        .list_scim_event_subscriptions_page(&realm, 0, 10)
        .await
        .unwrap();
    assert_eq!(total, 1);
    assert_eq!(page[0].id, "s1");
}

#[test]
fn device_external_id_index_tracks_replacement_removal_and_reopen() {
    let mut rows = AuxScimRows::<ScimDeviceRecord>::default();
    let mut first = device("d1", "realm-a");
    first.external_id = Some("ref".to_owned());
    rows.insert_indexed(first.id.clone(), first);
    let mut second = device("d2", "realm-a");
    second.external_id = Some("ref".to_owned());
    rows.insert_indexed(second.id.clone(), second);
    assert_eq!(
        rows.exact_external_id_ids("realm-a", "ref")
            .unwrap()
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        ["d1", "d2"]
    );

    let persisted = serde_json::to_value(&rows).unwrap();
    let mut restored: AuxScimRows<ScimDeviceRecord> = serde_json::from_value(persisted).unwrap();
    let mut replacement = device("d1", "realm-a");
    replacement.external_id = Some("new-ref".to_owned());
    restored.insert_indexed(replacement.id.clone(), replacement);
    assert!(
        restored
            .exact_external_id_ids("realm-a", "ref")
            .unwrap()
            .contains("d2")
    );
    assert!(
        !restored
            .exact_external_id_ids("realm-a", "ref")
            .unwrap()
            .contains("d1")
    );
    assert!(
        restored
            .exact_external_id_ids("realm-a", "new-ref")
            .unwrap()
            .contains("d1")
    );
    restored.remove("d2");
    assert!(restored.exact_external_id_ids("realm-a", "ref").is_none());
    restored.delete_realm("realm-a");
    assert!(
        restored
            .exact_external_id_ids("realm-a", "new-ref")
            .is_none()
    );
}

#[test]
fn aux_index_rejects_mismatched_persisted_ids() {
    let value = serde_json::json!({
        "map-id": serde_json::to_value(device("record-id", "realm-a")).unwrap()
    });
    assert!(serde_json::from_value::<AuxScimRows<ScimDeviceRecord>>(value).is_err());
}

#[tokio::test]
async fn cross_resource_cursor_seeks_from_key_and_preserves_orders() {
    let (_file, repo) = TestFile::new().await;
    {
        let mut store = repo.store.write().await;
        for index in 0..512 {
            let id = format!("id-{index:04}");
            store
                .scim_users
                .insert_record(id.clone(), user(&id, "realm-a"));
            store.scim_groups.insert_record(
                id.clone(),
                ScimGroup {
                    external_id: None,
                    id: id.clone(),
                    realm_id: "realm-a".into(),
                    display_name: format!("group-{id}"),
                    members_json: serde_json::json!([]),
                },
            );
            store
                .scim_devices
                .insert_indexed(id.clone(), device(&id, "realm-a"));
            store
                .scim_event_subscriptions
                .insert_indexed(id.clone(), subscription(&id, "realm-a", index));
        }
        store
            .scim_users
            .insert_record("a-foreign".into(), user("a-foreign", "realm-b"));
    }
    // Exercise the runtime repository wrapper used by application state;
    // it must forward the keyset method instead of falling back to offset.
    let repo = crate::AnyRepository::File(repo);

    let realm: RealmId = "realm-a".into();
    let after = ScimResourceCursor {
        id: "id-0510".into(),
        type_rank: 2,
    };
    let (total, page) = repo
        .query_scim_resources_page_after(&realm, ScimResourceSort::Id, None, &after, 5)
        .await
        .unwrap();
    assert_eq!(total, 2048);
    assert_eq!(
        page.iter()
            .map(|resource| (resource.id().to_owned(), resource.resource_type_rank()))
            .collect::<Vec<_>>(),
        [
            ("id-0510".into(), 3),
            ("id-0511".into(), 0),
            ("id-0511".into(), 1),
            ("id-0511".into(), 2),
            ("id-0511".into(), 3),
        ]
    );

    let type_order_after = ScimResourceCursor {
        id: "id-0510".into(),
        type_rank: 0,
    };
    let (total, page) = repo
        .query_scim_resources_page_after(
            &realm,
            ScimResourceSort::TypeThenId,
            None,
            &type_order_after,
            3,
        )
        .await
        .unwrap();
    assert_eq!(total, 2048);
    assert_eq!(
        page.iter()
            .map(|resource| (resource.id().to_owned(), resource.resource_type_rank()))
            .collect::<Vec<_>>(),
        [
            ("id-0511".into(), 0),
            ("id-0000".into(), 1),
            ("id-0001".into(), 1),
        ]
    );

    let filtered_after = ScimResourceCursor {
        id: "id-0510".into(),
        type_rank: 0,
    };
    let id_filter = ScimResourceFilter::Id("id-0510".into());
    let (total, page) = repo
        .query_scim_resources_page_after(
            &realm,
            ScimResourceSort::TypeThenId,
            Some(&id_filter),
            &filtered_after,
            10,
        )
        .await
        .unwrap();
    assert_eq!(total, 4);
    assert_eq!(
        page.iter()
            .map(ScimResource::resource_type_rank)
            .collect::<Vec<_>>(),
        [1, 2, 3]
    );

    // The same small page at early and deep anchors should yield only its
    // rows plus one lookahead per source. The test-only counter wraps the
    // actual cursor-bounded BTreeSet::range iterators used by this query.
    let work_limit = 8;
    let early = ScimResourceCursor {
        id: "id-0010".into(),
        type_rank: 2,
    };
    let deep = ScimResourceCursor {
        id: "id-0500".into(),
        type_rank: 2,
    };
    for sort in [
        ScimResourceSort::Id,
        ScimResourceSort::IdDescending,
        ScimResourceSort::TypeThenId,
    ] {
        let mut visits = Vec::with_capacity(2);
        for (label, after) in [("early", &early), ("deep", &deep)] {
            super::reset_resource_range_visits();
            let (_, page) = repo
                .query_scim_resources_page_after(&realm, sort, None, after, work_limit)
                .await
                .unwrap();
            let visited = super::resource_range_visits();
            assert_eq!(page.len(), work_limit);
            assert!(
                visited >= work_limit,
                "{label} {sort:?} counted only {visited} source keys for {work_limit}-row page"
            );
            assert!(
                visited <= work_limit + 4,
                "{label} {sort:?} visited {visited} source keys for {work_limit}-row page"
            );
            visits.push(visited);
        }
        assert!(
            visits[1] <= visits[0] + 4,
            "deep {sort:?} visited {} vs early {}; seek work must not grow with prefix",
            visits[1],
            visits[0]
        );
    }
}

#[tokio::test]
async fn aux_index_survives_reopen_realm_delete_and_json_shape() {
    let (file, repo) = TestFile::new().await;
    repo.create_realm(
        &"tenant".into(),
        &"realm-a".into(),
        "https://issuer-a.example.com",
        None,
    )
    .await
    .unwrap();
    repo.create_realm(
        &"tenant".into(),
        &"realm-b".into(),
        "https://issuer-b.example.com",
        None,
    )
    .await
    .unwrap();
    for id in ["d2", "d1"] {
        repo.create_scim_device(&device(id, "realm-a"))
            .await
            .unwrap();
    }
    repo.create_scim_device(&device("e1", "realm-b"))
        .await
        .unwrap();
    repo.create_scim_event_subscription(&subscription("s2", "realm-a", 2))
        .await
        .unwrap();
    repo.create_scim_event_subscription(&subscription("s1", "realm-a", 1))
        .await
        .unwrap();

    let persisted: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&file.0).unwrap()).unwrap();
    assert!(persisted["store"]["scim_devices"]["d1"].is_object());
    assert!(persisted["store"]["scim_devices"]["d2"].is_object());
    assert!(persisted["store"]["scim_event_subscriptions"]["s1"].is_object());

    drop(repo);
    let repo = file.reopen().await;
    let (total, page) = repo
        .list_scim_devices_page(&"realm-a".into(), 0, 10)
        .await
        .unwrap();
    assert_eq!(total, 2);
    assert_eq!(
        page.iter().map(|d| d.id.as_str()).collect::<Vec<_>>(),
        ["d1", "d2"]
    );
    let (total, page) = repo
        .list_scim_event_subscriptions_page(&"realm-a".into(), 0, 10)
        .await
        .unwrap();
    assert_eq!(total, 2);
    assert_eq!(
        page.iter().map(|d| d.id.as_str()).collect::<Vec<_>>(),
        ["s1", "s2"]
    );

    repo.upsert_scim_device(&device("d3", "realm-a"))
        .await
        .unwrap();
    let (total, _) = repo
        .list_scim_devices_page(&"realm-a".into(), 0, 10)
        .await
        .unwrap();
    assert_eq!(total, 3);
    drop(repo);
    let repo = file.reopen().await;
    let (total, page) = repo
        .list_scim_devices_page(&"realm-a".into(), 0, 10)
        .await
        .unwrap();
    assert_eq!(total, 3);
    assert_eq!(
        page.iter().map(|d| d.id.as_str()).collect::<Vec<_>>(),
        ["d1", "d2", "d3"]
    );

    repo.delete_realm(&"realm-a".into(), &"tenant".into())
        .await
        .unwrap();
    let (total, page) = repo
        .list_scim_devices_page(&"realm-a".into(), 0, 10)
        .await
        .unwrap();
    assert_eq!((total, page.len()), (0, 0));
    let (total, page) = repo
        .list_scim_event_subscriptions_page(&"realm-a".into(), 0, 10)
        .await
        .unwrap();
    assert_eq!((total, page.len()), (0, 0));
    let (total, page) = repo
        .list_scim_devices_page(&"realm-b".into(), 0, 10)
        .await
        .unwrap();
    assert_eq!(total, 1);
    assert_eq!(page[0].id, "e1");
    drop(repo);
    let repo = file.reopen().await;
    let (total, _) = repo
        .list_scim_devices_page(&"realm-a".into(), 0, 10)
        .await
        .unwrap();
    assert_eq!(total, 0);
    let (total, page) = repo
        .list_scim_devices_page(&"realm-b".into(), 0, 10)
        .await
        .unwrap();
    assert_eq!(total, 1);
    assert_eq!(page[0].id, "e1");
}
