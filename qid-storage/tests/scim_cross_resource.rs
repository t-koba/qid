#![cfg(test)]

//! Cross-resource SCIM paging contract.
//!
//! File and SQLite cover default resource-type-then-ID order, global
//! ID-ascending order with type rank tie-break, exact `id eq` filtering,
//! cross-type same-ID ties, offset/count boundaries, cross-realm isolation and
//! snapshot-consistent churn. An environment-gated PostgreSQL test runs the
//! same repository contract in CI; local runs skip it when
//! `QID_TEST_POSTGRES_URL` is unset.

use qid_core::{
    models::{ScimGroup, ScimUser},
    tenant::{RealmId, TenantId},
};
use qid_storage::{
    AnyRepository, RealmRepository, ScimDeviceRecord, ScimEventSubscriptionRecord, ScimRepository,
    ScimResource, ScimResourceCursor, ScimResourceFilter, ScimResourceSort, SqlRepository,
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

fn resource_cursor(resource: &ScimResource) -> ScimResourceCursor {
    ScimResourceCursor {
        id: resource.id().to_owned(),
        type_rank: resource.resource_type_rank(),
    }
}

async fn assert_keyset_pages(
    repo: &AnyRepository,
    realm: &RealmId,
    sort: ScimResourceSort,
    filter: Option<&ScimResourceFilter>,
) {
    let (total, expected) = repo
        .query_scim_resources_page(realm, sort, filter, 0, 32)
        .await
        .unwrap();
    let (first_total, first_page) = repo
        .query_scim_resources_page(realm, sort, filter, 0, 3)
        .await
        .unwrap();
    assert_eq!(first_total, total);
    let Some(last) = first_page.last() else {
        assert!(expected.is_empty());
        return;
    };
    let mut cursor = resource_cursor(last);
    let mut actual = first_page;
    for _ in 0..=expected.len() {
        let (continued_total, page) = repo
            .query_scim_resources_page_after(realm, sort, filter, &cursor, 3)
            .await
            .unwrap();
        assert_eq!(continued_total, total);
        assert_eq!(page.len(), (total - actual.len()).min(3));
        if page.is_empty() {
            break;
        }
        actual.extend(page.iter().cloned());
        cursor = resource_cursor(page.last().expect("nonempty continuation page"));
        assert!(
            actual.len() <= total,
            "keyset continuation repeated resources"
        );
    }
    assert_eq!(actual, expected);
}

async fn assert_mutation_safe_keyset(repo: &AnyRepository, realm: &RealmId, prefix: &str) {
    let (before_total, before) = repo
        .query_scim_resources_page(realm, ScimResourceSort::TypeThenId, None, 0, usize::MAX)
        .await
        .unwrap();
    let (_, first_page) = repo
        .query_scim_resources_page(realm, ScimResourceSort::TypeThenId, None, 0, 2)
        .await
        .unwrap();
    let cursor = resource_cursor(first_page.last().expect("initial page"));
    let boundary = before
        .iter()
        .position(|resource| resource_cursor(resource) == cursor)
        .expect("cursor belongs to initial result set");
    let expected = before[boundary + 1..].to_vec();

    let deleted = repo
        .delete_scim_user(&format!("{prefix}-tie"), Some(realm.0.as_str()))
        .await
        .unwrap();
    assert!(deleted.is_some(), "delete a result before the cursor");
    repo.create_scim_user(&user(
        &format!("{prefix}-000-before-cursor"),
        &realm.0,
        "inserted-before-cursor",
    ))
    .await
    .unwrap();

    repo.delete_scim_user(&cursor.id, Some(realm.0.as_str()))
        .await
        .unwrap()
        .expect("delete the anchor itself");
    let (after_total, after_page) = repo
        .query_scim_resources_page_after(
            realm,
            ScimResourceSort::TypeThenId,
            None,
            &cursor,
            before_total,
        )
        .await
        .unwrap();
    assert_eq!(after_total, before_total - 1);
    assert_eq!(after_page, expected);
}

const SORTS: [ScimResourceSort; 3] = [
    ScimResourceSort::TypeThenId,
    ScimResourceSort::Id,
    ScimResourceSort::IdDescending,
];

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
        let user_id = format!("{prefix}-u-{suffix}");
        let mut scim_user = user(&user_id, a, &format!("user-{suffix}"));
        if suffix == "a" {
            scim_user.external_id = Some(format!("{prefix}-external-user-a"));
        } else {
            scim_user.external_id = Some(format!("{prefix}-shared"));
        }
        repo.create_scim_user(&scim_user).await.unwrap();

        let mut scim_group = group(
            &format!("{prefix}-g-{suffix}"),
            a,
            &format!("group-{suffix}"),
        );
        if suffix == "a" {
            scim_group.external_id = Some(format!("{prefix}-external-group-a"));
        } else {
            scim_group.external_id = Some(format!("{prefix}-shared"));
        }
        repo.create_scim_group(&scim_group).await.unwrap();

        let mut scim_device = device(&format!("{prefix}-d-{suffix}"), a);
        if suffix == "a" {
            scim_device.external_id = Some(format!("{prefix}-external-device-a"));
        } else {
            scim_device.external_id = Some(format!("{prefix}-shared"));
        }
        repo.create_scim_device(&scim_device).await.unwrap();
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
    let mut other_user = user(&format!("{prefix}-u-x"), b, "user-x");
    other_user.external_id = Some(format!("{prefix}-external-user-x"));
    repo.create_scim_user(&other_user).await.unwrap();
    repo.create_scim_device(&device(&format!("{prefix}-d-x"), b))
        .await
        .unwrap();
    // An empty Group index contributes neither rows nor offset.
    for offset in [0, 1] {
        let (total, page) = repo
            .query_scim_resources_page(
                &realm_b,
                ScimResourceSort::TypeThenId,
                None,
                offset,
                usize::MAX,
            )
            .await
            .unwrap();
        assert_eq!(total, 2);
        assert_eq!(
            page.iter().map(kind_rank).collect::<Vec<_>>(),
            [0, 2][offset..]
        );
    }
    repo.create_scim_group(&group(&format!("{prefix}-g-x"), b, "group-x"))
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

    let descending = ScimResourceSort::IdDescending;
    let mut expected = full.clone();
    // Stable sort keeps default type order for equal IDs.
    expected.sort_by(|a, b| b.id().cmp(a.id()));
    let (t, page) = repo
        .query_scim_resources_page(&realm_a, descending, None, 1, 7)
        .await
        .unwrap();
    assert_eq!(t, total);
    assert_eq!(page, expected[1..8]);
    let shared = ScimResourceFilter::ExternalId(format!("{prefix}-shared"));
    let (t, first) = repo
        .query_scim_resources_page(&realm_a, descending, Some(&shared), 0, 1)
        .await
        .unwrap();
    assert_eq!(t, 3);
    assert_eq!(first[0].id(), format!("{prefix}-u-b"));
    let (t, rest) = repo
        .query_scim_resources_page_after(
            &realm_a,
            descending,
            Some(&shared),
            &resource_cursor(&first[0]),
            3,
        )
        .await
        .unwrap();
    assert_eq!(t, 3);
    assert_eq!(rest.iter().map(kind_rank).collect::<Vec<_>>(), [1, 2]);

    // Exact `id eq` filtering.
    let tie = format!("{prefix}-tie");
    let tie_filter = ScimResourceFilter::Id(tie.clone());
    for sort in SORTS {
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
        assert_keyset_pages(repo, &realm_a, sort, Some(&tie_filter)).await;
        // Offset/count boundaries on the filtered view.
        let (ft, fp) = repo
            .query_scim_resources_page(&realm_a, sort, Some(&tie_filter), 1, 2)
            .await
            .unwrap();
        assert_eq!((ft, fp.len()), (4, 2));
        assert_eq!(fp, page[1..3]);
        let cursor = resource_cursor(&page[0]);
        let continued = repo
            .query_scim_resources_page_after(&realm_a, sort, Some(&tie_filter), &cursor, 2)
            .await
            .unwrap();
        assert_eq!(continued, (ft, fp));
        for miss in [tie.to_ascii_uppercase(), format!("{tie}\0suffix")] {
            let filter = ScimResourceFilter::Id(miss);
            assert_eq!(
                repo.query_scim_resources_page(&realm_a, sort, Some(&filter), 0, 2)
                    .await
                    .unwrap(),
                (0, vec![])
            );
            assert_eq!(
                repo.query_scim_resources_page_after(&realm_a, sort, Some(&filter), &cursor, 2)
                    .await
                    .unwrap(),
                (0, vec![])
            );
        }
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
    for sort in SORTS {
        let (t, page) = repo
            .query_scim_resources_page(&realm_a, sort, Some(&single_filter), 0, usize::MAX)
            .await
            .unwrap();
        assert_eq!((t, page.len()), (1, 1));
        assert!(matches!(page[0], ScimResource::User(_)));
        assert_eq!(page[0].id(), single);
    }
    // Exact, case-sensitive externalId matches across every type that exposes it.
    for (external_id, expected_rank) in [
        (format!("{prefix}-external-user-a"), 0),
        (format!("{prefix}-external-group-a"), 1),
        (format!("{prefix}-external-device-a"), 2),
    ] {
        let filter = ScimResourceFilter::ExternalId(external_id.clone());
        for sort in SORTS {
            let (t, page) = repo
                .query_scim_resources_page(&realm_a, sort, Some(&filter), 0, 32)
                .await
                .unwrap();
            assert_eq!((t, page.len()), (1, 1));
            assert_eq!(page[0].resource_type_rank(), expected_rank);
            assert_keyset_pages(repo, &realm_a, sort, Some(&filter)).await;
        }
        let case_mismatch = ScimResourceFilter::ExternalId(external_id.to_ascii_uppercase());
        let (t, page) = repo
            .query_scim_resources_page(
                &realm_a,
                ScimResourceSort::TypeThenId,
                Some(&case_mismatch),
                0,
                32,
            )
            .await
            .unwrap();
        assert_eq!((t, page.len()), (0, 0));
    }
    let other_external_filter = ScimResourceFilter::ExternalId(format!("{prefix}-external-user-x"));
    let (t, page) = repo
        .query_scim_resources_page(
            &realm_a,
            ScimResourceSort::TypeThenId,
            Some(&other_external_filter),
            0,
            32,
        )
        .await
        .unwrap();
    assert_eq!((t, page.len()), (0, 0));
    let (t, page) = repo
        .query_scim_resources_page(
            &realm_b,
            ScimResourceSort::TypeThenId,
            Some(&other_external_filter),
            0,
            32,
        )
        .await
        .unwrap();
    assert_eq!((t, page.len()), (1, 1));

    // Missing ID and cross-realm isolation for the filter.
    let missing_filter = ScimResourceFilter::Id("no-such-id".to_owned());
    for sort in SORTS {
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

    // Canonical `resourceType` selection: each canonical value selects exactly
    // its own type with an exact total, realm isolation, offset boundaries and
    // keyset continuation under all sorts; unknown values match nothing.
    for (value, expected_rank) in [
        ("User", 0u8),
        ("Group", 1u8),
        ("Device", 2u8),
        ("EventSubscription", 3u8),
    ] {
        let filter = ScimResourceFilter::ResourceType(value.to_owned());
        for sort in SORTS {
            let (total, full) = repo
                .query_scim_resources_page(&realm_a, sort, Some(&filter), 0, 32)
                .await
                .unwrap();
            assert_eq!(total, 3, "{value} total for {sort:?}");
            assert_eq!(full.len(), 3, "{value} page for {sort:?}");
            assert!(
                full.iter()
                    .all(|r| r.resource_type_rank() == expected_rank && r.realm_id() == a),
                "{value} selection for {sort:?}"
            );
            for window in full.windows(2) {
                assert!(
                    (window[0].id() > window[1].id()) == (sort == ScimResourceSort::IdDescending),
                    "{value} page has wrong ID order for {sort:?}"
                );
            }
            assert_keyset_pages(repo, &realm_a, sort, Some(&filter)).await;
            // Exercise continuation from an actual mid-page cursor in this
            // single-type result, including on the environment-gated PG path.
            let (first_total, first_page) = repo
                .query_scim_resources_page(&realm_a, sort, Some(&filter), 0, 1)
                .await
                .unwrap();
            assert_eq!(
                (first_total, first_page.len()),
                (3, 1),
                "{value} first cursor page for {sort:?}"
            );
            assert_eq!(
                first_page.as_slice(),
                &full[..1],
                "{value} first cursor item for {sort:?}"
            );
            let cursor = resource_cursor(&first_page[0]);
            let (next_total, next_page) = repo
                .query_scim_resources_page_after(&realm_a, sort, Some(&filter), &cursor, 2)
                .await
                .unwrap();
            assert_eq!(next_total, 3, "{value} continuation total for {sort:?}");
            assert_eq!(
                next_page,
                full[1..],
                "{value} cursor continuation for {sort:?}"
            );
            let (ft, fp) = repo
                .query_scim_resources_page(&realm_a, sort, Some(&filter), 1, 1)
                .await
                .unwrap();
            assert_eq!((ft, fp.len()), (3, 1), "{value} index page for {sort:?}");
            assert_eq!(fp, full[1..2], "{value} index slice for {sort:?}");
            let (ft, fp) = repo
                .query_scim_resources_page(&realm_a, sort, Some(&filter), 3, 5)
                .await
                .unwrap();
            assert_eq!(
                (ft, fp.len()),
                (3, 0),
                "{value} past-end index for {sort:?}"
            );
            let (ft, fp) = repo
                .query_scim_resources_page(&realm_a, sort, Some(&filter), 0, 0)
                .await
                .unwrap();
            assert_eq!((ft, fp.len()), (3, 0), "{value} empty limit for {sort:?}");
            let (t, page) = repo
                .query_scim_resources_page(&realm_b, sort, Some(&filter), 0, 32)
                .await
                .unwrap();
            assert_eq!(
                (t, page.len()),
                (1, 1),
                "{value} other-realm total for {sort:?}"
            );
            assert_eq!(page[0].resource_type_rank(), expected_rank);
            assert_eq!(page[0].realm_id(), b);
        }
        let (t, page) = repo
            .query_scim_resources_page(
                &RealmId::from("missing"),
                ScimResourceSort::TypeThenId,
                Some(&filter),
                0,
                32,
            )
            .await
            .unwrap();
        assert_eq!((t, page.len()), (0, 0), "{value} missing realm");
    }
    // Unknown `resourceType` values are case-sensitive and match nothing on
    // both the index and cursor paths under all sorts.
    for unknown in ["user", "Bogus"] {
        let filter = ScimResourceFilter::ResourceType(unknown.to_owned());
        for sort in SORTS {
            let (t, page) = repo
                .query_scim_resources_page(&realm_a, sort, Some(&filter), 0, 32)
                .await
                .unwrap();
            assert_eq!((t, page.len()), (0, 0), "unknown {unknown:?} for {sort:?}");
            let (t, page) = repo
                .query_scim_resources_page_after(
                    &realm_a,
                    sort,
                    Some(&filter),
                    &ScimResourceCursor {
                        id: format!("{prefix}-u-a"),
                        type_rank: 0,
                    },
                    10,
                )
                .await
                .unwrap();
            assert_eq!(
                (t, page.len()),
                (0, 0),
                "unknown {unknown:?} cursor for {sort:?}"
            );
        }
    }
    // Lower-rank `TypeThenId` cursors resume the whole selected later type
    // with no anchor predicate; this is the continuation that previously left
    // a positional-parameter hole in the PostgreSQL single-type query.
    let device_filter = ScimResourceFilter::ResourceType("Device".to_owned());
    let before = ScimResourceCursor {
        id: format!("{prefix}-u-a"),
        type_rank: 0,
    };
    let (total, page) = repo
        .query_scim_resources_page_after(
            &realm_a,
            ScimResourceSort::TypeThenId,
            Some(&device_filter),
            &before,
            10,
        )
        .await
        .unwrap();
    assert_eq!(total, 3, "lower-rank device total");
    assert_eq!(page.len(), 3, "lower-rank device page");
    assert!(page.iter().all(|r| r.resource_type_rank() == 2));
    for window in page.windows(2) {
        assert!(window[0].id() < window[1].id());
    }
    // Global-ID cursors from a lower rank still bound the single type by ID.
    let (total, page) = repo
        .query_scim_resources_page_after(
            &realm_a,
            ScimResourceSort::Id,
            Some(&device_filter),
            &ScimResourceCursor {
                id: String::new(),
                type_rank: 0,
            },
            10,
        )
        .await
        .unwrap();
    assert_eq!(total, 3, "lower-rank global device total");
    assert_eq!(page.len(), 3, "lower-rank global device page");
    assert!(page.iter().all(|r| r.resource_type_rank() == 2));
    // A cursor past the selected type preserves the total but returns nothing.
    let user_filter = ScimResourceFilter::ResourceType("User".to_owned());
    let past = ScimResourceCursor {
        id: "zzz".to_owned(),
        type_rank: 3,
    };
    let (total, page) = repo
        .query_scim_resources_page_after(
            &realm_a,
            ScimResourceSort::TypeThenId,
            Some(&user_filter),
            &past,
            10,
        )
        .await
        .unwrap();
    assert_eq!((total, page.len()), (3, 0), "past-type user cursor");

    for sort in SORTS {
        assert_keyset_pages(repo, &realm_a, sort, None).await;
    }
    assert_mutation_safe_keyset(repo, &realm_a, prefix).await;

    let typed_id = ScimResourceFilter::TypedId {
        resource_type: "EventSubscription".into(),
        id: tie.clone(),
    };
    let (total, page) = repo
        .query_scim_resources_page(&realm_a, descending, Some(&typed_id), 0, 1)
        .await
        .unwrap();
    assert_eq!(total, 1);
    assert_eq!(kind_rank(&page[0]), 3);
    assert_eq!(page[0].id(), tie);
    assert_keyset_pages(repo, &realm_a, descending, Some(&typed_id)).await;

    let typed_external = |name: &str| ScimResourceFilter::TypedExternalId {
        resource_type: name.into(),
        external_id: format!("{prefix}-shared"),
    };
    for filter in [
        typed_external("EventSubscription"),
        typed_external("group"),
        ScimResourceFilter::TypedId {
            resource_type: "Bogus".into(),
            id: tie,
        },
    ] {
        assert_eq!(
            repo.query_scim_resources_page(&realm_a, descending, Some(&filter), 0, 1)
                .await
                .unwrap(),
            (0, vec![])
        );
    }
    let filter = typed_external("Group");
    let mut extra = group(&format!("{prefix}-extra"), &realm_a.0, "extra");
    extra.external_id = Some(format!("{prefix}-shared"));
    repo.create_scim_group(&extra).await.unwrap();
    for sort in SORTS {
        let (total, page) = repo
            .query_scim_resources_page(&realm_a, sort, Some(&filter), 0, 2)
            .await
            .unwrap();
        assert_eq!(total, 2);
        assert!(page.iter().all(|r| kind_rank(r) == 1));
        let tail = repo
            .query_scim_resources_page(&realm_a, sort, Some(&filter), 1, 1)
            .await
            .unwrap();
        assert_eq!(tail, (2, vec![page[1].clone()]));
        assert_eq!(
            repo.query_scim_resources_page_after(
                &realm_a,
                sort,
                Some(&filter),
                &resource_cursor(&page[0]),
                1
            )
            .await
            .unwrap(),
            tail
        );
        if sort == ScimResourceSort::TypeThenId {
            // Lower-rank anchors require no SQL seek parameter.
            let before = ScimResourceCursor {
                type_rank: 0,
                id: "zzz".into(),
            };
            assert_eq!(
                repo.query_scim_resources_page_after(&realm_a, sort, Some(&filter), &before, 2)
                    .await
                    .unwrap(),
                (2, page)
            );
        }
    }
}

// Deterministic churn: writers only insert; each read asserts its own
// snapshot is exact and ordered, and the quiesced total is exact.
async fn exercise_churn(repo: Arc<AnyRepository>, prefix: &str) {
    let realm = RealmId::from(format!("{prefix}-corp").as_str());
    let (initial, _) = repo
        .query_scim_resources_page(&realm, ScimResourceSort::TypeThenId, None, 0, usize::MAX)
        .await
        .unwrap();
    let start = Arc::new(tokio::sync::Barrier::new(5));
    let writers = (0..4)
        .map(|worker| {
            let repo = Arc::clone(&repo);
            let realm = realm.clone();
            let prefix = prefix.to_owned();
            let start = Arc::clone(&start);
            tokio::spawn(async move {
                start.wait().await;
                for i in 0..5 {
                    let id = format!("{prefix}-churn-{worker}-{i}");
                    match worker {
                        0 => repo
                            .create_scim_user(&user(&id, &realm.0, &format!("churn-{worker}-{i}")))
                            .await
                            .unwrap(),
                        1 => repo
                            .create_scim_group(&group(
                                &id,
                                &realm.0,
                                &format!("churn-{worker}-{i}"),
                            ))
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
                    tokio::task::yield_now().await;
                }
            })
        })
        .collect::<Vec<_>>();
    start.wait().await;
    // Release writers and reader together; validate each query independently.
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
    // SQLite text IDs can contain NUL; compare the suffix as well.
    let realm = RealmId::from(format!("{prefix}-corp").as_str());
    let id = format!("{prefix}-tie\0device");
    repo.create_scim_device(&device(&id, realm.as_str()))
        .await
        .unwrap();
    let filter = ScimResourceFilter::Id(id.clone());
    let (total, page) = repo
        .query_scim_resources_page(&realm, ScimResourceSort::Id, Some(&filter), 0, 2)
        .await
        .unwrap();
    assert_eq!((total, page.len()), (1, 1));
    assert_eq!(page[0].id(), id);
    let repo = match Arc::try_unwrap(repo) {
        Ok(repo) => repo,
        Err(_) => panic!("repository tasks remain after race tests"),
    };
    if let AnyRepository::Sql(repo) = repo {
        repo.close().await;
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn postgres_scim_cross_resource_pages_across_types() {
    let url = match std::env::var("QID_TEST_POSTGRES_URL") {
        Ok(url) => url,
        Err(std::env::VarError::NotPresent) => {
            eprintln!(
                "skipping PostgreSQL SCIM cross-resource paging: QID_TEST_POSTGRES_URL is unset"
            );
            return;
        }
        Err(_) => panic!("QID_TEST_POSTGRES_URL must be valid Unicode"),
    };
    assert!(
        url.starts_with("postgres://") || url.starts_with("postgresql://"),
        "QID_TEST_POSTGRES_URL must be a PostgreSQL URL"
    );

    let sql = SqlRepository::connect(&url).await.unwrap();
    sql.migrate().await.unwrap();
    let repo = Arc::new(AnyRepository::Sql(sql.clone()));
    let prefix = format!("postgres-{}", ulid::Ulid::new());
    exercise_cross_resource(&repo, &prefix).await;
    exercise_churn(Arc::clone(&repo), &prefix).await;

    let tenant = TenantId::from(format!("{prefix}-tenant").as_str());
    for suffix in ["corp", "other", "inter"] {
        let realm = RealmId::from(format!("{prefix}-{suffix}").as_str());
        repo.delete_realm(&realm, &tenant).await.unwrap();
    }
    let repo = match Arc::try_unwrap(repo) {
        Ok(repo) => repo,
        Err(_) => panic!("repository tasks remain after PostgreSQL paging tests"),
    };
    drop(repo);
    sql.close().await;
}
