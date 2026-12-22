use super::fixtures::{device, group, subscription, user};
use super::ordering::{
    SORTS, assert_default_order, assert_id_order, assert_keyset_pages, assert_mutation_safe_keyset,
    kind_rank, resource_cursor,
};
use super::*;

pub(super) async fn exercise_cross_resource(repo: &AnyRepository, prefix: &str) {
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
