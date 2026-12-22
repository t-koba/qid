use super::fixtures::user;
use super::*;

pub(super) fn kind_rank(resource: &ScimResource) -> u8 {
    resource.resource_type_rank()
}

pub(super) fn assert_default_order(page: &[ScimResource]) {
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

pub(super) fn assert_id_order(page: &[ScimResource]) {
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

pub(super) fn resource_cursor(resource: &ScimResource) -> ScimResourceCursor {
    ScimResourceCursor {
        id: resource.id().to_owned(),
        type_rank: resource.resource_type_rank(),
    }
}

pub(super) async fn assert_keyset_pages(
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

pub(super) async fn assert_mutation_safe_keyset(
    repo: &AnyRepository,
    realm: &RealmId,
    prefix: &str,
) {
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

pub(super) const SORTS: [ScimResourceSort; 3] = [
    ScimResourceSort::TypeThenId,
    ScimResourceSort::Id,
    ScimResourceSort::IdDescending,
];
