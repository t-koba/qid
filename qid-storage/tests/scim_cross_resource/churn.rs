use super::fixtures::{device, group, subscription, user};
use super::ordering::{assert_default_order, assert_id_order};
use super::*;

pub(super) async fn exercise_churn(repo: Arc<AnyRepository>, prefix: &str) {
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
