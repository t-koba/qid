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

// Deterministic churn: writers only insert; each read asserts its own
// snapshot is exact and ordered, and the quiesced total is exact.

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

use churn::exercise_churn;
use cross_resource::exercise_cross_resource;
use fixtures::device;

mod churn;
mod cross_resource;
mod fixtures;
mod ordering;
