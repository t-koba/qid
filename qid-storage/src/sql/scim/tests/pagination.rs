use super::super::*;
use super::*;
use std::borrow::Cow;

#[tokio::test]
async fn scim_root_page_preserves_descending_order_across_id_batches() {
    use crate::{ScimRepository, ScimResourceSort};
    use qid_core::tenant::RealmId;

    let repo = sqlite_repo().await;
    let count = super::super::SCIM_RESOURCE_ID_BATCH_SIZE + 1;
    sqlx::query("INSERT INTO realms (id, tenant_id, issuer) VALUES ('realm', 'tenant', 'https://example.com')")
        .execute(&repo.pool).await.unwrap();
    sqlx::query(
        "WITH RECURSIVE ids(n) AS (
            VALUES (1) UNION ALL SELECT n + 1 FROM ids WHERE n < $1
         )
         INSERT INTO scim_users (id, realm_id, user_name)
         SELECT printf('u%06d', n), 'realm', printf('user%d', n) FROM ids",
    )
    .bind(i64::try_from(count).unwrap())
    .execute(&repo.pool)
    .await
    .unwrap();

    let (total, page) = repo
        .query_scim_resources_page(
            &RealmId("realm".into()),
            ScimResourceSort::IdDescending,
            None,
            0,
            count,
        )
        .await
        .unwrap();
    assert_eq!(total, count);
    assert_eq!(page.len(), count);
    for (resource, n) in page.iter().zip((1..=count).rev()) {
        assert_eq!(resource.id(), format!("u{n:06}"));
    }
    repo.close().await;
}

#[tokio::test]
async fn scim_page_indexes_match_realm_and_id_order() {
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .unwrap();
    let mut legacy = sqlx::migrate!("./migrations");
    legacy.migrations = Cow::Owned(
        MIGRATOR
            .iter()
            .filter(|migration| migration.version < AUX_PAGE_INDEX_VERSION)
            .cloned()
            .collect(),
    );
    legacy.run(&pool).await.unwrap();
    MIGRATOR.run(&pool).await.unwrap();

    for (table, index, old_index) in [
        ("scim_users", "idx_scim_users_realm_id_sort", None),
        ("scim_groups", "idx_scim_groups_realm_id_sort", None),
        (
            "scim_devices",
            "idx_scim_devices_realm_id_sort",
            Some("idx_scim_devices_realm"),
        ),
        (
            "scim_event_subscriptions",
            "idx_scim_event_subscriptions_realm_id_sort",
            Some("idx_scim_event_subscriptions_realm"),
        ),
    ] {
        for order in ["id ASC", "id COLLATE BINARY DESC"] {
            let plan = sqlx::query_as::<_, (i64, i64, i64, String)>(AssertSqlSafe(format!(
                "EXPLAIN QUERY PLAN SELECT * FROM {table} WHERE realm_id = ? ORDER BY {order} LIMIT ? OFFSET ?"
            )))
            .bind("realm")
            .bind(1_i64)
            .bind(0_i64)
            .fetch_all(&pool)
            .await
            .unwrap();
            assert!(
                plan.iter().any(|(_, _, _, detail)| detail.contains(index)),
                "{table}: {plan:?}"
            );
            assert!(
                plan.iter()
                    .all(|(_, _, _, detail)| !detail.contains("USE TEMP B-TREE FOR ORDER BY")),
                "{table}: {plan:?}"
            );
        }
        let Some(old_index) = old_index else { continue };
        let old_index_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = ?",
        )
        .bind(old_index)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(old_index_count, 0, "{old_index}");
    }
    pool.close().await;
}

#[tokio::test]
async fn scim_device_external_id_index_supports_exact_count_and_page() {
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .unwrap();
    MIGRATOR.run(&pool).await.unwrap();
    sqlx::query("INSERT INTO realms (id, tenant_id, issuer) VALUES ('realm', 'tenant', 'https://example.com')")
        .execute(&pool)
        .await
        .unwrap();
    let mut tx = pool.begin().await.unwrap();
    for index in 0..2_000 {
        let external_id = if index < 3 {
            "match".to_owned()
        } else {
            format!("filler-{index:04}")
        };
        sqlx::query(
            "INSERT INTO scim_devices (id, realm_id, active, external_id) VALUES (?, ?, 1, ?)",
        )
        .bind(format!("device-{index:04}"))
        .bind("realm")
        .bind(external_id)
        .execute(&mut *tx)
        .await
        .unwrap();
    }
    tx.commit().await.unwrap();
    sqlx::query("ANALYZE").execute(&pool).await.unwrap();

    for (select, tail) in [
        ("COUNT(*)", ""),
        ("id", " ORDER BY id ASC LIMIT ? OFFSET ?"),
    ] {
        let mut query = sqlx::query_as::<_, (i64, i64, i64, String)>(AssertSqlSafe(format!(
            "EXPLAIN QUERY PLAN SELECT {select} FROM scim_devices WHERE realm_id = ? AND substr(external_id, 1, 128) COLLATE BINARY = substr(?, 1, 128) AND external_id COLLATE BINARY = ?{tail}"
        )))
        .bind("realm")
        .bind("match")
        .bind("match");
        if !tail.is_empty() {
            query = query.bind(2_i64).bind(0_i64);
        }
        let plan = query.fetch_all(&pool).await.unwrap();
        assert!(
            plan.iter().any(|(_, _, _, detail)| {
                detail.starts_with("SEARCH ")
                    && detail.contains("idx_scim_devices_realm_external_id")
                    && detail.contains("(realm_id=? AND <expr>=?)")
            }),
            "{plan:?}"
        );
    }
    pool.close().await;
}

#[tokio::test]
async fn postgres_scim_typethenid_page_holds_count_snapshot_across_commit() {
    use super::super::{SCIM_PAGE_AFTER_COUNT_GATE, ScimPageAfterCountGate, SqlRepository};
    use crate::{RealmRepository, ScimRepository, ScimResourceSort};
    use qid_core::models::ScimUser;
    use qid_core::tenant::{RealmId, TenantId};
    use std::sync::Arc;
    use std::time::Duration;

    let url = match std::env::var("QID_TEST_POSTGRES_URL") {
        Ok(url) => url,
        Err(std::env::VarError::NotPresent) => {
            eprintln!(
                "skipping PostgreSQL SCIM TypeThenId snapshot test: QID_TEST_POSTGRES_URL is unset"
            );
            return;
        }
        Err(_) => panic!("QID_TEST_POSTGRES_URL must be valid Unicode"),
    };
    assert!(
        url.starts_with("postgres://") || url.starts_with("postgresql://"),
        "QID_TEST_POSTGRES_URL must be a PostgreSQL URL"
    );

    let repo = SqlRepository::connect(&url).await.unwrap();
    repo.migrate().await.unwrap();

    let tag = ulid::Ulid::new().to_string();
    let tenant = TenantId::from(format!("pg-snap-{tag}-tenant").as_str());
    let realm = RealmId::from(format!("pg-snap-{tag}-corp").as_str());
    repo.create_realm(
        &tenant,
        &realm,
        &format!("https://example.test/pg-snap-{tag}"),
        None,
    )
    .await
    .unwrap();

    fn snap_user(id: &str, realm: &str, name: &str) -> ScimUser {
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

    let first_id = format!("pg-snap-{tag}-a");
    let first = snap_user(&first_id, &realm.0, &format!("pg-snap-{tag}-alice"));
    repo.create_scim_user(&first).await.unwrap();

    // Pause the page query after its COUNT(s) but before page materialization.
    // The second user commits through a separate task without the gate, so it
    // must not leak into the paused snapshot.
    let gate = Arc::new(ScimPageAfterCountGate {
        reached: tokio::sync::Notify::new(),
        release: tokio::sync::Notify::new(),
    });
    let gated_repo = repo.clone();
    let gated_realm = realm.clone();
    let gated_gate = Arc::clone(&gate);
    let gated = tokio::spawn(async move {
        SCIM_PAGE_AFTER_COUNT_GATE
            .scope(gated_gate, async move {
                gated_repo
                    .query_scim_resources_page(
                        &gated_realm,
                        ScimResourceSort::TypeThenId,
                        None,
                        0,
                        10,
                    )
                    .await
            })
            .await
    });

    tokio::time::timeout(Duration::from_secs(10), gate.reached.notified())
        .await
        .expect("page query must reach the after-count gate");
    // `Notify::notified` completes immediately when a permit is stored, so
    // this timeout is only a deadlock bound, never a timing assertion.

    let second_id = format!("pg-snap-{tag}-b");
    let second = snap_user(&second_id, &realm.0, &format!("pg-snap-{tag}-bob"));
    repo.create_scim_user(&second).await.unwrap();
    gate.release.notify_one();

    let (total, page) = tokio::time::timeout(Duration::from_secs(10), gated)
        .await
        .expect("paused page query must complete after release")
        .expect("page query task must not fail")
        .unwrap();
    assert_eq!(total, 1);
    assert_eq!(page.len(), 1);
    assert_eq!(page[0].id(), first_id.as_str());

    let (total, page) = repo
        .query_scim_resources_page(&realm, ScimResourceSort::TypeThenId, None, 0, 10)
        .await
        .unwrap();
    assert_eq!(total, 2);
    assert_eq!(page.len(), 2);
    assert!(
        page.iter()
            .any(|resource| resource.id() == first_id.as_str())
    );
    assert!(
        page.iter()
            .any(|resource| resource.id() == second_id.as_str())
    );

    repo.delete_realm(&realm, &tenant).await.unwrap();
    repo.close().await;
}
