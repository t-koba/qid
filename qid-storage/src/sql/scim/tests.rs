use super::MIGRATOR;
use sqlx::{AssertSqlSafe, sqlite::SqlitePoolOptions};
use std::borrow::Cow;

const INDEX_VERSION: i64 = 20261201000001;
const AUX_PAGE_INDEX_VERSION: i64 = 20261206000014;

#[test]
fn scim_resource_id_batch_uses_portable_positional_placeholders() {
    assert_eq!(
        super::scim_id_batch_statement("scim_users", 3),
        "SELECT * FROM scim_users WHERE realm_id = $1 AND id IN ($2, $3, $4)"
    );
}

async fn sqlite_repo() -> super::SqlRepository {
    use super::{SqlDatabaseKind, SqlRepository};

    sqlx::any::install_default_drivers();
    let repo = SqlRepository {
        pool: sqlx::any::AnyPoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap(),
        database_kind: SqlDatabaseKind::Sqlite,
    };
    repo.migrate().await.unwrap();
    repo
}

#[tokio::test]
async fn scim_root_page_preserves_descending_order_across_id_batches() {
    use crate::{ScimRepository, ScimResourceSort};
    use qid_core::tenant::RealmId;

    let repo = sqlite_repo().await;
    let count = super::SCIM_RESOURCE_ID_BATCH_SIZE + 1;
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
async fn scim_external_id_index_migration_preserves_rows_and_serves_filtered_pages() {
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .unwrap();
    let mut legacy = sqlx::migrate!("./migrations");
    legacy.migrations = Cow::Owned(
        MIGRATOR
            .iter()
            .filter(|migration| migration.version < INDEX_VERSION)
            .cloned()
            .collect(),
    );
    legacy.run(&pool).await.unwrap();

    // Populated pre-index schema: duplicate and NULL externalIds plus a very
    // long value and a pair sharing the first 128 characters. The prefix is
    // an index selectivity aid only, not a value-length cap.
    let very_long = "L".repeat(5000);
    let prefix = "q".repeat(128);
    let collision_a = format!("{prefix}A-tail");
    let collision_b = format!("{prefix}B-tail");

    sqlx::query("INSERT INTO realms (id, tenant_id, issuer) VALUES ('realm', 'tenant', 'https://example.com')")
        .execute(&pool)
        .await
        .unwrap();
    for (id, external_id, user_name) in [
        ("a", Some("match".to_owned()), "alice"),
        ("b", Some("match".to_owned()), "bob"),
        ("c", None, "charlie"),
        ("d", None, "dana"),
        ("e", Some(very_long.clone()), "long"),
        ("f", Some(collision_a.clone()), "collide-a"),
        ("g", Some(collision_b.clone()), "collide-b"),
    ] {
        sqlx::query(
            "INSERT INTO scim_users (id, realm_id, external_id, user_name) VALUES (?, ?, ?, ?)",
        )
        .bind(id)
        .bind("realm")
        .bind(external_id)
        .bind(user_name)
        .execute(&pool)
        .await
        .unwrap();
    }
    for (id, external_id, display_name) in [
        ("a", Some("match".to_owned()), "A"),
        ("b", Some("match".to_owned()), "B"),
        ("c", None, "C"),
        ("d", None, "D"),
        ("e", Some(very_long.clone()), "Long"),
        ("f", Some(collision_a.clone()), "CollideA"),
        ("g", Some(collision_b.clone()), "CollideB"),
    ] {
        sqlx::query(
            "INSERT INTO scim_groups (id, realm_id, external_id, display_name) VALUES (?, ?, ?, ?)",
        )
        .bind(id)
        .bind("realm")
        .bind(external_id)
        .bind(display_name)
        .execute(&pool)
        .await
        .unwrap();
    }
    // Add enough distinct values that analyzed statistics exercise the real
    // composite index choice instead of the tiny-table scan planner.
    for (table, attribute, prefix) in [
        ("scim_users", "user_name", "user"),
        ("scim_groups", "display_name", "group"),
    ] {
        let mut tx = pool.begin().await.unwrap();
        for i in 0..5_000 {
            sqlx::query(AssertSqlSafe(format!(
                "INSERT INTO {table} (id, realm_id, external_id, {attribute}) VALUES (?, ?, ?, ?)"
            )))
            .bind(format!("z-{prefix}-{i:05}"))
            .bind("realm")
            .bind(format!("filler-{i:05}"))
            .bind(format!("{prefix}-filler-{i:05}"))
            .execute(&mut *tx)
            .await
            .unwrap();
        }
        tx.commit().await.unwrap();
    }
    MIGRATOR.run(&pool).await.unwrap();
    let legacy_custom: Vec<(String,)> =
        sqlx::query_as("SELECT DISTINCT custom_attributes_json FROM scim_users")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(legacy_custom, [("{}".to_owned(),)]);
    sqlx::query("ANALYZE").execute(&pool).await.unwrap();

    for table in ["scim_users", "scim_groups"] {
        let rows: Vec<(String, Option<String>)> = sqlx::query_as(AssertSqlSafe(format!(
            "SELECT id, external_id FROM {table} WHERE id IN ('a', 'b', 'c', 'd', 'e', 'f', 'g') ORDER BY id"
        )))
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(
            rows.iter()
                .map(|(id, external_id)| (id.as_str(), external_id.as_deref()))
                .collect::<Vec<_>>(),
            [
                ("a", Some("match")),
                ("b", Some("match")),
                ("c", None),
                ("d", None),
                ("e", Some(very_long.as_str())),
                ("f", Some(collision_a.as_str())),
                ("g", Some(collision_b.as_str())),
            ],
            "{table}"
        );

        // Typed externalId count/page predicate: prefix equality for the
        // bounded expression index plus exact equality on the full value.
        let scope = format!(
            "FROM {table} WHERE realm_id = $1 AND substr(external_id, 1, 128) COLLATE BINARY = substr($2, 1, 128) AND external_id COLLATE BINARY = $2"
        );
        for (select, tail) in [
            ("COUNT(*)", ""),
            ("*", " ORDER BY id ASC LIMIT $3 OFFSET $4"),
        ] {
            let mut query = sqlx::query_as::<_, (i64, i64, i64, String)>(AssertSqlSafe(format!(
                "EXPLAIN QUERY PLAN SELECT {select} {scope}{tail}"
            )))
            .bind("realm")
            .bind("match");
            if !tail.is_empty() {
                query = query.bind(1_i64).bind(1_i64);
            }
            let plan = query.fetch_all(&pool).await.unwrap();
            // SQLite may retain a temporary ID sort after ANALYZE; assert the
            // composite expression index narrows both count and page scans.
            assert!(
                plan.iter().any(|(_, _, _, detail)| {
                    detail.starts_with("SEARCH ")
                        && detail.contains(&format!("idx_{table}_realm_external_id"))
                        && detail.contains("(realm_id=? AND <expr>=?)")
                }),
                "{plan:?}"
            );
        }

        // Exact semantics survive the prefix aid: duplicates return both rows,
        // the very long value returns its row, and a shared 128-character
        // prefix still returns only the exact full value.
        for (value, expected) in [
            ("match", vec!["a", "b"]),
            (very_long.as_str(), vec!["e"]),
            (collision_a.as_str(), vec!["f"]),
            (collision_b.as_str(), vec!["g"]),
        ] {
            let ids: Vec<(String,)> =
                sqlx::query_as(AssertSqlSafe(format!("SELECT id {scope} ORDER BY id ASC")))
                    .bind("realm")
                    .bind(value)
                    .fetch_all(&pool)
                    .await
                    .unwrap();
            assert_eq!(
                ids.iter().map(|(id,)| id.as_str()).collect::<Vec<_>>(),
                expected,
                "{table} {value:?}"
            );
        }
    }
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
async fn scim_filter_backfill_resumes_and_preserves_source_rows() {
    use crate::{
        ScimCustomFilter, ScimCustomFilterKind, ScimCustomFilterValue, ScimCustomSubstringFilter,
        ScimEnterpriseAttribute, ScimGroupFilter, ScimGroupSort, ScimListFilter,
        ScimNumericComparison, ScimNumericFilter, ScimNumericKind, ScimRepository, ScimSubstring,
        ScimUserFilter, ScimUserSort,
    };
    use serde_json::json;

    // SQLx's SQLite URL builder cannot represent a Windows drive-letter path.
    // Put the database in a temporary directory in the current working tree and
    // connect through its safe relative filename instead.
    let temp_dir = tempfile::Builder::new()
        .prefix("qid-sqlite-")
        .tempdir_in(".")
        .unwrap();
    let directory = temp_dir.path().file_name().unwrap().to_str().unwrap();
    let url = format!("sqlite://{directory}/scim.db?mode=rwc");
    let repo = super::SqlRepository::connect(&url).await.unwrap();
    let mut legacy = sqlx::migrate!("./migrations");
    legacy
        .migrations
        .to_mut()
        .retain(|migration| migration.version < 20261206000003);
    legacy.run(&repo.pool).await.unwrap();
    sqlx::query("INSERT INTO realms (id, tenant_id, issuer) VALUES ('realm', 'tenant', 'https://example.com')")
        .execute(&repo.pool).await.unwrap();
    let custom = json!({"urn:example:profile":{"names":["Maße Café", "Distinct"]}}).to_string();
    let numeric = r#"{"urn:example:profile":{"names":["Maße Café",null,42],"numbers":["5",null,-5,1e99999999999999999999]}}"#;
    // More than one batch of rows predates the projection.
    sqlx::query("WITH RECURSIVE ids(i) AS (VALUES(1) UNION ALL SELECT i + 1 FROM ids WHERE i < 129) INSERT INTO scim_users (id, realm_id, user_name, external_id, custom_attributes_json, updated_at) SELECT 'u' || i, 'realm', 'u' || i, CASE WHEN i = 128 THEN 'Straße' WHEN i = 129 THEN 'STRASSE' END, CASE WHEN i = 99 THEN $1 ELSE $2 END, 42 FROM ids")
        .bind(&custom).bind(numeric).execute(&repo.pool).await.unwrap();
    sqlx::query("UPDATE scim_users SET enterprise_json = $1 WHERE id = 'u99'")
        .bind(json!({"department":"Maße Café\0"}).to_string())
        .execute(&repo.pool)
        .await
        .unwrap();
    sqlx::query("WITH RECURSIVE ids(i) AS (VALUES(1) UNION ALL SELECT i + 1 FROM ids WHERE i < 129) INSERT INTO scim_groups (id, realm_id, display_name, external_id, updated_at) SELECT printf('g%03d', i), 'realm', CASE WHEN i = 129 THEN 'Maße Café' ELSE 'z' || i END, CASE WHEN i = 128 THEN 'Straße' WHEN i = 129 THEN 'STRASSE' END, 42 FROM ids")
        .execute(&repo.pool).await.unwrap();
    let emails = json!([
        {"value":"MaßeCafé\0@example.test"}, {"value":"MASSECAFÉ\0@EXAMPLE.TEST"}, {"type":"work"}
    ])
    .to_string();
    sqlx::query("UPDATE scim_users SET emails_json = $1 WHERE id IN ('u98', 'u99')")
        .bind(&emails)
        .execute(&repo.pool)
        .await
        .unwrap();
    sqlx::query(r#"UPDATE scim_users SET emails_json = CASE id WHEN 'u2' THEN '[{"value":""},{"value":42}]' ELSE '[' END WHERE id IN ('u2', 'u3')"#)
        .execute(&repo.pool).await.unwrap();
    let members = json!([{"value":"Maße Café\0"}, {"value":"MASSE CAFÉ\0"}]).to_string();
    sqlx::query("UPDATE scim_groups SET members_json = $1 WHERE id IN ('g001', 'g129')")
        .bind(&members)
        .execute(&repo.pool)
        .await
        .unwrap();
    let prefix = "x".repeat(128);
    for (id, suffix) in [("g002", "a"), ("g003", "b")] {
        let members = json!([{"value":format!("{prefix}{suffix}")}]).to_string();
        sqlx::query("UPDATE scim_groups SET members_json = $1 WHERE id = $2")
            .bind(members)
            .bind(id)
            .execute(&repo.pool)
            .await
            .unwrap();
    }
    // Start with the published Group projection, including its old externalId keys.
    let mut group_sort = sqlx::migrate!("./migrations");
    group_sort
        .migrations
        .to_mut()
        .retain(|migration| migration.version <= 20261206000008);
    group_sort.run(&repo.pool).await.unwrap();
    assert_eq!(repo.backfill_group_sort_keys_batch().await.unwrap(), 128);
    assert_eq!(repo.backfill_group_sort_keys_batch().await.unwrap(), 1);
    let legacy_key = super::caseless_sort_key("Straße");
    sqlx::query("UPDATE scim_groups SET external_id_sort_key = $1 WHERE external_id IS NOT NULL")
        .bind(&legacy_key)
        .execute(&repo.pool)
        .await
        .unwrap();

    // Simulate interruptions after the first committed batches.
    MIGRATOR.run(&repo.pool).await.unwrap();
    assert_eq!(
        repo.backfill_group_external_id_sort_keys_batch()
            .await
            .unwrap(),
        128
    );
    assert_eq!(
        repo.backfill_complex_values_batch(&super::ComplexValueIndex::MEMBERS)
            .await
            .unwrap(),
        128
    );
    assert_eq!(
        repo.backfill_complex_values_batch(&super::ComplexValueIndex::EMAILS)
            .await
            .unwrap(),
        128
    );
    let pending_users: Vec<(String,)> =
        sqlx::query_as("SELECT id FROM scim_users WHERE emails_indexed IS NULL ORDER BY id")
            .fetch_all(&repo.pool)
            .await
            .unwrap();
    assert_eq!(pending_users, [("u99".into(),)]);
    let pending: Vec<(String,)> =
        sqlx::query_as("SELECT id FROM scim_groups WHERE members_indexed IS NULL ORDER BY id")
            .fetch_all(&repo.pool)
            .await
            .unwrap();
    assert_eq!(pending, [("g129".into(),)]);
    let keys: Vec<(Vec<u8>,)> = sqlx::query_as(
        "SELECT external_id_sort_key FROM scim_groups WHERE id IN ('g128', 'g129') ORDER BY id",
    )
    .fetch_all(&repo.pool)
    .await
    .unwrap();
    assert_eq!(keys, [("Straße".as_bytes().to_vec(),), (legacy_key,)]);
    for projection in [
        super::CustomProjection::NumericBounds,
        super::CustomProjection::SubstringKeys,
    ] {
        assert_eq!(
            repo.backfill_scim_projection_batch(projection)
                .await
                .unwrap(),
            128
        );
        let column = projection.column();
        let pending: Vec<(String,)> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT id FROM scim_users WHERE {column} IS NULL"
        )))
        .fetch_all(&repo.pool)
        .await
        .unwrap();
        assert_eq!(pending, [("u99".into(),)]);
    }
    assert_eq!(repo.backfill_user_string_keys_batch().await.unwrap(), 128);
    // A database upgraded from built-in string filtering already has these
    // filter keys; the new sort projection must be backfilled independently.
    sqlx::query("UPDATE scim_users SET user_name_sort_key = NULL WHERE id = 'u10'")
        .execute(&repo.pool)
        .await
        .unwrap();
    for _ in 0..2 {
        repo.migrate().await.unwrap();
        let (total, page) = repo
            .query_scim_users(&"realm".into(), None, ScimUserSort::UserNameAscending, 1, 1)
            .await
            .unwrap();
        assert_eq!(total, 129);
        assert_eq!(page[0].id, "u10");
        let (total, page) = repo
            .query_scim_users(
                &"realm".into(),
                None,
                ScimUserSort::ExternalId { descending: false },
                0,
                3,
            )
            .await
            .unwrap();
        assert_eq!(total, 129);
        assert_eq!(
            page.iter()
                .map(|u| (u.id.as_str(), u.external_id.as_deref()))
                .collect::<Vec<_>>(),
            [
                ("u129", Some("STRASSE")),
                ("u128", Some("Straße")),
                ("u1", None)
            ],
        );
        let (total, page) = repo
            .list_filtered_scim_users(
                &"realm".into(),
                &ScimListFilter::All(vec![
                    ScimListFilter::Atom(ScimUserFilter::UserName("U99".into())),
                    ScimListFilter::Atom(ScimUserFilter::Enterprise(
                        ScimEnterpriseAttribute::Department,
                        "MASSE CAFE\u{301}\0".into(),
                    )),
                ]),
                0,
                1,
            )
            .await
            .unwrap();
        assert_eq!(total, 1);
        assert_eq!(page[0].user_name, "u99");
        let (total, page) = repo
            .list_filtered_scim_groups(
                &"realm".into(),
                &ScimListFilter::Atom(ScimGroupFilter::DisplayName("MASSE CAFE\u{301}".into())),
                0,
                1,
            )
            .await
            .unwrap();
        assert_eq!(total, 1);
        assert_eq!(page[0].display_name, "Maße Café");
        for (sort, expected) in [
            (
                ScimGroupSort::DisplayName { descending: false },
                ["g129", "g001"],
            ),
            (
                ScimGroupSort::ExternalId { descending: false },
                ["g129", "g128"],
            ),
        ] {
            let (total, page) = repo
                .query_scim_groups(&"realm".into(), None, sort, 0, 2)
                .await
                .unwrap();
            assert_eq!(total, 129);
            assert_eq!(
                page.iter().map(|g| g.id.as_str()).collect::<Vec<_>>(),
                expected
            );
        }
        let name = || {
            ScimCustomFilterValue::new(
                ScimCustomFilterKind::CaselessString,
                &json!("MASSE CAFE\u{301}"),
            )
            .unwrap()
        };
        for (predicate, expected_total) in [
            (ScimCustomFilter::Eq(name()), 129),
            (ScimCustomFilter::Ne(name()), 1),
            (ScimCustomFilter::Present, 129),
            (
                ScimCustomFilter::Substring(ScimCustomSubstringFilter::new(
                    ScimSubstring::Contains,
                    false,
                    "SSE CAFE\u{301}",
                )),
                129,
            ),
        ] {
            let (total, page) = repo
                .list_filtered_scim_users(
                    &"realm".into(),
                    &ScimListFilter::Atom(ScimUserFilter::Custom {
                        schema: "urn:example:profile".into(),
                        attribute: "names".into(),
                        multi_valued: true,
                        predicate,
                    }),
                    expected_total - 1,
                    1,
                )
                .await
                .unwrap();
            assert_eq!(total, expected_total);
            assert_eq!(page[0].id, "u99");
        }
    }
    let (completed,): (String,) =
        sqlx::query_as("SELECT custom_numeric_bounds_json FROM scim_users WHERE id = 'u99'")
            .fetch_one(&repo.pool)
            .await
            .unwrap();
    assert_eq!(completed, "{}");
    let (total, page) = repo
        .list_filtered_scim_users(
            &"realm".into(),
            &ScimListFilter::Atom(ScimUserFilter::Custom {
                schema: "urn:example:profile".into(),
                attribute: "numbers".into(),
                multi_valued: true,
                predicate: ScimCustomFilter::Range(
                    ScimNumericFilter::new(
                        ScimNumericKind::Decimal,
                        ScimNumericComparison::Gt,
                        &serde_json::from_str("1e99999999999999999998").unwrap(),
                    )
                    .unwrap(),
                ),
            }),
            127,
            1,
        )
        .await
        .unwrap();
    assert_eq!(total, 128);
    assert_eq!(page[0].id, "u98");
    let raw: Vec<(String, i64)> =
        sqlx::query_as("SELECT DISTINCT custom_attributes_json, updated_at FROM scim_users ORDER BY custom_attributes_json")
            .fetch_all(&repo.pool)
            .await
            .unwrap();
    assert_eq!(raw, [(custom, 42), (numeric.into(), 42)]);
    let (unchanged,): (i64,) = sqlx::query_as("SELECT count(*) FROM scim_groups WHERE updated_at = 42 AND display_name_sort_key IS NOT NULL").fetch_one(&repo.pool).await.unwrap();
    assert_eq!(unchanged, 129);
    let remaining: i64 =
        sqlx::query_scalar("SELECT count(*) FROM scim_group_external_id_sort_backfill")
            .fetch_one(&repo.pool)
            .await
            .unwrap();
    assert_eq!(remaining, 0);
    assert_eq!(
        repo.backfill_complex_values_batch(&super::ComplexValueIndex::MEMBERS)
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        repo.backfill_complex_values_batch(&super::ComplexValueIndex::EMAILS)
            .await
            .unwrap(),
        0
    );
    let realm = "realm".into();
    let filter = ScimGroupFilter::MemberValue("MASSE CAFE\u{301}\0".into());
    let email_filter = ScimUserFilter::EmailValue("MASSECAFE\u{301}\0@EXAMPLE.TEST".into());
    for (table, label) in [
        ("scim_groups", "group_member"),
        ("scim_users", "user_email"),
    ] {
        let mut args = super::FilterArguments::default();
        let predicate = if table == "scim_groups" {
            repo.scim_group_predicate(&filter, &mut args)
        } else {
            repo.scim_user_predicate(&email_filter, &mut args)
        };
        let plan: Vec<(i64, i64, i64, String)> = sqlx::query_as_with(
            AssertSqlSafe(format!(
                "EXPLAIN QUERY PLAN SELECT COUNT(*) FROM {table} WHERE realm_id = $1 AND ({predicate})"
            )),
            args.bind(&realm).unwrap(),
        )
        .fetch_all(&repo.pool)
        .await
        .unwrap();
        let lookup = format!("idx_scim_{label}_values_lookup (realm_id=? AND <expr>=?)");
        assert!(
            plan.iter()
                .any(|(_, _, _, detail)| detail.contains(&lookup)),
            "{plan:?}"
        );
    }
    let (total, page) = repo
        .query_scim_users(
            &realm,
            Some(&ScimListFilter::Atom(email_filter)),
            ScimUserSort::Id,
            1,
            1,
        )
        .await
        .unwrap();
    assert_eq!(total, 2);
    assert_eq!(page[0].id, "u99");
    assert_eq!(page[0].emails_json.to_string(), emails);
    let (total, page) = repo
        .query_scim_users(
            &realm,
            Some(&ScimListFilter::Atom(ScimUserFilter::EmailValue(
                String::new(),
            ))),
            ScimUserSort::Id,
            0,
            1,
        )
        .await
        .unwrap();
    assert_eq!(total, 1);
    assert_eq!(page[0].id, "u2");
    repo.delete_scim_user("u98", Some("realm"))
        .await
        .unwrap()
        .unwrap();
    let indexed: Vec<(String,)> =
        sqlx::query_as("SELECT user_id FROM scim_user_email_values ORDER BY user_id")
            .fetch_all(&repo.pool)
            .await
            .unwrap();
    assert_eq!(indexed, [("u2".into(),), ("u99".into(),)]);
    let (total, page) = repo
        .query_scim_groups(
            &realm,
            Some(&ScimListFilter::Atom(filter)),
            ScimGroupSort::Id,
            1,
            1,
        )
        .await
        .unwrap();
    assert_eq!(total, 2);
    assert_eq!(page[0].id, "g129");
    for (suffix, expected) in [("a", "g002"), ("b", "g003")] {
        let value = format!("{}{suffix}", "x".repeat(128));
        let (total, page) = repo
            .query_scim_groups(
                &realm,
                Some(&ScimListFilter::Atom(ScimGroupFilter::MemberValue(value))),
                ScimGroupSort::Id,
                0,
                2,
            )
            .await
            .unwrap();
        assert_eq!(total, 1);
        assert_eq!(page[0].id, expected);
    }
    let stored: Vec<(String, String)> = sqlx::query_as(
        "SELECT id, members_json FROM scim_groups WHERE id IN ('g001', 'g129') ORDER BY id",
    )
    .fetch_all(&repo.pool)
    .await
    .unwrap();
    assert_eq!(
        stored,
        [("g001".into(), members.clone()), ("g129".into(), members)]
    );
    repo.delete_scim_group("g001", Some("realm"))
        .await
        .unwrap()
        .unwrap();
    let indexed: Vec<(String,)> =
        sqlx::query_as("SELECT group_id FROM scim_group_member_values ORDER BY group_id")
            .fetch_all(&repo.pool)
            .await
            .unwrap();
    assert_eq!(
        indexed,
        [("g002".into(),), ("g003".into(),), ("g129".into(),)]
    );
    repo.close().await;
}

#[tokio::test]
async fn scim_complex_value_mutations_write_only_the_posting_delta() {
    use super::ComplexValueIndex;
    use crate::{
        HrBatch, HrReceipt, HrUserChange, ScimGroupFilter, ScimListFilter, ScimRepository,
        ScimUserFilter,
    };
    use serde_json::json;

    let repo = sqlite_repo().await;
    sqlx::query("CREATE TABLE writes (op TEXT NOT NULL, key TEXT NOT NULL)")
        .execute(&repo.pool)
        .await
        .unwrap();
    for index in [ComplexValueIndex::MEMBERS, ComplexValueIndex::EMAILS] {
        let ComplexValueIndex {
            table,
            key,
            resource,
            indexed,
            ..
        } = index;
        // Log row operations, not final counts: rebuilding the same postings
        // or rewriting an already-set marker must not pass this test.
        for (op, row) in [("INSERT", "NEW"), ("DELETE", "OLD"), ("UPDATE", "NEW")] {
            sqlx::query(AssertSqlSafe(format!(
                "CREATE TRIGGER {table}_{op} AFTER {op} ON {table} BEGIN \
                 INSERT INTO writes VALUES ('{op}', CAST({row}.{key} AS TEXT)); END"
            )))
            .execute(&repo.pool)
            .await
            .unwrap();
        }
        sqlx::query(AssertSqlSafe(format!(
            "CREATE TRIGGER {resource}_mark AFTER UPDATE OF {indexed} ON {resource} BEGIN \
             INSERT INTO writes VALUES ('MARK', ''); END"
        )))
        .execute(&repo.pool)
        .await
        .unwrap();
    }
    for (id, index, name) in [
        ("group", ComplexValueIndex::MEMBERS, "display_name"),
        ("user", ComplexValueIndex::EMAILS, "user_name"),
        ("hr", ComplexValueIndex::EMAILS, "user_name"),
    ] {
        let ComplexValueIndex {
            resource,
            json,
            indexed,
            ..
        } = index;
        sqlx::query("INSERT INTO realms (id, tenant_id, issuer) VALUES ($1, 'tenant', $2)")
            .bind(id)
            .bind(format!("https://example.test/{id}"))
            .execute(&repo.pool)
            .await
            .unwrap();
        // A legacy row after the schema migration but before projection backfill.
        sqlx::query(AssertSqlSafe(format!(
            "INSERT INTO {resource} (id, realm_id, {name}, {json}) VALUES ($1, $1, 'legacy', $2)"
        )))
        .bind(id)
        .bind(json!([{"value": "Maße"}, {"value": "before"}]).to_string())
        .execute(&repo.pool)
        .await
        .unwrap();

        let unchanged =
            json!([{"value": "BEFORE"}, {"value": "MASSE", "type": "work"}, {"value": "masse"}]);
        let changed = json!([{"value": "Maße"}, {"value": ""}, {"value": "MASSE"}]);
        let delta = json!([{"value": "MASSE"}, {"value": "other"}]);
        for (n, (replacement, marker, writes)) in [
            (Some(unchanged), None, &[][..]),
            (
                Some(changed),
                Some(1),
                &[("INSERT", ""), ("INSERT", "masse"), ("MARK", "")],
            ),
            (None, Some(1), &[]),
            (Some(delta), Some(1), &[("DELETE", ""), ("INSERT", "other")]),
        ]
        .into_iter()
        .enumerate()
        {
            let new_name = format!("name-{n}");
            if id == "group" {
                let mut group = repo.get_scim_group(id).await.unwrap().unwrap();
                group.display_name.clone_from(&new_name);
                if let Some(values) = replacement {
                    group.members_json = values;
                }
                repo.update_scim_group(&group).await.unwrap();
            } else {
                let current = repo.get_scim_user(id).await.unwrap().unwrap();
                let mut user = current.clone();
                user.user_name.clone_from(&new_name);
                if let Some(values) = replacement {
                    user.emails_json = values;
                }
                if id == "hr" {
                    repo.apply_hr_batch(&HrBatch {
                        realm_id: id.into(),
                        provider_id: "import".into(),
                        receipt: HrReceipt {
                            sequence: n as u64 + 1,
                            digest: new_name.clone(),
                            summary: Default::default(),
                        },
                        changes: Some(vec![HrUserChange {
                            expected: Some(current),
                            user,
                        }]),
                    })
                    .await
                    .unwrap();
                } else {
                    repo.update_scim_user(&user).await.unwrap();
                }
            }
            let stored: (String, Option<i64>) = sqlx::query_as(AssertSqlSafe(format!(
                "SELECT {name}, {indexed} FROM {resource} WHERE id = $1"
            )))
            .bind(id)
            .fetch_one(&repo.pool)
            .await
            .unwrap();
            assert_eq!(stored, (new_name, marker), "{id}, mutation {n}");
            let actual: Vec<(String, String)> =
                sqlx::query_as("SELECT op, key FROM writes ORDER BY op, key")
                    .fetch_all(&repo.pool)
                    .await
                    .unwrap();
            assert_eq!(
                actual
                    .iter()
                    .map(|(op, key)| (op.as_str(), key.as_str()))
                    .collect::<Vec<_>>(),
                writes,
                "{id}, mutation {n}"
            );
            sqlx::query("DELETE FROM writes")
                .execute(&repo.pool)
                .await
                .unwrap();
        }
        assert_eq!(repo.backfill_complex_values_batch(&index).await.unwrap(), 0);
        for (value, expected) in [("MASSE", 1), ("OTHER", 1), ("", 0), ("before", 0)] {
            let total = if id == "group" {
                let filter = ScimListFilter::Atom(ScimGroupFilter::MemberValue(value.into()));
                repo.list_filtered_scim_groups(&id.into(), &filter, 0, 1)
                    .await
                    .unwrap()
                    .0
            } else {
                let filter = ScimListFilter::Atom(ScimUserFilter::EmailValue(value.into()));
                repo.list_filtered_scim_users(&id.into(), &filter, 0, 1)
                    .await
                    .unwrap()
                    .0
            };
            assert_eq!(total, expected, "{id}, filter {value:?}");
        }
    }
    repo.close().await;
}

#[tokio::test]
async fn scim_device_core_attribute_migration_preserves_existing_rows() {
    use std::borrow::Cow;

    const DEVICE_CORE_VERSION: i64 = 20261206000013;
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .unwrap();
    let mut legacy = sqlx::migrate!("./migrations");
    legacy.migrations = Cow::Owned(
        MIGRATOR
            .iter()
            .filter(|migration| migration.version < DEVICE_CORE_VERSION)
            .cloned()
            .collect(),
    );
    legacy.run(&pool).await.unwrap();
    sqlx::query("INSERT INTO scim_devices (id, realm_id, display_name, manufacturer, model, os, os_version, last_seen) VALUES ('legacy', 'realm', 'Old device', NULL, NULL, NULL, NULL, NULL)")
        .execute(&pool)
        .await
        .unwrap();
    MIGRATOR.run(&pool).await.unwrap();

    let (active, external_id, mud_url): (i64, Option<String>, Option<String>) =
        sqlx::query_as("SELECT active, external_id, mud_url FROM scim_devices WHERE id = 'legacy'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(active, 1);
    assert_eq!(external_id, None);
    assert_eq!(mud_url, None);
    pool.close().await;
}

#[tokio::test]
async fn postgres_scim_typethenid_page_holds_count_snapshot_across_commit() {
    use super::{SCIM_PAGE_AFTER_COUNT_GATE, ScimPageAfterCountGate, SqlRepository};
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
