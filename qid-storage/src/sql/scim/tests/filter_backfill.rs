use super::super::*;
use sqlx::AssertSqlSafe;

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
    let repo = super::super::SqlRepository::connect(&url).await.unwrap();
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
    sqlx::query(r#"UPDATE scim_users SET emails_json = CASE id WHEN 'u2' THEN '[{"value":""},{"value":42}]' ELSE '[{"type":"work"}]' END WHERE id IN ('u2', 'u3')"#)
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
    let legacy_key = super::super::caseless_sort_key("Straße");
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
        repo.backfill_complex_values_batch(&super::super::ComplexValueIndex::MEMBERS)
            .await
            .unwrap(),
        128
    );
    assert_eq!(
        repo.backfill_complex_values_batch(&super::super::ComplexValueIndex::EMAILS)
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
        super::super::CustomProjection::NumericBounds,
        super::super::CustomProjection::SubstringKeys,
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
        repo.backfill_complex_values_batch(&super::super::ComplexValueIndex::MEMBERS)
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        repo.backfill_complex_values_batch(&super::super::ComplexValueIndex::EMAILS)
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
        let mut args = super::super::FilterArguments::default();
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
