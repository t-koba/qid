use super::*;
use sqlx::AssertSqlSafe;

#[tokio::test]
async fn scim_complex_value_mutations_write_only_the_posting_delta() {
    use super::super::ComplexValueIndex;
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
