use async_trait::async_trait;

use super::*;
use crate::policy_rollout::{
    plan_policy_bundle_rollout, policy_rollout_audit_event, same_policy_bundle,
};
use std::collections::HashMap;

#[async_trait]
impl PolicyRepository for SqlRepository {
    async fn create_policy_bundle(&self, bundle: &PolicyBundle) -> QidResult<()> {
        // The primary key on `id` and the UNIQUE(realm_id, name) index hold
        // the identity of a bundle, so the insert itself refuses either taken
        // key atomically with no pre-read.
        let result = sqlx::query(
            "INSERT INTO policy_bundles (id, realm_id, name, source_hash, compiled_json, version, active) VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT DO NOTHING",
        )
        .bind(&bundle.id)
        .bind(&bundle.realm_id)
        .bind(&bundle.name)
        .bind(&bundle.source_hash)
        .bind(bundle.compiled_json.to_string())
        .bind(bundle.version as i64)
        .bind(bundle.active as i64)
        .execute(&self.pool)
        .await
        .map_err(storage_to_qid_error)?;
        crate::ownership::ensure_upsert_applied(result.rows_affected(), || {
            format!(
                "policy bundle {} already exists in realm {} or record ID {} is taken",
                bundle.name, bundle.realm_id, bundle.id
            )
        })
    }

    async fn get_active_policy_bundle(
        &self,
        realm_id: &RealmId,
    ) -> QidResult<Option<PolicyBundle>> {
        let rows: Vec<PolicyBundleRow> = sqlx::query_as(
            "SELECT * FROM policy_bundles WHERE realm_id = $1 AND active = 1 LIMIT 2",
        )
        .bind(realm_id.as_str())
        .fetch_all(&self.pool)
        .await
        .map_err(storage_to_qid_error)?;
        if rows.len() > 1 {
            return Err(QidError::Conflict {
                message: crate::domain::conflict::MULTIPLE_ACTIVE_POLICY_BUNDLES.into(),
            });
        }
        Ok(rows.into_iter().next().map(Into::into))
    }

    async fn list_policy_bundles(&self, realm_id: &RealmId) -> QidResult<Vec<PolicyBundle>> {
        let rows: Vec<PolicyBundleRow> = sqlx::query_as(
            "SELECT * FROM policy_bundles WHERE realm_id = $1 ORDER BY version DESC, id ASC",
        )
        .bind(realm_id.as_str())
        .fetch_all(&self.pool)
        .await
        .map_err(storage_to_qid_error)?;
        Ok(rows.into_iter().map(Into::into).collect())
    }

    async fn delete_policy_bundle(&self, id: &str) -> QidResult<()> {
        sqlx::query("DELETE FROM policy_bundles WHERE id = $1")
            .bind(id)
            .execute(&self.pool)
            .await
            .map_err(storage_to_qid_error)?;
        Ok(())
    }

    async fn replace_policy_bundles(
        &self,
        realm_id: &RealmId,
        desired: &[PolicyBundle],
        audit_event: &AuditEvent,
    ) -> QidResult<(Vec<PolicyBundle>, bool)> {
        let mut tx = self.begin_write().await?;
        let realm_query = match self.database_kind {
            SqlDatabaseKind::Sqlite => "SELECT id FROM realms WHERE id = $1",
            SqlDatabaseKind::Postgres => "SELECT id FROM realms WHERE id = $1 FOR UPDATE",
        };
        let realm: Option<(String,)> = sqlx::query_as(realm_query)
            .bind(realm_id.as_str())
            .fetch_optional(&mut *tx)
            .await
            .map_err(storage_to_qid_error)?;
        if realm.is_none() {
            return Err(QidError::NotFound {
                resource: format!("realm {}", realm_id.as_str()),
            });
        }
        // The realm row serializes PostgreSQL rollouts even when there are no
        // bundle rows yet; SQLite already took its writer slot in begin_write.
        let bundle_query = match self.database_kind {
            SqlDatabaseKind::Sqlite => {
                "SELECT * FROM policy_bundles WHERE realm_id = $1 ORDER BY id ASC"
            }
            SqlDatabaseKind::Postgres => {
                "SELECT * FROM policy_bundles WHERE realm_id = $1 ORDER BY id ASC FOR UPDATE"
            }
        };
        let current_rows: Vec<PolicyBundleRow> = sqlx::query_as(bundle_query)
            .bind(realm_id.as_str())
            .fetch_all(&mut *tx)
            .await
            .map_err(storage_to_qid_error)?;
        let current: Vec<PolicyBundle> = current_rows.into_iter().map(Into::into).collect();
        let next = plan_policy_bundle_rollout(realm_id, &current, desired)?;
        let audit_event = policy_rollout_audit_event(audit_event, realm_id, &next)?;
        let current_by_id: HashMap<_, _> = current
            .iter()
            .map(|bundle| (bundle.id.as_str(), bundle))
            .collect();

        let mut changed = false;
        for bundle in &next {
            let version = i64::try_from(bundle.version).map_err(|_| QidError::Conflict {
                message: format!(
                    "policy bundle {} version exceeds SQL storage range",
                    bundle.name
                ),
            })?;
            match current_by_id.get(bundle.id.as_str()) {
                Some(existing) if existing.name != bundle.name => {
                    return Err(QidError::Conflict {
                        message: format!("policy bundle record ID {} is already in use", bundle.id),
                    });
                }
                Some(existing) if same_policy_bundle(existing, bundle) => {}
                Some(_) => {
                    let result = sqlx::query(
                        "UPDATE policy_bundles SET source_hash = $3, compiled_json = $4, version = $5, active = $6 WHERE id = $1 AND realm_id = $2",
                    )
                    .bind(&bundle.id)
                    .bind(realm_id.as_str())
                    .bind(&bundle.source_hash)
                    .bind(bundle.compiled_json.to_string())
                    .bind(version)
                    .bind(bundle.active as i64)
                    .execute(&mut *tx)
                    .await
                    .map_err(storage_to_qid_error)?;
                    if result.rows_affected() != 1 {
                        return Err(QidError::Conflict {
                            message: format!(
                                "policy bundle {} changed during rollout",
                                bundle.name
                            ),
                        });
                    }
                    changed = true;
                }
                None => {
                    let result = sqlx::query(
                        "INSERT INTO policy_bundles (id, realm_id, name, source_hash, compiled_json, version, active) VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT DO NOTHING",
                    )
                    .bind(&bundle.id)
                    .bind(realm_id.as_str())
                    .bind(&bundle.name)
                    .bind(&bundle.source_hash)
                    .bind(bundle.compiled_json.to_string())
                    .bind(version)
                    .bind(bundle.active as i64)
                    .execute(&mut *tx)
                    .await
                    .map_err(storage_to_qid_error)?;
                    crate::ownership::ensure_upsert_applied(result.rows_affected(), || {
                        format!(
                            "policy bundle {} already exists in realm {} or record ID {} is taken",
                            bundle.name,
                            realm_id.as_str(),
                            bundle.id
                        )
                    })?;
                    changed = true;
                }
            }
        }
        if changed {
            Self::append_audit_event_in(&mut *tx, &audit_event).await?;
        }
        tx.commit().await.map_err(storage_to_qid_error)?;
        Ok((next, changed))
    }
}
