use async_trait::async_trait;

use super::*;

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
}
