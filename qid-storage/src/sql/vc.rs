use async_trait::async_trait;

use super::*;

#[async_trait]
impl VcRepository for SqlRepository {
    async fn store_vc_credential_status(&self, status: &VcCredentialStatusRecord) -> QidResult<()> {
        // The index allocation and the insert share one write transaction; on
        // PostgreSQL a transaction-scoped advisory lock serializes issuers,
        // while SQLite already holds the database write lock via BEGIN IMMEDIATE.
        let mut tx = self
            .begin_write("BEGIN ISOLATION LEVEL READ COMMITTED")
            .await?;
        if self.database_kind == SqlDatabaseKind::Postgres {
            sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
                .bind(&status.issuer)
                .execute(&mut *tx)
                .await
                .map_err(storage_to_qid_error)?;
        }
        let index = match status.status_list_index {
            Some(index) => Some(i64::try_from(index).map_err(|_| QidError::Config {
                message: "vc status_list_index exceeds the storage range".to_string(),
            })?),
            None => {
                let max: Option<i64> = sqlx::query_scalar(
                    "SELECT MAX(status_list_index) FROM vc_credential_statuses WHERE issuer = $1",
                )
                .bind(&status.issuer)
                .fetch_one(&mut *tx)
                .await
                .map_err(storage_to_qid_error)?;
                Some(max.map(|value| value + 1).unwrap_or(0))
            }
        };
        if let Err(error) = sqlx::query(
            "INSERT INTO vc_credential_statuses (credential_id, realm_id, subject, issuer, status_list_uri, issued_at, expires_at, revoked, revocation_reason, revoked_at, status_list_index) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
        )
        .bind(&status.credential_id)
        .bind(&status.realm_id)
        .bind(&status.subject)
        .bind(&status.issuer)
        .bind(&status.status_list_uri)
        .bind(status.issued_at as i64)
        .bind(status.expires_at as i64)
        .bind(status.revoked as i64)
        .bind(&status.revocation_reason)
        .bind(status.revoked_at.map(|value| value as i64))
        .bind(index)
        .execute(&mut *tx)
        .await
        .map_err(storage_to_qid_error)
        {
            tx.rollback().await.map_err(storage_to_qid_error)?;
            return Err(error);
        }
        tx.commit().await.map_err(storage_to_qid_error)?;
        Ok(())
    }

    async fn get_vc_credential_status(
        &self,
        credential_id: &str,
    ) -> QidResult<Option<VcCredentialStatusRecord>> {
        let row: Option<VcCredentialStatusRow> =
            sqlx::query_as("SELECT * FROM vc_credential_statuses WHERE credential_id = $1")
                .bind(credential_id)
                .fetch_optional(&self.pool)
                .await
                .map_err(storage_to_qid_error)?;
        Ok(row.map(Into::into))
    }

    async fn revoke_vc_credential(
        &self,
        credential_id: &str,
        reason: &str,
        revoked_at: u64,
    ) -> QidResult<()> {
        let result = sqlx::query(
            "UPDATE vc_credential_statuses SET revoked = 1, revocation_reason = $1, revoked_at = $2 WHERE credential_id = $3",
        )
        .bind(reason)
        .bind(revoked_at as i64)
        .bind(credential_id)
        .execute(&self.pool)
        .await
        .map_err(storage_to_qid_error)?;
        crate::ownership::ensure_row_present(result.rows_affected(), || {
            crate::domain::resource::vc_credential_status()
        })?;
        Ok(())
    }

    async fn list_vc_credential_statuses_by_issuer(
        &self,
        issuer: &str,
    ) -> QidResult<Vec<VcCredentialStatusRecord>> {
        let rows: Vec<VcCredentialStatusRow> = sqlx::query_as(
            "SELECT * FROM vc_credential_statuses WHERE issuer = $1 ORDER BY CASE WHEN status_list_index IS NULL THEN 1 ELSE 0 END, status_list_index, issued_at, credential_id",
        )
        .bind(issuer)
        .fetch_all(&self.pool)
        .await
        .map_err(storage_to_qid_error)?;
        Ok(rows.into_iter().map(Into::into).collect())
    }
}
