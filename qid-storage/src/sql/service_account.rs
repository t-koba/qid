use async_trait::async_trait;

use super::*;

#[async_trait]
impl ServiceAccountRepository for SqlRepository {
    async fn create_service_account(&self, sa: &ServiceAccount) -> QidResult<()> {
        let result = sqlx::query(
            "INSERT INTO service_accounts (id, client_id, realm_id, description, created_at) VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING",
        )
        .bind(&sa.id)
        .bind(&sa.client_id)
        .bind(&sa.realm_id)
        .bind(&sa.description)
        .bind(sa.created_at as i64)
        .execute(&self.pool)
        .await
        .map_err(storage_to_qid_error)?;
        crate::ownership::ensure_upsert_applied(result.rows_affected(), || {
            "service account ID or realm/client already exists".into()
        })
    }

    async fn get_service_account_by_client_id(
        &self,
        realm_id: &str,
        client_id: &str,
    ) -> QidResult<Option<ServiceAccount>> {
        let row: Option<ServiceAccountRow> =
            sqlx::query_as("SELECT * FROM service_accounts WHERE realm_id = $1 AND client_id = $2")
                .bind(realm_id)
                .bind(client_id)
                .fetch_optional(&self.pool)
                .await
                .map_err(storage_to_qid_error)?;
        Ok(row.map(Into::into))
    }

    async fn list_service_account_ids_after(
        &self,
        realm_id: &str,
        after_id: Option<&str>,
        limit: usize,
    ) -> QidResult<Vec<String>> {
        self.realm_identifiers_after("service_accounts", "id", realm_id, after_id, limit)
            .await
    }
    async fn list_service_account_client_ids_after(
        &self,
        realm_id: &str,
        after_id: Option<&str>,
        limit: usize,
    ) -> QidResult<Vec<String>> {
        self.realm_identifiers_after("service_accounts", "client_id", realm_id, after_id, limit)
            .await
    }

    async fn list_service_accounts_page(
        &self,
        realm_id: &str,
        offset: usize,
        limit: usize,
    ) -> QidResult<Vec<ServiceAccount>> {
        let rows: Vec<ServiceAccountRow> = sqlx::query_as(
            "SELECT * FROM service_accounts WHERE realm_id = $1 ORDER BY id ASC LIMIT $2 OFFSET $3",
        )
        .bind(realm_id)
        .bind(page_bound(limit))
        .bind(page_bound(offset))
        .fetch_all(&self.pool)
        .await
        .map_err(storage_to_qid_error)?;
        Ok(rows.into_iter().map(Into::into).collect())
    }

    async fn delete_service_account(&self, realm: Option<&str>, id: &str) -> QidResult<()> {
        let query = "DELETE FROM service_accounts WHERE id = $1 AND (realm_id = $2 OR $2 IS NULL)";
        let result = sqlx::query(query)
            .bind(id)
            .bind(realm)
            .execute(&self.pool)
            .await
            .map_err(storage_to_qid_error)?;
        if realm.is_none() {
            return Ok(());
        }
        crate::ownership::ensure_row_present(result.rows_affected(), || {
            format!("service account {id}")
        })
    }
}
