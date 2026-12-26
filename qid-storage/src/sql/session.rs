use async_trait::async_trait;

use super::*;

#[async_trait]
impl SessionRepository for SqlRepository {
    async fn create_session(&self, session: &Session) -> QidResult<()> {
        crate::domain::validate_session_times(session)?;
        let cnf_json = session
            .cnf
            .as_ref()
            .map(|v| serde_json::to_string(v).unwrap_or_default());
        let rows = sqlx::query(
            "INSERT INTO sessions (id, realm_id, user_id, auth_time, acr, amr, idle_expires_at, absolute_expires_at, revoked, created_at, cnf) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) ON CONFLICT(id) DO NOTHING",
        )
        .bind(&session.id)
        .bind(&session.realm_id)
        .bind(&session.user_id)
        .bind(session.auth_time as i64)
        .bind(&session.acr)
        .bind(serde_json::to_string(&session.amr).unwrap_or_default())
        .bind(session.idle_expires_at as i64)
        .bind(session.absolute_expires_at as i64)
        .bind(session.revoked as i64)
        .bind(session.created_at as i64)
        .bind(&cnf_json)
        .execute(&self.pool)
        .await
        .map_err(storage_to_qid_error)?
        .rows_affected();
        if rows == 0 {
            return Err(crate::domain::session_creation_conflict(&session.id));
        }
        Ok(())
    }

    async fn get_session(&self, id: &str) -> QidResult<Option<Session>> {
        let row: Option<SessionRow> = sqlx::query_as("SELECT * FROM sessions WHERE id = $1")
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(storage_to_qid_error)?;
        row.map(Session::try_from).transpose()
    }

    async fn update_session_idle_expiry(
        &self,
        id: &str,
        realm: &str,
        now: u64,
        idle_expires_at: u64,
    ) -> QidResult<bool> {
        crate::domain::validate_session_time(now)?;
        crate::domain::validate_session_time(idle_expires_at)?;
        let rows = sqlx::query(
            "UPDATE sessions SET idle_expires_at = $1 WHERE id = $2 AND realm_id = $3
             AND revoked = 0 AND idle_expires_at >= $4 AND absolute_expires_at >= $4",
        )
        .bind(idle_expires_at as i64)
        .bind(id)
        .bind(realm)
        .bind(now as i64)
        .execute(&self.pool)
        .await
        .map_err(storage_to_qid_error)?
        .rows_affected();
        Ok(rows > 0)
    }

    async fn revoke_session(&self, id: &str, realm_scope: Option<&str>) -> QidResult<bool> {
        let revoked: Option<(String, String)> = sqlx::query_as(
            "UPDATE sessions SET revoked = 1 WHERE id = $1 AND revoked = 0 AND (CAST($2 AS TEXT) IS NULL OR realm_id = $2) RETURNING realm_id, user_id",
        )
        .bind(id)
        .bind(realm_scope)
        .fetch_optional(&self.pool)
        .await
        .map_err(storage_to_qid_error)?;
        let Some((realm_id, user_id)) = revoked else {
            return Ok(false);
        };
        crate::traits::publish_session_revoked(realm_id, user_id, id);
        Ok(true)
    }

    async fn list_sessions(
        &self,
        realm_id: &str,
        user_id: Option<&str>,
    ) -> QidResult<Vec<Session>> {
        let rows: Vec<SessionRow> = if let Some(uid) = user_id {
            sqlx::query_as(
                "SELECT * FROM sessions WHERE realm_id = $1 AND user_id = $2 ORDER BY created_at DESC",
            )
            .bind(realm_id)
            .bind(uid)
            .fetch_all(&self.pool)
            .await
            .map_err(storage_to_qid_error)?
        } else {
            sqlx::query_as("SELECT * FROM sessions WHERE realm_id = $1 ORDER BY created_at DESC")
                .bind(realm_id)
                .fetch_all(&self.pool)
                .await
                .map_err(storage_to_qid_error)?
        };
        rows.into_iter().map(Session::try_from).collect()
    }
}
