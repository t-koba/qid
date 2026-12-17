use crate::traits::OidcLogoutRevocationResult;
use async_trait::async_trait;
use qid_core::{
    error::{QidError, QidResult},
    models::Session,
};
use rand::RngCore as _;

use super::*;

const MAX_LOGOUT_DELIVERY_BATCH: usize = 1_000;
const COLUMNS: &str = "id, realm_id, session_id, client_registration_id, client_id, callback_uri, issuer, jti, issued_at, expires_at, available_at, attempts, lease_until, lease_token";

#[derive(Debug, sqlx::FromRow)]
struct OidcLogoutDeliveryRow {
    id: String,
    realm_id: String,
    session_id: String,
    client_registration_id: String,
    client_id: String,
    callback_uri: String,
    issuer: String,
    jti: String,
    issued_at: i64,
    expires_at: i64,
    available_at: i64,
    attempts: i64,
    lease_until: Option<i64>,
    lease_token: Option<String>,
}

impl TryFrom<OidcLogoutDeliveryRow> for OidcLogoutDeliveryRecord {
    type Error = QidError;

    fn try_from(row: OidcLogoutDeliveryRow) -> Result<Self, Self::Error> {
        let timestamp = |value: i64| {
            u64::try_from(value).map_err(|_| QidError::Internal {
                message: "invalid stored OIDC logout delivery timestamp".into(),
            })
        };
        let attempts = u32::try_from(row.attempts).map_err(|_| QidError::Internal {
            message: "invalid stored OIDC logout delivery attempts".into(),
        })?;
        Ok(Self {
            id: row.id,
            realm_id: row.realm_id,
            session_id: row.session_id,
            client_registration_id: row.client_registration_id,
            client_id: row.client_id,
            callback_uri: row.callback_uri,
            issuer: row.issuer,
            jti: row.jti,
            issued_at: timestamp(row.issued_at)?,
            expires_at: timestamp(row.expires_at)?,
            available_at: timestamp(row.available_at)?,
            attempts,
            lease_until: row.lease_until.map(timestamp).transpose()?,
            lease_token: row.lease_token,
        })
    }
}

fn sql_time(value: u64) -> QidResult<i64> {
    i64::try_from(value).map_err(|_| QidError::BadRequest {
        message: "OIDC logout delivery time exceeds storage range".into(),
    })
}

#[async_trait]
impl OidcLogoutDeliveryRepository for SqlRepository {
    async fn revoke_session_and_enqueue_oidc_logout_deliveries(
        &self,
        session_id: &str,
        realm_id: &str,
        expected_family_ids: Option<&[String]>,
        deliveries: &[OidcLogoutDeliveryRecord],
        max_pending_deliveries: usize,
    ) -> QidResult<OidcLogoutRevocationResult> {
        crate::traits::validate_oidc_logout_delivery_batch(session_id, realm_id, deliveries)?;
        let mut transaction = self.pool.begin().await.map_err(storage_to_qid_error)?;

        // Lock the session before inspecting families. Token-family creation
        // takes this same lock, so the snapshot is stable through commit.
        let session: Option<SessionRow> = match self.database_kind {
            SqlDatabaseKind::Postgres => sqlx::query_as(
                "SELECT id, realm_id, user_id, auth_time, acr, amr, idle_expires_at, absolute_expires_at, revoked, created_at, cnf FROM sessions WHERE id = $1 AND realm_id = $2 AND revoked = 0 FOR UPDATE",
            )
            .bind(session_id)
            .bind(realm_id)
            .fetch_optional(&mut *transaction)
            .await,
            SqlDatabaseKind::Sqlite => sqlx::query_as(
                "UPDATE sessions SET revoked = revoked WHERE id = $1 AND realm_id = $2 AND revoked = 0 RETURNING id, realm_id, user_id, auth_time, acr, amr, idle_expires_at, absolute_expires_at, revoked, created_at, cnf",
            )
            .bind(session_id)
            .bind(realm_id)
            .fetch_optional(&mut *transaction)
            .await,
        }
        .map_err(storage_to_qid_error)?;
        if session.is_none() {
            transaction.rollback().await.map_err(storage_to_qid_error)?;
            return Ok(OidcLogoutRevocationResult::SessionUnavailable);
        }

        if let Some(expected_family_ids) = expected_family_ids {
            let mut current_family_ids: Vec<String> = sqlx::query_scalar(
                "SELECT id FROM token_families WHERE realm_id = $1 AND session_id = $2",
            )
            .bind(realm_id)
            .bind(session_id)
            .fetch_all(&mut *transaction)
            .await
            .map_err(storage_to_qid_error)?;
            let mut expected_family_ids = expected_family_ids.to_vec();
            current_family_ids.sort_unstable();
            expected_family_ids.sort_unstable();
            if current_family_ids != expected_family_ids {
                transaction.rollback().await.map_err(storage_to_qid_error)?;
                return Ok(OidcLogoutRevocationResult::ParticipantsChanged);
            }
        }

        if !deliveries.is_empty() {
            // The session lock above serializes this logout against family
            // creation; the realm lock serializes capacity across sessions.
            let realm = match self.database_kind {
                SqlDatabaseKind::Postgres => {
                    sqlx::query_scalar::<_, String>(
                        "SELECT id FROM realms WHERE id = $1 FOR UPDATE",
                    )
                    .bind(realm_id)
                    .fetch_optional(&mut *transaction)
                    .await
                }
                SqlDatabaseKind::Sqlite => {
                    sqlx::query_scalar::<_, String>(
                        "UPDATE realms SET updated_at = updated_at WHERE id = $1 RETURNING id",
                    )
                    .bind(realm_id)
                    .fetch_optional(&mut *transaction)
                    .await
                }
            }
            .map_err(storage_to_qid_error)?;
            if realm.is_none() {
                transaction.rollback().await.map_err(storage_to_qid_error)?;
                return Ok(OidcLogoutRevocationResult::SessionUnavailable);
            }
        }

        let session: Option<SessionRow> = sqlx::query_as(
            "UPDATE sessions SET revoked = 1 WHERE id = $1 AND realm_id = $2 AND revoked = 0 RETURNING id, realm_id, user_id, auth_time, acr, amr, idle_expires_at, absolute_expires_at, revoked, created_at, cnf",
        )
        .bind(session_id)
        .bind(realm_id)
        .fetch_optional(&mut *transaction)
        .await
        .map_err(storage_to_qid_error)?;
        let Some(session) = session else {
            transaction.rollback().await.map_err(storage_to_qid_error)?;
            return Ok(OidcLogoutRevocationResult::SessionUnavailable);
        };
        let session: Session = session.into();
        let mut admit_deliveries = true;
        if !deliveries.is_empty() {
            let pending: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM oidc_backchannel_logout_deliveries WHERE realm_id = $1",
            )
            .bind(realm_id)
            .fetch_one(&mut *transaction)
            .await
            .map_err(storage_to_qid_error)?;
            admit_deliveries = usize::try_from(pending)
                .unwrap_or(usize::MAX)
                .saturating_add(deliveries.len())
                <= max_pending_deliveries;
        }
        if admit_deliveries {
            for delivery in deliveries {
                sqlx::query(
                    "INSERT INTO oidc_backchannel_logout_deliveries (id, realm_id, session_id, client_registration_id, client_id, callback_uri, issuer, jti, issued_at, expires_at, available_at, attempts, lease_until, lease_token) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)",
                )
                .bind(&delivery.id)
                .bind(&delivery.realm_id)
                .bind(&delivery.session_id)
                .bind(&delivery.client_registration_id)
                .bind(&delivery.client_id)
                .bind(&delivery.callback_uri)
                .bind(&delivery.issuer)
                .bind(&delivery.jti)
                .bind(sql_time(delivery.issued_at)?)
                .bind(sql_time(delivery.expires_at)?)
                .bind(sql_time(delivery.available_at)?)
                .bind(delivery.attempts as i64)
                .bind(delivery.lease_until.map(sql_time).transpose()?)
                .bind(&delivery.lease_token)
                .execute(&mut *transaction)
                .await
                .map_err(storage_to_qid_error)?;
            }
        }
        if let Err(error) = transaction.commit().await {
            if let Ok(Some(committed)) = self.get_session(session_id).await
                && committed.realm_id == realm_id
                && committed.revoked
            {
                crate::traits::publish_session_revoked(
                    committed.realm_id,
                    committed.user_id,
                    &committed.id,
                );
            }
            return Err(storage_to_qid_error(error));
        }
        crate::traits::publish_session_revoked(
            session.realm_id.clone(),
            session.user_id.clone(),
            &session.id,
        );
        if admit_deliveries {
            Ok(OidcLogoutRevocationResult::Revoked(Box::new(session)))
        } else {
            Ok(OidcLogoutRevocationResult::RevokedDeliveriesNotAdmitted(
                Box::new(session),
            ))
        }
    }

    async fn claim_oidc_logout_deliveries(
        &self,
        now: u64,
        lease_until: u64,
        limit: usize,
    ) -> QidResult<Vec<OidcLogoutDeliveryRecord>> {
        let now = sql_time(now)?;
        let lease_until = sql_time(lease_until)?;
        if lease_until <= now {
            return Err(QidError::BadRequest {
                message: "OIDC logout delivery lease must end in the future".into(),
            });
        }
        let limit = limit.min(MAX_LOGOUT_DELIVERY_BATCH) as i64;
        if limit == 0 {
            return Ok(Vec::new());
        }
        let mut token_bytes = [0u8; 16];
        rand::rngs::OsRng
            .try_fill_bytes(&mut token_bytes)
            .map_err(|_| QidError::Internal {
                message: "failed to generate OIDC logout delivery lease token".into(),
            })?;
        let token = hex::encode(token_bytes);
        let rows: Vec<OidcLogoutDeliveryRow> = sqlx::query_as(AssertSqlSafe(format!(
            "UPDATE oidc_backchannel_logout_deliveries SET available_at = $1, lease_until = $1, lease_token = $2 WHERE id IN (SELECT id FROM oidc_backchannel_logout_deliveries WHERE available_at <= $3 AND expires_at > $3 ORDER BY available_at, id LIMIT $4) AND available_at <= $3 AND expires_at > $3 RETURNING {COLUMNS}"
        )))
        .bind(lease_until)
        .bind(token)
        .bind(now)
        .bind(limit)
        .fetch_all(&self.pool)
        .await
        .map_err(storage_to_qid_error)?;
        rows.into_iter().map(TryInto::try_into).collect()
    }

    async fn retry_oidc_logout_delivery(
        &self,
        id: &str,
        lease_token: &str,
        available_at: u64,
    ) -> QidResult<bool> {
        let available_at = sql_time(available_at)?;
        let result = sqlx::query(
            "UPDATE oidc_backchannel_logout_deliveries SET attempts = attempts + 1, available_at = $1, lease_until = NULL, lease_token = NULL WHERE id = $2 AND lease_token = $3 AND expires_at > $1",
        )
        .bind(available_at)
        .bind(id)
        .bind(lease_token)
        .execute(&self.pool)
        .await
        .map_err(storage_to_qid_error)?;
        Ok(result.rows_affected() == 1)
    }

    async fn delete_oidc_logout_delivery(&self, id: &str, lease_token: &str) -> QidResult<bool> {
        let result = sqlx::query(
            "DELETE FROM oidc_backchannel_logout_deliveries WHERE id = $1 AND lease_token = $2",
        )
        .bind(id)
        .bind(lease_token)
        .execute(&self.pool)
        .await
        .map_err(storage_to_qid_error)?;
        Ok(result.rows_affected() == 1)
    }

    async fn cleanup_expired_oidc_logout_deliveries(
        &self,
        now: u64,
        limit: usize,
    ) -> QidResult<u64> {
        let now = sql_time(now)?;
        let limit = limit.min(MAX_LOGOUT_DELIVERY_BATCH) as i64;
        if limit == 0 {
            return Ok(0);
        }
        let result = sqlx::query(
            "DELETE FROM oidc_backchannel_logout_deliveries WHERE id IN (SELECT id FROM oidc_backchannel_logout_deliveries WHERE expires_at <= $1 ORDER BY expires_at, id LIMIT $2)",
        )
        .bind(now)
        .bind(limit)
        .execute(&self.pool)
        .await
        .map_err(storage_to_qid_error)?;
        Ok(result.rows_affected())
    }
}

#[cfg(test)]
#[path = "oidc_logout_delivery_tests.rs"]
mod tests;
