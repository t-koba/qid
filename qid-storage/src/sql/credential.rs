use async_trait::async_trait;

use super::*;

#[async_trait]
impl CredentialRepository for SqlRepository {
    async fn get_webauthn_credentials(&self, user_id: &str) -> QidResult<Vec<WebAuthnCredential>> {
        let rows: Vec<WebAuthnCredentialRow> = sqlx::query_as(
            "SELECT * FROM credentials_webauthn WHERE user_id = $1 ORDER BY created_at ASC, id ASC",
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await
        .map_err(storage_to_qid_error)?;
        rows.into_iter()
            .map(TryInto::try_into)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| QidError::Storage { message: e })
    }

    async fn store_webauthn_credential(&self, cred: &WebAuthnCredential) -> QidResult<()> {
        let credential_id = base64::engine::general_purpose::STANDARD.encode(&cred.credential_id);
        let public_key = base64::engine::general_purpose::STANDARD.encode(&cred.public_key);
        let aaguid = base64::engine::general_purpose::STANDARD.encode(&cred.aaguid);
        let result = sqlx::query(
            "INSERT INTO credentials_webauthn (id, user_id, credential_id, public_key, counter, aaguid, device_name, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8) ON CONFLICT DO NOTHING",
        )
        .bind(&cred.id)
        .bind(&cred.user_id)
        .bind(&credential_id)
        .bind(&public_key)
        .bind(cred.counter as i64)
        .bind(&aaguid)
        .bind(&cred.device_name)
        .bind(cred.created_at as i64)
        .execute(&self.pool)
        .await
        .map_err(storage_to_qid_error)?;
        crate::ownership::ensure_upsert_applied(result.rows_affected(), || {
            crate::domain::conflict::webauthn_credential_conflict(&cred.id)
        })
    }

    async fn accept_webauthn_credential_counter(
        &self,
        user_id: &str,
        id: &str,
        credential_id: &[u8],
        counter: u64,
    ) -> QidResult<bool> {
        let credential_id = base64::engine::general_purpose::STANDARD.encode(credential_id);
        let result = sqlx::query("UPDATE credentials_webauthn SET counter = $1 WHERE user_id = $2 AND id = $3 AND credential_id = $4 AND ((counter = 0 AND $1 = 0) OR counter < $1)")
            .bind(counter as i64)
            .bind(user_id)
            .bind(id)
            .bind(credential_id)
            .execute(&self.pool)
            .await
            .map_err(storage_to_qid_error)?;
        Ok(result.rows_affected() == 1)
    }

    async fn store_totp_credential(&self, cred: &TotpCredential) -> QidResult<()> {
        let result = sqlx::query(
            "INSERT INTO credentials_totp (id, user_id, secret, algorithm, digits, period, enabled, last_used_step, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) ON CONFLICT(id) DO UPDATE SET secret = excluded.secret, algorithm = excluded.algorithm, digits = excluded.digits, period = excluded.period, enabled = excluded.enabled, last_used_step = CASE WHEN excluded.last_used_step IS NULL OR credentials_totp.last_used_step > excluded.last_used_step THEN credentials_totp.last_used_step ELSE excluded.last_used_step END, created_at = excluded.created_at WHERE credentials_totp.user_id = excluded.user_id",
        )
        .bind(&cred.id)
        .bind(&cred.user_id)
        .bind(&cred.secret)
        .bind(&cred.algorithm)
        .bind(cred.digits as i64)
        .bind(cred.period as i64)
        .bind(cred.enabled as i64)
        .bind(cred.last_used_step.map(|step| step as i64))
        .bind(cred.created_at as i64)
        .execute(&self.pool)
        .await
        .map_err(|error| {
            unique_violation_to_qid_error(error, || QidError::Conflict {
                message: "TOTP credential already exists for user".into(),
            })
        })?;
        crate::ownership::ensure_upsert_applied(result.rows_affected(), || {
            format!("TOTP credential ID {} belongs to another user", cred.id)
        })
    }

    async fn get_totp_credential(&self, user_id: &str) -> QidResult<Option<TotpCredential>> {
        let row: Option<TotpCredentialRow> =
            sqlx::query_as("SELECT * FROM credentials_totp WHERE user_id = $1")
                .bind(user_id)
                .fetch_optional(&self.pool)
                .await
                .map_err(storage_to_qid_error)?;
        Ok(row.map(Into::into))
    }

    async fn consume_totp_step(&self, cred: &TotpCredential, step: u64) -> QidResult<bool> {
        sqlx::query("UPDATE credentials_totp SET last_used_step = $1 WHERE user_id = $2 AND id = $3 AND (last_used_step IS NULL OR last_used_step < $4)")
            .bind(step as i64)
            .bind(&cred.user_id)
            .bind(&cred.id)
            .bind(step as i64)
            .execute(&self.pool)
            .await
            .map_err(storage_to_qid_error)
            .map(|result| result.rows_affected() == 1)
    }

    async fn delete_webauthn_credential(&self, user_id: &str, id: &str) -> QidResult<()> {
        sqlx::query("DELETE FROM credentials_webauthn WHERE user_id = $1 AND id = $2")
            .bind(user_id)
            .bind(id)
            .execute(&self.pool)
            .await
            .map_err(storage_to_qid_error)?;
        Ok(())
    }
}
