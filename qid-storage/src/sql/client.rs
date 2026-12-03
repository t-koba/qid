use async_trait::async_trait;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sqlx::AnyConnection;

use super::*;
use crate::DcrInitialAccessTokenUse;

// Fixed-width decimal preserves unsigned epoch ordering on both SQL backends.
fn dcr_expiry_key(seconds: u64) -> String {
    format!("{seconds:020}")
}

impl SqlRepository {
    async fn insert_client(conn: &mut AnyConnection, client: &Client) -> QidResult<()> {
        // The unique constraints of the table hold the invariant, so the
        // insert refuses a client whose record ID or whose client id in the
        // realm is taken. The read names the reason of the refusal.
        let result = sqlx::query(
            "INSERT INTO clients (id, realm_id, client_id, client_type, token_endpoint_auth_method, client_secret_hash, mtls_certificate_thumbprints, jwks, redirect_uris, grant_types, client_name, client_uri, logo_uri, contacts, post_logout_redirect_uris, default_max_age, require_auth_time, sector_identifier_uri, subject_type, backchannel_logout_uri, frontchannel_logout_uri, backchannel_client_notification_endpoint, require_pushed_authorization_requests) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, $23) ON CONFLICT DO NOTHING",
        )
        .bind(&client.id)
        .bind(&client.realm_id)
        .bind(&client.client_id)
        .bind(match client.client_type {
            ClientType::Confidential => "confidential",
            ClientType::Public => "public",
        })
        .bind(&client.token_endpoint_auth_method)
        .bind(&client.client_secret_hash)
        .bind(serde_json::to_string(&client.mtls_certificate_thumbprints).unwrap_or_default())
        .bind(client.jwks.to_string())
        .bind(serde_json::to_string(&client.redirect_uris).unwrap_or_default())
        .bind(serde_json::to_string(&client.grant_types).unwrap_or_default())
        .bind(&client.client_name)
        .bind(&client.client_uri)
        .bind(&client.logo_uri)
        .bind(serde_json::to_string(&client.contacts).unwrap_or_default())
        .bind(serde_json::to_string(&client.post_logout_redirect_uris).unwrap_or_default())
        .bind(client.default_max_age.map(|v| v as i64))
        .bind(client.require_auth_time as i64)
        .bind(&client.sector_identifier_uri)
        .bind(&client.subject_type)
        .bind(&client.backchannel_logout_uri)
        .bind(&client.frontchannel_logout_uri)
        .bind(&client.backchannel_client_notification_endpoint)
        .bind(client.require_pushed_authorization_requests as i64)
        .execute(&mut *conn)
        .await
        .map_err(storage_to_qid_error)?;
        if result.rows_affected() == 0 {
            let incumbent =
                sqlx::query("SELECT 1 FROM clients WHERE realm_id = $1 AND client_id = $2")
                    .bind(&client.realm_id)
                    .bind(&client.client_id)
                    .fetch_optional(conn)
                    .await
                    .map_err(storage_to_qid_error)?;
            let message = if incumbent.is_none() {
                format!("client record ID {} already exists", client.id)
            } else {
                format!(
                    "client id {} already exists in realm {}",
                    client.client_id, client.realm_id
                )
            };
            return Err(QidError::Conflict { message });
        }
        Ok(())
    }
}

#[async_trait]
impl ClientRepository for SqlRepository {
    async fn create_client_with_dcr_iat_use(
        &self,
        client: &Client,
        token_use: Option<DcrInitialAccessTokenUse>,
    ) -> QidResult<()> {
        let Some(token_use) = token_use else {
            let mut conn = self.pool.acquire().await.map_err(storage_to_qid_error)?;
            return Self::insert_client(&mut conn, client).await;
        };
        let expires_at = token_use.live_expiry()?;
        let fingerprint = URL_SAFE_NO_PAD.encode(token_use.fingerprint);
        let expiry_key = dcr_expiry_key(expires_at);
        // The fingerprint alone is the quota key; expiry is mutable retention
        // metadata holding the max observed valid exp. Extend a present row
        // outside the client+count transaction so an exhausted or conflicting
        // valid token still retains the later expiry without consuming a
        // registration. A missing row is left for the transaction below, so new
        // rows are created only with a committed registration.
        sqlx::query(
            "UPDATE dcr_initial_access_token_uses SET expires_at = CASE WHEN expires_at < $2 THEN $2 ELSE expires_at END WHERE fingerprint = $1",
        )
        .bind(&fingerprint)
        .bind(&expiry_key)
        .execute(&self.pool)
        .await
        .map_err(storage_to_qid_error)?;
        let mut tx = self
            .begin_write("BEGIN ISOLATION LEVEL READ COMMITTED")
            .await?;
        // The expiry extension above stays committed; the client and any
        // count change roll back with this transaction.
        Self::insert_client(&mut tx, client).await?;
        let result = sqlx::query(
            "INSERT INTO dcr_initial_access_token_uses (fingerprint, expires_at, registrations) VALUES ($1, $2, 1)
             ON CONFLICT (fingerprint) DO UPDATE SET expires_at = CASE WHEN dcr_initial_access_token_uses.expires_at < excluded.expires_at THEN excluded.expires_at ELSE dcr_initial_access_token_uses.expires_at END, registrations = dcr_initial_access_token_uses.registrations + 1
             WHERE dcr_initial_access_token_uses.registrations < $3",
        )
        .bind(&fingerprint)
        .bind(&expiry_key)
        .bind(i64::from(token_use.limit.get()))
        .execute(&mut *tx)
        .await
        .map_err(storage_to_qid_error)?;
        if result.rows_affected() == 0 {
            // The expiry extension above stays committed; the client insert
            // rolls back with this transaction so exhaustion consumes nothing.
            return Err(DcrInitialAccessTokenUse::exhausted());
        }
        // Recheck once the usage write holds the row lock: cleanup may have
        // removed the counter while this request was waiting to write.
        token_use.live_expiry()?;
        tx.commit().await.map_err(storage_to_qid_error)
    }

    async fn cleanup_expired_dcr_iat_uses(&self, now: u64, limit: u32) -> QidResult<u64> {
        DcrInitialAccessTokenUse::validate_cleanup_limit(limit)?;
        // Recheck expiry on the deleted row: a concurrent registration can
        // extend a row after the bounded subquery selects its old expiry.
        let deleted = sqlx::query(
            "DELETE FROM dcr_initial_access_token_uses WHERE expires_at <= $1 AND fingerprint IN (
                 SELECT fingerprint FROM dcr_initial_access_token_uses
                 WHERE expires_at <= $1 ORDER BY expires_at, fingerprint LIMIT $2
             )",
        )
        .bind(dcr_expiry_key(now))
        .bind(i64::from(limit))
        .execute(&self.pool)
        .await
        .map_err(storage_to_qid_error)?;
        Ok(deleted.rows_affected())
    }

    async fn update_client(&self, client: &Client) -> QidResult<()> {
        // The owner/identity predicate holds the invariant atomically: only a
        // row with the same record ID and the same (realm_id, client_id)
        // binding is updated, so a caller cannot move a client to another
        // realm or rename its client ID. No pre-read precedes the write.
        let result = sqlx::query(
            "UPDATE clients SET client_type = $1, token_endpoint_auth_method = $2, client_secret_hash = $3, mtls_certificate_thumbprints = $4, jwks = $5, redirect_uris = $6, grant_types = $7, client_name = $8, client_uri = $9, logo_uri = $10, contacts = $11, post_logout_redirect_uris = $12, default_max_age = $13, require_auth_time = $14, sector_identifier_uri = $15, subject_type = $16, backchannel_logout_uri = $17, frontchannel_logout_uri = $18, backchannel_client_notification_endpoint = $19, require_pushed_authorization_requests = $20 WHERE id = $21 AND realm_id = $22 AND client_id = $23",
        )
        .bind(match client.client_type {
            ClientType::Confidential => "confidential",
            ClientType::Public => "public",
        })
        .bind(&client.token_endpoint_auth_method)
        .bind(&client.client_secret_hash)
        .bind(serde_json::to_string(&client.mtls_certificate_thumbprints).unwrap_or_default())
        .bind(client.jwks.to_string())
        .bind(serde_json::to_string(&client.redirect_uris).unwrap_or_default())
        .bind(serde_json::to_string(&client.grant_types).unwrap_or_default())
        .bind(&client.client_name)
        .bind(&client.client_uri)
        .bind(&client.logo_uri)
        .bind(serde_json::to_string(&client.contacts).unwrap_or_default())
        .bind(serde_json::to_string(&client.post_logout_redirect_uris).unwrap_or_default())
        .bind(client.default_max_age.map(|v| v as i64))
        .bind(client.require_auth_time as i64)
        .bind(&client.sector_identifier_uri)
        .bind(&client.subject_type)
        .bind(&client.backchannel_logout_uri)
        .bind(&client.frontchannel_logout_uri)
        .bind(&client.backchannel_client_notification_endpoint)
        .bind(client.require_pushed_authorization_requests as i64)
        .bind(&client.id)
        .bind(&client.realm_id)
        .bind(&client.client_id)
        .execute(&self.pool)
        .await
        .map_err(storage_to_qid_error)?;
        if result.rows_affected() == 0 {
            // Classify only after the guarded write failed, never to decide it:
            // a missing ID cannot be updated, a present mismatched binding is
            // a conflict, and a present matching binding is the identical
            // update SQLite reports as zero changed rows.
            let incumbent: (String, String) =
                sqlx::query_as("SELECT realm_id, client_id FROM clients WHERE id = $1")
                    .bind(&client.id)
                    .fetch_optional(&self.pool)
                    .await
                    .map_err(storage_to_qid_error)?
                    .ok_or_else(|| QidError::NotFound {
                        resource: format!("client {}", client.id),
                    })?;
            crate::ownership::ensure_same_binding(
                Some(incumbent),
                (client.realm_id.clone(), client.client_id.clone()),
                || "client ID belongs to another identity".to_string(),
            )?;
        }
        Ok(())
    }

    async fn get_client_by_client_id(
        &self,
        realm_id: &RealmId,
        client_id: &str,
    ) -> QidResult<Option<Client>> {
        let row: Option<ClientRow> =
            sqlx::query_as("SELECT id, realm_id, client_id, client_type, token_endpoint_auth_method, client_secret_hash, mtls_certificate_thumbprints, jwks, redirect_uris, grant_types, client_name, client_uri, logo_uri, contacts, post_logout_redirect_uris, default_max_age, require_auth_time, sector_identifier_uri, subject_type, backchannel_logout_uri, frontchannel_logout_uri, backchannel_client_notification_endpoint, require_pushed_authorization_requests FROM clients WHERE realm_id = $1 AND client_id = $2")
                .bind(realm_id.as_str())
                .bind(client_id)
                .fetch_optional(&self.pool)
                .await
                .map_err(storage_to_qid_error)?;
        Ok(row.map(Into::into))
    }

    async fn find_clients_by_client_id(
        &self,
        realm_ids: &[RealmId],
        client_id: &str,
    ) -> QidResult<Vec<Client>> {
        if realm_ids.is_empty() {
            return Ok(Vec::new());
        }
        // One read answers the client id in every named realm. The index on
        // (client_id, realm_id) keeps it cheap, and the realms outside the
        // list are never read.
        let slots = (2..realm_ids.len() + 2).map(|n| format!("${n}"));
        let placeholders = slots.collect::<Vec<_>>().join(", ");
        let sql = format!(
            "SELECT id, realm_id, client_id, client_type, token_endpoint_auth_method, client_secret_hash, mtls_certificate_thumbprints, jwks, redirect_uris, grant_types, client_name, client_uri, logo_uri, contacts, post_logout_redirect_uris, default_max_age, require_auth_time, sector_identifier_uri, subject_type, backchannel_logout_uri, frontchannel_logout_uri, backchannel_client_notification_endpoint, require_pushed_authorization_requests FROM clients WHERE client_id = $1 AND realm_id IN ({placeholders})"
        );
        // Only numeric placeholders are interpolated; all values remain bound.
        let mut query = sqlx::query_as::<_, ClientRow>(sqlx::AssertSqlSafe(sql)).bind(client_id);
        for realm_id in realm_ids {
            query = query.bind(realm_id.as_str());
        }
        let rows: Vec<ClientRow> = query
            .fetch_all(&self.pool)
            .await
            .map_err(storage_to_qid_error)?;
        Ok(rows.into_iter().map(Into::into).collect())
    }

    async fn list_clients_page(
        &self,
        realm_id: &RealmId,
        offset: usize,
        limit: usize,
    ) -> QidResult<Vec<Client>> {
        let rows: Vec<ClientRow> = sqlx::query_as(
            "SELECT id, realm_id, client_id, client_type, token_endpoint_auth_method, client_secret_hash, mtls_certificate_thumbprints, jwks, redirect_uris, grant_types, client_name, client_uri, logo_uri, contacts, post_logout_redirect_uris, default_max_age, require_auth_time, sector_identifier_uri, subject_type, backchannel_logout_uri, frontchannel_logout_uri, backchannel_client_notification_endpoint, require_pushed_authorization_requests FROM clients WHERE realm_id = ? ORDER BY id ASC LIMIT ? OFFSET ?",
        )
            .bind(realm_id.as_str())
            .bind(page_bound(limit))
            .bind(page_bound(offset))
            .fetch_all(&self.pool)
            .await
            .map_err(storage_to_qid_error)?;
        Ok(rows.into_iter().map(Into::into).collect())
    }

    async fn delete_client(&self, realm_id: &RealmId, id: &str) -> QidResult<()> {
        let mut tx = self.pool.begin().await.map_err(storage_to_qid_error)?;
        // Grants carry the public client id, so read it from the registration
        // being removed. A missing or foreign ID changes nothing.
        let client_id: Option<String> =
            sqlx::query_scalar("SELECT client_id FROM clients WHERE realm_id = $1 AND id = $2")
                .bind(realm_id.as_str())
                .bind(id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(storage_to_qid_error)?;
        if let Some(client_id) = client_id {
            // Revocation is monotonic and keeps the records for audit history;
            // only this realm's grants under the removed public ID are ended.
            for statement in [
                "UPDATE token_families SET revoked = 1 WHERE realm_id = $1 AND client_id = $2",
                "UPDATE access_tokens SET revoked = 1 WHERE realm_id = $1 AND client_id = $2",
                "UPDATE authorization_codes SET used = 1 WHERE realm_id = $1 AND client_id = $2",
                "UPDATE device_authorization_grants SET consumed = 1 WHERE realm_id = $1 AND client_id = $2",
                "UPDATE backchannel_authentication_grants SET consumed = 1 WHERE realm_id = $1 AND client_id = $2",
                "UPDATE par_requests SET used = 1 WHERE realm_id = $1 AND client_id = $2",
            ] {
                sqlx::query(statement)
                    .bind(realm_id.as_str())
                    .bind(&client_id)
                    .execute(&mut *tx)
                    .await
                    .map_err(storage_to_qid_error)?;
            }
        }
        sqlx::query("DELETE FROM clients WHERE realm_id = $1 AND id = $2")
            .bind(realm_id.as_str())
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(storage_to_qid_error)?;
        tx.commit().await.map_err(storage_to_qid_error)?;
        Ok(())
    }
}
