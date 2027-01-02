use crate::domain::validate_token_family_rotation;
use async_trait::async_trait;

use super::*;

impl SqlRepository {
    pub(super) async fn cleanup_expired_rows(
        &self,
        now: u64,
        limit: u32,
        statement: &'static str,
    ) -> QidResult<u64> {
        if !crate::domain::validate_cleanup_bound(now, limit)? {
            return Ok(0);
        }
        sqlx::query(statement)
            .bind(now as i64)
            .bind(i64::from(limit))
            .execute(&self.pool)
            .await
            .map(|result| result.rows_affected())
            .map_err(storage_to_qid_error)
    }
}

fn encode_selector(value: &Option<VerifiedClaimsSelector>) -> QidResult<Option<String>> {
    value
        .as_ref()
        .map(serde_json::to_string)
        .transpose()
        .map_err(|_| QidError::Storage {
            message: "invalid verified claims selector".into(),
        })
}

async fn owned_code(db: &SqlRepository, code: &AuthorizationCode) -> QidResult<AuthorizationCode> {
    db.get_authorization_code(&code.code_hash)
        .await?
        .filter(|stored| crate::domain::auth_code_owner_matches(stored, code))
        .ok_or_else(|| QidError::NotFound {
            resource: crate::domain::resource::authorization_code(&code.code_hash),
        })
}

impl SqlRepository {
    async fn insert_access_token<'e>(
        &self,
        db: impl sqlx::Executor<'e, Database = sqlx::Any>,
        token: &AccessToken,
    ) -> QidResult<()> {
        // The insert and the registration check form one statement, so a
        // client deleted between authentication and access-token creation
        // leaves no token behind under a recycled public client id.
        let result = sqlx::query(
            fenced_insert!(self, "INSERT INTO access_tokens (jti, family_id, user_id, client_id, client_registration_id, realm_id, scopes, audience, resource, authorization_details, cnf, auth_time, acr, amr, nonce, sender_constraint, pairwise_subject, token_format, expires_at, revoked, issued_at) SELECT $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21", "$5", "$6", "$4", ")"),
        )
        .bind(&token.jti)
        .bind(&token.family_id)
        .bind(&token.user_id)
        .bind(&token.client_id)
        .bind(&token.client_registration_id)
        .bind(&token.realm_id)
        .bind(serde_json::to_string(&token.scopes).unwrap_or_default())
        .bind(serde_json::to_string(&token.audience).unwrap_or_default())
        .bind(serde_json::to_string(&token.resource).unwrap_or_default())
        .bind(token.authorization_details.as_ref().map(|value| value.to_string()))
        .bind(token.cnf.as_ref().map(|value| value.to_string()))
        .bind(token.auth_time.map(|value| value as i64))
        .bind(&token.acr)
        .bind(serde_json::to_string(&token.amr).unwrap_or_default())
        .bind(&token.nonce)
        .bind(token.sender_constraint.as_ref().map(|value| value.to_string()))
        .bind(&token.pairwise_subject)
        .bind(token_format_to_str(token.token_format))
        .bind(token.expires_at as i64)
        .bind(token.revoked as i64)
        .bind(token.issued_at as i64)
        .execute(db)
        .await
        .map_err(storage_to_qid_error)?;
        // A duplicate key fails in the statement above; zero inserted rows
        // mean the named registration was already gone.
        if result.rows_affected() == 0 {
            return Err(crate::ownership::client_registration_conflict(
                token.client_registration_id.as_deref(),
                &token.client_id,
                &token.realm_id,
            ));
        }
        Ok(())
    }

    fn encode_redemption(
        redemption: &Option<AuthorizationCodeRedemption>,
    ) -> QidResult<Option<String>> {
        redemption
            .as_ref()
            .map(serde_json::to_string)
            .transpose()
            .map_err(|_| QidError::Storage {
                message: "invalid authorization code redemption state".into(),
            })
    }

    async fn lock_registration_for_code(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Any>,
        code: &AuthorizationCode,
    ) -> QidResult<()> {
        let Some(registration_id) = code.client_registration_id.as_deref() else {
            return Ok(());
        };
        let registered = match self.database_kind {
            SqlDatabaseKind::Postgres => sqlx::query_scalar::<_, String>(
                "SELECT id FROM clients WHERE id = $1 AND realm_id = $2 AND client_id = $3 FOR KEY SHARE",
            )
            .bind(registration_id)
            .bind(&code.realm_id)
            .bind(&code.client_id)
            .fetch_optional(&mut **tx)
            .await,
            SqlDatabaseKind::Sqlite => sqlx::query_scalar::<_, String>(
                "UPDATE clients SET updated_at = updated_at WHERE id = $1 AND realm_id = $2 AND client_id = $3 RETURNING id",
            )
            .bind(registration_id)
            .bind(&code.realm_id)
            .bind(&code.client_id)
            .fetch_optional(&mut **tx)
            .await,
        }
        .map_err(storage_to_qid_error)?;
        if registered.is_none() {
            return Err(crate::ownership::client_registration_conflict(
                Some(registration_id),
                &code.client_id,
                &code.realm_id,
            ));
        }
        Ok(())
    }

    async fn lock_authorization_code(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Any>,
        code_hash: &str,
    ) -> QidResult<Option<AuthorizationCode>> {
        let row: Option<AuthCodeRow> = match self.database_kind {
            SqlDatabaseKind::Postgres => {
                sqlx::query_as("SELECT * FROM authorization_codes WHERE code_hash = $1 FOR UPDATE")
                    .bind(code_hash)
                    .fetch_optional(&mut **tx)
                    .await
            }
            SqlDatabaseKind::Sqlite => {
                sqlx::query_as(
                    "UPDATE authorization_codes SET used = used WHERE code_hash = $1 RETURNING *",
                )
                .bind(code_hash)
                .fetch_optional(&mut **tx)
                .await
            }
        }
        .map_err(storage_to_qid_error)?;
        row.map(TryInto::try_into).transpose()
    }

    async fn insert_token_family_in_transaction(
        &self,
        transaction: &mut sqlx::Transaction<'_, sqlx::Any>,
        family: &TokenFamily,
        initial: Option<&AccessToken>,
    ) -> QidResult<()> {
        if let Some(session_id) = family.session_id.as_deref() {
            let session = match self.database_kind {
                SqlDatabaseKind::Postgres => sqlx::query_scalar::<_, String>(
                    "SELECT id FROM sessions WHERE id = $1 AND realm_id = $2 AND user_id = $3 AND revoked = 0 FOR UPDATE",
                )
                .bind(session_id)
                .bind(&family.realm_id)
                .bind(&family.user_id)
                .fetch_optional(&mut **transaction)
                .await,
                SqlDatabaseKind::Sqlite => sqlx::query_scalar::<_, String>(
                    "UPDATE sessions SET revoked = revoked WHERE id = $1 AND realm_id = $2 AND user_id = $3 AND revoked = 0 RETURNING id",
                )
                .bind(session_id)
                .bind(&family.realm_id)
                .bind(&family.user_id)
                .fetch_optional(&mut **transaction)
                .await,
            }
            .map_err(storage_to_qid_error)?;
            if session.is_none() {
                return Err(QidError::Conflict {
                    message: crate::domain::conflict::browser_session_not_active(),
                });
            }
        }
        let result = sqlx::query(
            fenced_insert!(self, "INSERT INTO token_families (id, user_id, client_id, client_registration_id, realm_id, current_refresh_hash, scopes, auth_time, acr, amr, audience, resource, authorization_details, sender_constraint, issued_at, refresh_expires_at, session_id, pairwise_subject, revoked, userinfo_verified_claims) SELECT $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20", "$4", "$5", "$3", ")"),
        )
        .bind(&family.id)
        .bind(&family.user_id)
        .bind(&family.client_id)
        .bind(&family.client_registration_id)
        .bind(&family.realm_id)
        .bind(&family.current_refresh_hash)
        .bind(serde_json::to_string(&family.scopes).unwrap_or_default())
        .bind(family.auth_time.map(|value| value as i64))
        .bind(&family.acr)
        .bind(serde_json::to_string(&family.amr).unwrap_or_default())
        .bind(serde_json::to_string(&family.audience).unwrap_or_default())
        .bind(serde_json::to_string(&family.resource).unwrap_or_default())
        .bind(
            family
                .authorization_details
                .as_ref()
                .map(|value| value.to_string()),
        )
        .bind(family.sender_constraint.as_ref().map(|value| value.to_string()))
        .bind(family.issued_at as i64)
        .bind(family.refresh_expires_at as i64)
        .bind(&family.session_id)
        .bind(&family.pairwise_subject)
        .bind(family.revoked as i64)
        .bind(encode_selector(&family.userinfo_verified_claims)?)
        .execute(&mut **transaction)
        .await
        .map_err(storage_to_qid_error)?;
        if result.rows_affected() == 0 {
            return Err(crate::ownership::client_registration_conflict(
                family.client_registration_id.as_deref(),
                &family.client_id,
                &family.realm_id,
            ));
        }
        if let Some(token) = initial {
            self.insert_access_token(&mut **transaction, token).await?;
        }
        Ok(())
    }

    async fn revoke_family_for_code_in_transaction(
        &self,
        transaction: &mut sqlx::Transaction<'_, sqlx::Any>,
        code: &AuthorizationCode,
        family_id: &str,
    ) -> QidResult<()> {
        let row: Option<TokenFamilyRow> = match self.database_kind {
            SqlDatabaseKind::Postgres => {
                sqlx::query_as("SELECT * FROM token_families WHERE id = $1 FOR UPDATE")
                    .bind(family_id)
                    .fetch_optional(&mut **transaction)
                    .await
            }
            SqlDatabaseKind::Sqlite => {
                sqlx::query_as(
                    "UPDATE token_families SET revoked = revoked WHERE id = $1 RETURNING *",
                )
                .bind(family_id)
                .fetch_optional(&mut **transaction)
                .await
            }
        }
        .map_err(storage_to_qid_error)?;
        let Some(family): Option<TokenFamily> = row.map(TryInto::try_into).transpose()? else {
            return Ok(());
        };
        if family.realm_id != code.realm_id
            || family.user_id != code.user_id
            || family.client_id != code.client_id
            || family.client_registration_id != code.client_registration_id
        {
            return Err(QidError::Storage {
                message: "authorization code family target has a different owner".into(),
            });
        }
        sqlx::query(
            "UPDATE token_families SET revoked = 1, userinfo_verified_claims = NULL
             WHERE id = $1 AND realm_id = $2",
        )
        .bind(family_id)
        .bind(&code.realm_id)
        .execute(&mut **transaction)
        .await
        .map_err(storage_to_qid_error)?;
        sqlx::query("UPDATE access_tokens SET revoked = 1 WHERE family_id = $1 AND realm_id = $2")
            .bind(family_id)
            .bind(&code.realm_id)
            .execute(&mut **transaction)
            .await
            .map_err(storage_to_qid_error)?;
        Ok(())
    }

    async fn revoke_access_token_for_code_in_transaction(
        &self,
        transaction: &mut sqlx::Transaction<'_, sqlx::Any>,
        code: &AuthorizationCode,
        jti: &str,
    ) -> QidResult<()> {
        let row: Option<AccessTokenRow> = match self.database_kind {
            SqlDatabaseKind::Postgres => {
                sqlx::query_as("SELECT * FROM access_tokens WHERE jti = $1 FOR UPDATE")
                    .bind(jti)
                    .fetch_optional(&mut **transaction)
                    .await
            }
            SqlDatabaseKind::Sqlite => {
                sqlx::query_as(
                    "UPDATE access_tokens SET revoked = revoked WHERE jti = $1 RETURNING *",
                )
                .bind(jti)
                .fetch_optional(&mut **transaction)
                .await
            }
        }
        .map_err(storage_to_qid_error)?;
        let Some(token): Option<AccessToken> = row.map(TryInto::try_into).transpose()? else {
            return Ok(());
        };
        if token.realm_id != code.realm_id
            || token.user_id != code.user_id
            || token.client_id != code.client_id
            || token.client_registration_id != code.client_registration_id
            || token.family_id.is_some()
        {
            return Err(QidError::Storage {
                message: "authorization code access token target has a different owner".into(),
            });
        }
        sqlx::query("UPDATE access_tokens SET revoked = 1 WHERE jti = $1 AND realm_id = $2")
            .bind(jti)
            .bind(&code.realm_id)
            .execute(&mut **transaction)
            .await
            .map_err(storage_to_qid_error)?;
        Ok(())
    }

    async fn insert_authorization_code(
        &self,
        code: &AuthorizationCode,
        cimd: bool,
    ) -> QidResult<()> {
        crate::ownership::validate_code_creation(code, cimd)?;
        // The insert and the registration check form one statement, so a
        // client deleted between authentication and code creation leaves no
        // grant behind under a recycled public client id.
        let result = sqlx::query(
            fenced_insert!(self, "INSERT INTO authorization_codes (code_hash, client_id, client_registration_id, user_id, realm_id, redirect_uri, state, nonce, auth_time, acr, amr, code_challenge, code_challenge_method, scopes, resource, authorization_details, expires_at, used, created_at, session_id, dpop_jkt, id_token_verified_claims, userinfo_verified_claims, redemption) SELECT $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, $23, $24 WHERE ($25 = 0 AND $3 <> '' AND EXISTS (SELECT 1 FROM clients WHERE id = $3 AND realm_id = $5 AND client_id = $2", ")) OR ($25 = 1 AND NOT EXISTS (SELECT 1 FROM clients WHERE realm_id = $5 AND client_id = $2))"),
        )
        .bind(&code.code_hash)
        .bind(&code.client_id)
        .bind(&code.client_registration_id)
        .bind(&code.user_id)
        .bind(&code.realm_id)
        .bind(&code.redirect_uri)
        .bind(&code.state)
        .bind(&code.nonce)
        .bind(code.auth_time.map(|value| value as i64))
        .bind(&code.acr)
        .bind(serde_json::to_string(&code.amr).unwrap_or_default())
        .bind(&code.code_challenge)
        .bind(&code.code_challenge_method)
        .bind(serde_json::to_string(&code.scopes).unwrap_or_default())
        .bind(serde_json::to_string(&code.resource).unwrap_or_default())
        .bind(code.authorization_details.as_ref().map(|value| value.to_string()))
        .bind(code.expires_at as i64)
        .bind(code.used as i64)
        .bind(code.created_at as i64)
        .bind(&code.session_id)
        .bind(&code.dpop_jkt)
        .bind(encode_selector(&code.id_token_verified_claims)?)
        .bind(encode_selector(&code.userinfo_verified_claims)?)
        .bind(Self::encode_redemption(&code.redemption)?)
        .bind(i32::from(cimd))
        .execute(&self.pool)
        .await
        .map_err(storage_to_qid_error)?;
        if result.rows_affected() == 0 {
            // The statement refused the write; the read names why. A CIMD
            // code is refused because its public client id is taken.
            if cimd {
                let registered: Option<String> = sqlx::query_scalar(
                    "SELECT id FROM clients WHERE realm_id = $1 AND client_id = $2",
                )
                .bind(&code.realm_id)
                .bind(&code.client_id)
                .fetch_optional(&self.pool)
                .await
                .map_err(storage_to_qid_error)?;
                if registered.is_some() {
                    return Err(crate::ownership::cimd_client_registered());
                }
            }
            return Err(crate::ownership::client_registration_conflict(
                code.client_registration_id.as_deref(),
                &code.client_id,
                &code.realm_id,
            ));
        }
        Ok(())
    }

    async fn lock_device(
        &self,
        connection: &mut sqlx::AnyConnection,
        hash: &str,
    ) -> QidResult<Option<DeviceAuthorizationGrant>> {
        let select = match self.database_kind {
            SqlDatabaseKind::Sqlite => {
                "SELECT * FROM device_authorization_grants WHERE device_code_hash = $1"
            }
            SqlDatabaseKind::Postgres => {
                "SELECT * FROM device_authorization_grants WHERE device_code_hash = $1 FOR UPDATE"
            }
        };
        let row: Option<DeviceAuthorizationGrantRow> = sqlx::query_as(select)
            .bind(hash)
            .fetch_optional(connection)
            .await
            .map_err(storage_to_qid_error)?;
        row.map(TryInto::try_into).transpose()
    }

    async fn lock_backchannel(
        &self,
        connection: &mut sqlx::AnyConnection,
        hash: &str,
    ) -> QidResult<Option<BackchannelAuthenticationGrant>> {
        let select = match self.database_kind {
            SqlDatabaseKind::Sqlite => {
                "SELECT * FROM backchannel_authentication_grants WHERE auth_req_id_hash = $1"
            }
            SqlDatabaseKind::Postgres => {
                "SELECT * FROM backchannel_authentication_grants WHERE auth_req_id_hash = $1 FOR UPDATE"
            }
        };
        let row: Option<BackchannelAuthenticationGrantRow> = sqlx::query_as(select)
            .bind(hash)
            .fetch_optional(connection)
            .await
            .map_err(storage_to_qid_error)?;
        row.map(TryInto::try_into).transpose()
    }
}

#[async_trait]
impl TokenRepository for SqlRepository {
    async fn cleanup_expired_sessions(&self, now: u64, limit: u32) -> QidResult<u64> {
        self.cleanup_expired_rows(
            now,
            limit,
            "DELETE FROM sessions WHERE id IN (SELECT id FROM sessions
             WHERE absolute_expires_at >= 0 AND absolute_expires_at < $1
             ORDER BY absolute_expires_at, id LIMIT $2)",
        )
        .await
    }

    async fn cleanup_expired_token_families(&self, now: u64, limit: u32) -> QidResult<u64> {
        macro_rules! candidates {
            () => {
                "SELECT f.id FROM token_families f
                WHERE f.refresh_expires_at BETWEEN 0 AND $1
                AND NOT EXISTS (SELECT 1 FROM sessions WHERE id = f.session_id)
                AND NOT EXISTS (SELECT 1 FROM access_tokens WHERE family_id = f.id)
                ORDER BY f.refresh_expires_at, f.id LIMIT $2"
            };
        }
        if matches!(self.database_kind, SqlDatabaseKind::Sqlite) {
            return self
                .cleanup_expired_rows(
                    now,
                    limit,
                    concat!(
                        "DELETE FROM token_families WHERE id IN (",
                        candidates!(),
                        ")"
                    ),
                )
                .await;
        }
        if !crate::domain::validate_cleanup_bound(now, limit)? {
            return Ok(0);
        }
        // Exclude new FK references and recheck in a fresh statement snapshot:
        // a concurrent token insert may have committed while acquiring the locks.
        let mut tx = self.pool.begin().await.map_err(storage_to_qid_error)?;
        let ids = sqlx::query_scalar::<_, String>(concat!(candidates!(), " FOR UPDATE"))
            .bind(now as i64)
            .bind(i64::from(limit))
            .fetch_all(&mut *tx)
            .await
            .map_err(storage_to_qid_error)?;
        let count = if ids.is_empty() {
            0
        } else {
            sqlx::query(
                "DELETE FROM token_families f
              WHERE f.id IN (SELECT jsonb_array_elements_text($1::text::jsonb))
              AND NOT EXISTS (SELECT 1 FROM access_tokens WHERE family_id = f.id)
              AND NOT EXISTS (SELECT 1 FROM sessions WHERE id = f.session_id)",
            )
            .bind(serde_json::Value::from(ids).to_string())
            .execute(&mut *tx)
            .await
            .map_err(storage_to_qid_error)?
            .rows_affected()
        };
        tx.commit().await.map_err(storage_to_qid_error)?;
        Ok(count)
    }

    async fn cleanup_expired_authorization_codes(&self, now: u64, limit: u32) -> QidResult<u64> {
        self.cleanup_expired_rows(
            now,
            limit,
            "DELETE FROM authorization_codes WHERE code_hash IN (
            SELECT code_hash FROM authorization_codes WHERE expires_at BETWEEN 0 AND $1
            ORDER BY expires_at, code_hash LIMIT $2)",
        )
        .await
    }

    async fn cleanup_expired_verified_claims_selectors(
        &self,
        now: u64,
        limit: u32,
    ) -> QidResult<u64> {
        crate::oidc_continuation::validate_cleanup(now, limit)?;
        sqlx::query(
            "UPDATE token_families SET userinfo_verified_claims = NULL
             WHERE id IN (SELECT id FROM token_families WHERE userinfo_verified_claims IS NOT NULL
             AND refresh_expires_at <= $1 ORDER BY refresh_expires_at, id LIMIT $2)
             AND refresh_expires_at <= $1 AND userinfo_verified_claims IS NOT NULL",
        )
        .bind(now as i64)
        .bind(i64::from(limit))
        .execute(&self.pool)
        .await
        .map(|result| result.rows_affected())
        .map_err(storage_to_qid_error)
    }

    async fn create_authorization_code(&self, code: &AuthorizationCode) -> QidResult<()> {
        self.insert_authorization_code(code, false).await
    }
    async fn create_cimd_authorization_code(&self, code: &AuthorizationCode) -> QidResult<()> {
        self.insert_authorization_code(code, true).await
    }
    async fn get_authorization_code(
        &self,
        code_hash: &str,
    ) -> QidResult<Option<AuthorizationCode>> {
        let row: Option<AuthCodeRow> =
            sqlx::query_as("SELECT * FROM authorization_codes WHERE code_hash = $1")
                .bind(code_hash)
                .fetch_optional(&self.pool)
                .await
                .map_err(storage_to_qid_error)?;
        row.map(TryInto::try_into).transpose()
    }

    async fn mark_authorization_code_used(
        &self,
        code: &AuthorizationCode,
        now: u64,
    ) -> QidResult<()> {
        let result =
            sqlx::query("UPDATE authorization_codes SET used = 1, id_token_verified_claims = NULL, userinfo_verified_claims = NULL WHERE code_hash = $1 AND realm_id = $2 AND client_id = $3 AND user_id = $4 AND client_registration_id IS NOT DISTINCT FROM $5 AND used = 0 AND created_at BETWEEN 0 AND $6 AND expires_at > $6")
                .bind(&code.code_hash).bind(&code.realm_id)
                .bind(&code.client_id).bind(&code.user_id).bind(&code.client_registration_id)
                // NULL cannot match a stored lifetime; diagnose the miss below.
                .bind(i64::try_from(now).ok())
                .execute(&self.pool)
                .await
                .map_err(storage_to_qid_error)?;
        if result.rows_affected() == 1 {
            return Ok(());
        }
        let stored = owned_code(self, code).await?;
        crate::domain::check_code_spend(&stored, now)?;
        Err(QidError::Conflict {
            message: "authorization code changed while being used".to_string(),
        })
    }

    async fn claim_authorization_code(
        &self,
        code: &AuthorizationCode,
        now: u64,
    ) -> QidResult<AuthorizationCodeClaimResult> {
        let mut transaction = self.pool.begin().await.map_err(storage_to_qid_error)?;
        self.lock_registration_for_code(&mut transaction, code)
            .await?;
        let stored = self
            .lock_authorization_code(&mut transaction, &code.code_hash)
            .await?
            .filter(|stored| crate::domain::auth_code_owner_matches(stored, code))
            .ok_or_else(|| QidError::NotFound {
                resource: crate::domain::resource::authorization_code(&code.code_hash),
            })?;
        if !stored.is_live_at(now) {
            return Err(QidError::Unauthorized {
                message: "invalid code".into(),
            });
        }
        let result = if !stored.used {
            let redemption = AuthorizationCodeRedemption::Pending { replay_seen: false };
            let rows = sqlx::query(
                "UPDATE authorization_codes
                 SET used = 1, id_token_verified_claims = NULL,
                     userinfo_verified_claims = NULL, redemption = $2
                 WHERE code_hash = $1 AND used = 0",
            )
            .bind(&code.code_hash)
            .bind(Self::encode_redemption(&Some(redemption))?)
            .execute(&mut *transaction)
            .await
            .map_err(storage_to_qid_error)?
            .rows_affected();
            if rows != 1 {
                return Err(QidError::Conflict {
                    message: "authorization code changed while being claimed".into(),
                });
            }
            AuthorizationCodeClaimResult::Claimed
        } else {
            match stored.redemption.clone() {
                Some(AuthorizationCodeRedemption::Pending { replay_seen: false }) => {
                    let redemption = AuthorizationCodeRedemption::Pending { replay_seen: true };
                    sqlx::query(
                        "UPDATE authorization_codes SET redemption = $2
                         WHERE code_hash = $1 AND used = 1",
                    )
                    .bind(&code.code_hash)
                    .bind(Self::encode_redemption(&Some(redemption))?)
                    .execute(&mut *transaction)
                    .await
                    .map_err(storage_to_qid_error)?;
                    AuthorizationCodeClaimResult::Replayed
                }
                Some(AuthorizationCodeRedemption::TokenFamily { id }) => {
                    self.revoke_family_for_code_in_transaction(&mut transaction, &stored, &id)
                        .await?;
                    AuthorizationCodeClaimResult::Replayed
                }
                Some(AuthorizationCodeRedemption::AccessToken { jti }) => {
                    self.revoke_access_token_for_code_in_transaction(
                        &mut transaction,
                        &stored,
                        &jti,
                    )
                    .await?;
                    AuthorizationCodeClaimResult::Replayed
                }
                Some(AuthorizationCodeRedemption::Pending { replay_seen: true }) | None => {
                    AuthorizationCodeClaimResult::Replayed
                }
            }
        };
        transaction.commit().await.map_err(storage_to_qid_error)?;
        Ok(result)
    }

    async fn create_token_family_for_authorization_code(
        &self,
        code: &AuthorizationCode,
        family: &TokenFamily,
        initial: &AccessToken,
    ) -> QidResult<()> {
        crate::domain::validate_token_family(family)?;
        crate::domain::validate_family_access(family, initial)?;
        if family.realm_id != code.realm_id
            || family.user_id != code.user_id
            || family.client_id != code.client_id
            || family.client_registration_id != code.client_registration_id
        {
            return Err(QidError::Storage {
                message: "authorization code family target has a different owner".into(),
            });
        }
        let mut transaction = self.pool.begin().await.map_err(storage_to_qid_error)?;
        self.lock_registration_for_code(&mut transaction, code)
            .await?;
        let stored = self
            .lock_authorization_code(&mut transaction, &code.code_hash)
            .await?
            .filter(|stored| crate::domain::auth_code_owner_matches(stored, code))
            .ok_or_else(|| QidError::NotFound {
                resource: crate::domain::resource::authorization_code(&code.code_hash),
            })?;
        if !stored.is_live_at(qid_core::util::now_seconds())
            || !stored.used
            || stored.redemption
                != Some(AuthorizationCodeRedemption::Pending { replay_seen: false })
        {
            return Err(QidError::Conflict {
                message: "authorization code was replayed while issuing tokens".into(),
            });
        }
        self.insert_token_family_in_transaction(&mut transaction, family, Some(initial))
            .await?;
        let redemption = AuthorizationCodeRedemption::TokenFamily {
            id: family.id.clone(),
        };
        sqlx::query("UPDATE authorization_codes SET redemption = $2 WHERE code_hash = $1")
            .bind(&code.code_hash)
            .bind(Self::encode_redemption(&Some(redemption))?)
            .execute(&mut *transaction)
            .await
            .map_err(storage_to_qid_error)?;
        transaction.commit().await.map_err(storage_to_qid_error)
    }

    async fn create_access_token_for_authorization_code(
        &self,
        code: &AuthorizationCode,
        token: &AccessToken,
    ) -> QidResult<()> {
        crate::domain::validate_access_token_times(token)?;
        if token.family_id.is_some()
            || token.realm_id != code.realm_id
            || token.user_id != code.user_id
            || token.client_id != code.client_id
            || token.client_registration_id != code.client_registration_id
        {
            return Err(QidError::Storage {
                message: "authorization code access token target has a different owner".into(),
            });
        }
        let mut transaction = self.pool.begin().await.map_err(storage_to_qid_error)?;
        self.lock_registration_for_code(&mut transaction, code)
            .await?;
        let stored = self
            .lock_authorization_code(&mut transaction, &code.code_hash)
            .await?
            .filter(|stored| crate::domain::auth_code_owner_matches(stored, code))
            .ok_or_else(|| QidError::NotFound {
                resource: crate::domain::resource::authorization_code(&code.code_hash),
            })?;
        if !stored.is_live_at(qid_core::util::now_seconds())
            || !stored.used
            || stored.redemption
                != Some(AuthorizationCodeRedemption::Pending { replay_seen: false })
        {
            return Err(QidError::Conflict {
                message: "authorization code was replayed while issuing tokens".into(),
            });
        }
        if let Some(session_id) = stored.session_id.as_deref() {
            let session = match self.database_kind {
                SqlDatabaseKind::Postgres => sqlx::query_scalar::<_, String>(
                    "SELECT id FROM sessions WHERE id = $1 AND realm_id = $2 AND user_id = $3 AND revoked = 0 FOR UPDATE",
                )
                .bind(session_id)
                .bind(&stored.realm_id)
                .bind(&stored.user_id)
                .fetch_optional(&mut *transaction)
                .await,
                SqlDatabaseKind::Sqlite => sqlx::query_scalar::<_, String>(
                    "UPDATE sessions SET revoked = revoked WHERE id = $1 AND realm_id = $2 AND user_id = $3 AND revoked = 0 RETURNING id",
                )
                .bind(session_id)
                .bind(&stored.realm_id)
                .bind(&stored.user_id)
                .fetch_optional(&mut *transaction)
                .await,
            }
            .map_err(storage_to_qid_error)?;
            if session.is_none() {
                return Err(QidError::Conflict {
                    message: crate::domain::conflict::browser_session_not_active(),
                });
            }
        }
        self.insert_access_token(&mut *transaction, token).await?;
        let redemption = AuthorizationCodeRedemption::AccessToken {
            jti: token.jti.clone(),
        };
        sqlx::query("UPDATE authorization_codes SET redemption = $2 WHERE code_hash = $1")
            .bind(&code.code_hash)
            .bind(Self::encode_redemption(&Some(redemption))?)
            .execute(&mut *transaction)
            .await
            .map_err(storage_to_qid_error)?;
        transaction.commit().await.map_err(storage_to_qid_error)
    }

    async fn create_token_family(
        &self,
        family: &TokenFamily,
        initial: Option<&AccessToken>,
    ) -> QidResult<()> {
        crate::domain::validate_token_family(family)?;
        if let Some(token) = initial {
            crate::domain::validate_family_access(family, token)?;
        }
        let mut transaction = self.pool.begin().await.map_err(storage_to_qid_error)?;
        self.insert_token_family_in_transaction(&mut transaction, family, initial)
            .await?;
        transaction.commit().await.map_err(storage_to_qid_error)
    }

    async fn get_token_family(&self, id: &str) -> QidResult<Option<TokenFamily>> {
        let row: Option<TokenFamilyRow> =
            sqlx::query_as("SELECT * FROM token_families WHERE id = $1")
                .bind(id)
                .fetch_optional(&self.pool)
                .await
                .map_err(storage_to_qid_error)?;
        row.map(TryInto::try_into).transpose()
    }

    async fn rotate_refresh_token(
        &self,
        token: &AccessToken,
        expected_refresh_hash: &str,
        refresh_hash: &str,
    ) -> QidResult<()> {
        let id = crate::domain::access_family_id(token)?;
        let mut tx = self.begin_write().await?;
        // Match client deletion's lock order. The fenced insert below still
        // checks the registration, after family ownership and reuse checks.
        if self.database_kind == SqlDatabaseKind::Postgres {
            sqlx::query("SELECT id FROM clients WHERE id = $1 FOR KEY SHARE")
                .bind(&token.client_registration_id)
                .execute(&mut *tx)
                .await
                .map_err(storage_to_qid_error)?;
        }
        let row: Option<TokenFamilyRow> = sqlx::query_as(match self.database_kind {
            SqlDatabaseKind::Postgres => "SELECT * FROM token_families WHERE id = $1 FOR UPDATE",
            SqlDatabaseKind::Sqlite => "SELECT * FROM token_families WHERE id = $1",
        })
        .bind(id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(storage_to_qid_error)?;
        let mut family = row.map(TryInto::try_into).transpose()?;
        validate_token_family_rotation(
            family.as_mut(),
            token,
            expected_refresh_hash,
            refresh_hash,
        )?;
        self.insert_access_token(&mut *tx, token).await?;
        sqlx::query("UPDATE token_families SET current_refresh_hash = $1 WHERE id = $2")
            .bind(refresh_hash)
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(storage_to_qid_error)?;
        tx.commit().await.map_err(storage_to_qid_error)
    }

    async fn revoke_token_family(&self, id: &str, realm_id: &str) -> QidResult<()> {
        let mut tx = self.pool.begin().await.map_err(storage_to_qid_error)?;
        let revoked = match self.database_kind {
            SqlDatabaseKind::Postgres => {
                sqlx::query_scalar::<_, String>(
                    "UPDATE token_families SET revoked = 1, userinfo_verified_claims = NULL
                 WHERE id = $1 AND realm_id = $2 RETURNING id",
                )
                .bind(id)
                .bind(realm_id)
                .fetch_optional(&mut *tx)
                .await
            }
            SqlDatabaseKind::Sqlite => {
                sqlx::query_scalar::<_, String>(
                    "UPDATE token_families SET revoked = 1, userinfo_verified_claims = NULL
                 WHERE id = $1 AND realm_id = $2 RETURNING id",
                )
                .bind(id)
                .bind(realm_id)
                .fetch_optional(&mut *tx)
                .await
            }
        }
        .map_err(storage_to_qid_error)?
        .is_some();
        if revoked {
            sqlx::query(
                "UPDATE access_tokens SET revoked = 1 WHERE family_id = $1 AND realm_id = $2",
            )
            .bind(id)
            .bind(realm_id)
            .execute(&mut *tx)
            .await
            .map_err(storage_to_qid_error)?;
        }
        tx.commit().await.map_err(storage_to_qid_error)
    }

    async fn list_token_families(
        &self,
        realm_id: &str,
        user_id: Option<&str>,
        client_id: Option<&str>,
    ) -> QidResult<Vec<TokenFamily>> {
        let (statement, filters) = match (user_id, client_id) {
            (Some(uid), Some(cid)) => (
                "SELECT * FROM token_families WHERE realm_id = $1 AND user_id = $2 AND client_id = $3 ORDER BY issued_at DESC",
                [Some(uid), Some(cid)],
            ),
            (Some(uid), None) => (
                "SELECT * FROM token_families WHERE realm_id = $1 AND user_id = $2 ORDER BY issued_at DESC",
                [Some(uid), None],
            ),
            (None, Some(cid)) => (
                "SELECT * FROM token_families WHERE realm_id = $1 AND client_id = $2 ORDER BY issued_at DESC",
                [Some(cid), None],
            ),
            (None, None) => (
                "SELECT * FROM token_families WHERE realm_id = $1 ORDER BY issued_at DESC",
                [None, None],
            ),
        };
        let mut query = sqlx::query_as(statement).bind(realm_id);
        for filter in filters.into_iter().flatten() {
            query = query.bind(filter);
        }
        let rows: Vec<TokenFamilyRow> = query
            .fetch_all(&self.pool)
            .await
            .map_err(storage_to_qid_error)?;
        rows.into_iter().map(TryInto::try_into).collect()
    }

    async fn list_token_families_for_session(
        &self,
        realm_id: &str,
        session_id: &str,
    ) -> QidResult<Vec<TokenFamily>> {
        let rows: Vec<TokenFamilyRow> = sqlx::query_as(
            "SELECT * FROM token_families WHERE realm_id = $1 AND session_id = $2 ORDER BY issued_at DESC",
        )
        .bind(realm_id)
        .bind(session_id)
        .fetch_all(&self.pool)
        .await
        .map_err(storage_to_qid_error)?;
        rows.into_iter().map(TryInto::try_into).collect()
    }

    async fn create_access_token(&self, token: &AccessToken) -> QidResult<()> {
        crate::domain::validate_access_token_times(token)?;
        let Some(family_id) = token.family_id.as_deref() else {
            return self.insert_access_token(&self.pool, token).await;
        };
        let mut tx = self.pool.begin().await.map_err(storage_to_qid_error)?;
        let family = match self.database_kind {
            SqlDatabaseKind::Postgres => {
                sqlx::query_as::<_, (String, i64)>(
                    "SELECT realm_id, revoked FROM token_families WHERE id = $1 FOR UPDATE",
                )
                .bind(family_id)
                .fetch_optional(&mut *tx)
                .await
            }
            SqlDatabaseKind::Sqlite => {
                sqlx::query_as::<_, (String, i64)>(
                    "UPDATE token_families SET revoked = revoked WHERE id = $1
                 RETURNING realm_id, revoked",
                )
                .bind(family_id)
                .fetch_optional(&mut *tx)
                .await
            }
        }
        .map_err(storage_to_qid_error)?;
        let Some((family_realm, revoked)) = family else {
            tx.rollback().await.map_err(storage_to_qid_error)?;
            return Err(QidError::Storage {
                message: "access token family not found".into(),
            });
        };
        if family_realm != token.realm_id || revoked != 0 {
            tx.rollback().await.map_err(storage_to_qid_error)?;
            return Err(QidError::Conflict {
                message: "access token family is not active".into(),
            });
        }
        self.insert_access_token(&mut *tx, token).await?;
        tx.commit().await.map_err(storage_to_qid_error)
    }

    async fn get_access_token(&self, jti: &str) -> QidResult<Option<AccessToken>> {
        let row: Option<AccessTokenRow> =
            sqlx::query_as("SELECT * FROM access_tokens WHERE jti = $1")
                .bind(jti)
                .fetch_optional(&self.pool)
                .await
                .map_err(storage_to_qid_error)?;
        row.map(TryInto::try_into).transpose()
    }

    async fn cleanup_expired_access_tokens(&self, now: u64, limit: u32) -> QidResult<u64> {
        self.cleanup_expired_rows(now, limit, "DELETE FROM access_tokens WHERE jti IN (SELECT jti FROM access_tokens WHERE expires_at BETWEEN 0 AND $1 ORDER BY expires_at, jti LIMIT $2)").await
    }

    async fn revoke_access_token(&self, jti: &str, realm_id: &str) -> QidResult<()> {
        sqlx::query("UPDATE access_tokens SET revoked = 1 WHERE jti = $1 AND realm_id = $2")
            .bind(jti)
            .bind(realm_id)
            .execute(&self.pool)
            .await
            .map_err(storage_to_qid_error)?;
        Ok(())
    }

    async fn store_par_request(&self, req: &ParRequest) -> QidResult<()> {
        crate::domain::validate_par(req)?;
        let result = sqlx::query(
            fenced_insert!(self, "INSERT INTO par_requests (request_uri, client_id, client_registration_id, realm_id, params_json, expires_at, used, created_at) SELECT $1, $2, $3, $4, $5, $6, $7, $8", "$3", "$4", "$2", ") ON CONFLICT (request_uri) DO NOTHING"),
        )
        .bind(&req.request_uri)
        .bind(&req.client_id)
        .bind(&req.client_registration_id)
        .bind(&req.realm_id)
        .bind(req.params_json.to_string())
        .bind(req.expires_at as i64)
        .bind(req.used as i64)
        .bind(req.created_at as i64)
        .execute(&self.pool)
        .await
        .map_err(storage_to_qid_error)?;
        if result.rows_affected() == 0
            && !self
                .client_registration_live(
                    req.client_registration_id.as_deref(),
                    &req.realm_id,
                    &req.client_id,
                )
                .await?
        {
            return Err(crate::ownership::client_registration_conflict(
                req.client_registration_id.as_deref(),
                &req.client_id,
                &req.realm_id,
            ));
        }
        crate::ownership::ensure_upsert_applied(result.rows_affected(), || {
            format!("PAR request record ID {} already exists", req.request_uri)
        })
    }

    async fn get_par_request(&self, request_uri: &str) -> QidResult<Option<ParRequest>> {
        let row: Option<ParRequestRow> =
            sqlx::query_as("SELECT * FROM par_requests WHERE request_uri = $1")
                .bind(request_uri)
                .fetch_optional(&self.pool)
                .await
                .map_err(storage_to_qid_error)?;
        row.map(TryInto::try_into).transpose()
    }

    async fn mark_par_request_used(&self, request_uri: &str, now: u64) -> QidResult<()> {
        let mut tx = self.begin_write().await?;
        let select = match self.database_kind {
            SqlDatabaseKind::Sqlite => "SELECT * FROM par_requests WHERE request_uri = $1",
            SqlDatabaseKind::Postgres => {
                "SELECT * FROM par_requests WHERE request_uri = $1 FOR UPDATE"
            }
        };
        let row: Option<ParRequestRow> = sqlx::query_as(select)
            .bind(request_uri)
            .fetch_optional(&mut *tx)
            .await
            .map_err(storage_to_qid_error)?;
        let mut req = row.map(ParRequest::try_from).transpose()?;
        crate::domain::consume_par(req.as_mut(), request_uri, now)?;
        let result = sqlx::query("UPDATE par_requests SET used = 1 WHERE request_uri = $1")
            .bind(request_uri)
            .execute(&mut *tx)
            .await
            .map_err(storage_to_qid_error)?;
        if result.rows_affected() != 1 {
            return Err(QidError::Internal {
                message: "locked PAR request not updated".into(),
            });
        }
        tx.commit().await.map_err(storage_to_qid_error)
    }

    async fn cleanup_expired_par_requests(&self, now: u64, limit: u32) -> QidResult<u64> {
        self.cleanup_expired_rows(now,limit,"DELETE FROM par_requests WHERE request_uri IN (SELECT request_uri FROM par_requests WHERE expires_at >= 0 AND expires_at <= $1 ORDER BY expires_at, request_uri LIMIT $2)").await
    }

    async fn cleanup_expired_device_authorization_grants(
        &self,
        now: u64,
        limit: u32,
    ) -> QidResult<u64> {
        self.cleanup_expired_rows(now, limit, "DELETE FROM device_authorization_grants WHERE device_code_hash IN (SELECT device_code_hash FROM device_authorization_grants WHERE expires_at <= $1 ORDER BY expires_at, device_code_hash LIMIT $2)").await
    }

    async fn store_device_authorization_grant(
        &self,
        grant: &DeviceAuthorizationGrant,
    ) -> QidResult<()> {
        crate::domain::GrantState::from(grant).validate()?;
        let result = sqlx::query(
            fenced_insert!(self, "INSERT INTO device_authorization_grants (device_code_hash, user_code, client_id, client_registration_id, realm_id, scopes, user_id, expires_at, approved_at, denied_at, consumed, last_poll_at, poll_interval_seconds, created_at, resource, audience) SELECT $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16", "$4", "$5", "$3", ") ON CONFLICT DO NOTHING"),
        )
        .bind(&grant.device_code_hash)
        .bind(&grant.user_code)
        .bind(&grant.client_id)
        .bind(&grant.client_registration_id)
        .bind(&grant.realm_id)
        .bind(serde_json::to_string(&grant.scopes).unwrap_or_default())
        .bind(&grant.user_id)
        .bind(grant.expires_at as i64)
        .bind(grant.approved_at.map(|approved_at| approved_at as i64))
        .bind(grant.denied_at.map(|denied_at| denied_at as i64))
        .bind(grant.consumed as i64)
        .bind(grant.last_poll_at.map(|polled_at| polled_at as i64))
        .bind(grant.poll_interval_seconds as i64)
        .bind(grant.created_at as i64)
        .bind(serde_json::to_string(&grant.resource).unwrap_or_default())
        .bind(serde_json::to_string(&grant.audience).unwrap_or_default())
        .execute(&self.pool)
        .await
        .map_err(storage_to_qid_error)?;
        if result.rows_affected() == 0
            && !self
                .client_registration_live(
                    grant.client_registration_id.as_deref(),
                    &grant.realm_id,
                    &grant.client_id,
                )
                .await?
        {
            return Err(crate::ownership::client_registration_conflict(
                grant.client_registration_id.as_deref(),
                &grant.client_id,
                &grant.realm_id,
            ));
        }
        crate::ownership::ensure_upsert_applied(result.rows_affected(), || {
            "device authorization grant device code hash or user code already exists".to_string()
        })
    }

    async fn get_device_authorization_grant(
        &self,
        device_code_hash: &str,
    ) -> QidResult<Option<DeviceAuthorizationGrant>> {
        let row: Option<DeviceAuthorizationGrantRow> =
            sqlx::query_as("SELECT * FROM device_authorization_grants WHERE device_code_hash = $1")
                .bind(device_code_hash)
                .fetch_optional(&self.pool)
                .await
                .map_err(storage_to_qid_error)?;
        row.map(TryInto::try_into).transpose()
    }

    async fn get_device_authorization_grant_by_user_code(
        &self,
        user_code: &str,
    ) -> QidResult<Option<DeviceAuthorizationGrant>> {
        let row: Option<DeviceAuthorizationGrantRow> =
            sqlx::query_as("SELECT * FROM device_authorization_grants WHERE user_code = $1")
                .bind(user_code)
                .fetch_optional(&self.pool)
                .await
                .map_err(storage_to_qid_error)?;
        row.map(TryInto::try_into).transpose()
    }

    async fn decide_device_authorization_grant(
        &self,
        hash: &str,
        user_code: &str,
        user_id: &str,
        decided_at: u64,
        approved: bool,
    ) -> QidResult<()> {
        let mut tx = self.begin_write().await?;
        let current = self.lock_device(&mut tx, hash).await?;
        let grant = crate::domain::pending_device(current.as_ref(), user_code, decided_at)?;
        // The decision precedes the signed-storage expiry.
        let result=sqlx::query(
            "UPDATE device_authorization_grants SET user_id=$1, approved_at=$2, denied_at=$3
             WHERE device_code_hash=$4 AND EXISTS (SELECT 1 FROM clients WHERE id <> ''
             AND id=device_authorization_grants.client_registration_id
             AND realm_id=device_authorization_grants.realm_id AND client_id=device_authorization_grants.client_id)",
        )
        .bind(user_id)
        .bind(approved.then_some(decided_at as i64))
        .bind((!approved).then_some(decided_at as i64))
        .bind(hash).execute(&mut *tx).await.map_err(storage_to_qid_error)?;
        if result.rows_affected() != 1 {
            return Err(crate::ownership::client_registration_conflict(
                grant.client_registration_id.as_deref(),
                &grant.client_id,
                &grant.realm_id,
            ));
        }
        tx.commit().await.map_err(storage_to_qid_error)
    }

    async fn record_pending_poll(
        &self,
        target: crate::GrantKey,
        now: u64,
    ) -> QidResult<crate::PollOutcome> {
        let (table, key, hash, pending_user) = match target {
            crate::GrantKey::Device(hash) => (
                "device_authorization_grants",
                "device_code_hash",
                hash,
                " AND user_id IS NULL",
            ),
            crate::GrantKey::Backchannel(hash) => (
                "backchannel_authentication_grants",
                "auth_req_id_hash",
                hash,
                "",
            ),
        };
        let lock = match self.database_kind {
            SqlDatabaseKind::Postgres => " FOR UPDATE",
            SqlDatabaseKind::Sqlite => "",
        };
        let mut tx = self.begin_write().await?;
        let query = AssertSqlSafe(format!(
            "SELECT last_poll_at, poll_interval_seconds FROM {table} WHERE {key} = $1 AND consumed = 0 AND approved_at IS NULL AND denied_at IS NULL AND created_at <= $2 AND expires_at > $2{pending_user}{lock}"
        ));
        let row: Option<(Option<i64>, i64)> = sqlx::query_as(query)
            .bind(&hash)
            .bind(i64::try_from(now).map_err(|_| QidError::Internal {
                message: "invalid poll time".into(),
            })?)
            .fetch_optional(&mut *tx)
            .await
            .map_err(storage_to_qid_error)?;
        let Some((last, interval)) = row else {
            return Ok(crate::PollOutcome::Pending);
        };
        let (at, interval, outcome) = crate::domain::next_poll(
            last.map(row::stored_time).transpose()?,
            row::stored_time(interval)?,
            now,
        )?;
        sqlx::query(AssertSqlSafe(format!(
            "UPDATE {table} SET last_poll_at = $1, poll_interval_seconds = $2 WHERE {key} = $3"
        )))
        .bind(at as i64)
        .bind(interval as i64)
        .bind(hash)
        .execute(&mut *tx)
        .await
        .map_err(storage_to_qid_error)?;
        tx.commit().await.map_err(storage_to_qid_error)?;
        Ok(outcome)
    }

    async fn consume_approved_grant(
        &self,
        target: crate::GrantKey,
        user: &str,
        now: u64,
    ) -> QidResult<()> {
        let mut tx = self.begin_write().await?;
        let (query, hash) = match &target {
            crate::GrantKey::Device(hash) => {
                let grant = self.lock_device(&mut tx, hash).await?;
                target.check_redemption(grant.as_ref().map(Into::into), user, now)?;
                (
                    "UPDATE device_authorization_grants SET consumed = 1 WHERE device_code_hash = $1",
                    hash,
                )
            }
            crate::GrantKey::Backchannel(hash) => {
                let grant = self.lock_backchannel(&mut tx, hash).await?;
                target.check_redemption(grant.as_ref().map(Into::into), user, now)?;
                (
                    "UPDATE backchannel_authentication_grants SET consumed = 1, client_notification_token = NULL WHERE auth_req_id_hash = $1",
                    hash,
                )
            }
        };
        let result = sqlx::query(query)
            .bind(hash)
            .execute(&mut *tx)
            .await
            .map_err(storage_to_qid_error)?;
        if result.rows_affected() != 1 {
            return Err(QidError::Internal {
                message: "locked grant not consumed".into(),
            });
        }
        tx.commit().await.map_err(storage_to_qid_error)
    }

    async fn store_backchannel_authentication_grant(
        &self,
        grant: &BackchannelAuthenticationGrant,
    ) -> QidResult<()> {
        crate::domain::GrantState::from(grant).validate()?;
        let result = sqlx::query(
            fenced_insert!(self, "INSERT INTO backchannel_authentication_grants (auth_req_id_hash, client_id, client_registration_id, realm_id, login_hint, binding_message, scopes, user_id, expires_at, approved_at, denied_at, consumed, last_poll_at, poll_interval_seconds, created_at, resource, audience, client_notification_token) SELECT $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18", "$3", "$4", "$2", ") ON CONFLICT (auth_req_id_hash) DO NOTHING"),
        )
        .bind(&grant.auth_req_id_hash)
        .bind(&grant.client_id)
        .bind(&grant.client_registration_id)
        .bind(&grant.realm_id)
        .bind(&grant.login_hint)
        .bind(&grant.binding_message)
        .bind(serde_json::to_string(&grant.scopes).unwrap_or_default())
        .bind(&grant.user_id)
        .bind(grant.expires_at as i64)
        .bind(grant.approved_at.map(|approved_at| approved_at as i64))
        .bind(grant.denied_at.map(|denied_at| denied_at as i64))
        .bind(grant.consumed as i64)
        .bind(grant.last_poll_at.map(|polled_at| polled_at as i64))
        .bind(grant.poll_interval_seconds as i64)
        .bind(grant.created_at as i64)
        .bind(serde_json::to_string(&grant.resource).unwrap_or_default())
        .bind(serde_json::to_string(&grant.audience).unwrap_or_default())
        .bind(grant.client_notification_token.as_ref().map(ClientNotificationToken::as_str))
        .execute(&self.pool)
        .await
        .map_err(storage_to_qid_error)?;
        if result.rows_affected() == 0
            && !self
                .client_registration_live(
                    grant.client_registration_id.as_deref(),
                    &grant.realm_id,
                    &grant.client_id,
                )
                .await?
        {
            return Err(crate::ownership::client_registration_conflict(
                grant.client_registration_id.as_deref(),
                &grant.client_id,
                &grant.realm_id,
            ));
        }
        crate::ownership::ensure_upsert_applied(result.rows_affected(), || {
            format!(
                "backchannel authentication grant record ID {} already exists",
                grant.auth_req_id_hash
            )
        })
    }

    async fn get_backchannel_authentication_grant(
        &self,
        auth_req_id_hash: &str,
    ) -> QidResult<Option<BackchannelAuthenticationGrant>> {
        let row: Option<BackchannelAuthenticationGrantRow> = sqlx::query_as(
            "SELECT * FROM backchannel_authentication_grants WHERE auth_req_id_hash = $1",
        )
        .bind(auth_req_id_hash)
        .fetch_optional(&self.pool)
        .await
        .map_err(storage_to_qid_error)?;
        row.map(TryInto::try_into).transpose()
    }

    async fn decide_backchannel_authentication_grant(
        &self,
        auth_req_id_hash: &str,
        user_id: &str,
        decided_at: u64,
        approved: bool,
    ) -> QidResult<Option<ClientNotificationToken>> {
        let mut tx = self.begin_write().await?;
        let mut grant = self.lock_backchannel(&mut tx, auth_req_id_hash).await?;
        let token =
            crate::domain::decide_backchannel(grant.as_mut(), user_id, decided_at, approved)?;
        // The decision time precedes the decoded, signed-storage expiry.
        let result = sqlx::query(
            "UPDATE backchannel_authentication_grants SET approved_at=$1, denied_at=$2,
             client_notification_token=NULL WHERE auth_req_id_hash=$3",
        )
        .bind(grant.as_ref().and_then(|g| g.approved_at).map(|v| v as i64))
        .bind(grant.as_ref().and_then(|g| g.denied_at).map(|v| v as i64))
        .bind(auth_req_id_hash)
        .execute(&mut *tx)
        .await
        .map_err(storage_to_qid_error)?;
        if result.rows_affected() != 1 {
            return Err(QidError::Internal {
                message: "locked CIBA grant not updated".into(),
            });
        }
        tx.commit().await.map_err(storage_to_qid_error)?;
        Ok(token)
    }

    async fn cleanup_expired_backchannel_authentication_grants(
        &self,
        now: u64,
        limit: u32,
    ) -> QidResult<u64> {
        self.cleanup_expired_rows(now, limit, "DELETE FROM backchannel_authentication_grants WHERE auth_req_id_hash IN (SELECT auth_req_id_hash FROM backchannel_authentication_grants WHERE expires_at <= $1 ORDER BY expires_at, auth_req_id_hash LIMIT $2)").await
    }
}
