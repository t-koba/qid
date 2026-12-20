use async_trait::async_trait;
use qid_core::{
    aauth::{
        AgentEnrollment, PersonTokenConsentDecision, PersonTokenConsentDecisionOutcome,
        PersonTokenConsentGrant, PersonTokenInteraction, PersonTokenInteractionStatus,
        consent_grant_expiry,
    },
    identity_assurance::Attestation,
};

use super::*;

#[async_trait]
impl CiamRepository for SqlRepository {
    async fn store_ciam_consent_grant(&self, grant: &CiamConsentGrant) -> QidResult<()> {
        grant.validate()?;
        crate::domain::validate_ciam_consent_grant_state(grant)?;
        // The insert and the registration check form one statement, so a
        // grant bound to a deleted registration cannot be created under a
        // recycled public client id.
        let result = sqlx::query(
            fenced_insert!(self, "INSERT INTO ciam_consent_grants (id, realm_id, user_id, client_id, client_registration_id, granted_claims_json, terms_version, granted_at_epoch_seconds, revoked) SELECT $1, $2, $3, $4, $5, $6, $7, $8, $9", "$5", "$2", "$4", ") \
             ON CONFLICT(id) DO UPDATE SET client_registration_id = excluded.client_registration_id, granted_claims_json = excluded.granted_claims_json, terms_version = excluded.terms_version, granted_at_epoch_seconds = excluded.granted_at_epoch_seconds, revoked = excluded.revoked \
             WHERE ciam_consent_grants.realm_id = excluded.realm_id AND ciam_consent_grants.user_id = excluded.user_id AND ciam_consent_grants.client_id = excluded.client_id"),
        )
        .bind(&grant.id)
        .bind(&grant.realm_id)
        .bind(&grant.user_id)
        .bind(&grant.client_id)
        .bind(&grant.client_registration_id)
        .bind(serde_json::to_string(&grant.granted_claims).unwrap_or_default())
        .bind(&grant.terms_version)
        .bind(grant.granted_at_epoch_seconds as i64)
        .bind(grant.revoked as i64)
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
            format!("CIAM consent grant {} belongs to another owner", grant.id)
        })
    }

    async fn list_ciam_consent_grants(
        &self,
        realm_id: &RealmId,
        user_id: &str,
        client_id: Option<&str>,
    ) -> QidResult<Vec<CiamConsentGrant>> {
        let rows: Vec<CiamConsentGrantRow> = if let Some(client_id) = client_id {
            sqlx::query_as(
                "SELECT * FROM ciam_consent_grants WHERE realm_id = $1 AND user_id = $2 AND client_id = $3 ORDER BY granted_at_epoch_seconds DESC, id ASC",
            )
            .bind(realm_id.as_str())
            .bind(user_id)
            .bind(client_id)
            .fetch_all(&self.pool)
            .await
            .map_err(storage_to_qid_error)?
        } else {
            sqlx::query_as(
                "SELECT * FROM ciam_consent_grants WHERE realm_id = $1 AND user_id = $2 ORDER BY granted_at_epoch_seconds DESC, id ASC",
            )
            .bind(realm_id.as_str())
            .bind(user_id)
            .fetch_all(&self.pool)
            .await
            .map_err(storage_to_qid_error)?
        };
        Ok(rows.into_iter().map(Into::into).collect())
    }

    async fn revoke_ciam_consent_grant(&self, id: &str, _revoked_at: u64) -> QidResult<()> {
        sqlx::query("UPDATE ciam_consent_grants SET revoked = 1 WHERE id = $1")
            .bind(id)
            .execute(&self.pool)
            .await
            .map_err(storage_to_qid_error)?;
        Ok(())
    }

    async fn store_ciam_verification_challenge(
        &self,
        challenge: &CiamVerificationChallengeRecord,
    ) -> QidResult<()> {
        challenge.validate()?;
        let result = sqlx::query(
            "INSERT INTO ciam_verification_challenges (id, realm_id, user_id, channel, address, purpose, code_hash, attempt_count, expires_at_epoch_seconds, consumed_at_epoch_seconds, created_at_epoch_seconds) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) ON CONFLICT(id) DO NOTHING",
        )
        .bind(&challenge.id)
        .bind(&challenge.realm_id)
        .bind(&challenge.user_id)
        .bind(&challenge.channel)
        .bind(&challenge.address)
        .bind(&challenge.purpose)
        .bind(&challenge.code_hash)
        .bind(challenge.attempt_count as i64)
        .bind(challenge.expires_at_epoch_seconds as i64)
        .bind(challenge.consumed_at_epoch_seconds.map(|value| value as i64))
        .bind(challenge.created_at_epoch_seconds as i64)
        .execute(&self.pool)
        .await
        .map_err(storage_to_qid_error)?;
        crate::ownership::ensure_upsert_applied(result.rows_affected(), || {
            format!(
                "CIAM verification challenge ID {} already exists",
                challenge.id
            )
        })
    }

    async fn get_ciam_verification_challenge(
        &self,
        realm_id: &RealmId,
        id: &str,
    ) -> QidResult<Option<CiamVerificationChallengeRecord>> {
        let row: Option<CiamVerificationChallengeRow> = sqlx::query_as(
            "SELECT * FROM ciam_verification_challenges WHERE realm_id = $1 AND id = $2",
        )
        .bind(realm_id.as_str())
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(storage_to_qid_error)?;
        Ok(row.map(Into::into))
    }

    async fn attempt_ciam_verification_challenge(
        &self,
        realm_id: &RealmId,
        id: &str,
        expected_code_hash: &str,
        verified: bool,
        attempted_at: u64,
        max_attempts: u32,
    ) -> QidResult<()> {
        let result = sqlx::query(
            "UPDATE ciam_verification_challenges SET attempt_count = attempt_count + 1, consumed_at_epoch_seconds = CASE WHEN $1 != 0 THEN $2 ELSE consumed_at_epoch_seconds END WHERE realm_id = $3 AND id = $4 AND code_hash = $5 AND consumed_at_epoch_seconds IS NULL AND expires_at_epoch_seconds >= $6 AND attempt_count < $7",
        )
        .bind(verified as i64)
        .bind(attempted_at as i64)
        .bind(realm_id.as_str())
        .bind(id)
        .bind(expected_code_hash)
        .bind(attempted_at as i64)
        .bind(max_attempts as i64)
        .execute(&self.pool)
        .await
        .map_err(storage_to_qid_error)?;
        if result.rows_affected() == 0 {
            let owner: Option<String> = sqlx::query_scalar(
                "SELECT realm_id FROM ciam_verification_challenges WHERE id = $1",
            )
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(storage_to_qid_error)?;
            if owner.as_deref() != Some(realm_id.as_str()) {
                return Err(QidError::NotFound {
                    resource: format!("CIAM verification challenge {id}"),
                });
            }
            return Err(QidError::Conflict {
                message: "CIAM verification challenge unavailable".to_string(),
            });
        }
        Ok(())
    }

    async fn confirm_ciam_email_verification(
        &self,
        realm_id: &RealmId,
        id: &str,
        user_id: &str,
        candidate_hash: &str,
        attempted_at: u64,
        max_attempts: u32,
    ) -> QidResult<bool> {
        let Ok(attempted_at_i64) = i64::try_from(attempted_at) else {
            return Ok(false);
        };
        let mut tx = self.pool.begin().await.map_err(storage_to_qid_error)?;
        // The first statement obtains the challenge write lock; no pre-read
        // authorization or optimistic consume can race a competing confirmation.
        let row: Option<CiamVerificationChallengeRow> = sqlx::query_as(
            "UPDATE ciam_verification_challenges SET attempt_count = attempt_count + 1 WHERE realm_id = $1 AND id = $2 AND user_id = $3 AND channel = 'email' AND purpose = 'email_verification' AND consumed_at_epoch_seconds IS NULL AND expires_at_epoch_seconds >= $4 AND attempt_count < $5 AND EXISTS (SELECT 1 FROM users WHERE users.id = ciam_verification_challenges.user_id AND users.realm_id = ciam_verification_challenges.realm_id AND users.email = ciam_verification_challenges.address) RETURNING *"
        ).bind(realm_id.as_str()).bind(id).bind(user_id).bind(attempted_at_i64).bind(i64::from(max_attempts))
            .fetch_optional(&mut *tx).await.map_err(storage_to_qid_error)?;
        let Some(row) = row else {
            return Ok(false);
        };
        let challenge: CiamVerificationChallengeRecord = row.into();
        let verified = qid_core::util::constant_time_eq(
            challenge.code_hash.as_bytes(),
            candidate_hash.as_bytes(),
        );
        if verified {
            // Conditional write locks the user too. If its contact changed since
            // the first statement, rollback the attempt as well as consumption.
            let result = sqlx::query(
                "UPDATE users SET email_verified = 1 WHERE id = $1 AND realm_id = $2 AND email = $3",
            )
            .bind(user_id)
            .bind(realm_id.as_str())
            .bind(&challenge.address)
            .execute(&mut *tx)
            .await
            .map_err(storage_to_qid_error)?;
            if result.rows_affected() != 1 {
                tx.rollback().await.map_err(storage_to_qid_error)?;
                return Ok(false);
            }
            sqlx::query("UPDATE ciam_verification_challenges SET consumed_at_epoch_seconds = $1 WHERE realm_id = $2 AND id = $3")
                .bind(attempted_at_i64).bind(realm_id.as_str()).bind(id)
                .execute(&mut *tx).await.map_err(storage_to_qid_error)?;
        }
        tx.commit().await.map_err(storage_to_qid_error)?;
        Ok(verified)
    }

    async fn try_issue_delivery_challenge(
        &self,
        challenge: &CiamVerificationChallengeRecord,
        max_issuances: u32,
        window_seconds: u64,
    ) -> QidResult<bool> {
        let start = crate::domain::delivery_challenge_window_start(
            challenge,
            max_issuances,
            window_seconds,
        )?;
        // Serialize admission before checking the budget, as for password resets.
        let mut tx = self.begin_write("BEGIN").await?;
        if self.database_kind == SqlDatabaseKind::Postgres {
            sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
                .bind(
                    serde_json::json!([challenge.realm_id, challenge.user_id, challenge.purpose])
                        .to_string(),
                )
                .execute(&mut *tx)
                .await
                .map_err(storage_to_qid_error)?;
        }
        let duplicate: Option<i64> =
            sqlx::query_scalar("SELECT 1 FROM ciam_verification_challenges WHERE id = $1")
                .bind(&challenge.id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(storage_to_qid_error)?;
        if duplicate.is_some() {
            tx.rollback().await.map_err(storage_to_qid_error)?;
            return Err(QidError::Conflict {
                message: "CIAM verification challenge ID already exists".into(),
            });
        }
        let current_owner: Option<String> = sqlx::query_scalar(match self.database_kind {
            SqlDatabaseKind::Sqlite => {
                "SELECT id FROM users WHERE id = $1 AND realm_id = $2 AND ($5 = 'sms_recovery' OR (email = $3 AND email_verified = $4))"
            }
            SqlDatabaseKind::Postgres => {
                "SELECT id FROM users WHERE id = $1 AND realm_id = $2 AND ($5 = 'sms_recovery' OR (email = $3 AND email_verified = $4)) FOR UPDATE"
            }
        })
        .bind(&challenge.user_id)
        .bind(&challenge.realm_id)
        .bind(&challenge.address)
        .bind(i64::from(challenge.purpose == "email_magic_link"))
        .bind(&challenge.purpose)
        .fetch_optional(&mut *tx)
        .await
        .map_err(storage_to_qid_error)?;
        if current_owner.is_none() {
            tx.rollback().await.map_err(storage_to_qid_error)?;
            return Ok(false);
        }
        // No upsert can overwrite identity or reset attempts/consumption.
        // All lifecycle states count, including consumed and expired records.
        let result = sqlx::query(
            "INSERT INTO ciam_verification_challenges (id, realm_id, user_id, channel, address, purpose, code_hash, attempt_count, expires_at_epoch_seconds, consumed_at_epoch_seconds, created_at_epoch_seconds) SELECT $1, $2, $3, $4, $5, $6, $7, 0, $8, NULL, $9 WHERE EXISTS (SELECT 1 FROM ciam_verification_challenges WHERE id = $1) OR (SELECT COUNT(*) FROM ciam_verification_challenges WHERE realm_id = $2 AND user_id = $3 AND purpose = $6 AND created_at_epoch_seconds >= $10) < $11"
        )
        .bind(&challenge.id).bind(&challenge.realm_id).bind(&challenge.user_id)
        .bind(&challenge.channel).bind(&challenge.address).bind(&challenge.purpose)
        .bind(&challenge.code_hash).bind(challenge.expires_at_epoch_seconds as i64)
        .bind(challenge.created_at_epoch_seconds as i64).bind(start as i64)
        .bind(i64::from(max_issuances))
        .execute(&mut *tx).await.map_err(|error| unique_violation_to_qid_error(error, || QidError::Conflict {
            message: "CIAM verification challenge ID already exists".into()
        }))?;
        if result.rows_affected() == 1 && challenge.purpose == "sms_recovery" {
            sqlx::query("DELETE FROM ciam_verification_challenges WHERE realm_id = $1 AND user_id = $2 AND purpose = 'sms_recovery' AND created_at_epoch_seconds < $3 AND expires_at_epoch_seconds < $4")
                .bind(&challenge.realm_id).bind(&challenge.user_id).bind(start as i64)
                .bind(challenge.created_at_epoch_seconds as i64)
                .execute(&mut *tx).await.map_err(storage_to_qid_error)?;
        }
        tx.commit().await.map_err(storage_to_qid_error)?;
        Ok(result.rows_affected() == 1)
    }

    async fn redeem_delivery_challenge(
        &self,
        realm_id: &RealmId,
        id: &str,
        candidate_hash: &str,
        attempted_at: u64,
        max_attempts: u32,
        purpose: &str,
    ) -> QidResult<Option<User>> {
        if !matches!(purpose, "email_magic_link" | "sms_recovery") {
            return Ok(None);
        }
        let Ok(attempted_at) = i64::try_from(attempted_at) else {
            return Ok(None);
        };
        let mut tx = self.pool.begin().await.map_err(storage_to_qid_error)?;
        // Write-lock without spending an attempt. Compare binding under this lock
        // before atomically counting a token failure or consuming a success.
        let row: Option<CiamVerificationChallengeRow> = sqlx::query_as(
            "UPDATE ciam_verification_challenges SET attempt_count = attempt_count WHERE realm_id = $1 AND id = $2 AND channel = $5 AND purpose = $6 AND ($6 <> 'sms_recovery' OR expires_at_epoch_seconds > $3) AND consumed_at_epoch_seconds IS NULL AND created_at_epoch_seconds <= $3 AND expires_at_epoch_seconds >= $3 AND attempt_count < $4 AND EXISTS (SELECT 1 FROM users WHERE users.id = ciam_verification_challenges.user_id AND users.realm_id = ciam_verification_challenges.realm_id AND ($6 = 'sms_recovery' OR (users.email = ciam_verification_challenges.address AND users.email_verified = 1))) RETURNING *"
        ).bind(realm_id.as_str()).bind(id).bind(attempted_at).bind(i64::from(max_attempts)).bind(if purpose == "sms_recovery" { "phone" } else { "email" }).bind(purpose)
            .fetch_optional(&mut *tx).await.map_err(storage_to_qid_error)?;
        let Some(row) = row else {
            return Ok(None);
        };
        let challenge: CiamVerificationChallengeRecord = row.into();
        // Lock the current owner through commit, not merely the snapshot in the
        // EXISTS above. SQLite's first write already locks competing writers.
        let user: Option<UserRow> = sqlx::query_as(match self.database_kind {
            SqlDatabaseKind::Sqlite => "SELECT * FROM users WHERE id = $1 AND realm_id = $2",
            SqlDatabaseKind::Postgres => {
                "SELECT * FROM users WHERE id = $1 AND realm_id = $2 FOR UPDATE"
            }
        })
        .bind(&challenge.user_id)
        .bind(realm_id.as_str())
        .fetch_optional(&mut *tx)
        .await
        .map_err(storage_to_qid_error)?;
        let user: Option<User> = user.map(Into::into);
        let Some(user) = user.filter(|u| {
            purpose == "sms_recovery"
                || u.email_verified && u.email.as_deref() == Some(challenge.address.as_str())
        }) else {
            tx.rollback().await.map_err(storage_to_qid_error)?;
            return Ok(None);
        };
        let Some(verified) =
            crate::domain::delivery_token_matches(&challenge.code_hash, candidate_hash, purpose)
        else {
            tx.rollback().await.map_err(storage_to_qid_error)?;
            return Ok(None);
        };
        sqlx::query("UPDATE ciam_verification_challenges SET attempt_count = attempt_count + 1 WHERE realm_id = $1 AND id = $2")
            .bind(realm_id.as_str()).bind(id)
            .execute(&mut *tx).await.map_err(storage_to_qid_error)?;
        if verified {
            let result = sqlx::query("UPDATE ciam_verification_challenges SET consumed_at_epoch_seconds = $1 WHERE realm_id = $2 AND id = $3 AND consumed_at_epoch_seconds IS NULL")
                .bind(attempted_at).bind(realm_id.as_str()).bind(id)
                .execute(&mut *tx).await.map_err(storage_to_qid_error)?;
            crate::ownership::ensure_upsert_applied(result.rows_affected(), || {
                "delivery challenge could not be consumed".into()
            })?;
        }
        tx.commit().await.map_err(storage_to_qid_error)?;
        Ok(verified.then_some(user))
    }

    async fn provision_federated_identity(
        &self,
        user: &User,
        link: &CiamIdentityLink,
        account_created_audit: &AuditEvent,
        link_stored_audit: &AuditEvent,
    ) -> QidResult<()> {
        crate::domain::validate_federated_provisioning(
            user,
            link,
            [account_created_audit, link_stored_audit],
        )?;
        let mut tx = self
            .begin_write("BEGIN ISOLATION LEVEL READ COMMITTED")
            .await?;
        Self::insert_user(&mut tx, user).await?;
        Self::append_audit_event_in(&mut tx, account_created_audit).await?;
        Self::upsert_ciam_identity_link(&mut tx, link).await?;
        Self::append_audit_event_in(&mut tx, link_stored_audit).await?;
        tx.commit().await.map_err(storage_to_qid_error)
    }

    async fn store_ciam_identity_link(&self, link: &CiamIdentityLink) -> QidResult<()> {
        let mut connection = self.pool.acquire().await.map_err(storage_to_qid_error)?;
        Self::upsert_ciam_identity_link(&mut connection, link).await
    }

    async fn list_ciam_identity_links(
        &self,
        realm_id: &RealmId,
        user_id: &str,
    ) -> QidResult<Vec<CiamIdentityLink>> {
        let rows: Vec<CiamIdentityLinkRow> = sqlx::query_as(
            "SELECT * FROM ciam_identity_links WHERE realm_id = $1 AND user_id = $2 ORDER BY linked_at_epoch_seconds DESC, id ASC",
        )
        .bind(realm_id.as_str())
        .bind(user_id)
        .fetch_all(&self.pool)
        .await
        .map_err(storage_to_qid_error)?;
        Ok(rows.into_iter().map(Into::into).collect())
    }

    async fn get_ciam_identity_link(
        &self,
        realm_id: &RealmId,
        id: &str,
    ) -> QidResult<Option<CiamIdentityLink>> {
        let row: Option<CiamIdentityLinkRow> =
            sqlx::query_as("SELECT * FROM ciam_identity_links WHERE realm_id = $1 AND id = $2")
                .bind(realm_id.as_str())
                .bind(id)
                .fetch_optional(&self.pool)
                .await
                .map_err(storage_to_qid_error)?;
        Ok(row.map(Into::into))
    }

    async fn get_ciam_identity_link_by_external_subject(
        &self,
        realm_id: &RealmId,
        provider: &str,
        external_subject: &str,
    ) -> QidResult<Option<CiamIdentityLink>> {
        let row: Option<CiamIdentityLinkRow> = sqlx::query_as(
            "SELECT * FROM ciam_identity_links WHERE realm_id = $1 AND provider = $2 AND external_subject = $3 AND verified = 1",
        )
        .bind(realm_id.as_str())
        .bind(provider)
        .bind(external_subject)
        .fetch_optional(&self.pool)
        .await
        .map_err(storage_to_qid_error)?;
        Ok(row.map(Into::into))
    }

    async fn delete_ciam_identity_link(&self, realm_id: &RealmId, id: &str) -> QidResult<()> {
        sqlx::query("DELETE FROM ciam_identity_links WHERE realm_id = $1 AND id = $2")
            .bind(realm_id.as_str())
            .bind(id)
            .execute(&self.pool)
            .await
            .map_err(storage_to_qid_error)?;
        Ok(())
    }

    async fn store_password_reset_token(&self, token: &PasswordResetToken) -> QidResult<()> {
        token.validate()?;
        let result = sqlx::query(
            "INSERT INTO password_reset_tokens (id, realm_id, user_id, token_hash, device_id, risk_json, expires_at_epoch_seconds, consumed_at_epoch_seconds, created_at_epoch_seconds) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) ON CONFLICT(id) DO NOTHING",
        )
        .bind(&token.id)
        .bind(&token.realm_id)
        .bind(&token.user_id)
        .bind(&token.token_hash)
        .bind(&token.device_id)
        .bind(token.risk_json.to_string())
        .bind(token.expires_at_epoch_seconds as i64)
        .bind(token.consumed_at_epoch_seconds.map(|value| value as i64))
        .bind(token.created_at_epoch_seconds as i64)
        .execute(&self.pool)
        .await
        .map_err(storage_to_qid_error)?;
        crate::ownership::ensure_upsert_applied(result.rows_affected(), || {
            format!("Password reset token ID {} already exists", token.id)
        })
    }

    async fn try_issue_password_reset_token(
        &self,
        token: &PasswordResetToken,
        max_issuances: u32,
        window_seconds: u64,
    ) -> QidResult<bool> {
        let start =
            crate::domain::password_reset_window_start(token, max_issuances, window_seconds)?;
        let mut tx = self.begin_write("BEGIN").await?;
        if self.database_kind == SqlDatabaseKind::Postgres {
            // Transaction-scoped per-account serialization across connections/processes.
            // Hash collisions only serialize unrelated accounts; they cannot bypass a budget.
            sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
                .bind(serde_json::json!([token.realm_id, token.user_id]).to_string())
                .execute(&mut *tx)
                .await
                .map_err(storage_to_qid_error)?;
        }
        // Shared validation above proves every u64 timestamp fits i64. Deliberately
        // attempt duplicate IDs even over budget, so collisions remain storage errors.
        let result = sqlx::query(
            "INSERT INTO password_reset_tokens (id, realm_id, user_id, token_hash, device_id, risk_json, expires_at_epoch_seconds, consumed_at_epoch_seconds, created_at_epoch_seconds) SELECT $1, $2, $3, $4, $5, $6, $7, $8, $9 WHERE EXISTS (SELECT 1 FROM password_reset_tokens WHERE id = $1) OR (SELECT COUNT(*) FROM password_reset_tokens WHERE realm_id = $2 AND user_id = $3 AND created_at_epoch_seconds >= $10) < $11",
        )
        .bind(&token.id)
        .bind(&token.realm_id)
        .bind(&token.user_id)
        .bind(&token.token_hash)
        .bind(&token.device_id)
        .bind(token.risk_json.to_string())
        .bind(token.expires_at_epoch_seconds as i64)
        .bind(token.consumed_at_epoch_seconds.map(|value| value as i64))
        .bind(token.created_at_epoch_seconds as i64)
        .bind(start as i64)
        .bind(i64::from(max_issuances))
        .execute(&mut *tx).await.map_err(storage_to_qid_error)?;
        tx.commit().await.map_err(storage_to_qid_error)?;
        Ok(result.rows_affected() == 1)
    }

    async fn get_password_reset_token(&self, id: &str) -> QidResult<Option<PasswordResetToken>> {
        let row: Option<PasswordResetTokenRow> =
            sqlx::query_as("SELECT * FROM password_reset_tokens WHERE id = $1")
                .bind(id)
                .fetch_optional(&self.pool)
                .await
                .map_err(storage_to_qid_error)?;
        Ok(row.map(Into::into))
    }

    async fn consume_password_reset_token(&self, id: &str, consumed_at: u64) -> QidResult<()> {
        let result = sqlx::query(
            "UPDATE password_reset_tokens SET consumed_at_epoch_seconds = $1 WHERE id = $2 AND consumed_at_epoch_seconds IS NULL",
        )
        .bind(consumed_at as i64)
        .bind(id)
        .execute(&self.pool)
        .await
        .map_err(storage_to_qid_error)?;
        if result.rows_affected() == 0 {
            let exists: Option<String> =
                sqlx::query_scalar("SELECT id FROM password_reset_tokens WHERE id = $1")
                    .bind(id)
                    .fetch_optional(&self.pool)
                    .await
                    .map_err(storage_to_qid_error)?;
            if exists.is_none() {
                return Err(QidError::NotFound {
                    resource: format!("password reset token {id}"),
                });
            }
            return Err(QidError::Conflict {
                message: "password reset token already consumed".to_string(),
            });
        }
        Ok(())
    }

    async fn replace_password_with_reset_token(
        &self,
        id: &str,
        realm_id: &RealmId,
        token_hash: &str,
        device_id: Option<&str>,
        credential: &PasswordCredential,
        consumed_at: u64,
    ) -> QidResult<()> {
        let mut tx = self.pool.begin().await.map_err(storage_to_qid_error)?;
        // Claim before reading: a conditional write serializes competing resets
        // without a SQLite read-to-write transaction upgrade race.
        let result = sqlx::query(
            "UPDATE password_reset_tokens SET consumed_at_epoch_seconds = $1 WHERE id = $2 AND realm_id = $3 AND user_id = $4 AND token_hash = $5 AND (device_id = $6 OR (device_id IS NULL AND $7 IS NULL)) AND expires_at_epoch_seconds >= $8 AND consumed_at_epoch_seconds IS NULL",
        )
        .bind(consumed_at as i64)
        .bind(id)
        .bind(realm_id.as_str())
        .bind(&credential.user_id)
        .bind(token_hash)
        .bind(device_id)
        .bind(device_id)
        .bind(consumed_at as i64)
        .execute(&mut *tx)
        .await
        .map_err(storage_to_qid_error)?;
        if result.rows_affected() == 0 {
            let row: Option<PasswordResetTokenRow> =
                sqlx::query_as("SELECT * FROM password_reset_tokens WHERE id = $1")
                    .bind(id)
                    .fetch_optional(&mut *tx)
                    .await
                    .map_err(storage_to_qid_error)?;
            let token = row
                .map(PasswordResetToken::from)
                .ok_or_else(|| QidError::NotFound {
                    resource: "password reset token".into(),
                })?;
            crate::domain::validate_password_reset(
                &token,
                realm_id,
                token_hash,
                device_id,
                credential,
                consumed_at,
            )?;
            return Err(QidError::Conflict {
                message: "password reset token already consumed".into(),
            });
        }
        sqlx::query(
            "INSERT INTO credentials_password (user_id, hash, algorithm) VALUES ($1, $2, $3) ON CONFLICT(user_id) DO UPDATE SET hash = excluded.hash, algorithm = excluded.algorithm",
        )
        .bind(&credential.user_id)
        .bind(&credential.hash)
        .bind(&credential.algorithm)
        .execute(&mut *tx)
        .await
        .map_err(storage_to_qid_error)?;
        tx.commit().await.map_err(storage_to_qid_error)
    }

    async fn get_ciam_progressive_profile(
        &self,
        realm_id: &RealmId,
        user_id: &str,
    ) -> QidResult<Option<CiamProgressiveProfile>> {
        let row: Option<CiamProgressiveProfileRow> =
            sqlx::query_as("SELECT * FROM ciam_profiles WHERE realm_id = $1 AND user_id = $2")
                .bind(realm_id.as_str())
                .bind(user_id)
                .fetch_optional(&self.pool)
                .await
                .map_err(storage_to_qid_error)?;
        Ok(row.map(Into::into))
    }

    async fn store_ciam_progressive_profile(
        &self,
        profile: &CiamProgressiveProfile,
    ) -> QidResult<()> {
        let result = sqlx::query(
            "INSERT INTO ciam_profiles (id, realm_id, user_id, profile_json, passwordless_migrated_at, created_at, updated_at) VALUES ($1, $2, $3, $4, $5, $6, $7) \
             ON CONFLICT(id) DO UPDATE SET profile_json = excluded.profile_json, passwordless_migrated_at = COALESCE(excluded.passwordless_migrated_at, ciam_profiles.passwordless_migrated_at), updated_at = excluded.updated_at \
             WHERE ciam_profiles.realm_id = excluded.realm_id AND ciam_profiles.user_id = excluded.user_id",
        )
        .bind(&profile.id)
        .bind(&profile.realm_id)
        .bind(&profile.user_id)
        .bind(serde_json::to_string(&profile.profile_json).unwrap_or_default())
        .bind(profile.passwordless_migrated_at.map(|v| v as i64))
        .bind(profile.created_at as i64)
        .bind(profile.updated_at as i64)
        .execute(&self.pool)
        .await
        .map_err(|error| {
            unique_violation_to_qid_error(error, || QidError::Conflict {
                message: "CIAM progressive profile identity cannot change".to_string(),
            })
        })?;
        crate::ownership::ensure_upsert_applied(result.rows_affected(), || {
            format!(
                "CIAM progressive profile {} belongs to another owner",
                profile.id
            )
        })
    }

    async fn delete_ciam_progressive_profile(
        &self,
        realm_id: &RealmId,
        user_id: &str,
    ) -> QidResult<()> {
        sqlx::query("DELETE FROM ciam_profiles WHERE realm_id = $1 AND user_id = $2")
            .bind(realm_id.as_str())
            .bind(user_id)
            .execute(&self.pool)
            .await
            .map_err(storage_to_qid_error)?;
        Ok(())
    }

    async fn list_ciam_passwordless_migrations(
        &self,
        realm_id: &RealmId,
    ) -> QidResult<Vec<CiamProgressiveProfile>> {
        let rows: Vec<CiamProgressiveProfileRow> = sqlx::query_as(
            "SELECT * FROM ciam_profiles WHERE realm_id = $1 AND passwordless_migrated_at IS NOT NULL ORDER BY updated_at DESC, id ASC",
        )
        .bind(realm_id.as_str())
        .fetch_all(&self.pool)
        .await
        .map_err(storage_to_qid_error)?;
        Ok(rows.into_iter().map(Into::into).collect())
    }

    async fn put_ciam_attestation(
        &self,
        snapshot: &Attestation,
        now: u64,
        audit: &AuditEvent,
    ) -> QidResult<()> {
        crate::domain::validate_attestation_audit(
            audit,
            &snapshot.realm_id,
            &snapshot.user_id,
            "ciam.attestation.put",
        )?;
        snapshot.validate_current(now)?;
        let claims = serde_json::to_string(&snapshot.claims).map_err(|_| QidError::Internal {
            message: "attestation serialization failed".into(),
        })?;
        // Prevent deletion and ID reuse between checking ownership and replacement.
        let mut tx = self
            .begin_write("BEGIN ISOLATION LEVEL READ COMMITTED")
            .await?;
        let owner: Option<(String,)> = sqlx::query_as(match self.database_kind {
            SqlDatabaseKind::Sqlite => "SELECT id FROM users WHERE id = $1 AND realm_id = $2",
            SqlDatabaseKind::Postgres => {
                "SELECT id FROM users WHERE id = $1 AND realm_id = $2 FOR KEY SHARE"
            }
        })
        .bind(&snapshot.user_id)
        .bind(&snapshot.realm_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(storage_to_qid_error)?;
        if owner.is_none() {
            return Err(QidError::NotFound {
                resource: "attestation owner".into(),
            });
        }
        sqlx::query("INSERT INTO ciam_attestations (user_id, realm_id, trust_framework, verified_at, expires_at, claims_json) VALUES ($1,$2,$3,$4,$5,$6) \
            ON CONFLICT(user_id) DO UPDATE SET realm_id = excluded.realm_id, trust_framework = excluded.trust_framework, verified_at = excluded.verified_at, expires_at = excluded.expires_at, claims_json = excluded.claims_json")
            .bind(&snapshot.user_id).bind(&snapshot.realm_id).bind(&snapshot.trust_framework)
            .bind(snapshot.verified_at_epoch_seconds as i64).bind(snapshot.expires_at_epoch_seconds as i64).bind(claims)
            .execute(&mut *tx).await.map_err(storage_to_qid_error)?;
        Self::append_audit_event_in(&mut tx, audit).await?;
        tx.commit().await.map_err(storage_to_qid_error)
    }

    async fn current_ciam_attestation(
        &self,
        realm: &RealmId,
        user: &str,
        now: u64,
    ) -> QidResult<Option<Attestation>> {
        let row: Option<(String,i64,i64,String)> = sqlx::query_as(
            "SELECT a.trust_framework, a.verified_at, a.expires_at, a.claims_json FROM ciam_attestations a \
             JOIN users u ON u.id = a.user_id AND u.realm_id = a.realm_id WHERE a.user_id = $1 AND a.realm_id = $2")
            .bind(user).bind(realm.as_str()).fetch_optional(&self.pool).await.map_err(storage_to_qid_error)?;
        let Some((trust_framework, verified, expires, claims)) = row else {
            return Ok(None);
        };
        let snapshot = Attestation {
            realm_id: realm.0.clone(),
            user_id: user.into(),
            trust_framework,
            verified_at_epoch_seconds: verified.try_into().unwrap_or_default(),
            expires_at_epoch_seconds: expires.try_into().unwrap_or_default(),
            claims: serde_json::from_str(&claims).map_err(|_| QidError::Internal {
                message: "invalid stored attestation claims".into(),
            })?,
        };
        Ok(snapshot.validate_current(now).is_ok().then_some(snapshot))
    }

    async fn revoke_ciam_attestation(
        &self,
        realm: &RealmId,
        user: &str,
        audit: &AuditEvent,
    ) -> QidResult<()> {
        crate::domain::validate_attestation_audit(
            audit,
            realm.as_str(),
            user,
            "ciam.attestation.revoke",
        )?;
        let mut tx = self
            .begin_write("BEGIN ISOLATION LEVEL READ COMMITTED")
            .await?;
        sqlx::query("DELETE FROM ciam_attestations WHERE user_id = $1 AND realm_id = $2")
            .bind(user)
            .bind(realm.as_str())
            .execute(&mut *tx)
            .await
            .map_err(storage_to_qid_error)?;
        Self::append_audit_event_in(&mut tx, audit).await?;
        tx.commit().await.map_err(storage_to_qid_error)
    }

    async fn cleanup_expired_ciam_attestations(&self, now: u64, limit: u32) -> QidResult<u64> {
        crate::oidc_continuation::validate_cleanup(now, limit)?;
        // Recheck expiry after any concurrent replacement in PostgreSQL.
        sqlx::query("DELETE FROM ciam_attestations WHERE expires_at <= $1 AND user_id IN (SELECT user_id FROM ciam_attestations WHERE expires_at <= $1 ORDER BY expires_at, user_id LIMIT $2)")
            .bind(now as i64).bind(i64::from(limit)).execute(&self.pool).await.map(|r|r.rows_affected()).map_err(storage_to_qid_error)
    }

    async fn put_aauth_agent_enrollment(
        &self,
        enrollment: &AgentEnrollment,
        audit: &AuditEvent,
    ) -> QidResult<()> {
        crate::domain::validate_aauth_enrollment_audit(
            audit,
            &enrollment.realm_id,
            &enrollment.user_id,
            "aauth.agent_enrollment.put",
        )?;
        enrollment.validate()?;
        let public_key =
            serde_json::to_string(&enrollment.public_key_jwk).map_err(|_| QidError::Internal {
                message: "aauth enrollment serialization failed".into(),
            })?;
        // Rows written before the thumbprint column existed carry NULL and
        // stay invisible to thumbprint lookup until repair or a re-put
        // refreshes them. Fresh puts are recorded as checked.
        let thumbprint = qid_core::aauth::jwk_thumbprint(&enrollment.public_key_jwk);
        // Prevent deletion and ID reuse between checking ownership and replacement.
        let mut tx = self
            .begin_write("BEGIN ISOLATION LEVEL READ COMMITTED")
            .await?;
        let owner: Option<(String,)> = sqlx::query_as(match self.database_kind {
            SqlDatabaseKind::Sqlite => "SELECT id FROM users WHERE id = $1 AND realm_id = $2",
            SqlDatabaseKind::Postgres => {
                "SELECT id FROM users WHERE id = $1 AND realm_id = $2 FOR KEY SHARE"
            }
        })
        .bind(&enrollment.user_id)
        .bind(&enrollment.realm_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(storage_to_qid_error)?;
        if owner.is_none() {
            return Err(QidError::NotFound {
                resource: "aauth enrollment owner".into(),
            });
        }
        sqlx::query("INSERT INTO aauth_agent_enrollments (realm_id, person_server_issuer, agent_id, user_id, public_key_jwk, key_thumbprint, key_thumbprint_checked, created_at, expires_at, revoked_at) VALUES ($1,$2,$3,$4,$5,$6,1,$7,$8,$9) \
            ON CONFLICT(realm_id, person_server_issuer, agent_id) DO UPDATE SET user_id = excluded.user_id, public_key_jwk = excluded.public_key_jwk, key_thumbprint = excluded.key_thumbprint, key_thumbprint_checked = 1, created_at = excluded.created_at, expires_at = excluded.expires_at, revoked_at = excluded.revoked_at")
            .bind(&enrollment.realm_id).bind(&enrollment.person_server_issuer).bind(&enrollment.agent_id).bind(&enrollment.user_id).bind(public_key).bind(thumbprint)
            .bind(enrollment.created_at_epoch_seconds as i64).bind(enrollment.expires_at_epoch_seconds as i64).bind(enrollment.revoked_at_epoch_seconds.map(|value| value as i64))
            .execute(&mut *tx).await.map_err(storage_to_qid_error)?;
        Self::append_audit_event_in(&mut tx, audit).await?;
        tx.commit().await.map_err(storage_to_qid_error)
    }

    async fn aauth_agent_enrollment(
        &self,
        realm: &RealmId,
        issuer: &str,
        agent_id: &str,
    ) -> QidResult<Option<AgentEnrollment>> {
        let row: Option<(String, String, i64, i64, Option<i64>)> = sqlx::query_as(
            "SELECT a.user_id, a.public_key_jwk, a.created_at, a.expires_at, a.revoked_at FROM aauth_agent_enrollments a \
             JOIN users u ON u.id = a.user_id AND u.realm_id = a.realm_id WHERE a.realm_id = $1 AND a.person_server_issuer = $2 AND a.agent_id = $3",
        )
        .bind(realm.as_str()).bind(issuer).bind(agent_id).fetch_optional(&self.pool).await.map_err(storage_to_qid_error)?;
        let Some((user_id, public_key, created, expires, revoked)) = row else {
            return Ok(None);
        };
        Ok(Some(AgentEnrollment {
            realm_id: realm.0.clone(),
            person_server_issuer: issuer.into(),
            agent_id: agent_id.into(),
            user_id,
            public_key_jwk: serde_json::from_str(&public_key).map_err(|_| QidError::Internal {
                message: "invalid stored aauth enrollment key".into(),
            })?,
            created_at_epoch_seconds: created.try_into().unwrap_or_default(),
            expires_at_epoch_seconds: expires.try_into().unwrap_or_default(),
            revoked_at_epoch_seconds: revoked.map(|value| value as u64),
        }))
    }

    async fn aauth_agent_enrollment_by_thumbprint(
        &self,
        realm: &RealmId,
        issuer: &str,
        thumbprint: &str,
    ) -> QidResult<Option<AgentEnrollment>> {
        self.aauth_agent_enrollment_by_thumbprint_with_hook(
            realm,
            issuer,
            thumbprint,
            std::future::ready(()),
        )
        .await
    }

    async fn list_aauth_agent_enrollments(
        &self,
        realm: &RealmId,
        issuer: &str,
        user_id: &str,
    ) -> QidResult<Vec<AgentEnrollment>> {
        let rows: Vec<(String, String, i64, i64, Option<i64>)> = sqlx::query_as(
            "SELECT a.agent_id, a.public_key_jwk, a.created_at, a.expires_at, a.revoked_at FROM aauth_agent_enrollments a \
             JOIN users u ON u.id = a.user_id AND u.realm_id = a.realm_id WHERE a.realm_id = $1 AND a.person_server_issuer = $2 AND a.user_id = $3 ORDER BY a.agent_id ASC",
        )
        .bind(realm.as_str()).bind(issuer).bind(user_id).fetch_all(&self.pool).await.map_err(storage_to_qid_error)?;
        rows.into_iter()
            .map(|(agent_id, public_key, created, expires, revoked)| {
                Ok(AgentEnrollment {
                    realm_id: realm.0.clone(),
                    person_server_issuer: issuer.into(),
                    agent_id,
                    user_id: user_id.into(),
                    public_key_jwk: serde_json::from_str(&public_key).map_err(|_| {
                        QidError::Internal {
                            message: "invalid stored aauth enrollment key".into(),
                        }
                    })?,
                    created_at_epoch_seconds: created.try_into().unwrap_or_default(),
                    expires_at_epoch_seconds: expires.try_into().unwrap_or_default(),
                    revoked_at_epoch_seconds: revoked.map(|value| value as u64),
                })
            })
            .collect()
    }

    async fn list_aauth_agent_enrollments_by_issuer(
        &self,
        realm: &RealmId,
        issuer: &str,
    ) -> QidResult<Vec<AgentEnrollment>> {
        let rows: Vec<(String, String, String, i64, i64, Option<i64>)> = sqlx::query_as(
            "SELECT a.agent_id, a.user_id, a.public_key_jwk, a.created_at, a.expires_at, a.revoked_at FROM aauth_agent_enrollments a \
             JOIN users u ON u.id = a.user_id AND u.realm_id = a.realm_id WHERE a.realm_id = $1 AND a.person_server_issuer = $2 ORDER BY a.user_id ASC, a.agent_id ASC",
        )
        .bind(realm.as_str()).bind(issuer).fetch_all(&self.pool).await.map_err(storage_to_qid_error)?;
        rows.into_iter()
            .map(
                |(agent_id, user_id, public_key, created, expires, revoked)| {
                    Ok(AgentEnrollment {
                        realm_id: realm.0.clone(),
                        person_server_issuer: issuer.into(),
                        agent_id,
                        user_id,
                        public_key_jwk: serde_json::from_str(&public_key).map_err(|_| {
                            QidError::Internal {
                                message: "invalid stored aauth enrollment key".into(),
                            }
                        })?,
                        created_at_epoch_seconds: created.try_into().unwrap_or_default(),
                        expires_at_epoch_seconds: expires.try_into().unwrap_or_default(),
                        revoked_at_epoch_seconds: revoked.map(|value| value as u64),
                    })
                },
            )
            .collect()
    }

    async fn revoke_aauth_agent_enrollment(
        &self,
        realm: &RealmId,
        issuer: &str,
        agent_id: &str,
        revoked_at_epoch_seconds: u64,
        audit: &AuditEvent,
    ) -> QidResult<bool> {
        let mut tx = self
            .begin_write("BEGIN ISOLATION LEVEL READ COMMITTED")
            .await?;
        // Read the binding inside the write transaction (PostgreSQL locks
        // the enrollment row) so owner, prior state, the update, and the
        // audit are one atomic decision: a concurrent put cannot swap the
        // owner, and a concurrent revocation cannot be overwritten,
        // between the read and the update.
        let bound: Option<AgentEnrollment> = {
            let row: Option<(String, String, i64, i64, Option<i64>)> = sqlx::query_as(
                match self.database_kind {
                    SqlDatabaseKind::Sqlite => {
                        "SELECT a.user_id, a.public_key_jwk, a.created_at, a.expires_at, a.revoked_at FROM aauth_agent_enrollments a JOIN users u ON u.id = a.user_id AND u.realm_id = a.realm_id WHERE a.realm_id = $1 AND a.person_server_issuer = $2 AND a.agent_id = $3"
                    }
                    SqlDatabaseKind::Postgres => {
                        "SELECT a.user_id, a.public_key_jwk, a.created_at, a.expires_at, a.revoked_at FROM aauth_agent_enrollments a JOIN users u ON u.id = a.user_id AND u.realm_id = a.realm_id WHERE a.realm_id = $1 AND a.person_server_issuer = $2 AND a.agent_id = $3 FOR UPDATE OF a"
                    }
                },
            )
            .bind(realm.as_str())
            .bind(issuer)
            .bind(agent_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(storage_to_qid_error)?;
            match row {
                Some((user_id, public_key, created, expires, revoked)) => Some(AgentEnrollment {
                    realm_id: realm.0.clone(),
                    person_server_issuer: issuer.into(),
                    agent_id: agent_id.into(),
                    user_id,
                    public_key_jwk: serde_json::from_str(&public_key).map_err(|_| {
                        QidError::Internal {
                            message: "invalid stored aauth enrollment key".into(),
                        }
                    })?,
                    created_at_epoch_seconds: created.try_into().unwrap_or_default(),
                    expires_at_epoch_seconds: expires.try_into().unwrap_or_default(),
                    revoked_at_epoch_seconds: revoked.map(|value| value as u64),
                }),
                None => None,
            }
        };
        let expected = bound
            .as_ref()
            .map(|enrollment| enrollment.user_id.as_str())
            .unwrap_or_else(|| audit.target_id.as_str());
        crate::domain::validate_aauth_enrollment_audit(
            audit,
            realm.as_str(),
            expected,
            "aauth.agent_enrollment.revoke",
        )?;
        let Some(mut updated) = bound else {
            // Unknown bindings still record the audit, mirroring
            // attestation revocation.
            Self::append_audit_event_in(&mut tx, audit).await?;
            tx.commit().await.map_err(storage_to_qid_error)?;
            return Ok(false);
        };
        // Idempotent revocation keeps the earlier timestamp; the
        // `revoked_at IS NULL` guard makes concurrent revocations safe
        // even where the read lock cannot serialize them.
        if updated.revoked_at_epoch_seconds.is_none() {
            updated.revoked_at_epoch_seconds = Some(revoked_at_epoch_seconds);
            updated.validate_revocation(revoked_at_epoch_seconds)?;
            let result = sqlx::query("UPDATE aauth_agent_enrollments SET revoked_at = $1 WHERE realm_id = $2 AND person_server_issuer = $3 AND agent_id = $4 AND revoked_at IS NULL")
                .bind(updated.revoked_at_epoch_seconds.map(|value| value as i64))
                .bind(realm.as_str()).bind(issuer).bind(agent_id)
                .execute(&mut *tx).await.map_err(storage_to_qid_error)?;
            if result.rows_affected() != 1 {
                return Err(QidError::Internal {
                    message: "aauth enrollment changed during revocation".into(),
                });
            }
        }
        Self::append_audit_event_in(&mut tx, audit).await?;
        tx.commit().await.map_err(storage_to_qid_error)?;
        Ok(true)
    }

    async fn delete_expired_aauth_agent_enrollments(&self, now: u64, limit: u32) -> QidResult<u64> {
        crate::oidc_continuation::validate_cleanup(now, limit)?;
        // Recheck expiry after any concurrent replacement in PostgreSQL.
        sqlx::query("DELETE FROM aauth_agent_enrollments WHERE expires_at <= $1 AND (realm_id, person_server_issuer, agent_id) IN (SELECT realm_id, person_server_issuer, agent_id FROM aauth_agent_enrollments WHERE expires_at <= $1 ORDER BY expires_at, realm_id, person_server_issuer, agent_id LIMIT $2)")
            .bind(now as i64).bind(i64::from(limit)).execute(&self.pool).await.map(|r|r.rows_affected()).map_err(storage_to_qid_error)
    }

    async fn put_aauth_person_token_interaction(
        &self,
        interaction: &PersonTokenInteraction,
    ) -> QidResult<()> {
        interaction.validate()?;
        if interaction.status != PersonTokenInteractionStatus::Pending {
            return Err(QidError::BadRequest {
                message: "aauth person token interaction must be pending".into(),
            });
        }
        let mut tx = self
            .begin_write("BEGIN ISOLATION LEVEL READ COMMITTED")
            .await?;
        let owner: Option<(String,)> = sqlx::query_as(match self.database_kind {
            SqlDatabaseKind::Sqlite => "SELECT id FROM users WHERE id = $1 AND realm_id = $2",
            SqlDatabaseKind::Postgres => {
                "SELECT id FROM users WHERE id = $1 AND realm_id = $2 FOR KEY SHARE"
            }
        })
        .bind(&interaction.user_id)
        .bind(&interaction.realm_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(storage_to_qid_error)?;
        if owner.is_none() {
            return Err(QidError::NotFound {
                resource: "aauth person token interaction owner".into(),
            });
        }
        let enrollment: Option<(String, String, i64, i64, Option<i64>)> =
            sqlx::query_as(match self.database_kind {
                SqlDatabaseKind::Sqlite => {
                    "SELECT user_id, public_key_jwk, created_at, expires_at, revoked_at FROM aauth_agent_enrollments WHERE realm_id = $1 AND person_server_issuer = $2 AND agent_id = $3"
                }
                SqlDatabaseKind::Postgres => {
                    "SELECT user_id, public_key_jwk, created_at, expires_at, revoked_at FROM aauth_agent_enrollments WHERE realm_id = $1 AND person_server_issuer = $2 AND agent_id = $3 FOR KEY SHARE"
                }
            })
            .bind(&interaction.realm_id)
            .bind(&interaction.person_server_issuer)
            .bind(&interaction.agent_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(storage_to_qid_error)?;
        let Some((enrollment_user, enrollment_jwk, _, _, _)) = enrollment else {
            return Err(QidError::NotFound {
                resource: "aauth person token interaction owner".into(),
            });
        };
        if enrollment_user != interaction.user_id {
            return Err(QidError::NotFound {
                resource: "aauth person token interaction owner".into(),
            });
        }
        let thumbprint = serde_json::from_str::<serde_json::Value>(&enrollment_jwk)
            .ok()
            .and_then(|jwk| qid_core::aauth::jwk_thumbprint(&jwk));
        if thumbprint.as_deref() != Some(interaction.agent_key_thumbprint.as_str()) {
            return Err(QidError::NotFound {
                resource: "aauth person token interaction owner".into(),
            });
        }
        // Serialize writers for the same interaction tuple on PostgreSQL: the
        // READ COMMITTED insert-then-supersede sequence would otherwise let two
        // concurrent same-tuple transactions both commit pending. The advisory
        // lock is transaction-scoped, keyed by the length-prefixed tuple, so
        // the second writer waits and then supersedes the first writer's
        // committed row. SQLite writers already serialize (`BEGIN IMMEDIATE`).
        if self.database_kind == SqlDatabaseKind::Postgres {
            let lock_key = format!(
                "{}:{}|{}:{}|{}:{}|{}:{}|{}:{}|{}:{}",
                interaction.realm_id.len(),
                interaction.realm_id,
                interaction.person_server_issuer.len(),
                interaction.person_server_issuer,
                interaction.agent_id.len(),
                interaction.agent_id,
                interaction.agent_key_thumbprint.len(),
                interaction.agent_key_thumbprint,
                interaction.user_id.len(),
                interaction.user_id,
                interaction.resource.len(),
                interaction.resource,
            );
            sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
                .bind(lock_key)
                .execute(&mut *tx)
                .await
                .map_err(storage_to_qid_error)?;
        }
        let status = match interaction.status {
            PersonTokenInteractionStatus::Pending => "pending",
            PersonTokenInteractionStatus::Approved => "approved",
            PersonTokenInteractionStatus::Denied => "denied",
            PersonTokenInteractionStatus::Expired => "expired",
            PersonTokenInteractionStatus::Superseded => "superseded",
        };
        let result = sqlx::query(
            "INSERT INTO aauth_person_token_interactions (realm_id, person_server_issuer, interaction_id, code_hash, agent_id, agent_key_thumbprint, user_id, resource, status, created_at, expires_at, decided_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) ON CONFLICT DO NOTHING",
        )
        .bind(&interaction.realm_id)
        .bind(&interaction.person_server_issuer)
        .bind(&interaction.id)
        .bind(&interaction.code_hash)
        .bind(&interaction.agent_id)
        .bind(&interaction.agent_key_thumbprint)
        .bind(&interaction.user_id)
        .bind(&interaction.resource)
        .bind(status)
        .bind(interaction.created_at as i64)
        .bind(interaction.expires_at as i64)
        .bind(interaction.decided_at.map(|value| value as i64))
        .execute(&mut *tx)
        .await
        .map_err(|error| match error {
            sqlx::Error::Database(database_error) if database_error.is_unique_violation() => {
                QidError::Conflict {
                    message: "aauth person token interaction already exists".into(),
                }
            }
            error => storage_to_qid_error(error),
        })?;
        if result.rows_affected() == 0 {
            return Err(QidError::Conflict {
                message: "aauth person token interaction already exists".into(),
            });
        }
        sqlx::query(
            "UPDATE aauth_person_token_interactions SET status = 'superseded', decided_at = $1 WHERE realm_id = $2 AND person_server_issuer = $3 AND agent_id = $4 AND agent_key_thumbprint = $5 AND user_id = $6 AND resource = $7 AND status = 'pending' AND interaction_id != $8",
        )
        .bind(interaction.created_at as i64)
        .bind(&interaction.realm_id)
        .bind(&interaction.person_server_issuer)
        .bind(&interaction.agent_id)
        .bind(&interaction.agent_key_thumbprint)
        .bind(&interaction.user_id)
        .bind(&interaction.resource)
        .bind(&interaction.id)
        .execute(&mut *tx)
        .await
        .map_err(storage_to_qid_error)?;
        tx.commit().await.map_err(storage_to_qid_error)
    }

    async fn aauth_person_token_interaction_by_id(
        &self,
        realm: &RealmId,
        issuer: &str,
        id: &str,
    ) -> QidResult<Option<PersonTokenInteraction>> {
        let row: Option<(
            String,
            String,
            String,
            String,
            String,
            String,
            i64,
            i64,
            Option<i64>,
        )> = sqlx::query_as(
            "SELECT code_hash, agent_id, agent_key_thumbprint, user_id, resource, status, created_at, expires_at, decided_at FROM aauth_person_token_interactions WHERE realm_id = $1 AND person_server_issuer = $2 AND interaction_id = $3",
        )
        .bind(realm.as_str())
        .bind(issuer)
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(storage_to_qid_error)?;
        row.map(
            |(
                code_hash,
                agent_id,
                thumbprint,
                user_id,
                resource,
                status,
                created,
                expires,
                decided,
            )| {
                Self::person_token_interaction_from_row(
                    realm.0.clone(),
                    issuer.into(),
                    id.into(),
                    code_hash,
                    agent_id,
                    thumbprint,
                    user_id,
                    resource,
                    status,
                    created,
                    expires,
                    decided,
                )
            },
        )
        .transpose()
    }

    async fn aauth_person_token_interaction_by_code_hash(
        &self,
        realm: &RealmId,
        issuer: &str,
        code_hash: &str,
    ) -> QidResult<Option<PersonTokenInteraction>> {
        let row: Option<(
            String,
            String,
            String,
            String,
            String,
            String,
            String,
            i64,
            i64,
            Option<i64>,
        )> = sqlx::query_as(
            "SELECT interaction_id, code_hash, agent_id, agent_key_thumbprint, user_id, resource, status, created_at, expires_at, decided_at FROM aauth_person_token_interactions WHERE realm_id = $1 AND person_server_issuer = $2 AND code_hash = $3",
        )
        .bind(realm.as_str())
        .bind(issuer)
        .bind(code_hash)
        .fetch_optional(&self.pool)
        .await
        .map_err(storage_to_qid_error)?;
        row.map(
            |(
                id,
                code_hash,
                agent_id,
                thumbprint,
                user_id,
                resource,
                status,
                created,
                expires,
                decided,
            )| {
                Self::person_token_interaction_from_row(
                    realm.0.clone(),
                    issuer.into(),
                    id,
                    code_hash,
                    agent_id,
                    thumbprint,
                    user_id,
                    resource,
                    status,
                    created,
                    expires,
                    decided,
                )
            },
        )
        .transpose()
    }

    async fn decide_aauth_person_token_interaction(
        &self,
        realm: &RealmId,
        issuer: &str,
        code_hash: &str,
        expected_user: &str,
        decision: PersonTokenConsentDecision,
        now: u64,
        audit: &AuditEvent,
    ) -> QidResult<PersonTokenConsentDecisionOutcome> {
        Self::validate_person_token_decision_time(now)?;
        let mut tx = self
            .begin_write("BEGIN ISOLATION LEVEL READ COMMITTED")
            .await?;
        let row = Self::load_person_token_interaction_for_decision(
            &mut tx,
            self.database_kind,
            realm,
            issuer,
            code_hash,
        )
        .await?;
        let Some((
            id,
            code_hash,
            agent_id,
            thumbprint,
            user_id,
            resource,
            status,
            created,
            expires,
            decided,
        )) = row
        else {
            tx.rollback().await.map_err(storage_to_qid_error)?;
            return Ok(PersonTokenConsentDecisionOutcome::NotFound);
        };
        let mut existing = Self::person_token_interaction_from_row(
            realm.0.clone(),
            issuer.into(),
            id,
            code_hash,
            agent_id,
            thumbprint,
            user_id,
            resource,
            status,
            created,
            expires,
            decided,
        )?;
        if existing.user_id != expected_user {
            tx.rollback().await.map_err(storage_to_qid_error)?;
            return Ok(PersonTokenConsentDecisionOutcome::UserMismatch);
        }
        if existing.status != PersonTokenInteractionStatus::Pending {
            tx.rollback().await.map_err(storage_to_qid_error)?;
            return Ok(PersonTokenConsentDecisionOutcome::Unavailable(existing));
        }
        if Self::expire_person_token_interaction(&mut tx, &mut existing, realm, issuer, now).await?
        {
            tx.commit().await.map_err(storage_to_qid_error)?;
            return Ok(PersonTokenConsentDecisionOutcome::Unavailable(existing));
        }
        let enrollment =
            Self::load_person_token_enrollment(&mut tx, self.database_kind, &existing).await?;
        if !Self::person_token_enrollment_usable(enrollment, &existing, now) {
            tx.rollback().await.map_err(storage_to_qid_error)?;
            return Ok(PersonTokenConsentDecisionOutcome::Unavailable(existing));
        }
        let action = Self::person_token_consent_action(&decision);
        crate::domain::validate_aauth_person_token_consent_audit(
            audit,
            &existing.realm_id,
            &existing.user_id,
            action,
        )?;
        let grant =
            Self::apply_person_token_consent_decision(&mut tx, &mut existing, decision, now)
                .await?;
        existing.validate()?;
        Self::update_person_token_interaction_status(&mut tx, &existing, realm, issuer, now)
            .await?;
        Self::upsert_person_token_consent_grant(&mut tx, grant.as_ref()).await?;
        Self::append_audit_event_in(&mut tx, audit).await?;
        tx.commit().await.map_err(storage_to_qid_error)?;
        Ok(PersonTokenConsentDecisionOutcome::Decided {
            interaction: existing,
            grant,
        })
    }

    async fn aauth_person_token_consent_grant(
        &self,
        realm: &RealmId,
        issuer: &str,
        agent_id: &str,
        agent_key_thumbprint: &str,
        user_id: &str,
        resource: &str,
        now: u64,
    ) -> QidResult<Option<PersonTokenConsentGrant>> {
        let row: Option<(i64, i64, Option<i64>)> = sqlx::query_as(
            "SELECT granted_at, expires_at, revoked_at FROM aauth_person_token_consent_grants WHERE realm_id = $1 AND person_server_issuer = $2 AND agent_id = $3 AND agent_key_thumbprint = $4 AND user_id = $5 AND resource = $6",
        )
        .bind(realm.as_str())
        .bind(issuer)
        .bind(agent_id)
        .bind(agent_key_thumbprint)
        .bind(user_id)
        .bind(resource)
        .fetch_optional(&self.pool)
        .await
        .map_err(storage_to_qid_error)?;
        let Some((granted, expires, revoked)) = row else {
            return Ok(None);
        };
        let grant = PersonTokenConsentGrant {
            realm_id: realm.0.clone(),
            person_server_issuer: issuer.into(),
            agent_id: agent_id.into(),
            agent_key_thumbprint: agent_key_thumbprint.into(),
            user_id: user_id.into(),
            resource: resource.into(),
            granted_at: granted.try_into().unwrap_or_default(),
            expires_at: expires.try_into().unwrap_or_default(),
            revoked_at: revoked.map(|value| value as u64),
        };
        if grant.is_active_at(now) {
            Ok(Some(grant))
        } else {
            Ok(None)
        }
    }

    async fn list_aauth_person_token_consent_grants(
        &self,
        realm: &RealmId,
        issuer: &str,
        user_id: &str,
    ) -> QidResult<Vec<PersonTokenConsentGrant>> {
        let rows: Vec<(String, String, String, String, i64, i64, Option<i64>)> = sqlx::query_as(
            "SELECT agent_id, agent_key_thumbprint, user_id, resource, granted_at, expires_at, revoked_at FROM aauth_person_token_consent_grants WHERE realm_id = $1 AND person_server_issuer = $2 AND user_id = $3 ORDER BY agent_id ASC, resource ASC, agent_key_thumbprint ASC",
        )
        .bind(realm.as_str())
        .bind(issuer)
        .bind(user_id)
        .fetch_all(&self.pool)
        .await
        .map_err(storage_to_qid_error)?;
        rows.into_iter()
            .map(
                |(agent_id, thumbprint, user_id, resource, granted, expires, revoked)| {
                    Ok(PersonTokenConsentGrant {
                        realm_id: realm.0.clone(),
                        person_server_issuer: issuer.into(),
                        agent_id,
                        agent_key_thumbprint: thumbprint,
                        user_id,
                        resource,
                        granted_at: granted.try_into().unwrap_or_default(),
                        expires_at: expires.try_into().unwrap_or_default(),
                        revoked_at: revoked.map(|value| value as u64),
                    })
                },
            )
            .collect()
    }

    async fn revoke_aauth_person_token_consent_grant(
        &self,
        realm: &RealmId,
        issuer: &str,
        agent_id: &str,
        agent_key_thumbprint: &str,
        user_id: &str,
        resource: &str,
        revoked_at: u64,
        audit: &AuditEvent,
    ) -> QidResult<bool> {
        crate::domain::validate_aauth_person_token_consent_audit(
            audit,
            realm.as_str(),
            user_id,
            "aauth.person_token_consent.revoked",
        )?;
        if i64::try_from(revoked_at).is_err() {
            return Err(QidError::BadRequest {
                message: "invalid aauth person token revocation time".into(),
            });
        }
        let mut tx = self
            .begin_write("BEGIN ISOLATION LEVEL READ COMMITTED")
            .await?;
        let row: Option<(i64, Option<i64>)> = sqlx::query_as(match self.database_kind {
            SqlDatabaseKind::Sqlite => {
                "SELECT granted_at, revoked_at FROM aauth_person_token_consent_grants WHERE realm_id = $1 AND person_server_issuer = $2 AND agent_id = $3 AND agent_key_thumbprint = $4 AND user_id = $5 AND resource = $6"
            }
            SqlDatabaseKind::Postgres => {
                "SELECT granted_at, revoked_at FROM aauth_person_token_consent_grants WHERE realm_id = $1 AND person_server_issuer = $2 AND agent_id = $3 AND agent_key_thumbprint = $4 AND user_id = $5 AND resource = $6 FOR UPDATE"
            }
        })
        .bind(realm.as_str())
        .bind(issuer)
        .bind(agent_id)
        .bind(agent_key_thumbprint)
        .bind(user_id)
        .bind(resource)
        .fetch_optional(&mut *tx)
        .await
        .map_err(storage_to_qid_error)?;
        let Some((granted, revoked)) = row else {
            Self::append_audit_event_in(&mut tx, audit).await?;
            tx.commit().await.map_err(storage_to_qid_error)?;
            return Ok(false);
        };
        if (revoked_at as i64) < granted {
            return Err(QidError::BadRequest {
                message: "invalid aauth person token consent grant revocation time".into(),
            });
        }
        if revoked.is_none() {
            sqlx::query(
                "UPDATE aauth_person_token_consent_grants SET revoked_at = $1 WHERE realm_id = $2 AND person_server_issuer = $3 AND agent_id = $4 AND agent_key_thumbprint = $5 AND user_id = $6 AND resource = $7 AND revoked_at IS NULL",
            )
            .bind(revoked_at as i64)
            .bind(realm.as_str())
            .bind(issuer)
            .bind(agent_id)
            .bind(agent_key_thumbprint)
            .bind(user_id)
            .bind(resource)
            .execute(&mut *tx)
            .await
            .map_err(storage_to_qid_error)?;
        }
        Self::append_audit_event_in(&mut tx, audit).await?;
        tx.commit().await.map_err(storage_to_qid_error)?;
        Ok(true)
    }

    async fn cleanup_expired_aauth_person_token_records(
        &self,
        now: u64,
        limit: u32,
    ) -> QidResult<u64> {
        if i64::try_from(now).is_err() || limit > 1000 {
            return Err(QidError::BadRequest {
                message: "invalid expiry cleanup bound".into(),
            });
        }
        if limit == 0 {
            return Ok(0);
        }
        #[derive(Ord, PartialOrd, Eq, PartialEq)]
        enum Candidate {
            Interaction(i64, String, String, String),
            Grant(i64, String, String, String, String, String, String),
        }
        let mut tx = self
            .begin_write("BEGIN ISOLATION LEVEL READ COMMITTED")
            .await?;
        let interactions: Vec<(i64, String, String, String)> = sqlx::query_as(
            "SELECT expires_at, realm_id, person_server_issuer, interaction_id FROM aauth_person_token_interactions WHERE expires_at <= $1 ORDER BY expires_at, realm_id, person_server_issuer, interaction_id LIMIT $2",
        )
        .bind(now as i64)
        .bind(i64::from(limit))
        .fetch_all(&mut *tx)
        .await
        .map_err(storage_to_qid_error)?;
        let grants: Vec<(i64, String, String, String, String, String, String)> = sqlx::query_as(
            "SELECT expires_at, realm_id, person_server_issuer, agent_id, agent_key_thumbprint, user_id, resource FROM aauth_person_token_consent_grants WHERE expires_at <= $1 ORDER BY expires_at, realm_id, person_server_issuer, agent_id, agent_key_thumbprint, user_id, resource LIMIT $2",
        )
        .bind(now as i64)
        .bind(i64::from(limit))
        .fetch_all(&mut *tx)
        .await
        .map_err(storage_to_qid_error)?;
        let mut candidates: Vec<Candidate> = interactions
            .into_iter()
            .map(|(expiry, realm, issuer, id)| Candidate::Interaction(expiry, realm, issuer, id))
            .collect();
        candidates.extend(grants.into_iter().map(
            |(expiry, realm, issuer, agent, thumbprint, user, resource)| {
                Candidate::Grant(expiry, realm, issuer, agent, thumbprint, user, resource)
            },
        ));
        candidates.sort();
        let mut deleted = 0_u64;
        for candidate in candidates.into_iter().take(limit as usize) {
            match candidate {
                Candidate::Interaction(_, realm, issuer, id) => {
                    let result = sqlx::query(
                        "DELETE FROM aauth_person_token_interactions WHERE realm_id = $1 AND person_server_issuer = $2 AND interaction_id = $3",
                    )
                    .bind(realm)
                    .bind(issuer)
                    .bind(id)
                    .execute(&mut *tx)
                    .await
                    .map_err(storage_to_qid_error)?;
                    deleted += result.rows_affected();
                }
                Candidate::Grant(_, realm, issuer, agent, thumbprint, user, resource) => {
                    let result = sqlx::query(
                        "DELETE FROM aauth_person_token_consent_grants WHERE realm_id = $1 AND person_server_issuer = $2 AND agent_id = $3 AND agent_key_thumbprint = $4 AND user_id = $5 AND resource = $6",
                    )
                    .bind(realm)
                    .bind(issuer)
                    .bind(agent)
                    .bind(thumbprint)
                    .bind(user)
                    .bind(resource)
                    .execute(&mut *tx)
                    .await
                    .map_err(storage_to_qid_error)?;
                    deleted += result.rows_affected();
                }
            }
        }
        tx.commit().await.map_err(storage_to_qid_error)?;
        Ok(deleted)
    }

    async fn record_aauth_replay_signature(
        &self,
        realm_id: &str,
        issuer: &str,
        thumbprint: &str,
        signature_digest: &[u8; 32],
        expires_at: u64,
        now: u64,
    ) -> QidResult<bool> {
        if i64::try_from(expires_at).is_err() || i64::try_from(now).is_err() {
            return Err(QidError::BadRequest {
                message: "invalid aauth replay signature time".into(),
            });
        }
        sqlx::query("DELETE FROM aauth_replay_signatures WHERE expires_at < $1")
            .bind(now as i64)
            .execute(&self.pool)
            .await
            .map_err(storage_to_qid_error)?;
        let result = sqlx::query(
            "INSERT INTO aauth_replay_signatures (realm_id, person_server_issuer, key_thumbprint, signature_digest, expires_at) VALUES ($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING",
        )
        .bind(realm_id)
        .bind(issuer)
        .bind(thumbprint)
        .bind(hex::encode(signature_digest))
        .bind(expires_at as i64)
        .execute(&self.pool)
        .await
        .map_err(storage_to_qid_error)?;
        Ok(result.rows_affected() == 1)
    }
}

impl SqlRepository {
    // Controlled-interleaving seam for the final indexed recheck in
    // `aauth_agent_enrollment_by_thumbprint`: the hook future runs exactly
    // once, after the initial indexed miss and before the legacy pending-page
    // query. Production callers (the trait method above) pass
    // `std::future::ready(())`, which resolves without I/O, so runtime
    // behaviour is unchanged. Tests pass an async block that backfills the
    // legacy row through a second handle first, which deterministically
    // exercises the ordering: indexed miss -> concurrent backfill -> empty
    // legacy page -> final indexed recheck hit. The seam is `pub(crate)` so it
    // stays internal to the crate: no new struct field (hence no `cfg(test)`
    // state on `SqlRepository`) and no public API change.
    pub(crate) async fn aauth_agent_enrollment_by_thumbprint_with_hook(
        &self,
        realm: &RealmId,
        issuer: &str,
        thumbprint: &str,
        after_initial_miss: impl std::future::Future<Output = ()>,
    ) -> QidResult<Option<AgentEnrollment>> {
        if let Some(hit) = self
            .aauth_enrollment_by_thumbprint_indexed(realm, issuer, thumbprint)
            .await?
        {
            return Ok(Some(hit));
        }
        after_initial_miss.await;
        {
            // Rows predating the thumbprint column have NULL thumbprints.
            // Repair them on read (bounded scan, persisted back
            // best-effort) so upgraded databases keep working without a
            // rewrite of every enrollment. Every examined row stops
            // occupying future pages: repairable rows persist the computed
            // thumbprint, while unthumbprintable rows are durably marked
            // checked without becoming authenticatable.
            let legacy: Vec<(String, String, String, i64, i64, Option<i64>)> = sqlx::query_as(
                "SELECT user_id, agent_id, public_key_jwk, created_at, expires_at, revoked_at FROM aauth_agent_enrollments WHERE realm_id = $1 AND person_server_issuer = $2 AND key_thumbprint IS NULL AND key_thumbprint_checked = 0 ORDER BY agent_id ASC LIMIT 1000",
            )
            .bind(realm.as_str()).bind(issuer).fetch_all(&self.pool).await.map_err(storage_to_qid_error)?;
            let page_full = legacy.len() == 1000;
            let mut found = None;
            for (
                legacy_user,
                legacy_agent,
                legacy_key,
                legacy_created,
                legacy_expires,
                legacy_revoked,
            ) in legacy
            {
                let Ok(jwk) = serde_json::from_str::<serde_json::Value>(&legacy_key) else {
                    sqlx::query(
                        "UPDATE aauth_agent_enrollments SET key_thumbprint_checked = 1 WHERE realm_id = $1 AND person_server_issuer = $2 AND agent_id = $3 AND key_thumbprint IS NULL AND key_thumbprint_checked = 0",
                    )
                    .bind(realm.as_str()).bind(issuer).bind(&legacy_agent)
                    .execute(&self.pool).await.map_err(storage_to_qid_error)?;
                    continue;
                };
                let Some(computed) = qid_core::aauth::jwk_thumbprint(&jwk) else {
                    sqlx::query(
                        "UPDATE aauth_agent_enrollments SET key_thumbprint_checked = 1 WHERE realm_id = $1 AND person_server_issuer = $2 AND agent_id = $3 AND key_thumbprint IS NULL AND key_thumbprint_checked = 0",
                    )
                    .bind(realm.as_str()).bind(issuer).bind(&legacy_agent)
                    .execute(&self.pool).await.map_err(storage_to_qid_error)?;
                    continue;
                };
                let repaired = sqlx::query(
                    "UPDATE aauth_agent_enrollments SET key_thumbprint = $1, key_thumbprint_checked = 1 WHERE realm_id = $2 AND person_server_issuer = $3 AND agent_id = $4 AND key_thumbprint IS NULL AND key_thumbprint_checked = 0",
                )
                .bind(&computed).bind(realm.as_str()).bind(issuer).bind(&legacy_agent)
                .execute(&self.pool).await.map_err(storage_to_qid_error)?;
                if computed == thumbprint && found.is_none() {
                    if repaired.rows_affected() == 1 {
                        found = Some(AgentEnrollment {
                            realm_id: realm.0.clone(),
                            person_server_issuer: issuer.into(),
                            agent_id: legacy_agent,
                            user_id: legacy_user,
                            public_key_jwk: jwk,
                            created_at_epoch_seconds: legacy_created.try_into().unwrap_or_default(),
                            expires_at_epoch_seconds: legacy_expires.try_into().unwrap_or_default(),
                            revoked_at_epoch_seconds: legacy_revoked.map(|value| value as u64),
                        });
                    } else if repaired.rows_affected() == 0 {
                        // Lost race: a concurrent lookup repaired the same
                        // legacy row first, so this conditional write matched
                        // no rows. Re-read through the indexed thumbprint
                        // lookup (same owner join and smallest-agent tie
                        // break) instead of fabricating the stale in-memory
                        // row, which may have been deleted, orphaned, or
                        // re-keyed since the page was read.
                        if let Some(fresh) = self
                            .aauth_enrollment_by_thumbprint_indexed(realm, issuer, thumbprint)
                            .await?
                        {
                            found = Some(fresh);
                        }
                    }
                }
            }
            if found.is_none() {
                let more_pending = if page_full {
                    let more: Option<(i64,)> = sqlx::query_as(
                        "SELECT 1 FROM aauth_agent_enrollments WHERE realm_id = $1 AND person_server_issuer = $2 AND key_thumbprint IS NULL AND key_thumbprint_checked = 0 LIMIT 1",
                    )
                    .bind(realm.as_str())
                    .bind(issuer)
                    .fetch_optional(&self.pool)
                    .await
                    .map_err(storage_to_qid_error)?;
                    more.is_some()
                } else {
                    false
                };
                if more_pending {
                    // A full page with pending rows left cannot rule out a
                    // smaller pending `agent_id` matching this thumbprint,
                    // so report incomplete repair instead of returning a
                    // rechecked larger-agent row ahead of it.
                    return Err(QidError::Storage {
                        message: "aauth enrollment thumbprint repair incomplete".into(),
                    });
                }
                // A concurrent startup backfill may have thumbprinted the
                // matching row after the initial indexed miss and before the
                // legacy page was read, leaving no pending row to repair.
                // Re-run the indexed lookup once so that race returns the row
                // instead of a false miss.
                if let Some(rechecked) = self
                    .aauth_enrollment_by_thumbprint_indexed(realm, issuer, thumbprint)
                    .await?
                {
                    return Ok(Some(rechecked));
                }
                return Ok(None);
            }
            Ok(found)
        }
    }

    async fn aauth_enrollment_by_thumbprint_indexed(
        &self,
        realm: &RealmId,
        issuer: &str,
        thumbprint: &str,
    ) -> QidResult<Option<AgentEnrollment>> {
        // Ties on shared key material resolve to the smallest `agent_id` so
        // file and SQL backends agree.
        let row: Option<(String, String, String, i64, i64, Option<i64>)> = sqlx::query_as(
            "SELECT a.user_id, a.agent_id, a.public_key_jwk, a.created_at, a.expires_at, a.revoked_at FROM aauth_agent_enrollments a JOIN users u ON u.id = a.user_id AND u.realm_id = a.realm_id WHERE a.realm_id = $1 AND a.person_server_issuer = $2 AND a.key_thumbprint = $3 ORDER BY a.agent_id ASC LIMIT 1",
        )
        .bind(realm.as_str())
        .bind(issuer)
        .bind(thumbprint)
        .fetch_optional(&self.pool)
        .await
        .map_err(storage_to_qid_error)?;
        let Some((user_id, agent_id, public_key, created, expires, revoked)) = row else {
            return Ok(None);
        };
        Ok(Some(AgentEnrollment {
            realm_id: realm.0.clone(),
            person_server_issuer: issuer.into(),
            agent_id,
            user_id,
            public_key_jwk: serde_json::from_str(&public_key).map_err(|_| QidError::Internal {
                message: "invalid stored aauth enrollment key".into(),
            })?,
            created_at_epoch_seconds: created.try_into().unwrap_or_default(),
            expires_at_epoch_seconds: expires.try_into().unwrap_or_default(),
            revoked_at_epoch_seconds: revoked.map(|value| value as u64),
        }))
    }

    pub(super) async fn backfill_aauth_enrollment_thumbprints(
        &self,
    ) -> Result<(), sqlx::migrate::MigrateError> {
        loop {
            let pending: Vec<(String, String, String, String)> = sqlx::query_as(
                "SELECT realm_id, person_server_issuer, agent_id, public_key_jwk FROM aauth_agent_enrollments WHERE key_thumbprint IS NULL AND key_thumbprint_checked = 0 ORDER BY realm_id ASC, person_server_issuer ASC, agent_id ASC LIMIT 1000",
            )
            .fetch_all(&self.pool)
            .await?;
            let page_len = pending.len();
            if page_len == 0 {
                break;
            }
            for (realm_id, issuer, agent_id, public_key) in pending {
                let computed = serde_json::from_str::<serde_json::Value>(&public_key)
                    .ok()
                    .and_then(|jwk| qid_core::aauth::jwk_thumbprint(&jwk));
                if let Some(thumbprint) = computed {
                    sqlx::query(
                        "UPDATE aauth_agent_enrollments SET key_thumbprint = $1, key_thumbprint_checked = 1 WHERE realm_id = $2 AND person_server_issuer = $3 AND agent_id = $4 AND key_thumbprint IS NULL AND key_thumbprint_checked = 0",
                    )
                    .bind(thumbprint)
                    .bind(realm_id)
                    .bind(issuer)
                    .bind(agent_id)
                    .execute(&self.pool)
                    .await?;
                } else {
                    sqlx::query(
                        "UPDATE aauth_agent_enrollments SET key_thumbprint_checked = 1 WHERE realm_id = $1 AND person_server_issuer = $2 AND agent_id = $3 AND key_thumbprint IS NULL AND key_thumbprint_checked = 0",
                    )
                    .bind(realm_id)
                    .bind(issuer)
                    .bind(agent_id)
                    .execute(&self.pool)
                    .await?;
                }
            }
            if page_len < 1000 {
                break;
            }
        }
        Ok(())
    }

    fn validate_person_token_decision_time(now: u64) -> QidResult<()> {
        if i64::try_from(now).is_err() {
            return Err(QidError::BadRequest {
                message: "invalid aauth person token decision time".into(),
            });
        }
        Ok(())
    }

    async fn load_person_token_interaction_for_decision(
        connection: &mut sqlx::AnyConnection,
        database_kind: SqlDatabaseKind,
        realm: &RealmId,
        issuer: &str,
        code_hash: &str,
    ) -> QidResult<
        Option<(
            String,
            String,
            String,
            String,
            String,
            String,
            String,
            i64,
            i64,
            Option<i64>,
        )>,
    > {
        sqlx::query_as(match database_kind {
            SqlDatabaseKind::Sqlite => {
                "SELECT interaction_id, code_hash, agent_id, agent_key_thumbprint, user_id, resource, status, created_at, expires_at, decided_at FROM aauth_person_token_interactions WHERE realm_id = $1 AND person_server_issuer = $2 AND code_hash = $3"
            }
            SqlDatabaseKind::Postgres => {
                "SELECT interaction_id, code_hash, agent_id, agent_key_thumbprint, user_id, resource, status, created_at, expires_at, decided_at FROM aauth_person_token_interactions WHERE realm_id = $1 AND person_server_issuer = $2 AND code_hash = $3 FOR UPDATE"
            }
        })
        .bind(realm.as_str())
        .bind(issuer)
        .bind(code_hash)
        .fetch_optional(connection)
        .await
        .map_err(storage_to_qid_error)
    }

    async fn expire_person_token_interaction(
        connection: &mut sqlx::AnyConnection,
        existing: &mut PersonTokenInteraction,
        realm: &RealmId,
        issuer: &str,
        now: u64,
    ) -> QidResult<bool> {
        if existing.expires_at > now {
            return Ok(false);
        }
        existing.status = PersonTokenInteractionStatus::Expired;
        existing.decided_at = Some(now);
        existing.validate()?;
        sqlx::query(
            "UPDATE aauth_person_token_interactions SET status = 'expired', decided_at = $1 WHERE realm_id = $2 AND person_server_issuer = $3 AND code_hash = $4 AND status = 'pending'",
        )
        .bind(now as i64)
        .bind(realm.as_str())
        .bind(issuer)
        .bind(&existing.code_hash)
        .execute(connection)
        .await
        .map_err(storage_to_qid_error)?;
        Ok(true)
    }

    async fn load_person_token_enrollment(
        connection: &mut sqlx::AnyConnection,
        database_kind: SqlDatabaseKind,
        existing: &PersonTokenInteraction,
    ) -> QidResult<Option<(String, String, i64, i64, Option<i64>)>> {
        sqlx::query_as(match database_kind {
            SqlDatabaseKind::Sqlite => {
                "SELECT a.user_id, a.public_key_jwk, a.created_at, a.expires_at, a.revoked_at FROM aauth_agent_enrollments a JOIN users u ON u.id = a.user_id AND u.realm_id = a.realm_id WHERE a.realm_id = $1 AND a.person_server_issuer = $2 AND a.agent_id = $3"
            }
            SqlDatabaseKind::Postgres => {
                "SELECT a.user_id, a.public_key_jwk, a.created_at, a.expires_at, a.revoked_at FROM aauth_agent_enrollments a JOIN users u ON u.id = a.user_id AND u.realm_id = a.realm_id WHERE a.realm_id = $1 AND a.person_server_issuer = $2 AND a.agent_id = $3 FOR KEY SHARE"
            }
        })
        .bind(&existing.realm_id)
        .bind(&existing.person_server_issuer)
        .bind(&existing.agent_id)
        .fetch_optional(connection)
        .await
        .map_err(storage_to_qid_error)
    }

    fn person_token_enrollment_usable(
        enrollment: Option<(String, String, i64, i64, Option<i64>)>,
        existing: &PersonTokenInteraction,
        now: u64,
    ) -> bool {
        match enrollment {
            Some((enrollment_user, enrollment_jwk, created, expires, revoked)) => {
                let thumbprint = serde_json::from_str::<serde_json::Value>(&enrollment_jwk)
                    .ok()
                    .and_then(|jwk| qid_core::aauth::jwk_thumbprint(&jwk));
                enrollment_user == existing.user_id
                    && thumbprint.as_deref() == Some(existing.agent_key_thumbprint.as_str())
                    && revoked.is_none()
                    && (created as u64) <= now
                    && now < (expires as u64)
            }
            None => false,
        }
    }

    fn person_token_consent_action(decision: &PersonTokenConsentDecision) -> &'static str {
        match decision {
            PersonTokenConsentDecision::Approve => "aauth.person_token_consent.granted",
            PersonTokenConsentDecision::Deny => "aauth.person_token_consent.denied",
        }
    }

    async fn apply_person_token_consent_decision(
        connection: &mut sqlx::AnyConnection,
        existing: &mut PersonTokenInteraction,
        decision: PersonTokenConsentDecision,
        now: u64,
    ) -> QidResult<Option<PersonTokenConsentGrant>> {
        match decision {
            PersonTokenConsentDecision::Approve => {
                let enrollment_expires: i64 = sqlx::query_scalar(
                    "SELECT expires_at FROM aauth_agent_enrollments WHERE realm_id = $1 AND person_server_issuer = $2 AND agent_id = $3",
                )
                .bind(&existing.realm_id)
                .bind(&existing.person_server_issuer)
                .bind(&existing.agent_id)
                .fetch_one(connection)
                .await
                .map_err(storage_to_qid_error)?;
                let enrollment_expires = u64::try_from(enrollment_expires).unwrap_or(now);
                let grant = PersonTokenConsentGrant {
                    realm_id: existing.realm_id.clone(),
                    person_server_issuer: existing.person_server_issuer.clone(),
                    agent_id: existing.agent_id.clone(),
                    agent_key_thumbprint: existing.agent_key_thumbprint.clone(),
                    user_id: existing.user_id.clone(),
                    resource: existing.resource.clone(),
                    granted_at: now,
                    expires_at: consent_grant_expiry(now, enrollment_expires),
                    revoked_at: None,
                };
                grant.validate()?;
                existing.status = PersonTokenInteractionStatus::Approved;
                existing.decided_at = Some(now);
                Ok(Some(grant))
            }
            PersonTokenConsentDecision::Deny => {
                existing.status = PersonTokenInteractionStatus::Denied;
                existing.decided_at = Some(now);
                Ok(None)
            }
        }
    }

    async fn update_person_token_interaction_status(
        connection: &mut sqlx::AnyConnection,
        existing: &PersonTokenInteraction,
        realm: &RealmId,
        issuer: &str,
        now: u64,
    ) -> QidResult<()> {
        let status = match existing.status {
            PersonTokenInteractionStatus::Pending => "pending",
            PersonTokenInteractionStatus::Approved => "approved",
            PersonTokenInteractionStatus::Denied => "denied",
            PersonTokenInteractionStatus::Expired => "expired",
            PersonTokenInteractionStatus::Superseded => "superseded",
        };
        sqlx::query(
            "UPDATE aauth_person_token_interactions SET status = $1, decided_at = $2 WHERE realm_id = $3 AND person_server_issuer = $4 AND code_hash = $5 AND status = 'pending'",
        )
        .bind(status)
        .bind(now as i64)
        .bind(realm.as_str())
        .bind(issuer)
        .bind(&existing.code_hash)
        .execute(connection)
        .await
        .map_err(storage_to_qid_error)?;
        Ok(())
    }

    async fn upsert_person_token_consent_grant(
        connection: &mut sqlx::AnyConnection,
        grant: Option<&PersonTokenConsentGrant>,
    ) -> QidResult<()> {
        if let Some(grant) = grant {
            sqlx::query(
                "INSERT INTO aauth_person_token_consent_grants (realm_id, person_server_issuer, agent_id, agent_key_thumbprint, user_id, resource, granted_at, expires_at, revoked_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,NULL) ON CONFLICT(realm_id, person_server_issuer, agent_id, agent_key_thumbprint, user_id, resource) DO UPDATE SET granted_at = excluded.granted_at, expires_at = excluded.expires_at, revoked_at = NULL",
            )
            .bind(&grant.realm_id)
            .bind(&grant.person_server_issuer)
            .bind(&grant.agent_id)
            .bind(&grant.agent_key_thumbprint)
            .bind(&grant.user_id)
            .bind(&grant.resource)
            .bind(grant.granted_at as i64)
            .bind(grant.expires_at as i64)
            .execute(connection)
            .await
            .map_err(storage_to_qid_error)?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn person_token_interaction_from_row(
        realm_id: String,
        issuer: String,
        id: String,
        code_hash: String,
        agent_id: String,
        thumbprint: String,
        user_id: String,
        resource: String,
        status: String,
        created: i64,
        expires: i64,
        decided: Option<i64>,
    ) -> QidResult<PersonTokenInteraction> {
        let status = match status.as_str() {
            "pending" => PersonTokenInteractionStatus::Pending,
            "approved" => PersonTokenInteractionStatus::Approved,
            "denied" => PersonTokenInteractionStatus::Denied,
            "expired" => PersonTokenInteractionStatus::Expired,
            "superseded" => PersonTokenInteractionStatus::Superseded,
            _ => {
                return Err(QidError::Internal {
                    message: "invalid stored aauth person token status".into(),
                });
            }
        };
        Ok(PersonTokenInteraction {
            realm_id,
            person_server_issuer: issuer,
            id,
            code_hash,
            agent_id,
            agent_key_thumbprint: thumbprint,
            user_id,
            resource,
            status,
            created_at: created as u64,
            expires_at: expires as u64,
            decided_at: decided.map(|value| value as u64),
        })
    }

    async fn upsert_ciam_identity_link(
        connection: &mut sqlx::AnyConnection,
        link: &CiamIdentityLink,
    ) -> QidResult<()> {
        link.validate()?;
        let existing: Option<CiamIdentityLinkRow> =
            sqlx::query_as("SELECT * FROM ciam_identity_links WHERE id = $1")
                .bind(&link.id)
                .fetch_optional(&mut *connection)
                .await
                .map_err(storage_to_qid_error)?;
        let existing = existing.map(Into::into);
        crate::domain::validate_ciam_identity_link_state(link, existing.as_ref())?;
        let user_realm: Option<String> =
            sqlx::query_scalar("SELECT realm_id FROM users WHERE id = $1")
                .bind(&link.user_id)
                .fetch_optional(&mut *connection)
                .await
                .map_err(storage_to_qid_error)?;
        crate::domain::validate_ciam_identity_link_owner(link, user_realm.as_deref())?;
        let result = sqlx::query(
            "INSERT INTO ciam_identity_links (id, realm_id, user_id, provider, external_subject, external_email, profile_json, linked_at_epoch_seconds, verified) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) \
             ON CONFLICT(id) DO UPDATE SET external_email = excluded.external_email, profile_json = excluded.profile_json, linked_at_epoch_seconds = excluded.linked_at_epoch_seconds, verified = excluded.verified \
             WHERE ciam_identity_links.realm_id = excluded.realm_id AND ciam_identity_links.user_id = excluded.user_id AND ciam_identity_links.provider = excluded.provider AND ciam_identity_links.external_subject = excluded.external_subject \
             AND (ciam_identity_links.verified = 0 OR excluded.verified = 1)",
        )
        .bind(&link.id)
        .bind(&link.realm_id)
        .bind(&link.user_id)
        .bind(&link.provider)
        .bind(&link.external_subject)
        .bind(&link.external_email)
        .bind(link.profile_json.to_string())
        .bind(link.linked_at_epoch_seconds as i64)
        .bind(link.verified as i64)
        .execute(&mut *connection)
        .await
        .map_err(|error| match error {
            sqlx::Error::Database(database_error)
                if link.verified && database_error.is_unique_violation() =>
            {
                QidError::BadRequest {
                    message: "CIAM identity link external subject is already linked".to_string(),
                }
            }
            error => storage_to_qid_error(error),
        })?;
        crate::ownership::ensure_upsert_applied(result.rows_affected(), || {
            format!("CIAM identity link {} changed concurrently", link.id)
        })
    }
}

#[cfg(test)]
mod tests {
    use crate::federated_provisioning_tests::Provisioning;
    use crate::sql::iga_tests::test_support::IsolatedDb;

    #[tokio::test]
    async fn federated_provisioning_rolls_back_final_sql_audit_then_retries() {
        let db = IsolatedDb::setup().await;
        let repo = db.repo();
        let provisioning = Provisioning::setup(repo).await;
        sqlx::query(
            "CREATE TRIGGER fail_link_audit BEFORE INSERT ON audit_events
             WHEN NEW.action = 'federation.ciam_identity_link_stored'
             AND EXISTS (SELECT 1 FROM users WHERE id = NEW.target_id)
             AND EXISTS (SELECT 1 FROM ciam_identity_links WHERE user_id = NEW.target_id AND verified = 1)
             AND EXISTS (SELECT 1 FROM audit_events WHERE target_id = NEW.target_id AND action = 'federation.jit_account_created')
             BEGIN SELECT RAISE(ABORT, 'injected link audit failure'); END",
        )
        .execute(&repo.pool)
        .await
        .unwrap();
        let error = provisioning.run(repo).await.unwrap_err();
        assert!(
            error.to_string().contains("injected link audit failure"),
            "{error}"
        );
        provisioning.assert_state(repo, false).await;

        sqlx::query("DROP TRIGGER fail_link_audit")
            .execute(&repo.pool)
            .await
            .unwrap();
        provisioning.run(repo).await.unwrap();
        provisioning.assert_state(repo, true).await;
        db.cleanup().await;
    }
}
