use async_trait::async_trait;

use super::*;

#[async_trait]
impl UserRepository for SqlRepository {
    async fn create_user(&self, user: &User) -> QidResult<()> {
        let mut connection = self.pool.acquire().await.map_err(storage_to_qid_error)?;
        Self::insert_user(&mut connection, user).await
    }

    async fn get_user_by_id(&self, id: &str) -> QidResult<Option<User>> {
        let row: Option<UserRow> = sqlx::query_as("SELECT * FROM users WHERE id = $1")
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(storage_to_qid_error)?;
        Ok(row.map(Into::into))
    }

    async fn get_user_by_id_in_realm(
        &self,
        realm_id: &RealmId,
        id: &str,
    ) -> QidResult<Option<User>> {
        let row: Option<UserRow> =
            sqlx::query_as("SELECT * FROM users WHERE realm_id = $1 AND id = $2")
                .bind(realm_id.as_str())
                .bind(id)
                .fetch_optional(&self.pool)
                .await
                .map_err(storage_to_qid_error)?;
        Ok(row.map(Into::into))
    }

    async fn get_user_by_email(&self, realm_id: &RealmId, email: &str) -> QidResult<Option<User>> {
        let row: Option<UserRow> =
            sqlx::query_as("SELECT * FROM users WHERE realm_id = $1 AND email = $2")
                .bind(realm_id.as_str())
                .bind(email)
                .fetch_optional(&self.pool)
                .await
                .map_err(storage_to_qid_error)?;
        Ok(row.map(Into::into))
    }

    async fn store_password_credential(&self, cred: &PasswordCredential) -> QidResult<()> {
        sqlx::query(
            "INSERT INTO credentials_password (user_id, hash, algorithm) VALUES ($1, $2, $3) \
             ON CONFLICT(user_id) DO UPDATE SET hash = excluded.hash, algorithm = excluded.algorithm",
        )
            .bind(&cred.user_id)
            .bind(&cred.hash)
            .bind(&cred.algorithm)
            .execute(&self.pool)
            .await
            .map_err(storage_to_qid_error)?;
        Ok(())
    }

    async fn update_password_credential_in_realm(
        &self,
        cred: &PasswordCredential,
        realm: &str,
    ) -> QidResult<()> {
        let result = sqlx::query(
            "UPDATE credentials_password SET hash = $1, algorithm = $2 WHERE user_id = $3 \
             AND EXISTS (SELECT 1 FROM users WHERE id = $4 AND realm_id = $5)",
        )
        .bind(&cred.hash)
        .bind(&cred.algorithm)
        .bind(&cred.user_id)
        .bind(&cred.user_id)
        .bind(realm)
        .execute(&self.pool)
        .await
        .map_err(storage_to_qid_error)?;
        crate::ownership::ensure_row_present(result.rows_affected(), || {
            crate::domain::resource::password_credential(&cred.user_id)
        })
    }

    async fn get_password_credential(
        &self,
        user_id: &str,
    ) -> QidResult<Option<PasswordCredential>> {
        let row: Option<(String, String, String)> = sqlx::query_as(
            "SELECT user_id, hash, algorithm FROM credentials_password WHERE user_id = $1",
        )
        .bind(user_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(storage_to_qid_error)?;
        Ok(row.map(|(user_id, hash, algorithm)| PasswordCredential {
            user_id,
            hash,
            algorithm,
        }))
    }

    async fn list_user_ids_after(
        &self,
        realm_id: &RealmId,
        after_id: Option<&str>,
        limit: usize,
    ) -> QidResult<Vec<String>> {
        self.realm_identifiers_after("users", "id", realm_id.as_str(), after_id, limit)
            .await
    }
    async fn list_user_emails_after(
        &self,
        realm_id: &RealmId,
        after_id: Option<&str>,
        limit: usize,
    ) -> QidResult<Vec<String>> {
        self.realm_identifiers_after("users", "email", realm_id.as_str(), after_id, limit)
            .await
    }

    async fn list_users_page(
        &self,
        realm_id: &RealmId,
        offset: usize,
        limit: usize,
    ) -> QidResult<Vec<User>> {
        let rows: Vec<UserRow> = sqlx::query_as(
            "SELECT * FROM users WHERE realm_id = $1 ORDER BY id ASC LIMIT $2 OFFSET $3",
        )
        .bind(realm_id.as_str())
        .bind(page_bound(limit))
        .bind(page_bound(offset))
        .fetch_all(&self.pool)
        .await
        .map_err(storage_to_qid_error)?;
        Ok(rows.into_iter().map(Into::into).collect())
    }

    async fn delete_user(&self, id: &str, realm: Option<&str>) -> QidResult<()> {
        let mut tx = self.pool.begin().await.map_err(storage_to_qid_error)?;
        if let Some(realm) = realm {
            let result = sqlx::query("UPDATE users SET id = id WHERE id = $1 AND realm_id = $2")
                .bind(id)
                .bind(realm)
                .execute(&mut *tx)
                .await
                .map_err(storage_to_qid_error)?;
            if result.rows_affected() == 0 {
                return Err(QidError::NotFound {
                    resource: crate::domain::resource::user(id),
                });
            }
        }
        // Hold the owner lock while removing session/family children before parents.
        for statement in [
            "DELETE FROM authorization_codes WHERE user_id = $1 OR session_id IN (SELECT id FROM sessions WHERE user_id = $1)",
            "DELETE FROM access_tokens WHERE user_id = $1 OR family_id IN (SELECT id FROM token_families WHERE user_id = $1 OR session_id IN (SELECT id FROM sessions WHERE user_id = $1))",
            "DELETE FROM token_families WHERE user_id = $1 OR session_id IN (SELECT id FROM sessions WHERE user_id = $1)",
            "DELETE FROM device_authorization_grants WHERE user_id = $1",
            "DELETE FROM backchannel_authentication_grants WHERE user_id = $1",
            "DELETE FROM users WHERE id = $1",
        ] {
            sqlx::query(statement)
                .bind(id)
                .execute(&mut *tx)
                .await
                .map_err(storage_to_qid_error)?;
        }
        tx.commit().await.map_err(storage_to_qid_error)?;
        Ok(())
    }

    async fn update_user(&self, user: &User, realm: Option<&str>) -> QidResult<()> {
        let updated_at = match self.database_kind {
            SqlDatabaseKind::Postgres => POSTGRES_EPOCH_DEFAULT,
            SqlDatabaseKind::Sqlite => "strftime('%s', 'now')",
        };
        let query = AssertSqlSafe(format!(
            "UPDATE users SET email = $1, email_verified = $2, display_name = $3, failed_login_attempts = $4, locked_until = $5, org = $6, updated_at = {updated_at} WHERE id = $7 AND realm_id = COALESCE($8, realm_id)"
        ));
        let result = sqlx::query(query)
            .bind(&user.email)
            .bind(user.email_verified as i64)
            .bind(&user.display_name)
            .bind(user.failed_login_attempts as i64)
            .bind(user.locked_until.map(|v| v as i64))
            .bind(&user.org)
            .bind(&user.id)
            .bind(realm)
            .execute(&self.pool)
            .await
            .map_err(|error| {
                unique_violation_to_qid_error(error, || {
                    crate::ownership::user_email_conflict(
                        user.email.as_deref().unwrap_or_default(),
                        &user.realm_id,
                    )
                })
            })?;
        if realm.is_some() {
            crate::ownership::ensure_row_present(result.rows_affected(), || {
                format!("user {}", user.id)
            })?;
        }
        Ok(())
    }
}

impl SqlRepository {
    pub(super) async fn insert_user(
        connection: &mut sqlx::AnyConnection,
        user: &User,
    ) -> QidResult<()> {
        // The primary key and the UNIQUE(realm_id, email) index hold the
        // identity of a user, so the insert itself refuses a second user
        // that carries a taken record ID or a taken email in the realm.
        // The read names the reason of the refusal.
        let result = sqlx::query(
            "INSERT INTO users (id, realm_id, email, email_verified, display_name, failed_login_attempts, locked_until, org) VALUES ($1, $2, $3, $4, $5, $6, $7, $8) ON CONFLICT DO NOTHING",
        )
        .bind(&user.id)
        .bind(&user.realm_id)
        .bind(&user.email)
        .bind(user.email_verified as i64)
        .bind(&user.display_name)
        .bind(user.failed_login_attempts as i64)
        .bind(user.locked_until.map(|v| v as i64))
        .bind(&user.org)
        .execute(&mut *connection)
        .await
        .map_err(storage_to_qid_error)?;
        if result.rows_affected() == 0 {
            if sqlx::query_scalar::<_, String>("SELECT id FROM users WHERE id = $1")
                .bind(&user.id)
                .fetch_optional(connection)
                .await
                .map_err(storage_to_qid_error)?
                .is_some()
            {
                return Err(QidError::Conflict {
                    message: format!("user record ID {} already exists", user.id),
                });
            }
            return Err(crate::ownership::user_email_conflict(
                user.email.as_deref().unwrap_or_default(),
                &user.realm_id,
            ));
        }
        Ok(())
    }
}
