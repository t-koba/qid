use async_trait::async_trait;

use super::*;
use crate::{SamlRepository, saml as state};

#[derive(sqlx::FromRow)]
struct SamlPersistentNameIdRow {
    lookup_key: String,
    realm_id: String,
    sp_entity_id: String,
    name_id: String,
    user_id: String,
    session_id: String,
    pairwise_secret_fingerprint: String,
    created_at: i64,
    expires_at: i64,
}

fn into_binding(row: SamlPersistentNameIdRow) -> QidResult<SamlPersistentNameIdBinding> {
    let binding = SamlPersistentNameIdBinding {
        lookup_key: row.lookup_key,
        realm_id: row.realm_id,
        sp_entity_id: row.sp_entity_id,
        name_id: row.name_id,
        user_id: row.user_id,
        session_id: row.session_id,
        pairwise_secret_fingerprint: row.pairwise_secret_fingerprint,
        created_at: row.created_at as u64,
        expires_at: row.expires_at as u64,
    };
    state::validate(&binding)?;
    Ok(binding)
}

#[async_trait]
impl SamlRepository for SqlRepository {
    async fn store_saml_persistent_name_id(
        &self,
        binding: &SamlPersistentNameIdBinding,
        now: u64,
    ) -> QidResult<()> {
        state::validate(binding)?;
        if binding.created_at != now {
            return Err(state::invalid());
        }
        let written = sqlx::query("INSERT INTO saml_persistent_name_ids (lookup_key, realm_id, sp_entity_id, name_id, user_id, session_id, pairwise_secret_fingerprint, created_at, expires_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) ON CONFLICT (lookup_key) DO UPDATE SET name_id = excluded.name_id, user_id = excluded.user_id, session_id = excluded.session_id, pairwise_secret_fingerprint = excluded.pairwise_secret_fingerprint, created_at = excluded.created_at, expires_at = excluded.expires_at WHERE saml_persistent_name_ids.realm_id = excluded.realm_id AND saml_persistent_name_ids.sp_entity_id = excluded.sp_entity_id AND saml_persistent_name_ids.name_id = excluded.name_id AND saml_persistent_name_ids.user_id = excluded.user_id AND saml_persistent_name_ids.session_id = excluded.session_id AND saml_persistent_name_ids.pairwise_secret_fingerprint = excluded.pairwise_secret_fingerprint")
            .bind(&binding.lookup_key)
            .bind(&binding.realm_id)
            .bind(&binding.sp_entity_id)
            .bind(&binding.name_id)
            .bind(&binding.user_id)
            .bind(&binding.session_id)
            .bind(&binding.pairwise_secret_fingerprint)
            .bind(now as i64)
            .bind(binding.expires_at as i64)
            .execute(&self.pool)
            .await
            .map_err(storage_to_qid_error)?
            .rows_affected();
        crate::ownership::ensure_upsert_applied(written, || {
            "SAML persistent NameID binding key belongs to another issuer".into()
        })
    }

    async fn get_saml_persistent_name_id(
        &self,
        realm: &RealmId,
        sp_entity_id: &str,
        lookup_key: &str,
        now: u64,
    ) -> QidResult<Option<SamlPersistentNameIdBinding>> {
        if now > i64::MAX as u64 {
            return Err(state::invalid());
        }
        let row: Option<SamlPersistentNameIdRow> = sqlx::query_as("SELECT lookup_key, realm_id, sp_entity_id, name_id, user_id, session_id, pairwise_secret_fingerprint, created_at, expires_at FROM saml_persistent_name_ids WHERE lookup_key = $1 AND realm_id = $2 AND sp_entity_id = $3 AND created_at <= $4 AND expires_at > $4")
            .bind(lookup_key)
            .bind(realm.as_str())
            .bind(sp_entity_id)
            .bind(now as i64)
            .fetch_optional(&self.pool)
            .await
            .map_err(storage_to_qid_error)?;
        row.map(into_binding).transpose()
    }

    async fn cleanup_expired_saml_persistent_name_ids(
        &self,
        now: u64,
        limit: u32,
    ) -> QidResult<u64> {
        state::validate_lookup(now, limit)?;
        let deleted = sqlx::query("DELETE FROM saml_persistent_name_ids WHERE lookup_key IN (SELECT lookup_key FROM saml_persistent_name_ids WHERE expires_at <= $1 ORDER BY expires_at, lookup_key LIMIT $2)")
            .bind(now as i64)
            .bind(i64::from(limit))
            .execute(&self.pool)
            .await
            .map_err(storage_to_qid_error)?
            .rows_affected();
        Ok(deleted)
    }
}
