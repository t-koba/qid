use async_trait::async_trait;

use super::*;
use crate::{SamlRepository, saml as state};

#[async_trait]
impl SamlRepository for FileRepository {
    async fn store_saml_persistent_name_id(
        &self,
        binding: &SamlPersistentNameIdBinding,
        now: u64,
    ) -> QidResult<()> {
        state::validate(binding)?;
        if binding.created_at != now {
            return Err(state::invalid());
        }
        let mut store = self.store.write().await;
        let existing = store.saml_persistent_name_ids.get(&binding.lookup_key);
        // session_id and expires_at are mutable binding state: a later live
        // session for the same user and SP refreshes the incumbent row.
        let same_owner = existing.is_some_and(|row| {
            row.realm_id == binding.realm_id
                && row.sp_entity_id == binding.sp_entity_id
                && row.name_id == binding.name_id
                && row.user_id == binding.user_id
                && row.pairwise_secret_fingerprint == binding.pairwise_secret_fingerprint
        });
        if existing.is_some() && !same_owner {
            return Err(QidError::Conflict {
                message: "SAML persistent NameID binding key belongs to another issuer".into(),
            });
        }
        store
            .saml_persistent_name_ids
            .insert(binding.lookup_key.clone(), binding.clone());
        drop(store);
        self.save().await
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
        let store = self.store.read().await;
        Ok(store
            .saml_persistent_name_ids
            .get(lookup_key)
            .filter(|row| {
                state::validate(row).is_ok()
                    && row.realm_id == realm.0
                    && row.sp_entity_id == sp_entity_id
                    && row.created_at <= now
                    && row.expires_at > now
            })
            .cloned())
    }

    async fn cleanup_expired_saml_persistent_name_ids(
        &self,
        now: u64,
        limit: u32,
    ) -> QidResult<u64> {
        state::validate_lookup(now, limit)?;
        let mut store = self.store.write().await;
        let mut expired: Vec<_> = store
            .saml_persistent_name_ids
            .iter()
            .filter(|(_, row)| row.expires_at <= now)
            .map(|(key, _)| key.clone())
            .collect();
        expired.sort_unstable();
        expired.truncate(limit as usize);
        let removed = expired
            .into_iter()
            .filter_map(|key| store.saml_persistent_name_ids.remove(&key).map(|_| key))
            .count() as u64;
        drop(store);
        if removed > 0 {
            self.save().await?;
        }
        Ok(removed)
    }
}
