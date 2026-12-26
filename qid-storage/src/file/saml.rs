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
        state::validate_write(binding, now)?;
        self.put_record(
            |s| &mut s.saml_persistent_name_ids,
            |store| {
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
                        message: crate::domain::conflict::saml_name_id_binding_other_issuer(),
                    });
                }
                Ok(Some((binding.lookup_key.clone(), binding.clone())))
            },
        )
        .await
    }

    async fn get_saml_persistent_name_id(
        &self,
        realm: &RealmId,
        sp_entity_id: &str,
        lookup_key: &str,
        now: u64,
    ) -> QidResult<Option<SamlPersistentNameIdBinding>> {
        state::ensure_storable_timestamp(now)?;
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
        self.commit_change(|store| {
            let mut expired: Vec<(u64, String)> = store
                .saml_persistent_name_ids
                .iter()
                .filter(|(_, row)| row.expires_at <= now)
                .map(|(key, row)| (row.expires_at, key.clone()))
                .collect();
            expired.sort_unstable();
            expired.truncate(limit as usize);
            if expired.is_empty() {
                return Ok((0, None));
            }
            let removed: Vec<_> = expired
                .into_iter()
                .filter_map(|(_, key)| store.saml_persistent_name_ids.remove_entry(&key))
                .collect();
            Ok((
                removed.len() as u64,
                Some(move |store: &mut Store, _| store.saml_persistent_name_ids.extend(removed)),
            ))
        })
        .await
    }
}
