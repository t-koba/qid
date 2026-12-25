use super::*;
use crate::{OidcContinuationRepository, oidc_continuation as state};
use async_trait::async_trait;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct StoredContinuation {
    record: OidcAuthorizationContinuation,
    consumed: bool,
}

impl FileRepository {
    // Persist under the save lock before returning success. The detached task
    // completes even if the caller is cancelled; a failed write rolls back state.
    async fn mutate_oidc_continuation<F>(
        &self,
        f: F,
    ) -> QidResult<Option<OidcAuthorizationContinuation>>
    where
        F: FnOnce(
                &mut HashMap<String, StoredContinuation>,
            ) -> QidResult<Option<OidcAuthorizationContinuation>>
            + Send
            + 'static,
    {
        let repo = self.clone();
        tokio::spawn(async move {
            let save_guard = repo.save_lock.lock().await;
            let mut store = repo.store.write().await;
            let before = store.oidc_continuations.clone();
            let result = f(&mut store.oidc_continuations)?;
            if result.is_some() {
                let written = async {
                    let content = encode_store_document(&store)?;
                    repo.write_store_content_locked(&save_guard, &content).await
                }
                .await;
                if let Err(error) = written {
                    store.oidc_continuations = before;
                    return Err(error);
                }
            }
            Ok(result)
        })
        .await
        .map_err(|_| QidError::Internal {
            message: "OIDC continuation storage task failed".into(),
        })?
    }
}

#[async_trait]
impl OidcContinuationRepository for FileRepository {
    async fn create_oidc_continuation(
        &self,
        record: &OidcAuthorizationContinuation,
        now: u64,
    ) -> QidResult<()> {
        state::validate_creation(record, now)?;
        let record = record.clone();
        self.mutate_oidc_continuation(move |rows| {
            reject_duplicate_id(rows.contains_key(&record.id), || {
                crate::domain::conflict::oidc_continuation()
            })?;
            rows.insert(
                record.id.clone(),
                StoredContinuation {
                    record: record.clone(),
                    consumed: false,
                },
            );
            Ok(Some(record))
        })
        .await?;
        Ok(())
    }

    async fn consume_oidc_continuation(
        &self,
        realm: &RealmId,
        user: &str,
        client: &str,
        id: &str,
        browser_binding_sha256: &[u8; 32],
        now: u64,
    ) -> QidResult<Option<OidcAuthorizationContinuation>> {
        state::ensure_storable_timestamp(now)?;
        let (realm, user, client, id, binding) = (
            realm.0.clone(),
            user.to_owned(),
            client.to_owned(),
            id.to_owned(),
            *browser_binding_sha256,
        );
        self.mutate_oidc_continuation(move |rows| {
            let Some(row) = rows.get_mut(&id) else {
                return Ok(None);
            };
            let c = &row.record;
            state::validate(c)?;
            let attempt = state::Consumption {
                id: &id,
                realm_id: &realm,
                user_id: &user,
                client_id: &client,
                browser_binding_sha256: &binding,
                now,
            };
            if !state::is_consumable(c, row.consumed, &attempt) {
                return Ok(None);
            }
            row.consumed = true;
            Ok(Some(c.clone()))
        })
        .await
    }

    async fn cleanup_expired_oidc_continuations(&self, now: u64, limit: u32) -> QidResult<u64> {
        state::validate_cleanup(now, limit)?;
        let repo = self.clone();
        tokio::spawn(async move {
            let save_guard = repo.save_lock.lock().await;
            let mut store = repo.store.write().await;
            let expired = super::token::bounded_expired_keys(
                store.oidc_continuations.iter(),
                now,
                limit,
                |id, row| {
                    state::validate(&row.record)?;
                    if row.record.id != *id {
                        return Err(state::invalid());
                    }
                    Ok(row.record.expires_at)
                },
            )?;
            let removed: Vec<_> = expired
                .into_iter()
                .filter_map(|id| store.oidc_continuations.remove(&id).map(|row| (id, row)))
                .collect();
            let deleted = removed.len() as u64;
            if deleted == 0 {
                return Ok(0);
            }
            let written = async {
                let content = encode_store_document(&store)?;
                repo.write_store_content_locked(&save_guard, &content).await
            }
            .await;
            if let Err(error) = written {
                for (id, row) in removed {
                    store.oidc_continuations.insert(id, row);
                }
                return Err(error);
            }
            Ok(deleted)
        })
        .await
        .map_err(|_| QidError::Internal {
            message: "OIDC continuation cleanup task failed".into(),
        })?
    }
}
