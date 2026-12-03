use async_trait::async_trait;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};

use super::*;
use crate::DcrInitialAccessTokenUse;

impl FileRepository {
    // Persist metered client creation and cleanup before releasing the store lock,
    // including in interval mode. A failed write can still be undone in memory.
    async fn persist_dcr_store(
        &self,
        save_guard: &tokio::sync::MutexGuard<'_, ()>,
        store: &Store,
    ) -> QidResult<()> {
        let content = serde_json::to_string(store).map_err(|e| QidError::Internal {
            message: format!("failed to serialize store: {e}"),
        })?;
        self.write_store_content_locked(save_guard, &content).await
    }
}

fn storage_task_failed(error: tokio::task::JoinError) -> QidError {
    QidError::Internal {
        message: format!("DCR storage task failed: {error}"),
    }
}

#[async_trait]
impl ClientRepository for FileRepository {
    async fn create_client_with_dcr_iat_use(
        &self,
        client: &Client,
        token_use: Option<DcrInitialAccessTokenUse>,
    ) -> QidResult<()> {
        let Some(token_use) = token_use else {
            return self.insert_new(client, |store| &mut store.clients).await;
        };
        let repo = self.clone();
        let client = client.clone();
        // A dropped HTTP request cannot cancel the write or its rollback.
        tokio::spawn(async move {
            let save_guard = repo.save_lock.lock().await;
            let mut store = repo.store.write().await;
            let expiry = token_use.live_expiry()?;
            let fingerprint = URL_SAFE_NO_PAD.encode(token_use.fingerprint);
            let limit = token_use.limit.get();
            // The fingerprint alone is the quota key; expiry is mutable retention
            // metadata holding the max observed valid exp. Look up by fingerprint
            // (O(1)) and keep the expiry index for bounded cleanup (O(log n));
            // never scan all usage rows per registration.
            let existing = store.dcr_iat_uses.get(&fingerprint).cloned();
            if let Some(entry) = existing {
                let old_expiry = entry.expires_at;
                let old_count = entry.registrations;
                let extended = store.dcr_extend(&fingerprint, expiry);
                // A conflicting valid token still extends the row's expiry without
                // consuming a registration; conflicts take precedence over
                // exhaustion so a duplicate client reports `Conflict`.
                if let Err(conflict) = insert::validate_new_record(&store.clients, &client) {
                    if extended
                        && let Err(error) = repo.persist_dcr_store(&save_guard, &store).await
                    {
                        store.dcr_restore(&fingerprint, old_expiry, old_count);
                        return Err(error);
                    }
                    return Err(conflict);
                }
                if old_count >= limit {
                    // A valid exhausted token still extends the row's expiry
                    // without consuming a registration. Persist the extension
                    // when it moved; otherwise there is nothing to write.
                    if extended
                        && let Err(error) = repo.persist_dcr_store(&save_guard, &store).await
                    {
                        // Roll the expiry back; the count never moved.
                        store.dcr_restore(&fingerprint, old_expiry, old_count);
                        return Err(error);
                    }
                    return Err(DcrInitialAccessTokenUse::exhausted());
                }
                // Success: increment atomically with the client insert. The
                // expiry already holds the max, so only the count moves here.
                if let Some(current) = store.dcr_iat_uses.get_mut(&fingerprint) {
                    current.registrations = old_count + 1;
                }
                // Bounded opportunistic reclamation for the live file store: the
                // worker cannot open the store while the server holds its exclusive
                // lock, so reclaim expired counters here within the already-open
                // repository. This piggybacks on the single serialization below;
                // the scheduled `push-cleanup` command remains for idle cleanup.
                let now = qid_core::util::now_seconds();
                let opportunistic = store.dcr_expired_batch(
                    now,
                    DcrInitialAccessTokenUse::OPPORTUNISTIC_CLEANUP_LIMIT as usize,
                );
                for (_, expired_fingerprint, _) in &opportunistic {
                    // Never reclaim the row this registration just extended.
                    if expired_fingerprint == &fingerprint {
                        continue;
                    }
                    store.dcr_remove(expired_fingerprint);
                }
                // Filter the just-extended row out of the rollback set.
                let opportunistic: Vec<(u64, String, u32)> = opportunistic
                    .into_iter()
                    .filter(|(_, fp, _)| fp != &fingerprint)
                    .collect();
                let id = client.id.clone();
                store.clients.insert(id.clone(), client);
                if let Err(error) = repo.persist_dcr_store(&save_guard, &store).await {
                    store.clients.remove(&id);
                    store.dcr_restore(&fingerprint, old_expiry, old_count);
                    for (expired_at, expired_fingerprint, count) in opportunistic {
                        store.dcr_iat_uses.insert(
                            expired_fingerprint.clone(),
                            DcrIatUseEntry {
                                expires_at: expired_at,
                                registrations: count,
                            },
                        );
                        store
                            .dcr_iat_expiries
                            .insert((expired_at, expired_fingerprint));
                    }
                    return Err(error);
                }
                Ok(())
            } else {
                // No row yet: a client conflict creates nothing. New rows are
                // created only with a successfully committed registration.
                insert::validate_new_record(&store.clients, &client)?;
                store.dcr_iat_uses.insert(
                    fingerprint.clone(),
                    DcrIatUseEntry {
                        expires_at: expiry,
                        registrations: 1,
                    },
                );
                store.dcr_iat_expiries.insert((expiry, fingerprint.clone()));
                let now = qid_core::util::now_seconds();
                let opportunistic = store.dcr_expired_batch(
                    now,
                    DcrInitialAccessTokenUse::OPPORTUNISTIC_CLEANUP_LIMIT as usize,
                );
                // The fresh row expires in the future, so it never appears in
                // the expired batch; still filter defensively.
                let opportunistic: Vec<(u64, String, u32)> = opportunistic
                    .into_iter()
                    .filter(|(_, fp, _)| fp != &fingerprint)
                    .collect();
                for (_, expired_fingerprint, _) in &opportunistic {
                    store.dcr_remove(expired_fingerprint);
                }
                let id = client.id.clone();
                store.clients.insert(id.clone(), client);
                if let Err(error) = repo.persist_dcr_store(&save_guard, &store).await {
                    store.clients.remove(&id);
                    store.dcr_remove(&fingerprint);
                    for (expired_at, expired_fingerprint, count) in opportunistic {
                        store.dcr_iat_uses.insert(
                            expired_fingerprint.clone(),
                            DcrIatUseEntry {
                                expires_at: expired_at,
                                registrations: count,
                            },
                        );
                        store
                            .dcr_iat_expiries
                            .insert((expired_at, expired_fingerprint));
                    }
                    return Err(error);
                }
                Ok(())
            }
        })
        .await
        .map_err(storage_task_failed)?
    }

    async fn cleanup_expired_dcr_iat_uses(&self, now: u64, limit: u32) -> QidResult<u64> {
        DcrInitialAccessTokenUse::validate_cleanup_limit(limit)?;
        let repo = self.clone();
        tokio::spawn(async move {
            let save_guard = repo.save_lock.lock().await;
            let mut store = repo.store.write().await;
            let expired = store.dcr_expired_batch(now, limit as usize);
            if expired.is_empty() {
                return Ok(0);
            }
            for (_, fingerprint, _) in &expired {
                store.dcr_remove(fingerprint);
            }
            if let Err(error) = repo.persist_dcr_store(&save_guard, &store).await {
                for (expiry, fingerprint, count) in expired {
                    store.dcr_iat_uses.insert(
                        fingerprint.clone(),
                        DcrIatUseEntry {
                            expires_at: expiry,
                            registrations: count,
                        },
                    );
                    store.dcr_iat_expiries.insert((expiry, fingerprint));
                }
                return Err(error);
            }
            Ok(expired.len() as u64)
        })
        .await
        .map_err(storage_task_failed)?
    }

    async fn update_client(&self, client: &Client) -> QidResult<()> {
        let mut store = self.store.write().await;
        let incumbent = store
            .clients
            .get(&client.id)
            .map(|stored| (stored.realm_id.clone(), stored.client_id.clone()))
            .ok_or_else(|| QidError::NotFound {
                resource: format!("client {}", client.id),
            })?;
        crate::ownership::ensure_same_binding(
            Some((incumbent.0.as_str(), incumbent.1.as_str())),
            (client.realm_id.as_str(), client.client_id.as_str()),
            || "client ID belongs to another identity".to_string(),
        )?;
        store.clients.insert(client.id.clone(), client.clone());
        drop(store);
        self.save().await
    }

    async fn get_client_by_client_id(
        &self,
        realm_id: &RealmId,
        client_id: &str,
    ) -> QidResult<Option<Client>> {
        let store = self.store.read().await;
        super::unique_match(
            store
                .clients
                .values()
                .filter(|client| client.realm_id == realm_id.0 && client.client_id == client_id)
                .cloned(),
            "client identity is ambiguous",
        )
    }

    async fn find_clients_by_client_id(
        &self,
        realm_ids: &[RealmId],
        client_id: &str,
    ) -> QidResult<Vec<Client>> {
        let store = self.store.read().await;
        Ok(store
            .clients
            .values()
            .filter(|c| c.client_id == client_id && realm_ids.iter().any(|r| r.0 == c.realm_id))
            .cloned()
            .collect())
    }

    async fn list_clients_page(
        &self,
        realm_id: &RealmId,
        offset: usize,
        limit: usize,
    ) -> QidResult<Vec<Client>> {
        let store = self.store.read().await;
        let mut clients: Vec<_> = store
            .clients
            .values()
            .filter(|c| c.realm_id == realm_id.0)
            .cloned()
            .collect();
        clients.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(clients.into_iter().skip(offset).take(limit).collect())
    }

    async fn delete_client(&self, realm_id: &RealmId, id: &str) -> QidResult<()> {
        self.map_write(|store| {
            // Grants name the public client id, not the record ID. Take the
            // binding from the registration being removed so a missing or
            // foreign delete cannot end another client's grants.
            let client_id = store
                .clients
                .get(id)
                .filter(|client| client.realm_id.as_str() == realm_id.as_str())
                .map(|client| client.client_id.clone());
            if let Some(client_id) = client_id {
                // Revocation is monotonic; records stay for audit history and
                // other realms and clients keep their grants.
                for family in store.token_families.values_mut() {
                    family.revoked |=
                        family.realm_id == realm_id.as_str() && family.client_id == client_id;
                }
                for token in store.access_tokens.values_mut() {
                    token.revoked |=
                        token.realm_id == realm_id.as_str() && token.client_id == client_id;
                }
                for code in store.authorization_codes.values_mut() {
                    code.used |= code.realm_id == realm_id.as_str() && code.client_id == client_id;
                }
                for grant in store.device_authorization_grants.values_mut() {
                    grant.consumed |=
                        grant.realm_id == realm_id.as_str() && grant.client_id == client_id;
                }
                for grant in store.backchannel_authentication_grants.values_mut() {
                    grant.consumed |=
                        grant.realm_id == realm_id.as_str() && grant.client_id == client_id;
                }
                for par in store.par_requests.values_mut() {
                    par.used |= par.realm_id == realm_id.as_str() && par.client_id == client_id;
                }
                store.clients.remove(id);
            }
        })
        .await
    }
}
