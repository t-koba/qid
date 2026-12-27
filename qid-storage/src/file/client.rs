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
        let content = encode_store_document(store)?;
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
    async fn create_client_with_dcr_admission(
        &self,
        client: &Client,
        token_use: Option<DcrInitialAccessTokenUse>,
        open_registration_max_clients: Option<usize>,
    ) -> QidResult<()> {
        let Some(token_use) = token_use else {
            let Some(cap) = open_registration_max_clients else {
                return self.insert_new(client, |store| &mut store.clients).await;
            };
            let repo = self.clone();
            let client = client.clone();
            // A dropped HTTP request cannot cancel the write or its rollback.
            // The admission count and the insert share the save lock and the
            // store write lock, so concurrent registrations cannot both pass.
            return tokio::spawn(async move {
                let save_guard = repo.save_lock.lock().await;
                let mut store = repo.store.write().await;
                // As with the metered path, a client-id conflict takes
                // precedence over admission exhaustion.
                insert::validate_new_record(&store.clients, &client)?;
                let live = store
                    .clients
                    .values()
                    .filter(|existing| existing.realm_id == client.realm_id)
                    .count();
                if live >= cap {
                    return Err(QidError::Conflict {
                        message: crate::domain::conflict::open_registration_limit(
                            cap,
                            &client.realm_id,
                        ),
                    });
                }
                let id = client.id.clone();
                store.clients.insert(id.clone(), client);
                if let Err(error) = repo.persist_dcr_store(&save_guard, &store).await {
                    store.clients.remove(&id);
                    return Err(error);
                }
                Ok(())
            })
            .await
            .map_err(storage_task_failed)?;
        };
        let repo = self.clone();
        let client = client.clone();
        // A dropped HTTP request cannot cancel the write or its rollback.
        tokio::spawn(async move {
            let save_guard = repo.save_lock.lock().await;
            let mut store = repo.store.write().await;
            let expiry = token_use.live_expiry()?;
            let fingerprint = URL_SAFE_NO_PAD.encode(token_use.fingerprint);
            let previous = store.dcr_iat_uses.get(&fingerprint).cloned();
            let mut entry = previous.clone().unwrap_or(DcrIatUseEntry {
                expires_at: expiry,
                registrations: 0,
            });
            entry.expires_at = entry.expires_at.max(expiry);

            // As in SQL, a conflict takes precedence over quota exhaustion.
            // Both outcomes retain the max expiry without consuming a use.
            let outcome = match insert::validate_new_record(&store.clients, &client) {
                Ok(()) if entry.registrations >= token_use.limit.get() => {
                    Err(DcrInitialAccessTokenUse::exhausted())
                }
                outcome @ (Ok(()) | Err(QidError::Conflict { .. })) => outcome,
                Err(error) => return Err(error),
            };
            token_use.live_expiry()?;
            if outcome.is_ok() {
                entry.registrations += 1;
            }
            let state_changed = previous.as_ref() != Some(&entry);
            if state_changed {
                store.dcr_put(fingerprint.clone(), entry);
            }

            // Any persisted metered write can reclaim a bounded batch while
            // the server holds the exclusive lock, including first conflicts
            // that create retention-only rows.
            let mut expired = store.dcr_expired_batch(
                qid_core::util::now_seconds(),
                DcrInitialAccessTokenUse::OPPORTUNISTIC_CLEANUP_LIMIT as usize,
            );
            expired.retain(|(fp, _)| fp != &fingerprint);
            for (fp, _) in &expired {
                store.dcr_remove(fp);
            }
            if !state_changed && expired.is_empty() {
                return outcome;
            }

            let inserted = if outcome.is_ok() {
                let id = client.id.clone();
                store.clients.insert(id.clone(), client);
                Some(id)
            } else {
                None
            };
            if let Err(error) = repo.persist_dcr_store(&save_guard, &store).await {
                if let Some(id) = inserted {
                    store.clients.remove(&id);
                }
                if let Some(previous) = previous {
                    store.dcr_put(fingerprint, previous);
                } else {
                    store.dcr_remove(&fingerprint);
                }
                for (fp, entry) in expired {
                    store.dcr_put(fp, entry);
                }
                return Err(error);
            }
            outcome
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
            for (fingerprint, _) in &expired {
                store.dcr_remove(fingerprint);
            }
            if let Err(error) = repo.persist_dcr_store(&save_guard, &store).await {
                for (fingerprint, entry) in expired {
                    store.dcr_put(fingerprint, entry);
                }
                return Err(error);
            }
            Ok(expired.len() as u64)
        })
        .await
        .map_err(storage_task_failed)?
    }

    async fn update_client(&self, client: &Client) -> QidResult<()> {
        let client = client.clone();
        self.put_record(
            |s| &mut s.clients,
            move |store| {
                let incumbent = store
                    .clients
                    .get(&client.id)
                    .map(|stored| (stored.realm_id.as_str(), stored.client_id.as_str()))
                    .ok_or_else(|| QidError::NotFound {
                        resource: crate::domain::resource::client(&client.id),
                    })?;
                crate::ownership::ensure_same_binding(
                    Some(incumbent),
                    (client.realm_id.as_str(), client.client_id.as_str()),
                    crate::domain::conflict::client_other_identity,
                )?;
                Ok(Some((client.id.clone(), client)))
            },
        )
        .await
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

    async fn count_clients(&self, realm_id: &RealmId) -> QidResult<u64> {
        let store = self.store.read().await;
        Ok(store
            .clients
            .values()
            .filter(|client| client.realm_id == realm_id.0)
            .count() as u64)
    }

    async fn delete_client(&self, realm_id: &RealmId, id: &str) -> QidResult<()> {
        let (realm_id, id) = (realm_id.clone(), id.to_owned());
        let immediate = self.flush_mode == FileFlushMode::Immediate;
        self.commit_change(move |store| {
            let id = id.as_str();
            // Grants name the public client id, not the record ID. Take the
            // binding from the registration being removed so a missing or
            // foreign delete cannot end another client's grants.
            let client_id = store
                .clients
                .get(id)
                .filter(|client| client.realm_id.as_str() == realm_id.as_str())
                .map(|client| client.client_id.clone());
            let Some(client_id) = client_id else {
                return Ok(((), None));
            };
            // Cascading deletion changes multiple maps and selector indexes.
            let before = immediate.then(|| store.clone());
            // Revocation is monotonic; records stay for audit history and
            // other realms and clients keep their grants.
            for family in store.token_families.values_mut() {
                if family.realm_id == realm_id.as_str() && family.client_id == client_id {
                    family.revoked = true;
                    store.selectors.clear_family(family);
                }
            }
            for token in store.access_tokens.values_mut() {
                // CIMD tokens belong to the document, not this registration.
                token.revoked |= token.realm_id == realm_id.as_str()
                    && token.client_id == client_id
                    && token.client_registration_id.as_deref() == Some(id);
            }
            for code in store.authorization_codes.values_mut() {
                if code.realm_id == realm_id.as_str() && code.client_id == client_id {
                    crate::domain::invalidate_authorization_code(code);
                }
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
            Ok((
                (),
                Some(move |store: &mut Store, ()| {
                    if let Some(before) = before {
                        *store = before;
                    }
                }),
            ))
        })
        .await
    }
}
