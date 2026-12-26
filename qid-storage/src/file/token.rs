use async_trait::async_trait;
use std::collections::BinaryHeap;

use super::*;

#[derive(Debug, Clone, Default)]
pub(super) struct SelectorExpiry {
    families: BTreeSet<(u64, String)>,
}

impl SelectorExpiry {
    fn add_family(&mut self, family: &TokenFamily) {
        if family.userinfo_verified_claims.is_some() {
            self.families
                .insert((family.refresh_expires_at, family.id.clone()));
        }
    }
    pub(super) fn clear_family(&mut self, family: &mut TokenFamily) {
        if family.userinfo_verified_claims.take().is_some() {
            self.families
                .remove(&(family.refresh_expires_at, family.id.clone()));
        }
    }
}

fn bounded_expired_keys<'a, T: 'a>(
    rows: impl IntoIterator<Item = (&'a String, &'a T)>,
    now: u64,
    limit: u32,
    mut expiry: impl FnMut(&String, &T) -> QidResult<u64>,
) -> QidResult<Vec<String>> {
    let mut oldest = BinaryHeap::<(u64, &String)>::new();
    for (id, row) in rows {
        let expires_at = expiry(id, row)?;
        if expires_at <= now {
            let candidate = (expires_at, id);
            if oldest.len() < limit as usize {
                oldest.push(candidate);
            } else if oldest.peek().is_some_and(|last| candidate < *last) {
                oldest.pop();
                oldest.push(candidate);
            }
        }
    }
    Ok(oldest.into_iter().map(|(_, id)| id.clone()).collect())
}

impl FileRepository {
    // Finish the write or restore the removed rows under both locks, even if
    // the caller drops its future. Only the selected batch needs rollback space.
    pub(super) async fn cleanup_expired_rows<T: Send + 'static>(
        &self,
        now: u64,
        limit: u32,
        rows: fn(&mut Store) -> &mut HashMap<String, T>,
        expiry: fn(&String, &T) -> QidResult<u64>,
    ) -> QidResult<u64> {
        self.remove_batch(
            now,
            limit,
            rows,
            move |store| bounded_expired_keys(rows(store).iter(), now, limit, expiry),
            |_, _| {},
        )
        .await
    }

    async fn remove_batch<T: Send + 'static>(
        &self,
        now: u64,
        limit: u32,
        rows: fn(&mut Store) -> &mut HashMap<String, T>,
        select: impl FnOnce(&mut Store) -> QidResult<Vec<String>> + Send + 'static,
        committed: fn(&mut Store, T),
    ) -> QidResult<u64> {
        if !crate::domain::validate_cleanup_bound(now, limit)? {
            return Ok(0);
        }
        let repo = self.clone();
        tokio::spawn(async move {
            let save_guard = repo.save_lock.lock().await;
            let mut store = repo.store.write().await;
            let expired = select(&mut store)?;
            let map = rows(&mut store);
            if expired.is_empty() {
                return Ok(0);
            }
            let removed: Vec<_> = expired
                .into_iter()
                .filter_map(|id| map.remove_entry(&id))
                .collect();
            let written = async {
                let content = encode_store_document(&store)?;
                repo.write_store_content_locked(&save_guard, &content).await
            }
            .await;
            if let Err(error) = written {
                rows(&mut store).extend(removed);
                return Err(error);
            }
            let count = removed.len() as u64;
            for (_, row) in removed {
                committed(&mut store, row);
            }
            Ok(count)
        })
        .await
        .map_err(|_| QidError::Internal {
            message: "protocol cleanup task failed".into(),
        })?
    }
}

impl Store {
    pub(super) fn index_selectors(&mut self) -> QidResult<()> {
        for (hash, code) in &self.authorization_codes {
            if hash != &code.code_hash {
                return Err(QidError::Config {
                    message: "invalid stored authorization code binding".into(),
                });
            }
            crate::domain::validate_authorization_code(code)?;
        }
        for (id, family) in &self.token_families {
            if id != &family.id {
                return Err(QidError::Config {
                    message: "invalid stored token family binding".into(),
                });
            }
            crate::domain::validate_token_family(family)?;
            self.selectors.add_family(family);
        }
        Ok(())
    }
}

impl FileRepository {
    // Keep tentative changes private until persistence or rollback, even if
    // the request is cancelled. A read-only outcome has no undo operation.
    async fn commit_grant<T, U>(
        &self,
        change: impl FnOnce(&mut Store) -> QidResult<(T, Option<U>)> + Send + 'static,
    ) -> QidResult<T>
    where
        T: Send + 'static,
        U: FnOnce(&mut Store, T) + Send + 'static,
    {
        let repo = self.clone();
        tokio::spawn(async move {
            let guard = match repo.flush_mode {
                FileFlushMode::Immediate => Some(repo.save_lock.lock().await),
                FileFlushMode::Interval(_) => None,
            };
            let mut store = repo.store.write().await;
            let (result, undo) = change(&mut store)?;
            if let Some(undo) = undo
                && let Err(error) = repo.persist_account_store(guard.as_ref(), &store).await
            {
                undo(&mut store, result);
                return Err(error);
            }
            Ok(result)
        })
        .await
        .map_err(|error| QidError::Internal {
            message: format!("grant persistence failed: {error}"),
        })?
    }

    async fn insert_authorization_code(
        &self,
        code: &AuthorizationCode,
        cimd: bool,
    ) -> QidResult<()> {
        crate::ownership::validate_code_creation(code, cimd)?;
        let code = code.clone();
        self.commit_grant(move |store| {
            if cimd {
                if store
                    .clients
                    .values()
                    .any(|c| c.realm_id == code.realm_id && c.client_id == code.client_id)
                {
                    return Err(crate::ownership::cimd_client_registered());
                }
            } else {
                Self::client_registration_live(
                    &store.clients,
                    code.client_registration_id.as_deref(),
                    &code.realm_id,
                    &code.client_id,
                )?;
            }
            if store.authorization_codes.contains_key(&code.code_hash) {
                return Err(QidError::Storage {
                    message: format!("duplicate code {}", code.code_hash),
                });
            }
            let hash = code.code_hash.clone();
            store.authorization_codes.insert(hash.clone(), code);
            Ok((
                (),
                Some(move |store: &mut Store, ()| {
                    store.authorization_codes.remove(&hash);
                }),
            ))
        })
        .await
    }
}

#[async_trait]
impl TokenRepository for FileRepository {
    async fn cleanup_expired_sessions(&self, now: u64, limit: u32) -> QidResult<u64> {
        self.cleanup_expired_rows(
            now,
            limit,
            |s| &mut s.sessions,
            |_, session| Ok(session.absolute_expires_at.saturating_add(1)),
        )
        .await
    }

    async fn cleanup_expired_token_families(&self, now: u64, limit: u32) -> QidResult<u64> {
        self.remove_batch(
            now,
            limit,
            |s| &mut s.token_families,
            move |store| {
                let linked: std::collections::HashSet<_> = store
                    .access_tokens
                    .values()
                    .filter_map(|token| token.family_id.as_ref())
                    .collect();
                let candidates = store.token_families.iter().filter(|(id, family)| {
                    !linked.contains(*id)
                        && !family
                            .session_id
                            .as_ref()
                            .is_some_and(|sid| store.sessions.contains_key(sid))
                });
                bounded_expired_keys(candidates, now, limit, |_, family| {
                    Ok(family.refresh_expires_at)
                })
            },
            |store, mut family| store.selectors.clear_family(&mut family),
        )
        .await
    }

    async fn cleanup_expired_authorization_codes(&self, now: u64, limit: u32) -> QidResult<u64> {
        self.cleanup_expired_rows(
            now,
            limit,
            |store| &mut store.authorization_codes,
            |_, row| Ok(row.expires_at),
        )
        .await
    }

    async fn cleanup_expired_verified_claims_selectors(
        &self,
        now: u64,
        limit: u32,
    ) -> QidResult<u64> {
        crate::oidc_continuation::validate_cleanup(now, limit)?;
        let repo = self.clone();
        tokio::spawn(async move {
            // Wait for rotation rollback; keep both locks until persistence or restoration.
            let guard = repo.save_lock.lock().await;
            let mut store = repo.store.write().await;
            let Store {
                selectors,
                token_families,
                ..
            } = &mut *store;
            let mut families = Vec::new();
            for key in selectors
                .families
                .iter()
                .take_while(|(t, _)| *t <= now)
                .take(limit as usize)
            {
                if let Some(family) = token_families.get_mut(&key.1) {
                    families.push((key.clone(), family.userinfo_verified_claims.take()));
                }
            }
            let count = families.len() as u64;
            if count == 0 {
                return Ok(0);
            }
            let result = repo.write_locked_store(&guard, &store).await;
            for (key, userinfo) in families {
                if result.is_ok() {
                    store.selectors.families.remove(&key);
                } else if let Some(family) = store.token_families.get_mut(&key.1) {
                    family.userinfo_verified_claims = userinfo;
                }
            }
            result.map(|()| count)
        })
        .await
        .map_err(|_| QidError::Internal {
            message: "selector cleanup task failed".into(),
        })?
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
        Ok(self.map_get(|s| s.authorization_codes.get(code_hash)).await)
    }

    async fn mark_authorization_code_used(
        &self,
        code: &AuthorizationCode,
        now: u64,
    ) -> QidResult<()> {
        let code = code.clone();
        self.commit_grant(move |store| {
            let stored = store
                .authorization_codes
                .get_mut(&code.code_hash)
                .filter(|stored| crate::domain::auth_code_owner_matches(stored, &code))
                .ok_or_else(|| QidError::NotFound {
                    resource: crate::domain::resource::authorization_code(&code.code_hash),
                })?;
            crate::domain::check_code_spend(stored, now)?;
            let (id_token, userinfo) = crate::domain::invalidate_authorization_code(stored);
            Ok((
                (),
                Some(move |store: &mut Store, ()| {
                    if let Some(stored) = store.authorization_codes.get_mut(&code.code_hash) {
                        stored.used = false;
                        stored.id_token_verified_claims = id_token;
                        stored.userinfo_verified_claims = userinfo;
                    }
                }),
            ))
        })
        .await
    }

    async fn create_token_family(&self, family: &TokenFamily) -> QidResult<()> {
        crate::domain::validate_token_family(family)?;
        // Serialize creation with immediate rotations so a pending rollback
        // completes before the duplicate check and no incumbent is replaced.
        let save_guard = if self.flush_mode == FileFlushMode::Immediate {
            Some(self.save_lock.lock().await)
        } else {
            None
        };
        let mut store = self.store.write().await;
        if let Some(session_id) = family.session_id.as_deref()
            && !store.sessions.get(session_id).is_some_and(|session| {
                session.realm_id == family.realm_id
                    && session.user_id == family.user_id
                    && !session.revoked
            })
        {
            return Err(QidError::Conflict {
                message: crate::domain::conflict::browser_session_not_active(),
            });
        }
        Self::client_registration_live(
            &store.clients,
            family.client_registration_id.as_deref(),
            &family.realm_id,
            &family.client_id,
        )?;
        if store.token_families.contains_key(&family.id) {
            return Err(QidError::Storage {
                message: format!("duplicate family {}", family.id),
            });
        }
        store.selectors.add_family(family);
        store
            .token_families
            .insert(family.id.clone(), family.clone());
        drop(store);
        match save_guard {
            Some(guard) => self.flush_store_locked(&guard).await,
            None => self.save().await,
        }
    }

    async fn get_token_family(&self, id: &str) -> QidResult<Option<TokenFamily>> {
        Ok(self.map_get(|store| store.token_families.get(id)).await)
    }

    async fn update_token_family_refresh_hash(
        &self,
        id: &str,
        realm_id: &str,
        expected_refresh_hash: &str,
        refresh_hash: &str,
    ) -> QidResult<()> {
        // Own persistence before validation/mutation, not just before the write:
        // no other save may snapshot the tentative hash before rollback.
        let save_guard = if self.flush_mode == FileFlushMode::Immediate {
            Some(self.save_lock.lock().await)
        } else {
            None
        };
        let mut store = self.store.write().await;
        let family = store
            .token_families
            .get_mut(id)
            .filter(|family| family.realm_id == realm_id)
            .ok_or_else(|| QidError::NotFound {
                resource: crate::domain::resource::token_family(id),
            })?;
        crate::domain::validate_token_family_rotation(family, expected_refresh_hash, refresh_hash)?;
        let previous_hash =
            std::mem::replace(&mut family.current_refresh_hash, refresh_hash.to_string());
        drop(store);
        #[cfg(test)]
        {
            let hook = self.rotation_hook.lock().unwrap().take();
            if let Some(hook) = hook {
                hook.run().await;
            }
        }
        let Some(save_guard) = save_guard else {
            // Interval mode only marks dirty; background flush errors do not
            // undo an accepted in-memory rotation.
            return self.save().await;
        };
        // Handle returned errors while still owning save_lock. This does not
        // provide cancellation safety or hide tentative fields from readers.
        if let Err(save_err) = self.flush_store_locked(&save_guard).await {
            let mut store = self.store.write().await;
            if let Some(family) = store.token_families.get_mut(id) {
                // Preserve concurrent revocation and other unrelated fields.
                family.current_refresh_hash = previous_hash;
            }
            return Err(save_err);
        }
        Ok(())
    }

    async fn revoke_token_family(&self, id: &str, realm_id: &str) -> QidResult<()> {
        self.map_write(|store| {
            if let Some(family) = store.token_families.get_mut(id)
                && family.realm_id == realm_id
            {
                family.revoked = true;
                store.selectors.clear_family(family);
            }
        })
        .await
    }

    async fn list_token_families(
        &self,
        realm_id: &str,
        user_id: Option<&str>,
        client_id: Option<&str>,
    ) -> QidResult<Vec<TokenFamily>> {
        let store = self.store.read().await;
        let mut families: Vec<TokenFamily> = store
            .token_families
            .values()
            .filter(|f| {
                f.realm_id == realm_id
                    && user_id.is_none_or(|uid| f.user_id == uid)
                    && client_id.is_none_or(|cid| f.client_id == cid)
            })
            .cloned()
            .collect();
        families.sort_by_key(|f| std::cmp::Reverse(f.issued_at));
        Ok(families)
    }

    async fn list_token_families_for_session(
        &self,
        realm_id: &str,
        session_id: &str,
    ) -> QidResult<Vec<TokenFamily>> {
        let store = self.store.read().await;
        let mut families: Vec<TokenFamily> = store
            .token_families
            .values()
            .filter(|family| {
                family.realm_id == realm_id && family.session_id.as_deref() == Some(session_id)
            })
            .cloned()
            .collect();
        families.sort_by_key(|f| std::cmp::Reverse(f.issued_at));
        Ok(families)
    }

    async fn create_access_token(&self, token: &AccessToken) -> QidResult<()> {
        crate::domain::validate_access_token_times(token)?;
        let mut store = self.store.write().await;
        Self::client_registration_live(
            &store.clients,
            token.client_registration_id.as_deref(),
            &token.realm_id,
            &token.client_id,
        )?;
        if token
            .family_id
            .as_ref()
            .is_some_and(|id| !store.token_families.contains_key(id))
        {
            return Err(QidError::Storage {
                message: "access token family not found".into(),
            });
        }
        if store.access_tokens.contains_key(&token.jti) {
            return Err(QidError::Storage {
                message: format!("duplicate token {}", token.jti),
            });
        }
        store.access_tokens.insert(token.jti.clone(), token.clone());
        drop(store);
        self.save().await
    }

    async fn get_access_token(&self, jti: &str) -> QidResult<Option<AccessToken>> {
        Ok(self.map_get(|store| store.access_tokens.get(jti)).await)
    }

    async fn cleanup_expired_access_tokens(&self, now: u64, limit: u32) -> QidResult<u64> {
        self.cleanup_expired_rows(
            now,
            limit,
            |store| &mut store.access_tokens,
            |_, row| Ok(row.expires_at),
        )
        .await
    }

    async fn revoke_access_token(&self, jti: &str, realm_id: &str) -> QidResult<()> {
        self.map_write(|store| {
            if let Some(token) = store.access_tokens.get_mut(jti) {
                token.revoked |= token.realm_id == realm_id;
            }
        })
        .await
    }

    async fn store_par_request(&self, req: &ParRequest) -> QidResult<()> {
        crate::domain::validate_par(req)?;
        let registration_id = req.client_registration_id.clone();
        let realm_id = req.realm_id.clone();
        let client_id = req.client_id.clone();
        self.insert_new_checked(
            req,
            |store| &mut store.par_requests,
            move |store| {
                Self::client_registration_live(
                    &store.clients,
                    registration_id.as_deref(),
                    &realm_id,
                    &client_id,
                )
            },
        )
        .await
    }

    async fn get_par_request(&self, request_uri: &str) -> QidResult<Option<ParRequest>> {
        Ok(self
            .map_get(|store| store.par_requests.get(request_uri))
            .await)
    }

    async fn mark_par_request_used(&self, request_uri: &str, now: u64) -> QidResult<()> {
        let uri = request_uri.to_owned();
        self.commit_grant(move |store| {
            crate::domain::consume_par(store.par_requests.get_mut(&uri), &uri, now)?;
            Ok((
                (),
                Some(move |store: &mut Store, _| {
                    if let Some(req) = store.par_requests.get_mut(&uri) {
                        req.used = false;
                    }
                }),
            ))
        })
        .await
    }

    async fn cleanup_expired_par_requests(&self, now: u64, limit: u32) -> QidResult<u64> {
        self.cleanup_expired_rows(
            now,
            limit,
            |store| &mut store.par_requests,
            |_, row| Ok(row.expires_at),
        )
        .await
    }

    async fn cleanup_expired_device_authorization_grants(
        &self,
        now: u64,
        limit: u32,
    ) -> QidResult<u64> {
        self.cleanup_expired_rows(
            now,
            limit,
            |store| &mut store.device_authorization_grants,
            |_, row| Ok(row.expires_at),
        )
        .await
    }

    async fn store_device_authorization_grant(
        &self,
        grant: &DeviceAuthorizationGrant,
    ) -> QidResult<()> {
        crate::domain::GrantState::from(grant).validate()?;
        let registration_id = grant.client_registration_id.clone();
        let realm_id = grant.realm_id.clone();
        let client_id = grant.client_id.clone();
        self.insert_new_checked(
            grant,
            |store| &mut store.device_authorization_grants,
            move |store| {
                Self::client_registration_live(
                    &store.clients,
                    registration_id.as_deref(),
                    &realm_id,
                    &client_id,
                )
            },
        )
        .await
    }

    async fn get_device_authorization_grant(
        &self,
        device_code_hash: &str,
    ) -> QidResult<Option<DeviceAuthorizationGrant>> {
        Ok(self
            .map_get(|s| s.device_authorization_grants.get(device_code_hash))
            .await)
    }

    async fn get_device_authorization_grant_by_user_code(
        &self,
        user_code: &str,
    ) -> QidResult<Option<DeviceAuthorizationGrant>> {
        let store = self.store.read().await;
        Ok(store
            .device_authorization_grants
            .values()
            .find(|g| g.user_code == user_code)
            .cloned())
    }

    async fn decide_device_authorization_grant(
        &self,
        hash: &str,
        user_code: &str,
        user_id: &str,
        decided_at: u64,
        approved: bool,
    ) -> QidResult<()> {
        let hash = hash.to_owned();
        let code = user_code.to_owned();
        let user = user_id.to_owned();
        self.commit_grant(move |store| {
            let snapshot = crate::domain::pending_device(
                store.device_authorization_grants.get(&hash),
                &code,
                decided_at,
            )?;
            if !snapshot
                .client_registration_id
                .as_deref()
                .filter(|id| !id.is_empty())
                .and_then(|id| store.clients.get(id))
                .is_some_and(|client| {
                    client.realm_id == snapshot.realm_id && client.client_id == snapshot.client_id
                })
            {
                return Err(crate::ownership::client_registration_conflict(
                    snapshot.client_registration_id.as_deref(),
                    &snapshot.client_id,
                    &snapshot.realm_id,
                ));
            }
            let grant = store
                .device_authorization_grants
                .get_mut(&hash)
                .ok_or_else(|| QidError::Internal {
                    message: "inconsistent device grant key".into(),
                })?;
            grant.user_id = Some(user);
            grant.approved_at = approved.then_some(decided_at);
            grant.denied_at = (!approved).then_some(decided_at);
            Ok((
                (),
                Some(move |store: &mut Store, _| {
                    if let Some(grant) = store.device_authorization_grants.get_mut(&hash) {
                        grant.user_id = None;
                        grant.approved_at = None;
                        grant.denied_at = None;
                    }
                }),
            ))
        })
        .await
    }

    async fn record_pending_poll(
        &self,
        target: crate::GrantKey,
        now: u64,
    ) -> QidResult<crate::PollOutcome> {
        self.commit_grant(move |store| {
            let Some((last, interval)) = store.pending_poll(&target, now) else {
                return Ok((crate::PollOutcome::Pending, None));
            };
            let previous = (*last, *interval);
            let (at, next, outcome) = crate::domain::next_poll(*last, *interval, now)?;
            *last = Some(at);
            *interval = next;
            Ok((
                outcome,
                Some(move |store: &mut Store, _| {
                    if let Some((last, interval)) = store.pending_poll(&target, now) {
                        (*last, *interval) = previous;
                    }
                }),
            ))
        })
        .await
    }

    async fn consume_approved_grant(
        &self,
        target: crate::GrantKey,
        user: &str,
        now: u64,
    ) -> QidResult<()> {
        let user = user.to_owned();
        self.commit_grant(move |store| {
            let state = match &target {
                crate::GrantKey::Device(hash) => {
                    store.device_authorization_grants.get(hash).map(Into::into)
                }
                crate::GrantKey::Backchannel(hash) => store
                    .backchannel_authentication_grants
                    .get(hash)
                    .map(Into::into),
            };
            target.check_redemption(state, &user, now)?;
            let previous = store.set_consumed(&target, true, None);
            Ok((
                (),
                Some(move |store: &mut Store, _| {
                    store.set_consumed(&target, false, previous);
                }),
            ))
        })
        .await
    }

    async fn store_backchannel_authentication_grant(
        &self,
        grant: &BackchannelAuthenticationGrant,
    ) -> QidResult<()> {
        crate::domain::GrantState::from(grant).validate()?;
        let registration_id = grant.client_registration_id.clone();
        let realm_id = grant.realm_id.clone();
        let client_id = grant.client_id.clone();
        self.insert_new_checked(
            grant,
            |store| &mut store.backchannel_authentication_grants,
            move |store| {
                Self::client_registration_live(
                    &store.clients,
                    registration_id.as_deref(),
                    &realm_id,
                    &client_id,
                )
            },
        )
        .await
    }

    async fn get_backchannel_authentication_grant(
        &self,
        auth_req_id_hash: &str,
    ) -> QidResult<Option<BackchannelAuthenticationGrant>> {
        Ok(self
            .map_get(|s| s.backchannel_authentication_grants.get(auth_req_id_hash))
            .await)
    }

    async fn decide_backchannel_authentication_grant(
        &self,
        auth_req_id_hash: &str,
        user_id: &str,
        decided_at: u64,
        approved: bool,
    ) -> QidResult<Option<ClientNotificationToken>> {
        let hash = auth_req_id_hash.to_owned();
        let user = user_id.to_owned();
        self.commit_grant(move |store| {
            let token = crate::domain::decide_backchannel(
                store.backchannel_authentication_grants.get_mut(&hash),
                &user,
                decided_at,
                approved,
            )?;
            Ok((
                token,
                Some(move |store: &mut Store, token| {
                    if let Some(grant) = store.backchannel_authentication_grants.get_mut(&hash) {
                        grant.approved_at = None;
                        grant.denied_at = None;
                        grant.client_notification_token = token;
                    }
                }),
            ))
        })
        .await
    }

    async fn cleanup_expired_backchannel_authentication_grants(
        &self,
        now: u64,
        limit: u32,
    ) -> QidResult<u64> {
        self.cleanup_expired_rows(
            now,
            limit,
            |store| &mut store.backchannel_authentication_grants,
            |_, row| Ok(row.expires_at),
        )
        .await
    }
}

impl Store {
    fn set_consumed(
        &mut self,
        target: &crate::GrantKey,
        consumed: bool,
        token: Option<ClientNotificationToken>,
    ) -> Option<ClientNotificationToken> {
        match target {
            crate::GrantKey::Device(hash) => {
                self.device_authorization_grants.get_mut(hash)?.consumed = consumed;
                None
            }
            crate::GrantKey::Backchannel(hash) => {
                let grant = self.backchannel_authentication_grants.get_mut(hash)?;
                grant.consumed = consumed;
                std::mem::replace(&mut grant.client_notification_token, token)
            }
        }
    }

    fn pending_poll(
        &mut self,
        target: &crate::GrantKey,
        now: u64,
    ) -> Option<(&mut Option<u64>, &mut u64)> {
        match target {
            crate::GrantKey::Device(hash) => self
                .device_authorization_grants
                .get_mut(hash)
                .filter(|g| crate::domain::GrantState::from(&**g).pending(now))
                .map(|g| (&mut g.last_poll_at, &mut g.poll_interval_seconds)),
            crate::GrantKey::Backchannel(hash) => self
                .backchannel_authentication_grants
                .get_mut(hash)
                .filter(|g| crate::domain::GrantState::from(&**g).pending(now))
                .map(|g| (&mut g.last_poll_at, &mut g.poll_interval_seconds)),
        }
    }
}
