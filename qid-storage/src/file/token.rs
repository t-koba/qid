use async_trait::async_trait;
use std::collections::BinaryHeap;

use super::*;

#[derive(Debug, Clone, Default)]
pub(super) struct SelectorExpiry {
    codes: BTreeSet<(u64, String)>,
    families: BTreeSet<(u64, String)>,
}

impl SelectorExpiry {
    fn add_code(&mut self, code: &AuthorizationCode) {
        if code.id_token_verified_claims.is_some() || code.userinfo_verified_claims.is_some() {
            self.codes.insert((code.expires_at, code.code_hash.clone()));
        }
    }
    pub(super) fn clear_code(&mut self, code: &mut AuthorizationCode) {
        if code.id_token_verified_claims.is_some() || code.userinfo_verified_claims.is_some() {
            code.id_token_verified_claims = None;
            code.userinfo_verified_claims = None;
            self.codes
                .remove(&(code.expires_at, code.code_hash.clone()));
        }
    }
    fn add_family(&mut self, family: &TokenFamily) {
        if family.userinfo_verified_claims.is_some()
            && let Some(t) = family.refresh_expires_at
        {
            self.families.insert((t, family.id.clone()));
        }
    }
    fn unindex(&mut self, family: &TokenFamily) {
        if family.userinfo_verified_claims.is_some()
            && let Some(t) = family.refresh_expires_at
        {
            self.families.remove(&(t, family.id.clone()));
        }
    }
    pub(super) fn clear_family(&mut self, family: &mut TokenFamily) {
        self.unindex(family);
        family.userinfo_verified_claims = None;
    }
    fn set_deadline(&mut self, family: &mut TokenFamily, deadline: Option<u64>) {
        self.unindex(family);
        family.refresh_expires_at = deadline;
        self.add_family(family);
    }
}

pub(super) fn bounded_expired_keys<'a, T: 'a>(
    rows: impl IntoIterator<Item = (&'a String, &'a T)>,
    now: u64,
    limit: u32,
    mut expiry: impl FnMut(&String, &T) -> QidResult<u64>,
) -> QidResult<Vec<String>> {
    let mut oldest = BinaryHeap::<(u64, String)>::with_capacity(limit as usize);
    for (id, row) in rows {
        let expires_at = expiry(id, row)?;
        if expires_at <= now {
            let candidate = (expires_at, id.clone());
            if oldest.len() < limit as usize {
                oldest.push(candidate);
            } else if oldest.peek().is_some_and(|last| candidate < *last) {
                oldest.pop();
                oldest.push(candidate);
            }
        }
    }
    let mut expired = oldest.into_vec();
    expired.sort_unstable();
    Ok(expired.into_iter().map(|(_, id)| id).collect())
}

impl Store {
    pub(super) fn index_selectors(&mut self) -> QidResult<()> {
        for code in self.authorization_codes.values() {
            crate::domain::validate_code_selectors(code)?;
            self.selectors.add_code(code);
        }
        for family in self.token_families.values() {
            crate::domain::validate_family_selector(family)?;
            self.selectors.add_family(family);
        }
        Ok(())
    }
}

impl FileRepository {
    async fn insert_authorization_code(
        &self,
        code: &AuthorizationCode,
        cimd: bool,
    ) -> QidResult<()> {
        crate::domain::validate_code_selectors(code)?;
        let mut store = self.store.write().await;
        if cimd != code.client_registration_id.is_none() {
            return Err(crate::ownership::incorrect_code_identity());
        }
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
        store.selectors.add_code(code);
        store
            .authorization_codes
            .insert(code.code_hash.clone(), code.clone());
        drop(store);
        self.save().await
    }

    async fn decide_device_authorization_grant(
        &self,
        user_code: &str,
        user_id: &str,
        decided_at: u64,
        approved: bool,
    ) -> QidResult<()> {
        let mut store = self.store.write().await;
        let snapshot = unique_match(
            store
                .device_authorization_grants
                .values()
                .filter(|grant| grant.user_code == user_code),
            "ambiguous device user code",
        )?
        .cloned()
        .ok_or(QidError::NotFound {
            resource: crate::domain::resource::DEVICE_AUTHORIZATION_GRANT.into(),
        })?;
        crate::domain::validate_device_grant_decision(&snapshot, decided_at)?;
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
        let grant = unique_match(
            store
                .device_authorization_grants
                .values_mut()
                .filter(|grant| grant.user_code == user_code),
            "ambiguous device user code",
        )?
        .ok_or(QidError::NotFound {
            resource: crate::domain::resource::DEVICE_AUTHORIZATION_GRANT.into(),
        })?;
        crate::domain::validate_device_grant_decision(grant, decided_at)?;
        grant.user_id = Some(user_id.to_string());
        if approved {
            grant.approved_at = Some(decided_at);
        } else {
            grant.denied_at = Some(decided_at);
        }
        drop(store);
        self.save().await
    }

    async fn decide_backchannel_authentication_grant(
        &self,
        auth_req_id_hash: &str,
        user_id: &str,
        decided_at: u64,
        approved: bool,
    ) -> QidResult<Option<ClientNotificationToken>> {
        let mut store = self.store.write().await;
        let grant = store
            .backchannel_authentication_grants
            .get_mut(auth_req_id_hash)
            .ok_or_else(|| QidError::NotFound {
                resource: "backchannel authentication grant".to_string(),
            })?;
        crate::domain::validate_backchannel_grant_decision(grant, decided_at)?;
        if approved {
            grant.user_id = Some(user_id.to_string());
            grant.approved_at = Some(decided_at);
        } else {
            grant.denied_at = Some(decided_at);
        }
        let notification_token = grant.client_notification_token.take();
        drop(store);
        self.save().await?;
        Ok(notification_token)
    }
}

#[async_trait]
impl TokenRepository for FileRepository {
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
                authorization_codes,
                token_families,
                ..
            } = &mut *store;
            let expired = |index: &BTreeSet<(u64, String)>| {
                index
                    .iter()
                    .take_while(|(t, _)| *t <= now)
                    .take(limit as usize)
                    .cloned()
                    .collect::<Vec<_>>()
            };
            let mut codes = Vec::new();
            for key in expired(&selectors.codes) {
                if let Some(code) = authorization_codes.get_mut(&key.1) {
                    codes.push((
                        key,
                        code.id_token_verified_claims.take(),
                        code.userinfo_verified_claims.take(),
                    ));
                }
            }
            let mut families = Vec::new();
            for key in expired(&selectors.families) {
                if let Some(family) = token_families.get_mut(&key.1) {
                    families.push((key, family.userinfo_verified_claims.take()));
                }
            }
            let count = (codes.len() + families.len()) as u64;
            if count == 0 {
                return Ok(0);
            }
            let result = repo.write_locked_store(&guard, &store).await;
            for (key, id_token, userinfo) in codes {
                if result.is_ok() {
                    store.selectors.codes.remove(&key);
                } else if let Some(code) = store.authorization_codes.get_mut(&key.1) {
                    code.id_token_verified_claims = id_token;
                    code.userinfo_verified_claims = userinfo;
                }
            }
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
        crate::ownership::validate_cimd_code(code)?;
        self.insert_authorization_code(code, true).await
    }
    async fn get_authorization_code(
        &self,
        code_hash: &str,
    ) -> QidResult<Option<AuthorizationCode>> {
        Ok(self.map_get(|s| s.authorization_codes.get(code_hash)).await)
    }

    async fn mark_authorization_code_used(&self, code: &AuthorizationCode) -> QidResult<()> {
        let mut store = self.store.write().await;
        let Store {
            selectors,
            authorization_codes,
            ..
        } = &mut *store;
        let stored = authorization_codes
            .get_mut(&code.code_hash)
            .filter(|stored| crate::domain::auth_code_owner_matches(stored, code))
            .ok_or_else(|| QidError::NotFound {
                resource: crate::domain::resource::authorization_code(&code.code_hash),
            })?;
        crate::domain::validate_authz_code_reuse(stored)?;
        stored.used = true;
        selectors.clear_code(stored);
        drop(store);
        self.save().await
    }

    async fn create_token_family(&self, family: &TokenFamily) -> QidResult<()> {
        crate::domain::validate_family_selector(family)?;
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
        refresh_expires_at: u64,
    ) -> QidResult<()> {
        crate::domain::refresh_deadline(refresh_expires_at)?;
        // Own persistence before validation/mutation, not just before the write:
        // no other save may snapshot tentative rotation fields before rollback.
        let save_guard = if self.flush_mode == FileFlushMode::Immediate {
            Some(self.save_lock.lock().await)
        } else {
            None
        };
        let mut store = self.store.write().await;
        let Store {
            selectors,
            token_families,
            ..
        } = &mut *store;
        let family = token_families
            .get_mut(id)
            .filter(|family| family.realm_id == realm_id)
            .ok_or_else(|| QidError::NotFound {
                resource: crate::domain::resource::token_family(id),
            })?;
        crate::domain::validate_token_family_rotation(family, expected_refresh_hash, refresh_hash)?;
        let previous_hash = family.current_refresh_hash.clone();
        let previous_deadline = family.refresh_expires_at;
        family.current_refresh_hash = refresh_hash.to_string();
        selectors.set_deadline(family, Some(refresh_expires_at));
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
            let Store {
                selectors,
                token_families,
                ..
            } = &mut *store;
            if let Some(family) = token_families.get_mut(id) {
                // Preserve concurrent revocation and other unrelated fields.
                family.current_refresh_hash = previous_hash;
                selectors.set_deadline(family, previous_deadline);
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
        let mut store = self.store.write().await;
        Self::client_registration_live(
            &store.clients,
            token.client_registration_id.as_deref(),
            &token.realm_id,
            &token.client_id,
        )?;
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

    async fn revoke_access_token(&self, jti: &str, realm_id: &str) -> QidResult<()> {
        self.map_write(|store| {
            if let Some(token) = store.access_tokens.get_mut(jti) {
                token.revoked |= token.realm_id == realm_id;
            }
        })
        .await
    }

    async fn store_par_request(&self, req: &ParRequest) -> QidResult<()> {
        let mut store = self.store.write().await;
        Self::client_registration_live(
            &store.clients,
            req.client_registration_id.as_deref(),
            &req.realm_id,
            &req.client_id,
        )?;
        insert::insert_new_record(&mut store.par_requests, req)?;
        drop(store);
        self.save().await
    }

    async fn get_par_request(&self, request_uri: &str) -> QidResult<Option<ParRequest>> {
        Ok(self
            .map_get(|store| store.par_requests.get(request_uri))
            .await)
    }

    async fn mark_par_request_used(&self, request_uri: &str) -> QidResult<()> {
        let mut store = self.store.write().await;
        let req = store.par_requests.get_mut(request_uri);
        let consumed = req.as_ref().is_some_and(|req| req.used);
        let req = crate::ownership::ensure_consumable(
            req,
            consumed,
            || crate::domain::resource::par_request(request_uri),
            crate::domain::conflict::par_request_consumed,
        )?;
        req.used = true;
        drop(store);
        self.save().await
    }

    async fn cleanup_expired_device_authorization_grants(
        &self,
        now: u64,
        limit: u32,
    ) -> QidResult<u64> {
        if !crate::domain::validate_cleanup_bound(now, limit)? {
            return Ok(0);
        }
        let repo = self.clone();
        tokio::spawn(async move {
            let save_guard = repo.save_lock.lock().await;
            let mut store = repo.store.write().await;
            let expired = bounded_expired_keys(
                store.device_authorization_grants.iter(),
                now,
                limit,
                |_, grant| Ok(grant.expires_at),
            )?;
            let removed: Vec<_> = expired
                .into_iter()
                .filter_map(|id| {
                    store
                        .device_authorization_grants
                        .remove(&id)
                        .map(|grant| (id, grant))
                })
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
                for (id, grant) in removed {
                    store.device_authorization_grants.insert(id, grant);
                }
                return Err(error);
            }
            Ok(deleted)
        })
        .await
        .map_err(|_| QidError::Internal {
            message: "device grant cleanup task failed".into(),
        })?
    }

    async fn store_device_authorization_grant(
        &self,
        grant: &DeviceAuthorizationGrant,
    ) -> QidResult<()> {
        let mut store = self.store.write().await;
        Self::client_registration_live(
            &store.clients,
            grant.client_registration_id.as_deref(),
            &grant.realm_id,
            &grant.client_id,
        )?;
        insert::insert_new_record(&mut store.device_authorization_grants, grant)?;
        drop(store);
        self.save().await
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
        Ok(unique_match(
            store
                .device_authorization_grants
                .values()
                .filter(|g| g.user_code == user_code),
            "ambiguous device user code",
        )?
        .cloned())
    }

    async fn approve_device_authorization_grant(
        &self,
        user_code: &str,
        user_id: &str,
        approved_at: u64,
    ) -> QidResult<()> {
        self.decide_device_authorization_grant(user_code, user_id, approved_at, true)
            .await
    }

    async fn deny_device_authorization_grant(
        &self,
        user_code: &str,
        user_id: &str,
        denied_at: u64,
    ) -> QidResult<()> {
        self.decide_device_authorization_grant(user_code, user_id, denied_at, false)
            .await
    }

    async fn record_device_authorization_poll(
        &self,
        device_code_hash: &str,
        polled_at: u64,
        poll_interval_seconds: u64,
    ) -> QidResult<()> {
        self.map_write(|s| {
            if let Some(grant) = s.device_authorization_grants.get_mut(device_code_hash) {
                grant.last_poll_at = Some(polled_at);
                grant.poll_interval_seconds = poll_interval_seconds;
            }
        })
        .await
    }

    async fn consume_device_authorization_grant(&self, device_code_hash: &str) -> QidResult<()> {
        let mut store = self.store.write().await;
        let grant = store.device_authorization_grants.get_mut(device_code_hash);
        let consumed = grant.as_ref().is_some_and(|grant| grant.consumed);
        let grant = crate::ownership::ensure_consumable(
            grant,
            consumed,
            || crate::domain::resource::device_authorization_grant(device_code_hash),
            crate::domain::conflict::device_grant_consumed,
        )?;
        grant.consumed = true;
        drop(store);
        self.save().await
    }

    async fn store_backchannel_authentication_grant(
        &self,
        grant: &BackchannelAuthenticationGrant,
    ) -> QidResult<()> {
        let mut store = self.store.write().await;
        Self::client_registration_live(
            &store.clients,
            grant.client_registration_id.as_deref(),
            &grant.realm_id,
            &grant.client_id,
        )?;
        insert::insert_new_record(&mut store.backchannel_authentication_grants, grant)?;
        drop(store);
        self.save().await
    }

    async fn get_backchannel_authentication_grant(
        &self,
        auth_req_id_hash: &str,
    ) -> QidResult<Option<BackchannelAuthenticationGrant>> {
        Ok(self
            .map_get(|s| s.backchannel_authentication_grants.get(auth_req_id_hash))
            .await)
    }

    async fn approve_backchannel_authentication_grant(
        &self,
        auth_req_id_hash: &str,
        user_id: &str,
        approved_at: u64,
    ) -> QidResult<Option<ClientNotificationToken>> {
        self.decide_backchannel_authentication_grant(auth_req_id_hash, user_id, approved_at, true)
            .await
    }

    async fn deny_backchannel_authentication_grant(
        &self,
        auth_req_id_hash: &str,
        user_id: &str,
        denied_at: u64,
    ) -> QidResult<Option<ClientNotificationToken>> {
        self.decide_backchannel_authentication_grant(auth_req_id_hash, user_id, denied_at, false)
            .await
    }

    async fn record_backchannel_authentication_poll(
        &self,
        auth_req_id_hash: &str,
        polled_at: u64,
        poll_interval_seconds: u64,
    ) -> QidResult<()> {
        self.map_write(|s| {
            if let Some(grant) = s
                .backchannel_authentication_grants
                .get_mut(auth_req_id_hash)
            {
                grant.last_poll_at = Some(polled_at);
                grant.poll_interval_seconds = poll_interval_seconds;
            }
        })
        .await
    }

    async fn consume_backchannel_authentication_grant(
        &self,
        auth_req_id_hash: &str,
    ) -> QidResult<()> {
        let mut store = self.store.write().await;
        let grant = store
            .backchannel_authentication_grants
            .get_mut(auth_req_id_hash);
        let consumed = grant.as_ref().is_some_and(|grant| grant.consumed);
        let grant = crate::ownership::ensure_consumable(
            grant,
            consumed,
            || crate::domain::resource::backchannel_authentication_grant(auth_req_id_hash),
            crate::domain::conflict::backchannel_grant_consumed,
        )?;
        grant.consumed = true;
        grant.client_notification_token = None;
        drop(store);
        self.save().await
    }

    async fn cleanup_expired_backchannel_authentication_grants(
        &self,
        now: u64,
        limit: u32,
    ) -> QidResult<u64> {
        if !crate::domain::validate_cleanup_bound(now, limit)? {
            return Ok(0);
        }
        let repo = self.clone();
        tokio::spawn(async move {
            let save_guard = repo.save_lock.lock().await;
            let mut store = repo.store.write().await;
            let expired = bounded_expired_keys(
                store.backchannel_authentication_grants.iter(),
                now,
                limit,
                |_, grant| Ok(grant.expires_at),
            )?;
            let removed: Vec<_> = expired
                .into_iter()
                .filter_map(|id| {
                    store
                        .backchannel_authentication_grants
                        .remove(&id)
                        .map(|grant| (id, grant))
                })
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
                for (id, grant) in removed {
                    store.backchannel_authentication_grants.insert(id, grant);
                }
                return Err(error);
            }
            Ok(deleted)
        })
        .await
        .map_err(|_| QidError::Internal {
            message: "CIBA grant cleanup task failed".into(),
        })?
    }
}
