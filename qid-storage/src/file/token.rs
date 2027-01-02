use async_trait::async_trait;
use std::collections::BinaryHeap;

use super::*;

enum AuthorizationCodeClaimUndo {
    Code {
        hash: String,
        code: AuthorizationCode,
    },
    Family {
        id: String,
        family: TokenFamily,
        access_tokens: Vec<(String, AccessToken)>,
    },
    AccessToken {
        jti: String,
        token: AccessToken,
    },
}

impl AuthorizationCodeClaimUndo {
    fn restore(self, store: &mut Store) {
        match self {
            Self::Code { hash, code } => {
                store.authorization_codes.insert(hash, code);
            }
            Self::Family {
                id,
                family,
                access_tokens,
            } => {
                store.selectors.add_family(&family);
                store.token_families.insert(id, family);
                for (jti, token) in access_tokens {
                    store.access_tokens.insert(jti, token);
                }
            }
            Self::AccessToken { jti, token } => {
                store.access_tokens.insert(jti, token);
            }
        }
    }
}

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
    fn insert_access_token(
        clients: &HashMap<String, Client>,
        access_tokens: &mut HashMap<String, AccessToken>,
        token: AccessToken,
    ) -> QidResult<String> {
        Self::client_registration_live(
            clients,
            token.client_registration_id.as_deref(),
            &token.realm_id,
            &token.client_id,
        )?;
        if access_tokens.contains_key(&token.jti) {
            return Err(QidError::Storage {
                message: format!("duplicate token {}", token.jti),
            });
        }
        let jti = token.jti.clone();
        access_tokens.insert(jti.clone(), token);
        Ok(jti)
    }

    async fn insert_authorization_code(
        &self,
        code: &AuthorizationCode,
        cimd: bool,
    ) -> QidResult<()> {
        crate::ownership::validate_code_creation(code, cimd)?;
        let code = code.clone();
        self.commit_change(move |store| {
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
        self.commit_change(move |store| {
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

    async fn claim_authorization_code(
        &self,
        code: &AuthorizationCode,
        now: u64,
    ) -> QidResult<AuthorizationCodeClaimResult> {
        let code = code.clone();
        self.commit_change(move |store| {
            let stored = store
                .authorization_codes
                .get(&code.code_hash)
                .filter(|stored| crate::domain::auth_code_owner_matches(stored, &code))
                .ok_or_else(|| QidError::NotFound {
                    resource: crate::domain::resource::authorization_code(&code.code_hash),
                })?;
            if !stored.is_live_at(now) {
                return Err(QidError::Unauthorized {
                    message: "invalid code".into(),
                });
            }
            let (used, redemption, before) =
                (stored.used, stored.redemption.clone(), stored.clone());
            let (result, undo) = if !used {
                let stored = store
                    .authorization_codes
                    .get_mut(&code.code_hash)
                    .ok_or_else(|| QidError::Storage {
                        message: "authorization code disappeared during claim".into(),
                    })?;
                stored.used = true;
                stored.id_token_verified_claims = None;
                stored.userinfo_verified_claims = None;
                stored.redemption = Some(AuthorizationCodeRedemption::Pending {
                    replay_seen: false,
                });
                (
                    AuthorizationCodeClaimResult::Claimed,
                    Some(AuthorizationCodeClaimUndo::Code {
                        hash: code.code_hash.clone(),
                        code: before,
                    }),
                )
            } else {
                match redemption {
                    Some(AuthorizationCodeRedemption::Pending {
                        replay_seen: false,
                    }) => {
                        store
                            .authorization_codes
                            .get_mut(&code.code_hash)
                            .ok_or_else(|| QidError::Storage {
                                message: "authorization code disappeared during replay claim".into(),
                            })?
                            .redemption = Some(AuthorizationCodeRedemption::Pending {
                            replay_seen: true,
                        });
                        (
                            AuthorizationCodeClaimResult::Replayed,
                            Some(AuthorizationCodeClaimUndo::Code {
                                hash: code.code_hash.clone(),
                                code: before,
                            }),
                        )
                    }
                    Some(AuthorizationCodeRedemption::Pending { replay_seen: true }) | None => {
                        (AuthorizationCodeClaimResult::Replayed, None)
                    }
                    Some(AuthorizationCodeRedemption::TokenFamily { id }) => {
                        let Some(family) = store.token_families.get(&id).cloned() else {
                            return Ok((AuthorizationCodeClaimResult::Replayed, None));
                        };
                        if family.realm_id != code.realm_id
                            || family.user_id != code.user_id
                            || family.client_id != code.client_id
                            || family.client_registration_id != code.client_registration_id
                        {
                            return Err(QidError::Storage {
                                message: "authorization code family target has a different owner".into(),
                            });
                        }
                        let access_before: Vec<_> = store
                            .access_tokens
                            .iter()
                            .filter(|(_, token)| token.family_id.as_deref() == Some(id.as_str()))
                            .map(|(jti, token)| {
                                if token.realm_id != code.realm_id
                                    || token.user_id != code.user_id
                                    || token.client_id != code.client_id
                                    || token.client_registration_id != code.client_registration_id
                                {
                                    return Err(QidError::Storage {
                                        message: "authorization code family access token has a different owner".into(),
                                    });
                                }
                                Ok((jti.clone(), token.clone()))
                            })
                            .collect::<QidResult<Vec<_>>>()?;
                        let family_changed = !family.revoked || family.userinfo_verified_claims.is_some();
                        let access_changed = access_before.iter().any(|(_, token)| !token.revoked);
                        if !family_changed && !access_changed {
                            (AuthorizationCodeClaimResult::Replayed, None)
                        } else {
                            let family_row = store.token_families.get_mut(&id).ok_or_else(|| {
                                QidError::Storage {
                                    message: "authorization code family disappeared during replay".into(),
                                }
                            })?;
                            family_row.revoked = true;
                            store.selectors.clear_family(family_row);
                            let mut revoked_access = Vec::new();
                            for (jti, token) in access_before {
                                if !token.revoked {
                                    let stored = store.access_tokens.get_mut(&jti).ok_or_else(|| {
                                        QidError::Storage {
                                            message: "authorization code family access token disappeared during replay".into(),
                                        }
                                    })?;
                                    stored.revoked = true;
                                    revoked_access.push((jti, token));
                                }
                            }
                            (
                                AuthorizationCodeClaimResult::Replayed,
                                Some(AuthorizationCodeClaimUndo::Family {
                                    id,
                                    family,
                                    access_tokens: revoked_access,
                                }),
                            )
                        }
                    }
                    Some(AuthorizationCodeRedemption::AccessToken { jti }) => {
                        let Some(token) = store.access_tokens.get(&jti).cloned() else {
                            return Ok((AuthorizationCodeClaimResult::Replayed, None));
                        };
                        if token.realm_id != code.realm_id
                            || token.user_id != code.user_id
                            || token.client_id != code.client_id
                            || token.client_registration_id != code.client_registration_id
                            || token.family_id.is_some()
                        {
                            return Err(QidError::Storage {
                                message: "authorization code access token target has a different owner".into(),
                            });
                        }
                        if token.revoked {
                            (AuthorizationCodeClaimResult::Replayed, None)
                        } else {
                            store
                                .access_tokens
                                .get_mut(&jti)
                                .ok_or_else(|| QidError::Storage {
                                    message: "authorization code access token disappeared during replay".into(),
                                })?
                                .revoked = true;
                            (
                                AuthorizationCodeClaimResult::Replayed,
                                Some(AuthorizationCodeClaimUndo::AccessToken { jti, token }),
                            )
                        }
                    }
                }
            };
            Ok((
                result,
                undo.map(|undo| move |store: &mut Store, _| undo.restore(store)),
            ))
        })
        .await
    }

    async fn create_token_family_for_authorization_code(
        &self,
        code: &AuthorizationCode,
        family: &TokenFamily,
        initial: &AccessToken,
    ) -> QidResult<()> {
        crate::domain::validate_token_family(family)?;
        crate::domain::validate_family_access(family, initial)?;
        let code = code.clone();
        let family = family.clone();
        let initial = initial.clone();
        self.commit_change(move |store| {
            let stored = store
                .authorization_codes
                .get(&code.code_hash)
                .filter(|stored| crate::domain::auth_code_owner_matches(stored, &code))
                .ok_or_else(|| QidError::NotFound {
                    resource: crate::domain::resource::authorization_code(&code.code_hash),
                })?;
            if !stored.is_live_at(qid_core::util::now_seconds())
                || !stored.used
                || stored.redemption
                    != Some(AuthorizationCodeRedemption::Pending { replay_seen: false })
            {
                return Err(QidError::Conflict {
                    message: "authorization code was replayed while issuing tokens".into(),
                });
            }
            if family.realm_id != code.realm_id
                || family.user_id != code.user_id
                || family.client_id != code.client_id
                || family.client_registration_id != code.client_registration_id
            {
                return Err(QidError::Storage {
                    message: "authorization code family target has a different owner".into(),
                });
            }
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
            let access_jti =
                Self::insert_access_token(&store.clients, &mut store.access_tokens, initial)?;
            let family_id = family.id.clone();
            let code_hash = code.code_hash.clone();
            let code_before = stored.clone();
            store.selectors.add_family(&family);
            store.token_families.insert(family_id.clone(), family);
            store
                .authorization_codes
                .get_mut(&code_hash)
                .ok_or_else(|| QidError::Storage {
                    message: "authorization code disappeared during family issuance".into(),
                })?
                .redemption = Some(AuthorizationCodeRedemption::TokenFamily {
                id: family_id.clone(),
            });
            Ok((
                (),
                Some(move |store: &mut Store, ()| {
                    if let Some(mut removed) = store.token_families.remove(&family_id) {
                        store.selectors.clear_family(&mut removed);
                    }
                    store.access_tokens.remove(&access_jti);
                    store.authorization_codes.insert(code_hash, code_before);
                }),
            ))
        })
        .await
    }

    async fn create_access_token_for_authorization_code(
        &self,
        code: &AuthorizationCode,
        token: &AccessToken,
    ) -> QidResult<()> {
        crate::domain::validate_access_token_times(token)?;
        let code = code.clone();
        let token = token.clone();
        self.commit_change(move |store| {
            let stored = store
                .authorization_codes
                .get(&code.code_hash)
                .filter(|stored| crate::domain::auth_code_owner_matches(stored, &code))
                .ok_or_else(|| QidError::NotFound {
                    resource: crate::domain::resource::authorization_code(&code.code_hash),
                })?;
            if !stored.is_live_at(qid_core::util::now_seconds())
                || !stored.used
                || stored.redemption
                    != Some(AuthorizationCodeRedemption::Pending { replay_seen: false })
            {
                return Err(QidError::Conflict {
                    message: "authorization code was replayed while issuing tokens".into(),
                });
            }
            if token.family_id.is_some()
                || token.realm_id != code.realm_id
                || token.user_id != code.user_id
                || token.client_id != code.client_id
                || token.client_registration_id != code.client_registration_id
            {
                return Err(QidError::Storage {
                    message: "authorization code access token target has a different owner".into(),
                });
            }
            let access_jti =
                Self::insert_access_token(&store.clients, &mut store.access_tokens, token)?;
            let code_hash = code.code_hash.clone();
            let code_before = stored.clone();
            store
                .authorization_codes
                .get_mut(&code_hash)
                .ok_or_else(|| QidError::Storage {
                    message: "authorization code disappeared during access-token issuance".into(),
                })?
                .redemption = Some(AuthorizationCodeRedemption::AccessToken {
                jti: access_jti.clone(),
            });
            Ok((
                (),
                Some(move |store: &mut Store, ()| {
                    store.access_tokens.remove(&access_jti);
                    store.authorization_codes.insert(code_hash, code_before);
                }),
            ))
        })
        .await
    }

    async fn create_token_family(
        &self,
        family: &TokenFamily,
        initial: Option<&AccessToken>,
    ) -> QidResult<()> {
        crate::domain::validate_token_family(family)?;
        if let Some(token) = initial {
            crate::domain::validate_family_access(family, token)?;
        }
        let family = family.clone();
        let initial = initial.cloned();
        self.commit_change(move |store| {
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
            let jti = initial
                .map(|token| {
                    Self::insert_access_token(&store.clients, &mut store.access_tokens, token)
                })
                .transpose()?;
            let id = family.id.clone();
            store.selectors.add_family(&family);
            store.token_families.insert(id.clone(), family);
            Ok((
                (),
                Some(move |store: &mut Store, ()| {
                    if let Some(jti) = jti {
                        store.access_tokens.remove(&jti);
                    }
                    if let Some(mut removed) = store.token_families.remove(&id) {
                        store.selectors.clear_family(&mut removed);
                    }
                }),
            ))
        })
        .await
    }

    async fn get_token_family(&self, id: &str) -> QidResult<Option<TokenFamily>> {
        Ok(self.map_get(|store| store.token_families.get(id)).await)
    }

    async fn rotate_refresh_token(
        &self,
        token: &AccessToken,
        expected_refresh_hash: &str,
        refresh_hash: &str,
    ) -> QidResult<()> {
        let id = crate::domain::access_family_id(token)?.to_owned();
        let token = token.clone();
        let expected = expected_refresh_hash.to_owned();
        let next = refresh_hash.to_owned();
        self.commit_change(move |store| {
            let family = crate::domain::validate_token_family_rotation(
                store.token_families.get_mut(&id),
                &token,
                &expected,
                &next,
            )?;
            let jti = Self::insert_access_token(&store.clients, &mut store.access_tokens, token)?;
            family.current_refresh_hash = next;
            Ok((
                (),
                Some(move |store: &mut Store, ()| {
                    store.access_tokens.remove(&jti);
                    if let Some(family) = store.token_families.get_mut(&id) {
                        family.current_refresh_hash = expected;
                    }
                }),
            ))
        })
        .await
    }

    async fn revoke_token_family(&self, id: &str, realm_id: &str) -> QidResult<()> {
        let (id, realm_id) = (id.to_owned(), realm_id.to_owned());
        self.commit_change(move |store| {
            let Some(family) = store
                .token_families
                .get_mut(&id)
                .filter(|f| f.realm_id == realm_id)
            else {
                return Ok(((), None));
            };
            let before = family.clone();
            family.revoked = true;
            store.selectors.clear_family(family);
            let revoked_access: Vec<_> = store
                .access_tokens
                .iter_mut()
                .filter(|(_, token)| {
                    token.family_id.as_deref() == Some(id.as_str())
                        && token.realm_id == realm_id
                        && !token.revoked
                })
                .map(|(jti, token)| {
                    let old = token.clone();
                    token.revoked = true;
                    (jti.clone(), old)
                })
                .collect();
            Ok((
                (),
                Some(move |store: &mut Store, ()| {
                    store.selectors.add_family(&before);
                    store.token_families.insert(id, before);
                    for (jti, token) in revoked_access {
                        store.access_tokens.insert(jti, token);
                    }
                }),
            ))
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
        let token = token.clone();
        self.commit_change(move |store| {
            if let Some(family_id) = token.family_id.as_deref() {
                let Some(family) = store.token_families.get(family_id) else {
                    return Err(QidError::Storage {
                        message: "access token family not found".into(),
                    });
                };
                if family.realm_id != token.realm_id || family.revoked {
                    return Err(QidError::Conflict {
                        message: "access token family is not active".into(),
                    });
                }
            }
            let jti = Self::insert_access_token(&store.clients, &mut store.access_tokens, token)?;
            Ok((
                (),
                Some(move |store: &mut Store, ()| {
                    store.access_tokens.remove(&jti);
                }),
            ))
        })
        .await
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
        let (jti, realm_id) = (jti.to_owned(), realm_id.to_owned());
        self.commit_change(move |store| {
            let Some(token) = store
                .access_tokens
                .get_mut(&jti)
                .filter(|t| t.realm_id == realm_id && !t.revoked)
            else {
                return Ok(((), None));
            };
            token.revoked = true;
            Ok((
                (),
                Some(move |store: &mut Store, ()| {
                    if let Some(token) = store.access_tokens.get_mut(&jti) {
                        token.revoked = false;
                    }
                }),
            ))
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
        self.commit_change(move |store| {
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
        self.commit_change(move |store| {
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
        self.commit_change(move |store| {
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
        self.commit_change(move |store| {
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
        self.commit_change(move |store| {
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
