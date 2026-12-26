use async_trait::async_trait;

use super::*;

#[async_trait]
impl UserRepository for FileRepository {
    async fn create_user(&self, user: &User) -> QidResult<()> {
        let mut store = self.store.write().await;
        store.validate_new_user(user)?;
        store.put_user(user.clone());
        drop(store);
        self.save().await
    }

    async fn get_user_by_id(&self, id: &str) -> QidResult<Option<User>> {
        Ok(self.map_get(|store| store.users.get(id)).await)
    }

    async fn get_user_by_id_in_realm(
        &self,
        realm_id: &RealmId,
        id: &str,
    ) -> QidResult<Option<User>> {
        Ok(self
            .get_user_by_id(id)
            .await?
            .filter(|user| user.realm_id == realm_id.0))
    }

    async fn get_user_by_email(&self, realm_id: &RealmId, email: &str) -> QidResult<Option<User>> {
        let store = self.store.read().await;
        let owner = store.user_index.owner(realm_id.as_str(), email);
        Ok(owner.and_then(|key| store.users.get(key)).cloned())
    }

    async fn list_user_ids_after(
        &self,
        realm_id: &RealmId,
        after_id: Option<&str>,
        limit: usize,
    ) -> QidResult<Vec<String>> {
        let store = self.store.read().await;
        Ok(store
            .user_index
            .page(realm_id.as_str(), after_id, limit, false))
    }

    async fn list_user_emails_after(
        &self,
        realm_id: &RealmId,
        after_id: Option<&str>,
        limit: usize,
    ) -> QidResult<Vec<String>> {
        let store = self.store.read().await;
        Ok(store
            .user_index
            .page(realm_id.as_str(), after_id, limit, true))
    }

    async fn list_users_page(
        &self,
        realm_id: &RealmId,
        offset: usize,
        limit: usize,
    ) -> QidResult<Vec<User>> {
        let store = self.store.read().await;
        Ok(store
            .users
            .values()
            .filter(|record| record.realm_id == realm_id.0)
            .skip(offset)
            .take(limit)
            .cloned()
            .collect())
    }

    async fn delete_user(&self, id: &str, realm: Option<&str>) -> QidResult<()> {
        let guard = match self.flush_mode {
            FileFlushMode::Immediate => Some(self.save_lock.clone().lock_owned().await),
            FileFlushMode::Interval(_) => None,
        };
        let mut store = self.store.clone().write_owned().await;
        if realm.is_some_and(|realm| store.users.get(id).is_none_or(|u| u.realm_id != realm)) {
            return Err(QidError::NotFound {
                resource: crate::domain::resource::user(id),
            });
        }
        let users = std::collections::HashSet::from([id.to_owned()]);
        if let Some(guard) = guard {
            let mut candidate = store.clone();
            candidate.remove_auth_state(&users, None);
            let repo = self.clone();
            tokio::spawn(async move { repo.persist_candidate(&guard, &mut store, candidate).await })
                .await
                .map_err(|_| QidError::Internal {
                    message: "user deletion task failed".into(),
                })?
        } else {
            store.remove_auth_state(&users, None);
            self.dirty.store(true, Ordering::Release);
            Ok(())
        }
    }

    async fn update_user(
        &self,
        realm: &str,
        id: &str,
        patch: crate::UserPatch,
    ) -> QidResult<(User, User)> {
        let repo = self.clone();
        let realm = realm.to_owned();
        let id = id.to_owned();
        tokio::spawn(async move {
            let guard = match repo.flush_mode {
                FileFlushMode::Immediate => Some(repo.save_lock.lock().await),
                FileFlushMode::Interval(_) => None,
            };
            let mut store = repo.store.write().await;
            let (before, user) = patch.apply(
                store
                    .users
                    .get(&id)
                    .filter(|u| u.realm_id == realm)
                    .cloned(),
            )?;
            store.check_user_email(&user)?;
            store.put_user(user.clone());
            if let Err(e) = repo.persist_account_store(guard.as_ref(), &store).await {
                store.put_user(before);
                return Err(e);
            }
            Ok((before, user))
        })
        .await
        .map_err(|e| QidError::Internal {
            message: format!("profile persistence task failed: {e}"),
        })?
    }

    async fn store_password_credential(&self, cred: &PasswordCredential) -> QidResult<()> {
        let mut store = self.store.write().await;
        store
            .credentials_password
            .insert(cred.user_id.clone(), cred.clone());
        drop(store);
        self.save().await
    }

    async fn finish_password_login(
        &self,
        attempt: crate::PasswordAttempt,
    ) -> QidResult<Option<User>> {
        let repo = self.clone();
        // A cancelled login cannot abandon a counter write or rehash before rollback.
        tokio::spawn(async move {
            let guard = match repo.flush_mode {
                FileFlushMode::Immediate => Some(repo.save_lock.lock().await),
                FileFlushMode::Interval(_) => None,
            };
            let mut store = repo.store.write().await;
            let id = &attempt.selected.id;
            let user = store.users.get(id);
            let credential = store.credentials_password.get(id);
            let update = attempt.decide(user, credential)?;
            let user = update.user;
            if update.counters_changed || update.replacement.is_some() {
                let old_user = store.users.insert(user.id.clone(), user.clone());
                let old_credential = update
                    .replacement
                    .and_then(|c| store.credentials_password.insert(user.id.clone(), c));
                if let Err(error) = repo.persist_account_store(guard.as_ref(), &store).await {
                    if let Some(old) = old_user {
                        store.users.insert(user.id.clone(), old);
                    }
                    if let Some(old) = old_credential {
                        store.credentials_password.insert(user.id, old);
                    }
                    return Err(error);
                }
            }
            Ok(update.authenticated.then_some(user))
        })
        .await
        .map_err(|e| QidError::Internal {
            message: format!("password login persistence task failed: {e}"),
        })?
    }

    async fn get_password_credential(
        &self,
        user_id: &str,
    ) -> QidResult<Option<PasswordCredential>> {
        let store = self.store.read().await;
        Ok(store.credentials_password.get(user_id).cloned())
    }
}

impl Store {
    // Shared by user and realm deletion so their dependent authentication state
    // has the same lifetime, including indirect session/family ownership.
    pub(super) fn remove_auth_state(
        &mut self,
        users: &std::collections::HashSet<String>,
        realm: Option<&str>,
    ) {
        let in_realm = |owner: &str| realm == Some(owner);
        self.push.authenticators.retain(|_, row| {
            let a = row.authenticator();
            !users.contains(&a.user_id) && !in_realm(&a.realm_id)
        });
        self.push
            .logins
            .retain(|_, c| !users.contains(&c.user_id) && !in_realm(&c.realm_id));
        let live: std::collections::HashSet<&String> = self.push.authenticators.keys().collect();
        self.push
            .login_issued_at
            .retain(|id, _| self.push.logins.contains_key(id));
        self.push
            .registration_issued_at
            .retain(|id, _| live.contains(id));
        // Follow ownership links before removing their parents. All live auth state
        // disappears together under this write lock; realm/client peers are untouched.
        let sessions: std::collections::HashSet<_> = self
            .sessions
            .values()
            .filter(|session| users.contains(&session.user_id) || in_realm(&session.realm_id))
            .map(|session| session.id.clone())
            .collect();
        self.authorization_codes.retain(|_, code| {
            !users.contains(&code.user_id)
                && !in_realm(&code.realm_id)
                && !code
                    .session_id
                    .as_ref()
                    .is_some_and(|sid| sessions.contains(sid))
        });
        let families: std::collections::HashSet<_> = self
            .token_families
            .values()
            .filter(|family| {
                users.contains(&family.user_id)
                    || in_realm(&family.realm_id)
                    || family
                        .session_id
                        .as_ref()
                        .is_some_and(|sid| sessions.contains(sid))
            })
            .map(|family| family.id.clone())
            .collect();
        self.access_tokens.retain(|_, token| {
            !users.contains(&token.user_id)
                && !in_realm(&token.realm_id)
                && !token
                    .family_id
                    .as_ref()
                    .is_some_and(|fid| families.contains(fid))
        });
        for fid in families {
            if let Some(mut family) = self.token_families.remove(&fid) {
                self.selectors.clear_family(&mut family);
            }
        }
        self.sessions.retain(|sid, _| !sessions.contains(sid));
        self.webauthn_credentials
            .retain(|user, _| !users.contains(user));
        self.totp_credentials
            .retain(|_, cred| !users.contains(&cred.user_id));
        self.devices
            .retain(|_, device| !users.contains(&device.user_id) && !in_realm(&device.realm_id));
        self.device_authorization_grants.retain(|_, grant| {
            !grant
                .user_id
                .as_ref()
                .is_some_and(|user| users.contains(user))
                && !in_realm(&grant.realm_id)
        });
        self.backchannel_authentication_grants.retain(|_, grant| {
            !grant
                .user_id
                .as_ref()
                .is_some_and(|user| users.contains(user))
                && !in_realm(&grant.realm_id)
        });
        self.credentials_password
            .retain(|user, _| !users.contains(user));
        for user in users {
            self.remove_user(user);
            self.replace_attestation(user, None);
        }
        self.aauth_agent_enrollments.retain(|_, enrollment| {
            !users.contains(&enrollment.user_id) && !in_realm(&enrollment.realm_id)
        });
        self.aauth_enrollment_expiries
            .retain(|(_, key)| self.aauth_agent_enrollments.contains_key(key));
        self.rebuild_aauth_thumbprint_index();
        self.aauth_person_token_interactions
            .retain(|_, interaction| {
                !users.contains(&interaction.user_id) && !in_realm(&interaction.realm_id)
            });
        self.aauth_person_token_grants
            .retain(|_, grant| !users.contains(&grant.user_id) && !in_realm(&grant.realm_id));
        self.rebuild_aauth_person_token_code_index();
        self.ciam_profiles
            .retain(|_, profile| !users.contains(&profile.user_id) && !in_realm(&profile.realm_id));
        self.ciam_consent_grants
            .retain(|_, grant| !users.contains(&grant.user_id) && !in_realm(&grant.realm_id));
        self.ciam_verification_challenges.retain(|_, challenge| {
            !users.contains(&challenge.user_id) && !in_realm(&challenge.realm_id)
        });
        self.ciam_identity_links
            .retain(|_, link| !users.contains(&link.user_id) && !in_realm(&link.realm_id));
        self.password_reset_tokens
            .retain(|_, token| !users.contains(&token.user_id) && !in_realm(&token.realm_id));
    }
}

impl Store {
    pub(super) fn validate_new_user(&self, user: &User) -> QidResult<()> {
        crate::domain::validate_lockout(user)?;
        reject_duplicate_id(self.users.contains_key(&user.id), || {
            format!("user record ID {} already exists", user.id)
        })?;
        self.check_user_email(user)
    }

    fn check_user_email(&self, user: &User) -> QidResult<()> {
        if let Some(email) = &user.email
            && self
                .user_index
                .owner(&user.realm_id, email)
                .is_some_and(|key| key != &user.id)
        {
            return Err(crate::ownership::user_email_conflict(email, &user.realm_id));
        }
        Ok(())
    }
}
