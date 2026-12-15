use async_trait::async_trait;
use qid_core::{
    aauth::{
        AgentEnrollment, PersonTokenConsentDecision, PersonTokenConsentDecisionOutcome,
        PersonTokenConsentGrant, PersonTokenInteraction, PersonTokenInteractionStatus,
        consent_grant_expiry,
    },
    identity_assurance::Attestation,
};

use super::aauth::{
    enrollment_key, enrollment_thumbprint, person_token_code_key, person_token_grant_key,
    person_token_interaction_key, replay_signature_key,
};
use super::{audit::push_audit_event, insert::validate_new_record, *};

#[async_trait]
impl CiamRepository for FileRepository {
    async fn store_ciam_consent_grant(&self, grant: &CiamConsentGrant) -> QidResult<()> {
        grant.validate()?;
        crate::domain::validate_ciam_consent_grant_state(grant)?;
        let mut store = self.store.write().await;
        Self::client_registration_live(
            &store.clients,
            grant.client_registration_id.as_deref(),
            &grant.realm_id,
            &grant.client_id,
        )?;
        crate::ownership::ensure_same_binding(
            store
                .ciam_consent_grants
                .get(&grant.id)
                .map(|existing| (&existing.realm_id, &existing.user_id, &existing.client_id)),
            (&grant.realm_id, &grant.user_id, &grant.client_id),
            || format!("CIAM consent grant {} belongs to another owner", grant.id),
        )?;
        store
            .ciam_consent_grants
            .insert(grant.id.clone(), grant.clone());
        drop(store);
        self.save().await
    }

    async fn list_ciam_consent_grants(
        &self,
        realm_id: &RealmId,
        user_id: &str,
        client_id: Option<&str>,
    ) -> QidResult<Vec<CiamConsentGrant>> {
        let store = self.store.read().await;
        let mut grants = store
            .ciam_consent_grants
            .values()
            .filter(|grant| grant.realm_id == realm_id.0 && grant.user_id == user_id)
            .filter(|grant| client_id.is_none_or(|client_id| grant.client_id == client_id))
            .cloned()
            .collect::<Vec<_>>();
        grants.sort_by(|a, b| {
            b.granted_at_epoch_seconds
                .cmp(&a.granted_at_epoch_seconds)
                .then_with(|| a.id.cmp(&b.id))
        });
        Ok(grants)
    }

    async fn revoke_ciam_consent_grant(&self, id: &str, _revoked_at: u64) -> QidResult<()> {
        let mut store = self.store.write().await;
        if let Some(grant) = store.ciam_consent_grants.get_mut(id) {
            grant.revoked = true;
        }
        drop(store);
        self.save().await
    }

    async fn store_ciam_verification_challenge(
        &self,
        challenge: &CiamVerificationChallengeRecord,
    ) -> QidResult<()> {
        challenge.validate()?;
        let repo = self.clone();
        let challenge = challenge.clone();
        // Complete durability/rollback even if the HTTP caller disconnects.
        tokio::spawn(async move {
            let save_guard = repo.save_lock.lock().await;
            let mut store = repo.store.write().await;
            reject_duplicate_id(
                store
                    .ciam_verification_challenges
                    .contains_key(&challenge.id),
                || "CIAM verification challenge ID already exists".into(),
            )?;
            store
                .ciam_verification_challenges
                .insert(challenge.id.clone(), challenge.clone());
            let result = repo.write_locked_store(&save_guard, &store).await;
            if result.is_err() {
                store.ciam_verification_challenges.remove(&challenge.id);
            }
            result
        })
        .await
        .map_err(|_| QidError::Internal {
            message: "challenge persistence task failed".into(),
        })?
    }

    async fn get_ciam_verification_challenge(
        &self,
        realm_id: &RealmId,
        id: &str,
    ) -> QidResult<Option<CiamVerificationChallengeRecord>> {
        let store = self.store.read().await;
        Ok(store
            .ciam_verification_challenges
            .get(id)
            .filter(|challenge| challenge.realm_id == realm_id.0)
            .cloned())
    }

    async fn attempt_ciam_verification_challenge(
        &self,
        realm_id: &RealmId,
        id: &str,
        expected_code_hash: &str,
        verified: bool,
        attempted_at: u64,
        max_attempts: u32,
    ) -> QidResult<()> {
        let repo = self.clone();
        let (realm_id, id, expected_code_hash) = (
            realm_id.clone(),
            id.to_owned(),
            expected_code_hash.to_owned(),
        );
        tokio::spawn(async move {
            let save_guard = if repo.flush_mode == FileFlushMode::Immediate {
                Some(repo.save_lock.lock().await)
            } else {
                None
            };
            let mut store = repo.store.write().await;
            let challenge = store
                .ciam_verification_challenges
                .get_mut(&id)
                .filter(|challenge| challenge.realm_id == realm_id.0)
                .ok_or_else(|| QidError::NotFound {
                    resource: format!("CIAM verification challenge {id}"),
                })?;
            if !qid_core::util::constant_time_eq(
                challenge.code_hash.as_bytes(),
                expected_code_hash.as_bytes(),
            ) || challenge.consumed_at_epoch_seconds.is_some()
                || attempted_at > challenge.expires_at_epoch_seconds
                || challenge.attempt_count >= max_attempts
            {
                return Err(QidError::Conflict {
                    message: "CIAM verification challenge unavailable".to_string(),
                });
            }
            let previous = challenge.clone();
            challenge.attempt_count += 1;
            if verified {
                challenge.consumed_at_epoch_seconds = Some(attempted_at);
            }
            if let Some(save_guard) = save_guard.as_ref() {
                let result = repo.write_locked_store(save_guard, &store).await;
                if result.is_err() {
                    store.ciam_verification_challenges.insert(id, previous);
                }
                result
            } else {
                repo.dirty.store(true, Ordering::Release);
                Ok(())
            }
        })
        .await
        .map_err(|_| QidError::Internal {
            message: "CIAM attempt task failed".into(),
        })?
    }

    async fn confirm_ciam_email_verification(
        &self,
        realm_id: &RealmId,
        id: &str,
        user_id: &str,
        candidate_hash: &str,
        attempted_at: u64,
        max_attempts: u32,
    ) -> QidResult<bool> {
        let repo = self.clone();
        let (realm_id, id, user_id, candidate_hash) = (
            realm_id.clone(),
            id.to_owned(),
            user_id.to_owned(),
            candidate_hash.to_owned(),
        );
        tokio::spawn(async move {
            // Persist both mutations together, even with interval-flush config.
            let save_guard = repo.save_lock.lock().await;
            let mut store = repo.store.write().await;
            let Some(challenge) = store
                .ciam_verification_challenges
                .get(&id)
                .filter(|c| {
                    c.realm_id == realm_id.0
                        && c.user_id == user_id
                        && c.channel == "email"
                        && c.purpose == "email_verification"
                        && c.consumed_at_epoch_seconds.is_none()
                        && attempted_at <= c.expires_at_epoch_seconds
                        && c.attempt_count < max_attempts
                })
                .cloned()
            else {
                return Ok(false);
            };
            let Some(user) = store
                .users
                .get(&user_id)
                .filter(|u| {
                    u.realm_id == realm_id.0
                        && u.email.as_deref() == Some(challenge.address.as_str())
                })
                .cloned()
            else {
                return Ok(false);
            };
            let verified = qid_core::util::constant_time_eq(
                challenge.code_hash.as_bytes(),
                candidate_hash.as_bytes(),
            );
            {
                let Some(current) = store.ciam_verification_challenges.get_mut(&id) else {
                    return Err(QidError::Internal {
                        message: "CIAM verification challenge disappeared during confirmation"
                            .into(),
                    });
                };
                current.attempt_count += 1;
                if verified {
                    current.consumed_at_epoch_seconds = Some(attempted_at);
                }
            }
            if verified {
                let Some(current_user) = store.users.get_mut(&user_id) else {
                    store
                        .ciam_verification_challenges
                        .insert(id.clone(), challenge.clone());
                    store.put_user(user.clone());
                    return Err(QidError::Internal {
                        message: "CIAM verification owner disappeared during confirmation".into(),
                    });
                };
                current_user.email_verified = true;
            }
            let result = repo.write_locked_store(&save_guard, &store).await;
            if let Err(error) = result {
                store.ciam_verification_challenges.insert(id, challenge);
                store.put_user(user);
                return Err(error);
            }
            Ok(verified)
        })
        .await
        .map_err(|_| QidError::Internal {
            message: "email verification task failed".into(),
        })?
    }

    async fn try_issue_delivery_challenge(
        &self,
        challenge: &CiamVerificationChallengeRecord,
        max_issuances: u32,
        window_seconds: u64,
    ) -> QidResult<bool> {
        let start = crate::domain::delivery_challenge_window_start(
            challenge,
            max_issuances,
            window_seconds,
        )?;
        let repo = self.clone();
        let challenge = challenge.clone();
        // Cancellation must not interrupt persistence or rollback under interval flushing.
        tokio::spawn(async move {
            let save_guard = repo.save_lock.lock().await;
            let mut store = repo.store.write().await;
            reject_duplicate_id(
                store
                    .ciam_verification_challenges
                    .contains_key(&challenge.id),
                || "CIAM verification challenge ID already exists".into(),
            )?;
            if !store.users.get(&challenge.user_id).is_some_and(|user| {
                user.realm_id == challenge.realm_id
                    && (challenge.purpose == "sms_recovery"
                        || user.email.as_deref() == Some(challenge.address.as_str())
                            && user.email_verified == (challenge.purpose == "email_magic_link"))
            }) {
                return Ok(false);
            }
            let count = store
                .ciam_verification_challenges
                .values()
                .filter(|existing| {
                    existing.realm_id == challenge.realm_id
                        && existing.user_id == challenge.user_id
                        && existing.purpose == challenge.purpose
                        && existing.created_at_epoch_seconds >= start
                })
                .count();
            if count as u128 >= u128::from(max_issuances) {
                return Ok(false);
            }
            // Retire only this account's SMS rows that no longer serve expiry or
            // issuance accounting. Preserve clock-rollback/future rows and all email behavior.
            let retired: Vec<_> = store
                .ciam_verification_challenges
                .values()
                .filter(|c| {
                    challenge.purpose == "sms_recovery"
                        && c.purpose == challenge.purpose
                        && c.realm_id == challenge.realm_id
                        && c.user_id == challenge.user_id
                        && c.created_at_epoch_seconds < start
                        && c.expires_at_epoch_seconds < challenge.created_at_epoch_seconds
                })
                .cloned()
                .collect();
            for c in &retired {
                store.ciam_verification_challenges.remove(&c.id);
            }
            store
                .ciam_verification_challenges
                .insert(challenge.id.clone(), challenge.clone());
            let result = repo.write_locked_store(&save_guard, &store).await;
            if result.is_err() {
                store.ciam_verification_challenges.remove(&challenge.id);
                for c in retired {
                    store.ciam_verification_challenges.insert(c.id.clone(), c);
                }
            }
            result.map(|()| true)
        })
        .await
        .map_err(|_| QidError::Internal {
            message: "delivery challenge issuance persistence task failed".into(),
        })?
    }

    async fn redeem_delivery_challenge(
        &self,
        realm_id: &RealmId,
        id: &str,
        candidate_hash: &str,
        attempted_at: u64,
        max_attempts: u32,
        purpose: &str,
    ) -> QidResult<Option<User>> {
        if !matches!(purpose, "email_magic_link" | "sms_recovery")
            || i64::try_from(attempted_at).is_err()
        {
            return Ok(None);
        }
        let repo = self.clone();
        let (realm_id, id, candidate_hash) =
            (realm_id.clone(), id.to_owned(), candidate_hash.to_owned());
        let purpose = purpose.to_owned();
        tokio::spawn(async move {
            let save_guard = repo.save_lock.lock().await;
            let mut store = repo.store.write().await;
            let Some(challenge) = store
                .ciam_verification_challenges
                .get(&id)
                .filter(|c| {
                    c.realm_id == realm_id.0
                        && c.channel
                            == if purpose == "sms_recovery" {
                                "phone"
                            } else {
                                "email"
                            }
                        && c.purpose == purpose
                        && c.consumed_at_epoch_seconds.is_none()
                        && c.created_at_epoch_seconds <= attempted_at
                        && attempted_at <= c.expires_at_epoch_seconds
                        && (purpose != "sms_recovery" || attempted_at < c.expires_at_epoch_seconds)
                        && c.attempt_count < max_attempts
                })
                .cloned()
            else {
                return Ok(None);
            };
            let Some(user) = store
                .users
                .get(&challenge.user_id)
                .filter(|u| {
                    u.realm_id == realm_id.0
                        && (purpose == "sms_recovery"
                            || u.email.as_deref() == Some(challenge.address.as_str())
                                && u.email_verified)
                })
                .cloned()
            else {
                return Ok(None);
            };
            let Some(verified) = crate::domain::delivery_token_matches(
                &challenge.code_hash,
                &candidate_hash,
                &purpose,
            ) else {
                return Ok(None);
            };
            let current = store
                .ciam_verification_challenges
                .get_mut(&id)
                .ok_or_else(|| QidError::Internal {
                    message: "delivery challenge disappeared during redemption".into(),
                })?;
            current.attempt_count += 1;
            if verified {
                current.consumed_at_epoch_seconds = Some(attempted_at);
            }
            let result = repo.write_locked_store(&save_guard, &store).await;
            if result.is_err() {
                store.ciam_verification_challenges.insert(id, challenge);
            }
            result.map(|()| verified.then_some(user))
        })
        .await
        .map_err(|_| QidError::Internal {
            message: "delivery redemption persistence task failed".into(),
        })?
    }

    async fn provision_federated_identity(
        &self,
        user: &User,
        link: &CiamIdentityLink,
        account_created_audit: &AuditEvent,
        link_stored_audit: &AuditEvent,
    ) -> QidResult<()> {
        crate::domain::validate_federated_provisioning(
            user,
            link,
            [account_created_audit, link_stored_audit],
        )?;
        let repo = self.clone();
        let (user, link) = (user.clone(), link.clone());
        let (account_audit, link_audit) =
            (account_created_audit.clone(), link_stored_audit.clone());
        // The write and any rollback must complete even if the login request is cancelled.
        tokio::spawn(async move {
            let save_guard = repo.save_lock.lock().await;
            let mut store = repo.store.write().await;
            validate_new_record(&store.users, &user)?;
            validate_identity_link(&store, &link, Some(&user.realm_id))?;
            let audit_len = store.audit_events.len();
            push_audit_event(&mut store.audit_events, &account_audit)?;
            if let Err(error) = push_audit_event(&mut store.audit_events, &link_audit) {
                store.audit_events.truncate(audit_len);
                return Err(error);
            }
            let user_id = user.id.clone();
            let link_id = link.id.clone();
            store.put_user(user);
            let previous_link = store.ciam_identity_links.insert(link_id.clone(), link);
            let result = repo.write_locked_store(&save_guard, &store).await;
            if result.is_err() {
                store.remove_user(&user_id);
                if let Some(previous_link) = previous_link {
                    store.ciam_identity_links.insert(link_id, previous_link);
                } else {
                    store.ciam_identity_links.remove(&link_id);
                }
                store.audit_events.truncate(audit_len);
            }
            result
        })
        .await
        .map_err(|_| QidError::Internal {
            message: "federated provisioning persistence task failed".into(),
        })?
    }

    async fn store_ciam_identity_link(&self, link: &CiamIdentityLink) -> QidResult<()> {
        let mut store = self.store.write().await;
        let user_realm = store
            .users
            .get(&link.user_id)
            .map(|user| user.realm_id.as_str());
        validate_identity_link(&store, link, user_realm)?;
        store
            .ciam_identity_links
            .insert(link.id.clone(), link.clone());
        drop(store);
        self.save().await
    }

    async fn list_ciam_identity_links(
        &self,
        realm_id: &RealmId,
        user_id: &str,
    ) -> QidResult<Vec<CiamIdentityLink>> {
        let store = self.store.read().await;
        let mut links = store
            .ciam_identity_links
            .values()
            .filter(|link| link.realm_id == realm_id.0 && link.user_id == user_id)
            .cloned()
            .collect::<Vec<_>>();
        links.sort_by(|a, b| {
            b.linked_at_epoch_seconds
                .cmp(&a.linked_at_epoch_seconds)
                .then_with(|| a.id.cmp(&b.id))
        });
        Ok(links)
    }

    async fn get_ciam_identity_link(
        &self,
        realm_id: &RealmId,
        id: &str,
    ) -> QidResult<Option<CiamIdentityLink>> {
        let store = self.store.read().await;
        Ok(store
            .ciam_identity_links
            .get(id)
            .filter(|link| link.realm_id == realm_id.0)
            .cloned())
    }

    async fn get_ciam_identity_link_by_external_subject(
        &self,
        realm_id: &RealmId,
        provider: &str,
        external_subject: &str,
    ) -> QidResult<Option<CiamIdentityLink>> {
        let store = self.store.read().await;
        let matches = store.ciam_identity_links.values().filter(|link| {
            link.verified
                && link.realm_id == realm_id.0
                && link.provider == provider
                && link.external_subject == external_subject
        });
        Ok(unique_match(matches, "ambiguous verified CIAM external subject")?.cloned())
    }

    async fn delete_ciam_identity_link(&self, realm_id: &RealmId, id: &str) -> QidResult<()> {
        self.map_write(|store| {
            store
                .ciam_identity_links
                .retain(|key, link| key != id || link.realm_id != realm_id.0);
        })
        .await
    }

    async fn store_password_reset_token(&self, token: &PasswordResetToken) -> QidResult<()> {
        token.validate()?;
        self.insert_password_reset_token(token.clone(), None)
            .await
            .map(|_| ())
    }

    async fn try_issue_password_reset_token(
        &self,
        token: &PasswordResetToken,
        max_issuances: u32,
        window_seconds: u64,
    ) -> QidResult<bool> {
        let start =
            crate::domain::password_reset_window_start(token, max_issuances, window_seconds)?;
        self.insert_password_reset_token(token.clone(), Some((start, max_issuances)))
            .await
    }

    async fn get_password_reset_token(&self, id: &str) -> QidResult<Option<PasswordResetToken>> {
        Ok(self
            .map_get(|store| store.password_reset_tokens.get(id))
            .await)
    }

    async fn consume_password_reset_token(&self, id: &str, consumed_at: u64) -> QidResult<()> {
        let repo = self.clone();
        let id = id.to_owned();
        let mutation = async move {
            let save_guard = match repo.flush_mode {
                FileFlushMode::Immediate => Some(repo.save_lock.lock().await),
                FileFlushMode::Interval(_) => None,
            };
            let mut store = repo.store.write().await;
            let token =
                store
                    .password_reset_tokens
                    .get_mut(&id)
                    .ok_or_else(|| QidError::NotFound {
                        resource: format!("password reset token {id}"),
                    })?;
            if token.consumed_at_epoch_seconds.is_some() {
                return Err(QidError::Conflict {
                    message: "password reset token already consumed".to_string(),
                });
            }
            let previous = token.clone();
            token.consumed_at_epoch_seconds = Some(consumed_at);
            let result = repo.persist_reset_store(save_guard.as_ref(), &store).await;
            if result.is_err() {
                store.password_reset_tokens.insert(id, previous);
            }
            result
        };
        if self.flush_mode == FileFlushMode::Immediate {
            tokio::spawn(mutation)
                .await
                .map_err(|e| QidError::Internal {
                    message: format!("password reset consume task failed: {e}"),
                })?
        } else {
            mutation.await
        }
    }

    async fn replace_password_with_reset_token(
        &self,
        id: &str,
        realm_id: &RealmId,
        token_hash: &str,
        device_id: Option<&str>,
        credential: &PasswordCredential,
        consumed_at: u64,
    ) -> QidResult<()> {
        if self.flush_mode != FileFlushMode::Immediate {
            return self
                .replace_password_with_reset_token_inner(
                    id,
                    realm_id,
                    token_hash,
                    device_id,
                    credential,
                    consumed_at,
                )
                .await;
        }
        // Once started, immediate resets finish persistence or rollback even if
        // the caller disappears during a filesystem await. The task owns the
        // repository (including its process lock) until that work is complete.
        let repo = self.clone();
        let id = id.to_owned();
        let realm_id = realm_id.clone();
        let token_hash = token_hash.to_owned();
        let device_id = device_id.map(str::to_owned);
        let credential = credential.clone();
        tokio::spawn(async move {
            repo.replace_password_with_reset_token_inner(
                &id,
                &realm_id,
                &token_hash,
                device_id.as_deref(),
                &credential,
                consumed_at,
            )
            .await
        })
        .await
        .map_err(|e| QidError::Internal {
            message: format!("password reset task failed: {e}"),
        })?
    }

    async fn get_ciam_progressive_profile(
        &self,
        realm_id: &RealmId,
        user_id: &str,
    ) -> QidResult<Option<CiamProgressiveProfile>> {
        let store = self.store.read().await;
        let key = scoped_record_key(&realm_id.0, user_id);
        Ok(store.ciam_profiles.get(&key).cloned())
    }

    async fn store_ciam_progressive_profile(
        &self,
        profile: &CiamProgressiveProfile,
    ) -> QidResult<()> {
        let mut store = self.store.write().await;
        let key = scoped_record_key(&profile.realm_id, &profile.user_id);
        let incumbent = store.ciam_profiles.get(&key);
        // Preserve legacy file snapshots that already contain duplicate IDs
        // across distinct owners; only a new owner attempting that ID conflicts.
        if incumbent.is_none() {
            for stored in store
                .ciam_profiles
                .values()
                .filter(|stored| stored.id == profile.id)
            {
                crate::ownership::ensure_same_binding(
                    Some((&stored.realm_id, &stored.user_id)),
                    (&profile.realm_id, &profile.user_id),
                    || {
                        format!(
                            "CIAM progressive profile {} belongs to another owner",
                            profile.id
                        )
                    },
                )?;
            }
        }
        crate::ownership::ensure_same_binding(
            incumbent.map(|stored| (&stored.id, &stored.realm_id, &stored.user_id)),
            (&profile.id, &profile.realm_id, &profile.user_id),
            || "CIAM progressive profile identity cannot change".to_string(),
        )?;
        store.ciam_profiles.insert(key, profile.clone());
        drop(store);
        self.save().await
    }

    async fn delete_ciam_progressive_profile(
        &self,
        realm_id: &RealmId,
        user_id: &str,
    ) -> QidResult<()> {
        let mut store = self.store.write().await;
        let key = scoped_record_key(&realm_id.0, user_id);
        store.ciam_profiles.remove(&key);
        drop(store);
        self.save().await
    }

    async fn list_ciam_passwordless_migrations(
        &self,
        realm_id: &RealmId,
    ) -> QidResult<Vec<CiamProgressiveProfile>> {
        let store = self.store.read().await;
        let mut profiles = store
            .ciam_profiles
            .values()
            .filter(|p| p.realm_id == realm_id.0 && p.passwordless_migrated_at.is_some())
            .cloned()
            .collect::<Vec<_>>();
        profiles.sort_by(|a, b| {
            b.updated_at
                .cmp(&a.updated_at)
                .then_with(|| a.id.cmp(&b.id))
        });
        Ok(profiles)
    }

    async fn put_ciam_attestation(
        &self,
        snapshot: &Attestation,
        now: u64,
        audit: &AuditEvent,
    ) -> QidResult<()> {
        crate::domain::validate_attestation_audit(
            audit,
            &snapshot.realm_id,
            &snapshot.user_id,
            "ciam.attestation.put",
        )?;
        snapshot.validate_current(now)?;
        let snapshot = snapshot.clone();
        self.change_attestations(Some(audit), move |store| {
            if !store.owns_attestation(&snapshot) {
                return Err(QidError::NotFound {
                    resource: "attestation owner".into(),
                });
            }
            Ok(vec![(snapshot.user_id.clone(), Some(snapshot))])
        })
        .await
        .map(|_| ())
    }

    async fn current_ciam_attestation(
        &self,
        realm: &RealmId,
        user: &str,
        now: u64,
    ) -> QidResult<Option<Attestation>> {
        let store = self.store.read().await;
        Ok(store
            .ciam_attestations
            .get(user)
            .filter(|a| {
                a.realm_id == realm.0
                    && a.user_id == user
                    && store.owns_attestation(a)
                    && a.validate_current(now).is_ok()
            })
            .cloned())
    }

    async fn revoke_ciam_attestation(
        &self,
        realm: &RealmId,
        user: &str,
        audit: &AuditEvent,
    ) -> QidResult<()> {
        crate::domain::validate_attestation_audit(
            audit,
            realm.as_str(),
            user,
            "ciam.attestation.revoke",
        )?;
        self.change_attestations(Some(audit), |store| {
            Ok(store
                .ciam_attestations
                .get(user)
                .filter(|a| a.realm_id == realm.0)
                .map(|_| (user.to_owned(), None))
                .into_iter()
                .collect())
        })
        .await
        .map(|_| ())
    }

    async fn cleanup_expired_ciam_attestations(&self, now: u64, limit: u32) -> QidResult<u64> {
        crate::oidc_continuation::validate_cleanup(now, limit)?;
        self.change_attestations(None, |store| {
            Ok(store
                .attestation_expiries
                .iter()
                .take_while(|(expiry, _)| *expiry <= now)
                .take(limit as usize)
                .map(|(_, user)| (user.clone(), None))
                .collect())
        })
        .await
    }

    async fn put_aauth_agent_enrollment(
        &self,
        enrollment: &AgentEnrollment,
        audit: &AuditEvent,
    ) -> QidResult<()> {
        crate::domain::validate_aauth_enrollment_audit(
            audit,
            &enrollment.realm_id,
            &enrollment.user_id,
            "aauth.agent_enrollment.put",
        )?;
        enrollment.validate()?;
        let enrollment = enrollment.clone();
        self.change_aauth_enrollments(Some(audit), move |store| {
            if !store.owns_aauth_enrollment(&enrollment) {
                return Err(QidError::NotFound {
                    resource: "aauth enrollment owner".into(),
                });
            }
            Ok(vec![(
                enrollment_key(
                    &enrollment.realm_id,
                    &enrollment.person_server_issuer,
                    &enrollment.agent_id,
                ),
                Some(enrollment),
            )])
        })
        .await
        .map(|_| ())
    }

    // Admin-visible binding read: returns legacy rows failing current
    // validation too (revocation resolves the bound user through this), like
    // the SQL backend's row read. Authentication must use the thumbprint
    // lookup, which excludes such rows.
    async fn aauth_agent_enrollment(
        &self,
        realm: &RealmId,
        issuer: &str,
        agent_id: &str,
    ) -> QidResult<Option<AgentEnrollment>> {
        let store = self.store.read().await;
        Ok(store
            .aauth_agent_enrollments
            .get(&enrollment_key(&realm.0, issuer, agent_id))
            .filter(|enrollment| {
                enrollment.realm_id == realm.0
                    && enrollment.person_server_issuer == issuer
                    && enrollment.agent_id == agent_id
                    && store.aauth_enrollment_user_matches(enrollment)
            })
            .cloned())
    }

    async fn aauth_agent_enrollment_by_thumbprint(
        &self,
        realm: &RealmId,
        issuer: &str,
        thumbprint: &str,
    ) -> QidResult<Option<AgentEnrollment>> {
        // Auth-facing: legacy rows failing current `validate()` are never
        // returned here even if indexed (the index itself already excludes
        // them); they stay listable/revocable via the admin paths below.
        let store = self.store.read().await;
        let key = super::aauth::thumbprint_key(&realm.0, issuer, thumbprint);
        Ok(store
            .aauth_enrollment_thumbprints
            .get(&key)
            .and_then(|enrollment_key| store.aauth_agent_enrollments.get(enrollment_key))
            .filter(|enrollment| {
                enrollment.realm_id == realm.0
                    && enrollment.person_server_issuer == issuer
                    && store.aauth_enrollment_user_matches(enrollment)
                    && enrollment.validate().is_ok()
            })
            .cloned())
    }

    // Admin-visible listing: includes legacy rows failing current
    // validation so operators can see and revoke them. Never use this for
    // authentication; use the thumbprint lookup instead.
    async fn list_aauth_agent_enrollments(
        &self,
        realm: &RealmId,
        issuer: &str,
        user_id: &str,
    ) -> QidResult<Vec<AgentEnrollment>> {
        let store = self.store.read().await;
        let mut enrollments = store
            .aauth_agent_enrollments
            .values()
            .filter(|enrollment| {
                enrollment.realm_id == realm.0
                    && enrollment.person_server_issuer == issuer
                    && enrollment.user_id == user_id
                    && store.aauth_enrollment_user_matches(enrollment)
            })
            .cloned()
            .collect::<Vec<_>>();
        enrollments.sort_by(|a, b| a.agent_id.cmp(&b.agent_id));
        Ok(enrollments)
    }

    async fn list_aauth_agent_enrollments_by_issuer(
        &self,
        realm: &RealmId,
        issuer: &str,
    ) -> QidResult<Vec<AgentEnrollment>> {
        let store = self.store.read().await;
        let mut enrollments = store
            .aauth_agent_enrollments
            .values()
            .filter(|enrollment| {
                enrollment.realm_id == realm.0
                    && enrollment.person_server_issuer == issuer
                    && store.aauth_enrollment_user_matches(enrollment)
            })
            .cloned()
            .collect::<Vec<_>>();
        enrollments.sort_by(|a, b| {
            a.user_id
                .cmp(&b.user_id)
                .then_with(|| a.agent_id.cmp(&b.agent_id))
        });
        Ok(enrollments)
    }

    async fn revoke_aauth_agent_enrollment(
        &self,
        realm: &RealmId,
        issuer: &str,
        agent_id: &str,
        revoked_at_epoch_seconds: u64,
        audit: &AuditEvent,
    ) -> QidResult<bool> {
        // The binding identifies the account; a present enrollment pins the
        // audit target to its bound user, while an unknown binding still
        // records the audit (mirroring attestation revocation) and reports
        // false below.
        let bound = self.aauth_agent_enrollment(realm, issuer, agent_id).await?;
        let expected = bound
            .as_ref()
            .map(|enrollment| enrollment.user_id.as_str())
            .unwrap_or_else(|| audit.target_id.as_str());
        crate::domain::validate_aauth_enrollment_audit(
            audit,
            realm.as_str(),
            expected,
            "aauth.agent_enrollment.revoke",
        )?;
        let key = enrollment_key(&realm.0, issuer, agent_id);
        self.change_aauth_enrollments(Some(audit), |store| {
            let Some(existing) = store
                .aauth_agent_enrollments
                .get(&key)
                .filter(|enrollment| enrollment.realm_id == realm.0)
            else {
                return Ok(vec![]);
            };
            let mut updated = existing.clone();
            // Idempotent revocation keeps the earlier timestamp.
            if updated.revoked_at_epoch_seconds.is_none() {
                updated.validate_revocation(revoked_at_epoch_seconds)?;
                updated.revoked_at_epoch_seconds = Some(revoked_at_epoch_seconds);
            }
            Ok(vec![(key.clone(), Some(updated))])
        })
        .await
        .map(|changed| changed == 1)
    }

    async fn delete_expired_aauth_agent_enrollments(&self, now: u64, limit: u32) -> QidResult<u64> {
        crate::oidc_continuation::validate_cleanup(now, limit)?;
        self.change_aauth_enrollments(None, |store| {
            Ok(store
                .aauth_enrollment_expiries
                .iter()
                .take_while(|(expiry, _)| *expiry <= now)
                .take(limit as usize)
                .map(|(_, key)| (key.clone(), None))
                .collect())
        })
        .await
    }

    async fn put_aauth_person_token_interaction(
        &self,
        interaction: &PersonTokenInteraction,
    ) -> QidResult<()> {
        interaction.validate()?;
        if interaction.status != PersonTokenInteractionStatus::Pending {
            return Err(QidError::BadRequest {
                message: "aauth person token interaction must be pending".into(),
            });
        }
        let interaction = interaction.clone();
        let guard = self.save_lock.clone().lock_owned().await;
        let mut store = self.store.clone().write_owned().await;
        if !store.aauth_person_token_interaction_matches(&interaction) {
            return Err(QidError::NotFound {
                resource: "aauth person token interaction owner".into(),
            });
        }
        let enrollment_key = enrollment_key(
            &interaction.realm_id,
            &interaction.person_server_issuer,
            &interaction.agent_id,
        );
        // Auth-facing gate: legacy enrollments failing current validation
        // can never back a new interaction, even with matching key material.
        let matches_enrollment = store
            .aauth_agent_enrollments
            .get(&enrollment_key)
            .filter(|enrollment| {
                enrollment.realm_id == interaction.realm_id
                    && enrollment.person_server_issuer == interaction.person_server_issuer
                    && enrollment.agent_id == interaction.agent_id
                    && enrollment.user_id == interaction.user_id
                    && enrollment.validate().is_ok()
            })
            .is_some_and(|enrollment| {
                enrollment_thumbprint(enrollment).as_deref()
                    == Some(interaction.agent_key_thumbprint.as_str())
            });
        if !matches_enrollment {
            return Err(QidError::NotFound {
                resource: "aauth person token interaction owner".into(),
            });
        }
        let key = person_token_interaction_key(
            &interaction.realm_id,
            &interaction.person_server_issuer,
            &interaction.id,
        );
        if store.aauth_person_token_interactions.contains_key(&key) {
            return Err(QidError::Conflict {
                message: "aauth person token interaction already exists".into(),
            });
        }
        let code_key = person_token_code_key(
            &interaction.realm_id,
            &interaction.person_server_issuer,
            &interaction.code_hash,
        );
        if store.aauth_person_token_code_index.contains_key(&code_key) {
            return Err(QidError::Conflict {
                message: "aauth person token interaction already exists".into(),
            });
        }
        let mut superseded: Vec<(String, PersonTokenInteraction)> = Vec::new();
        for (existing_key, existing) in &store.aauth_person_token_interactions {
            if existing.status == PersonTokenInteractionStatus::Pending
                && existing.realm_id == interaction.realm_id
                && existing.person_server_issuer == interaction.person_server_issuer
                && existing.agent_id == interaction.agent_id
                && existing.agent_key_thumbprint == interaction.agent_key_thumbprint
                && existing.user_id == interaction.user_id
                && existing.resource == interaction.resource
            {
                let mut updated = existing.clone();
                updated.status = PersonTokenInteractionStatus::Superseded;
                updated.decided_at = Some(interaction.created_at);
                superseded.push((existing_key.clone(), updated));
            }
        }
        let mut changes: Vec<(String, Option<PersonTokenInteraction>)> = superseded
            .into_iter()
            .map(|(key, updated)| (key, Some(updated)))
            .collect();
        changes.push((key, Some(interaction)));
        let (caller, _alive) = tokio::sync::oneshot::channel::<()>();
        let repo = self.clone();
        tokio::spawn(async move {
            let mut previous: Vec<(String, Option<PersonTokenInteraction>)> = Vec::new();
            for (key, next) in &mut changes {
                previous.push((
                    key.clone(),
                    store.replace_aauth_person_token_interaction(key, next.take()),
                ));
            }
            if let Err(error) = repo
                .persist_unless_cancelled(&guard, &store, || caller.is_closed())
                .await
            {
                for (key, prev) in previous {
                    store.replace_aauth_person_token_interaction(&key, prev);
                }
                return Err(error);
            }
            Ok(())
        })
        .await
        .map_err(|_| QidError::Internal {
            message: "aauth person token storage task failed".into(),
        })??;
        Ok(())
    }

    async fn aauth_person_token_interaction_by_id(
        &self,
        realm: &RealmId,
        issuer: &str,
        id: &str,
    ) -> QidResult<Option<PersonTokenInteraction>> {
        let store = self.store.read().await;
        Ok(store
            .aauth_person_token_interactions
            .get(&person_token_interaction_key(&realm.0, issuer, id))
            .filter(|interaction| {
                interaction.realm_id == realm.0
                    && interaction.person_server_issuer == issuer
                    && interaction.id == id
            })
            .cloned())
    }

    async fn aauth_person_token_interaction_by_code_hash(
        &self,
        realm: &RealmId,
        issuer: &str,
        code_hash: &str,
    ) -> QidResult<Option<PersonTokenInteraction>> {
        let store = self.store.read().await;
        let code_key = person_token_code_key(&realm.0, issuer, code_hash);
        Ok(store
            .aauth_person_token_code_index
            .get(&code_key)
            .and_then(|key| store.aauth_person_token_interactions.get(key))
            .filter(|interaction| {
                interaction.realm_id == realm.0
                    && interaction.person_server_issuer == issuer
                    && interaction.code_hash == code_hash
            })
            .cloned())
    }

    async fn decide_aauth_person_token_interaction(
        &self,
        realm: &RealmId,
        issuer: &str,
        code_hash: &str,
        expected_user: &str,
        decision: PersonTokenConsentDecision,
        now: u64,
        audit: &AuditEvent,
    ) -> QidResult<PersonTokenConsentDecisionOutcome> {
        if i64::try_from(now).is_err() {
            return Err(QidError::BadRequest {
                message: "invalid aauth person token decision time".into(),
            });
        }
        let guard = self.save_lock.clone().lock_owned().await;
        let mut store = self.store.clone().write_owned().await;
        let code_key = person_token_code_key(&realm.0, issuer, code_hash);
        let key = match store.aauth_person_token_code_index.get(&code_key).cloned() {
            Some(key) => key,
            None => return Ok(PersonTokenConsentDecisionOutcome::NotFound),
        };
        let Some(existing) = store.aauth_person_token_interactions.get(&key).cloned() else {
            return Ok(PersonTokenConsentDecisionOutcome::NotFound);
        };
        if existing.realm_id != realm.0 || existing.person_server_issuer != issuer {
            return Ok(PersonTokenConsentDecisionOutcome::NotFound);
        }
        if existing.user_id != expected_user {
            return Ok(PersonTokenConsentDecisionOutcome::UserMismatch);
        }
        if existing.status != PersonTokenInteractionStatus::Pending {
            return Ok(PersonTokenConsentDecisionOutcome::Unavailable(existing));
        }
        if existing.expires_at <= now {
            let mut expired = existing.clone();
            expired.status = PersonTokenInteractionStatus::Expired;
            expired.decided_at = Some(now);
            expired.validate().map_err(|_| QidError::Internal {
                message: "invalid stored aauth person token interaction".into(),
            })?;
            let (caller, _alive) = tokio::sync::oneshot::channel::<()>();
            let repo = self.clone();
            let mut slot = Some(expired.clone());
            tokio::spawn(async move {
                let previous = store.replace_aauth_person_token_interaction(&key, slot.take());
                if let Err(error) = repo
                    .persist_unless_cancelled(&guard, &store, || caller.is_closed())
                    .await
                {
                    store.replace_aauth_person_token_interaction(&key, previous);
                    return Err(error);
                }
                Ok(())
            })
            .await
            .map_err(|_| QidError::Internal {
                message: "aauth person token storage task failed".into(),
            })??;
            return Ok(PersonTokenConsentDecisionOutcome::Unavailable(expired));
        }
        let enrollment_key = enrollment_key(
            &existing.realm_id,
            &existing.person_server_issuer,
            &existing.agent_id,
        );
        // Auth-facing gate: a legacy enrollment can never approve a
        // pending interaction; the request stays unavailable.
        let usable = store
            .aauth_agent_enrollments
            .get(&enrollment_key)
            .filter(|enrollment| {
                enrollment.realm_id == existing.realm_id
                    && enrollment.person_server_issuer == existing.person_server_issuer
                    && enrollment.agent_id == existing.agent_id
                    && enrollment.user_id == existing.user_id
                    && enrollment.validate().is_ok()
            })
            .is_some_and(|enrollment| {
                enrollment_thumbprint(enrollment).as_deref()
                    == Some(existing.agent_key_thumbprint.as_str())
                    && enrollment.is_usable_at(now)
            });
        if !usable {
            return Ok(PersonTokenConsentDecisionOutcome::Unavailable(existing));
        }
        let action = match decision {
            PersonTokenConsentDecision::Approve => "aauth.person_token_consent.granted",
            PersonTokenConsentDecision::Deny => "aauth.person_token_consent.denied",
        };
        crate::domain::validate_aauth_person_token_consent_audit(
            audit,
            &existing.realm_id,
            &existing.user_id,
            action,
        )?;
        let mut decided = existing.clone();
        decided.decided_at = Some(now);
        let grant = match decision {
            PersonTokenConsentDecision::Approve => {
                decided.status = PersonTokenInteractionStatus::Approved;
                let enrollment_expires = store
                    .aauth_agent_enrollments
                    .get(&enrollment_key)
                    .map(|enrollment| enrollment.expires_at_epoch_seconds)
                    .unwrap_or(now);
                let grant = PersonTokenConsentGrant {
                    realm_id: existing.realm_id.clone(),
                    person_server_issuer: existing.person_server_issuer.clone(),
                    agent_id: existing.agent_id.clone(),
                    agent_key_thumbprint: existing.agent_key_thumbprint.clone(),
                    user_id: existing.user_id.clone(),
                    resource: existing.resource.clone(),
                    granted_at: now,
                    expires_at: consent_grant_expiry(now, enrollment_expires),
                    revoked_at: None,
                };
                grant.validate()?;
                Some(grant)
            }
            PersonTokenConsentDecision::Deny => {
                decided.status = PersonTokenInteractionStatus::Denied;
                None
            }
        };
        decided.validate()?;
        let grant_key = grant.as_ref().map(|grant| {
            person_token_grant_key(
                &grant.realm_id,
                &grant.person_server_issuer,
                &grant.agent_id,
                &grant.agent_key_thumbprint,
                &grant.user_id,
                &grant.resource,
            )
        });
        let audit_len = store.audit_events.len();
        push_audit_event(&mut store.audit_events, audit)?;
        let (caller, _alive) = tokio::sync::oneshot::channel::<()>();
        let repo = self.clone();
        let mut interaction_slot = Some(decided.clone());
        let mut grant_slot = grant.clone();
        let grant_key_clone = grant_key.clone();
        tokio::spawn(async move {
            let previous_interaction =
                store.replace_aauth_person_token_interaction(&key, interaction_slot.take());
            let previous_grant = grant_key_clone.as_ref().map(|grant_key| {
                store.replace_aauth_person_token_grant(grant_key, grant_slot.take())
            });
            if let Err(error) = repo
                .persist_unless_cancelled(&guard, &store, || caller.is_closed())
                .await
            {
                store.audit_events.truncate(audit_len);
                store.replace_aauth_person_token_interaction(&key, previous_interaction);
                if let (Some(grant_key), Some(previous)) =
                    (grant_key_clone.as_ref(), previous_grant)
                {
                    store.replace_aauth_person_token_grant(grant_key, previous);
                } else if let Some(grant_key) = grant_key_clone.as_ref() {
                    store.aauth_person_token_grants.remove(grant_key);
                }
                return Err(error);
            }
            Ok(())
        })
        .await
        .map_err(|_| QidError::Internal {
            message: "aauth person token storage task failed".into(),
        })??;
        Ok(PersonTokenConsentDecisionOutcome::Decided {
            interaction: decided,
            grant,
        })
    }

    async fn aauth_person_token_consent_grant(
        &self,
        realm: &RealmId,
        issuer: &str,
        agent_id: &str,
        agent_key_thumbprint: &str,
        user_id: &str,
        resource: &str,
        now: u64,
    ) -> QidResult<Option<PersonTokenConsentGrant>> {
        let store = self.store.read().await;
        Ok(store
            .aauth_person_token_grants
            .get(&person_token_grant_key(
                &realm.0,
                issuer,
                agent_id,
                agent_key_thumbprint,
                user_id,
                resource,
            ))
            .filter(|grant| {
                grant.realm_id == realm.0
                    && grant.person_server_issuer == issuer
                    && grant.agent_id == agent_id
                    && grant.agent_key_thumbprint == agent_key_thumbprint
                    && grant.user_id == user_id
                    && grant.resource == resource
                    && grant.is_active_at(now)
            })
            .cloned())
    }

    async fn list_aauth_person_token_consent_grants(
        &self,
        realm: &RealmId,
        issuer: &str,
        user_id: &str,
    ) -> QidResult<Vec<PersonTokenConsentGrant>> {
        let store = self.store.read().await;
        let mut grants = store
            .aauth_person_token_grants
            .values()
            .filter(|grant| {
                grant.realm_id == realm.0
                    && grant.person_server_issuer == issuer
                    && grant.user_id == user_id
            })
            .cloned()
            .collect::<Vec<_>>();
        grants.sort_by(|a, b| {
            a.agent_id
                .cmp(&b.agent_id)
                .then_with(|| a.resource.cmp(&b.resource))
                .then_with(|| a.agent_key_thumbprint.cmp(&b.agent_key_thumbprint))
        });
        Ok(grants)
    }

    async fn revoke_aauth_person_token_consent_grant(
        &self,
        realm: &RealmId,
        issuer: &str,
        agent_id: &str,
        agent_key_thumbprint: &str,
        user_id: &str,
        resource: &str,
        revoked_at: u64,
        audit: &AuditEvent,
    ) -> QidResult<bool> {
        crate::domain::validate_aauth_person_token_consent_audit(
            audit,
            realm.as_str(),
            user_id,
            "aauth.person_token_consent.revoked",
        )?;
        if i64::try_from(revoked_at).is_err() {
            return Err(QidError::BadRequest {
                message: "invalid aauth person token revocation time".into(),
            });
        }
        let grant_key = person_token_grant_key(
            &realm.0,
            issuer,
            agent_id,
            agent_key_thumbprint,
            user_id,
            resource,
        );
        let guard = self.save_lock.clone().lock_owned().await;
        let mut store = self.store.clone().write_owned().await;
        let existing = store.aauth_person_token_grants.get(&grant_key).cloned();
        if let Some(existing) = &existing {
            if existing.realm_id != realm.0
                || existing.person_server_issuer != issuer
                || existing.agent_id != agent_id
                || existing.agent_key_thumbprint != agent_key_thumbprint
                || existing.user_id != user_id
                || existing.resource != resource
            {
                return Err(QidError::Internal {
                    message: "aauth person token grant key mismatch".into(),
                });
            }
            if revoked_at < existing.granted_at {
                return Err(QidError::BadRequest {
                    message: "invalid aauth person token consent grant revocation time".into(),
                });
            }
        }
        let audit_len = store.audit_events.len();
        push_audit_event(&mut store.audit_events, audit)?;
        let next = existing.clone().map(|mut grant| {
            if grant.revoked_at.is_none() {
                grant.revoked_at = Some(revoked_at);
            }
            grant
        });
        if let Some(next) = &next {
            next.validate()?;
        }
        let (caller, _alive) = tokio::sync::oneshot::channel::<()>();
        let repo = self.clone();
        let mut slot = next.clone();
        let grant_key_clone = grant_key.clone();
        tokio::spawn(async move {
            let previous = if slot.is_some() {
                store.replace_aauth_person_token_grant(&grant_key_clone, slot.take())
            } else {
                None
            };
            if let Err(error) = repo
                .persist_unless_cancelled(&guard, &store, || caller.is_closed())
                .await
            {
                store.audit_events.truncate(audit_len);
                if previous.is_some() || next.is_some() {
                    store.replace_aauth_person_token_grant(&grant_key_clone, previous);
                }
                return Err(error);
            }
            Ok(())
        })
        .await
        .map_err(|_| QidError::Internal {
            message: "aauth person token storage task failed".into(),
        })??;
        Ok(existing.is_some())
    }

    async fn cleanup_expired_aauth_person_token_records(
        &self,
        now: u64,
        limit: u32,
    ) -> QidResult<u64> {
        if i64::try_from(now).is_err() || limit > 1000 {
            return Err(QidError::BadRequest {
                message: "invalid expiry cleanup bound".into(),
            });
        }
        if limit == 0 {
            return Ok(0);
        }
        let guard = self.save_lock.clone().lock_owned().await;
        let mut store = self.store.clone().write_owned().await;
        let mut candidates: Vec<(u64, u8, String)> = Vec::new();
        for (key, interaction) in &store.aauth_person_token_interactions {
            if interaction.expires_at <= now {
                candidates.push((interaction.expires_at, 0, key.clone()));
            }
        }
        for (key, grant) in &store.aauth_person_token_grants {
            if grant.expires_at <= now {
                candidates.push((grant.expires_at, 1, key.clone()));
            }
        }
        candidates.sort();
        candidates.truncate(limit as usize);
        if candidates.is_empty() {
            return Ok(0);
        }
        let (caller, _alive) = tokio::sync::oneshot::channel::<()>();
        let repo = self.clone();
        tokio::spawn(async move {
            let mut previous_interactions = Vec::new();
            let mut previous_grants = Vec::new();
            for (_, kind, key) in &candidates {
                if *kind == 0 {
                    previous_interactions.push((
                        key.clone(),
                        store.replace_aauth_person_token_interaction(key, None),
                    ));
                } else {
                    previous_grants.push((
                        key.clone(),
                        store.replace_aauth_person_token_grant(key, None),
                    ));
                }
            }
            if let Err(error) = repo
                .persist_unless_cancelled(&guard, &store, || caller.is_closed())
                .await
            {
                for (key, prev) in previous_interactions {
                    store.replace_aauth_person_token_interaction(&key, prev);
                }
                for (key, prev) in previous_grants {
                    store.replace_aauth_person_token_grant(&key, prev);
                }
                return Err(error);
            }
            Ok(candidates.len() as u64)
        })
        .await
        .map_err(|_| QidError::Internal {
            message: "aauth person token storage task failed".into(),
        })?
    }

    async fn record_aauth_replay_signature(
        &self,
        realm_id: &str,
        issuer: &str,
        thumbprint: &str,
        signature_digest: &[u8; 32],
        expires_at: u64,
        now: u64,
    ) -> QidResult<bool> {
        if i64::try_from(expires_at).is_err() || i64::try_from(now).is_err() {
            return Err(QidError::BadRequest {
                message: "invalid aauth replay signature time".into(),
            });
        }
        let mut store = self.store.write().await;
        let retained = store.aauth_replay_signatures.len();
        store
            .aauth_replay_signatures
            .retain(|_, expires| *expires >= now);
        let pruned = store.aauth_replay_signatures.len() != retained;
        let key =
            replay_signature_key(realm_id, issuer, thumbprint, &hex::encode(signature_digest));
        if store.aauth_replay_signatures.contains_key(&key) {
            drop(store);
            if pruned {
                // Durable even when the matching record itself is unchanged:
                // expiry pruning must survive a crash the same way a new
                // record does.
                self.flush_store().await?;
            }
            return Ok(false);
        }
        store.aauth_replay_signatures.insert(key, expires_at);
        drop(store);
        // Replay recording is security-sensitive: it must be durable before
        // returning `Ok` regardless of `FileFlushMode`. `save()` in
        // `Interval` mode only marks the store dirty, so a crash before the
        // background flush would lose the record and admit a replay. Use the
        // existing immediate persistence path (`flush_store`, stage+rename)
        // instead of a parallel writer.
        self.flush_store().await?;
        Ok(true)
    }
}

impl FileRepository {
    pub(super) async fn write_locked_store(
        &self,
        save_guard: &impl Sync,
        store: &Store,
    ) -> QidResult<()> {
        self.persist_unless_cancelled(save_guard, store, || false)
            .await
    }

    pub(super) async fn persist_unless_cancelled(
        &self,
        save_guard: &impl Sync,
        store: &Store,
        cancelled: impl FnOnce() -> bool,
    ) -> QidResult<()> {
        let content = serde_json::to_string(store).map_err(|_| QidError::Internal {
            message: "failed to serialize store".into(),
        })?;
        self.write_store_unless_cancelled(save_guard, &content, cancelled)
            .await
    }

    async fn insert_password_reset_token(
        &self,
        token: PasswordResetToken,
        budget: Option<(u64, u32)>,
    ) -> QidResult<bool> {
        let repo = self.clone();
        let mutation = async move {
            // Keep tentative state isolated until persistence or rollback completes.
            let save_guard = match repo.flush_mode {
                FileFlushMode::Immediate => Some(repo.save_lock.lock().await),
                FileFlushMode::Interval(_) => None,
            };
            let mut store = repo.store.write().await;
            reject_duplicate_id(store.password_reset_tokens.contains_key(&token.id), || {
                format!("Password reset token ID {} already exists", token.id)
            })?;
            if let Some((start, max_issuances)) = budget {
                let count = store
                    .password_reset_tokens
                    .values()
                    .filter(|existing| {
                        existing.realm_id == token.realm_id
                            && existing.user_id == token.user_id
                            && existing.created_at_epoch_seconds >= start
                    })
                    .count();
                if count as u128 >= u128::from(max_issuances) {
                    return Ok(false);
                }
            }
            let id = token.id.clone();
            store.password_reset_tokens.insert(id.clone(), token);
            let result = repo.persist_reset_store(save_guard.as_ref(), &store).await;
            if result.is_err() {
                store.password_reset_tokens.remove(&id);
            }
            result.map(|()| true)
        };
        if self.flush_mode == FileFlushMode::Immediate {
            // Dropping the caller must not abandon persistence or rollback.
            tokio::spawn(mutation)
                .await
                .map_err(|e| QidError::Internal {
                    message: format!("password reset insert task failed: {e}"),
                })?
        } else {
            mutation.await
        }
    }

    async fn persist_reset_store(
        &self,
        save_guard: Option<&tokio::sync::MutexGuard<'_, ()>>,
        store: &Store,
    ) -> QidResult<()> {
        let Some(save_guard) = save_guard else {
            self.dirty.store(true, Ordering::Release);
            return Ok(());
        };
        #[cfg(test)]
        self.before_flush().await?;
        let content = serde_json::to_string(store).map_err(|e| QidError::Internal {
            message: format!("failed to serialize store: {e}"),
        })?;
        self.write_store_content_locked(save_guard, &content).await
    }

    async fn replace_password_with_reset_token_inner(
        &self,
        id: &str,
        realm_id: &RealmId,
        token_hash: &str,
        device_id: Option<&str>,
        credential: &PasswordCredential,
        consumed_at: u64,
    ) -> QidResult<()> {
        // Lock order is save -> store. Keep the exclusive Store lock through
        // persistence/rollback so readers and unrelated writers cannot observe
        // tentative credentials or have their changes overwritten by rollback.
        let save_guard = if self.flush_mode == FileFlushMode::Immediate {
            Some(self.save_lock.lock().await)
        } else {
            None
        };
        let mut store = self.store.write().await;
        let token = store
            .password_reset_tokens
            .get_mut(id)
            .ok_or_else(|| QidError::NotFound {
                resource: "password reset token".into(),
            })?;
        crate::domain::validate_password_reset(
            token,
            realm_id,
            token_hash,
            device_id,
            credential,
            consumed_at,
        )?;
        let previous_token = token.clone();
        token.consumed_at_epoch_seconds = Some(consumed_at);
        let previous = store
            .credentials_password
            .insert(credential.user_id.clone(), credential.clone());
        let result = self.persist_reset_store(save_guard.as_ref(), &store).await;
        if result.is_err() {
            match previous {
                Some(previous) => {
                    store
                        .credentials_password
                        .insert(credential.user_id.clone(), previous);
                }
                None => {
                    store.credentials_password.remove(&credential.user_id);
                }
            }
            store
                .password_reset_tokens
                .insert(id.to_owned(), previous_token);
        }
        result
    }
}

fn validate_identity_link(
    store: &Store,
    link: &CiamIdentityLink,
    user_realm: Option<&str>,
) -> QidResult<()> {
    link.validate()?;
    let existing = store.ciam_identity_links.get(&link.id);
    crate::domain::validate_ciam_identity_link_state(link, existing)?;
    crate::domain::validate_ciam_identity_link_owner(link, user_realm)?;
    if store.ciam_identity_links.values().any(|stored| {
        link.verified
            && stored.verified
            && stored.id != link.id
            && stored.realm_id == link.realm_id
            && stored.provider == link.provider
            && stored.external_subject == link.external_subject
    }) {
        return Err(QidError::BadRequest {
            message: "CIAM identity link external subject is already linked".to_string(),
        });
    }
    Ok(())
}

impl Store {
    fn owns_attestation(&self, a: &Attestation) -> bool {
        self.realm_issuers.contains_key(&a.realm_id) && self.attestation_user_matches(a)
    }

    pub(super) fn attestation_user_matches(&self, a: &Attestation) -> bool {
        self.users
            .get(&a.user_id)
            .is_some_and(|u| u.id == a.user_id && u.realm_id == a.realm_id)
    }

    pub(super) fn replace_attestation(
        &mut self,
        user: &str,
        next: Option<Attestation>,
    ) -> Option<Attestation> {
        let previous = self.ciam_attestations.remove(user);
        if let Some(a) = &previous {
            self.attestation_expiries
                .remove(&(a.expires_at_epoch_seconds, user.to_owned()));
        }
        if let Some(a) = next {
            self.attestation_expiries
                .insert((a.expires_at_epoch_seconds, user.to_owned()));
            self.ciam_attestations.insert(user.to_owned(), a);
        }
        previous
    }
}

impl FileRepository {
    async fn change_attestations(
        &self,
        audit: Option<&AuditEvent>,
        select: impl FnOnce(&Store) -> QidResult<Vec<(String, Option<Attestation>)>> + Send,
    ) -> QidResult<u64> {
        let guard = self.save_lock.clone().lock_owned().await;
        let mut store = self.store.clone().write_owned().await;
        let mut changes = select(&store)?;
        if changes.is_empty() && audit.is_none() {
            return Ok(0);
        }
        let audit_len = store.audit_events.len();
        if let Some(event) = audit {
            push_audit_event(&mut store.audit_events, event)?;
        }
        let audited = audit.is_some();
        let (caller, _alive) = tokio::sync::oneshot::channel::<()>();
        // Move both guards into the task: cancellation cannot expose tentative
        // state, and rollback restores rows, expiry keys and the audit tail.
        let repo = self.clone();
        tokio::spawn(async move {
            for (user, next) in &mut changes {
                *next = store.replace_attestation(user, next.take());
            }
            if let Err(error) = repo
                .persist_unless_cancelled(&guard, &store, || audited && caller.is_closed())
                .await
            {
                store.audit_events.truncate(audit_len);
                for (user, previous) in changes {
                    store.replace_attestation(&user, previous);
                }
                return Err(error);
            }
            Ok(changes.len() as u64)
        })
        .await
        .map_err(|_| QidError::Internal {
            message: "attestation storage task failed".into(),
        })?
    }
}
