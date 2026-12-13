use qid_core::aauth::AgentEnrollment;

use super::{audit::push_audit_event, *};

/// Length-prefix each scope so delimiter-bearing components cannot alias.
pub(super) fn enrollment_key(realm_id: &str, issuer: &str, agent_id: &str) -> String {
    format!(
        "{}:{}:{}:{realm_id}{issuer}{agent_id}",
        realm_id.len(),
        issuer.len(),
        agent_id.len()
    )
}

/// Length-prefix each scope so delimiter-bearing components cannot alias.
/// Keys an enrollment lookup by its public-key thumbprint.
pub(super) fn thumbprint_key(realm_id: &str, issuer: &str, thumbprint: &str) -> String {
    format!(
        "{}:{}:{}:{realm_id}{issuer}{thumbprint}",
        realm_id.len(),
        issuer.len(),
        thumbprint.len()
    )
}

/// Length-prefix each scope so delimiter-bearing components cannot alias.
/// Keys one observed agent signature for replay protection. The digest is
/// the lowercase hex of the SHA-256 of the raw signature bytes.
pub(super) fn replay_signature_key(
    realm_id: &str,
    issuer: &str,
    thumbprint: &str,
    signature_digest_hex: &str,
) -> String {
    format!(
        "{}:{}:{}:{}:{realm_id}{issuer}{thumbprint}{signature_digest_hex}",
        realm_id.len(),
        issuer.len(),
        thumbprint.len(),
        signature_digest_hex.len()
    )
}

/// RFC 7638 thumbprint of an enrollment's public key, if it has one.
/// Enrollments without required key members (unknown key types) are stored
/// but never indexed by thumbprint. Callers combine this with `validate()`
/// so legacy rows failing current validation are never auth-indexed.
pub(super) fn enrollment_thumbprint(enrollment: &AgentEnrollment) -> Option<String> {
    qid_core::aauth::jwk_thumbprint(&enrollment.public_key_jwk)
}

impl Store {
    pub(super) fn owns_aauth_enrollment(&self, enrollment: &AgentEnrollment) -> bool {
        self.realm_issuers.contains_key(&enrollment.realm_id)
            && self.aauth_enrollment_user_matches(enrollment)
    }

    pub(super) fn aauth_enrollment_user_matches(&self, enrollment: &AgentEnrollment) -> bool {
        self.users.get(&enrollment.user_id).is_some_and(|user| {
            user.id == enrollment.user_id && user.realm_id == enrollment.realm_id
        })
    }

    pub(super) fn replace_aauth_enrollment(
        &mut self,
        key: &str,
        next: Option<AgentEnrollment>,
    ) -> Option<AgentEnrollment> {
        let previous = self.aauth_agent_enrollments.remove(key);
        if let Some(enrollment) = &previous {
            self.aauth_enrollment_expiries
                .remove(&(enrollment.expires_at_epoch_seconds, key.to_owned()));
            self.unpoint_aauth_thumbprint(key, enrollment);
        }
        if let Some(enrollment) = next {
            // Auth-facing index only admits currently-valid enrollments;
            // legacy rows stay in the map (preserved, listable, revocable)
            // but never resolve by thumbprint, matching the load rebuild.
            let indexed = enrollment
                .validate()
                .is_ok()
                .then(|| enrollment_thumbprint(&enrollment))
                .flatten()
                .map(|thumbprint| {
                    (
                        enrollment.realm_id.clone(),
                        enrollment.person_server_issuer.clone(),
                        enrollment.agent_id.clone(),
                        thumbprint,
                    )
                });
            self.aauth_enrollment_expiries
                .insert((enrollment.expires_at_epoch_seconds, key.to_owned()));
            self.aauth_agent_enrollments
                .insert(key.to_owned(), enrollment);
            if let Some((realm_id, issuer, agent_id, thumbprint)) = indexed {
                self.point_aauth_thumbprint(key, &realm_id, &issuer, &agent_id, &thumbprint);
            }
        }
        previous
    }

    /// Drop the thumbprint pointer at `key`, handing it to the smallest
    /// remaining `agent_id` sharing the same key material, if any.
    fn unpoint_aauth_thumbprint(&mut self, key: &str, removed: &AgentEnrollment) {
        let Some(thumbprint) = enrollment_thumbprint(removed) else {
            return;
        };
        let candidate = thumbprint_key(
            &removed.realm_id,
            &removed.person_server_issuer,
            &thumbprint,
        );
        if self
            .aauth_enrollment_thumbprints
            .get(&candidate)
            .is_none_or(|pointed| pointed != key)
        {
            return;
        }
        self.aauth_enrollment_thumbprints.remove(&candidate);
        let mut best: Option<(String, String)> = None;
        for (other_key, other) in &self.aauth_agent_enrollments {
            if other.realm_id == removed.realm_id
                && other.person_server_issuer == removed.person_server_issuer
                && other.validate().is_ok()
                && enrollment_thumbprint(other).as_deref() == Some(thumbprint.as_str())
                && best
                    .as_ref()
                    .is_none_or(|(agent, _)| other.agent_id < *agent)
            {
                best = Some((other.agent_id.clone(), other_key.clone()));
            }
        }
        if let Some((_, best_key)) = best {
            self.aauth_enrollment_thumbprints
                .insert(candidate, best_key);
        }
    }

    /// Point the thumbprint entry at `key` when it is vacant or names a
    /// larger `agent_id`, so shared key material resolves deterministically.
    fn point_aauth_thumbprint(
        &mut self,
        key: &str,
        realm_id: &str,
        issuer: &str,
        agent_id: &str,
        thumbprint: &str,
    ) {
        let candidate = thumbprint_key(realm_id, issuer, thumbprint);
        let replace = match self.aauth_enrollment_thumbprints.get(&candidate) {
            None => true,
            Some(other_key) => self
                .aauth_agent_enrollments
                .get(other_key)
                .is_none_or(|other| agent_id < other.agent_id.as_str()),
        };
        if replace {
            self.aauth_enrollment_thumbprints
                .insert(candidate, key.to_owned());
        }
    }

    /// Rebuild the thumbprint lookup from the rows. Used on load and after
    /// bulk retains that bypass [`Self::replace_aauth_enrollment`].
    /// Only currently-valid enrollments are indexed: legacy rows failing
    /// `validate()` stay persisted and admin-visible but never
    /// authenticate.
    pub(super) fn rebuild_aauth_thumbprint_index(&mut self) {
        self.aauth_enrollment_thumbprints.clear();
        let mut ordered: Vec<(String, String, String)> = self
            .aauth_agent_enrollments
            .iter()
            .filter(|(_, enrollment)| enrollment.validate().is_ok())
            .filter_map(|(key, enrollment)| {
                enrollment_thumbprint(enrollment).map(|thumbprint| {
                    (
                        thumbprint_key(
                            &enrollment.realm_id,
                            &enrollment.person_server_issuer,
                            &thumbprint,
                        ),
                        enrollment.agent_id.clone(),
                        key.clone(),
                    )
                })
            })
            .collect();
        // Sorted by binding key then agent: the first entry per binding is
        // the smallest `agent_id`.
        ordered.sort();
        for (candidate, _, key) in ordered {
            self.aauth_enrollment_thumbprints
                .entry(candidate)
                .or_insert(key);
        }
    }
}

impl FileRepository {
    pub(super) async fn change_aauth_enrollments(
        &self,
        audit: Option<&AuditEvent>,
        select: impl FnOnce(&Store) -> QidResult<Vec<(String, Option<AgentEnrollment>)>> + Send,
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
            for (key, next) in &mut changes {
                *next = store.replace_aauth_enrollment(key, next.take());
            }
            if let Err(error) = repo
                .persist_unless_cancelled(&guard, &store, || audited && caller.is_closed())
                .await
            {
                store.audit_events.truncate(audit_len);
                for (key, previous) in changes {
                    store.replace_aauth_enrollment(&key, previous);
                }
                return Err(error);
            }
            Ok(changes.len() as u64)
        })
        .await
        .map_err(|_| QidError::Internal {
            message: "aauth enrollment storage task failed".into(),
        })?
    }
}

/// Length-prefix each scope so delimiter-bearing components cannot alias.
/// Keys a person-token interaction by its (realm, issuer, interaction id).
pub(super) fn person_token_interaction_key(realm_id: &str, issuer: &str, id: &str) -> String {
    format!(
        "{}:{}:{}:{realm_id}{issuer}{id}",
        realm_id.len(),
        issuer.len(),
        id.len()
    )
}

/// Length-prefix each scope so delimiter-bearing components cannot alias.
/// Keys the code-hash lookup (realm, issuer, code hash) to an interaction key.
pub(super) fn person_token_code_key(realm_id: &str, issuer: &str, code_hash: &str) -> String {
    format!(
        "{}:{}:{}:{realm_id}{issuer}{code_hash}",
        realm_id.len(),
        issuer.len(),
        code_hash.len()
    )
}

/// Length-prefix each scope so delimiter-bearing components cannot alias.
/// Keys a consent grant by its exact tuple
/// (realm, issuer, agent, thumbprint, user, resource).
#[allow(clippy::too_many_arguments)]
pub(super) fn person_token_grant_key(
    realm_id: &str,
    issuer: &str,
    agent_id: &str,
    thumbprint: &str,
    user_id: &str,
    resource: &str,
) -> String {
    format!(
        "{}:{}:{}:{}:{}:{}:{realm_id}{issuer}{agent_id}{thumbprint}{user_id}{resource}",
        realm_id.len(),
        issuer.len(),
        agent_id.len(),
        thumbprint.len(),
        user_id.len(),
        resource.len()
    )
}

impl Store {
    pub(super) fn aauth_person_token_interaction_matches(
        &self,
        interaction: &qid_core::aauth::PersonTokenInteraction,
    ) -> bool {
        self.users.get(&interaction.user_id).is_some_and(|user| {
            user.id == interaction.user_id && user.realm_id == interaction.realm_id
        })
    }

    pub(super) fn replace_aauth_person_token_interaction(
        &mut self,
        key: &str,
        next: Option<qid_core::aauth::PersonTokenInteraction>,
    ) -> Option<qid_core::aauth::PersonTokenInteraction> {
        let previous = self.aauth_person_token_interactions.remove(key);
        if let Some(interaction) = &previous {
            let code_key = person_token_code_key(
                &interaction.realm_id,
                &interaction.person_server_issuer,
                &interaction.code_hash,
            );
            if self
                .aauth_person_token_code_index
                .get(&code_key)
                .is_some_and(|pointed| pointed == key)
            {
                self.aauth_person_token_code_index.remove(&code_key);
            }
        }
        if let Some(interaction) = next {
            let code_key = person_token_code_key(
                &interaction.realm_id,
                &interaction.person_server_issuer,
                &interaction.code_hash,
            );
            self.aauth_person_token_interactions
                .insert(key.to_owned(), interaction);
            self.aauth_person_token_code_index
                .insert(code_key, key.to_owned());
        }
        previous
    }

    pub(super) fn replace_aauth_person_token_grant(
        &mut self,
        key: &str,
        next: Option<qid_core::aauth::PersonTokenConsentGrant>,
    ) -> Option<qid_core::aauth::PersonTokenConsentGrant> {
        let previous = self.aauth_person_token_grants.remove(key);
        if let Some(grant) = next {
            self.aauth_person_token_grants.insert(key.to_owned(), grant);
        }
        previous
    }

    /// Rebuild the code-hash lookup from the rows. Used on load and after
    /// bulk retains that bypass [`Self::replace_aauth_person_token_interaction`].
    pub(super) fn rebuild_aauth_person_token_code_index(&mut self) {
        self.aauth_person_token_code_index.clear();
        let mut ordered: Vec<(String, String)> = self
            .aauth_person_token_interactions
            .iter()
            .map(|(key, interaction)| {
                (
                    person_token_code_key(
                        &interaction.realm_id,
                        &interaction.person_server_issuer,
                        &interaction.code_hash,
                    ),
                    key.clone(),
                )
            })
            .collect();
        ordered.sort();
        for (code_key, key) in ordered {
            self.aauth_person_token_code_index
                .entry(code_key)
                .or_insert(key);
        }
    }
}
