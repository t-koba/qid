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
        }
        if let Some(enrollment) = next {
            self.aauth_enrollment_expiries
                .insert((enrollment.expires_at_epoch_seconds, key.to_owned()));
            self.aauth_agent_enrollments
                .insert(key.to_owned(), enrollment);
        }
        previous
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
