//! Browser session management.

use qid_core::config::BrowserSessionConfig;
use qid_core::error::QidResult;
use qid_core::models::Session;
use qid_storage::prelude::*;
use rand::RngCore;
use std::sync::Arc;

pub struct SessionManager<R: SessionRepository + ?Sized> {
    repo: Arc<R>,
    idle_timeout_minutes: u64,
    absolute_timeout_hours: u64,
}

impl<R: SessionRepository + ?Sized> SessionManager<R> {
    pub(crate) fn from_browser_session_config(repo: Arc<R>, config: &BrowserSessionConfig) -> Self {
        Self::new(
            repo,
            config.idle_timeout_minutes,
            config.absolute_timeout_hours,
        )
    }

    pub fn new(repo: Arc<R>, idle_timeout_minutes: u64, absolute_timeout_hours: u64) -> Self {
        Self {
            repo,
            idle_timeout_minutes,
            absolute_timeout_hours,
        }
    }

    pub async fn create(
        &self,
        realm_id: &str,
        user_id: &str,
        acr: &str,
        amr: &[String],
    ) -> QidResult<Session> {
        let now = qid_core::util::now_seconds();
        let idle_expires_at = session_deadline(now, self.idle_timeout_minutes, 60)?;
        let absolute_expires_at = session_deadline(now, self.absolute_timeout_hours, 3600)?;
        let session = Session {
            id: generate_session_id(),
            realm_id: realm_id.to_string(),
            user_id: user_id.to_string(),
            auth_time: now,
            acr: Some(acr.to_string()),
            amr: amr.to_vec(),
            idle_expires_at,
            absolute_expires_at,
            revoked: false,
            created_at: now,
            cnf: None,
        };
        self.repo.create_session(&session).await?;
        Ok(session)
    }

    /// Create a new session after successful authentication, optionally
    /// revoking an existing session to prevent session fixation.
    pub async fn create_with_regeneration(
        &self,
        realm_id: &str,
        user_id: &str,
        acr: &str,
        amr: &[String],
        old_session_id: Option<&str>,
    ) -> QidResult<Session> {
        if let Some(old_id) = old_session_id {
            self.repo.revoke_session(old_id, Some(realm_id)).await?;
        }
        self.create(realm_id, user_id, acr, amr).await
    }

    pub async fn get(&self, id: &str) -> QidResult<Option<Session>> {
        let session = self.repo.get_session(id).await?;
        if let Some(ref s) = session
            && !s.is_active(qid_core::util::now_seconds())
        {
            return Ok(None);
        }
        Ok(session)
    }

    pub async fn revoke(&self, id: &str, realm_scope: Option<&str>) -> QidResult<bool> {
        self.repo.revoke_session(id, realm_scope).await
    }
}

pub(crate) fn session_deadline(now: u64, count: u64, seconds_per_unit: u64) -> QidResult<u64> {
    count
        .checked_mul(seconds_per_unit)
        .and_then(|seconds| now.checked_add(seconds))
        .filter(|deadline| i64::try_from(*deadline).is_ok())
        .ok_or_else(|| qid_core::error::QidError::Internal {
            message: "browser session expiry is not representable".into(),
        })
}

fn generate_session_id() -> String {
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    format!("sid_{}", qid_core::util::hex_encode_lower(&bytes))
}

#[cfg(test)]
#[path = "browser/tests.rs"]
mod tests;
