//! Browser session management.

use qid_core::config::BrowserSessionConfig;
use qid_core::error::QidResult;
use qid_core::models::Session;
use qid_core::state::SharedState;
use qid_ops::{CacheKey, CachePut};
use qid_storage::prelude::*;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

/// A browser session record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrowserSession {
    pub id: String,
    pub user_id: String,
    pub realm_id: String,
}

/// Manages browser sessions.
/// Invalidates cached browser sessions after authoritative revocation.
pub trait SessionCacheInvalidator: Send + Sync + 'static {
    fn invalidate(&self, session_id: &str);
}

impl<R: Repository> SessionCacheInvalidator for SharedState<R> {
    fn invalidate(&self, session_id: &str) {
        self.session_cache_delete(session_id);
    }
}

pub struct SessionManager<R: SessionRepository + ?Sized> {
    repo: Arc<R>,
    cache: Option<Arc<dyn SessionCacheInvalidator>>,
    idle_timeout_minutes: u64,
    absolute_timeout_hours: u64,
}

impl<R: SessionRepository + ?Sized> SessionManager<R> {
    pub(crate) fn from_browser_session_config(
        repo: Arc<R>,
        config: &BrowserSessionConfig,
        cache: Arc<dyn SessionCacheInvalidator>,
    ) -> Self {
        Self::with_cache(
            repo,
            config.idle_timeout_minutes,
            config.absolute_timeout_hours,
            cache,
        )
    }

    pub(crate) fn with_cache(
        repo: Arc<R>,
        idle_timeout_minutes: u64,
        absolute_timeout_hours: u64,
        cache: Arc<dyn SessionCacheInvalidator>,
    ) -> Self {
        let mut manager = Self::new(repo, idle_timeout_minutes, absolute_timeout_hours);
        manager.cache = Some(cache);
        manager
    }

    pub fn new(repo: Arc<R>, idle_timeout_minutes: u64, absolute_timeout_hours: u64) -> Self {
        Self {
            repo,
            cache: None,
            idle_timeout_minutes,
            absolute_timeout_hours,
        }
    }

    fn expiry_bounds(&self, now: u64) -> QidResult<(u64, u64)> {
        let idle = self
            .idle_timeout_minutes
            .checked_mul(60)
            .and_then(|seconds| now.checked_add(seconds))
            .ok_or_else(|| qid_core::error::QidError::Internal {
                message: "browser session idle expiry is not representable".to_string(),
            })?;
        let absolute = self
            .absolute_timeout_hours
            .checked_mul(3600)
            .and_then(|seconds| now.checked_add(seconds))
            .ok_or_else(|| qid_core::error::QidError::Internal {
                message: "browser session absolute expiry is not representable".to_string(),
            })?;
        Ok((idle, absolute))
    }

    pub async fn create(
        &self,
        realm_id: &str,
        user_id: &str,
        acr: &str,
        amr: &[String],
    ) -> QidResult<Session> {
        let now = qid_core::util::now_seconds();
        let (idle_expires_at, absolute_expires_at) = self.expiry_bounds(now)?;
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
            if let Some(cache) = &self.cache {
                cache.invalidate(old_id);
            }
        }
        self.create(realm_id, user_id, acr, amr).await
    }

    pub async fn get(&self, id: &str) -> QidResult<Option<Session>> {
        let session = self.repo.get_session(id).await?;
        if let Some(ref s) = session
            && !session_is_active(s, qid_core::util::now_seconds())
        {
            return Ok(None);
        }
        Ok(session)
    }

    pub async fn revoke(&self, id: &str, realm_scope: Option<&str>) -> QidResult<bool> {
        self.repo.revoke_session(id, realm_scope).await
    }
}

fn generate_session_id() -> String {
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    format!("sid_{}", qid_core::util::hex_encode_lower(&bytes))
}

pub fn session_is_active(session: &Session, now_epoch: u64) -> bool {
    session.is_active(now_epoch)
}

pub fn session_cache_key(session_id: &str) -> QidResult<CacheKey> {
    CacheKey::new("session", session_id.as_bytes())
}

pub fn session_cache_put(session: &Session, now_epoch: u64) -> QidResult<Option<CachePut>> {
    if !session_is_active(session, now_epoch) {
        return Ok(None);
    }
    let ttl_seconds = session
        .idle_expires_at
        .min(session.absolute_expires_at)
        .saturating_sub(now_epoch);
    if ttl_seconds == 0 {
        return Ok(None);
    }
    let value = serde_json::to_vec(session).map_err(|err| qid_core::error::QidError::Internal {
        message: format!("failed to encode session cache value: {err}"),
    })?;
    Ok(Some(CachePut {
        key: session_cache_key(&session.id)?,
        value,
        ttl_seconds,
    }))
}

pub fn decode_cached_session(value: &[u8], now_epoch: u64) -> QidResult<Option<Session>> {
    let session: Session =
        serde_json::from_slice(value).map_err(|err| qid_core::error::QidError::Internal {
            message: format!("failed to decode session cache value: {err}"),
        })?;
    if session_is_active(&session, now_epoch) {
        Ok(Some(session))
    } else {
        Ok(None)
    }
}

#[cfg(test)]
#[path = "browser/cache_tests.rs"]
mod cache_tests;

#[cfg(test)]
#[path = "browser/tests.rs"]
mod tests;
