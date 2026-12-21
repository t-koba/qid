use super::*;
use qid_core::error::QidError;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};

#[derive(Default)]
struct FailingSessionRepo {
    sessions: Mutex<Vec<Session>>,
    fail_revoke: AtomicBool,
    fail_create: AtomicBool,
    create_calls: AtomicUsize,
}

#[async_trait::async_trait]
impl SessionRepository for FailingSessionRepo {
    async fn create_session(&self, session: &Session) -> QidResult<()> {
        self.create_calls.fetch_add(1, Ordering::SeqCst);
        if self.fail_create.load(Ordering::SeqCst) {
            return Err(QidError::Storage {
                message: "replacement creation failed".to_string(),
            });
        }
        self.sessions.lock().unwrap().push(session.clone());
        Ok(())
    }

    async fn get_session(&self, id: &str) -> QidResult<Option<Session>> {
        Ok(self
            .sessions
            .lock()
            .unwrap()
            .iter()
            .find(|session| session.id == id)
            .cloned())
    }

    async fn update_session_idle_expiry(
        &self,
        _id: &str,
        _idle_expires_at: u64,
        _realm_scope: Option<&str>,
    ) -> QidResult<bool> {
        Ok(false)
    }

    async fn revoke_session(&self, id: &str, realm_scope: Option<&str>) -> QidResult<bool> {
        if self.fail_revoke.load(Ordering::SeqCst) {
            return Err(QidError::Storage {
                message: "old session revocation failed".to_string(),
            });
        }
        let mut sessions = self.sessions.lock().unwrap();
        let Some(session) = sessions.iter_mut().find(|session| {
            session.id == id && realm_scope.is_none_or(|realm| session.realm_id == realm)
        }) else {
            return Ok(false);
        };
        session.revoked = true;
        Ok(true)
    }

    async fn list_sessions(
        &self,
        realm_id: &str,
        user_id: Option<&str>,
    ) -> QidResult<Vec<Session>> {
        Ok(self
            .sessions
            .lock()
            .unwrap()
            .iter()
            .filter(|session| {
                session.realm_id == realm_id && user_id.is_none_or(|user| session.user_id == user)
            })
            .cloned()
            .collect())
    }
}

#[tokio::test]
async fn regeneration_returns_revocation_errors_before_issuing_a_replacement() {
    let repo = Arc::new(FailingSessionRepo::default());
    let now = qid_core::util::now_seconds();
    repo.create_session(&Session {
        id: "old".to_string(),
        realm_id: "corp".to_string(),
        user_id: "user".to_string(),
        auth_time: now,
        acr: Some("pwd".to_string()),
        amr: vec!["pwd".to_string()],
        idle_expires_at: now + 30,
        absolute_expires_at: now + 3600,
        revoked: false,
        created_at: now,
        cnf: None,
    })
    .await
    .unwrap();
    repo.create_calls.store(0, Ordering::SeqCst);
    repo.fail_revoke.store(true, Ordering::SeqCst);
    let manager = SessionManager::new(repo.clone(), 30, 8);
    let amr = vec!["pwd".to_string()];
    let err = manager
        .create_with_regeneration("corp", "user", "pwd", &amr, Some("old"))
        .await
        .unwrap_err();
    assert!(matches!(err, QidError::Storage { .. }));
    assert_eq!(repo.create_calls.load(Ordering::SeqCst), 0);
    assert!(!repo.sessions.lock().unwrap()[0].revoked);

    repo.fail_revoke.store(false, Ordering::SeqCst);
    let replacement = manager
        .create_with_regeneration("corp", "user", "pwd", &amr, Some("old"))
        .await
        .unwrap();
    assert_eq!(repo.create_calls.load(Ordering::SeqCst), 1);
    assert_eq!(replacement.realm_id, "corp");
    assert!(repo.sessions.lock().unwrap()[0].revoked);
}
#[derive(Default)]
struct RecordingCache {
    invalidated: Mutex<Vec<String>>,
}

impl SessionCacheInvalidator for RecordingCache {
    fn invalidate(&self, session_id: &str) {
        self.invalidated
            .lock()
            .unwrap()
            .push(session_id.to_string());
    }
}

#[tokio::test]
async fn regeneration_invalidates_the_old_session_cache_after_revocation() {
    let repo = Arc::new(FailingSessionRepo::default());
    let now = qid_core::util::now_seconds();
    repo.create_session(&Session {
        id: "old".to_string(),
        realm_id: "corp".to_string(),
        user_id: "user".to_string(),
        auth_time: now,
        acr: Some("pwd".to_string()),
        amr: vec!["pwd".to_string()],
        idle_expires_at: now + 30,
        absolute_expires_at: now + 3600,
        revoked: false,
        created_at: now,
        cnf: None,
    })
    .await
    .unwrap();
    let cache = Arc::new(RecordingCache::default());
    let manager = SessionManager::with_cache(repo.clone(), 30, 8, cache.clone());
    let amr = vec!["pwd".to_string()];

    repo.fail_revoke.store(true, Ordering::SeqCst);
    assert!(
        manager
            .create_with_regeneration("corp", "user", "pwd", &amr, Some("old"))
            .await
            .is_err()
    );
    assert!(cache.invalidated.lock().unwrap().is_empty());

    repo.fail_revoke.store(false, Ordering::SeqCst);
    manager
        .create_with_regeneration("corp", "user", "pwd", &amr, Some("old"))
        .await
        .unwrap();
    assert_eq!(cache.invalidated.lock().unwrap().as_slice(), &["old"]);
}
#[tokio::test]
async fn regeneration_invalidates_cache_even_when_replacement_creation_fails() {
    let repo = Arc::new(FailingSessionRepo::default());
    let now = qid_core::util::now_seconds();
    repo.create_session(&Session {
        id: "old".to_string(),
        realm_id: "corp".to_string(),
        user_id: "user".to_string(),
        auth_time: now,
        acr: Some("pwd".to_string()),
        amr: vec!["pwd".to_string()],
        idle_expires_at: now + 30,
        absolute_expires_at: now + 3600,
        revoked: false,
        created_at: now,
        cnf: None,
    })
    .await
    .unwrap();
    repo.create_calls.store(0, Ordering::SeqCst);
    repo.fail_create.store(true, Ordering::SeqCst);
    let cache = Arc::new(RecordingCache::default());
    let manager = SessionManager::with_cache(repo.clone(), 30, 8, cache.clone());
    let err = manager
        .create_with_regeneration("corp", "user", "pwd", &["pwd".to_string()], Some("old"))
        .await
        .unwrap_err();
    assert!(matches!(err, QidError::Storage { .. }));
    assert_eq!(cache.invalidated.lock().unwrap().as_slice(), &["old"]);
    assert!(repo.sessions.lock().unwrap()[0].revoked);
}
