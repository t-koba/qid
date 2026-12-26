use async_trait::async_trait;

use super::*;

#[async_trait]
impl SessionRepository for FileRepository {
    async fn create_session(&self, session: &Session) -> QidResult<()> {
        crate::domain::validate_session_times(session)?;
        let mut store = self.store.write().await;
        if let Some(existing) = store.sessions.get(&session.id) {
            return Err(crate::domain::session_creation_conflict(&existing.id));
        }
        store.sessions.insert(session.id.clone(), session.clone());
        drop(store);
        self.save().await
    }

    async fn get_session(&self, id: &str) -> QidResult<Option<Session>> {
        Ok(self.map_get(|store| store.sessions.get(id)).await)
    }

    async fn update_session_idle_expiry(
        &self,
        id: &str,
        realm: &str,
        now: u64,
        idle_expires_at: u64,
    ) -> QidResult<bool> {
        crate::domain::validate_session_time(now)?;
        crate::domain::validate_session_time(idle_expires_at)?;
        let mut store = self.store.write().await;
        let Some(session) = store
            .sessions
            .get_mut(id)
            .filter(|s| s.realm_id == realm && s.is_active(now))
        else {
            return Ok(false);
        };
        session.idle_expires_at = idle_expires_at;
        drop(store);
        self.save().await?;
        Ok(true)
    }

    async fn revoke_session(&self, id: &str, realm_scope: Option<&str>) -> QidResult<bool> {
        let mut store = self.store.write().await;
        let Some(session) = store
            .sessions
            .get_mut(id)
            .filter(|s| realm_scope.is_none_or(|realm| s.realm_id == realm))
        else {
            return Ok(false);
        };
        if session.revoked {
            return Ok(false);
        }
        session.revoked = true;
        let realm_id = session.realm_id.clone();
        let user_id = session.user_id.clone();
        drop(store);
        self.save().await?;
        crate::traits::publish_session_revoked(realm_id, user_id, id);
        Ok(true)
    }

    async fn list_sessions(
        &self,
        realm_id: &str,
        user_id: Option<&str>,
    ) -> QidResult<Vec<Session>> {
        let store = self.store.read().await;
        let mut sessions: Vec<Session> = store
            .sessions
            .values()
            .filter(|s| s.realm_id == realm_id)
            .filter(|s| user_id.is_none_or(|uid| s.user_id == uid))
            .cloned()
            .collect();
        sessions.sort_by_key(|session| std::cmp::Reverse(session.created_at));
        Ok(sessions)
    }
}
