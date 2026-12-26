use async_trait::async_trait;

use super::*;

#[async_trait]
impl SessionRepository for FileRepository {
    async fn create_session(&self, session: &Session) -> QidResult<()> {
        crate::domain::validate_session_times(session)?;
        let session = session.clone();
        self.put_record(
            |s| &mut s.sessions,
            move |store| {
                if store.sessions.contains_key(&session.id) {
                    return Err(crate::domain::session_creation_conflict(&session.id));
                }
                Ok(Some((session.id.clone(), session)))
            },
        )
        .await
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
        let (id, realm) = (id.to_owned(), realm.to_owned());
        self.commit_change(move |store| {
            let Some(session) = store
                .sessions
                .get_mut(&id)
                .filter(|s| s.realm_id == realm && s.is_active(now))
            else {
                return Ok((false, None));
            };
            let previous = std::mem::replace(&mut session.idle_expires_at, idle_expires_at);
            Ok((
                true,
                Some(move |store: &mut Store, _| {
                    if let Some(session) = store.sessions.get_mut(&id) {
                        session.idle_expires_at = previous;
                    }
                }),
            ))
        })
        .await
    }

    async fn revoke_session(&self, id: &str, realm_scope: Option<&str>) -> QidResult<bool> {
        Ok(self
            .commit_revocation(id, realm_scope, None, &[], 0)
            .await?
            .is_revoked())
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
