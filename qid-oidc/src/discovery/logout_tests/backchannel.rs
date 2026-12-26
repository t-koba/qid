use super::super::*;
use super::*;
use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use qid_core::models::Session;
use serde_json::json;
use tower::ServiceExt;

fn take_revokes() -> Vec<(String, Option<String>)> {
    REVOKES.with(|calls| std::mem::take(&mut *calls.borrow_mut()))
}

impl Drop for TestFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[tokio::test]
async fn backchannel_sub_route_scopes_writes_to_validated_issuer_realm() {
    let (_file, state) = logout_state().await;
    let repo = &state.repo;
    let realm_id = state.config.realms[0].id.as_str();
    let issuer = state.config.realms[0].issuer.clone();
    let signer = &state.signer;
    let now = util::now_seconds();
    for (id, realm, user, revoked) in [
        ("local-a", realm_id, "user", false),
        ("local-b", realm_id, "user", false),
        ("already-revoked", realm_id, "user", true),
        ("other-user", realm_id, "other-user", false),
        ("foreign", "other-realm", "user", false),
    ] {
        repo.create_session(&Session {
            id: id.into(),
            realm_id: realm.into(),
            user_id: user.into(),
            auth_time: now,
            acr: None,
            amr: vec!["pwd".into()],
            idle_expires_at: now + 600,
            absolute_expires_at: now + 600,
            revoked,
            created_at: now,
            cnf: None,
        })
        .await
        .unwrap();
        state
            .session_cache_put(id.into(), id.as_bytes().to_vec(), 60)
            .unwrap();
    }
    let mut unchanged = Vec::new();
    for id in ["already-revoked", "other-user", "foreign"] {
        unchanged.push((
            id,
            serde_json::to_value(repo.get_session(id).await.unwrap()).unwrap(),
        ));
    }
    let mut claims = JwtClaims {
        iss: Some(issuer),
        sub: Some("user".into()),
        aud: Some(Audience::single("par-client")),
        exp: Some(now as usize + 300),
        nbf: Some(now as usize),
        iat: Some(now as usize),
        jti: Some(ulid::Ulid::new().to_string()),
        extra: HashMap::from([(
            "events".into(),
            json!({"http://schemas.openid.net/event/backchannel-logout": {}}),
        )]),
    };
    let path = state.paths.backchannel_logout.clone();
    let app = routes(&state.paths).with_state(state.clone());
    // Direct object-key lookup must keep rejecting absent/non-object events.
    for events in [
        None,
        Some(json!(null)),
        Some(json!(false)),
        Some(json!(1)),
        Some(json!("http://schemas.openid.net/event/backchannel-logout")),
        Some(json!([{"http://schemas.openid.net/event/backchannel-logout": {}}])),
        Some(json!({"unrelated": {}})),
    ] {
        claims.extra.remove("events");
        if let Some(events) = events {
            claims.extra.insert("events".into(), events);
        }
        let token = signer.sign(&claims).unwrap();
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(&path)
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(format!(
                        "logout_token={}",
                        urlencoding::encode(&token)
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert!(take_revokes().is_empty());
        for id in ["local-a", "local-b"] {
            assert!(!repo.get_session(id).await.unwrap().unwrap().revoked);
            assert_eq!(state.session_cache_get(id), Some(id.as_bytes().to_vec()));
        }
    }
    claims.extra.insert(
        "events".into(),
        json!({"http://schemas.openid.net/event/backchannel-logout": {}}),
    );
    let token = signer.sign(&claims).unwrap();
    for attempt in 0..2 {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(&path)
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(format!(
                        "logout_token={}",
                        urlencoding::encode(&token)
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap(),
            json!({"result": "acknowledged"})
        );
        let mut calls = take_revokes();
        calls.sort();
        assert_eq!(
            calls,
            if attempt == 0 {
                vec![
                    ("local-a".into(), Some(realm_id.into())),
                    ("local-b".into(), Some(realm_id.into())),
                ]
            } else {
                vec![]
            }
        );
        for id in ["local-a", "local-b"] {
            assert!(repo.get_session(id).await.unwrap().unwrap().revoked);
            assert!(state.session_cache_get(id).is_none());
        }
        for (id, before) in &unchanged {
            assert_eq!(
                &serde_json::to_value(repo.get_session(id).await.unwrap()).unwrap(),
                before
            );
            assert_eq!(state.session_cache_get(id), Some(id.as_bytes().to_vec()));
        }
    }
}

#[async_trait::async_trait]
impl SessionRepository for FaultySessions {
    async fn create_session(&self, session: &Session) -> QidResult<()> {
        self.sessions.lock().unwrap().push(session.clone());
        Ok(())
    }

    async fn get_session(&self, id: &str) -> QidResult<Option<Session>> {
        self.check(Fault::Get)?;
        Ok(self
            .sessions
            .lock()
            .unwrap()
            .iter()
            .find(|s| s.id == id)
            .cloned())
    }

    async fn update_session_idle_expiry(
        &self,
        _: &str,
        _: &str,
        _: u64,
        _: u64,
    ) -> QidResult<bool> {
        panic!("logout must not update session expiry")
    }

    async fn revoke_session(&self, id: &str, scope: Option<&str>) -> QidResult<bool> {
        let fault = *self.fault.lock().unwrap();
        if let Some(Fault::Revoke(target)) = fault
            && id == target
        {
            self.check(Fault::Revoke(target))?;
        }
        let mut sessions = self.sessions.lock().unwrap();
        let Some(session) = sessions
            .iter_mut()
            .find(|s| s.id == id && scope.is_none_or(|realm| s.realm_id == realm) && !s.revoked)
        else {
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
        self.check(Fault::List)?;
        Ok(self
            .sessions
            .lock()
            .unwrap()
            .iter()
            .filter(|s| s.realm_id == realm_id && user_id.is_none_or(|user| s.user_id == user))
            .cloned()
            .collect())
    }
}

#[async_trait::async_trait]
impl OidcLogoutDeliveryRepository for FaultySessions {
    async fn revoke_session_and_enqueue_oidc_logout_deliveries(
        &self,
        session_id: &str,
        realm_id: &str,
        _: Option<&[String]>,
        deliveries: &[OidcLogoutDeliveryRecord],
        _: usize,
    ) -> QidResult<OidcLogoutRevocationResult> {
        let fault = *self.fault.lock().unwrap();
        if let Some(Fault::Revoke(target)) = fault
            && session_id == target
        {
            self.check(Fault::Revoke(target))?;
        }
        self.revocation_attempts
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if self
            .participants_changed_once
            .swap(false, std::sync::atomic::Ordering::Relaxed)
        {
            return Ok(OidcLogoutRevocationResult::ParticipantsChanged);
        }
        let mut sessions = self.sessions.lock().unwrap();
        let Some(session) = sessions.iter_mut().find(|session| {
            session.id == session_id && session.realm_id == realm_id && !session.revoked
        }) else {
            return Ok(OidcLogoutRevocationResult::SessionUnavailable);
        };
        session.revoked = true;
        let revoked = session.clone();
        drop(sessions);
        self.deliveries
            .lock()
            .unwrap()
            .extend_from_slice(deliveries);
        Ok(OidcLogoutRevocationResult::Revoked(Box::new(revoked)))
    }

    async fn claim_oidc_logout_deliveries(
        &self,
        _: u64,
        _: u64,
        _: usize,
    ) -> QidResult<Vec<OidcLogoutDeliveryRecord>> {
        Ok(Vec::new())
    }

    async fn retry_oidc_logout_delivery(&self, _: &str, _: &str, _: u64) -> QidResult<bool> {
        Ok(false)
    }

    async fn delete_oidc_logout_delivery(&self, _: &str, _: &str) -> QidResult<bool> {
        Ok(false)
    }

    async fn cleanup_expired_oidc_logout_deliveries(&self, _: u64, _: usize) -> QidResult<u64> {
        Ok(0)
    }
}

#[tokio::test]
async fn backchannel_session_failures_do_not_acknowledge_and_allow_retry() {
    for (sid, sub, fault) in [
        (Some("local-a"), None, Fault::Revoke("local-a")),
        (None, Some("user"), Fault::List),
        (None, Some("user"), Fault::Revoke("local-b")),
        // The sid fallback lookup is also authoritative when revocation is a no-op.
        (Some("already-revoked"), None, Fault::Get),
    ] {
        let (_file, state) = logout_state().await;
        let sessions = faulty_sessions(&state).await;
        let mut claims = logout_claims(&state);
        claims.sub = sub.map(str::to_owned);
        if let Some(sid) = sid {
            claims.extra.insert("sid".into(), json!(sid));
        }
        let token = state.signer.sign(&claims).unwrap();
        *sessions.fault.lock().unwrap() = Some(fault);
        let response = backchannel_logout_with_sessions(
            &state,
            &sessions,
            BackchannelLogoutRequest {
                logout_token: token.clone(),
            },
        )
        .await;
        assert_session_failure(response).await;
        let partial = fault == Fault::Revoke("local-b");
        assert_eq!(sessions.revoked("local-a"), partial);
        assert_eq!(state.session_cache_get("local-a").is_none(), partial);
        assert!(!sessions.revoked("local-b"));
        assert!(state.session_cache_get("local-b").is_some());
        assert!(state.session_cache_get("already-revoked").is_some());

        *sessions.fault.lock().unwrap() = None;
        for _ in 0..2 {
            let response = backchannel_logout_with_sessions(
                &state,
                &sessions,
                BackchannelLogoutRequest {
                    logout_token: token.clone(),
                },
            )
            .await;
            assert_eq!(response.status(), StatusCode::OK);
            let body = axum::body::to_bytes(response.into_body(), 4096)
                .await
                .unwrap();
            assert_eq!(
                serde_json::from_slice::<Value>(&body).unwrap(),
                json!({"result": "acknowledged"})
            );
        }
        for id in if sub.is_some() {
            vec!["local-a", "local-b"]
        } else {
            vec![sid.unwrap()]
        } {
            assert!(sessions.revoked(id));
            assert!(state.session_cache_get(id).is_none());
        }
        for id in ["foreign", "other-user"] {
            assert!(!sessions.revoked(id));
            assert!(state.session_cache_get(id).is_some());
        }
        take_revokes();
    }
}
