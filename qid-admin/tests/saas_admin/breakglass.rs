use super::*;

#[tokio::test]
async fn breakglass_session_revoke_requires_breakglass_role_and_audits_incident() {
    let (app, state, db) = setup_with_admins(&["breakglass@example.com"]).await;
    let now = qid_core::util::now_seconds();
    state
        .repo
        .create_realm(
            &"tenant-saas".into(),
            &"realm-bg".into(),
            "https://id.example.com/realms/bg",
            None,
        )
        .await
        .unwrap();
    state
        .repo
        .create_user(&User {
            id: "user-bg".to_string(),
            realm_id: "realm-bg".to_string(),
            email: Some("breakglass-target@example.com".to_string()),
            email_verified: true,
            display_name: Some("Breakglass Target".to_string()),
            failed_login_attempts: 0,
            locked_until: None,
            org: None,
        })
        .await
        .unwrap();
    state
        .repo
        .create_session(&Session {
            id: "session-bg".to_string(),
            realm_id: "realm-bg".to_string(),
            user_id: "user-bg".to_string(),
            auth_time: now,
            acr: Some("phr".to_string()),
            amr: vec!["webauthn".to_string()],
            idle_expires_at: now + 600,
            absolute_expires_at: now + 3600,
            revoked: false,
            created_at: now,
            cnf: None,
        })
        .await
        .unwrap();

    let owner_response = app
        .clone()
        .oneshot(json_request(
            Method::POST,
            "/admin/api/v1/breakglass/sessions/session-bg/revoke",
            r#"{"incident_id":"inc-1","justification":"suspected account takeover"}"#,
        ))
        .await
        .unwrap();
    assert_eq!(owner_response.status(), StatusCode::UNAUTHORIZED);
    assert!(
        !state
            .repo
            .get_session("session-bg")
            .await
            .unwrap()
            .unwrap()
            .revoked
    );

    let breakglass_response = app
        .clone()
        .oneshot(breakglass_request(
            Method::POST,
            "/admin/api/v1/breakglass/sessions/session-bg/revoke",
            r#"{"incident_id":"inc-1","justification":"suspected account takeover"}"#,
        ))
        .await
        .unwrap();
    assert_eq!(breakglass_response.status(), StatusCode::OK);
    let body = response_json(breakglass_response).await;
    assert_eq!(body["session_id"], "session-bg");
    assert_eq!(body["revoked"], true);
    assert_eq!(body["incident_id"], "inc-1");

    assert!(
        state
            .repo
            .get_session("session-bg")
            .await
            .unwrap()
            .unwrap()
            .revoked
    );
    let events = state
        .repo
        .list_audit_events(Some(&"realm-bg".into()), 10)
        .await
        .unwrap();
    let event = events
        .iter()
        .find(|event| event.action == "breakglass.session_revoke")
        .expect("break-glass audit event not found");
    assert_eq!(event.actor, "breakglass@example.com");
    assert_eq!(event.reason, "emergency-session-containment");
    assert_eq!(event.metadata_json["operation"]["breakglass"], true);
    assert_eq!(event.metadata_json["operation"]["incident_id"], "inc-1");
    let metadata = serde_json::to_string(&event.metadata_json).unwrap();
    assert!(!metadata.contains("breakglass-admin-session"));
    assert!(
        event.metadata_json["admin_session"]
            .get("admin_session_id")
            .is_none()
    );
    db.close().await;
}

#[tokio::test]
async fn breakglass_role_cannot_write_global_audit_retention() {
    let (app, state, db) = setup_with_admins(&["breakglass@example.com"]).await;

    let request = breakglass_request(
        Method::PUT,
        "/admin/api/v1/audit/retention",
        r#"{"retention_days":36500,"legal_hold":true}"#,
    );

    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert!(
        matches!(
            state.repo.get_audit_retention_config(None).await,
            Ok(None) | Err(_)
        ),
        "breakglass must not store a global audit retention config"
    );
    db.close().await;
}
