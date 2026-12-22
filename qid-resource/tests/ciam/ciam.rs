use super::*;

#[tokio::test]
async fn ciam_protection_evaluation_rate_limits_and_records_audit() {
    let (app, state) = setup().await;
    let cookie = add_session(&state, "user-ciam").await;
    let response = post(
        &app,
        "/api/v1/test/ciam/protection/evaluate",
        Some(&cookie),
        r#"{
            "user_id":"user-ciam",
            "client_id":"client-ciam",
            "action":"login",
            "ip":"203.0.113.10",
            "asn":"64500",
            "device_id":"device-1",
            "user_agent":"test-agent",
            "known_bad_ip":false,
            "automation_signals":[],
            "recent_attempts":25,
            "failed_attempts":10,
            "window_seconds":300,
            "now_epoch_seconds":1800000300
        }"#,
    )
    .await;

    assert_eq!(response.status(), StatusCode::OK);
    let body = json(response).await;
    assert_eq!(body["decision"]["outcome"], "rate_limit");
    assert_eq!(body["decision"]["retry_after_seconds"], 300);
    assert!(
        body["decision"]["rate_limit_key"]
            .as_str()
            .unwrap()
            .starts_with("ciam_rate_")
    );
    let realm_id = RealmId("test".to_string());
    let audits = state
        .repo
        .list_audit_events(Some(&realm_id), 10)
        .await
        .unwrap();
    assert_eq!(audits.len(), 1);
    assert_eq!(audits[0].action, "ciam.protection.evaluate");
    assert_eq!(audits[0].actor, "user-ciam");
    assert_eq!(audits[0].metadata_json["outcome"], "rate_limit");
}

#[tokio::test]
async fn ciam_progressive_profiles_keep_concatenation_collision_owners_independent() {
    let (app, state) = setup_with_realms(&["team_blue", "team"]).await;
    // The second owner runs migrate before submit: migrate then creates the
    // profile (empty profile_json, migration stamp) and submit updates it, so
    // both the create and the update branch of migrate are covered.
    let owners = [
        (
            "team_blue",
            "person",
            ["profile/submit", "passwordless/migrate"],
        ),
        (
            "team",
            "blue_person",
            ["passwordless/migrate", "profile/submit"],
        ),
    ];
    for (realm, user, actions) in owners {
        state
            .repo
            .create_user(&User {
                id: user.to_string(),
                realm_id: realm.to_string(),
                email: None,
                email_verified: false,
                display_name: None,
                failed_login_attempts: 0,
                locked_until: None,
                org: None,
            })
            .await
            .unwrap();
        let cookie = add_session_in_realm(&state, realm, user).await;
        for action in actions {
            let body = serde_json::json!({
                "user_id": user,
                "profile": {"name": user},
            })
            .to_string();
            let response = post(
                &app,
                &format!("/api/v1/{realm}/ciam/{action}"),
                Some(&cookie),
                &body,
            )
            .await;
            assert_eq!(response.status(), StatusCode::OK, "{realm}/{action}");
        }
    }
    let first = state
        .repo
        .get_ciam_progressive_profile(&"team_blue".into(), "person")
        .await
        .unwrap()
        .unwrap();
    let second = state
        .repo
        .get_ciam_progressive_profile(&"team".into(), "blue_person")
        .await
        .unwrap()
        .unwrap();
    assert_ne!(first.id, second.id);
    for (profile, (realm, user, _)) in [first, second].into_iter().zip(owners) {
        assert_eq!(profile.realm_id, realm);
        assert_eq!(profile.user_id, user);
        assert_eq!(profile.profile_json, serde_json::json!({"name": user}));
        assert!(profile.passwordless_migrated_at.is_some());
    }
}

#[derive(Default)]
pub(super) struct VerificationDelivery {
    pub(super) requests: std::sync::Mutex<Vec<qid_core::notification::NotificationRequest>>,
    pub(super) outcome: AtomicU16,
    pub(super) block: AtomicBool,
    pub(super) started: tokio::sync::Notify,
    pub(super) release: tokio::sync::Notify,
    pub(super) finished: tokio::sync::Notify,
}

#[async_trait::async_trait]
impl qid_core::notification::NotificationTransport for VerificationDelivery {
    async fn send(
        &self,
        request: qid_core::notification::NotificationRequest,
    ) -> Result<qid_core::notification::NotificationResponse, String> {
        // Even debug logging by a transport must not reveal delivery content.
        tracing::debug!(?request, "mock delivery");
        self.requests.lock().unwrap().push(request.clone());
        self.started.notify_one();
        if self.block.load(Ordering::Relaxed) {
            self.release.notified().await;
        }
        let status = self.outcome.load(Ordering::Relaxed);
        if status == 0 {
            self.finished.notify_one();
            return Err(format!("untrusted adapter error {}", request.body));
        }
        self.finished.notify_one();
        Ok(qid_core::notification::NotificationResponse {
            status,
            sent: status != 202,
            provider_message_id: Some(request.body),
        })
    }
}
