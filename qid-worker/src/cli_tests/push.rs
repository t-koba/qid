use super::audit::append_audit_event;
use super::*;

#[test]
fn push_retention_resolves_each_realm_before_taking_the_maximum() {
    let default = PushConfig::default();
    let mut staged = PushConfig {
        retention_seconds: Some(60),
        ..Default::default()
    };
    assert_eq!(push_retention_seconds([&staged].into_iter()), 3600);
    assert_eq!(
        push_retention_seconds([&default, &staged].into_iter()),
        86_400
    );
    staged.retention_seconds = Some(604_800);
    assert_eq!(
        push_retention_seconds([&staged, &default].into_iter()),
        604_800
    );
}

#[tokio::test]
async fn push_cleanup_command_is_bounded_and_independent_of_audit() {
    use clap::Parser;
    for limit in ["0", "1001"] {
        assert!(Args::try_parse_from(["qid-worker", "push-cleanup", "--limit", limit]).is_err());
    }
    let dir = temp_dir("push-cleanup");
    std::fs::create_dir_all(&dir).unwrap();
    let (config, store) = write_config(&dir);
    let repo = AnyRepository::connect(store.to_str().unwrap())
        .await
        .unwrap();
    append_audit_event(&repo, "must-remain", 1).await;
    repo.store_admin_elevation(&AdminElevation {
        id: "expired-elevation".into(),
        tenant_id: "tenant".into(),
        admin_id: "admin".into(),
        source_session_id: Some("session".into()),
        acr: None,
        amr: vec![],
        elevation_expires_at: 1,
        created_at: 1,
    })
    .await
    .unwrap();
    drop(repo);
    // Seed an already expired counter without waiting for a live token to expire.
    let mut stored: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&store).unwrap()).unwrap();
    stored["store"]["realm_issuers"]["r"] = serde_json::json!("https://r.example.org");
    stored["store"]["users"]["u"] = serde_json::json!({
        "id": "u",
        "realm_id": "r",
        "email": null,
        "email_verified": false,
        "display_name": null,
        "failed_login_attempts": 0,
        "locked_until": null,
        "org": null
    });
    stored["store"]["ciam_attestations"]["u"] = serde_json::json!({"user_id":"u", "realm_id":"r", "trust_framework":"test", "verified_at_epoch_seconds":1, "expires_at_epoch_seconds":2, "claims":{}});
    stored["store"]["aauth_agent_enrollments"]["1:22:23:rhttps://ps.example.comaauth:alice@example.com"] = serde_json::json!({"realm_id":"r", "person_server_issuer":"https://ps.example.com", "agent_id":"aauth:alice@example.com", "user_id":"u", "public_key_jwk":{"kty":"OKP","crv":"Ed25519","x":"abc"}, "created_at_epoch_seconds":1, "expires_at_epoch_seconds":2, "revoked_at_epoch_seconds":null});
    stored["store"]["dcr_iat_uses"] =
        serde_json::json!({"fixture-fingerprint": {"expires_at": 1, "registrations": 1}});
    stored["store"]["par_requests"]["expired-par"] = serde_json::json!({
        "request_uri":"expired-par", "client_id":"client", "client_registration_id":null,
        "realm_id":"r", "params_json":{}, "expires_at":2, "created_at":1, "used":false
    });
    stored["store"]["backchannel_authentication_grants"]["expired-ciba"] = serde_json::json!({
        "auth_req_id_hash": "expired-ciba",
        "client_id": "ciba-client",
        "client_registration_id": null,
        "realm_id": "r",
        "login_hint": "u@example.com",
        "binding_message": null,
        "client_notification_token": "expired-notification-secret",
        "scopes": ["openid"],
        "resource": [],
        "audience": [],
        "user_id": "u",
        "expires_at": 1,
        "approved_at": null,
        "consumed": false,
        "last_poll_at": null,
        "poll_interval_seconds": 5,
        "created_at": 1
    });
    std::fs::write(&store, serde_json::to_vec(&stored).unwrap()).unwrap();
    // Seed AAuth person-token consent state through the repository API so key
    // shapes stay canonical: one expired pending interaction approved into an
    // expired grant (both eligible for cleanup), plus one active
    // interaction/grant pair that cleanup must keep.
    {
        use qid_core::aauth::{
            AgentEnrollment, PersonTokenConsentDecision, PersonTokenInteraction,
            PersonTokenInteractionStatus,
        };
        let seeded = AnyRepository::connect(store.to_str().unwrap())
            .await
            .unwrap();
        let expired = serde_json::from_value(serde_json::json!({
        "jti":"expired", "user_id":"u", "client_id":"client", "client_registration_id":null,
        "realm_id":"r", "scopes":[], "audience":[], "resource":[], "token_format":"opaque", "revoked":true, "issued_at":1, "expires_at":2
    })).unwrap();
        qid_storage::TokenRepository::create_access_token(&seeded, &expired)
            .await
            .unwrap();
        let agent_jwk = serde_json::json!({"kty":"OKP","crv":"Ed25519","x":"abc"});
        let thumbprint = qid_core::aauth::jwk_thumbprint(&agent_jwk).expect("agent thumbprint");
        let audit = |id: &str, action: &str, created_at: u64| AuditEvent {
            id: id.into(),
            realm_id: Some("r".into()),
            actor: "u".into(),
            action: action.into(),
            target_type: "user".into(),
            target_id: "u".into(),
            reason: String::new(),
            metadata_json: serde_json::json!({}),
            created_at,
            previous_hash: None,
            event_hash: None,
        };
        seeded
            .store_device_authorization_grant(&DeviceAuthorizationGrant {
                device_code_hash: "expired-device".into(),
                user_code: "EXPIRED-DEVICE".into(),
                client_id: "device-client".into(),
                client_registration_id: None,
                realm_id: "r".into(),
                scopes: vec!["openid".into()],
                resource: Vec::new(),
                audience: Vec::new(),
                user_id: None,
                expires_at: 1,
                approved_at: None,
                denied_at: None,
                consumed: false,
                last_poll_at: None,
                poll_interval_seconds: 5,
                created_at: 1,
            })
            .await
            .unwrap();
        seeded
            .put_aauth_person_token_interaction(&PersonTokenInteraction {
                id: "expired-interaction".into(),
                code_hash: "expired-code-hash".into(),
                realm_id: "r".into(),
                person_server_issuer: "https://ps.example.com".into(),
                agent_id: "aauth:alice@example.com".into(),
                agent_key_thumbprint: thumbprint.clone(),
                user_id: "u".into(),
                resource: "https://api.example.com".into(),
                status: PersonTokenInteractionStatus::Pending,
                created_at: 1,
                expires_at: 2,
                decided_at: None,
            })
            .await
            .unwrap();
        seeded
            .decide_aauth_person_token_interaction(
                &RealmId::from("r"),
                "https://ps.example.com",
                "expired-code-hash",
                "u",
                PersonTokenConsentDecision::Approve,
                1,
                &audit("grant-expired", "aauth.person_token_consent.granted", 1),
            )
            .await
            .unwrap();
        let live = qid_core::util::now_seconds();
        seeded
            .put_aauth_agent_enrollment(
                &AgentEnrollment {
                    realm_id: "r".into(),
                    person_server_issuer: "https://ps.example.com".into(),
                    agent_id: "aauth:bob@example.com".into(),
                    user_id: "u".into(),
                    public_key_jwk: agent_jwk,
                    created_at_epoch_seconds: 1,
                    expires_at_epoch_seconds: live + 7200,
                    revoked_at_epoch_seconds: None,
                },
                &audit("enroll-bob", "aauth.agent_enrollment.put", 1),
            )
            .await
            .unwrap();
        seeded
            .put_aauth_person_token_interaction(&PersonTokenInteraction {
                id: "active-interaction".into(),
                code_hash: "active-code-hash".into(),
                realm_id: "r".into(),
                person_server_issuer: "https://ps.example.com".into(),
                agent_id: "aauth:bob@example.com".into(),
                agent_key_thumbprint: thumbprint,
                user_id: "u".into(),
                resource: "https://api.example.com".into(),
                status: PersonTokenInteractionStatus::Pending,
                created_at: live - 10,
                expires_at: live + 590,
                decided_at: None,
            })
            .await
            .unwrap();
        seeded
            .decide_aauth_person_token_interaction(
                &RealmId::from("r"),
                "https://ps.example.com",
                "active-code-hash",
                "u",
                PersonTokenConsentDecision::Approve,
                live,
                &audit("grant-active", "aauth.person_token_consent.granted", live),
            )
            .await
            .unwrap();
        drop(seeded);
    }
    let args = Args::try_parse_from([
        "qid-worker",
        "--config",
        config.to_str().unwrap(),
        "push-cleanup",
    ])
    .unwrap();
    let result = run(args).await.unwrap();
    assert_eq!(result["command"], "push_cleanup");
    assert_eq!(result["access_tokens_deleted"], 1);
    assert_eq!(result["deleted"], 10);
    assert_eq!(result["par_requests_deleted"], 1);
    assert_eq!(result["device_authorization_grants_deleted"], 1);
    assert_eq!(result["ciba_grants_deleted"], 1);
    assert_eq!(result["selector_rows_cleared"], 0);
    assert_eq!(result["ciam_attestations_deleted"], 1);
    assert_eq!(result["aauth_agent_enrollments_deleted"], 1);
    assert_eq!(result["aauth_person_token_records_deleted"], 2);
    assert_eq!(result["admin_elevations_deleted"], 1);
    assert_eq!(result["dcr_iat_uses_deleted"], 1);
    let repo = AnyRepository::connect(store.to_str().unwrap())
        .await
        .unwrap();
    assert!(
        repo.get_admin_elevation("expired-elevation")
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        repo.get_backchannel_authentication_grant("expired-ciba")
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        repo.get_device_authorization_grant("expired-device")
            .await
            .unwrap()
            .is_none()
    );
    // Person-token cleanup deletes only expired records: the expired
    // interaction and its grant are gone, the active pair remains.
    let person_realm = RealmId::from("r");
    assert!(
        repo.aauth_person_token_interaction_by_id(
            &person_realm,
            "https://ps.example.com",
            "expired-interaction"
        )
        .await
        .unwrap()
        .is_none()
    );
    assert!(
        repo.aauth_person_token_interaction_by_id(
            &person_realm,
            "https://ps.example.com",
            "active-interaction"
        )
        .await
        .unwrap()
        .is_some()
    );
    let grants = repo
        .list_aauth_person_token_consent_grants(&person_realm, "https://ps.example.com", "u")
        .await
        .unwrap();
    assert_eq!(grants.len(), 1);
    assert_eq!(grants[0].agent_id, "aauth:bob@example.com");
    assert!(
        repo.list_audit_events(None, 10)
            .await
            .unwrap()
            .iter()
            .any(|event| event.id == "must-remain")
    );
    drop(repo);
    std::fs::remove_dir_all(dir).unwrap();
}
