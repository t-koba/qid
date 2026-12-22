use super::support::push_retention_seconds;
use super::*;
use clap::Parser;
use qid_core::{
    models::{AdminElevation, AuditEvent, AuditRetentionConfig, ScimUser},
    tenant::RealmId,
};
use qid_storage::prelude::*;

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

fn temp_dir(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("qid-worker-cli-{name}-{}", ulid::Ulid::new()))
}

fn write_config(dir: &Path) -> (PathBuf, PathBuf) {
    let store = dir.join("qid-store.json");
    let config = dir.join("qid.yaml");
    let store_url =
        serde_json::to_string(&store.to_string_lossy()).expect("store path should serialize");
    std::fs::write(
        &config,
        format!(
            r#"
server:
  listen: "127.0.0.1:0"
  public_base_url: "https://id.example.com"
storage:
  primary:
    url: {store_url}
realms:
  - id: corp
    issuer: "https://id.example.com/realms/corp"
"#
        ),
    )
    .expect("config file");
    (config, store)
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
    assert_eq!(result["deleted"], 6);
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

#[tokio::test]
async fn directory_sync_dry_run_plans_without_changing_users_or_audit() {
    let dir = temp_dir("directory-sync-dry-run");
    std::fs::create_dir_all(&dir).expect("temp dir");
    let (config, store) = write_config(&dir);
    let csv_path = dir.join("workforce.csv");
    std::fs::write(
        &csv_path,
        "external_id,email,display_name,department,manager_external_id,event\nhr-plan-1,plan@example.com,Plan One,Research,,joiner\n",
    )
    .expect("write csv");
    let store_url =
        serde_json::to_string(&store.to_string_lossy()).expect("store path should serialize");
    let csv_url =
        serde_json::to_string(&csv_path.to_string_lossy()).expect("csv path should serialize");
    std::fs::write(
        &config,
        format!(
            r#"
server:
  listen: "127.0.0.1:0"
  public_base_url: "https://id.example.com"
storage:
  primary:
    url: {store_url}
realms:
  - id: corp
    issuer: "https://id.example.com/realms/corp"
    protocols:
      directory:
        enabled: true
        providers:
          - id: hr-csv
            type: csv
            enabled: true
            connection:
              url: {csv_url}
            sync:
              deactivate_missing: false
"#
        ),
    )
    .expect("config file");

    let result = run(Args {
        config,
        command: Command::DirectorySync {
            realm: "corp".to_string(),
            provider_id: "hr-csv".to_string(),
            actor: "qid-worker".to_string(),
            reason: "dry-run plan regression".to_string(),
            now: Some(100),
            record_audit_event: true,
            dry_run: true,
        },
    })
    .await
    .expect("dry-run plans instead of refusing");
    assert_eq!(result["command"], "directory_sync");
    assert_eq!(result["report"]["status"], "planned");
    assert_eq!(result["report"]["dry_run"], true);
    assert_eq!(result["report"]["created"], 1);
    assert!(result["report"]["audit_event_id"].is_null());

    let refreshed = AnyRepository::connect(store.to_str().expect("store path"))
        .await
        .expect("repository");
    assert!(
        refreshed
            .list_scim_users(&RealmId::from("corp".to_string()))
            .await
            .expect("SCIM users")
            .is_empty(),
        "a plan must not persist the would-be user"
    );
    assert!(
        refreshed
            .list_audit_events(Some(&RealmId::from("corp".to_string())), 10)
            .await
            .expect("audit events")
            .is_empty(),
        "a plan must not record an audit event"
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn directory_sync_honors_realm_level_kill_switch_before_connect() {
    let dir = temp_dir("directory-sync-disabled");
    std::fs::create_dir_all(&dir).expect("temp dir");
    let (config, store) = write_config(&dir);
    let base_config = std::fs::read_to_string(&config).expect("base config");
    let disabled_directory_config = base_config.replace(
            "    issuer: \"https://id.example.com/realms/corp\"\n",
            "    issuer: \"https://id.example.com/realms/corp\"\n    protocols:\n      directory:\n        enabled: false\n        providers:\n          - id: corp-ldap\n            type: ldap\n            enabled: true\n            connection:\n              url: \"ldap://dir.invalid\"\n",
        );
    std::fs::write(&config, disabled_directory_config).expect("disabled directory config");

    let initial_user = ScimUser {
        id: "user-before-disabled-sync".to_string(),
        realm_id: "corp".to_string(),
        external_id: Some("uid=keep,dc=example,dc=com".to_string()),
        user_name: "keep@example.com".to_string(),
        name_json: serde_json::json!({"givenName": "Keep"}),
        emails_json: serde_json::json!([{"value": "keep@example.com"}]),
        enterprise_json: serde_json::json!({}),
        custom_attributes: Default::default(),
        directory_provider_id: Some("corp-ldap".to_string()),
        deprovisioned_at: None,
        active: true,
    };
    let repo = AnyRepository::connect(store.to_str().expect("store path"))
        .await
        .expect("repository");
    repo.create_scim_user(&initial_user)
        .await
        .expect("seed user");
    drop(repo);

    let result = run(Args {
        config,
        command: Command::DirectorySync {
            realm: "corp".to_string(),
            provider_id: "corp-ldap".to_string(),
            actor: "qid-worker".to_string(),
            reason: "disabled kill-switch regression".to_string(),
            now: Some(100),
            record_audit_event: true,
            dry_run: false,
        },
    })
    .await
    .expect("disabled directory sync should report instead of failing");
    assert_eq!(result["command"], "directory_sync");
    assert_eq!(result["report"]["status"], "skipped_disabled");
    assert_eq!(result["report"]["provider_id"], "corp-ldap");
    assert!(result["report"]["audit_event_id"].is_null());

    let refreshed = AnyRepository::connect(store.to_str().expect("store path"))
        .await
        .expect("repository");
    let users = refreshed
        .list_scim_users(&RealmId::from("corp".to_string()))
        .await
        .expect("SCIM users");
    assert_eq!(
        serde_json::to_value(users).expect("serialize SCIM users"),
        serde_json::to_value(vec![initial_user]).expect("serialize initial user")
    );
    assert!(
        refreshed
            .list_audit_events(Some(&RealmId::from("corp".to_string())), 10)
            .await
            .expect("audit events")
            .is_empty()
    );
    std::fs::remove_dir_all(&dir).ok();
}

async fn append_audit_event(repo: &AnyRepository, id: &str, created_at: u64) {
    repo.append_audit_event(&AuditEvent {
        id: id.to_string(),
        realm_id: Some("corp".to_string()),
        actor: "admin@example.com".to_string(),
        action: "audit.test".to_string(),
        target_type: "audit".to_string(),
        target_id: id.to_string(),
        reason: "test".to_string(),
        metadata_json: serde_json::json!({ "id": id }),
        created_at,
        previous_hash: None,
        event_hash: None,
    })
    .await
    .expect("audit event");
}

#[tokio::test]
async fn retention_evaluate_command_uses_real_storage() {
    let dir = temp_dir("retention");
    std::fs::create_dir_all(&dir).expect("temp dir");
    let (config, store) = write_config(&dir);
    let repo = AnyRepository::connect(store.to_str().expect("store path"))
        .await
        .expect("repository");
    append_audit_event(&repo, "old", 10).await;
    append_audit_event(&repo, "new", 200).await;
    repo.set_audit_retention_config(&AuditRetentionConfig {
        realm_id: Some("corp".to_string()),
        retention_days: 0,
        legal_hold: false,
        updated_by: "admin@example.com".to_string(),
        reason: "ticket-1".to_string(),
        updated_at: 199,
    })
    .await
    .expect("retention config");
    drop(repo);

    let result = run(Args {
        config,
        command: Command::RetentionEvaluate {
            realm: Some("corp".to_string()),
            actor: "qid-worker".to_string(),
            reason: "scheduled retention evaluation".to_string(),
            now: Some(200),
            record_audit_event: true,
        },
    })
    .await
    .expect("retention evaluate");

    assert_eq!(result["command"], "audit_retention_evaluate");
    assert_eq!(result["report"]["status"], "evaluated");
    assert_eq!(result["report"]["plan"]["expired_event_ids"][0], "old");
    let refreshed = AnyRepository::connect(store.to_str().expect("store path"))
        .await
        .expect("repository");
    assert_eq!(
        refreshed
            .list_audit_events(Some(&RealmId::from("corp".to_string())), 10)
            .await
            .expect("audit events")
            .len(),
        3
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn worm_archive_command_writes_append_only_files() {
    let dir = temp_dir("archive");
    std::fs::create_dir_all(&dir).expect("temp dir");
    let (config, store) = write_config(&dir);
    let repo = AnyRepository::connect(store.to_str().expect("store path"))
        .await
        .expect("repository");
    append_audit_event(&repo, "event-1", 100).await;
    drop(repo);
    let archive_dir = dir.join("archive");
    std::fs::create_dir_all(&archive_dir).expect("create archive dir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&archive_dir, std::fs::Permissions::from_mode(0o700))
            .expect("set archive dir permissions");
    }

    let result = run(Args {
        config,
        command: Command::WormArchive {
            realm: Some("corp".to_string()),
            archive_dir: archive_dir.clone(),
            limit: 10,
            actor: "qid-worker".to_string(),
            reason: "scheduled audit archive".to_string(),
            now: Some(300),
            include_metadata: true,
            record_audit_event: true,
            tsa_url: None,
            tsa_ca: Vec::new(),
            tsa_timeout_seconds: 10,
        },
    })
    .await
    .expect("worm archive");

    assert_eq!(result["command"], "audit_worm_archive");
    assert_eq!(result["report"]["status"], "archived");
    let body_location = result["report"]["body_object"]["location"]
        .as_str()
        .expect("body location");
    let body_path = body_location
        .strip_prefix("file://")
        .expect("file location");
    assert!(Path::new(body_path).exists());
    assert!(archive_dir.exists());
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn audit_worm_verify_command_checks_files_without_runtime_config() {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use p256::{
        ecdsa::{Signature, SigningKey, signature::Signer},
        pkcs8::DecodePrivateKey,
    };

    let dir = temp_dir("archive");
    std::fs::create_dir_all(&dir).expect("temp dir");
    let (config, store) = write_config(&dir);
    let repo = AnyRepository::connect(store.to_str().expect("store path"))
        .await
        .expect("repository");
    append_audit_event(&repo, "event-1", 100).await;
    drop(repo);
    let archive_dir = dir.join("archive");
    std::fs::create_dir_all(&archive_dir).expect("create archive dir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&archive_dir, std::fs::Permissions::from_mode(0o700))
            .expect("set archive dir permissions");
    }

    let result = run(Args {
        config: config.clone(),
        command: Command::WormArchive {
            realm: Some("corp".to_string()),
            archive_dir: archive_dir.clone(),
            limit: 10,
            actor: "qid-worker".to_string(),
            reason: "scheduled audit archive".to_string(),
            now: Some(300),
            include_metadata: true,
            record_audit_event: true,
            tsa_url: None,
            tsa_ca: Vec::new(),
            tsa_timeout_seconds: 10,
        },
    })
    .await
    .expect("worm archive");

    assert_eq!(result["command"], "audit_worm_archive");
    assert_eq!(result["report"]["status"], "archived");
    assert!(result["report"]["signature_object"].is_null());
    let object_path =
        |name: &str| archive_dir.join(result["report"][name]["key"].as_str().unwrap());
    let manifest = object_path("manifest_object");
    let body = object_path("body_object");
    let signature = dir.join("proof.jws");
    let pinned_jwk = dir.join("audit.jwk.json");
    let key = qid_crypto::jwk::generate_es256("cli-audit-key").unwrap();
    fs::write(&pinned_jwk, serde_json::to_vec(&key.public_jwk).unwrap()).unwrap();
    let protected = URL_SAFE_NO_PAD.encode(br#"{"alg":"ES256","kid":"cli-audit-key"}"#);
    let payload = URL_SAFE_NO_PAD.encode(fs::read(&manifest).unwrap());
    let signing_key = SigningKey::from_pkcs8_pem(&key.private_pem).unwrap();
    let proof: Signature = signing_key.sign(format!("{protected}.{payload}").as_bytes());
    fs::write(
        &signature,
        format!("{protected}..{}", URL_SAFE_NO_PAD.encode(proof.to_bytes())),
    )
    .unwrap();

    fs::remove_file(&config).unwrap();
    fs::remove_file(store).unwrap();
    let verify = |body: &Path| {
        Args::try_parse_from([
            "qid-worker",
            "--config",
            config.to_str().unwrap(),
            "audit-worm-verify",
            "--manifest",
            manifest.to_str().unwrap(),
            "--body",
            body.to_str().unwrap(),
            "--signature",
            signature.to_str().unwrap(),
            "--pinned-jwk",
            pinned_jwk.to_str().unwrap(),
        ])
        .unwrap()
    };
    let verified = run(verify(&body)).await.unwrap();
    assert_eq!(verified["report"]["valid"], true);
    let changed_body = dir.join("changed.jsonl");
    fs::write(&changed_body, b"changed").unwrap();
    assert!(
        run(verify(&changed_body))
            .await
            .unwrap_err()
            .to_string()
            .contains("body_sha256 mismatch")
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn siem_deliver_command_captures_request_without_network() {
    let dir = temp_dir("siem");
    std::fs::create_dir_all(&dir).expect("temp dir");
    let (config, store) = write_config(&dir);
    let repo = AnyRepository::connect(store.to_str().expect("store path"))
        .await
        .expect("repository");
    append_audit_event(&repo, "event-1", 100).await;
    drop(repo);
    let request_output = dir.join("siem-request.json");

    let result = run(Args {
        config,
        command: Command::SiemDeliver {
            realm: Some("corp".to_string()),
            endpoint_url: "https://siem.example.com/audit".to_string(),
            request_output: Some(request_output.clone()),
            dry_run: true,
            timeout_seconds: 10,
            limit: 10,
            now: Some(200),
            traceparent: None,
            audit_correlation_id: Some("corr-1".to_string()),
            include_metadata: true,
            actor: "qid-worker".to_string(),
            reason: "scheduled siem delivery".to_string(),
            record_audit_event: false,
            completed_attempts: 0,
            max_attempts: 5,
            base_delay_ms: 1000,
            max_delay_ms: 60000,
        },
    })
    .await
    .expect("siem deliver");

    assert_eq!(result["command"], "audit_siem_deliver");
    assert_eq!(result["report"]["status"], "skipped_dry_run");
    let repo = AnyRepository::connect(store.to_str().expect("store path"))
        .await
        .expect("repository");
    let delivery_id = result["report"]["delivery_id"]
        .as_str()
        .expect("delivery id");
    let queued = repo
        .get_siem_delivery(delivery_id)
        .await
        .expect("queue lookup")
        .expect("queue row");
    assert_eq!(
        queued.status,
        qid_storage::prelude::SiemDeliveryStatus::Pending
    );
    assert_eq!(queued.attempts, 0);
    let captured: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(request_output).expect("captured request"))
            .expect("captured request JSON");
    assert_eq!(captured["method"], "POST");
    assert_eq!(captured["body"]["event_count"], 1);
    assert_eq!(captured["body"]["events"][0]["id"], "event-1");
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn notification_deliver_command_writes_request_and_audit() {
    let dir = temp_dir("notification");
    std::fs::create_dir_all(&dir).expect("temp dir");
    let (config, store) = write_config(&dir);
    let request_output = dir.join("notification-request.json");

    let result = run(Args {
        config,
        command: Command::NotificationDeliver {
            realm: Some("corp".to_string()),
            channel: "email".to_string(),
            provider: "https://mail.example.com/send".to_string(),
            recipient: "alice@example.com".to_string(),
            subject: Some("Verify your email".to_string()),
            body: "Use code 123456".to_string(),
            template_id: Some("email.verify".to_string()),
            data_json: r#"{"code":"123456"}"#.to_string(),
            request_output: Some(request_output.clone()),
            dry_run: true,
            timeout_seconds: 10,
            now: Some(300),
            actor: "qid-worker".to_string(),
            reason: "scheduled notification delivery".to_string(),
            record_audit_event: true,
            completed_attempts: 0,
            max_attempts: 5,
            base_delay_ms: 1000,
            max_delay_ms: 60000,
        },
    })
    .await
    .expect("notification deliver");

    assert_eq!(result["command"], "notification_deliver");
    assert_eq!(result["report"]["status"], "skipped_dry_run");
    assert_eq!(result["report"]["channel"], "email");
    let captured: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(request_output).expect("captured request"))
            .expect("captured request JSON");
    assert_eq!(captured["body"]["channel"], "email");
    assert_eq!(captured["body"]["recipient"], "alice@example.com");
    assert_eq!(captured["body"]["template_id"], "email.verify");

    let refreshed = AnyRepository::connect(store.to_str().expect("store path"))
        .await
        .expect("repository");
    let events = refreshed
        .list_audit_events(Some(&RealmId::from("corp".to_string())), 10)
        .await
        .expect("audit events");
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].action, "notification.deliver");
    assert_eq!(
        events[0].target_id,
        result["report"]["recipient_hash"]
            .as_str()
            .expect("recipient hash")
    );
    assert!(
        !events[0]
            .metadata_json
            .to_string()
            .contains("alice@example.com")
    );
    assert!(!events[0].metadata_json.to_string().contains("Use code"));
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn key_rotation_plan_command_uses_real_storage_and_records_audit() {
    let dir = temp_dir("key-rotation");
    std::fs::create_dir_all(&dir).expect("temp dir");
    let (config, store) = write_config(&dir);

    let result = run(Args {
        config,
        command: Command::KeyRotationPlan {
            inventory: vec![
                "corp,corp-shared,shared-1,pep_assertion,local,100,100,10000".to_string(),
                "corp,corp-shared,shared-2,oidc_token,local,100,100,10000".to_string(),
            ],
            requirement: vec!["corp,pep_assertion,90,14,true,true".to_string()],
            actor: "qid-worker".to_string(),
            reason: "scheduled key rotation planning".to_string(),
            now: Some(1_000),
            record_audit_event: true,
        },
    })
    .await
    .expect("key rotation plan");

    assert_eq!(result["command"], "key_rotation_plan");
    assert_eq!(result["report"]["status"], "rejected");
    assert_eq!(result["report"]["rejected_count"], 1);
    assert_eq!(
        result["report"]["plans"][0]["reasons"][0],
        "dedicated_keyring_required:corp-shared"
    );
    let refreshed = AnyRepository::connect(store.to_str().expect("store path"))
        .await
        .expect("repository");
    let events = refreshed
        .list_audit_events(Some(&RealmId::from("corp".to_string())), 10)
        .await
        .expect("audit events");
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].action, "key_rotation.plan");
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn key_rotation_execute_command_writes_successor_key_and_records_audit() {
    let dir = temp_dir("key-rotation-execute");
    std::fs::create_dir_all(&dir).expect("temp dir");
    let (config, store) = write_config(&dir);
    let plan_json = dir.join("plan.json");
    std::fs::write(
        &plan_json,
        serde_json::to_string(&KeyRotationPlan {
            status: qid_ops::KeyRotationPlanStatus::ActionRequired,
            realm_id: "corp".to_string(),
            purpose: qid_ops::KeyPurpose::OidcToken,
            active_kid: Some("old".to_string()),
            successor_kid: None,
            actions: vec![qid_ops::KeyRotationAction {
                action: qid_ops::KeyRotationActionKind::GenerateSuccessor,
                keyring_name: "corp-main".to_string(),
                kid: Some("next".to_string()),
                reason: "rotation_overlap_window_open".to_string(),
            }],
            reasons: Vec::new(),
        })
        .expect("serialize plan"),
    )
    .expect("write plan");
    let passphrase_file = dir.join("passphrase");
    std::fs::write(&passphrase_file, "test-passphrase\n").expect("write passphrase");
    let output_dir = dir.join("keys");

    let result = run(Args {
        config,
        command: Command::KeyRotationExecute {
            plan_json,
            output_dir: output_dir.clone(),
            algorithm: "ES256".to_string(),
            passphrase_file: Some(passphrase_file),
            actor: "qid-worker".to_string(),
            reason: "scheduled key rotation execution".to_string(),
            now: Some(123),
            record_audit_event: true,
            force: false,
        },
    })
    .await
    .expect("key rotation execute");

    assert_eq!(result["command"], "key_rotation_execute");
    assert_eq!(result["report"]["status"], "executed");
    let encrypted_path = output_dir.join("signing-key-corp-main-ES256-next.pem.enc");
    let public_key_path = output_dir.join("signing-key-corp-main-ES256-next.pub.pem");
    let public_jwk_path = output_dir.join("signing-key-corp-main-ES256-next.jwk.json");
    assert!(encrypted_path.exists());
    assert!(public_key_path.exists());
    assert!(public_jwk_path.exists());
    assert!(
        !std::fs::read_to_string(&encrypted_path)
            .expect("encrypted key")
            .contains("PRIVATE KEY")
    );
    let refreshed = AnyRepository::connect(store.to_str().expect("store path"))
        .await
        .expect("repository");
    let events = refreshed
        .list_audit_events(Some(&RealmId::from("corp".to_string())), 10)
        .await
        .expect("audit events");
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].action, "key_rotation.execute");
    assert_eq!(events[0].metadata_json["executed"][0]["kid"], "next");
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn scim_outbound_cli_defaults_to_dry_run_and_keeps_credentials_out_of_reports() {
    use clap::Parser;
    let dir = temp_dir("scim-outbound");
    std::fs::create_dir_all(&dir).unwrap();
    let (config, _) = write_config(&dir);
    let token_file = dir.join("token");
    std::fs::write(&token_file, "fixture-token\n").unwrap();
    let base = [
        "qid-worker",
        "--config",
        config.to_str().unwrap(),
        "scim-outbound-sync",
        "--realm",
        "corp",
        "--endpoint",
        "https://scim.invalid/v2",
        "--token-file",
        token_file.to_str().unwrap(),
    ];
    let parsed = Args::try_parse_from(base).unwrap();
    match &parsed.command {
        Command::ScimOutboundSync {
            apply,
            orphan_action,
            page_size,
            max_resources,
            ..
        } => {
            assert!(!apply);
            assert!(matches!(orphan_action, ScimOrphanAction::None));
            assert_eq!((*page_size, *max_resources), (100, 10_000));
        }
        _ => panic!("wrong command"),
    }
    // Empty registry performs no HTTP writes or reads, but still produces its audit/report.
    let result = run(parsed).await.unwrap();
    assert_eq!(result["report"]["dry_run"], true);
    assert_eq!(result["report"]["failed"], 0);
    assert!(
        !serde_json::to_string(&result)
            .unwrap()
            .contains("fixture-token")
    );
    let apply =
        Args::try_parse_from(
            base.into_iter()
                .chain(["--apply", "--orphan-action", "delete"]),
        )
        .unwrap();
    assert!(matches!(
        apply.command,
        Command::ScimOutboundSync {
            apply: true,
            orphan_action: ScimOrphanAction::Delete,
            ..
        }
    ));
    for args in [
        ["--page-size", "0"],
        ["--max-resources", "0"],
        ["--orphan-action", "unknown"],
    ] {
        assert!(Args::try_parse_from(base.into_iter().chain(args)).is_err());
    }
    assert!(Args::try_parse_from(["qid-worker", "scim-outbound-sync", "--realm", "corp"]).is_err());
    for endpoint in [
        "http://scim.invalid/v2",
        "https://user:password@scim.invalid/v2",
        "https://scim.invalid/v2?token=value",
        "https://scim.invalid/v2#fragment",
    ] {
        assert!(scim_token(endpoint, &token_file).is_err());
    }
    for token in ["", "two tokens", "value\r\ninjected"] {
        std::fs::write(&token_file, token).unwrap();
        let error = scim_token("https://scim.invalid/v2", &token_file)
            .unwrap_err()
            .to_string();
        assert_eq!(error, "invalid SCIM token file");
    }
    std::fs::remove_file(&token_file).unwrap();
    assert_eq!(
        scim_token("https://scim.invalid/v2", &token_file)
            .unwrap_err()
            .to_string(),
        "cannot read SCIM token file"
    );
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn directory_sync_dry_run_open_leaves_store_bytes_untouched() {
    // Entry-point regression: a normal open reclaims the attributable stage
    // artifact, but the dry-run path must never invoke that mutating open.
    let dir = temp_dir("directory-sync-dry-run-read-only");
    std::fs::create_dir_all(&dir).expect("temp dir");
    let config_path = dir.join("qid.yaml");
    let store = dir.join("qid-store.json");
    let csv_path = dir.join("workforce.csv");
    std::fs::write(
        &csv_path,
        "external_id,email,display_name,department,manager_external_id,event\nhr-plan-1,plan@example.com,Plan One,Research,,joiner\n",
    )
    .expect("write csv");
    let store_url =
        serde_json::to_string(&store.to_string_lossy()).expect("store path should serialize");
    let csv_url =
        serde_json::to_string(&csv_path.to_string_lossy()).expect("csv path should serialize");
    std::fs::write(
        &config_path,
        format!(
            r#"
server:
  listen: "127.0.0.1:0"
  public_base_url: "https://id.example.com"
storage:
  primary:
    url: {store_url}
realms:
  - id: corp
    issuer: "https://id.example.com/realms/corp"
    protocols:
      directory:
        enabled: true
        providers:
          - id: hr-csv
            type: csv
            enabled: true
            connection:
              url: {csv_url}
            sync:
              deactivate_missing: false
"#
        ),
    )
    .expect("config file");

    // Materialize an empty store so the writer's owner marker exists, then
    // seed a current DCR usage row before planting an attributable stage artifact.
    {
        let seeded = AnyRepository::connect(store.to_str().expect("store path"))
            .await
            .expect("seed repository");
        drop(seeded);
    }
    let mut stored: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&store).expect("store bytes")).expect("store JSON");
    stored["store"]["dcr_iat_uses"] =
        serde_json::json!({"fixture-fingerprint": {"expires_at": 1000, "registrations": 1}});
    std::fs::write(&store, serde_json::to_vec(&stored).expect("store JSON"))
        .expect("write store fixture");
    let stage_dir = PathBuf::from(format!("{}.stage", store.display()));
    std::fs::create_dir_all(&stage_dir).expect("stage dir");
    assert!(
        stage_dir.join("owner").exists(),
        "writer owner marker must exist after seeding"
    );
    let stage_file = stage_dir.join("current.tmp");
    std::fs::write(&stage_file, b"garbage-not-json").expect("plant stage artifact");

    fn snapshot_stage(dir: &Path) -> Vec<(String, Vec<u8>)> {
        let mut entries = Vec::new();
        if let Ok(listing) = std::fs::read_dir(dir) {
            for entry in listing.flatten() {
                let path = entry.path();
                if path.is_file() {
                    // Use lossy file names only for the snapshot key; bytes are exact.
                    entries.push((
                        path.file_name().unwrap().to_string_lossy().into_owned(),
                        std::fs::read(&path).unwrap_or_default(),
                    ));
                }
            }
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        entries
    }

    let before_store = std::fs::read(&store).expect("store snapshot");
    let before_stage = snapshot_stage(&stage_dir);
    assert!(
        before_stage.iter().any(|(name, _)| name == "current.tmp"),
        "fixture must contain an attributable stage artifact"
    );

    let result = run(Args {
        config: config_path.clone(),
        command: Command::DirectorySync {
            realm: "corp".to_string(),
            provider_id: "hr-csv".to_string(),
            actor: "qid-worker".to_string(),
            reason: "dry-run read-only regression".to_string(),
            now: Some(100),
            record_audit_event: true,
            dry_run: true,
        },
    })
    .await
    .expect("dry-run plans instead of refusing");
    assert_eq!(result["command"], "directory_sync");
    assert_eq!(result["report"]["status"], "planned");
    assert_eq!(result["report"]["dry_run"], true);

    assert_eq!(
        std::fs::read(&store).expect("store bytes after dry-run"),
        before_store,
        "dry-run startup must not rewrite the store file"
    );
    assert_eq!(
        snapshot_stage(&stage_dir),
        before_stage,
        "dry-run startup must not reclaim the stage artifact"
    );
    assert!(
        stage_file.exists(),
        "attributable stage artifact must still be present untouched"
    );

    // Control: the same fixture through the maintaining open still performs
    // its maintenance, proving the fixture actually triggers writes.
    let maintained = AnyRepository::connect(store.to_str().expect("store path"))
        .await
        .expect("maintaining open");
    drop(maintained);
    assert!(
        !stage_file.exists(),
        "maintaining open must reclaim the attributable stage artifact"
    );
    assert_eq!(
        std::fs::read(&store).expect("store bytes after maintaining open"),
        before_store,
        "maintaining open must not rewrite a current-format store"
    );
    std::fs::remove_dir_all(&dir).ok();
}
