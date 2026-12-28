use super::*;

#[tokio::test]
async fn configured_realms_and_static_clients_are_seeded() {
    let mut config = minimal_config();
    config.realms[0].clients = vec![StaticClientConfig {
        client_id: "web".to_string(),
        id: Some("client-web".to_string()),
        client_type: ClientType::Public,
        token_endpoint_auth_method: "none".to_string(),
        client_secret: None,
        client_secret_hash: None,
        mtls_certificate_thumbprints: Vec::new(),
        jwks: qid_core::models::default_client_jwks(),
        redirect_uris: vec!["https://app.example.com/callback".to_string()],
        grant_types: vec!["authorization_code".to_string()],
    }];
    let state_dir = test_state_dir("seed");
    let store_path = state_dir.path().join("store.json");
    let repo = AnyRepository::connect(store_path.to_str().expect("valid store path"))
        .await
        .expect("repository should initialize");

    let config_path = state_dir.path().join("qid.yaml");
    seed_configured_realms_and_clients(&repo, &config, &config_path)
        .await
        .expect("configured seed should succeed");
    seed_configured_realms_and_clients(&repo, &config, &config_path)
        .await
        .expect("configured seed should be idempotent");

    let issuer = repo
        .get_realm_issuer(&RealmId::from("corp"))
        .await
        .expect("realm lookup should succeed");
    assert_eq!(
        issuer.as_deref(),
        Some("https://id.example.com/realms/corp")
    );
    let client = repo
        .get_client_by_client_id(&RealmId::from("corp"), "web")
        .await
        .expect("client lookup should succeed")
        .expect("client should be seeded");
    assert_eq!(client.id, "client-web");
    assert_eq!(
        client.redirect_uris,
        vec!["https://app.example.com/callback"]
    );
}

#[tokio::test]
async fn a_client_id_two_configured_realms_share_is_refused() {
    let mut config = minimal_config();
    let mut other = config.realms[0].clone();
    other.id = "other".to_string();
    other.issuer = "https://id.example.com/realms/other".to_string();
    config.realms.push(other);
    for realm in &mut config.realms {
        realm.clients = vec![StaticClientConfig {
            client_id: "web".to_string(),
            id: Some(format!("client-{}", realm.id)),
            client_type: ClientType::Public,
            token_endpoint_auth_method: "none".to_string(),
            client_secret: None,
            client_secret_hash: None,
            mtls_certificate_thumbprints: Vec::new(),
            jwks: qid_core::models::default_client_jwks(),
            redirect_uris: vec!["https://app.example.com/callback".to_string()],
            grant_types: vec!["authorization_code".to_string()],
        }];
    }
    let state_dir = test_state_dir("seed-ambiguous-client");
    let store_path = state_dir.path().join("store.json");
    let repo = AnyRepository::connect(store_path.to_str().expect("valid store path"))
        .await
        .expect("repository should initialize");
    let config_path = state_dir.path().join("qid.yaml");

    // The client id names a client of two realms the deployment
    // serves, so the daemon refuses to seed it and names the realm
    // that holds it.
    let error = seed_configured_realms_and_clients(&repo, &config, &config_path)
        .await
        .expect_err("a shared client id must be refused");
    let message = format!("{error:#}");
    assert!(
        message.contains("web"),
        "the refusal must name the client id, got: {message}"
    );
    assert!(
        message.contains("corp") || message.contains("other"),
        "the refusal must name the realm that holds the id, got: {message}"
    );
}

#[tokio::test]
async fn configured_policy_bundles_are_seeded_from_config_sources() {
    let mut config = minimal_config();
    let state_dir = test_state_dir("policy-seed");
    configure_policy_bundle(&mut config, state_dir.path(), "enforce");

    let store_path = state_dir.path().join("store.json");
    let repo = AnyRepository::connect(store_path.to_str().expect("valid store path"))
        .await
        .expect("repository should initialize");
    let config_path = state_dir.path().join("qid.yaml");

    seed_configured_realms_and_clients(&repo, &config, &config_path)
        .await
        .expect("configured seed should succeed");
    seed_configured_realms_and_clients(&repo, &config, &config_path)
        .await
        .expect("configured seed should be idempotent");

    let bundle = repo
        .get_active_policy_bundle(&RealmId::from("corp"))
        .await
        .expect("policy lookup should succeed")
        .expect("policy bundle should be seeded");
    assert_eq!(bundle.name, "authenticated-read");
    assert_eq!(bundle.compiled_json["rules"][0]["name"], "allow-qpx-e2e");
    assert_eq!(bundle.version, 1);
    assert!(bundle.active);
}

#[tokio::test]
async fn configured_policy_bundle_mode_drift_is_rejected_without_mutation() {
    for (stored_mode, configured_mode) in [("enforce", "monitor"), ("monitor", "enforce")] {
        let mut config = minimal_config();
        let state_dir = test_state_dir(&format!("policy-mode-{stored_mode}"));
        configure_policy_bundle(&mut config, state_dir.path(), stored_mode);

        let store_path = state_dir.path().join("store.json");
        let repo = AnyRepository::connect(store_path.to_str().expect("valid store path"))
            .await
            .expect("repository should initialize");
        let config_path = state_dir.path().join("qid.yaml");
        seed_configured_realms_and_clients(&repo, &config, &config_path)
            .await
            .expect("initial configured seed should succeed");
        seed_configured_realms_and_clients(&repo, &config, &config_path)
            .await
            .expect("same-mode seed should be idempotent");
        let before = repo
            .list_policy_bundles(&RealmId::from("corp"))
            .await
            .expect("list incumbent policy bundle");
        assert_eq!(before.len(), 1);
        assert_eq!(before[0].active, stored_mode == "enforce");

        config.realms[0].policy.bundles[0].mode = configured_mode.to_string();
        let err = seed_configured_realms_and_clients(&repo, &config, &config_path)
            .await
            .expect_err("mode drift must fail startup seeding");
        assert!(err.to_string().contains("enforcement-mode drift"), "{err}");
        assert!(err.to_string().contains("qidd policy apply"), "{err}");
        assert!(err.to_string().contains("stop qidd writers"), "{err}");

        let after = repo
            .list_policy_bundles(&RealmId::from("corp"))
            .await
            .expect("list policy bundle after drift refusal");
        assert_eq!(
            serde_json::to_value(after).expect("serialize after state"),
            serde_json::to_value(before).expect("serialize incumbent state"),
            "mode drift refusal must leave the incumbent record unchanged"
        );
    }
}

#[tokio::test]
async fn configured_policy_bundle_removed_from_config_is_rejected_without_mutation() {
    let mut config = minimal_config();
    let state_dir = test_state_dir("policy-removed");
    configure_policy_bundle(&mut config, state_dir.path(), "enforce");

    let store_path = state_dir.path().join("store.json");
    let repo = AnyRepository::connect(store_path.to_str().expect("valid store path"))
        .await
        .expect("repository should initialize");
    let config_path = state_dir.path().join("qid.yaml");
    seed_configured_realms_and_clients(&repo, &config, &config_path)
        .await
        .expect("initial configured seed should succeed");
    let before = repo
        .list_policy_bundles(&RealmId::from("corp"))
        .await
        .expect("list incumbent policy bundle");

    config.realms[0].policy.bundles.clear();
    let err = seed_configured_realms_and_clients(&repo, &config, &config_path)
        .await
        .expect_err("removing the enforcing bundle from config must fail startup");
    let message = format!("{err:#}");
    assert!(message.contains("enforcement-mode drift"), "{message}");
    assert!(message.contains("corp"), "{message}");
    assert!(message.contains("authenticated-read"), "{message}");
    assert!(message.contains("corp:authenticated-read"), "{message}");

    let after = repo
        .list_policy_bundles(&RealmId::from("corp"))
        .await
        .expect("list policy bundle after refusal");
    assert_eq!(
        serde_json::to_value(after).expect("serialize after state"),
        serde_json::to_value(before).expect("serialize incumbent state"),
        "startup refusal must leave the stored active bundle unchanged"
    );
}

#[tokio::test]
async fn network_aaa_listener_startup_rejects_invalid_configuration() {
    for (name, bind, configure, expected) in [
        (
            "bind-failure",
            "192.0.2.1:1812".to_string(),
            (|_config: &mut QidConfig| {}) as fn(&mut QidConfig),
            "failed to bind RADIUS authentication listener",
        ),
        (
            "missing-shared-secret",
            "127.0.0.1:0".to_string(),
            (|config: &mut QidConfig| config.realms[0].protocols.network_aaa.shared_secret = None)
                as fn(&mut QidConfig),
            "shared_secret",
        ),
        (
            "eap-tls-material",
            "127.0.0.1:0".to_string(),
            (|config: &mut QidConfig| config.realms[0].protocols.network_aaa.eap_tls = true)
                as fn(&mut QidConfig),
            "eap_tls_certificate_path",
        ),
    ] {
        let mut config = network_aaa_config(bind);
        configure(&mut config);
        let (_state_dir, repo) = test_repo(&format!("network-aaa-{name}")).await;
        let err = start_network_aaa_listeners(&config, repo)
            .await
            .expect_err(name);
        assert!(format!("{err:#}").contains(expected), "{name}: {err:#}");
    }
}

#[tokio::test]
async fn network_aaa_listener_shutdown_releases_resources() {
    use std::sync::atomic::{AtomicBool, Ordering};

    let (_state_dir, repo) = test_repo("network-aaa-shutdown").await;

    // The shutdown helper awaits each listener task before returning.
    let finished = Arc::new(AtomicBool::new(false));
    let flag = finished.clone();
    let (shutdown, receiver) = oneshot::channel();
    let task = tokio::spawn(async move {
        let _ = receiver.await;
        flag.store(true, Ordering::SeqCst);
    });
    stop_network_aaa_listeners(vec![NetworkAaaListenerHandle { shutdown, task }]).await;
    assert!(
        finished.load(Ordering::SeqCst),
        "shutdown helper must await the listener task"
    );

    // A started listener releases its UDP bind and repository clone on shutdown.
    let Some(bind) = free_udp_bind() else {
        return;
    };
    let config = network_aaa_config(bind.clone());
    let handles = start_network_aaa_listeners(&config, repo.clone())
        .await
        .expect("network-aaa listener should start");
    assert_eq!(handles.len(), 1);
    stop_network_aaa_listeners(handles).await;
    assert_eq!(
        Arc::strong_count(&repo),
        1,
        "listener task must release its repository clone before close"
    );
    let mut released = false;
    for _ in 0..20 {
        if tokio::net::UdpSocket::bind(&bind).await.is_ok() {
            released = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    assert!(released, "network-aaa shutdown did not release {bind}");
    let repo = Arc::try_unwrap(repo).unwrap_or_else(|_| panic!("repository is still referenced"));
    repo.close().await.expect("storage should close cleanly");
}

const RADIUS_TEST_CONTEXT: RadiusAccessRequestContext =
    RadiusAccessRequestContext::Udp(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 41812));

#[tokio::test]
async fn network_aaa_legacy_authorizer_gates_assertions() {
    let (_state_dir, repo) = test_repo("network-aaa-authorizer").await;
    let user = User {
        id: "user-alice".to_string(),
        realm_id: "corp".to_string(),
        email: Some("alice@example.com".to_string()),
        email_verified: true,
        display_name: Some("Alice".to_string()),
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    };
    repo.create_user(&user)
        .await
        .expect("user should be stored");

    let authorizer = build_radius_authorizer(repo.clone(), "corp", false);
    let unauthenticated = qid_network::RadiusPacket {
        code: qid_network::RadiusCode::AccessRequest,
        identifier: 1,
        authenticator: [0u8; 16],
        attributes: Vec::new(),
    };
    assert!(matches!(
        authorizer(
            RADIUS_TEST_CONTEXT,
            "alice@example.com",
            qid_network::server::RadiusAccessRequest::Legacy(&unauthenticated)
        )
        .await,
        qid_network::server::RadiusAccessDecision::Reject { .. }
    ));

    let message_authenticator = [0u8; 16];
    let request_with_message_authenticator = qid_network::RadiusPacket {
        attributes: vec![qid_network::RadiusAttribute {
            kind: qid_network::server::attrs::MESSAGE_AUTHENTICATOR,
            value: &message_authenticator,
        }],
        ..unauthenticated
    };
    let accepted = async |name: &str| {
        matches!(
            authorizer(
                RADIUS_TEST_CONTEXT,
                name,
                qid_network::server::RadiusAccessRequest::Legacy(
                    &request_with_message_authenticator
                )
            )
            .await,
            qid_network::server::RadiusAccessDecision::Accept { .. }
        )
    };
    assert!(accepted("alice@example.com").await);
    assert!(!accepted("Alice@example.com").await);
    repo.update_user(
        "corp",
        &user.id,
        qid_storage::UserPatch::mailbox(Some("renamed@example.com".into()), Some(true)),
    )
    .await
    .unwrap();
    assert!(!accepted("alice@example.com").await);
    assert!(accepted("renamed@example.com").await);

    let message_authenticator = [0u8; 16];
    let eap_identity = [2u8, 1, 0, 5, b'a'];
    let request = qid_network::RadiusPacket {
        code: qid_network::RadiusCode::AccessRequest,
        identifier: 1,
        authenticator: [0u8; 16],
        attributes: vec![
            qid_network::RadiusAttribute {
                kind: qid_network::server::attrs::MESSAGE_AUTHENTICATOR,
                value: &message_authenticator,
            },
            qid_network::RadiusAttribute {
                kind: qid_network::server::attrs::EAP_MESSAGE,
                value: &eap_identity,
            },
        ],
    };
    assert!(matches!(
        authorizer(
            RADIUS_TEST_CONTEXT,
            "alice@example.com",
            qid_network::server::RadiusAccessRequest::Legacy(&request)
        )
        .await,
        qid_network::server::RadiusAccessDecision::Reject { .. }
    ));
}

#[cfg(not(feature = "quic"))]
#[tokio::test]
async fn quic_listener_enabled_without_feature_is_startup_error() {
    let mut config = minimal_config();
    config.server.quic.enabled = true;
    let err = start_quic_listener(&config).await.unwrap_err();
    assert!(err.to_string().contains("without the `quic` feature"));
}

#[cfg(feature = "quic")]
#[tokio::test]
async fn quic_listener_enabled_with_missing_material_fails_early() {
    let mut config = minimal_config();
    config.server.quic.enabled = true;
    config.server.quic.certificate_path = Some("/nonexistent/qid-quic-cert.pem".to_string());
    config.server.quic.private_key_path = Some("/nonexistent/qid-quic-key.pem".to_string());
    let err = start_quic_listener(&config).await.unwrap_err();
    assert!(err.to_string().contains("certificate_path"));
}

#[tokio::test]
async fn ingress_key_preflight_fails_before_storage_side_effects() {
    let state_dir = test_state_dir("ingress-preflight");
    let db_path = state_dir.path().join("qid.db");
    let config_path = state_dir.path().join("qid.yaml");
    std::fs::write(&config_path, "server:\n").expect("config path fixture");
    assert!(!db_path.exists());

    let mut config = minimal_config();
    config.server.http_message_signatures.enabled = true;
    config.server.http_message_signatures.keys =
        vec![qid_core::config::HttpMessageSignatureKeyConfig {
            key_id: "bad-ingress".to_string(),
            shared_secret: None,
            public_key_jwk: Some(
                serde_json::json!({
                    "kty": "OKP",
                    "crv": "Ed25519",
                    "x": "AgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                })
                .to_string(),
            ),
        }];
    config.storage.primary.url = Some(format!("sqlite:{}", db_path.display()));

    let args = Args {
        config: vec![config_path],
        command: None,
    };
    let err = run(&args, config)
        .await
        .expect_err("invalid ingress key must fail");
    let message = format!("{err:#}");
    assert!(
        message.contains("bad-ingress"),
        "sanitized key-id error expected: {message}"
    );
    assert!(
        !message.contains("AgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
        "key material must not leak: {message}"
    );
    assert!(
        !db_path.exists(),
        "storage side effect must not happen before ingress preflight"
    );
}

#[tokio::test]
async fn file_protocol_cleanup_worker_prunes_expired_ciba_grants_and_keeps_live_credentials() {
    use qid_core::models::{BackchannelAuthenticationGrant, ClientNotificationToken};

    let (_state_dir, repo) = test_repo("file-ciba-cleanup").await;
    let now = qid_core::util::now_seconds();
    for (id, expires_at) in [
        ("expired-one", now.saturating_sub(2)),
        ("expired-two", now.saturating_sub(1)),
        ("live", now + 3600),
    ] {
        repo.store_backchannel_authentication_grant(&BackchannelAuthenticationGrant {
            auth_req_id_hash: id.to_string(),
            client_id: "ciba-client".to_string(),
            client_registration_id: None,
            realm_id: "corp".to_string(),
            login_hint: "user@example.com".to_string(),
            binding_message: None,
            client_notification_token: Some(ClientNotificationToken::new(format!("token-{id}"))),
            scopes: vec!["openid".to_string()],
            resource: Vec::new(),
            audience: Vec::new(),
            user_id: None,
            expires_at,
            approved_at: None,
            denied_at: None,
            consumed: false,
            last_poll_at: None,
            poll_interval_seconds: 5,
            created_at: now.saturating_sub(5),
        })
        .await
        .expect("grant should be stored");
    }

    let worker =
        start_file_protocol_cleanup_worker(repo.clone(), Duration::from_millis(10), 1, 86_400);
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let first = repo
                .get_backchannel_authentication_grant("expired-one")
                .await
                .expect("lookup should succeed");
            let second = repo
                .get_backchannel_authentication_grant("expired-two")
                .await
                .expect("lookup should succeed");
            if first.is_none() && second.is_none() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("worker should prune both expired rows over bounded passes");

    let live = repo
        .get_backchannel_authentication_grant("live")
        .await
        .expect("live lookup should succeed")
        .expect("unexpired grant should remain");
    assert_eq!(
        live.client_notification_token
            .expect("live ping credential should remain")
            .as_str(),
        "token-live"
    );
    worker.shutdown().await;
}

#[tokio::test]
async fn file_protocol_cleanup_worker_prunes_expired_oidc_continuations_and_keeps_live_ones() {
    use qid_core::models::OidcAuthorizationContinuation;

    let (state_dir, repo) = test_repo("file-oidc-continuation-cleanup").await;
    let store_path = state_dir.path().join("store.json");
    let now = qid_core::util::now_seconds();
    for (id, created_at, expires_at) in [
        ("expired-one", 10, 20),
        ("expired-two", 30, 40),
        ("live", now, now + 3600),
    ] {
        let record = OidcAuthorizationContinuation {
            id: id.to_string(),
            realm_id: "corp".to_string(),
            user_id: "user".to_string(),
            client_id: "client".to_string(),
            context_json: r#"{"version":1}"#.to_string(),
            browser_binding_sha256: [7; 32],
            created_at,
            expires_at,
        };
        repo.create_oidc_continuation(&record, created_at)
            .await
            .expect("continuation should be stored");
    }

    let worker =
        start_file_protocol_cleanup_worker(repo.clone(), Duration::from_millis(10), 1, 86_400);
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let stored: serde_json::Value =
                serde_json::from_slice(&std::fs::read(&store_path).expect("read live store"))
                    .expect("parse live store");
            let continuations = &stored["store"]["oidc_continuations"];
            if continuations.get("expired-one").is_none()
                && continuations.get("expired-two").is_none()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("worker should prune both expired rows over bounded passes");

    let live = repo
        .consume_oidc_continuation(
            &RealmId::from("corp"),
            "user",
            "client",
            "live",
            &[7; 32],
            now,
        )
        .await
        .expect("live continuation lookup should succeed");
    assert!(
        live.is_some(),
        "unexpired continuation should remain consumable"
    );
    worker.shutdown().await;
}

#[tokio::test]
async fn file_protocol_cleanup_worker_prunes_expired_device_grants_and_keeps_live_ones() {
    use qid_core::models::DeviceAuthorizationGrant;

    let (_state_dir, repo) = test_repo("file-device-grant-cleanup").await;
    let now = qid_core::util::now_seconds();
    for (hash, code, expires_at) in [
        (
            "expired-device-one",
            "DEVICE-EXPIRED-ONE",
            now.saturating_sub(2),
        ),
        (
            "expired-device-two",
            "DEVICE-EXPIRED-TWO",
            now.saturating_sub(1),
        ),
        ("live-device", "DEVICE-LIVE", now + 3600),
    ] {
        repo.store_device_authorization_grant(&DeviceAuthorizationGrant {
            device_code_hash: hash.to_string(),
            user_code: code.to_string(),
            client_id: "device-client".to_string(),
            client_registration_id: None,
            realm_id: "corp".to_string(),
            scopes: vec!["openid".to_string()],
            resource: Vec::new(),
            audience: Vec::new(),
            user_id: None,
            expires_at,
            approved_at: None,
            denied_at: None,
            consumed: false,
            last_poll_at: None,
            poll_interval_seconds: 5,
            created_at: now.saturating_sub(5),
        })
        .await
        .expect("device grant should be stored");
    }

    let worker =
        start_file_protocol_cleanup_worker(repo.clone(), Duration::from_millis(10), 1, 86_400);
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let first = repo
                .get_device_authorization_grant("expired-device-one")
                .await
                .expect("expired grant lookup should succeed");
            let second = repo
                .get_device_authorization_grant("expired-device-two")
                .await
                .expect("expired grant lookup should succeed");
            if first.is_none() && second.is_none() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("worker should prune both expired rows over bounded passes");

    assert!(
        repo.get_device_authorization_grant("live-device")
            .await
            .expect("live grant lookup should succeed")
            .is_some()
    );
    worker.shutdown().await;
}

#[tokio::test]
async fn explicit_policy_rollout_survives_restart_and_changes_the_decision() {
    use qid_policy::{Decision, PolicyContext, PolicyEngine};

    let mut config = minimal_config();
    let state_dir = test_state_dir("policy-rollout");
    configure_policy_bundle(&mut config, state_dir.path(), "enforce");
    let config_path = state_dir.path().join("qid.yaml");
    std::fs::write(&config_path, "server: {}\n").expect("config path");
    let store_path = state_dir.path().join("policy-rollout.sqlite");
    config.storage.primary.url = Some(format!("sqlite:{}", store_path.display()));

    let initial_repo = Arc::new(
        AnyRepository::connect(&format!("sqlite:{}", store_path.display()))
            .await
            .expect("initial policy repository"),
    );
    seed_configured_realms_and_clients(&initial_repo, &config, &config_path)
        .await
        .expect("initial configured policy should seed");
    let initial_policy = qid_iga::load_effective_policy(initial_repo.clone(), &config, "corp")
        .await
        .expect("initial effective policy");
    let context = PolicyContext {
        resource_action: Some("forward.direct".into()),
        resource_host: Some("app.example.com".into()),
        ..PolicyContext::default()
    };
    assert_eq!(
        initial_policy.engine.decide(&context).await.decision,
        Decision::Allow,
        "the stored initial rule should allow the test action"
    );
    drop(initial_policy);
    Arc::try_unwrap(initial_repo)
        .unwrap_or_else(|_| panic!("initial policy repository is still referenced"))
        .close()
        .await
        .expect("initial repository should close");

    std::fs::write(
        state_dir.path().join("policies/authenticated-read.json"),
        serde_json::json!({
            "version": "1",
            "default_decision": "deny",
            "rules": [{
                "name": "deny-qpx-e2e",
                "type": "forbid",
                "action": "forward.direct",
                "resource_host": "*"
            }]
        })
        .to_string(),
    )
    .expect("updated policy file");
    let args = Args::try_parse_from([
        "qidd",
        "policy",
        "apply",
        "--realm",
        "corp",
        "--config",
        config_path.to_str().expect("UTF-8 config path"),
    ])
    .expect("policy maintenance command should parse");
    policy_maintenance::apply_policy_bundles(&args, config.clone(), "corp")
        .await
        .expect("explicit rollout should apply the updated policy");

    let restarted_repo = startup::initialize_storage(&config, &config_path)
        .await
        .expect("daemon startup should accept the rolled-out policy");
    let stored = restarted_repo
        .get_active_policy_bundle(&RealmId::from("corp"))
        .await
        .expect("read stored active policy")
        .expect("active policy remains available after restart");
    assert_eq!(
        stored.version, 2,
        "the update must advance its stored version"
    );
    assert_eq!(stored.compiled_json["rules"][0]["name"], "deny-qpx-e2e");
    let effective = qid_iga::load_effective_policy(restarted_repo.clone(), &config, "corp")
        .await
        .expect("effective rolled-out policy");
    assert_eq!(
        effective.engine.decide(&context).await.decision,
        Decision::Deny,
        "a fresh daemon load must use the updated decision"
    );
    drop(effective);
    let events = restarted_repo
        .list_audit_events(Some(&RealmId::from("corp")), 10)
        .await
        .expect("read rollout audit event");
    assert_eq!(events.len(), 1, "one changed rollout is audited once");
    assert_eq!(events[0].action, "policy_bundle.rollout");
}
