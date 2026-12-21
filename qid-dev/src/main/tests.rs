use super::*;

fn temp_dir(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("qid-dev-{name}-{}", ulid::Ulid::new()))
}

#[tokio::test]
async fn dev_init_writes_valid_local_assets() {
    let dir = temp_dir("dev-init");
    let result = run(Args {
        command: Command::DevInit {
            output: dir.clone(),
            realm: "dev".to_string(),
            listen: "127.0.0.1:0".to_string(),
            issuer: None,
            public_base_url: "https://id.example.com".to_string(),
            force: false,
        },
    })
    .await
    .expect("dev init");

    assert_eq!(result["command"], "dev_init");
    assert!(dir.join("qid.yaml").exists());
    assert!(dir.join("policy.json").exists());
    assert!(dir.join("qpx.yaml").exists());
    assert!(dir.join("users.seed.json").exists());

    let config = QidConfig::from_file(dir.join("qid.yaml").to_str().expect("config path"))
        .expect("generated config");
    assert_eq!(config.realms[0].id, "dev");
    assert_eq!(config.realms[0].clients.len(), 2);
    assert_eq!(config.realms[0].policy.default_decision, "deny");
    assert_eq!(config.crypto.keyrings.len(), 2);
    assert_eq!(config.crypto.keyrings[0].name, "dev-main");
    assert_eq!(
        config.crypto.keyrings[0].purposes,
        vec!["oidc_token".to_string(), "saml_assertion".to_string()]
    );
    assert_eq!(config.crypto.keyrings[1].name, "dev-pep-assertion");
    assert_eq!(config.crypto.keyrings[1].realm_id.as_deref(), Some("dev"));
    assert_eq!(
        config.crypto.keyrings[1].purposes,
        vec!["pep_assertion".to_string()]
    );

    let users: Vec<SeedUser> = read_json(&dir.join("users.seed.json")).expect("seed users");
    assert_eq!(users.len(), 2);
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn seed_users_uses_real_storage_and_hashes_passwords() {
    let dir = temp_dir("seed-users");
    run(Args {
        command: Command::DevInit {
            output: dir.clone(),
            realm: "dev".to_string(),
            listen: "127.0.0.1:0".to_string(),
            issuer: None,
            public_base_url: "https://id.example.com".to_string(),
            force: false,
        },
    })
    .await
    .expect("dev init");

    let config = dir.join("qid.yaml");
    let users = dir.join("users.seed.json");
    let result = run(Args {
        command: Command::SeedUsers {
            config: config.clone(),
            input: users,
            realm: Some("dev".to_string()),
            replace_password: false,
        },
    })
    .await
    .expect("seed users");
    assert_eq!(
        result["result"]["created"]
            .as_array()
            .expect("created")
            .len(),
        2
    );
    assert!(dir.join("qid-dev-store.json").exists());

    let loaded = QidConfig::from_file(config.to_str().expect("config path")).expect("config");
    let repo = open_repo(&loaded).await.expect("repository");
    let alice = repo
        .get_user_by_email(&RealmId::from("dev".to_string()), "alice@example.com")
        .await
        .expect("alice lookup")
        .expect("alice");
    assert!(alice.email_verified);
    let cred = repo
        .get_password_credential(&alice.id)
        .await
        .expect("password lookup")
        .expect("password");
    assert!(cred.hash.starts_with("$argon2id$"));
    assert!(password::verify_password("qid-dev-alice-password", &cred.hash).expect("verify"));
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn seed_users_requires_and_uses_configured_pepper() {
    let dir = temp_dir("pepper-seed");
    run(Args {
        command: Command::DevInit {
            output: dir.clone(),
            realm: "dev".into(),
            listen: "127.0.0.1:0".into(),
            issuer: None,
            public_base_url: "https://id.example.com".into(),
            force: false,
        },
    })
    .await
    .unwrap();
    let config_path = dir.join("qid.yaml");
    let mut yaml = std::fs::read_to_string(&config_path).unwrap();
    yaml = yaml.replace("      password:\n", &format!("      password:\n        argon2id: {{memory_kib: 8, time_cost: 1, parallelism: 1}}\n        pepper:\n          active: key1\n          keys:\n            key1: {{file: {}}}\n", serde_json::to_string(&dir.join("key1")).unwrap()));
    std::fs::write(&config_path, yaml).unwrap();
    let users = dir.join("users.seed.json");
    assert!(seed_users(&config_path, &users, None, false).await.is_err());
    assert!(
        !dir.join("qid-dev-store.json").exists(),
        "unresolved key must precede storage writes"
    );
    std::fs::write(dir.join("key1"), b"test-only-dev-pepper").unwrap();
    seed_users(&config_path, &users, None, false).await.unwrap();
    // Replacement uses the same owner, not a separate hashing function.
    seed_users(&config_path, &users, None, true).await.unwrap();
    let config = QidConfig::from_file(config_path.to_str().unwrap()).unwrap();
    let repo = open_repo(&config).await.unwrap();
    let user = repo
        .get_user_by_email(&"dev".into(), "alice@example.com")
        .await
        .unwrap()
        .unwrap();
    let credential = repo
        .get_password_credential(&user.id)
        .await
        .unwrap()
        .unwrap();
    assert!(credential.hash.contains("keyid=a2V5MQ"));
    let owner = CredentialContext::resolve(&config.realms[0].authentication.password).unwrap();
    assert_eq!(
        owner.verify("qid-dev-alice-password", &credential),
        (true, false)
    );
    assert!(
        !std::fs::read_to_string(dir.join("qid-dev-store.json"))
            .unwrap()
            .contains("test-only-dev-pepper")
    );
    drop(repo);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn dev_init_requires_force_for_non_empty_directory() {
    let dir = temp_dir("force");
    std::fs::create_dir_all(&dir).expect("temp dir");
    std::fs::write(dir.join("existing.txt"), "existing").expect("existing file");

    let err = run(Args {
        command: Command::DevInit {
            output: dir.clone(),
            realm: "dev".to_string(),
            listen: "127.0.0.1:0".to_string(),
            issuer: None,
            public_base_url: "https://id.example.com".to_string(),
            force: false,
        },
    })
    .await
    .expect_err("non-empty directory requires force");
    assert!(err.to_string().contains("pass --force"));
    std::fs::remove_dir_all(&dir).ok();
}
