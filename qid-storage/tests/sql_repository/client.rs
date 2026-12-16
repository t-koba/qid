use super::*;

#[tokio::test]
async fn test_sql_client_id_ambiguity() {
    let repo = sql_repo().await;
    support::assert_client_id_ambiguity(&repo).await;
}

#[tokio::test]
async fn test_file_client_id_ambiguity() {
    let path = std::env::temp_dir().join(format!(
        "qid-file-client-ambiguity-{}.json",
        ulid::Ulid::new()
    ));
    let repo = FileRepository::new(path.to_str().expect("test path is not UTF-8"))
        .await
        .expect("file repository creation failed");
    repo.migrate().await.expect("file migration failed");

    support::assert_client_id_ambiguity(&repo).await;
}

#[tokio::test]
async fn test_sql_client_id_uniqueness() {
    let repo = sql_repo().await;
    support::assert_client_id_uniqueness(&repo).await;
}

#[tokio::test]
async fn test_file_client_id_uniqueness() {
    let path =
        std::env::temp_dir().join(format!("qid-file-client-unique-{}.json", ulid::Ulid::new()));
    let repo = FileRepository::new(path.to_str().expect("test path is not UTF-8"))
        .await
        .expect("file repository creation failed");
    repo.migrate().await.expect("file migration failed");

    support::assert_client_id_uniqueness(&repo).await;
}
#[tokio::test]
async fn test_client_crud_preserves_token_endpoint_auth_method() {
    let repo = sql_repo().await;
    repo.create_realm(
        &"tenant-1".into(),
        &"realm-client".into(),
        "https://id.example.com/realms/client",
        None,
    )
    .await
    .unwrap();

    let client = Client {
        id: "client-1".to_string(),
        realm_id: "realm-client".to_string(),
        client_id: "confidential-app".to_string(),
        client_type: ClientType::Confidential,
        token_endpoint_auth_method: "tls_client_auth".to_string(),
        client_secret_hash: None,
        mtls_certificate_thumbprints: vec![
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8".to_string(),
        ],
        jwks: qid_core::models::default_client_jwks(),
        redirect_uris: vec!["https://app.example.com/callback".to_string()],
        grant_types: vec!["authorization_code".to_string()],
        client_name: None,
        client_uri: None,
        logo_uri: None,
        contacts: Vec::new(),
        post_logout_redirect_uris: Vec::new(),
        default_max_age: None,
        require_auth_time: false,
        sector_identifier_uri: None,
        subject_type: None,
        backchannel_logout_uri: None,
        frontchannel_logout_uri: None,
        backchannel_client_notification_endpoint: None,
        require_pushed_authorization_requests: false,
    };

    repo.create_client(&client)
        .await
        .expect("create client failed");

    let fetched = repo
        .get_client_by_client_id(&"realm-client".into(), "confidential-app")
        .await
        .unwrap()
        .expect("client not found");
    assert_eq!(fetched.token_endpoint_auth_method, "tls_client_auth");
    assert_eq!(fetched.client_secret_hash, None);
    assert_eq!(
        fetched.mtls_certificate_thumbprints,
        vec!["AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"]
    );
    assert_eq!(
        fetched.redirect_uris,
        vec!["https://app.example.com/callback"]
    );
    assert_eq!(fetched.grant_types, vec!["authorization_code"]);
}

/// A client id is answered in one read over the named realms.
#[tokio::test]
async fn test_client_lookup_across_realms_reads_only_the_named_realms() {
    let repo = sql_repo().await;
    repo.create_realm(
        &"tenant-1".into(),
        &"realm-a".into(),
        "https://id.example.com/realms/a",
        None,
    )
    .await
    .unwrap();
    repo.create_realm(
        &"tenant-1".into(),
        &"realm-b".into(),
        "https://id.example.com/realms/b",
        None,
    )
    .await
    .unwrap();
    repo.create_client(&sample_cross_realm_client(
        "client-a",
        "realm-a",
        "shared-app",
    ))
    .await
    .unwrap();
    repo.create_client(&sample_cross_realm_client(
        "client-b",
        "realm-b",
        "shared-app",
    ))
    .await
    .unwrap();
    repo.create_client(&sample_cross_realm_client(
        "client-c",
        "realm-a",
        "other-app",
    ))
    .await
    .unwrap();

    let both = repo
        .find_clients_by_client_id(
            &[RealmId::from("realm-a"), RealmId::from("realm-b")],
            "shared-app",
        )
        .await
        .unwrap();
    assert_eq!(both.len(), 2);

    let one = repo
        .find_clients_by_client_id(&[RealmId::from("realm-a")], "shared-app")
        .await
        .unwrap();
    assert_eq!(one.len(), 1);
    assert_eq!(one[0].realm_id, "realm-a");

    let unnamed = repo
        .find_clients_by_client_id(&[RealmId::from("realm-b")], "other-app")
        .await
        .unwrap();
    assert!(unnamed.is_empty());

    let none = repo
        .find_clients_by_client_id(&[], "shared-app")
        .await
        .unwrap();
    assert!(none.is_empty());
}

#[tokio::test]
async fn test_sql_client_require_par_round_trip() {
    let repo = sql_repo().await;
    repo.create_realm(
        &TenantId::from("tenant-client-par"),
        &RealmId::from("realm-client-par"),
        "https://client-par.example.com",
        Some("Client PAR Realm"),
    )
    .await
    .unwrap();
    let mut flagged = sample_saas_client();
    flagged.id = "client-par-flagged".to_string();
    flagged.realm_id = "realm-client-par".to_string();
    flagged.client_id = "par-required-app".to_string();
    flagged.require_pushed_authorization_requests = true;
    repo.create_client(&flagged).await.unwrap();
    let loaded = repo
        .get_client_by_client_id(&RealmId::from("realm-client-par"), "par-required-app")
        .await
        .unwrap()
        .expect("flagged client must be found");
    assert!(
        loaded.require_pushed_authorization_requests,
        "the RFC 9126 PAR flag must survive SQL persistence"
    );

    let mut cleared = loaded.clone();
    cleared.require_pushed_authorization_requests = false;
    repo.update_client(&cleared).await.unwrap();
    let reloaded = repo
        .get_client_by_client_id(&RealmId::from("realm-client-par"), "par-required-app")
        .await
        .unwrap()
        .expect("updated client must be found");
    assert!(
        !reloaded.require_pushed_authorization_requests,
        "clearing the PAR flag must survive SQL persistence"
    );

    // Records written before the migration carry the schema default, so
    // the flag stays opt-in rather than locking existing clients out.
    let mut plain = sample_saas_client();
    plain.id = "client-par-plain".to_string();
    plain.realm_id = "realm-client-par".to_string();
    plain.client_id = "par-plain-app".to_string();
    assert!(
        !plain.require_pushed_authorization_requests,
        "the PAR flag defaults to false for new clients"
    );
    repo.create_client(&plain).await.unwrap();
    let found = repo
        .get_client_by_client_id(&RealmId::from("realm-client-par"), "par-plain-app")
        .await
        .unwrap()
        .expect("plain client must be found");
    assert!(
        !found.require_pushed_authorization_requests,
        "an unmarked client must stay unmarked in SQL"
    );
}
