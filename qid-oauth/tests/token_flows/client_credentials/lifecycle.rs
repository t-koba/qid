use super::super::common::*;

#[tokio::test]
async fn client_credentials_reuses_client_id_after_service_account_outlives_client() {
    let mut config = test_helpers::test_config();
    let mut realm_b = config.realms[0].clone();
    realm_b.id = "realm-b".to_string();
    realm_b.issuer = "https://id.example.com/realms/realm-b".to_string();
    config.realms.push(realm_b);
    let (app, token_path, state) = setup_with_config(config).await;
    state
        .repo
        .create_realm(
            &"tenant-1".into(),
            &RealmId::from("realm-b"),
            "https://id.example.com/realms/realm-b",
            Some("Realm B"),
        )
        .await
        .unwrap();

    let body =
        "grant_type=client_credentials&client_id=auto-create-test&client_secret=secret&scope=api";
    let first = post_token_json(app.clone(), &token_path, body.to_string()).await;
    assert!(first["access_token"].is_string());
    let service_a = state
        .repo
        .get_service_account_by_client_id("test", "auto-create-test")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(service_a.id, "service:auto-create-test");
    let client_a = state
        .repo
        .get_client_by_client_id(&RealmId::from("test"), "auto-create-test")
        .await
        .unwrap()
        .unwrap();
    state
        .repo
        .delete_client(&RealmId::from("test"), &client_a.id)
        .await
        .unwrap();
    assert!(
        state
            .repo
            .get_service_account_by_client_id("test", "auto-create-test")
            .await
            .unwrap()
            .is_some()
    );

    let mut client_b = client_credentials_client("auto-create-test", "client_secret_post");
    client_b.id = "client-auto-create-test-realm-b".to_string();
    client_b.realm_id = "realm-b".to_string();
    state.repo.create_client(&client_b).await.unwrap();
    let second = post_token_json(app, &token_path, body.to_string()).await;
    assert!(second["access_token"].is_string());
    let service_b = state
        .repo
        .get_service_account_by_client_id("realm-b", "auto-create-test")
        .await
        .unwrap()
        .unwrap();
    assert_ne!(service_a.id, service_b.id);
}

#[tokio::test]
async fn deleting_client_makes_its_access_token_inactive_at_introspection() {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.resource_servers = vec![test_server(
        "api://default",
        &["api"],
        "introspection-client",
    )];
    let (app, token_path, state) = setup_with_config(config).await;
    let issued = post_token_json(
        app.clone(),
        &token_path,
        "grant_type=client_credentials&client_id=service-client&client_secret=secret&scope=api&resource=https%3A%2F%2Fapi.example.com%2Fdefault"
            .to_string(),
    )
    .await;
    let access_token = issued["access_token"].as_str().unwrap();
    let jti = decode_claims(&state, access_token)
        .jti
        .expect("issued access token must carry a jti");
    let introspect_form = format!(
        "token={}&client_id=introspection-client&client_secret=secret",
        urlencoding::encode(access_token)
    );
    assert_eq!(
        post_introspect(
            app.clone(),
            &state.paths.introspect,
            introspect_form.clone()
        )
        .await["active"],
        true,
        "the live client's access token introspects active"
    );

    let client = state
        .repo
        .get_client_by_client_id(&RealmId::from("test"), "service-client")
        .await
        .unwrap()
        .unwrap();
    state
        .repo
        .delete_client(&RealmId::from("test"), &client.id)
        .await
        .unwrap();
    let stored = state
        .repo
        .get_access_token(&jti)
        .await
        .unwrap()
        .expect("deletion must keep the access token record");
    assert!(
        stored.revoked,
        "deleted client's access token must be revoked"
    );
    assert_eq!(
        post_introspect(app.clone(), &state.paths.introspect, introspect_form).await["active"],
        false,
        "the deleted client's access token introspects inactive"
    );

    // A recreated public id under a new registration issues live tokens while
    // the deleted registration's token stays revoked.
    let mut replacement = client_credentials_client("service-client", "client_secret_post");
    replacement.id = "client-service-client-reregistered".to_string();
    state.repo.create_client(&replacement).await.unwrap();
    let reissued = post_token_json(
        app.clone(),
        &token_path,
        "grant_type=client_credentials&client_id=service-client&client_secret=secret&scope=api&resource=https%3A%2F%2Fapi.example.com%2Fdefault"
            .to_string(),
    )
    .await;
    let reissued_token = reissued["access_token"].as_str().unwrap();
    let reissued_jti = decode_claims(&state, reissued_token)
        .jti
        .expect("reissued access token must carry a jti");
    assert_ne!(reissued_jti, jti);
    let reissued_form = format!(
        "token={}&client_id=introspection-client&client_secret=secret",
        urlencoding::encode(reissued_token)
    );
    assert_eq!(
        post_introspect(app.clone(), &state.paths.introspect, reissued_form).await["active"],
        true,
        "the recreated client's access token introspects active"
    );
    let stored = state
        .repo
        .get_access_token(&reissued_jti)
        .await
        .unwrap()
        .expect("reissued access token record must exist");
    assert_eq!(stored.client_registration_id, Some(replacement.id));
    assert!(!stored.revoked);
    let ended = state
        .repo
        .get_access_token(&jti)
        .await
        .unwrap()
        .expect("deletion must keep the old access token record");
    assert!(
        ended.revoked,
        "the deleted registration's access token must stay revoked"
    );
}
