use super::*;

#[tokio::test]
async fn scim_owned_external_id_is_immutable_and_reconciles_with_directory_sync() {
    let (app, repo, _store_path) = setup_with_store().await;
    const DN: &str = "uid=alice,ou=people,dc=example,dc=com";
    const OTHER_DN: &str = "uid=eve,ou=people,dc=example,dc=com";
    const OWNER: &str = "provider-a";

    // Create an unowned user, then mark it provider-owned like directory sync would.
    let created = create_user(
        &app,
        &format!(r#"{{"realm":"corp","externalId":"{DN}","userName":"alice@example.com"}}"#),
    )
    .await;
    let id = created["id"].as_str().unwrap().to_string();
    let uri = format!("/scim/v2/Users/{id}");
    assert!(created.get("directory_provider_id").is_none());
    assert!(created.get("directoryProviderId").is_none());

    let mut owned = repo.get_scim_user(&id).await.unwrap().unwrap();
    owned.directory_provider_id = Some(OWNER.to_string());
    repo.update_scim_user(&owned).await.unwrap();

    // Every SCIM write that would change or clear an owned externalId fails
    // closed with a conflict that does not disclose the owner.
    let mut attempts = vec![(
        Method::PUT,
        format!(r#"{{"realm":"corp","externalId":"{OTHER_DN}","userName":"alice@example.com"}}"#),
    )];
    for op in ["add", "replace"] {
        attempts.push((
            Method::PATCH,
            format!(
                r#"{{"Operations":[{{"op":"{op}","path":"externalId","value":"{OTHER_DN}"}}]}}"#
            ),
        ));
    }
    attempts.push((
        Method::PATCH,
        r#"{"Operations":[{"op":"remove","path":"externalId"}]}"#.to_string(),
    ));
    for (method, body) in attempts {
        assert_owned_conflict(&app, &uri, method, &body, OWNER).await;
    }

    // Rejections must not mutate the stored row.
    let stored = repo.get_scim_user(&id).await.unwrap().unwrap();
    assert_eq!(stored.external_id.as_deref(), Some(DN));
    assert_eq!(stored.directory_provider_id.as_deref(), Some(OWNER));
    assert_eq!(stored.user_name, "alice@example.com");

    // Identical round-trips are allowed and keep the stored DN.
    let (_, put_equal) = custom_user_request(
        &app,
        Method::PUT,
        &uri,
        json!({"realm": "corp", "externalId": DN, "userName": "alice@example.com"}),
        None,
        StatusCode::OK,
    )
    .await;
    assert_eq!(put_equal["externalId"], DN);
    assert!(put_equal.get("directory_provider_id").is_none());
    assert!(put_equal.get("directoryProviderId").is_none());
    for op in ["add", "replace"] {
        let (_, patch_equal) = custom_user_request(
            &app,
            Method::PATCH,
            &uri,
            json!({"Operations": [{"op": op, "path": "externalId", "value": DN}]}),
            None,
            StatusCode::OK,
        )
        .await;
        assert_eq!(patch_equal["externalId"], DN);
    }

    // PUT with omitted externalId preserves the owned DN and still allows
    // unrelated attribute updates.
    let (_, put_omitted) = custom_user_request(
        &app,
        Method::PUT,
        &uri,
        json!({"realm": "corp", "userName": "alice-new@example.com"}),
        None,
        StatusCode::OK,
    )
    .await;
    assert_eq!(put_omitted["externalId"], DN);
    assert_eq!(put_omitted["userName"], "alice-new@example.com");
    assert!(put_omitted.get("directory_provider_id").is_none());
    assert!(put_omitted.get("directoryProviderId").is_none());

    // Restore the original userName so the reconciliation check below sees the
    // owned sync key only.
    custom_user_request(
        &app,
        Method::PUT,
        &uri,
        json!({"realm": "corp", "userName": "alice@example.com"}),
        None,
        StatusCode::OK,
    )
    .await;

    // An owned row with a missing stored external_id must also fail closed:
    // SCIM cannot supply the missing raw DN.
    let missing = create_user(&app, r#"{"realm":"corp","userName":"nodn@example.com"}"#).await;
    let missing_id = missing["id"].as_str().unwrap().to_string();
    let missing_uri = format!("/scim/v2/Users/{missing_id}");
    let mut missing_owned = repo.get_scim_user(&missing_id).await.unwrap().unwrap();
    missing_owned.directory_provider_id = Some(OWNER.to_string());
    repo.update_scim_user(&missing_owned).await.unwrap();
    for (method, body) in [
        (
            Method::PATCH,
            format!(r#"{{"Operations":[{{"op":"replace","path":"externalId","value":"{DN}"}}]}}"#),
        ),
        (
            Method::PUT,
            format!(r#"{{"realm":"corp","externalId":"{DN}","userName":"nodn@example.com"}}"#),
        ),
    ] {
        let response = send(&app, json_request(method, &missing_uri, &body, None)).await;
        assert_eq!(response.status(), StatusCode::CONFLICT);
    }
    let missing_stored = repo.get_scim_user(&missing_id).await.unwrap().unwrap();
    assert_eq!(missing_stored.external_id, None);
    assert_eq!(missing_stored.directory_provider_id.as_deref(), Some(OWNER));
    repo.delete_scim_user(&missing_id, None).await.unwrap();

    // Provider reconciliation still resolves the same owned row after the
    // rejected SCIM mutations and the allowed unchanged/equal round trips.
    let sync_state = scim_test_state(repo.clone());
    let sync_result = qid_directory::sync_ldap_entries(
        &sync_state,
        "corp",
        OWNER,
        &[qid_directory::LdapDirectoryEntry {
            dn: DN.to_string(),
            uid: "alice@example.com".to_string(),
            mail: Some("alice@example.com".to_string()),
            display_name: Some("Alice Example".to_string()),
            department: Some("Platform".to_string()),
            manager_dn: None,
            enabled: true,
        }],
        qid_directory::LdapSyncOptions {
            deactivate_missing: false,
            synced_at: 2_000,
            plan: false,
        },
    )
    .await
    .unwrap();
    assert!(sync_result.created_user_ids.is_empty());
    assert_eq!(sync_result.updated_user_ids, vec![id.clone()]);
    assert!(sync_result.unchanged_user_ids.is_empty());
    let reconciled = repo.get_scim_user(&id).await.unwrap().unwrap();
    assert_eq!(reconciled.external_id.as_deref(), Some(DN));
    assert_eq!(reconciled.directory_provider_id.as_deref(), Some(OWNER));
    assert_eq!(reconciled.user_name, "alice@example.com");
    let users = repo.list_scim_users(&"corp".into()).await.unwrap();
    let owned_matches: Vec<_> = users
        .iter()
        .filter(|user| user.directory_provider_id.as_deref() == Some(OWNER))
        .filter(|user| user.external_id.as_deref() == Some(DN))
        .collect();
    assert_eq!(owned_matches.len(), 1);
    assert_eq!(owned_matches[0].id, id);
    assert_eq!(users.len(), 1);
}

#[tokio::test]
async fn scim_unowned_external_id_remains_mutable() {
    let (app, repo, _store_path) = setup_with_store().await;
    let created = create_user(
        &app,
        r#"{"realm":"corp","externalId":"hr-1","userName":"bob@example.com"}"#,
    )
    .await;
    let id = created["id"].as_str().unwrap().to_string();
    let uri = format!("/scim/v2/Users/{id}");

    // Without a provider owner, externalId stays writable: PUT may change it
    // and PATCH may change and clear it.
    let (_, put) = custom_user_request(
        &app,
        Method::PUT,
        &uri,
        json!({"realm": "corp", "externalId": "hr-2", "userName": "bob@example.com"}),
        None,
        StatusCode::OK,
    )
    .await;
    assert_eq!(put["externalId"], "hr-2");
    let (_, patched) = custom_user_request(
        &app,
        Method::PATCH,
        &uri,
        json!({"Operations": [{"op": "replace", "path": "externalId", "value": "hr-3"}]}),
        None,
        StatusCode::OK,
    )
    .await;
    assert_eq!(patched["externalId"], "hr-3");
    custom_user_request(
        &app,
        Method::PATCH,
        &uri,
        json!({"Operations": [{"op": "remove", "path": "externalId"}]}),
        None,
        StatusCode::OK,
    )
    .await;

    let stored = repo.get_scim_user(&id).await.unwrap().unwrap();
    assert_eq!(stored.external_id, None);
    assert_eq!(stored.directory_provider_id, None);
}

#[tokio::test]
async fn scim_enterprise_deprovisioned_at_is_server_owned() {
    let (app, repo, _store_path) = setup_with_store().await;

    // Create with a forged enterprise marker: storage and response must drop it.
    let created = create_user(
        &app,
        &format!(
            r#"{{"realm":"corp","externalId":"hr-forge","userName":"forge@example.com","{ENTERPRISE_USER_SCHEMA}":{{"department":"Engineering","deprovisioned_at":1050}}}}"#
        ),
    )
    .await;
    let id = created["id"].as_str().unwrap().to_string();
    let uri = format!("/scim/v2/Users/{id}");
    assert_eq!(created[ENTERPRISE_USER_SCHEMA]["department"], "Engineering");
    assert!(
        created[ENTERPRISE_USER_SCHEMA]
            .get("deprovisioned_at")
            .is_none()
    );
    let stored = repo.get_scim_user(&id).await.unwrap().unwrap();
    assert_eq!(stored.deprovisioned_at, None);
    assert!(stored.enterprise_json.get("deprovisioned_at").is_none());
    assert_eq!(stored.enterprise_json["department"], "Engineering");

    // Seed a trusted timestamp like directory sync would, with a stale forged
    // enterprise value alongside it.
    let mut trusted = stored;
    trusted.deprovisioned_at = Some(1_050);
    trusted.enterprise_json = json!({"department": "Engineering", "deprovisioned_at": 9_999});
    repo.update_scim_user(&trusted).await.unwrap();

    let (_, fetched) =
        custom_user_request(&app, Method::GET, &uri, Value::Null, None, StatusCode::OK).await;
    assert_eq!(fetched[ENTERPRISE_USER_SCHEMA]["department"], "Engineering");
    assert_eq!(fetched[ENTERPRISE_USER_SCHEMA]["deprovisioned_at"], 1_050);

    // PUT with a different forged marker preserves the trusted timestamp
    // while still applying unrelated enterprise attributes.
    let (_, put) = custom_user_request(
        &app,
        Method::PUT,
        &uri,
        json!({"realm": "corp", "externalId": "hr-forge", "userName": "forge@example.com",
               (ENTERPRISE_USER_SCHEMA): {"department": "Platform", "deprovisioned_at": 9999}}),
        None,
        StatusCode::OK,
    )
    .await;
    assert_eq!(put[ENTERPRISE_USER_SCHEMA]["department"], "Platform");
    assert_eq!(put[ENTERPRISE_USER_SCHEMA]["deprovisioned_at"], 1_050);
    let stored = repo.get_scim_user(&id).await.unwrap().unwrap();
    assert_eq!(stored.deprovisioned_at, Some(1_050));
    assert!(stored.enterprise_json.get("deprovisioned_at").is_none());
    assert_eq!(stored.enterprise_json["department"], "Platform");

    // PATCH replace of the timestamp must not change the authority, and the
    // rest of the operation still applies.
    let (_, patched) = custom_user_request(
        &app,
        Method::PATCH,
        &uri,
        json!({"Operations": [
            {"op": "replace", "path": format!("{ENTERPRISE_USER_SCHEMA}:deprovisioned_at"), "value": 7777},
            {"op": "replace", "path": format!("{ENTERPRISE_USER_SCHEMA}:department"), "value": "Research"}
        ]}),
        None,
        StatusCode::OK,
    )
    .await;
    assert_eq!(patched[ENTERPRISE_USER_SCHEMA]["department"], "Research");
    assert_eq!(patched[ENTERPRISE_USER_SCHEMA]["deprovisioned_at"], 1_050);
    let stored = repo.get_scim_user(&id).await.unwrap().unwrap();
    assert_eq!(stored.deprovisioned_at, Some(1_050));
    assert!(stored.enterprise_json.get("deprovisioned_at").is_none());

    // PATCH remove of the timestamp must not clear the authority.
    let (_, removed) = custom_user_request(
        &app,
        Method::PATCH,
        &uri,
        json!({"Operations": [{"op": "remove", "path": format!("{ENTERPRISE_USER_SCHEMA}:deprovisioned_at")}]}),
        None,
        StatusCode::OK,
    )
    .await;
    assert_eq!(removed[ENTERPRISE_USER_SCHEMA]["deprovisioned_at"], 1_050);
    assert_eq!(
        repo.get_scim_user(&id)
            .await
            .unwrap()
            .unwrap()
            .deprovisioned_at,
        Some(1_050)
    );

    // PUT without an enterprise body preserves the timestamp.
    let (_, omitted) = custom_user_request(
        &app,
        Method::PUT,
        &uri,
        json!({"realm": "corp", "externalId": "hr-forge", "userName": "forge2@example.com"}),
        None,
        StatusCode::OK,
    )
    .await;
    assert_eq!(omitted[ENTERPRISE_USER_SCHEMA]["deprovisioned_at"], 1_050);
    assert_eq!(
        repo.get_scim_user(&id)
            .await
            .unwrap()
            .unwrap()
            .deprovisioned_at,
        Some(1_050)
    );
}
