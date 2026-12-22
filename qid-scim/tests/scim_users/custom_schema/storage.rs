use super::*;

#[tokio::test]
async fn legacy_lowercase_custom_storage_stays_visible_and_filterable() {
    use qid_core::models::ScimUser;
    use serde_json::{Value, json};
    const USERS: &str = "/scim/v2/Users";
    let schema = custom_schema(CUSTOM_URN, "Custom", "label");
    let (app, repo, dir) = setup_custom_users(schema).await;
    // A pre-change row stores the lowercased schema URN.
    let legacy_key = CUSTOM_URN.to_ascii_lowercase();
    assert_ne!(legacy_key, CUSTOM_URN);
    repo.create_scim_user(&ScimUser {
        id: "legacy-1".into(),
        realm_id: "corp".into(),
        user_name: "legacy".into(),
        external_id: None,
        name_json: json!({}),
        emails_json: json!([]),
        enterprise_json: json!({}),
        custom_attributes: serde_json::from_value(
            json!({(legacy_key.as_str()): {"label": "legacy"}}),
        )
        .unwrap(),
        directory_provider_id: None,
        deprovisioned_at: None,
        active: true,
    })
    .await
    .unwrap();
    // The wire keeps the canonical spelling, not the storage key.
    let (_, got) = custom_user_request(
        &app,
        Method::GET,
        &format!("{USERS}/legacy-1"),
        Value::Null,
        None,
        StatusCode::OK,
    )
    .await;
    assert_eq!(got[CUSTOM_URN]["label"], "legacy");
    assert!(
        got.get(&legacy_key).is_none(),
        "SCIM output must use the canonical schema ID"
    );
    // Canonical and alias filter spellings both match the legacy row.
    for filter in [
        format!("{CUSTOM_URN}:label%20eq%20%22legacy%22"),
        format!(
            "{}:LABEL%20eq%20%22legacy%22",
            CUSTOM_URN.to_ascii_uppercase()
        ),
    ] {
        let (_, page) = custom_user_request(
            &app,
            Method::GET,
            &format!("{USERS}?filter={filter}"),
            Value::Null,
            None,
            StatusCode::OK,
        )
        .await;
        assert_eq!(page["totalResults"], 1, "{filter}");
        assert_eq!(page["Resources"][0]["id"], "legacy-1");
        assert_eq!(page["Resources"][0][CUSTOM_URN]["label"], "legacy");
    }
    // New writes preserve the lowercase storage key for a unique spelling.
    let (_, created) = custom_user_request(
        &app,
        Method::POST,
        USERS,
        json!({"userName": "fresh", (CUSTOM_URN): {"label": "fresh" }}),
        None,
        StatusCode::CREATED,
    )
    .await;
    let fresh_id = created["id"].as_str().unwrap();
    assert_eq!(created[CUSTOM_URN]["label"], "fresh");
    let stored = repo.get_scim_user(fresh_id).await.unwrap().unwrap();
    assert_eq!(
        stored.custom_attributes[&legacy_key]["label"], "fresh",
        "single-schema writes must keep the legacy lowercase key"
    );
    assert!(
        !stored.custom_attributes.contains_key(CUSTOM_URN),
        "single-schema storage must not duplicate the canonical key"
    );
    drop((app, repo));
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn custom_storage_keys_preserve_ownership_across_schema_changes() {
    use serde_json::{Value, json};
    const USERS: &str = "/scim/v2/Users";
    let mut upper = custom_schema(CUSTOM_URN, "Upper", "label");
    upper
        .attributes
        .extend(custom_schema(CUSTOM_URN, "Upper", "staffCode").attributes);
    let (initial, fixture) = setup_custom_sql_users(upper.clone()).await;
    // Write a row before configuring either explicit key.
    let (_, legacy) = custom_user_request(
        &initial,
        Method::POST,
        USERS,
        json!({"userName": "legacy", (CUSTOM_URN): {"label": "legacy", "staffCode": "A1"}}),
        None,
        StatusCode::CREATED,
    )
    .await;
    drop(initial);
    let legacy_id = legacy["id"].as_str().unwrap();
    let legacy_uri = format!("{USERS}/{legacy_id}");

    upper.storage_key = Some(LOWER_CUSTOM_URN.into());
    let upper_only = upper.clone();
    // Share the label attribute so reading from the wrong storage key would expose it.
    const SECOND_CUSTOM_URN: &str = "urn:example:Second";
    let mut second = custom_schema(SECOND_CUSTOM_URN, "Second", "label");
    second.storage_key = Some("second-custom-key".into());
    let app = custom_user_app(fixture.repo.clone(), vec![upper, second.clone()]);
    let (_, got) = custom_user_request(
        &app,
        Method::GET,
        &legacy_uri,
        Value::Null,
        None,
        StatusCode::OK,
    )
    .await;
    assert_eq!(got[CUSTOM_URN], legacy[CUSTOM_URN]);
    assert!(got.get(SECOND_CUSTOM_URN).is_none(), "{got}");
    // staffCode resolves only to Upper; Second has no stored values for this row.
    let (_, page) = custom_user_request(
        &app,
        Method::GET,
        &format!("{USERS}?filter={CUSTOM_URN}:staffCode%20eq%20%22A1%22"),
        Value::Null,
        None,
        StatusCode::OK,
    )
    .await;
    assert_eq!(page["totalResults"], 1);
    assert_eq!(page["Resources"][0]["id"], legacy_id);
    assert_eq!(page["Resources"][0][CUSTOM_URN], legacy[CUSTOM_URN]);
    assert!(page["Resources"][0].get(SECOND_CUSTOM_URN).is_none());

    let (_, fresh) = custom_user_request(
        &app,
        Method::POST,
        USERS,
        json!({"userName": "fresh", (SECOND_CUSTOM_URN): {"label": "fresh"}}),
        None,
        StatusCode::CREATED,
    )
    .await;
    assert_eq!(fresh[SECOND_CUSTOM_URN]["label"], "fresh");
    let (_, upper_fresh) = custom_user_request(
        &app,
        Method::POST,
        USERS,
        json!({"userName": "upper-fresh", (CUSTOM_URN): {"label": "upper", "staffCode": "B2"}}),
        None,
        StatusCode::CREATED,
    )
    .await;
    drop(app);

    // Removing Second does not change Upper's explicit key or hide data written
    // while both schemas were configured.
    let app = custom_user_app(fixture.repo.clone(), vec![upper_only]);
    let upper_uri = format!("{USERS}/{}", upper_fresh["id"].as_str().unwrap());
    let (_, got) = custom_user_request(
        &app,
        Method::GET,
        &upper_uri,
        Value::Null,
        None,
        StatusCode::OK,
    )
    .await;
    assert_eq!(got[CUSTOM_URN]["label"], "upper");
    assert!(got.get(SECOND_CUSTOM_URN).is_none(), "{got}");
    let (_, page) = custom_user_request(
        &app,
        Method::GET,
        &format!("{USERS}?filter={CUSTOM_URN}:staffCode%20eq%20%22B2%22"),
        Value::Null,
        None,
        StatusCode::OK,
    )
    .await;
    assert_eq!(page["totalResults"], 1);
    assert_eq!(page["Resources"][0]["id"], upper_fresh["id"]);
    drop(app);

    // Remove Upper without changing Second's configuration. The old key must
    // not be inherited, and data written to Second's explicit key must match.
    let app = custom_user_app(fixture.repo.clone(), vec![second]);
    let (_, got) = custom_user_request(
        &app,
        Method::GET,
        &legacy_uri,
        Value::Null,
        None,
        StatusCode::OK,
    )
    .await;
    assert!(got.get(SECOND_CUSTOM_URN).is_none(), "{got}");
    for (label, count) in [("legacy", 0), ("fresh", 1)] {
        let (_, page) = custom_user_request(
            &app,
            Method::GET,
            &format!("{USERS}?filter={SECOND_CUSTOM_URN}:label%20eq%20%22{label}%22"),
            Value::Null,
            None,
            StatusCode::OK,
        )
        .await;
        assert_eq!(page["totalResults"], count, "{label}: {page}");
        if count == 1 {
            assert_eq!(page["Resources"][0]["id"], fresh["id"]);
            assert_eq!(page["Resources"][0][SECOND_CUSTOM_URN]["label"], "fresh");
        }
    }
    drop(app);
    fixture.cleanup().await;
}
