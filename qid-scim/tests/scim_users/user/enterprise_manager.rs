use super::*;

#[tokio::test]
async fn scim_enterprise_manager_discovery_describes_subattributes() {
    let app = setup().await;
    let schema =
        version_test_get(&app, &format!("/scim/v2/Schemas/{ENTERPRISE_USER_SCHEMA}")).await;
    let manager = schema["attributes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|attr| attr["name"] == "manager")
        .unwrap();
    assert_eq!(manager["type"], "complex");
    assert_eq!(manager["required"], false);
    assert_eq!(manager["multiValued"], false);
    assert_eq!(manager["mutability"], "readWrite");
    let subs = manager["subAttributes"].as_array().unwrap();
    assert_eq!(subs.len(), 3);
    for (name, ty, mutability) in [
        ("value", "string", "readWrite"),
        ("$ref", "reference", "readWrite"),
        ("displayName", "string", "readOnly"),
    ] {
        let sub = subs.iter().find(|sub| sub["name"] == name).unwrap();
        assert_eq!(sub["type"], ty);
        assert_eq!(sub["mutability"], mutability);
        assert_eq!(sub["required"], false);
        assert_eq!(sub["multiValued"], false);
        assert_eq!(sub["returned"], "default");
        assert_eq!(sub["uniqueness"], "none");
        if name == "$ref" {
            assert_eq!(sub["referenceTypes"], json!(["User"]));
        } else {
            assert_eq!(sub["caseExact"], name == "value");
        }
    }
}

#[tokio::test]
async fn scim_enterprise_manager_post_and_put_validate_writable_fields_and_ignore_display_name() {
    let (app, repo, path) = setup_with_store().await;
    let (_, created) = custom_user_request(
        &app,
        Method::POST,
        "/scim/v2/Users",
        json!({"realm": "corp", "userName": "report",
               (ENTERPRISE_ALIAS): {"MANAGER": {"VALUE": "m1", "$REF": "/Users/m1", "DISPLAYNAME": 7}}}),
        None,
        StatusCode::CREATED,
    )
    .await;
    let id = created["id"].as_str().unwrap();
    let uri = format!("/scim/v2/Users/{id}");
    let mut stored = repo.get_scim_user(id).await.unwrap().unwrap();
    assert_eq!(
        stored.enterprise_json,
        json!({"manager": {"value": "m1", "$ref": "/Users/m1"}})
    );
    assert_eq!(created[ENTERPRISE_USER_SCHEMA], stored.enterprise_json);

    // Invalid manager shapes are rejected on both write routes, and the
    // readOnly displayName supplied by the client is ignored.
    for extension in [
        json!({"manager": []}),
        json!({"manager": {"value": 7}}),
        json!({"manager": {"$ref": "not a URI"}}),
        json!({"manager": {"unknown": "x"}}),
        json!({"manager": {"Value": "x", "value": "y"}}),
        json!({"MANAGER": {}, "manager": {}}),
    ] {
        let data =
            json!({"realm": "corp", "userName": "invalid", (ENTERPRISE_USER_SCHEMA): extension});
        for (method, target) in [
            (Method::POST, "/scim/v2/Users"),
            (Method::PUT, uri.as_str()),
        ] {
            bad(&app, method, target, data.clone()).await;
        }
    }
    assert_eq!(
        repo.list_scim_users(&"corp".into()).await.unwrap(),
        vec![stored.clone()]
    );

    stored.enterprise_json["manager.displayName"] = json!("Trusted");
    repo.update_scim_user(&stored).await.unwrap();
    let (tag, _) = ok_etag(&app, &uri).await;
    let put = ok(
        &app,
        Method::PUT,
        &uri,
        json!({"realm": "corp", "userName": "report",
               (ENTERPRISE_USER_SCHEMA): {"department": "Engineering", "Manager": {"value": "m2", "DisplayName": "Forged"}}}),
        Some(tag.as_str()),
    )
    .await;
    let expected =
        json!({"department": "Engineering", "manager": {"value": "m2", "displayName": "Trusted"}});
    assert_eq!(put[ENTERPRISE_USER_SCHEMA], expected);
    assert_eq!(
        repo.get_scim_user(id)
            .await
            .unwrap()
            .unwrap()
            .enterprise_json,
        expected
    );
    drop((app, repo));
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[tokio::test]
async fn scim_enterprise_manager_legacy_projection_and_patch_preserve_data_and_versions() {
    let (app, repo, path) = setup_with_store().await;
    let created = create_user(&app, r#"{"realm":"corp","userName":"legacy-report"}"#).await;
    let id = created["id"].as_str().unwrap();
    let uri = format!("/scim/v2/Users/{id}");
    let mut stored = repo.get_scim_user(id).await.unwrap().unwrap();
    stored.deprovisioned_at = Some(1050);
    stored.enterprise_json = json!({
        "department": "Research", "deprovisioned_at": 9999,
        "Manager": {"Value": "m1", "DisplayName": "Trusted", "externalId": "hr-1"},
        "manager.value": "obsolete", "MANAGER.$REF": "/Users/m1", "manager.displayName": "obsolete"
    });
    repo.update_scim_user(&stored).await.unwrap();
    let (tag, projected) =
        custom_user_request(&app, Method::GET, &uri, Value::Null, None, StatusCode::OK).await;
    let mut expected = json!({"department": "Research", "manager": {
        "value": "m1", "$ref": "/Users/m1", "displayName": "Trusted", "externalId": "hr-1"
    }});
    let projected_extension = |value: &Value| {
        let mut value = value.clone();
        value["deprovisioned_at"] = json!(1050);
        value
    };
    assert_eq!(
        projected[ENTERPRISE_USER_SCHEMA],
        projected_extension(&expected)
    );
    assert_eq!(repo.get_scim_user(id).await.unwrap().unwrap(), stored);

    // Legacy stored spellings project canonically and a normalizing no-op
    // PATCH keeps both the resource and its version.
    let qualified = ENTERPRISE_USER_SCHEMA.to_ascii_uppercase();
    let (same_tag, normalized) = custom_user_request(
        &app, Method::PATCH, &uri,
        json!({"Operations": [{"op": "replace", "path": format!("{qualified}:MaNaGeR.VaLuE"), "value": "m1"}]}),
        tag.as_deref(), StatusCode::OK,
    ).await;
    assert_eq!((same_tag, normalized), (tag.clone(), projected));
    assert_eq!(
        repo.get_scim_user(id)
            .await
            .unwrap()
            .unwrap()
            .enterprise_json,
        expected
    );

    let (next_tag, patched) = custom_user_request(
        &app,
        Method::PATCH,
        &uri,
        json!({"Operations": [
            {"op": "add", "path": "EnTeRpRiSe.MaNaGeR", "value": {"Value": "m2"}},
            {"op": "remove", "path": format!("{qualified}:MANAGER.$REF")}
        ]}),
        tag.as_deref(),
        StatusCode::OK,
    )
    .await;
    expected["manager"]["value"] = json!("m2");
    expected["manager"].as_object_mut().unwrap().remove("$ref");
    assert_ne!(next_tag, tag);
    assert_eq!(
        patched[ENTERPRISE_USER_SCHEMA],
        projected_extension(&expected)
    );

    // Read-only manager fields are rejected with a mutability error and the
    // whole PATCH is rolled back.
    for read_only in [
        json!({"op": "add", "path": format!("{qualified}:MANAGER.DISPLAYNAME"), "value": "forged"}),
        json!({"op": "remove", "path": "enterprise.manager.displayName"}),
        json!({"op": "replace", "path": "enterprise.manager", "value": {"DISPLAYNAME": "forged"}}),
        json!({"op": "replace", "value": {(ENTERPRISE_ALIAS): {"manager": {"displayName": "forged"}}}}),
        json!({"op": "remove", "path": "enterprise.manager"}),
        json!({"op": "remove", "path": ENTERPRISE_USER_SCHEMA}),
    ] {
        let error = bad(
            &app,
            Method::PATCH,
            &uri,
            json!({"Operations": [
                {"op": "replace", "path": "enterprise.manager.value", "value": "rolled back"},
                read_only
            ]}),
        )
        .await;
        assert_eq!(error["scimType"], "mutability");
    }
    assert_eq!(
        custom_user_request(&app, Method::GET, &uri, Value::Null, None, StatusCode::OK).await,
        (next_tag, patched)
    );
    let stored = repo.get_scim_user(id).await.unwrap().unwrap();
    assert_eq!(stored.enterprise_json, expected);
    assert_eq!(stored.deprovisioned_at, Some(1050));
    assert_eq!(stored.realm_id, "corp");
    drop((app, repo));
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[tokio::test]
async fn scim_user_patch_add_merges_complex_attributes() {
    let app = setup().await;
    let created = create_user(
        &app,
        r#"{"realm":"corp","userName":"merge@example.com","name":{"givenName":"Ada","familyName":"Lovelace"},"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User":{"department":"Eng","employeeNumber":"E1"}}"#,
    )
    .await;
    let id = created["id"].as_str().unwrap().to_string();
    let uri = format!("/scim/v2/Users/{id}");

    // `add` on a complex attribute merges: overlapping keys replace, the rest survive.
    let patched = ok(
        &app,
        Method::PATCH,
        &uri,
        json!({"Operations": [{"op": "add", "path": "name", "value": {"givenName": "Grace", "middleName": "M"}}]}),
        None,
    )
    .await;
    assert_eq!(
        patched["name"],
        json!({"givenName": "Grace", "middleName": "M", "familyName": "Lovelace"})
    );

    // The short alias and the full URN both merge into the enterprise extension.
    let patched = ok(
        &app,
        Method::PATCH,
        &uri,
        json!({"Operations": [{"op": "add", "path": "enterprise", "value": {"department": "Platform", "costCenter": "RND"}}]}),
        None,
    )
    .await;
    assert_eq!(
        patched[ENTERPRISE_USER_SCHEMA],
        json!({"department": "Platform", "costCenter": "RND", "employeeNumber": "E1"})
    );
    let patched = ok(
        &app,
        Method::PATCH,
        &uri,
        json!({"Operations": [{"op": "add", "path": ENTERPRISE_USER_SCHEMA, "value": {"organization": "Example"}}]}),
        None,
    )
    .await;
    assert_eq!(
        patched[ENTERPRISE_USER_SCHEMA],
        json!({"department": "Platform", "costCenter": "RND", "employeeNumber": "E1", "organization": "Example"})
    );
    assert_eq!(
        patched["name"],
        json!({"givenName": "Grace", "middleName": "M", "familyName": "Lovelace"})
    );

    // Bulk PATCH shares the same merge helper.
    let bulk = version_test_bulk(
        &app,
        json!({"Operations": [{
            "method": "PATCH",
            "path": format!("/Users/{id}"),
            "data": {"Operations": [{"op": "add", "path": ENTERPRISE_USER_SCHEMA, "value": {"division": "Research"}}]}
        }]}),
    )
    .await;
    assert_eq!(bulk["Operations"][0]["status"], "200");
    assert_eq!(
        bulk["Operations"][0]["response"][ENTERPRISE_USER_SCHEMA],
        json!({"department": "Platform", "costCenter": "RND", "employeeNumber": "E1", "organization": "Example", "division": "Research"})
    );
}

#[tokio::test]
async fn scim_user_emails_keep_only_the_last_primary() {
    let app = setup().await;
    fn email_values(user: &Value) -> Vec<&str> {
        user["emails"]
            .as_array()
            .unwrap()
            .iter()
            .map(|email| email["value"].as_str().unwrap())
            .collect()
    }
    fn primary_flags(user: &Value) -> Vec<bool> {
        user["emails"]
            .as_array()
            .unwrap()
            .iter()
            .map(|email| email["primary"].as_bool().unwrap_or(false))
            .collect()
    }
    let assert_last_primary = |user: &Value| assert_eq!(primary_flags(user), vec![false, true]);

    // Create and full replace, direct and through Bulk, keep only the last primary.
    let created = create_user(
        &app,
        r#"{"realm":"corp","userName":"primary@example.test","emails":[{"value":"first@example.test","primary":true},{"value":"last@example.test","primary":true}]}"#,
    )
    .await;
    assert_last_primary(&created);
    let id = created["id"].as_str().unwrap().to_string();
    let uri = format!("/scim/v2/Users/{id}");
    assert_last_primary(&get_user_resource(&app, &id).await);

    let replaced = ok(
        &app,
        Method::PUT,
        &uri,
        json!({"realm": "corp", "userName": "primary@example.test",
               "emails": [{"value": "put-first@example.test", "primary": true}, {"value": "put-last@example.test", "primary": true}]}),
        created["meta"]["version"].as_str(),
    )
    .await;
    assert_last_primary(&replaced);
    let persisted = get_user_resource(&app, &id).await;
    assert_eq!(
        email_values(&persisted),
        vec!["put-first@example.test", "put-last@example.test"]
    );
    assert_last_primary(&persisted);

    // A PUT that omits emails preserves the stored array.
    let preserved = ok(
        &app,
        Method::PUT,
        &uri,
        json!({"realm": "corp", "userName": "primary@example.test"}),
        replaced["meta"]["version"].as_str(),
    )
    .await;
    assert_eq!(
        email_values(&preserved),
        vec!["put-first@example.test", "put-last@example.test"]
    );
    assert_last_primary(&preserved);
    let persisted = get_user_resource(&app, &id).await;
    assert_eq!(
        email_values(&persisted),
        vec!["put-first@example.test", "put-last@example.test"]
    );
    assert_last_primary(&persisted);

    let bulk = version_test_bulk(
        &app,
        json!({"Operations": [{
            "method": "POST",
            "path": "/Users",
            "bulkId": "primary-create",
            "data": {"realm": "corp", "userName": "bulk-primary@example.test",
                     "emails": [{"value": "bulk-first@example.test", "primary": true}, {"value": "bulk-last@example.test", "primary": true}]}
        }]}),
    )
    .await;
    assert_eq!(bulk["Operations"][0]["status"], "201");
    let bulk_created = &bulk["Operations"][0]["response"];
    assert_last_primary(bulk_created);
    let bulk_id = bulk_created["id"].as_str().unwrap().to_string();
    let bulk_version = bulk_created["meta"]["version"]
        .as_str()
        .unwrap()
        .to_string();
    assert_last_primary(&get_user_resource(&app, &bulk_id).await);

    let bulk = version_test_bulk(
        &app,
        json!({"Operations": [{
            "method": "PUT",
            "path": format!("/Users/{bulk_id}"),
            "version": bulk_version,
            "data": {"realm": "corp", "userName": "bulk-primary@example.test",
                     "emails": [{"value": "bulk-put-first@example.test", "primary": true}, {"value": "bulk-put-last@example.test", "primary": true}]}
        }]}),
    )
    .await;
    assert_eq!(bulk["Operations"][0]["status"], "200");
    assert_last_primary(&bulk["Operations"][0]["response"]);
    assert_last_primary(&get_user_resource(&app, &bulk_id).await);

    // PATCH `add` appends and the newest primary demotes every stored email.
    let appended = create_user(
        &app,
        r#"{"realm":"corp","userName":"append@example.com","emails":[{"value":"a@example.com","primary":true}]}"#,
    )
    .await;
    let append_id = appended["id"].as_str().unwrap().to_string();
    let append_uri = format!("/scim/v2/Users/{append_id}");
    let patched = ok(
        &app,
        Method::PATCH,
        &append_uri,
        json!({"Operations": [{"op": "add", "path": "emails", "value": [{"value": "b@example.com"}]}]}),
        None,
    )
    .await;
    assert_eq!(
        email_values(&patched),
        vec!["a@example.com", "b@example.com"]
    );
    assert_eq!(primary_flags(&patched), vec![true, false]);
    let patched = ok(
        &app,
        Method::PATCH,
        &append_uri,
        json!({"Operations": [{"op": "add", "value": {"active": false, "emails": [{"value": "b-primary@example.com", "primary": true}]}}]}),
        None,
    )
    .await;
    assert_eq!(patched["active"], false);
    assert_eq!(primary_flags(&patched), vec![false, false, true]);

    // Bulk PATCH shares the helper.
    let bulk = version_test_bulk(
        &app,
        json!({"Operations": [{
            "method": "PATCH",
            "path": format!("/Users/{append_id}"),
            "data": {"Operations": [{"op": "add", "path": "emails", "value": [{"value": "c@example.com", "primary": true}]}]}
        }]}),
    )
    .await;
    assert_eq!(bulk["Operations"][0]["status"], "200");
    let bulk_user = &bulk["Operations"][0]["response"];
    assert_eq!(
        email_values(bulk_user),
        vec![
            "a@example.com",
            "b@example.com",
            "b-primary@example.com",
            "c@example.com"
        ]
    );
    assert_eq!(primary_flags(bulk_user), vec![false, false, false, true]);

    // Explicit `replace` stays whole-array replacement; the last supplied
    // primary wins when one operation marks more than one email as primary.
    let replaced = ok(
        &app,
        Method::PATCH,
        &append_uri,
        json!({"Operations": [{"op": "replace", "path": "emails", "value": [{"value": "first@example.com", "primary": true}, {"value": "solo@example.com", "primary": true}]}]}),
        None,
    )
    .await;
    assert_eq!(primary_flags(&replaced), vec![false, true]);

    // Malformed `add` and `replace` values fail closed and leave the record
    // and its version unchanged.
    let before = get_user_resource(&app, &append_id).await;
    for operation in [
        json!({"op": "add", "path": "emails"}),
        json!({"op": "add", "path": "emails", "value": "oops"}),
        json!({"op": "add", "path": "emails", "value": {"value": "oops"}}),
        json!({"op": "replace", "path": "emails", "value": {"value": "stored"}}),
    ] {
        bad(
            &app,
            Method::PATCH,
            &append_uri,
            json!({"Operations": [operation]}),
        )
        .await;
    }
    let after = get_user_resource(&app, &append_id).await;
    assert_eq!(after["emails"], before["emails"]);
    assert_eq!(after["meta"]["version"], before["meta"]["version"]);
}
