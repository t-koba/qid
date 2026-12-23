use super::super::support::*;

#[tokio::test]
async fn scim_user_and_group_write_attribute_names_are_case_insensitive() {
    use serde_json::json;

    let (app, repo, path) = setup_with_store().await;
    let user_create = realm_request(
        &app,
        Method::POST,
        "Users",
        "corp",
        json!({
            "realm": "other",
            "USERNAME": "case-user@example.test",
            "EXTERNALID": "hr-case-user",
            "NAME": { "GivenName": "Ada" },
            "EMAILS": [{ "VALUE": "ada@example.test" }],
            "ACTIVE": true,
            "SCHEMAS": [CORE_USER_SCHEMA],
            "ID": "client-user-id",
            "META": { "resourceType": "forged" }
        }),
    )
    .await;
    assert_eq!(user_create.status(), StatusCode::CREATED);
    let created_user = response_json(user_create).await;
    assert_eq!(created_user["userName"], "case-user@example.test");
    assert_eq!(created_user["externalId"], "hr-case-user");
    assert_eq!(created_user["name"], json!({ "givenName": "Ada" }));
    assert_eq!(
        created_user["emails"],
        json!([{ "value": "ada@example.test" }])
    );
    assert_eq!(created_user["active"], true);
    assert_eq!(created_user["schemas"], json!([CORE_USER_SCHEMA]));
    assert_ne!(created_user["id"], "client-user-id");
    assert_eq!(created_user["meta"]["resourceType"], "User");
    let user_id = created_user["id"].as_str().unwrap().to_owned();
    assert_eq!(
        repo.get_scim_user(&user_id)
            .await
            .unwrap()
            .unwrap()
            .realm_id,
        "corp"
    );

    let user_put = realm_request(
        &app,
        Method::PUT,
        &format!("Users/{user_id}"),
        "corp",
        json!({
            "realm": "other",
            "USERNAME": "put-case-user@example.test",
            "NAME": { "FAMILYNAME": "Lovelace" },
            "EMAILS": [{ "VALUE": "put@example.test" }],
            "ID": "another-client-id",
            "META": { "resourceType": "forged" }
        }),
    )
    .await;
    assert_eq!(user_put.status(), StatusCode::OK);
    let replaced_user = response_json(user_put).await;
    assert_eq!(replaced_user["id"], user_id);
    assert_eq!(replaced_user["userName"], "put-case-user@example.test");
    assert_eq!(replaced_user["name"], json!({ "familyName": "Lovelace" }));
    assert_eq!(
        replaced_user["emails"],
        json!([{ "value": "put@example.test" }])
    );
    assert_eq!(replaced_user["meta"]["resourceType"], "User");

    let group_create = realm_request(
        &app,
        Method::POST,
        "Groups",
        "corp",
        json!({
            "realm": "other",
            "DISPLAYNAME": "case-group",
            "EXTERNALID": "hr-case-group",
            "MEMBERS": [{ "VALUE": "user-1" }],
            "SCHEMAS": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
            "ID": "client-group-id",
            "META": { "resourceType": "forged" }
        }),
    )
    .await;
    assert_eq!(group_create.status(), StatusCode::CREATED);
    let created_group = response_json(group_create).await;
    assert_eq!(created_group["displayName"], "case-group");
    assert_eq!(created_group["externalId"], "hr-case-group");
    assert_eq!(created_group["members"], json!([{ "value": "user-1" }]));
    assert_ne!(created_group["id"], "client-group-id");
    assert_eq!(created_group["meta"]["resourceType"], "Group");
    let group_id = created_group["id"].as_str().unwrap().to_owned();
    assert_eq!(
        repo.get_scim_group(&group_id)
            .await
            .unwrap()
            .unwrap()
            .realm_id,
        "corp"
    );

    let group_put = realm_request(
        &app,
        Method::PUT,
        &format!("Groups/{group_id}"),
        "corp",
        json!({
            "realm": "other",
            "DISPLAYNAME": "put-case-group",
            "MEMBERS": [{ "VaLuE": "user-2" }],
            "ID": "another-client-id",
            "META": { "resourceType": "forged" }
        }),
    )
    .await;
    assert_eq!(group_put.status(), StatusCode::OK);
    let replaced_group = response_json(group_put).await;
    assert_eq!(replaced_group["id"], group_id);
    assert_eq!(replaced_group["displayName"], "put-case-group");
    assert_eq!(replaced_group["members"], json!([{ "value": "user-2" }]));
    assert_eq!(replaced_group["meta"]["resourceType"], "Group");

    drop((app, repo));
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[tokio::test]
async fn scim_user_and_group_write_attributes_fail_closed() {
    use serde_json::json;

    let (app, repo, path) = setup_with_store().await;
    let user = realm_request(
        &app,
        Method::POST,
        "Users",
        "corp",
        json!({ "userName": "before@example.test" }),
    )
    .await;
    assert_eq!(user.status(), StatusCode::CREATED);
    let user = response_json(user).await;
    let user_id = user["id"].as_str().unwrap().to_owned();
    let group = realm_request(
        &app,
        Method::POST,
        "Groups",
        "corp",
        json!({ "displayName": "before-group" }),
    )
    .await;
    assert_eq!(group.status(), StatusCode::CREATED);
    let group = response_json(group).await;
    let group_id = group["id"].as_str().unwrap().to_owned();
    let users_before = repo.list_scim_users(&"corp".into()).await.unwrap();
    let groups_before = repo.list_scim_groups(&"corp".into()).await.unwrap();

    for (resource, body) in [
        (
            "Users",
            json!({ "userName": "unknown@example.test", "notAdvertised": true }),
        ),
        (
            "Groups",
            json!({ "displayName": "unknown-group", "notAdvertised": true }),
        ),
        (
            "Users",
            json!({ "userName": "one@example.test", "USERNAME": "two@example.test" }),
        ),
        (
            "Groups",
            json!({ "displayName": "one-group", "DISPLAYNAME": "two-group" }),
        ),
    ] {
        let response = realm_request(&app, Method::POST, resource, "corp", body).await;
        assert_scim_bad_request(response, None).await;
    }

    let user_put = realm_request(
        &app,
        Method::PUT,
        &format!("Users/{user_id}"),
        "corp",
        json!({ "userName": "changed@example.test", "notAdvertised": true }),
    )
    .await;
    assert_scim_bad_request(user_put, None).await;
    let group_put = realm_request(
        &app,
        Method::PUT,
        &format!("Groups/{group_id}"),
        "corp",
        json!({ "displayName": "changed-group", "notAdvertised": true }),
    )
    .await;
    assert_scim_bad_request(group_put, None).await;
    assert_eq!(
        repo.list_scim_users(&"corp".into()).await.unwrap(),
        users_before
    );
    assert_eq!(
        repo.list_scim_groups(&"corp".into()).await.unwrap(),
        groups_before
    );

    drop((app, repo));
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}
