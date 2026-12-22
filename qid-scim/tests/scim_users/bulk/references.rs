use super::super::support::*;

#[tokio::test]
async fn scim_bulk_resolves_earlier_and_forward_member_and_manager_references_in_request_order() {
    use serde_json::json;

    let (app, _, path) = setup_with_store().await;
    let result = version_test_bulk(&app, json!({"Operations": [
        {"method":"POST", "path":"/Users", "bulkId":"early", "data":{"userName":"bulkId:later"}},
        {"method":"POST", "path":"/Groups", "bulkId":"team", "data":{
            "displayName":"bulkId:later", "MEMBERS":[{"VALUE":"bulkId:early"}, {"value":"bulkId:later"}]
        }},
        {"method":"PATCH", "path":"/Groups/bulkId:team", "data":{"operations":[
            {"OP":"add", "PATH":"MeMbErS", "VALUE":{"value":"bulkId:manager"}}
        ]}},
        {"method":"POST", "path":"/Users", "bulkId":"later", "data":{
            "userName":"later", ENTERPRISE_ALIAS: {"manager":{
                "value":"bulkId:manager", "$ref":"bulkId:manager", "displayName":"bulkId:manager"
            }}
        }},
        {"method":"POST", "path":"/Users", "bulkId":"manager", "data":{"userName":"manager"}},
        {"method":"PUT", "path":"/Groups/bulkId:team", "data":{
            "displayName":"bulkId:later", "members":[{"value":"bulkId:manager"}]
        }}
    ]})).await;
    let ops = result["Operations"].as_array().unwrap();
    assert_eq!(
        ops.iter()
            .map(|op| op["status"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["201", "201", "200", "201", "201", "200"],
        "{ops:?}"
    );
    assert_eq!(ops[0]["bulkId"], "early");
    assert_eq!(ops[0]["response"]["userName"], "bulkId:later");
    assert_eq!(ops[1]["bulkId"], "team");
    assert_eq!(ops[1]["response"]["displayName"], "bulkId:later");
    assert_eq!(ops[2]["response"]["displayName"], "bulkId:later");
    let early_id = &ops[0]["response"]["id"];
    let later_id = &ops[3]["response"]["id"];
    let manager_id = &ops[4]["response"]["id"];
    assert_eq!(
        ops[1]["response"]["members"],
        json!([{"value":early_id}, {"value":later_id}])
    );
    assert_eq!(
        ops[2]["response"]["members"],
        json!([{"value":early_id}, {"value":later_id}, {"value":manager_id}])
    );
    assert_eq!(
        ops[3]["response"][ENTERPRISE_USER_SCHEMA]["manager"],
        json!({
            "value": manager_id, "$ref": ops[4]["location"]
        })
    );
    let stored = version_test_get(&app, ops[1]["location"].as_str().unwrap()).await;
    assert_eq!(stored["members"], json!([{"value":manager_id}]));
    drop(app);
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[tokio::test]
async fn scim_bulk_resolves_group_cycles_and_rolls_back_conflicts() {
    use serde_json::json;

    let (app, repo, path) = setup_with_store().await;
    let group = |alias, name, members| {
        json!({
            "method":"POST", "path":"/Groups", "bulkId":alias,
            "data":{"realm":"corp", "displayName":name, "members":members}
        })
    };
    let result = version_test_bulk(&app, json!({"Operations":[
        group("a", "group-a", json!([{"value":"bulkId:b"}, {"value":"bulkId:u"}])),
        group("b", "group-b", json!([{"value":"bulkId:a"}, {"value":"bulkId:b"}])),
        json!({"method":"POST", "path":"/Users", "bulkId":"u", "data":{"realm":"corp", "userName":"later-member"}})
    ]})).await;
    let ops = result["Operations"].as_array().unwrap();
    assert!(ops.iter().all(|op| op["status"] == "201"), "{ops:?}");
    for (i, name, targets) in [(0, "a", [1, 2]), (1, "b", [0, 1])] {
        assert_eq!(ops[i]["bulkId"], name);
        let expected = serde_json::Value::Array(
            targets
                .into_iter()
                .map(|j| json!({"value":ops[j]["response"]["id"]}))
                .collect(),
        );
        let stored = repo
            .get_scim_group(ops[i]["response"]["id"].as_str().unwrap())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.members_json, expected);
        assert_eq!(ops[i]["response"]["members"], expected);
    }

    let failed = version_test_bulk(
        &app,
        json!({"failOnErrors":0, "Operations":[
            group("x", "must-roll-back", json!([{"value":"bulkId:y"}])),
            group("y", "group-a", json!([{"value":"bulkId:x"}])),
            group("dependent", "must-not-create", json!([{"value":"bulkId:x"}]))
        ]}),
    )
    .await;
    let ops = failed["Operations"].as_array().unwrap();
    assert_eq!(ops[0]["bulkId"], "x");
    assert_eq!(ops[0]["status"], "409", "{ops:?}");
    assert_eq!(ops[1]["status"], "409");
    assert_eq!(ops[2]["status"], "400");
    assert_eq!(
        repo.list_scim_groups(&qid_core::RealmId("corp".into()))
            .await
            .unwrap()
            .len(),
        2
    );
    drop((app, repo));
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[tokio::test]
async fn scim_bulk_group_member_type_constrains_reference_target() {
    use serde_json::json;

    let (app, repo, path) = setup_with_store().await;
    // `type` constrains which bulkId a member may resolve; free text in
    // `displayName` is preserved verbatim.
    let result = version_test_bulk(
        &app,
        json!({"Operations": [
            {"method": "POST", "path": "/Users", "bulkId": "u",
             "data": {"realm": "corp", "userName": "typed-user"}},
            {"method": "POST", "path": "/Groups", "bulkId": "g",
             "data": {"realm": "corp", "displayName": "typed-group"}},
            {"method": "POST", "path": "/Groups", "bulkId": "team",
             "data": {"realm": "corp", "displayName": "bulkId:preserved", "members": [
                {"value": "bulkId:u", "type": "User"},
                {"value": "bulkId:g", "type": "Group"}
             ]}},
            {"method": "POST", "path": "/Groups", "bulkId": "device-type-mismatch",
             "data": {"realm": "corp", "displayName": "device-type-mismatch", "members": [
                {"value": "bulkId:u", "type": "dEvIcE"}
             ]}},
            {"method": "POST", "path": "/Groups", "bulkId": "device-group-mismatch",
             "data": {"realm": "corp", "displayName": "device-group-mismatch", "members": [
                {"value": "bulkId:g", "type": "DEVICE"}
             ]}},
            {"method": "POST", "path": "/Groups", "bulkId": "live-user-as-group",
             "data": {"realm": "corp", "displayName": "live-user-as-group", "members": [
                {"value": "bulkId:u", "type": "Group"}
             ]}},
            {"method": "POST", "path": "/Groups", "bulkId": "live-group-as-user",
             "data": {"realm": "corp", "displayName": "live-group-as-user", "members": [
                {"value": "bulkId:g", "type": "User"}
             ]}}
        ]}),
    )
    .await;
    let operations = result["Operations"].as_array().unwrap();
    assert_eq!(
        operations
            .iter()
            .map(|op| op["status"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["201", "201", "201", "400", "400", "400", "400"],
        "{operations:?}"
    );
    for mismatch in &operations[3..] {
        assert!(
            mismatch["response"]["detail"]
                .as_str()
                .unwrap_or_default()
                .contains("required type"),
            "{operations:?}"
        );
        assert!(mismatch.get("location").is_none(), "{operations:?}");
    }
    assert_eq!(operations[2]["response"]["displayName"], "bulkId:preserved");
    assert_eq!(
        operations[2]["response"]["members"],
        json!([
            {"value": operations[0]["response"]["id"], "type": "User"},
            {"value": operations[1]["response"]["id"], "type": "Group"}
        ])
    );
    let groups = repo
        .list_scim_groups(&qid_core::RealmId("corp".into()))
        .await
        .unwrap();
    // Only the typed group and the team were stored; mismatched members leave
    // no group behind and no unresolved bulkId in stored members.
    assert_eq!(groups.len(), 2, "{groups:?}");
    let team = groups
        .iter()
        .find(|group| group.display_name == "bulkId:preserved")
        .unwrap();
    assert_eq!(team.members_json, operations[2]["response"]["members"]);
    for group in &groups {
        assert!(!group.members_json.to_string().contains("bulkId:"));
    }
    drop((app, repo));
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[tokio::test]
async fn scim_bulk_resolves_user_manager_cycles() {
    use serde_json::json;

    let (app, repo, path) = setup_with_store().await;
    let user = |alias: &str, name: &str, manager_value: &str, manager_ref: &str| {
        json!({
            "method": "POST", "path": "/Users", "bulkId": alias,
            "data": {
                "realm": "corp", "userName": name,
                ENTERPRISE_USER_SCHEMA: {
                    "manager": {
                        "value": manager_value,
                        "$ref": manager_ref,
                        "displayName": manager_value
                    }
                }
            }
        })
    };
    // Circular cross-reference: each manager points at the other create.
    // `displayName` is free text and must stay verbatim.
    let result = version_test_bulk(
        &app,
        json!({"Operations": [
            user("m1", "cycle-manager-1", "bulkId:m2", "bulkId:m2"),
            user("m2", "cycle-manager-2", "bulkId:m1", "bulkId:m1")
        ]}),
    )
    .await;
    let ops = result["Operations"].as_array().unwrap();
    assert_eq!(
        ops.iter()
            .map(|op| op["status"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["201", "201"],
        "{ops:?}"
    );
    assert_eq!(ops[0]["bulkId"], "m1");
    assert_eq!(ops[1]["bulkId"], "m2");
    let id1 = ops[0]["response"]["id"].as_str().unwrap();
    let id2 = ops[1]["response"]["id"].as_str().unwrap();
    for (i, manager_id, location) in [
        (0, id2, ops[1]["location"].as_str().unwrap()),
        (1, id1, ops[0]["location"].as_str().unwrap()),
    ] {
        let manager = &ops[i]["response"][ENTERPRISE_USER_SCHEMA]["manager"];
        assert_eq!(manager["value"], manager_id, "{ops:?}");
        assert_eq!(manager["$ref"], location, "{ops:?}");
        assert!(manager.get("displayName").is_none(), "{manager:?}");
        // Stored enterprise must be fully resolved (no bulkId: in references).
        let stored = repo
            .get_scim_user(ops[i]["response"]["id"].as_str().unwrap())
            .await
            .unwrap()
            .unwrap();
        let stored_manager = stored
            .enterprise_json
            .get("manager")
            .cloned()
            .unwrap_or_default();
        assert_eq!(stored_manager["value"], manager_id);
        assert_eq!(stored_manager["$ref"], location);
        assert!(
            !stored_manager["value"]
                .as_str()
                .unwrap()
                .contains("bulkId:")
        );
        assert!(!stored_manager["$ref"].as_str().unwrap().contains("bulkId:"));
    }

    // An incumbent userName makes a later insert fail and the earlier insert roll back.
    let failed = version_test_bulk(
        &app,
        json!({"failOnErrors": 0, "Operations": [
            user("n1", "new-manager", "bulkId:n2", "bulkId:n2"),
            user("n2", "cycle-manager-1", "bulkId:n1", "bulkId:n1")
        ]}),
    )
    .await;
    let ops = failed["Operations"].as_array().unwrap();
    assert_eq!(ops.len(), 2, "{ops:?}");
    assert_eq!(ops[0]["bulkId"], "n1");
    assert_eq!(ops[1]["bulkId"], "n2");
    assert_eq!(ops[0]["status"], "409", "{ops:?}");
    assert_eq!(ops[1]["status"], "409", "{ops:?}");
    let users = repo
        .list_scim_users(&qid_core::RealmId("corp".into()))
        .await
        .unwrap();
    assert_eq!(users.len(), 2, "{users:?}");
    drop((app, repo));
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[tokio::test]
async fn scim_bulk_rejects_missing_and_failed_references() {
    use serde_json::json;

    let (app, repo, path) = setup_with_store().await;
    let user = |alias, data| json!({"method":"POST", "path":"/Users", "bulkId":alias, "data":data});
    let group = |alias, reference| {
        json!({"method":"POST", "path":"/Groups", "bulkId":alias,
        "data":{"realm":"corp", "displayName":alias, "members":[{"value":reference}]}})
    };
    let result = version_test_bulk(
        &app,
        json!({"failOnErrors":0, "Operations":[
            group("unknown", "bulkId:absent"),
            group("uncreated", "bulkId:invalid"),
            user("invalid", json!({"realm":"corp"})),
            user("good", json!({"realm":"corp", "userName":"good"}))
        ]}),
    )
    .await;
    let ops = result["Operations"].as_array().unwrap();
    assert_eq!(ops.len(), 4);
    for (op, alias) in ops.iter().zip(["unknown", "uncreated", "invalid"]) {
        assert_eq!(op["bulkId"], alias);
        assert_eq!(op["status"], "400", "{op}");
        assert_eq!(
            op["response"]["schemas"],
            json!(["urn:ietf:params:scim:api:messages:2.0:Error"])
        );
        assert_eq!(op["response"]["status"], "400");
        assert!(op.get("location").is_none());
    }
    assert_eq!(ops[3]["status"], "201");
    let stopped = version_test_bulk(
        &app,
        json!({"failOnErrors":1, "Operations":[
            group("new-request", "bulkId:good"),
            user("not-attempted", json!({"realm":"corp", "userName":"not-attempted"}))
        ]}),
    )
    .await;
    assert_eq!(stopped["Operations"].as_array().unwrap().len(), 1);
    assert_eq!(stopped["Operations"][0]["status"], "400");
    let corp = qid_core::RealmId("corp".into());
    assert!(repo.list_scim_groups(&corp).await.unwrap().is_empty());
    assert_eq!(repo.list_scim_users(&corp).await.unwrap().len(), 1);
    drop((app, repo));
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[tokio::test]
async fn scim_bulk_reference_resolution_cannot_cross_realms() {
    use serde_json::json;

    let (app, repo, path) = setup_with_store().await;
    let body = json!({"Operations":[
        {"method":"POST", "path":"/Users", "bulkId":"user", "data":{"realm":"other", "userName":"local"}},
        {"method":"POST", "path":"/Groups", "bulkId":"team", "data":{
            "realm":"corp", "displayName":"isolated", "members":[{"value":"bulkId:user"}]
        }}
    ]});
    let unscoped = version_test_bulk(&app, body.clone()).await;
    assert_eq!(unscoped["Operations"][0]["status"], "201");
    assert_eq!(unscoped["Operations"][1]["status"], "400");

    let corp = app.layer(axum::Extension(qid_scim::ScimRequestContext {
        realm_id: "corp".into(),
    }));
    let scoped = version_test_bulk(&corp, body).await;
    let user = &scoped["Operations"][0]["response"]["id"];
    let group = &scoped["Operations"][1];
    assert_eq!(group["status"], "201", "{scoped}");
    assert_eq!(group["response"]["members"], json!([{"value":user}]));
    let stored = repo
        .get_scim_user(user.as_str().unwrap())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.realm_id, "corp");
    drop((corp, repo));
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[tokio::test]
async fn scim_bulk_rolls_back_group_cycles_on_late_insert_failure() {
    use serde_json::json;

    let fixture = SqliteTestDb::setup().await;
    let corp = qid_core::RealmId("corp".into());
    fixture
        .repo
        .create_realm(&"tenant".into(), &corp, "https://corp.example.com", None)
        .await
        .unwrap();
    let app = test_app(fixture.repo.clone()).layer(axum::Extension(qid_scim::ScimRequestContext {
        realm_id: corp.0.clone(),
    }));
    let pool = sqlx::SqlitePool::connect(&format!(
        "sqlite:{}",
        fixture.dir.join("store.db").display()
    ))
    .await
    .unwrap();
    // Fail B's insert after A's insert, before C can execute.
    sqlx::query(
        "CREATE TRIGGER fail_cycle_insert BEFORE INSERT ON scim_groups \
         WHEN NEW.display_name = 'atomic-cycle-b' \
         BEGIN SELECT RAISE(ABORT, 'injected cohort insert failure'); END",
    )
    .execute(&pool)
    .await
    .unwrap();
    let group = |alias: &str, peer: &str| {
        json!({"method": "POST", "path": "/Groups", "bulkId": alias,
            "data": {"displayName": format!("atomic-cycle-{alias}"),
                     "members": [{"value": format!("bulkId:{peer}"), "type": "Group"}]}})
    };
    let operations = || json!([group("a", "b"), group("b", "c"), group("c", "a")]);

    let failed =
        version_test_bulk(&app, json!({"failOnErrors": 0, "Operations": operations()})).await;
    let ops = failed["Operations"].as_array().unwrap();
    assert_eq!(
        ops.iter()
            .map(|op| (
                op["bulkId"].as_str().unwrap(),
                op["status"].as_str().unwrap()
            ))
            .collect::<Vec<_>>(),
        [("a", "409"), ("b", "503"), ("c", "409")],
        "{ops:?}"
    );
    assert!(ops.iter().all(|op| op.get("location").is_none()), "{ops:?}");
    assert_eq!(fixture.repo.list_scim_groups(&corp).await.unwrap().len(), 0);

    sqlx::query("DROP TRIGGER fail_cycle_insert")
        .execute(&pool)
        .await
        .unwrap();
    let retry =
        version_test_bulk(&app, json!({"failOnErrors": 0, "Operations": operations()})).await;
    let ops = retry["Operations"].as_array().unwrap();
    for (i, target) in [(0, 1), (1, 2), (2, 0)] {
        assert_eq!(ops[i]["status"], "201", "{ops:?}");
        let stored = fixture
            .repo
            .get_scim_group(ops[i]["response"]["id"].as_str().unwrap())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.realm_id, corp.0);
        assert_eq!(
            stored.members_json[0]["value"],
            ops[target]["response"]["id"]
        );
    }
    pool.close().await;
    drop(app);
    fixture.cleanup().await;
}
