use super::support::*;

#[tokio::test]
async fn scim_bulk_user_and_group_write_attributes_are_normalized_and_rejected_when_invalid() {
    use serde_json::json;

    let app = setup().await;
    let user = realm_request(
        &app,
        Method::POST,
        "Users",
        "corp",
        json!({ "userName": "bulk-put-user@example.test" }),
    )
    .await;
    assert_eq!(user.status(), StatusCode::CREATED);
    let user_id = response_json(user).await["id"].as_str().unwrap().to_owned();
    let group = realm_request(
        &app,
        Method::POST,
        "Groups",
        "corp",
        json!({ "displayName": "bulk-put-group" }),
    )
    .await;
    assert_eq!(group.status(), StatusCode::CREATED);
    let group_id = response_json(group).await["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let bulk = version_test_bulk(
        &app,
        json!({ "failOnErrors": 0, "Operations": [
            { "method": "POST", "path": "/Users", "bulkId": "case-user", "data": {
                "realm": "corp", "USERNAME": "bulk-case@example.test",
                "NAME": { "GIVENNAME": "Bulk" }, "EMAILS": [{ "VALUE": "bulk@example.test" }]
            } },
            { "method": "POST", "path": "/Groups", "bulkId": "case-group", "data": {
                "realm": "corp", "DISPLAYNAME": "bulk-case-group",
                "MEMBERS": [{ "VALUE": "bulk-user" }]
            } },
            { "method": "PUT", "path": format!("/Users/{user_id}"), "data": {
                "realm": "corp", "USERNAME": "bulk-put-user@example.test"
            } },
            { "method": "PUT", "path": format!("/Groups/{group_id}"), "data": {
                "realm": "corp", "DISPLAYNAME": "bulk-put-group"
            } },
            { "method": "POST", "path": "/Users", "bulkId": "bad-user", "data": {
                "realm": "corp", "userName": "bulk-bad@example.test", "unsupported": true
            } },
            { "method": "POST", "path": "/Groups", "bulkId": "bad-group", "data": {
                "realm": "corp", "displayName": "duplicate", "DISPLAYNAME": "alias"
            } }
        ] }),
    )
    .await;
    let operations = bulk["Operations"].as_array().unwrap();
    assert_eq!(operations[0]["status"], "201");
    assert_eq!(
        operations[0]["response"]["userName"],
        "bulk-case@example.test"
    );
    assert_eq!(
        operations[0]["response"]["name"],
        json!({ "givenName": "Bulk" })
    );
    assert_eq!(
        operations[0]["response"]["emails"],
        json!([{ "value": "bulk@example.test" }])
    );
    assert_eq!(operations[1]["status"], "201");
    assert_eq!(operations[1]["response"]["displayName"], "bulk-case-group");
    assert_eq!(
        operations[1]["response"]["members"],
        json!([{ "value": "bulk-user" }])
    );
    assert_eq!(operations[2]["status"], "200");
    assert_eq!(
        operations[2]["response"]["userName"],
        "bulk-put-user@example.test"
    );
    assert_eq!(operations[3]["status"], "200");
    assert_eq!(operations[3]["response"]["displayName"], "bulk-put-group");
    assert_eq!(operations[4]["status"], "400");
    assert_eq!(operations[5]["status"], "400");
}

#[tokio::test]
async fn scim_bulk_dispatches_create_and_delete_operations() {
    let app = setup().await;
    let bulk_request = Request::builder()
        .method(Method::POST)
        .uri("/scim/v2/Bulk")
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"schemas":["UrN:IeTf:params:scim:api:messages:2.0:BulkRequest"],"failOnErrors":1,"Operations":[{"method":"POST","path":"/Users","bulkId":"u1","data":{"realm":"corp","userName":"bulk@example.com"}},{"method":"pOsT","path":"/Groups","bulkId":"U1","data":{"realm":"corp","displayName":"bulk-group"}}]}"#,
        ))
        .unwrap();
    let bulk_response = app.clone().oneshot(bulk_request).await.unwrap();
    assert_eq!(bulk_response.status(), StatusCode::OK);
    let bulk = response_json(bulk_response).await;
    assert_eq!(
        bulk["schemas"],
        serde_json::json!(["urn:ietf:params:scim:api:messages:2.0:BulkResponse"])
    );
    assert_eq!(bulk["Operations"][0]["status"], "201");
    assert_eq!(bulk["Operations"][1]["status"], "201");

    assert_eq!(bulk["Operations"][1]["bulkId"], "U1");
    let group_location = bulk["Operations"][1]["location"].as_str().unwrap();
    let delete_request = Request::builder()
        .method(Method::POST)
        .uri("/scim/v2/Bulk")
        .header("Content-Type", "application/json")
        .body(Body::from(format!(
            r#"{{"schemas":["{BULK_REQUEST_SCHEMA}"],"Operations":[{{"method":"DELETE","path":"{}"}}]}}"#,
            group_location.trim_start_matches("/scim/v2")
        )))
        .unwrap();
    let delete_response = app.oneshot(delete_request).await.unwrap();
    assert_eq!(delete_response.status(), StatusCode::OK);
    let deleted = response_json(delete_response).await;
    assert_eq!(deleted["Operations"][0]["status"], "204");
}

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
async fn scim_bulk_manager_reference_uses_custom_mount_location() {
    use serde_json::json;

    let (_, repo, path) = setup_with_store().await;
    let base = "/directory/provisioning/scim";
    let app = Router::new().nest(
        "/directory",
        qid_scim::scim_routes_at("/provisioning/scim").with_state(scim_test_state(repo.clone())),
    );
    let response = app
        .clone()
        .oneshot(
            Request::post(format!("{base}/Bulk"))
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({"schemas":[BULK_REQUEST_SCHEMA],"Operations":[
                        {"method":"POST", "path":"/Users", "bulkId":"manager", "data":{"userName":"bulk-manager"}},
                        {"method":"POST", "path":"/Users", "bulkId":"report", "data":{
                            "userName":"bulk-report", ENTERPRISE_ALIAS: {"manager":{
                                "value":"bulkId:manager", "$ref":"bulkId:manager"
                            }}
                        }}
                    ]}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let result = response_json(response).await;
    let operations = result["Operations"].as_array().unwrap();
    assert_eq!(operations[0]["status"], "201");
    assert_eq!(operations[1]["status"], "201");
    let manager_location = operations[0]["location"].as_str().unwrap();
    let manager_ref = operations[1]["response"][ENTERPRISE_USER_SCHEMA]["manager"]["$ref"]
        .as_str()
        .unwrap();
    assert!(manager_location.starts_with("/directory/provisioning/scim/Users/"));
    assert_eq!(manager_ref, manager_location);

    let report_id = operations[1]["response"]["id"].as_str().unwrap();
    let stored = repo.get_scim_user(report_id).await.unwrap().unwrap();
    assert_eq!(stored.enterprise_json["manager"]["$ref"], manager_location);
    drop((app, repo));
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
    // User and Group types resolve; Device types cannot resolve a User/Group bulkId.
    // Free text in `display` is preserved verbatim.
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
             ]}}
        ]}),
    )
    .await;
    let ops = result["Operations"].as_array().unwrap();
    assert_eq!(
        ops.iter()
            .map(|op| op["status"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["201", "201", "201", "400", "400"],
        "{ops:?}"
    );
    for mismatch in &ops[3..] {
        assert!(
            mismatch["response"]["detail"]
                .as_str()
                .unwrap_or_default()
                .contains("required type"),
            "{ops:?}"
        );
    }
    let user_id = ops[0]["response"]["id"].as_str().unwrap();
    let group_id = ops[1]["response"]["id"].as_str().unwrap();
    // `displayName` free text preserves bulkId: verbatim; member `type`
    // constrains resolution without being resolved itself.
    assert_eq!(ops[2]["response"]["displayName"], "bulkId:preserved");
    assert_eq!(
        ops[2]["response"]["members"],
        json!([
            {"value": user_id, "type": "User"},
            {"value": group_id, "type": "Group"}
        ]),
        "{ops:?}"
    );
    let stored = repo
        .get_scim_group(ops[2]["response"]["id"].as_str().unwrap())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.members_json, ops[2]["response"]["members"]);

    // Type mismatch against live bulkIds in the same request must fail with
    // the reference-type error, not store a cross-kind link.
    let live = version_test_bulk(
        &app,
        json!({"failOnErrors": 0, "Operations": [
            {"method": "POST", "path": "/Users", "bulkId": "tu",
             "data": {"realm": "corp", "userName": "live-typed-user"}},
            {"method": "POST", "path": "/Groups", "bulkId": "tg",
             "data": {"realm": "corp", "displayName": "live-typed-group"}},
            {"method": "POST", "path": "/Groups", "bulkId": "bad1",
             "data": {"realm": "corp", "displayName": "live-bad-1",
                      "members": [{"value": "bulkId:tu", "type": "Group"}]}},
            {"method": "POST", "path": "/Groups", "bulkId": "bad2",
             "data": {"realm": "corp", "displayName": "live-bad-2",
                      "members": [{"value": "bulkId:tg", "type": "User"}]}}
        ]}),
    )
    .await;
    let ops = live["Operations"].as_array().unwrap();
    assert_eq!(ops[0]["status"], "201", "{ops:?}");
    assert_eq!(ops[1]["status"], "201", "{ops:?}");
    for (i, alias) in [(2, "bad1"), (3, "bad2")] {
        assert_eq!(ops[i]["bulkId"], alias, "{ops:?}");
        assert_eq!(ops[i]["status"], "400", "{ops:?}");
        let detail = ops[i]["response"]["detail"].as_str().unwrap_or_default();
        assert!(
            detail.contains("required type"),
            "mismatched member type must report required type, got: {detail}"
        );
        assert!(ops[i].get("location").is_none());
    }
    // Mismatched members must not leave groups behind. `display` free text
    // may preserve bulkId: verbatim; only `value` references must resolve.
    let groups = repo
        .list_scim_groups(&qid_core::RealmId("corp".into()))
        .await
        .unwrap();
    assert!(
        groups
            .iter()
            .all(|g| g.display_name != "live-bad-1" && g.display_name != "live-bad-2"),
        "{groups:?}"
    );
    for group in &groups {
        for member in group.members_json.as_array().cloned().unwrap_or_default() {
            if let Some(value) = member.get("value").and_then(|v| v.as_str()) {
                assert!(
                    !value.contains("bulkId:"),
                    "stored member value must not retain bulkId:: {group:?}"
                );
            }
        }
    }
    drop((app, repo));
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[tokio::test]
async fn scim_bulk_reports_later_cycle_preparation_failure_before_peer_conflicts() {
    use serde_json::json;

    let (app, repo, path) = setup_with_store().await;
    let result = version_test_bulk(
        &app,
        json!({"failOnErrors": 1, "Operations": [
            {
                "method": "POST", "path": "/Groups", "bulkId": "valid",
                "data": {"realm": "corp", "displayName": "valid-cycle-peer",
                    "members": [{"value": "bulkId:invalid", "type": "Group"}]}
            },
            {
                "method": "POST", "path": "/Groups", "bulkId": "invalid",
                "data": {"realm": "corp",
                    "members": [{"value": "bulkId:valid", "type": "Group"}]}
            }
        ]}),
    )
    .await;
    let operations = result["Operations"].as_array().expect("Bulk operations");
    assert_eq!(operations.len(), 1, "{operations:?}");
    assert_eq!(operations[0]["bulkId"], "invalid", "{operations:?}");
    assert_eq!(operations[0]["status"], "400", "{operations:?}");
    assert!(
        operations[0]["response"]["detail"]
            .as_str()
            .is_some_and(|detail| detail.contains("display")),
        "{operations:?}"
    );
    assert!(
        repo.list_scim_groups(&qid_core::RealmId("corp".into()))
            .await
            .unwrap()
            .is_empty(),
        "failed cycle cohort must not persist records"
    );
    drop((app, repo));
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[tokio::test]
async fn scim_bulk_rolls_back_group_and_manager_cycles_on_late_insert_failure() {
    use qid_core::event::{EventBus, EventKind, GLOBAL_EVENT_BUS};
    use serde_json::json;
    use std::sync::Mutex;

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
    let events = Arc::new(Mutex::new(Vec::new()));
    GLOBAL_EVENT_BUS.subscribe({
        let events = Arc::downgrade(&events);
        move |event| {
            if event.kind == EventKind::ScimProvisioned
                && event.payload["user_name"]
                    .as_str()
                    .is_some_and(|name| name.starts_with("atomic-cycle-"))
                && let Some(events) = events.upgrade()
            {
                events.lock().unwrap().push(event.payload.clone());
            }
        }
    });

    for (collection, table, identity) in [
        ("Groups", "scim_groups", "display_name"),
        ("Users", "scim_users", "user_name"),
    ] {
        let group = collection == "Groups";
        let create = |alias: &str, peer: &str| {
            let name = format!("atomic-cycle-{alias}");
            let reference = format!("bulkId:{peer}");
            let data = if group {
                json!({"displayName": name, "members": [{"value": reference, "type": "Group"}]})
            } else {
                json!({"userName": name, ENTERPRISE_USER_SCHEMA: {"manager": {
                    "value": reference, "$ref": reference, "displayName": reference
                }}})
            };
            json!({"method": "POST", "path": format!("/{collection}"), "bulkId": alias, "data": data})
        };
        // Fail B's insert after A's insert, before C can execute.
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "CREATE TRIGGER fail_cycle_insert BEFORE INSERT ON {table} \
             WHEN NEW.{identity} = 'atomic-cycle-b' \
             BEGIN SELECT RAISE(ABORT, 'injected cohort insert failure'); END"
        )))
        .execute(&pool)
        .await
        .unwrap();
        let operations = [create("a", "b"), create("b", "c"), create("c", "a")];
        let limited = json!({"failOnErrors": 1, "Operations": [
            operations[0], operations[1], operations[2], create("later", "later")
        ]});
        for (request, expected) in [
            (
                json!({"failOnErrors": 0, "Operations": operations}),
                &[("a", "409"), ("b", "503"), ("c", "409")][..],
            ),
            (limited.clone(), &[("b", "503")][..]),
        ] {
            let failed = version_test_bulk(&app, request).await;
            let ops = failed["Operations"].as_array().unwrap();
            assert_eq!(
                ops.iter()
                    .map(|op| (
                        op["bulkId"].as_str().unwrap(),
                        op["status"].as_str().unwrap()
                    ))
                    .collect::<Vec<_>>(),
                expected,
                "{ops:?}"
            );
            assert!(ops.iter().all(|op| op.get("location").is_none()), "{ops:?}");
            let stored = if group {
                fixture.repo.list_scim_groups(&corp).await.unwrap().len()
            } else {
                fixture.repo.list_scim_users(&corp).await.unwrap().len()
            };
            assert_eq!(
                stored, 0,
                "no failed or unexecuted {collection} may survive"
            );
            assert!(events.lock().unwrap().is_empty());
        }

        sqlx::query("DROP TRIGGER fail_cycle_insert")
            .execute(&pool)
            .await
            .unwrap();
        let retry = version_test_bulk(&app, limited).await;
        let ops = retry["Operations"].as_array().unwrap();
        assert_eq!(ops.len(), 4, "{ops:?}");
        for (i, (alias, target)) in [("a", 1), ("b", 2), ("c", 0), ("later", 3)]
            .into_iter()
            .enumerate()
        {
            assert_eq!(ops[i]["bulkId"], alias, "{ops:?}");
            assert_eq!(ops[i]["status"], "201", "{ops:?}");
            let id = ops[i]["response"]["id"].as_str().unwrap();
            let peer = &ops[target]["response"]["id"];
            if group {
                let stored = fixture.repo.get_scim_group(id).await.unwrap().unwrap();
                assert_eq!(stored.realm_id, corp.0);
                assert_eq!(stored.members_json[0]["value"], *peer);
            } else {
                let stored = fixture.repo.get_scim_user(id).await.unwrap().unwrap();
                assert_eq!(stored.realm_id, corp.0);
                let manager = &stored.enterprise_json["manager"];
                assert_eq!(manager["value"], *peer);
                assert_eq!(manager["$ref"], ops[target]["location"]);
                assert!(manager.get("displayName").is_none());
                let event = &events.lock().unwrap()[i];
                assert_eq!(event["scim_user_id"], id);
                assert_eq!(event["operation"], "created");
            }
        }
    }
    assert_eq!(events.lock().unwrap().len(), 4);
    pool.close().await;
    drop(app);
    fixture.cleanup().await;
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
async fn scim_bulk_enforces_the_limits_advertised_for_the_authenticated_realm() {
    use axum::body::Bytes;
    use serde_json::json;

    let (_, repo, path) = setup_with_store().await;
    let mut config = scim_test_config();
    config.realms[0].protocols.scim.max_bulk_operations = 2;
    let limits = &mut config.realms[1].protocols.scim;
    limits.max_bulk_operations = 1;
    limits.max_bulk_payload_size_bytes = 256;
    let signer = Arc::new(LocalSigner::from_secret("test", b"test-secret-for-tests"));
    let state = Arc::new(SharedState::new(config, repo.clone(), signer, json!({})).unwrap());
    let app = qid_scim::scim_routes().with_state(state);
    let scope = |realm: &str| {
        app.clone()
            .layer(axum::Extension(qid_scim::ScimRequestContext {
                realm_id: realm.into(),
            }))
    };
    let corp = scope("corp");
    let other = scope("other");
    let no_context = app.clone();
    let discover = async |app: &Router| {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/scim/v2/ServiceProviderConfig?realm=corp")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        response_json(response).await["bulk"].clone()
    };
    let corp_limits = json!({"supported": true, "maxOperations": 2, "maxPayloadSize": 1_048_576});
    assert_eq!(discover(&corp).await, corp_limits);
    assert_eq!(discover(&no_context).await, corp_limits);
    let advertised = discover(&other).await;
    assert_eq!(
        advertised,
        json!({"supported": true, "maxOperations": 1, "maxPayloadSize": 256})
    );
    let max_bytes = usize::try_from(advertised["maxPayloadSize"].as_u64().unwrap()).unwrap();

    let create = |user_name| json!({"method": "POST", "path": "/Users", "bulkId": user_name, "data": {"userName": user_name}});
    let two_operations =
        json!({"schemas": [BULK_REQUEST_SCHEMA], "failOnErrors": 0, "Operations": [create("one"), create("two")]}).to_string();
    assert!(two_operations.len() < max_bytes);
    let mut at_limit = json!({"schemas": [BULK_REQUEST_SCHEMA], "Operations": [create("cafè")]})
        .to_string()
        .into_bytes();
    assert!(at_limit.len() < max_bytes);
    at_limit.resize(max_bytes, b' ');

    // Cross the byte limit in a second frame, with no Content-Length. The
    // final byte is not valid JSON, so 413 also proves limiting precedes parsing.
    let (mut tx, stream) = http_body_util::Channel::<Bytes, std::convert::Infallible>::new(2);
    tx.send_data(Bytes::copy_from_slice(&at_limit))
        .await
        .unwrap();
    tx.send_data(Bytes::from_static(b"!")).await.unwrap();
    drop(tx);
    let request = |body| {
        Request::builder()
            .method(Method::POST)
            .uri("/scim/v2/Bulk?realm=corp")
            .header("Content-Type", "application/scim+json")
            .body(body)
            .unwrap()
    };
    let mut over_limit = at_limit.clone();
    over_limit.push(b' ');
    for (body, detail) in [
        (Body::from(two_operations.clone()), "maxOperations (1)"),
        (Body::from(r#"{"Operations":[{},{}]}"#), "maxOperations (1)"),
        (Body::from(over_limit), "maxPayloadSize (256 bytes)"),
        (Body::new(stream), "maxPayloadSize (256 bytes)"),
    ] {
        let response = other.clone().oneshot(request(body)).await.unwrap();
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
        let error = response_json(response).await;
        assert_eq!(
            error["schemas"],
            json!(["urn:ietf:params:scim:api:messages:2.0:Error"])
        );
        assert_eq!(error["status"], "413");
        assert!(
            error["detail"].as_str().unwrap().contains(detail),
            "{error}"
        );
    }
    assert!(
        repo.list_scim_users(&"other".into())
            .await
            .unwrap()
            .is_empty()
    );

    let response = other.oneshot(request(Body::from(at_limit))).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response_json(response).await["Operations"][0]["status"],
        "201"
    );
    let response = corp
        .oneshot(request(Body::from(two_operations)))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let result = response_json(response).await;
    assert_eq!(result["Operations"][0]["status"], "201");
    assert_eq!(result["Operations"][1]["status"], "201");

    let too_many =
        json!({"schemas": [BULK_REQUEST_SCHEMA], "Operations": [create("third"), create("fourth"), create("fifth")]}).to_string();
    let response = no_context
        .oneshot(request(Body::from(too_many)))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert!(
        response_json(response).await["detail"]
            .as_str()
            .unwrap()
            .contains("maxOperations (2)")
    );
    assert_eq!(repo.list_scim_users(&"corp".into()).await.unwrap().len(), 2);

    drop(app);
    repo.flush().await.unwrap();
    drop(repo);
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[tokio::test]
async fn scim_bulk_stops_after_server_error_at_threshold() {
    let (app, _repo, store_path) = setup_with_store().await;
    let create_request = Request::builder()
        .method(Method::POST)
        .uri("/scim/v2/Groups")
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"realm":"corp","displayName":"fail-stop-group"}"#,
        ))
        .unwrap();
    let create_response = app.clone().oneshot(create_request).await.unwrap();
    assert_eq!(create_response.status(), StatusCode::CREATED);
    let created = response_json(create_response).await;
    let id = created["id"].as_str().unwrap().to_string();

    // Inject a repository failure: replace the store file with a directory so
    // the atomic temp-to-store rename on the next persisted write fails with
    // a server error on every platform.
    std::fs::remove_file(&store_path).unwrap();
    std::fs::create_dir(&store_path).unwrap();

    let bulk_request = Request::builder()
        .method(Method::POST)
        .uri("/scim/v2/Bulk")
        .header("Content-Type", "application/json")
        .body(Body::from(format!(
            r#"{{"schemas":["{BULK_REQUEST_SCHEMA}"],"failOnErrors":1,"Operations":[{{"method":"PATCH","path":"/Groups/{id}","data":{{"Operations":[{{"op":"replace","path":"displayName","value":"mutated"}}]}}}},{{"method":"POST","path":"/Groups","bulkId":"skipped","data":{{"realm":"corp","displayName":"must-not-run"}}}}]}}"#
        )))
        .unwrap();
    let bulk_response = app.oneshot(bulk_request).await.unwrap();
    assert_eq!(bulk_response.status(), StatusCode::OK);
    let bulk = response_json(bulk_response).await;
    assert_eq!(bulk["Operations"][0]["status"], "500");
    // The server failure counts toward failOnErrors, so the later mutation
    // must not run.
    assert_eq!(bulk["Operations"].as_array().unwrap().len(), 1);

    std::fs::remove_dir(&store_path).unwrap();
    let _ = std::fs::remove_file(store_path.with_added_extension("tmp"));
}

#[tokio::test]
async fn scim_bulk_supports_patch_soft_delete_and_unlimited_failures() {
    let app = setup().await;
    let create_request = Request::builder()
        .method(Method::POST)
        .uri("/scim/v2/Bulk")
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"schemas":["urn:ietf:params:scim:api:messages:2.0:BulkRequest"],"Operations":[{"method":"POST","path":"/Users","bulkId":"u1","data":{"realm":"corp","externalId":"bulk-soft","userName":"bulk-soft@example.com","active":true}},{"method":"POST","path":"/Groups","bulkId":"g1","data":{"realm":"corp","displayName":"bulk-soft-group","members":[]}}]}"#,
        ))
        .unwrap();
    let create_response = app.clone().oneshot(create_request).await.unwrap();
    assert_eq!(create_response.status(), StatusCode::OK);
    let created = response_json(create_response).await;
    let user_location = created["Operations"][0]["location"].as_str().unwrap();
    let group_location = created["Operations"][1]["location"].as_str().unwrap();
    let user_id = user_location.trim_start_matches("/scim/v2/Users/");
    let group_id = group_location.trim_start_matches("/scim/v2/Groups/");

    let patch_request = Request::builder()
        .method(Method::POST)
        .uri("/scim/v2/Bulk")
        .header("Content-Type", "application/json")
        .body(Body::from(format!(
            r#"{{"schemas":["{BULK_REQUEST_SCHEMA}"],"failOnErrors":0,"Operations":[{{"method":"PATCH","path":"/Users/{user_id}","data":{{"Operations":[{{"op":"replace","path":"userName","value":"patched@example.com"}},{{"op":"replace","path":"active","value":false}}]}}}},{{"method":"PATCH","path":"/Groups/{group_id}","data":{{"Operations":[{{"op":"replace","path":"displayName","value":"patched-group"}}]}}}},{{"method":"PATCH","path":"/Users/missing","bulkId":"missing","data":{{"Operations":[{{"op":"replace","path":"active","value":false}}]}}}},{{"method":"POST","path":"/Groups","bulkId":"after-failure","data":{{"realm":"corp","displayName":"after-failure"}}}}]}}"#
        )))
        .unwrap();
    let patch_response = app.clone().oneshot(patch_request).await.unwrap();
    assert_eq!(patch_response.status(), StatusCode::OK);
    let patched = response_json(patch_response).await;
    assert_eq!(patched["Operations"].as_array().unwrap().len(), 4);
    assert_eq!(patched["Operations"][0]["status"], "200");
    assert_eq!(
        patched["Operations"][0]["response"]["userName"],
        "patched@example.com"
    );
    assert_eq!(patched["Operations"][0]["response"]["active"], false);
    assert_eq!(
        patched["Operations"][1]["response"]["displayName"],
        "patched-group"
    );
    assert_eq!(patched["Operations"][2]["status"], "404");
    assert_eq!(patched["Operations"][3]["status"], "201");

    // Explicit `hard_delete=false` keeps the qid-specific soft-deprovision behavior.
    let soft_delete_request = Request::builder()
        .method(Method::POST)
        .uri("/scim/v2/Bulk")
        .header("Content-Type", "application/json")
        .body(Body::from(format!(
            r#"{{"schemas":["{BULK_REQUEST_SCHEMA}"],"Operations":[{{"method":"DELETE","path":"/Users/{user_id}?hard_delete=false"}}]}}"#
        )))
        .unwrap();
    let soft_delete_response = app.clone().oneshot(soft_delete_request).await.unwrap();
    assert_eq!(soft_delete_response.status(), StatusCode::OK);
    let soft_deleted_op = response_json(soft_delete_response).await;
    assert_eq!(soft_deleted_op["Operations"][0]["status"], "204");

    let get_soft_deleted_request = Request::builder()
        .method(Method::GET)
        .uri(format!("/scim/v2/Users/{user_id}"))
        .body(Body::empty())
        .unwrap();
    let get_soft_deleted_response = app.clone().oneshot(get_soft_deleted_request).await.unwrap();
    assert_eq!(get_soft_deleted_response.status(), StatusCode::OK);
    let soft_deleted = response_json(get_soft_deleted_response).await;
    assert_eq!(soft_deleted["active"], false);
    let soft_deleted_version = soft_deleted["meta"]["version"].as_str().unwrap();

    let malformed_delete_request = Request::builder()
        .method(Method::POST)
        .uri("/scim/v2/Bulk")
        .header("Content-Type", "application/json")
        .body(Body::from(format!(
            r#"{{"schemas":["{BULK_REQUEST_SCHEMA}"],"failOnErrors":0,"Operations":[{{"method":"DELETE","path":"/Users/{user_id}?hard_delete%5B%5D=true"}},{{"method":"DELETE","path":"/Users/{user_id}?hard_delete=no"}},{{"method":"DELETE","path":"/Users/{user_id}?hard_delete=true&hard_delete=false"}}]}}"#
        )))
        .unwrap();
    let malformed_delete_response = app.clone().oneshot(malformed_delete_request).await.unwrap();
    assert_eq!(malformed_delete_response.status(), StatusCode::OK);
    let malformed_deletes = response_json(malformed_delete_response).await;
    assert_eq!(malformed_deletes["Operations"].as_array().unwrap().len(), 3);
    for operation in malformed_deletes["Operations"].as_array().unwrap() {
        assert_eq!(operation["status"], "400");
    }

    let unchanged_request = Request::builder()
        .method(Method::GET)
        .uri(format!("/scim/v2/Users/{user_id}"))
        .body(Body::empty())
        .unwrap();
    let unchanged_response = app.clone().oneshot(unchanged_request).await.unwrap();
    assert_eq!(unchanged_response.status(), StatusCode::OK);
    let unchanged = response_json(unchanged_response).await;
    assert_eq!(unchanged["active"], false);
    assert_eq!(unchanged["meta"]["version"], soft_deleted_version);

    // A stale conditional Bulk delete must not remove the soft-deleted row.
    let stale_bulk_delete_request = Request::builder()
        .method(Method::POST)
        .uri("/scim/v2/Bulk")
        .header("Content-Type", "application/json")
        .body(Body::from(format!(
            r#"{{"schemas":["{BULK_REQUEST_SCHEMA}"],"Operations":[{{"method":"DELETE","path":"/Users/{user_id}","version":"\"stale\""}}]}}"#
        )))
        .unwrap();
    let stale_bulk_delete_response = app
        .clone()
        .oneshot(stale_bulk_delete_request)
        .await
        .unwrap();
    assert_eq!(stale_bulk_delete_response.status(), StatusCode::OK);
    let stale_bulk_delete = response_json(stale_bulk_delete_response).await;
    assert_eq!(stale_bulk_delete["Operations"][0]["status"], "412");

    let still_soft_deleted_request = Request::builder()
        .method(Method::GET)
        .uri(format!("/scim/v2/Users/{user_id}"))
        .body(Body::empty())
        .unwrap();
    let still_soft_deleted_response = app
        .clone()
        .oneshot(still_soft_deleted_request)
        .await
        .unwrap();
    assert_eq!(still_soft_deleted_response.status(), StatusCode::OK);

    // Plain Bulk DELETE removes the SCIM resource by default; unrelated query keys are ignored.
    let default_delete_body = serde_json::json!({
        "schemas": [BULK_REQUEST_SCHEMA],
        "Operations": [{
            "method": "DELETE",
            "path": format!("/scim/v2/Users/{user_id}?trace=kept"),
            "version": soft_deleted_version,
        }],
    });
    let default_delete_request = Request::builder()
        .method(Method::POST)
        .uri("/scim/v2/Bulk")
        .header("Content-Type", "application/json")
        .body(Body::from(default_delete_body.to_string()))
        .unwrap();
    let default_delete_response = app.clone().oneshot(default_delete_request).await.unwrap();
    assert_eq!(default_delete_response.status(), StatusCode::OK);
    let default_deleted = response_json(default_delete_response).await;
    assert_eq!(default_deleted["Operations"][0]["status"], "204");

    let get_default_deleted_request = Request::builder()
        .method(Method::GET)
        .uri(format!("/scim/v2/Users/{user_id}"))
        .body(Body::empty())
        .unwrap();
    let get_default_deleted_response = app
        .clone()
        .oneshot(get_default_deleted_request)
        .await
        .unwrap();
    assert_eq!(get_default_deleted_response.status(), StatusCode::NOT_FOUND);

    // Explicit `hard_delete=true` still hard-deletes.
    let second_create_request = Request::builder()
        .method(Method::POST)
        .uri("/scim/v2/Bulk")
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"schemas":["urn:ietf:params:scim:api:messages:2.0:BulkRequest"],"Operations":[{"method":"POST","path":"/Users","bulkId":"u2","data":{"realm":"corp","userName":"bulk-hard@example.com","active":true}}]}"#,
        ))
        .unwrap();
    let second_create_response = app.clone().oneshot(second_create_request).await.unwrap();
    assert_eq!(second_create_response.status(), StatusCode::OK);
    let second_created = response_json(second_create_response).await;
    let second_location = second_created["Operations"][0]["location"]
        .as_str()
        .unwrap();
    let second_user_id = second_location.trim_start_matches("/scim/v2/Users/");
    let hard_delete_request = Request::builder()
        .method(Method::POST)
        .uri("/scim/v2/Bulk")
        .header("Content-Type", "application/json")
        .body(Body::from(format!(
            r#"{{"schemas":["{BULK_REQUEST_SCHEMA}"],"Operations":[{{"method":"DELETE","path":"/scim/v2/Users/{second_user_id}?hard_delete=true&trace=kept"}}]}}"#
        )))
        .unwrap();
    let hard_delete_response = app.clone().oneshot(hard_delete_request).await.unwrap();
    assert_eq!(hard_delete_response.status(), StatusCode::OK);
    let hard_deleted = response_json(hard_delete_response).await;
    assert_eq!(hard_deleted["Operations"][0]["status"], "204");

    let get_hard_deleted_request = Request::builder()
        .method(Method::GET)
        .uri(format!("/scim/v2/Users/{second_user_id}"))
        .body(Body::empty())
        .unwrap();
    let get_hard_deleted_response = app.oneshot(get_hard_deleted_request).await.unwrap();
    assert_eq!(get_hard_deleted_response.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn scim_bulk_checks_user_and_group_versions_before_mutating() {
    assert_conditional_user_and_group_routes(setup().await).await;
}

#[tokio::test]
async fn sql_scim_checks_user_and_group_versions_before_mutating() {
    let fixture = SqliteTestDb::setup().await;
    let repo = fixture.repo.clone();
    repo.create_realm(
        &"tenant".into(),
        &"corp".into(),
        "https://corp.example.com",
        None,
    )
    .await
    .unwrap();
    assert_conditional_user_and_group_routes(test_app(repo.clone())).await;
    drop(repo);
    fixture.cleanup().await;
}

#[tokio::test]
async fn scim_bulk_version_failure_counts_toward_fail_on_errors() {
    let app = setup().await;
    let created = version_test_bulk(
        &app,
        serde_json::json!({"Operations": [{
            "method": "POST", "path": "/Users", "bulkId": "unchanged", "data": {"realm": "corp", "userName": "unchanged"}
        }]}),
    )
    .await;
    let path = created["Operations"][0]["location"].as_str().unwrap();
    let before = version_test_get(&app, path).await;
    let result = version_test_bulk(&app, serde_json::json!({"failOnErrors": 1, "Operations": [
        {"method": "PATCH", "path": path, "version": "\"stale\"", "data": {
            "Operations": [{"op": "replace", "path": "userName", "value": "must-not-change"}]
        }},
        {"method": "POST", "path": "/Groups", "bulkId": "skipped", "data": {"realm": "corp", "displayName": "must-not-run"}}
    ]})).await;
    assert_eq!(result["Operations"].as_array().unwrap().len(), 1);
    assert_eq!(result["Operations"][0]["status"], "412");
    assert_eq!(version_test_get(&app, path).await, before);
    assert_eq!(
        version_test_get(&app, "/scim/v2/Groups?realm=corp").await["totalResults"],
        0
    );
}

#[tokio::test]
async fn scim_bulk_rejects_versions_on_create_without_creating_records() {
    let app = setup().await;
    for (resource, attribute) in [("Users", "userName"), ("Groups", "displayName")] {
        let result = version_test_bulk(&app, serde_json::json!({"failOnErrors": 0, "Operations": [
            {"method": "POST", "path": format!("/{resource}"), "version": "*", "bulkId": "rejected",
             "data": {"realm": "corp", attribute: "must-not-exist"}},
            {"method": "POST", "path": format!("/{resource}"), "bulkId": "created",
             "data": {"realm": "corp", attribute: "unversioned"}}
        ]})).await;
        assert_eq!(result["Operations"][0]["status"], "400");
        assert_eq!(result["Operations"][0]["bulkId"], "rejected");
        assert_eq!(result["Operations"][1]["status"], "201");
        let listed = version_test_get(&app, &format!("/scim/v2/{resource}?realm=corp")).await;
        assert_eq!(listed["totalResults"], 1);
        assert_eq!(listed["Resources"][0][attribute], "unversioned");
    }
}

#[tokio::test]
async fn scim_bulk_version_checks_preserve_realm_isolation_and_missing_status() {
    let app = setup().await;
    let scoped = app
        .clone()
        .layer(axum::Extension(qid_scim::ScimRequestContext {
            realm_id: "other".into(),
        }));
    for (resource, attribute) in [("Users", "userName"), ("Groups", "displayName")] {
        let created = version_test_bulk(
            &app,
            serde_json::json!({"Operations": [{
                "method": "POST", "path": format!("/{resource}"), "bulkId": "created",
                "data": {"realm": "corp", attribute: "private"}
            }]}),
        )
        .await;
        let path = created["Operations"][0]["location"].as_str().unwrap();
        let before = version_test_get(&app, path).await;
        for method in ["PUT", "PATCH", "DELETE"] {
            for version in [
                before["meta"]["version"].as_str().unwrap(),
                "\"stale\"",
                "*",
            ] {
                let result = version_test_bulk(
                    &scoped,
                    serde_json::json!({"Operations": [{
                        "method": method, "path": path, "version": version,
                        "data": {"realm": "other", attribute: "must-not-change", "Operations": []}
                    }]}),
                )
                .await;
                assert_eq!(
                    result["Operations"][0]["status"], "404",
                    "{resource} {method}"
                );
            }
            let missing = version_test_bulk(&app, serde_json::json!({"Operations": [{
                "method": method, "path": format!("/{resource}/missing"), "version": "*", "data": {}
            }]})).await;
            assert_eq!(missing["Operations"][0]["status"], "404");
        }
        assert_eq!(version_test_get(&app, path).await, before);
    }
}

#[tokio::test]
async fn scim_bulk_body_must_be_a_valid_json_object() {
    let app = setup().await;
    // A JSON sequence must not be mapped positionally onto failOnErrors and
    // Operations, and it must not drive a write.
    for (body, detail) in [
        (
            r#"[[1,[{"method":"POST","path":"/Users","bulkId":"u","data":{"realm":"corp","userName":"bulk@example.com"}}]]]"#,
            "BulkRequest body must be a JSON object",
        ),
        (
            "{",
            "BulkRequest body must be valid JSON with unique object members",
        ),
    ] {
        let response = send_bulk_request(&app, body).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let error = response_json(response).await;
        assert_eq!(
            error["schemas"],
            serde_json::json!(["urn:ietf:params:scim:api:messages:2.0:Error"])
        );
        assert_eq!(error["status"], "400");
        assert_eq!(error["detail"], detail);
    }

    let list_request = Request::builder()
        .method(Method::GET)
        .uri("/scim/v2/Users?realm=corp")
        .body(Body::empty())
        .unwrap();
    let list_response = app.clone().oneshot(list_request).await.unwrap();
    assert_eq!(list_response.status(), StatusCode::OK);
    let listed = response_json(list_response).await;
    assert_eq!(listed["totalResults"], 0, "a rejected body stores nothing");
}

#[tokio::test]
async fn scim_bulk_rejects_invalid_envelopes_before_any_write() {
    use serde_json::{Value, json};

    let (app, repo, path) = setup_with_store().await;
    let create = json!({"method":"POST", "path":"/Users", "bulkId":"first",
        "data":{"userName":"must-not-be-created"}});
    let envelope = |operations| json!({"schemas":[BULK_REQUEST_SCHEMA], "Operations":operations});
    let reject = async |body: Value, detail: &str| {
        let response = send_bulk_request(&app, body.to_string()).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{body}");
        let error = response_json(response).await;
        assert_eq!(
            error["schemas"],
            json!(["urn:ietf:params:scim:api:messages:2.0:Error"])
        );
        assert_eq!(error["status"], "400");
        assert!(
            error["detail"].as_str().unwrap().contains(detail),
            "{body}: {error}"
        );
    };
    let change_field = |mut object: Value, field: &str, value: Option<Value>| {
        if let Some(value) = value {
            object[field] = value;
        } else {
            object.as_object_mut().unwrap().remove(field);
        }
        object
    };
    for schemas in [
        None,
        Some(json!(BULK_REQUEST_SCHEMA)),
        Some(json!([])),
        Some(json!([null])),
        Some(json!([BULK_REQUEST_SCHEMA, BULK_REQUEST_SCHEMA])),
        Some(json!([
            BULK_REQUEST_SCHEMA.replace("BulkRequest", "bulkRequest")
        ])),
    ] {
        reject(
            change_field(envelope(json!([create])), "schemas", schemas),
            "schemas must contain only",
        )
        .await;
    }
    for (field, value, detail) in [
        ("Operations", None, "Operations must be an array"),
        (
            "Operations",
            Some(Value::Null),
            "Operations must be an array",
        ),
        ("Operations", Some(json!({})), "Operations must be an array"),
        ("failOnErrors", Some(Value::Null), "failOnErrors must be"),
        ("failOnErrors", Some(json!("1")), "failOnErrors must be"),
        ("failOnErrors", Some(json!(-1)), "failOnErrors must be"),
        ("failOnErrors", Some(json!(1.5)), "failOnErrors must be"),
        (
            "unexpected",
            Some(json!(true)),
            "unknown field \"unexpected\"",
        ),
    ] {
        reject(
            change_field(envelope(json!([create])), field, value),
            detail,
        )
        .await;
    }

    let realm = "corp".into();
    assert!(repo.list_scim_users(&realm).await.unwrap().is_empty());
    assert!(repo.list_scim_groups(&realm).await.unwrap().is_empty());
    drop((app, repo));
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[tokio::test]
async fn scim_bulk_reports_malformed_operations_as_scim_errors() {
    use serde_json::{Value, json};

    let app = setup().await;
    let post = json!({"method":"pOsT", "path":"/Groups", "bulkId":"bad",
        "data":{"displayName":"must-not-be-created"}});
    let mut invalid = vec![(
        json!(["POST", "/Groups", "bad", {}]),
        "operation must be a JSON object",
    )];
    for (field, value, detail) in [
        (
            "unexpected",
            Some(json!(true)),
            "unknown field \"unexpected\"",
        ),
        ("method", None, "method must be a non-empty string"),
        ("method", Some(json!(false)), "method must be a string"),
        (
            "method",
            Some(json!("")),
            "method must be a non-empty string",
        ),
        ("path", None, "path must be a non-empty string"),
        ("path", Some(json!(1)), "path must be a string"),
        ("path", Some(json!("")), "path must be a non-empty string"),
        ("bulkId", None, "bulkId must be a nonblank string for POST"),
        (
            "bulkId",
            Some(json!(" \t")),
            "bulkId must be a nonblank string for POST",
        ),
        ("bulkId", Some(Value::Null), "bulkId must be a string"),
        ("bulkId", Some(json!(1)), "bulkId must be a string"),
        ("version", Some(Value::Null), "version must be a string"),
        ("version", Some(json!(false)), "version must be a string"),
        ("data", None, "data must be a JSON object"),
        ("data", Some(Value::Null), "data must be a JSON object"),
        ("data", Some(json!([])), "data must be a JSON object"),
    ] {
        let mut operation = post.clone();
        if let Some(value) = value {
            operation[field] = value;
        } else {
            operation.as_object_mut().unwrap().remove(field);
        }
        invalid.push((operation, detail));
    }
    for method in ["put", "PATCH"] {
        invalid.push((
            json!({"method":method, "path":"/Users/missing"}),
            "data must be a JSON object",
        ));
    }
    let operations: Vec<_> = invalid.iter().map(|(op, _)| op).collect();
    let result = version_test_bulk(&app, json!({"Operations": operations})).await;
    let results = result["Operations"].as_array().unwrap();
    assert_eq!(results.len(), invalid.len());
    for (index, (result, (operation, detail))) in results.iter().zip(invalid).enumerate() {
        assert_eq!(result["status"], "400", "{operation}: {result}");
        assert_eq!(
            result["response"],
            json!({
                "schemas": ["urn:ietf:params:scim:api:messages:2.0:Error"],
                "status": "400",
                "detail": format!("Operations[{index}]: {detail}")
            })
        );
        if let Some(method) = operation.get("method").and_then(Value::as_str)
            && !method.is_empty()
        {
            assert_eq!(result["method"], method.to_ascii_uppercase());
        }
    }
}

#[tokio::test]
async fn scim_bulk_counts_malformed_operations_toward_the_error_limit() {
    use serde_json::json;

    let (app, repo, path) = setup_with_store().await;
    let user = |alias, name| {
        json!({"method":"POST", "path":"/Users", "bulkId":alias,
        "data":{"realm":"corp", "userName":name}})
    };
    for (limited, before, after) in [
        (false, "before-unlimited", "after-unlimited"),
        (true, "before-limited", "after-limited"),
    ] {
        let mut request =
            json!({"Operations": [user("before", before), null, user("after", after)]});
        if limited {
            request["failOnErrors"] = json!(1);
        }
        let result = version_test_bulk(&app, request).await;
        let results = result["Operations"].as_array().unwrap();
        let expected: &[_] = if limited {
            &["201", "400"]
        } else {
            &["201", "400", "201"]
        };
        let actual: Vec<_> = results
            .iter()
            .map(|op| op["status"].as_str().unwrap())
            .collect();
        assert_eq!(actual, expected, "{result}");
        assert_eq!(results[0]["bulkId"], "before");
        assert_eq!(results[1]["response"]["status"], "400");
        if !limited {
            assert_eq!(results[2]["bulkId"], "after");
        }
    }
    let mut stored: Vec<_> = repo
        .list_scim_users(&"corp".into())
        .await
        .unwrap()
        .into_iter()
        .map(|user| user.user_name)
        .collect();
    stored.sort_unstable();
    assert_eq!(
        stored,
        ["after-unlimited", "before-limited", "before-unlimited"]
    );
    drop((app, repo));
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[tokio::test]
async fn scim_bulk_reports_duplicate_post_ids_without_publishing_an_alias() {
    use serde_json::json;

    let (app, repo, path) = setup_with_store().await;
    let user = |alias, name| {
        json!({"method":"POST", "path":"/Users", "bulkId":alias,
        "data":{"realm":"corp", "userName":name}})
    };
    let result = version_test_bulk(&app, json!({"Operations": [
        user("duplicate", "first"),
        {"method":"pOsT", "path":"/Groups", "bulkId":"duplicate", "data":{"displayName":"second"}},
        user("ambiguous", "third"),
        {"method":"POST", "path":false, "bulkId":"ambiguous"},
        {"method":"DELETE", "path":"/Users/bulkId:duplicate"},
        user("independent", "independent")
    ]})).await;
    let results = result["Operations"].as_array().unwrap();
    assert_eq!(results.len(), 6);
    for (result, (alias, detail)) in results.iter().zip([
        ("duplicate", "duplicate bulkId"),
        ("duplicate", "duplicate bulkId"),
        ("ambiguous", "duplicate bulkId"),
        ("ambiguous", "Operations[3]: path must be a string"),
    ]) {
        assert_eq!(result["status"], "400", "{result}");
        assert_eq!(result["bulkId"], alias);
        assert_eq!(result["response"]["detail"], detail);
    }
    assert_eq!(results[4]["status"], "400", "{result}");
    assert_eq!(results[5]["status"], "201", "{result}");
    let realm = "corp".into();
    assert!(repo.list_scim_groups(&realm).await.unwrap().is_empty());
    let users = repo.list_scim_users(&realm).await.unwrap();
    assert_eq!(users.len(), 1);
    assert_eq!(users[0].user_name, "independent");
    drop((app, repo));
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[tokio::test]
async fn scim_bulk_patch_rejects_a_non_object_enterprise_container() {
    let app = setup().await;
    let create_request = Request::builder()
        .method(Method::POST)
        .uri("/scim/v2/Users")
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"realm":"corp","userName":"alice@example.com"}"#,
        ))
        .unwrap();
    let create_response = app.clone().oneshot(create_request).await.unwrap();
    assert_eq!(create_response.status(), StatusCode::CREATED);
    let created = response_json(create_response).await;
    let id = created["id"].as_str().unwrap().to_string();
    let version = created["meta"]["version"].as_str().unwrap().to_string();

    // The Bulk PATCH path shares the record-level write path, so the same
    // container rule applies.
    let request = Request::builder()
        .method(Method::POST)
        .uri("/scim/v2/Bulk")
        .header("Content-Type", "application/json")
        .body(Body::from(format!(
            r#"{{"schemas":["{BULK_REQUEST_SCHEMA}"],"failOnErrors":0,"Operations":[{{"method":"PATCH","path":"/Users/{id}","data":{{"Operations":[{{"op":"replace","path":"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User","value":["x","y"]}}]}}}}]}}"#
        )))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bulk = response_json(response).await;
    assert_eq!(bulk["Operations"][0]["status"], "400");

    let get_request = Request::builder()
        .method(Method::GET)
        .uri(format!("/scim/v2/Users/{id}"))
        .body(Body::empty())
        .unwrap();
    let get_response = app.clone().oneshot(get_request).await.unwrap();
    assert_eq!(get_response.status(), StatusCode::OK);
    let fetched = response_json(get_response).await;
    assert_eq!(fetched["meta"]["version"], version);
    assert!(fetched.get(ENTERPRISE_USER_SCHEMA).is_none());
}

async fn assert_conditional_user_and_group_routes(app: Router) {
    for (resource, attribute) in [("Users", "userName"), ("Groups", "displayName")] {
        let write_data = |value| {
            let mut data = serde_json::json!({"realm": "corp", attribute: value});
            if resource == "Users" {
                data["active"] = true.into();
            }
            data
        };
        let created = version_test_bulk(
            &app,
            serde_json::json!({"Operations": [{
                "method": "POST", "path": format!("/{resource}"), "bulkId": "created",
                "data": write_data("initial")
            }]}),
        )
        .await;
        assert_eq!(created["Operations"][0]["status"], "201");
        let path = created["Operations"][0]["location"].as_str().unwrap();
        let original_version = &created["Operations"][0]["response"]["meta"]["version"];
        // A successful conditional PUT makes the creation version genuinely stale,
        // without depending on clock resolution for the version to change.
        let seeded = version_test_bulk(
            &app,
            serde_json::json!({"Operations": [{
                "method": "PUT", "path": path, "version": original_version,
                "data": write_data("seeded")
            }]}),
        )
        .await;
        assert_eq!(seeded["Operations"][0]["status"], "200");
        assert_ne!(
            seeded["Operations"][0]["response"]["meta"]["version"],
            *original_version
        );

        for method in ["PUT", "PATCH", "DELETE"] {
            let before = version_test_get(&app, path).await;
            let data = if method == "PATCH" {
                serde_json::json!({"Operations": [{
                    "op": "replace", "path": attribute, "value": "patched"
                }]})
            } else {
                write_data("replaced")
            };
            let mut operation = serde_json::json!({
                "method": method, "path": path, "bulkId": "conditional",
                "version": original_version, "data": data
            });
            // Keep the loop's DELETE as the explicit qid-specific soft delete so the
            // soft-deleted assertions below stay meaningful; default (plain) hard
            // deletion is covered by the focused direct/Bulk tests.
            if method == "DELETE" {
                operation["path"] = serde_json::json!(format!("{path}?hard_delete=false"));
            }
            let direct_path = if method == "DELETE" {
                format!("{path}?hard_delete=false")
            } else {
                path.to_string()
            };
            let direct = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(method)
                        .uri(direct_path)
                        .header("Content-Type", "application/json")
                        .header(IF_MATCH, original_version.as_str().unwrap())
                        .body(Body::from(operation["data"].to_string()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                direct.status(),
                StatusCode::PRECONDITION_FAILED,
                "direct {resource} {method}"
            );
            assert_eq!(response_json(direct).await["status"], "412");
            let stale = version_test_bulk(
                &app,
                serde_json::json!({
                    "Operations": [operation.clone()]
                }),
            )
            .await;
            assert_eq!(
                stale["Operations"][0]["status"], "412",
                "{resource} {method}"
            );
            assert_eq!(stale["Operations"][0]["bulkId"], "conditional");
            assert_eq!(stale["Operations"][0]["response"]["status"], "412");
            assert_eq!(
                version_test_get(&app, path).await,
                before,
                "stale {resource} {method} mutated state"
            );

            // PATCH also exercises the individual-route comma-list and whitespace
            // matching rules; PUT and DELETE use the exact current version.
            operation["version"] = if method == "PATCH" {
                serde_json::json!(format!(
                    " \"not-current\", {} ",
                    before["meta"]["version"].as_str().unwrap()
                ))
            } else {
                before["meta"]["version"].clone()
            };
            let current =
                version_test_bulk(&app, serde_json::json!({"Operations": [operation]})).await;
            assert_eq!(
                current["Operations"][0]["status"],
                if method == "DELETE" { "204" } else { "200" },
                "{resource} {method}"
            );
            if method != "DELETE" {
                let after = version_test_get(&app, path).await;
                assert_eq!(
                    after[attribute],
                    if method == "PUT" {
                        "replaced"
                    } else {
                        "patched"
                    }
                );
                assert_eq!(current["Operations"][0]["response"], after);
                assert_ne!(after["meta"]["version"], before["meta"]["version"]);
            }
        }
        if resource == "Users" {
            let soft_deleted = version_test_get(&app, path).await;
            assert_eq!(soft_deleted["active"], false);
            // A stale conditional hard delete must not remove the soft-deleted row.
            let hard_path = format!("{path}?hard_delete=true");
            let stale = version_test_bulk(
                &app,
                serde_json::json!({"Operations": [{
                    "method": "DELETE", "path": hard_path, "version": original_version
                }]}),
            )
            .await;
            assert_eq!(stale["Operations"][0]["status"], "412");
            assert_eq!(version_test_get(&app, path).await, soft_deleted);
            let deleted = version_test_bulk(
                &app,
                serde_json::json!({"Operations": [{
                    "method": "DELETE", "path": hard_path, "version": " * "
                }]}),
            )
            .await;
            assert_eq!(deleted["Operations"][0]["status"], "204");
        }
        let missing = app
            .clone()
            .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(missing.status(), StatusCode::NOT_FOUND);
    }
}

#[tokio::test]
async fn scim_bulk_serves_device_and_event_subscription_operations() {
    use serde_json::json;

    let app = setup().await;
    let bulk = version_test_bulk(
        &app,
        json!({ "Operations": [
            { "method": "POST", "path": "/Devices", "bulkId": "dev-1", "data": {
                "realm": "corp", "active": true, "displayName": "printer"
            } },
            { "method": "POST", "path": "/Groups", "bulkId": "grp-1", "data": {
                "realm": "corp", "displayName": "device-group",
                "members": [{ "type": "Device", "value": "bulkId:dev-1" }]
            } },
            { "method": "POST", "path": "/EventSubscriptions", "bulkId": "sub-1", "data": {
                "realm": "corp", "callback": "https://events.example.com/hook",
                "eventTypes": ["user.created"], "enabled": true
            } },
            { "method": "PUT", "path": "/Devices/bulkId:dev-1", "data": {
                "active": false, "displayName": "printer-put"
            } },
            { "method": "PUT", "path": "/EventSubscriptions/bulkId:sub-1", "data": {
                "callback": "https://events.example.com/hook2",
                "eventTypes": ["user.deleted"], "enabled": true
            } },
            { "method": "PATCH", "path": "/Devices/bulkId:dev-1", "data": {
                "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
                "Operations": [{ "op": "replace", "path": "displayName", "value": "printer-2" }]
            } },
            { "method": "PATCH", "path": "/EventSubscriptions/bulkId:sub-1", "data": {
                "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
                "Operations": [{ "op": "replace", "path": "enabled", "value": false }]
            } }
        ] }),
    )
    .await;
    let operations = bulk["Operations"].as_array().unwrap();
    assert_eq!(operations[0]["status"], "201");
    assert_eq!(operations[0]["response"]["meta"]["resourceType"], "Device");
    let device_id = operations[0]["response"]["id"].as_str().unwrap().to_owned();
    assert_eq!(operations[1]["status"], "201");
    assert_eq!(operations[1]["response"]["members"][0]["value"], device_id);
    assert_eq!(operations[2]["status"], "201");
    assert_eq!(
        operations[2]["response"]["meta"]["resourceType"],
        "EventSubscription"
    );
    let subscription_id = operations[2]["response"]["id"].as_str().unwrap().to_owned();
    assert_eq!(operations[3]["status"], "200");
    assert_eq!(operations[3]["response"]["id"], device_id);
    assert_eq!(operations[3]["response"]["displayName"], "printer-put");
    assert_eq!(operations[3]["response"]["active"], false);
    assert_eq!(operations[4]["status"], "200");
    assert_eq!(
        operations[4]["response"]["callback"],
        "https://events.example.com/hook2"
    );
    assert_eq!(operations[5]["status"], "200");
    assert_eq!(operations[5]["response"]["displayName"], "printer-2");
    assert_eq!(operations[6]["status"], "200");
    assert_eq!(operations[6]["response"]["enabled"], false);
    let subscription_version = operations[6]["response"]["meta"]["version"]
        .as_str()
        .unwrap()
        .to_owned();

    let bulk = version_test_bulk(
        &app,
        json!({ "Operations": [
            { "method": "DELETE", "path": format!("/Devices/{device_id}"),
              "version": "\"stale\"" },
            { "method": "PUT", "path": format!("/EventSubscriptions/{subscription_id}"),
              "version": "\"stale\"", "data": { "enabled": false } },
            { "method": "DELETE", "path": format!("/EventSubscriptions/{subscription_id}"),
              "version": subscription_version },
            { "method": "POST", "path": "/Devices", "bulkId": "dev-2",
              "version": "\"x\"", "data": { "realm": "corp", "active": true } },
            { "method": "DELETE", "path": format!("/Devices/{device_id}") },
            { "method": "DELETE", "path": format!("/Devices/{device_id}") }
        ] }),
    )
    .await;
    let operations = bulk["Operations"].as_array().unwrap();
    assert_eq!(operations[0]["status"], "412");
    assert_eq!(operations[1]["status"], "412");
    assert_eq!(operations[2]["status"], "204");
    assert_eq!(operations[3]["status"], "400");
    assert_eq!(operations[4]["status"], "204");
    assert_eq!(operations[5]["status"], "404");
}
