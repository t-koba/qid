use super::super::support::*;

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
            // Wildcard versions still allow the conditional hard delete.
            let deleted = version_test_bulk(
                &app,
                serde_json::json!({"Operations": [{
                    "method": "DELETE", "path": format!("{path}?hard_delete=true"),
                    "version": " * "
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
async fn scim_bulk_checks_user_and_group_versions_before_mutating_on_file_and_sqlite() {
    assert_conditional_user_and_group_routes(setup().await).await;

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
