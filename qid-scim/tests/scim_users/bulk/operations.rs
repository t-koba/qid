use super::super::support::*;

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
async fn scim_bulk_dispatches_patch_and_delete_query_semantics() {
    use serde_json::json;

    let app = setup().await;
    let created = version_test_bulk(
        &app,
        json!({"Operations": [
            {"method": "POST", "path": "/Users", "bulkId": "u1", "data": {
                "realm": "corp", "userName": "bulk-soft@example.com", "active": true
            }},
            {"method": "POST", "path": "/Groups", "bulkId": "g1", "data": {
                "realm": "corp", "displayName": "bulk-soft-group", "members": []
            }}
        ]}),
    )
    .await;
    let user_path = created["Operations"][0]["location"]
        .as_str()
        .unwrap()
        .to_string();
    let group_path = created["Operations"][1]["location"]
        .as_str()
        .unwrap()
        .to_string();

    // PATCH dispatches through Bulk, and failOnErrors=0 keeps later operations running.
    let patched = version_test_bulk(
        &app,
        json!({"failOnErrors": 0, "Operations": [
            {"method": "PATCH", "path": user_path, "data": {"Operations": [
                {"op": "replace", "path": "userName", "value": "patched@example.com"},
                {"op": "replace", "path": "active", "value": false}
            ]}},
            {"method": "PATCH", "path": group_path, "data": {"Operations": [
                {"op": "replace", "path": "displayName", "value": "patched-group"}
            ]}},
            {"method": "PATCH", "path": "/Users/missing", "bulkId": "missing", "data": {
                "Operations": [{"op": "replace", "path": "active", "value": false}]
            }},
            {"method": "POST", "path": "/Groups", "bulkId": "after-failure", "data": {
                "realm": "corp", "displayName": "after-failure"
            }}
        ]}),
    )
    .await;
    let operations = patched["Operations"].as_array().unwrap();
    assert_eq!(
        operations
            .iter()
            .map(|op| op["status"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["200", "200", "404", "201"],
        "{patched}"
    );
    assert_eq!(operations[0]["response"]["userName"], "patched@example.com");
    assert_eq!(operations[0]["response"]["active"], false);
    assert_eq!(operations[1]["response"]["displayName"], "patched-group");

    // Bulk DELETE carries the delete query semantics: hard_delete=false soft-deletes,
    // malformed values are per-operation 400s, and a plain DELETE hard-deletes.
    let soft = version_test_bulk(
        &app,
        json!({"Operations": [
            {"method": "DELETE", "path": format!("{user_path}?hard_delete=false")}
        ]}),
    )
    .await;
    assert_eq!(soft["Operations"][0]["status"], "204");
    let soft_deleted = version_test_get(&app, &user_path).await;
    assert_eq!(soft_deleted["active"], false);
    let malformed = version_test_bulk(
        &app,
        json!({"failOnErrors": 0, "Operations": [
            {"method": "DELETE", "path": format!("{user_path}?hard_delete%5B%5D=true")},
            {"method": "DELETE", "path": format!("{user_path}?hard_delete=no")},
            {"method": "DELETE", "path": format!("{user_path}?hard_delete=true&hard_delete=false")}
        ]}),
    )
    .await;
    for operation in malformed["Operations"].as_array().unwrap() {
        assert_eq!(operation["status"], "400", "{operation}");
    }
    assert_eq!(version_test_get(&app, &user_path).await, soft_deleted);

    let hard = version_test_bulk(
        &app,
        json!({"Operations": [{
            "method": "DELETE", "path": format!("{user_path}?trace=kept"),
            "version": soft_deleted["meta"]["version"]
        }]}),
    )
    .await;
    assert_eq!(hard["Operations"][0]["status"], "204");
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(&user_path)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}
