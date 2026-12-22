use super::super::support::*;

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
