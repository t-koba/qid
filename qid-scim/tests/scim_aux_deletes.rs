#![cfg(test)]

//! Route contract for non-creating Device and EventSubscription writes.

use axum::{
    Router,
    body::Body,
    http::{HeaderMap, Method, Request, StatusCode, header},
};
use http_body_util::BodyExt;
use qid_core::{state::SharedState, test_helpers};
use qid_crypto::LocalSigner;
use qid_storage::{FileRepository, ScimDeviceRecord, ScimEventSubscriptionRecord, prelude::*};
use serde_json::{Value, json};
use std::sync::Arc;
use tower::ServiceExt;

fn scim_test_config() -> qid_core::config::QidConfig {
    let mut config = test_helpers::test_config();
    config.realms[0].id = "corp".to_string();
    config.realms[0].protocols.scim.cursor_secret =
        Some("0123456789abcdef0123456789abcdef".to_string());
    config.realms[0].protocols.scim.event_callback_allowed_hosts =
        vec!["events.example.com".into()];
    let mut other = config.realms[0].clone();
    other.id = "other".into();
    other.protocols.scim.event_callback_allowed_hosts = vec!["other.example.com".into()];
    config.realms.push(other);
    config
}

fn test_app(repo: Arc<FileRepository>) -> Router {
    let config = scim_test_config();
    let signer = Arc::new(LocalSigner::from_secret("test", b"test-secret-for-tests"));
    let state = Arc::new(SharedState::new(config, repo, signer, serde_json::json!({})).unwrap());
    qid_scim::scim_routes().with_state(state)
}

async fn delete_request(app: &Router, path: &str, realm: Option<&str>) -> StatusCode {
    let mut builder = Request::builder().method(Method::DELETE).uri(path);
    if let Some(realm) = realm {
        builder = builder.extension(qid_scim::ScimRequestContext {
            realm_id: realm.into(),
        });
    }
    let request = builder.body(Body::empty()).unwrap();
    app.clone().oneshot(request).await.unwrap().status()
}

fn device(id: &str, realm: &str) -> ScimDeviceRecord {
    ScimDeviceRecord {
        id: id.into(),
        realm_id: realm.into(),
        active: true,
        external_id: None,
        mud_url: None,
        display_name: Some("phone".into()),
        manufacturer: None,
        model: None,
        os: None,
        os_version: None,
        last_seen: None,
    }
}

fn subscription(id: &str, realm: &str) -> ScimEventSubscriptionRecord {
    ScimEventSubscriptionRecord {
        id: id.into(),
        realm_id: realm.into(),
        callback_url: "https://events.example.com/hook".into(),
        event_types: vec!["user.created".into()],
        enabled: true,
        created_at: 1_000,
    }
}

#[tokio::test]
async fn scim_aux_deletes_enforce_realm() {
    let dir = std::env::temp_dir().join(format!("qid-scim-aux-{}", ulid::Ulid::new()));
    let path = dir.join("store.json");
    let repo = Arc::new(FileRepository::new(path.to_str().unwrap()).await.unwrap());
    repo.migrate().await.unwrap();
    let app = test_app(repo.clone());

    // Devices: wrong realm is 404 and preserves, correct realm is 204.
    repo.upsert_scim_device(&device("route-device", "corp"))
        .await
        .unwrap();
    assert_eq!(
        delete_request(&app, "/scim/v2/Devices/route-device", Some("other")).await,
        StatusCode::NOT_FOUND
    );
    assert!(
        repo.get_scim_device("route-device")
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(
        delete_request(&app, "/scim/v2/Devices/route-device", Some("corp")).await,
        StatusCode::NO_CONTENT
    );
    assert!(
        repo.get_scim_device("route-device")
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        delete_request(&app, "/scim/v2/Devices/route-device", Some("corp")).await,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        delete_request(&app, "/scim/v2/Devices/missing", Some("corp")).await,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        delete_request(&app, "/scim/v2/Devices/missing", None).await,
        StatusCode::NOT_FOUND
    );
    repo.upsert_scim_device(&device("route-device-open", "other"))
        .await
        .unwrap();
    assert_eq!(
        delete_request(&app, "/scim/v2/Devices/route-device-open", None).await,
        StatusCode::NO_CONTENT
    );

    // Subscriptions: same 404/204 semantics.
    repo.upsert_scim_event_subscription(&subscription("route-sub", "corp"))
        .await
        .unwrap();
    assert_eq!(
        delete_request(&app, "/scim/v2/EventSubscriptions/route-sub", Some("other")).await,
        StatusCode::NOT_FOUND
    );
    assert!(
        repo.get_scim_event_subscription("route-sub")
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(
        delete_request(&app, "/scim/v2/EventSubscriptions/route-sub", Some("corp")).await,
        StatusCode::NO_CONTENT
    );
    assert!(
        repo.get_scim_event_subscription("route-sub")
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        delete_request(&app, "/scim/v2/EventSubscriptions/route-sub", Some("corp")).await,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        delete_request(&app, "/scim/v2/EventSubscriptions/missing", Some("corp")).await,
        StatusCode::NOT_FOUND
    );
    repo.upsert_scim_event_subscription(&subscription("route-sub-open", "other"))
        .await
        .unwrap();
    assert_eq!(
        delete_request(&app, "/scim/v2/EventSubscriptions/route-sub-open", None).await,
        StatusCode::NO_CONTENT
    );

    drop(app);
    drop(repo);
    std::fs::remove_dir_all(dir).unwrap();
}

const DEVICE: &str = "/scim/v2/Devices/item";
const SUB: &str = "/scim/v2/EventSubscriptions/item";
const EXT: &str = qid_scim::QID_DEVICE_METADATA_SCHEMA;

async fn request(
    app: &Router,
    method: Method,
    url: &str,
    realm: &str,
    tag: Option<&str>,
    body: Value,
) -> (StatusCode, HeaderMap, Value) {
    let mut req = Request::builder()
        .method(method)
        .uri(url)
        .extension(qid_scim::ScimRequestContext {
            realm_id: realm.into(),
        })
        .header(header::CONTENT_TYPE, "application/scim+json");
    if let Some(tag) = tag {
        req = req.header(header::IF_MATCH, tag);
    }
    let response = app
        .clone()
        .oneshot(req.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap();
    let (parts, body) = response.into_parts();
    let data = serde_json::from_slice(&body.collect().await.unwrap().to_bytes()).unwrap();
    (parts.status, parts.headers, data)
}

#[tokio::test]
async fn scim_schema_discovery_uses_rfc_mutability() {
    let dir = std::env::temp_dir().join(format!("qid-scim-schema-{}", ulid::Ulid::new()));
    let path = dir.join("store.json");
    let repo = Arc::new(FileRepository::new(path.to_str().unwrap()).await.unwrap());
    repo.migrate().await.unwrap();
    let app = test_app(repo.clone());

    let (status, _, schemas) = request(
        &app,
        Method::GET,
        "/scim/v2/Schemas",
        "corp",
        None,
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let resources = schemas["Resources"].as_array().unwrap();
    let event_schema = resources
        .iter()
        .find(|schema| schema["id"] == qid_scim::QID_EVENT_SUBSCRIPTION_SCHEMA)
        .unwrap();
    let created_at = event_schema["attributes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|attribute| attribute["name"] == "createdAt")
        .unwrap();
    assert_eq!(created_at["mutability"], "readOnly");

    let mut pending: Vec<_> = resources
        .iter()
        .flat_map(|schema| schema["attributes"].as_array().unwrap())
        .collect();
    while let Some(attribute) = pending.pop() {
        assert!(
            attribute.get("readOnly").is_none(),
            "non-standard readOnly property in {attribute}"
        );
        if let Some(subattributes) = attribute["subAttributes"].as_array() {
            pending.extend(subattributes);
        }
    }

    let encoded_id = qid_scim::QID_EVENT_SUBSCRIPTION_SCHEMA
        .replace(':', "%3A")
        .replace('/', "%2F");
    let (status, _, detail) = request(
        &app,
        Method::GET,
        &format!("/scim/v2/Schemas/{encoded_id}"),
        "corp",
        None,
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(detail, *event_schema);

    drop(app);
    drop(repo);
    std::fs::remove_dir_all(dir).unwrap();
}

fn patch(operations: Value) -> Value {
    json!({"schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"], "Operations": operations})
}

async fn assert_canonical(
    app: &Router,
    path: &str,
    status: StatusCode,
    headers: HeaderMap,
    body: &Value,
) -> String {
    assert_eq!(status, StatusCode::OK, "{body}");
    let tag = headers[header::ETAG].to_str().unwrap();
    assert!(tag.starts_with("W/\""));
    assert_eq!(headers[header::CONTENT_LOCATION], path);
    assert_eq!(body["id"], "item");
    assert_eq!(body["meta"]["location"], path);
    assert_eq!(body["meta"]["version"], tag);
    let (status, current, current_body) =
        request(app, Method::GET, path, "corp", None, Value::Null).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(current[header::ETAG], tag);
    assert_eq!(&current_body, body);
    tag.to_owned()
}

async fn exercise_device_updates(app: &Router) {
    let (_, initial, _) = request(app, Method::GET, DEVICE, "corp", None, Value::Null).await;
    let (status, response, body) = request(
        app,
        Method::PUT,
        DEVICE,
        "corp",
        Some(initial[header::ETAG].to_str().unwrap()),
        json!({
            "id": "different", "realm": "other", "meta": {"version": "fake"},
            "active": false, "externalId": "inventory-1", "mudUrl": "https://example.com/device.mud",
            EXT: {"Model":"One", "lastSeen":100},
        }),
    )
    .await;
    let tag = assert_canonical(app, DEVICE, status, response, &body).await;
    assert_ne!(tag, initial[header::ETAG]);
    assert!(body.get("displayName").is_none());
    assert_eq!(body["active"], false);
    assert_eq!(body["externalId"], "inventory-1");
    assert_eq!(body["mudUrl"], "https://example.com/device.mud");
    assert_eq!(body[EXT], json!({"model": "One", "lastSeen": 100}));
    let (status, response, body) = request(app, Method::PATCH, DEVICE, "corp", Some(&tag), patch(json!([
        {"op": "Add", "value": {"displayName": "tablet", EXT: {"manufacturer": "Acme", "os": "Example OS"}}},
        {"op": "replace", "path": format!("{EXT}:osVersion"), "value": "release"},
        {"op": "replace", "path": format!("{}:MoDeL", EXT.to_ascii_uppercase()), "value": "Two"},
        {"op": "replace", "path": "active", "value": true},
        {"op": "replace", "path": "externalId", "value": "inventory-2"},
        {"op": "remove", "path": "mudUrl"},
        {"op": "remove", "path": format!("{EXT}:lastSeen")}
    ]))).await;
    assert_ne!(
        assert_canonical(app, DEVICE, status, response, &body).await,
        tag
    );
    assert_eq!(body["displayName"], "tablet");
    assert_eq!(body["active"], true);
    assert_eq!(body["externalId"], "inventory-2");
    assert!(body.get("mudUrl").is_none());
    assert_eq!(
        body[EXT],
        json!({"manufacturer": "Acme", "model": "Two", "os": "Example OS", "osVersion": "release"})
    );
    let tag = body["meta"]["version"].as_str().unwrap();
    let (status, _, error) = request(
        app,
        Method::PATCH,
        DEVICE,
        "corp",
        Some(tag),
        patch(json!([{"op": "remove", "path": "active"}])),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(error["scimType"], "mutability");
    let (_, headers, current) = request(app, Method::GET, DEVICE, "corp", None, Value::Null).await;
    assert_eq!(headers[header::ETAG], tag);
    assert_eq!(current["active"], true);
}

async fn exercise_subscription_updates(app: &Router) {
    let (_, initial, before) = request(app, Method::GET, SUB, "corp", None, Value::Null).await;
    let (status, response, body) = request(app, Method::PUT, SUB, "corp", Some("*"), json!({
        "id": "different", "realm": "other", "createdAt": 999,
        "callback": "https://events.example.com/new", "eventTypes": ["user.updated", "user.removed"],
    })).await;
    let tag = assert_canonical(app, SUB, status, response, &body).await;
    assert_ne!(tag, initial[header::ETAG]);
    assert_eq!(body["createdAt"], before["createdAt"]);
    assert_eq!(body["enabled"], true);
    assert_eq!(body["callback"], "https://events.example.com/new");
    let (status, response, body) = request(app, Method::PATCH, SUB, "corp", Some(&tag), patch(json!([
        {"op": "add", "path": "eventTypes", "value": "group.created"},
        {"op": "add", "path": "eventTypes", "value": ["user.updated", "group.created"]},
        {"op": "replace", "value": {"ENABLED": false, "callback": "https://events.example.com/patched"}},
        {"op": "replace", "path": "eventTypes", "value": ["user.updated", "group.created"]}
    ]))).await;
    let mut next_tag = assert_canonical(app, SUB, status, response, &body).await;
    assert_ne!(next_tag, tag);
    assert_eq!(body["createdAt"], before["createdAt"]);
    assert_eq!(body["eventTypes"], json!(["user.updated", "group.created"]));
    assert_eq!(body["callback"], "https://events.example.com/patched");
    assert_eq!(body["enabled"], false);

    let schema = qid_scim::QID_EVENT_SUBSCRIPTION_SCHEMA;
    for (operation, enabled) in [
        (json!({"op": "remove", "path": "enabled"}), true),
        (
            json!({"op": "replace", "path": format!("{schema}:enabled"), "value": false}),
            false,
        ),
        (
            json!({
                "op": "replace",
                "path": "hTtPs://github.com/t-koba/qid/scim/ScHeMaS/eVeNtSuBsCrIpTiOn:eNaBlEd",
                "value": true,
            }),
            true,
        ),
    ] {
        let (status, response, body) = request(
            app,
            Method::PATCH,
            SUB,
            "corp",
            Some(&next_tag),
            patch(json!([operation])),
        )
        .await;
        let tag = assert_canonical(app, SUB, status, response, &body).await;
        assert_ne!(tag, next_tag);
        assert_eq!(body["enabled"], enabled);
        assert_eq!(body["eventTypes"], json!(["user.updated", "group.created"]));
        next_tag = tag;
    }
}

async fn assert_write_rejections(
    app: &Router,
    path: &str,
    read_only: &str,
    put: Value,
    first_patch: Value,
) {
    let (_, original_headers, original_body) =
        request(app, Method::GET, path, "corp", None, Value::Null).await;
    let valid_patch = patch(json!([first_patch]));
    for (method, payload) in [(Method::PUT, put), (Method::PATCH, valid_patch)] {
        for (realm, tag, expected) in [
            ("other", "invalid", StatusCode::NOT_FOUND),
            ("corp", r#"W/"stale""#, StatusCode::PRECONDITION_FAILED),
            ("corp", "invalid", StatusCode::PRECONDITION_FAILED),
        ] {
            let (status, _, error) =
                request(app, method.clone(), path, realm, Some(tag), payload.clone()).await;
            assert_eq!(status, expected, "{error}");
            assert_eq!(error["status"], expected.as_str());
        }
        let missing = path.replace("/item", "/missing");
        let (status, _, _) = request(app, method, &missing, "corp", None, payload).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }
    for (path_name, scim_type) in [(read_only, "mutability"), ("unsupported", "invalidPath")] {
        let (status, _, error) = request(
            app,
            Method::PATCH,
            path,
            "corp",
            None,
            patch(json!([
                first_patch, {"op": "replace", "path": path_name, "value": "invalid"}
            ])),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{error}");
        assert_eq!(error["scimType"], scim_type);
    }
    let (_, current, body) = request(app, Method::GET, path, "corp", None, Value::Null).await;
    assert_eq!(current[header::ETAG], original_headers[header::ETAG]);
    assert_eq!(body, original_body);
}

async fn exercise_projected_writes(app: &Router) {
    for (path, field, initial, payload) in [
        (
            DEVICE,
            "active",
            true,
            json!({"id":"item", "active":true, "displayName":"phone", EXT:{"manufacturer":"Old manufacturer"}}),
        ),
        (
            SUB,
            "enabled",
            false,
            json!({"id":"item", "enabled":false, "callback":"https://events.example.com/hook", "eventTypes":["user.created"]}),
        ),
    ] {
        let collection = path.trim_end_matches("/item");
        let mut replacement = payload.clone();
        replacement[field] = json!(!initial);
        for (method, url, body, expected) in [
            (Method::POST, collection, payload, initial),
            (Method::PUT, path, replacement, !initial),
            (
                Method::PATCH,
                path,
                patch(json!([{"op":"replace", "path":field, "value":initial}])),
                initial,
            ),
        ] {
            let (status, _, error) = request(
                app,
                method.clone(),
                &format!("{url}?attributes=id&excludedAttributes={field}"),
                "corp",
                None,
                body.clone(),
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{error}");
            let (status, _, before) =
                request(app, Method::GET, path, "corp", None, Value::Null).await;
            if method == Method::POST {
                assert_eq!(status, StatusCode::NOT_FOUND);
            } else {
                assert_eq!(before[field], !expected);
            }
            let query = if method == Method::PUT {
                format!("excludedAttributes={field}")
            } else {
                "attributes=ID".into()
            };
            let (status, headers, selected) = request(
                app,
                method.clone(),
                &format!("{url}?{query}"),
                "corp",
                None,
                body,
            )
            .await;
            if method == Method::POST {
                assert_eq!(status, StatusCode::CREATED, "{selected}");
                assert_eq!(headers[header::LOCATION], path);
            } else {
                assert_eq!(status, StatusCode::OK, "{selected}");
            }
            assert_eq!(headers[header::CONTENT_LOCATION], path);
            let (_, current, full) =
                request(app, Method::GET, path, "corp", None, Value::Null).await;
            assert_eq!(headers[header::ETAG], current[header::ETAG]);
            assert_eq!(full[field], expected);
            assert!(selected.get(field).is_none());
            let (_, _, projected) = request(
                app,
                Method::GET,
                &format!("{path}?{query}"),
                "corp",
                None,
                Value::Null,
            )
            .await;
            assert_eq!(selected, projected);
        }
    }
}

#[tokio::test]
async fn scim_aux_put_and_patch_preserve_identity_and_enforce_conditions() {
    let dir = std::env::temp_dir().join(format!("qid-scim-aux-{}", ulid::Ulid::new()));
    let repo = Arc::new(
        FileRepository::new(dir.join("store.json").to_str().unwrap())
            .await
            .unwrap(),
    );
    let app = test_app(repo.clone());
    exercise_projected_writes(&app).await;

    assert_write_rejections(
        &app,
        DEVICE,
        "id",
        json!({"displayName": "invalid"}),
        json!({"op":"replace", "path":"displayName", "value":"invalid"}),
    )
    .await;
    assert_write_rejections(
        &app,
        SUB,
        "createdAt",
        json!({"callback":"https://events.example.com/unused", "eventTypes":["uncommitted"]}),
        json!({"op":"replace", "path":"enabled", "value":true}),
    )
    .await;
    exercise_device_updates(&app).await;
    exercise_subscription_updates(&app).await;

    let (_, before, initial) = request(&app, Method::GET, SUB, "corp", None, Value::Null).await;
    for (method, body) in [
        (
            Method::PUT,
            json!({"realm":"other", "callback":"https://other.example.com/hook", "eventTypes":["user.created"]}),
        ),
        (
            Method::PATCH,
            patch(
                json!([{"op":"replace", "path":"callback", "value":"https://other.example.com/hook"}]),
            ),
        ),
    ] {
        let (status, _, error) = request(&app, method, SUB, "corp", None, body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{error}");
        assert_eq!(error["status"], "400");
    }
    let (_, current, body) = request(&app, Method::GET, SUB, "corp", None, Value::Null).await;
    assert_eq!(current[header::ETAG], before[header::ETAG]);
    assert_eq!(body, initial);
    assert_eq!(
        repo.get_scim_device("item")
            .await
            .unwrap()
            .unwrap()
            .realm_id,
        "corp"
    );
    assert_eq!(
        repo.get_scim_event_subscription("item")
            .await
            .unwrap()
            .unwrap()
            .realm_id,
        "corp"
    );
    drop(app);
    drop(repo);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn scim_event_subscription_value_path_selectors_are_invalid_path() {
    let dir = std::env::temp_dir().join(format!("qid-scim-aux-{}", ulid::Ulid::new()));
    let repo = Arc::new(
        FileRepository::new(dir.join("store.json").to_str().unwrap())
            .await
            .unwrap(),
    );
    repo.migrate().await.unwrap();
    repo.create_scim_event_subscription(&subscription("item", "corp"))
        .await
        .unwrap();
    let app = test_app(repo.clone());
    let (_, before_headers, before_body) =
        request(&app, Method::GET, SUB, "corp", None, Value::Null).await;

    // `eventTypes` is a multi-valued string (see Schemas), not a complex
    // attribute, so RFC 7644 §3.5.2 value-path selectors do not apply.
    for path in [
        "eventTypes[value eq \"user.created\"]".to_string(),
        "eventTypes[value eq \"missing\"]".to_string(),
        format!(
            "{}:eventTypes[value eq \"user.created\"]",
            qid_scim::QID_EVENT_SUBSCRIPTION_SCHEMA
        ),
    ] {
        for (op, value) in [
            ("add", Some(json!(["user.updated"]))),
            ("replace", Some(json!(["user.updated"]))),
            ("remove", None),
        ] {
            let mut operation = json!({"op": op, "path": path});
            if let Some(value) = value {
                operation["value"] = value;
            }
            let (status, _, error) = request(
                &app,
                Method::PATCH,
                SUB,
                "corp",
                None,
                patch(json!([operation])),
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{error} for {path} {op}");
            assert_eq!(error["scimType"], "invalidPath", "{error}");
        }
    }

    let (_, current_headers, current_body) =
        request(&app, Method::GET, SUB, "corp", None, Value::Null).await;
    assert_eq!(current_headers[header::ETAG], before_headers[header::ETAG]);
    assert_eq!(current_body, before_body);
    drop(app);
    drop(repo);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn scim_event_subscription_add_accepts_single_string_idempotently() {
    let dir = std::env::temp_dir().join(format!("qid-scim-aux-{}", ulid::Ulid::new()));
    let repo = Arc::new(
        FileRepository::new(dir.join("store.json").to_str().unwrap())
            .await
            .unwrap(),
    );
    repo.migrate().await.unwrap();
    repo.create_scim_event_subscription(&subscription("item", "corp"))
        .await
        .unwrap();
    let app = test_app(repo.clone());

    // A single string appends one entry.
    let (status, _, body) = request(
        &app,
        Method::PATCH,
        SUB,
        "corp",
        None,
        patch(json!([{"op": "add", "path": "eventTypes", "value": "user.updated"}])),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["eventTypes"], json!(["user.created", "user.updated"]));

    // Adding the same string again is a no-op duplicate that still succeeds.
    let (status, _, duplicate) = request(
        &app,
        Method::PATCH,
        SUB,
        "corp",
        None,
        patch(json!([{"op": "add", "path": "eventTypes", "value": "user.created"}])),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{duplicate}");
    assert_eq!(
        duplicate["eventTypes"],
        json!(["user.created", "user.updated"])
    );

    // An array with a duplicate is also idempotent.
    let (status, _, body) = request(
        &app,
        Method::PATCH,
        SUB,
        "corp",
        None,
        patch(json!([{"op": "add", "path": "eventTypes", "value": ["user.updated", "group.created"]}])),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["eventTypes"],
        json!(["user.created", "user.updated", "group.created"])
    );

    // Event type identifiers are case-exact, as advertised by the schema.
    let (status, _, body) = request(
        &app,
        Method::PATCH,
        SUB,
        "corp",
        None,
        patch(json!([{"op": "add", "path": "eventTypes", "value": "User.Created"}])),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["eventTypes"],
        json!([
            "user.created",
            "user.updated",
            "group.created",
            "User.Created"
        ])
    );

    // A non-string entry is `invalidValue`.
    let (status, _, error) = request(
        &app,
        Method::PATCH,
        SUB,
        "corp",
        None,
        patch(json!([{"op": "add", "path": "eventTypes", "value": [42]}])),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{error}");
    assert_eq!(error["scimType"], "invalidValue");
    drop(app);
    drop(repo);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn scim_event_subscription_empty_event_types_are_rejected_without_mutation() {
    let dir = std::env::temp_dir().join(format!("qid-scim-aux-{}", ulid::Ulid::new()));
    let repo = Arc::new(
        FileRepository::new(dir.join("store.json").to_str().unwrap())
            .await
            .unwrap(),
    );
    repo.migrate().await.unwrap();
    repo.create_scim_event_subscription(&subscription("item", "corp"))
        .await
        .unwrap();
    let app = test_app(repo.clone());
    let (_, _before_headers, before_body) =
        request(&app, Method::GET, SUB, "corp", None, Value::Null).await;
    let created_at = before_body["createdAt"].clone();

    // PUT with an empty array is a validation error, not a stored empty.
    let (status, _, error) = request(
        &app,
        Method::PUT,
        SUB,
        "corp",
        None,
        json!({"callback": "https://events.example.com/hook", "eventTypes": []}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{error}");
    assert!(error.get("scimType").is_none(), "{error}");

    // PUT without `enabled` still defaults to true while preserving `createdAt`.
    let (status, put_headers, body) = request(
        &app,
        Method::PUT,
        SUB,
        "corp",
        None,
        json!({"callback": "https://events.example.com/patched-hook", "eventTypes": ["user.created"]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["enabled"], true);
    assert_eq!(body["createdAt"], created_at);
    assert_eq!(body["callback"], "https://events.example.com/patched-hook");
    let put_tag = put_headers[header::ETAG].to_str().unwrap().to_owned();

    for patch_body in [
        patch(json!([{"op": "replace", "path": "eventTypes", "value": []}])),
        patch(json!([{"op": "replace", "value": {"eventTypes": []}}])),
        patch(
            json!([{"op": "replace", "value": {"callback": "https://events.example.com/hook", "eventTypes": []}}]),
        ),
    ] {
        let (status, _, error) = request(&app, Method::PATCH, SUB, "corp", None, patch_body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{error}");
        assert!(error.get("scimType").is_none(), "{error}");
    }

    let (_, current_headers, current_body) =
        request(&app, Method::GET, SUB, "corp", None, Value::Null).await;
    assert_eq!(current_body["eventTypes"], json!(["user.created"]));
    assert_eq!(current_body["createdAt"], created_at);
    assert_eq!(current_body["enabled"], true);
    assert_eq!(
        current_body["callback"],
        "https://events.example.com/patched-hook"
    );
    assert_eq!(
        current_headers[header::ETAG].to_str().unwrap(),
        current_body["meta"]["version"].as_str().unwrap()
    );
    // The rejected PATCH batch left the last successful PUT intact.
    assert_eq!(current_headers[header::ETAG].to_str().unwrap(), put_tag);
    drop(app);
    drop(repo);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn scim_device_metadata_replace_clears_omitted_fields() {
    let dir = std::env::temp_dir().join(format!("qid-scim-aux-{}", ulid::Ulid::new()));
    let repo = Arc::new(
        FileRepository::new(dir.join("store.json").to_str().unwrap())
            .await
            .unwrap(),
    );
    repo.migrate().await.unwrap();
    repo.create_scim_device(&ScimDeviceRecord {
        id: "item".into(),
        realm_id: "corp".into(),
        active: true,
        external_id: None,
        mud_url: None,
        display_name: Some("phone".into()),
        manufacturer: Some("Acme".into()),
        model: Some("One".into()),
        os: Some("Example OS".into()),
        os_version: Some("1".into()),
        last_seen: Some(100),
    })
    .await
    .unwrap();
    let app = test_app(repo.clone());

    // `add` merges the supplied extension object.
    let (status, _, body) = request(
        &app,
        Method::PATCH,
        DEVICE,
        "corp",
        None,
        patch(json!([{"op": "add", "path": EXT, "value": {"os": "Merged OS"}}])),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body[EXT]["manufacturer"], "Acme");
    assert_eq!(body[EXT]["model"], "One");
    assert_eq!(body[EXT]["os"], "Merged OS");

    // `replace` on the whole extension clears omitted old values.
    let (status, _, body) = request(
        &app,
        Method::PATCH,
        DEVICE,
        "corp",
        None,
        patch(json!([{"op": "replace", "path": EXT, "value": {"os": "Replaced OS"}}])),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body[EXT],
        json!({"os": "Replaced OS"}),
        "replace must not preserve omitted extension values or return nulls"
    );

    // `remove` on the whole extension clears it.
    let (status, _, body) = request(
        &app,
        Method::PATCH,
        DEVICE,
        "corp",
        None,
        patch(json!([{"op": "remove", "path": EXT}])),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.get(EXT).is_none());
    assert_eq!(
        body["schemas"],
        json!(["urn:ietf:params:scim:schemas:core:2.0:Device"])
    );
    drop(app);
    drop(repo);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn scim_device_whole_extension_patch_matches_schema_case_insensitively() {
    let dir = std::env::temp_dir().join(format!("qid-scim-aux-{}", ulid::Ulid::new()));
    let repo = Arc::new(
        FileRepository::new(dir.join("store.json").to_str().unwrap())
            .await
            .unwrap(),
    );
    repo.migrate().await.unwrap();
    repo.create_scim_device(&ScimDeviceRecord {
        id: "item".into(),
        realm_id: "corp".into(),
        active: true,
        external_id: None,
        mud_url: None,
        display_name: Some("phone".into()),
        manufacturer: Some("Acme".into()),
        model: Some("One".into()),
        os: Some("Example OS".into()),
        os_version: Some("1".into()),
        last_seen: Some(100),
    })
    .await
    .unwrap();
    let app = test_app(repo.clone());

    // Whole-extension `add` through an alternate-case schema URN merges and
    // renders under the canonical schema key.
    let folded = EXT.to_ascii_uppercase();
    let (status, _, body) = request(
        &app,
        Method::PATCH,
        DEVICE,
        "corp",
        None,
        patch(json!([{"op": "add", "path": folded, "value": {"os": "Folded OS"}}])),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body[EXT]["manufacturer"], "Acme");
    assert_eq!(body[EXT]["model"], "One");
    assert_eq!(body[EXT]["os"], "Folded OS");
    assert!(body.get(&folded).is_none());

    // Whole-extension `replace` through the folded spelling clears omitted fields.
    let (status, _, body) = request(
        &app,
        Method::PATCH,
        DEVICE,
        "corp",
        None,
        patch(json!([{"op": "replace", "path": folded, "value": {"os": "Replaced OS"}}])),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body[EXT], json!({"os": "Replaced OS"}));

    // Whole-extension `remove` through the folded spelling clears the extension.
    let (status, _, body) = request(
        &app,
        Method::PATCH,
        DEVICE,
        "corp",
        None,
        patch(json!([{"op": "remove", "path": folded}])),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.get(EXT).is_none());
    assert_eq!(
        body["schemas"],
        json!(["urn:ietf:params:scim:schemas:core:2.0:Device"])
    );

    // The canonical spelling still works after the folded-spelling operations.
    let (status, _, body) = request(
        &app,
        Method::PATCH,
        DEVICE,
        "corp",
        None,
        patch(json!([{"op": "add", "path": EXT, "value": {"model": "Two"}}])),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body[EXT], json!({"model": "Two"}));

    // A similar-but-different URN is still an unknown path.
    let other = EXT.replace("DeviceMetadata", "DeviceMetadatum");
    assert_ne!(other, EXT);
    for operation in [
        json!({"op": "add", "path": other, "value": {"os": "x"}}),
        json!({"op": "replace", "path": other, "value": {"os": "x"}}),
        json!({"op": "remove", "path": other}),
    ] {
        let (status, _, error) = request(
            &app,
            Method::PATCH,
            DEVICE,
            "corp",
            None,
            patch(json!([operation])),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{error}");
        assert_eq!(error["scimType"], "invalidPath", "{error}");
    }
    // A qualified subattribute under the similar-but-different URN is also unknown.
    let (status, _, error) = request(
        &app,
        Method::PATCH,
        DEVICE,
        "corp",
        None,
        patch(json!([{"op": "replace", "path": format!("{other}:os"), "value": "x"}])),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{error}");
    assert_eq!(error["scimType"], "invalidPath", "{error}");

    // EventSubscriptions have no whole-extension object: the bare schema URN
    // (canonical or folded) stays an unknown path, while qualified attributes
    // already match case-insensitively (see exercise_subscription_updates).
    repo.create_scim_event_subscription(&subscription("sub-item", "corp"))
        .await
        .unwrap();
    const SUB_ITEM: &str = "/scim/v2/EventSubscriptions/sub-item";
    let schema = qid_scim::QID_EVENT_SUBSCRIPTION_SCHEMA;
    for path in [schema.to_string(), schema.to_ascii_uppercase()] {
        let (status, _, error) = request(
            &app,
            Method::PATCH,
            SUB_ITEM,
            "corp",
            None,
            patch(json!([{"op": "replace", "path": path, "value": {"enabled": false}}])),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{error}");
        assert_eq!(error["scimType"], "invalidPath", "{error}");
    }
    // A similar-but-different subscription schema URN is likewise unknown.
    let other_schema = schema.replace("EventSubscription", "EventSubscriptions");
    let (status, _, error) = request(
        &app,
        Method::PATCH,
        SUB_ITEM,
        "corp",
        None,
        patch(
            json!([{"op": "replace", "path": format!("{other_schema}:enabled"), "value": false}]),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{error}");
    assert_eq!(error["scimType"], "invalidPath", "{error}");

    drop(app);
    drop(repo);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn auxiliary_search_shares_collection_scope_and_locations() {
    let dir = std::env::temp_dir().join(format!("qid-scim-search-{}", ulid::Ulid::new()));
    let repo = Arc::new(
        FileRepository::new(dir.join("store.json").to_str().unwrap())
            .await
            .unwrap(),
    );
    repo.migrate().await.unwrap();
    for (id, realm) in [
        (".search", "corp"),
        ("second", "corp"),
        ("foreign", "other"),
    ] {
        repo.upsert_scim_device(&device(id, realm)).await.unwrap();
        repo.upsert_scim_event_subscription(&subscription(id, realm))
            .await
            .unwrap();
    }
    let app = test_app(repo);
    for (collection, field) in [("Devices", "active"), ("EventSubscriptions", "enabled")] {
        let base = format!("/scim/v2/{collection}");
        let url = format!("{base}/.search?realm=other");
        let search = |mut body: Value| {
            body["schemas"] = json!(["urn:ietf:params:scim:api:messages:2.0:SearchRequest"]);
            request(&app, Method::POST, &url, "corp", None, body)
        };
        let (status, _, first) =
            search(json!({"cursor":"", "count":1,"attributes":[field,"meta","META"]})).await;
        assert_eq!(status, StatusCode::OK, "{first}");
        assert_eq!(first["totalResults"], 2);
        let item = format!("{base}/%2Esearch");
        let resource = &first["Resources"][0];
        assert_eq!(resource["meta"]["location"], item);
        assert_eq!(resource[field], true);
        let (status, _, fetched) =
            request(&app, Method::GET, &item, "corp", None, Value::Null).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(fetched["id"], ".search");
        let cursor = first["nextCursor"].as_str().unwrap();
        let (_, _, next) = request(
            &app,
            Method::GET,
            &format!("{base}?cursor={cursor}&count=1&attributes=META,{field}"),
            "corp",
            None,
            Value::Null,
        )
        .await;
        assert_eq!(next["Resources"][0]["id"], "second", "{next}");
        assert!(next.get("nextCursor").is_none());
        let schema = resource["schemas"][0]
            .as_str()
            .unwrap()
            .to_ascii_uppercase();
        let (_, _, descending) = request(
            &app,
            Method::GET,
            &format!(
                "{base}?sortBy={schema}:Id&sortOrder=Descending&cursor=&count=1&attributes=id"
            ),
            "corp",
            None,
            Value::Null,
        )
        .await;
        assert_eq!(descending["totalResults"], 2, "{descending}");
        assert_eq!(descending["Resources"][0]["id"], "second");
        assert!(descending["Resources"][0].get(field).is_none());
        let mut continuation = json!({"cursor":descending["nextCursor"].as_str().unwrap(), "count":1, "attributes":["id"], "sortBy":"ID", "sortOrder":"descending"});
        let (_, _, last) = search(continuation.clone()).await;
        assert_eq!(last["Resources"][0]["id"], ".search", "{last}");
        continuation["sortOrder"] = json!("ascending");
        assert_eq!(search(continuation).await.2["scimType"], "invalidCursor");
        let (_, _, ascending) = search(json!({"sortBy":format!("{schema}:ID"),"count":1})).await;
        assert_eq!(ascending["Resources"][0]["id"], ".search");
        for invalid in [
            json!({"cursor":cursor,"count":1,"attributes":[field]}),
            json!({"cursor":cursor,"count":1,"attributes":[field,"meta"],"sortBy":"id"}),
            json!({"sortBy":"urn:other:id"}),
            json!({"sortOrder":"ascending"}),
            json!({"unknown":1}),
            json!({"attributes":["unknown"]}),
            json!({"attributes":[field],"excludedAttributes":["meta"]}),
        ] {
            assert_eq!(search(invalid).await.0, StatusCode::BAD_REQUEST);
        }
        let (_, _, filtered) =
            search(json!({"sortBy":"id","sortOrder":"descending","filter":"id eq \"second\"", "excludedAttributes":[field]})).await;
        assert_eq!(filtered["totalResults"], 1);
        assert_eq!(filtered["Resources"][0]["id"], "second");
        assert!(filtered["Resources"][0].get(field).is_none());
        let (status, _, error) = search(json!({"filter":"id pr"})).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(error["scimType"], "invalidFilter");
    }
    drop(app);
    std::fs::remove_dir_all(dir).unwrap();
}
