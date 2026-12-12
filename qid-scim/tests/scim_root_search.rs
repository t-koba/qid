#![cfg(test)]

use axum::{
    Router,
    body::Body,
    http::{Method, Request, StatusCode},
};
use http_body_util::BodyExt;
use qid_core::{
    models::{ScimGroup, ScimUser},
    state::SharedState,
    test_helpers,
};
use qid_crypto::LocalSigner;
use qid_storage::prelude::*;
use qid_storage::{FileRepository, ScimDeviceRecord, ScimEventSubscriptionRecord, SqlRepository};
use std::{path::PathBuf, sync::Arc};
use tower::ServiceExt;

const SEARCH_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:SearchRequest";
const CORE_USER_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
const CORE_GROUP_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:Group";
const CORE_DEVICE_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:Device";
const DEVICE_METADATA_SCHEMA: &str = "https://github.com/t-koba/qid/scim/schemas/DeviceMetadata";
const EVENT_SUBSCRIPTION_SCHEMA: &str =
    "https://github.com/t-koba/qid/scim/schemas/EventSubscription";

static SQL_SCHEMA_TEMPLATE: tokio::sync::OnceCell<Vec<u8>> = tokio::sync::OnceCell::const_new();

async fn sql_schema_template() -> &'static [u8] {
    SQL_SCHEMA_TEMPLATE
        .get_or_init(|| async {
            let dir = std::env::temp_dir().join(format!("qid-root-schema-{}", ulid::Ulid::new()));
            std::fs::create_dir_all(&dir).expect("create root schema template dir");
            let path = dir.join("schema.db");
            let repo = SqlRepository::connect(&format!("sqlite:{}", path.display()))
                .await
                .expect("connect root schema template");
            repo.migrate().await.expect("migrate root schema template");
            repo.close().await;
            for suffix in ["-wal", "-shm", "-journal"] {
                let mut sidecar = path.as_os_str().to_os_string();
                sidecar.push(suffix);
                assert!(
                    !PathBuf::from(sidecar).exists(),
                    "root schema template retained sidecar"
                );
            }
            let bytes = std::fs::read(&path).expect("read root schema template");
            std::fs::remove_dir_all(&dir).expect("remove root schema template dir");
            bytes
        })
        .await
        .as_slice()
}

struct SqliteTestDb {
    repo: Arc<SqlRepository>,
    dir: PathBuf,
}

impl SqliteTestDb {
    async fn setup() -> Self {
        let dir = std::env::temp_dir().join(format!("qid-root-sql-{}", ulid::Ulid::new()));
        std::fs::create_dir_all(&dir).expect("create root SQL test dir");
        let path = dir.join("store.db");
        std::fs::write(&path, sql_schema_template().await)
            .expect("copy root schema into isolated test database");
        let repo = Arc::new(
            SqlRepository::connect(&format!("sqlite:{}", path.display()))
                .await
                .expect("connect isolated root test database"),
        );
        Self { repo, dir }
    }

    async fn cleanup(self) {
        let Self { repo, dir } = self;
        let repo = Arc::try_unwrap(repo).expect("root SQL repo still has live owners");
        repo.close().await;
        std::fs::remove_dir_all(&dir).expect("remove root SQL test dir");
    }
}

fn scim_test_config() -> qid_core::config::QidConfig {
    let mut config = test_helpers::test_config();
    config.realms[0].id = "corp".to_string();
    config.realms[0].protocols.scim.cursor_secret =
        Some("0123456789abcdef0123456789abcdef".to_string());
    config.realms[0].protocols.scim.event_callback_allowed_hosts =
        vec!["events.example.com".into()];
    let mut other = config.realms[0].clone();
    other.id = "other".into();
    config.realms.push(other);
    config
}

fn scim_test_state<R: Repository>(repo: Arc<R>) -> Arc<SharedState<R>> {
    let config = scim_test_config();
    let signer = Arc::new(LocalSigner::from_secret("test", b"test-secret-for-tests"));
    Arc::new(SharedState::new(config, repo, signer, serde_json::json!({})).unwrap())
}

fn test_app<R: Repository>(repo: Arc<R>) -> Router {
    qid_scim::scim_routes().with_state(scim_test_state(repo))
}

async fn response_json(response: axum::response::Response) -> serde_json::Value {
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

async fn root_post(
    app: &Router,
    query: &str,
    body: serde_json::Value,
    realm: Option<&str>,
) -> axum::response::Response {
    let uri = if query.is_empty() {
        "/scim/v2/.search".to_string()
    } else {
        format!("/scim/v2/.search?{query}")
    };
    let mut builder = Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header("Content-Type", "application/scim+json");
    if let Some(realm) = realm {
        builder = builder.extension(qid_scim::ScimRequestContext {
            realm_id: realm.into(),
        });
    }
    app.clone()
        .oneshot(builder.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap()
}

fn search_body(body: serde_json::Value) -> serde_json::Value {
    let mut full = serde_json::json!({"schemas": [SEARCH_SCHEMA]});
    for (k, v) in body.as_object().unwrap() {
        full[k] = v.clone();
    }
    full
}

async fn seed_mixed<R: Repository>(repo: &R) {
    use qid_core::tenant::{RealmId, TenantId};
    for realm in ["corp", "other"] {
        repo.create_realm(
            &TenantId::from("tenant"),
            &RealmId::from(realm),
            &format!("https://{realm}.example.com"),
            None,
        )
        .await
        .unwrap();
    }
    // corp: interleaved IDs plus a shared ID across all four types.
    for (id, name) in [("a1", "alice"), ("shared", "shared-user")] {
        repo.create_scim_user(&ScimUser {
            id: id.into(),
            realm_id: "corp".into(),
            external_id: Some(format!("ext-{id}")),
            user_name: format!("{name}@example.test"),
            name_json: serde_json::json!({"givenName": name}),
            emails_json: serde_json::json!([{"value": format!("{name}@example.test"), "type": "work"}]),
            enterprise_json: serde_json::json!({"department": "Engineering"}),
            custom_attributes: Default::default(),
            directory_provider_id: None,
            deprovisioned_at: None,
            active: true,
        })
        .await
        .unwrap();
    }
    for (id, display) in [("b1", "b-team"), ("shared", "shared-group")] {
        repo.create_scim_group(&ScimGroup {
            external_id: Some(format!("ext-{id}")),
            id: id.into(),
            realm_id: "corp".into(),
            display_name: display.into(),
            members_json: serde_json::json!([{"value": "a1", "type": "User"}]),
        })
        .await
        .unwrap();
    }
    for (id, display) in [("c1", "c-sensor"), ("shared", "shared-device")] {
        repo.create_scim_device(&ScimDeviceRecord {
            id: id.into(),
            realm_id: "corp".into(),
            active: true,
            external_id: Some(format!("ext-{id}")),
            display_name: Some(display.into()),
            mud_url: Some("https://example.com/mud.json".into()),
            manufacturer: Some("Acme".into()),
            model: Some("X1".into()),
            os: Some("QidOS".into()),
            os_version: Some("1.0".into()),
            last_seen: Some(1700000000),
        })
        .await
        .unwrap();
    }
    for id in ["d1", "shared"] {
        repo.create_scim_event_subscription(&ScimEventSubscriptionRecord {
            id: id.into(),
            realm_id: "corp".into(),
            callback_url: "https://events.example.com/hook".into(),
            event_types: vec!["user.created".into()],
            enabled: true,
            created_at: 1700000000,
        })
        .await
        .unwrap();
    }
    // other realm: isolated decoy with the same shared ID.
    repo.create_scim_user(&ScimUser {
        id: "other-user".into(),
        realm_id: "other".into(),
        external_id: Some("ext-shared".into()),
        user_name: "other@example.test".into(),
        name_json: serde_json::json!({}),
        emails_json: serde_json::json!([]),
        enterprise_json: serde_json::json!({}),
        custom_attributes: Default::default(),
        directory_provider_id: None,
        deprovisioned_at: None,
        active: true,
    })
    .await
    .unwrap();
    repo.create_scim_device(&ScimDeviceRecord {
        id: "other-dev".into(),
        realm_id: "other".into(),
        active: true,
        external_id: Some("ext-shared".into()),
        display_name: Some("other-shared".into()),
        mud_url: None,
        manufacturer: None,
        model: None,
        os: None,
        os_version: None,
        last_seen: None,
    })
    .await
    .unwrap();
}

fn resource_key(resource: &serde_json::Value) -> (String, u8) {
    let schemas = resource["schemas"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|s| s.as_str())
        .collect::<Vec<_>>();
    let rank = if schemas.contains(&CORE_USER_SCHEMA) {
        0
    } else if schemas.contains(&CORE_GROUP_SCHEMA) {
        1
    } else if schemas.contains(&CORE_DEVICE_SCHEMA) {
        2
    } else if schemas.contains(&EVENT_SUBSCRIPTION_SCHEMA) {
        3
    } else {
        panic!("unknown resource schemas {schemas:?}");
    };
    (resource["id"].as_str().unwrap().to_owned(), rank)
}

async fn assert_mixed_contract<R: Repository>(repo: Arc<R>) {
    seed_mixed(repo.as_ref()).await;
    let app = test_app(repo.clone());

    // Default ordering: type-then-ID.
    let body = search_body(serde_json::json!({}));
    let response = root_post(&app, "", body, Some("corp")).await;
    assert_eq!(response.status(), StatusCode::OK);
    let page = response_json(response).await;
    assert_eq!(page["totalResults"], 8);
    assert_eq!(page["startIndex"], 1);
    assert_eq!(page["itemsPerPage"], 8);
    assert!(page.get("nextCursor").is_none());
    let ids: Vec<(String, u8)> = page["Resources"]
        .as_array()
        .unwrap()
        .iter()
        .map(resource_key)
        .collect();
    assert_eq!(
        ids,
        vec![
            ("a1".into(), 0),
            ("shared".into(), 0),
            ("b1".into(), 1),
            ("shared".into(), 1),
            ("c1".into(), 2),
            ("shared".into(), 2),
            ("d1".into(), 3),
            ("shared".into(), 3),
        ]
    );

    // Heterogeneous rendering: locations, meta/version, schemas.
    for resource in page["Resources"].as_array().unwrap() {
        let (id, rank) = resource_key(resource);
        let (collection, resource_type) = match rank {
            0 => ("Users", "User"),
            1 => ("Groups", "Group"),
            2 => ("Devices", "Device"),
            _ => ("EventSubscriptions", "EventSubscription"),
        };
        assert_eq!(
            resource["meta"]["location"],
            format!("/scim/v2/{collection}/{id}")
        );
        assert_eq!(resource["meta"]["resourceType"], resource_type);
        assert!(
            resource["meta"]["version"]
                .as_str()
                .is_some_and(|v| !v.is_empty()),
            "missing version for {resource_type} {id}"
        );
        assert!(resource["id"].as_str() == Some(id.as_str()));
        assert!(
            resource["schemas"]
                .as_array()
                .is_some_and(|s| !s.is_empty())
        );
        match rank {
            0 => {
                assert!(
                    resource["userName"]
                        .as_str()
                        .is_some_and(|name| name.contains('@')),
                    "{resource}"
                );
                assert!(resource.get("displayName").is_none());
            }
            1 => {
                assert!(resource["displayName"].as_str().is_some());
                assert!(resource["members"].as_array().is_some());
            }
            2 => {
                assert_eq!(resource["active"], true);
                assert!(resource[DEVICE_METADATA_SCHEMA]["manufacturer"].is_string());
            }
            _ => {
                assert_eq!(resource["callback"], "https://events.example.com/hook");
                assert_eq!(resource["eventTypes"], serde_json::json!(["user.created"]));
                assert_eq!(resource["createdAt"], 1700000000);
            }
        }
    }

    // Global ordering: sortBy=id ascending with type-rank tie-break.
    let body = search_body(serde_json::json!({"sortBy": "id"}));
    let response = root_post(&app, "", body, Some("corp")).await;
    assert_eq!(response.status(), StatusCode::OK);
    let page = response_json(response).await;
    let ids: Vec<(String, u8)> = page["Resources"]
        .as_array()
        .unwrap()
        .iter()
        .map(resource_key)
        .collect();
    assert_eq!(
        ids,
        vec![
            ("a1".into(), 0),
            ("b1".into(), 1),
            ("c1".into(), 2),
            ("d1".into(), 3),
            ("shared".into(), 0),
            ("shared".into(), 1),
            ("shared".into(), 2),
            ("shared".into(), 3),
        ]
    );
    // Explicit ascending matches the bare sortBy=id cursor scope.
    let body = search_body(serde_json::json!({"sortBy": "ID", "sortOrder": "ASCENDING"}));
    let response = root_post(&app, "", body, Some("corp")).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response_json(response).await["totalResults"], 8);

    // Only ID reverses; cursor boundaries can split the four shared IDs.
    let mut expected = ids.clone();
    expected.sort_by(|a, b| b.0.cmp(&a.0));
    let mut request = serde_json::json!({"sortBy":"ID", "sortOrder":"DESCENDING", "count":3});
    for (index, chunk) in expected.chunks(3).enumerate() {
        let response = root_post(&app, "", search_body(request.clone()), Some("corp")).await;
        assert_eq!(response.status(), StatusCode::OK);
        let page = response_json(response).await;
        assert_eq!(page["totalResults"], 8);
        assert_eq!(
            page["Resources"]
                .as_array()
                .unwrap()
                .iter()
                .map(resource_key)
                .collect::<Vec<_>>(),
            chunk
        );
        if index == 0 {
            for mut wrong in [serde_json::json!({}), serde_json::json!({"sortBy":"id"})] {
                wrong["cursor"] = page["nextCursor"].clone();
                wrong["count"] = 3.into();
                assert_eq!(
                    root_post(&app, "", search_body(wrong), Some("corp"))
                        .await
                        .status(),
                    StatusCode::BAD_REQUEST
                );
            }
        }
        request["sortOrder"] = "descending".into();
        request["cursor"] = page["nextCursor"].clone();
    }
    assert!(request["cursor"].is_null());

    // Global-ID cursor pages preserve type-rank ties across the boundary.
    let body = search_body(serde_json::json!({"sortBy": "id", "count": 3}));
    let response = root_post(&app, "", body, Some("corp")).await;
    assert_eq!(response.status(), StatusCode::OK);
    let first = response_json(response).await;
    assert_eq!(
        first["Resources"]
            .as_array()
            .unwrap()
            .iter()
            .map(resource_key)
            .collect::<Vec<_>>(),
        vec![("a1".into(), 0), ("b1".into(), 1), ("c1".into(), 2)]
    );
    let cursor = first["nextCursor"].as_str().expect("nextCursor").to_owned();
    let body = search_body(serde_json::json!({"sortBy": "id", "cursor": cursor, "count": 3}));
    let response = root_post(&app, "", body, Some("corp")).await;
    assert_eq!(response.status(), StatusCode::OK);
    let second = response_json(response).await;
    assert_eq!(
        second["Resources"]
            .as_array()
            .unwrap()
            .iter()
            .map(resource_key)
            .collect::<Vec<_>>(),
        vec![("d1".into(), 3), ("shared".into(), 0), ("shared".into(), 1)]
    );
    let cursor = second["nextCursor"]
        .as_str()
        .expect("nextCursor")
        .to_owned();
    let body = search_body(serde_json::json!({"sortBy": "id", "cursor": cursor, "count": 3}));
    let response = root_post(&app, "", body, Some("corp")).await;
    assert_eq!(response.status(), StatusCode::OK);
    let third = response_json(response).await;
    assert_eq!(
        third["Resources"]
            .as_array()
            .unwrap()
            .iter()
            .map(resource_key)
            .collect::<Vec<_>>(),
        vec![("shared".into(), 2), ("shared".into(), 3)]
    );
    assert!(third.get("nextCursor").is_none());

    // Exact id filter returns the same ID across types without collapsing.
    let body = search_body(serde_json::json!({"filter": "id eq \"shared\""}));
    let response = root_post(&app, "", body, Some("corp")).await;
    assert_eq!(response.status(), StatusCode::OK);
    let page = response_json(response).await;
    assert_eq!(page["totalResults"], 4);
    let ids: Vec<(String, u8)> = page["Resources"]
        .as_array()
        .unwrap()
        .iter()
        .map(resource_key)
        .collect();
    assert_eq!(
        ids,
        vec![
            ("shared".into(), 0),
            ("shared".into(), 1),
            ("shared".into(), 2),
            ("shared".into(), 3),
        ]
    );
    // Filter attribute and operator are case-insensitive; value is exact.
    let body = search_body(serde_json::json!({"filter": "ID EQ \"shared\""}));
    let response = root_post(&app, "", body, Some("corp")).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response_json(response).await["totalResults"], 4);

    // Index pagination: exact count/page.
    let body = search_body(serde_json::json!({"startIndex": 2, "count": 3}));
    let response = root_post(&app, "", body, Some("corp")).await;
    assert_eq!(response.status(), StatusCode::OK);
    let page = response_json(response).await;
    assert_eq!(page["totalResults"], 8);
    assert_eq!(page["startIndex"], 2);
    assert_eq!(page["itemsPerPage"], 3);
    let ids: Vec<(String, u8)> = page["Resources"]
        .as_array()
        .unwrap()
        .iter()
        .map(resource_key)
        .collect();
    assert_eq!(
        ids,
        vec![("shared".into(), 0), ("b1".into(), 1), ("shared".into(), 1)]
    );
    assert!(page.get("nextCursor").is_some());

    // A zero count reports the exact total without returning resources.
    let body = search_body(serde_json::json!({"count": 0}));
    let response = root_post(&app, "", body, Some("corp")).await;
    assert_eq!(response.status(), StatusCode::OK);
    let page = response_json(response).await;
    assert_eq!(page["totalResults"], 8);
    assert_eq!(page["startIndex"], 1);
    assert_eq!(page["itemsPerPage"], 0);
    assert_eq!(page["Resources"], serde_json::json!([]));

    // Cursor pagination follows RFC 9865 with exact count.
    let body = search_body(serde_json::json!({"count": 3}));
    let response = root_post(&app, "", body, Some("corp")).await;
    assert_eq!(response.status(), StatusCode::OK);
    let first = response_json(response).await;
    assert_eq!(first["totalResults"], 8);
    assert_eq!(first["itemsPerPage"], 3);
    let cursor = first["nextCursor"].as_str().expect("nextCursor").to_owned();
    let body = search_body(serde_json::json!({"cursor": cursor.clone(), "count": 3}));
    let response = root_post(&app, "", body, Some("corp")).await;
    assert_eq!(response.status(), StatusCode::OK);
    let second = response_json(response).await;
    assert_eq!(second["startIndex"], 4);
    assert_eq!(second["itemsPerPage"], 3);
    assert_eq!(
        second["Resources"]
            .as_array()
            .unwrap()
            .iter()
            .map(resource_key)
            .collect::<Vec<_>>(),
        vec![("shared".into(), 1), ("c1".into(), 2), ("shared".into(), 2)]
    );
    let cursor2 = second["nextCursor"]
        .as_str()
        .expect("nextCursor")
        .to_owned();
    let body = search_body(serde_json::json!({"cursor": cursor2, "count": 3}));
    let response = root_post(&app, "", body, Some("corp")).await;
    assert_eq!(response.status(), StatusCode::OK);
    let third = response_json(response).await;
    assert_eq!(third["startIndex"], 7);
    assert_eq!(third["itemsPerPage"], 2);
    assert!(third.get("nextCursor").is_none());
    // Cursor takes precedence over startIndex and requires the repeated count.
    let body = search_body(serde_json::json!({"cursor": cursor, "count": 3, "startIndex": 1}));
    let response = root_post(&app, "", body, Some("corp")).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response_json(response).await, second);
    for bad in [
        search_body(serde_json::json!({"cursor": cursor, "count": 2})),
        search_body(serde_json::json!({"cursor": cursor})),
        search_body(serde_json::json!({"cursor": "invalid", "count": 3})),
        search_body(serde_json::json!({"cursor": "", "count": 201})),
    ] {
        let response = root_post(&app, "", bad, Some("corp")).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }
    // Empty cursor starts cursor pagination.
    let body = search_body(serde_json::json!({"cursor": "", "count": 3}));
    let response = root_post(&app, "", body, Some("corp")).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response_json(response).await["Resources"],
        first["Resources"]
    );

    // Cursor scope binds resolved realm, raw filter, and normalized sort.
    let body = search_body(serde_json::json!({"count": 1}));
    let response = root_post(&app, "", body, Some("corp")).await;
    let scoped = response_json(response).await["nextCursor"]
        .as_str()
        .unwrap()
        .to_owned();
    // Other realm (even with the same cursor key) must not replay.
    let body = search_body(serde_json::json!({"cursor": scoped.clone(), "count": 1}));
    let response = root_post(&app, "", body, Some("other")).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    // Other filter must not replay.
    let body = search_body(
        serde_json::json!({"cursor": scoped.clone(), "count": 1, "filter": "id eq \"shared\""}),
    );
    let response = root_post(&app, "", body, Some("corp")).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    // Other sort must not replay.
    let body =
        search_body(serde_json::json!({"cursor": scoped.clone(), "count": 1, "sortBy": "id"}));
    let response = root_post(&app, "", body, Some("corp")).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    // Other collection must not replay: a Users cursor is not a Root cursor.
    let users_cursor = {
        let req = Request::builder()
            .method(Method::POST)
            .uri("/scim/v2/Users/.search?realm=corp")
            .header("Content-Type", "application/scim+json")
            .extension(qid_scim::ScimRequestContext {
                realm_id: "corp".into(),
            })
            .body(Body::from(
                serde_json::json!({"schemas": [SEARCH_SCHEMA], "count": 1}).to_string(),
            ))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        response_json(resp).await["nextCursor"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let body = search_body(serde_json::json!({"cursor": users_cursor, "count": 1}));
    let response = root_post(&app, "", body, Some("corp")).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    // Per-type projection: no over-return, id/schemas always kept.
    let body = search_body(serde_json::json!({"attributes": ["userName"]}));
    let response = root_post(&app, "", body, Some("corp")).await;
    assert_eq!(response.status(), StatusCode::OK);
    let page = response_json(response).await;
    for resource in page["Resources"].as_array().unwrap() {
        assert!(resource["id"].is_string());
        assert!(
            resource["schemas"]
                .as_array()
                .is_some_and(|s| !s.is_empty())
        );
        let (_, rank) = resource_key(resource);
        if rank == 0 {
            assert!(resource.get("userName").is_some(), "{resource}");
            assert!(resource.get("displayName").is_none());
        } else {
            assert!(resource.get("userName").is_none(), "{resource}");
        }
    }
    let body = search_body(serde_json::json!({"attributes": ["displayName"]}));
    let response = root_post(&app, "", body, Some("corp")).await;
    assert_eq!(response.status(), StatusCode::OK);
    let page = response_json(response).await;
    for resource in page["Resources"].as_array().unwrap() {
        let (_, rank) = resource_key(resource);
        if rank == 1 || rank == 2 {
            assert!(resource.get("displayName").is_some(), "{resource}");
        } else {
            assert!(resource.get("displayName").is_none(), "{resource}");
        }
    }
    let body = search_body(serde_json::json!({"excludedAttributes": ["displayName"]}));
    let response = root_post(&app, "", body, Some("corp")).await;
    assert_eq!(response.status(), StatusCode::OK);
    let page = response_json(response).await;
    for resource in page["Resources"].as_array().unwrap() {
        assert!(resource.get("displayName").is_none(), "{resource}");
        assert!(resource["id"].is_string());
    }
    // Auxiliary extensions follow selection.
    let body = search_body(serde_json::json!({"attributes": [DEVICE_METADATA_SCHEMA]}));
    let response = root_post(&app, "", body, Some("corp")).await;
    assert_eq!(response.status(), StatusCode::OK);
    let page = response_json(response).await;
    for resource in page["Resources"].as_array().unwrap() {
        let (_, rank) = resource_key(resource);
        if rank == 2 {
            assert!(resource[DEVICE_METADATA_SCHEMA].is_object(), "{resource}");
            assert!(
                resource["schemas"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|s| s == DEVICE_METADATA_SCHEMA)
            );
        } else {
            assert!(resource.get(DEVICE_METADATA_SCHEMA).is_none(), "{resource}");
        }
    }
    // Selecting/excluding the core Device schema must not select/exclude its
    // separate QID DeviceMetadata extension.
    let body = search_body(serde_json::json!({"attributes": [CORE_DEVICE_SCHEMA]}));
    let response = root_post(&app, "", body, Some("corp")).await;
    assert_eq!(response.status(), StatusCode::OK);
    let page = response_json(response).await;
    for resource in page["Resources"].as_array().unwrap() {
        if resource_key(resource).1 == 2 {
            assert!(resource.get("active").is_some(), "{resource}");
            assert!(resource.get("meta").is_some(), "{resource}");
            assert!(resource.get(DEVICE_METADATA_SCHEMA).is_none(), "{resource}");
        }
    }
    let body = search_body(serde_json::json!({"excludedAttributes": [CORE_DEVICE_SCHEMA]}));
    let response = root_post(&app, "", body, Some("corp")).await;
    assert_eq!(response.status(), StatusCode::OK);
    let page = response_json(response).await;
    for resource in page["Resources"].as_array().unwrap() {
        if resource_key(resource).1 == 2 {
            assert!(resource.get("active").is_none(), "{resource}");
            assert!(resource.get("meta").is_none(), "{resource}");
            assert!(resource[DEVICE_METADATA_SCHEMA].is_object(), "{resource}");
        }
    }
    let qualified_core = format!("{CORE_DEVICE_SCHEMA}:active");
    let body = search_body(serde_json::json!({"attributes": [qualified_core]}));
    let response = root_post(&app, "", body, Some("corp")).await;
    assert_eq!(response.status(), StatusCode::OK);
    let page = response_json(response).await;
    for resource in page["Resources"].as_array().unwrap() {
        if resource_key(resource).1 == 2 {
            assert_eq!(resource["active"], true, "{resource}");
            assert!(resource.get("displayName").is_none(), "{resource}");
            assert!(resource.get("meta").is_none(), "{resource}");
        }
    }
    let qualified = format!("{DEVICE_METADATA_SCHEMA}:manufacturer");
    let body = search_body(serde_json::json!({"attributes": [qualified.clone()]}));
    let response = root_post(&app, "", body, Some("corp")).await;
    assert_eq!(response.status(), StatusCode::OK);
    let page = response_json(response).await;
    for resource in page["Resources"].as_array().unwrap() {
        if resource_key(resource).1 == 2 {
            assert_eq!(
                resource[DEVICE_METADATA_SCHEMA],
                serde_json::json!({"manufacturer": "Acme"}),
                "{resource}"
            );
        }
    }
    let body = search_body(serde_json::json!({"excludedAttributes": [qualified]}));
    let response = root_post(&app, "", body, Some("corp")).await;
    assert_eq!(response.status(), StatusCode::OK);
    let page = response_json(response).await;
    for resource in page["Resources"].as_array().unwrap() {
        if resource_key(resource) == ("c1".to_string(), 2) {
            assert!(
                resource[DEVICE_METADATA_SCHEMA]
                    .get("manufacturer")
                    .is_none(),
                "{resource}"
            );
            assert!(
                resource[DEVICE_METADATA_SCHEMA].get("model").is_some(),
                "{resource}"
            );
        }
    }
    // Group member subattributes follow selection.
    let body = search_body(serde_json::json!({"attributes": ["members.value"]}));
    let response = root_post(&app, "", body, Some("corp")).await;
    assert_eq!(response.status(), StatusCode::OK);
    let page = response_json(response).await;
    for resource in page["Resources"].as_array().unwrap() {
        if resource_key(resource).1 == 1 {
            for member in resource["members"].as_array().unwrap() {
                assert!(member.get("value").is_some());
                assert!(member.get("type").is_none(), "{member}");
            }
        }
    }
    // EventSubscription bare and schema-qualified paths project the same field.
    let event_callback = format!("{EVENT_SUBSCRIPTION_SCHEMA}:callback");
    for path in ["callback".to_owned(), event_callback] {
        let body = search_body(serde_json::json!({"attributes": [path]}));
        let response = root_post(&app, "", body, Some("corp")).await;
        assert_eq!(response.status(), StatusCode::OK);
        let page = response_json(response).await;
        for resource in page["Resources"].as_array().unwrap() {
            if resource_key(resource).1 == 3 {
                assert!(resource.get("callback").is_some(), "{resource}");
                assert!(resource.get("eventTypes").is_none(), "{resource}");
            }
        }
    }
    let body = search_body(serde_json::json!({"attributes": [EVENT_SUBSCRIPTION_SCHEMA]}));
    let response = root_post(&app, "", body, Some("corp")).await;
    assert_eq!(response.status(), StatusCode::OK);
    let page = response_json(response).await;
    for resource in page["Resources"].as_array().unwrap() {
        if resource_key(resource).1 == 3 {
            assert_eq!(resource["callback"], "https://events.example.com/hook");
            assert_eq!(resource["eventTypes"], serde_json::json!(["user.created"]));
        }
    }

    // Malformed and unsupported requests are SCIM 400, never ignored.
    for bad in [
        serde_json::json!({"schemas": [], "filter": "id eq \"shared\""}),
        serde_json::json!({"schemas": ["urn:ietf:params:scim:api:messages:2.0:BulkRequest"]}),
        serde_json::json!({"schemas": [SEARCH_SCHEMA], "unknown": 1}),
        serde_json::json!({"schemas": [SEARCH_SCHEMA], "filter": 1}),
        serde_json::json!({"schemas": [SEARCH_SCHEMA], "count": "1"}),
        serde_json::json!({"schemas": [SEARCH_SCHEMA], "filter": "userName eq \"a\""}),
        serde_json::json!({"schemas": [SEARCH_SCHEMA], "filter": "id ne \"shared\""}),
        serde_json::json!({"schemas": [SEARCH_SCHEMA], "filter": "externalId ne \"shared\""}),
        serde_json::json!({"schemas": [SEARCH_SCHEMA], "filter": "externalId pr"}),
        serde_json::json!({"schemas": [SEARCH_SCHEMA], "filter": "id pr"}),
        serde_json::json!({"schemas": [SEARCH_SCHEMA], "filter": "id co \"s\""}),
        serde_json::json!({"schemas": [SEARCH_SCHEMA], "filter": "id eq true"}),
        serde_json::json!({"schemas": [SEARCH_SCHEMA], "filter": "externalId eq true"}),
        serde_json::json!({"schemas": [SEARCH_SCHEMA], "filter": "id eq shared"}),
        serde_json::json!({"schemas": [SEARCH_SCHEMA], "filter": "id eq \"a\" and id eq \"b\""}),
        serde_json::json!({"schemas": [SEARCH_SCHEMA], "sortBy": "userName"}),
        serde_json::json!({"schemas": [SEARCH_SCHEMA], "sortBy": "displayName"}),
        serde_json::json!({"schemas": [SEARCH_SCHEMA], "sortBy": "nope"}),
        serde_json::json!({"schemas": [SEARCH_SCHEMA], "sortOrder": "descending"}),
        serde_json::json!({"schemas": [SEARCH_SCHEMA], "sortBy": "id", "sortOrder": "sideways"}),
        serde_json::json!({"schemas": [SEARCH_SCHEMA], "sortOrder": "ascending"}),
        serde_json::json!({"schemas": [SEARCH_SCHEMA], "attributes": ["nope"]}),
        serde_json::json!({"schemas": [SEARCH_SCHEMA], "attributes": "userName"}),
        serde_json::json!({"schemas": [SEARCH_SCHEMA], "excludedAttributes": ["userName", "bogus"]}),
    ] {
        let response = root_post(&app, "", bad, Some("corp")).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "expected 400");
        let body = response_json(response).await;
        assert_eq!(
            body["schemas"],
            serde_json::json!(["urn:ietf:params:scim:api:messages:2.0:Error"])
        );
        assert_eq!(body["status"], "400");
    }
    // Malformed query and mismatched cursors are 400.
    let req = Request::builder()
        .method(Method::POST)
        .uri("/scim/v2/.search?realm=corp&bogus=1")
        .header("Content-Type", "application/scim+json")
        .extension(qid_scim::ScimRequestContext {
            realm_id: "corp".into(),
        })
        .body(Body::from(search_body(serde_json::json!({})).to_string()))
        .unwrap();
    let response = app.clone().oneshot(req).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let req = Request::builder()
        .method(Method::POST)
        .uri("/scim/v2/.search?cursor=aaa")
        .header("Content-Type", "application/scim+json")
        .extension(qid_scim::ScimRequestContext {
            realm_id: "corp".into(),
        })
        .body(Body::from(
            search_body(serde_json::json!({"cursor": "bbb"})).to_string(),
        ))
        .unwrap();
    let response = app.clone().oneshot(req).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    // Cross-realm isolation via the test context (no Bearer auth claimed).
    let response = root_post(&app, "", search_body(serde_json::json!({})), Some("corp")).await;
    assert_eq!(response_json(response).await["totalResults"], 8);
    let response = root_post(&app, "", search_body(serde_json::json!({})), Some("other")).await;
    assert_eq!(response.status(), StatusCode::OK);
    let page = response_json(response).await;
    assert_eq!(page["totalResults"], 2);
    // The context realm overrides the query realm.
    let response = root_post(
        &app,
        "realm=other",
        search_body(serde_json::json!({})),
        Some("corp"),
    )
    .await;
    assert_eq!(response_json(response).await["totalResults"], 8);
    // Without a context, the query realm selects the realm.
    let response = root_post(
        &app,
        "realm=other",
        search_body(serde_json::json!({})),
        None,
    )
    .await;
    assert_eq!(response_json(response).await["totalResults"], 2);
    // Realm-scoped id filtering does not leak across realms.
    let body = search_body(serde_json::json!({"filter": "id eq \"shared\""}));
    let response = root_post(&app, "", body, Some("other")).await;
    assert_eq!(response_json(response).await["totalResults"], 0);
}

#[tokio::test]
async fn file_root_search_serves_documented_subset() {
    let dir = std::env::temp_dir().join(format!("qid-root-{}", ulid::Ulid::new()));
    let path = dir.join("store.json");
    let repo = Arc::new(FileRepository::new(path.to_str().unwrap()).await.unwrap());
    repo.migrate().await.unwrap();
    assert_mixed_contract(repo.clone()).await;
    // Custom mount keeps resource-specific locations.
    let app =
        qid_scim::scim_routes_at("/provisioning/scim").with_state(scim_test_state(repo.clone()));
    let req = Request::builder()
        .method(Method::POST)
        .uri("/provisioning/scim/.search")
        .header("Content-Type", "application/scim+json")
        .extension(qid_scim::ScimRequestContext {
            realm_id: "corp".into(),
        })
        .body(Body::from(
            search_body(serde_json::json!({"filter": "id eq \"a1\""})).to_string(),
        ))
        .unwrap();
    let response = app.oneshot(req).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let page = response_json(response).await;
    assert_eq!(page["totalResults"], 1);
    assert_eq!(
        page["Resources"][0]["meta"]["location"],
        "/provisioning/scim/Users/a1"
    );
    drop(repo);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn sql_root_search_serves_documented_subset() {
    let fixture = SqliteTestDb::setup().await;
    assert_mixed_contract(fixture.repo.clone()).await;
    fixture.cleanup().await;
}

#[tokio::test]
async fn file_root_search_caps_over_cap_index_with_followable_cursor() {
    let dir = std::env::temp_dir().join(format!("qid-root-cap-{}", ulid::Ulid::new()));
    let path = dir.join("store.json");
    let repo = Arc::new(FileRepository::new(path.to_str().unwrap()).await.unwrap());
    repo.migrate().await.unwrap();
    assert_over_cap(repo).await;
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn sql_root_search_caps_over_cap_index_with_followable_cursor() {
    let fixture = SqliteTestDb::setup().await;
    assert_over_cap(fixture.repo.clone()).await;
    fixture.cleanup().await;
}

#[tokio::test]
async fn file_root_search_filters_external_id_across_types_and_pages() {
    let dir = std::env::temp_dir().join(format!("qid-root-external-{}", ulid::Ulid::new()));
    let path = dir.join("store.json");
    let repo = Arc::new(FileRepository::new(path.to_str().unwrap()).await.unwrap());
    repo.migrate().await.unwrap();
    assert_external_id_search(repo).await;
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn sql_root_search_filters_external_id_across_types_and_pages() {
    let fixture = SqliteTestDb::setup().await;
    assert_external_id_search(fixture.repo.clone()).await;
    fixture.cleanup().await;
}

async fn assert_external_id_search<R: Repository>(repo: Arc<R>) {
    seed_mixed(repo.as_ref()).await;
    repo.create_scim_group(&ScimGroup {
        id: "a-group".into(),
        realm_id: "corp".into(),
        external_id: Some("global".into()),
        display_name: "external group".into(),
        members_json: serde_json::json!([]),
    })
    .await
    .unwrap();
    repo.create_scim_device(&ScimDeviceRecord {
        id: "m-device".into(),
        realm_id: "corp".into(),
        active: true,
        external_id: Some("global".into()),
        display_name: Some("external device".into()),
        mud_url: None,
        manufacturer: None,
        model: None,
        os: None,
        os_version: None,
        last_seen: None,
    })
    .await
    .unwrap();
    repo.create_scim_user(&ScimUser {
        id: "z-user".into(),
        realm_id: "corp".into(),
        external_id: Some("global".into()),
        user_name: "external@example.test".into(),
        name_json: serde_json::json!({}),
        emails_json: serde_json::json!([]),
        enterprise_json: serde_json::json!({}),
        custom_attributes: Default::default(),
        directory_provider_id: None,
        deprovisioned_at: None,
        active: true,
    })
    .await
    .unwrap();
    let app = test_app(repo.clone());

    let filter = r#"externalId EQ "ext-shared""#;
    let response = root_post(
        &app,
        "",
        search_body(serde_json::json!({"filter": filter, "count": 1})),
        Some("corp"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let first = response_json(response).await;
    assert_eq!(first["totalResults"], 3);
    assert_eq!(first["Resources"][0]["id"], "shared");
    assert_eq!(first["Resources"][0]["externalId"], "ext-shared");
    assert!(first["schemas"].as_array().is_some());
    let cursor = first["nextCursor"]
        .as_str()
        .expect("next cursor")
        .to_owned();
    let response = root_post(
        &app,
        "",
        search_body(serde_json::json!({
            "filter": "externalId eq \"ext-shared\"",
            "cursor": cursor,
            "count": 1
        })),
        Some("corp"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(
        repo.delete_scim_user("shared", Some("corp"))
            .await
            .unwrap()
            .is_some()
    );

    let cursor = first["nextCursor"]
        .as_str()
        .expect("next cursor")
        .to_owned();
    let response = root_post(
        &app,
        "",
        search_body(serde_json::json!({"filter": filter, "cursor": cursor, "count": 1})),
        Some("corp"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let second = response_json(response).await;
    assert_eq!(second["totalResults"], 2);
    assert_eq!(resource_key(&second["Resources"][0]), ("shared".into(), 1));
    let cursor = second["nextCursor"]
        .as_str()
        .expect("third resource cursor")
        .to_owned();

    let response = root_post(
        &app,
        "",
        search_body(serde_json::json!({"filter": filter, "cursor": cursor, "count": 1})),
        Some("corp"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let third = response_json(response).await;
    assert_eq!(third["totalResults"], 2);
    assert_eq!(resource_key(&third["Resources"][0]), ("shared".into(), 2));
    assert!(third.get("nextCursor").is_none());

    // Global ID order differs from the default resource-type order.
    let global_filter = "externalID eq \"global\"";
    let response = root_post(
        &app,
        "",
        search_body(serde_json::json!({
            "filter": global_filter,
            "sortBy": "id",
            "count": 1
        })),
        Some("corp"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let global_first = response_json(response).await;
    assert_eq!(global_first["totalResults"], 3);
    assert_eq!(
        resource_key(&global_first["Resources"][0]),
        ("a-group".into(), 1)
    );
    let mut cursor = global_first["nextCursor"]
        .as_str()
        .expect("global cursor")
        .to_owned();
    for expected in [("m-device", 2), ("z-user", 0)] {
        let response = root_post(
            &app,
            "",
            search_body(serde_json::json!({
                "filter": global_filter,
                "sortBy": "id",
                "cursor": cursor,
                "count": 1
            })),
            Some("corp"),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let page = response_json(response).await;
        assert_eq!(
            resource_key(&page["Resources"][0]),
            (expected.0.into(), expected.1)
        );
        if expected.0 == "m-device" {
            cursor = page["nextCursor"]
                .as_str()
                .expect("last global cursor")
                .to_owned();
        } else {
            assert!(page.get("nextCursor").is_none());
        }
    }

    for value in ["EXT-SHARED", "unassigned"] {
        let response = root_post(
            &app,
            "",
            search_body(serde_json::json!({"filter": format!("externalId eq \"{value}\"")})),
            Some("corp"),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = response_json(response).await;
        assert_eq!(body["totalResults"], 0);
        assert!(body["Resources"].as_array().unwrap().is_empty());
    }
    let response = root_post(
        &app,
        "",
        search_body(serde_json::json!({"filter": filter})),
        Some("other"),
    )
    .await;
    assert_eq!(response_json(response).await["totalResults"], 2);
}

#[tokio::test]
async fn file_root_search_filters_resource_type() {
    let dir = std::env::temp_dir().join(format!("qid-root-type-{}", ulid::Ulid::new()));
    let path = dir.join("store.json");
    let repo = Arc::new(FileRepository::new(path.to_str().unwrap()).await.unwrap());
    repo.migrate().await.unwrap();
    assert_resource_type_search(repo).await;
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn sql_root_search_filters_resource_type() {
    let fixture = SqliteTestDb::setup().await;
    assert_resource_type_search(fixture.repo.clone()).await;
    fixture.cleanup().await;
}

async fn assert_resource_type_search<R: Repository>(repo: Arc<R>) {
    seed_mixed(repo.as_ref()).await;
    let app = test_app(repo.clone());

    // Each canonical value selects exactly its realm-local type in ID order.
    for (value, expected) in [
        ("User", vec![("a1", 0u8), ("shared", 0)]),
        ("Group", vec![("b1", 1), ("shared", 1)]),
        ("Device", vec![("c1", 2), ("shared", 2)]),
        ("EventSubscription", vec![("d1", 3), ("shared", 3)]),
    ] {
        let body =
            search_body(serde_json::json!({"filter": format!("meta.resourceType eq \"{value}\"")}));
        let response = root_post(&app, "", body, Some("corp")).await;
        assert_eq!(response.status(), StatusCode::OK, "{value}");
        let page = response_json(response).await;
        assert_eq!(page["totalResults"], 2, "{value}");
        assert_eq!(
            page["Resources"]
                .as_array()
                .unwrap()
                .iter()
                .map(resource_key)
                .collect::<Vec<_>>(),
            expected
                .into_iter()
                .map(|(id, rank)| (id.to_owned(), rank))
                .collect::<Vec<_>>(),
            "{value}"
        );
    }
    // Attribute name and operator are case-insensitive; the value is exact.
    for filter in [
        "META.RESOURCETYPE EQ \"Group\"".to_owned(),
        "meta.resourcetype eq \"Group\"".to_owned(),
    ] {
        let body = search_body(serde_json::json!({"filter": filter}));
        let response = root_post(&app, "", body, Some("corp")).await;
        assert_eq!(response.status(), StatusCode::OK, "{filter}");
        assert_eq!(response_json(response).await["totalResults"], 2, "{filter}");
    }
    // Unknown quoted values match nothing instead of failing.
    for value in ["user", "USER", "Bogus", "", "Users"] {
        let body =
            search_body(serde_json::json!({"filter": format!("meta.resourceType eq \"{value}\"")}));
        let response = root_post(&app, "", body, Some("corp")).await;
        assert_eq!(response.status(), StatusCode::OK, "{value}");
        let page = response_json(response).await;
        assert_eq!(page["totalResults"], 0, "{value}");
        assert_eq!(page["Resources"], serde_json::json!([]), "{value}");
        assert!(page.get("nextCursor").is_none(), "{value}");
    }

    // Unknown-type index pagination still reports the exact zero total.
    let body = search_body(serde_json::json!({
        "filter": "meta.resourceType eq \"Bogus\"",
        "startIndex": 2,
        "count": 5,
    }));
    let response = root_post(&app, "", body, Some("corp")).await;
    assert_eq!(response.status(), StatusCode::OK);
    let page = response_json(response).await;
    assert_eq!(page["totalResults"], 0);
    assert_eq!(page["Resources"], serde_json::json!([]));

    // Index pagination slices the selected type.
    let body = search_body(serde_json::json!({
        "filter": "meta.resourceType eq \"Device\"",
        "startIndex": 2,
        "count": 1,
    }));
    let response = root_post(&app, "", body, Some("corp")).await;
    assert_eq!(response.status(), StatusCode::OK);
    let page = response_json(response).await;
    assert_eq!(page["totalResults"], 2);
    assert_eq!(page["startIndex"], 2);
    assert_eq!(page["itemsPerPage"], 1);
    assert_eq!(page["Resources"][0]["id"], "shared");

    // Type-then-ID cursor continuation stays inside the selected type.
    let body = search_body(serde_json::json!({
        "filter": "meta.resourceType eq \"User\"",
        "count": 1,
    }));
    let response = root_post(&app, "", body, Some("corp")).await;
    assert_eq!(response.status(), StatusCode::OK);
    let first = response_json(response).await;
    assert_eq!(first["totalResults"], 2);
    assert_eq!(first["Resources"][0]["id"], "a1");
    let cursor = first["nextCursor"].as_str().expect("nextCursor").to_owned();
    let body = search_body(serde_json::json!({
        "filter": "meta.resourceType eq \"User\"",
        "cursor": cursor,
        "count": 1,
    }));
    let response = root_post(&app, "", body, Some("corp")).await;
    assert_eq!(response.status(), StatusCode::OK);
    let second = response_json(response).await;
    assert_eq!(second["totalResults"], 2);
    assert_eq!(second["Resources"][0]["id"], "shared");
    assert!(second.get("nextCursor").is_none());

    // Global-ID order keeps the single-type ascending order across cursors.
    let body = search_body(serde_json::json!({
        "filter": "meta.resourceType eq \"Device\"",
        "sortBy": "id",
        "count": 1,
    }));
    let response = root_post(&app, "", body, Some("corp")).await;
    assert_eq!(response.status(), StatusCode::OK);
    let first = response_json(response).await;
    assert_eq!(first["Resources"][0]["id"], "c1");
    let cursor = first["nextCursor"].as_str().expect("nextCursor").to_owned();
    let body = search_body(serde_json::json!({
        "filter": "meta.resourceType eq \"Device\"",
        "sortBy": "id",
        "cursor": cursor,
        "count": 1,
    }));
    let response = root_post(&app, "", body, Some("corp")).await;
    assert_eq!(response.status(), StatusCode::OK);
    let second = response_json(response).await;
    assert_eq!(second["Resources"][0]["id"], "shared");
    assert!(second.get("nextCursor").is_none());

    // Cursor scope binds the raw type filter: a User cursor never replays as Device.
    let body = search_body(serde_json::json!({
        "filter": "meta.resourceType eq \"User\"",
        "count": 1,
    }));
    let response = root_post(&app, "", body, Some("corp")).await;
    let scoped = response_json(response).await["nextCursor"]
        .as_str()
        .unwrap()
        .to_owned();
    let body = search_body(serde_json::json!({
        "filter": "meta.resourceType eq \"Device\"",
        "cursor": scoped,
        "count": 1,
    }));
    let response = root_post(&app, "", body, Some("corp")).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    // Realm isolation follows the resolved realm.
    for (realm, value, expected) in [
        ("other", "User", 1),
        ("other", "Device", 1),
        ("other", "Group", 0),
        ("other", "EventSubscription", 0),
        ("other", "Bogus", 0),
        ("corp", "EventSubscription", 2),
    ] {
        let body =
            search_body(serde_json::json!({"filter": format!("meta.resourceType eq \"{value}\"")}));
        let response = root_post(&app, "", body, Some(realm)).await;
        assert_eq!(response.status(), StatusCode::OK, "{realm} {value}");
        assert_eq!(
            response_json(response).await["totalResults"],
            expected,
            "{realm} {value}"
        );
    }

    for (filter, rank) in [
        (r#"meta.resourceType eq "User" and id eq "shared""#, 0),
        (
            r#"ID Eq "shared" AnD META.RESOURCETYPE eq "EventSubscription""#,
            3,
        ),
        (
            r#"EXTERNALID EQ "ext-shared" AND meta.resourceType eq "Device""#,
            2,
        ),
        (
            r#"meta.resourceType eq "Group" and externalId eq "ext-shared""#,
            1,
        ),
    ] {
        let body = search_body(serde_json::json!({"filter":filter}));
        let response = root_post(&app, "", body, Some("corp")).await;
        assert_eq!(response.status(), StatusCode::OK, "{filter}");
        let page = response_json(response).await;
        assert_eq!(page["totalResults"], 1);
        assert_eq!(resource_key(&page["Resources"][0]), ("shared".into(), rank));
    }
    for filter in [
        r#"meta.resourceType eq "user" and id eq "shared""#,
        r#"meta.resourceType eq "User" and id eq "SHARED""#,
        r#"meta.resourceType eq "EventSubscription" and externalId eq "ext-shared""#,
    ] {
        let body = search_body(serde_json::json!({"filter":filter}));
        let response = root_post(&app, "", body, Some("corp")).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response_json(response).await["totalResults"], 0);
    }

    for id in ["one", "two"] {
        repo.create_scim_group(&ScimGroup {
            id: id.into(),
            realm_id: "corp".into(),
            display_name: id.into(),
            external_id: Some("é \" and or".into()),
            members_json: serde_json::json!([]),
        })
        .await
        .unwrap();
    }
    let filter = r#"externalId eq "é \" and or" and meta.resourceType eq "Group""#;
    let mut body = search_body(
        serde_json::json!({"filter":filter, "sortBy":"id", "sortOrder":"descending", "count":1}),
    );
    let first = response_json(root_post(&app, "", body.clone(), Some("corp")).await).await;
    assert_eq!(first["totalResults"], 2);
    assert_eq!(first["Resources"][0]["id"], "two");
    body["cursor"] = first["nextCursor"].clone();
    let second = response_json(root_post(&app, "", body.clone(), Some("corp")).await).await;
    assert_eq!(second["Resources"][0]["id"], "one");
    body["filter"] = filter.replace("Group", "Device").into();
    assert_eq!(
        root_post(&app, "", body, Some("corp")).await.status(),
        StatusCode::BAD_REQUEST
    );

    // The narrow grammar still rejects non-equality and mistyped predicates.
    for bad in [
        r#"meta.resourceType eq true"#,
        r#"meta.resourceType ne "User""#,
        r#"resourceType eq "User""#,
        "meta.resourceType pr",
        r#"meta.resourceType eq "User" or id eq "a1""#,
        r#"meta.resourceType eq "User" and id ne "a1""#,
        r#"meta.resourceType eq "User" and id eq true"#,
        r#"meta.resourceType eq "User" and meta.resourceType eq "User""#,
        r#"id eq "a1" and externalId eq "a1""#,
        r#"meta.resourceType eq "User" and id eq "a1" and id eq "a1""#,
        &format!(
            r#"meta.resourceType eq "User" and id eq "{}""#,
            "x".repeat(2020)
        ),
    ] {
        let body = search_body(serde_json::json!({"filter":bad}));
        let response = root_post(&app, "", body, Some("corp")).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            response_json(response).await["scimType"],
            "invalidFilter",
            "{bad}"
        );
    }
}

#[tokio::test]
async fn file_root_search_cursor_survives_deletions_before_anchor() {
    let dir = std::env::temp_dir().join(format!("qid-root-mutation-{}", ulid::Ulid::new()));
    let path = dir.join("store.json");
    let repo = Arc::new(FileRepository::new(path.to_str().unwrap()).await.unwrap());
    repo.migrate().await.unwrap();
    assert_cursor_after_deletion(repo).await;
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn sql_root_search_cursor_survives_deletions_before_anchor() {
    let fixture = SqliteTestDb::setup().await;
    assert_cursor_after_deletion(fixture.repo.clone()).await;
    fixture.cleanup().await;
}

async fn assert_cursor_after_deletion<R: Repository>(repo: Arc<R>) {
    use qid_core::tenant::{RealmId, TenantId};
    repo.create_realm(
        &TenantId::from("tenant"),
        &RealmId::from("corp"),
        "https://corp.example.com",
        None,
    )
    .await
    .unwrap();
    for id in ["a", "b", "c", "d", "e"] {
        repo.create_scim_user(&ScimUser {
            id: id.to_owned(),
            realm_id: "corp".into(),
            external_id: None,
            user_name: format!("{id}@example.test"),
            name_json: serde_json::json!({}),
            emails_json: serde_json::json!([]),
            enterprise_json: serde_json::json!({}),
            custom_attributes: Default::default(),
            directory_provider_id: None,
            deprovisioned_at: None,
            active: true,
        })
        .await
        .unwrap();
    }
    let app = test_app(repo.clone());
    let response = root_post(
        &app,
        "",
        search_body(serde_json::json!({"count": 2})),
        Some("corp"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let first = response_json(response).await;
    assert_eq!(
        first["Resources"]
            .as_array()
            .unwrap()
            .iter()
            .map(|resource| resource["id"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["a", "b"]
    );
    let cursor = first["nextCursor"].as_str().expect("nextCursor").to_owned();

    for id in ["a", "b"] {
        repo.delete_scim_user(id, Some("corp")).await.unwrap();
    }
    let response = root_post(
        &app,
        "",
        search_body(serde_json::json!({"cursor": cursor, "count": 2})),
        Some("corp"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let second = response_json(response).await;
    assert_eq!(second["totalResults"], 3);
    assert_eq!(
        second["Resources"]
            .as_array()
            .unwrap()
            .iter()
            .map(|resource| resource["id"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["c", "d"]
    );
    let cursor = second["nextCursor"]
        .as_str()
        .expect("remaining resource has nextCursor")
        .to_owned();

    let response = root_post(
        &app,
        "",
        search_body(serde_json::json!({"cursor": cursor, "count": 2})),
        Some("corp"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let last = response_json(response).await;
    assert_eq!(
        last["Resources"]
            .as_array()
            .unwrap()
            .iter()
            .map(|resource| resource["id"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["e"]
    );
    assert!(last.get("nextCursor").is_none());
}

async fn assert_over_cap<R: Repository>(repo: Arc<R>) {
    use qid_core::tenant::{RealmId, TenantId};
    repo.create_realm(
        &TenantId::from("tenant"),
        &RealmId::from("corp"),
        "https://corp.example.com",
        None,
    )
    .await
    .unwrap();
    for index in 0..201 {
        repo.create_scim_user(&ScimUser {
            id: format!("over-{index:03}"),
            realm_id: "corp".into(),
            external_id: None,
            user_name: format!("over-{index:03}@example.test"),
            name_json: serde_json::json!({}),
            emails_json: serde_json::json!([]),
            enterprise_json: serde_json::json!({}),
            custom_attributes: Default::default(),
            directory_provider_id: None,
            deprovisioned_at: None,
            active: true,
        })
        .await
        .unwrap();
    }
    let app = test_app(repo);
    let body = search_body(serde_json::json!({"count": 1000}));
    let response = root_post(&app, "", body, Some("corp")).await;
    assert_eq!(response.status(), StatusCode::OK);
    let first = response_json(response).await;
    assert_eq!(first["totalResults"], 201);
    assert_eq!(first["itemsPerPage"], 200);
    let cursor = first["nextCursor"].as_str().expect("nextCursor").to_owned();
    let body = search_body(serde_json::json!({"cursor": cursor, "count": 1000}));
    let response = root_post(&app, "", body, Some("corp")).await;
    assert_eq!(response.status(), StatusCode::OK);
    let second = response_json(response).await;
    assert_eq!(second["startIndex"], 201);
    assert_eq!(second["itemsPerPage"], 1);
    assert!(second.get("nextCursor").is_none());
}
