#![cfg(test)]

use axum::{
    Router,
    body::Body,
    http::{
        Method, Request, StatusCode,
        header::{
            ACCEPT, ALLOW, CONTENT_LOCATION, CONTENT_TYPE, ETAG, IF_MATCH, IF_NONE_MATCH, LOCATION,
            VARY,
        },
    },
};
use http_body_util::BodyExt;
use qid_core::models::{AccessToken, Session, User};
use qid_core::{state::SharedState, test_helpers};
use qid_crypto::LocalSigner;
use qid_storage::prelude::*;
use qid_storage::{FileRepository, SqlRepository};
use std::{path::PathBuf, sync::Arc};
use tower::ServiceExt;

const ENTERPRISE_USER_SCHEMA: &str = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User";
const CORE_USER_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
const CORE_GROUP_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:Group";
const CORE_DEVICE_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:Device";
const BULK_REQUEST_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:BulkRequest";
const PATCH_OP_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:PatchOp";
const DEVICE_EXTENSION_SCHEMA: &str = "https://github.com/t-koba/qid/scim/schemas/DeviceMetadata";
const EVENT_SUBSCRIPTION_SCHEMA: &str =
    "https://github.com/t-koba/qid/scim/schemas/EventSubscription";

static SQL_SCHEMA_TEMPLATE: tokio::sync::OnceCell<Vec<u8>> = tokio::sync::OnceCell::const_new();

async fn sql_schema_template() -> &'static [u8] {
    SQL_SCHEMA_TEMPLATE
        .get_or_init(|| async {
            let dir = std::env::temp_dir().join(format!("qid-scim-schema-{}", ulid::Ulid::new()));
            std::fs::create_dir_all(&dir).expect("create SCIM SQL schema template directory");
            let path = dir.join("schema.db");
            let repo = SqlRepository::connect(&format!("sqlite:{}", path.display()))
                .await
                .expect("connect SCIM SQL schema template");
            repo.migrate()
                .await
                .expect("migrate SCIM SQL schema template");
            repo.close().await;
            for suffix in ["-wal", "-shm", "-journal"] {
                let mut sidecar = path.as_os_str().to_os_string();
                sidecar.push(suffix);
                assert!(
                    !PathBuf::from(sidecar).exists(),
                    "SCIM schema template retained a SQLite sidecar"
                );
            }
            let bytes = std::fs::read(&path).expect("read migrated SCIM SQL schema template");
            std::fs::remove_dir_all(&dir).expect("remove SCIM SQL schema template directory");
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
        let dir = std::env::temp_dir().join(format!("qid-scim-sql-{}", ulid::Ulid::new()));
        std::fs::create_dir_all(&dir).expect("create SCIM SQL test directory");
        let path = dir.join("store.db");
        std::fs::write(&path, sql_schema_template().await)
            .expect("copy migrated SCIM SQL schema into isolated test database");
        let repo = Arc::new(
            SqlRepository::connect(&format!("sqlite:{}", path.display()))
                .await
                .expect("connect isolated SCIM SQL test database"),
        );
        Self { repo, dir }
    }

    async fn cleanup(self) {
        let Self { repo, dir } = self;
        let repo = Arc::try_unwrap(repo).expect("SCIM SQL test repository still has live owners");
        repo.close().await;
        std::fs::remove_dir_all(&dir).expect("remove SCIM SQL test database directory");
    }
}

async fn setup() -> Router {
    setup_with_store().await.0
}

async fn setup_with_store() -> (Router, Arc<FileRepository>, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!("qid-scim-{}", ulid::Ulid::new()));
    let path = dir.join("store.json");
    let repo = Arc::new(FileRepository::new(path.to_str().unwrap()).await.unwrap());
    repo.migrate().await.unwrap();
    (test_app(repo.clone()), repo, path)
}

fn custom_schema(
    id: &str,
    name: &str,
    attribute: &str,
) -> qid_core::config::CustomScimSchemaConfig {
    qid_core::config::CustomScimSchemaConfig {
        id: id.to_string(),
        storage_key: None,
        name: name.to_string(),
        description: format!("{name} description"),
        attributes: vec![qid_core::config::CustomScimAttributeConfig {
            name: attribute.to_string(),
            r#type: "string".to_string(),
            multi_valued: false,
            required: false,
            case_exact: false,
            mutability: "readWrite".to_string(),
            returned: "default".to_string(),
        }],
    }
}

fn search_projection_schema() -> qid_core::config::CustomScimSchemaConfig {
    let mut schema = custom_schema(CUSTOM_URN, "Profile", "label");
    schema.attributes[0].required = true;
    for (name, ty, mutability, returned) in [
        ("enabled", "boolean", "", "always"),
        ("memo", "string", "", "request"),
        ("secret", "string", "writeOnly", ""),
    ] {
        schema
            .attributes
            .push(qid_core::config::CustomScimAttributeConfig {
                name: name.into(),
                r#type: ty.into(),
                multi_valued: false,
                required: false,
                case_exact: false,
                mutability: mutability.into(),
                returned: returned.into(),
            });
    }
    schema
}

fn scim_test_config() -> qid_core::config::QidConfig {
    let mut config = test_helpers::test_config();
    config.realms[0].id = "corp".to_string();
    config.realms[0].protocols.scim.cursor_secret =
        Some("0123456789abcdef0123456789abcdef".to_string());
    config.realms[0].protocols.scim.event_callback_allowed_hosts =
        vec!["events.example.com".into()];
    // Both realms intentionally use the same key to exercise cursor scope binding.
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

async fn assert_scim_backend_error_response(
    response: axum::response::Response,
    expected_status: StatusCode,
    expected_detail: &str,
) {
    assert_eq!(response.status(), expected_status);
    let body = response_json(response).await;
    assert_eq!(
        body["schemas"],
        serde_json::json!(["urn:ietf:params:scim:api:messages:2.0:Error"])
    );
    assert_eq!(body["status"], expected_status.as_str());
    assert_eq!(body["detail"], expected_detail);
    assert!(body.get("error").is_none());
    assert!(!body.to_string().contains("no such table"));
    assert!(!body.to_string().contains("fault-injected backend secret"));
}

fn assert_scim_error_body(body: &serde_json::Value, expected_detail: Option<&str>) {
    use serde_json::json;

    assert_eq!(
        body["schemas"],
        json!(["urn:ietf:params:scim:api:messages:2.0:Error"])
    );
    assert_eq!(body["status"], "400");
    let detail = body["detail"].as_str().expect("SCIM Error detail");
    assert!(!detail.is_empty());
    if let Some(expected_detail) = expected_detail {
        assert_eq!(detail, expected_detail);
    }
}

async fn assert_scim_not_found_response(response: axum::response::Response, requested_id: &str) {
    use serde_json::json;

    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    let body = response_json(response).await;
    assert_eq!(
        body["schemas"],
        json!(["urn:ietf:params:scim:api:messages:2.0:Error"])
    );
    assert_eq!(body["status"], "404");
    assert_eq!(body["detail"], "SCIM resource not found");
    assert!(!body["detail"].as_str().unwrap().contains(requested_id));
    assert!(body.get("scimType").is_none());
    assert!(body.get("error").is_none());
}

async fn assert_scim_bad_request(
    response: axum::response::Response,
    expected_detail: Option<&str>,
) {
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = response_json(response).await;
    assert_scim_error_body(&body, expected_detail);
}

async fn assert_scim_uniqueness_conflict(
    response: axum::response::Response,
    expected_detail: &str,
) {
    use serde_json::json;

    assert_eq!(response.status(), StatusCode::CONFLICT);
    let body = response_json(response).await;
    assert_eq!(
        body["schemas"],
        json!(["urn:ietf:params:scim:api:messages:2.0:Error"])
    );
    assert_eq!(body["status"], "409");
    assert_eq!(body["scimType"], "uniqueness");
    assert_eq!(body["detail"], expected_detail);
    assert!(body.get("error").is_none());
}

#[tokio::test]
async fn scim_discovery_negotiates_response_media_type() {
    let app = setup().await;
    let scim = "application/scim+json";
    let json = "application/json";
    let mut default_body = None;
    for (accept, expected) in [
        (&[][..], scim),
        (&["*/*"], scim),
        (&["application/*"], scim),
        (&[scim], scim),
        (&["Application/JSON"], json),
        (&["application/json, */*"], json),
        (
            &["application/json;q=0.701", "application/scim+json;q=0.700"],
            json,
        ),
        (
            &["application/json;q=0.3, application/scim+json;q=0.6"],
            scim,
        ),
        (
            &["application/scim+json;q=0, application/*;q=0.5, */*"],
            json,
        ),
        (&["application/*;q=0, application/json;q=0.1"], json),
    ] {
        let mut request = Request::builder().uri("/scim/v2/ServiceProviderConfig");
        for value in accept {
            request = request.header(ACCEPT, *value);
        }
        let response = app
            .clone()
            .oneshot(request.body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK, "{accept:?}");
        assert_eq!(response.headers()[CONTENT_TYPE], expected, "{accept:?}");
        assert_eq!(response.headers()[VARY], "Accept");
        let body = response_json(response).await;
        assert_eq!(
            body["schemas"][0],
            "urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"
        );
        assert_eq!(default_body.get_or_insert_with(|| body.clone()), &body);
    }
}

#[tokio::test]
async fn scim_negotiates_error_responses() {
    let app = setup().await;
    for (method, path, accept, status, content_type) in [
        (
            Method::GET,
            "Users/missing",
            None,
            StatusCode::NOT_FOUND,
            "application/scim+json",
        ),
        (
            Method::POST,
            "Users",
            Some("application/json"),
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "application/json",
        ),
        (
            Method::GET,
            "Schemas",
            Some("text/html"),
            StatusCode::NOT_ACCEPTABLE,
            "application/scim+json",
        ),
        (
            Method::GET,
            "Schemas",
            Some("application/json;q=0, application/*;q=0, */*"),
            StatusCode::NOT_ACCEPTABLE,
            "application/scim+json",
        ),
        (
            Method::GET,
            "Schemas",
            Some(r#"text/html;note=",application/json,""#),
            StatusCode::NOT_ACCEPTABLE,
            "application/scim+json",
        ),
    ] {
        let mut request = Request::builder()
            .method(method)
            .uri(format!("/scim/v2/{path}"));
        if let Some(accept) = accept {
            request = request.header(ACCEPT, accept);
        }
        let response = app
            .clone()
            .oneshot(request.body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), status, "{path}, {accept:?}");
        assert_eq!(response.headers()[CONTENT_TYPE], content_type);
        let body = response_json(response).await;
        assert_eq!(
            body["schemas"],
            serde_json::json!(["urn:ietf:params:scim:api:messages:2.0:Error"])
        );
        assert_eq!(body["status"], status.as_str());
        assert!(
            body["detail"]
                .as_str()
                .is_some_and(|detail| !detail.is_empty())
        );
    }
}

#[tokio::test]
async fn scim_user_can_be_created_read_patched_and_deleted() {
    let app = setup().await;
    let create_request = |accept| {
        Request::builder()
        .method(Method::POST)
        .uri("/scim/v2/Users")
        .header(CONTENT_TYPE, "application/json")
        .header(ACCEPT, accept)
        .body(Body::from(
            r#"{"realm":"corp","externalId":"hr-1","userName":"alice@example.com","name":{"givenName":"Alice"},"emails":[{"value":"alice@example.com"}],"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User":{"department":"Engineering","employeeNumber":"E123"},"active":true}"#,
        ))
        .unwrap()
    };
    let rejected = app
        .clone()
        .oneshot(create_request("text/html"))
        .await
        .unwrap();
    assert_eq!(rejected.status(), StatusCode::NOT_ACCEPTABLE);
    // A rejected write must not reserve the username or external ID.
    let create_response = app
        .clone()
        .oneshot(create_request("application/json"))
        .await
        .unwrap();
    assert_eq!(create_response.status(), StatusCode::CREATED);
    assert_eq!(create_response.headers()[CONTENT_TYPE], "application/json");
    let create_etag = create_response.headers()[ETAG].clone();
    let created = response_json(create_response).await;
    let id = created["id"].as_str().unwrap();
    let created_version = created["meta"]["version"].as_str().unwrap().to_string();
    assert_eq!(create_etag, created_version.as_str());
    assert!(
        created["schemas"]
            .as_array()
            .unwrap()
            .contains(&serde_json::Value::String(
                ENTERPRISE_USER_SCHEMA.to_string()
            ))
    );
    assert_eq!(created[ENTERPRISE_USER_SCHEMA]["department"], "Engineering");

    let get_request = Request::builder()
        .method(Method::GET)
        .uri(format!("/scim/v2/Users/{id}"))
        .body(Body::empty())
        .unwrap();
    let get_response = app.clone().oneshot(get_request).await.unwrap();
    assert_eq!(get_response.status(), StatusCode::OK);
    let get_etag = get_response.headers().get(ETAG).unwrap().to_str().unwrap();
    assert_eq!(get_etag, created_version);

    let patch_request = Request::builder()
        .method(Method::PATCH)
        .uri(format!("/scim/v2/Users/{id}"))
        .header("Content-Type", "application/json")
        .header(IF_MATCH, created_version.as_str())
        .body(Body::from(
            r#"{"Operations":[{"op":"replace","path":"active","value":false},{"op":"replace","path":"userName","value":"alice2@example.com"},{"op":"replace","path":"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:department","value":"Platform"}]}"#,
        ))
        .unwrap();
    let patch_response = app.clone().oneshot(patch_request).await.unwrap();
    assert_eq!(patch_response.status(), StatusCode::OK);
    let patched = response_json(patch_response).await;
    assert_eq!(patched["userName"], "alice2@example.com");
    assert_eq!(patched["active"], false);
    assert_eq!(patched[ENTERPRISE_USER_SCHEMA]["department"], "Platform");
    assert_eq!(patched[ENTERPRISE_USER_SCHEMA]["employeeNumber"], "E123");
    let patched_version = patched["meta"]["version"].as_str().unwrap();
    assert_ne!(patched_version, created_version);

    let stale_patch_request = Request::builder()
        .method(Method::PATCH)
        .uri(format!("/scim/v2/Users/{id}"))
        .header("Content-Type", "application/json")
        .header(IF_MATCH, created_version.as_str())
        .body(Body::from(
            r#"{"Operations":[{"op":"replace","path":"active","value":true}]}"#,
        ))
        .unwrap();
    let stale_patch_response = app.clone().oneshot(stale_patch_request).await.unwrap();
    assert_eq!(
        stale_patch_response.status(),
        StatusCode::PRECONDITION_FAILED
    );

    // A stale conditional delete must not remove the resource.
    let stale_delete_request = Request::builder()
        .method(Method::DELETE)
        .uri(format!("/scim/v2/Users/{id}"))
        .header(IF_MATCH, created_version.as_str())
        .body(Body::empty())
        .unwrap();
    let stale_delete_response = app.clone().oneshot(stale_delete_request).await.unwrap();
    assert_eq!(
        stale_delete_response.status(),
        StatusCode::PRECONDITION_FAILED
    );

    let still_present_request = Request::builder()
        .method(Method::GET)
        .uri(format!("/scim/v2/Users/{id}"))
        .body(Body::empty())
        .unwrap();
    let still_present_response = app.clone().oneshot(still_present_request).await.unwrap();
    assert_eq!(still_present_response.status(), StatusCode::OK);

    // Explicit `hard_delete=false` keeps the qid-specific soft-deprovision behavior:
    // the resource stays readable as inactive.
    let soft_delete_request = Request::builder()
        .method(Method::DELETE)
        .uri(format!("/scim/v2/Users/{id}?hard_delete=false"))
        .header(IF_MATCH, patched_version)
        .header(ACCEPT, "text/html")
        .body(Body::empty())
        .unwrap();
    let soft_delete_response = app.clone().oneshot(soft_delete_request).await.unwrap();
    assert_eq!(soft_delete_response.status(), StatusCode::NO_CONTENT);
    assert!(!soft_delete_response.headers().contains_key(CONTENT_TYPE));
    assert!(
        soft_delete_response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .is_empty()
    );

    let soft_deleted_request = Request::builder()
        .method(Method::GET)
        .uri(format!("/scim/v2/Users/{id}"))
        .body(Body::empty())
        .unwrap();
    let soft_deleted_response = app.clone().oneshot(soft_deleted_request).await.unwrap();
    assert_eq!(soft_deleted_response.status(), StatusCode::OK);
    let soft_deleted = response_json(soft_deleted_response).await;
    assert_eq!(soft_deleted["active"], false);
    let soft_deleted_version = soft_deleted["meta"]["version"].as_str().unwrap();

    for (malformed_query, detail) in [
        (
            "hard_delete%5B%5D=true",
            "malformed hard_delete query parameter",
        ),
        (
            "hard_delete.foo=true",
            "malformed hard_delete query parameter",
        ),
        (
            "hard_delete%5D=true",
            "malformed hard_delete query parameter",
        ),
        (
            "hard_delete=maybe",
            "hard_delete query parameter must be true or false",
        ),
        (
            "hard_delete=true&hard_delete=false",
            "hard_delete query parameter must appear once",
        ),
    ] {
        let malformed_request = Request::builder()
            .method(Method::DELETE)
            .uri(format!("/scim/v2/Users/{id}?{malformed_query}"))
            .header(IF_MATCH, soft_deleted_version)
            .body(Body::empty())
            .unwrap();
        let malformed_response = app.clone().oneshot(malformed_request).await.unwrap();
        assert_scim_bad_request(malformed_response, Some(detail)).await;
    }

    let unchanged_request = Request::builder()
        .method(Method::GET)
        .uri(format!("/scim/v2/Users/{id}"))
        .body(Body::empty())
        .unwrap();
    let unchanged_response = app.clone().oneshot(unchanged_request).await.unwrap();
    assert_eq!(unchanged_response.status(), StatusCode::OK);
    let unchanged = response_json(unchanged_response).await;
    assert_eq!(unchanged["active"], false);
    assert_eq!(unchanged["meta"]["version"], soft_deleted_version);

    // A stale conditional hard delete must not remove the soft-deleted row.
    // `created_version` is genuinely stale: the later PATCH changed `userName`.
    let stale_hard_delete_request = Request::builder()
        .method(Method::DELETE)
        .uri(format!("/scim/v2/Users/{id}?hard_delete=true"))
        .header(IF_MATCH, created_version.as_str())
        .body(Body::empty())
        .unwrap();
    let stale_hard_delete_response = app
        .clone()
        .oneshot(stale_hard_delete_request)
        .await
        .unwrap();
    assert_eq!(
        stale_hard_delete_response.status(),
        StatusCode::PRECONDITION_FAILED
    );

    // Plain DELETE removes the SCIM resource by default.
    let default_delete_request = Request::builder()
        .method(Method::DELETE)
        .uri(format!("/scim/v2/Users/{id}?trace=kept"))
        .header(IF_MATCH, soft_deleted_version)
        .body(Body::empty())
        .unwrap();
    let default_delete_response = app.clone().oneshot(default_delete_request).await.unwrap();
    assert_eq!(default_delete_response.status(), StatusCode::NO_CONTENT);

    // Explicit `hard_delete=true` still hard-deletes.
    let second_create_request = Request::builder()
        .method(Method::POST)
        .uri("/scim/v2/Users")
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"realm":"corp","userName":"alice-hard@example.com","active":true}"#,
        ))
        .unwrap();
    let second_create_response = app.clone().oneshot(second_create_request).await.unwrap();
    assert_eq!(second_create_response.status(), StatusCode::CREATED);
    let second_created = response_json(second_create_response).await;
    let second_id = second_created["id"].as_str().unwrap();
    let second_version = second_created["meta"]["version"].as_str().unwrap();
    let hard_delete_request = Request::builder()
        .method(Method::DELETE)
        .uri(format!(
            "/scim/v2/Users/{second_id}?hard_delete=true&trace=kept"
        ))
        .header(IF_MATCH, second_version)
        .body(Body::empty())
        .unwrap();
    let hard_delete_response = app.clone().oneshot(hard_delete_request).await.unwrap();
    assert_eq!(hard_delete_response.status(), StatusCode::NO_CONTENT);

    let missing_request = Request::builder()
        .method(Method::GET)
        .uri(format!("/scim/v2/Users/{id}"))
        .body(Body::empty())
        .unwrap();
    let missing_response = app.clone().oneshot(missing_request).await.unwrap();
    assert_eq!(missing_response.status(), StatusCode::NOT_FOUND);

    let second_missing_request = Request::builder()
        .method(Method::GET)
        .uri(format!("/scim/v2/Users/{second_id}"))
        .body(Body::empty())
        .unwrap();
    let second_missing_response = app.oneshot(second_missing_request).await.unwrap();
    assert_eq!(second_missing_response.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn scim_users_support_external_id_filter_and_pagination() {
    let app = setup().await;
    for i in 0..3 {
        let create_request = Request::builder()
            .method(Method::POST)
            .uri("/scim/v2/Users")
            .header("Content-Type", "application/json")
            .body(Body::from(format!(
                r#"{{"realm":"corp","externalId":"hr-{i}","userName":"user{i}@example.com","active":{},"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User":{{"department":"{}","employeeNumber":"E{i}"}}}}"#,
                if i == 2 { "false" } else { "true" },
                if i == 1 { "Engineering" } else { "Operations" }
            )))
            .unwrap();
        let create_response = app.clone().oneshot(create_request).await.unwrap();
        assert_eq!(create_response.status(), StatusCode::CREATED);
    }

    let filter_request = Request::builder()
        .method(Method::GET)
        .uri("/scim/v2/Users?realm=corp&filter=externalId%20eq%20%22hr-1%22")
        .body(Body::empty())
        .unwrap();
    let filter_response = app.clone().oneshot(filter_request).await.unwrap();
    assert_eq!(filter_response.status(), StatusCode::OK);
    let filtered = response_json(filter_response).await;
    assert_eq!(filtered["totalResults"], 1);
    assert_eq!(filtered["Resources"][0]["externalId"], "hr-1");

    let user_name_request = Request::builder()
        .method(Method::GET)
        .uri("/scim/v2/Users?realm=corp&filter=USERName%20EQ%20%22user0%40example.com%22")
        .body(Body::empty())
        .unwrap();
    let user_name_response = app.clone().oneshot(user_name_request).await.unwrap();
    assert_eq!(user_name_response.status(), StatusCode::OK);
    let user_name_filtered = response_json(user_name_response).await;
    assert_eq!(user_name_filtered["totalResults"], 1);
    assert_eq!(
        user_name_filtered["Resources"][0]["userName"],
        "user0@example.com"
    );

    let active_request = Request::builder()
        .method(Method::GET)
        .uri("/scim/v2/Users?realm=corp&filter=active%20eq%20false")
        .body(Body::empty())
        .unwrap();
    let active_response = app.clone().oneshot(active_request).await.unwrap();
    assert_eq!(active_response.status(), StatusCode::OK);
    let active_filtered = response_json(active_response).await;
    assert_eq!(active_filtered["totalResults"], 1);
    assert_eq!(active_filtered["Resources"][0]["active"], false);
    assert_eq!(active_filtered["Resources"][0]["externalId"], "hr-2");

    let wrong_type_request = Request::builder()
        .method(Method::GET)
        .uri("/scim/v2/Users?realm=corp&filter=ACTIVE%20EQ%20%22false%22")
        .body(Body::empty())
        .unwrap();
    let wrong_type_response = app.clone().oneshot(wrong_type_request).await.unwrap();
    assert_eq!(wrong_type_response.status(), StatusCode::OK);
    assert_eq!(response_json(wrong_type_response).await["totalResults"], 0);

    let enterprise_request = Request::builder()
        .method(Method::GET)
        .uri("/scim/v2/Users?realm=corp&filter=URN%3AIETF%3APARAMS%3ASCIM%3ASCHEMAS%3AEXTENSION%3AENTERPRISE%3A2.0%3AUSER%3ADEPARTMENT%20EQ%20%22Engineering%22")
        .body(Body::empty())
        .unwrap();
    let enterprise_response = app.clone().oneshot(enterprise_request).await.unwrap();
    assert_eq!(enterprise_response.status(), StatusCode::OK);
    let enterprise_filtered = response_json(enterprise_response).await;
    assert_eq!(enterprise_filtered["totalResults"], 1);
    assert_eq!(enterprise_filtered["Resources"][0]["externalId"], "hr-1");

    let short_enterprise_request = Request::builder()
        .method(Method::GET)
        .uri("/scim/v2/Users?realm=corp&filter=enterprise.department%20eq%20%22Operations%22")
        .body(Body::empty())
        .unwrap();
    let short_enterprise_response = app.clone().oneshot(short_enterprise_request).await.unwrap();
    assert_eq!(short_enterprise_response.status(), StatusCode::OK);
    let short_enterprise_filtered = response_json(short_enterprise_response).await;
    assert_eq!(short_enterprise_filtered["totalResults"], 2);

    let page_request = Request::builder()
        .method(Method::GET)
        .uri("/scim/v2/Users?realm=corp&startIndex=2&count=1")
        .body(Body::empty())
        .unwrap();
    let page_response = app.clone().oneshot(page_request).await.unwrap();
    assert_eq!(page_response.status(), StatusCode::OK);
    let page = response_json(page_response).await;
    assert_eq!(page["totalResults"], 3);
    assert_eq!(page["startIndex"], 2);
    assert_eq!(page["itemsPerPage"], 1);
    assert_eq!(page["Resources"].as_array().unwrap().len(), 1);

    let unsupported_request = Request::builder()
        .method(Method::GET)
        .uri("/scim/v2/Users?realm=corp&filter=title%20eq%20%22Manager%22")
        .body(Body::empty())
        .unwrap();
    let unsupported_response = app.oneshot(unsupported_request).await.unwrap();
    assert_eq!(unsupported_response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn scim_pagination_cursor_is_bound_to_collection_resolved_realm_and_filter() {
    let (app, repo, path) = setup_with_store().await;
    for (realm, name) in [("corp", "alice"), ("corp", "bob"), ("other", "carol")] {
        let response = realm_request(
            &app,
            Method::POST,
            "Users",
            realm,
            serde_json::json!({"userName": name, "externalId": name}),
        )
        .await;
        assert_eq!(response.status(), StatusCode::CREATED);
    }

    let filter = "externalId%20pr"; // Valid for both Users and Groups.
    let first = get_json(
        &app,
        &format!("/scim/v2/Users?realm=corp&filter={filter}&startIndex=1&count=1"),
        Some("corp"),
    )
    .await;
    assert_eq!(first["totalResults"], 2);
    assert_eq!(first["startIndex"], 1);
    assert_eq!(first["itemsPerPage"], 1);
    let cursor = first["nextCursor"]
        .as_str()
        .expect("cursor for second page");

    // The authenticated realm overrides the query realm. The cursor takes
    // precedence over startIndex, and the effective count must match the cursor.
    let next = get_json(
        &app,
        &format!("/scim/v2/Users?realm=other&filter={filter}&cursor={cursor}&startIndex=1&count=1"),
        Some("corp"),
    )
    .await;
    let indexed = get_json(
        &app,
        &format!("/scim/v2/Users?realm=corp&filter={filter}&startIndex=2&count=1"),
        Some("corp"),
    )
    .await;
    assert_eq!(next, indexed);
    assert_eq!(next["startIndex"], 2);
    assert_eq!(next["itemsPerPage"], 1);
    assert_ne!(first["Resources"][0]["id"], next["Resources"][0]["id"]);
    assert!(next.get("nextCursor").is_none());
    // RFC 9865 §4: continuing with a different effective count is rejected.
    for uri in [
        format!("/scim/v2/Users?realm=corp&filter={filter}&cursor={cursor}&count=0"),
        format!("/scim/v2/Users?realm=corp&filter={filter}&cursor={cursor}"),
        format!("/scim/v2/Users?realm=corp&filter={filter}&cursor={cursor}&count=201"),
    ] {
        let response = realm_request(
            &app,
            Method::GET,
            uri.strip_prefix("/scim/v2/").unwrap(),
            "corp",
            serde_json::json!({}),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{uri}");
        let body = response_json(response).await;
        assert_eq!(body["scimType"], "invalidCount", "{uri}");
    }
    // Invalid or expired cursors report invalidCursor.
    let bad_cursor = format!("/scim/v2/Users?realm=corp&filter={filter}&cursor=invalid&count=1");
    let response = realm_request(
        &app,
        Method::GET,
        bad_cursor.strip_prefix("/scim/v2/").unwrap(),
        "corp",
        serde_json::json!({}),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(response_json(response).await["scimType"], "invalidCursor");
    // An explicitly empty cursor starts cursor pagination.
    let empty_first = get_json(
        &app,
        &format!("/scim/v2/Users?realm=corp&filter={filter}&cursor=&count=1"),
        Some("corp"),
    )
    .await;
    assert_eq!(empty_first["startIndex"], 1);
    assert_eq!(empty_first["itemsPerPage"], 1);
    assert_eq!(empty_first["nextCursor"], first["nextCursor"]);
    let empty_count = get_json(
        &app,
        &format!("/scim/v2/Users?realm=corp&filter={filter}&cursor=&count=0"),
        Some("corp"),
    )
    .await;
    assert_eq!(empty_count["totalResults"], 2);
    assert_eq!(empty_count["itemsPerPage"], 0);
    assert_eq!(empty_count["Resources"], serde_json::json!([]));
    assert!(empty_count.get("nextCursor").is_none());
    let too_many = realm_request(
        &app,
        Method::GET,
        &format!("Users?realm=corp&filter={filter}&cursor=&count=201"),
        "corp",
        serde_json::json!({}),
    )
    .await;
    assert_eq!(too_many.status(), StatusCode::BAD_REQUEST);
    assert_eq!(response_json(too_many).await["scimType"], "invalidCount");

    let mut statuses = Vec::new();
    for (resource, realm, filter) in [
        ("Groups", "corp", filter),
        ("Users", "other", filter),
        ("Users", "corp", "externalId%20eq%20%22alice%22"),
    ] {
        let response = realm_request(
            &app,
            Method::GET,
            &format!("{resource}?realm=corp&filter={filter}&cursor={cursor}&startIndex=2&count=1"),
            realm,
            serde_json::json!({}),
        )
        .await;
        statuses.push(response.status());
    }
    drop((app, repo));
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    assert_eq!(
        statuses,
        [StatusCode::BAD_REQUEST; 3],
        "cursor replay must fail across collection, resolved realm (even with equal keys), and filter"
    );
}

#[tokio::test]
async fn scim_over_cap_index_count_is_capped_with_followable_cursor() {
    use qid_core::models::{ScimGroup, ScimUser};
    use serde_json::json;

    let (app, repo, path) = setup_with_store().await;
    for index in 0..201 {
        let id = format!("page-{index:03}");
        repo.create_scim_user(&ScimUser {
            id: id.clone(),
            realm_id: "corp".into(),
            user_name: format!("User-{index:03}"),
            external_id: None,
            name_json: json!({}),
            emails_json: json!([]),
            enterprise_json: json!({}),
            custom_attributes: Default::default(),
            directory_provider_id: None,
            deprovisioned_at: None,
            active: true,
        })
        .await
        .unwrap();
        repo.create_scim_group(&ScimGroup {
            id,
            realm_id: "corp".into(),
            display_name: format!("Group-{index:03}"),
            external_id: None,
            members_json: json!([]),
        })
        .await
        .unwrap();
    }

    for resource in ["Users", "Groups"] {
        // An over-cap index request returns a capped first page and a
        // continuation carrying the original requested count, so a client
        // that repeats its query can read the remainder without guessing a
        // page size.
        let first = get_json(
            &app,
            &format!("/scim/v2/{resource}?realm=corp&count=201"),
            None,
        )
        .await;
        assert_eq!(first["totalResults"], 201, "{resource}");
        assert_eq!(first["itemsPerPage"], 200, "{resource}");
        assert_eq!(
            first["Resources"].as_array().unwrap().len(),
            200,
            "{resource}"
        );
        let cursor = first["nextCursor"]
            .as_str()
            .expect("over-cap index page must offer a cursor");
        let second = get_json(
            &app,
            &format!("/scim/v2/{resource}?realm=corp&cursor={cursor}&count=201"),
            None,
        )
        .await;
        assert_eq!(second["startIndex"], 201, "{resource}");
        assert_eq!(second["itemsPerPage"], 1, "{resource}");
        assert_eq!(second["Resources"][0]["id"], "page-200", "{resource}");
        assert!(second.get("nextCursor").is_none(), "{resource}");

        // RFC 9865 §4: a continuation must repeat the initial count.
        for suffix in ["", "&count=200", "&count=0"] {
            let uri = format!("/scim/v2/{resource}?realm=corp&cursor={cursor}{suffix}");
            let response = realm_request(
                &app,
                Method::GET,
                uri.strip_prefix("/scim/v2/").unwrap(),
                "corp",
                serde_json::json!({}),
            )
            .await;
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{uri}");
            assert_eq!(
                response_json(response).await["scimType"],
                "invalidCount",
                "{uri}"
            );
        }
        // An explicitly empty cursor is cursor mode, where an over-cap
        // count remains invalid.
        let empty = realm_request(
            &app,
            Method::GET,
            &format!("{resource}?realm=corp&cursor=&count=201"),
            "corp",
            serde_json::json!({}),
        )
        .await;
        assert_eq!(empty.status(), StatusCode::BAD_REQUEST, "{resource}");
        assert_eq!(
            response_json(empty).await["scimType"],
            "invalidCount",
            "{resource}"
        );

        // Search uses the same bounded cursor contract.
        let search = format!("{resource}/.search?realm=corp");
        let first_search = post_search(
            &app,
            &search,
            json!({"schemas": [SEARCH_SCHEMA], "count": 201}).to_string(),
        )
        .await;
        assert_eq!(first_search.status(), StatusCode::OK, "{resource}");
        let first_search = response_json(first_search).await;
        assert_eq!(first_search["totalResults"], 201, "{resource}");
        assert_eq!(first_search["itemsPerPage"], 200, "{resource}");
        let search_cursor = first_search["nextCursor"]
            .as_str()
            .expect("over-cap search page must offer a cursor");
        let second_search = post_search(
            &app,
            &search,
            json!({
                "schemas": [SEARCH_SCHEMA],
                "count": 201,
                "cursor": search_cursor,
            })
            .to_string(),
        )
        .await;
        assert_eq!(second_search.status(), StatusCode::OK, "{resource}");
        let second_search = response_json(second_search).await;
        assert_eq!(second_search["startIndex"], 201, "{resource}");
        assert_eq!(second_search["itemsPerPage"], 1, "{resource}");
        assert_eq!(
            second_search["Resources"][0]["id"], "page-200",
            "{resource}"
        );
        let cursor_over_cap = post_search(
            &app,
            &search,
            json!({"schemas": [SEARCH_SCHEMA], "count": 201, "cursor": ""}).to_string(),
        )
        .await;
        assert_eq!(
            cursor_over_cap.status(),
            StatusCode::BAD_REQUEST,
            "{resource}"
        );
        assert_eq!(
            response_json(cursor_over_cap).await["scimType"],
            "invalidCount",
            "{resource}"
        );
    }

    // A large requested count is capped but its continuation still works
    // with the same count.
    let first = get_json(&app, "/scim/v2/Users?realm=corp&count=1000", None).await;
    assert_eq!(first["itemsPerPage"], 200);
    let cursor = first["nextCursor"]
        .as_str()
        .expect("a large capped page must offer a cursor");
    let second = get_json(
        &app,
        &format!("/scim/v2/Users?realm=corp&cursor={cursor}&count=1000"),
        None,
    )
    .await;
    assert_eq!(second["startIndex"], 201);
    assert_eq!(second["itemsPerPage"], 1);
    assert_eq!(second["Resources"][0]["id"], "page-200");

    drop((app, repo));
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[tokio::test]
async fn scim_auxiliary_over_cap_index_is_capped_with_followable_cursor() {
    use qid_storage::{ScimDeviceRecord, ScimEventSubscriptionRecord};

    let (app, repo, path) = setup_with_store().await;
    for index in 0..201 {
        let id = format!("aux-{index:03}");
        repo.create_scim_device(&ScimDeviceRecord {
            id: id.clone(),
            realm_id: "corp".into(),
            active: true,
            external_id: None,
            display_name: Some(format!("device {id}")),
            mud_url: None,
            manufacturer: None,
            model: None,
            os: None,
            os_version: None,
            last_seen: None,
        })
        .await
        .unwrap();
        repo.create_scim_event_subscription(&ScimEventSubscriptionRecord {
            id,
            realm_id: "corp".into(),
            callback_url: "https://events.example.com/hook".to_string(),
            event_types: vec!["user.created".to_string()],
            enabled: true,
            created_at: qid_core::util::now_seconds(),
        })
        .await
        .unwrap();
    }

    for resource in ["Devices", "EventSubscriptions"] {
        // An ordinary small index page keeps its shape with no cursor.
        let small = get_json(
            &app,
            &format!("/scim/v2/{resource}?realm=corp&count=100"),
            None,
        )
        .await;
        assert_eq!(small["totalResults"], 201, "{resource}");
        assert_eq!(small["itemsPerPage"], 100, "{resource}");
        assert!(small.get("nextCursor").is_none(), "{resource}");

        // An over-cap index request is capped but offers a cursor that is
        // followed with the original count.
        let first = get_json(
            &app,
            &format!("/scim/v2/{resource}?realm=corp&count=201"),
            None,
        )
        .await;
        assert_eq!(first["totalResults"], 201, "{resource}");
        assert_eq!(first["itemsPerPage"], 200, "{resource}");
        assert_eq!(
            first["Resources"].as_array().unwrap().len(),
            200,
            "{resource}"
        );
        assert_eq!(first["Resources"][0]["id"], "aux-000", "{resource}");
        assert_eq!(first["Resources"][199]["id"], "aux-199", "{resource}");
        let cursor = first["nextCursor"]
            .as_str()
            .expect("over-cap auxiliary index page must offer a cursor");
        let second = get_json(
            &app,
            &format!("/scim/v2/{resource}?realm=corp&cursor={cursor}&count=201"),
            None,
        )
        .await;
        assert_eq!(second["startIndex"], 201, "{resource}");
        assert_eq!(second["itemsPerPage"], 1, "{resource}");
        assert_eq!(second["Resources"][0]["id"], "aux-200", "{resource}");
        assert!(second.get("nextCursor").is_none(), "{resource}");

        // An explicitly empty cursor with an over-cap count stays invalid,
        // as does a continuation with a mismatched or omitted count above
        // the cap.
        for uri in [
            format!("/scim/v2/{resource}?realm=corp&cursor=&count=201"),
            format!("/scim/v2/{resource}?realm=corp&cursor={cursor}"),
            format!("/scim/v2/{resource}?realm=corp&cursor={cursor}&count=0"),
            format!("/scim/v2/{resource}?realm=corp&cursor={cursor}&count=200"),
            format!("/scim/v2/{resource}?realm=corp&cursor={cursor}&count=1000"),
        ] {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(uri.clone())
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                response.status(),
                StatusCode::BAD_REQUEST,
                "{resource} {uri}"
            );
            assert_eq!(
                response_json(response).await["scimType"],
                "invalidCount",
                "{resource} {uri}"
            );
        }
    }

    drop((app, repo));
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

async fn assert_auxiliary_cursor_contract<R: Repository>(repo: std::sync::Arc<R>) {
    use qid_storage::{ScimDeviceRecord, ScimEventSubscriptionRecord};
    use serde_json::json;
    for (id, realm) in [
        ("dev-001", "corp"),
        ("dev-002", "corp"),
        ("dev-003", "corp"),
        ("dev-other", "other"),
    ] {
        repo.create_scim_device(&ScimDeviceRecord {
            id: id.to_string(),
            realm_id: realm.to_string(),
            active: true,
            external_id: (id != "dev-002").then(|| "Ref".into()),
            display_name: Some(format!("device {id}")),
            mud_url: None,
            manufacturer: Some("Lab".into()),
            model: Some("A".into()),
            os: None,
            os_version: None,
            last_seen: None,
        })
        .await
        .unwrap();
    }
    for (id, realm) in [
        ("sub-001", "corp"),
        ("sub-002", "corp"),
        ("sub-003", "corp"),
        ("sub-other", "other"),
    ] {
        repo.create_scim_event_subscription(&ScimEventSubscriptionRecord {
            id: id.to_string(),
            realm_id: realm.to_string(),
            callback_url: "https://events.example.com/hook".to_string(),
            event_types: vec!["user.created".to_string()],
            enabled: true,
            created_at: qid_core::util::now_seconds(),
        })
        .await
        .unwrap();
    }
    let app = test_app(repo.clone());
    let unsupported = realm_request(
        &app,
        Method::GET,
        "EventSubscriptions?filter=externalId+eq+%22Ref%22",
        "corp",
        json!({}),
    )
    .await;
    assert_scim_bad_request(unsupported, None).await;
    let devices = "/scim/v2/Devices?realm=corp&count=1&attributes=displayName";
    let filtered = format!("{devices}&filter=externalId+eq+%22Ref%22");
    let first = get_json(&app, &format!("{filtered}&cursor="), None).await;
    assert_eq!(first["totalResults"], 2);
    assert_eq!(first["Resources"][0]["id"], "dev-001");
    assert!(first["Resources"][0].get("externalId").is_none());
    let cursor = first["nextCursor"].as_str().unwrap();
    let next = get_json(&app, &format!("{filtered}&cursor={cursor}"), None).await;
    assert_eq!(next["Resources"][0]["id"], "dev-003");
    assert!(next.get("nextCursor").is_none());
    for changed in [
        filtered.replace("Ref", "ref"),
        filtered.replace("displayName", "meta"),
    ] {
        let response = app
            .clone()
            .oneshot(
                Request::get(format!("{changed}&cursor={cursor}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(response_json(response).await["scimType"], "invalidCursor");
    }
    let qualified =
        format!("{devices}&filter={CORE_DEVICE_SCHEMA}:EXTERNALID+EQ+%22Ref%22&startIndex=2");
    assert_eq!(
        get_json(&app, &qualified, None).await["Resources"],
        next["Resources"]
    );
    assert_eq!(
        get_json(&app, &filtered.replace("Ref", "ref"), None).await["totalResults"],
        0
    );
    for (resource, first_id, second_id, third_id) in [
        ("Devices", "dev-001", "dev-002", "dev-003"),
        ("EventSubscriptions", "sub-001", "sub-002", "sub-003"),
    ] {
        // Index mode keeps its exact shape with no nextCursor.
        let index = get_json(
            &app,
            &format!("/scim/v2/{resource}?realm=corp&count=1"),
            None,
        )
        .await;
        assert_eq!(index["totalResults"], 3, "{resource}");
        assert_eq!(index["startIndex"], 1, "{resource}");
        assert_eq!(index["itemsPerPage"], 1, "{resource}");
        assert_eq!(index["Resources"][0]["id"], first_id, "{resource}");
        assert!(index.get("nextCursor").is_none(), "{resource}");

        let (schema, field) = if resource == "Devices" {
            (CORE_DEVICE_SCHEMA, "displayName")
        } else {
            (EVENT_SUBSCRIPTION_SCHEMA, "eventTypes")
        };
        let qualified = format!("{schema}:{field}");
        let base = format!("/scim/v2/{resource}?realm=other&count=1");
        for name in [
            "id".to_owned(),
            format!("{}:ID", schema.to_ascii_uppercase()),
        ] {
            let uri = format!("{base}&filter={name}+EQ+%22{second_id}%22");
            let page = get_json(&app, &uri, Some("corp")).await;
            assert_eq!(page["totalResults"], 1);
            assert_eq!(page["Resources"][0]["id"], second_id);
            assert_eq!(get_json(&app, &uri, None).await["totalResults"], 0);
        }
        let selected = get_json(
            &app,
            &format!(
                "{base}&cursor=&ATTRIBUTES={},META",
                qualified.to_ascii_uppercase()
            ),
            Some("corp"),
        )
        .await;
        let full = &index["Resources"][0];
        assert_eq!(
            selected["Resources"],
            json!([{
                "id": first_id, "schemas": [schema], "meta": full["meta"], (field): full[field]
            }])
        );
        let resume = format!("{base}&cursor={}", selected["nextCursor"].as_str().unwrap());
        let continued = get_json(
            &app,
            &format!("{resume}&attributes=meta,{qualified}"),
            Some("corp"),
        )
        .await;
        assert_eq!(continued["Resources"][0]["id"], second_id);
        assert!(continued["Resources"][0].get(field).is_some());
        for changed in [
            "attributes=meta".to_owned(),
            format!("excludedAttributes=meta,{qualified}"),
        ] {
            let response = app
                .clone()
                .oneshot(
                    Request::get(format!("{resume}&{changed}"))
                        .extension(qid_scim::ScimRequestContext {
                            realm_id: "corp".into(),
                        })
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
            assert_eq!(response_json(response).await["scimType"], "invalidCursor");
        }
        let excluded = get_json(
            &app,
            &format!("{base}&cursor=&excludedAttributes={schema},id,schemas"),
            Some("corp"),
        )
        .await;
        let row = &excluded["Resources"][0];
        assert_eq!(row["id"], first_id);
        assert!(row.get(field).is_none() && row.get("meta").is_none());
        let cursor = excluded["nextCursor"].as_str().unwrap();
        let next = get_json(
            &app,
            &format!("{base}&cursor={cursor}&excludedAttributes=schemas,id,{schema}"),
            Some("corp"),
        )
        .await;
        assert_eq!(next["Resources"][0]["id"], second_id);
        assert!(next["Resources"][0].get(field).is_none());
        if resource == "Devices" {
            assert_eq!(row[DEVICE_EXTENSION_SCHEMA], full[DEVICE_EXTENSION_SCHEMA]);
            let extension = DEVICE_EXTENSION_SCHEMA.to_ascii_uppercase();
            let partial = get_json(
                &app,
                &format!("{base}&attributes={extension}:MODEL"),
                Some("corp"),
            )
            .await;
            assert_eq!(
                partial["Resources"],
                json!([{
                    "id": first_id, "schemas": [schema, DEVICE_EXTENSION_SCHEMA], DEVICE_EXTENSION_SCHEMA: {"model":"A"}
                }])
            );
            let pruned = get_json(
                &app,
                &format!("{base}&excludedAttributes={extension}:manufacturer"),
                Some("corp"),
            )
            .await;
            assert_eq!(
                pruned["Resources"][0][DEVICE_EXTENSION_SCHEMA],
                json!({"model":"A"})
            );
            let removed = get_json(
                &app,
                &format!("{base}&excludedAttributes={extension}"),
                Some("corp"),
            )
            .await;
            let row = &removed["Resources"][0];
            assert_eq!(row["schemas"], json!([schema]));
            assert!(row.get(DEVICE_EXTENSION_SCHEMA).is_none());
            assert_eq!(row[field], full[field]);
        }

        // An empty cursor starts cursor pagination at the first page.
        let first = get_json(
            &app,
            &format!("/scim/v2/{resource}?realm=corp&cursor=&count=1"),
            None,
        )
        .await;
        assert_eq!(first["totalResults"], 3, "{resource}");
        assert_eq!(first["startIndex"], 1, "{resource}");
        assert_eq!(first["itemsPerPage"], 1, "{resource}");
        assert_eq!(first["Resources"][0]["id"], first_id, "{resource}");
        assert_eq!(first["Resources"], index["Resources"], "{resource}");
        let cursor = first["nextCursor"].as_str().expect("cursor").to_string();

        // A nonempty cursor follows the token and reports the next page.
        let second = get_json(
            &app,
            &format!("/scim/v2/{resource}?realm=corp&cursor={cursor}&count=1"),
            None,
        )
        .await;
        assert_eq!(second["startIndex"], 2, "{resource}");
        assert_eq!(second["Resources"][0]["id"], second_id, "{resource}");
        let cursor2 = second["nextCursor"].as_str().expect("cursor").to_string();
        let third = get_json(
            &app,
            &format!("/scim/v2/{resource}?realm=corp&cursor={cursor2}&count=1"),
            None,
        )
        .await;
        assert_eq!(third["startIndex"], 3, "{resource}");
        assert_eq!(third["Resources"][0]["id"], third_id, "{resource}");
        assert!(third.get("nextCursor").is_none(), "{resource}");

        // Tenant isolation: the other realm sees only its own resource.
        let other = get_json(&app, &format!("/scim/v2/{resource}?realm=other"), None).await;
        assert_eq!(other["totalResults"], 1, "{resource}");
        assert!(other.get("nextCursor").is_none(), "{resource}");

        // The cursor takes precedence over startIndex under the resolved realm.
        let via_auth = get_json(
            &app,
            &format!("/scim/v2/{resource}?realm=other&cursor={cursor}&startIndex=1&count=1"),
            Some("corp"),
        )
        .await;
        assert_eq!(via_auth, second, "{resource}");

        // Repeating with a different effective count is rejected.
        for uri in [
            format!("/scim/v2/{resource}?realm=corp&cursor={cursor}&count=0"),
            format!("/scim/v2/{resource}?realm=corp&cursor={cursor}"),
            format!("/scim/v2/{resource}?realm=corp&cursor={cursor}&count=2"),
            format!("/scim/v2/{resource}?realm=corp&cursor=&count=201"),
            format!("/scim/v2/{resource}?realm=corp&cursor={cursor}&count=201"),
        ] {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(uri.clone())
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                response.status(),
                StatusCode::BAD_REQUEST,
                "{resource} {uri}"
            );
            assert_eq!(
                response_json(response).await["scimType"],
                "invalidCount",
                "{resource} {uri}"
            );
        }

        // Invalid cursors report invalidCursor.
        let bad = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/scim/v2/{resource}?realm=corp&cursor=invalid&count=1"
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad.status(), StatusCode::BAD_REQUEST, "{resource}");
        assert_eq!(
            response_json(bad).await["scimType"],
            "invalidCursor",
            "{resource}"
        );

        // Cross-realm and cross-collection reuse is rejected.
        let other_resource = if resource == "Devices" {
            "EventSubscriptions"
        } else {
            "Devices"
        };
        for uri in [
            format!("/scim/v2/{resource}?realm=other&cursor={cursor}&count=1"),
            format!("/scim/v2/{other_resource}?realm=corp&cursor={cursor}&count=1"),
        ] {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(uri.clone())
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                response.status(),
                StatusCode::BAD_REQUEST,
                "{resource} {uri}"
            );
            assert_eq!(
                response_json(response).await["scimType"],
                "invalidCursor",
                "{resource} {uri}"
            );
        }
        // The authenticated realm binds the token as well.
        let cross_realm_auth = realm_request(
            &app,
            Method::GET,
            &format!("{resource}?realm=corp&cursor={cursor}&count=1"),
            "other",
            serde_json::json!({}),
        )
        .await;
        assert_eq!(
            cross_realm_auth.status(),
            StatusCode::BAD_REQUEST,
            "{resource}"
        );
        assert_eq!(
            response_json(cross_realm_auth).await["scimType"],
            "invalidCursor",
            "{resource}"
        );

        // Unrelated query keys are still rejected.
        let unknown = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/scim/v2/{resource}?realm=corp&cursor=&count=1&bogus=1"
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unknown.status(), StatusCode::BAD_REQUEST, "{resource}");
    }
}

#[tokio::test]
async fn scim_auxiliary_cursor_pagination_file() {
    let (app_holder, repo, path) = setup_with_store().await;
    drop(app_holder);
    assert_auxiliary_cursor_contract(repo).await;
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[tokio::test]
async fn scim_auxiliary_cursor_pagination_sqlite() {
    let fixture = SqliteTestDb::setup().await;
    assert_auxiliary_cursor_contract(fixture.repo.clone()).await;
    fixture.cleanup().await;
}

#[tokio::test]
async fn scim_search_body_cursor_follows_rfc9865() {
    use serde_json::json;
    let (app, repo, path) = setup_with_store().await;
    for resource in ["Users", "Groups"] {
        for name in ["cursor-a", "cursor-b", "cursor-c"] {
            let resource_body = if resource == "Users" {
                json!({"userName": name})
            } else {
                json!({"displayName": name})
            };
            let response = realm_request(&app, Method::POST, resource, "corp", resource_body).await;
            assert_eq!(response.status(), StatusCode::CREATED, "{resource}: {name}");
        }
        let search = format!("{resource}/.search");
        let first_body = json!({"schemas": [SEARCH_SCHEMA], "count": 1});
        let first = response_json(post_search(&app, &search, first_body.to_string()).await).await;
        assert_eq!(first["totalResults"], 3, "{resource}");
        let cursor = first["nextCursor"].as_str().expect("cursor").to_string();

        // Body cursor continues the list when the effective count matches.
        let continued_body = json!({"schemas": [SEARCH_SCHEMA], "count": 1, "cursor": cursor});
        let continued = post_search(&app, &search, continued_body.to_string()).await;
        assert_eq!(continued.status(), StatusCode::OK, "{resource}");
        let continued = response_json(continued).await;
        assert_eq!(continued["startIndex"], 2, "{resource}");

        // URL cursor keeps working, and equal body+URL cursors are accepted.
        let via_url = post_search(
            &app,
            &format!("{search}?cursor={cursor}"),
            first_body.to_string(),
        )
        .await;
        assert_eq!(via_url.status(), StatusCode::OK, "{resource}");
        assert_eq!(response_json(via_url).await, continued, "{resource}");
        let both = post_search(
            &app,
            &format!("{search}?cursor={cursor}"),
            continued_body.to_string(),
        )
        .await;
        assert_eq!(both.status(), StatusCode::OK, "{resource}");

        // Differing body and URL cursors are rejected.
        let mismatched = post_search(
            &app,
            &format!("{search}?cursor={cursor}"),
            json!({"schemas": [SEARCH_SCHEMA], "count": 1, "cursor": "invalid"}).to_string(),
        )
        .await;
        assert_eq!(mismatched.status(), StatusCode::BAD_REQUEST, "{resource}");

        // Count mismatch and out-of-range counts are rejected for POST.
        for body in [
            json!({"schemas": [SEARCH_SCHEMA], "cursor": cursor}),
            json!({"schemas": [SEARCH_SCHEMA], "count": 0, "cursor": cursor}),
            json!({"schemas": [SEARCH_SCHEMA], "count": 201, "cursor": cursor}),
        ] {
            let rejected = post_search(&app, &search, body.to_string()).await;
            assert_eq!(
                rejected.status(),
                StatusCode::BAD_REQUEST,
                "{resource}: {body}"
            );
        }

        // An explicitly empty body cursor starts cursor pagination.
        let empty_body = json!({"schemas": [SEARCH_SCHEMA], "count": 1, "cursor": ""});
        let empty = post_search(&app, &search, empty_body.to_string()).await;
        assert_eq!(empty.status(), StatusCode::OK, "{resource}");
        let empty = response_json(empty).await;
        assert_eq!(empty["startIndex"], 1);
        assert_eq!(empty["nextCursor"], first["nextCursor"]);
    }

    drop((app, repo));
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[tokio::test]
async fn scim_pagination_extreme_start_index_is_safe_for_users_and_groups() {
    let app = setup().await;
    for resource in ["Users", "Groups"] {
        let uri = format!(
            "/scim/v2/{resource}?realm=corp&startIndex={}&count=200",
            usize::MAX
        );
        let page = get_json(&app, &uri, None).await;
        assert_eq!(page["startIndex"], serde_json::json!(usize::MAX));
        assert_eq!(page["itemsPerPage"], 0);
        assert!(page.get("nextCursor").is_none());
    }
}

#[tokio::test]
async fn scim_item_get_honors_if_none_match_without_leaking_hidden_resources() {
    let app = setup().await;
    let user_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/scim/v2/Users")
                .header(CONTENT_TYPE, "application/scim+json")
                .body(Body::from(
                    r#"{"realm":"corp","userName":"conditional@example.test"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(user_response.status(), StatusCode::CREATED);
    let user_etag = user_response.headers()[ETAG].to_str().unwrap().to_owned();
    let user = response_json(user_response).await;
    let user_id = user["id"].as_str().unwrap();
    let strong_tag = user_etag.strip_prefix("W/").unwrap();

    let matching_user = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/scim/v2/Users/{user_id}"))
                .header(ACCEPT, "application/json")
                .header(IF_NONE_MATCH, format!("W/\"stale\", {strong_tag}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(matching_user.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(matching_user.headers()[ETAG], user_etag);
    assert_eq!(matching_user.headers()[VARY], "Accept");
    assert!(matching_user.headers().get(CONTENT_TYPE).is_none());
    assert!(
        matching_user
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .is_empty()
    );

    let stale_user = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/scim/v2/Users/{user_id}"))
                .header(IF_NONE_MATCH, "W/\"stale\"")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(stale_user.status(), StatusCode::OK);
    assert_eq!(stale_user.headers()[ETAG], user_etag);

    let wildcard_user = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/scim/v2/Users/{user_id}"))
                .header(IF_NONE_MATCH, "*")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(wildcard_user.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(wildcard_user.headers()[ETAG], user_etag);

    let malformed_user = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/scim/v2/Users/{user_id}"))
                .header(IF_NONE_MATCH, "not-an-entity-tag")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_scim_bad_request(malformed_user, Some("invalid If-None-Match header")).await;

    let hidden_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/scim/v2/Users")
                .header(CONTENT_TYPE, "application/scim+json")
                .body(Body::from(
                    r#"{"realm":"other","userName":"hidden-conditional@example.test"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(hidden_response.status(), StatusCode::CREATED);
    let hidden = response_json(hidden_response).await;
    let hidden_id = hidden["id"].as_str().unwrap();
    let mut hidden_get = Request::builder()
        .method(Method::GET)
        .uri(format!("/scim/v2/Users/{hidden_id}"))
        .header(IF_NONE_MATCH, "*")
        .body(Body::empty())
        .unwrap();
    hidden_get
        .extensions_mut()
        .insert(qid_scim::ScimRequestContext {
            realm_id: "corp".into(),
        });
    let hidden_response = app.clone().oneshot(hidden_get).await.unwrap();
    assert!(hidden_response.headers().get(ETAG).is_none());
    assert_scim_not_found_response(hidden_response, hidden_id).await;

    let group_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/scim/v2/Groups")
                .header(CONTENT_TYPE, "application/scim+json")
                .body(Body::from(
                    r#"{"realm":"corp","displayName":"conditional-group"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(group_response.status(), StatusCode::CREATED);
    let group_etag = group_response.headers()[ETAG].clone();
    let group = response_json(group_response).await;
    let group_id = group["id"].as_str().unwrap();
    let group_get = app
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/scim/v2/Groups/{group_id}"))
                .header(IF_NONE_MATCH, group_etag.clone())
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(group_get.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(group_get.headers()[ETAG], group_etag);
}

#[tokio::test]
async fn scim_group_can_be_created_patched_filtered_and_deleted() {
    let app = setup().await;
    let create_request = Request::builder()
        .method(Method::POST)
        .uri("/scim/v2/Groups")
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"realm":"corp","displayName":"engineering","externalId":"team-1","members":[{"value":"user-1"}]}"#,
        ))
        .unwrap();
    let create_response = app.clone().oneshot(create_request).await.unwrap();
    assert_eq!(create_response.status(), StatusCode::CREATED);
    let created = response_json(create_response).await;
    let id = created["id"].as_str().unwrap();
    let created_version = created["meta"]["version"].as_str().unwrap().to_string();

    let patch_request = Request::builder()
        .method(Method::PATCH)
        .uri(format!("/scim/v2/Groups/{id}"))
        .header("Content-Type", "application/json")
        .header(IF_MATCH, created_version.as_str())
        .body(Body::from(
            r#"{"Operations":[{"op":"replace","path":"DiSpLaYnAmE","value":"platform"},{"op":"replace","path":"MeMbErS","value":[{"value":"user-2"}]}]}"#,
        ))
        .unwrap();
    let patch_response = app.clone().oneshot(patch_request).await.unwrap();
    assert_eq!(patch_response.status(), StatusCode::OK);
    let patched = response_json(patch_response).await;
    assert_eq!(patched["displayName"], "platform");
    assert_eq!(patched["externalId"], "team-1");
    assert_eq!(patched["members"][0]["value"], "user-2");
    assert_ne!(patched["meta"]["version"], created_version);

    let list_request = Request::builder()
        .method(Method::GET)
        .uri("/scim/v2/Groups?realm=corp&filter=DISPLAYNAME%20EQ%20%22platform%22")
        .body(Body::empty())
        .unwrap();
    let list_response = app.clone().oneshot(list_request).await.unwrap();
    assert_eq!(list_response.status(), StatusCode::OK);
    let listed = response_json(list_response).await;
    assert_eq!(listed["totalResults"], 1);

    let delete_request = Request::builder()
        .method(Method::DELETE)
        .uri(format!("/scim/v2/Groups/{id}"))
        .body(Body::empty())
        .unwrap();
    let delete_response = app.oneshot(delete_request).await.unwrap();
    assert_eq!(delete_response.status(), StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn scim_user_get_rejects_malformed_projection_keys() {
    use serde_json::json;

    let app = setup().await;
    let (_, created) = custom_user_request(
        &app,
        Method::POST,
        "/scim/v2/Users",
        json!({
            "realm": "corp",
            "userName": "projection-query@example.test",
            "emails": [{"value": "private@example.test"}]
        }),
        None,
        StatusCode::CREATED,
    )
    .await;
    let id = created["id"].as_str().unwrap();
    let item = format!("/scim/v2/Users/{id}");

    for uri in [
        "/scim/v2/Users?realm=corp&excludedAttributes%5B%5D=emails",
        &format!("{item}?excludedAttributes%5B%5D=emails"),
        "/scim/v2/Users?realm=corp&EXCLUDEDATTRIBUTES%5B%5D=emails",
        "/scim/v2/Users?realm=corp&excludedAttributes%5D=emails",
        &format!("{item}?EXCLUDEDATTRIBUTES%5B%5D=emails"),
        "/scim/v2/Users?realm=corp&attributes=userName&ATTRIBUTES=emails",
        &format!("{item}?excludedAttributes=emails&EXCLUDEDATTRIBUTES=userName"),
    ] {
        let response = app
            .clone()
            .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_scim_bad_request(response, None).await;
    }

    let unsupported = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("{item}?attributes=notAUserAttribute"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_scim_bad_request(
        unsupported,
        Some("unsupported SCIM User attribute selection path"),
    )
    .await;

    let list = get_json(
        &app,
        "/scim/v2/Users?realm=corp&EXCLUDEDATTRIBUTES=emails&other=ignored",
        None,
    )
    .await;
    assert!(list["Resources"][0].get("emails").is_none());
    let item_response = get_json(
        &app,
        &format!("{item}?EXCLUDEDATTRIBUTES=emails&other=ignored"),
        None,
    )
    .await;
    assert!(item_response.get("emails").is_none());

    let selected = get_json(
        &app,
        "/scim/v2/Users?realm=corp&ATTRIBUTES=userName&other=ignored",
        None,
    )
    .await;
    assert_eq!(
        selected["Resources"][0]["userName"],
        "projection-query@example.test"
    );
    assert!(selected["Resources"][0].get("emails").is_none());
    let selected = get_json(
        &app,
        &format!("{item}?ATTRIBUTES=userName&other=ignored"),
        None,
    )
    .await;
    assert_eq!(selected["userName"], "projection-query@example.test");
    assert!(selected.get("emails").is_none());
}

#[tokio::test]
async fn scim_collection_query_validation_returns_scim_errors() {
    use serde_json::json;

    let app = setup().await;
    for (realm, name) in [
        ("corp", "filter-target@example.test"),
        ("corp", "filter-other@example.test"),
        ("other", "realm-other@example.test"),
    ] {
        let response = realm_request(
            &app,
            Method::POST,
            "Users",
            realm,
            json!({ "userName": name }),
        )
        .await;
        assert_eq!(response.status(), StatusCode::CREATED);
    }
    for (realm, name) in [
        ("corp", "filter-target-group"),
        ("corp", "filter-other-group"),
        ("other", "realm-other-group"),
    ] {
        let response = realm_request(
            &app,
            Method::POST,
            "Groups",
            realm,
            json!({ "displayName": name }),
        )
        .await;
        assert_eq!(response.status(), StatusCode::CREATED);
    }

    for (uri, detail) in [
        (
            "/scim/v2/Users?realm=corp&filter%5B%5D=userName%20eq%20%22filter-target@example.test%22",
            "malformed filter query parameter",
        ),
        (
            "/scim/v2/Users?realm=corp&filter.value=ignored",
            "malformed filter query parameter",
        ),
        (
            "/scim/v2/Groups?realm=corp&filter%5B%5D=displayName%20eq%20%22filter-target-group%22",
            "malformed filter query parameter",
        ),
        (
            "/scim/v2/Groups?realm=corp&filter.value=ignored",
            "malformed filter query parameter",
        ),
        (
            "/scim/v2/Users?realm%5B%5D=other",
            "malformed realm query parameter",
        ),
        (
            "/scim/v2/Users?realm.foo=other",
            "malformed realm query parameter",
        ),
        (
            "/scim/v2/Groups?realm%5D=other",
            "malformed realm query parameter",
        ),
        (
            "/scim/v2/Groups?realm%5B=other",
            "malformed realm query parameter",
        ),
        (
            "/scim/v2/Users?attributes.foo=userName",
            "malformed SCIM projection query parameter",
        ),
        (
            "/scim/v2/Groups?excludedAttributes%5B%5D=members",
            "malformed SCIM projection query parameter",
        ),
    ] {
        let response = app
            .clone()
            .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_scim_bad_request(response, Some(detail)).await;
    }

    for uri in [
        "/scim/v2/Users?filter=userName%20eq",
        "/scim/v2/Groups?filter=displayName%20eq",
    ] {
        let response = app
            .clone()
            .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_scim_bad_request(response, None).await;
    }

    let users = get_json(
        &app,
        "/scim/v2/Users?realm=corp&filter=userName%20eq%20%22filter-target@example.test%22&other=ignored",
        None,
    )
    .await;
    assert_eq!(users["totalResults"], 1);
    let groups = get_json(
        &app,
        "/scim/v2/Groups?realm=corp&filter=displayName%20eq%20%22filter-target-group%22&other=ignored",
        None,
    )
    .await;
    assert_eq!(groups["totalResults"], 1);
    assert_eq!(
        get_json(&app, "/scim/v2/Users?realm=other", None).await["totalResults"],
        1
    );
    assert_eq!(
        get_json(&app, "/scim/v2/Groups?realm=other", None).await["totalResults"],
        1
    );

    let search = json!({"schemas":[SEARCH_SCHEMA]}).to_string();
    for path in [
        "Users/.search?realm%5B%5D=other",
        "Groups/.search?realm.foo=other",
    ] {
        let response = post_search(&app, path, search.clone()).await;
        assert_scim_bad_request(response, Some("Malformed SCIM query parameter")).await;
    }

    let invalid_user_search = json!({
        "schemas":[SEARCH_SCHEMA],
        "filter":"userName eq"
    })
    .to_string();
    assert_scim_bad_request(
        post_search(&app, "Users/.search", invalid_user_search).await,
        None,
    )
    .await;
    let invalid_group_search = json!({
        "schemas":[SEARCH_SCHEMA],
        "sortBy":"unsupported"
    })
    .to_string();
    assert_scim_bad_request(
        post_search(&app, "Groups/.search", invalid_group_search).await,
        Some("Group sortBy must be id, displayName or externalId"),
    )
    .await;
}

#[tokio::test]
async fn scim_group_member_writes_reject_unadvertised_fields_and_wrong_types() {
    use serde_json::json;

    let app = setup().await;
    let invalid_members = [json!([{ "value": 7 }]), json!([{ "display": "User" }])];
    for members in &invalid_members {
        let response = realm_request(
            &app,
            Method::POST,
            "Groups",
            "corp",
            json!({ "displayName": "invalid-member", "members": members }),
        )
        .await;
        assert_scim_bad_request(response, None).await;
    }

    let response = realm_request(
        &app,
        Method::POST,
        "Groups",
        "corp",
        json!({ "displayName": "shape-check", "members": [{ "value": "user-1" }] }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let created = response_json(response).await;
    let group_path = format!("Groups/{}", created["id"].as_str().unwrap());

    for members in invalid_members {
        let put = realm_request(
            &app,
            Method::PUT,
            &group_path,
            "corp",
            json!({ "displayName": "shape-check-put", "members": members }),
        )
        .await;
        assert_scim_bad_request(put, None).await;

        for op in ["replace", "add"] {
            let patch = realm_request(
                &app,
                Method::PATCH,
                &group_path,
                "corp",
                json!({ "Operations": [{ "op": op, "path": "members", "value": members }] }),
            )
            .await;
            assert_scim_bad_request(patch, None).await;
        }

        let current = get_json(&app, &format!("/scim/v2/{group_path}"), Some("corp")).await;
        assert_eq!(current, created, "invalid member write changed the Group");
    }
}

async fn exercise_rfc9944_device_group_members(app: &Router) {
    use serde_json::json;

    let create = realm_request(
        app,
        Method::POST,
        "Groups",
        "corp",
        json!({
            "displayName": "device-members",
            "members": [{ "value": "device-1", "type": "dEvIcE" }]
        }),
    )
    .await;
    let status = create.status();
    let created = response_json(create).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(
        created["members"],
        json!([{ "value": "device-1", "type": "Device" }])
    );
    let group_path = format!("Groups/{}", created["id"].as_str().unwrap());

    let put = realm_request(
        app,
        Method::PUT,
        &group_path,
        "corp",
        json!({
            "displayName": "device-members-put",
            "members": [{ "value": "device-2", "type": "DEVICE" }]
        }),
    )
    .await;
    assert_eq!(put.status(), StatusCode::OK);
    let replaced = response_json(put).await;
    assert_eq!(
        replaced["members"],
        json!([{ "value": "device-2", "type": "Device" }])
    );

    let patch = realm_request(
        app,
        Method::PATCH,
        &group_path,
        "corp",
        json!({
            "Operations": [
                { "op": "add", "path": "members", "value": { "value": "device-3", "type": "device" } },
                { "op": "replace", "path": "members[value eq \"device-3\"].type", "value": "dEvIcE" }
            ]
        }),
    )
    .await;
    assert_eq!(patch.status(), StatusCode::OK);
    let patched = response_json(patch).await;
    assert_eq!(
        patched["members"],
        json!([
            { "value": "device-2", "type": "Device" },
            { "value": "device-3", "type": "Device" }
        ])
    );

    for method in [Method::POST, Method::PUT] {
        let path = if method == Method::POST {
            "Groups"
        } else {
            &group_path
        };
        let invalid = realm_request(
            app,
            method,
            path,
            "corp",
            json!({
                "displayName": "unsupported-member-type",
                "members": [{ "value": "unknown", "type": "EndpointApp" }]
            }),
        )
        .await;
        assert_scim_bad_request(invalid, None).await;
    }
    let invalid_patch = realm_request(
        app,
        Method::PATCH,
        &group_path,
        "corp",
        json!({
            "Operations": [{
                "op": "add",
                "path": "members",
                "value": { "value": "unknown", "type": "EndpointApp" }
            }]
        }),
    )
    .await;
    assert_scim_bad_request(invalid_patch, None).await;
    assert_eq!(
        get_json(app, &format!("/scim/v2/{group_path}"), Some("corp")).await,
        patched,
        "invalid member type writes must not mutate the Group"
    );
}

#[tokio::test]
async fn scim_group_members_accept_rfc9944_devices_on_file_and_sqlite() {
    let (file_app, file_repo, file_path) = setup_with_store().await;
    exercise_rfc9944_device_group_members(&file_app).await;
    drop((file_app, file_repo));
    std::fs::remove_dir_all(file_path.parent().unwrap()).unwrap();

    let sqlite = SqliteTestDb::setup().await;
    sqlite
        .repo
        .create_realm(
            &"tenant".into(),
            &"corp".into(),
            "https://corp.example.com",
            None,
        )
        .await
        .unwrap();
    exercise_rfc9944_device_group_members(&test_app(sqlite.repo.clone())).await;
    sqlite.cleanup().await;
}

#[tokio::test]
async fn scim_group_member_field_names_are_case_insensitive_and_canonicalized() {
    use serde_json::json;

    let app = setup().await;
    let response = realm_request(
        &app,
        Method::POST,
        "Groups",
        "corp",
        json!({ "displayName": "case-members", "members": [{ "Value": "user-1" }] }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let created = response_json(response).await;
    assert_eq!(created["members"], json!([{ "value": "user-1" }]));
    let group_path = format!("Groups/{}", created["id"].as_str().unwrap());

    let put = realm_request(
        &app,
        Method::PUT,
        &group_path,
        "corp",
        json!({ "displayName": "case-members", "members": [{ "VALUE": "user-2" }] }),
    )
    .await;
    assert_eq!(put.status(), StatusCode::OK);
    let replaced = response_json(put).await;
    assert_eq!(replaced["members"], json!([{ "value": "user-2" }]));

    let add = realm_request(
        &app,
        Method::PATCH,
        &group_path,
        "corp",
        json!({ "Operations": [{ "op": "add", "path": "members", "value": [{ "VaLuE": "user-3" }] }] }),
    )
    .await;
    assert_eq!(add.status(), StatusCode::OK);
    let added = response_json(add).await;
    assert_eq!(
        added["members"],
        json!([{ "value": "user-2" }, { "value": "user-3" }])
    );

    let replace = realm_request(
        &app,
        Method::PATCH,
        &group_path,
        "corp",
        json!({ "Operations": [{ "op": "replace", "path": "members", "value": [{ "vAlUe": "user-4" }] }] }),
    )
    .await;
    assert_eq!(replace.status(), StatusCode::OK);
    let replaced = response_json(replace).await;
    assert_eq!(replaced["members"], json!([{ "value": "user-4" }]));

    let duplicate = realm_request(
        &app,
        Method::POST,
        "Groups",
        "corp",
        json!({ "displayName": "duplicate-member", "members": [{ "value": "one", "Value": "two" }] }),
    )
    .await;
    assert_eq!(duplicate.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn scim_user_nested_subattribute_names_are_case_insensitive_and_canonicalized() {
    use serde_json::json;

    let app = setup().await;
    let create = realm_request(
        &app,
        Method::POST,
        "Users",
        "corp",
        json!({
            "userName": "case-names@example.test",
            "name": { "GivenName": "Ada", "FAMILYNAME": "Lovelace" },
            "emails": [{ "VALUE": "ada@example.test", "TYPE": "work", "PRIMARY": true }]
        }),
    )
    .await;
    assert_eq!(create.status(), StatusCode::CREATED);
    let created = response_json(create).await;
    assert_eq!(
        created["name"],
        json!({ "givenName": "Ada", "familyName": "Lovelace" })
    );
    assert_eq!(
        created["emails"],
        json!([{ "value": "ada@example.test", "type": "work", "primary": true }])
    );
    let user_path = format!("Users/{}", created["id"].as_str().unwrap());

    let put = realm_request(
        &app,
        Method::PUT,
        &user_path,
        "corp",
        json!({
            "userName": "case-names@example.test",
            "name": { "mIdDlEnAmE": "Byron" },
            "emails": [{ "VaLuE": "put@example.test", "Display": "Work" }]
        }),
    )
    .await;
    assert_eq!(put.status(), StatusCode::OK);
    let replaced = response_json(put).await;
    assert_eq!(replaced["name"], json!({ "middleName": "Byron" }));
    assert_eq!(
        replaced["emails"],
        json!([{ "value": "put@example.test", "display": "Work" }])
    );

    let patch = realm_request(
        &app,
        Method::PATCH,
        &user_path,
        "corp",
        json!({ "Operations": [{
            "op": "replace",
            "value": {
                "name": { "FORMATTED": "Countess" },
                "emails": [{ "vAlUe": "patch@example.test", "PRIMARY": true }]
            }
        }] }),
    )
    .await;
    assert_eq!(patch.status(), StatusCode::OK);
    let patched = response_json(patch).await;
    assert_eq!(
        patched["name"],
        json!({ "middleName": "Byron", "formatted": "Countess" })
    );
    assert_eq!(
        patched["emails"],
        json!([{ "value": "patch@example.test", "primary": true }])
    );

    let bulk = version_test_bulk(
        &app,
        json!({ "Operations": [{
            "method": "PATCH",
            "path": format!("/{user_path}"),
            "version": patched["meta"]["version"],
            "data": { "Operations": [
                { "op": "replace", "path": "name", "value": { "FAMILYNAME": "King" } },
                { "op": "replace", "path": "emails", "value": [{ "VALUE": "bulk@example.test", "DISPLAY": "Office" }] }
            ] }
        }] }),
    )
    .await;
    assert_eq!(bulk["Operations"][0]["status"], "200");
    assert_eq!(
        bulk["Operations"][0]["response"]["name"],
        json!({
            "middleName": "Byron",
            "formatted": "Countess",
            "familyName": "King"
        })
    );
    assert_eq!(
        bulk["Operations"][0]["response"]["emails"],
        json!([{ "value": "bulk@example.test", "display": "Office" }])
    );

    for body in [
        json!({
            "userName": "duplicate-name-case@example.test",
            "name": { "givenName": "Ada", "GIVENNAME": "Augusta" }
        }),
        json!({
            "userName": "duplicate-email-case@example.test",
            "emails": [{ "value": "one@example.test", "VALUE": "two@example.test" }]
        }),
    ] {
        let duplicate = realm_request(&app, Method::POST, "Users", "corp", body).await;
        assert_eq!(duplicate.status(), StatusCode::BAD_REQUEST);
    }
}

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
async fn scim_group_projection_selects_and_excludes_members() {
    use serde_json::json;

    let (app, repo, path) = setup_with_store().await;
    let members = json!([{ "value": "user-1", "type": "User" }, { "value": "user-2" }]);
    let response = realm_request(
        &app,
        Method::POST,
        "Groups",
        "corp",
        json!({ "displayName": "engineering", "externalId": "eng", "members": members }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let etag = response.headers()[ETAG].clone();
    let created = response_json(response).await;
    assert_eq!(created["members"], members);
    let group_path = format!("Groups/{}", created["id"].as_str().unwrap());
    let listed = get_json(&app, "/scim/v2/Groups", Some("corp")).await;
    assert_eq!(listed["Resources"], json!([created]));
    let group = get_json(&app, &format!("/scim/v2/{group_path}"), Some("corp")).await;
    assert_eq!(group, created);

    let required = json!({ "id": created["id"], "schemas": [CORE_GROUP_SCHEMA] });
    let with_members = |members| {
        let mut selected = required.clone();
        selected["members"] = members;
        selected
    };
    let values = json!([{ "value": "user-1" }, { "value": "user-2" }]);
    let types = json!([{ "type": "User" }, {}]);
    let mut without_values = created.clone();
    without_values["members"] = types.clone();
    let mut without_members = created.clone();
    without_members.as_object_mut().unwrap().remove("members");
    let qualified_members = format!("{}:MEMBERS", CORE_GROUP_SCHEMA.to_ascii_lowercase());
    let qualified_type = format!("{qualified_members}.Type");
    let qualified_value = format!("{qualified_members}.value").to_ascii_uppercase();
    let bare_schema = "URN:IETF:params:scim:schemas:core:2.0:Group";

    for (attributes, excluded, expected) in [
        (
            Some(format!("{qualified_members},DISPLAYNAME").as_str()),
            None,
            json!({
                "id": created["id"], "schemas": [CORE_GROUP_SCHEMA],
                "members": members, "displayName": "engineering",
            }),
        ),
        (Some("mEmBeRs.VaLuE"), None, with_members(values.clone())),
        (Some(qualified_type.as_str()), None, with_members(types)),
        (
            Some(format!("{qualified_value},Members.TYPE").as_str()),
            None,
            with_members(members),
        ),
        (None, Some("mEmBeRs.VaLuE"), without_values),
        (
            Some(qualified_members.as_str()),
            Some("MEMBERS.Type"),
            with_members(values),
        ),
        (
            Some("mEmBeRs.VaLuE"),
            Some(qualified_value.as_str()),
            with_members(json!([{}, {}])),
        ),
        (None, Some("MEMBERS,ID,SCHEMAS"), without_members),
        (
            Some("mEmBeRs.VaLuE"),
            Some(qualified_members.as_str()),
            required.clone(),
        ),
        (Some(bare_schema), None, created),
        (None, Some(bare_schema), required),
    ] {
        let mut search = json!({ "schemas": [SEARCH_SCHEMA] });
        let query = [("attributes", attributes), ("excludedAttributes", excluded)]
            .into_iter()
            .filter_map(|(field, paths)| {
                let paths = paths?;
                search[field] = json!(paths.split(',').collect::<Vec<_>>());
                // Exercise case-insensitive query parameter names as well.
                Some(format!("{}={paths}", field.to_ascii_uppercase()))
            })
            .collect::<Vec<_>>()
            .join("&");
        let response = realm_request(&app, Method::POST, "Groups/.search", "corp", search).await;
        assert_eq!(response.status(), StatusCode::OK);
        let searched = response_json(response).await;
        if attributes.is_some() && excluded.is_some() {
            // Combined selectors are supported only in the SearchRequest body.
            assert_eq!(searched["Resources"], json!([expected]), "{query}");
            continue;
        }
        let response = realm_request(
            &app,
            Method::GET,
            &format!("{group_path}?{query}"),
            "corp",
            json!(null),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK, "{query}");
        assert_eq!(response.headers()[ETAG], etag);
        assert_eq!(response_json(response).await, expected, "{query}");

        let listed = get_json(&app, &format!("/scim/v2/Groups?{query}"), Some("corp")).await;
        assert_eq!(listed["totalResults"], 1);
        assert_eq!(listed["Resources"], json!([expected]), "{query}");

        assert_eq!(searched, listed, "{query}");
    }

    drop(app);
    drop(repo);
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[tokio::test]
async fn scim_group_projection_rejects_unsupported_paths() {
    use serde_json::json;

    let (app, repo, path) = setup_with_store().await;
    // A missing resource still returns 400, not 404, for invalid selectors.
    for route in ["Groups", "Groups/missing"] {
        for query in [
            "attributes=",
            "excludedAttributes",
            "attributes=members,,displayName",
            "attributes=members&ATTRIBUTES=displayName",
            "excludedAttributes=members&excludedAttributes=displayName",
            "attributes%5B%5D=members",
            "excludedAttributes.value=members",
        ] {
            let response = realm_request(
                &app,
                Method::GET,
                &format!("{route}?{query}"),
                "corp",
                json!(null),
            )
            .await;
            assert_scim_bad_request(response, None).await;
        }
    }
    for (field, value) in [
        ("excludedAttributes", "members.display"),
        ("attributes", "members.value.extra"),
        ("attributes", "members."),
        ("excludedAttributes", "userName"),
        ("attributes", "urn:example:Unknown:members"),
        ("excludedAttributes", &format!("{CORE_USER_SCHEMA}:members")),
        ("attributes", "urn:ietf:params:scim:schemas:core:2.0:group"),
        (
            "excludedAttributes",
            "URN:IETF:PARAMS:scim:schemas:core:2.0:Group",
        ),
        ("attributes", &format!("{CORE_GROUP_SCHEMA}:")),
        (
            "excludedAttributes",
            &format!("{CORE_GROUP_SCHEMA}:members..type"),
        ),
    ] {
        for route in ["Groups", "Groups/missing"] {
            let request_path = format!("{route}?{field}={value}");
            let response =
                realm_request(&app, Method::GET, &request_path, "corp", json!(null)).await;
            assert_scim_bad_request(response, None).await;
        }
        let body = json!({ "schemas": [SEARCH_SCHEMA], (field): [value] });
        let response = post_search(&app, "Groups/.search", body.to_string()).await;
        assert_scim_bad_request(response, None).await;
    }
    drop(app);
    drop(repo);
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[tokio::test]
async fn scim_group_patch_add_members_appends_instead_of_replacing() {
    let app = setup().await;
    let create_request = Request::builder()
        .method(Method::POST)
        .uri("/scim/v2/Groups")
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"realm":"corp","displayName":"append-group","members":[{"value":"user-1"}]}"#,
        ))
        .unwrap();
    let create_response = app.clone().oneshot(create_request).await.unwrap();
    assert_eq!(create_response.status(), StatusCode::CREATED);
    let created = response_json(create_response).await;
    let id = created["id"].as_str().unwrap();
    let version = created["meta"]["version"].as_str().unwrap();

    // Direct PATCH add must keep the existing member.
    let patch_request = Request::builder()
        .method(Method::PATCH)
        .uri(format!("/scim/v2/Groups/{id}"))
        .header("Content-Type", "application/json")
        .header(IF_MATCH, version)
        .body(Body::from(
            r#"{"Operations":[{"op":"add","path":"members","value":[{"value":"user-2"}]}]}"#,
        ))
        .unwrap();
    let patch_response = app.clone().oneshot(patch_request).await.unwrap();
    assert_eq!(patch_response.status(), StatusCode::OK);
    let patched = response_json(patch_response).await;
    let members: Vec<&str> = patched["members"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["value"].as_str().unwrap())
        .collect();
    assert_eq!(members, vec!["user-1", "user-2"]);

    // Bulk PATCH shares the helper and must append as well.
    let bulk_request = Request::builder()
        .method(Method::POST)
        .uri("/scim/v2/Bulk")
        .header("Content-Type", "application/json")
        .body(Body::from(format!(
            r#"{{"schemas":["{BULK_REQUEST_SCHEMA}"],"Operations":[{{"method":"PATCH","path":"/Groups/{id}","data":{{"Operations":[{{"op":"add","path":"members","value":[{{"value":"user-3"}}]}}]}}}}]}}"#
        )))
        .unwrap();
    let bulk_response = app.clone().oneshot(bulk_request).await.unwrap();
    assert_eq!(bulk_response.status(), StatusCode::OK);
    let bulk = response_json(bulk_response).await;
    assert_eq!(bulk["Operations"][0]["status"], "200");
    let members: Vec<&str> = bulk["Operations"][0]["response"]["members"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["value"].as_str().unwrap())
        .collect();
    assert_eq!(members, vec!["user-1", "user-2", "user-3"]);
}

async fn assert_patch_requires_values(app: &Router) {
    use serde_json::json;

    let (_, user) = custom_user_request(
        app,
        Method::POST,
        "/scim/v2/Users",
        json!({"realm": "corp", "externalId": "external-1", "userName": "value-check@example.com",
            "name": {"givenName": "Alice"}, "emails": [{"value": "alice@example.com"}]}),
        None,
        StatusCode::CREATED,
    )
    .await;
    let user_uri = format!("/scim/v2/Users/{}", user["id"].as_str().unwrap());
    let user_version = user["meta"]["version"].as_str().unwrap();
    let missing_value_error = "SCIM PATCH add and replace operations require a value";

    for missing in [
        json!({"op": "replace", "path": "emails"}),
        json!({"op": "replace", "path": "name"}),
        json!({"op": "replace", "path": ENTERPRISE_USER_SCHEMA}),
        json!({"op": "replace"}),
        json!({"op": "add", "path": "emails"}),
    ] {
        let (_, error) = custom_user_request(
            app,
            Method::PATCH,
            &user_uri,
            json!({"Operations": [
                {"op": "replace", "path": "userName", "value": "must-not-commit"},
                missing
            ]}),
            Some(user_version),
            StatusCode::BAD_REQUEST,
        )
        .await;
        assert_scim_error_body(&error, Some(missing_value_error));
        let current = version_test_get(app, &user_uri).await;
        assert_eq!(current["meta"]["version"], user["meta"]["version"]);
        assert_eq!(current["userName"], "value-check@example.com");
        assert_eq!(current["externalId"], "external-1");
        assert_eq!(current["emails"][0]["value"], "alice@example.com");
        assert_eq!(current["name"]["givenName"], "Alice");
    }

    let (_, null_error) = custom_user_request(
        app,
        Method::PATCH,
        &user_uri,
        json!({"Operations": [{"op": "replace", "path": "active", "value": null}]}),
        Some(user_version),
        StatusCode::BAD_REQUEST,
    )
    .await;
    assert_scim_error_body(&null_error, None);

    // Bulk uses the same mutation path and reports the invalid PATCH per operation.
    let bulk = version_test_bulk(
        app,
        json!({"Operations": [{
            "method": "PATCH",
            "path": format!("/Users/{}", user["id"].as_str().unwrap()),
            "data": {"Operations": [{"op": "replace", "path": "emails"}]}
        }]}),
    )
    .await;
    assert_eq!(bulk["Operations"][0]["status"], "400");
    assert_eq!(
        version_test_get(app, &user_uri).await["meta"]["version"],
        user["meta"]["version"]
    );

    let (_, removed) = custom_user_request(
        app,
        Method::PATCH,
        &user_uri,
        json!({"Operations": [{"op": "remove", "path": "externalId"}]}),
        Some(user_version),
        StatusCode::OK,
    )
    .await;
    assert!(removed.get("externalId").is_none());

    let (_, group) = custom_user_request(
        app,
        Method::POST,
        "/scim/v2/Groups",
        json!({"realm": "corp", "displayName": "value-check-group", "members": [{"value": "member-1"}]}),
        None,
        StatusCode::CREATED,
    )
    .await;
    let group_uri = format!("/scim/v2/Groups/{}", group["id"].as_str().unwrap());
    let group_version = group["meta"]["version"].as_str().unwrap();
    for missing in [
        json!({"op": "replace", "path": "members"}),
        json!({"op": "add", "path": "members"}),
    ] {
        let (_, error) = custom_user_request(
            app,
            Method::PATCH,
            &group_uri,
            json!({"Operations": [
                {"op": "replace", "path": "displayName", "value": "must-not-commit"},
                missing
            ]}),
            Some(group_version),
            StatusCode::BAD_REQUEST,
        )
        .await;
        assert_scim_error_body(&error, Some(missing_value_error));
        let current = version_test_get(app, &group_uri).await;
        assert_eq!(current["meta"]["version"], group["meta"]["version"]);
        assert_eq!(current["displayName"], "value-check-group");
        assert_eq!(current["members"][0]["value"], "member-1");
    }

    let (_, removed) = custom_user_request(
        app,
        Method::PATCH,
        &group_uri,
        json!({"Operations": [{"op": "remove", "path": "members"}]}),
        Some(group_version),
        StatusCode::OK,
    )
    .await;
    assert!(removed["members"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn scim_patch_requires_values_for_add_and_replace() {
    let (app, repo, path) = setup_with_store().await;
    assert_patch_requires_values(&app).await;
    drop((app, repo));
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[tokio::test]
async fn sql_scim_patch_requires_values_for_add_and_replace() {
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
    assert_patch_requires_values(&test_app(repo.clone())).await;
    drop(repo);
    fixture.cleanup().await;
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
async fn scim_lifecycle_mutations_do_not_touch_login_records() {
    let (app, repo, _store_path) = setup_with_store().await;
    // A SCIM-provisioned user and a login identity sharing the same name.
    let create_request = Request::builder()
        .method(Method::POST)
        .uri("/scim/v2/Users")
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"realm":"corp","userName":"leaver@example.com"}"#,
        ))
        .unwrap();
    let create_response = app.clone().oneshot(create_request).await.unwrap();
    assert_eq!(create_response.status(), StatusCode::CREATED);
    let created = response_json(create_response).await;
    let scim_id = created["id"].as_str().unwrap().to_string();

    repo.create_user(&User {
        id: "login-user-1".to_string(),
        realm_id: "corp".to_string(),
        email: Some("leaver@example.com".to_string()),
        email_verified: true,
        display_name: None,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    })
    .await
    .unwrap();
    repo.create_session(&Session {
        id: "session-1".to_string(),
        realm_id: "corp".to_string(),
        user_id: "login-user-1".to_string(),
        auth_time: 1_700_000_000,
        acr: None,
        amr: vec![],
        idle_expires_at: 1_800_000_000,
        absolute_expires_at: 1_800_000_000,
        revoked: false,
        created_at: 1_700_000_000,
        cnf: None,
    })
    .await
    .unwrap();
    repo.create_access_token(&AccessToken {
        jti: "token-1".to_string(),
        family_id: None,
        user_id: "login-user-1".to_string(),
        client_id: "client-1".to_string(),
        client_registration_id: "".to_string(),
        realm_id: "corp".to_string(),
        scopes: vec!["openid".to_string()],
        audience: vec![],
        resource: vec![],
        authorization_details: None,
        cnf: None,
        auth_time: None,
        acr: None,
        amr: vec![],
        nonce: None,
        sender_constraint: None,
        pairwise_subject: None,
        token_format: Default::default(),
        expires_at: 1_800_000_000,
        revoked: false,
        issued_at: 1_700_000_000,
    })
    .await
    .unwrap();

    // Deactivate via SCIM PATCH, then delete the SCIM user.
    let patch_request = Request::builder()
        .method(Method::PATCH)
        .uri(format!("/scim/v2/Users/{scim_id}"))
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"Operations":[{"op":"replace","path":"active","value":false}]}"#,
        ))
        .unwrap();
    let patch_response = app.clone().oneshot(patch_request).await.unwrap();
    assert_eq!(patch_response.status(), StatusCode::OK);
    let delete_request = Request::builder()
        .method(Method::DELETE)
        .uri(format!("/scim/v2/Users/{scim_id}?hard_delete=false"))
        .body(Body::empty())
        .unwrap();
    let delete_response = app.clone().oneshot(delete_request).await.unwrap();
    assert_eq!(delete_response.status(), StatusCode::NO_CONTENT);

    // The SCIM registry reflects the lifecycle change (explicit
    // `hard_delete=false` is the qid-specific soft delete that deactivates
    // but retains the record) ...
    let scim_user = repo.get_scim_user(&scim_id).await.unwrap().unwrap();
    assert!(!scim_user.active);
    // ... while the login identity, session, and token are untouched:
    // inbound SCIM is an isolated provisioning registry with no login
    // binding, not an implicit session/token revocation authority.
    assert!(repo.get_user_by_id("login-user-1").await.unwrap().is_some());
    let session = repo.get_session("session-1").await.unwrap().unwrap();
    assert!(!session.revoked);
    let token = repo.get_access_token("token-1").await.unwrap().unwrap();
    assert!(!token.revoked);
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

async fn realm_request(
    app: &Router,
    method: Method,
    path: &str,
    realm: &str,
    body: serde_json::Value,
) -> axum::response::Response {
    app.clone()
        .oneshot(
            Request::builder()
                .method(method)
                .uri(format!("/scim/v2/{path}"))
                .header("Content-Type", "application/json")
                // This is the context installed by the authenticated SCIM boundary.
                .extension(qid_scim::ScimRequestContext {
                    realm_id: realm.into(),
                })
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap()
}

async fn stored_resource<R: Repository>(repo: &R, resource: &str) -> serde_json::Value {
    if resource == "Devices" {
        serde_json::to_value(repo.get_scim_device("shared-id").await.unwrap().unwrap()).unwrap()
    } else {
        serde_json::to_value(
            repo.get_scim_event_subscription("shared-id")
                .await
                .unwrap()
                .unwrap(),
        )
        .unwrap()
    }
}

async fn assert_auxiliary_create_only_contract<R: Repository>(repo: Arc<R>) {
    use serde_json::{Value, json};

    for realm in ["corp", "other"] {
        repo.create_realm(
            &"tenant".into(),
            &realm.into(),
            &format!("https://{realm}.example.com"),
            None,
        )
        .await
        .unwrap();
    }
    let app = test_app(repo.clone());
    for (resource, error_resource, mut initial, mut changed) in [
        (
            "Devices",
            "Device",
            json!({"active":true,"displayName":"Original device", DEVICE_EXTENSION_SCHEMA:{"osVersion":"1"}}),
            json!({"active":true,"displayName":"Changed device", DEVICE_EXTENSION_SCHEMA:{"osVersion":"2"}}),
        ),
        (
            "EventSubscriptions",
            "EventSubscription",
            json!({"callback":"https://events.example.com/original","eventTypes":["user.created"]}),
            json!({"callback":"https://events.example.com/changed","eventTypes":["user.deleted"],"enabled":false}),
        ),
    ] {
        initial["id"] = "shared-id".into();
        initial["realm"] = "other".into();
        let response = realm_request(&app, Method::POST, resource, "corp", initial).await;
        assert_eq!(response.status(), StatusCode::CREATED);
        let etag = response.headers()[ETAG].to_str().unwrap().to_owned();
        let created = response_json(response).await;
        assert_eq!(created["id"], "shared-id");
        assert_eq!(created["meta"]["version"], etag);
        let incumbent = stored_resource(repo.as_ref(), resource).await;
        assert_eq!(incumbent["realm_id"], "corp");

        changed["id"] = "shared-id".into();
        for (realm, body_realm) in [("corp", "other"), ("other", "corp")] {
            changed["realm"] = body_realm.into();
            let response =
                realm_request(&app, Method::POST, resource, realm, changed.clone()).await;
            assert_scim_uniqueness_conflict(
                response,
                &format!("SCIM {error_resource} identifier already exists"),
            )
            .await;
            assert_eq!(stored_resource(repo.as_ref(), resource).await, incumbent);
        }

        let path = format!("{resource}/shared-id");
        for method in [Method::GET, Method::DELETE] {
            let response = realm_request(&app, method.clone(), &path, "other", Value::Null).await;
            assert_scim_not_found_response(response, "shared-id").await;
            let missing_path = format!("{resource}/missing-id");
            let response = realm_request(&app, method, &missing_path, "corp", Value::Null).await;
            assert_scim_not_found_response(response, "missing-id").await;
        }
        let response = realm_request(&app, Method::GET, &path, "corp", Value::Null).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[ETAG], etag);
        assert_eq!(response_json(response).await, created);
    }
}

async fn assert_core_resource_not_found_contract<R: Repository>(repo: Arc<R>) {
    for realm in ["corp", "other"] {
        repo.create_realm(
            &"tenant".into(),
            &realm.into(),
            &format!("https://{realm}.example.com"),
            None,
        )
        .await
        .unwrap();
    }
    let app = test_app(repo);
    let user_response = realm_request(
        &app,
        Method::POST,
        "Users",
        "other",
        serde_json::json!({"userName":"hidden-user"}),
    )
    .await;
    assert_eq!(user_response.status(), StatusCode::CREATED);
    let user_id = response_json(user_response).await["id"]
        .as_str()
        .unwrap()
        .to_string();
    let group_response = realm_request(
        &app,
        Method::POST,
        "Groups",
        "other",
        serde_json::json!({"displayName":"hidden-group"}),
    )
    .await;
    assert_eq!(group_response.status(), StatusCode::CREATED);
    let group_id = response_json(group_response).await["id"]
        .as_str()
        .unwrap()
        .to_string();

    for (resource, id, put_body, patch_body) in [
        (
            "Users",
            user_id,
            serde_json::json!({"userName":"replacement-user"}),
            serde_json::json!({"schemas":[PATCH_OP_SCHEMA],"Operations":[{"op":"replace","path":"active","value":false}]}),
        ),
        (
            "Groups",
            group_id,
            serde_json::json!({"displayName":"replacement-group"}),
            serde_json::json!({"schemas":[PATCH_OP_SCHEMA],"Operations":[{"op":"replace","path":"displayName","value":"replacement-group"}]}),
        ),
    ] {
        for method in [Method::GET, Method::PUT, Method::PATCH, Method::DELETE] {
            let body = if method == Method::PUT {
                put_body.clone()
            } else if method == Method::PATCH {
                patch_body.clone()
            } else {
                serde_json::Value::Null
            };
            for path_id in [id.as_str(), "missing-id"] {
                let path = format!("{resource}/{path_id}");
                let response =
                    realm_request(&app, method.clone(), &path, "corp", body.clone()).await;
                assert_scim_not_found_response(response, path_id).await;
            }
        }
        let path = format!("{resource}/{id}");
        let visible =
            realm_request(&app, Method::GET, &path, "other", serde_json::Value::Null).await;
        assert_eq!(visible.status(), StatusCode::OK);
    }
}

#[tokio::test]
async fn file_scim_resource_not_found_errors_use_scim_envelopes() {
    let (_, repo, path) = setup_with_store().await;
    assert_core_resource_not_found_contract(repo).await;
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[tokio::test]
async fn sql_scim_resource_not_found_errors_use_scim_envelopes() {
    let fixture = SqliteTestDb::setup().await;
    assert_core_resource_not_found_contract(fixture.repo.clone()).await;
    fixture.cleanup().await;
}

#[tokio::test]
async fn sqlite_backend_failures_use_scim_errors_at_resource_and_collection_routes() {
    let fixture = SqliteTestDb::setup().await;
    let app = test_app(fixture.repo.clone());
    let url = format!("sqlite:{}", fixture.dir.join("store.db").display());
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect(&url)
        .await
        .expect("connect fault-injection SQLite pool");
    sqlx::query("PRAGMA foreign_keys=OFF")
        .execute(&pool)
        .await
        .expect("disable foreign keys for isolated fault injection");
    for statement in [
        "DROP TABLE scim_event_subscriptions",
        "DROP TABLE scim_devices",
        "DROP TABLE scim_groups",
        "DROP TABLE scim_users",
    ] {
        sqlx::query(statement)
            .execute(&pool)
            .await
            .unwrap_or_else(|error| panic!("{statement} for fault injection: {error}"));
    }
    pool.close().await;

    // Invalid projection is rejected before accessing the missing tables.
    for uri in [
        "/scim/v2/Users?attributes=userName&excludedAttributes=emails",
        "/scim/v2/Users/missing-user?excludedAttributes=emails&ATTRIBUTES=userName",
        "/scim/v2/Groups?attributes=members&excludedAttributes=members.type",
        "/scim/v2/Groups/missing-group?attributes=members&excludedAttributes=members.type",
        "/scim/v2/Devices?attributes=displayName&EXCLUDEDATTRIBUTES=meta",
        "/scim/v2/EventSubscriptions?excludedAttributes=meta&attributes=eventTypes",
        "/scim/v2/Devices?attributes=callback",
        "/scim/v2/Devices?excludedAttributes=model",
        "/scim/v2/Devices?attributes=urn:ietf:params:scim:schemas:core:2.0:DEVICE",
        "/scim/v2/EventSubscriptions?excludedAttributes=active",
        "/scim/v2/EventSubscriptions?attributes=id&ATTRIBUTES=meta",
        "/scim/v2/EventSubscriptions?attributes=callback,",
        "/scim/v2/Devices?excludedAttributes%5B%5D=displayName",
    ] {
        let response = app
            .clone()
            .oneshot(Request::get(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_scim_bad_request(response, None).await;
    }

    for uri in [
        "/scim/v2/Users",
        "/scim/v2/Groups",
        "/scim/v2/Devices",
        "/scim/v2/EventSubscriptions",
        "/scim/v2/Users/missing-user",
        "/scim/v2/Groups/missing-group",
        "/scim/v2/Devices/missing-device",
        "/scim/v2/EventSubscriptions/missing-subscription",
    ] {
        let response = app
            .clone()
            .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_scim_backend_error_response(
            response,
            StatusCode::SERVICE_UNAVAILABLE,
            "SCIM service temporarily unavailable",
        )
        .await;
    }

    let bulk = version_test_bulk(
        &app,
        serde_json::json!({
            "Operations": [
                {"method": "DELETE", "path": "/Users/missing-user", "version": "v1"},
                {"method": "DELETE", "path": "/Groups/missing-group", "version": "v1"}
            ]
        }),
    )
    .await;
    let operations = bulk["Operations"].as_array().expect("Bulk operations");
    assert_eq!(operations.len(), 2);
    for operation in operations {
        assert_eq!(operation["status"], "503");
        assert_eq!(
            operation["response"]["schemas"],
            serde_json::json!(["urn:ietf:params:scim:api:messages:2.0:Error"])
        );
        assert_eq!(operation["response"]["status"], "503");
        assert_eq!(
            operation["response"]["detail"],
            "SCIM service temporarily unavailable"
        );
        assert!(operation["response"].get("error").is_none());
        assert!(!operation.to_string().contains("no such table"));
    }

    drop(app);
    fixture.cleanup().await;
}

#[tokio::test]
async fn sqlite_write_backend_failures_use_redacted_scim_errors() {
    let fixture = SqliteTestDb::setup().await;
    fixture
        .repo
        .create_realm(
            &"tenant".into(),
            &"corp".into(),
            "https://corp.example.com",
            None,
        )
        .await
        .unwrap();
    let app = test_app(fixture.repo.clone());

    let (user_status, user) = post_user(
        &app,
        r#"{"realm":"corp","userName":"write-fault@example.test"}"#,
    )
    .await;
    assert_eq!(
        user_status,
        StatusCode::CREATED,
        "unexpected create error: {user}"
    );
    let user_id = user["id"].as_str().expect("created user id").to_string();
    let group_response = realm_request(
        &app,
        Method::POST,
        "Groups",
        "corp",
        serde_json::json!({"displayName":"write-fault-group"}),
    )
    .await;
    assert_eq!(group_response.status(), StatusCode::CREATED);
    let group = response_json(group_response).await;
    let group_id = group["id"].as_str().expect("created group id").to_string();
    for (resource, body) in [
        (
            "Devices",
            serde_json::json!({"realm":"corp","id":"write-fault-device","active":true,"displayName":"seed device"}),
        ),
        (
            "EventSubscriptions",
            serde_json::json!({"realm":"corp","id":"write-fault-sub","callback":"https://events.example.com/hook","eventTypes":["user.created"]}),
        ),
    ] {
        let response = realm_request(&app, Method::POST, resource, "corp", body).await;
        assert_eq!(response.status(), StatusCode::CREATED);
    }

    let url = format!("sqlite:{}", fixture.dir.join("store.db").display());
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect(&url)
        .await
        .expect("connect write fault-injection SQLite pool");
    for statement in [
        "CREATE TRIGGER fail_scim_user_insert BEFORE INSERT ON scim_users BEGIN SELECT RAISE(ABORT, 'fault-injected backend secret'); END",
        "CREATE TRIGGER fail_scim_group_insert BEFORE INSERT ON scim_groups BEGIN SELECT RAISE(ABORT, 'fault-injected backend secret'); END",
        "CREATE TRIGGER fail_scim_user_update BEFORE UPDATE ON scim_users BEGIN SELECT RAISE(ABORT, 'fault-injected backend secret'); END",
        "CREATE TRIGGER fail_scim_user_delete BEFORE DELETE ON scim_users BEGIN SELECT RAISE(ABORT, 'fault-injected backend secret'); END",
        "CREATE TRIGGER fail_scim_group_update BEFORE UPDATE ON scim_groups BEGIN SELECT RAISE(ABORT, 'fault-injected backend secret'); END",
        "CREATE TRIGGER fail_scim_group_delete BEFORE DELETE ON scim_groups BEGIN SELECT RAISE(ABORT, 'fault-injected backend secret'); END",
        "CREATE TRIGGER fail_scim_device_insert BEFORE INSERT ON scim_devices BEGIN SELECT RAISE(ABORT, 'fault-injected backend secret'); END",
        "CREATE TRIGGER fail_scim_device_delete BEFORE DELETE ON scim_devices BEGIN SELECT RAISE(ABORT, 'fault-injected backend secret'); END",
        "CREATE TRIGGER fail_scim_event_subscription_insert BEFORE INSERT ON scim_event_subscriptions BEGIN SELECT RAISE(ABORT, 'fault-injected backend secret'); END",
        "CREATE TRIGGER fail_scim_event_subscription_delete BEFORE DELETE ON scim_event_subscriptions BEGIN SELECT RAISE(ABORT, 'fault-injected backend secret'); END",
    ] {
        sqlx::query(statement)
            .execute(&pool)
            .await
            .unwrap_or_else(|error| panic!("{statement} for fault injection: {error}"));
    }
    pool.close().await;

    let requests = [
        (
            Method::POST,
            "Users".to_string(),
            serde_json::json!({"userName":"insert-fault@example.test"}),
        ),
        (
            Method::POST,
            "Groups".to_string(),
            serde_json::json!({"displayName":"insert-fault-group"}),
        ),
        (
            Method::PATCH,
            format!("Users/{user_id}"),
            serde_json::json!({"Operations":[{"op":"replace","path":"active","value":false}]}),
        ),
        (
            Method::PUT,
            format!("Users/{user_id}"),
            serde_json::json!({"userName":"replace-fault@example.test"}),
        ),
        (
            Method::DELETE,
            format!("Users/{user_id}"),
            serde_json::json!({}),
        ),
        (
            Method::PATCH,
            format!("Groups/{group_id}"),
            serde_json::json!({"Operations":[{"op":"replace","path":"displayName","value":"patch-fault-group"}]}),
        ),
        (
            Method::PUT,
            format!("Groups/{group_id}"),
            serde_json::json!({"displayName":"replace-fault-group"}),
        ),
        (
            Method::DELETE,
            format!("Groups/{group_id}"),
            serde_json::json!({}),
        ),
        (
            Method::POST,
            "Devices".to_string(),
            serde_json::json!({"realm":"corp","id":"failed-device","active":true,"displayName":"failed create"}),
        ),
        (
            Method::POST,
            "EventSubscriptions".to_string(),
            serde_json::json!({"realm":"corp","id":"failed-sub","callback":"https://events.example.com/hook","eventTypes":["user.created"]}),
        ),
        (
            Method::DELETE,
            "Devices/write-fault-device".to_string(),
            serde_json::json!({}),
        ),
        (
            Method::DELETE,
            "EventSubscriptions/write-fault-sub".to_string(),
            serde_json::json!({}),
        ),
    ];
    for (method, path, body) in requests {
        let response = realm_request(&app, method, &path, "corp", body).await;
        assert_scim_backend_error_response(
            response,
            StatusCode::SERVICE_UNAVAILABLE,
            "SCIM service temporarily unavailable",
        )
        .await;
    }
    assert!(
        fixture
            .repo
            .get_scim_device("write-fault-device")
            .await
            .unwrap()
            .is_some(),
        "a failed device deletion must retain the record"
    );
    assert!(
        fixture
            .repo
            .get_scim_event_subscription("write-fault-sub")
            .await
            .unwrap()
            .is_some(),
        "a failed subscription deletion must retain the record"
    );

    drop(app);
    fixture.cleanup().await;
}

#[tokio::test]
async fn file_scim_auxiliary_posts_are_create_only() {
    let (_, repo, path) = setup_with_store().await;
    assert_auxiliary_create_only_contract(repo).await;
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[tokio::test]
async fn sqlite_scim_auxiliary_posts_are_create_only() {
    let fixture = SqliteTestDb::setup().await;
    assert_auxiliary_create_only_contract(fixture.repo.clone()).await;
    fixture.cleanup().await;
}

async fn get_json(app: &Router, uri: &str, realm: Option<&str>) -> serde_json::Value {
    let response = match realm {
        Some(realm) => {
            realm_request(
                app,
                Method::GET,
                uri.strip_prefix("/scim/v2/").unwrap(),
                realm,
                serde_json::json!({}),
            )
            .await
        }
        None => app
            .clone()
            .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
            .await
            .unwrap(),
    };
    assert_eq!(response.status(), StatusCode::OK);
    response_json(response).await
}

#[tokio::test]
async fn scim_schema_discovery_advertises_only_supported_schemas() {
    let app = setup().await;
    for realm in [Some("corp"), Some("other"), None, Some("unknown")] {
        let schemas = get_json(&app, "/scim/v2/Schemas", realm).await;
        assert_eq!(schemas["totalResults"], 6);
        let ids: Vec<&str> = schemas["Resources"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["id"].as_str().unwrap())
            .collect();
        assert!(ids.contains(&"urn:ietf:params:scim:schemas:core:2.0:User"));
        assert!(ids.contains(&"urn:ietf:params:scim:schemas:core:2.0:Group"));
        assert!(ids.contains(&ENTERPRISE_USER_SCHEMA));
        assert!(ids.contains(&CORE_DEVICE_SCHEMA));
        assert!(ids.contains(&DEVICE_EXTENSION_SCHEMA));
        assert!(!ids.contains(&"urn:ietf:params:scim:schemas:extension:device:2.0:Device"));
        assert!(ids.contains(&EVENT_SUBSCRIPTION_SCHEMA));
        assert!(
            !schemas.to_string().contains("example:"),
            "no custom extension is advertised"
        );
        let types = get_json(&app, "/scim/v2/ResourceTypes", realm).await;
        assert!(types.to_string().contains(ENTERPRISE_USER_SCHEMA));
        assert!(
            !types.to_string().contains("example:"),
            "no custom extension is advertised"
        );
        assert_eq!(
            types["Resources"]
                .as_array()
                .unwrap()
                .iter()
                .find(|r| r["id"] == "User")
                .unwrap()["schemaExtensions"],
            serde_json::json!([{"schema": ENTERPRISE_USER_SCHEMA, "required": false}])
        );
    }
    let schemas = get_json(&app, "/scim/v2/Schemas", None).await;
    for (schema, attributes) in [
        (
            CORE_USER_SCHEMA,
            &[("userName", false), ("externalId", true)][..],
        ),
        (
            "urn:ietf:params:scim:schemas:core:2.0:Group",
            &[("displayName", false), ("externalId", true)][..],
        ),
        (
            ENTERPRISE_USER_SCHEMA,
            &[
                ("department", false),
                ("employeeNumber", false),
                ("costCenter", false),
                ("organization", false),
                ("division", false),
            ][..],
        ),
    ] {
        let definition = schemas["Resources"]
            .as_array()
            .unwrap()
            .iter()
            .find(|definition| definition["id"] == schema)
            .unwrap();
        for (name, case_exact) in attributes {
            let attribute = definition["attributes"]
                .as_array()
                .unwrap()
                .iter()
                .find(|attribute| attribute["name"] == *name)
                .unwrap();
            assert_eq!(attribute["caseExact"], *case_exact, "{schema}:{name}");
        }
    }
    let members = schemas["Resources"]
        .as_array()
        .unwrap()
        .iter()
        .find(|schema| schema["id"] == "urn:ietf:params:scim:schemas:core:2.0:Group")
        .unwrap()["attributes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|attribute| attribute["name"] == "members")
        .unwrap();
    assert_eq!(
        members["subAttributes"],
        serde_json::json!([
            {
                "name": "value", "type": "string", "multiValued": false, "required": false,
                "caseExact": false, "mutability": "immutable"
            },
            {
                "name": "type", "type": "string", "multiValued": false, "required": false,
                "canonicalValues": ["User", "Group", "Device"]
            }
        ])
    );
}

async fn assert_scim_discovery_not_found(app: &Router, path: &str, realm: &str) {
    let response = realm_request(app, Method::GET, path, realm, serde_json::Value::Null).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND, "{path}");
    let body = response_json(response).await;
    assert_eq!(body["status"], "404");
    assert_eq!(
        body["schemas"],
        serde_json::json!(["urn:ietf:params:scim:api:messages:2.0:Error"])
    );
}

#[tokio::test]
async fn scim_discovery_looks_up_builtin_definitions_by_id() {
    let (app, _, path) = setup_with_store().await;
    for (collection, unknown, resource_schema) in [
        (
            "Schemas",
            "urn:example:Missing",
            "urn:ietf:params:scim:schemas:core:2.0:Schema",
        ),
        (
            "ResourceTypes",
            "Missing",
            "urn:ietf:params:scim:schemas:core:2.0:ResourceType",
        ),
    ] {
        let prefix = format!("/scim/v2/{collection}");
        let list = get_json(&app, &prefix, Some("corp")).await;
        for definition in list["Resources"].as_array().unwrap() {
            assert_eq!(
                definition["schemas"],
                serde_json::json!([resource_schema]),
                "{collection} resource schemas"
            );
            if collection == "ResourceTypes" {
                assert_eq!(definition["name"], definition["id"]);
            }
            let id = definition["id"].as_str().unwrap();
            let path_id = id.replace(':', "%3A").replace('/', "%2F");
            let uri = format!("{prefix}/{path_id}");
            assert_eq!(
                &get_json(&app, &uri, Some("corp")).await,
                definition,
                "{uri}"
            );
        }
        assert_scim_discovery_not_found(&app, &format!("{collection}/{unknown}"), "corp").await;
    }
    drop(app);
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[tokio::test]
async fn scim_resource_types_resolve_in_schemas_with_scoped_subset() {
    let app = setup().await;
    let schemas = get_json(&app, "/scim/v2/Schemas", None).await;
    let by_id = |id: &str| {
        schemas["Resources"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["id"] == id)
            .unwrap_or_else(|| panic!("{id} is advertised"))
            .clone()
    };
    let names = |schema: &serde_json::Value| {
        let mut names: Vec<String> = schema["attributes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| a["name"].as_str().unwrap().to_string())
            .collect();
        names.sort_unstable();
        names
    };
    let types = get_json(&app, "/scim/v2/ResourceTypes", None).await;
    let resources = types["Resources"].as_array().unwrap();
    assert_eq!(resources.len(), 4);
    for resource in resources {
        let schema = resource["schema"].as_str().unwrap();
        assert!(
            by_id(schema)["id"] == schema,
            "ResourceTypes schema {schema} resolves in /Schemas"
        );
        for extension in resource
            .get("schemaExtensions")
            .and_then(|v| v.as_array())
            .into_iter()
            .flatten()
        {
            let schema = extension["schema"].as_str().unwrap();
            assert!(
                by_id(schema)["id"] == schema,
                "ResourceTypes extension {schema} resolves in /Schemas"
            );
        }
    }
    let device = resources
        .iter()
        .find(|r| r["id"] == "Device")
        .expect("Device resource type is advertised");
    assert_eq!(device["schema"], CORE_DEVICE_SCHEMA);
    assert_eq!(
        device["schemaExtensions"],
        serde_json::json!([{"schema": DEVICE_EXTENSION_SCHEMA, "required": false}])
    );
    let subscription = resources
        .iter()
        .find(|r| r["id"] == "EventSubscription")
        .expect("EventSubscription resource type is advertised");
    assert_eq!(subscription["schema"], EVENT_SUBSCRIPTION_SCHEMA);
    assert!(subscription.get("schemaExtensions").is_none());
    let core_device = by_id(CORE_DEVICE_SCHEMA);
    assert_eq!(
        names(&core_device),
        [
            "active".to_string(),
            "displayName".to_string(),
            "externalId".to_string(),
            "mudUrl".to_string(),
        ]
    );
    let core_attribute = |name: &str| {
        core_device["attributes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|attribute| attribute["name"] == name)
            .unwrap_or_else(|| panic!("Device {name} is advertised"))
            .clone()
    };
    let active = core_attribute("active");
    assert_eq!(active["type"], "boolean");
    assert_eq!(active["required"], true);
    assert_eq!(active["mutability"], "readWrite");
    assert_eq!(active["returned"], "default");
    for name in ["displayName", "externalId", "mudUrl"] {
        let attribute = core_attribute(name);
        assert_eq!(attribute["type"], "string");
        assert_eq!(attribute["required"], false);
        assert_eq!(attribute["mutability"], "readWrite");
        assert_eq!(attribute["returned"], "default");
    }
    assert_eq!(core_attribute("displayName")["caseExact"], false);
    assert_eq!(core_attribute("externalId")["caseExact"], true);
    assert_eq!(core_attribute("mudUrl")["caseExact"], true);
    assert!(
        core_device["description"]
            .as_str()
            .unwrap()
            .contains("RFC 9944 core subset"),
        "scoped Device description must identify the implemented RFC core subset"
    );
    let extension = by_id(DEVICE_EXTENSION_SCHEMA);
    assert_eq!(
        names(&extension),
        [
            "lastSeen".to_string(),
            "manufacturer".to_string(),
            "model".to_string(),
            "os".to_string(),
            "osVersion".to_string()
        ]
    );
    assert!(
        extension["description"]
            .as_str()
            .unwrap()
            .contains("QID Device metadata"),
        "QID metadata must not be advertised as an RFC 9944 extension"
    );
    for attribute in extension["attributes"].as_array().unwrap() {
        assert_eq!(attribute["required"], false);
        assert_eq!(attribute["mutability"], "readWrite");
        assert_eq!(attribute["returned"], "default");
    }
    assert_eq!(
        EVENT_SUBSCRIPTION_SCHEMA,
        "https://github.com/t-koba/qid/scim/schemas/EventSubscription"
    );
    let subscription_schema = by_id(EVENT_SUBSCRIPTION_SCHEMA);
    assert_eq!(
        names(&subscription_schema),
        [
            "callback".to_string(),
            "createdAt".to_string(),
            "enabled".to_string(),
            "eventTypes".to_string()
        ]
    );
    assert_eq!(
        subscription_schema["attributes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|attribute| attribute["name"] == "eventTypes")
            .unwrap()["caseExact"],
        true
    );
    assert_eq!(
        subscription_schema["attributes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|attribute| attribute["name"] == "enabled")
            .unwrap()["required"],
        false
    );
    assert!(
        subscription_schema["description"]
            .as_str()
            .unwrap()
            .contains("implemented subset"),
        "scoped subscription description must not claim full conformance"
    );
}

#[tokio::test]
async fn scim_user_schema_discovery_matches_created_and_returned_name_and_emails() {
    let app = setup().await;
    let schemas = get_json(&app, "/scim/v2/Schemas", None).await;
    let user_schema = schemas["Resources"]
        .as_array()
        .unwrap()
        .iter()
        .find(|resource| resource["id"] == CORE_USER_SCHEMA)
        .expect("core User schema is advertised");
    let user_attributes = user_schema["attributes"].as_array().unwrap();
    let discovered = |name: &str| {
        user_attributes
            .iter()
            .find(|attribute| attribute["name"] == name)
            .unwrap_or_else(|| panic!("{name} is advertised"))
    };

    assert_eq!(
        discovered("name"),
        &serde_json::json!({
            "name": "name",
            "type": "complex",
            "multiValued": false,
            "required": false,
            "subAttributes": [
                {"name": "formatted", "type": "string", "multiValued": false, "required": false},
                {"name": "familyName", "type": "string", "multiValued": false, "required": false},
                {"name": "givenName", "type": "string", "multiValued": false, "required": false},
                {"name": "middleName", "type": "string", "multiValued": false, "required": false},
                {"name": "honorificPrefix", "type": "string", "multiValued": false, "required": false},
                {"name": "honorificSuffix", "type": "string", "multiValued": false, "required": false}
            ]
        })
    );
    assert_eq!(
        discovered("emails"),
        &serde_json::json!({
            "name": "emails",
            "type": "complex",
            "multiValued": true,
            "required": false,
            "subAttributes": [
                {"name": "value", "type": "string", "multiValued": false, "required": false},
                {"name": "display", "type": "string", "multiValued": false, "required": false},
                {"name": "type", "type": "string", "multiValued": false, "required": false},
                {"name": "primary", "type": "boolean", "multiValued": false, "required": false}
            ]
        })
    );

    let request = serde_json::json!({
        "realm": "corp",
        "schemas": [CORE_USER_SCHEMA],
        "userName": "schema-discovery@example.com",
        "name": {
            "formatted": "Dr. Ada Lovelace",
            "familyName": "Lovelace",
            "givenName": "Ada",
            "middleName": "Byron",
            "honorificPrefix": "Dr.",
            "honorificSuffix": "III"
        },
        "emails": [
            {"value": "ada@example.com", "display": "Work", "type": "work", "primary": true},
            {"value": "ada.home@example.com", "display": "Home", "type": "home", "primary": false}
        ]
    });
    let response = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/scim/v2/Users")
                .header("Content-Type", "application/json")
                .body(Body::from(request.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);
    let created = response_json(response).await;
    assert_eq!(created["name"], request["name"]);
    assert_eq!(created["emails"], request["emails"]);
}

#[tokio::test]
async fn scim_owned_external_id_is_immutable_and_reconciles_with_directory_sync() {
    let (app, repo, _store_path) = setup_with_store().await;
    const DN: &str = "uid=alice,ou=people,dc=example,dc=com";
    const OWNER: &str = "provider-a";

    // Create an unowned user, then mark it provider-owned like directory sync would.
    let create_request = Request::builder()
        .method(Method::POST)
        .uri("/scim/v2/Users")
        .header("Content-Type", "application/json")
        .body(Body::from(format!(
            r#"{{"realm":"corp","externalId":"{DN}","userName":"alice@example.com"}}"#,
        )))
        .unwrap();
    let create_response = app.clone().oneshot(create_request).await.unwrap();
    assert_eq!(create_response.status(), StatusCode::CREATED);
    let created = response_json(create_response).await;
    let id = created["id"].as_str().unwrap().to_string();
    assert!(created.get("directory_provider_id").is_none());
    assert!(created.get("directoryProviderId").is_none());

    let mut owned = repo.get_scim_user(&id).await.unwrap().unwrap();
    owned.directory_provider_id = Some(OWNER.to_string());
    repo.update_scim_user(&owned).await.unwrap();

    // PUT with a different externalId must fail closed with 409 and change nothing.
    let put_changed = Request::builder()
        .method(Method::PUT)
        .uri(format!("/scim/v2/Users/{id}"))
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"realm":"corp","externalId":"uid=eve,ou=people,dc=example,dc=com","userName":"alice@example.com"}"#,
        ))
        .unwrap();
    let put_changed_response = app.clone().oneshot(put_changed).await.unwrap();
    assert_eq!(put_changed_response.status(), StatusCode::CONFLICT);
    let put_changed_body = response_json(put_changed_response).await;
    assert!(
        put_changed_body["error"]
            .as_str()
            .unwrap()
            .starts_with("conflict:"),
        "unexpected error body: {put_changed_body}"
    );
    assert!(
        !put_changed_body["error"].as_str().unwrap().contains(OWNER),
        "internal provider ownership must not be disclosed: {put_changed_body}"
    );

    // PATCH replace/add with a different externalId must fail closed.
    for op in ["add", "replace"] {
        let patch_changed = Request::builder()
            .method(Method::PATCH)
            .uri(format!("/scim/v2/Users/{id}"))
            .header("Content-Type", "application/json")
            .body(Body::from(format!(
                r#"{{"Operations":[{{"op":"{op}","path":"externalId","value":"uid=eve,ou=people,dc=example,dc=com"}}]}}"#,
            )))
            .unwrap();
        let patch_response = app.clone().oneshot(patch_changed).await.unwrap();
        assert_eq!(patch_response.status(), StatusCode::CONFLICT, "op {op}");
        let patch_body = response_json(patch_response).await;
        assert!(
            patch_body["error"]
                .as_str()
                .unwrap()
                .starts_with("conflict:"),
            "unexpected error body for {op}: {patch_body}"
        );
        assert!(
            !patch_body["error"].as_str().unwrap().contains(OWNER),
            "internal provider ownership must not be disclosed: {patch_body}"
        );
    }

    // PATCH remove must fail closed.
    let patch_remove = Request::builder()
        .method(Method::PATCH)
        .uri(format!("/scim/v2/Users/{id}"))
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"Operations":[{"op":"remove","path":"externalId"}]}"#,
        ))
        .unwrap();
    let patch_remove_response = app.clone().oneshot(patch_remove).await.unwrap();
    assert_eq!(patch_remove_response.status(), StatusCode::CONFLICT);
    let patch_remove_body = response_json(patch_remove_response).await;
    assert!(
        patch_remove_body["error"]
            .as_str()
            .unwrap()
            .starts_with("conflict:")
    );
    assert!(
        !patch_remove_body["error"].as_str().unwrap().contains(OWNER),
        "internal provider ownership must not be disclosed: {patch_remove_body}"
    );

    // Rejections must not mutate the stored row.
    let stored = repo.get_scim_user(&id).await.unwrap().unwrap();
    assert_eq!(stored.external_id.as_deref(), Some(DN));
    assert_eq!(stored.directory_provider_id.as_deref(), Some(OWNER));
    assert_eq!(stored.user_name, "alice@example.com");

    // Identical round-trips are allowed and keep the stored DN.
    let put_equal = Request::builder()
        .method(Method::PUT)
        .uri(format!("/scim/v2/Users/{id}"))
        .header("Content-Type", "application/json")
        .body(Body::from(format!(
            r#"{{"realm":"corp","externalId":"{DN}","userName":"alice@example.com"}}"#,
        )))
        .unwrap();
    let put_equal_response = app.clone().oneshot(put_equal).await.unwrap();
    assert_eq!(put_equal_response.status(), StatusCode::OK);
    let put_equal_body = response_json(put_equal_response).await;
    assert_eq!(put_equal_body["externalId"], DN);
    assert!(put_equal_body.get("directory_provider_id").is_none());
    assert!(put_equal_body.get("directoryProviderId").is_none());

    for op in ["add", "replace"] {
        let patch_equal = Request::builder()
            .method(Method::PATCH)
            .uri(format!("/scim/v2/Users/{id}"))
            .header("Content-Type", "application/json")
            .body(Body::from(format!(
                r#"{{"Operations":[{{"op":"{op}","path":"externalId","value":"{DN}"}}]}}"#,
            )))
            .unwrap();
        let patch_equal_response = app.clone().oneshot(patch_equal).await.unwrap();
        assert_eq!(patch_equal_response.status(), StatusCode::OK, "op {op}");
        let patch_equal_body = response_json(patch_equal_response).await;
        assert_eq!(patch_equal_body["externalId"], DN);
    }

    // PUT with omitted externalId preserves the owned DN and still allows
    // unrelated attribute updates.
    let put_omitted = Request::builder()
        .method(Method::PUT)
        .uri(format!("/scim/v2/Users/{id}"))
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"realm":"corp","userName":"alice-new@example.com"}"#,
        ))
        .unwrap();
    let put_omitted_response = app.clone().oneshot(put_omitted).await.unwrap();
    assert_eq!(put_omitted_response.status(), StatusCode::OK);
    let put_omitted_body = response_json(put_omitted_response).await;
    assert_eq!(put_omitted_body["externalId"], DN);
    assert_eq!(put_omitted_body["userName"], "alice-new@example.com");
    assert!(put_omitted_body.get("directory_provider_id").is_none());
    assert!(put_omitted_body.get("directoryProviderId").is_none());

    // Restore the original userName so the reconciliation check below sees the
    // owned sync key only.
    let put_restore = Request::builder()
        .method(Method::PUT)
        .uri(format!("/scim/v2/Users/{id}"))
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"realm":"corp","userName":"alice@example.com"}"#,
        ))
        .unwrap();
    let put_restore_response = app.clone().oneshot(put_restore).await.unwrap();
    assert_eq!(put_restore_response.status(), StatusCode::OK);

    // An owned row with a missing stored external_id must also fail closed:
    // SCIM cannot supply the missing raw DN.
    let missing_create = Request::builder()
        .method(Method::POST)
        .uri("/scim/v2/Users")
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"realm":"corp","userName":"nodn@example.com"}"#,
        ))
        .unwrap();
    let missing_response = app.clone().oneshot(missing_create).await.unwrap();
    assert_eq!(missing_response.status(), StatusCode::CREATED);
    let missing_created = response_json(missing_response).await;
    let missing_id = missing_created["id"].as_str().unwrap().to_string();
    let mut missing_owned = repo.get_scim_user(&missing_id).await.unwrap().unwrap();
    missing_owned.directory_provider_id = Some(OWNER.to_string());
    repo.update_scim_user(&missing_owned).await.unwrap();
    let missing_patch = Request::builder()
        .method(Method::PATCH)
        .uri(format!("/scim/v2/Users/{missing_id}"))
        .header("Content-Type", "application/json")
        .body(Body::from(format!(
            r#"{{"Operations":[{{"op":"replace","path":"externalId","value":"{DN}"}}]}}"#,
        )))
        .unwrap();
    let missing_patch_response = app.clone().oneshot(missing_patch).await.unwrap();
    assert_eq!(missing_patch_response.status(), StatusCode::CONFLICT);
    let missing_put = Request::builder()
        .method(Method::PUT)
        .uri(format!("/scim/v2/Users/{missing_id}"))
        .header("Content-Type", "application/json")
        .body(Body::from(format!(
            r#"{{"realm":"corp","externalId":"{DN}","userName":"nodn@example.com"}}"#,
        )))
        .unwrap();
    let missing_put_response = app.clone().oneshot(missing_put).await.unwrap();
    assert_eq!(missing_put_response.status(), StatusCode::CONFLICT);
    let missing_stored = repo.get_scim_user(&missing_id).await.unwrap().unwrap();
    assert_eq!(missing_stored.external_id, None);
    assert_eq!(missing_stored.directory_provider_id.as_deref(), Some(OWNER));
    repo.delete_scim_user(&missing_id, None).await.unwrap();

    // Provider reconciliation still resolves the same owned row: run the real
    // directory sync after the rejected SCIM mutations and the allowed
    // unchanged/equal round trips.
    let sync_state = scim_test_state(repo.clone());
    let sync_result = qid_directory::sync_ldap_entries(
        &sync_state,
        "corp",
        OWNER,
        &[qid_directory::LdapDirectoryEntry {
            dn: DN.to_string(),
            uid: "alice@example.com".to_string(),
            mail: Some("alice@example.com".to_string()),
            display_name: Some("Alice Example".to_string()),
            department: Some("Platform".to_string()),
            manager_dn: None,
            enabled: true,
        }],
        qid_directory::LdapSyncOptions {
            deactivate_missing: false,
            synced_at: 2_000,
            plan: false,
        },
    )
    .await
    .unwrap();
    assert!(sync_result.created_user_ids.is_empty());
    assert_eq!(sync_result.updated_user_ids, vec![id.clone()]);
    assert!(sync_result.unchanged_user_ids.is_empty());
    let reconciled = repo.get_scim_user(&id).await.unwrap().unwrap();
    assert_eq!(reconciled.external_id.as_deref(), Some(DN));
    assert_eq!(reconciled.directory_provider_id.as_deref(), Some(OWNER));
    assert_eq!(reconciled.user_name, "alice@example.com");
    let users = repo.list_scim_users(&"corp".into()).await.unwrap();
    let owned_matches: Vec<_> = users
        .iter()
        .filter(|user| user.directory_provider_id.as_deref() == Some(OWNER))
        .filter(|user| user.external_id.as_deref() == Some(DN))
        .collect();
    assert_eq!(owned_matches.len(), 1);
    assert_eq!(owned_matches[0].id, id);
    assert_eq!(users.len(), 1);
}

#[tokio::test]
async fn scim_unowned_external_id_remains_mutable() {
    let (app, repo, _store_path) = setup_with_store().await;
    let create_request = Request::builder()
        .method(Method::POST)
        .uri("/scim/v2/Users")
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"realm":"corp","externalId":"hr-1","userName":"bob@example.com"}"#,
        ))
        .unwrap();
    let create_response = app.clone().oneshot(create_request).await.unwrap();
    assert_eq!(create_response.status(), StatusCode::CREATED);
    let created = response_json(create_response).await;
    let id = created["id"].as_str().unwrap().to_string();

    // Unowned PUT may change externalId (existing merge behavior).
    let put_request = Request::builder()
        .method(Method::PUT)
        .uri(format!("/scim/v2/Users/{id}"))
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"realm":"corp","externalId":"hr-2","userName":"bob@example.com"}"#,
        ))
        .unwrap();
    let put_response = app.clone().oneshot(put_request).await.unwrap();
    assert_eq!(put_response.status(), StatusCode::OK);
    assert_eq!(response_json(put_response).await["externalId"], "hr-2");

    // Unowned PATCH may change and then clear externalId.
    let patch_request = Request::builder()
        .method(Method::PATCH)
        .uri(format!("/scim/v2/Users/{id}"))
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"Operations":[{"op":"replace","path":"externalId","value":"hr-3"}]}"#,
        ))
        .unwrap();
    let patch_response = app.clone().oneshot(patch_request).await.unwrap();
    assert_eq!(patch_response.status(), StatusCode::OK);
    assert_eq!(response_json(patch_response).await["externalId"], "hr-3");

    let remove_request = Request::builder()
        .method(Method::PATCH)
        .uri(format!("/scim/v2/Users/{id}"))
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"Operations":[{"op":"remove","path":"externalId"}]}"#,
        ))
        .unwrap();
    let remove_response = app.clone().oneshot(remove_request).await.unwrap();
    assert_eq!(remove_response.status(), StatusCode::OK);

    let stored = repo.get_scim_user(&id).await.unwrap().unwrap();
    assert_eq!(stored.external_id, None);
    assert_eq!(stored.directory_provider_id, None);
}

#[tokio::test]
async fn scim_enterprise_deprovisioned_at_is_server_owned() {
    let (app, repo, _store_path) = setup_with_store().await;

    // Create with a forged enterprise marker: storage and response must drop it.
    let create_request = Request::builder()
        .method(Method::POST)
        .uri("/scim/v2/Users")
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"realm":"corp","externalId":"hr-forge","userName":"forge@example.com","urn:ietf:params:scim:schemas:extension:enterprise:2.0:User":{"department":"Engineering","deprovisioned_at":1050}}"#,
        ))
        .unwrap();
    let create_response = app.clone().oneshot(create_request).await.unwrap();
    assert_eq!(create_response.status(), StatusCode::CREATED);
    let created = response_json(create_response).await;
    let id = created["id"].as_str().unwrap().to_string();
    assert_eq!(created[ENTERPRISE_USER_SCHEMA]["department"], "Engineering");
    assert!(
        created[ENTERPRISE_USER_SCHEMA]
            .get("deprovisioned_at")
            .is_none()
    );
    let stored = repo.get_scim_user(&id).await.unwrap().unwrap();
    assert_eq!(stored.deprovisioned_at, None);
    assert!(stored.enterprise_json.get("deprovisioned_at").is_none());
    assert_eq!(stored.enterprise_json["department"], "Engineering");

    // Seed a trusted timestamp like directory sync would, with a stale forged
    // enterprise value alongside it.
    let mut trusted = stored;
    trusted.deprovisioned_at = Some(1_050);
    trusted.enterprise_json =
        serde_json::json!({"department": "Engineering", "deprovisioned_at": 9_999});
    repo.update_scim_user(&trusted).await.unwrap();

    let get_request = Request::builder()
        .method(Method::GET)
        .uri(format!("/scim/v2/Users/{id}"))
        .body(Body::empty())
        .unwrap();
    let get_response = app.clone().oneshot(get_request).await.unwrap();
    assert_eq!(get_response.status(), StatusCode::OK);
    let fetched = response_json(get_response).await;
    assert_eq!(fetched[ENTERPRISE_USER_SCHEMA]["department"], "Engineering");
    assert_eq!(fetched[ENTERPRISE_USER_SCHEMA]["deprovisioned_at"], 1_050);
    let version_before = fetched["meta"]["version"].as_str().unwrap().to_string();

    // PUT with a different forged marker must preserve the trusted timestamp
    // while still applying unrelated enterprise attributes.
    let put_request = Request::builder()
        .method(Method::PUT)
        .uri(format!("/scim/v2/Users/{id}"))
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"realm":"corp","externalId":"hr-forge","userName":"forge@example.com","urn:ietf:params:scim:schemas:extension:enterprise:2.0:User":{"department":"Platform","deprovisioned_at":9999}}"#,
        ))
        .unwrap();
    let put_response = app.clone().oneshot(put_request).await.unwrap();
    assert_eq!(put_response.status(), StatusCode::OK);
    let put_body = response_json(put_response).await;
    assert_eq!(put_body[ENTERPRISE_USER_SCHEMA]["department"], "Platform");
    assert_eq!(put_body[ENTERPRISE_USER_SCHEMA]["deprovisioned_at"], 1_050);
    let stored = repo.get_scim_user(&id).await.unwrap().unwrap();
    assert_eq!(stored.deprovisioned_at, Some(1_050));
    assert!(stored.enterprise_json.get("deprovisioned_at").is_none());
    assert_eq!(stored.enterprise_json["department"], "Platform");

    // PATCH replace of the timestamp must not change the authority.
    let patch_forge = Request::builder()
        .method(Method::PATCH)
        .uri(format!("/scim/v2/Users/{id}"))
        .header("Content-Type", "application/json")
        .body(Body::from(format!(
            "{{\"Operations\":[{{\"op\":\"replace\",\"path\":\"{ENTERPRISE_USER_SCHEMA}:deprovisioned_at\",\"value\":7777}},{{\"op\":\"replace\",\"path\":\"{ENTERPRISE_USER_SCHEMA}:department\",\"value\":\"Research\"}}]}}"
        )))
        .unwrap();
    let patch_response = app.clone().oneshot(patch_forge).await.unwrap();
    assert_eq!(patch_response.status(), StatusCode::OK);
    let patched = response_json(patch_response).await;
    assert_eq!(patched[ENTERPRISE_USER_SCHEMA]["department"], "Research");
    assert_eq!(patched[ENTERPRISE_USER_SCHEMA]["deprovisioned_at"], 1_050);
    let stored = repo.get_scim_user(&id).await.unwrap().unwrap();
    assert_eq!(stored.deprovisioned_at, Some(1_050));
    assert!(stored.enterprise_json.get("deprovisioned_at").is_none());

    // PATCH remove of the timestamp must not clear the authority.
    let patch_remove = Request::builder()
        .method(Method::PATCH)
        .uri(format!("/scim/v2/Users/{id}"))
        .header("Content-Type", "application/json")
        .body(Body::from(format!(
            "{{\"Operations\":[{{\"op\":\"remove\",\"path\":\"{ENTERPRISE_USER_SCHEMA}:deprovisioned_at\"}}]}}"
        )))
        .unwrap();
    let patch_remove_response = app.clone().oneshot(patch_remove).await.unwrap();
    assert_eq!(patch_remove_response.status(), StatusCode::OK);
    let removed = response_json(patch_remove_response).await;
    assert_eq!(removed[ENTERPRISE_USER_SCHEMA]["deprovisioned_at"], 1_050);
    let stored = repo.get_scim_user(&id).await.unwrap().unwrap();
    assert_eq!(stored.deprovisioned_at, Some(1_050));

    // PUT without an enterprise body preserves the timestamp.
    let put_omit = Request::builder()
        .method(Method::PUT)
        .uri(format!("/scim/v2/Users/{id}"))
        .header("Content-Type", "application/json")
        .header(IF_MATCH, version_before.as_str())
        .body(Body::from(
            r#"{"realm":"corp","externalId":"hr-forge","userName":"forge2@example.com"}"#,
        ))
        .unwrap();
    // Version changed since creation, so a stale If-Match must fail; retry
    // without it to prove the merge path still preserves the timestamp.
    let stale = app.clone().oneshot(put_omit).await.unwrap();
    assert_eq!(stale.status(), StatusCode::PRECONDITION_FAILED);
    let put_retry = Request::builder()
        .method(Method::PUT)
        .uri(format!("/scim/v2/Users/{id}"))
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"realm":"corp","externalId":"hr-forge","userName":"forge2@example.com"}"#,
        ))
        .unwrap();
    let put_retry_response = app.clone().oneshot(put_retry).await.unwrap();
    assert_eq!(put_retry_response.status(), StatusCode::OK);
    let retried = response_json(put_retry_response).await;
    assert_eq!(retried[ENTERPRISE_USER_SCHEMA]["deprovisioned_at"], 1_050);
    let stored = repo.get_scim_user(&id).await.unwrap().unwrap();
    assert_eq!(stored.deprovisioned_at, Some(1_050));
}

const CUSTOM_URN: &str = "urn:example:Custom";
const LOWER_CUSTOM_URN: &str = "urn:example:custom";
const LOWER_CUSTOM_STORAGE_KEY: &str = "custom-case-variant";
const CUSTOM_ALIAS: &str = "URN:EXAMPLE:Custom";
const ENTERPRISE_ALIAS: &str = "URN:IETF:params:scim:schemas:extension:enterprise:2.0:User";
const CUSTOM_DISCOVERY_URN: &str = "urn:example:Profile/Region%2FUnit";
const UNSUPPORTED_ERROR: &str = "unsupported SCIM schema extension";

async fn post_user(app: &Router, body: &str) -> (StatusCode, serde_json::Value) {
    let request = Request::builder()
        .method(Method::POST)
        .uri("/scim/v2/Users")
        .header("Content-Type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let json = response_json(response).await;
    (status, json)
}

async fn get_user_resource(app: &Router, id: &str) -> serde_json::Value {
    let request = Request::builder()
        .method(Method::GET)
        .uri(format!("/scim/v2/Users/{id}"))
        .body(Body::empty())
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    response_json(response).await
}

#[test]
fn scim_custom_schema_config_rejects_ambiguous_or_unsupported_definitions() {
    let mut config = scim_test_config();
    config.realms.truncate(1);
    config.realms[0].issuer = "https://id.example.com/realms/corp".into();
    config.realms[0].protocols.scim.enabled = true;
    let valid = custom_schema(CUSTOM_URN, "Custom", "customAttr");
    let lower = custom_schema(LOWER_CUSTOM_URN, "Other", "customAttr");
    config.realms[0].protocols.scim.custom_schemas = vec![
        qid_core::config::CustomScimSchemaConfig {
            storage_key: Some(LOWER_CUSTOM_URN.into()),
            ..valid.clone()
        },
        qid_core::config::CustomScimSchemaConfig {
            storage_key: Some(LOWER_CUSTOM_STORAGE_KEY.into()),
            ..lower.clone()
        },
        custom_schema(CUSTOM_DISCOVERY_URN, "Profile", "label"),
    ];
    config.validate().unwrap();

    // Disabled protocol configuration is still validated.
    config.realms[0].protocols.scim.enabled = false;
    let mut invalid = vec![(vec![valid.clone(), lower], "unique storage key")];
    let mut duplicate_key = custom_schema(CUSTOM_DISCOVERY_URN, "Profile", "label");
    duplicate_key.storage_key = Some(LOWER_CUSTOM_URN.into());
    invalid.push((vec![valid.clone(), duplicate_key], "unique storage key"));
    for key in [
        "",
        " ",
        "surrounding ",
        "tab\tkey",
        "quote\"key",
        "slash\\key",
    ] {
        let mut schema = valid.clone();
        schema.storage_key = Some(key.into());
        invalid.push((vec![schema], "non-blank storage key"));
    }
    for id in [
        "urn:x:bad",
        "urn:example:",
        "urn:example:bad%q",
        CORE_USER_SCHEMA,
        ENTERPRISE_USER_SCHEMA,
        &ENTERPRISE_USER_SCHEMA.to_ascii_uppercase(),
    ] {
        invalid.push((
            vec![custom_schema(id, "Custom", "customAttr")],
            "schema URN",
        ));
    }
    invalid.push((
        vec![
            valid.clone(),
            custom_schema(CUSTOM_ALIAS, "Duplicate", "ok"),
        ],
        "schema URN",
    ));
    invalid.push((
        vec![
            custom_schema(CUSTOM_DISCOVERY_URN, "Profile", "label"),
            custom_schema("urn:example:Profile/Region%2fUnit", "Duplicate", "ok"),
        ],
        "schema URN",
    ));
    invalid.push((
        vec![
            valid.clone(),
            custom_schema(&format!("{CUSTOM_URN}:customAttr"), "Collision", "ok"),
        ],
        "attribute path",
    ));
    invalid.push((vec![custom_schema(CUSTOM_URN, " ", "ok")], "schema name"));
    invalid.push((
        vec![custom_schema(CUSTOM_URN, "Custom", "invalid.name")],
        "attribute name",
    ));
    let mut duplicate = valid.clone();
    duplicate
        .attributes
        .push(qid_core::config::CustomScimAttributeConfig {
            name: "CUSTOMATTR".into(),
            ..valid.attributes[0].clone()
        });
    invalid.push((vec![duplicate], "attribute name"));
    for (field, value, detail) in [
        ("type", "complex", "subattributes"),
        ("type", "number", "type"),
        ("mutability", "ignored", "mutability"),
        ("returned", "ignored", "returned"),
        ("mutability", "writeOnly", "returned"),
    ] {
        let mut schema = valid.clone();
        let attr = &mut schema.attributes[0];
        *match field {
            "type" => &mut attr.r#type,
            "mutability" => &mut attr.mutability,
            _ => &mut attr.returned,
        } = value.into();
        invalid.push((vec![schema], detail));
    }
    for (schemas, detail) in invalid {
        config.realms[0].protocols.scim.custom_schemas = schemas;
        let error = config.validate().unwrap_err().to_string();
        assert!(error.contains(detail), "{detail}: {error}");
    }
}

async fn custom_user_request(
    app: &Router,
    method: Method,
    uri: &str,
    data: serde_json::Value,
    version: Option<&str>,
    expected: StatusCode,
) -> (Option<String>, serde_json::Value) {
    let mut request = Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/scim+json");
    if let Some(version) = version {
        request = request.header(IF_MATCH, version);
    }
    let response = app
        .clone()
        .oneshot(request.body(Body::from(data.to_string())).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let etag = response
        .headers()
        .get(ETAG)
        .map(|value| value.to_str().unwrap().to_owned());
    let body = response_json(response).await;
    assert_eq!(status, expected, "{body}");
    (etag, body)
}

async fn assert_custom_user_get_selection(app: &Router) {
    use serde_json::{Value, json};

    let (_, created) = custom_user_request(
        app,
        Method::POST,
        "/scim/v2/Users",
        json!({
            "userName": "get-projection",
            "name": {"givenName": "Ada", "familyName": "Lovelace"},
            "emails": [{"value": "ada@example.test"}],
            "schemas": [CORE_USER_SCHEMA, ENTERPRISE_USER_SCHEMA, CUSTOM_URN],
            (ENTERPRISE_USER_SCHEMA): {"department": "Search Team"},
            (CUSTOM_URN): {
                "label": "Profile",
                "enabled": false,
                "memo": "requested",
                "secret": "private"
            }
        }),
        None,
        StatusCode::CREATED,
    )
    .await;
    let id = created["id"].as_str().unwrap();
    let uri = format!("/scim/v2/Users/{id}");

    let (_, selected) = custom_user_request(
        app,
        Method::GET,
        &format!("{uri}?attributes=userName"),
        Value::Null,
        None,
        StatusCode::OK,
    )
    .await;
    assert_eq!(selected["id"], id);
    assert_eq!(selected["userName"], "get-projection");
    assert_eq!(selected[CUSTOM_URN], json!({"enabled": false}));
    assert_eq!(selected["schemas"], json!([CORE_USER_SCHEMA, CUSTOM_URN]));
    for field in ["active", "name", "emails", "meta", ENTERPRISE_USER_SCHEMA] {
        assert!(selected.get(field).is_none(), "{field} is not selected");
    }

    let selectors = format!("userName,schemas,meta,{CUSTOM_URN}:memo,{ENTERPRISE_USER_SCHEMA}");
    let (_, selected) = custom_user_request(
        app,
        Method::GET,
        &format!("{uri}?attributes={selectors}"),
        Value::Null,
        None,
        StatusCode::OK,
    )
    .await;
    assert_eq!(selected["userName"], "get-projection");
    assert_eq!(
        selected[ENTERPRISE_USER_SCHEMA]["department"],
        "Search Team"
    );
    assert_eq!(
        selected[CUSTOM_URN],
        json!({"enabled": false, "memo": "requested"})
    );
    assert!(
        selected["schemas"]
            .as_array()
            .unwrap()
            .iter()
            .any(|schema| schema == CUSTOM_URN)
    );
    assert!(selected.get("active").is_none());
    assert!(selected.get("name").is_none());
    assert!(selected.get("emails").is_none());
    assert!(selected.get("id").is_some());
    assert!(selected.get("meta").is_some());
    assert!(selected[CUSTOM_URN].get("label").is_none());
    assert!(selected[CUSTOM_URN].get("secret").is_none());

    let (_, excluded) = custom_user_request(
        app,
        Method::GET,
        &format!(
            "{uri}?excludedAttributes=userName,emails,meta,schemas,{CUSTOM_URN}:label,{CUSTOM_URN}:enabled"
        ),
        Value::Null,
        None,
        StatusCode::OK,
    )
    .await;
    for field in ["userName", "emails", "meta"] {
        assert!(excluded.get(field).is_none(), "{field} is excluded");
    }
    assert!(excluded.get("id").is_some());
    assert_eq!(
        excluded["schemas"],
        json!([CORE_USER_SCHEMA, ENTERPRISE_USER_SCHEMA, CUSTOM_URN])
    );
    assert!(excluded.get("active").is_some());
    assert!(excluded.get("name").is_some());
    assert_eq!(excluded[CUSTOM_URN], json!({"enabled": false}));

    let (_, list) = custom_user_request(
        app,
        Method::GET,
        "/scim/v2/Users?filter=userName%20eq%20%22get-projection%22&attributes=userName",
        Value::Null,
        None,
        StatusCode::OK,
    )
    .await;
    let listed = &list["Resources"][0];
    assert_eq!(listed["id"], id);
    assert_eq!(listed["userName"], "get-projection");
    assert!(listed.get("active").is_none());
    assert_eq!(listed["schemas"], json!([CORE_USER_SCHEMA, CUSTOM_URN]));
    assert_eq!(listed[CUSTOM_URN], json!({"enabled": false}));

    for (suffix, target) in [
        ("attributes=notSupported", "user"),
        ("attributes=name.givenName", "list"),
        ("excludedAttributes=urn:example:Custom:unknown", "user"),
        ("attributes=userName,,active", "list"),
    ] {
        let uri = if target == "list" {
            format!("/scim/v2/Users?{suffix}")
        } else {
            format!("{uri}?{suffix}")
        };
        custom_user_request(
            app,
            Method::GET,
            &uri,
            Value::Null,
            None,
            StatusCode::BAD_REQUEST,
        )
        .await;
    }
}

async fn assert_custom_search_selection(app: &Router) {
    use serde_json::json;

    for (user_name, memo) in [("projection-a", "by request"), ("projection-b", "second")] {
        custom_user_request(
            app,
            Method::POST,
            "/scim/v2/Users",
            json!({
                "userName": user_name,
                "schemas": [CORE_USER_SCHEMA, ENTERPRISE_USER_SCHEMA, CUSTOM_URN],
                (ENTERPRISE_USER_SCHEMA): {"department": "Search Team"},
                (CUSTOM_URN): {
                    "label": "Projection",
                    "memo": memo,
                    "secret": "hidden",
                    "enabled": false
                }
            }),
            None,
            StatusCode::CREATED,
        )
        .await;
    }

    let body = json!({
        "schemas": [SEARCH_SCHEMA],
        "filter": r#"userName sw "projection-""#,
        "count": 1,
        "attributes": [format!("{CUSTOM_URN}:memo"), format!("{CUSTOM_URN}:secret")],
        "excludedAttributes": [format!("{CUSTOM_URN}:enabled")]
    });
    let (_, first) = custom_user_request(
        app,
        Method::POST,
        "/scim/v2/Users/.search",
        body.clone(),
        None,
        StatusCode::OK,
    )
    .await;
    assert_eq!(first["totalResults"], 2);
    assert_eq!(first["itemsPerPage"], 1);
    let first_resource = &first["Resources"][0];
    assert_eq!(
        first_resource[CUSTOM_URN]["enabled"],
        serde_json::Value::Bool(false),
        "always-returned attributes are not removed by excludedAttributes"
    );
    assert!(first_resource[CUSTOM_URN].get("secret").is_none());
    assert!(first_resource[CUSTOM_URN].get("label").is_none());
    assert!(first_resource.get(ENTERPRISE_USER_SCHEMA).is_none());
    assert_eq!(
        first_resource["schemas"],
        json!([CORE_USER_SCHEMA, CUSTOM_URN])
    );
    assert!(first_resource.get("meta").is_none());
    for field in ["userName", "active", "name", "emails"] {
        assert!(
            first_resource.get(field).is_none(),
            "{field} is not selected"
        );
    }
    let first_memo = first_resource[CUSTOM_URN]["memo"].as_str().unwrap();

    let cursor = first["nextCursor"].as_str().unwrap();
    let (_, second) = custom_user_request(
        app,
        Method::POST,
        &format!("/scim/v2/Users/.search?cursor={cursor}"),
        body,
        None,
        StatusCode::OK,
    )
    .await;
    assert_eq!(second["totalResults"], 2);
    assert_eq!(second["startIndex"], 2);
    assert_eq!(second["itemsPerPage"], 1);
    assert!(second.get("nextCursor").is_none());
    let second_resource = &second["Resources"][0];
    assert_eq!(
        second_resource[CUSTOM_URN]["enabled"],
        serde_json::Value::Bool(false)
    );
    assert!(second_resource[CUSTOM_URN].get("secret").is_none());
    assert!(second_resource[CUSTOM_URN].get("label").is_none());
    let second_memo = second_resource[CUSTOM_URN]["memo"].as_str().unwrap();
    let mut memos = [first_memo, second_memo];
    memos.sort_unstable();
    assert_eq!(memos, ["by request", "second"]);

    let (_, selected_core) = custom_user_request(
        app,
        Method::POST,
        "/scim/v2/Users/.search",
        json!({
            "schemas": [SEARCH_SCHEMA],
            "filter": r#"userName eq "projection-a""#,
            "attributes": ["userName"]
        }),
        None,
        StatusCode::OK,
    )
    .await;
    let resource = &selected_core["Resources"][0];
    assert_eq!(resource["userName"], "projection-a");
    assert!(resource.get("active").is_none());
    assert!(resource.get("name").is_none());
    assert!(resource.get("emails").is_none());
    assert!(resource.get("id").is_some());
    assert_eq!(resource["schemas"], json!([CORE_USER_SCHEMA, CUSTOM_URN]));
    assert!(resource.get("meta").is_none());
    assert_eq!(
        resource[CUSTOM_URN]["enabled"],
        serde_json::Value::Bool(false)
    );
    assert!(resource[CUSTOM_URN].get("label").is_none());
    assert!(resource.get(ENTERPRISE_USER_SCHEMA).is_none());

    let (_, enterprise_selected) = custom_user_request(
        app,
        Method::POST,
        "/scim/v2/Users/.search",
        json!({
            "schemas": [SEARCH_SCHEMA],
            "filter": r#"userName eq "projection-a""#,
            "attributes": [ENTERPRISE_USER_SCHEMA, "schemas"]
        }),
        None,
        StatusCode::OK,
    )
    .await;
    let resource = &enterprise_selected["Resources"][0];
    assert_eq!(
        resource[ENTERPRISE_USER_SCHEMA]["department"],
        "Search Team"
    );
    assert!(resource.get("userName").is_none());
    assert!(resource[CUSTOM_URN].get("enabled").is_some());
    assert!(
        resource["schemas"]
            .as_array()
            .unwrap()
            .iter()
            .any(|schema| schema == CUSTOM_URN)
    );
    assert!(
        resource["schemas"]
            .as_array()
            .unwrap()
            .iter()
            .any(|schema| schema == ENTERPRISE_USER_SCHEMA)
    );

    let (_, excluded_core) = custom_user_request(
        app,
        Method::POST,
        "/scim/v2/Users/.search",
        json!({
            "schemas": [SEARCH_SCHEMA],
            "filter": r#"userName eq "projection-a""#,
            "excludedAttributes": ["emails", "schemas", "meta", "id"]
        }),
        None,
        StatusCode::OK,
    )
    .await;
    let resource = &excluded_core["Resources"][0];
    assert!(resource.get("emails").is_none());
    assert_eq!(
        resource["schemas"],
        json!([CORE_USER_SCHEMA, ENTERPRISE_USER_SCHEMA, CUSTOM_URN])
    );
    assert!(resource.get("meta").is_none());
    assert!(resource.get("id").is_some());
    assert!(resource.get("userName").is_some());
    assert!(resource.get("active").is_some());
    assert!(resource.get(ENTERPRISE_USER_SCHEMA).is_some());

    let (_, enterprise_excluded) = custom_user_request(
        app,
        Method::POST,
        "/scim/v2/Users/.search",
        json!({
            "schemas": [SEARCH_SCHEMA],
            "filter": r#"userName eq "projection-a""#,
            "excludedAttributes": [ENTERPRISE_USER_SCHEMA]
        }),
        None,
        StatusCode::OK,
    )
    .await;
    let resource = &enterprise_excluded["Resources"][0];
    assert!(resource.get(ENTERPRISE_USER_SCHEMA).is_none());
    assert!(
        !resource["schemas"]
            .as_array()
            .unwrap()
            .iter()
            .any(|schema| schema == ENTERPRISE_USER_SCHEMA)
    );

    for path in ["name.givenName", "notSupported"] {
        custom_user_request(
            app,
            Method::POST,
            "/scim/v2/Users/.search",
            json!({
                "schemas": [SEARCH_SCHEMA],
                "attributes": [path]
            }),
            None,
            StatusCode::BAD_REQUEST,
        )
        .await;
    }
}

fn custom_user_app<R: Repository>(
    repo: Arc<R>,
    schemas: Vec<qid_core::config::CustomScimSchemaConfig>,
) -> Router {
    let mut config = scim_test_config();
    config.realms[0].protocols.scim.custom_schemas = schemas;
    let signer = Arc::new(LocalSigner::from_secret("test", b"test-secret-for-tests"));
    qid_scim::scim_routes().with_state(Arc::new(
        SharedState::new(config, repo, signer, serde_json::json!({})).unwrap(),
    ))
}

async fn setup_custom_users(
    schema: qid_core::config::CustomScimSchemaConfig,
) -> (Router, Arc<FileRepository>, PathBuf) {
    let dir = std::env::temp_dir().join(format!("qid-scim-custom-{}", ulid::Ulid::new()));
    let repo = Arc::new(
        FileRepository::new(dir.join("store.json").to_str().unwrap())
            .await
            .unwrap(),
    );
    repo.migrate().await.unwrap();
    let app = custom_user_app(repo.clone(), vec![schema]);
    (app, repo, dir)
}

async fn setup_custom_sql_users(
    schema: qid_core::config::CustomScimSchemaConfig,
) -> (Router, SqliteTestDb) {
    let fixture = SqliteTestDb::setup().await;
    for realm in ["corp", "other"] {
        fixture
            .repo
            .create_realm(
                &"tenant".into(),
                &realm.into(),
                &format!("https://{realm}.example.com"),
                None,
            )
            .await
            .unwrap();
    }
    let app = custom_user_app(fixture.repo.clone(), vec![schema]);
    (app, fixture)
}

#[tokio::test]
async fn scim_discovery_custom_lookup_decodes_one_segment_in_the_authenticated_realm() {
    let (app, _, dir) =
        setup_custom_users(custom_schema(CUSTOM_DISCOVERY_URN, "Profile", "label")).await;
    // The path escape %2F represents a slash, but %252F represents the literal %2F in the URN.
    let detail = "Schemas/urn%3Aexample%3AProfile%2FRegion%252FUnit";
    let uri = format!("/scim/v2/{detail}");
    let schemas = get_json(&app, "/scim/v2/Schemas", Some("corp")).await;
    let advertised = schemas["Resources"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["id"] == CUSTOM_DISCOVERY_URN)
        .unwrap();
    assert_eq!(
        advertised["schemas"],
        serde_json::json!(["urn:ietf:params:scim:schemas:core:2.0:Schema"])
    );
    assert_eq!(&get_json(&app, &uri, Some("corp")).await, advertised);
    assert_eq!(
        &get_json(
            &app,
            "/scim/v2/Schemas/URN:EXAMPLE:Profile%2FRegion%252fUnit",
            Some("corp")
        )
        .await,
        advertised
    );
    for id in [
        "urn:example:profile%2FRegion%252FUnit",
        "urn:example:Profile%2FRegion%2FUnit",
    ] {
        assert_scim_discovery_not_found(&app, &format!("Schemas/{id}"), "corp").await;
    }
    assert_scim_discovery_not_found(&app, &format!("{detail}?realm=corp"), "other").await;

    for realm in ["corp", "other"] {
        let types = get_json(&app, "/scim/v2/ResourceTypes", Some(realm)).await;
        let advertised_user = types["Resources"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["id"] == "User")
            .unwrap();
        let user = get_json(&app, "/scim/v2/ResourceTypes/User?realm=corp", Some(realm)).await;
        assert_eq!(
            user["schemas"],
            serde_json::json!(["urn:ietf:params:scim:schemas:core:2.0:ResourceType"])
        );
        assert_eq!(user["name"], "User");
        assert_eq!(&user, advertised_user);
        let custom_extension =
            serde_json::json!({"schema": CUSTOM_DISCOVERY_URN, "required": false});
        assert_eq!(
            user["schemaExtensions"]
                .as_array()
                .unwrap()
                .contains(&custom_extension),
            realm == "corp"
        );
    }
    drop(app);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn scim_discovery_rejects_malformed_realm_query_keys() {
    let (app, _, dir) =
        setup_custom_users(custom_schema(CUSTOM_DISCOVERY_URN, "Profile", "label")).await;
    let detail = "urn%3Aexample%3AProfile%2FRegion%252FUnit";

    for path in [
        "/scim/v2/Schemas?realm%5B%5D=other",
        &format!("/scim/v2/Schemas/{detail}?realm.foo=other"),
        "/scim/v2/ResourceTypes?realm%5D=other",
        "/scim/v2/ResourceTypes/User?realm%5B=other",
    ] {
        custom_user_request(
            &app,
            Method::GET,
            path,
            serde_json::Value::Null,
            None,
            StatusCode::BAD_REQUEST,
        )
        .await;
    }

    let (_, corp) = custom_user_request(
        &app,
        Method::GET,
        "/scim/v2/Schemas?realm=corp",
        serde_json::Value::Null,
        None,
        StatusCode::OK,
    )
    .await;
    assert!(corp.to_string().contains(CUSTOM_DISCOVERY_URN));
    let (_, other) = custom_user_request(
        &app,
        Method::GET,
        "/scim/v2/Schemas?realm=other",
        serde_json::Value::Null,
        None,
        StatusCode::OK,
    )
    .await;
    assert!(!other.to_string().contains(CUSTOM_DISCOVERY_URN));
    let (_, case_variant) = custom_user_request(
        &app,
        Method::GET,
        "/scim/v2/Schemas?Realm%5B%5D=other",
        serde_json::Value::Null,
        None,
        StatusCode::OK,
    )
    .await;
    assert!(case_variant.to_string().contains(CUSTOM_DISCOVERY_URN));
    let (_, unrelated) = custom_user_request(
        &app,
        Method::GET,
        "/scim/v2/Schemas?trace=kept",
        serde_json::Value::Null,
        None,
        StatusCode::OK,
    )
    .await;
    assert!(unrelated.to_string().contains(CUSTOM_DISCOVERY_URN));

    drop(app);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn scim_decimal_attributes_distinguish_objects_from_numbers() {
    use serde_json::{Value, json};

    let mut schema = custom_schema(CUSTOM_URN, "Custom", "score");
    schema.attributes[0].r#type = "decimal".into();
    let (app, _, dir) = setup_custom_users(schema).await;
    let marker = json!({"$serde_json::private::Number": "1.0"});
    let exact_decimal = |digit| {
        format!("9007199254740992.00000000000000000{digit}")
            .parse::<serde_json::Number>()
            .unwrap()
    };
    let user = |score| json!({"userName": "decimals", (CUSTOM_URN): {"score": score}});
    let patch = |score| {
        json!({"Operations": [{
            "op": "replace", "path": format!("{CUSTOM_URN}:score"), "value": score
        }]})
    };
    let mut uri = "/scim/v2/Users".to_owned();
    for (index, method) in [Method::POST, Method::PUT, Method::PATCH]
        .into_iter()
        .enumerate()
    {
        let number = exact_decimal(index + 1);
        let payload = |score| {
            if method == Method::PATCH {
                patch(score)
            } else {
                user(score)
            }
        };
        let (_, rejected) = custom_user_request(
            &app,
            method.clone(),
            &uri,
            payload(marker.clone()),
            None,
            StatusCode::BAD_REQUEST,
        )
        .await;
        assert!(
            rejected
                .to_string()
                .contains("invalid SCIM custom attribute value"),
            "{rejected}"
        );
        let expected = if method == Method::POST {
            StatusCode::CREATED
        } else {
            StatusCode::OK
        };
        let (_, accepted) = custom_user_request(
            &app,
            method.clone(),
            &uri,
            payload(Value::Number(number.clone())),
            None,
            expected,
        )
        .await;
        assert_eq!(accepted[CUSTOM_URN]["score"].as_number(), Some(&number));
        if method == Method::POST {
            uri.push('/');
            uri.push_str(accepted["id"].as_str().unwrap());
        }
    }

    let number = exact_decimal(4);
    let path = uri.strip_prefix("/scim/v2").unwrap();
    let bulk = version_test_bulk(
        &app,
        json!({"failOnErrors": 0, "Operations": [
            {"method": "POST", "path": "/Users", "bulkId": "bad", "data": user(marker.clone())},
            {"method": "PUT", "path": path, "data": user(marker.clone())},
            {"method": "PATCH", "path": path, "data": patch(marker)},
            {"method": "PATCH", "path": path, "data": patch(Value::Number(number.clone()))}
        ]}),
    )
    .await;
    let results = bulk["Operations"].as_array().unwrap();
    assert_eq!(results.len(), 4);
    for result in &results[..3] {
        assert_eq!(result["status"], "400", "{result}");
        assert!(
            result["response"]["detail"]
                .as_str()
                .unwrap()
                .contains("invalid SCIM custom attribute value"),
            "{result}"
        );
    }
    assert_eq!(results[3]["status"], "200", "{bulk}");
    let stored = version_test_get(&app, &uri).await;
    assert_eq!(stored[CUSTOM_URN]["score"].as_number(), Some(&number));
    drop(app);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn configured_custom_user_extensions_round_trip_and_obey_metadata() {
    use serde_json::{Value, json};
    const USERS: &str = "/scim/v2/Users";
    let mut schema = custom_schema(CUSTOM_URN, "Custom", "label");
    schema.attributes[0].required = true;
    schema.attributes[0].case_exact = true;
    for (name, ty, multi, mutability, returned) in [
        ("badges", "integer", true, "", ""),
        ("enabled", "boolean", false, "", "always"),
        ("score", "decimal", false, "", ""),
        ("expires", "dateTime", false, "", ""),
        ("picture", "binary", false, "", ""),
        ("link", "reference", false, "", ""),
        ("key", "string", false, "immutable", ""),
        ("memo", "string", false, "", "request"),
        ("secret", "string", false, "writeOnly", ""),
    ] {
        schema
            .attributes
            .push(qid_core::config::CustomScimAttributeConfig {
                name: name.into(),
                r#type: ty.into(),
                multi_valued: multi,
                required: false,
                case_exact: false,
                mutability: mutability.into(),
                returned: returned.into(),
            });
    }
    let (app, repo, dir) = setup_custom_users(schema).await;
    let other_scope = app
        .clone()
        .layer(axum::Extension(qid_scim::ScimRequestContext {
            realm_id: "other".into(),
        }));
    let (_, discovery) = custom_user_request(
        &app,
        Method::GET,
        "/scim/v2/Schemas",
        Value::Null,
        None,
        StatusCode::OK,
    )
    .await;
    let found = discovery["Resources"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["id"] == CUSTOM_URN)
        .unwrap();
    assert_eq!(
        found["attributes"][0],
        json!({"name": "label", "type": "string", "multiValued": false, "caseExact": true, "required": true, "mutability": "readWrite", "returned": "default"})
    );
    let (_, types) = custom_user_request(
        &app,
        Method::GET,
        "/scim/v2/ResourceTypes",
        Value::Null,
        None,
        StatusCode::OK,
    )
    .await;
    assert_eq!(
        types["Resources"][0]["schemaExtensions"][1],
        json!({"schema": CUSTOM_URN, "required": false})
    );
    let (_, other_discovery) = custom_user_request(
        &other_scope,
        Method::GET,
        "/scim/v2/Schemas?realm=corp",
        Value::Null,
        None,
        StatusCode::OK,
    )
    .await;
    assert!(!other_discovery.to_string().contains(CUSTOM_URN));

    let create = json!({"userName": "custom", "schemas": ["URN:IETF:params:scim:schemas:core:2.0:User", ENTERPRISE_ALIAS, CUSTOM_ALIAS],
        (CUSTOM_ALIAS): {"LABEL": "Ops", "badges": [1, 2], "enabled": false, "score": 2.5,
          "expires": "2031-01-02T03:04:05Z", "picture": "-w", "link": "/Users/123", "key": "once",
          "secret": "private", "memo": "by request"}, (ENTERPRISE_ALIAS): {"department": "Engineering"}});
    for invalid in [
        json!({"schemas": ["urn:example:custom"]}),
        json!({"urn:example:custom": {"label": "wrong NSS"}}),
        json!({(CUSTOM_URN): {"label": "duplicate"}}),
        json!({(ENTERPRISE_USER_SCHEMA): {"department": "duplicate"}}),
    ] {
        let mut payload = create.clone();
        payload
            .as_object_mut()
            .unwrap()
            .extend(invalid.as_object().unwrap().clone());
        custom_user_request(
            &app,
            Method::POST,
            USERS,
            payload,
            None,
            StatusCode::BAD_REQUEST,
        )
        .await;
    }
    custom_user_request(
        &other_scope,
        Method::POST,
        USERS,
        create.clone(),
        None,
        StatusCode::BAD_REQUEST,
    )
    .await;
    let (tag, created) =
        custom_user_request(&app, Method::POST, USERS, create, None, StatusCode::CREATED).await;
    let tag = tag.unwrap();
    let id = created["id"].as_str().unwrap();
    let uri = format!("{USERS}/{id}");
    assert_eq!(
        created["schemas"],
        json!([CORE_USER_SCHEMA, ENTERPRISE_USER_SCHEMA, CUSTOM_URN])
    );
    assert_eq!(created["meta"]["version"], tag);
    assert_eq!(created[CUSTOM_URN]["memo"], "by request");
    assert_eq!(created[ENTERPRISE_USER_SCHEMA]["department"], "Engineering");
    assert!(created.get(ENTERPRISE_ALIAS).is_none());
    assert!(created.get(CUSTOM_ALIAS).is_none());
    assert!(created[CUSTOM_URN].get("secret").is_none());
    let (_, full) =
        custom_user_request(&app, Method::GET, &uri, Value::Null, None, StatusCode::OK).await;
    assert_eq!(
        full[CUSTOM_URN],
        json!({"label": "Ops", "badges": [1, 2], "enabled": false, "score": 2.5,
          "expires": "2031-01-02T03:04:05Z", "picture": "-w", "link": "/Users/123", "key": "once"})
    );
    let (_, selected) = custom_user_request(
        &app,
        Method::GET,
        &format!("{uri}?attributes={CUSTOM_URN}:memo,{CUSTOM_URN}:secret"),
        Value::Null,
        None,
        StatusCode::OK,
    )
    .await;
    assert_eq!(
        selected[CUSTOM_URN],
        json!({"memo": "by request", "enabled": false})
    );

    assert_custom_search_selection(&app).await;

    let (_, list) = custom_user_request(
        &app,
        Method::GET,
        &format!(
            "{USERS}?filter={}:LaBeL%20eq%20%22Ops%22",
            CUSTOM_URN.to_ascii_uppercase()
        ),
        Value::Null,
        None,
        StatusCode::OK,
    )
    .await;
    assert_eq!(list["totalResults"], 1);
    assert_eq!(list["Resources"][0], full);

    for extension in [
        json!({"badges": [1]}),
        json!({"label": "x", "badges": [1.5]}),
        json!({"label": "x", "enabled": "true"}),
        json!({"label": "x", "expires": "2025-02-30T00:00:00Z"}),
        json!({"label": "x", "picture": "%%%"}),
        json!({"label": "x", "link": "http://"}),
        json!({"label": "x", "other": "unknown"}),
        json!({"label": "x", "LABEL": "duplicate"}),
        json!(["positionally invalid"]),
        Value::Null,
    ] {
        custom_user_request(
            &app,
            Method::POST,
            USERS,
            json!({"userName": "not-created", (CUSTOM_URN): extension}),
            None,
            StatusCode::BAD_REQUEST,
        )
        .await;
    }
    for path in [format!("{CUSTOM_URN}:label"), CUSTOM_URN.into()] {
        custom_user_request(&app, Method::PATCH, &uri, json!({"Operations": [
            {"op": "replace", "path": "userName", "value": "not-committed"}, {"op": "remove", "path": path}
        ]}), Some(&tag), StatusCode::BAD_REQUEST).await;
    }
    custom_user_request(
        &app,
        Method::PUT,
        &uri,
        json!({"userName": "not-committed", (CUSTOM_URN): {"label": "Ops", "key": "changed"}}),
        Some(&tag),
        StatusCode::BAD_REQUEST,
    )
    .await;

    let (updated_tag, updated) = custom_user_request(
        &app,
        Method::PATCH,
        &uri,
        json!({"Operations": [
            {"op": "add", "path": format!("{CUSTOM_URN}:badges"), "value": [3]},
            {"op": "replace", "value": {(CUSTOM_URN): {"memo": "explicit edit"}}},
            {"op": "remove", "path": format!("{CUSTOM_URN}:score")}
        ]}),
        Some(&tag),
        StatusCode::OK,
    )
    .await;
    let updated_tag = updated_tag.unwrap();
    assert_ne!(tag, updated_tag);
    assert_eq!(updated["userName"], "custom");
    assert_eq!(updated[CUSTOM_URN]["badges"], json!([1, 2, 3]));
    assert_eq!(updated[CUSTOM_URN]["memo"], "explicit edit");
    assert!(updated[CUSTOM_URN].get("score").is_none());

    let (_, bulk) = custom_user_request(&app, Method::POST, "/scim/v2/Bulk", json!({"schemas": [BULK_REQUEST_SCHEMA], "failOnErrors": 0, "Operations": [
        {"method": "PUT", "path": format!("/Users/{id}"), "version": tag, "data": {"userName": "stale"}},
        {"method": "PUT", "path": format!("/Users/{id}"), "version": updated_tag,
            "data": {"userName": "custom", (CUSTOM_URN): {"label": "Platform"}}},
        {"method": "PATCH", "path": format!("/Users/{id}"), "data": {"Operations": [
            {"op": "replace", "path": format!("{CUSTOM_URN}:secret"), "value": "new private value"}]}},
        {"method": "POST", "path": "/Users", "bulkId": "other", "data": {"userName": "other", (CUSTOM_URN): {"label": "new"}}}
    ]}), None, StatusCode::OK).await;
    let operations = bulk["Operations"].as_array().unwrap();
    assert_eq!(
        operations
            .iter()
            .map(|op| op["status"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["412", "200", "200", "201"]
    );
    assert_ne!(
        operations[1]["response"]["meta"]["version"],
        operations[2]["response"]["meta"]["version"]
    );
    let attrs = &operations[2]["response"][CUSTOM_URN];
    assert_eq!(attrs["label"], "Platform");
    assert_eq!(attrs["badges"], json!([1, 2, 3]));
    assert!(attrs.get("secret").is_none());
    let stored = repo.get_scim_user(id).await.unwrap().unwrap();
    assert_eq!(
        stored.custom_attributes[&CUSTOM_URN.to_ascii_lowercase()]["secret"],
        "new private value"
    );
    drop((app, other_scope, repo));
    let reopened = FileRepository::new(dir.join("store.json").to_str().unwrap())
        .await
        .unwrap();
    assert_eq!(reopened.get_scim_user(id).await.unwrap(), Some(stored));
    drop(reopened);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn custom_user_schemas_with_distinct_nss_case_keep_separate_values() {
    use serde_json::{Value, json};
    const USERS: &str = "/scim/v2/Users";
    let mut upper = custom_schema(CUSTOM_URN, "Upper", "label");
    upper.storage_key = Some(LOWER_CUSTOM_URN.into());
    upper.attributes[0].returned = "request".into();
    let mut lower = upper.clone();
    lower.id = LOWER_CUSTOM_URN.into();
    lower.storage_key = Some(LOWER_CUSTOM_STORAGE_KEY.into());
    lower.name = "Lower".into();
    lower
        .attributes
        .extend(custom_schema(LOWER_CUSTOM_URN, "Lower", "region").attributes);
    let (initial, repo, dir) = setup_custom_users(upper.clone()).await;
    drop(initial);
    let app = custom_user_app(repo.clone(), vec![upper, lower]);
    let (_, created) = custom_user_request(
        &app,
        Method::POST,
        USERS,
        json!({"userName": "distinct", (CUSTOM_ALIAS): {"label": "upper"},
               (LOWER_CUSTOM_URN): {"label": "lower", "region": "East"}}),
        None,
        StatusCode::CREATED,
    )
    .await;
    let id = created["id"].as_str().unwrap();
    let uri = format!("{USERS}/{id}");
    let stored = repo.get_scim_user(id).await.unwrap().unwrap();
    assert_eq!(stored.custom_attributes[LOWER_CUSTOM_URN]["label"], "upper");
    assert_eq!(
        stored.custom_attributes[LOWER_CUSTOM_STORAGE_KEY]["label"],
        "lower"
    );
    let (_, replaced) = custom_user_request(
        &app,
        Method::PUT,
        &uri,
        json!({"userName": "distinct", (CUSTOM_ALIAS): {"label": "new"}}),
        None,
        StatusCode::OK,
    )
    .await;
    assert_eq!(replaced[CUSTOM_URN], json!({"label": "new"}));
    assert_eq!(replaced[LOWER_CUSTOM_URN], json!({"region": "East"}));

    let (_, selected) = custom_user_request(
        &app,
        Method::GET,
        &format!("{uri}?attributes=URN:EXAMPLE:CUSTOM:LABEL"),
        Value::Null,
        None,
        StatusCode::OK,
    )
    .await;
    assert_eq!(
        selected["schemas"],
        json!([CORE_USER_SCHEMA, CUSTOM_URN, LOWER_CUSTOM_URN])
    );
    assert_eq!(selected[CUSTOM_URN], json!({"label": "new"}));
    assert_eq!(selected[LOWER_CUSTOM_URN], json!({"label": "lower"}));
    for (attr, status) in [
        ("rEgIoN", StatusCode::OK),
        ("LABEL", StatusCode::BAD_REQUEST),
    ] {
        custom_user_request(
            &app, Method::PATCH, &uri,
            json!({"Operations": [{"op": "replace", "path": format!("URN:EXAMPLE:CUSTOM:{attr}"), "value": "West"}]}),
            None, status,
        ).await;
        let (_, page) = custom_user_request(
            &app,
            Method::GET,
            &format!("{USERS}?filter=URN:EXAMPLE:CUSTOM:{attr}%20eq%20%22West%22"),
            Value::Null,
            None,
            status,
        )
        .await;
        if status == StatusCode::OK {
            assert_eq!(page["totalResults"], 1);
        }
    }
    drop((app, repo));
    std::fs::remove_dir_all(dir).unwrap();
}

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
async fn custom_storage_keys_preserve_ownership_when_nss_case_variants_change() {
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
    let mut lower = custom_schema(LOWER_CUSTOM_URN, "Lower", "label");
    lower.storage_key = Some(LOWER_CUSTOM_STORAGE_KEY.into());
    let app = custom_user_app(fixture.repo.clone(), vec![upper, lower.clone()]);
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
    assert!(got.get(LOWER_CUSTOM_URN).is_none(), "{got}");
    // staffCode resolves only to Upper; the shared label path would be ambiguous.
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
    assert!(page["Resources"][0].get(LOWER_CUSTOM_URN).is_none());

    let (_, fresh) = custom_user_request(
        &app,
        Method::POST,
        USERS,
        json!({"userName": "fresh", (LOWER_CUSTOM_URN): {"label": "fresh"}}),
        None,
        StatusCode::CREATED,
    )
    .await;
    assert_eq!(fresh[LOWER_CUSTOM_URN]["label"], "fresh");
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

    // Removing Lower does not change Upper's explicit key or hide data written
    // while both variants were configured.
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
    assert!(got.get(LOWER_CUSTOM_URN).is_none(), "{got}");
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

    // Remove Upper without changing Lower's configuration. The old key must not
    // be inherited, and data written to Lower's explicit key must still match.
    let app = custom_user_app(fixture.repo.clone(), vec![lower]);
    let (_, got) = custom_user_request(
        &app,
        Method::GET,
        &legacy_uri,
        Value::Null,
        None,
        StatusCode::OK,
    )
    .await;
    assert!(got.get(LOWER_CUSTOM_URN).is_none(), "{got}");
    for (label, count) in [("legacy", 0), ("fresh", 1)] {
        let (_, page) = custom_user_request(
            &app,
            Method::GET,
            &format!("{USERS}?filter={LOWER_CUSTOM_URN}:label%20eq%20%22{label}%22"),
            Value::Null,
            None,
            StatusCode::OK,
        )
        .await;
        assert_eq!(page["totalResults"], count, "{label}: {page}");
        if count == 1 {
            assert_eq!(page["Resources"][0]["id"], fresh["id"]);
            assert_eq!(page["Resources"][0][LOWER_CUSTOM_URN]["label"], "fresh");
        }
    }
    drop(app);
    fixture.cleanup().await;
}

#[tokio::test]
async fn direct_write_projection_only_changes_the_response_body() {
    use serde_json::json;
    let (app, _, dir) = setup_custom_users(search_projection_schema()).await;
    let write =
        async |method, path: String, body| realm_request(&app, method, &path, "corp", body).await;
    for (collection, name, payload) in [
        (
            "Users",
            "userName",
            json!({"userName":"first", "schemas":[CORE_USER_SCHEMA,CUSTOM_URN],
            (CUSTOM_URN):{"label":"stored", "enabled":true, "memo":"saved", "secret":"hidden"}}),
        ),
        ("Groups", "displayName", json!({"displayName":"first"})),
    ] {
        let response = write(Method::POST, format!("{collection}?attributes=id"), payload).await;
        assert_eq!(response.status(), StatusCode::CREATED);
        let location = response.headers()[LOCATION].to_str().unwrap().to_owned();
        let etag = response.headers()[ETAG].clone();
        let created = response_json(response).await;
        assert!(created.get(name).is_none());
        if collection == "Users" {
            assert_eq!(created[CUSTOM_URN], json!({"enabled":true}));
        }
        let path = format!("{collection}/{}", created["id"].as_str().unwrap());
        assert_eq!(location, format!("/scim/v2/{path}"));
        let full = get_json(&app, &location, Some("corp")).await;
        assert_eq!(full[name], "first");
        assert_eq!(full["meta"]["version"], etag.to_str().unwrap());

        let put = json!({(name):"second"});
        let response = write(
            Method::PUT,
            format!("{path}?excludedAttributes={name}"),
            put,
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert!(response_json(response).await.get(name).is_none());

        let patch = json!({"Operations":[{"op":"replace","path":name,"value":"third"}]});
        let response = write(
            Method::PATCH,
            format!("{path}?attributes=unknown"),
            patch.clone(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            get_json(&app, &location, Some("corp")).await[name],
            "second"
        );
        let selected = if collection == "Users" {
            CUSTOM_URN
        } else {
            "id"
        };
        let response = write(
            Method::PATCH,
            format!("{path}?attributes={selected}"),
            patch,
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let patched = response_json(response).await;
        assert!(patched.get(name).is_none());
        if collection == "Users" {
            assert_eq!(
                patched[CUSTOM_URN],
                json!({"enabled":true, "memo":"saved", "label":"stored"})
            );
        }
        assert_eq!(get_json(&app, &location, Some("corp")).await[name], "third");
    }
    drop(app);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn configured_custom_user_get_projection_works_on_file() {
    let (app, _, dir) = setup_custom_users(search_projection_schema()).await;
    assert_custom_user_get_selection(&app).await;
    drop(app);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn configured_custom_user_get_projection_works_on_sqlite() {
    let (app, fixture) = setup_custom_sql_users(search_projection_schema()).await;
    assert_custom_user_get_selection(&app).await;
    drop(app);
    fixture.cleanup().await;
}

#[tokio::test]
async fn configured_custom_user_search_projection_works_on_sqlite() {
    let (app, fixture) = setup_custom_sql_users(search_projection_schema()).await;
    assert_custom_search_selection(&app).await;
    drop(app);
    fixture.cleanup().await;
}

async fn assert_complex_replace_preserves_omitted(app: &Router) {
    use serde_json::{Value, json};

    let (tag, created) = custom_user_request(
        app,
        Method::POST,
        "/scim/v2/Users",
        json!({
            "userName": "partial-replace@example.com",
            "name": {"givenName": "Ada", "familyName": "Lovelace"},
            (ENTERPRISE_USER_SCHEMA): {
                "department": "Engineering",
                "employeeNumber": "E1",
                "manager": {"value": "manager-1"}
            }
        }),
        None,
        StatusCode::CREATED,
    )
    .await;
    let uri = format!("/scim/v2/Users/{}", created["id"].as_str().unwrap());
    let (tag, pathless) = custom_user_request(
        app,
        Method::PATCH,
        &uri,
        json!({"Operations": [{
            "op": "replace",
            "value": {
                "name": {"givenName": "Grace"},
                (ENTERPRISE_USER_SCHEMA): {
                    "department": "Research",
                    "manager": {"$ref": "/scim/v2/Users/manager-1"}
                }
            }
        }]}),
        tag.as_deref(),
        StatusCode::OK,
    )
    .await;
    assert_eq!(
        pathless["name"],
        json!({"givenName": "Grace", "familyName": "Lovelace"})
    );
    assert_eq!(
        pathless[ENTERPRISE_USER_SCHEMA],
        json!({
            "department": "Research",
            "employeeNumber": "E1",
            "manager": {"value": "manager-1", "$ref": "/scim/v2/Users/manager-1"}
        })
    );
    assert_eq!(
        custom_user_request(app, Method::GET, &uri, Value::Null, None, StatusCode::OK)
            .await
            .1,
        pathless
    );

    let (tag, explicit) = custom_user_request(
        app,
        Method::PATCH,
        &uri,
        json!({"Operations": [
            {"op": "replace", "path": "name", "value": {"middleName": "Byron"}},
            {
                "op": "replace",
                "path": ENTERPRISE_USER_SCHEMA,
                "value": {"organization": "Research Labs"}
            }
        ]}),
        tag.as_deref(),
        StatusCode::OK,
    )
    .await;
    assert_eq!(
        explicit["name"],
        json!({"givenName": "Grace", "familyName": "Lovelace", "middleName": "Byron"})
    );
    assert_eq!(
        explicit[ENTERPRISE_USER_SCHEMA],
        json!({
            "department": "Research",
            "employeeNumber": "E1",
            "manager": {"value": "manager-1", "$ref": "/scim/v2/Users/manager-1"},
            "organization": "Research Labs"
        })
    );
    assert_eq!(
        custom_user_request(app, Method::GET, &uri, Value::Null, None, StatusCode::OK)
            .await
            .1,
        explicit
    );

    let (_, error) = custom_user_request(
        app,
        Method::PATCH,
        &uri,
        json!({"Operations": [{
            "op": "replace",
            "value": {"active": false, "name": {"givenName": false}}
        }]}),
        tag.as_deref(),
        StatusCode::BAD_REQUEST,
    )
    .await;
    assert_scim_error_body(&error, Some("name.givenName must be a string"));
    assert_eq!(
        custom_user_request(app, Method::GET, &uri, Value::Null, None, StatusCode::OK)
            .await
            .1,
        explicit
    );
}

#[tokio::test]
async fn scim_patch_replace_preserves_omitted_name_and_manager_subattributes() {
    let (app, repo, path) = setup_with_store().await;
    assert_complex_replace_preserves_omitted(&app).await;
    drop((app, repo));
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[tokio::test]
async fn sql_scim_patch_replace_preserves_omitted_name_and_manager_subattributes() {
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
    let app = test_app(repo.clone());
    assert_complex_replace_preserves_omitted(&app).await;
    drop((app, repo));
    fixture.cleanup().await;
}

#[tokio::test]
async fn scim_pathless_user_patch_combines_core_manager_and_extension_attributes() {
    use serde_json::{Value, json};

    let mut schema = custom_schema(CUSTOM_URN, "Profile", "label");
    let mut region = schema.attributes[0].clone();
    region.name = "region".into();
    schema.attributes.push(region);
    let (app, repo, dir) = setup_custom_users(schema).await;
    let (mut tag, created) = custom_user_request(
        &app,
        Method::POST,
        "/scim/v2/Users",
        json!({
            "userName": "before",
            (ENTERPRISE_USER_SCHEMA): {
                "department": "Engineering",
                "costCenter": "42",
                "manager": {"value": "manager-1"}
            },
            (CUSTOM_URN): {"label": "Ops", "region": "West"}
        }),
        None,
        StatusCode::CREATED,
    )
    .await;
    let uri = format!("/scim/v2/Users/{}", created["id"].as_str().unwrap());
    for (op, value, expected) in [
        (
            "add",
            json!({"userName": "core", "name": {"givenName": "Alice"}}),
            json!({"userName": "core", "name": {"givenName": "Alice"}}),
        ),
        (
            "replace",
            json!({"userName": "mixed", "active": false, (CUSTOM_URN): {"label": "Platform"}}),
            json!({"userName": "mixed", "active": false, (CUSTOM_URN): {"label": "Platform", "region": "West"}}),
        ),
        (
            "add",
            json!({
                "schemas": [CORE_USER_SCHEMA, ENTERPRISE_USER_SCHEMA, CUSTOM_URN],
                (ENTERPRISE_USER_SCHEMA): {"department": "Engineering"},
                (CUSTOM_URN): {"region": "East"}
            }),
            json!({
                (ENTERPRISE_USER_SCHEMA): {
                    "department": "Engineering",
                    "costCenter": "42",
                    "manager": {"value": "manager-1"}
                },
                (CUSTOM_URN): {"label": "Platform", "region": "East"}
            }),
        ),
        (
            "replace",
            json!({
                "schemas": [CORE_USER_SCHEMA, ENTERPRISE_ALIAS, CUSTOM_ALIAS],
                (ENTERPRISE_ALIAS): {
                    "Department": "Sales",
                    "Manager": {"$REF": "/scim/v2/Users/manager-1"}
                },
                (CUSTOM_URN): {"region": "Central"}
            }),
            json!({
                (ENTERPRISE_USER_SCHEMA): {
                    "department": "Sales",
                    "costCenter": "42",
                    "manager": {"value": "manager-1", "$ref": "/scim/v2/Users/manager-1"}
                },
                (CUSTOM_URN): {"label": "Platform", "region": "Central"}
            }),
        ),
    ] {
        let (next_tag, updated) = custom_user_request(
            &app,
            Method::PATCH,
            &uri,
            json!({"Operations": [{"op": op, "value": value}]}),
            tag.as_deref(),
            StatusCode::OK,
        )
        .await;
        for (key, expected) in expected.as_object().unwrap() {
            assert_eq!(&updated[key], expected, "{key}");
        }
        assert!(next_tag.is_some());
        assert_ne!(tag, next_tag);
        assert_eq!(
            custom_user_request(&app, Method::GET, &uri, Value::Null, None, StatusCode::OK).await,
            (next_tag.clone(), updated)
        );
        tag = next_tag;
    }
    drop((app, repo));
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn scim_pathless_user_patch_rejects_invalid_mixed_manager_and_other_values_atomically() {
    use serde_json::{Value, json};

    let (app, repo, dir) = setup_custom_users(custom_schema(CUSTOM_URN, "Profile", "label")).await;
    let (tag, created) = custom_user_request(
        &app,
        Method::POST,
        "/scim/v2/Users",
        json!({"userName": "before", (CUSTOM_URN): {"label": "Ops"}}),
        None,
        StatusCode::CREATED,
    )
    .await;
    let id = created["id"].as_str().unwrap();
    let uri = format!("/scim/v2/Users/{id}");
    let stored = repo.get_scim_user(id).await.unwrap().unwrap();
    for (key, invalid, message) in [
        (
            "id",
            json!("forged"),
            "unsupported SCIM PATCH operation replace id",
        ),
        (
            "name",
            json!({"givenName": false}),
            "name.givenName must be a string",
        ),
        (
            ENTERPRISE_USER_SCHEMA,
            json!([]),
            "enterprise must be an object",
        ),
        (
            ENTERPRISE_USER_SCHEMA,
            json!({"department": "Sales", "Department": "Engineering"}),
            "enterprise attribute names must be unique ignoring case",
        ),
        (
            ENTERPRISE_USER_SCHEMA,
            json!({"manager": {"value": "a", "Value": "b"}}),
            "manager.value must be specified at most once (case-insensitively)",
        ),
        ("schemas", json!(["urn:example:unknown"]), UNSUPPORTED_ERROR),
        ("urn:example:unknown", json!({}), UNSUPPORTED_ERROR),
    ] {
        let mut value = json!({"active": false, (CUSTOM_URN): {"label": "not committed"}});
        value[key] = invalid;
        let (_, error) = custom_user_request(
            &app,
            Method::PATCH,
            &uri,
            json!({"Operations": [{"op": "replace", "value": value}]}),
            tag.as_deref(),
            StatusCode::BAD_REQUEST,
        )
        .await;
        assert_scim_error_body(&error, Some(message));
        assert_eq!(
            repo.get_scim_user(id).await.unwrap().as_ref(),
            Some(&stored)
        );
    }
    assert_eq!(
        custom_user_request(&app, Method::GET, &uri, Value::Null, None, StatusCode::OK).await,
        (tag, created)
    );
    drop((app, repo));
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn scim_pathless_enterprise_replace_rejects_ambiguous_stored_names() {
    use serde_json::{Value, json};

    let (app, repo, dir) = setup_custom_users(custom_schema(CUSTOM_URN, "Profile", "label")).await;
    let (_, created) = custom_user_request(
        &app,
        Method::POST,
        "/scim/v2/Users",
        json!({
            "userName": "before",
            (ENTERPRISE_USER_SCHEMA): {"department": "Sales"}
        }),
        None,
        StatusCode::CREATED,
    )
    .await;
    let id = created["id"].as_str().unwrap();
    let uri = format!("/scim/v2/Users/{id}");
    let mut stored = repo.get_scim_user(id).await.unwrap().unwrap();
    stored.enterprise_json = json!({"department": "Sales", "Department": "Duplicate"});
    repo.update_scim_user(&stored).await.unwrap();
    let (tag, before) =
        custom_user_request(&app, Method::GET, &uri, Value::Null, None, StatusCode::OK).await;

    let (_, error) = custom_user_request(
        &app,
        Method::PATCH,
        &uri,
        json!({
            "Operations": [{
                "op": "replace",
                "value": {(ENTERPRISE_USER_SCHEMA): {"department": "Research"}}
            }]
        }),
        tag.as_deref(),
        StatusCode::CONFLICT,
    )
    .await;
    assert!(
        error["error"]
            .as_str()
            .unwrap()
            .contains("ambiguous ignoring case")
    );
    assert_eq!(
        repo.get_scim_user(id).await.unwrap().as_ref(),
        Some(&stored)
    );
    assert_eq!(
        custom_user_request(&app, Method::GET, &uri, Value::Null, None, StatusCode::OK).await,
        (tag, before)
    );
    drop((app, repo));
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn custom_user_writes_validate_required_and_read_only_attributes() {
    use serde_json::{Value, json};
    const USERS: &str = "/scim/v2/Users";
    let mut schema = custom_schema(CUSTOM_URN, "Custom", "label");
    schema.attributes[0].required = true;
    let mut server = custom_schema(CUSTOM_URN, "Custom", "server")
        .attributes
        .remove(0);
    server.mutability = "readOnly".into();
    schema.attributes.push(server);
    let (app, repo, dir) = setup_custom_users(schema).await;

    let (_, created) = custom_user_request(
        &app,
        Method::POST,
        USERS,
        json!({"userName": "custom", (CUSTOM_URN): {"label": "Ops", "SERVER": 123}}),
        None,
        StatusCode::CREATED,
    )
    .await;
    assert_eq!(created[CUSTOM_URN], json!({"label": "Ops"}));
    let id = created["id"].as_str().unwrap();
    let uri = format!("{USERS}/{id}");
    let mut stored = repo.get_scim_user(id).await.unwrap().unwrap();
    let attrs = stored
        .custom_attributes
        .get_mut(&CUSTOM_URN.to_ascii_lowercase())
        .unwrap();
    assert_eq!(attrs.insert("server".into(), json!("owned")), None);
    repo.update_scim_user(&stored).await.unwrap();

    let (tag, preserved) = custom_user_request(
        &app,
        Method::PUT,
        &uri,
        json!({"userName": "custom"}),
        None,
        StatusCode::OK,
    )
    .await;
    assert_eq!(
        preserved[CUSTOM_URN],
        json!({"label": "Ops", "server": "owned"})
    );

    let (tag, updated) = custom_user_request(
        &app,
        Method::PUT,
        &uri,
        json!({"userName": "custom", (CUSTOM_URN): {"label": "Platform", "server": "forged"}}),
        tag.as_deref(),
        StatusCode::OK,
    )
    .await;
    assert_eq!(
        updated[CUSTOM_URN],
        json!({"label": "Platform", "server": "owned"})
    );
    let stored = repo.get_scim_user(id).await.unwrap().unwrap();
    assert_eq!(
        stored.custom_attributes[&CUSTOM_URN.to_ascii_lowercase()]["server"],
        "owned"
    );

    for body in [
        json!({"userName": "not-committed", (CUSTOM_URN): {}}),
        json!({"userName": "not-committed", "schemas": [CORE_USER_SCHEMA, CUSTOM_URN]}),
    ] {
        let (_, error) = custom_user_request(
            &app,
            Method::PUT,
            &uri,
            body,
            tag.as_deref(),
            StatusCode::BAD_REQUEST,
        )
        .await;
        assert_scim_error_body(&error, Some("missing required SCIM custom attribute"));
    }
    let server_path = format!("{CUSTOM_URN}:server");
    for op in [
        json!({"op": "replace", "path": server_path, "value": "forged"}),
        json!({"op": "remove", "path": server_path}),
        json!({"op": "add", "value": {(CUSTOM_URN): {"server": "forged"}}}),
        json!({"op": "replace", "path": CUSTOM_URN, "value": {"label": "not-committed"}}),
    ] {
        let (_, error) = custom_user_request(
            &app,
            Method::PATCH,
            &uri,
            json!({"Operations": [op]}),
            tag.as_deref(),
            StatusCode::BAD_REQUEST,
        )
        .await;
        assert_scim_error_body(&error, Some("SCIM custom attribute is not mutable"));
    }
    assert_eq!(repo.get_scim_user(id).await.unwrap(), Some(stored));
    assert_eq!(
        custom_user_request(&app, Method::GET, &uri, Value::Null, None, StatusCode::OK).await,
        (tag, updated)
    );
    drop((app, repo));
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn scim_rejects_unsupported_user_extensions_on_post() {
    let (app, repo, _path) = setup_with_store().await;
    let before = repo.list_scim_users(&"corp".into()).await.unwrap().len();
    for body in [
        format!(
            r#"{{"realm":"corp","userName":"custom@example.com","{CUSTOM_URN}":{{"customAttr":"x"}}}}"#
        ),
        format!(
            r#"{{"realm":"corp","userName":"custom@example.com","schemas":["urn:ietf:params:scim:schemas:core:2.0:User","{CUSTOM_URN}"]}}"#
        ),
    ] {
        let (status, json) = post_user(&app, &body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_scim_error_body(&json, Some(UNSUPPORTED_ERROR));
        assert!(
            !json.to_string().contains(CUSTOM_URN),
            "error must not echo values: {json}"
        );
    }
    assert_eq!(
        repo.list_scim_users(&"corp".into()).await.unwrap().len(),
        before,
        "rejected POST must persist nothing"
    );

    let (status, created) = post_user(
        &app,
        r#"{"realm":"corp","userName":"supported@example.com","schemas":["urn:ietf:params:scim:schemas:core:2.0:User","urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"],"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User":{"department":"Engineering"}}"#,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(created[ENTERPRISE_USER_SCHEMA]["department"], "Engineering");
}

#[tokio::test]
async fn scim_rejects_unsupported_user_extensions_on_put() {
    let (app, repo, _path) = setup_with_store().await;
    let (_, created) = post_user(&app, r#"{"realm":"corp","userName":"put@example.com"}"#).await;
    let id = created["id"].as_str().unwrap().to_string();
    let version = created["meta"]["version"].as_str().unwrap().to_string();
    for body in [
        format!(
            r#"{{"realm":"corp","userName":"put@example.com","{CUSTOM_URN}":{{"customAttr":"x"}}}}"#
        ),
        format!(
            r#"{{"realm":"corp","userName":"put@example.com","schemas":["urn:ietf:params:scim:schemas:core:2.0:User","{CUSTOM_URN}"]}}"#
        ),
    ] {
        let request = Request::builder()
            .method(Method::PUT)
            .uri(format!("/scim/v2/Users/{id}"))
            .header("Content-Type", "application/json")
            .header(IF_MATCH, &version)
            .body(Body::from(body))
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let json = response_json(response).await;
        assert_eq!(
            json["schemas"],
            serde_json::json!(["urn:ietf:params:scim:api:messages:2.0:Error"])
        );
        assert_eq!(json["status"], "400");
        assert_eq!(json["detail"], UNSUPPORTED_ERROR);
        assert!(!json.to_string().contains(CUSTOM_URN));
    }
    let stored = repo.get_scim_user(&id).await.unwrap().unwrap();
    assert_eq!(stored.user_name, "put@example.com");
    let get = Request::builder()
        .method(Method::GET)
        .uri(format!("/scim/v2/Users/{id}"))
        .body(Body::empty())
        .unwrap();
    let get_response = app.clone().oneshot(get).await.unwrap();
    assert_eq!(
        get_response.headers().get(ETAG).unwrap().to_str().unwrap(),
        version,
        "rejected PUT must not change the version"
    );
}

#[tokio::test]
async fn scim_bulk_rejects_unsupported_user_extensions() {
    let (app, repo, _path) = setup_with_store().await;
    let before = repo.list_scim_users(&"corp".into()).await.unwrap().len();
    let bulk = format!(
        r#"{{"schemas":["{BULK_REQUEST_SCHEMA}"],"failOnErrors":0,"Operations":[{{"method":"POST","path":"/Users","bulkId":"bad","data":{{"realm":"corp","userName":"bulk-custom@example.com","{CUSTOM_URN}":{{"customAttr":"x"}}}}}},{{"method":"POST","path":"/Users","bulkId":"good","data":{{"realm":"corp","userName":"bulk-ok@example.com"}}}}]}}"#
    );
    let request = Request::builder()
        .method(Method::POST)
        .uri("/scim/v2/Bulk")
        .header("Content-Type", "application/json")
        .body(Body::from(bulk))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let json = response_json(response).await;
    assert_eq!(json["Operations"][0]["status"], "400");
    assert_eq!(
        json["Operations"][0]["response"]["detail"],
        format!("bad request: {UNSUPPORTED_ERROR}")
    );
    assert!(!json.to_string().contains(CUSTOM_URN));
    assert_eq!(json["Operations"][1]["status"], "201");
    let users = repo.list_scim_users(&"corp".into()).await.unwrap();
    assert_eq!(users.len(), before + 1);
    assert!(users.iter().any(|u| u.user_name == "bulk-ok@example.com"));
    assert!(
        users
            .iter()
            .all(|u| u.user_name != "bulk-custom@example.com"),
        "rejected Bulk user must persist nothing"
    );
}

#[tokio::test]
async fn scim_patch_rejects_custom_extension_without_partial_mutation() {
    let (app, repo, _path) = setup_with_store().await;
    let (_, created) = post_user(&app, r#"{"realm":"corp","userName":"patch@example.com"}"#).await;
    let id = created["id"].as_str().unwrap().to_string();
    let version = created["meta"]["version"].as_str().unwrap().to_string();

    let custom_path = format!(
        r#"{{"Operations":[{{"op":"replace","path":"userName","value":"changed@example.com"}},{{"op":"replace","path":"{CUSTOM_URN}:customAttr","value":"x"}}]}}"#
    );
    let request = Request::builder()
        .method(Method::PATCH)
        .uri(format!("/scim/v2/Users/{id}"))
        .header("Content-Type", "application/json")
        .header(IF_MATCH, &version)
        .body(Body::from(custom_path))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let json = response_json(response).await;
    assert_scim_error_body(&json, Some(UNSUPPORTED_ERROR));
    assert!(!json.to_string().contains(CUSTOM_URN));

    let pathless = format!(
        r#"{{"Operations":[{{"op":"replace","path":"userName","value":"changed@example.com"}},{{"op":"add","value":{{"{CUSTOM_URN}":{{"customAttr":"x"}}}}}}]}}"#
    );
    let request = Request::builder()
        .method(Method::PATCH)
        .uri(format!("/scim/v2/Users/{id}"))
        .header("Content-Type", "application/json")
        .header(IF_MATCH, &version)
        .body(Body::from(pathless))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let json = response_json(response).await;
    assert!(!json.to_string().contains(CUSTOM_URN));

    let stored = repo.get_scim_user(&id).await.unwrap().unwrap();
    assert_eq!(stored.user_name, "patch@example.com");
    let get = Request::builder()
        .method(Method::GET)
        .uri(format!("/scim/v2/Users/{id}"))
        .body(Body::empty())
        .unwrap();
    let get_response = app.oneshot(get).await.unwrap();
    assert_eq!(
        get_response.headers().get(ETAG).unwrap().to_str().unwrap(),
        version,
        "rejected PATCH must not change the version"
    );
}

async fn version_test_bulk(app: &Router, mut body: serde_json::Value) -> serde_json::Value {
    body["schemas"] = serde_json::json!([BULK_REQUEST_SCHEMA]);
    let response = send_bulk_request(app, body.to_string()).await;
    assert_eq!(response.status(), StatusCode::OK);
    response_json(response).await
}

async fn send_bulk_request(app: &Router, body: impl Into<Body>) -> axum::response::Response {
    app.clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/scim/v2/Bulk")
                .header("Content-Type", "application/json")
                .body(body.into())
                .unwrap(),
        )
        .await
        .unwrap()
}

async fn version_test_get(app: &Router, path: &str) -> serde_json::Value {
    let response = app
        .clone()
        .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    response_json(response).await
}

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
            assert_eq!(sub["referenceTypes"], serde_json::json!(["User"]));
        } else {
            assert_eq!(sub["caseExact"], name == "value");
        }
    }
}

#[tokio::test]
async fn scim_enterprise_manager_post_and_put_validate_writable_fields_and_ignore_display_name() {
    use serde_json::{Value, json};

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
            custom_user_request(
                &app,
                method,
                target,
                data.clone(),
                None,
                StatusCode::BAD_REQUEST,
            )
            .await;
        }
    }
    assert_eq!(
        repo.list_scim_users(&"corp".into()).await.unwrap(),
        vec![stored.clone()]
    );

    stored.enterprise_json["manager.displayName"] = json!("Trusted");
    repo.update_scim_user(&stored).await.unwrap();
    let (tag, _) =
        custom_user_request(&app, Method::GET, &uri, Value::Null, None, StatusCode::OK).await;
    let (_, put) = custom_user_request(
        &app, Method::PUT, &uri,
        json!({"realm": "corp", "userName": "report",
               (ENTERPRISE_USER_SCHEMA): {"department": "Engineering", "Manager": {"value": "m2", "DisplayName": "Forged"}}}),
        tag.as_deref(), StatusCode::OK,
    ).await;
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
    use serde_json::{Value, json};

    let (app, repo, path) = setup_with_store().await;
    let (_, created) = post_user(&app, r#"{"realm":"corp","userName":"legacy-report"}"#).await;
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

    for read_only in [
        json!({"op": "add", "path": format!("{qualified}:MANAGER.DISPLAYNAME"), "value": "forged"}),
        json!({"op": "remove", "path": "enterprise.manager.displayName"}),
        json!({"op": "replace", "path": "enterprise.manager", "value": {"DISPLAYNAME": "forged"}}),
        json!({"op": "replace", "value": {(ENTERPRISE_ALIAS): {"manager": {"displayName": "forged"}}}}),
        json!({"op": "remove", "path": "enterprise.manager"}),
        json!({"op": "remove", "path": ENTERPRISE_USER_SCHEMA}),
    ] {
        let (_, error) = custom_user_request(
            &app, Method::PATCH, &uri,
            json!({"Operations": [{"op": "replace", "path": "enterprise.manager.value", "value": "rolled back"}, read_only]}),
            next_tag.as_deref(), StatusCode::BAD_REQUEST,
        ).await;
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
async fn scim_patch_manager_and_extension_paths_keep_canonical_names_and_bare_urn_distinctions() {
    use serde_json::{Value, json};

    let custom_urn = CUSTOM_DISCOVERY_URN;
    let (app, repo, dir) = setup_custom_users(custom_schema(custom_urn, "Profile", "label")).await;
    let (_, created) = custom_user_request(
        &app,
        Method::POST,
        "/scim/v2/Users",
        json!({
            "userName": "before", "externalId": "user-1",
            (ENTERPRISE_USER_SCHEMA): {"department": "Sales", "manager": {"value": "before"}},
            (custom_urn): {"label": "initial"}
        }),
        None,
        StatusCode::CREATED,
    )
    .await;
    let path = format!("/Users/{}", created["id"].as_str().unwrap());
    let uri = format!("/scim/v2{path}");
    let qualified = ENTERPRISE_USER_SCHEMA.to_ascii_uppercase();
    let (_, patched) = custom_user_request(
        &app, Method::PATCH, &uri,
        json!({"Operations": [
            {"op": "replace", "path": "UsErNaMe", "value": "direct"},
            {"op": "replace", "path": format!("{qualified}:DePaRtMeNt"), "value": "IT"},
            {"op": "add", "path": format!("{qualified}:eMpLoYeEnUmBeR"), "value": "E1"},
            {"op": "replace", "path": format!("{}:LaBeL", custom_urn.to_ascii_uppercase()), "value": "qualified"}
        ]}), None, StatusCode::OK,
    ).await;
    let mut expected = created;
    expected["userName"] = json!("direct");
    expected[ENTERPRISE_USER_SCHEMA]["department"] = json!("IT");
    expected[ENTERPRISE_USER_SCHEMA]["employeeNumber"] = json!("E1");
    expected[custom_urn]["label"] = json!("qualified");
    expected["meta"] = patched["meta"].clone();
    assert_eq!(patched, expected);

    let bare_enterprise = ENTERPRISE_USER_SCHEMA.replacen("urn:ietf:", "URN:IeTf:", 1);
    let bulk = version_test_bulk(&app, json!({"Operations": [
        {"method": "POST", "path": "/Users", "bulkId": "manager", "data": {"userName": "manager"}},
        {"method": "PATCH", "path": path, "data": {"Operations": [
            {"op": "replace", "path": "uSeRnAmE", "value": "bulk"},
            {"op": "replace", "path": bare_enterprise, "value": {"costCenter": "C1"}},
            {"op": "replace", "path": format!("{qualified}:mAnAgEr.VaLuE"), "value": "bulkId:manager"},
            {"op": "add", "path": "EnTeRpRiSe.mAnAgEr.$REF", "value": "bulkId:manager"},
            {"op": "replace", "path": "URN:EXAMPLE:Profile/Region%2fUnit", "value": {"label": "bare"}}
        ]}},
        {"method": "PATCH", "path": path, "data": {"Operations": [
            {"op": "remove", "path": "enterprise.manager.$ref"},
            {"op": "add", "path": format!("{qualified}:MANAGER"), "value": {"$REF": "bulkId:manager"}}
        ]}},
        {"method": "PATCH", "path": path, "data": {"Operations": [
            {"op": "remove", "path": "enterprise.manager.value"},
            {"op": "remove", "path": "enterprise.manager.displayName"}
        ]}}
    ]})).await;
    let operations = &bulk["Operations"];
    assert_eq!(operations[0]["status"], "201", "{bulk}");
    assert_eq!(operations[1]["status"], "200", "{bulk}");
    assert_eq!(operations[2]["status"], "200", "{bulk}");
    assert_eq!(operations[3]["status"], "400", "{bulk}");
    assert_eq!(operations[3]["response"]["scimType"], "mutability");
    let (tag, stored) =
        custom_user_request(&app, Method::GET, &uri, Value::Null, None, StatusCode::OK).await;
    expected["userName"] = json!("bulk");
    expected[ENTERPRISE_USER_SCHEMA]["costCenter"] = json!("C1");
    expected[ENTERPRISE_USER_SCHEMA]["manager"] = json!({
        "value": operations[0]["response"]["id"], "$ref": operations[0]["location"]
    });
    expected[custom_urn]["label"] = json!("bare");
    expected["meta"] = stored["meta"].clone();
    assert_eq!(stored, expected);
    for operation in &operations.as_array().unwrap()[1..=2] {
        assert_eq!(
            operation["response"][ENTERPRISE_USER_SCHEMA],
            expected[ENTERPRISE_USER_SCHEMA]
        );
    }
    assert_eq!(
        repo.get_scim_user(path.trim_start_matches("/Users/"))
            .await
            .unwrap()
            .unwrap()
            .enterprise_json,
        expected[ENTERPRISE_USER_SCHEMA]
    );

    for bare in [qualified, custom_urn.to_ascii_uppercase()] {
        let (_, error) = custom_user_request(
            &app,
            Method::PATCH,
            &uri,
            json!({"Operations": [
                {"op": "replace", "path": "UsErNaMe", "value": "not committed"},
                {"op": "remove", "path": bare}
            ]}),
            tag.as_deref(),
            StatusCode::BAD_REQUEST,
        )
        .await;
        assert_scim_error_body(&error, Some(UNSUPPORTED_ERROR));
    }
    assert_eq!(
        custom_user_request(&app, Method::GET, &uri, Value::Null, None, StatusCode::OK).await,
        (tag, stored),
    );
    drop((app, repo));
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn scim_patch_user_name_subattributes_direct_and_bulk() {
    use serde_json::{Value, json};

    let (app, repo, store) = setup_with_store().await;
    let foreign = app
        .clone()
        .layer(axum::Extension(qid_scim::ScimRequestContext {
            realm_id: "other".into(),
        }));
    let app = app.layer(axum::Extension(qid_scim::ScimRequestContext {
        realm_id: "corp".into(),
    }));
    let qualified = CORE_USER_SCHEMA.to_ascii_uppercase();
    for bulk in [false, true] {
        let (etag, mut current) = custom_user_request(
            &app,
            Method::POST,
            "/scim/v2/Users",
            json!({
                "userName": format!("name-patch-{bulk}"),
                "externalId": "preserve-id",
                "name": {"formatted": "Original Name", "familyName": "Name"},
                "emails": [{"value": "keep@example.test"}],
                (ENTERPRISE_USER_SCHEMA): {"department": "Keep"}
            }),
            None,
            StatusCode::CREATED,
        )
        .await;
        let path = format!("/Users/{}", current["id"].as_str().unwrap());
        let uri = format!("/scim/v2{path}");
        let patch = async |app: &Router, version: &str, operations: Value, status: StatusCode| {
            let data = json!({"Operations": operations});
            if bulk {
                let mut result = version_test_bulk(
                    app,
                    json!({"Operations": [{
                        "method": "PATCH", "path": path, "version": version, "data": data
                    }]}),
                )
                .await;
                let op = &mut result["Operations"][0];
                assert_eq!(op["status"], status.as_str(), "{op}");
                op["response"].take()
            } else {
                let (tag, body) =
                    custom_user_request(app, Method::PATCH, &uri, data, Some(version), status)
                        .await;
                if status == StatusCode::OK {
                    assert_eq!(tag.as_deref(), body["meta"]["version"].as_str());
                }
                body
            }
        };

        for (i, key) in [
            "familyName",
            "givenName",
            "middleName",
            "honorificPrefix",
            "honorificSuffix",
            "formatted",
        ]
        .into_iter()
        .enumerate()
        {
            let bare = format!("NaMe.{}", key.to_ascii_uppercase());
            let full = format!("{qualified}:{bare}");
            let [first, second] = if i % 2 == 0 {
                [&bare, &full]
            } else {
                [&full, &bare]
            };
            // Exercise replace into an unassigned field as well as overwrite by add.
            let edits = if key == "givenName" {
                [
                    ("replace", first, Some("replaced")),
                    ("add", second, Some("added")),
                ]
            } else {
                [
                    ("add", first, Some("added")),
                    ("replace", second, Some("replaced")),
                ]
            };
            for (op, path, value) in edits.into_iter().chain([("remove", first, None)]) {
                let mut operation = json!({"op": op, "path": path});
                if let Some(value) = value {
                    operation["value"] = json!(value);
                }
                let after = patch(
                    &app,
                    current["meta"]["version"].as_str().unwrap(),
                    json!([operation]),
                    StatusCode::OK,
                )
                .await;
                assert_ne!(after["meta"]["version"], current["meta"]["version"]);
                if let Some(value) = value {
                    current["name"][key] = json!(value);
                } else {
                    current["name"].as_object_mut().unwrap().remove(key);
                }
                current["meta"] = after["meta"].clone();
                assert_eq!(after, current);
            }
        }

        let version = current["meta"]["version"].as_str().unwrap();
        let remove = json!([{"op": "remove", "path": format!("{qualified}:NAME.FORMATTED")}]);
        // Block File persistence so a net-zero PATCH must skip writing.
        let tmp = store.with_added_extension("tmp");
        std::fs::create_dir(&tmp).unwrap();
        assert_eq!(
            patch(&app, version, remove.clone(), StatusCode::OK).await,
            current
        );
        std::fs::remove_dir(&tmp).unwrap();
        patch(
            &app,
            etag.as_deref().unwrap(),
            remove.clone(),
            StatusCode::PRECONDITION_FAILED,
        )
        .await;
        patch(&foreign, version, remove, StatusCode::NOT_FOUND).await;

        let mut invalid = Vec::new();
        for (op, target) in [
            ("add", "name.givenName".to_owned()),
            ("replace", format!("{qualified}:NAME.GIVENNAME")),
        ] {
            for value in [
                None,
                Some(Value::Null),
                Some(json!(7)),
                Some(json!(true)),
                Some(json!([])),
                Some(json!({})),
            ] {
                let mut operation = json!({"op": op, "path": target});
                if let Some(value) = value {
                    operation["value"] = value;
                }
                invalid.push(operation);
            }
        }
        for target in [
            "name.unknown".to_owned(),
            format!("{CORE_USER_SCHEMA}:name.unknown"),
            format!("{CORE_USER_SCHEMA}:displayName"),
            format!("{CORE_GROUP_SCHEMA}:name.givenName"),
        ] {
            invalid.push(json!({"op": "replace", "path": target, "value": "unsupported"}));
        }
        invalid.push(json!({"op": "add", "value": {"name.givenName": "not a path"}}));
        for operation in invalid {
            let edits = json!([
                {"op": "add", "path": "name.honorificSuffix", "value": "Not committed"},
                operation,
            ]);
            patch(&app, version, edits, StatusCode::BAD_REQUEST).await;
            assert_eq!(version_test_get(&app, &uri).await, current);
        }
    }
    drop((app, foreign, repo));
    std::fs::remove_dir_all(store.parent().unwrap()).unwrap();
}

#[tokio::test]
async fn scim_patch_value_path_edits_selected_emails_in_order() {
    use serde_json::json;

    let app = setup().await;
    let response = realm_request(
        &app,
        Method::POST,
        "Users",
        "corp",
        json!({
            "userName": "filtered-emails",
            "emails": [
                {"value": "first@example.test", "type": "work"},
                {"value": "second@example.test", "type": "WORK"},
                {"value": "home@example.test", "display": "ΟΣ", "primary": true},
                {"value": "OLD@example.test", "display": "Superseded"},
                {"value": "drop@example.test", "primary": false}
            ]
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let created = response_json(response).await;
    let path = format!("Users/{}", created["id"].as_str().unwrap());
    let response = realm_request(&app, Method::PATCH, &path, "corp", json!({"Operations": [
        {"op": "replace", "path": r#"emails[TYPE EQ "WoRk"].display"#, "value": "Équipe ] and \"Team\""},
        {"op": "remove", "path": "emails[primary eq false]"},
        {"op": "replace", "path": r#"emails[display eq "équipe ] AND \"team\""].primary"#, "value": true},
        {"op": "remove", "path": "emails[primary eq true].display"},
        {"op": "replace", "path": r#"emails[value eq "old@example.test"]"#, "value": {"value": "new@example.test"}},
        {"op": "replace", "path": r#"emails[display eq "οσ"].display"#, "value": "Home"}
    ]})).await;
    assert_eq!(response.status(), StatusCode::OK);
    let patched = response_json(response).await;
    assert_eq!(
        patched["emails"],
        json!([
            {"value": "first@example.test", "type": "work", "display": "Équipe ] and \"Team\"", "primary": false},
            {"value": "second@example.test", "type": "WORK", "primary": true},
            {"value": "home@example.test", "display": "Home", "primary": false},
            {"value": "new@example.test"}
        ])
    );
    assert_ne!(patched["meta"]["version"], created["meta"]["version"]);
    let response = realm_request(
        &app,
        Method::PATCH,
        &path,
        "corp",
        json!({"Operations": [
            {"op": "remove", "path": r#"emails[value eq "missing@example.test"].display"#}
        ]}),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response_json(response).await, patched);
}

#[tokio::test]
async fn scim_patch_value_path_adds_email_subattributes_direct_and_bulk() {
    use serde_json::json;

    let (app, repo, store) = setup_with_store().await;
    let edits = json!({"Operations": [
        {"op": "add", "path": r#"emails[type eq "WORK"].display"#, "value": "Office"},
        {"op": "Add", "path": r#"emails[display eq "office"].value"#, "value": "new@example.test"},
        {"op": "add", "path": r#"emails[value eq "new@example.test"].primary"#, "value": true},
        {"op": "add", "path": "emails[primary eq true].type", "value": "other"}
    ]});
    for bulk in [false, true] {
        let response = realm_request(
            &app,
            Method::POST,
            "Users",
            "corp",
            json!({
                "userName": format!("filtered-add-{bulk}"),
                "emails": [
                    {"value": "work@example.test", "type": "work"},
                    {"value": "home@example.test", "type": "home", "primary": true}
                ]
            }),
        )
        .await;
        assert_eq!(response.status(), StatusCode::CREATED);
        let created = response_json(response).await;
        let path = format!("Users/{}", created["id"].as_str().unwrap());
        let updated = if bulk {
            let response = version_test_bulk(
                &app,
                json!({"Operations": [{
                    "method": "PATCH", "path": format!("/{path}"), "data": edits
                }]}),
            )
            .await;
            assert_eq!(response["Operations"][0]["status"], "200", "{response}");
            response["Operations"][0]["response"].clone()
        } else {
            let response = realm_request(&app, Method::PATCH, &path, "corp", edits.clone()).await;
            assert_eq!(response.status(), StatusCode::OK);
            response_json(response).await
        };
        assert_eq!(
            updated["emails"],
            json!([
                {"value": "new@example.test", "type": "other", "display": "Office", "primary": true},
                {"value": "home@example.test", "type": "home", "primary": false}
            ])
        );
        assert_eq!(
            get_json(&app, &format!("/scim/v2/{path}"), None).await,
            updated
        );
    }
    drop((app, repo));
    std::fs::remove_dir_all(store.parent().unwrap()).unwrap();
}

#[tokio::test]
async fn sql_scim_patch_value_path_add_errors_match_bulk_and_roll_back() {
    use serde_json::{Value, json};

    let fixture = SqliteTestDb::setup().await;
    fixture
        .repo
        .create_realm(
            &"tenant".into(),
            &"corp".into(),
            "https://corp.example.com",
            None,
        )
        .await
        .unwrap();
    let app = test_app(fixture.repo.clone());
    let response = realm_request(
        &app,
        Method::POST,
        "Users",
        "corp",
        json!({
            "userName": "filtered-add-errors",
            "emails": [
                {"value": "first@example.test", "type": "work", "display": "First"},
                {"value": "second@example.test", "type": "WORK"}
            ]
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let created = response_json(response).await;
    let id = created["id"].as_str().unwrap();
    let uri = format!("/scim/v2/Users/{id}");
    let version = created["meta"]["version"].as_str().unwrap();
    for (path, value, scim_type) in [
        (
            r#"emails[value eq "absent@example.test"].display"#,
            json!("Missing"),
            "noTarget",
        ),
        (
            r#"emails[type eq "work"].display"#,
            json!("Ambiguous"),
            "invalidPath",
        ),
        (
            r#"emails[display eq "Changed"].primary"#,
            json!("true"),
            "invalidValue",
        ),
        (
            r#"emails[display eq "Changed"].type"#,
            Value::Null,
            "invalidValue",
        ),
        (
            r#"emails[display eq "Changed"]"#,
            json!({"display": "Whole"}),
            "invalidPath",
        ),
        (
            r#"emails[display eq "Changed".type"#,
            json!("home"),
            "invalidPath",
        ),
        (
            r#"emails[display eq "Changed" and type eq "work"].type"#,
            json!("home"),
            "invalidPath",
        ),
        (
            r#"emails[display ne "Changed"].type"#,
            json!("home"),
            "invalidPath",
        ),
        (
            r#"emails[primary eq "true"].display"#,
            json!("Wrong selector type"),
            "invalidPath",
        ),
        (
            r#"emails[display eq "Changed"].unknown"#,
            json!("Unknown target"),
            "invalidPath",
        ),
        (
            r#"name[display eq "Changed"].value"#,
            json!("Wrong collection"),
            "invalidPath",
        ),
    ] {
        let edits = json!({"Operations": [
            {"op": "add", "path": r#"emails[value eq "first@example.test"].display"#, "value": "Changed"},
            {"op": "add", "path": path, "value": value}
        ]});
        let (_, error) = custom_user_request(
            &app,
            Method::PATCH,
            &uri,
            edits.clone(),
            Some(version),
            StatusCode::BAD_REQUEST,
        )
        .await;
        assert_eq!(
            error["schemas"],
            json!(["urn:ietf:params:scim:api:messages:2.0:Error"])
        );
        assert_eq!(error["status"], "400");
        assert_eq!(error["scimType"], scim_type, "{path}");
        assert_eq!(get_json(&app, &uri, None).await, created, "direct {path}");

        let bulk = version_test_bulk(
            &app,
            json!({"Operations": [{
                "method": "PATCH", "path": format!("/Users/{id}"), "version": version, "data": edits
            }]}),
        )
        .await;
        assert_eq!(bulk["Operations"][0]["status"], "400", "{path}");
        assert_eq!(bulk["Operations"][0]["response"], error, "{path}");
        assert_eq!(get_json(&app, &uri, None).await, created, "Bulk {path}");
    }

    for (path, scim_type) in [
        (r#"emails[type eq "work"]"#, "invalidPath"),
        (r#"emails[type eq "work""#, "invalidPath"),
        (
            r#"emails[value eq "first@example.test"].display"#,
            "invalidValue",
        ),
        (r#"name[display eq "Changed"].value"#, "invalidPath"),
    ] {
        let edits = json!({"Operations": [
            {"op": "add", "path": r#"emails[value eq "first@example.test"].display"#, "value": "Changed"},
            {"op": "add", "path": path}
        ]});
        let (_, error) = custom_user_request(
            &app,
            Method::PATCH,
            &uri,
            edits.clone(),
            Some(version),
            StatusCode::BAD_REQUEST,
        )
        .await;
        assert_eq!(error["scimType"], scim_type, "direct {path}");
        assert_eq!(get_json(&app, &uri, None).await, created, "direct {path}");

        let bulk = version_test_bulk(
            &app,
            json!({"Operations": [{
                "method": "PATCH", "path": format!("/Users/{id}"), "version": version, "data": edits
            }]}),
        )
        .await;
        assert_eq!(bulk["Operations"][0]["status"], "400", "Bulk {path}");
        assert_eq!(
            bulk["Operations"][0]["response"]["scimType"], scim_type,
            "Bulk {path}"
        );
        assert_eq!(get_json(&app, &uri, None).await, created, "Bulk {path}");
    }
    drop(app);
    fixture.cleanup().await;
}

#[tokio::test]
async fn scim_patch_value_path_rejects_invalid_or_missing_email_targets_atomically() {
    use serde_json::json;

    let app = setup().await;
    let response = realm_request(&app, Method::POST, "Users", "corp", json!({
        "userName": "atomic-filtered-emails", "emails": [{"value": "keep@example.test", "type": "work"}]
    })).await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let created = response_json(response).await;
    let id = created["id"].as_str().unwrap();
    let path = format!("/scim/v2/Users/{id}");
    let version = &created["meta"]["version"];
    let remove = json!({"op": "remove", "path": r#"emails[VALUE EQ "keep@example.test"]"#});
    let mut rejected = vec![
        (
            json!({"op": "replace", "path": r#"emails[type eq "work"].primary"#, "value": "true"}),
            false,
        ),
        (
            json!({"op": "replace", "path": r#"emails[type eq "work"]"#, "value": [{"value": "other@example.test"}]}),
            false,
        ),
        (
            json!({"op": "replace", "path": r#"emails[value eq "keep@example.test"]"#, "value": {"value": "new@example.test"}}),
            true,
        ),
        (
            json!({"op": "replace", "path": "emails[primary eq true].display", "value": "Missing"}),
            true,
        ),
    ];
    rejected.extend(
        [
            r#"emails[type eq "work""#,
            r#"emails[type eq "work"][primary eq false]"#,
            r#"emails[type eq "work" and value eq "keep@example.test"]"#,
            r#"emails[type ne "home"]"#,
            r#"emails[value sw "keep"]"#,
            r#"emails[value ew "example.test"]"#,
            r#"emails[unknown eq "work"]"#,
            r#"emails[type eq "work"].unknown"#,
            r#"emails[primary eq "true"]"#,
            "emails[type eq false]",
            r#"name[value eq "keep@example.test"]"#,
        ]
        .into_iter()
        .map(|path| (json!({"op": "remove", "path": path}), false)),
    );
    for (operation, no_target) in rejected {
        let first_op = if no_target {
            remove.clone()
        } else {
            json!({"op": "replace", "path": r#"emails[TYPE EQ "work"].display"#, "value": "must-not-persist"})
        };
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PATCH)
                    .uri(&path)
                    .header("Content-Type", "application/json")
                    .header(IF_MATCH, version.as_str().unwrap())
                    .body(Body::from(
                        json!({"Operations": [first_op, operation]}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{operation}");
        let error = response_json(response).await;
        if no_target {
            assert_eq!(
                error["schemas"],
                json!(["urn:ietf:params:scim:api:messages:2.0:Error"])
            );
            assert_eq!(error["status"], "400");
            assert_eq!(error["scimType"], "noTarget");
        } else {
            assert_ne!(error["scimType"], "noTarget");
        }
        assert_eq!(get_json(&app, &path, None).await, created);
    }

    let response = version_test_bulk(&app, json!({"Operations": [{
        "method": "PATCH", "path": format!("/Users/{id}"), "version": version,
        "data": {"Operations": [remove, {"op": "replace", "path": r#"emails[type eq "work"].display"#, "value": "Missing"}]}
    }]})).await;
    assert_eq!(response["Operations"][0]["status"], "400");
    assert_eq!(
        response["Operations"][0]["response"]["scimType"],
        "noTarget"
    );
    assert_eq!(get_json(&app, &path, None).await, created);
}

async fn patch_versioned_group(
    app: &Router,
    bulk: bool,
    before: &serde_json::Value,
    operations: serde_json::Value,
    status: StatusCode,
) -> serde_json::Value {
    let path = format!("/Groups/{}", before["id"].as_str().unwrap());
    let data = serde_json::json!({"Operations": operations});
    let version = before["meta"]["version"].as_str().unwrap();
    if bulk {
        let mut result = version_test_bulk(
            app,
            serde_json::json!({"Operations": [{
                "method": "PATCH", "path": path, "version": version, "data": data
            }]}),
        )
        .await;
        let op = &mut result["Operations"][0];
        assert_eq!(op["status"], status.as_str(), "{op}");
        op["response"].take()
    } else {
        let (tag, body) = custom_user_request(
            app,
            Method::PATCH,
            &format!("/scim/v2{path}"),
            data,
            Some(version),
            status,
        )
        .await;
        if status == StatusCode::OK {
            assert_eq!(tag.as_deref(), body["meta"]["version"].as_str());
        }
        body
    }
}

#[tokio::test]
async fn qualified_core_paths_dispatch_for_user_and_group_patch() {
    use serde_json::{Value, json};

    let app = setup()
        .await
        .layer(axum::Extension(qid_scim::ScimRequestContext {
            realm_id: "corp".into(),
        }));
    let user_schema = CORE_USER_SCHEMA.to_ascii_uppercase();
    let group_schema = CORE_GROUP_SCHEMA.to_ascii_uppercase();
    for bulk in [false, true] {
        let (_, created_user) = custom_user_request(
            &app,
            Method::POST,
            "/scim/v2/Users",
            json!({
                "realm": "corp",
                "userName": format!("qualified-patch-{bulk}@example.test"),
                "active": true,
                "name": {"familyName": "Before"},
                "emails": [{"value": "keep@example.test", "type": "work"}]
            }),
            None,
            StatusCode::CREATED,
        )
        .await;
        let user_uri = format!("/scim/v2/Users/{}", created_user["id"].as_str().unwrap());
        let patch_user = async |before: &Value, operations: Value, status: StatusCode| {
            let version = before["meta"]["version"].as_str().unwrap();
            let data = json!({"Operations": operations});
            if bulk {
                let result = version_test_bulk(
                    &app,
                    json!({"Operations": [{
                        "method": "PATCH",
                        "path": format!("/Users/{}", before["id"].as_str().unwrap()),
                        "version": version,
                        "data": data
                    }]}),
                )
                .await;
                let operation = &result["Operations"][0];
                assert_eq!(operation["status"], status.as_str(), "{operation}");
                operation["response"].clone()
            } else {
                custom_user_request(&app, Method::PATCH, &user_uri, data, Some(version), status)
                    .await
                    .1
            }
        };
        let renamed_user = patch_user(
            &created_user,
            json!([{
                "op": "replace",
                "path": format!("{user_schema}:USERNAME"),
                "value": format!("qualified-patch-renamed-{bulk}@example.test")
            }]),
            StatusCode::OK,
        )
        .await;
        assert_eq!(
            renamed_user["userName"],
            format!("qualified-patch-renamed-{bulk}@example.test")
        );
        let mut user = patch_user(
            &renamed_user,
            json!([{"op": "replace", "path": format!("{user_schema}:ACTIVE"), "value": false}]),
            StatusCode::OK,
        )
        .await;
        assert_eq!(user["active"], false);
        user = patch_user(
            &user,
            json!([{
                "op": "replace",
                "path": format!("{user_schema}:NAME"),
                "value": {"givenName": "Ada"}
            }]),
            StatusCode::OK,
        )
        .await;
        assert_eq!(
            user["name"],
            json!({"familyName": "Before", "givenName": "Ada"})
        );
        user = patch_user(
            &user,
            json!([{
                "op": "replace",
                "path": format!("{user_schema}:EMAILS[VALUE EQ \"keep@example.test\"].TYPE"),
                "value": "home"
            }]),
            StatusCode::OK,
        )
        .await;
        assert_eq!(user["emails"][0]["type"], "home");
        patch_user(
            &user,
            json!([{
                "op": "replace",
                "path": format!("{group_schema}:ACTIVE"),
                "value": true
            }]),
            StatusCode::BAD_REQUEST,
        )
        .await;
        patch_user(
            &user,
            json!([{
                "op": "replace",
                "path": format!("{user_schema}:enterprise"),
                "value": {"department": "wrong-resource-attribute"}
            }]),
            StatusCode::BAD_REQUEST,
        )
        .await;
        let stored_user = version_test_get(&app, &user_uri).await;
        assert_eq!(stored_user["active"], false);
        assert_eq!(stored_user["emails"][0]["type"], "home");
        assert!(
            !stored_user["schemas"]
                .as_array()
                .unwrap()
                .contains(&json!(ENTERPRISE_USER_SCHEMA))
        );

        let (_, created_group) = custom_user_request(
            &app,
            Method::POST,
            "/scim/v2/Groups",
            json!({
                "realm": "corp",
                "displayName": format!("qualified-group-{bulk}"),
                "members": [{"value": "member-1", "type": "User"}]
            }),
            None,
            StatusCode::CREATED,
        )
        .await;
        let mut group = patch_versioned_group(
            &app,
            bulk,
            &created_group,
            json!([{
                "op": "replace",
                "path": format!("{group_schema}:DISPLAYNAME"),
                "value": format!("qualified-group-renamed-{bulk}")
            }]),
            StatusCode::OK,
        )
        .await;
        assert_eq!(
            group["displayName"],
            format!("qualified-group-renamed-{bulk}")
        );
        group = patch_versioned_group(
            &app,
            bulk,
            &group,
            json!([{
                "op": "replace",
                "path": format!("{group_schema}:MEMBERS[VALUE EQ \"member-1\"].TYPE"),
                "value": "Group"
            }]),
            StatusCode::OK,
        )
        .await;
        assert_eq!(group["members"][0]["type"], "Group");
        if bulk {
            let bulk_result = version_test_bulk(
                &app,
                json!({"Operations": [
                    {
                        "method": "POST",
                        "path": "/Users",
                        "bulkId": "qualified-member",
                        "data": {"userName": "qualified-bulk-member@example.test"}
                    },
                    {
                        "method": "PATCH",
                        "path": format!("/Groups/{}", group["id"].as_str().unwrap()),
                        "version": group["meta"]["version"],
                        "data": {"Operations": [{
                            "op": "add",
                            "path": format!("{group_schema}:members"),
                            "value": {"value": "bulkId:qualified-member", "type": "User"}
                        }]}
                    }
                ]}),
            )
            .await;
            assert_eq!(bulk_result["Operations"][0]["status"], "201");
            assert_eq!(bulk_result["Operations"][1]["status"], "200");
            let created_id = bulk_result["Operations"][0]["response"]["id"].clone();
            group = bulk_result["Operations"][1]["response"].clone();
            assert_eq!(group["members"][1]["value"], created_id);
        }
        patch_versioned_group(
            &app,
            bulk,
            &group,
            json!([{
                "op": "replace",
                "path": format!("{user_schema}:DISPLAYNAME"),
                "value": "wrong-resource"
            }]),
            StatusCode::BAD_REQUEST,
        )
        .await;
        let group_uri = format!("/scim/v2/Groups/{}", group["id"].as_str().unwrap());
        let stored_group = version_test_get(&app, &group_uri).await;
        assert_eq!(
            stored_group["displayName"],
            format!("qualified-group-renamed-{bulk}")
        );
        assert_eq!(stored_group["members"][0]["type"], "Group");
    }
}

#[tokio::test]
async fn scim_patch_value_path_adds_group_member_type_direct_and_bulk() {
    use serde_json::{Value, json};

    let (app, repo, store) = setup_with_store().await;
    let foreign = app
        .clone()
        .layer(axum::Extension(qid_scim::ScimRequestContext {
            realm_id: "other".into(),
        }));
    let app = app.layer(axum::Extension(qid_scim::ScimRequestContext {
        realm_id: "corp".into(),
    }));
    let target = r#"MEMBERS[VALUE eq "MASSE"].TYPE"#;
    let set = json!({"op": "add", "path": target, "value": "uSeR"});
    let replace = json!({"op": "Add", "path": target, "value": "Group"});
    for bulk in [false, true] {
        let (_, created) = custom_user_request(
            &app,
            Method::POST,
            "/scim/v2/Groups",
            json!({"displayName": format!("filtered-add-{bulk}"), "members": [
                {"value": "dup"}, {"value": "DUP"}, {"value": "keep", "type": "User"}
            ]}),
            None,
            StatusCode::CREATED,
        )
        .await;
        let path = format!("/Groups/{}", created["id"].as_str().unwrap());
        let uri = format!("/scim/v2{path}");
        let patch = async |app: &Router, before: &Value, operations: Value, status: StatusCode| {
            patch_versioned_group(app, bulk, before, operations, status).await
        };
        let add = json!({"op": "add", "path": "members", "value": {"value": "Maße"}});
        let added = patch(&app, &created, json!([add, set]), StatusCode::OK).await;
        let mut expected = created["members"].as_array().unwrap().clone();
        expected.push(json!({"value": "Maße", "type": "uSeR"}));
        assert_eq!(added["members"], json!(expected));
        let updated = patch(&app, &added, json!([replace]), StatusCode::OK).await;
        expected.last_mut().unwrap()["type"] = json!("Group");
        assert_eq!(updated["members"], json!(expected));
        assert_ne!(updated["meta"]["version"], added["meta"]["version"]);

        for (path, value, scim_type) in [
            (
                r#"members[value eq "absent"].type"#,
                Some(json!("User")),
                "noTarget",
            ),
            (
                r#"members[value eq "dup"].type"#,
                Some(json!("User")),
                "invalidPath",
            ),
            (
                r#"members[value eq "MASSE"].value"#,
                Some(json!("other")),
                "mutability",
            ),
            (r#"members[value eq "MASSE"].value"#, None, "mutability"),
            (r#"members[value eq "MASSE"]"#, None, "invalidPath"),
            (
                r#"members[type eq "User"].type"#,
                Some(json!("Group")),
                "invalidPath",
            ),
            (r#"members[value eq "MASSE"].display"#, None, "invalidPath"),
            (r#"members[value eq "MASSE".type"#, None, "invalidPath"),
            (
                "members[value eq true].type",
                Some(json!("User")),
                "invalidPath",
            ),
            (target, Some(Value::Null), "invalidValue"),
            (target, Some(json!(true)), "invalidValue"),
            (target, Some(json!("EndpointApp")), "invalidValue"),
            (target, None, "invalidValue"),
        ] {
            let mut invalid = json!({"op": "add", "path": path});
            if let Some(value) = value {
                invalid["value"] = value;
            }
            let error = patch(
                &app,
                &updated,
                json!([set, invalid]),
                StatusCode::BAD_REQUEST,
            )
            .await;
            assert_eq!(error["scimType"], scim_type, "Bulk={bulk}: {invalid}");
            assert_eq!(
                get_json(&app, &uri, None).await,
                updated,
                "Bulk={bulk}: {invalid}"
            );
        }

        // Prevent the file repository from saving: a same-value edit must not write.
        let tmp = store.with_added_extension("tmp");
        std::fs::create_dir(&tmp).unwrap();
        assert_eq!(
            patch(&app, &updated, json!([replace]), StatusCode::OK).await,
            updated
        );
        std::fs::remove_dir(tmp).unwrap();
        patch(
            &app,
            &added,
            json!([replace]),
            StatusCode::PRECONDITION_FAILED,
        )
        .await;
        patch(&foreign, &updated, json!([replace]), StatusCode::NOT_FOUND).await;
        assert_eq!(get_json(&app, &uri, None).await, updated);
    }
    drop((app, foreign, repo));
    std::fs::remove_dir_all(store.parent().unwrap()).unwrap();
}

#[tokio::test]
async fn scim_patch_value_path_replaces_group_member_type_direct_and_bulk() {
    use serde_json::{Value, json};

    let (app, repo, store) = setup_with_store().await;
    let foreign = app
        .clone()
        .layer(axum::Extension(qid_scim::ScimRequestContext {
            realm_id: "other".into(),
        }));
    let app = app.layer(axum::Extension(qid_scim::ScimRequestContext {
        realm_id: "corp".into(),
    }));
    let target = r#"MEMBERS[VALUE eq "MASSE"].TYPE"#;
    let edit = json!({"op": "Replace", "path": target, "value": "gRoUp"});
    let undo = json!({"op": "replace", "path": target, "value": "User"});
    for bulk in [false, true] {
        let (_, created) = custom_user_request(
            &app,
            Method::POST,
            "/scim/v2/Groups",
            json!({"displayName": format!("filtered-replace-{bulk}"), "members": [
                {"value": "Maße", "type": "User"}, {"value": "keep", "type": "User"}, {"value": "Masse"}
            ]}),
            None,
            StatusCode::CREATED,
        )
        .await;
        let uri = format!("/scim/v2/Groups/{}", created["id"].as_str().unwrap());
        let patch = async |app: &Router, before: &Value, operations: Value, status: StatusCode| {
            patch_versioned_group(app, bulk, before, operations, status).await
        };
        let updated = patch(&app, &created, json!([edit]), StatusCode::OK).await;
        assert_eq!(
            updated["members"],
            json!([
                {"value": "Maße", "type": "gRoUp"}, {"value": "keep", "type": "User"},
                {"value": "Masse", "type": "gRoUp"}
            ])
        );
        assert_ne!(updated["meta"]["version"], created["meta"]["version"]);
        assert_eq!(get_json(&app, &uri, None).await, updated);

        for (path, value, scim_type) in [
            (
                r#"members[value eq "absent"].type"#,
                Some(json!("User")),
                "noTarget",
            ),
            (
                r#"members[value eq "absent"].value"#,
                Some(json!("other")),
                "noTarget",
            ),
            (
                r#"members[value eq "MASSE"].value"#,
                Some(json!("other")),
                "mutability",
            ),
            (
                r#"members[value eq "MASSE"]"#,
                Some(json!({"value": "other"})),
                "invalidPath",
            ),
            (
                r#"members[value eq "absent"]"#,
                Some(json!({"value": "other"})),
                "invalidPath",
            ),
            (r#"members[value eq "MASSE"].display"#, None, "invalidPath"),
            (
                r#"members[type eq "User"].type"#,
                Some(json!("Group")),
                "invalidPath",
            ),
            (
                "members[value eq true].type",
                Some(json!("User")),
                "invalidPath",
            ),
            (target, Some(json!("EndpointApp")), "invalidValue"),
            (target, Some(json!(true)), "invalidValue"),
            (target, Some(Value::Null), "invalidValue"),
            (target, None, "invalidValue"),
        ] {
            let mut invalid = json!({"op": "replace", "path": path});
            if let Some(value) = value {
                invalid["value"] = value;
            }
            let error = patch(
                &app,
                &updated,
                json!([undo, invalid]),
                StatusCode::BAD_REQUEST,
            )
            .await;
            assert_eq!(error["scimType"], scim_type, "Bulk={bulk}: {invalid}");
            assert_eq!(
                get_json(&app, &uri, None).await,
                updated,
                "Bulk={bulk}: {invalid}"
            );
        }

        // An idempotent replacement must succeed even if the repository cannot save.
        let tmp = store.with_added_extension("tmp");
        std::fs::create_dir(&tmp).unwrap();
        assert_eq!(
            patch(&app, &updated, json!([edit]), StatusCode::OK).await,
            updated
        );
        std::fs::remove_dir(tmp).unwrap();
        patch(
            &app,
            &created,
            json!([edit]),
            StatusCode::PRECONDITION_FAILED,
        )
        .await;
        patch(&foreign, &updated, json!([edit]), StatusCode::NOT_FOUND).await;
        assert_eq!(get_json(&app, &uri, None).await, updated);
    }
    drop((app, foreign, repo));
    std::fs::remove_dir_all(store.parent().unwrap()).unwrap();
}

#[tokio::test]
async fn scim_patch_value_path_removes_group_member_type_direct_and_bulk() {
    use serde_json::{Value, json};

    let (app, repo, store) = setup_with_store().await;
    let foreign = app
        .clone()
        .layer(axum::Extension(qid_scim::ScimRequestContext {
            realm_id: "other".into(),
        }));
    let app = app.layer(axum::Extension(qid_scim::ScimRequestContext {
        realm_id: "corp".into(),
    }));
    let remove = |path: &str| json!({"op": "remove", "path": path});
    let target = r#"MEMBERS[VALUE eq "MASSE"].TYPE"#;
    for bulk in [false, true] {
        let (_, created) = custom_user_request(
            &app,
            Method::POST,
            "/scim/v2/Groups",
            json!({"displayName": format!("filtered-remove-{bulk}"), "members": [
                {"value": "Maße", "type": "Group"}, {"value": "keep", "type": "User"},
                {"value": "Masse", "type": "Group"}, {"value": "MASSE"}
            ]}),
            None,
            StatusCode::CREATED,
        )
        .await;
        let uri = format!("/scim/v2/Groups/{}", created["id"].as_str().unwrap());
        let patch = async |app: &Router, before: &Value, operations: Value, status: StatusCode| {
            patch_versioned_group(app, bulk, before, operations, status).await
        };

        for (path, scim_type) in [
            (r#"members[value eq "MASSE"].value"#, "mutability"),
            (r#"members[value eq "missing"].display"#, "invalidPath"),
            (r#"members[value eq "MASSE".type"#, "invalidPath"),
            (r#"members[display eq "MASSE"]"#, "invalidPath"),
            ("members[value eq true]", "invalidPath"),
        ] {
            let error = patch(
                &app,
                &created,
                json!([remove(target), remove(path)]),
                StatusCode::BAD_REQUEST,
            )
            .await;
            assert_eq!(error["scimType"], scim_type, "Bulk={bulk}: {path}");
            assert_eq!(get_json(&app, &uri, None).await, created);
        }

        let updated = patch(&app, &created, json!([remove(target)]), StatusCode::OK).await;
        assert_eq!(
            updated["members"],
            json!([
                {"value": "Maße"}, {"value": "keep", "type": "User"},
                {"value": "Masse"}, {"value": "MASSE"}
            ])
        );
        assert_ne!(updated["meta"]["version"], created["meta"]["version"]);
        assert_eq!(get_json(&app, &uri, None).await, updated);

        // Successful no-ops must not attempt to save or change the version.
        let tmp = store.with_added_extension("tmp");
        std::fs::create_dir(&tmp).unwrap();
        for path in [
            target,
            r#"members[value eq "missing"].type"#,
            r#"members[value eq "missing"].value"#,
            r#"members[value eq "missing"]"#,
        ] {
            assert_eq!(
                patch(&app, &updated, json!([remove(path)]), StatusCode::OK).await,
                updated,
                "Bulk={bulk}: {path}"
            );
        }
        std::fs::remove_dir(tmp).unwrap();
        let no_match = json!([remove(r#"members[value eq "missing"].type"#)]);
        patch(
            &app,
            &created,
            no_match.clone(),
            StatusCode::PRECONDITION_FAILED,
        )
        .await;
        patch(&foreign, &updated, no_match, StatusCode::NOT_FOUND).await;
        assert_eq!(get_json(&app, &uri, None).await, updated);

        let patched = patch(
            &app,
            &updated,
            json!([
                remove(r#"members[value eq "MASSE"]"#),
                remove(r#"members[type eq "user"].type"#),
            ]),
            StatusCode::OK,
        )
        .await;
        assert_eq!(patched["members"], json!([{"value": "keep"}]));
        assert_eq!(get_json(&app, &uri, None).await, patched);
    }
    drop((app, foreign, repo));
    std::fs::remove_dir_all(store.parent().unwrap()).unwrap();
}

#[tokio::test]
async fn file_scim_no_target_patch_skips_save() {
    let (app, repo, path) = setup_with_store().await;
    assert_no_target_patch(app, Some(path.with_added_extension("tmp"))).await;
    drop(repo);
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[tokio::test]
async fn sqlite_scim_no_target_patch_preserves_resource_and_version() {
    let fixture = SqliteTestDb::setup().await;
    fixture
        .repo
        .create_realm(
            &"tenant".into(),
            &"corp".into(),
            "https://corp.example.com",
            None,
        )
        .await
        .unwrap();
    assert_no_target_patch(test_app(fixture.repo.clone()), None).await;
    fixture.cleanup().await;
}

async fn assert_no_target_patch(app: Router, file_tmp: Option<PathBuf>) {
    use qid_core::event::{EventBus, EventKind, GLOBAL_EVENT_BUS};
    use serde_json::json;
    use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

    let foreign = app
        .clone()
        .layer(axum::Extension(qid_scim::ScimRequestContext {
            realm_id: "other".into(),
        }));
    let app = app.layer(axum::Extension(qid_scim::ScimRequestContext {
        realm_id: "corp".into(),
    }));
    for (collection, name, values, present) in [
        ("Users", "userName", "emails", "keep@example.test"),
        ("Groups", "displayName", "members", "keep"),
    ] {
        for bulk in [false, true] {
            let initial = format!("initial-{bulk}");
            let changed = format!("changed-{bulk}");
            let (etag, before) = custom_user_request(
                &app,
                Method::POST,
                &format!("/scim/v2/{collection}"),
                json!({name: initial, values: [{"value": present}]}),
                None,
                StatusCode::CREATED,
            )
            .await;
            let version = etag.as_deref().unwrap();
            let id = before["id"].as_str().unwrap();
            let path = format!("/{collection}/{id}");
            let uri = format!("/scim/v2{path}");
            let events = Arc::new(AtomicUsize::new(0));
            if collection == "Users" {
                let id = id.to_owned();
                let events = Arc::downgrade(&events);
                GLOBAL_EVENT_BUS.subscribe(move |event| {
                    if event.kind == EventKind::ScimProvisioned
                        && event.payload["scim_user_id"] == id
                        && let Some(events) = events.upgrade()
                    {
                        events.fetch_add(1, Relaxed);
                    }
                });
            }
            let remove = json!({"op": "remove", "path": format!(r#"{values}[value eq "absent"]"#)});
            let replace = json!({"op": "replace", "path": name, "value": changed});
            let revert = json!({"op": "replace", "path": name, "value": initial});
            let patch = async |app: &Router, operations: serde_json::Value, status: StatusCode| {
                let data = json!({"Operations": operations});
                if bulk {
                    let mut result = version_test_bulk(
                        app,
                        json!({"Operations": [{
                            "method": "PATCH", "path": path, "version": version, "data": data
                        }]}),
                    )
                    .await;
                    let op = &mut result["Operations"][0];
                    assert_eq!(op["status"], status.as_str(), "{op}");
                    op["response"].take()
                } else {
                    let (tag, body) =
                        custom_user_request(app, Method::PATCH, &uri, data, Some(version), status)
                            .await;
                    if status == StatusCode::OK {
                        assert_eq!(tag.as_deref(), body["meta"]["version"].as_str());
                    }
                    body
                }
            };

            // If File tries to persist either net-zero PATCH, opening the temp file fails.
            if let Some(tmp) = &file_tmp {
                std::fs::create_dir(tmp).unwrap();
            }
            for ops in [json!([remove]), json!([remove, replace, revert])] {
                assert_eq!(patch(&app, ops, StatusCode::OK).await, before);
            }
            if let Some(tmp) = &file_tmp {
                std::fs::remove_dir(tmp).unwrap();
            }
            assert_eq!(events.load(Relaxed), 0);
            patch(&foreign, json!([remove]), StatusCode::NOT_FOUND).await;
            let after = patch(&app, json!([remove, replace]), StatusCode::OK).await;
            assert_eq!(after[name], changed);
            assert_eq!(after[values], before[values]);
            assert_ne!(after["meta"]["version"], version);
            patch(&app, json!([remove]), StatusCode::PRECONDITION_FAILED).await;
            assert_eq!(version_test_get(&app, &uri).await, after);
            assert_eq!(events.load(Relaxed), usize::from(collection == "Users"));
        }
    }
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
async fn scim_user_patch_add_merges_complex_attributes() {
    let app = setup().await;
    let create_request = Request::builder()
        .method(Method::POST)
        .uri("/scim/v2/Users")
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"realm":"corp","userName":"merge@example.com","name":{"givenName":"Ada","familyName":"Lovelace"},"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User":{"department":"Eng","employeeNumber":"E1"}}"#,
        ))
        .unwrap();
    let create_response = app.clone().oneshot(create_request).await.unwrap();
    assert_eq!(create_response.status(), StatusCode::CREATED);
    let created = response_json(create_response).await;
    let id = created["id"].as_str().unwrap().to_string();

    // Direct `add` on `name` merges: overlapping keys replace, the rest survive.
    let patch_request = Request::builder()
        .method(Method::PATCH)
        .uri(format!("/scim/v2/Users/{id}"))
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"Operations":[{"op":"add","path":"name","value":{"givenName":"Grace","middleName":"M"}}]}"#,
        ))
        .unwrap();
    let patch_response = app.clone().oneshot(patch_request).await.unwrap();
    assert_eq!(patch_response.status(), StatusCode::OK);
    let patched = response_json(patch_response).await;
    assert_eq!(patched["name"]["givenName"], "Grace");
    assert_eq!(patched["name"]["middleName"], "M");
    assert_eq!(patched["name"]["familyName"], "Lovelace");

    // Direct `add` on the short enterprise alias merges as well.
    let patch_request = Request::builder()
        .method(Method::PATCH)
        .uri(format!("/scim/v2/Users/{id}"))
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"Operations":[{"op":"add","path":"enterprise","value":{"department":"Platform","costCenter":"RND"}}]}"#,
        ))
        .unwrap();
    let patch_response = app.clone().oneshot(patch_request).await.unwrap();
    assert_eq!(patch_response.status(), StatusCode::OK);
    let patched = response_json(patch_response).await;
    assert_eq!(patched[ENTERPRISE_USER_SCHEMA]["department"], "Platform");
    assert_eq!(patched[ENTERPRISE_USER_SCHEMA]["costCenter"], "RND");
    assert_eq!(patched[ENTERPRISE_USER_SCHEMA]["employeeNumber"], "E1");

    // The full enterprise URN alias merges through the same path.
    let patch_request = Request::builder()
        .method(Method::PATCH)
        .uri(format!("/scim/v2/Users/{id}"))
        .header("Content-Type", "application/json")
        .body(Body::from(format!(
            r#"{{"Operations":[{{"op":"add","path":"{ENTERPRISE_USER_SCHEMA}","value":{{"organization":"Example"}}}}]}}"#
        )))
        .unwrap();
    let patch_response = app.clone().oneshot(patch_request).await.unwrap();
    assert_eq!(patch_response.status(), StatusCode::OK);
    let patched = response_json(patch_response).await;
    assert_eq!(patched[ENTERPRISE_USER_SCHEMA]["organization"], "Example");
    assert_eq!(patched[ENTERPRISE_USER_SCHEMA]["department"], "Platform");
    assert_eq!(patched[ENTERPRISE_USER_SCHEMA]["employeeNumber"], "E1");
    assert_eq!(patched["name"]["familyName"], "Lovelace");

    // Bulk PATCH shares the helper: a `name` subattribute the schema does not
    // advertise is rejected instead of merged, and the record is unchanged.
    let bulk_request = Request::builder()
        .method(Method::POST)
        .uri("/scim/v2/Bulk")
        .header("Content-Type", "application/json")
        .body(Body::from(format!(
            r#"{{"schemas":["{BULK_REQUEST_SCHEMA}"],"Operations":[{{"method":"PATCH","path":"/Users/{id}","data":{{"Operations":[{{"op":"add","path":"name","value":{{"nickName":"G"}}}}]}}}}]}}"#
        )))
        .unwrap();
    let bulk_response = app.clone().oneshot(bulk_request).await.unwrap();
    assert_eq!(bulk_response.status(), StatusCode::OK);
    let bulk = response_json(bulk_response).await;
    assert_eq!(bulk["Operations"][0]["status"], "400");

    let get_request = Request::builder()
        .method(Method::GET)
        .uri(format!("/scim/v2/Users/{id}"))
        .body(Body::empty())
        .unwrap();
    let get_response = app.clone().oneshot(get_request).await.unwrap();
    assert_eq!(get_response.status(), StatusCode::OK);
    let fetched = response_json(get_response).await;
    assert_eq!(fetched["name"]["familyName"], "Lovelace");
    assert!(fetched["name"].get("nickName").is_none());

    let bulk_request = Request::builder()
        .method(Method::POST)
        .uri("/scim/v2/Bulk")
        .header("Content-Type", "application/json")
        .body(Body::from(format!(
            r#"{{"schemas":["{BULK_REQUEST_SCHEMA}"],"Operations":[{{"method":"PATCH","path":"/Users/{id}","data":{{"Operations":[{{"op":"add","path":"{ENTERPRISE_USER_SCHEMA}","value":{{"division":"Research"}}}}]}}}}]}}"#
        )))
        .unwrap();
    let bulk_response = app.clone().oneshot(bulk_request).await.unwrap();
    assert_eq!(bulk_response.status(), StatusCode::OK);
    let bulk = response_json(bulk_response).await;
    assert_eq!(bulk["Operations"][0]["status"], "200");
    assert_eq!(
        bulk["Operations"][0]["response"][ENTERPRISE_USER_SCHEMA]["division"],
        "Research"
    );
    assert_eq!(
        bulk["Operations"][0]["response"][ENTERPRISE_USER_SCHEMA]["employeeNumber"],
        "E1"
    );

    // Whole-complex `replace` updates supplied subattributes and preserves omissions.
    let patch_request = Request::builder()
        .method(Method::PATCH)
        .uri(format!("/scim/v2/Users/{id}"))
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"Operations":[{"op":"replace","path":"name","value":{"givenName":"Solo"}}]}"#,
        ))
        .unwrap();
    let patch_response = app.clone().oneshot(patch_request).await.unwrap();
    assert_eq!(patch_response.status(), StatusCode::OK);
    let patched = response_json(patch_response).await;
    assert_eq!(
        patched["name"],
        serde_json::json!({
            "givenName": "Solo",
            "middleName": "M",
            "familyName": "Lovelace"
        })
    );

    let patch_request = Request::builder()
        .method(Method::PATCH)
        .uri(format!("/scim/v2/Users/{id}"))
        .header("Content-Type", "application/json")
        .body(Body::from(format!(
            r#"{{"Operations":[{{"op":"replace","path":"{ENTERPRISE_USER_SCHEMA}","value":{{"department":"Solo"}}}}]}}"#
        )))
        .unwrap();
    let patch_response = app.clone().oneshot(patch_request).await.unwrap();
    assert_eq!(patch_response.status(), StatusCode::OK);
    let patched = response_json(patch_response).await;
    assert_eq!(
        patched[ENTERPRISE_USER_SCHEMA],
        serde_json::json!({
            "department": "Solo",
            "costCenter": "RND",
            "employeeNumber": "E1",
            "organization": "Example",
            "division": "Research"
        })
    );

    // Malformed `add` values fail closed and keep stored fields.
    let before_request = Request::builder()
        .method(Method::GET)
        .uri(format!("/scim/v2/Users/{id}"))
        .body(Body::empty())
        .unwrap();
    let before_response = app.clone().oneshot(before_request).await.unwrap();
    assert_eq!(before_response.status(), StatusCode::OK);
    let before = response_json(before_response).await;
    let before_version = before["meta"]["version"].as_str().unwrap().to_string();

    for body in [
        r#"{"Operations":[{"op":"add","path":"name","value":"oops"}]}"#.to_string(),
        format!(
            r#"{{"Operations":[{{"op":"add","path":"{ENTERPRISE_USER_SCHEMA}","value":["oops"]}}]}}"#
        ),
        r#"{"Operations":[{"op":"add","path":"enterprise"}]}"#.to_string(),
    ] {
        let patch_request = Request::builder()
            .method(Method::PATCH)
            .uri(format!("/scim/v2/Users/{id}"))
            .header("Content-Type", "application/json")
            .body(Body::from(body))
            .unwrap();
        let patch_response = app.clone().oneshot(patch_request).await.unwrap();
        assert_scim_bad_request(patch_response, None).await;
    }

    let after_request = Request::builder()
        .method(Method::GET)
        .uri(format!("/scim/v2/Users/{id}"))
        .body(Body::empty())
        .unwrap();
    let after_response = app.oneshot(after_request).await.unwrap();
    assert_eq!(after_response.status(), StatusCode::OK);
    let after = response_json(after_response).await;
    assert_eq!(after["name"], before["name"]);
    assert_eq!(
        after[ENTERPRISE_USER_SCHEMA],
        before[ENTERPRISE_USER_SCHEMA]
    );
    assert_eq!(after["meta"]["version"], before_version);
}

#[tokio::test]
async fn scim_user_create_and_put_keep_only_last_primary_email() {
    let app = setup().await;
    let assert_last_primary = |user: &serde_json::Value| {
        let flags = user["emails"]
            .as_array()
            .unwrap()
            .iter()
            .map(|email| email["primary"].as_bool().unwrap_or(false))
            .collect::<Vec<_>>();
        assert_eq!(flags, vec![false, true]);
    };

    let (status, created) = post_user(
        &app,
        r#"{"realm":"corp","userName":"primary@example.test","emails":[{"value":"first@example.test","primary":true},{"value":"last@example.test","primary":true}]}"#,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_last_primary(&created);
    let id = created["id"].as_str().unwrap();
    let version = created["meta"]["version"].as_str().unwrap();

    assert_last_primary(&get_user_resource(&app, id).await);

    let put = Request::builder()
        .method(Method::PUT)
        .uri(format!("/scim/v2/Users/{id}"))
        .header("Content-Type", "application/json")
        .header(IF_MATCH, version)
        .body(Body::from(
            r#"{"realm":"corp","userName":"primary@example.test","emails":[{"value":"put-first@example.test","primary":true},{"value":"put-last@example.test","primary":true}]}"#,
        ))
        .unwrap();
    let response = app.clone().oneshot(put).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let replaced = response_json(response).await;
    assert_last_primary(&replaced);
    let persisted = get_user_resource(&app, id).await;
    assert_eq!(persisted["emails"][0]["value"], "put-first@example.test");
    assert_eq!(persisted["emails"][1]["value"], "put-last@example.test");
    assert_last_primary(&persisted);

    let preserved_version = replaced["meta"]["version"].as_str().unwrap();
    let put = Request::builder()
        .method(Method::PUT)
        .uri(format!("/scim/v2/Users/{id}"))
        .header("Content-Type", "application/json")
        .header(IF_MATCH, preserved_version)
        .body(Body::from(
            r#"{"realm":"corp","userName":"primary@example.test"}"#,
        ))
        .unwrap();
    let response = app.clone().oneshot(put).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let preserved = response_json(response).await;
    assert_eq!(preserved["emails"][0]["value"], "put-first@example.test");
    assert_eq!(preserved["emails"][1]["value"], "put-last@example.test");
    assert_last_primary(&preserved);
    let persisted = get_user_resource(&app, id).await;
    assert_eq!(persisted["emails"][0]["value"], "put-first@example.test");
    assert_eq!(persisted["emails"][1]["value"], "put-last@example.test");
    assert_last_primary(&persisted);

    let bulk_post = serde_json::json!({
        "schemas": [BULK_REQUEST_SCHEMA],
        "Operations": [{
            "method": "POST",
            "path": "/Users",
            "bulkId": "primary-create",
            "data": {
                "realm": "corp",
                "userName": "bulk-primary@example.test",
                "emails": [
                    {"value": "bulk-first@example.test", "primary": true},
                    {"value": "bulk-last@example.test", "primary": true}
                ]
            }
        }]
    });
    let request = Request::builder()
        .method(Method::POST)
        .uri("/scim/v2/Bulk")
        .header("Content-Type", "application/json")
        .body(Body::from(bulk_post.to_string()))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let result = response_json(response).await;
    assert_eq!(result["Operations"][0]["status"], "201");
    let bulk_created = &result["Operations"][0]["response"];
    assert_last_primary(bulk_created);
    let bulk_id = bulk_created["id"].as_str().unwrap();
    let bulk_version = bulk_created["meta"]["version"].as_str().unwrap();
    assert_last_primary(&get_user_resource(&app, bulk_id).await);

    let bulk_put = serde_json::json!({
        "schemas": [BULK_REQUEST_SCHEMA],
        "Operations": [{
            "method": "PUT",
            "path": format!("/Users/{bulk_id}"),
            "version": bulk_version,
            "data": {
                "realm": "corp",
                "userName": "bulk-primary@example.test",
                "emails": [
                    {"value": "bulk-put-first@example.test", "primary": true},
                    {"value": "bulk-put-last@example.test", "primary": true}
                ]
            }
        }]
    });
    let request = Request::builder()
        .method(Method::POST)
        .uri("/scim/v2/Bulk")
        .header("Content-Type", "application/json")
        .body(Body::from(bulk_put.to_string()))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let result = response_json(response).await;
    assert_eq!(result["Operations"][0]["status"], "200");
    assert_last_primary(&result["Operations"][0]["response"]);
    assert_last_primary(&get_user_resource(&app, bulk_id).await);
}

#[tokio::test]
async fn scim_user_patch_add_appends_emails_and_keeps_one_primary() {
    let app = setup().await;
    let create_request = Request::builder()
        .method(Method::POST)
        .uri("/scim/v2/Users")
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"realm":"corp","userName":"append@example.com","emails":[{"value":"a@example.com","primary":true}]}"#,
        ))
        .unwrap();
    let create_response = app.clone().oneshot(create_request).await.unwrap();
    assert_eq!(create_response.status(), StatusCode::CREATED);
    let created = response_json(create_response).await;
    let id = created["id"].as_str().unwrap().to_string();

    fn email_values(user: &serde_json::Value) -> Vec<&str> {
        user["emails"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| m["value"].as_str().unwrap())
            .collect()
    }

    // Direct `add` appends without dropping the stored entry.
    let patch_request = Request::builder()
        .method(Method::PATCH)
        .uri(format!("/scim/v2/Users/{id}"))
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"Operations":[{"op":"add","path":"emails","value":[{"value":"b@example.com"}]}]}"#,
        ))
        .unwrap();
    let patch_response = app.clone().oneshot(patch_request).await.unwrap();
    assert_eq!(patch_response.status(), StatusCode::OK);
    let patched = response_json(patch_response).await;
    assert_eq!(
        email_values(&patched),
        vec!["a@example.com", "b@example.com"]
    );
    assert_eq!(patched["emails"][0]["primary"], true);

    // A new primary demotes every previously stored email.
    let patch_request = Request::builder()
        .method(Method::PATCH)
        .uri(format!("/scim/v2/Users/{id}"))
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"Operations":[{"op":"add","value":{"active":false,"emails":[{"value":"b-primary@example.com","primary":true}]}}]}"#,
        ))
        .unwrap();
    let patch_response = app.clone().oneshot(patch_request).await.unwrap();
    assert_eq!(patch_response.status(), StatusCode::OK);
    let patched = response_json(patch_response).await;
    assert_eq!(patched["active"], false);
    assert_eq!(patched["emails"][0]["primary"], false);
    assert_eq!(patched["emails"][1]["primary"], false);
    assert_eq!(patched["emails"][2]["primary"], true);

    // Bulk PATCH shares the helper and the newest primary demotes all others.
    let bulk_request = Request::builder()
        .method(Method::POST)
        .uri("/scim/v2/Bulk")
        .header("Content-Type", "application/json")
        .body(Body::from(format!(
            r#"{{"schemas":["{BULK_REQUEST_SCHEMA}"],"Operations":[{{"method":"PATCH","path":"/Users/{id}","data":{{"Operations":[{{"op":"add","path":"emails","value":[{{"value":"c@example.com","primary":true}}]}}]}}}}]}}"#
        )))
        .unwrap();
    let bulk_response = app.clone().oneshot(bulk_request).await.unwrap();
    assert_eq!(bulk_response.status(), StatusCode::OK);
    let bulk = response_json(bulk_response).await;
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
    assert_eq!(bulk_user["emails"][0]["primary"], false);
    assert_eq!(bulk_user["emails"][1]["primary"], false);
    assert_eq!(bulk_user["emails"][2]["primary"], false);
    assert_eq!(bulk_user["emails"][3]["primary"], true);

    // Explicit `replace` stays whole-array replacement; the last supplied
    // primary wins when one operation marks more than one email as primary.
    let patch_request = Request::builder()
        .method(Method::PATCH)
        .uri(format!("/scim/v2/Users/{id}"))
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"Operations":[{"op":"replace","path":"emails","value":[{"value":"first@example.com","primary":true},{"value":"solo@example.com","primary":true}]}]}"#,
        ))
        .unwrap();
    let patch_response = app.clone().oneshot(patch_request).await.unwrap();
    assert_eq!(patch_response.status(), StatusCode::OK);
    let patched = response_json(patch_response).await;
    assert_eq!(patched["emails"][0]["primary"], false);
    assert_eq!(patched["emails"][1]["primary"], true);

    // Malformed `add` values fail closed and keep stored entries.
    let before_request = Request::builder()
        .method(Method::GET)
        .uri(format!("/scim/v2/Users/{id}"))
        .body(Body::empty())
        .unwrap();
    let before_response = app.clone().oneshot(before_request).await.unwrap();
    assert_eq!(before_response.status(), StatusCode::OK);
    let before = response_json(before_response).await;
    let before_version = before["meta"]["version"].as_str().unwrap().to_string();

    for body in [
        r#"{"Operations":[{"op":"add","path":"emails"}]}"#.to_string(),
        r#"{"Operations":[{"op":"add","path":"emails","value":"oops"}]}"#.to_string(),
        r#"{"Operations":[{"op":"add","path":"emails","value":{"value":"oops"}}]}"#.to_string(),
    ] {
        let patch_request = Request::builder()
            .method(Method::PATCH)
            .uri(format!("/scim/v2/Users/{id}"))
            .header("Content-Type", "application/json")
            .body(Body::from(body))
            .unwrap();
        let patch_response = app.clone().oneshot(patch_request).await.unwrap();
        assert_eq!(patch_response.status(), StatusCode::BAD_REQUEST);
    }

    let after_request = Request::builder()
        .method(Method::GET)
        .uri(format!("/scim/v2/Users/{id}"))
        .body(Body::empty())
        .unwrap();
    let after_response = app.clone().oneshot(after_request).await.unwrap();
    assert_eq!(after_response.status(), StatusCode::OK);
    let after = response_json(after_response).await;
    assert_eq!(after["emails"], before["emails"]);
    assert_eq!(after["meta"]["version"], before_version);

    // A malformed `replace` is a client error too, and the record is unchanged.
    let patch_request = Request::builder()
        .method(Method::PATCH)
        .uri(format!("/scim/v2/Users/{id}"))
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"Operations":[{"op":"replace","path":"emails","value":{"value":"stored"}}]}"#,
        ))
        .unwrap();
    let patch_response = app.clone().oneshot(patch_request).await.unwrap();
    assert_eq!(patch_response.status(), StatusCode::BAD_REQUEST);

    let after_request = Request::builder()
        .method(Method::GET)
        .uri(format!("/scim/v2/Users/{id}"))
        .body(Body::empty())
        .unwrap();
    let after_response = app.clone().oneshot(after_request).await.unwrap();
    assert_eq!(after_response.status(), StatusCode::OK);
    let after = response_json(after_response).await;
    assert_eq!(after["emails"], before["emails"]);
    assert_eq!(after["meta"]["version"], before_version);
}

async fn assert_auxiliary_item(
    app: &Router,
    uri: &str,
    full: &serde_json::Value,
    schema: &str,
    field: &str,
    foreign: &str,
) {
    let etag = full["meta"]["version"].as_str().unwrap();
    let selected = format!("{uri}?ATTRIBUTES={schema}:{}", field.to_ascii_uppercase());
    let strong_tag = etag.strip_prefix("W/").unwrap();
    let matching = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(&selected)
                .header(ACCEPT, "application/json")
                .header(IF_NONE_MATCH, format!("W/\"stale\", {strong_tag}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(matching.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(matching.headers()[ETAG], etag);
    assert_eq!(matching.headers()[CONTENT_LOCATION], uri);
    assert_eq!(matching.headers()[VARY], "Accept");
    assert!(matching.headers().get(CONTENT_TYPE).is_none());
    assert!(
        matching
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .is_empty()
    );

    let stale = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(&selected)
                .header(IF_NONE_MATCH, "W/\"stale\"")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(stale.status(), StatusCode::OK);
    assert_eq!(stale.headers()[ETAG], etag);

    assert_eq!(stale.headers()[CONTENT_LOCATION], uri);
    assert_eq!(
        response_json(stale).await,
        serde_json::json!({"id": full["id"], "schemas": [schema], (field): full[field]})
    );
    let mut expected = full.clone();
    expected.as_object_mut().unwrap().remove(field);
    assert_eq!(
        get_json(
            app,
            &format!("{uri}?excludedAttributes=id,schemas,{field}"),
            None
        )
        .await,
        expected
    );

    let (collection, id) = uri.rsplit_once('/').unwrap();
    for query in [
        format!("excludedAttributes={foreign}"),
        "attributes=id&excludedAttributes=meta".into(),
    ] {
        let response = app
            .clone()
            .oneshot(
                Request::get(format!("{collection}/missing?{query}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_scim_bad_request(response, None).await;
    }
    let hidden = app
        .clone()
        .oneshot(
            Request::get(&selected)
                .extension(qid_scim::ScimRequestContext {
                    realm_id: "other".into(),
                })
                .header(IF_NONE_MATCH, "*")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(!hidden.headers().contains_key(ETAG));
    assert_scim_not_found_response(hidden, id).await;

    let wildcard = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(uri)
                .header(IF_NONE_MATCH, "*")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(wildcard.status(), StatusCode::NOT_MODIFIED);

    let malformed = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(uri)
                .header(IF_NONE_MATCH, "not-an-entity-tag")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_scim_bad_request(malformed, Some("invalid If-None-Match header")).await;
}

#[tokio::test]
async fn scim_device_create_accepts_the_advertised_attribute_names() {
    let app = setup().await;
    let create_request = Request::builder()
        .method(Method::POST)
        .uri("/scim/v2/Devices")
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"realm":"corp","active":true,"externalId":"inventory-1","displayName":"Lab device","mudUrl":"https://example.com/device.mud","https://github.com/t-koba/qid/scim/schemas/DeviceMetadata":{"manufacturer":"acme","model":"m1","os":"linux","osVersion":"13","lastSeen":1700000000}}"#,
        ))
        .unwrap();
    let create_response = app.clone().oneshot(create_request).await.unwrap();
    assert_eq!(create_response.status(), StatusCode::CREATED);
    let create_etag = create_response.headers()[ETAG].to_str().unwrap().to_owned();
    let created = response_json(create_response).await;
    assert_eq!(created["meta"]["resourceType"], "Device");
    assert_eq!(created["meta"]["version"], create_etag.as_str());
    let id = created["id"].as_str().unwrap().to_string();
    assert!(
        !id.is_empty(),
        "the server assigns an id when none is supplied"
    );
    assert_eq!(created["active"], true);
    assert_eq!(created["externalId"], "inventory-1");
    assert_eq!(created["displayName"], "Lab device");
    assert_eq!(created["mudUrl"], "https://example.com/device.mud");
    assert_eq!(
        created["schemas"],
        serde_json::json!([CORE_DEVICE_SCHEMA, DEVICE_EXTENSION_SCHEMA])
    );
    assert_eq!(created[DEVICE_EXTENSION_SCHEMA]["manufacturer"], "acme");
    assert_eq!(created[DEVICE_EXTENSION_SCHEMA]["model"], "m1");
    assert_eq!(created[DEVICE_EXTENSION_SCHEMA]["os"], "linux");
    assert_eq!(created[DEVICE_EXTENSION_SCHEMA]["osVersion"], "13");
    assert_eq!(created[DEVICE_EXTENSION_SCHEMA]["lastSeen"], 1700000000);
    assert!(
        created.get("realm").is_none(),
        "the response carries no unadvertised realm attribute"
    );

    let get_request = Request::builder()
        .method(Method::GET)
        .uri(format!("/scim/v2/Devices/{id}"))
        .body(Body::empty())
        .unwrap();
    let get_response = app.clone().oneshot(get_request).await.unwrap();
    assert_eq!(get_response.status(), StatusCode::OK);
    assert_eq!(get_response.headers()[ETAG], create_etag);
    let fetched = response_json(get_response).await;
    assert_eq!(fetched["meta"]["version"], create_etag.as_str());
    assert_eq!(fetched["active"], true);
    assert_eq!(fetched["externalId"], "inventory-1");
    assert_eq!(fetched["displayName"], "Lab device");
    assert_eq!(fetched["mudUrl"], "https://example.com/device.mud");
    assert_eq!(fetched[DEVICE_EXTENSION_SCHEMA]["osVersion"], "13");
    assert_eq!(fetched[DEVICE_EXTENSION_SCHEMA]["lastSeen"], 1700000000);
    assert_auxiliary_item(
        &app,
        &format!("/scim/v2/Devices/{id}"),
        &fetched,
        CORE_DEVICE_SCHEMA,
        "displayName",
        "eventTypes",
    )
    .await;
}

#[tokio::test]
async fn scim_device_create_canonicalizes_case_insensitive_attribute_names() {
    let app = setup().await;
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/scim/v2/Devices")
                .header("Content-Type", "application/json")
                .body(Body::from(
                    r#"{"realm":"corp","AcTiVe":true,"displayname":"Lab","https://github.com/t-koba/qid/scim/schemas/DeviceMetadata":{"OSVERSION":"13"}}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);
    let created = response_json(response).await;
    assert_eq!(created["active"], true);
    assert_eq!(created["displayName"], "Lab");
    assert_eq!(created[DEVICE_EXTENSION_SCHEMA]["osVersion"], "13");
}

#[tokio::test]
async fn scim_device_create_uses_a_supplied_id() {
    let app = setup().await;
    let create_request = Request::builder()
        .method(Method::POST)
        .uri("/scim/v2/Devices")
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"realm":"corp","id":"device-1","active":true,"displayName":"Lab"}"#,
        ))
        .unwrap();
    let create_response = app.clone().oneshot(create_request).await.unwrap();
    assert_eq!(create_response.status(), StatusCode::CREATED);
    let created = response_json(create_response).await;
    assert_eq!(created["id"], "device-1");
    assert_eq!(created["active"], true);
    assert_eq!(created["schemas"], serde_json::json!([CORE_DEVICE_SCHEMA]));
    assert!(created.get("externalId").is_none());
    assert!(created.get("mudUrl").is_none());
    assert!(created.get(DEVICE_EXTENSION_SCHEMA).is_none());
}

async fn exercise_auxiliary_collection_pagination(app: &Router) {
    use serde_json::json;

    for (path, template) in [
        (
            "/scim/v2/Devices",
            json!({"active": true, "displayName": "Lab device"}),
        ),
        (
            "/scim/v2/EventSubscriptions",
            json!({"callback": "https://events.example.com/hook", "eventTypes": ["user.created"]}),
        ),
    ] {
        // Reverse insertion order and mix realms so neither insertion order
        // nor the offset of a row in the unscoped collection gives the page.
        for (realm, id) in std::iter::once(("other", "000-other".to_owned()))
            .chain((0..201).rev().map(|i| ("corp", format!("{i:03}"))))
        {
            let mut body = template.clone();
            body["id"] = json!(id);
            body["realm"] = json!(realm);
            let response = app
                .clone()
                .oneshot(
                    Request::post(path)
                        .header(CONTENT_TYPE, "application/json")
                        .body(Body::from(body.to_string()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::CREATED, "{path}: {id}");
        }

        for (query, start_index, expected_ids) in [
            ("", 1, 0..100),
            ("?startIndex=2&count=2", 2, 1..3),
            ("?sortBy=ID&count=2", 1, 0..2),
            (
                "?sortBy=id&sortOrder=descending&startIndex=2&count=1",
                2,
                199..200,
            ),
            ("?startIndex=201&count=2", 201, 200..201),
            ("?startIndex=2&count=0", 2, 0..0),
            ("?startIndex=-2&count=1", 1, 0..1),
            ("?startIndex=0&count=-2", 1, 0..0),
            ("?startIndex=202", 202, 0..0),
        ] {
            let uri = format!("{path}{query}");
            let page = get_json(app, &uri, None).await;
            let resources = page["Resources"].as_array().unwrap();
            assert_eq!(
                page,
                json!({
                    "schemas": ["urn:ietf:params:scim:api:messages:2.0:ListResponse"],
                    "totalResults": 201,
                    "startIndex": start_index,
                    "itemsPerPage": expected_ids.len(),
                    "Resources": resources,
                }),
                "{uri}"
            );
            assert_eq!(
                resources
                    .iter()
                    .map(|row| row["id"].as_str().unwrap())
                    .collect::<Vec<_>>(),
                expected_ids.map(|i| format!("{i:03}")).collect::<Vec<_>>(),
                "{uri}"
            );
        }

        let scoped_query = format!("{path}?realm=other&count=1");
        let other = get_json(app, &scoped_query, None).await;
        assert_eq!(other["totalResults"], 1);
        assert_eq!(other["Resources"][0]["id"], "000-other");
        let corp = get_json(app, &scoped_query, Some("corp")).await;
        assert_eq!(corp["totalResults"], 201);
        // Paging keeps the same resource representation, including meta.version
        // and meta.location, as an item GET.
        let item = get_json(app, &format!("{path}/000"), Some("corp")).await;
        assert_eq!(corp["Resources"], json!([item]));

        let hidden_item = app
            .clone()
            .oneshot(
                Request::get(format!("{path}/000-other"))
                    .extension(qid_scim::ScimRequestContext {
                        realm_id: "corp".into(),
                    })
                    .header(IF_NONE_MATCH, "*")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(hidden_item.status(), StatusCode::NOT_FOUND);
        assert_eq!(response_json(hidden_item).await["status"], "404");

        for query in [
            "filter=displayName%20eq%20%22Other%20device%22",
            "filter=id+eq+true",
            "filter=id+ne+%22000%22",
            "filter=urn:other:id+eq+%22000%22",
        ] {
            let response = app
                .clone()
                .oneshot(
                    Request::get(format!("{path}?{query}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_filter_error(response).await;
        }
        for query in [
            "realm%5B%5D=other",
            "realm.foo=other",
            "realm%5D=other",
            "realm=corp&realm=other",
            "Realm=other",
            "filter=id+eq+%22000%22&filter=id+eq+%22001%22",
            "filter%5B%5D=id+eq+%22000%22",
            "sortBy=externalId",
            "sortBy=id&sortOrder=desc",
            "sortBy=id&sortBy=id",
            "cursor=opaque",
            "start_index=2",
            "startIndex=1.5",
            "count=-2.5",
            "count=1&count=2",
            "count%5B%5D=1",
        ] {
            let uri = format!("{path}?{query}");
            let response = app
                .clone()
                .oneshot(Request::get(&uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{uri}");
            let error = response_json(response).await;
            assert_eq!(
                error["schemas"],
                json!(["urn:ietf:params:scim:api:messages:2.0:Error"])
            );
            assert_ne!(error["scimType"], "invalidFilter", "{uri}");
            assert_eq!(error["status"], "400");
        }
    }
}

#[tokio::test]
async fn scim_auxiliary_collection_pagination_on_file() {
    let (app, repo, path) = setup_with_store().await;
    exercise_auxiliary_collection_pagination(&app).await;
    drop((app, repo));
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[tokio::test]
async fn scim_auxiliary_collection_pagination_on_sqlite() {
    let db = SqliteTestDb::setup().await;
    let app = test_app(db.repo.clone());
    exercise_auxiliary_collection_pagination(&app).await;
    drop(app);
    db.cleanup().await;
}

#[tokio::test]
async fn scim_device_create_requires_active_and_rejects_the_unimplemented_rfc_extension() {
    let app = setup().await;
    for body in [
        r#"{"realm":"corp","displayName":"Lab device"}"#,
        r#"{"realm":"corp","active":true,"schemas":["urn:ietf:params:scim:schemas:extension:device:2.0:Device"]}"#,
    ] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/scim/v2/Devices")
                    .header("Content-Type", "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_scim_bad_request(response, None).await;
    }
    let list = get_json(&app, "/scim/v2/Devices", None).await;
    assert_eq!(list["totalResults"], 0);
}

#[tokio::test]
async fn scim_device_create_rejects_unknown_attribute_names() {
    let app = setup().await;
    for body in [
        r#"{"realm":"corp","active":true,"display_name":"Lab device"}"#,
        r#"{"realm":"corp","active":true,"realm_id":"corp"}"#,
        r#"{"realm":"corp","active":true,"https://github.com/t-koba/qid/scim/schemas/DeviceMetadata":{"osVersionExtra":"13"}}"#,
        r#"{"realm":"corp","active":true,"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"]}"#,
    ] {
        let request = Request::builder()
            .method(Method::POST)
            .uri("/scim/v2/Devices")
            .header("Content-Type", "application/json")
            .body(Body::from(body))
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_scim_bad_request(response, None).await;
    }

    let list_request = Request::builder()
        .method(Method::GET)
        .uri("/scim/v2/Devices")
        .body(Body::empty())
        .unwrap();
    let list_response = app.clone().oneshot(list_request).await.unwrap();
    assert_eq!(list_response.status(), StatusCode::OK);
    let listed = response_json(list_response).await;
    assert_eq!(listed["totalResults"], 0, "a rejected write stores nothing");
}

#[tokio::test]
async fn scim_event_subscription_create_accepts_the_advertised_attribute_names() {
    let app = setup().await;
    let create_request = Request::builder()
        .method(Method::POST)
        .uri("/scim/v2/EventSubscriptions")
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"realm":"corp","schemas":["https://github.com/t-koba/qid/scim/schemas/EventSubscription"],"callback":"https://events.example.com/hook","eventTypes":["user.created"],"enabled":true}"#,
        ))
        .unwrap();
    let create_response = app.clone().oneshot(create_request).await.unwrap();
    assert_eq!(create_response.status(), StatusCode::CREATED);
    let create_etag = create_response.headers()[ETAG].to_str().unwrap().to_owned();
    let created = response_json(create_response).await;
    assert_eq!(created["meta"]["resourceType"], "EventSubscription");
    assert_eq!(created["meta"]["version"], create_etag.as_str());
    let id = created["id"].as_str().unwrap().to_string();
    assert!(
        !id.is_empty(),
        "the server assigns an id when none is supplied"
    );
    assert_eq!(
        created["schemas"],
        serde_json::json!([EVENT_SUBSCRIPTION_SCHEMA])
    );
    assert_eq!(created["callback"], "https://events.example.com/hook");
    assert_eq!(created["eventTypes"][0], "user.created");
    assert_eq!(created["enabled"], true);
    assert!(created["createdAt"].as_u64().unwrap() > 0);
    assert!(
        created.get("realm").is_none(),
        "the response carries no unadvertised realm attribute"
    );

    let get_request = Request::builder()
        .method(Method::GET)
        .uri(format!("/scim/v2/EventSubscriptions/{id}"))
        .body(Body::empty())
        .unwrap();
    let get_response = app.clone().oneshot(get_request).await.unwrap();
    assert_eq!(get_response.status(), StatusCode::OK);
    assert_eq!(get_response.headers()[ETAG], create_etag);
    let fetched = response_json(get_response).await;
    assert_eq!(fetched["meta"]["version"], create_etag.as_str());
    assert_eq!(
        fetched["schemas"],
        serde_json::json!([EVENT_SUBSCRIPTION_SCHEMA])
    );
    assert_eq!(fetched["callback"], "https://events.example.com/hook");
    assert_eq!(fetched["eventTypes"][0], "user.created");
    assert_auxiliary_item(
        &app,
        &format!("/scim/v2/EventSubscriptions/{id}"),
        &fetched,
        EVENT_SUBSCRIPTION_SCHEMA,
        "eventTypes",
        "displayName",
    )
    .await;
}

async fn assert_scim_precondition_failed(
    response: axum::response::Response,
    expected_detail: &str,
) {
    assert_eq!(response.status(), StatusCode::PRECONDITION_FAILED);
    let body = response_json(response).await;
    assert_eq!(
        body["schemas"],
        serde_json::json!(["urn:ietf:params:scim:api:messages:2.0:Error"])
    );
    assert_eq!(body["status"], "412");
    assert_eq!(body["detail"], expected_detail);
}

async fn assert_auxiliary_delete_if_match(
    app: &Router,
    collection: &str,
    initial: serde_json::Value,
    mut updated: serde_json::Value,
) {
    let create_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(collection)
                .header("Content-Type", "application/json")
                .body(Body::from(initial.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(create_response.status(), StatusCode::CREATED);
    let old_etag = create_response.headers()[ETAG].to_str().unwrap().to_owned();
    let created = response_json(create_response).await;
    let id = created["id"].as_str().unwrap().to_owned();

    // Recreate the ID with new attributes so the original ETag is stale.
    let deleted = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(format!("{collection}/{id}"))
                .header(IF_MATCH, &old_etag)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(deleted.status(), StatusCode::NO_CONTENT);

    updated["id"] = serde_json::json!(id);
    let recreated = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(collection)
                .header("Content-Type", "application/json")
                .body(Body::from(updated.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(recreated.status(), StatusCode::CREATED);
    let current_etag = recreated.headers()[ETAG].to_str().unwrap().to_owned();
    assert_ne!(current_etag, old_etag);

    let stale_delete = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(format!("{collection}/{id}"))
                .header(IF_MATCH, &old_etag)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_scim_precondition_failed(stale_delete, "SCIM resource version mismatch").await;

    let hidden_delete = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(format!("{collection}/{id}"))
                .header(IF_MATCH, "not-an-entity-tag")
                .extension(qid_scim::ScimRequestContext {
                    realm_id: "other".into(),
                })
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_scim_not_found_response(hidden_delete, &id).await;

    let malformed_delete = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(format!("{collection}/{id}"))
                .header(IF_MATCH, "not-an-entity-tag")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_scim_precondition_failed(malformed_delete, "invalid If-Match header").await;

    let current = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("{collection}/{id}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(current.status(), StatusCode::OK);
    assert_eq!(current.headers()[ETAG], current_etag);
    let current_body = response_json(current).await;
    if collection == "/scim/v2/Devices" {
        assert_eq!(current_body["active"], false);
        assert_eq!(current_body["externalId"], "inventory-2");
        assert_eq!(
            current_body["mudUrl"],
            "https://example.com/updated-device.mud"
        );
        assert_eq!(current_body[DEVICE_EXTENSION_SCHEMA]["osVersion"], "13");
    }

    let matching_delete = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(format!("{collection}/{id}"))
                .header(IF_MATCH, &current_etag)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(matching_delete.status(), StatusCode::NO_CONTENT);

    let wildcard_create = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(collection)
                .header("Content-Type", "application/json")
                .body(Body::from(initial.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(wildcard_create.status(), StatusCode::CREATED);
    let wildcard_created = response_json(wildcard_create).await;
    let wildcard_id = wildcard_created["id"].as_str().unwrap();
    let wildcard_delete = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(format!("{collection}/{wildcard_id}"))
                .header(IF_MATCH, "*")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(wildcard_delete.status(), StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn scim_auxiliary_deletes_honor_if_match_on_file_and_sqlite() {
    let cases = [
        (
            "/scim/v2/Devices",
            serde_json::json!({
                "realm": "corp",
                "active": true,
                "externalId": "inventory-1",
                "displayName": "Lab device",
                "mudUrl": "https://example.com/device.mud",
                DEVICE_EXTENSION_SCHEMA: {
                    "manufacturer": "acme",
                    "model": "m1",
                    "os": "linux",
                    "osVersion": "13",
                    "lastSeen": 1700000000
                }
            }),
            serde_json::json!({
                "realm": "corp",
                "active": false,
                "externalId": "inventory-2",
                "displayName": "Updated lab device",
                "mudUrl": "https://example.com/updated-device.mud",
                DEVICE_EXTENSION_SCHEMA: {
                    "manufacturer": "acme",
                    "model": "m1",
                    "os": "linux",
                    "osVersion": "13",
                    "lastSeen": 1700000000
                }
            }),
        ),
        (
            "/scim/v2/EventSubscriptions",
            serde_json::json!({
                "realm": "corp",
                "schemas": [EVENT_SUBSCRIPTION_SCHEMA],
                "callback": "https://events.example.com/hook",
                "eventTypes": ["user.created"],
                "enabled": true
            }),
            serde_json::json!({
                "realm": "corp",
                "schemas": [EVENT_SUBSCRIPTION_SCHEMA],
                "callback": "https://events.example.com/hook-updated",
                "eventTypes": ["user.created"],
                "enabled": true
            }),
        ),
    ];

    let (file_app, file_repo, store_path) = setup_with_store().await;
    for (collection, initial, updated) in &cases {
        assert_auxiliary_delete_if_match(&file_app, collection, initial.clone(), updated.clone())
            .await;
    }
    drop(file_app);
    drop(file_repo);
    std::fs::remove_dir_all(store_path.parent().unwrap()).unwrap();

    let db = SqliteTestDb::setup().await;
    let sql_app = test_app(db.repo.clone());
    for (collection, initial, updated) in &cases {
        assert_auxiliary_delete_if_match(&sql_app, collection, initial.clone(), updated.clone())
            .await;
    }
    drop(sql_app);
    db.cleanup().await;
}

#[tokio::test]
async fn scim_event_subscription_created_at_is_server_owned() {
    let app = setup().await;
    let create_request = Request::builder()
        .method(Method::POST)
        .uri("/scim/v2/EventSubscriptions")
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"realm":"corp","callback":"https://events.example.com/hook","eventTypes":["user.created"],"createdAt":1}"#,
        ))
        .unwrap();
    let create_response = app.clone().oneshot(create_request).await.unwrap();
    assert_eq!(create_response.status(), StatusCode::CREATED);
    let created = response_json(create_response).await;
    assert_ne!(
        created["createdAt"], 1,
        "a supplied createdAt is ignored in favour of the server time"
    );
}

#[tokio::test]
async fn scim_event_subscription_create_rejects_invalid_payloads() {
    let app = setup().await;
    for body in [
        r#"{"realm":"corp","eventTypes":["user.created"]}"#,
        r#"{"realm":"corp","callback":"https://events.example.com/hook"}"#,
        r#"{"realm":"corp","callback":"https://events.example.com/hook","eventTypes":["user.created"],"callBack":"https://events.example.com/other"}"#,
        r#"{"realm":"corp","callback":"https://events.example.com/hook","eventTypes":"user.created"}"#,
        r#"{"realm":"corp","callback":"https://events.example.com/hook","eventTypes":["user.created"],"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"]}"#,
        r#"{"realm":"corp","callback":"https://events.example.com/hook","eventTypes":["user.created"],"schemas":["urn:ietf:params:scim:schemas:core:2.0:EventSubscription"]}"#,
        r#"{"realm":"corp","callback":"http://events.example.com/hook","eventTypes":["user.created"]}"#,
    ] {
        let request = Request::builder()
            .method(Method::POST)
            .uri("/scim/v2/EventSubscriptions")
            .header("Content-Type", "application/json")
            .body(Body::from(body))
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_scim_bad_request(response, None).await;
    }

    let list_request = Request::builder()
        .method(Method::GET)
        .uri("/scim/v2/EventSubscriptions")
        .body(Body::empty())
        .unwrap();
    let list_response = app.clone().oneshot(list_request).await.unwrap();
    assert_eq!(list_response.status(), StatusCode::OK);
    let listed = response_json(list_response).await;
    assert_eq!(listed["totalResults"], 0, "a rejected write stores nothing");
}

#[tokio::test]
async fn scim_complex_containers_are_validated_before_storage() {
    let app = setup().await;

    // A User create with a malformed container is a client error and stores nothing.
    for body in [
        r#"{"realm":"corp","userName":"a@example.com","name":"Alice"}"#,
        r#"{"realm":"corp","userName":"a@example.com","name":{"givenName":42}}"#,
        r#"{"realm":"corp","userName":"a@example.com","name":{"nickName":"Al"}}"#,
        r#"{"realm":"corp","userName":"a@example.com","emails":"a@example.com"}"#,
        r#"{"realm":"corp","userName":"a@example.com","emails":[{"value":"a@example.com","primary":"yes"}]}"#,
    ] {
        let request = Request::builder()
            .method(Method::POST)
            .uri("/scim/v2/Users")
            .header("Content-Type", "application/json")
            .body(Body::from(body))
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_scim_bad_request(response, None).await;
    }

    // The valid shape still round-trips.
    let create_request = Request::builder()
        .method(Method::POST)
        .uri("/scim/v2/Users")
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"realm":"corp","userName":"a@example.com","name":{"givenName":"Alice"},"emails":[{"value":"a@example.com","primary":true}]}"#,
        ))
        .unwrap();
    let create_response = app.clone().oneshot(create_request).await.unwrap();
    assert_eq!(create_response.status(), StatusCode::CREATED);
    let created = response_json(create_response).await;
    let id = created["id"].as_str().unwrap().to_string();
    let version = created["meta"]["version"].as_str().unwrap().to_string();

    // A malformed replace keeps the stored record.
    let replace_request = Request::builder()
        .method(Method::PUT)
        .uri(format!("/scim/v2/Users/{id}"))
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"realm":"corp","userName":"a@example.com","emails":{"value":"a@example.com"}}"#,
        ))
        .unwrap();
    let replace_response = app.clone().oneshot(replace_request).await.unwrap();
    assert_scim_bad_request(replace_response, None).await;

    // A malformed patch keeps the stored record.
    let patch_request = Request::builder()
        .method(Method::PATCH)
        .uri(format!("/scim/v2/Users/{id}"))
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"Operations":[{"op":"replace","path":"name","value":["Alice"]}]}"#,
        ))
        .unwrap();
    let patch_response = app.clone().oneshot(patch_request).await.unwrap();
    assert_scim_bad_request(patch_response, None).await;

    let get_request = Request::builder()
        .method(Method::GET)
        .uri(format!("/scim/v2/Users/{id}"))
        .body(Body::empty())
        .unwrap();
    let get_response = app.clone().oneshot(get_request).await.unwrap();
    assert_eq!(get_response.status(), StatusCode::OK);
    let fetched = response_json(get_response).await;
    assert_eq!(fetched["name"]["givenName"], "Alice");
    assert_eq!(fetched["emails"][0]["value"], "a@example.com");
    assert_eq!(fetched["meta"]["version"], version);

    // Bulk shares the validation and creates nothing for a malformed body.
    let bulk_request = Request::builder()
        .method(Method::POST)
        .uri("/scim/v2/Bulk")
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"schemas":["urn:ietf:params:scim:api:messages:2.0:BulkRequest"],"failOnErrors":0,"Operations":[{"method":"POST","path":"/Users","bulkId":"bad","data":{"realm":"corp","userName":"b@example.com","emails":"b@example.com"}}]}"#,
        ))
        .unwrap();
    let bulk_response = app.clone().oneshot(bulk_request).await.unwrap();
    assert_eq!(bulk_response.status(), StatusCode::OK);
    let bulk = response_json(bulk_response).await;
    assert_eq!(bulk["Operations"][0]["status"], "400");

    // A Group container is validated the same way.
    for body in [
        r#"{"realm":"corp","displayName":"engineering","members":"user-1"}"#,
        r#"{"realm":"corp","displayName":"engineering","members":["user-1"]}"#,
    ] {
        let request = Request::builder()
            .method(Method::POST)
            .uri("/scim/v2/Groups")
            .header("Content-Type", "application/json")
            .body(Body::from(body))
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(
            response.status(),
            StatusCode::BAD_REQUEST,
            "body must be rejected: {body}"
        );
    }

    let group_request = Request::builder()
        .method(Method::POST)
        .uri("/scim/v2/Groups")
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"realm":"corp","displayName":"engineering","members":[{"value":"user-1"}]}"#,
        ))
        .unwrap();
    let group_response = app.clone().oneshot(group_request).await.unwrap();
    assert_eq!(group_response.status(), StatusCode::CREATED);
    let group = response_json(group_response).await;
    let group_id = group["id"].as_str().unwrap().to_string();
    let group_version = group["meta"]["version"].as_str().unwrap().to_string();

    let patch_request = Request::builder()
        .method(Method::PATCH)
        .uri(format!("/scim/v2/Groups/{group_id}"))
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"Operations":[{"op":"add","path":"members","value":"user-2"}]}"#,
        ))
        .unwrap();
    let patch_response = app.clone().oneshot(patch_request).await.unwrap();
    assert_eq!(patch_response.status(), StatusCode::BAD_REQUEST);

    let group_get_request = Request::builder()
        .method(Method::GET)
        .uri(format!("/scim/v2/Groups/{group_id}"))
        .body(Body::empty())
        .unwrap();
    let group_get_response = app.clone().oneshot(group_get_request).await.unwrap();
    assert_eq!(group_get_response.status(), StatusCode::OK);
    let fetched_group = response_json(group_get_response).await;
    assert_eq!(
        fetched_group["members"],
        serde_json::json!([{"value": "user-1"}])
    );
    assert_eq!(fetched_group["meta"]["version"], group_version);
}

#[tokio::test]
async fn scim_write_bodies_must_be_json_objects() {
    let app = setup().await;
    // A JSON sequence must never be mapped positionally onto a payload, and
    // a complex container must never be a sequence either.
    for (path, body) in [
        ("/scim/v2/Users", r#"[]"#),
        ("/scim/v2/Users", r#"["corp","alice@example.com"]"#),
        (
            "/scim/v2/Users",
            r#"{"userName":"a@example.com","urn:ietf:params:scim:schemas:extension:enterprise:2.0:User":["x"]}"#,
        ),
        ("/scim/v2/Groups", r#"["corp","engineering"]"#),
        (
            "/scim/v2/Devices",
            r#"["corp","dev-positional",null,"Positional display",{"manufacturer":"acme"}]"#,
        ),
        (
            "/scim/v2/Devices",
            r#"{"active":true,"https://github.com/t-koba/qid/scim/schemas/DeviceMetadata":[]}"#,
        ),
        (
            "/scim/v2/Devices",
            r#"{"active":true,"https://github.com/t-koba/qid/scim/schemas/DeviceMetadata":["acme","model-x"]}"#,
        ),
        (
            "/scim/v2/EventSubscriptions",
            r#"["corp","sub-positional",null,1,"https://events.example.com/h",["user.created"],false]"#,
        ),
    ] {
        let request = Request::builder()
            .method(Method::POST)
            .uri(path)
            .header("Content-Type", "application/json")
            .body(Body::from(body))
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(
            response.status(),
            StatusCode::BAD_REQUEST,
            "body must be rejected: {body}"
        );
    }

    for path in [
        "/scim/v2/Users",
        "/scim/v2/Groups",
        "/scim/v2/Devices",
        "/scim/v2/EventSubscriptions",
    ] {
        let request = Request::builder()
            .method(Method::GET)
            .uri(format!("{path}?realm=corp"))
            .body(Body::empty())
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let listed = response_json(response).await;
        assert_eq!(listed["totalResults"], 0, "a rejected write stores nothing");
    }
}

#[tokio::test]
async fn scim_start_index_wire_name_pages_users_and_groups() {
    let app = setup().await;
    for (resource, payload) in [
        ("Users", r#"{"realm":"corp","userName":"a@example.com"}"#),
        ("Users", r#"{"realm":"corp","userName":"b@example.com"}"#),
        ("Groups", r#"{"realm":"corp","displayName":"first"}"#),
        ("Groups", r#"{"realm":"corp","displayName":"second"}"#),
    ] {
        let request = Request::builder()
            .method(Method::POST)
            .uri(format!("/scim/v2/{resource}"))
            .header("Content-Type", "application/json")
            .body(Body::from(payload))
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
    }

    for resource in ["Users", "Groups"] {
        let first = get_json(
            &app,
            &format!("/scim/v2/{resource}?realm=corp&startIndex=1&count=1"),
            None,
        )
        .await;
        let second = get_json(
            &app,
            &format!("/scim/v2/{resource}?realm=corp&startIndex=2&count=1"),
            None,
        )
        .await;
        assert_eq!(first["startIndex"], 1);
        assert_eq!(second["startIndex"], 2);
        assert_ne!(
            first["Resources"], second["Resources"],
            "{resource} page two must differ from page one"
        );

        for start_index in ["0", "-2", "-18446744073709551616"] {
            let page = get_json(
                &app,
                &format!("/scim/v2/{resource}?realm=corp&startIndex={start_index}&count=1"),
                None,
            )
            .await;
            assert_eq!(page, first, "{resource}: startIndex={start_index}");
        }
        let empty = get_json(
            &app,
            &format!("/scim/v2/{resource}?realm=corp&startIndex=2&count=-1"),
            None,
        )
        .await;
        assert_eq!(empty["startIndex"], 2);
        assert_eq!(empty["totalResults"], 2);
        assert_eq!(empty["itemsPerPage"], 0);
        assert_eq!(empty["Resources"], serde_json::json!([]));
        assert!(empty.get("nextCursor").is_none());

        // A cursor still takes precedence over the index.
        let cursor = first["nextCursor"].as_str().unwrap().to_string();
        let paged = get_json(
            &app,
            &format!("/scim/v2/{resource}?realm=corp&startIndex=1&count=1&cursor={cursor}"),
            None,
        )
        .await;
        assert_eq!(paged["startIndex"], 2);
        assert_eq!(paged["Resources"], second["Resources"]);

        for malformed in [
            "startIndex=invalid",
            "count=-1.5",
            "count=-",
            "startIndex[]=2",
            "start_index[]=2",
            "count[]=1",
            "cursor[]=invalid",
        ] {
            let response = app
                .clone()
                .oneshot(
                    Request::get(format!("/scim/v2/{resource}?realm=corp&{malformed}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                response.status(),
                StatusCode::BAD_REQUEST,
                "{resource}: {malformed}"
            );
        }

        let unrelated = get_json(
            &app,
            &format!("/scim/v2/{resource}?realm=corp&count=1&trace=kept"),
            None,
        )
        .await;
        assert_eq!(unrelated["itemsPerPage"], 1);
        let legacy = get_json(
            &app,
            &format!("/scim/v2/{resource}?realm=corp&start_index=2&count=1"),
            None,
        )
        .await;
        assert_eq!(legacy["startIndex"], 2);
    }
}

const SEARCH_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:SearchRequest";

async fn post_search(app: &Router, path: &str, body: String) -> axum::response::Response {
    app.clone()
        .oneshot(
            Request::post(format!("/scim/v2/{path}"))
                .header("Content-Type", "application/scim+json")
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap()
}

async fn assert_search_pages(app: &Router, resource: &str, filter: &str) {
    use serde_json::json;

    let path = format!("{resource}/.search");
    let unfiltered = json!({"schemas": [SEARCH_SCHEMA.replacen("urn:ietf:", "UrN:IeTf:", 1)]});
    let mut filtered = json!({"schemas": [SEARCH_SCHEMA], "filter": filter, "count": 1});
    let unfiltered_page = post_search(app, &path, unfiltered.to_string()).await;
    assert_eq!(unfiltered_page.status(), StatusCode::OK);
    assert_eq!(
        response_json(unfiltered_page).await,
        get_json(app, &format!("/scim/v2/{resource}"), None).await
    );

    let query = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("filter", filter)
        .append_pair("count", "1")
        .finish();
    let list_uri = format!("/scim/v2/{resource}?{query}");
    let first = post_search(app, &path, filtered.to_string()).await;
    assert_eq!(first.status(), StatusCode::OK);
    let first = response_json(first).await;
    assert_eq!(first, get_json(app, &list_uri, None).await);
    let cursor = first["nextCursor"].as_str().unwrap();
    let next_page = format!("{path}?realm=corp&cursor={cursor}");
    let second = get_json(app, &format!("{list_uri}&startIndex=2"), None).await;
    filtered["startIndex"] = json!(2);
    let indexed = post_search(app, &path, filtered.to_string()).await;
    assert_eq!(indexed.status(), StatusCode::OK);
    assert_eq!(response_json(indexed).await, second);
    for start_index in [0, -2, -18446744073709551616_i128] {
        filtered["startIndex"] = json!(start_index);
        let page = post_search(app, &path, filtered.to_string()).await;
        assert_eq!(page.status(), StatusCode::OK);
        assert_eq!(
            response_json(page).await,
            first,
            "{resource}: startIndex={start_index}"
        );
    }
    filtered["startIndex"] = json!(2);
    filtered["count"] = json!(-1);
    let empty = post_search(app, &path, filtered.to_string()).await;
    assert_eq!(empty.status(), StatusCode::OK);
    let empty = response_json(empty).await;
    assert_eq!(empty["startIndex"], 2);
    assert_eq!(empty["totalResults"], 2);
    assert_eq!(empty["itemsPerPage"], 0);
    assert_eq!(empty["Resources"], json!([]));
    assert!(empty.get("nextCursor").is_none());

    // The cursor takes precedence over startIndex, but the effective count
    // must equal the encoded count (RFC 9865 §4).
    filtered["startIndex"] = json!(1);
    filtered["count"] = json!(1);
    let continued = post_search(app, &next_page, filtered.to_string()).await;
    assert_eq!(continued.status(), StatusCode::OK);
    assert_eq!(response_json(continued).await, second);
    filtered["count"] = json!(0);
    let mismatched = post_search(app, &next_page, filtered.to_string()).await;
    assert_eq!(
        mismatched.status(),
        StatusCode::BAD_REQUEST,
        "{resource}: count mismatch"
    );
    filtered["count"] = json!(1);

    let other_collection = if resource == "Users" {
        "Groups"
    } else {
        "Users"
    };
    for (path, body) in [
        (next_page, &unfiltered),
        (format!("{path}?realm=other&cursor={cursor}"), &filtered),
        (
            format!("{other_collection}/.search?cursor={cursor}"),
            &filtered,
        ),
    ] {
        let rejected = post_search(app, &path, body.to_string()).await;
        assert_eq!(rejected.status(), StatusCode::BAD_REQUEST, "{path}");
    }
    let foreign = format!("{path}?realm=other");
    filtered["count"] = json!(1);
    let by_query = post_search(app, &foreign, filtered.to_string()).await;
    assert_eq!(by_query.status(), StatusCode::OK);
    let by_query = response_json(by_query).await;
    assert_eq!(by_query["totalResults"], 1);
    assert_eq!(by_query["Resources"][0]["id"], "b");
    let by_context = realm_request(app, Method::POST, &foreign, "corp", filtered).await;
    assert_eq!(by_context.status(), StatusCode::OK);
    assert_eq!(response_json(by_context).await, first);

    let mut invalid = vec![
        "{".into(),
        json!([[SEARCH_SCHEMA], filter, 1, 1]).to_string(),
        "{}".into(),
        json!({"schemas": "wrong"}).to_string(),
        json!({"schemas": [SEARCH_SCHEMA.replace("SearchRequest", "searchRequest")]}).to_string(),
        json!({"schemas": [SEARCH_SCHEMA, "urn:example:extra"]}).to_string(),
        format!(r#"{{"schemas":["{SEARCH_SCHEMA}"],"count":1,"count":2}}"#),
    ];
    for (field, value) in [
        ("realm", json!("corp")),
        ("cursor", json!(cursor)),
        ("attributes", json!("id")),
        ("excludedAttributes", json!("id")),
        ("attributes", json!([1])),
        ("excludedAttributes", json!([null])),
        ("start_index", json!(2)),
        ("startIndex", json!("2")),
        ("count", json!(-1.0)),
        ("count", json!(null)),
        ("count", json!({})),
        ("filter", json!(null)),
        (
            "filter",
            json!(format!("{filter}{}", " ".repeat(2049 - filter.len()))),
        ),
    ] {
        let mut body = unfiltered.clone();
        body[field] = value;
        invalid.push(body.to_string());
    }
    for body in invalid {
        let rejected = post_search(app, &path, body.clone()).await;
        assert_eq!(
            rejected.status(),
            StatusCode::BAD_REQUEST,
            "{resource}: {body}"
        );
    }
    for parameter in ["sortBy=id", "attributes=id", "filter=userName%20pr"] {
        let rejected =
            post_search(app, &format!("{path}?{parameter}"), unfiltered.to_string()).await;
        assert_eq!(
            rejected.status(),
            StatusCode::BAD_REQUEST,
            "{resource}: {parameter}"
        );
    }
}

#[tokio::test]
async fn scim_user_sort_routes_on_file() {
    let (app, repo, path) = setup_with_store().await;
    assert_user_sort_routes(&app, repo.as_ref()).await;
    drop(app);
    drop(repo);

    // Reopen from the unchanged JSON representation and rebuild the index.
    let repo = Arc::new(FileRepository::new(path.to_str().unwrap()).await.unwrap());
    let app = test_app(repo);
    let page = get_json(&app, "/scim/v2/Users?realm=corp&sortBy=userName", None).await;
    assert_sorted_page(&page, 7, 1, &["a", "f", "e", "b", "c", "h", "i"]);
    let page = get_json(&app, "/scim/v2/Users?realm=corp&sortBy=externalId", None).await;
    assert_sorted_page(&page, 7, 1, &["f", "e", "a", "c", "b", "h", "i"]);
    drop(app);
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[tokio::test]
async fn scim_user_sort_routes_on_sqlite() {
    let db = SqliteTestDb::setup().await;
    let app = test_app(db.repo.clone());
    assert_user_sort_routes(&app, db.repo.as_ref()).await;
    drop(app);
    db.cleanup().await;
}

const EMAIL_FILTER: &str = r#"emails.value eq "MaßeCafé@example.test""#;

#[tokio::test]
async fn scim_user_email_filters_on_file() {
    let (app, repo, path) = setup_with_store().await;
    assert_user_email_filters(&app, repo.as_ref()).await;
    drop(app);
    drop(repo);

    let repo = Arc::new(FileRepository::new(path.to_str().unwrap()).await.unwrap());
    let app = test_app(repo);
    let page = get_json(&app, &list_filter_uri("Users", EMAIL_FILTER, ""), None).await;
    assert_sorted_page(&page, 2, 1, &["a", "b"]);
    drop(app);
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[tokio::test]
async fn scim_user_email_filters_on_sqlite() {
    let db = SqliteTestDb::setup().await;
    let app = test_app(db.repo.clone());
    assert_user_email_filters(&app, db.repo.as_ref()).await;
    drop(app);
    db.cleanup().await;
}

async fn assert_invalid_list_filter(app: &Router, resource: &str, filter: &str) {
    let get = app
        .clone()
        .oneshot(
            Request::get(list_filter_uri(resource, filter, ""))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let search = post_search(
        app,
        &format!("{resource}/.search?realm=corp"),
        serde_json::json!({"schemas":[SEARCH_SCHEMA], "filter":filter}).to_string(),
    )
    .await;
    assert_filter_error(get).await;
    assert_filter_error(search).await;
}

async fn assert_filter_error(response: axum::response::Response) {
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let error = response_json(response).await;
    assert_eq!(
        error["schemas"],
        serde_json::json!(["urn:ietf:params:scim:api:messages:2.0:Error"])
    );
    assert_eq!(error["status"], "400");
    assert_eq!(error["scimType"], "invalidFilter", "{error}");
}

async fn assert_user_email_filters(app: &Router, repo: &impl Repository) {
    use qid_core::models::ScimUser;
    use serde_json::json;

    for realm in ["corp", "other"] {
        repo.create_realm(
            &"tenant".into(),
            &realm.into(),
            &format!("https://{realm}.example.com"),
            None,
        )
        .await
        .unwrap();
    }
    for (id, realm, name, emails_json) in [
        (
            "a",
            "corp",
            "Zulu",
            json!([{"value":"alias@example.test", "primary":true}, {"value":"MaßeCafé@example.test"}, {"value":"MASSECAFÉ@EXAMPLE.TEST"}]),
        ),
        (
            "b",
            "corp",
            "Alpha",
            json!([{"value":"massecafe\u{301}@example.test"}]),
        ),
        (
            "c",
            "corp",
            "Empty",
            json!([{}, {"value":null}, {"value":42}, {"value":""}]),
        ),
        (
            "d",
            "corp",
            "Distinct",
            json!([{"type":"work"}, {"value":"MaßeCafe@example.test"}, {"value":"%_\0Tail"}]),
        ),
        (
            "e",
            "other",
            "Foreign",
            json!([{"value":"MaßeCafé@example.test"}]),
        ),
    ] {
        repo.create_scim_user(&ScimUser {
            id: id.into(),
            realm_id: realm.into(),
            user_name: name.into(),
            emails_json,
            active: id != "b",
            external_id: None,
            name_json: json!({}),
            enterprise_json: json!({}),
            custom_attributes: Default::default(),
            directory_provider_id: None,
            deprovisioned_at: None,
        })
        .await
        .unwrap();
    }
    let uri = list_filter_uri(
        "Users",
        EMAIL_FILTER,
        "&sortBy=id&sortOrder=descending&count=1",
    );
    assert_sorted_page(&get_json(app, &uri, None).await, 2, 1, &["b"]);
    for (filter, ids) in [
        (EMAIL_FILTER, &["a", "b"][..]),
        (
            r#"URN:IETF:params:scim:schemas:CORE:2.0:USER:Emails.VALUE eq "MaßeCafé@example.test" and URN:IETF:params:scim:schemas:CORE:2.0:USER:ACTIVE eq true"#,
            &["a"][..],
        ),
        (
            r#"Emails.VALUE EQ "MASSECAFE\u0301@EXAMPLE.TEST""#,
            &["a", "b"][..],
        ),
        (r#"emails.value eq "alias@example.test""#, &["a"][..]),
        (r#"emails.value eq """#, &["c"][..]),
        ("Emails.VALUE PR", &["a", "b", "d"][..]),
        (r#"emails.value co """#, &["a", "b", "d"][..]),
        (r#"emails.value sw "MASSECAFE\u0301""#, &["a", "b"][..]),
        (r#"emails.value ew "CAFÉ@example.test""#, &["a", "b"][..]),
        (r#"emails.value co "%_\u0000t""#, &["d"][..]),
        (
            r#"emails.value co "%_" and not (emails.value sw "alias")"#,
            &["d"][..],
        ),
        ("emails.value co true", &[][..]),
        (r#"emails.value eq "Café@example.test""#, &[][..]),
        ("emails.value eq true", &[][..]),
        (
            r#"(emails.value eq "MaßeCafé@example.test" and not (active eq true)) or not (emails.value eq "MaßeCafé@example.test" or emails.value eq "MaßeCafe@example.test")"#,
            &["b", "c"][..],
        ),
    ] {
        let get = get_json(app, &list_filter_uri("Users", filter, ""), None).await;
        assert_sorted_page(&get, ids.len(), 1, ids);
        let search = post_search(
            app,
            "Users/.search?realm=corp",
            json!({"schemas":[SEARCH_SCHEMA], "filter":filter}).to_string(),
        )
        .await;
        assert_eq!(search.status(), StatusCode::OK);
        assert_eq!(response_json(search).await, get, "{filter}");
    }
    let filter = r#"emails.value co "SSECafé""#;
    let uri = list_filter_uri(
        "Users",
        filter,
        "&sortBy=userName&startIndex=2&count=1&attributes=id",
    );
    let get = get_json(app, &uri, None).await;
    assert_sorted_page(&get, 2, 2, &["a"]);
    let search = post_search(app, "Users/.search?realm=corp", json!({
        "schemas":[SEARCH_SCHEMA], "filter":filter, "sortBy":"userName", "startIndex":2, "count":1, "attributes":["id"],
    }).to_string()).await;
    assert_eq!(search.status(), StatusCode::OK);
    assert_eq!(response_json(search).await, get);
    for filter in [
        "URN:IETF:params:scim:schemas:CORE:2.0:GROUP:externalId pr",
        "URN:IETF:params:scim:schemas:CORE:2.0:USER:enterprise.department pr",
        "URN:IETF:params:scim:schemas:CORE:2.0:USER:URN:IETF:params:scim:schemas:CORE:2.0:USER:userName pr",
        "URN:IETF:params:scim:schemas:CORE:2.0:USER:emails.value.extra pr",
        "URN:IETF:params:scim:schemas:CORE:2.0:USER pr",
        "emails.value pr true",
        r#"emails.value ne "a""#,
        "emails.value co unquoted",
        r#"emails.value sw "unterminated"#,
        r#"emails[type eq "work"].value ew "a""#,
    ] {
        assert_invalid_list_filter(app, "Users", filter).await;
    }

    for bulk in [false, true] {
        let mut id = String::new();
        let mut previous = None;
        for (method, status, value) in [
            (Method::POST, StatusCode::CREATED, Some("new@example.test")),
            (
                Method::PUT,
                StatusCode::OK,
                Some("replacement@example.test"),
            ),
            (Method::PATCH, StatusCode::OK, Some("patched@example.test")),
            (
                Method::DELETE,
                StatusCode::NO_CONTENT,
                Some("patched@example.test"),
            ),
            (Method::DELETE, StatusCode::NO_CONTENT, None),
        ] {
            let mut path = if id.is_empty() {
                "Users".into()
            } else {
                format!("Users/{id}")
            };
            if method == Method::DELETE && value.is_some() {
                path.push_str("?hard_delete=false");
            }
            if method == Method::DELETE && value.is_none() {
                path.push_str("?hard_delete=true");
            }
            let mut data = match method {
                Method::PATCH => json!({"schemas":[PATCH_OP_SCHEMA], "Operations":[
                    {"op":"replace", "path":r#"emails[value eq "replacement@example.test"].value"#, "value":value}
                ]}),
                Method::DELETE => json!(null),
                _ => json!({"realm":"corp", "userName":"Mutation", "emails":[{"value":value}]}),
            };
            if bulk && method == Method::POST {
                // Route this POST through Bulk's transactional reference cohort.
                data[ENTERPRISE_ALIAS] = json!({"manager":{"value":"bulkId:self"}});
            }
            if let Some(created) =
                filter_test_mutation(app, bulk, &method, &path, data, status).await
            {
                id = created;
            }
            let matched = [id.as_str()];
            for (email, ids) in previous
                .filter(|email| Some(*email) != value)
                .map(|email| (email, &[][..]))
                .into_iter()
                .chain(value.map(|email| (email, &matched[..])))
            {
                let filter = format!("emails.value eq {email:?}");
                let page = get_json(app, &list_filter_uri("Users", &filter, ""), None).await;
                assert_sorted_page(&page, ids.len(), 1, ids);
                if method == Method::DELETE && value.is_some() {
                    assert_eq!(page["Resources"][0]["active"], false);
                }
            }
            previous = value;
        }
    }
}

#[tokio::test]
async fn scim_group_member_filters_on_file() {
    let (app, repo, path) = setup_with_store().await;
    assert_group_member_filters(&app, repo.as_ref()).await;
    drop(app);
    drop(repo);

    let repo = Arc::new(FileRepository::new(path.to_str().unwrap()).await.unwrap());
    let app = test_app(repo);
    let page = group_filter_page(&app, r#"members.value eq "MASSE CAFE\u0301""#, "").await;
    assert_sorted_page(&page, 2, 1, &["a", "b"]);
    drop(app);
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[tokio::test]
async fn scim_group_member_filters_on_sqlite() {
    let db = SqliteTestDb::setup().await;
    let app = test_app(db.repo.clone());
    assert_group_member_filters(&app, db.repo.as_ref()).await;
    drop(app);
    db.cleanup().await;
}

fn list_filter_uri(resource: &str, filter: &str, query: &str) -> String {
    let filter: String = url::form_urlencoded::byte_serialize(filter.as_bytes()).collect();
    format!("/scim/v2/{resource}?realm=corp&filter={filter}{query}")
}

async fn group_filter_page(app: &Router, filter: &str, query: &str) -> serde_json::Value {
    get_json(app, &list_filter_uri("Groups", filter, query), None).await
}

async fn assert_group_member_filters(app: &Router, repo: &impl Repository) {
    use qid_core::models::ScimGroup;
    use serde_json::json;

    for realm in ["corp", "other"] {
        repo.create_realm(
            &"tenant".into(),
            &realm.into(),
            &format!("https://{realm}.example.com"),
            None,
        )
        .await
        .unwrap();
    }
    for (id, realm, name, members_json) in [
        (
            "a",
            "corp",
            "Zulu",
            json!([{"value":"Maße Café"}, {"value":"MASSE CAFÉ", "type":"User"}]),
        ),
        ("b", "corp", "Alpha", json!([{"value":"masse cafe\u{301}"}])),
        ("c", "corp", "Empty", json!([])),
        (
            "d",
            "corp",
            "Distinct",
            json!([{"value":"Maße Cafe"}, {"value":"%_\0tail"}]),
        ),
        ("f", "corp", "Blank", json!([{"value":""}])),
        ("e", "other", "Foreign", json!([{"value":"Maße Café"}])),
    ] {
        repo.create_scim_group(&ScimGroup {
            id: id.into(),
            realm_id: realm.into(),
            display_name: name.into(),
            external_id: None,
            members_json,
        })
        .await
        .unwrap();
    }

    let uri = list_filter_uri(
        "Groups",
        r#"members.value eq "Maße Café""#,
        "&sortBy=id&sortOrder=descending&count=1",
    );
    assert_sorted_page(&get_json(app, &uri, None).await, 2, 1, &["b"]);
    for (filter, ids) in [
        (
            r#"URN:IETF:params:scim:schemas:CORE:2.0:GROUP:Members.VALUE pr and URN:IETF:params:scim:schemas:CORE:2.0:GROUP:DISPLAYname eq "Alpha""#,
            &["b"][..],
        ),
        (r#"members.value eq "Maße Café""#, &["a", "b"][..]),
        (r#"MEMBERS.Value EQ "MASSE CAFE\u0301""#, &["a", "b"][..]),
        (r#"members.value eq """#, &["f"][..]),
        ("MEMBERS.Value PR", &["a", "b", "d"][..]),
        ("not (members.value pr)", &["c", "f"][..]),
        (r#"members.value co """#, &["a", "b", "d"][..]),
        (r#"members.value co "%_\u0000T""#, &["d"][..]),
        (r#"members.value sw "MASSE CAFE\u0301""#, &["a", "b"][..]),
        (r#"members.value ew "CAFÉ""#, &["a", "b"][..]),
        (
            r#"members.value pr and not (members.value co "SSE Café")"#,
            &["d"][..],
        ),
        ("members.value co true", &[][..]),
        (r#"members.value eq "Café""#, &[][..]),
        (r#"members.value eq true"#, &[][..]),
        (
            r#"(members.value eq "Maße Café" and not (displayName eq "Zulu")) or not (members.value eq "Maße Café" or members.value eq "")"#,
            &["b", "c", "d"][..],
        ),
    ] {
        let get = group_filter_page(app, filter, "").await;
        assert_sorted_page(&get, ids.len(), 1, ids);
        let search = post_search(
            app,
            "Groups/.search?realm=corp",
            json!({"schemas":[SEARCH_SCHEMA], "filter":filter}).to_string(),
        )
        .await;
        assert_eq!(search.status(), StatusCode::OK);
        assert_eq!(response_json(search).await, get, "{filter}");
    }
    let filter = r#"members.value co "SSE Café""#;
    let get = group_filter_page(
        app,
        filter,
        "&sortBy=displayName&startIndex=2&count=1&attributes=id",
    )
    .await;
    assert_sorted_page(&get, 2, 2, &["a"]);
    let search = post_search(app, "Groups/.search?realm=corp", json!({
        "schemas":[SEARCH_SCHEMA], "filter":filter, "sortBy":"displayName", "startIndex":2, "count":1, "attributes":["id"],
    }).to_string()).await;
    assert_eq!(search.status(), StatusCode::OK);
    assert_eq!(response_json(search).await, get);
    for filter in [
        r#"members.value ne "Maße Café""#,
        "URN:IETF:params:scim:schemas:CORE:2.0:USER:externalId pr",
        "URN:IETF:params:scim:schemas:CORE:2.0:GROUP:unknown pr",
        "members.value pr true",
        "members.value co unquoted",
        "members.type pr",
        r#"members[value eq "Café"]"#,
    ] {
        assert_invalid_list_filter(app, "Groups", filter).await;
    }

    for bulk in [false, true] {
        let mut id = String::new();
        let mut previous = String::new();
        for (method, status, value) in [
            (
                Method::POST,
                StatusCode::CREATED,
                if bulk { "bulkId:self" } else { "new" },
            ),
            (Method::PUT, StatusCode::OK, "replacement"),
            (Method::PATCH, StatusCode::OK, "patched"),
            (Method::DELETE, StatusCode::NO_CONTENT, ""),
        ] {
            let path = if id.is_empty() {
                "Groups".into()
            } else {
                format!("Groups/{id}")
            };
            let members = json!([{"value":value}]);
            let data = match method {
                Method::PATCH => {
                    json!({"schemas":[PATCH_OP_SCHEMA], "Operations":[{"op":"replace", "path":"members", "value":members}]})
                }
                Method::DELETE => json!(null),
                _ => json!({"realm":"corp", "displayName":"Mutation", "members":members}),
            };
            if let Some(created) =
                filter_test_mutation(app, bulk, &method, &path, data, status).await
            {
                id = created;
            }
            if !previous.is_empty() {
                let page =
                    group_filter_page(app, &format!("members.value eq {previous:?}"), "").await;
                assert_sorted_page(&page, 0, 1, &[]);
            }
            if method != Method::DELETE {
                let indexed = if value == "bulkId:self" { &id } else { value };
                let page =
                    group_filter_page(app, &format!("members.value eq {indexed:?}"), "").await;
                assert_sorted_page(&page, 1, 1, &[&id]);
                previous = indexed.into();
            }
        }
    }
}

async fn filter_test_mutation(
    app: &Router,
    bulk: bool,
    method: &Method,
    path: &str,
    data: serde_json::Value,
    status: StatusCode,
) -> Option<String> {
    use serde_json::json;
    if bulk {
        let mut op = json!({"method":method.as_str(), "path":format!("/{path}")});
        if method != Method::DELETE {
            op["data"] = data;
        }
        if method == Method::POST {
            op["bulkId"] = json!("self");
        }
        let result = version_test_bulk(app, json!({"Operations":[op]})).await;
        let op = &result["Operations"][0];
        assert_eq!(op["status"], status.as_str(), "{op}");
        (method == Method::POST).then(|| op["response"]["id"].as_str().unwrap().into())
    } else {
        let response = realm_request(app, method.clone(), path, "corp", data).await;
        assert_eq!(response.status(), status, "{method}");
        if method == Method::POST {
            Some(response_json(response).await["id"].as_str().unwrap().into())
        } else {
            None
        }
    }
}

#[tokio::test]
async fn scim_group_sort_routes_on_file() {
    let (app, repo, path) = setup_with_store().await;
    assert_group_sort_routes(&app, repo.as_ref()).await;
    drop(app);
    drop(repo);

    let repo = Arc::new(FileRepository::new(path.to_str().unwrap()).await.unwrap());
    let app = test_app(repo);
    let page = get_json(&app, "/scim/v2/Groups?realm=corp&sortBy=externalId", None).await;
    assert_sorted_page(&page, 6, 1, &["c", "b", "d", "a", "f", "h"]);
    drop(app);
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[tokio::test]
async fn scim_group_sort_routes_on_sqlite() {
    let db = SqliteTestDb::setup().await;
    let app = test_app(db.repo.clone());
    assert_group_sort_routes(&app, db.repo.as_ref()).await;
    drop(app);
    db.cleanup().await;
}

async fn assert_group_sort_routes<R: Repository>(app: &Router, repo: &R) {
    use qid_core::models::ScimGroup;
    use qid_storage::ScimCreate;
    use serde_json::json;

    for realm in ["corp", "other"] {
        repo.create_realm(
            &"tenant".into(),
            &realm.into(),
            &format!("https://{realm}.example.com"),
            None,
        )
        .await
        .unwrap();
    }
    let mut groups = [
        ("a", "Zulu", None, "corp"),
        ("b", "Éclair", Some("strasse"), "corp"),
        ("c", "E\u{301}CLAIR", Some("STRASSE"), "corp"),
        ("d", "alpha", Some("Éclair"), "corp"),
        ("e", "Eclair", Some("Eclair"), "corp"),
        ("f", "Banana", None, "corp"),
        ("g", "alpha", Some("Eclair"), "other"),
        ("h", "Delta", Some(""), "corp"),
    ]
    .map(|(id, name, external_id, realm)| ScimGroup {
        id: id.into(),
        realm_id: realm.into(),
        display_name: name.into(),
        external_id: external_id.map(str::to_owned),
        members_json: json!([]),
    });
    repo.create_scim_group(&groups[0]).await.unwrap();
    let creates: Vec<_> = groups[1..].iter().map(ScimCreate::Group).collect();
    repo.create_scim_batch(&creates).await.unwrap();

    let base = "/scim/v2/Groups?realm=corp";
    let search = "Groups/.search?realm=corp";
    let default = get_json(app, base, None).await;
    let ids = &["a", "b", "c", "d", "e", "f", "h"];
    assert_sorted_page(&default, ids.len(), 1, ids);
    assert_id_sort(app, "Groups", CORE_GROUP_SCHEMA, ids).await;
    for (field, order, ids) in [
        ("DISPLAYname", None, ["d", "f", "h", "e", "b", "c", "a"]),
        (
            "URN:IETF:PARAMS:SCIM:SCHEMAS:CORE:2.0:GROUP:DISPLAYNAME",
            None,
            ["d", "f", "h", "e", "b", "c", "a"],
        ),
        (
            "displayName",
            Some("DeScEnDiNg"),
            ["a", "b", "c", "e", "h", "f", "d"],
        ),
        (
            "EXTERNALid",
            Some("AsCeNdInG"),
            ["h", "e", "c", "b", "d", "a", "f"],
        ),
        (
            "externalId",
            Some("descending"),
            ["a", "f", "d", "b", "c", "e", "h"],
        ),
    ] {
        let mut url = format!("{base}&sortBy={field}");
        let mut body = json!({"schemas": [SEARCH_SCHEMA], "sortBy": field});
        if let Some(order) = order {
            url.push_str(&format!("&sortOrder={order}"));
            body["sortOrder"] = json!(order);
        }
        assert_sorted_page(&get_json(app, &url, None).await, 7, 1, &ids);
        let response = post_search(app, search, body.to_string()).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_sorted_page(&response_json(response).await, 7, 1, &ids);
    }

    let page = get_json(
        app,
        &format!(
            "{base}&sortBy=externalId&filter=externalId%20pr&startIndex=2&count=2&attributes=id"
        ),
        None,
    )
    .await;
    assert_sorted_page(&page, 4, 2, &["c", "b"]);
    assert!(page["Resources"][0].get("externalId").is_none());
    let cursor = page["nextCursor"].as_str().unwrap();
    let mut body = json!({
        "schemas": [SEARCH_SCHEMA], "filter": "externalId pr",
        "sortBy": format!("{}:ExternalID", CORE_GROUP_SCHEMA.to_ascii_uppercase()),
        "sortOrder": "ASCENDING", "attributes": ["id"], "count": 2,
    });
    let next = post_search(app, &format!("{search}&cursor={cursor}"), body.to_string()).await;
    assert_eq!(next.status(), StatusCode::OK);
    let next = response_json(next).await;
    assert_sorted_page(&next, 4, 4, &["d"]);
    assert!(next["Resources"][0].get("externalId").is_none());
    body["sortOrder"] = json!("descending");
    let wrong_order =
        post_search(app, &format!("{search}&cursor={cursor}"), body.to_string()).await;
    assert_eq!(wrong_order.status(), StatusCode::BAD_REQUEST);
    body["sortBy"] = json!("displayName");
    body["sortOrder"] = json!("ascending");
    let wrong_field =
        post_search(app, &format!("{search}&cursor={cursor}"), body.to_string()).await;
    assert_eq!(wrong_field.status(), StatusCode::BAD_REQUEST);

    // Replace both sort values, then delete a row. Neither old key may remain indexed.
    groups[1].display_name = "Aardvark".into();
    groups[1].external_id = Some("alpha".to_owned());
    groups[7].external_id = None;
    repo.update_scim_group(&groups[1]).await.unwrap();
    repo.update_scim_group(&groups[7]).await.unwrap();
    repo.delete_scim_group("e", Some("corp"))
        .await
        .unwrap()
        .unwrap();
    let page = get_json(app, &format!("{base}&sortBy=displayName"), None).await;
    assert_sorted_page(&page, 6, 1, &["b", "d", "f", "h", "c", "a"]);
    let page = get_json(app, &format!("{base}&sortBy=externalId"), None).await;
    assert_sorted_page(&page, 6, 1, &["c", "b", "d", "a", "f", "h"]);
}

#[tokio::test]
async fn scim_group_sort_rejects_invalid_requests() {
    use serde_json::json;

    let (app, repo, path) = setup_with_store().await;
    for parameters in [
        "sortOrder=ascending",
        "sortBy=members",
        "sortBy=userName",
        "sortBy=displayName,externalId",
        "sortBy=",
        "sortBy=displayName&sortOrder=asc",
        "sortBy=displayName&sortOrder=",
        "sortBy=displayName&sortBy=externalId",
        "sortBy=displayName&sortOrder=ascending&sortOrder=descending",
        "SortBy=displayName",
        "sortBy=displayName&sort_order=ascending",
        "sortBy%5B%5D=displayName",
        "sortOrder%5D=ascending",
        "sortOrder.value=ascending",
    ] {
        let response = app
            .clone()
            .oneshot(
                Request::get(format!("/scim/v2/Groups?realm=corp&{parameters}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{parameters}");
    }
    for sort_by in [
        format!("{CORE_USER_SCHEMA}:userName"),
        format!("{CORE_USER_SCHEMA}:id"),
    ] {
        let get = app
            .clone()
            .oneshot(
                Request::get(format!("/scim/v2/Groups?realm=corp&sortBy={sort_by}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(get.status(), StatusCode::BAD_REQUEST, "{sort_by}");
        let post = post_search(
            &app,
            "Groups/.search?realm=corp",
            json!({"schemas": [SEARCH_SCHEMA], "sortBy": sort_by}).to_string(),
        )
        .await;
        assert_eq!(post.status(), StatusCode::BAD_REQUEST, "{sort_by}");
    }
    for sort_fields in [
        r#""sortOrder":"descending""#,
        r#""sortBy":"members.value""#,
        r#""sortBy":"externalId","sortOrder":"desc""#,
        r#""sortBy":"externalId","sortOrder":null"#,
        r#""sortBy":"externalId","sortOrder":"ascending","sortOrder":"descending""#,
        r#""sortBy":"displayName","sortBy":"externalId""#,
        r#""sortBy":["displayName"]"#,
        r#""sort_by":"displayName""#,
    ] {
        let response = post_search(
            &app,
            "Groups/.search?realm=corp",
            format!(r#"{{"schemas":["{SEARCH_SCHEMA}"],{sort_fields}}}"#),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{sort_fields}");
    }
    drop(app);
    drop(repo);
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

async fn assert_id_sort(app: &Router, resource: &str, schema: &str, ids: &[&str]) {
    use serde_json::json;
    let search = format!("{resource}/.search?realm=corp");
    let uri = format!("/scim/v2/{resource}?realm=corp&sortBy=id");
    assert_sorted_page(&get_json(app, &uri, None).await, ids.len(), 1, ids);
    for (query, order, expected) in [
        ("", "ascending", ids.to_vec()),
        (
            "&sortBy=id&sortOrder=descending",
            "descending",
            ids.iter().rev().copied().collect(),
        ),
    ] {
        let page = get_json(
            app,
            &format!("/scim/v2/{resource}?realm=corp&count=2{query}"),
            None,
        )
        .await;
        assert_sorted_page(&page, ids.len(), 1, &expected[..2]);
        let mut body = json!({
            "schemas": [SEARCH_SCHEMA], "sortBy": format!("{schema}:ID"),
            "sortOrder": order, "cursor": page["nextCursor"], "count": 2,
        });
        let next = post_search(app, &search, body.to_string()).await;
        assert_eq!(next.status(), StatusCode::OK);
        assert_sorted_page(&response_json(next).await, ids.len(), 3, &expected[2..4]);
        body["sortOrder"] = json!(if order == "ascending" {
            "descending"
        } else {
            "ascending"
        });
        assert_eq!(
            post_search(app, &search, body.to_string()).await.status(),
            StatusCode::BAD_REQUEST
        );
    }
    let uri = list_filter_uri(
        resource,
        r#"id ne "c""#,
        "&sortBy=id&sortOrder=descending&startIndex=2&count=1",
    );
    assert_sorted_page(
        &get_json(app, &uri, None).await,
        ids.len() - 1,
        2,
        &[ids[ids.len() - 2]],
    );
}

fn assert_sorted_page(page: &serde_json::Value, total: usize, start: usize, ids: &[&str]) {
    assert_eq!(page["totalResults"], total);
    assert_eq!(page["startIndex"], start);
    assert_eq!(page["itemsPerPage"], ids.len());
    let actual: Vec<_> = page["Resources"]
        .as_array()
        .unwrap()
        .iter()
        .map(|resource| resource["id"].as_str().unwrap())
        .collect();
    assert_eq!(actual, ids);
}

async fn assert_user_sort_routes<R: Repository>(app: &Router, repo: &R) {
    use qid_core::models::ScimUser;
    use serde_json::json;

    for realm in ["corp", "other"] {
        repo.create_realm(
            &"tenant".into(),
            &realm.into(),
            &format!("https://{realm}.example.com"),
            None,
        )
        .await
        .unwrap();
    }
    for (id, user_name, external_id, realm_id, active) in [
        ("c", "E\u{301}CLAIR", Some("Éclair"), "corp", true),
        ("a", "Zulu", None, "corp", true),
        ("b", "Éclair", Some("éclair"), "corp", true),
        ("e", "Eclair", Some("E\u{301}clair"), "corp", true),
        ("d", "banana", Some("E\u{301}clair"), "corp", true),
        ("f", "aardvark", Some("Banana"), "corp", false),
        ("g", "aardvark", Some("Aardvark"), "other", true),
        ("i", "STRASSE", Some(""), "corp", true),
        ("h", "Straße", None, "corp", true),
    ] {
        repo.create_scim_user(&ScimUser {
            id: id.into(),
            user_name: user_name.into(),
            realm_id: realm_id.into(),
            active,
            name_json: json!({}),
            emails_json: json!([]),
            enterprise_json: json!({}),
            external_id: external_id.map(str::to_owned),
            custom_attributes: Default::default(),
            directory_provider_id: None,
            deprovisioned_at: None,
        })
        .await
        .unwrap();
    }
    let base = "/scim/v2/Users?realm=corp";
    let default = get_json(app, base, None).await;
    let ids = &["a", "b", "c", "d", "e", "f", "h", "i"];
    assert_sorted_page(&default, ids.len(), 1, ids);
    assert_id_sort(app, "Users", CORE_USER_SCHEMA, ids).await;
    let ascending = get_json(app, &format!("{base}&sortBy=EXTERNALid"), None).await;
    assert_sorted_page(&ascending, 8, 1, &["i", "f", "d", "e", "c", "b", "a", "h"]);
    let search = "Users/.search?realm=corp";
    let descending = post_search(
        app,
        search,
        json!({"schemas": [SEARCH_SCHEMA], "sortBy": "ExternalID", "sortOrder": "DeScEnDiNg"})
            .to_string(),
    )
    .await;
    assert_eq!(descending.status(), StatusCode::OK);
    assert_sorted_page(
        &response_json(descending).await,
        8,
        1,
        &["a", "h", "b", "c", "d", "e", "f", "i"],
    );
    let projected = get_json(
        app,
        &format!(
            "{base}&filter=active%20eq%20true&sortBy=externalId&startIndex=2&count=3&attributes=id"
        ),
        None,
    )
    .await;
    assert_sorted_page(&projected, 7, 2, &["d", "e", "c"]);
    assert!(projected["Resources"][0].get("externalId").is_none());
    let cursor = projected["nextCursor"].as_str().unwrap();
    let projected_search = json!({
        "schemas": [SEARCH_SCHEMA], "filter": "active eq true", "sortBy": "ExternalID",
        "sortOrder": "ASCENDING", "attributes": ["id"], "count": 3,
    });
    let next = post_search(
        app,
        &format!("{search}&cursor={cursor}"),
        projected_search.to_string(),
    )
    .await;
    assert_eq!(next.status(), StatusCode::OK);
    let next = response_json(next).await;
    assert_sorted_page(&next, 7, 5, &["b", "a", "h"]);
    assert!(next["Resources"][0].get("externalId").is_none());

    let unfiltered = get_json(
        app,
        &format!("{base}&sortBy=userName&startIndex=2&count=5"),
        None,
    )
    .await;
    assert_sorted_page(&unfiltered, 8, 2, &["d", "e", "b", "c", "h"]);
    let qualified = get_json(
        app,
        &format!(
            "{base}&sortBy={}:USERNAME&startIndex=2&count=5",
            CORE_USER_SCHEMA.to_ascii_uppercase()
        ),
        None,
    )
    .await;
    assert_sorted_page(&qualified, 8, 2, &["d", "e", "b", "c", "h"]);
    let zero = get_json(app, &format!("{base}&sortBy=userName&count=0"), None).await;
    assert_sorted_page(&zero, 8, 1, &[]);
    assert!(zero.get("nextCursor").is_none());
    let unsorted = get_json(app, &format!("{base}&count=1"), None).await;
    assert_sorted_page(&unsorted, 8, 1, &["a"]);

    let response = post_search(
        app,
        "Users/.search?realm=corp",
        json!({
            "schemas": [SEARCH_SCHEMA], "filter": "active eq true", "sortBy": "userName",
            "sortOrder": "descending", "attributes": ["active"], "startIndex": 2, "count": 6,
        })
        .to_string(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let descending = response_json(response).await;
    assert_sorted_page(&descending, 7, 2, &["h", "i", "b", "c", "e", "d"]);
    assert!(descending["Resources"][0].get("userName").is_none());

    let first = get_json(
        app,
        &format!("{base}&filter=active%20eq%20true&sortBy=userName&count=3"),
        None,
    )
    .await;
    assert_sorted_page(&first, 7, 1, &["d", "e", "b"]);
    let cursor = first["nextCursor"].as_str().unwrap();
    let search_path = format!("Users/.search?realm=corp&cursor={cursor}");
    for (sort_by, sort_order) in [
        (Some("USERNAME"), Some("ASCENDING")),
        (
            Some("urn:ietf:params:scim:schemas:core:2.0:User:USERNAME"),
            Some("ASCENDING"),
        ),
        (Some("userName"), Some("descending")),
        (Some("externalId"), Some("ascending")),
        (None, None),
    ] {
        let mut search = json!({"schemas": [SEARCH_SCHEMA], "filter": "active eq true", "startIndex": 50, "count": 3});
        if let Some(sort_by) = sort_by {
            search["sortBy"] = json!(sort_by);
            search["sortOrder"] = json!(sort_order);
        }
        let response = post_search(app, &search_path, search.to_string()).await;
        if sort_order == Some("ASCENDING") {
            assert_eq!(response.status(), StatusCode::OK);
            let second = response_json(response).await;
            assert_sorted_page(&second, 7, 4, &["c", "h", "i"]);
            let cursor = second["nextCursor"].as_str().unwrap();
            let last = get_json(
                app,
                &format!(
                    "{base}&filter=active%20eq%20true&sortBy=userName&cursor={cursor}&count=3"
                ),
                None,
            )
            .await;
            assert_sorted_page(&last, 7, 7, &["a"]);
            assert!(last.get("nextCursor").is_none());
        } else {
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        }
    }

    let unsorted_cursor = unsorted["nextCursor"].as_str().unwrap();
    for (path, parameters) in [
        ("Users", "sortOrder=descending"),
        ("Users", "sortBy="),
        ("Users", "sortBy%5B%5D=userName"),
        ("Users", "sortBy=userName&sortOrder="),
        ("Users", "sortBy=userName&sortOrder=desc"),
        ("Users", "sortBy=userName%20"),
        ("Users", "sortBy=userName,active"),
        ("Users", "sortBy=name.givenName"),
        ("Users", "sortBy=userName&sortBy=userName"),
        ("Users", "sortBy%5D=userName"),
        (
            "Users",
            "sortBy=userName&sortOrder=ascending&sortOrder=descending",
        ),
        (
            "Users",
            &format!("sortBy=userName&cursor={unsorted_cursor}"),
        ),
        ("Users", "sortBy.userName=userName"),
    ] {
        let response = app
            .clone()
            .oneshot(
                Request::get(format!("/scim/v2/{path}?realm=corp&{parameters}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            StatusCode::BAD_REQUEST,
            "{path}: {parameters}"
        );
    }
    for sort_by in [
        format!("{CORE_GROUP_SCHEMA}:displayName"),
        format!("{CORE_GROUP_SCHEMA}:id"),
    ] {
        let get = app
            .clone()
            .oneshot(
                Request::get(format!("/scim/v2/Users?realm=corp&sortBy={sort_by}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(get.status(), StatusCode::BAD_REQUEST, "{sort_by}");
        let post = post_search(
            app,
            "Users/.search?realm=corp",
            json!({"schemas": [SEARCH_SCHEMA], "sortBy": sort_by}).to_string(),
        )
        .await;
        assert_eq!(post.status(), StatusCode::BAD_REQUEST, "{sort_by}");
    }
    for (path, sort_fields) in [
        ("Users", r#""sortBy":"displayName""#),
        ("Users", r#""sortBy":"userName","sortBy":"userName""#),
        ("Users", r#""sortBy":["userName"]"#),
        ("Users", r#""sortBy":"userName","sortOrder":null"#),
        ("Users", r#""sortBy":null"#),
        ("Users", r#""sortOrder":"ascending""#),
    ] {
        let response = post_search(
            app,
            &format!("{path}/.search?realm=corp"),
            format!(r#"{{"schemas":["{SEARCH_SCHEMA}"],{sort_fields}}}"#),
        )
        .await;
        assert_eq!(
            response.status(),
            StatusCode::BAD_REQUEST,
            "{path}: {sort_fields}"
        );
    }
    let config = get_json(app, "/scim/v2/ServiceProviderConfig", None).await;
    assert_eq!(config["sort"]["supported"], true);
    assert_eq!(
        config["pagination"],
        json!({
            "cursor": true,
            "index": true,
            "defaultPaginationMethod": "index",
            "defaultPageSize": 100,
            "maxPageSize": 200
        })
    );
    assert!(config["pagination"].get("cursorTimeout").is_none());
    assert_eq!(
        config["authenticationSchemes"],
        json!([{
            "type": "oauthbearertoken",
            "name": "OAuth Bearer Token",
            "description": "OAuth 2.0 Bearer Token authentication as defined by RFC 6750.",
            "specUri": "https://www.rfc-editor.org/rfc/rfc6750"
        }])
    );

    let mut renamed = repo.get_scim_user("a").await.unwrap().unwrap();
    renamed.user_name = "Aardvark".into(); // Case-insensitive sort does not change exact uniqueness.
    renamed.external_id = Some("Saffron".into());
    repo.update_scim_user(&renamed).await.unwrap();
    let mut unassigned = repo.get_scim_user("i").await.unwrap().unwrap();
    unassigned.external_id = None;
    repo.update_scim_user(&unassigned).await.unwrap();
    repo.delete_scim_user("d", Some("corp"))
        .await
        .unwrap()
        .unwrap();
    for (field, expected) in [
        ("userName", ["a", "f", "e", "b", "c", "h", "i"]),
        ("externalId", ["f", "e", "a", "c", "b", "h", "i"]),
    ] {
        let page = get_json(app, &format!("{base}&sortBy={field}"), None).await;
        assert_sorted_page(&page, 7, 1, &expected);
    }
}

async fn assert_filtered_pages(repo: qid_storage::AnyRepository) {
    use qid_core::models::{ScimGroup, ScimUser};
    use serde_json::json;

    for realm in ["corp", "other"] {
        repo.create_realm(
            &"tenant".into(),
            &realm.into(),
            &format!("https://{realm}.example.com"),
            None,
        )
        .await
        .unwrap();
    }
    let department = "Research and Development \\\0\u{1} 東京 Café_% '";
    // Out-of-order IDs with local NULL/empty values and foreign matches.
    for (id, realm, external_id, enterprise) in [
        (
            "d",
            "corp",
            Some(""),
            json!({"department": department, "organization": null}),
        ),
        ("a", "corp", Some(""), json!({"department": 42})),
        ("c", "corp", None, json!({"department": {"name": "R&D"}})),
        ("b", "other", Some(""), json!({"department": department})),
        ("e", "corp", Some("Ref"), json!({"department": ""})),
        ("f", "corp", Some("\0"), json!({"department": "\0"})),
        ("g", "other", Some("Foreign"), json!({})),
    ] {
        let external_id = external_id.map(str::to_owned);
        repo.create_scim_user(&ScimUser {
            id: id.into(),
            realm_id: realm.into(),
            external_id: external_id.clone(),
            user_name: format!("User-{id}"),
            name_json: json!({}),
            emails_json: json!([]),
            enterprise_json: enterprise,
            custom_attributes: Default::default(),
            directory_provider_id: None,
            deprovisioned_at: None,
            active: id != "c",
        })
        .await
        .unwrap();
        repo.create_scim_group(&ScimGroup {
            id: id.into(),
            realm_id: realm.into(),
            external_id,
            display_name: if matches!(id, "b" | "d") {
                "東京 and Design".into()
            } else {
                format!("Group-{id}")
            },
            members_json: json!([]),
        })
        .await
        .unwrap();
    }
    let app = test_app(Arc::new(repo));
    for resource in ["Users", "Groups"] {
        let kind = resource.trim_end_matches('s');
        let id_filter = format!(
            r#"urn:ietf:params:scim:schemas:core:2.0:{kind}:ID pr and id ne "A" and not (id co "D") and (id sw "a" or id ew "d" or id eq "b")"#
        );
        assert_search_pages(&app, resource, &id_filter).await;
        for (value, total) in [("a", 1), ("A", 0), ("b", 0), ("", 0)] {
            let uri = format!(
                "/scim/v2/{resource}?filter=id%20eq%20%22{value}%22&sortBy=externalId&sortOrder=descending"
            );
            let page = get_json(&app, &uri, None).await;
            assert_eq!(page["totalResults"], total);
            assert_eq!(page["Resources"].as_array().unwrap().len(), total);
            if total == 1 {
                assert_eq!(page["Resources"][0]["id"], value);
                let past = get_json(&app, &format!("{uri}&startIndex=2"), None).await;
                assert_eq!(past["totalResults"], 1);
                assert_eq!(past["Resources"], json!([]));
            }
        }
        let compound = if resource == "Users" {
            r#"active eq true and externalId eq "" and userName pr"#
        } else {
            r#"displayName pr and externalId eq """#
        };
        let disjunction = if resource == "Users" {
            format!(
                r#"userName eq "User-a" oR enterprise.department eq {} Or active eq "false""#,
                json!(department)
            )
        } else {
            r#"displayName eq "Group-a" oR displayName eq "東京 and Design" OR externalId eq true"#
                .into()
        };
        let grouped = if resource == "Users" {
            r#"userName eq "User-a" or (externalId eq "" and not (active eq "true" or enterprise.organization pr))"#
        } else {
            r#"displayName eq "Group-a" or (externalId eq "" and not (externalId eq true or displayName eq "Group-c"))"#
        };
        assert_search_pages(&app, resource, grouped).await;
        let contains = if resource == "Users" {
            r#"userName co "er-a" or enterprise.department Co "and Development" or externalId co false"#
        } else {
            r#"displayName co "oup-a" or displayName co "東京 and" or externalId co false"#
        };
        let prefix_or_suffix = if resource == "Users" {
            r#"userName EW "-a" or enterprise.department sw "Research and Development" or externalId ew false"#
        } else {
            r#"displayName ew "-a" or displayName SW "東京 and" or externalId sw false"#
        };
        for (filter, first_id, second_id, foreign_id) in [
            (r#"externalId eq """#, "a", "d", "b"),
            ("externalId pr", "e", "f", "g"),
            (&id_filter, "a", "d", "b"),
            (compound, "a", "d", "b"),
            (&disjunction, "a", "d", "b"),
            (grouped, "a", "d", "b"),
            (contains, "a", "d", "b"),
            (prefix_or_suffix, "a", "d", "b"),
            (r#"externalId co """#, "e", "f", "g"),
            (r#"externalId sw """#, "e", "f", "g"),
            (r#"externalId ew """#, "e", "f", "g"),
        ] {
            let query = url::form_urlencoded::Serializer::new(String::new())
                .append_pair("realm", "corp")
                .append_pair("filter", filter)
                .finish();
            let uri = format!("/scim/v2/{resource}?{query}");
            let first = get_json(&app, &format!("{uri}&count=1"), None).await;
            assert_eq!(first["totalResults"], 2);
            assert_eq!(first["itemsPerPage"], 1);
            assert_eq!(first["Resources"][0]["id"], first_id);
            let second = get_json(&app, &format!("{uri}&count=1&startIndex=2"), None).await;
            assert_eq!(second["totalResults"], 2);
            assert_eq!(second["startIndex"], 2);
            assert_eq!(second["Resources"][0]["id"], second_id);
            assert!(second.get("nextCursor").is_none());
            let cursor = first["nextCursor"].as_str().unwrap();
            assert_eq!(
                get_json(&app, &format!("{uri}&cursor={cursor}&count=1"), None).await,
                second
            );
            let mismatched = realm_request(
                &app,
                Method::GET,
                &format!("{resource}?filter=externalId%20eq%20%22Ref%22&cursor={cursor}"),
                "corp",
                json!(null),
            )
            .await;
            assert_eq!(mismatched.status(), StatusCode::BAD_REQUEST);
            for page_query in ["count=0", "startIndex=3&count=1"] {
                let empty = get_json(&app, &format!("{uri}&{page_query}"), None).await;
                assert_eq!(empty["totalResults"], 2);
                assert_eq!(empty["Resources"], json!([]));
                assert!(empty.get("nextCursor").is_none());
            }
            let foreign = get_json(&app, &uri, Some("other")).await;
            assert_eq!(foreign["totalResults"], 1);
            assert_eq!(foreign["Resources"][0]["id"], foreign_id);
        }
    }
    // Nearly the entire filter budget can contain nested Boolean expressions,
    // not just redundant parentheses around one atom.
    let deep = format!(
        "{}displayName pr{}",
        "not (externalId pr and ".repeat(83),
        ")".repeat(83)
    );
    for (resource, filter, expected_ids) in [
        ("Users", "userName pr", &["a", "c", "d", "e", "f"][..]),
        ("Users", "active pr", &["a", "c", "d", "e", "f"]),
        ("Users", "enterprise.department pr", &["d", "f"]),
        ("Users", "enterprise.organization pr", &[]),
        ("Groups", "displayName pr", &["a", "c", "d", "e", "f"]),
        ("Users", r#"userName co "SER""#, &["a", "c", "d", "e", "f"]),
        ("Users", r#"active eq true and userName co "er-d""#, &["d"]),
        ("Users", r#"enterprise.department co "Café_% '""#, &["d"]),
        ("Users", r#"enterprise.department co "café""#, &["d"]),
        ("Users", r#"enterprise.department co "Cafe\u0301""#, &["d"]),
        ("Users", r#"enterprise.department co "%東京""#, &[]),
        ("Users", r#"enterprise.department co "C_af""#, &[]),
        ("Users", r#"enterprise.department co """#, &["d", "f"]),
        ("Users", r#"enterprise.department co "42""#, &[]),
        ("Users", r#"enterprise.organization co """#, &[]),
        (
            "Users",
            r#"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:department co "\\\u0000\u0001 東京""#,
            &["d"],
        ),
        ("Users", r#"userName co true"#, &[]),
        (
            "Users",
            r#"userName pr and enterprise.department co false"#,
            &[],
        ),
        ("Groups", r#"displayName co "design""#, &["d"]),
        ("Groups", r#"externalId co "\u0000""#, &["f"]),
        ("Groups", r#"displayName co true and externalId pr"#, &[]),
        (
            "Users",
            r#"userName sw "USER-" and externalId ew "ef""#,
            &["e"],
        ),
        ("Users", r#"userName ew "User-""#, &[]),
        ("Users", r#"enterprise.department sw "search""#, &[]),
        ("Users", r#"enterprise.department ew "Café_% '""#, &["d"]),
        (
            "Users",
            r#"enterprise.department ew "Cafe\u0301_% '""#,
            &["d"],
        ),
        ("Users", r#"enterprise.department ew "CAFÉ_% '""#, &["d"]),
        ("Users", r#"enterprise.department ew "%""#, &[]),
        ("Users", r#"enterprise.department sw """#, &["d", "f"]),
        ("Users", r#"enterprise.department ew "42""#, &[]),
        ("Users", r#"enterprise.organization ew """#, &[]),
        (
            "Users",
            r#"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:department sw "Research and Development \\\u0000\u0001 東""#,
            &["d"],
        ),
        (
            "Users",
            r#"enterprise.department ew "\\\u0000\u0001 東京 Café_% '""#,
            &["d"],
        ),
        (
            "Users",
            r#"userName pr and enterprise.department ew false"#,
            &[],
        ),
        ("Groups", r#"displayName sw "Design""#, &[]),
        ("Groups", r#"displayName ew "design""#, &["d"]),
        ("Groups", r#"externalId ew "\u0000""#, &["f"]),
        (
            "Groups",
            r#"displayName sw "Group-" and externalId sw "\u0000""#,
            &["f"],
        ),
        (
            "Users",
            r#"not (externalId eq "Ref" or externalId eq true)"#,
            &["a", "c", "d", "f"],
        ),
        (
            "Groups",
            r#"not (externalId eq "Ref" and displayName pr)"#,
            &["a", "c", "d", "f"],
        ),
        ("Groups", &deep, &["a", "c", "d"]),
    ] {
        let query = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("realm", "corp")
            .append_pair("filter", filter)
            .finish();
        let list = get_json(&app, &format!("/scim/v2/{resource}?{query}"), None).await;
        assert_eq!(list["totalResults"], expected_ids.len(), "{filter}");
        let ids: Vec<_> = list["Resources"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| row["id"].as_str().unwrap())
            .collect();
        assert_eq!(ids, expected_ids, "{filter}");
    }
    let response = realm_request(
        &app,
        Method::GET,
        "Users?filter=active%20eq%20%22false%22%20and%20userName%20eq",
        "corp",
        json!(null),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    for (resource, filter, expected) in [
        ("Users", r#"userName eq "User-a""#.into(), Some("a")),
        ("Users", "active eq false".into(), Some("c")),
        ("Users", r#"active eq "false" and userName pr"#.into(), None),
        (
            "Users",
            r#"active eq "false" or userName eq true"#.into(),
            None,
        ),
        (
            "Users",
            format!(
                r#"active eq true and {ENTERPRISE_USER_SCHEMA}:department eq {} and externalId eq """#,
                json!(department)
            ),
            Some("d"),
        ),
        (
            "Users",
            format!(
                "enterprise.department eq {}",
                json!(department.split('\0').next().unwrap())
            ),
            None,
        ),
        ("Users", r#"enterprise.department eq "42""#.into(), None),
        (
            "Users",
            format!("enterprise.department eq {}", json!(r#"{"name":"R&D"}"#)),
            None,
        ),
        ("Groups", r#"displayName eq "Group-a""#.into(), Some("a")),
        (
            "Groups",
            r#"displayName eq "東京 and Design" and externalId eq """#.into(),
            Some("d"),
        ),
        (
            "Groups",
            r#"displayName eq "Group-c" and externalId pr"#.into(),
            None,
        ),
        ("Groups", r#"externalId eq "ref""#.into(), None),
        (
            "Groups",
            "externalId eq false or displayName eq true".into(),
            None,
        ),
        (
            "Groups",
            "externalId eq false and displayName pr".into(),
            None,
        ),
    ] {
        let query = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("realm", "corp")
            .append_pair("filter", &filter)
            .finish();
        let list = get_json(&app, &format!("/scim/v2/{resource}?{query}"), None).await;
        assert_eq!(
            list["totalResults"],
            usize::from(expected.is_some()),
            "{filter}"
        );
        assert_eq!(list["Resources"][0]["id"].as_str(), expected, "{filter}");
    }
    // `ne` reuses the `eq` stored-value semantics: only present non-empty
    // strings that differ match, wrong-typed literals stay false, and
    // `active ne` is the opposite boolean.
    for (resource, filter, expected_ids) in [
        (
            "Users",
            r#"userName ne "USER-A""#.to_string(),
            &["c", "d", "e", "f"][..],
        ),
        ("Users", r#"externalId ne "Ref""#.to_string(), &["f"][..]),
        ("Users", r#"externalId ne """#.to_string(), &["e", "f"][..]),
        ("Users", "active ne true".to_string(), &["c"][..]),
        (
            "Users",
            "active ne false".to_string(),
            &["a", "d", "e", "f"][..],
        ),
        (
            "Users",
            r#"enterprise.department ne "Ops""#.to_string(),
            &["d", "f"][..],
        ),
        (
            "Users",
            format!(
                "enterprise.department ne {}",
                json!(department.to_uppercase())
            ),
            &["f"][..],
        ),
        (
            "Groups",
            r#"displayName ne "GROUP-A""#.to_string(),
            &["c", "d", "e", "f"][..],
        ),
        (
            "Groups",
            r#"displayName ne "東京 and Design""#.to_string(),
            &["a", "c", "e", "f"][..],
        ),
        ("Groups", r#"externalId ne "Ref""#.to_string(), &["f"][..]),
        ("Groups", r#"externalId ne """#.to_string(), &["e", "f"][..]),
    ] {
        let query = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("realm", "corp")
            .append_pair("filter", &filter)
            .finish();
        let list = get_json(&app, &format!("/scim/v2/{resource}?{query}"), None).await;
        assert_eq!(list["totalResults"], expected_ids.len(), "{filter}");
        let ids: Vec<_> = list["Resources"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| row["id"].as_str().unwrap())
            .collect();
        assert_eq!(ids, expected_ids, "{filter}");
    }
    for (resource, filter, expected) in [
        ("Users", "active ne true".to_string(), Some("c")),
        (
            "Users",
            r#"active ne "false" and userName pr"#.to_string(),
            None,
        ),
        (
            "Users",
            r#"active ne "false" or userName ne true"#.to_string(),
            None,
        ),
        (
            "Users",
            r#"userName ne "Nope" and active ne true"#.to_string(),
            Some("c"),
        ),
        (
            "Users",
            r#"externalId ne "Ref" and active ne false"#.to_string(),
            Some("f"),
        ),
        (
            "Groups",
            r#"displayName ne "Group-a" and externalId ne "Ref""#.to_string(),
            Some("f"),
        ),
        ("Groups", r#"displayName ne true"#.to_string(), None),
        (
            "Groups",
            "externalId ne false and displayName pr".to_string(),
            None,
        ),
        (
            "Groups",
            "externalId ne false or displayName ne true".to_string(),
            None,
        ),
    ] {
        let query = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("realm", "corp")
            .append_pair("filter", &filter)
            .finish();
        let list = get_json(&app, &format!("/scim/v2/{resource}?{query}"), None).await;
        assert_eq!(
            list["totalResults"],
            usize::from(expected.is_some()),
            "{filter}"
        );
        assert_eq!(list["Resources"][0]["id"].as_str(), expected, "{filter}");
    }
    // Homogeneous `ne` pages like `eq`: counts, order, cursor binding and realm isolation hold.
    {
        let filter = r#"active ne false"#;
        let query = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("realm", "corp")
            .append_pair("filter", filter)
            .finish();
        let uri = format!("/scim/v2/Users?{query}");
        let first = get_json(&app, &format!("{uri}&count=1"), None).await;
        assert_eq!(first["totalResults"], 4);
        assert_eq!(first["Resources"][0]["id"], "a");
        let second = get_json(&app, &format!("{uri}&count=1&startIndex=2"), None).await;
        assert_eq!(second["totalResults"], 4);
        assert_eq!(second["Resources"][0]["id"], "d");
        let cursor = first["nextCursor"].as_str().unwrap();
        assert_eq!(
            get_json(&app, &format!("{uri}&cursor={cursor}&count=1"), None).await,
            second
        );
        let mismatched = realm_request(
            &app,
            Method::GET,
            &format!("Users?filter=userName%20ne%20%22User-a%22&cursor={cursor}"),
            "corp",
            json!(null),
        )
        .await;
        assert_eq!(mismatched.status(), StatusCode::BAD_REQUEST);
        let foreign = get_json(&app, &uri, Some("other")).await;
        assert_eq!(foreign["totalResults"], 2);
    }
    for filter in [
        "externalId eq false and (not (unknownAttr pr))",
        "(userName ne \"a\"",
        "not userName ne \"a\"",
        "userName ne \"a\" and",
        "unknownAttr ne \"a\"",
        "active co \"a\"",
        "active sw \"a\"",
        "active ew true",
        "emails[value ne \"work\"]",
    ] {
        for resource in ["Users", "Groups"] {
            let filter = filter.replace(
                "userName",
                if resource == "Users" {
                    "userName"
                } else {
                    "displayName"
                },
            );
            let response = realm_request(
                &app,
                Method::GET,
                &format!(
                    "{resource}?filter={}",
                    url::form_urlencoded::byte_serialize(filter.as_bytes()).collect::<String>()
                ),
                "corp",
                json!(null),
            )
            .await;
            assert_eq!(
                response.status(),
                StatusCode::BAD_REQUEST,
                "{resource} {filter}"
            );
        }
    }

    // Preserve spelling and allow case-distinct usernames to coexist on writes.
    let mut created = Vec::new();
    for user_name in ["Maße-Café", "maße-café"] {
        let response = realm_request(
            &app,
            Method::POST,
            "Users",
            "corp",
            json!({
                "schemas": [CORE_USER_SCHEMA], "userName": user_name, "externalId": "Café"
            }),
        )
        .await;
        assert_eq!(response.status(), StatusCode::CREATED);
        let body = response_json(response).await;
        assert_eq!(body["userName"], user_name);
        created.push(body["id"].as_str().unwrap().to_owned());
    }
    let duplicate = realm_request(
        &app,
        Method::POST,
        "Users",
        "corp",
        json!({
            "schemas": [CORE_USER_SCHEMA], "userName": "Maße-Café"
        }),
    )
    .await;
    assert_scim_uniqueness_conflict(duplicate, "SCIM User identifier already exists").await;
    let filter = |resource: &str, expression: &str| {
        let query = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("realm", "corp")
            .append_pair("filter", expression)
            .finish();
        format!("/scim/v2/{resource}?{query}")
    };
    let duplicate_group = realm_request(
        &app,
        Method::POST,
        "Groups",
        "corp",
        json!({"schemas": [CORE_GROUP_SCHEMA], "displayName": "Group-a"}),
    )
    .await;
    assert_scim_uniqueness_conflict(duplicate_group, "SCIM Group identifier already exists").await;
    let matching_groups =
        get_json(&app, &filter("Groups", r#"displayName eq "Group-a""#), None).await;
    assert_eq!(matching_groups["totalResults"], 1);
    let user_eq = r#"userName eq "MASSE-CAFE\u0301""#;
    let list = get_json(&app, &filter("Users", user_eq), None).await;
    assert_eq!(list["totalResults"], 2);
    assert!(created.iter().all(|id| {
        list["Resources"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["id"] == id.as_str())
    }));
    let patch = realm_request(
        &app,
        Method::PATCH,
        &format!("Users/{}", created[0]),
        "corp",
        json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [{"op": "replace", "value": {
                "userName": "Renamed", (ENTERPRISE_USER_SCHEMA): {
                    "department": "Straße", "employeeNumber": "EMP", "costCenter": "Café",
                    "organization": "Σ", "division": "Ops"
                }
            }}]
        }),
    )
    .await;
    assert_eq!(patch.status(), StatusCode::OK);
    for (expression, expected) in [
        (user_eq, &created[1]),
        (
            r#"userName eq "RENAMED" and enterprise.department eq "STRASSE" and enterprise.employeeNumber eq "emp" and enterprise.costCenter eq "CAFE\u0301" and enterprise.organization eq "ς" and enterprise.division eq "OPS""#,
            &created[0],
        ),
    ] {
        let list = get_json(&app, &filter("Users", expression), None).await;
        assert_eq!(list["totalResults"], 1, "{expression}");
        assert_eq!(
            list["Resources"][0]["id"],
            expected.as_str(),
            "{expression}"
        );
    }
    for expression in [
        r#"externalId eq "Cafe\u0301""#,
        r#"externalId sw "CAF""#,
        r#"externalId co "CAF""#,
        r#"externalId ew "FÉ""#,
    ] {
        assert_eq!(
            get_json(&app, &filter("Users", expression), None).await["totalResults"],
            0,
            "{expression}"
        );
    }
    let list = get_json(
        &app,
        &filter("Users", r#"externalId ne "CAFÉ" and externalId eq "Café""#),
        None,
    )
    .await;
    assert_eq!(list["totalResults"], 2);

    let patch = realm_request(
        &app,
        Method::PATCH,
        "Groups/d",
        "corp",
        json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [{"op": "replace", "path": "displayName", "value": "Team Café"}]
        }),
    )
    .await;
    assert_eq!(patch.status(), StatusCode::OK);
    let list = get_json(
        &app,
        &filter(
            "Groups",
            r#"displayName eq "TEAM CAFE\u0301" and displayName ne "東京 and DESIGN""#,
        ),
        None,
    )
    .await;
    assert_eq!(list["totalResults"], 1);
    assert_eq!(list["Resources"][0]["id"], "d");
}

#[tokio::test]
async fn scim_filtered_pages_on_file() {
    let (_, repo, path) = setup_with_store().await;
    assert_filtered_pages(qid_storage::AnyRepository::File((*repo).clone())).await;
    drop(repo);
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[tokio::test]
async fn scim_filtered_pages_on_sqlite() {
    let fixture = SqliteTestDb::setup().await;
    assert_filtered_pages(qid_storage::AnyRepository::Sql((*fixture.repo).clone())).await;
    fixture.cleanup().await;
}

async fn assert_custom_filters(repo: Arc<impl Repository>) {
    use qid_core::models::ScimUser;
    use serde_json::{Value, json};

    const SCHEMA: &str = "urn:example:SCIM:2.0:Team'sProfile";
    let mut schema = custom_schema(SCHEMA, "Profile", "StaffCode");
    schema.attributes[0].case_exact = true;
    let mut tags = schema.attributes[0].clone();
    tags.name = "Badges".into();
    tags.multi_valued = true;
    // (type, name, stored value, matching literal, valid nonmatch, invalid literal)
    let primitives = [
        (
            "string",
            "Folded",
            r#""Maße Café ΟΣ\u0000Tail""#,
            r#""MASSE CAFE\u0301 οσ\u0000tail""#,
            r#""MASSE CAFÉ οσ""#,
            "true",
        ),
        ("boolean", "Enabled", "true", "true", "false", r#""true""#),
        (
            "integer",
            "Rank",
            "18446744073709551615",
            "18446744073709551615",
            "18446744073709551614",
            "1.0",
        ),
        (
            "decimal",
            "Amount",
            "9007199254740992.000000000000000001",
            "9007199254740992000000000000000001e-18",
            "9007199254740992.000000000000000002",
            r#""1.0""#,
        ),
        (
            "dateTime",
            "When",
            r#""2026-12-01T00:00:00Z""#,
            r#""2026-12-01T00:00:00Z""#,
            r#""2026-12-01T00:00:00+00:00""#,
            r#""2026-02-30T00:00:00Z""#,
        ),
        (
            "binary",
            "Blob",
            r#""YQ==""#,
            r#""YQ==""#,
            r#""YQ""#,
            r#""?""#,
        ),
        (
            "reference",
            "Link",
            r#""/Users/alice""#,
            r#""/Users/alice""#,
            r#""/users/alice""#,
            r#""/Users/%x""#,
        ),
        (
            "boolean",
            "Disabled",
            "false",
            "false",
            "true",
            r#""false""#,
        ),
    ];
    for (ty, name, ..) in primitives {
        for multi_valued in [false, true] {
            let mut attr = schema.attributes[0].clone();
            attr.name = if multi_valued {
                format!("{name}Many")
            } else {
                name.into()
            };
            attr.r#type = ty.into();
            attr.multi_valued = multi_valued;
            attr.case_exact = false;
            schema.attributes.push(attr);
        }
    }
    for (name, multi_valued) in [("Magnitude", false), ("MagnitudeMany", true)] {
        let mut attr = schema.attributes[0].clone();
        attr.name = name.into();
        attr.r#type = "decimal".into();
        attr.multi_valued = multi_valued;
        schema.attributes.push(attr);
    }
    let mut hidden = schema.attributes[0].clone();
    hidden.name = "Hidden".into();
    hidden.returned = "never".into();
    let mut write_only = schema.attributes[0].clone();
    write_only.name = "WriteOnly".into();
    write_only.mutability = "writeOnly".into();
    write_only.returned.clear();
    schema.attributes.extend([tags, hidden, write_only]);
    let mut config = scim_test_config();
    config.realms[0].protocols.scim.custom_schemas = vec![schema];
    // Single-schema storage preserves the pre-RFC-2141 lowercase key.
    let key = SCHEMA.to_ascii_lowercase();
    let exact = "Ops ' OR '1'='1 \" \\\0tail 東京 Café";
    for realm in ["corp", "other"] {
        repo.create_realm(
            &"tenant".into(),
            &realm.into(),
            &format!("https://{realm}.example.com"),
            None,
        )
        .await
        .unwrap();
    }
    const HUGE_EXPONENT: &str = "99999999999999999999999999999";
    let huge: Value = serde_json::from_str(&format!("1.01e{HUGE_EXPONENT}")).unwrap();
    let negative_huge: Value = serde_json::from_str(&format!("-1.01e{HUGE_EXPONENT}")).unwrap();
    for (id, realm, mut attrs) in [
        (
            "d",
            "corp",
            json!({"staffcode": exact, "badges": [exact, "Witness", "Unique-D"], "hidden": "x", "writeonly": "x"}),
        ),
        (
            "a",
            "corp",
            json!({"staffcode": exact, "badges": ["Witness", exact, exact]}),
        ),
        (
            "b",
            "other",
            json!({"staffcode": exact, "badges": [exact, "Witness"]}),
        ),
        ("c", "corp", json!({"staffcode": [exact], "badges": exact})),
        (
            "e",
            "corp",
            json!({"staffcode": 42, "badges": [42, [exact]]}),
        ),
        (
            "f",
            "corp",
            json!({"staffcode": exact.to_ascii_lowercase(), "badges": [exact.to_ascii_lowercase()]}),
        ),
        ("g", "corp", json!({})),
    ] {
        for (_, name, stored, ..) in primitives {
            let name = name.to_ascii_lowercase();
            let value: Value = serde_json::from_str(stored).unwrap();
            let (scalar, many) = match id {
                "a" | "b" | "d" => (value.clone(), json!([value, value])),
                "c" => (json!([value]), value), // correct type, wrong shape
                "e" => (Value::Null, json!([[value]])), // nested arrays do not match
                _ => continue,
            };
            attrs[format!("{name}many")] = many;
            attrs[name] = scalar;
        }
        match id {
            "a" | "b" | "d" => {
                attrs["magnitude"] = if id == "d" {
                    negative_huge.clone()
                } else {
                    huge.clone()
                };
                attrs["magnitudemany"] = json!([null, negative_huge, [0], huge, "-9e999"]);
            }
            "c" => {
                attrs["magnitude"] = json!([huge]);
                attrs["magnitudemany"] = negative_huge.clone();
            }
            "e" => {
                attrs["magnitude"] = Value::Null;
                attrs["magnitudemany"] = json!([null, "9e999", [huge], true]);
            }
            "f" => attrs["magnitudemany"] = json!([]),
            _ => {}
        }
        if id == "f" {
            attrs["rank"] = json!(0);
            attrs["rankmany"] = json!([null, 0, 1.5]);
            attrs["folded"] = json!("");
            attrs["foldedmany"] = json!(["", "", null]);
            attrs["amountmany"] = json!([]);
        }
        repo.create_scim_user(&ScimUser {
            id: id.into(),
            realm_id: realm.into(),
            user_name: id.into(),
            external_id: None,
            name_json: json!({}),
            emails_json: json!([]),
            enterprise_json: json!({}),
            custom_attributes: serde_json::from_value(json!({(key.as_str()): attrs})).unwrap(),
            directory_provider_id: None,
            deprovisioned_at: None,
            active: true,
        })
        .await
        .unwrap();
    }
    let signer = Arc::new(LocalSigner::from_secret("test", b"test-secret-for-tests"));
    let state = SharedState::new(config, repo, signer, json!({})).unwrap();
    let app = qid_scim::scim_routes().with_state(Arc::new(state));
    async fn request(
        app: &Router,
        realm: &str,
        filter: &str,
        params: &[(&str, &str)],
        expected: StatusCode,
    ) -> Value {
        let query = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("filter", filter)
            .extend_pairs(params.iter().copied())
            .finish();
        let response = realm_request(
            app,
            Method::GET,
            &format!("Users?{query}"),
            realm,
            Value::Null,
        )
        .await;
        let status = response.status();
        let body = response_json(response).await;
        assert_eq!(status, expected, "{filter}: {body}");
        body
    }
    let scalar = format!(
        "{}:sTaFfCoDe EQ {}",
        SCHEMA.to_ascii_uppercase(),
        json!(exact)
    );
    let multi = format!("{SCHEMA}:Badges eQ {}", json!(exact));
    let search_filter = format!("({scalar}) and {SCHEMA}:Rank ge 18446744073709551615");
    let found = post_search(
        &app,
        "Users/.search",
        json!({"schemas": [SEARCH_SCHEMA], "filter": search_filter}).to_string(),
    )
    .await;
    assert_eq!(found.status(), StatusCode::OK);
    let found = response_json(found).await;
    assert_eq!(found["totalResults"], 2);
    assert_eq!(
        found,
        request(&app, "corp", &search_filter, &[], StatusCode::OK).await
    );

    for filter in [&scalar, &multi] {
        let list = request(&app, "corp", filter, &[("realm", "other")], StatusCode::OK).await;
        assert_eq!(list["totalResults"], 2);
        assert_eq!(list["Resources"][0]["id"], "a");
        assert_eq!(list["Resources"][1]["id"], "d");
        assert_eq!(list["Resources"][0][SCHEMA]["StaffCode"], exact);
    }
    let assert_ids = |list: Value, expected: &[&str], filter: &str| {
        assert_eq!(list["totalResults"], expected.len(), "{filter}");
        assert_eq!(
            list["Resources"]
                .as_array()
                .unwrap()
                .iter()
                .map(|user| user["id"].as_str().unwrap())
                .collect::<Vec<_>>(),
            expected,
            "{filter}"
        );
    };
    for (_, name, _, yes, no, invalid) in primitives {
        for name in [name.to_owned(), format!("{name}Many")] {
            // f has a different integer or an empty string for these fields.
            let extra = name.starts_with("Rank") || name.starts_with("Folded");
            for (comparison, literal, expected) in [
                ("eq", yes, &["a", "d"][..]),
                ("eq", no, &[]),
                ("NE", yes, if extra { &["f"] } else { &[] }),
                ("ne", no, if extra { &["a", "d", "f"] } else { &["a", "d"] }),
            ] {
                let filter = format!("{SCHEMA}:{name} {comparison} {literal}");
                assert_ids(
                    request(&app, "corp", &filter, &[], StatusCode::OK).await,
                    expected,
                    &filter,
                );
            }
            for comparison in ["eq", "ne"] {
                let filter = format!("{SCHEMA}:{name} {comparison} {invalid}");
                request(&app, "corp", &filter, &[], StatusCode::BAD_REQUEST).await;
            }
            let filter = format!("{SCHEMA}:{name} pr");
            assert_ids(
                request(&app, "corp", &filter, &[], StatusCode::OK).await,
                if name.starts_with("Rank") {
                    &["a", "d", "f"]
                } else {
                    &["a", "d"]
                },
                &filter,
            );
        }
    }
    for (term, expected) in [
        (format!("StaffCode ne {}", json!(exact)), &["f"][..]),
        (
            format!("Badges ne {}", json!(exact.to_ascii_lowercase())),
            &["a", "d"],
        ),
        ("RankMany ne 0".into(), &["a", "d"]),
    ] {
        let filter = format!("{SCHEMA}:{term}");
        assert_ids(
            request(&app, "corp", &filter, &[("realm", "other")], StatusCode::OK).await,
            expected,
            &filter,
        );
    }
    let unprojected = request(&app, "corp", "ACTIVE PR", &[], StatusCode::OK).await;
    let projected = request(
        &app,
        "corp",
        "ACTIVE PR",
        &[("excludedAttributes", SCHEMA)],
        StatusCode::OK,
    )
    .await;
    assert_eq!(unprojected["totalResults"], 6);
    assert_eq!(projected["totalResults"], unprojected["totalResults"]);
    assert_eq!(
        projected["Resources"][0]["id"],
        unprojected["Resources"][0]["id"]
    );
    assert_eq!(unprojected["Resources"][0][SCHEMA]["StaffCode"], exact);
    assert!(projected["Resources"][0].get(SCHEMA).is_none());
    let multi = format!(
        "ACTIVE EQ true AnD {SCHEMA}:FoldedMany EQ {} AND {scalar}",
        primitives[0].3
    );
    let presence = format!(
        "ACTIVE PR AND {}:fOlDeD pR and {SCHEMA}:EnabledMany PR and {scalar}",
        SCHEMA.to_ascii_uppercase()
    );
    let disjunction = format!(r#"userName eq "a" or {SCHEMA}:Folded pr or {scalar}"#);
    // Each substring atom must independently match an array element.
    let substring_and = format!(r#"{SCHEMA}:Badges sw "Ops" and {SCHEMA}:Badges ew "Witness""#);
    let substring_or = format!(r#"userName eq "a" or {SCHEMA}:Badges ew "Unique-D""#);
    // Equality and inequality can both hold for a mixed array.
    let mixed = format!(
        "{SCHEMA}:Badges eq {0} and {SCHEMA}:Badges ne {0}",
        json!(exact)
    );
    for filter in [
        &multi,
        &presence,
        &disjunction,
        &substring_and,
        &substring_or,
        &mixed,
    ] {
        let params = [("count", "1"), ("excludedAttributes", SCHEMA)];
        let first = request(&app, "corp", filter, &params, StatusCode::OK).await;
        assert_eq!(first["totalResults"], 2);
        assert_eq!(first["itemsPerPage"], 1);
        assert_eq!(first["Resources"][0]["id"], "a");
        assert!(first["Resources"][0].get(SCHEMA).is_none());
        let cursor = first["nextCursor"].as_str().unwrap();
        let second = request(
            &app,
            "corp",
            filter,
            &[("count", "1"), ("startIndex", "2")],
            StatusCode::OK,
        )
        .await;
        assert_eq!(second["totalResults"], 2);
        assert_eq!(second["Resources"][0]["id"], "d");
        assert!(second.get("nextCursor").is_none());
        assert_eq!(
            request(
                &app,
                "corp",
                filter,
                &[("cursor", cursor), ("count", "1")],
                StatusCode::OK
            )
            .await,
            second
        );
        request(
            &app,
            "corp",
            &scalar,
            &[("cursor", cursor)],
            StatusCode::BAD_REQUEST,
        )
        .await;
        request(
            &app,
            "other",
            filter,
            &[("realm", "corp")],
            StatusCode::BAD_REQUEST,
        )
        .await;
    }

    // A mixed array can satisfy custom `ne` and still fail `not (eq)`.
    // Missing or wrong-shaped values also fail `eq` and therefore survive `not`.
    let negated = format!("not ({multi})");
    assert_ids(
        request(&app, "corp", &negated, &[], StatusCode::OK).await,
        &["c", "e", "f", "g"],
        &negated,
    );

    for (attribute, op, literal, expected) in [
        (
            "StaffCode",
            "cO",
            exact.strip_suffix("tail 東京 Café").unwrap(),
            &["a", "d"][..],
        ),
        ("StaffCode", "sw", "ops", &["f"]),
        ("Badges", "eW", "\0tail 東京 Café", &["a", "d"]),
        ("Badges", "ew", "Cafe\u{301}", &[]),
        ("Badges", "co", r"\u0000tail", &[]),
        ("Badges", "co", "_%", &[]),
        ("Folded", "co", "CAFE\u{301} ΟΣ\0T", &["a", "d"]),
        ("Folded", "ew", "οσ\0tail", &["a", "d"]),
        ("FoldedMany", "sw", "MASSE CAFÉ", &["a", "d"]),
        ("FoldedMany", "co", "", &["a", "d"]),
        ("Folded", "ew", "", &["a", "d"]),
        ("Folded", "sw", "", &["a", "d"]),
    ] {
        let filter = format!("{SCHEMA}:{attribute} {op} {}", json!(literal));
        assert_ids(
            request(&app, "corp", &filter, &[], StatusCode::OK).await,
            expected,
            &filter,
        );
    }
    for (term, expected) in [
        ("RankMany GT 0".into(), &["a", "d"][..]),
        ("Rank GE 18446744073709551615".into(), &["a", "d"]),
        ("Rank LT 18446744073709551615".into(), &["f"]),
        ("RankMany LE -0".into(), &["f"]),
        (format!("Magnitude gt 1e{HUGE_EXPONENT}"), &["a"]),
        (format!("Magnitude gt 1.010e{HUGE_EXPONENT}"), &[]),
        (format!("Magnitude ge 1.010e{HUGE_EXPONENT}"), &["a"]),
        (format!("Magnitude lt -1e{HUGE_EXPONENT}"), &["d"]),
        (format!("Magnitude lt -1.010e{HUGE_EXPONENT}"), &[]),
        (format!("Magnitude le -1.010e{HUGE_EXPONENT}"), &["d"]),
        (
            format!("MagnitudeMany ge 1.010e{HUGE_EXPONENT}"),
            &["a", "d"],
        ),
        (
            format!("MagnitudeMany le -1.010e{HUGE_EXPONENT}"),
            &["a", "d"],
        ),
        (
            format!(r#"Magnitude gt 0 or {SCHEMA}:Magnitude lt 0 or userName eq "a""#),
            &["a", "d"],
        ),
    ] {
        let filter = format!("{SCHEMA}:{term}");
        assert_ids(
            request(&app, "corp", &filter, &[], StatusCode::OK).await,
            expected,
            &filter,
        );
    }
    // No single array element can satisfy both atoms. Each independently
    // selects a witness; the foreign realm's same values must not affect totals.
    let split = format!(
        "{SCHEMA}:MagnitudeMany gt 1e{HUGE_EXPONENT} and {SCHEMA}:MagnitudeMany lt -1e{HUGE_EXPONENT}"
    );
    let first = request(&app, "corp", &split, &[("count", "1")], StatusCode::OK).await;
    assert_eq!(first["totalResults"], 2);
    assert_eq!(first["Resources"][0]["id"], "a");
    let second = request(
        &app,
        "corp",
        &split,
        &[("startIndex", "2"), ("count", "1")],
        StatusCode::OK,
    )
    .await;
    assert_eq!(second["totalResults"], 2);
    assert_eq!(second["Resources"][0]["id"], "d");
    assert!(second.get("nextCursor").is_none());
    let cursor = first["nextCursor"].as_str().unwrap();
    assert_eq!(
        request(
            &app,
            "corp",
            &split,
            &[("cursor", cursor), ("count", "1")],
            StatusCode::OK
        )
        .await,
        second
    );
    request(
        &app,
        "corp",
        &split.replace(" gt ", " ge "),
        &[("cursor", cursor)],
        StatusCode::BAD_REQUEST,
    )
    .await;

    for attr in ["StaffCode", "Badges"] {
        for mismatch in ["42", exact.split('\0').next().unwrap(), "not present"] {
            let filter = format!("{SCHEMA}:{attr} eq {}", json!(mismatch));
            let list = request(&app, "corp", &filter, &[], StatusCode::OK).await;
            assert_eq!(list["totalResults"], 0, "{filter}");
        }
    }
    for filter in [
        format!(r#"{SCHEMA}:Hidden co "x""#),
        format!(r#"active eq false or {SCHEMA}:WriteOnly sw "x""#),
        format!(r#"{SCHEMA}:When ew "Z""#),
        format!(r#"{SCHEMA}:Badges co ["x"]"#),
        format!("{SCHEMA}:Enabled eq [true]"),
        format!("{SCHEMA}:Amount eq 1e"),
        format!("{SCHEMA}:Amount eq null"),
        format!(r#"{SCHEMA}:Hidden eq "x""#),
        format!(r#"{SCHEMA}:WriteOnly eq "x""#),
        format!(r#"{SCHEMA}:Unknown eq "x""#),
        r#"urn:example:unknown:StaffCode eq "x""#.into(),
        r#"StaffCode eq "x""#.into(),
        format!("{SCHEMA}:StaffCode EQ true"),
        format!(r#"{SCHEMA}:StaffCode eq "\q""#),
        format!(r#"{SCHEMA}:Hidden ne "x""#),
        format!("{SCHEMA}:StaffCode pr true"),
        format!("{SCHEMA}:Hidden pr"),
        format!("{SCHEMA}:WriteOnly pr"),
        format!("{SCHEMA}:Unknown pr"),
        "urn:example:unknown:StaffCode pr".into(),
        "StaffCode pr".into(),
        format!("active pr or {SCHEMA}:Hidden pr"),
        format!("({SCHEMA}:StaffCode pr"),
        format!("{SCHEMA}:Badges[value pr]"),
        format!("{SCHEMA}:Badges.value pr"),
        format!(r#"active eq "true" and {SCHEMA}:Hidden pr"#),
        format!(r#"active eq "true" and {SCHEMA}:StaffCode eq true"#),
        format!("active eq true or {SCHEMA}:StaffCode eq true"),
        format!(r#"{SCHEMA}:Badges[value eq "x"]"#),
        format!(r#"{SCHEMA}:Badges.value eq "x""#),
    ] {
        request(&app, "corp", &filter, &[], StatusCode::BAD_REQUEST).await;
    }

    // Exercise JSON ingestion and filter-key replacement through an HTTP write.
    let (_, _, original, _, distinct, _) = primitives[3];
    let updated = realm_request(
        &app,
        Method::PATCH,
        "Users/d",
        "corp",
        json!({"Operations": [
            {"op": "replace", "path": format!("{SCHEMA}:Amount"),
             "value": serde_json::from_str::<Value>(distinct).unwrap()},
            {"op": "remove", "path": format!("{SCHEMA}:WhenMany")},
            {"op": "replace", "path": format!("{SCHEMA}:Folded"), "value": "Neue Maße"},
            {"op": "remove", "path": format!("{SCHEMA}:MagnitudeMany")}
        ]}),
    )
    .await;
    assert_eq!(updated.status(), StatusCode::OK);
    assert_eq!(
        response_json(updated).await[SCHEMA]["Amount"].to_string(),
        distinct
    );
    for (value, id) in [(original, "a"), (distinct, "d")] {
        let filter = format!("{SCHEMA}:Amount eq {value}");
        let list = request(&app, "corp", &filter, &[], StatusCode::OK).await;
        assert_eq!(list["totalResults"], 1, "{filter}");
        assert_eq!(list["Resources"][0]["id"], id, "{filter}");
    }
    for (literal, id) in [("MASSE CAFÉ", "a"), ("NEUE MASSE", "d")] {
        let filter = format!("{SCHEMA}:Folded sw {}", json!(literal));
        assert_ids(
            request(&app, "corp", &filter, &[], StatusCode::OK).await,
            &[id],
            &filter,
        );
    }
    let filter = format!("{SCHEMA}:WhenMany pr");
    let list = request(&app, "corp", &filter, &[], StatusCode::OK).await;
    assert_eq!(list["totalResults"], 1);
    assert_eq!(list["Resources"][0]["id"], "a");
    for op in ["gt", "ne"] {
        let filter = format!("{SCHEMA}:Amount {op} {original}");
        assert_ids(
            request(&app, "corp", &filter, &[], StatusCode::OK).await,
            &["d"],
            &filter,
        );
    }
    assert_ids(
        request(&app, "corp", &split, &[], StatusCode::OK).await,
        &["a"],
        &split,
    );
}

#[tokio::test]
async fn scim_custom_filters_on_file() {
    let (app, repo, path) = setup_with_store().await;
    drop(app);
    assert_custom_filters(repo).await;
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[tokio::test]
async fn scim_custom_filters_on_sqlite() {
    let fixture = SqliteTestDb::setup().await;
    assert_custom_filters(fixture.repo.clone()).await;
    fixture.cleanup().await;
}

#[tokio::test]
async fn scim_patch_bodies_must_be_json_objects() {
    let app = setup().await;
    let user_request = Request::builder()
        .method(Method::POST)
        .uri("/scim/v2/Users")
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"realm":"corp","userName":"alice@example.com"}"#,
        ))
        .unwrap();
    let user_response = app.clone().oneshot(user_request).await.unwrap();
    assert_eq!(user_response.status(), StatusCode::CREATED);
    let user_id = response_json(user_response).await["id"]
        .as_str()
        .unwrap()
        .to_string();

    let group_request = Request::builder()
        .method(Method::POST)
        .uri("/scim/v2/Groups")
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"realm":"corp","displayName":"engineering"}"#,
        ))
        .unwrap();
    let group_response = app.clone().oneshot(group_request).await.unwrap();
    assert_eq!(group_response.status(), StatusCode::CREATED);
    let group_id = response_json(group_response).await["id"]
        .as_str()
        .unwrap()
        .to_string();

    // A JSON sequence must not be mapped positionally onto the operations list.
    for (resource, id, body) in [
        (
            "Users",
            &user_id,
            r#"[[{"op":"replace","path":"userName","value":"hacked"}]]"#,
        ),
        ("Users", &user_id, "[]"),
        (
            "Groups",
            &group_id,
            r#"[[{"op":"replace","path":"displayName","value":"hacked"}]]"#,
        ),
        ("Groups", &group_id, "[]"),
    ] {
        let request = Request::builder()
            .method(Method::PATCH)
            .uri(format!("/scim/v2/{resource}/{id}"))
            .header("Content-Type", "application/json")
            .body(Body::from(body))
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(
            response.status(),
            StatusCode::BAD_REQUEST,
            "body must be rejected: {body}"
        );
    }

    let user = get_json(&app, &format!("/scim/v2/Users/{user_id}"), None).await;
    assert_eq!(user["userName"], "alice@example.com");
    let group = get_json(&app, &format!("/scim/v2/Groups/{group_id}"), None).await;
    assert_eq!(group["displayName"], "engineering");
}

#[tokio::test]
async fn scim_patch_envelopes_and_operations_fail_closed_atomically() {
    use serde_json::json;

    let app = setup().await;
    let (_, user) = custom_user_request(
        &app,
        Method::POST,
        "/scim/v2/Users",
        json!({"realm": "corp", "userName": "patch-strict@example.com"}),
        None,
        StatusCode::CREATED,
    )
    .await;
    let (_, group) = custom_user_request(
        &app,
        Method::POST,
        "/scim/v2/Groups",
        json!({"realm": "corp", "displayName": "patch-strict-group"}),
        None,
        StatusCode::CREATED,
    )
    .await;
    let user_uri = format!("/scim/v2/Users/{}", user["id"].as_str().unwrap());
    let group_uri = format!("/scim/v2/Groups/{}", group["id"].as_str().unwrap());
    let replacement =
        |path: &str| json!({"op": "replace", "path": path, "value": "must-not-commit"});
    let equivalent_schema = PATCH_OP_SCHEMA.replacen("urn:ietf:", "UrN:IeTf:", 1);
    let wrong_schema = PATCH_OP_SCHEMA.replace("PatchOp", "patchOp");

    for (uri, body) in [
        (
            user_uri.as_str(),
            json!({"schemas": [PATCH_OP_SCHEMA], "Operations": [replacement("userName")], "unexpected": true}),
        ),
        (
            user_uri.as_str(),
            json!({"schemas": [wrong_schema], "Operations": [replacement("userName")]}),
        ),
        (
            user_uri.as_str(),
            json!({"Operations": [replacement("userName"), {"op": "replace", "path": "userName", "value": "must-not-commit", "unexpected": true}]}),
        ),
        (user_uri.as_str(), json!({"schemas": [PATCH_OP_SCHEMA]})),
        (user_uri.as_str(), json!({"Operations": []})),
        (
            user_uri.as_str(),
            json!({"Operations": [replacement("userName")], "operations": [replacement("userName")]}),
        ),
        (
            user_uri.as_str(),
            json!({"Operations": [["replace", "userName", "must-not-commit"]]}),
        ),
        (
            group_uri.as_str(),
            json!({"schemas": "not-an-array", "Operations": [replacement("displayName")]}),
        ),
        (
            group_uri.as_str(),
            json!({"schemas": [PATCH_OP_SCHEMA, "urn:example:unsupported"], "Operations": [replacement("displayName")]}),
        ),
        (
            group_uri.as_str(),
            json!({"Operations": [replacement("displayName")], "unexpected": true}),
        ),
        (
            group_uri.as_str(),
            json!({"Operations": [{"op": "replace", "path": "displayName", "value": "must-not-commit", "unexpected": true}]}),
        ),
        (
            group_uri.as_str(),
            json!({"Operations": [{"op": "replace", "Op": "replace", "path": "displayName", "value": "must-not-commit"}]}),
        ),
        (group_uri.as_str(), json!({"Operations": "not-an-array"})),
    ] {
        let (_, error) = custom_user_request(
            &app,
            Method::PATCH,
            uri,
            body,
            None,
            StatusCode::BAD_REQUEST,
        )
        .await;
        assert_scim_error_body(&error, None);
    }

    for (uri, data) in [
        (
            group_uri.as_str(),
            json!({"schemas": [wrong_schema], "Operations": [replacement("displayName")]}),
        ),
        (
            user_uri.as_str(),
            json!({"Operations": [replacement("userName"), {"op": "replace", "path": "userName", "value": "must-not-commit", "unexpected": true}]}),
        ),
        (
            group_uri.as_str(),
            json!({"Operations": [replacement("displayName")], "unexpected": true}),
        ),
    ] {
        let result = version_test_bulk(
            &app,
            json!({"Operations": [{"method": "PATCH", "path": uri, "data": data}]}),
        )
        .await;
        assert_eq!(result["Operations"][0]["status"], "400");
    }

    let unchanged_user = version_test_get(&app, &user_uri).await;
    assert_eq!(unchanged_user["userName"], "patch-strict@example.com");
    assert_eq!(unchanged_user["meta"]["version"], user["meta"]["version"]);
    let unchanged_group = version_test_get(&app, &group_uri).await;
    assert_eq!(unchanged_group["displayName"], "patch-strict-group");
    assert_eq!(unchanged_group["meta"]["version"], group["meta"]["version"]);

    let bulk = version_test_bulk(
        &app,
        json!({"Operations": [{
            "method": "PATCH",
            "path": user_uri,
            "data": {"SCHEMAS": [equivalent_schema], "oPeRaTiOnS": [{"OP": "replace", "PATH": "userName", "VALUE": "bulk-case-insensitive"}]}
        }]}),
    )
    .await;
    assert_eq!(bulk["Operations"][0]["status"], "200");
    assert_eq!(
        bulk["Operations"][0]["response"]["userName"],
        "bulk-case-insensitive"
    );

    for (uri, body, field) in [
        (
            user_uri.as_str(),
            json!({"SCHEMAS": [equivalent_schema], "oPeRaTiOnS": [{"OP": "replace", "PATH": "userName", "VALUE": "must-not-commit"}]}),
            "userName",
        ),
        (
            group_uri.as_str(),
            json!({"schemas": [PATCH_OP_SCHEMA], "OPERATIONS": [{"Op": "replace", "Path": "displayName", "VaLuE": "must-not-commit"}]}),
            "displayName",
        ),
    ] {
        let (_, response) =
            custom_user_request(&app, Method::PATCH, uri, body, None, StatusCode::OK).await;
        assert_eq!(response[field], "must-not-commit");
    }
}

#[tokio::test]
async fn scim_patch_rejects_a_non_object_enterprise_container() {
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

    for body in [
        r#"{"Operations":[{"op":"replace","path":"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User","value":["x","y"]}]}"#,
        r#"{"Operations":[{"op":"add","path":"enterprise","value":["x","y"]}]}"#,
    ] {
        let request = Request::builder()
            .method(Method::PATCH)
            .uri(format!("/scim/v2/Users/{id}"))
            .header("Content-Type", "application/json")
            .body(Body::from(body))
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(
            response.status(),
            StatusCode::BAD_REQUEST,
            "body must be rejected: {body}"
        );
    }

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

#[tokio::test]
async fn group_external_id_round_trips_filters_and_rejects_malformed_values() {
    let (app, repo, path) = setup_with_store().await;
    // An authenticated realm always overrides client-controlled realm values.
    async fn call(
        app: &Router,
        method: &str,
        uri: &str,
        body: serde_json::Value,
    ) -> (StatusCode, serde_json::Value) {
        let request = Request::builder()
            .method(method)
            .uri(uri)
            .header("content-type", "application/json")
            .extension(qid_scim::ScimRequestContext {
                realm_id: "corp".into(),
            })
            .body(Body::from(body.to_string()))
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        (response.status(), response_json(response).await)
    }
    let (status, created) = call(
        &app,
        "POST",
        "/scim/v2/Groups",
        serde_json::json!({"realm":"other", "displayName":"Team", "externalId":"source-id"}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(created["externalId"], "source-id");
    let id = created["id"].as_str().unwrap();
    let uri = format!("/scim/v2/Groups/{id}");
    let mut foreign = repo.get_scim_group(id).await.unwrap().unwrap();
    assert_eq!(foreign.realm_id, "corp");
    foreign.id = "foreign".into();
    foreign.realm_id = "other".into();
    repo.create_scim_group(&foreign).await.unwrap();
    let (status, list) = call(
        &app,
        "GET",
        "/scim/v2/Groups?realm=other&filter=externalId%20eq%20%22source-id%22",
        serde_json::Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(list["totalResults"], 1);
    assert_eq!(list["Resources"][0]["id"], id);
    let (status, replaced) = call(
        &app,
        "PUT",
        &uri,
        serde_json::json!({"displayName":"Team", "externalId":"replaced"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(replaced["externalId"], "replaced");
    assert_ne!(created["meta"]["version"], replaced["meta"]["version"]);
    let mut version = replaced["meta"]["version"].clone();
    for (op, value, expected) in [
        ("remove", serde_json::Value::Null, None),
        ("add", serde_json::json!("added"), Some("added")),
        ("replace", serde_json::json!("patched"), Some("patched")),
    ] {
        let (status, result) = call(
            &app,
            "PATCH",
            &uri,
            serde_json::json!({"Operations":[{"op":op,"path":"externalId","value":value}]}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(result.get("externalId").and_then(|v| v.as_str()), expected);
        assert_ne!(version, result["meta"]["version"]);
        version = result["meta"]["version"].clone();
    }
    for bad in [
        serde_json::json!(4),
        serde_json::json!({}),
        serde_json::json!([]),
        serde_json::json!(false),
    ] {
        for method in ["POST", "PUT", "PATCH"] {
            let body = if method == "PATCH" {
                serde_json::json!({"Operations":[{"op":"replace","path":"externalId","value":bad}]})
            } else {
                serde_json::json!({"displayName":"Malformed", "externalId":bad})
            };
            let (status, _) = call(
                &app,
                method,
                if method == "POST" {
                    "/scim/v2/Groups"
                } else {
                    &uri
                },
                body,
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
            assert_eq!(
                repo.get_scim_group(id)
                    .await
                    .unwrap()
                    .unwrap()
                    .external_id
                    .as_deref(),
                Some("patched")
            );
        }
    }
    let (status, bulk) = call(&app, "POST", "/scim/v2/Bulk", serde_json::json!({"schemas": [BULK_REQUEST_SCHEMA], "Operations":[{"method":"POST", "path":"/Groups", "bulkId":"bulk-group", "data":{"displayName":"Bulk group", "externalId":"bulk-id"}}]})).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(bulk["Operations"][0]["status"], "201");
    assert!(
        repo.list_scim_groups(&"corp".into())
            .await
            .unwrap()
            .iter()
            .any(|g| g.external_id.as_deref() == Some("bulk-id"))
    );
    // Omission on PUT unassigns an optional externalId; legacy groups stay valid.
    let (status, legacy) = call(&app, "PUT", &uri, serde_json::json!({"displayName":"Team"})).await;
    assert_eq!(status, StatusCode::OK);
    assert!(legacy.get("externalId").is_none());
    let (_, schemas) = call(&app, "GET", "/scim/v2/Schemas", serde_json::Value::Null).await;
    let group = schemas["Resources"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == "Group")
        .unwrap();
    assert!(
        group["attributes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["name"] == "externalId" && a["type"] == "string" && a["required"] == false)
    );
    drop(app);
    repo.flush().await.unwrap();
    drop(repo);
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[tokio::test]
async fn scim_json_body_extraction_errors_use_the_scim_error_envelope() {
    let app = setup().await;
    for (method, path, body, detail) in [
        (
            Method::POST,
            "/Users",
            r#"{"realm":"corp","userName":"scim-duplicate-json-no-write","userName":"scim-duplicate-json-no-write"}"#,
            "duplicate JSON member name: userName",
        ),
        (
            Method::POST,
            "/Users",
            r#"{"realm":"corp","userName":"alice","name":{"givenName":"A","givenName":"B"}}"#,
            "duplicate JSON member name: givenName",
        ),
        (
            Method::PUT,
            "/Users/not-created",
            "{",
            "the request body is not valid JSON",
        ),
        (
            Method::PATCH,
            "/Groups/not-created",
            "[]",
            "the request body must be a JSON object",
        ),
        (
            Method::POST,
            "/Groups",
            "[]",
            "the request body must be a JSON object",
        ),
        (
            Method::POST,
            "/Users/.search",
            r#"{"schemas":"not-an-array"}"#,
            "the request body does not match the expected shape",
        ),
        (
            Method::POST,
            "/Bulk",
            r#"{"schemas":["urn:ietf:params:scim:api:messages:2.0:BulkRequest"],"Operations":[{"method":"POST","path":"/Users","bulkId":"duplicate-data","data":{"userName":"first","userName":"second"}}]}"#,
            "BulkRequest body must be valid JSON with unique object members",
        ),
        (
            Method::POST,
            "/Devices",
            "{",
            "the request body is not valid JSON",
        ),
        (
            Method::POST,
            "/EventSubscriptions",
            "[]",
            "the request body must be a JSON object",
        ),
    ] {
        let request = Request::builder()
            .method(method)
            .uri(format!("/scim/v2{path}"))
            .header("Content-Type", "application/json")
            .body(Body::from(body))
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{path}");
        let error = response_json(response).await;
        assert_eq!(
            error["schemas"],
            serde_json::json!(["urn:ietf:params:scim:api:messages:2.0:Error"]),
            "{path}"
        );
        assert_eq!(error["status"], "400", "{path}");
        assert!(
            error["detail"]
                .as_str()
                .is_some_and(|actual| actual.contains(detail)),
            "{path}: {:?}",
            error["detail"]
        );
    }

    let response = app
        .oneshot(
            Request::get(
                "/scim/v2/Users?filter=userName%20eq%20%22scim-duplicate-json-no-write%22",
            )
            .body(Body::empty())
            .unwrap(),
        )
        .await
        .unwrap();
    let list = response_json(response).await;
    assert_eq!(list["totalResults"], 0);
}

#[tokio::test]
async fn scim_writes_require_json_media_type_and_accept_scim_media_type() {
    let app = setup().await;
    let body = r#"{"realm":"corp","userName":"media-type-user"}"#;
    for (method, path) in [
        (Method::POST, "/scim/v2/Users"),
        (Method::PUT, "/scim/v2/Users/not-created"),
        (Method::PATCH, "/scim/v2/Users/not-created"),
    ] {
        for content_type in [None, Some("text/plain"), Some("not-a-media-type")] {
            let mut builder = Request::builder().method(method.clone()).uri(path);
            if let Some(content_type) = content_type {
                builder = builder.header("Content-Type", content_type);
            }
            let response = app
                .clone()
                .oneshot(builder.body(Body::from(body)).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
            let error = response_json(response).await;
            assert_eq!(
                error["schemas"],
                serde_json::json!(["urn:ietf:params:scim:api:messages:2.0:Error"])
            );
            assert_eq!(error["status"], "415");
            assert_eq!(error["detail"], "SCIM requests require a JSON Content-Type");
        }
    }

    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/scim/v2/Users")
                .header("Content-Type", "application/json")
                .header("Content-Type", "application/json")
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let error = response_json(response).await;
    assert_eq!(
        error["schemas"],
        serde_json::json!(["urn:ietf:params:scim:api:messages:2.0:Error"])
    );
    assert_eq!(error["status"], "400");
    assert_eq!(error["detail"], "Malformed SCIM Content-Type header");

    // Rejected media types must stop before the create handler mutates storage.
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/scim/v2/Users")
                .header("Content-Type", "application/json")
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);

    for (index, content_type) in [
        "application/scim+json; charset=utf-8",
        "Application/SCIM+JSON",
        "APPLICATION/scim+json",
    ]
    .into_iter()
    .enumerate()
    {
        let scoped_body = format!(r#"{{"realm":"corp","userName":"media-type-user-{index}"}}"#);
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/scim/v2/Users")
                    .header("Content-Type", content_type)
                    .body(Body::from(scoped_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
    }

    let response = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/scim/v2/Users")
                .header("Content-Type", "application/json")
                .body(Body::from(
                    r#"{"realm":"corp","userName":"first","userName":"second"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn scim_query_extractor_rejections_use_the_scim_error_envelope() {
    let app = setup().await;
    let responses = [
        app.clone()
            .oneshot(
                Request::get("/scim/v2/Users?count=invalid")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
        app.clone()
            .oneshot(
                Request::get("/scim/v2/Users?sortBy=userName&sortBy=externalId")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
        app.clone()
            .oneshot(
                Request::get("/scim/v2/Groups?count=invalid")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
        post_search(
            &app,
            "Users/.search?unsupported=value",
            serde_json::json!({"schemas": [SEARCH_SCHEMA]}).to_string(),
        )
        .await,
        post_search(
            &app,
            "Groups/.search?unsupported=value",
            serde_json::json!({"schemas": [SEARCH_SCHEMA]}).to_string(),
        )
        .await,
        app.clone()
            .oneshot(
                Request::get("/scim/v2/Schemas?realm=corp&realm=other")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    ];

    for response in responses {
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let error = response_json(response).await;
        assert_eq!(
            error["schemas"],
            serde_json::json!(["urn:ietf:params:scim:api:messages:2.0:Error"])
        );
        assert_eq!(error["status"], "400");
        assert_eq!(error["detail"], "Malformed SCIM query parameter");
    }
}

#[tokio::test]
async fn scim_path_extractor_rejections_use_the_scim_error_envelope() {
    let app = setup().await;
    for path in ["/scim/v2/Schemas/%FF", "/scim/v2/Users/%FF"] {
        let response = app
            .clone()
            .oneshot(Request::get(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let error = response_json(response).await;
        assert_eq!(
            error["schemas"],
            serde_json::json!(["urn:ietf:params:scim:api:messages:2.0:Error"])
        );
        assert_eq!(error["status"], "400");
        assert_eq!(error["detail"], "Malformed SCIM path parameter");
    }
}

#[tokio::test]
async fn scim_router_fallthrough_errors_use_the_error_envelope() {
    let app = setup().await;
    let not_found = app
        .clone()
        .oneshot(
            Request::get("/scim/v2/Unknown")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(not_found.status(), StatusCode::NOT_FOUND);
    assert_eq!(not_found.headers()[CONTENT_TYPE], "application/scim+json");
    let not_found_body = response_json(not_found).await;
    assert_eq!(not_found_body["status"], "404");
    assert_eq!(not_found_body["detail"], "SCIM endpoint not found");
    assert_eq!(
        not_found_body["schemas"],
        serde_json::json!(["urn:ietf:params:scim:api:messages:2.0:Error"])
    );

    let unknown_write = app
        .clone()
        .oneshot(
            Request::post("/scim/v2/Unknown")
                .header(ACCEPT, "application/json")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unknown_write.status(), StatusCode::NOT_FOUND);
    assert_eq!(unknown_write.headers()[CONTENT_TYPE], "application/json");
    assert_eq!(response_json(unknown_write).await["status"], "404");

    let not_allowed = app
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/scim/v2/ServiceProviderConfig")
                .header(CONTENT_TYPE, "application/json")
                .header(ACCEPT, "application/json")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(not_allowed.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(not_allowed.headers()[ALLOW], "GET,HEAD");
    assert_eq!(not_allowed.headers()[CONTENT_TYPE], "application/json");
    let not_allowed_body = response_json(not_allowed).await;
    assert_eq!(not_allowed_body["status"], "405");
    assert_eq!(
        not_allowed_body["detail"],
        "SCIM method not allowed for this endpoint"
    );
    assert_eq!(
        not_allowed_body["schemas"],
        serde_json::json!(["urn:ietf:params:scim:api:messages:2.0:Error"])
    );
}

#[tokio::test]
async fn scim_fallthrough_routes_merge_across_base_paths() {
    let (_, repo, path) = setup_with_store().await;
    let state = scim_test_state(repo.clone());
    let app = qid_scim::scim_routes_at::<FileRepository>("/scim/v2")
        .merge(qid_scim::scim_routes_at::<FileRepository>(
            "/scim/v2/tenant",
        ))
        .with_state(state);

    for uri in ["/scim/v2/Unknown", "/scim/v2/tenant/Unknown"] {
        let response = app
            .clone()
            .oneshot(Request::get(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        assert_eq!(response.headers()[CONTENT_TYPE], "application/scim+json");
        assert_eq!(response_json(response).await["status"], "404");
    }

    drop(app);
    drop(repo);
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[tokio::test]
async fn scim_resource_locations_follow_default_and_custom_mounts() {
    use serde_json::json;

    let (default_app, repo, store) = setup_with_store().await;
    let custom_app = Router::new().nest(
        "/directory",
        qid_scim::scim_routes_at("/provisioning/scim").with_state(scim_test_state(repo.clone())),
    );
    let encoded_id = "caf%C3%A9%2Fa%3Fb%23c%25%20d%2B";
    let supplied_id = "café/a?b#c% d+";
    for (app, base) in [
        (&default_app, "/scim/v2"),
        (&custom_app, "/directory/provisioning/scim"),
    ] {
        for (resource, body, encoded) in [
            ("Users", json!({"userName":base,"realm":"corp"}), None),
            ("Groups", json!({"displayName":base,"realm":"corp"}), None),
            (
                "Devices",
                json!({"id":format!("{supplied_id}{base}"),"active":true,"displayName":"Test device","realm":"corp"}),
                Some(format!("{encoded_id}{}", base.replace('/', "%2F"))),
            ),
            (
                "EventSubscriptions",
                json!({"id":format!("{supplied_id}{base}"),"callback":"https://events.example.com/updates","eventTypes":["user.created"],"realm":"corp"}),
                Some(format!("{encoded_id}{}", base.replace('/', "%2F"))),
            ),
        ] {
            let collection = format!("{base}/{resource}");
            let created = app
                .clone()
                .oneshot(
                    Request::post(format!("https://request.example{collection}?ignored=1"))
                        .header(CONTENT_TYPE, "application/scim+json")
                        .header("host", "host.example")
                        .header("forwarded", "host=forwarded.example;proto=https")
                        .header("x-forwarded-host", "proxy.example")
                        .body(Body::from(body.to_string()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(created.status(), StatusCode::CREATED, "{collection}");
            let created_headers = created.headers().clone();
            let body = response_json(created).await;
            let id = body["id"].as_str().unwrap();
            let location = format!("{collection}/{}", encoded.as_deref().unwrap_or(id));
            let etag = created_headers[ETAG].to_str().unwrap();
            assert_eq!(created_headers[LOCATION], location);
            assert_eq!(created_headers[CONTENT_LOCATION], location);
            assert_eq!(body["meta"]["location"], location);
            assert_eq!(body["meta"]["version"], etag);

            // Use noncanonical percent escapes on the item request; not the raw URI in the header.
            let item_uri = format!("{}?realm=corp", location.replace("%2F", "%2f"));
            let fetched = app
                .clone()
                .oneshot(Request::get(&item_uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(fetched.status(), StatusCode::OK);
            assert_eq!(fetched.headers()[CONTENT_LOCATION], location);
            assert!(!fetched.headers().contains_key(LOCATION));
            assert_eq!(fetched.headers()[ETAG], etag);
            assert_eq!(response_json(fetched).await["meta"], body["meta"]);
            let not_modified = app
                .clone()
                .oneshot(
                    Request::get(item_uri)
                        .header(IF_NONE_MATCH, etag)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(not_modified.status(), StatusCode::NOT_MODIFIED);
            assert_eq!(not_modified.headers()[CONTENT_LOCATION], location);

            let listed = get_json(app, &format!("{collection}?realm=corp"), None).await;
            let listed = listed["Resources"]
                .as_array()
                .unwrap()
                .iter()
                .find(|item| item["id"] == id)
                .unwrap();
            assert_eq!(listed["meta"], body["meta"]);
        }
    }
    drop((default_app, custom_app, repo));
    std::fs::remove_dir_all(store.parent().unwrap()).unwrap();
}

#[tokio::test]
async fn scim_resource_locations_match_search_mutation_and_bulk_bodies() {
    use serde_json::json;

    let (_, repo, store) = setup_with_store().await;
    let base = "/provisioning";
    let app = qid_scim::scim_routes_at(base).with_state(scim_test_state(repo.clone()));
    // Exercise both Bulk renderers: an acyclic User and a self-referencing Group.
    let bulk = |operations| {
        Request::post(format!("{base}/Bulk"))
            .header(CONTENT_TYPE, "application/scim+json")
            .body(Body::from(
                json!({"schemas":[BULK_REQUEST_SCHEMA],"Operations":operations}).to_string(),
            ))
            .unwrap()
    };
    let created = app.clone().oneshot(bulk(json!([
        {"method":"POST","path":"/Users","bulkId":"user","data":{"realm":"corp","userName":"original"}},
        {"method":"POST","path":"/Groups","bulkId":"group","data":{"realm":"corp","displayName":"original","members":[{"value":"bulkId:group"}]}}
    ]))).await.unwrap();
    assert_eq!(created.status(), StatusCode::OK);
    assert!(!created.headers().contains_key(CONTENT_LOCATION));
    let created = response_json(created).await;
    for (index, (resource, attribute)) in [("Users", "userName"), ("Groups", "displayName")]
        .into_iter()
        .enumerate()
    {
        let op = &created["Operations"][index];
        assert_eq!(op["status"], "201", "{op}");
        let id = op["response"]["id"].as_str().unwrap();
        let location = format!("{base}/{resource}/{id}");
        let version = op["response"]["meta"]["version"].as_str().unwrap();
        assert_eq!(op["location"], location);
        assert_eq!(op["response"]["meta"]["location"], location);
        let search = app
            .clone()
            .oneshot(
                Request::post(format!("{base}/{resource}/.search?realm=corp"))
                    .header(CONTENT_TYPE, "application/scim+json")
                    .body(Body::from(json!({"schemas":[SEARCH_SCHEMA]}).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(search.status(), StatusCode::OK);
        assert_eq!(
            response_json(search).await["Resources"][0]["meta"],
            op["response"]["meta"]
        );

        let patch = json!({"schemas":[PATCH_OP_SCHEMA], "Operations":[{"op":"replace","path":attribute,"value":"updated"}]});
        let patched = app
            .clone()
            .oneshot(
                Request::patch(&location)
                    .header(CONTENT_TYPE, "application/scim+json")
                    .header(IF_MATCH, version)
                    .body(Body::from(patch.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(patched.status(), StatusCode::OK);
        assert_eq!(patched.headers()[CONTENT_LOCATION], location);
        assert!(!patched.headers().contains_key(LOCATION));
        let version = patched.headers()[ETAG].to_str().unwrap().to_owned();
        let patched = response_json(patched).await;
        assert_eq!(patched["meta"]["location"], location);
        assert_eq!(patched["meta"]["version"], version);

        let replaced = app
            .clone()
            .oneshot(bulk(json!([{
                "method":"PUT", "path":format!("/{resource}/{id}"),"version":version,
                "data":{"realm":"corp", (attribute):"replaced"}
            }])))
            .await
            .unwrap();
        assert_eq!(replaced.status(), StatusCode::OK);
        let replaced = response_json(replaced).await;
        let op = &replaced["Operations"][0];
        assert_eq!(op["status"], "200", "{op}");
        assert_eq!(op["location"], location);
        assert_eq!(op["response"]["meta"]["location"], location);
        assert_eq!(
            get_json(&app, &location, None).await["meta"],
            op["response"]["meta"]
        );
    }

    drop((app, repo));
    std::fs::remove_dir_all(store.parent().unwrap()).unwrap();
}

async fn create_scim_test_resource(
    app: &Router,
    resource: &str,
    realm: &str,
    body: serde_json::Value,
) -> serde_json::Value {
    let response = realm_request(app, Method::POST, resource, realm, body).await;
    assert_eq!(response.status(), StatusCode::CREATED);
    response_json(response).await
}

async fn assert_scim_rename_conflicts<R: Repository>(app: &Router, repo: &R) {
    use serde_json::json;

    for realm in ["corp", "other"] {
        repo.create_realm(
            &"tenant".into(),
            &realm.into(),
            &format!("https://id.example.com/{realm}"),
            None,
        )
        .await
        .unwrap();
    }

    let user_target = create_scim_test_resource(
        app,
        "Users",
        "corp",
        json!({"schemas": [CORE_USER_SCHEMA], "userName": "target-user"}),
    )
    .await;
    let user_owner = create_scim_test_resource(
        app,
        "Users",
        "corp",
        json!({"schemas": [CORE_USER_SCHEMA], "userName": "taken-user"}),
    )
    .await;
    let group_target = create_scim_test_resource(
        app,
        "Groups",
        "corp",
        json!({"schemas": [CORE_GROUP_SCHEMA], "displayName": "target-group"}),
    )
    .await;
    let group_owner = create_scim_test_resource(
        app,
        "Groups",
        "corp",
        json!({"schemas": [CORE_GROUP_SCHEMA], "displayName": "taken-group"}),
    )
    .await;
    let user_id = user_target["id"].as_str().unwrap();
    let group_id = group_target["id"].as_str().unwrap();

    for (method, path, body) in [
        (
            Method::PUT,
            format!("Users/{user_id}"),
            json!({"schemas": [CORE_USER_SCHEMA], "userName": "taken-user"}),
        ),
        (
            Method::PATCH,
            format!("Users/{user_id}"),
            json!({
                "schemas": [PATCH_OP_SCHEMA],
                "Operations": [{"op": "replace", "path": "userName", "value": "taken-user"}]
            }),
        ),
        (
            Method::PUT,
            format!("Groups/{group_id}"),
            json!({"schemas": [CORE_GROUP_SCHEMA], "displayName": "taken-group"}),
        ),
        (
            Method::PATCH,
            format!("Groups/{group_id}"),
            json!({
                "schemas": [PATCH_OP_SCHEMA],
                "Operations": [{"op": "replace", "path": "displayName", "value": "taken-group"}]
            }),
        ),
    ] {
        let response = realm_request(app, method, &path, "corp", body).await;
        assert_scim_uniqueness_conflict(response, "SCIM resource name already exists").await;
    }

    let bulk = realm_request(
        app,
        Method::POST,
        "Bulk",
        "corp",
        json!({
            "schemas": [BULK_REQUEST_SCHEMA],
            "Operations": [
                {"method": "PUT", "path": format!("/Users/{user_id}"), "bulkId": "user-put",
                    "data": {"schemas": [CORE_USER_SCHEMA], "userName": "taken-user"}},
                {"method": "PATCH", "path": format!("/Users/{user_id}"), "bulkId": "user-patch",
                    "data": {"schemas": [PATCH_OP_SCHEMA], "Operations": [{"op": "replace", "path": "userName", "value": "taken-user"}]}},
                {"method": "PUT", "path": format!("/Groups/{group_id}"), "bulkId": "group-put",
                    "data": {"schemas": [CORE_GROUP_SCHEMA], "displayName": "taken-group"}},
                {"method": "PATCH", "path": format!("/Groups/{group_id}"), "bulkId": "group-patch",
                    "data": {"schemas": [PATCH_OP_SCHEMA], "Operations": [{"op": "replace", "path": "displayName", "value": "taken-group"}]}}
            ]
        }),
    )
    .await;
    assert_eq!(bulk.status(), StatusCode::OK);
    let operations = response_json(bulk).await["Operations"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(operations.len(), 4);
    for operation in operations {
        assert_eq!(operation["status"], "409", "{operation}");
        assert_eq!(operation["response"]["status"], "409", "{operation}");
        assert_eq!(
            operation["response"]["scimType"], "uniqueness",
            "{operation}"
        );
        assert_eq!(
            operation["response"]["detail"], "SCIM resource name already exists",
            "{operation}"
        );
    }

    let reused_user = create_scim_test_resource(
        app,
        "Users",
        "other",
        json!({"schemas": [CORE_USER_SCHEMA], "userName": "taken-user"}),
    )
    .await;
    let reused_group = create_scim_test_resource(
        app,
        "Groups",
        "other",
        json!({"schemas": [CORE_GROUP_SCHEMA], "displayName": "taken-group"}),
    )
    .await;
    assert_eq!(reused_user["userName"], "taken-user");
    assert_eq!(reused_group["displayName"], "taken-group");

    assert_eq!(
        repo.get_scim_user(user_id)
            .await
            .unwrap()
            .unwrap()
            .user_name,
        "target-user"
    );
    assert_eq!(
        repo.get_scim_user(user_owner["id"].as_str().unwrap())
            .await
            .unwrap()
            .unwrap()
            .user_name,
        "taken-user"
    );
    assert_eq!(
        repo.get_scim_group(group_id)
            .await
            .unwrap()
            .unwrap()
            .display_name,
        "target-group"
    );
    assert_eq!(
        repo.get_scim_group(group_owner["id"].as_str().unwrap())
            .await
            .unwrap()
            .unwrap()
            .display_name,
        "taken-group"
    );
}

#[tokio::test]
async fn scim_rename_collisions_are_scim_uniqueness_conflicts_on_file_and_sql() {
    let (app, repo, path) = setup_with_store().await;
    assert_scim_rename_conflicts(&app, repo.as_ref()).await;
    drop((app, repo));
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();

    let fixture = SqliteTestDb::setup().await;
    let app = test_app(fixture.repo.clone());
    assert_scim_rename_conflicts(&app, fixture.repo.as_ref()).await;
    drop(app);
    fixture.cleanup().await;
}

#[tokio::test]
async fn scim_enterprise_scoped_projection_selects_attributes() {
    use serde_json::{Value, json};

    let (app, repo, path) = setup_with_store().await;
    let (_, created) = post_user(
        &app,
        r#"{"realm":"corp","userName":"scoped-projection@example.com","urn:ietf:params:scim:schemas:extension:enterprise:2.0:User":{"employeeNumber":"E1","costCenter":"C1","organization":"Org","division":"Div","department":"Eng","manager":{"value":"manager-1","$ref":"/scim/v2/Users/manager-1"}}}"#,
    )
    .await;
    assert!(created["id"].is_string());
    let id = created["id"].as_str().unwrap().to_owned();
    let uri = format!("/scim/v2/Users/{id}");

    // Seed a readOnly displayName and an authoritative deprovision timestamp.
    let mut stored = repo.get_scim_user(&id).await.unwrap().unwrap();
    stored.deprovisioned_at = Some(1_050);
    stored.enterprise_json["manager"]["displayName"] = json!("Boss");
    stored.enterprise_json["deprovisioned_at"] = json!(9_999);
    repo.update_scim_user(&stored).await.unwrap();

    let (full_etag, full) =
        custom_user_request(&app, Method::GET, &uri, Value::Null, None, StatusCode::OK).await;
    let full_etag = full_etag.expect("full user ETag");
    assert_eq!(
        full[ENTERPRISE_USER_SCHEMA]["deprovisioned_at"],
        json!(1_050)
    );
    assert_eq!(
        full[ENTERPRISE_USER_SCHEMA]["manager"]["displayName"],
        json!("Boss")
    );

    // Scoped inclusion keeps only the selected enterprise attribute.
    let qualified = format!("{ENTERPRISE_USER_SCHEMA}:employeeNumber");
    let (etag, selected) = custom_user_request(
        &app,
        Method::GET,
        &format!("{uri}?attributes={qualified}"),
        Value::Null,
        None,
        StatusCode::OK,
    )
    .await;
    assert_eq!(etag.as_deref(), Some(full_etag.as_str()));
    assert_eq!(selected["id"], full["id"]);
    assert_eq!(
        selected[ENTERPRISE_USER_SCHEMA],
        json!({"employeeNumber": "E1"})
    );
    assert_eq!(
        selected["schemas"],
        json!([CORE_USER_SCHEMA, ENTERPRISE_USER_SCHEMA])
    );
    assert!(selected.get("userName").is_none());
    assert!(
        selected[ENTERPRISE_USER_SCHEMA]
            .get("deprovisioned_at")
            .is_none()
    );

    // Manager subattributes are case-insensitive across the schema prefix.
    let mixed = format!(
        "{}:MaNaGeR.VaLuE",
        ENTERPRISE_USER_SCHEMA.to_ascii_uppercase()
    );
    let (etag, manager_value) = custom_user_request(
        &app,
        Method::GET,
        &format!("{uri}?attributes={mixed}"),
        Value::Null,
        None,
        StatusCode::OK,
    )
    .await;
    assert_eq!(etag.as_deref(), Some(full_etag.as_str()));
    assert_eq!(
        manager_value[ENTERPRISE_USER_SCHEMA],
        json!({"manager": {"value": "manager-1"}})
    );

    // Whole-manager selection keeps every advertised subattribute.
    let whole_manager = format!("{ENTERPRISE_USER_SCHEMA}:manager");
    let (_, manager_all) = custom_user_request(
        &app,
        Method::GET,
        &format!("{uri}?attributes={whole_manager}"),
        Value::Null,
        None,
        StatusCode::OK,
    )
    .await;
    assert_eq!(
        manager_all[ENTERPRISE_USER_SCHEMA]["manager"],
        json!({
            "value": "manager-1",
            "$ref": "/scim/v2/Users/manager-1",
            "displayName": "Boss",
        })
    );

    // Whole-extension selection still returns every enterprise value.
    let (_, whole) = custom_user_request(
        &app,
        Method::GET,
        &format!("{uri}?attributes={ENTERPRISE_ALIAS}"),
        Value::Null,
        None,
        StatusCode::OK,
    )
    .await;
    assert_eq!(whole[ENTERPRISE_USER_SCHEMA], full[ENTERPRISE_USER_SCHEMA]);

    // Scoped exclusion removes only the named attribute or subattribute.
    let excluded_attr = format!("{ENTERPRISE_USER_SCHEMA}:employeeNumber");
    let (etag, excluded) = custom_user_request(
        &app,
        Method::GET,
        &format!("{uri}?excludedAttributes={excluded_attr}"),
        Value::Null,
        None,
        StatusCode::OK,
    )
    .await;
    assert_eq!(etag.as_deref(), Some(full_etag.as_str()));
    assert!(
        excluded[ENTERPRISE_USER_SCHEMA]
            .get("employeeNumber")
            .is_none()
    );
    assert_eq!(excluded[ENTERPRISE_USER_SCHEMA]["department"], json!("Eng"));
    assert_eq!(
        excluded[ENTERPRISE_USER_SCHEMA]["manager"]["value"],
        json!("manager-1")
    );

    let excluded_ref = format!("{ENTERPRISE_USER_SCHEMA}:manager.$ref");
    let (_, excluded_sub) = custom_user_request(
        &app,
        Method::GET,
        &format!("{uri}?excludedAttributes={excluded_ref}"),
        Value::Null,
        None,
        StatusCode::OK,
    )
    .await;
    assert_eq!(
        excluded_sub[ENTERPRISE_USER_SCHEMA]["manager"],
        json!({"value": "manager-1", "displayName": "Boss"})
    );

    let (_, without_enterprise) = custom_user_request(
        &app,
        Method::GET,
        &format!("{uri}?excludedAttributes={ENTERPRISE_ALIAS}"),
        Value::Null,
        None,
        StatusCode::OK,
    )
    .await;
    assert!(without_enterprise.get(ENTERPRISE_USER_SCHEMA).is_none());
    assert_eq!(without_enterprise["schemas"], json!([CORE_USER_SCHEMA]));

    // The collection path projects the same scoped enterprise value.
    let listed = get_json(
        &app,
        &format!("/scim/v2/Users?attributes={qualified}"),
        Some("corp"),
    )
    .await;
    assert_eq!(listed["totalResults"], 1);
    assert_eq!(
        listed["Resources"][0][ENTERPRISE_USER_SCHEMA],
        selected[ENTERPRISE_USER_SCHEMA]
    );

    let listed_excluded = get_json(
        &app,
        &format!("/scim/v2/Users?excludedAttributes={excluded_ref}"),
        Some("corp"),
    )
    .await;
    assert_eq!(
        listed_excluded["Resources"][0][ENTERPRISE_USER_SCHEMA],
        excluded_sub[ENTERPRISE_USER_SCHEMA]
    );

    // The SearchRequest path shares the same scoped projection.
    let (_, searched) = custom_user_request(
        &app,
        Method::POST,
        "/scim/v2/Users/.search",
        json!({
            "schemas": [SEARCH_SCHEMA],
            "filter": r#"userName eq "scoped-projection@example.com""#,
            "attributes": [qualified.clone()],
        }),
        None,
        StatusCode::OK,
    )
    .await;
    assert_eq!(
        searched["Resources"][0][ENTERPRISE_USER_SCHEMA],
        selected[ENTERPRISE_USER_SCHEMA]
    );

    let (_, searched_excluded) = custom_user_request(
        &app,
        Method::POST,
        "/scim/v2/Users/.search",
        json!({
            "schemas": [SEARCH_SCHEMA],
            "filter": r#"userName eq "scoped-projection@example.com""#,
            "excludedAttributes": [excluded_ref.clone()],
        }),
        None,
        StatusCode::OK,
    )
    .await;
    assert_eq!(
        searched_excluded["Resources"][0][ENTERPRISE_USER_SCHEMA],
        excluded_sub[ENTERPRISE_USER_SCHEMA]
    );

    // Unsupported enterprise paths stay 400 on every projection path.
    // A non-ASCII byte at the parser's prefix boundary must not panic.
    let unicode_prefix = format!(
        "{}%C3%A9:employeeNumber",
        "a".repeat(ENTERPRISE_USER_SCHEMA.len() - 1)
    );
    for bad in [
        unicode_prefix,
        format!("{ENTERPRISE_USER_SCHEMA}:deprovisioned_at"),
        format!("{ENTERPRISE_USER_SCHEMA}:unknown"),
        format!("{ENTERPRISE_USER_SCHEMA}:manager.extra"),
        format!("{ENTERPRISE_USER_SCHEMA}:department.extra"),
        format!("{ENTERPRISE_USER_SCHEMA}:"),
        format!("{ENTERPRISE_USER_SCHEMA}:manager.value.extra"),
    ] {
        custom_user_request(
            &app,
            Method::GET,
            &format!("{uri}?attributes={bad}"),
            Value::Null,
            None,
            StatusCode::BAD_REQUEST,
        )
        .await;
        custom_user_request(
            &app,
            Method::GET,
            &format!("/scim/v2/Users?excludedAttributes={bad}"),
            Value::Null,
            None,
            StatusCode::BAD_REQUEST,
        )
        .await;
        custom_user_request(
            &app,
            Method::POST,
            "/scim/v2/Users/.search",
            json!({
                "schemas": [SEARCH_SCHEMA],
                "filter": r#"userName eq "scoped-projection@example.com""#,
                "attributes": [bad],
            }),
            None,
            StatusCode::BAD_REQUEST,
        )
        .await;
    }

    drop((app, repo));
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[tokio::test]
async fn scim_root_search_serves_empty_page_for_documented_subset() {
    use serde_json::json;

    let app = setup().await;
    let (_, page) = custom_user_request(
        &app,
        Method::POST,
        "/scim/v2/.search",
        json!({"schemas": [SEARCH_SCHEMA]}),
        None,
        StatusCode::OK,
    )
    .await;
    assert_eq!(
        page["schemas"],
        json!(["urn:ietf:params:scim:api:messages:2.0:ListResponse"])
    );
    assert_eq!(page["totalResults"], 0);
    assert_eq!(page["Resources"], json!([]));
}
