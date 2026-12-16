pub(super) use axum::{
    Router,
    body::Body,
    http::{
        Method, Request, StatusCode,
        header::{
            ACCEPT, CONTENT_LOCATION, CONTENT_TYPE, ETAG, IF_MATCH, IF_NONE_MATCH, LOCATION, VARY,
        },
    },
};
pub(super) use http_body_util::BodyExt;
pub(super) use qid_core::models::User;
pub(super) use qid_core::state::SharedState;
use qid_core::test_helpers;
pub(super) use qid_crypto::LocalSigner;
pub(super) use qid_storage::FileRepository;
use qid_storage::SqlRepository;
pub(super) use qid_storage::prelude::*;
pub(super) use std::{path::PathBuf, sync::Arc};
pub(super) use tower::ServiceExt;

pub(super) const ENTERPRISE_USER_SCHEMA: &str =
    "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User";
pub(super) const CORE_USER_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
pub(super) const CORE_GROUP_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:Group";
pub(super) const CORE_DEVICE_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:Device";
pub(super) const BULK_REQUEST_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:BulkRequest";
pub(super) const PATCH_OP_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:PatchOp";
pub(super) const DEVICE_EXTENSION_SCHEMA: &str =
    "https://github.com/t-koba/qid/scim/schemas/DeviceMetadata";
pub(super) const EVENT_SUBSCRIPTION_SCHEMA: &str =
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

pub(super) struct SqliteTestDb {
    pub(super) repo: Arc<SqlRepository>,
    pub(super) dir: PathBuf,
}

impl SqliteTestDb {
    pub(super) async fn setup() -> Self {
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

    pub(super) async fn cleanup(self) {
        let Self { repo, dir } = self;
        let repo = Arc::try_unwrap(repo).expect("SCIM SQL test repository still has live owners");
        repo.close().await;
        std::fs::remove_dir_all(&dir).expect("remove SCIM SQL test database directory");
    }
}

pub(super) async fn setup() -> Router {
    setup_with_store().await.0
}

pub(super) async fn setup_with_store() -> (Router, Arc<FileRepository>, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!("qid-scim-{}", ulid::Ulid::new()));
    let path = dir.join("store.json");
    let repo = Arc::new(FileRepository::new(path.to_str().unwrap()).await.unwrap());
    repo.migrate().await.unwrap();
    (test_app(repo.clone()), repo, path)
}

pub(super) fn custom_schema(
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

pub(super) fn scim_test_config() -> qid_core::config::QidConfig {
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

pub(super) fn scim_test_state<R: Repository>(repo: Arc<R>) -> Arc<SharedState<R>> {
    let config = scim_test_config();
    let signer = Arc::new(LocalSigner::from_secret("test", b"test-secret-for-tests"));
    Arc::new(SharedState::new(config, repo, signer, serde_json::json!({})).unwrap())
}

pub(super) fn test_app<R: Repository>(repo: Arc<R>) -> Router {
    qid_scim::scim_routes().with_state(scim_test_state(repo))
}

pub(super) async fn response_json(response: axum::response::Response) -> serde_json::Value {
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

pub(super) fn assert_scim_error_body(body: &serde_json::Value, expected_detail: Option<&str>) {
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

pub(super) async fn assert_scim_not_found_response(
    response: axum::response::Response,
    requested_id: &str,
) {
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

pub(super) async fn assert_scim_bad_request(
    response: axum::response::Response,
    expected_detail: Option<&str>,
) {
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = response_json(response).await;
    assert_scim_error_body(&body, expected_detail);
}

pub(super) async fn assert_scim_uniqueness_conflict(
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

pub(super) async fn realm_request(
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

pub(super) async fn get_json(app: &Router, uri: &str, realm: Option<&str>) -> serde_json::Value {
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

pub(super) async fn assert_scim_discovery_not_found(app: &Router, path: &str, realm: &str) {
    let response = realm_request(app, Method::GET, path, realm, serde_json::Value::Null).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND, "{path}");
    let body = response_json(response).await;
    assert_eq!(body["status"], "404");
    assert_eq!(
        body["schemas"],
        serde_json::json!(["urn:ietf:params:scim:api:messages:2.0:Error"])
    );
}

pub(super) const CUSTOM_URN: &str = "urn:example:Custom";
pub(super) const CUSTOM_ALIAS: &str = "URN:EXAMPLE:Custom";
pub(super) const ENTERPRISE_ALIAS: &str =
    "URN:IETF:params:scim:schemas:extension:enterprise:2.0:User";
pub(super) const CUSTOM_DISCOVERY_URN: &str = "urn:example:Profile/Region%2FUnit";
pub(super) const UNSUPPORTED_ERROR: &str = "unsupported SCIM schema extension";

pub(super) async fn post_user(app: &Router, body: &str) -> (StatusCode, serde_json::Value) {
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

pub(super) async fn custom_user_request(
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

pub(super) fn custom_user_app<R: Repository>(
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

pub(super) async fn setup_custom_users(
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

pub(super) async fn version_test_bulk(
    app: &Router,
    mut body: serde_json::Value,
) -> serde_json::Value {
    body["schemas"] = serde_json::json!([BULK_REQUEST_SCHEMA]);
    let response = send_bulk_request(app, body.to_string()).await;
    assert_eq!(response.status(), StatusCode::OK);
    response_json(response).await
}

pub(super) async fn send_bulk_request(
    app: &Router,
    body: impl Into<Body>,
) -> axum::response::Response {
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

pub(super) async fn version_test_get(app: &Router, path: &str) -> serde_json::Value {
    let response = app
        .clone()
        .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    response_json(response).await
}

pub(super) const SEARCH_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:SearchRequest";

pub(super) async fn post_search(
    app: &Router,
    path: &str,
    body: String,
) -> axum::response::Response {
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

pub(super) async fn assert_filter_error(response: axum::response::Response) {
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let error = response_json(response).await;
    assert_eq!(
        error["schemas"],
        serde_json::json!(["urn:ietf:params:scim:api:messages:2.0:Error"])
    );
    assert_eq!(error["status"], "400");
    assert_eq!(error["scimType"], "invalidFilter", "{error}");
}
