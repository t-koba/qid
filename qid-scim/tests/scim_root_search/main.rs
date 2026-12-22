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

mod cursor;
mod external_id;
mod mixed;
mod mixed_contract;
mod over_cap;
mod resource_type;
