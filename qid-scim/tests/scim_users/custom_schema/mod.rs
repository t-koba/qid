use super::support::*;

mod config;
mod discovery;
mod extensions;
mod projection;
mod storage;
mod validation;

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

const LOWER_CUSTOM_URN: &str = "urn:example:custom";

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
