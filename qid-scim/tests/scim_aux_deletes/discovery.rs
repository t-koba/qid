use super::*;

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
