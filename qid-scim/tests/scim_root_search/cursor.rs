use super::*;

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
