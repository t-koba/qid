use super::external_id::assert_external_id_search;
use super::mixed_contract::assert_mixed_contract;
use super::over_cap::assert_over_cap;
use super::*;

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
