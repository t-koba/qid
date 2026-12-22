use super::*;

pub(super) async fn assert_over_cap<R: Repository>(repo: Arc<R>) {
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
