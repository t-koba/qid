use super::super::support::*;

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
