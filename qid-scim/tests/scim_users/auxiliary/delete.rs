use super::*;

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

pub(super) async fn assert_auxiliary_delete_if_match(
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
