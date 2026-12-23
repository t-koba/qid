use super::*;

pub(super) async fn assert_auxiliary_item(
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
