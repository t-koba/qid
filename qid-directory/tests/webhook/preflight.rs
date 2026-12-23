use super::*;
use axum::http::{HeaderValue, StatusCode};
use qid_core::models::ScimUser;
use serde_json::json;

#[tokio::test]
async fn hr_route_preflights_the_whole_batch_without_effects_on_both_backends() {
    for sql in [false, true] {
        let f = Fixture::new(sql, |_| {}).await;
        for records in [
            vec![record("prefix", "joiner"), record("missing", "leaver")],
            vec![record("duplicate", "joiner"), record("duplicate", "mover")],
            vec![
                record("prefix", "joiner"),
                json!({"external_id":"another","user_name":"prefix","event":"joiner"}),
            ],
        ] {
            assert_eq!(f.post(&body(1, records)).await.0, StatusCode::CONFLICT);
            f.assert_empty().await;
        }
        for id in ["a", "b"] {
            f.state
                .repo
                .create_scim_user(&ScimUser {
                    id: id.into(),
                    realm_id: "test".into(),
                    external_id: Some("ambiguous".into()),
                    user_name: id.into(),
                    name_json: json!({}),
                    emails_json: json!([]),
                    enterprise_json: json!({}),
                    custom_attributes: Default::default(),
                    directory_provider_id: None,
                    deprovisioned_at: None,
                    active: true,
                })
                .await
                .unwrap();
        }
        assert_eq!(
            f.post(&body(
                1,
                vec![record("prefix", "joiner"), record("ambiguous", "mover")]
            ))
            .await
            .0,
            StatusCode::CONFLICT
        );
        assert_eq!(
            f.state
                .repo
                .list_scim_users(&"test".into())
                .await
                .unwrap()
                .len(),
            2
        );
        assert!(
            f.state
                .repo
                .get_hr_receipt("test", "hr")
                .await
                .unwrap()
                .is_none()
        );
        f.close().await;
    }
}

#[tokio::test]
async fn hr_route_rejects_unknown_authority_fields_and_bounds_before_preflight() {
    let f = Fixture::new(false, |_| {}).await;
    assert_eq!(
        f.post_as(&body(1, vec![]), "text/plain").await.0,
        StatusCode::UNSUPPORTED_MEDIA_TYPE
    );
    for raw in [
        body(
            1,
            vec![json!({"external_id":" ","user_name":"worker","event":"joiner"})],
        ),
        body(
            1,
            vec![json!({"external_id":"employee","user_name":"  ","event":"joiner"})],
        ),
        r#"{"sequence":1,"records":[],"realm_id":"forged"}"#.to_string(),
        r#"{"sequence":1,"records":[],"provider_id":"forged"}"#.to_string(),
        body(
            1,
            vec![json!({"external_id":"x","user_name":"x","event":"joiner","tenant_id":"forged"})],
        ),
        body(
            1,
            vec![
                json!({"external_id":"x","user_name":"x","event":"joiner","directory_provider_id":"forged"}),
            ],
        ),
        r#"{"sequence":1,"sequence":1,"records":[]}"#.to_string(),
        r#"{"sequence":1.5,"records":[]}"#.to_string(),
        "not json".to_string(),
        "[1,[]]".to_string(),
        r#"{"sequence":1,"records":[["x","x",null,null,null,null,"joiner"]]}"#.to_string(),
    ] {
        assert_eq!(f.post(&raw).await.0, StatusCode::BAD_REQUEST);
        f.assert_empty().await;
    }
    assert_eq!(
        f.post(&body(
            1,
            vec![
                record("a", "joiner"),
                record("b", "joiner"),
                record("c", "joiner")
            ]
        ))
        .await
        .0,
        StatusCode::PAYLOAD_TOO_LARGE
    );
    assert_eq!(
        f.post(&"x".repeat(2049)).await.0,
        StatusCode::PAYLOAD_TOO_LARGE,
        "byte bound precedes JSON parsing"
    );
    f.assert_empty().await;
    // Exactly the byte and record limits are accepted.
    let mut exact = body(1, vec![record("a", "joiner"), record("b", "joiner")]);
    exact.push_str(&" ".repeat(2048 - exact.len()));
    assert_eq!(f.post(&exact).await.0, StatusCode::OK);
    f.close().await;
    // No accidental Axum 2 MiB extractor limit when a provider allows more.
    let f = Fixture::new(false, |c| {
        c.realms[0].protocols.directory.providers[0].webhook = None
    })
    .await;
    let mut raw = body(1, vec![]);
    raw.push_str(&" ".repeat(2 * 1024 * 1024));
    assert_eq!(f.post(&raw).await.0, StatusCode::OK);
    f.close().await;
}

#[tokio::test]
async fn hr_route_rejects_duplicate_json_members_before_preflight() {
    let f = Fixture::new(false, |_| {}).await;
    // A duplicate-collapsing reader would see the same envelope for two
    // different wire bodies, so each must be rejected before any write.
    for raw in [
        r#"{"sequence":1,"sequence":2,"records":[]}"#.to_string(),
        r#"{"sequence":1,"records":[{"external_id":"a","external_id":"b","user_name":"a","event":"joiner"}]}"#.to_string(),
        r#"{"sequence":1,"records":[],"\u0073equence":1}"#.to_string(),
    ] {
        let (status, error) = f.post(&raw).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "body: {raw}");
        assert_eq!(error["error"], "invalid HR envelope; no changes applied");
        f.assert_empty().await;
    }
    // A valid envelope still applies through the strict parses.
    let (status, result) = f.post(&body(1, vec![record("employee", "joiner")])).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(result["created"], 1);
    f.close().await;
}

#[tokio::test]
async fn hr_route_rejects_ambiguous_content_type_before_any_effects() {
    let f = Fixture::new(false, |_| {}).await;
    let payload = body(1, vec![record("employee", "joiner")]);
    for content_types in [
        vec![
            HeaderValue::from_static("application/json"),
            HeaderValue::from_static("text/plain"),
        ],
        vec![HeaderValue::from_bytes(b"application/json\xff").unwrap()],
    ] {
        let (status, error) = f.post_with_content_types(&payload, content_types).await;
        assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
        assert_eq!(
            error["error"],
            "application/json required; no changes applied"
        );
        f.assert_empty().await;
    }
    // Media-type parameters and casing remain acceptable.
    let (status, result) = f
        .post_with_content_types(
            &payload,
            [HeaderValue::from_static("APPLICATION/JSON; charset=utf-8")],
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(result["created"], 1);
    f.close().await;
}
