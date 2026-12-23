use super::*;

#[tokio::test]
async fn missing_row_after_unconditional_mutation_returns_scim_not_found() {
    use http_body_util::BodyExt;

    for resource in ["scim user", "scim group"] {
        let error =
            crate::inbound::write::resolve_mutation::<()>(None, None, false, resource).unwrap_err();
        let response = error.into_response();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            body["schemas"],
            serde_json::json!(["urn:ietf:params:scim:api:messages:2.0:Error"])
        );
        assert_eq!(body["status"], "404");
        assert_eq!(body["detail"], "SCIM resource not found");
    }

    let conditional =
        crate::inbound::write::resolve_mutation::<()>(None, None, true, "scim user").unwrap_err();
    assert_eq!(conditional.status_code(), 412);
    assert_eq!(
        conditional.into_response().status(),
        StatusCode::PRECONDITION_FAILED
    );
}
