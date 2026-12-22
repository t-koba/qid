use super::*;

#[tokio::test]
async fn scim_discovery_negotiates_response_media_type() {
    let app = setup().await;
    let scim = "application/scim+json";
    let json = "application/json";
    let mut default_body = None;
    for (accept, expected) in [
        (&[][..], scim),
        (&["*/*"], scim),
        (&["application/*"], scim),
        (&[scim], scim),
        (&["Application/JSON"], json),
        (&["application/json, */*"], json),
        (
            &["application/json;q=0.701", "application/scim+json;q=0.700"],
            json,
        ),
        (
            &["application/json;q=0.3, application/scim+json;q=0.6"],
            scim,
        ),
        (
            &["application/scim+json;q=0, application/*;q=0.5, */*"],
            json,
        ),
        (&["application/*;q=0, application/json;q=0.1"], json),
    ] {
        let mut request = Request::builder().uri("/scim/v2/ServiceProviderConfig");
        for value in accept {
            request = request.header(ACCEPT, *value);
        }
        let response = app
            .clone()
            .oneshot(request.body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK, "{accept:?}");
        assert_eq!(response.headers()[CONTENT_TYPE], expected, "{accept:?}");
        assert_eq!(response.headers()[VARY], "Accept");
        let body = response_json(response).await;
        assert_eq!(
            body["schemas"][0],
            "urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"
        );
        assert_eq!(default_body.get_or_insert_with(|| body.clone()), &body);
    }
}

#[tokio::test]
async fn scim_negotiates_error_responses() {
    let app = setup().await;
    for (method, path, accept, status, content_type) in [
        (
            Method::GET,
            "Users/missing",
            None,
            StatusCode::NOT_FOUND,
            "application/scim+json",
        ),
        (
            Method::POST,
            "Users",
            Some("application/json"),
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "application/json",
        ),
        (
            Method::GET,
            "Schemas",
            Some("text/html"),
            StatusCode::NOT_ACCEPTABLE,
            "application/scim+json",
        ),
        (
            Method::GET,
            "Schemas",
            Some("application/json;q=0, application/*;q=0, */*"),
            StatusCode::NOT_ACCEPTABLE,
            "application/scim+json",
        ),
        (
            Method::GET,
            "Schemas",
            Some(r#"text/html;note=",application/json,""#),
            StatusCode::NOT_ACCEPTABLE,
            "application/scim+json",
        ),
    ] {
        let mut request = Request::builder()
            .method(method)
            .uri(format!("/scim/v2/{path}"));
        if let Some(accept) = accept {
            request = request.header(ACCEPT, accept);
        }
        let response = app
            .clone()
            .oneshot(request.body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), status, "{path}, {accept:?}");
        assert_eq!(response.headers()[CONTENT_TYPE], content_type);
        let body = response_json(response).await;
        assert_eq!(
            body["schemas"],
            serde_json::json!(["urn:ietf:params:scim:api:messages:2.0:Error"])
        );
        assert_eq!(body["status"], status.as_str());
        assert!(
            body["detail"]
                .as_str()
                .is_some_and(|detail| !detail.is_empty())
        );
    }
}
