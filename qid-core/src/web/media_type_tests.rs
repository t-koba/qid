use super::{JsonObject, is_json_media_type};
use axum::body::Body;
use axum::extract::FromRequest;
use axum::http::{HeaderValue, Request, header::CONTENT_TYPE};

#[tokio::test]
async fn json_object_requires_a_json_media_type() {
    for (media_type, accepted) in [
        ("application/json", true),
        ("Application/SCIM+JSON; charset=utf-8", true),
        ("text/plain", false),
        ("application/+json", false),
        (" application/json", false),
        ("application/json ", false),
        ("application/json; charset=utf-8;=", false),
        ("application/foo+json; charset", false),
    ] {
        let mut request = Request::new(Body::from(r#"{"ok":true}"#));
        request
            .headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_str(media_type).unwrap());
        let result = JsonObject::<serde_json::Value>::from_request(request, &()).await;
        assert_eq!(result.is_ok(), accepted, "media type: {media_type}");
    }
}

#[tokio::test]
async fn json_object_rejects_missing_and_ambiguous_media_types() {
    let missing = JsonObject::<serde_json::Value>::from_request(
        Request::new(Body::from(r#"{"ok":true}"#)),
        &(),
    )
    .await
    .expect_err("missing Content-Type must fail closed");
    assert!(missing.to_string().contains("application/json required"));

    let mut request = Request::new(Body::from(r#"{"ok":true}"#));
    request
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    request
        .headers_mut()
        .append(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    let ambiguous = JsonObject::<serde_json::Value>::from_request(request, &())
        .await
        .expect_err("duplicate Content-Type must fail closed");
    assert!(
        ambiguous
            .to_string()
            .contains("multiple content-type headers")
    );
}

#[test]
fn json_media_type_matches_axum_case_insensitively() {
    assert!(is_json_media_type("APPLICATION/JSON"));
    assert!(is_json_media_type("application/scim+json"));
    assert!(is_json_media_type("application/scim+json;charset=utf-8"));
    assert!(!is_json_media_type("application/jsonx"));
    assert!(!is_json_media_type("application/json+foo"));
    assert!(!is_json_media_type("text/json"));
}

#[test]
fn json_media_type_rejects_malformed_values() {
    for value in [
        "application/+json",
        " application/json",
        "application/json ",
        "application/json; charset=utf-8;=",
        "application/foo+json; charset",
    ] {
        assert!(!is_json_media_type(value), "media type: {value}");
    }
}
