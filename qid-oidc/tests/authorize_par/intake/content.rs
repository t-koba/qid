//! Parameter and content-type handling for pushed authorization requests.

use super::setup;

use axum::{
    body::Body,
    http::{Method, Request, StatusCode},
};
use base64::Engine;
use http_body_util::BodyExt;
use qid_storage::prelude::*;
use tower::ServiceExt;

#[tokio::test]
async fn par_stores_the_same_parameters_for_json_and_form() {
    let (app, state) = setup().await;
    let details = r#"[{"type":"payment_initiation","actions":["initiate"]}]"#;
    let authorization = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode("par-client:secret")
    );
    let mut stored_params = Vec::new();
    for (content_type, body) in [
        (
            r#"Application/example+JSON; profile="par;v=1"; charset=UTF-8"#,
            format!(
                r#"{{"client_id":"par-client","response_type":"code","code_challenge":"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM","code_challenge_method":"S256","redirect_uri":"https://app.example.com/callback","state":"a=b","authorization_details":{details}}}"#
            ),
        ),
        (
            r#"Application/X-Www-Form-Urlencoded; Charset="UTF-8""#,
            format!(
                "client_id=par-client&response_type=code&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback&state=a=b&authorization_details={}",
                urlencoding::encode(details)
            ),
        ),
    ] {
        let request = Request::builder()
            .method(Method::POST)
            .uri("/oauth2/par")
            .header("Content-Type", content_type)
            .header("Authorization", &authorization)
            .body(Body::from(body))
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::CREATED, "{content_type}");
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let request_uri = json["request_uri"].as_str().unwrap();
        let stored = state
            .repo
            .get_par_request(request_uri)
            .await
            .unwrap()
            .expect("PAR request should be stored");
        assert_eq!(stored.client_id, "par-client");
        assert_eq!(stored.params_json["state"], "a=b");
        assert_eq!(
            stored.params_json["authorization_details"][0]["type"],
            "payment_initiation"
        );
        stored_params.push(stored.params_json);
    }
    assert_eq!(stored_params[0], stored_params[1]);
}

#[tokio::test]
async fn par_rejects_invalid_json_fields() {
    let (app, _) = setup().await;
    let authorization = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode("par-client:secret")
    );
    for body in [
        r#"{"client_id":"par-client","response_type":"code","code_challenge":"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM","code_challenge_method":"S256","redirect_uri":"https://wrong.example/callback"}"#,
        r#"{"client_id":"par-client","response_type":"code","code_challenge":"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM","code_challenge_method":"S256","redirect_uri":"https://app.example.com/callback","authorization_details":[{"actions":["initiate"]}]}"#,
        // Without strict parsing the first client_id is silently dropped.
        r#"{"client_id":"other-client","client_id":"par-client","response_type":"code","code_challenge":"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM","code_challenge_method":"S256","redirect_uri":"https://app.example.com/callback"}"#,
        // Without strict parsing the first redirect_uri is silently dropped.
        r#"{"client_id":"par-client","response_type":"code","code_challenge":"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM","code_challenge_method":"S256","redirect_uri":"https://attacker.example/callback","redirect_uri":"https://app.example.com/callback"}"#,
        r#"{"client_id":"par-client","nonce":"one","nonce":"two"}"#,
        r#"{"client_id":"par-client","unknown":"value"}"#,
        r#"{"client_id":"par-client","request_uri":"urn:ietf:params:oauth:request_uri:nested"}"#,
        r#"{"client_id":"par-client","request_uri":null}"#,
        r#"{"client_id":"par-client","max_age":"1"}"#,
        r#"{"client_id":"par-client","max_age":null}"#,
        r#"{"client_id":"par-client","nonce":null}"#,
        r#"{"client_id":"par-client","claims":null}"#,
        r#"{"client_id":"par-client","client_secret":null}"#,
        r#"{"client_id":"par-client","max_age":-1}"#,
        r#"{"client_id":"par-client","max_age":1.5}"#,
        r#"{"client_id":"par-client","max_age":18446744073709551616}"#,
    ] {
        let request = Request::builder()
            .method(Method::POST)
            .uri("/oauth2/par")
            .header("Content-Type", "application/json")
            .header("Authorization", &authorization)
            .body(Body::from(body))
            .expect("the request is built");
        let response = app.clone().oneshot(request).await.expect("a response");
        assert_eq!(
            response.status(),
            StatusCode::BAD_REQUEST,
            "accepted invalid fields in {body}"
        );
    }
}

#[tokio::test]
async fn par_rejects_invalid_form_fields() {
    let (app, _) = setup().await;
    let authorization = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode("par-client:secret")
    );
    for (case, suffix) in [
        ("duplicate field", &b"client_id=par-client"[..]),
        ("encoded duplicate field", b"%63lient_id=par-client"),
        ("duplicate extension field", b"ext=one&ext=two"),
        ("duplicate max_age", b"max_age=1&%6dax_age=2"),
        ("unknown parameter", b"unknown=value"),
        ("pushed reference", b"request_uri=urn:ietf:params:oauth:request_uri:nested"),
        ("empty max_age", b"max_age="),
        ("negative max_age", b"max_age=-1"),
        ("positive sign in max_age", b"max_age=%2B1"),
        ("whitespace in max_age", b"max_age=1+"),
        ("fractional max_age", b"max_age=1.5"),
        ("exponential max_age", b"max_age=1e0"),
        ("max_age overflow", b"max_age=18446744073709551616"),
        ("empty name", b"=value"),
        ("malformed name escape", b"ex%Gt=one"),
        ("malformed value escape", b"state=bad%2"),
        ("invalid UTF-8 in the body", b"state=\xff"),
        ("invalid UTF-8 in a decoded name", b"%FF=one"),
        ("invalid UTF-8 in a decoded value", b"state=%FF"),
        (
            "nested duplicate in authorization_details",
            b"authorization_details=%5B%7B%22type%22%3A%22payment%22%2C%22nested%22%3A%7B%22key%22%3A1%2C%22key%22%3A2%7D%7D%5D",
        ),
    ] {
        let request = Request::builder()
            .method(Method::POST)
            .uri("/oauth2/par")
            .header("Content-Type", "application/x-www-form-urlencoded")
            .header("Authorization", &authorization)
            .body(Body::from([&b"client_id=par-client&"[..], suffix].concat()))
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{case}");
    }
}

#[tokio::test]
async fn par_rejects_unsupported_or_ambiguous_content_types() {
    let (app, _) = setup().await;
    let authorization = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode("par-client:secret")
    );
    for (content_types, body) in [
        (&[][..], "client_id=par-client"),
        (&["text/plain"], "client_id=par-client"),
        (
            &["application/x-www-form-urlencoded+foo"],
            "client_id=par-client",
        ),
        (&["application/json+foo"], r#"{"client_id":"par-client"}"#),
        (
            &["application/x-www-form-urlencoded; charset=iso-8859-1"],
            "client_id=par-client",
        ),
        (
            &["application/x-www-form-urlencoded; charset=UTF-8; Charset=UTF-8"],
            "client_id=par-client",
        ),
        (
            &["application/x-www-form-urlencoded; charset=UTF-8, application/json"],
            "client_id=par-client",
        ),
        (
            &[
                "application/x-www-form-urlencoded",
                "application/x-www-form-urlencoded",
            ],
            "client_id=par-client",
        ),
        (
            &["application/json; charset=UTF-16"],
            r#"{"client_id":"par-client"}"#,
        ),
    ] {
        let mut request = Request::builder()
            .method(Method::POST)
            .uri("/oauth2/par")
            .header("Authorization", &authorization);
        for content_type in content_types {
            request = request.header("Content-Type", *content_type);
        }
        let response = app
            .clone()
            .oneshot(request.body(Body::from(body)).unwrap())
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            StatusCode::BAD_REQUEST,
            "{content_types:?}"
        );
    }
}
