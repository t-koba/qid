#![cfg(test)]

mod common;
use common::sql_repo;

use axum::{
    body::Body,
    http::{Method, Request, StatusCode},
};
use base64::Engine;
use http_body_util::BodyExt;
use qid_core::{
    models::{Client, ClientType},
    state::SharedState,
    test_helpers,
};
use qid_crypto::LocalSigner;
use qid_storage::{SqlRepository, prelude::*};
use std::sync::Arc;
use tower::ServiceExt;

async fn setup() -> (axum::Router, Arc<SharedState<SqlRepository>>) {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.par.enabled = true;
    let mut other = config.realms[0].clone();
    other.id = "other".into();
    other.issuer = "https://other.example.com/realm/".into();
    config.realms.push(other);
    let repo = Arc::new(sql_repo("qid_test_resource_par").await);
    repo.create_realm(
        &"tenant-1".into(),
        &"test".into(),
        "https://id.example.com",
        Some("Test Realm"),
    )
    .await
    .unwrap();
    repo.create_client(&Client {
        id: "par-client-id".to_string(),
        realm_id: "test".to_string(),
        client_id: "par-client".to_string(),
        client_type: ClientType::Confidential,
        token_endpoint_auth_method: "client_secret_basic".to_string(),
        client_secret_hash: Some(qid_core::util::client_secret_hash("secret")),
        mtls_certificate_thumbprints: Vec::new(),
        jwks: qid_core::models::default_client_jwks(),
        redirect_uris: vec!["https://app.example.com/callback".to_string()],
        grant_types: vec!["authorization_code".to_string()],
        client_name: None,
        client_uri: None,
        logo_uri: None,
        contacts: Vec::new(),
        post_logout_redirect_uris: Vec::new(),
        default_max_age: None,
        require_auth_time: false,
        sector_identifier_uri: None,
        subject_type: None,
        backchannel_logout_uri: None,
        frontchannel_logout_uri: None,
        backchannel_client_notification_endpoint: None,
        require_pushed_authorization_requests: false,
    })
    .await
    .unwrap();
    let signer = Arc::new(LocalSigner::from_secret("test", b"test-secret-for-tests"));
    let state = Arc::new(SharedState::new(config, repo, signer, serde_json::json!({})).unwrap());
    let app = qid_resource::resource_routes(&state.paths).with_state(state.clone());
    (app, state)
}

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
                r#"{{"client_id":"par-client","response_type":"code","state":"a=b","authorization_details":{details}}}"#
            ),
        ),
        (
            r#"Application/X-Www-Form-Urlencoded; Charset="UTF-8""#,
            format!(
                "client_id=par-client&response_type=code&state=a=b&authorization_details={}",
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
async fn par_rejects_invalid_authorization_details() {
    let (app, _) = setup().await;
    let request = Request::builder()
        .method(Method::POST)
        .uri("/oauth2/par")
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{
                "client_id":"par-client",
                "response_type":"code",
                "redirect_uri":"https://app.example.com/callback",
                "authorization_details":[
                    {
                        "actions":["initiate"]
                    }
                ]
            }"#,
        ))
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn par_private_key_jwt_requires_only_the_client_realm_issuer() {
    use p256::{
        ecdsa::{Signature, SigningKey, signature::Signer},
        pkcs8::DecodePrivateKey,
    };
    let (app, state) = setup().await;
    state
        .repo
        .create_realm(
            &"tenant-1".into(),
            &"other".into(),
            "https://other.example.com/realm/",
            None,
        )
        .await
        .unwrap();
    let key = qid_crypto::jwk::generate_es256("par-key").unwrap();
    let mut client = state
        .repo
        .get_client_by_client_id(&"test".into(), "par-client")
        .await
        .unwrap()
        .unwrap();
    client.token_endpoint_auth_method = "private_key_jwt".into();
    client.jwks = serde_json::json!({"keys": [key.public_jwk]});
    for (id, realm) in [("jwt-client", "test"), ("other-jwt-client", "other")] {
        client.id = format!("id-{id}");
        client.client_id = id.into();
        client.realm_id = realm.into();
        state.repo.create_client(&client).await.unwrap();
    }
    for (i, (client_id, aud, status)) in [
        (
            "jwt-client",
            serde_json::json!("https://id.example.com"),
            StatusCode::CREATED,
        ),
        (
            "jwt-client",
            serde_json::json!(["https://id.example.com"]),
            StatusCode::CREATED,
        ),
        (
            "jwt-client",
            serde_json::json!("https://id.example.com/oauth2/par"),
            StatusCode::UNAUTHORIZED,
        ),
        (
            "jwt-client",
            serde_json::json!(["https://id.example.com", "https://attacker.example"]),
            StatusCode::UNAUTHORIZED,
        ),
        (
            "jwt-client",
            serde_json::json!(["https://id.example.com", "https://id.example.com"]),
            StatusCode::UNAUTHORIZED,
        ),
        (
            "other-jwt-client",
            serde_json::json!("https://id.example.com"),
            StatusCode::UNAUTHORIZED,
        ),
        (
            "other-jwt-client",
            serde_json::json!("https://other.example.com/realm/"),
            StatusCode::CREATED,
        ),
        (
            "other-jwt-client",
            serde_json::json!("https://other.example.com/realm"),
            StatusCode::UNAUTHORIZED,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let header = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(br#"{"alg":"ES256"}"#);
        let payload = serde_json::json!({"iss":client_id,"sub":client_id,"aud":aud,"exp":qid_core::util::now_seconds()+300,"jti":format!("par-aud-{i}")});
        let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(&payload).unwrap());
        let input = format!("{header}.{payload}");
        let signature: Signature = SigningKey::from_pkcs8_pem(&key.private_pem)
            .unwrap()
            .sign(input.as_bytes());
        let assertion = format!(
            "{input}.{}",
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(signature.to_bytes())
        );
        let body = serde_json::json!({
            "client_id": client_id,
            "client_assertion": assertion,
            "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            "response_type": "code",
            "redirect_uri": "https://app.example.com/callback",
        });
        let request = Request::builder()
            .method(Method::POST)
            .uri("/oauth2/par")
            .header("Content-Type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), status, "case {i}");
        if status == StatusCode::CREATED {
            let bytes = response.into_body().collect().await.unwrap().to_bytes();
            let pushed: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            let stored = state
                .repo
                .get_par_request(pushed["request_uri"].as_str().unwrap())
                .await
                .unwrap()
                .unwrap();
            assert!(stored.params_json.get("client_assertion").is_none());
            assert!(stored.params_json.get("client_assertion_type").is_none());
        }
    }
}

#[tokio::test]
async fn par_rejects_duplicate_members_in_the_client_assertion_jwt() {
    use base64::Engine;
    use p256::{
        ecdsa::{Signature, SigningKey, signature::Signer},
        pkcs8::DecodePrivateKey,
    };
    let (app, state) = setup().await;
    let key = qid_crypto::jwk::generate_es256("par-assertion-key").unwrap();
    let mut client = state
        .repo
        .get_client_by_client_id(&"test".into(), "par-client")
        .await
        .unwrap()
        .unwrap();
    client.token_endpoint_auth_method = "private_key_jwt".into();
    client.jwks = serde_json::json!({"keys": [key.public_jwk.clone()]});
    state.repo.update_client(&client).await.unwrap();

    let header = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(br#"{"alg":"ES256"}"#);
    let exp = qid_core::util::now_seconds() + 300;
    let valid_payload = format!(
        r#"{{"iss":"par-client","sub":"par-client","aud":"https://id.example.com","exp":{exp},"jti":"par-duplicate-jwt-valid"}}"#
    );
    // The competing `iss` selects a different client only when a permissive
    // decoder keeps the last member; the strict decoder must refuse both.
    let duplicate_payload = format!(
        r#"{{"iss":"other-client","iss":"par-client","sub":"par-client","aud":"https://id.example.com","exp":{exp},"jti":"par-duplicate-jwt"}}"#
    );
    let signing_key = SigningKey::from_pkcs8_pem(&key.private_pem).unwrap();
    let mut statuses = Vec::new();
    for (i, payload) in [duplicate_payload.as_str(), valid_payload.as_str()]
        .into_iter()
        .enumerate()
    {
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(payload.as_bytes());
        let input = format!("{header}.{encoded}");
        let signature: Signature = signing_key.sign(input.as_bytes());
        let assertion = format!(
            "{input}.{}",
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(signature.to_bytes())
        );
        let body = serde_json::json!({
            "client_id": "par-client",
            "client_assertion": assertion,
            "response_type": "code",
            "redirect_uri": "https://app.example.com/callback",
        });
        let request = Request::builder()
            .method(Method::POST)
            .uri("/oauth2/par")
            .header("Content-Type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        statuses.push(app.clone().oneshot(request).await.unwrap().status());
        assert_eq!(
            statuses[i],
            if i == 0 {
                StatusCode::UNAUTHORIZED
            } else {
                StatusCode::CREATED
            },
            "case {i}"
        );
    }
}

#[tokio::test]
async fn par_rejects_invalid_json_fields() {
    let (app, _) = setup().await;
    let authorization = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode("par-client:secret")
    );
    for body in [
        // Without strict parsing the first client_id is silently dropped.
        r#"{"client_id":"other-client","client_id":"par-client","response_type":"code","redirect_uri":"https://app.example.com/callback"}"#,
        // Without strict parsing the first redirect_uri is silently dropped.
        r#"{"client_id":"par-client","response_type":"code","redirect_uri":"https://attacker.example/callback","redirect_uri":"https://app.example.com/callback"}"#,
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

#[tokio::test]
async fn par_basic_credentials_require_encoded_form_separators() {
    let (app, state) = setup().await;
    let mut client = state
        .repo
        .get_client_by_client_id(&"test".into(), "par-client")
        .await
        .unwrap()
        .unwrap();
    client.id = "id-encoded-client".to_string();
    client.client_id = "encoded+client&=id".to_string();
    client.client_secret_hash = Some(qid_core::util::client_secret_hash("p@ss: w+rd%&="));
    state.repo.create_client(&client).await.unwrap();

    const ENCODED_ID: &str = "encoded%2Bclient%26%3Did";
    const ENCODED_SECRET: &str = "p%40ss%3A+w%2Brd%25%26%3D";
    for (component_id, component_secret, expected) in [
        (ENCODED_ID, ENCODED_SECRET, StatusCode::CREATED),
        (
            "encoded%2Bclient%26=id",
            ENCODED_SECRET,
            StatusCode::UNAUTHORIZED,
        ),
        (
            ENCODED_ID,
            "p%40ss%3A+w%2Brd%25%26=",
            StatusCode::UNAUTHORIZED,
        ),
        (
            "encoded%2Bclient&%3Did",
            ENCODED_SECRET,
            StatusCode::UNAUTHORIZED,
        ),
        (
            ENCODED_ID,
            "p%40ss%3A+w%2Brd%25&%3D",
            StatusCode::UNAUTHORIZED,
        ),
    ] {
        let credentials = base64::engine::general_purpose::STANDARD
            .encode(format!("{component_id}:{component_secret}"));
        let request = Request::builder()
            .method(Method::POST)
            .uri("/oauth2/par")
            .header("Content-Type", "application/json")
            .header("Authorization", format!("bAsIc {credentials}"))
            .body(Body::from(
                r#"{"client_id":"encoded+client&=id","response_type":"code","redirect_uri":"https://app.example.com/callback"}"#,
            ))
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(
            response.status(),
            expected,
            "{component_id}:{component_secret}"
        );
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        if expected == StatusCode::CREATED {
            assert!(
                json["request_uri"]
                    .as_str()
                    .is_some_and(|uri| !uri.is_empty())
            );
        } else {
            assert!(json.get("request_uri").is_none());
        }
    }
}

#[tokio::test]
async fn par_rejects_duplicate_authorization_headers() {
    let (app, _state) = setup().await;
    let valid = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode("par-client:secret")
    );
    let other = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode("par-client:wrong")
    );
    let request = Request::builder()
        .method(Method::POST)
        .uri("/oauth2/par")
        .header("Content-Type", "application/json")
        .header("Authorization", valid)
        .header("Authorization", other)
        .body(Body::from(
            r#"{"client_id":"par-client","response_type":"code","redirect_uri":"https://app.example.com/callback"}"#,
        ))
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let body = String::from_utf8(bytes.to_vec()).unwrap();
    assert!(!body.contains("request_uri"), "issued PAR: {body}");
}
