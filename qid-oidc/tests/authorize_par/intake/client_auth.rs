//! Client authentication at the pushed authorization endpoint.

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
            Some(serde_json::json!("https://id.example.com")),
            StatusCode::CREATED,
        ),
        (
            "jwt-client",
            Some(serde_json::json!(["https://id.example.com"])),
            StatusCode::CREATED,
        ),
        (
            "jwt-client",
            Some(serde_json::json!("https://id.example.com/oauth2/par")),
            StatusCode::UNAUTHORIZED,
        ),
        (
            "jwt-client",
            Some(serde_json::json!([
                "https://id.example.com",
                "https://attacker.example"
            ])),
            StatusCode::UNAUTHORIZED,
        ),
        (
            "jwt-client",
            Some(serde_json::json!([
                "https://id.example.com",
                "https://id.example.com"
            ])),
            StatusCode::UNAUTHORIZED,
        ),
        (
            "other-jwt-client",
            Some(serde_json::json!("https://id.example.com")),
            StatusCode::UNAUTHORIZED,
        ),
        (
            "other-jwt-client",
            Some(serde_json::json!("https://other.example.com/realm/")),
            StatusCode::CREATED,
        ),
        (
            "other-jwt-client",
            Some(serde_json::json!("https://other.example.com/realm")),
            StatusCode::UNAUTHORIZED,
        ),
        (
            "jwt-client",
            Some(serde_json::json!("https://id.example.com/oauth2/token")),
            StatusCode::UNAUTHORIZED,
        ),
        ("jwt-client", None, StatusCode::UNAUTHORIZED),
    ]
    .into_iter()
    .enumerate()
    {
        let header = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(br#"{"alg":"ES256"}"#);
        let mut payload = serde_json::json!({"iss":client_id,"sub":client_id,"exp":qid_core::util::now_seconds()+300,"jti":format!("par-aud-{i}")});
        if let Some(aud) = aud {
            payload["aud"] = aud;
        }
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
            "code_challenge": qid_core::util::sha256_base64url(crate::PKCE_VERIFIER),
            "code_challenge_method": "S256",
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
            "code_challenge": qid_core::util::sha256_base64url(crate::PKCE_VERIFIER),
            "code_challenge_method": "S256",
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
                r#"{"client_id":"encoded+client&=id","response_type":"code","code_challenge":"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM","code_challenge_method":"S256","redirect_uri":"https://app.example.com/callback"}"#,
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
            r#"{"client_id":"par-client","response_type":"code","code_challenge":"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM","code_challenge_method":"S256","redirect_uri":"https://app.example.com/callback"}"#,
        ))
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let body = String::from_utf8(bytes.to_vec()).unwrap();
    assert!(!body.contains("request_uri"), "issued PAR: {body}");
}
