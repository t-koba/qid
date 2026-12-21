use super::*;
use axum::{
    Router,
    body::Body,
    http::{Method, Request},
};
use http_body_util::BodyExt;
use qid_core::{
    tenant::{RealmId, TenantId},
    test_helpers,
};
use qid_crypto::LocalSigner;
use qid_storage::{FileRepository, RealmRepository};
use std::path::PathBuf;
use tower::ServiceExt;

struct TestDirectory(PathBuf);

impl TestDirectory {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("qid-spnego-route-{}", ulid::Ulid::new()));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

async fn test_app(
    federation_enabled: bool,
    providers: serde_json::Value,
) -> (Router, TestDirectory) {
    let directory = TestDirectory::new();
    let repo = Arc::new(
        FileRepository::new(directory.0.join("store.json").to_str().unwrap())
            .await
            .unwrap(),
    );
    repo.migrate().await.unwrap();
    repo.create_realm(
        &TenantId::from("tenant-1"),
        &RealmId::from("test"),
        "https://id.example.com",
        Some("Test Realm"),
    )
    .await
    .unwrap();
    let mut config = test_helpers::test_config();
    let federation = &mut config.realms[0].protocols.federation;
    federation.enabled = federation_enabled;
    federation.inbound_providers = serde_json::from_value(providers).unwrap();
    let state = Arc::new(
        SharedState::new(
            config,
            repo,
            Arc::new(LocalSigner::from_secret(
                "spnego-route-test",
                b"test-secret",
            )),
            serde_json::json!({}),
        )
        .unwrap(),
    );
    (
        super::super::federation_routes::<FileRepository>().with_state(state),
        directory,
    )
}

fn kerberos_providers(keytab_path: &str) -> serde_json::Value {
    serde_json::json!([{
        "id": "corp-kerberos",
        "kind": "kerberos_spnego",
        "issuer": "https://id.example.com/kerberos",
        "enabled": true,
        "jit_provisioning": true,
        "account_linking": true,
        "claim_mappings": [
            { "source": "principal", "target": "display_name", "required": false }
        ],
        "kerberos_spnego": {
            "realm": "QID.MIT.TEST",
            "service_principal": "HTTP/qid.example@QID.MIT.TEST",
            "keytab_path": keytab_path
        }
    }])
}

fn oidc_providers() -> serde_json::Value {
    serde_json::json!([{
        "id": "corp-oidc",
        "kind": "oidc",
        "issuer": "https://provider.example.com",
        "enabled": true
    }])
}

async fn post(
    app: &Router,
    uri: &str,
    authorization: Option<&str>,
) -> (StatusCode, HeaderMap, String) {
    let mut builder = Request::builder().method(Method::POST).uri(uri);
    if let Some(value) = authorization {
        builder = builder.header(AUTHORIZATION, value);
    }
    let response = app
        .clone()
        .oneshot(builder.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    (status, headers, String::from_utf8(body.to_vec()).unwrap())
}

fn error(body: &str) -> String {
    serde_json::from_str::<serde_json::Value>(body).unwrap()["error"]
        .as_str()
        .unwrap()
        .to_string()
}

#[test]
fn success_reply_is_standard_base64_and_omitted_when_absent() {
    let body = Json(serde_json::json!({ "status": "linked" })).into_response();
    let with_reply = with_mutual_reply(body, Some(vec![0x01, 0x02, 0x03]));
    assert_eq!(with_reply.headers()[WWW_AUTHENTICATE], "Negotiate AQID");
    assert_eq!(with_reply.status(), StatusCode::OK);

    let without_reply = with_mutual_reply(
        Json(serde_json::json!({ "status": "linked" })).into_response(),
        None,
    );
    assert!(!without_reply.headers().contains_key(WWW_AUTHENTICATE));
}

#[tokio::test]
async fn negotiate_route_challenges_missing_wrong_and_invalid_credentials() {
    let (app, _dir) = test_app(true, kerberos_providers("/nonexistent/absent.keytab")).await;
    let uri = "/federation/test/spnego/negotiate";
    for (authorization, expected) in [
        (None, "negotiate_required"),
        (Some("Basic dXNlcjpwYXNz"), "negotiate_required"),
        (Some("Negotiate "), "negotiate_required"),
        (Some("negOtiate !!!not-base64"), "invalid_token"),
    ] {
        let (status, headers, body) = post(&app, uri, authorization).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(headers[WWW_AUTHENTICATE], "Negotiate");
        assert_eq!(error(&body), expected);
    }
}

#[tokio::test]
async fn negotiate_route_rejects_duplicate_headers_and_oversized_tokens() {
    let (app, _dir) = test_app(true, kerberos_providers("/nonexistent/absent.keytab")).await;
    let request = Request::builder()
        .method(Method::POST)
        .uri("/federation/test/spnego/negotiate")
        .header(AUTHORIZATION, "Negotiate b2s")
        .header(AUTHORIZATION, "Negotiate b2s")
        .body(Body::empty())
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(response.headers()[WWW_AUTHENTICATE], "Negotiate");
    let body = response.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(
        error(std::str::from_utf8(&body).unwrap()),
        "negotiate_required"
    );

    let size = qid_core::config::DEFAULT_KERBEROS_NEGOTIATE_TOKEN_MAX_BYTES + 1;
    let oversized = NEGOTIATE_BASE64.encode(vec![0; size as usize]);
    let (status, headers, body) = post(
        &app,
        "/federation/test/spnego/negotiate",
        Some(&format!("Negotiate {oversized}")),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(headers[WWW_AUTHENTICATE], "Negotiate");
    assert_eq!(error(&body), "invalid_token");

    let mut providers = kerberos_providers("/nonexistent/absent.keytab");
    providers[0]["kerberos_spnego"]["negotiate_token_max_bytes"] = size.into();
    let (app, _dir) = test_app(true, providers).await;
    let (_, _, body) = post(
        &app,
        "/federation/test/spnego/negotiate",
        Some(&format!("Negotiate {oversized}")),
    )
    .await;
    // The token now reaches the acceptor, which has no keytab.
    assert_eq!(error(&body), "ticket_rejected");
}

#[tokio::test]
async fn negotiate_route_rejects_unknown_realm_and_disabled_federation() {
    let (app, _dir) = test_app(true, kerberos_providers("/nonexistent/absent.keytab")).await;
    let (status, _, body) = post(
        &app,
        "/federation/unknown/spnego/negotiate",
        Some("Negotiate b2s"),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(error(&body), "realm_not_found");

    let (app, _dir) = test_app(false, kerberos_providers("/nonexistent/absent.keytab")).await;
    let (status, _, body) = post(
        &app,
        "/federation/test/spnego/negotiate",
        Some("Negotiate b2s"),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(error(&body), "federation_disabled");
}

#[tokio::test]
async fn negotiate_route_requires_an_unambiguous_kerberos_provider() {
    let uri = "/federation/test/spnego/negotiate";
    for providers in [oidc_providers(), serde_json::json!([])] {
        let (app, _dir) = test_app(true, providers).await;
        let (status, _, body) = post(&app, uri, Some("Negotiate b2s")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(error(&body), "provider_not_found");
    }

    let mut two = serde_json::from_value::<Vec<serde_json::Value>>(kerberos_providers(
        "/nonexistent/absent.keytab",
    ))
    .unwrap();
    let mut second = two[0].clone();
    second["id"] = serde_json::json!("other-kerberos");
    two.push(second);
    let (app, _dir) = test_app(true, serde_json::json!(two)).await;
    let (status, _, body) = post(&app, uri, Some("Negotiate b2s")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(error(&body), "ambiguous_provider");

    let (status, _, body) = post(
        &app,
        "/federation/test/spnego/negotiate?idp=unknown",
        Some("Negotiate b2s"),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(error(&body), "provider_not_found");
}

#[tokio::test]
async fn negotiate_route_rejects_invalid_tickets_without_leaking_configuration() {
    let marker = format!("qid-secret-keytab-marker-{}", ulid::Ulid::new());
    let keytab_path = format!("/nonexistent/{marker}.keytab");
    let (app, _dir) = test_app(true, kerberos_providers(&keytab_path)).await;
    let token_bytes = [0xa5u8; 32];
    let token = NEGOTIATE_BASE64.encode(token_bytes);
    for encoded in [token.clone(), token.trim_end_matches('=').to_string()] {
        let (status, headers, body) = post(
            &app,
            "/federation/test/spnego/negotiate?idp=corp-kerberos",
            Some(&format!("Negotiate {encoded}")),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(headers[WWW_AUTHENTICATE], "Negotiate");
        assert_eq!(error(&body), "ticket_rejected");
        assert!(!body.contains(&keytab_path), "keytab path leaked");
        assert!(!body.contains(&marker), "key reference leaked");
        assert!(!body.contains(&encoded), "token leaked");
        assert!(!body.contains("a5a5"), "key-shaped bytes leaked");
    }
}
