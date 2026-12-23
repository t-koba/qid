use super::*;
use axum::http::header;

fn risk_adapter_config() -> qid_core::config::QidConfig {
    serde_json::from_value(serde_json::json!({
        "server": {"listen": "127.0.0.1:1", "public_base_url": "https://proxy.example.com"},
        "realms": [{
            "id": "test",
            "issuer": "https://proxy.example.com/realm-test",
            "pep_registrations": {
                "enabled": true,
                "registrations": [{
                    "name": "egress-main",
                    "audience": "urn:qid:pep:test/egress-main",
                    "capabilities": [{"effect": "local_response"}],
                    "decision": {"fail_policy": "deny"}
                }]
            }
        }]
    }))
    .expect("test config must deserialize")
}

fn bearer_headers(token: &str) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::AUTHORIZATION,
        format!("Bearer {token}")
            .parse()
            .expect("authorization header"),
    );
    headers
}

fn sign_risk_adapter_token(
    state: &qid_core::state::SharedState<qid_storage::FileRepository>,
    extra: std::collections::HashMap<String, serde_json::Value>,
) -> String {
    let now = qid_core::util::now_seconds();
    state
        .signer
        .sign(&qid_core::jwt::JwtClaims {
            iss: Some("https://proxy.example.com".to_string()),
            sub: Some("egress-main".to_string()),
            aud: Some(qid_core::jwt::Audience::single(
                "urn:qid:pep:test/egress-main".to_string(),
            )),
            exp: Some((now + 60) as usize),
            nbf: Some((now - 5) as usize),
            iat: Some(now as usize),
            jti: Some(format!("risk-adapter-{}", ulid::Ulid::new())),
            extra,
        })
        .expect("adapter token")
}

#[tokio::test]
async fn duplicate_authorization_fields_fail_closed() {
    let dir = tempfile::tempdir().expect("temp dir");
    let repo = qid_storage::FileRepository::new(
        dir.path().join("store.json").to_str().expect("temp path"),
    )
    .await
    .expect("file repository");
    repo.migrate().await.expect("file repository migration");
    let signer = std::sync::Arc::new(qid_crypto::LocalSigner::from_secret(
        "test",
        b"test-secret-for-duplicate-authorization",
    ));
    let state = qid_core::state::SharedState::new(
        risk_adapter_config(),
        std::sync::Arc::new(repo),
        signer,
        serde_json::json!({}),
    )
    .expect("shared state");

    let token = sign_risk_adapter_token(&state, std::collections::HashMap::new());
    let mut headers = bearer_headers(&token);
    headers.append(
        header::AUTHORIZATION,
        format!("Bearer {token}")
            .parse()
            .expect("duplicate authorization header"),
    );
    let err = authenticate_risk_adapter(&headers, &state)
        .expect_err("duplicate authorization fields must be rejected");
    assert!(
        err.message()
            .contains("multiple authorization headers are not allowed"),
        "{err:?}"
    );
}

#[tokio::test]
async fn risk_adapter_tokens_are_realm_scoped_and_unambiguous() {
    let mut config = risk_adapter_config();
    let mut other_realm = config.realms[0].clone();
    other_realm.id = "other".to_string();
    other_realm.issuer = "https://proxy.example.com/realm-other".to_string();
    config.realms.insert(0, other_realm);

    let dir = tempfile::tempdir().expect("temp dir");
    let repo = qid_storage::FileRepository::new(
        dir.path().join("store.json").to_str().expect("temp path"),
    )
    .await
    .expect("file repository");
    repo.migrate().await.expect("file repository migration");
    let signer = std::sync::Arc::new(qid_crypto::LocalSigner::from_secret(
        "test",
        b"test-secret-for-risk-adapter-realms",
    ));
    let state = qid_core::state::SharedState::new(
        config,
        std::sync::Arc::new(repo),
        signer,
        serde_json::json!({}),
    )
    .expect("shared state");

    let test_token = sign_risk_adapter_token(
        &state,
        std::collections::HashMap::from([("realm_id".to_string(), serde_json::json!("test"))]),
    );
    let auth = authenticate_risk_adapter(&bearer_headers(&test_token), &state)
        .expect("realm-bound token authenticates its realm");
    assert_eq!(auth.realm_id, "test");

    let other_token = sign_risk_adapter_token(
        &state,
        std::collections::HashMap::from([("realm_id".to_string(), serde_json::json!("other"))]),
    );
    let auth = authenticate_risk_adapter(&bearer_headers(&other_token), &state)
        .expect("realm-bound token authenticates the other realm");
    assert_eq!(auth.realm_id, "other");

    let unqualified = sign_risk_adapter_token(&state, std::collections::HashMap::new());
    let err = authenticate_risk_adapter(&bearer_headers(&unqualified), &state)
        .expect_err("ambiguous cross-realm adapter match must fail closed");
    assert!(err.message().contains("ambiguous across realms"), "{err:?}");
}

#[tokio::test]
async fn sender_constrained_tokens_are_not_risk_adapter_credentials() {
    let dir = tempfile::tempdir().expect("temp dir");
    let repo = qid_storage::FileRepository::new(
        dir.path().join("store.json").to_str().expect("temp path"),
    )
    .await
    .expect("file repository");
    repo.migrate().await.expect("file repository migration");
    let signer = std::sync::Arc::new(qid_crypto::LocalSigner::from_secret(
        "test",
        b"test-secret-for-risk-adapter-cnf",
    ));
    let state = qid_core::state::SharedState::new(
        risk_adapter_config(),
        std::sync::Arc::new(repo),
        signer,
        serde_json::json!({}),
    )
    .expect("shared state");

    let headers = bearer_headers(&sign_risk_adapter_token(
        &state,
        std::collections::HashMap::new(),
    ));
    assert!(
        authenticate_risk_adapter(&headers, &state).is_ok(),
        "unbound token authenticates risk evaluation"
    );

    for cnf in [
        serde_json::json!({"jkt": "thumbprint"}),
        serde_json::json!({"x5t#S256": "thumbprint"}),
    ] {
        let headers = bearer_headers(&sign_risk_adapter_token(
            &state,
            std::collections::HashMap::from([("cnf".to_string(), cnf)]),
        ));
        let err = authenticate_risk_adapter(&headers, &state)
            .expect_err("sender-constrained token must not authenticate risk evaluation");
        assert!(
            err.message()
                .contains("invalid risk evaluation adapter token"),
            "{err:?}"
        );
    }
}
