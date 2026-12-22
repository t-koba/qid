use super::super::authzen::authenticate_authzen_adapter;
use super::*;

use super::cache::cache_ttl_state;

pub(super) async fn pep_adapter_state(enabled: bool) -> StateFixture {
    let store = temp_file_repository().await;
    let signer = Arc::new(qid_crypto::LocalSigner::from_secret(
        "test",
        b"test-secret-for-disabled-pep-registrations",
    ));
    let state = Arc::new(
        SharedState::new(
            pep_adapter_config(enabled),
            Arc::new(store.repo.clone()),
            signer,
            serde_json::json!({}),
        )
        .expect("shared state"),
    );
    StateFixture {
        state,
        _repo: store,
    }
}

pub(super) fn bearer_headers(token: &str) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(
        axum::http::header::AUTHORIZATION,
        format!("Bearer {token}")
            .parse()
            .expect("authorization header"),
    );
    headers
}

pub(super) fn sign_pep_adapter_token(
    state: &SharedState<qid_storage::FileRepository>,
    mut extra: HashMap<String, serde_json::Value>,
) -> String {
    let now = qid_core::util::now_seconds();
    extra.insert(
        "realm_id".to_string(),
        serde_json::Value::String("test".to_string()),
    );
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
            jti: Some(format!("pep-adapter-{}", ulid::Ulid::new())),
            extra,
        })
        .expect("adapter token")
}

pub(super) fn pep_adapter_token(state: &SharedState<qid_storage::FileRepository>) -> String {
    sign_pep_adapter_token(state, HashMap::new())
}

pub(super) fn sender_constrained_pep_adapter_token(
    state: &SharedState<qid_storage::FileRepository>,
    cnf: serde_json::Value,
) -> String {
    sign_pep_adapter_token(state, HashMap::from([("cnf".to_string(), cnf)]))
}

#[tokio::test]
pub(super) async fn sender_constrained_adapter_tokens_are_not_accepted_as_plain_bearers() {
    let fixture = cache_ttl_state(authzen_route_config(), "allow").await;
    let state = fixture.state();
    let req = request();

    let pep_headers = bearer_headers(&pep_adapter_token(&state));
    let pep_auth = authenticate_pep_decision_adapter(&pep_headers, &state, &req)
        .expect("unbound token authenticates PEP decisions");
    let authzen_headers = bearer_headers(&pep_adapter_token(&state));
    let authzen_auth = authenticate_authzen_adapter(&authzen_headers, &state)
        .expect("unbound token authenticates AuthZEN");
    assert_eq!(pep_auth.realm_id, "test");
    assert_eq!(authzen_auth.realm_id, "test");

    for cnf in [
        serde_json::json!({"jkt": "thumbprint"}),
        serde_json::json!({"x5t#S256": "thumbprint"}),
    ] {
        let headers = bearer_headers(&sender_constrained_pep_adapter_token(&state, cnf));
        let err = authenticate_pep_decision_adapter(&headers, &state, &req)
            .expect_err("sender-constrained token must not authenticate PEP decisions");
        assert!(
            err.message()
                .contains("invalid PEP registration authentication token"),
            "{err:?}"
        );
        let err = authenticate_authzen_adapter(&headers, &state)
            .expect_err("sender-constrained token must not authenticate AuthZEN");
        assert!(
            err.message()
                .contains("invalid AuthZEN adapter authentication token"),
            "{err:?}"
        );
    }
}

#[tokio::test]
pub(super) async fn a_realm_that_disables_its_registrations_serves_no_pep() {
    let enabled = pep_adapter_state(true).await;
    let enabled_state = enabled.state();
    let token = pep_adapter_token(&enabled_state);
    let mut headers = HeaderMap::new();
    headers.insert(
        axum::http::header::AUTHORIZATION,
        format!("Bearer {token}")
            .parse()
            .expect("authorization header"),
    );
    let req = request();

    let auth = authenticate_pep_decision_adapter(&headers, &enabled_state, &req)
        .expect("the enabled realm serves its registration");
    assert_eq!(auth.realm_id, "test");

    let disabled = pep_adapter_state(false).await;
    let disabled_state = disabled.state();
    let err = authenticate_pep_decision_adapter(&headers, &disabled_state, &req)
        .expect_err("a realm that disables its registrations serves no PEP");
    assert!(
        err.message()
            .contains("invalid PEP registration authentication token")
    );
}
