use super::*;

use super::adapter::pep_adapter_token;

/// Build the AuthZEN app for boxcar tests: the shared request-ID layer plus
/// the PEP decision routes, mirroring the single-evaluation tests.
pub(super) fn boxcar_app(state: &Arc<SharedState<qid_storage::FileRepository>>) -> axum::Router {
    pep_decision_routes(
        &state.config.server.paths,
        &state.config.server.public_base_url,
    )
    .layer(axum::middleware::from_fn(
        qid_http::middleware::request_id_layer,
    ))
    .with_state(state.clone())
}

/// POST one AuthZEN body with a fresh adapter credential (registration
/// tokens carry replay protection, so every request signs a new one) and
/// return the status plus the parsed JSON body.
pub(super) async fn post_authzen_body_at(
    app: axum::Router,
    state: &SharedState<qid_storage::FileRepository>,
    uri: &str,
    body: &serde_json::Value,
) -> (axum::http::StatusCode, serde_json::Value) {
    use axum::{
        body::Body,
        http::{Request, header::AUTHORIZATION, header::CONTENT_TYPE},
    };
    use tower::ServiceExt;

    let req = Request::builder()
        .method("POST")
        .uri(uri)
        .header(CONTENT_TYPE, "application/json")
        .header("x-request-id", "req.authzen-boxcar")
        .header(
            AUTHORIZATION,
            format!("Bearer {}", pep_adapter_token(state)),
        )
        .body(Body::from(body.to_string()))
        .unwrap();
    let res = app.oneshot(req).await.unwrap();
    let status = res.status();
    let bytes = axum::body::to_bytes(res.into_body(), 65_536).await.unwrap();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    (status, json)
}

pub(super) fn assert_evaluation_identity(eval: &serde_json::Value) {
    for field in ["decision_id", "policy_id", "reason"] {
        let value = eval["context"][field]
            .as_str()
            .unwrap_or_else(|| panic!("expected {field} to be a string: {eval}"));
        assert!(
            !value.is_empty(),
            "expected {field} to be non-empty: {eval}"
        );
    }
}

mod boxcar;
mod configuration;
mod evaluation;
mod requests;
mod shapes;
