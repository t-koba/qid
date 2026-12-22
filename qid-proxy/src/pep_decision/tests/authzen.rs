use super::super::pep::{audit_severity, pep_decision_wire_decision, qid_local_response_payload};
use super::*;

use super::adapter::pep_adapter_token;
use super::cache::{allow_deny_boxcar_state, cache_ttl_state, state_with_bundle};

#[test]
pub(super) fn quarantine_is_a_deny_at_the_wire_with_a_local_response() {
    assert_eq!(pep_decision_wire_decision(&Decision::Quarantine), "deny");
    assert_eq!(audit_severity(&Decision::Quarantine), "normal");
    let payload = qid_local_response_payload(&Decision::Quarantine, "decision-1");
    assert_eq!(payload["status"], 403);
    assert_eq!(payload["body"]["error"], "quarantine_required");
}

#[test]
pub(super) fn authzen_content_type_requires_a_single_application_json_field() {
    let mut headers = axum::http::HeaderMap::new();
    assert!(require_authzen_json_content_type(&headers).is_err());

    headers.insert(
        axum::http::header::CONTENT_TYPE,
        "text/plain".parse().expect("valid header value"),
    );
    let err = require_authzen_json_content_type(&headers).unwrap_err();
    assert!(err.message().contains("application/json"));

    for value in ["application/json", "application/json; charset=utf-8"] {
        headers.insert(
            axum::http::header::CONTENT_TYPE,
            value.parse().expect("valid header value"),
        );
        require_authzen_json_content_type(&headers).expect("valid AuthZEN content type");
    }

    let mut headers = axum::http::HeaderMap::new();
    for _ in 0..2 {
        headers.append(
            axum::http::header::CONTENT_TYPE,
            "application/json".parse().expect("valid header value"),
        );
    }
    let Err(QidError::BadRequest { message }) = require_authzen_json_content_type(&headers) else {
        panic!("duplicate Content-Type fields must be rejected");
    };
    assert_eq!(
        message,
        "AuthZEN requests require Content-Type: application/json"
    );

    let mut headers = axum::http::HeaderMap::new();
    headers.insert(
        axum::http::header::CONTENT_TYPE,
        axum::http::HeaderValue::from_bytes(&[0xff]).expect("raw header value"),
    );
    assert!(matches!(
        require_authzen_json_content_type(&headers),
        Err(QidError::BadRequest { .. })
    ));
}

#[tokio::test]
pub(super) async fn authzen_evaluation_error_responses() {
    use axum::{
        body::Body,
        http::{Request, StatusCode, header::CONTENT_TYPE},
    };
    use tower::ServiceExt;

    let fixture = cache_ttl_state(authzen_route_config(), "allow").await;
    let state = fixture.state();
    let app = pep_decision_routes(
        &state.config.server.paths,
        &state.config.server.public_base_url,
    )
    .layer(axum::middleware::from_fn(
        qid_http::middleware::request_id_layer,
    ))
    .with_state(state.clone());

    let cases = [
        (
            "non-JSON content type",
            "text/plain",
            r#"{"subject":{"type":"user","id":"alice@example.com"},"action":{"name":"read"},"resource":{"type":"document","id":"doc-1"}}"#,
            "Content-Type",
        ),
        ("empty body", "application/json", "", "not valid JSON"),
        ("malformed JSON", "application/json", "{", "not valid JSON"),
        (
            "missing resource",
            "application/json",
            r#"{"subject":{"type":"user","id":"alice@example.com"},"action":{"name":"read"}}"#,
            "expected shape",
        ),
        (
            "missing action name",
            "application/json",
            r#"{"subject":{"type":"user","id":"alice@example.com"},"action":{},"resource":{"type":"document","id":"doc-1"}}"#,
            "expected shape",
        ),
        (
            "mistyped action name",
            "application/json",
            r#"{"subject":{"type":"user","id":"alice@example.com"},"action":{"name":7},"resource":{"type":"document","id":"doc-1"}}"#,
            "expected shape",
        ),
        (
            "missing subject.type",
            "application/json",
            r#"{"subject":{"id":"alice@example.com"},"action":{"name":"read"},"resource":{"type":"document","id":"doc-1"}}"#,
            "expected shape",
        ),
        (
            "missing subject.id",
            "application/json",
            r#"{"subject":{"type":"user"},"action":{"name":"read"},"resource":{"type":"document","id":"doc-1"}}"#,
            "expected shape",
        ),
        (
            "missing resource.type",
            "application/json",
            r#"{"subject":{"type":"user","id":"alice@example.com"},"action":{"name":"read"},"resource":{"id":"doc-1"}}"#,
            "expected shape",
        ),
        (
            "missing resource.id",
            "application/json",
            r#"{"subject":{"type":"user","id":"alice@example.com"},"action":{"name":"read"},"resource":{"type":"document"}}"#,
            "expected shape",
        ),
        (
            "blank subject.type",
            "application/json",
            r#"{"subject":{"type":"  ","id":"alice@example.com"},"action":{"name":"read"},"resource":{"type":"document","id":"doc-1"}}"#,
            "subject.type",
        ),
        (
            "blank subject.id",
            "application/json",
            r#"{"subject":{"type":"user","id":"  "},"action":{"name":"read"},"resource":{"type":"document","id":"doc-1"}}"#,
            "subject.id",
        ),
        (
            "blank resource.type",
            "application/json",
            r#"{"subject":{"type":"user","id":"alice@example.com"},"action":{"name":"read"},"resource":{"type":"  ","id":"doc-1"}}"#,
            "resource.type",
        ),
        (
            "blank resource.id",
            "application/json",
            r#"{"subject":{"type":"user","id":"alice@example.com"},"action":{"name":"read"},"resource":{"type":"document","id":"  "}}"#,
            "resource.id",
        ),
    ];

    for (case, content_type, body, fragment) in cases {
        let req = Request::builder()
            .method("POST")
            .uri("/access/v1/evaluation")
            .header(CONTENT_TYPE, content_type)
            .header("x-request-id", "req.authzen-errors")
            .header(
                axum::http::header::AUTHORIZATION,
                format!("Bearer {}", pep_adapter_token(&state)),
            )
            .body(Body::from(body))
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST, "{case}");
        assert_eq!(
            res.headers()
                .get(CONTENT_TYPE)
                .and_then(|value| value.to_str().ok()),
            Some("application/json"),
            "{case}"
        );
        assert_eq!(
            res.headers()
                .get("x-request-id")
                .and_then(|value| value.to_str().ok()),
            Some("req.authzen-errors"),
            "{case}"
        );
        let body = axum::body::to_bytes(res.into_body(), 16_384).await.unwrap();
        let error: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let message = error
            .get("error")
            .and_then(|value| value.as_str())
            .unwrap_or_else(|| panic!("{case}: expected an error string: {error}"));
        assert!(
            message.contains(fragment),
            "{case}: unexpected error: {message}"
        );
    }
}

#[tokio::test]
pub(super) async fn authzen_evaluation_returns_a_permit_with_decision_identity() {
    use axum::{
        body::Body,
        http::{Request, StatusCode, header::AUTHORIZATION, header::CONTENT_TYPE},
    };
    use tower::ServiceExt;

    let fixture = cache_ttl_state(authzen_route_config(), "allow").await;
    let state = fixture.state();
    let app = boxcar_app(&state);
    let body = serde_json::json!({
        "subject": {
            "type": "user",
            "id": "alice@example.com",
            "properties": {"groups": ["finance", "engineering"]}
        },
        "action": {"name": "document.read"},
        "resource": {
            "type": "document",
            "id": "finance.example.com",
            "properties": {"host": "finance.example.com"}
        }
    })
    .to_string();
    let req = Request::builder()
        .method("POST")
        .uri("/access/v1/evaluation")
        .header(CONTENT_TYPE, "application/json")
        .header("x-request-id", "req+authzen/success")
        .header(
            AUTHORIZATION,
            format!("Bearer {}", pep_adapter_token(&state)),
        )
        .body(Body::from(body))
        .unwrap();
    let res = app.oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(
        res.headers()
            .get("x-request-id")
            .and_then(|value| value.to_str().ok()),
        Some("req+authzen/success")
    );
    let bytes = axum::body::to_bytes(res.into_body(), 16_384).await.unwrap();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(json["decision"], true, "{json}");
    assert_evaluation_identity(&json);
}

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

pub(super) async fn post_authzen_boxcar(
    app: axum::Router,
    state: &SharedState<qid_storage::FileRepository>,
    body: &serde_json::Value,
) -> (axum::http::StatusCode, serde_json::Value) {
    post_authzen_body_at(app, state, "/access/v1/evaluations", body).await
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

#[tokio::test]
pub(super) async fn authzen_boxcar_execute_all_applies_defaults_and_overrides() {
    use axum::http::StatusCode;

    let fixture = allow_deny_boxcar_state().await;
    let state = fixture.state();
    let body = serde_json::json!({
        "subject": {"type": "user", "id": "alice@example.com"},
        "action": {"name": "document.read"},
        "resource": {"type": "document", "id": "doc-1"},
        "options": {"future_option": true},
        "evaluations": [
            {},
            {"action": {"name": "document.deny"}},
            {"subject": {"type": "user", "id": "bob@example.com"},
             "resource": {"type": "document", "id": "doc-2"}}
        ]
    });
    let (status, json) = post_authzen_boxcar(boxcar_app(&state), &state, &body).await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert!(
        json.get("decision").is_none(),
        "boxcar omits the top-level single-evaluation decision: {json}"
    );
    let evaluations = json["evaluations"]
        .as_array()
        .unwrap_or_else(|| panic!("expected evaluations array: {json}"));
    assert_eq!(evaluations.len(), 3, "{json}");
    assert_eq!(evaluations[0]["decision"], true);
    assert_eq!(evaluations[1]["decision"], false);
    assert_eq!(evaluations[2]["decision"], true);
    assert_eq!(evaluations[1]["context"]["reason"], "deny");
    for eval in evaluations {
        assert_evaluation_identity(eval);
        assert!(eval["context"].get("code").is_none(), "{eval}");
        assert!(eval["context"].get("error").is_none(), "{eval}");
    }
}

#[tokio::test]
pub(super) async fn authzen_boxcar_semantics_truncate_on_the_decisive_result() {
    use axum::http::StatusCode;

    let fixture = allow_deny_boxcar_state().await;
    let state = fixture.state();

    let body = serde_json::json!({
        "subject": {"type": "user", "id": "alice@example.com"},
        "action": {"name": "document.read"},
        "resource": {"type": "document", "id": "doc-1"},
        "options": {"evaluations_semantic": "deny_on_first_deny"},
        "evaluations": [
            {},
            {"action": {"name": "document.deny"}},
            {}
        ]
    });
    let (status, json) = post_authzen_boxcar(boxcar_app(&state), &state, &body).await;
    assert_eq!(status, StatusCode::OK, "{json}");
    let evaluations = json["evaluations"]
        .as_array()
        .unwrap_or_else(|| panic!("expected evaluations array: {json}"));
    assert_eq!(evaluations.len(), 2, "{json}");
    assert_eq!(evaluations[0]["decision"], true);
    assert_eq!(evaluations[1]["decision"], false);
    assert_eq!(evaluations[1]["context"]["code"], "200");
    assert_eq!(evaluations[1]["context"]["reason"], "deny_on_first_deny");

    let body = serde_json::json!({
        "subject": {"type": "user", "id": "alice@example.com"},
        "action": {"name": "document.read"},
        "resource": {"type": "document", "id": "doc-1"},
        "options": {"evaluations_semantic": "permit_on_first_permit"},
        "evaluations": [
            {"action": {"name": "document.deny"}},
            {},
            {"action": {"name": "document.deny"}}
        ]
    });
    let (status, json) = post_authzen_boxcar(boxcar_app(&state), &state, &body).await;
    assert_eq!(status, StatusCode::OK, "{json}");
    let evaluations = json["evaluations"]
        .as_array()
        .unwrap_or_else(|| panic!("expected evaluations array: {json}"));
    assert_eq!(evaluations.len(), 2, "{json}");
    assert_eq!(evaluations[0]["decision"], false);
    assert_eq!(evaluations[0]["context"]["reason"], "deny");
    assert!(evaluations[0]["context"].get("code").is_none());
    assert_eq!(evaluations[1]["decision"], true);
}

#[tokio::test]
pub(super) async fn authzen_boxcar_per_item_errors_keep_siblings_and_return_200() {
    use axum::http::StatusCode;

    fn assert_error_then_permit(json: &serde_json::Value, fragment: &str) {
        let evaluations = json["evaluations"]
            .as_array()
            .unwrap_or_else(|| panic!("expected evaluations array: {json}"));
        assert_eq!(evaluations.len(), 2, "{json}");
        let error = &evaluations[0];
        assert_eq!(error["decision"], false, "{json}");
        assert_eq!(error["context"]["reason"], "error", "{json}");
        assert_eq!(error["context"]["decision_id"], "", "{json}");
        assert_eq!(error["context"]["policy_id"], "", "{json}");
        assert_eq!(error["context"]["error"]["status"], 400, "{json}");
        let message = error["context"]["error"]["message"]
            .as_str()
            .unwrap_or_else(|| panic!("expected error message: {json}"));
        assert!(message.contains(fragment), "{json}");
        assert_eq!(evaluations[1]["decision"], true, "{json}");
        assert_evaluation_identity(&evaluations[1]);
    }

    let fixture = allow_deny_boxcar_state().await;
    let state = fixture.state();

    // No top-level subject: the first item inherits nothing and fails
    // per-item, while the second supplies its own subject and evaluates.
    let body = serde_json::json!({
        "action": {"name": "document.read"},
        "resource": {"type": "document", "id": "doc-1"},
        "evaluations": [
            {},
            {"subject": {"type": "user", "id": "bob@example.com"}}
        ]
    });
    let (status, json) = post_authzen_boxcar(boxcar_app(&state), &state, &body).await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_error_then_permit(&json, "subject");

    // First item mistypes the action name so item deserialization fails;
    // the valid sibling (with an ignored unknown member per §10) still
    // evaluates under the default `execute_all` semantic.
    let body = serde_json::json!({
        "subject": {"type": "user", "id": "alice@example.com"},
        "action": {"name": "document.read"},
        "resource": {"type": "document", "id": "doc-1"},
        "evaluations": [
            {"action": {"name": 42}},
            {"unknown_future_member": true}
        ]
    });
    let (status, json) = post_authzen_boxcar(boxcar_app(&state), &state, &body).await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_error_then_permit(&json, "expected shape");
}

#[tokio::test]
pub(super) async fn authzen_boxcar_rejects_invalid_requests() {
    use axum::http::StatusCode;

    let fixture = allow_deny_boxcar_state().await;
    let state = fixture.state();
    let body = serde_json::json!({
        "subject": {"type": "user", "id": "alice@example.com"},
        "action": {"name": "document.read"},
        "resource": {"type": "document", "id": "doc-1"},
        "evaluations": {"action": {"name": "document.read"}}
    });
    let (status, json) = post_authzen_boxcar(boxcar_app(&state), &state, &body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
    assert!(
        json["error"]
            .as_str()
            .unwrap_or_default()
            .contains("expected shape"),
        "{json}"
    );

    let body = serde_json::json!({
        "subject": {"type": "user", "id": "alice@example.com"},
        "action": {"name": "document.read"},
        "resource": {"type": "document", "id": "doc-1"},
        "options": {"evaluations_semantic": "stop_at_first_deny"},
        "evaluations": [{}]
    });
    let (status, json) = post_authzen_boxcar(boxcar_app(&state), &state, &body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
    assert!(
        json["error"]
            .as_str()
            .unwrap_or_default()
            .contains("evaluations_semantic"),
        "{json}"
    );

    let mut config = authzen_route_config();
    config.server.paths.authzen_evaluations_max = 2;
    let fixture = state_with_bundle(
        config,
        serde_json::json!({"version": "1", "default_decision": "allow", "rules": []}),
    )
    .await;
    let state = fixture.state();
    let body = serde_json::json!({
        "subject": {"type": "user", "id": "alice@example.com"},
        "action": {"name": "document.read"},
        "resource": {"type": "document", "id": "doc-1"},
        "evaluations": [{}, {}, {}]
    });
    let (status, json) = post_authzen_boxcar(boxcar_app(&state), &state, &body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
    let message = json["error"]
        .as_str()
        .unwrap_or_else(|| panic!("expected error string: {json}"));
    assert!(message.contains('2'), "{json}");
    assert!(message.contains("must not exceed"), "{json}");
}

#[tokio::test]
pub(super) async fn authzen_endpoints_reject_each_others_request_shape() {
    use axum::http::StatusCode;

    let fixture = allow_deny_boxcar_state().await;
    let state = fixture.state();
    let app = boxcar_app(&state);
    // A non-empty boxcar belongs to the plural endpoint.
    let body = serde_json::json!({
        "subject": {"type": "user", "id": "alice@example.com"},
        "action": {"name": "document.read"},
        "resource": {"type": "document", "id": "doc-1"},
        "evaluations": [{}]
    });
    let (status, json) =
        post_authzen_body_at(app.clone(), &state, "/access/v1/evaluation", &body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
    let message = json["error"]
        .as_str()
        .unwrap_or_else(|| panic!("expected error string: {json}"));
    assert!(message.contains("evaluations"), "{json}");
    // §7.1: an absent or empty evaluations array on the plural endpoint is the
    // single request, answered with the single decision shape.
    for evaluations in [None, Some(serde_json::json!([]))] {
        let mut body = serde_json::json!({
            "subject": {"type": "user", "id": "alice@example.com"},
            "action": {"name": "document.read"},
            "resource": {"type": "document", "id": "doc-1"}
        });
        if let Some(evaluations) = evaluations {
            body["evaluations"] = evaluations;
        }
        let (status, json) =
            post_authzen_body_at(app.clone(), &state, "/access/v1/evaluations", &body).await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(json["decision"], true, "{json}");
        assert!(json["evaluations"].is_null(), "{json}");
        // The singular endpoint ignores an empty evaluations array.
        let (status, json) =
            post_authzen_body_at(app.clone(), &state, "/access/v1/evaluation", &body).await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(json["decision"], true, "{json}");
    }
}

#[tokio::test]
pub(super) async fn authzen_configuration_serves_pdp_metadata_without_auth() {
    use axum::{
        body::Body,
        http::{Request, StatusCode},
    };
    use tower::ServiceExt;

    // No Authorization header: §9 metadata is public discovery-style, like
    // OIDC discovery. The base URL is served verbatim, while endpoint
    // concatenation trims its trailing slash.
    for base in ["https://proxy.example.com", "https://example.com/"] {
        let mut config = authzen_route_config();
        config.server.public_base_url = base.to_string();
        let fixture = cache_ttl_state(config, "allow").await;
        let state = fixture.state();
        let app = boxcar_app(&state);
        let req = Request::builder()
            .method("GET")
            .uri("/.well-known/authzen-configuration")
            .body(Body::empty())
            .unwrap();
        let res = app.oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK, "{base}");
        let bytes = axum::body::to_bytes(res.into_body(), 16_384).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let obj = json.as_object().expect("metadata must be a JSON object");
        assert_eq!(
            obj.keys()
                .map(String::as_str)
                .collect::<std::collections::HashSet<_>>(),
            [
                "policy_decision_point",
                "access_evaluation_endpoint",
                "access_evaluations_endpoint",
                "search_subject_endpoint",
                "search_resource_endpoint",
                "search_action_endpoint"
            ]
            .into_iter()
            .collect::<std::collections::HashSet<_>>(),
            "{json}"
        );
        // §9.2.3: the identifier is identical to the configured base, slash kept.
        assert_eq!(
            json["policy_decision_point"],
            serde_json::json!(base),
            "{base}"
        );
        let trimmed = base.trim_end_matches('/');
        for (key, path) in [
            (
                "access_evaluation_endpoint",
                &state.config.server.paths.authzen_evaluation,
            ),
            (
                "access_evaluations_endpoint",
                &state.config.server.paths.authzen_evaluations,
            ),
            (
                "search_subject_endpoint",
                &state.config.server.paths.authzen_search_subject,
            ),
            (
                "search_resource_endpoint",
                &state.config.server.paths.authzen_search_resource,
            ),
            (
                "search_action_endpoint",
                &state.config.server.paths.authzen_search_action,
            ),
        ] {
            assert_eq!(
                json[key],
                serde_json::json!(format!("{trimmed}{path}")),
                "{key} {base}"
            );
        }
    }
}

#[tokio::test]
pub(super) async fn authzen_configuration_discovery_follows_the_configured_paths() {
    use axum::{
        body::Body,
        http::{Request, StatusCode},
    };
    use tower::ServiceExt;

    let cases = [
        (
            "/.well-known/custom-authzen",
            "https://proxy.example.com",
            vec![
                "/.well-known/custom-authzen",
                "/.well-known/custom-authzen/",
            ],
            vec!["/.well-known/custom-authzen/tenant"],
        ),
        (
            "/.well-known/custom-authzen/",
            "https://proxy.example.com",
            vec![
                "/.well-known/custom-authzen",
                "/.well-known/custom-authzen/",
            ],
            vec!["/.well-known/custom-authzen/tenant"],
        ),
        (
            "/.well-known/authzen-configuration",
            "https://example.com/tenant",
            vec![
                "/.well-known/authzen-configuration/tenant",
                "/.well-known/authzen-configuration/tenant/",
            ],
            vec![
                "/.well-known/authzen-configuration",
                "/.well-known/authzen-configuration/other",
            ],
        ),
    ];
    for (well_known, base, served, not_found) in cases {
        let mut config = authzen_route_config();
        config.server.paths.well_known_authzen_configuration = well_known.to_string();
        config.server.public_base_url = base.to_string();
        let fixture = state_with_bundle(
            config,
            serde_json::json!({"version": "1", "default_decision": "allow", "rules": []}),
        )
        .await;
        let state = fixture.state();
        let app = boxcar_app(&state);
        for uri in served {
            let req = Request::builder()
                .method("GET")
                .uri(uri)
                .body(Body::empty())
                .unwrap();
            let res = app.clone().oneshot(req).await.unwrap();
            assert_eq!(res.status(), StatusCode::OK, "{uri}");
            let bytes = axum::body::to_bytes(res.into_body(), 16_384).await.unwrap();
            let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(
                json["policy_decision_point"],
                serde_json::json!(base),
                "{uri}"
            );
        }
        for uri in not_found {
            let req = Request::builder()
                .method("GET")
                .uri(uri)
                .body(Body::empty())
                .unwrap();
            let res = app.clone().oneshot(req).await.unwrap();
            assert_eq!(res.status(), StatusCode::NOT_FOUND, "{uri}");
        }
    }
}

#[test]
fn authzen_configuration_trimmed_collision_rejected_by_config_validation() {
    // seq839: a trimmed collision (jwks=/custom with wk=/custom/ and the
    // reversed pairing) must fail config load before the assembled router is
    // built, so pep_decision_routes never sees duplicate exact GET routes.
    for (jwks, well_known) in [("/custom", "/custom/"), ("/custom/", "/custom")] {
        let mut config = authzen_route_config();
        config.server.paths.jwks = jwks.to_string();
        config.server.paths.well_known_authzen_configuration = well_known.to_string();
        let err = config.validate().expect_err("trimmed collision must fail");
        assert!(err.message().contains("collision"), "{err}");
        assert!(
            err.message().contains("well_known_authzen_configuration"),
            "{err}"
        );
        assert!(err.message().contains("jwks"), "{err}");
    }
}
