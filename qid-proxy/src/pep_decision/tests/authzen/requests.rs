use super::super::pep::{audit_severity, pep_decision_wire_decision, qid_local_response_payload};
use super::*;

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
