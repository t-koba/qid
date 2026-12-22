use super::super::evidence::verify_audit_timestamp_evidence;
use super::request_and_verify_timestamp;
use super::*;
use base64::{Engine as _, engine::general_purpose::STANDARD};

const VALID_BUNDLE: &str = include_str!("../../tests/data/rfc3161/valid_bundle.json");
const VALID_TRUSTED_ROOT: &str = include_str!("../../tests/data/rfc3161/valid_trusted_root.json");

#[test]
fn verifies_real_rfc3161_conformance_evidence() {
    let bundle: serde_json::Value =
        serde_json::from_str(VALID_BUNDLE).expect("parse RFC 3161 conformance bundle");
    let token =
        STANDARD
            .decode(
                bundle["verificationMaterial"]["timestampVerificationData"]["rfc3161Timestamps"][0]
                    ["signedTimestamp"]
                    .as_str()
                    .expect("timestamp token"),
            )
            .expect("decode timestamp token");
    let body = STANDARD
        .decode(
            bundle["messageSignature"]["signature"]
                .as_str()
                .expect("timestamped signature"),
        )
        .expect("decode timestamped signature");

    let trusted_root: serde_json::Value =
        serde_json::from_str(VALID_TRUSTED_ROOT).expect("parse RFC 3161 conformance trusted root");
    let certificates = trusted_root["timestampAuthorities"][0]["certChain"]["certificates"]
        .as_array()
        .expect("TSA certificate chain");
    let root = STANDARD
        .decode(
            certificates
                .last()
                .and_then(|certificate| certificate["rawBytes"].as_str())
                .expect("TSA root certificate"),
        )
        .expect("decode TSA root certificate");
    let verified = verify_timestamp_response(
        &token,
        &body,
        VerifyOpts::new().with_root(rustls_pki_types::CertificateDer::from(root.clone())),
    )
    .expect("verify RFC 3161 conformance timestamp");
    let generated_at = u64::try_from(verified.time.as_second()).expect("positive generation time");
    let manifest = AuditEvidenceManifest {
        schema_version: "qid.audit.evidence.v2".to_string(),
        realm_id: Some("conformance".to_string()),
        generated_at,
        event_count: 1,
        first_event_id: None,
        last_event_id: None,
        first_event_hash: None,
        last_event_hash: None,
        body_sha256: hex_sha256(&body),
        body_key: "audit/conformance.jsonl".to_string(),
        timestamp: Some(AuditTimestampEvidence {
            tsa_url: "https://timestamp.example.test".to_string(),
            generated_at,
            token_sha256: hex_sha256(&token),
            token_key: "audit/conformance.timestamp.tsr".to_string(),
        }),
    };

    verify_audit_timestamp_evidence(&manifest, &body, &token, &[root])
        .expect("verify archived RFC 3161 evidence");
}

#[tokio::test]
async fn timestamp_configuration_rejects_insecure_url_before_network_access() {
    let error = request_and_verify_timestamp(
        b"audit evidence",
        &AuditTimestampConfig {
            url: "http://tsa.example.com/timestamp".to_string(),
            trusted_roots_der: vec![vec![1]],
            timeout_seconds: 10,
        },
        "audit.timestamp.tsr".to_string(),
    )
    .await
    .expect_err("insecure TSA URL must fail closed");
    assert!(error.message().contains("https://"));
}

#[tokio::test]
async fn timestamp_configuration_requires_trusted_roots_before_network_access() {
    let error = request_and_verify_timestamp(
        b"audit evidence",
        &AuditTimestampConfig {
            url: "https://tsa.example.com/timestamp".to_string(),
            trusted_roots_der: Vec::new(),
            timeout_seconds: 10,
        },
        "audit.timestamp.tsr".to_string(),
    )
    .await
    .expect_err("missing TSA roots must fail closed");
    assert!(error.message().contains("trusted roots"));
}
