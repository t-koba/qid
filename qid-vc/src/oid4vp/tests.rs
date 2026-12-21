use super::*;
use base64::{Engine, engine::general_purpose::STANDARD};
use qid_core::jwt::decode_jwt_json_part;

fn test_signer() -> qid_crypto::LocalSigner {
    let key = qid_crypto::jwk::generate_es256("verifier").expect("key");
    qid_crypto::LocalSigner::from_ec_pem("verifier", key.private_pem.as_bytes()).expect("signer")
}

fn test_x5c() -> Vec<String> {
    vec![
        STANDARD.encode(b"verifier-cert-der-1"),
        STANDARD.encode(b"ca-cert-der-2"),
    ]
}

fn test_params<'a>(requested: &'a [String], x5c: &'a [String]) -> Oid4VpRequestParams<'a> {
    Oid4VpRequestParams {
        vct: "https://id.example.com/vc/v1/types/qid_identity/v1",
        client_id: "x509_san_dns:verifier.example.com",
        response_uri: "https://verifier.example.com/direct_post",
        state: "state-123",
        nonce: "nonce-456",
        client_metadata: serde_json::json!({"vp_formats_supported": {"dc+sd-jwt": {"sd-jwt_alg_values": ["ES256"], "kb-jwt_alg_values": ["ES256"]}}}),
        requested_claims: requested,
        iat: 1_700_000_000,
        exp: 1_700_000_600,
        x5c,
    }
}

fn header_and_payload(token: &str) -> (serde_json::Value, serde_json::Value) {
    let parts: Vec<&str> = token.split('.').collect();
    assert_eq!(parts.len(), 3, "request object must be compact JWS");
    let header = decode_jwt_json_part(parts[0]).expect("header decodes");
    let payload = decode_jwt_json_part(parts[1]).expect("payload decodes");
    (header, payload)
}

#[test]
fn dcql_requests_exactly_the_requested_claims() {
    // Email-only asks only for email: no implicit `sub`.
    let query = build_dcql_query(
        "https://id.example.com/vc/v1/types/qid_identity/v1",
        &[String::from("email")],
    )
    .unwrap();
    assert_eq!(query.credentials.len(), 1);
    let cred = &query.credentials[0];
    assert_eq!(cred.format, "dc+sd-jwt");
    assert_eq!(
        cred.meta.vct_values,
        vec!["https://id.example.com/vc/v1/types/qid_identity/v1".to_string()]
    );
    assert!(cred.require_cryptographic_holder_binding);
    assert_eq!(cred.claims.len(), 1, "email-only must ask only for email");
    assert_eq!(cred.claims[0].id, "email");
    assert_eq!(cred.claims[0].path, vec!["email".to_string()]);
    assert!(
        !cred.claims.iter().any(|c| c.id == "sub"),
        "unrequested sub must not be added"
    );
    // Explicit `sub` is preserved in caller order with no duplication.
    let query = build_dcql_query(
        "https://id.example.com/vct",
        &[String::from("email"), String::from("sub")],
    )
    .unwrap();
    let ids: Vec<&str> = query.credentials[0]
        .claims
        .iter()
        .map(|c| c.id.as_str())
        .collect();
    assert_eq!(ids, vec!["email", "sub"]);
    for c in &query.credentials[0].claims {
        assert_eq!(c.path, vec![c.id.clone()]);
    }
}

#[test]
fn all_supported_claims_accepted() {
    let query = build_dcql_query(
        "https://id.example.com/vct",
        &[
            String::from("sub"),
            String::from("email"),
            String::from("name"),
        ],
    )
    .unwrap();
    assert_eq!(query.credentials[0].claims.len(), 3);
}

#[test]
fn rejects_unsupported_duplicate_and_empty_claim_inputs() {
    let empty: Vec<String> = vec![];
    assert!(build_dcql_query("https://id.example.com/vct", &empty).is_err());
    assert!(build_dcql_query("https://id.example.com/vct", &[String::from("age")]).is_err());
    assert!(build_dcql_query("https://id.example.com/vct", &[String::from("")]).is_err());
    assert!(
        build_dcql_query(
            "https://id.example.com/vct",
            &[String::from("email"), String::from("email")]
        )
        .is_err()
    );
    assert!(build_dcql_query("", &[String::from("sub")]).is_err());
    assert!(build_dcql_query("   ", &[String::from("sub")]).is_err());
}

#[test]
fn rejects_malformed_request_inputs() {
    let signer = test_signer();
    let x5c = test_x5c();
    let requested = vec![String::from("email")];
    // Bad client_id: prefix, DNS malformations, scheme/port/path extras.
    for client_id in [
        "https://verifier.example.com",
        "x509_san_dns:",
        "x509_san_dns:bad host",
        "",
        "x509_san_dns:https://verifier.example.com",
        "x509_san_dns:verifier.example.com:8443",
        "x509_san_dns:verifier.example.com/path",
        "x509_san_dns:verifier.example.com?x=1",
        "x509_san_dns:verifier.example.com#frag",
        "x509_san_dns:user@verifier.example.com",
        "x509_san_dns:-bad.example.com",
        "x509_san_dns:bad-.example.com",
        "x509_san_dns:bad..example.com",
        "x509_san_dns:.example.com",
        "x509_san_dns:example.com.",
        "x509_san_dns:exa_mple.com",
        "x509_san_dns:192.168.1.1",
    ] {
        let mut params = test_params(&requested, &x5c);
        params.client_id = client_id;
        assert!(
            build_oid4vp_request_object(&signer, &params).is_err(),
            "client_id must be rejected: {client_id:?}"
        );
    }
    // Non-HTTPS, userinfo and fragment response_uri values.
    for response_uri in [
        "http://verifier.example.com/direct_post",
        "https://user@verifier.example.com/direct_post",
        "https://user:pass@verifier.example.com/direct_post",
        "https://other.example.com/direct_post",
        "https://verifier.example.com/direct_post#frag",
        "https://verifier.example.com/direct_post#",
    ] {
        let mut params = test_params(&requested, &x5c);
        params.response_uri = response_uri;
        assert!(
            build_oid4vp_request_object(&signer, &params).is_err(),
            "response_uri must be rejected: {response_uri:?}"
        );
    }
    // Empty state/nonce.
    let mut params = test_params(&requested, &x5c);
    params.state = "";
    assert!(build_oid4vp_request_object(&signer, &params).is_err());
    let mut params = test_params(&requested, &x5c);
    params.nonce = "   ";
    assert!(build_oid4vp_request_object(&signer, &params).is_err());
    // exp must follow iat.
    let mut params = test_params(&requested, &x5c);
    params.exp = params.iat;
    assert!(build_oid4vp_request_object(&signer, &params).is_err());
    // x5c must be non-empty canonical standard-base64 with bytes.
    let empty: Vec<String> = vec![];
    let params = test_params(&requested, &empty);
    assert!(build_oid4vp_request_object(&signer, &params).is_err());
    let bad_chain = vec!["!!!not-base64!!!".to_string()];
    let params = test_params(&requested, &bad_chain);
    assert!(build_oid4vp_request_object(&signer, &params).is_err());
    for bad in [
        format!(" {}", x5c[0]),
        format!("{} ", x5c[0]),
        format!("{} \n{}", &x5c[0][..4], &x5c[0][4..]),
        x5c[0].trim_end_matches('=').to_string(),
    ] {
        let chain = vec![bad.clone()];
        let params = test_params(&requested, &chain);
        assert!(
            build_oid4vp_request_object(&signer, &params).is_err(),
            "x5c must be rejected: {bad:?}"
        );
    }
    // client_metadata must be an object.
    let mut params = test_params(&requested, &x5c);
    params.client_metadata = serde_json::json!(["vp_formats_supported"]);
    assert!(build_oid4vp_request_object(&signer, &params).is_err());
    // Unsupported/duplicate claims fail closed.
    let bad = [String::from("age")];
    let params = test_params(&bad, &x5c);
    assert!(build_oid4vp_request_object(&signer, &params).is_err());
    let dup = [String::from("email"), String::from("email")];
    let params = test_params(&dup, &x5c);
    assert!(build_oid4vp_request_object(&signer, &params).is_err());
}

#[test]
fn client_metadata_requires_sd_and_kb_alg_values() {
    let signer = test_signer();
    let x5c = test_x5c();
    let requested = vec![String::from("email")];
    let cases = vec![
        serde_json::json!({}),
        serde_json::json!({"vp_formats_supported": {}}),
        serde_json::json!({"vp_formats_supported": {"jwt_vc_json": {"alg_values_supported": ["ES256"]}}}),
        serde_json::json!({"vp_formats_supported": {"dc+sd-jwt": {}}}),
        serde_json::json!({"vp_formats_supported": {"dc+sd-jwt": {"sd-jwt_alg_values": ["ES256"]}}}),
        serde_json::json!({"vp_formats_supported": {"dc+sd-jwt": {"kb-jwt_alg_values": ["ES256"]}}}),
        serde_json::json!({"vp_formats_supported": {"dc+sd-jwt": {"sd-jwt_alg_values": [], "kb-jwt_alg_values": ["ES256"]}}}),
        serde_json::json!({"vp_formats_supported": {"dc+sd-jwt": {"sd-jwt_alg_values": ["ES256"], "kb-jwt_alg_values": []}}}),
        serde_json::json!({"vp_formats_supported": {"dc+sd-jwt": {"sd-jwt_alg_values": "ES256", "kb-jwt_alg_values": ["ES256"]}}}),
        serde_json::json!({"vp_formats_supported": {"dc+sd-jwt": {"sd-jwt_alg_values": [""], "kb-jwt_alg_values": ["ES256"]}}}),
        serde_json::json!({"vp_formats_supported": {"dc+sd-jwt": {"sd-jwt_alg_values": ["ES 256"], "kb-jwt_alg_values": ["ES256"]}}}),
        serde_json::json!({"vp_formats_supported": {"dc+sd-jwt": {"sd-jwt_alg_values": ["ES256", "HS256"], "kb-jwt_alg_values": ["ES256"]}}}),
        serde_json::json!({"vp_formats_supported": {"dc+sd-jwt": {"sd-jwt_alg_values": [42], "kb-jwt_alg_values": ["ES256"]}}}),
        serde_json::json!({"vp_formats_supported": {"dc+sd-jwt": {"sd-jwt_alg_values": ["ES256"], "kb-jwt_alg_values": [""]}}}),
    ];
    for metadata in cases {
        let mut params = test_params(&requested, &x5c);
        params.client_metadata = metadata.clone();
        assert!(
            build_oid4vp_request_object(&signer, &params).is_err(),
            "client_metadata must be rejected: {metadata}"
        );
    }
}

#[test]
fn client_metadata_filters_unsupported_formats_but_keeps_extensions() {
    let signer = test_signer();
    let x5c = test_x5c();
    let requested = vec![String::from("email")];
    let mut params = test_params(&requested, &x5c);
    params.client_metadata = serde_json::json!({
        "vp_formats_supported": {
            "dc+sd-jwt": {"sd-jwt_alg_values": ["ES256"], "kb-jwt_alg_values": ["ES256"]},
            "jwt_vc_json": {"alg_values_supported": ["ES256"]}
        },
        "client_name": "verifier"
    });
    let token = build_oid4vp_request_object(&signer, &params).unwrap();
    let (_, payload) = header_and_payload(&token);
    let formats = payload["client_metadata"]["vp_formats_supported"]
        .as_object()
        .expect("formats object");
    assert!(formats.contains_key("dc+sd-jwt"), "dc+sd-jwt must be kept");
    assert!(
        !formats.contains_key("jwt_vc_json"),
        "unsupported formats must not be advertised"
    );
    assert_eq!(payload["client_metadata"]["client_name"], "verifier");
    assert_eq!(
        payload["client_metadata"]["vp_formats_supported"]["dc+sd-jwt"]["sd-jwt_alg_values"][0],
        "ES256"
    );
    assert_eq!(
        payload["client_metadata"]["vp_formats_supported"]["dc+sd-jwt"]["kb-jwt_alg_values"][0],
        "ES256"
    );
}

#[test]
fn signing_failure_is_sanitized_internal() {
    use qid_core::jwt::NoSigningKey;
    let signer = NoSigningKey;
    let x5c = test_x5c();
    let requested = vec![String::from("email")];
    let params = test_params(&requested, &x5c);
    let err = build_oid4vp_request_object(&signer, &params).unwrap_err();
    assert!(
        matches!(err, qid_core::error::QidError::Internal { .. }),
        "signing failure must be internal, got: {err:?}"
    );
    assert!(
        !err.message().contains("does not support"),
        "signer detail must not leak: {}",
        err.message()
    );
    assert!(
        err.message().contains("OID4VP request signing failed"),
        "sanitized message expected: {}",
        err.message()
    );
}

#[test]
fn request_object_carries_exact_typ_x5c_aud_and_claims() {
    let signer = test_signer();
    let x5c = test_x5c();
    let requested = vec![String::from("email"), String::from("name")];
    let params = test_params(&requested, &x5c);
    let token = build_oid4vp_request_object(&signer, &params).unwrap();
    let (header, payload) = header_and_payload(&token);
    assert_eq!(header["typ"], OID4VP_REQUEST_OBJECT_TYP);
    assert_eq!(header["alg"], "ES256");
    assert_eq!(header["kid"], "verifier");
    assert_eq!(
        header["x5c"],
        serde_json::json!([x5c[0].clone(), x5c[1].clone()])
    );
    assert_eq!(payload["aud"], OID4VP_SELF_ISSUED_AUDIENCE);
    assert_eq!(payload["iss"], "x509_san_dns:verifier.example.com");
    assert_eq!(payload["client_id"], "x509_san_dns:verifier.example.com");
    assert_eq!(payload["response_type"], "vp_token");
    assert_eq!(payload["response_mode"], "direct_post");
    assert_eq!(
        payload["response_uri"],
        "https://verifier.example.com/direct_post"
    );
    assert_eq!(payload["state"], "state-123");
    assert_eq!(payload["nonce"], "nonce-456");
    assert_eq!(payload["iat"], 1_700_000_000);
    assert_eq!(payload["exp"], 1_700_000_600);
    assert!(payload["jti"].as_str().is_some_and(|v| !v.is_empty()));
    let dcql = &payload["dcql_query"];
    assert_eq!(dcql["credentials"][0]["format"], "dc+sd-jwt");
    assert_eq!(
        dcql["credentials"][0]["meta"]["vct_values"][0],
        "https://id.example.com/vc/v1/types/qid_identity/v1"
    );
    assert_eq!(
        dcql["credentials"][0]["require_cryptographic_holder_binding"],
        true
    );
    let paths: Vec<String> = dcql["credentials"][0]["claims"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["path"][0].as_str().unwrap().to_string())
        .collect();
    assert_eq!(
        paths,
        vec!["email".to_string(), "name".to_string()],
        "DCQL must contain exactly the requested claims"
    );
    assert_eq!(
        payload["client_metadata"]["vp_formats_supported"]["dc+sd-jwt"]["sd-jwt_alg_values"][0],
        "ES256"
    );
    assert_eq!(
        payload["client_metadata"]["vp_formats_supported"]["dc+sd-jwt"]["kb-jwt_alg_values"][0],
        "ES256"
    );
    // jti is unique per request.
    let second = build_oid4vp_request_object(&signer, &params).unwrap();
    let (_, second_payload) = header_and_payload(&second);
    assert_ne!(payload["jti"], second_payload["jti"]);
}

#[test]
fn request_object_signature_verifies_and_tampering_fails() {
    use qid_crypto::jwt::verify_jwt_signature_with_jwk;
    let key = qid_crypto::jwk::generate_es256("verifier").expect("key");
    let signer = qid_crypto::LocalSigner::from_ec_pem("verifier", key.private_pem.as_bytes())
        .expect("signer");
    let x5c = test_x5c();
    let requested = vec![String::from("sub")];
    let mut params = test_params(&requested, &x5c);
    let now = qid_core::util::now_seconds();
    params.iat = now;
    params.exp = now + 600;
    let token = build_oid4vp_request_object(&signer, &params).unwrap();
    // Signature verifies against the pinned public JWK and ES256.
    verify_jwt_signature_with_jwk(&token, &key.public_jwk, "ES256").expect("verify");
    // Verifier-side decode also succeeds.
    assert!(signer.decode_signature_only(&token).is_ok());
    // Tampered payload must not verify.
    let [header, payload_part, signature] =
        qid_core::jwt::split_compact_jwt(&token).expect("token splits");
    let mut payload: serde_json::Value =
        decode_jwt_json_part(payload_part).expect("payload decodes");
    payload["nonce"] = serde_json::json!("attacker-nonce");
    let tampered_payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(serde_json::to_vec(&payload).unwrap());
    let tampered = format!("{header}.{tampered_payload}.{signature}");
    assert!(verify_jwt_signature_with_jwk(&tampered, &key.public_jwk, "ES256").is_err());
}
