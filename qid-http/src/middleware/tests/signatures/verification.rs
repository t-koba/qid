use super::super::*;
use super::{hmac_only_config, sign_test_request_with, timestamped};

#[test]
fn http_signature_normalizes_target_uri_components() {
    let req = axum::http::Request::builder()
        .method("GET")
        .uri("HTTP://Target.Example:80")
        .header("host", "different.example")
        .body(axum::body::Body::empty())
        .unwrap();
    let parsed =
        parse_signature_input("sig1=(\"@authority\" \"@scheme\" \"@path\");alg=\"hmac-sha256\"")
            .unwrap();
    let base = build_signature_base(&req, &parsed, "https").unwrap();
    assert!(base.contains("\"@authority\": target.example"), "{base}");
    assert!(base.contains("\"@scheme\": http"), "{base}");
    assert!(base.contains("\"@path\": /"), "{base}");
}

#[test]
fn http_signature_normalizes_origin_form_authority_with_public_scheme() {
    let req = axum::http::Request::builder()
        .method("GET")
        .uri("/path")
        .header("host", "ID.Example:443")
        .body(axum::body::Body::empty())
        .unwrap();
    let parsed =
        parse_signature_input("sig1=(\"@authority\" \"@scheme\" \"@path\");alg=\"hmac-sha256\"")
            .unwrap();
    let base = build_signature_base(&req, &parsed, "https").unwrap();
    assert!(base.contains("\"@authority\": id.example"), "{base}");
    assert!(base.contains("\"@scheme\": https"), "{base}");
    assert!(base.contains("\"@path\": /path"), "{base}");
}

#[test]
fn http_signature_uses_public_url_scheme_for_origin_form() {
    let server = serde_json::from_value(serde_json::json!({
        "listen": "127.0.0.1:8443",
        "public_base_url": "http://id.example.com",
        "http_message_signatures": {"enabled": true}
    }))
    .unwrap();
    let config = HttpMessageSignatureConfig::for_server_config(&server).unwrap();
    let req = axum::http::Request::builder()
        .method("GET")
        .uri("/path")
        .header("host", "ID.Example:80")
        .body(axum::body::Body::empty())
        .unwrap();
    let parsed =
        parse_signature_input("sig1=(\"@authority\" \"@scheme\");alg=\"hmac-sha256\"").unwrap();
    let base = build_signature_base(&req, &parsed, &config.public_scheme).unwrap();
    assert!(base.contains("\"@authority\": id.example"), "{base}");
    assert!(base.contains("\"@scheme\": http"), "{base}");
}

#[test]
fn http_signature_rejects_duplicate_authority_host() {
    let req = axum::http::Request::builder()
        .method("GET")
        .uri("/path")
        .header("host", "example.com")
        .header("host", "other.example.com")
        .body(axum::body::Body::empty())
        .unwrap();
    let error = verify_http_message_signature(
        &req,
        &timestamped("sig1=(\"@authority\");alg=\"hmac-sha256\""),
        "sig1=:aGk=:",
        &hmac_only_config(),
    )
    .expect_err("duplicate host must fail closed");
    assert!(
        error.contains("multiple host headers"),
        "unexpected error: {error}"
    );
}
#[test]
fn http_signature_requires_mandatory_covered_components() {
    let req = axum::http::Request::builder()
        .method("POST")
        .uri("https://example.com/path")
        .header("host", "example.com")
        .header("content-digest", "sha-256=:aGk=:")
        .body(axum::body::Body::empty())
        .unwrap();
    let config = HttpMessageSignatureConfig {
        require_content_digest: true,
        ..hmac_only_config()
    };
    for (covered, missing) in [
        ("\"content-digest\"", "@method"),
        ("\"@method\" \"content-digest\"", "@path"),
        ("\"@method\" \"@path\"", "content-digest"),
    ] {
        let input = format!("sig1=({covered});alg=\"hmac-sha256\"");
        let error = verify_http_message_signature(&req, &input, "sig1=:aGk=:", &config)
            .expect_err("an incomplete mandatory set must fail closed");
        assert!(
            error.contains(missing),
            "unexpected error for {covered}: {error}"
        );
    }
}
#[test]
fn http_signature_requires_a_freshness_bound() {
    let req = axum::http::Request::builder()
        .method("GET")
        .uri("https://example.com/path")
        .header("host", "example.com")
        .body(axum::body::Body::empty())
        .unwrap();
    let error = verify_http_message_signature(
        &req,
        "sig1=(\"@method\" \"@path\");alg=\"hmac-sha256\"",
        "sig1=:aGk=:",
        &hmac_only_config(),
    )
    .expect_err("a timestamp-less signature must fail closed");
    assert!(
        error.contains("created or expires"),
        "unexpected error: {error}"
    );
}
#[test]
fn http_signature_expires_only_is_bounded_by_max_age() {
    let body = b"{}";
    let now = qid_core::util::now_seconds();
    let verify = |expires: u64| {
        let mut req = Request::builder()
            .method("POST")
            .uri("https://example.com/path")
            .body(Body::from(body.to_vec()))
            .unwrap();
        sign_test_request_with(&mut req, body, &format!("expires={expires}"));
        let input = req
            .headers()
            .get("signature-input")
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        let signature = req
            .headers()
            .get("signature")
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        verify_http_message_signature(&req, &input, &signature, &hmac_only_config())
    };
    verify(now + 60).expect("an expires-only signature inside the age window must verify");
    let error =
        verify(now + 400).expect_err("an expires-only signature beyond max_age must fail closed");
    assert!(
        error.contains("outside the allowed window"),
        "unexpected error: {error}"
    );
}
#[test]
fn http_signature_rejects_non_utf8_authority_host() {
    let req = axum::http::Request::builder()
        .method("GET")
        .uri("/path")
        .header(HOST, HeaderValue::from_bytes(&[0xff]).unwrap())
        .body(axum::body::Body::empty())
        .unwrap();
    let error = verify_http_message_signature(
        &req,
        &timestamped("sig1=(\"@authority\");alg=\"hmac-sha256\""),
        "sig1=:aGk=:",
        &hmac_only_config(),
    )
    .expect_err("non-UTF-8 host must fail closed");
    assert!(
        error.contains("host header is not valid UTF-8"),
        "unexpected error: {error}"
    );
}
#[test]
fn http_signature_assembly_rejects_unusable_public_keys() {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let short = URL_SAFE_NO_PAD.encode([0; 16]);
    let zero = URL_SAFE_NO_PAD.encode([0; 32]);
    for json in [
        serde_json::json!({"kty":"OKP", "crv":"Ed25519", "x":short}).to_string(),
        serde_json::json!({"kty":"EC", "crv":"P-256", "x":zero, "y":zero}).to_string(),
        "{invalid".to_string(),
    ] {
        let server = serde_json::from_value(serde_json::json!({
            "listen": "127.0.0.1:8443", "public_base_url": "https://example.com",
            "http_message_signatures": {"enabled": true, "keys": [
                {"key_id": "broken-signer", "public_key_jwk": json}
            ]}
        }))
        .unwrap();
        let err = HttpMessageSignatureConfig::for_server_config(&server)
            .unwrap_err()
            .to_string();
        assert!(err.contains("broken-signer"));
        assert!(!err.contains(&short) && !err.contains(&json));
    }
}
#[test]
fn http_signature_verifies_public_keys_and_binds_algorithm_to_keyid() {
    use base64::engine::general_purpose::STANDARD;
    use ed25519_dalek::{Signer as _, pkcs8::DecodePrivateKey as _};
    let mut req = axum::http::Request::builder()
        .uri("https://example.com/path")
        .header("host", "example.com")
        .header(
            "content-digest",
            "sha-256=:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:",
        )
        .body(axum::body::Body::empty())
        .unwrap();
    for (alg, pair) in [
        (
            "ed25519",
            qid_crypto::jwk::generate_eddsa("signer").unwrap(),
        ),
        (
            "ecdsa-p256-sha256",
            qid_crypto::jwk::generate_es256("signer").unwrap(),
        ),
    ] {
        let server = serde_json::from_value(serde_json::json!({
            "listen": "127.0.0.1:8443", "public_base_url": "https://example.com",
            "http_message_signatures": {"enabled": true, "keys": [
                {"key_id": "mac", "shared_secret": "s".repeat(32)},
                {"key_id": "signer", "public_key_jwk": serde_json::to_string(&pair.public_jwk).unwrap()}
            ]}
        })).unwrap();
        let config = HttpMessageSignatureConfig::for_server_config(&server).unwrap();
        let input = format!(
            r#"sig1=("@method" "@authority" "@path" "content-digest");keyid="signer";alg="{alg}";created={}"#,
            qid_core::util::now_seconds()
        );
        let base =
            build_signature_base(&req, &parse_signature_input(&input).unwrap(), "https").unwrap();
        let bytes = if alg == "ed25519" {
            let key = ed25519_dalek::SigningKey::from_pkcs8_pem(&pair.private_pem).unwrap();
            key.sign(base.as_bytes()).to_bytes().to_vec()
        } else {
            let key = p256::ecdsa::SigningKey::from_pkcs8_pem(&pair.private_pem).unwrap();
            let sig: p256::ecdsa::Signature = key.sign(base.as_bytes());
            sig.to_bytes().to_vec()
        };
        let signature = format!("sig1=:{}:", STANDARD.encode(bytes));
        verify_http_message_signature(&req, &input, &signature, &config).unwrap();
        for wrong in [
            input.replace("signer", "mac"),
            input.replace(alg, "hmac-sha256"),
        ] {
            assert!(
                verify_http_message_signature(&req, &wrong, &signature, &config)
                    .unwrap_err()
                    .contains("not allowed")
            );
        }
        *req.method_mut() = axum::http::Method::POST;
        assert!(
            verify_http_message_signature(&req, &input, &signature, &config)
                .unwrap_err()
                .contains("mismatch")
        );
        *req.method_mut() = axum::http::Method::GET;
    }
}
#[test]
fn http_signature_rejects_non_hmac_algorithm() {
    let req = axum::http::Request::builder()
        .method("GET")
        .uri("https://example.com/path")
        .header("host", "example.com")
        .body(axum::body::Body::empty())
        .unwrap();
    let config = HttpMessageSignatureConfig {
        shared_secret: b"test-secret-32-bytes-long-for-hmac".to_vec(),
        ..HttpMessageSignatureConfig::default()
    };
    let err = verify_http_message_signature(
        &req,
        "sig1=(\"@method\" \"@path\");alg=\"rsa-pss-sha512\";created=1700000000",
        "sig1=:aGk=:",
        &config,
    )
    .expect_err("non-HMAC must fail closed");
    assert!(err.contains("not allowed"), "unexpected error: {err}");
}
#[test]
fn http_signature_rejects_unsupported_component() {
    let req = axum::http::Request::builder()
        .method("GET")
        .uri("https://example.com/path")
        .header("host", "example.com")
        .header("content-digest", "sha-256=:aGk=:")
        .body(axum::body::Body::empty())
        .unwrap();
    let config = HttpMessageSignatureConfig {
        shared_secret: b"test-secret-32-bytes-long-for-hmac".to_vec(),
        ..HttpMessageSignatureConfig::default()
    };
    let err = verify_http_message_signature(
        &req,
        &timestamped(
            "sig1=(\"@method\" \"@path\" \"@query\" \"content-digest\");alg=\"hmac-sha256\"",
        ),
        "sig1=:aGk=:",
        &config,
    )
    .expect_err("unsupported component must fail closed");
    assert!(
        err.contains("unsupported covered component"),
        "unexpected error: {err}"
    );
}
#[test]
fn http_signature_fails_closed_without_secret() {
    let config = HttpMessageSignatureConfig::default();
    assert!(
        config.shared_secret.is_empty(),
        "default must not carry a placeholder secret"
    );
    let req = axum::http::Request::builder()
        .method("GET")
        .uri("https://example.com/path")
        .header("host", "example.com")
        .header("content-digest", "sha-256=:aGk=:")
        .body(axum::body::Body::empty())
        .unwrap();
    let err = verify_http_message_signature(
        &req,
        "sig1=(\"@method\" \"@path\" \"content-digest\");alg=\"hmac-sha256\"",
        "sig1=:aGk=:",
        &config,
    )
    .expect_err("unconfigured secret must fail closed");
    assert!(err.contains("not configured"), "unexpected error: {err}");
}
#[test]
fn content_digest_must_match_body_bytes() {
    use sha2::{Digest, Sha256};

    let body = br#"{"ok":true}"#;
    let digest = Sha256::digest(body);
    let header = format!(
        "sha-256=:{}:",
        base64::engine::general_purpose::STANDARD.encode(digest)
    );
    let headers = headers(&[("content-digest", &header)]);

    verify_content_digest_header(&headers, body).unwrap();
    assert!(verify_content_digest_header(&headers, br#"{"ok":false}"#).is_err());
}
