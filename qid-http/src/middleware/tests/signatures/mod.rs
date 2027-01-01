use super::*;

fn timestamped(input: &str) -> String {
    format!("{input};created={}", qid_core::util::now_seconds())
}

fn hmac_only_config() -> HttpMessageSignatureConfig {
    HttpMessageSignatureConfig {
        shared_secret: b"test-secret-32-bytes-long-for-hmac".to_vec(),
        require_content_digest: false,
        ..HttpMessageSignatureConfig::default()
    }
}

fn signing_secret() -> Vec<u8> {
    b"test-secret-32-bytes-long-for-hmac".to_vec()
}

fn signed_route_config() -> HttpMessageSignatureConfig {
    HttpMessageSignatureConfig {
        shared_secret: signing_secret(),
        max_body_bytes: CONTENT_DIGEST_MAX_BODY_BYTES,
        route_max_body_bytes: vec![HttpMessageSignatureRouteBodyLimit {
            path_template: "/thing/:id".to_string(),
            max_body_bytes: 64,
        }],
        ..HttpMessageSignatureConfig::default()
    }
}

/// Sign a test request exactly the way production edge clients do:
/// `content-digest` over the raw bytes plus an HMAC-SHA256 signature
/// covering `@method`, `@path` and `content-digest`.
fn sign_test_request(req: &mut Request, body: &[u8]) {
    let timestamp = format!("created={}", qid_core::util::now_seconds());
    sign_test_request_with(req, body, &timestamp);
}

fn sign_test_request_with(req: &mut Request, body: &[u8], timestamp: &str) {
    use hmac::{Hmac, Mac};
    use sha2::{Digest, Sha256};

    let digest = Sha256::digest(body);
    let content_digest = format!(
        "sha-256=:{}:",
        base64::engine::general_purpose::STANDARD.encode(digest)
    );
    req.headers_mut().insert(
        "content-digest",
        HeaderValue::from_str(&content_digest).unwrap(),
    );
    let input =
        format!("sig1=(\"@method\" \"@path\" \"content-digest\");alg=\"hmac-sha256\";{timestamp}");
    let parsed = parse_signature_input(&input).unwrap();
    let base = build_signature_base(req, &parsed, "https").unwrap();
    let mut mac = Hmac::<Sha256>::new_from_slice(&signing_secret()).unwrap();
    mac.update(base.as_bytes());
    // The colon-wrapped byte-sequence form decodes as standard base64.
    let signature = base64::engine::general_purpose::STANDARD.encode(mac.finalize().into_bytes());
    req.headers_mut()
        .insert("signature-input", HeaderValue::from_str(&input).unwrap());
    req.headers_mut().insert(
        "signature",
        HeaderValue::from_str(&format!("sig1=:{signature}:")).unwrap(),
    );
}

fn signed_post(uri: &str, body: Vec<u8>, with_content_length: bool) -> Request {
    let len = body.len();
    let mut builder = Request::builder().method("POST").uri(uri);
    if with_content_length {
        builder = builder.header("content-length", len.to_string());
    }
    let mut req = builder.body(Body::from(body.clone())).unwrap();
    sign_test_request(&mut req, &body);
    req
}

mod body_limit;
mod csrf_exempt;
mod headers;
mod parsing;
mod verification;
