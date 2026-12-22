use super::super::*;

#[test]
fn duplicate_signature_and_digest_headers_fail_closed() {
    let req = axum::http::Request::builder()
        .method("GET")
        .uri("https://example.com/path")
        .header("signature-input", "sig1=(\"@method\")")
        .header("signature-input", "sig2=(\"@path\")")
        .header("signature", "sig1=:aGk=:")
        .body(axum::body::Body::empty())
        .unwrap();
    let error = read_signature_headers(&req).unwrap_err();
    assert!(
        error.contains("multiple signature-input headers"),
        "unexpected error: {error}"
    );

    let req = axum::http::Request::builder()
        .method("GET")
        .uri("https://example.com/path")
        .header("signature-input", "sig1=(\"@method\")")
        .header("signature", "sig1=:aGk=:")
        .header("signature", "sig2=:aGk=:")
        .body(axum::body::Body::empty())
        .unwrap();
    let error = read_signature_headers(&req).unwrap_err();
    assert!(
        error.contains("multiple signature headers"),
        "unexpected error: {error}"
    );

    let mut headers = headers(&[("content-digest", "sha-256=:aGk=:")]);
    headers.append("content-digest", HeaderValue::from_static("sha-256=:aGk=:"));
    let error = verify_content_digest_header(&headers, b"hi").unwrap_err();
    assert!(
        error.contains("multiple content-digest headers"),
        "unexpected error: {error}"
    );
}
