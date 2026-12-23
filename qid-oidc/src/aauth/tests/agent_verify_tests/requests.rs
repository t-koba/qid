use super::super::super::*;
use super::super::signing_support::*;
use super::*;

#[tokio::test]

async fn missing_headers_are_invalid_request() {
    let opaque = HeaderValue::from_bytes(&[0xff]).expect("opaque header value");
    let signed = |signature_input: &str, signature: &str| {
        let mut headers = HeaderMap::new();
        headers.insert("host", "ps.example.com".parse().unwrap());
        headers.insert("signature-key", "hwk=abc".parse().unwrap());
        headers.insert("signature-input", signature_input.parse().unwrap());
        headers.insert("signature", signature.parse().unwrap());
        headers
    };
    let mut incomplete = HeaderMap::new();
    incomplete.insert("host", "ps.example.com".parse().unwrap());
    incomplete.insert("signature-key", "hwk=abc".parse().unwrap());
    let mut repeated = signed("sig1=(\"@method\");created=1", "sig1=:abc:");
    repeated.append(
        "signature-input",
        "sig2=(\"@method\");created=1".parse().unwrap(),
    );
    let mut malformed_member = signed("sig1=(\"@method\");created=1", "sig1=:abc:");
    malformed_member.append("signature-input", opaque.clone());
    let mut malformed_digest = signed("sig1=(\"@method\");created=1", "sig1=:abc:");
    malformed_digest.insert("content-digest", opaque);
    for (name, headers) in [
        ("no headers", HeaderMap::new()),
        ("missing signature headers", incomplete),
        ("malformed member beside a valid one", malformed_member),
        ("malformed optional content-digest", malformed_digest),
    ] {
        assert_eq!(
            extract_signed_request("GET", "/resource", &headers),
            Err(AauthVerifyError::InvalidRequest),
            "{name}"
        );
    }
    // Repeated Signature-Input values merge into two labels, which
    // verification rejects.
    let request = extract_signed_request("GET", "/resource", &repeated).expect("parts");
    let fixture = fixture().await;
    assert_eq!(
        verify(&fixture, &request, NOW).await,
        Err(AauthVerifyError::InvalidRequest)
    );
    fixture.close().await;
}

#[tokio::test]

async fn private_presented_key_is_invalid_key() {
    let fixture = fixture().await;
    let (public_jwk, private) = ed_keys();
    enroll(
        &fixture,
        "aauth:alice@example.com",
        public_jwk.clone(),
        NOW - 100,
        NOW + 3600,
    )
    .await;
    // The presented hwk carries private material; the signature itself is
    // genuinely from the enrolled key, so only the key gate can fire.
    let mut presented = public_jwk.clone();
    presented.as_object_mut().expect("object").insert(
        "d".into(),
        serde_json::json!("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
    );
    let signed = signed_request(
        "GET",
        "ps.example.com",
        "/resource",
        &public_jwk,
        |base| ed_sign(&private, base),
        "sig1",
        &components(),
        NOW,
        Some("EdDSA"),
    );
    let request = AauthSignedRequest {
        signature_key: hwk(&presented),
        ..signed
    };
    assert_eq!(
        verify(&fixture, &request, NOW).await,
        Err(AauthVerifyError::InvalidKey)
    );
    fixture.close().await;
}

#[tokio::test]

async fn rsa_key_is_unsupported_algorithm() {
    let fixture = fixture().await;
    let rsa = serde_json::json!({
        "kty": "RSA",
        "n": "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",
        "e": "AQAB",
    });
    enroll(
        &fixture,
        "aauth:rsa@example.com",
        rsa.clone(),
        NOW - 100,
        NOW + 3600,
    )
    .await;
    let mut request = signed_request(
        "GET",
        "ps.example.com",
        "/resource",
        &rsa,
        |_| vec![0u8; 64],
        "sig1",
        &components(),
        NOW,
        None,
    );
    // Even with a well-formed RSA enrollment behind it, the profile
    // rejects the key type before touching the signature.
    assert_eq!(
        verify(&fixture, &request, NOW).await,
        Err(AauthVerifyError::UnsupportedAlgorithm)
    );
    assert_eq!(
        AauthVerifyError::UnsupportedAlgorithm.header_value(),
        r#"error="unsupported_algorithm", supported_algorithms=("EdDSA" "ES256")"#
    );
    // Non-hwk schemes never reach algorithm selection.
    request.signature_key = "keyid=rsa-1".into();
    assert_eq!(
        verify(&fixture, &request, NOW).await,
        Err(AauthVerifyError::InvalidKey)
    );
    fixture.close().await;
}
