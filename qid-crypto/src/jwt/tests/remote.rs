use super::*;
use crate::jwk::generate_es256;

#[test]
fn remote_sign_jwt_builds_compact_jwt_signing_input() {
    let transport = JwtRecordingRemoteSigner::new();
    let claims = JwtClaims {
        iss: Some("https://issuer.example.com".to_string()),
        sub: Some("subject".to_string()),
        aud: Some(Audience::single("audience".to_string())),
        exp: Some(2_000_000_000),
        nbf: Some(1_000_000_000),
        iat: Some(1_000_000_000),
        jti: Some("jti".to_string()),
        extra: HashMap::new(),
    };

    let token =
        remote_sign_jwt(&transport, &remote_config(), &claims, "JWT").expect("remote JWT failed");

    let segments = token.split('.').collect::<Vec<_>>();
    assert_eq!(segments.len(), 3);
    let header: serde_json::Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(segments[0]).unwrap()).unwrap();
    let payload: serde_json::Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(segments[1]).unwrap()).unwrap();
    assert_eq!(header["alg"], "ES256");
    assert_eq!(header["kid"], "kms-key-1");
    assert_eq!(header["typ"], "JWT");
    assert_eq!(payload["sub"], "subject");
    assert_eq!(payload["aud"], "audience");
    assert_eq!(
        URL_SAFE_NO_PAD.decode(segments[2]).unwrap(),
        b"remote-signature".to_vec()
    );
    let captured = transport
        .signing_input
        .lock()
        .expect("mutex poisoned")
        .clone()
        .expect("signing input captured");
    assert_eq!(
        std::str::from_utf8(&captured).unwrap(),
        format!("{}.{}", segments[0], segments[1])
    );
}

#[test]
fn remote_sign_jwt_fails_closed_on_unbound_response() {
    let mut transport = JwtRecordingRemoteSigner::new();
    transport.response_key_id = "other-key".to_string();
    let claims = JwtClaims {
        iss: None,
        sub: Some("subject".to_string()),
        aud: None,
        exp: None,
        nbf: None,
        iat: None,
        jti: None,
        extra: HashMap::new(),
    };

    let err = remote_sign_jwt(&transport, &remote_config(), &claims, "JWT").unwrap_err();

    assert!(
        err.message()
            .contains("remote signer returned a different key id")
    );
}

#[test]
fn remote_jwt_signer_signs_and_decodes_with_pinned_jwk() {
    let generated = generate_es256("kms-key-1").expect("key generation failed");
    let signing_key =
        Es256SigningKey::from_pkcs8_pem(&generated.private_pem).expect("private key should parse");
    let transport = Es256RemoteJwtTransport { signing_key };
    let signer = RemoteJwtSigner::new(transport, remote_config(), &generated.public_jwk)
        .expect("remote signer should be created");
    let claims = JwtClaims {
        iss: Some("https://issuer.example.com".to_string()),
        sub: Some("subject".to_string()),
        aud: Some(Audience::single("audience".to_string())),
        exp: Some(2_000_000_000),
        nbf: Some(1_000_000_000),
        iat: Some(1_000_000_000),
        jti: Some("jti".to_string()),
        extra: HashMap::new(),
    };

    let token = signer.sign(&claims).expect("remote signing failed");
    let decoded = signer
        .decode_signature_only(&token)
        .expect("remote JWT decoding failed");

    assert_eq!(signer.key_id(), "kms-key-1");
    assert_eq!(signer.algorithm(), "ES256");
    assert_eq!(decoded.claims.sub.as_deref(), Some("subject"));
}

#[test]
fn remote_jwt_signer_rejects_unbound_public_jwk() {
    let mut generated = generate_es256("other-key").expect("key generation failed");
    generated.public_jwk.alg = Some("ES256".to_string());

    let err = RemoteJwtSigner::new(
        JwtRecordingRemoteSigner::new(),
        remote_config(),
        &generated.public_jwk,
    )
    .unwrap_err();

    assert!(err.message().contains("kid does not match"));
}
