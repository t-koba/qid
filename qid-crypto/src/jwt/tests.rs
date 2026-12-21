
#[test]
fn refresh_expiration_values_sample_at_response_generation() {
    // Deadline/exp 600s after the issuance-time sample: reporting at a
    // sample taken 10s later (storage/signing delay) must shrink both
    // durations by the elapsed time, not replay the stale 600.
    assert_eq!(refresh_expiration_values(1000, 1600, 1600), (600, 600));
    assert_eq!(refresh_expiration_values(1010, 1600, 1600), (590, 590));
    // Past expiry both saturate at zero.
    assert_eq!(refresh_expiration_values(1700, 1600, 1600), (0, 0));
}
use super::*;
use crate::jwk::generate_es256;
use crate::keyring::{
    RemoteSignerHealth, RemoteSignerProvider, RemoteSigningRequest, RemoteSigningResponse,
};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use p256::ecdsa::{Signature as Es256Signature, SigningKey as Es256SigningKey};
use p256::pkcs8::DecodePrivateKey;
use qid_core::jwt::Audience;
use std::sync::Mutex;

struct JwtRecordingRemoteSigner {
    signing_input: Mutex<Option<Vec<u8>>>,
    response_key_id: String,
    response_algorithm: String,
}

impl JwtRecordingRemoteSigner {
    fn new() -> Self {
        Self {
            signing_input: Mutex::new(None),
            response_key_id: "kms-key-1".to_string(),
            response_algorithm: "ES256".to_string(),
        }
    }
}

impl crate::keyring::RemoteSignerTransport for JwtRecordingRemoteSigner {
    fn sign(&self, request: RemoteSigningRequest) -> Result<RemoteSigningResponse, String> {
        assert_eq!(request.provider, RemoteSignerProvider::Kms);
        assert_eq!(request.key_id, "kms-key-1");
        assert_eq!(request.algorithm, "ES256");
        *self.signing_input.lock().expect("mutex poisoned") = Some(request.signing_input);
        Ok(RemoteSigningResponse {
            key_id: self.response_key_id.clone(),
            algorithm: self.response_algorithm.clone(),
            signature: b"remote-signature".to_vec(),
        })
    }

    fn health(&self, _config: &RemoteSignerConfig) -> Result<RemoteSignerHealth, String> {
        Ok(RemoteSignerHealth {
            reachable: true,
            key_available: true,
            latency_ms: 1,
        })
    }
}

struct Es256RemoteJwtTransport {
    signing_key: Es256SigningKey,
}

impl crate::keyring::RemoteSignerTransport for Es256RemoteJwtTransport {
    fn sign(&self, request: RemoteSigningRequest) -> Result<RemoteSigningResponse, String> {
        assert_eq!(request.key_id, "kms-key-1");
        assert_eq!(request.algorithm, "ES256");
        assert!(
            std::str::from_utf8(&request.signing_input)
                .unwrap()
                .contains('.')
        );
        let signature: Es256Signature =
            p256::ecdsa::signature::Signer::sign(&self.signing_key, &request.signing_input);
        Ok(RemoteSigningResponse {
            key_id: request.key_id,
            algorithm: request.algorithm,
            signature: signature.to_bytes().to_vec(),
        })
    }

    fn health(&self, _config: &RemoteSignerConfig) -> Result<RemoteSignerHealth, String> {
        Ok(RemoteSignerHealth {
            reachable: true,
            key_available: true,
            latency_ms: 1,
        })
    }
}

fn remote_config() -> RemoteSignerConfig {
    RemoteSignerConfig {
        provider: RemoteSignerProvider::Kms,
        key_id: "kms-key-1".to_string(),
        algorithm: "ES256".to_string(),
        endpoint: "https://kms.example/sign".to_string(),
        health_check_required: false,
        timeout_ms: 500,
    }
}

#[test]
fn sign_and_verify_es256_round_trip() {
    let key = generate_es256("test").expect("key generation failed");
    let signer = LocalSigner::from_ec_pem("test", key.private_pem.as_bytes()).unwrap();
    let claims = JwtClaims {
        iss: Some("issuer".to_string()),
        sub: Some("subject".to_string()),
        aud: Some(Audience::single("audience".to_string())),
        exp: Some(2_000_000_000),
        nbf: Some(0),
        iat: Some(0),
        jti: Some("jti".to_string()),
        extra: HashMap::new(),
    };
    let token = signer.sign(&claims).expect("signing failed");
    let repeated = signer.sign(&claims).expect("repeated signing failed");
    assert!(!token.is_empty());
    assert_eq!(token, repeated);
    let decoded = signer
        .decode_signature_only(&token)
        .expect("decoding failed");
    assert_eq!(decoded.claims.sub, Some("subject".to_string()));
}

#[test]
fn multi_audience_tokens_validate_for_every_named_audience() {
    use qid_core::jwt::Signer;
    let key = generate_es256("multi-aud").expect("key generation failed");
    let signer = LocalSigner::from_ec_pem("multi-aud", key.private_pem.as_bytes()).unwrap();
    let claims = JwtClaims {
        iss: Some("https://issuer.example.com".to_string()),
        sub: Some("subject".to_string()),
        aud: Audience::from_values(vec!["api://one".to_string(), "api://two".to_string()]),
        exp: Some(2_000_000_000),
        nbf: Some(1_000_000_000),
        iat: Some(1_000_000_000),
        jti: Some("jti".to_string()),
        extra: HashMap::new(),
    };
    let token = signer.sign(&claims).expect("signing failed");

    // Array form on the wire, typed form after decoding.
    let parts: Vec<&str> = token.split('.').collect();
    assert_eq!(parts.len(), 3);
    let payload: serde_json::Value = serde_json::from_slice(
        &URL_SAFE_NO_PAD
            .decode(parts[1])
            .expect("payload must decode"),
    )
    .expect("payload must be JSON");
    assert_eq!(
        payload["aud"],
        serde_json::json!(["api://one", "api://two"])
    );
    let decoded = signer
        .decode_signature_only(&token)
        .expect("decoding failed");
    assert_eq!(
        decoded.claims.aud,
        Audience::from_values(vec!["api://one".to_string(), "api://two".to_string()])
    );
    assert_eq!(decoded.claims.audiences(), vec!["api://one", "api://two"]);

    // Either named resource server validates locally; others do not.
    assert!(signer.decode_with_aud(&token, "api://one").is_ok());
    assert!(signer.decode_with_aud(&token, "api://two").is_ok());
    assert!(signer.decode_with_aud(&token, "api://other").is_err());
}

#[test]
fn audience_helpers_cover_single_multiple_and_empty() {
    assert_eq!(Audience::from_values(vec![]), None);
    assert_eq!(
        Audience::from_values(vec!["a".to_string()]),
        Some(Audience::Single("a".to_string()))
    );
    let multi = Audience::from_values(vec!["a".to_string(), "b".to_string()]);
    assert_eq!(
        multi,
        Some(Audience::Multiple(vec!["a".to_string(), "b".to_string()]))
    );
    let multi = multi.unwrap();
    assert!(multi.contains("b"));
    assert!(!multi.contains("c"));
    assert_eq!(multi.primary(), Some("a"));
    assert!(Audience::single("a").contains("a"));
}

#[test]
fn jwk_header_signature_helpers_verify_and_reject_tampering() {
    let key = generate_es256("dpop").expect("key generation failed");
    let payload = serde_json::json!({
        "jti": "proof-1",
        "htm": "POST",
        "htu": "https://id.example.com/oauth2/token",
        "iat": 1_700_000_000_u64
    });
    let token = sign_es256_jwt_with_jwk_header(
        key.private_pem.as_bytes(),
        &key.public_jwk,
        "dpop+jwt",
        &payload,
    )
    .expect("JWK header JWT signing failed");
    let repeated = sign_es256_jwt_with_jwk_header(
        key.private_pem.as_bytes(),
        &key.public_jwk,
        "dpop+jwt",
        &payload,
    )
    .expect("repeated JWK header JWT signing failed");
    assert_eq!(token, repeated);
    verify_jwt_signature_with_jwk(&token, &key.public_jwk, "ES256")
        .expect("JWK header JWT verification failed");

    let (signed_input, signature) = token.rsplit_once('.').expect("JWT signature is present");
    let (header, _payload) = signed_input
        .split_once('.')
        .expect("JWT payload is present");
    let tampered_payload = URL_SAFE_NO_PAD.encode(
        serde_json::to_string(&serde_json::json!({
            "jti": "proof-1",
            "htm": "GET",
            "htu": "https://id.example.com/oauth2/token",
            "iat": 1_700_000_000_u64
        }))
        .unwrap()
        .as_bytes(),
    );
    let tampered = format!("{header}.{tampered_payload}.{signature}");
    assert!(verify_jwt_signature_with_jwk(&tampered, &key.public_jwk, "ES256").is_err());
}

#[test]
fn jwk_verifier_rejects_symmetric_and_none_algorithm_labels() {
    let key = generate_es256("dpop").expect("key generation failed");
    let public_material = URL_SAFE_NO_PAD
        .decode(key.public_jwk.x.as_deref().expect("public x coordinate"))
        .expect("public x coordinate is base64url");
    let claims = serde_json::json!({ "sub": "user-1" });

    for (label, algorithm) in [("HS256", Algorithm::HS256), ("HS512", Algorithm::HS512)] {
        let header = Header::new(algorithm);
        let token = encode(
            &header,
            &claims,
            &EncodingKey::from_secret(&public_material),
        )
        .expect("symmetric token signing failed");
        assert!(
            verify_jwt_signature_with_jwk(&token, &key.public_jwk, label).is_err(),
            "{label} must not verify against an asymmetric public JWK"
        );
    }

    let header = URL_SAFE_NO_PAD.encode(
        serde_json::to_string(&serde_json::json!({ "alg": "none", "typ": "JWT" }))
            .expect("header serialization failed"),
    );
    let payload = URL_SAFE_NO_PAD
        .encode(serde_json::to_string(&claims).expect("claims serialization failed"));
    let unsecured = format!("{header}.{payload}.");
    assert!(
        verify_jwt_signature_with_jwk(&unsecured, &key.public_jwk, "none").is_err(),
        "none must not verify against an asymmetric public JWK"
    );
}

#[test]
fn verify_es256_jwk_derivation() {
    let key = generate_es256("test-kid").expect("key generation failed");
    assert_eq!(key.public_jwk.kty, "EC");
    assert_eq!(key.public_jwk.crv.as_deref(), Some("P-256"));
    assert_eq!(key.public_jwk.alg.as_deref(), Some("ES256"));
    assert_eq!(key.public_jwk.use_.as_deref(), Some("sig"));
    let x = key.public_jwk.x.expect("x coordinate should be set");
    let y = key.public_jwk.y.expect("y coordinate should be set");
    assert!(!x.is_empty(), "x coordinate must be non-empty");
    assert!(!y.is_empty(), "y coordinate must be non-empty");
    assert!(
        URL_SAFE_NO_PAD.decode(&x).is_ok(),
        "x must be valid base64url"
    );
    assert!(
        URL_SAFE_NO_PAD.decode(&y).is_ok(),
        "y must be valid base64url"
    );
}

#[test]
fn verify_hs256_round_trip() {
    let signer = LocalSigner::from_secret("test", b"super-secret-key-for-hs256");
    let claims = JwtClaims {
        iss: Some("issuer".to_string()),
        sub: Some("subject".to_string()),
        aud: Some(Audience::single("audience".to_string())),
        exp: Some(2_000_000_000),
        nbf: Some(0),
        iat: Some(0),
        jti: Some("jti".to_string()),
        extra: HashMap::new(),
    };
    let token = signer.sign(&claims).expect("signing failed");
    assert!(!token.is_empty());
    let decoded = signer
        .decode_signature_only(&token)
        .expect("decoding failed");
    assert_eq!(decoded.claims.sub, Some("subject".to_string()));
    assert_eq!(signer.algorithm(), "HS256");
}

#[test]
fn verify_eddsa_round_trip() {
    use crate::jwk::generate_eddsa;
    let key = generate_eddsa("test").expect("key generation failed");
    let signer = LocalSigner::from_eddsa_pem("test", key.private_pem.as_bytes()).unwrap();
    let claims = JwtClaims {
        iss: Some("issuer".to_string()),
        sub: Some("subject".to_string()),
        aud: Some(Audience::single("audience".to_string())),
        exp: Some(2_000_000_000),
        nbf: Some(0),
        iat: Some(0),
        jti: Some("jti".to_string()),
        extra: HashMap::new(),
    };
    let token = signer.sign(&claims).expect("signing failed");
    assert!(!token.is_empty());
    let decoded = signer
        .decode_signature_only(&token)
        .expect("decoding failed");
    assert_eq!(decoded.claims.sub, Some("subject".to_string()));
}

#[test]
fn jwt_claims_serialization() {
    let claims = JwtClaims {
        iss: Some("https://issuer.example.com".to_string()),
        sub: Some("user-123".to_string()),
        aud: Some(Audience::single("client-app".to_string())),
        exp: Some(2_000_000_000),
        nbf: Some(1_000_000_000),
        iat: Some(1_000_000_000),
        jti: Some("unique-jti".to_string()),
        extra: {
            let mut m = HashMap::new();
            m.insert("custom".to_string(), serde_json::json!("value"));
            m
        },
    };
    let json = serde_json::to_value(&claims).unwrap();
    assert_eq!(json["iss"], "https://issuer.example.com");
    assert_eq!(json["sub"], "user-123");
    assert_eq!(json["aud"], "client-app");
    assert_eq!(json["exp"], 2_000_000_000);
    assert_eq!(json["nbf"], 1_000_000_000);
    assert_eq!(json["iat"], 1_000_000_000);
    assert_eq!(json["jti"], "unique-jti");
    assert_eq!(json["custom"], "value");
    assert_eq!(json.as_object().unwrap().len(), 8);
}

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
fn sign_with_typ_and_x5c_preserves_alg_kid() {
    use qid_core::jwt::Signer;
    let key = generate_es256("x5c-kid").expect("key generation failed");
    let signer = LocalSigner::from_ec_pem("x5c-kid", key.private_pem.as_bytes()).expect("signer");
    let claims = JwtClaims {
        iss: None,
        sub: Some("subject".to_string()),
        aud: None,
        exp: Some(2_000_000_000),
        nbf: None,
        iat: None,
        jti: None,
        extra: HashMap::new(),
    };
    let x5c = vec!["Y2VydC1kZXIx".to_string(), "Y2VydC1kZXIy".to_string()];
    let token = signer
        .sign_with_typ_and_x5c(&claims, "oauth-authz-req+jwt", &x5c)
        .expect("x5c signing failed");
    let parts: Vec<&str> = token.split('.').collect();
    let header: serde_json::Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[0]).expect("header b64"))
            .expect("header json");
    assert_eq!(header["typ"], "oauth-authz-req+jwt");
    assert_eq!(header["alg"], "ES256");
    assert_eq!(header["kid"], "x5c-kid");
    assert_eq!(header["x5c"][0], "Y2VydC1kZXIx");
    // Existing path stays chain-free.
    let plain = signer.sign_with_typ(&claims, "JWT").expect("plain sign");
    let plain_header: serde_json::Value = serde_json::from_slice(
        &URL_SAFE_NO_PAD
            .decode(plain.split('.').next().unwrap())
            .expect("header b64"),
    )
    .expect("header json");
    assert!(plain_header.get("x5c").is_none());
    assert!(signer.sign_with_typ_and_x5c(&claims, "JWT", &[]).is_err());
    // Whitespace, non-canonical and empty-decoded entries must not sign.
    let padded = STANDARD.encode(b"a");
    assert_eq!(padded, "YQ==");
    for bad in [
        vec![format!(" {}", x5c[0])],
        vec![format!("{} ", x5c[0])],
        vec![format!("{}\n{}", &x5c[0][..4], &x5c[0][4..])],
        vec!["!!!not-base64!!!".to_string()],
        vec![padded.trim_end_matches('=').to_string()],
        vec![String::new()],
    ] {
        assert!(
            signer.sign_with_typ_and_x5c(&claims, "JWT", &bad).is_err(),
            "malformed x5c must be rejected: {bad:?}"
        );
    }
    // Remote signer embeds the same chain while keeping alg/kid.
    let transport = JwtRecordingRemoteSigner::new();
    let remote_token = remote_sign_jwt_with_x5c(&transport, &remote_config(), &claims, "JWT", &x5c)
        .expect("remote x5c sign");
    let remote_header: serde_json::Value = serde_json::from_slice(
        &URL_SAFE_NO_PAD
            .decode(remote_token.split('.').next().unwrap())
            .expect("header b64"),
    )
    .expect("header json");
    assert_eq!(remote_header["x5c"][0], "Y2VydC1kZXIx");
    assert_eq!(remote_header["alg"], "ES256");
    assert_eq!(remote_header["kid"], "kms-key-1");
    assert!(remote_sign_jwt_with_x5c(&transport, &remote_config(), &claims, "JWT", &[]).is_err());
    for bad in [
        vec![format!(" {}", x5c[0])],
        vec![padded.trim_end_matches('=').to_string()],
    ] {
        assert!(
            remote_sign_jwt_with_x5c(&transport, &remote_config(), &claims, "JWT", &bad).is_err(),
            "remote malformed x5c must be rejected: {bad:?}"
        );
    }
}

#[test]
fn decode_signature_only_pins_expiry_and_audience_contract() {
    // Contract: signature+alg verified, exp required and enforced with
    // 60s leeway; aud/iss/sub/nbf are not validated here.
    use qid_core::jwt::Signer;
    let key = generate_es256("contract").expect("key generation failed");
    let signer = LocalSigner::from_ec_pem("contract", key.private_pem.as_bytes()).unwrap();
    let base = JwtClaims {
        iss: Some("https://issuer.example.com".to_string()),
        sub: Some("subject".to_string()),
        aud: Some(Audience::single("audience".to_string())),
        exp: Some(2_000_000_000),
        nbf: Some(1_000_000_000),
        iat: Some(1_000_000_000),
        jti: Some("jti".to_string()),
        extra: HashMap::new(),
    };
    let valid = signer.sign(&base).expect("signing failed");
    assert!(signer.decode_signature_only(&valid).is_ok());
    assert!(signer.decode_with_aud(&valid, "audience").is_ok());

    let missing_aud = JwtClaims {
        aud: None,
        ..base.clone()
    };
    let missing_aud_token = signer.sign(&missing_aud).expect("signing failed");
    assert!(signer.decode_signature_only(&missing_aud_token).is_ok());
    assert!(
        signer
            .decode_with_aud(&missing_aud_token, "audience")
            .is_err()
    );

    let expired = JwtClaims {
        exp: Some(1_000_000_000),
        ..base.clone()
    };
    let expired_token = signer.sign(&expired).expect("signing failed");
    assert!(signer.decode_signature_only(&expired_token).is_err());

    let missing_exp = JwtClaims {
        exp: None,
        ..base.clone()
    };
    let missing_token = signer.sign(&missing_exp).expect("signing failed");
    assert!(signer.decode_signature_only(&missing_token).is_err());

    let future_nbf = JwtClaims {
        exp: Some(2_000_000_000),
        nbf: Some(3_000_000_000),
        ..base.clone()
    };
    let nbf_token = signer.sign(&future_nbf).expect("signing failed");
    assert!(signer.decode_signature_only(&nbf_token).is_ok());

    let other_aud = JwtClaims {
        aud: Some(Audience::single("other-audience".to_string())),
        ..base.clone()
    };
    let aud_token = signer.sign(&other_aud).expect("signing failed");
    assert!(signer.decode_signature_only(&aud_token).is_ok());
    assert!(signer.decode_with_aud(&aud_token, "audience").is_err());
}

#[test]
fn remote_decode_signature_only_pins_expiry_and_audience_contract() {
    use qid_core::jwt::Signer;
    let generated = generate_es256("kms-key-1").expect("key generation failed");
    let signing_key =
        Es256SigningKey::from_pkcs8_pem(&generated.private_pem).expect("private key should parse");
    let transport = Es256RemoteJwtTransport { signing_key };
    let signer = RemoteJwtSigner::new(transport, remote_config(), &generated.public_jwk)
        .expect("remote signer should be created");
    let base = JwtClaims {
        iss: Some("https://issuer.example.com".to_string()),
        sub: Some("subject".to_string()),
        aud: Some(Audience::single("audience".to_string())),
        exp: Some(2_000_000_000),
        nbf: Some(1_000_000_000),
        iat: Some(1_000_000_000),
        jti: Some("jti".to_string()),
        extra: HashMap::new(),
    };
    let valid = signer.sign(&base).expect("signing failed");
    assert!(signer.decode_signature_only(&valid).is_ok());
    assert!(signer.decode_with_aud(&valid, "audience").is_ok());

    let missing_aud = JwtClaims {
        aud: None,
        ..base.clone()
    };
    let missing_aud_token = signer.sign(&missing_aud).expect("signing failed");
    assert!(signer.decode_signature_only(&missing_aud_token).is_ok());
    assert!(
        signer
            .decode_with_aud(&missing_aud_token, "audience")
            .is_err()
    );

    let expired = JwtClaims {
        exp: Some(1_000_000_000),
        ..base.clone()
    };
    let expired_token = signer.sign(&expired).expect("signing failed");
    assert!(signer.decode_signature_only(&expired_token).is_err());

    let missing_exp = JwtClaims {
        exp: None,
        ..base.clone()
    };
    let missing_token = signer.sign(&missing_exp).expect("signing failed");
    assert!(signer.decode_signature_only(&missing_token).is_err());

    let future_nbf = JwtClaims {
        exp: Some(2_000_000_000),
        nbf: Some(3_000_000_000),
        ..base.clone()
    };
    let nbf_token = signer.sign(&future_nbf).expect("signing failed");
    assert!(signer.decode_signature_only(&nbf_token).is_ok());

    let other_aud = JwtClaims {
        aud: Some(Audience::single("other-audience".to_string())),
        ..base.clone()
    };
    let aud_token = signer.sign(&other_aud).expect("signing failed");
    assert!(signer.decode_signature_only(&aud_token).is_ok());
    assert!(signer.decode_with_aud(&aud_token, "audience").is_err());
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

#[test]
fn verify_rs256_round_trip() {
    // Use separate private key for signing and public key for verification
    // to work around jsonwebtoken 9.3.1 DecodingKey::from_rsa_pem bug
    // with PKCS#1 private key PEM extracting the public key.
    let rsa_private_pem = "-----BEGIN RSA PRIVATE KEY-----
MIIEogIBAAKCAQEA3lE0G0UlhG1KCeDQRnmJSY/Oyz8YV2gdmnrkNBK7kg9Y80x8
OlGeuFi/SgWgczu1AKjpGjoC2LhK3w2OhVSqwUUCyrUKH2qFD0e0InUIVn0hNQqd
M38T54jkvjBUPN6SaLvA23h5Fe6Ie2Abd3lQzku2iNeH+KZ0/RSTdFkLmkhTMW9v
fwf+at9xI1RdgDj/XetCUqqZ5GG1Wi0OEyQ5p9GWcF2O4WSmIV4IfouXoqF7vZWm
GIEa+Y3KQEsStWn29fvu8xbMY7imen7qO9zky5ikf4X4Fzgi7litiqbK6BLJMdHl
8WSvi5OVAasiPBrb9kccT/Iy6HHG2WXD/VQ66QIDAQABAoIBAAfvU8nn4kaLXI3E
9IYZaychHv9F251uCcV0Xq4Fn6R/T/xSFeqCdITtpPk0QXVvc37IKJa/LJAV5tU2
f4hefOA8UXTQ+KElrQVeOK2UqgUlPvDM1c7LWbdlPU3U/YK1Knpavi/PKVo5Ku2l
YOGXJsVQMj4I3FFphoosaHVqArYhTuXYfTHLgrxutAGHffXh5inLu3bWKqf3B6mP
uJfs2UwkRbJVgXAnCFmQzhOMhq//LVakSG4zhpsP8OKk9V3/fAIsdYEzGaseMaDB
D0LVvBytiHJzABv7Sj2imVxtMmzirSdW3VA3pHGQ5MynbRgdOlw4YEChD+stDpGy
s3RO1EECgYEA/5e7MAnr8nXCMU3BcxIAx3rkQ2iPNFjqaEa6YvP9Sjlj9sd5O6MK
OITdsMRNUt3xWFhD5WVoowuU6EJK7lazfSfabj/x9Q5aB9irLt5wXDTP5Zs/px7L
0TlavG80/VPPg1RUZHygpCNP8uKhJycjvh9EeHgB75n8EDTo6G7uvUECgYEA3qvl
yyvCsnQMCFXJQVB68ioKJ6Ie2EtvdkVoViadO2m27UiycbvAFiDo9E0aogLMQXUl
27vQknW0DJHY59bbI2yJ+TvFhHKlm3pIuXKS/qjojWzyaI6oZ/ycwda/z5FE84kG
omAuhz8FqZXh9008/5ytzC+tVWEmWrlOlng3i6kCgYAG4io7Z/j/xaYeN87e73wv
4yJkoltA+KgPeOAqLBIFPrhve/3K2mA7F3D1AsRmV+3ZCD+D3RBNW9F909M6ygD5
fOpID9bPV7ya+33YvErgYNe8gkrbkFvC3b2Q15ngvLIZAltnfWfCI+VSUEIw0MAI
rcTlTa4Xqtj8AsDHCb3KQQKBgEqSTvbnxOB2tMDl2eyhw0rugVAcny/Ys49sVzDi
5a1MDhMRUZF9SyseAmYunEi9nyIc1XztPUCPYqkC/x1Fe0Y1x09MkS12J7gWD9zr
XgcjEh6q6dPSUtvgYa8Y+EvPXsQgk7Q1ed+ZX5AXvgFQQKlqE1pabTY2vt2LSaJi
yFdhAoGAf5khMcHZ9eIrwrMEh9GtDhEujMNsjv+7CqMQxkHb83lqNgILOXOlgfc0
ZKsqO2M7Na+rJPO2pvLbM5RQM6oayvaZGYGkZxTl/HqTcXfaAUQ73NCloXSB6KHO
giO1Z/IjvBkDJIpJnxOgoHzm/dE5uPEoR97XHo6Vu2RdJYM/W/8=
-----END RSA PRIVATE KEY-----";
    let rsa_public_pem = "-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA3lE0G0UlhG1KCeDQRnmJ
SY/Oyz8YV2gdmnrkNBK7kg9Y80x8OlGeuFi/SgWgczu1AKjpGjoC2LhK3w2OhVSq
wUUCyrUKH2qFD0e0InUIVn0hNQqdM38T54jkvjBUPN6SaLvA23h5Fe6Ie2Abd3lQ
zku2iNeH+KZ0/RSTdFkLmkhTMW9vfwf+at9xI1RdgDj/XetCUqqZ5GG1Wi0OEyQ5
p9GWcF2O4WSmIV4IfouXoqF7vZWmGIEa+Y3KQEsStWn29fvu8xbMY7imen7qO9zk
y5ikf4X4Fzgi7litiqbK6BLJMdHl8WSvi5OVAasiPBrb9kccT/Iy6HHG2WXD/VQ6
6QIDAQAB
-----END PUBLIC KEY-----";
    let signer = LocalSigner {
        kid: "test-rsa".to_string(),
        algorithm: Algorithm::RS256,
        encoding_key: EncodingKey::from_rsa_pem(rsa_private_pem.as_bytes())
            .expect("RSA encoding key failed"),
        decoding_key: DecodingKey::from_rsa_pem(rsa_public_pem.as_bytes())
            .expect("RSA decoding key failed"),
        ec_signing_key: None,
    };
    let claims = JwtClaims {
        iss: Some("issuer".to_string()),
        sub: Some("subject".to_string()),
        aud: Some(Audience::single("audience".to_string())),
        exp: Some(2_000_000_000),
        nbf: Some(0),
        iat: Some(0),
        jti: Some("jti".to_string()),
        extra: HashMap::new(),
    };
    let token = signer.sign(&claims).expect("RS256 signing failed");
    assert!(!token.is_empty());
    let decoded = signer
        .decode_signature_only(&token)
        .expect("RS256 decoding failed");
    assert_eq!(decoded.claims.sub, Some("subject".to_string()));
    assert_eq!(signer.algorithm(), "RS256");
}

#[test]
fn verify_rejects_duplicate_payload_members_before_signature_use() {
    use p256::ecdsa::signature::Signer as _;
    let generated = generate_es256("dup-payload").expect("key generation failed");
    let signing_key =
        Es256SigningKey::from_pkcs8_pem(&generated.private_pem).expect("private key should parse");
    fn sign_raw(header_json: &str, payload_json: &str, signing_key: &Es256SigningKey) -> String {
        let header = URL_SAFE_NO_PAD.encode(header_json.as_bytes());
        let payload = URL_SAFE_NO_PAD.encode(payload_json.as_bytes());
        let signing_input = format!("{header}.{payload}");
        let signature: Es256Signature = signing_key.sign(signing_input.as_bytes());
        format!(
            "{signing_input}.{}",
            URL_SAFE_NO_PAD.encode(signature.to_bytes())
        )
    }
    let header = r#"{"alg":"ES256","typ":"JWT"}"#;
    // Duplicate `sub` alongside otherwise-valid claims: the signature is
    // valid for these exact bytes, so only the strict pre-check rejects it.
    let duplicate_payload = r#"{"iss":"https://issuer.example.com","aud":"audience","exp":2000000000,"sub":"a","sub":"b"}"#;
    let token = sign_raw(header, duplicate_payload, &signing_key);
    let err = verify_jwt_signature_with_jwk(&token, &generated.public_jwk, "ES256")
        .expect_err("duplicate payload must be rejected");
    assert!(
        err.message().contains("JWT payload JSON parse failed"),
        "duplicate payload must fail strict decoding, got: {err:?}"
    );
    let err = verify_jwt_signature_with_claims(
        &token,
        &generated.public_jwk,
        "ES256",
        "audience",
        "https://issuer.example.com",
    )
    .expect_err("duplicate payload must be rejected through the claims path");
    assert!(
        err.message().contains("JWT payload JSON parse failed"),
        "duplicate payload must fail strict decoding in claims path, got: {err:?}"
    );
    // A duplicate header member is rejected on the same strict path even
    // though its signature is valid for the duplicated bytes.
    let duplicate_header = r#"{"alg":"ES256","alg":"none","typ":"JWT"}"#;
    let payload =
        r#"{"iss":"https://issuer.example.com","aud":"audience","exp":2000000000,"sub":"a"}"#;
    let token = sign_raw(duplicate_header, payload, &signing_key);
    let err = verify_jwt_signature_with_jwk(&token, &generated.public_jwk, "ES256")
        .expect_err("duplicate header must be rejected");
    assert!(
        err.message().contains("JWT header JSON parse failed"),
        "duplicate header must fail strict decoding, got: {err:?}"
    );
}
