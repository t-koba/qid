use super::*;
use qid_core::jwt::{Audience, JwtClaims, Signer};
use std::collections::HashMap;

struct RecordingRemoteSigner {
    response: RemoteSigningResponse,
    health: RemoteSignerHealth,
}

impl RemoteSignerTransport for RecordingRemoteSigner {
    fn sign(&self, request: RemoteSigningRequest) -> Result<RemoteSigningResponse, String> {
        assert_eq!(request.key_id, "kms-key-1");
        assert_eq!(request.algorithm, "ES256");
        assert_eq!(request.signing_input, b"payload".to_vec());
        Ok(self.response.clone())
    }

    fn health(&self, _config: &RemoteSignerConfig) -> Result<RemoteSignerHealth, String> {
        Ok(self.health.clone())
    }
}

fn config() -> RemoteSignerConfig {
    RemoteSignerConfig {
        provider: RemoteSignerProvider::Kms,
        key_id: "kms-key-1".to_string(),
        algorithm: "ES256".to_string(),
        endpoint: "https://kms.example/sign".to_string(),
        health_check_required: true,
        timeout_ms: 500,
    }
}

#[test]
fn remote_signer_rejects_invalid_config() {
    let mut cfg = config();
    cfg.algorithm = "HS256".to_string();

    assert!(validate_remote_signer_config(&cfg).is_err());
}

#[test]
fn remote_signer_validates_response_binding() {
    let transport = RecordingRemoteSigner {
        response: RemoteSigningResponse {
            key_id: "kms-key-1".to_string(),
            algorithm: "ES256".to_string(),
            signature: b"sig".to_vec(),
        },
        health: RemoteSignerHealth {
            reachable: true,
            key_available: true,
            latency_ms: 10,
        },
    };

    let response = remote_sign(&transport, &config(), b"payload".to_vec()).unwrap();

    assert_eq!(response.signature, b"sig".to_vec());
}

#[test]
fn remote_signer_readiness_fails_closed_on_latency() {
    let transport = RecordingRemoteSigner {
        response: RemoteSigningResponse {
            key_id: "kms-key-1".to_string(),
            algorithm: "ES256".to_string(),
            signature: b"sig".to_vec(),
        },
        health: RemoteSignerHealth {
            reachable: true,
            key_available: true,
            latency_ms: 700,
        },
    };

    let readiness = check_remote_signer_readiness(&transport, &config());

    assert!(!readiness.ready);
    assert!(
        readiness
            .reasons
            .contains(&"remote signer latency exceeds timeout".to_string())
    );
}

#[test]
fn keyring_generates_and_loads_eddsa_keys() {
    let mut keyring = Keyring::new("realm-signing");
    keyring
        .generate_eddsa("eddsa-1")
        .expect("EdDSA generation failed");

    keyring.validate().expect("keyring should be valid");
    assert_eq!(keyring.active_kid(), "eddsa-1");
    assert_eq!(keyring.jwks().keys[0].kty, "OKP");
    assert_eq!(keyring.jwks().keys[0].crv.as_deref(), Some("Ed25519"));
    assert_eq!(keyring.jwks().keys[0].alg.as_deref(), Some("EdDSA"));

    let claims = JwtClaims {
        iss: Some("issuer".to_string()),
        sub: Some("subject".to_string()),
        aud: Some(Audience::single("audience".to_string())),
        exp: Some(2_000_000_000),
        nbf: None,
        iat: None,
        jti: None,
        extra: HashMap::new(),
    };
    let token = keyring
        .active_signer()
        .expect("active signer")
        .sign(&claims)
        .expect("JWT signing failed");
    let decoded = keyring
        .active_signer()
        .expect("active signer")
        .decode_signature_only(&token)
        .expect("JWT decoding failed");
    assert_eq!(decoded.claims.sub.as_deref(), Some("subject"));

    let generated = generate_eddsa("eddsa-2").expect("EdDSA generation failed");
    let mut loaded = Keyring::new("loaded");
    loaded
        .load_eddsa("eddsa-2", &generated.private_pem)
        .expect("EdDSA load failed");
    assert_eq!(loaded.jwks().keys[0].kid, "eddsa-2");
}

#[test]
fn keyring_publishes_successor_before_promoting_it() {
    let mut keyring = Keyring::new("realm-signing");
    keyring
        .generate_es256("old")
        .expect("ES256 generation failed");
    keyring
        .generate_next_es256("new")
        .expect("ES256 successor generation failed");

    assert_eq!(keyring.active_kid(), "old");
    assert_eq!(keyring.next_kid(), Some("new"));
    assert_eq!(
        keyring
            .jwks()
            .keys
            .iter()
            .map(|jwk| jwk.kid.as_str())
            .collect::<Vec<_>>(),
        vec!["old", "new"]
    );

    let claims = JwtClaims {
        iss: Some("issuer".to_string()),
        sub: Some("subject".to_string()),
        aud: Some(Audience::single("audience".to_string())),
        exp: Some(2_000_000_000),
        nbf: None,
        iat: None,
        jti: None,
        extra: HashMap::new(),
    };
    let old_token = keyring
        .active_signer()
        .expect("active signer")
        .sign(&claims)
        .expect("old JWT signing failed");

    keyring.rotate();

    assert_eq!(keyring.active_kid(), "new");
    assert_eq!(keyring.previous_kids(), &["old".to_string()]);
    assert_eq!(
        keyring
            .jwks()
            .keys
            .iter()
            .map(|jwk| jwk.kid.as_str())
            .collect::<Vec<_>>(),
        vec!["old", "new"]
    );
    let decoded = keyring
        .decoding_signer("old")
        .expect("previous signer must remain available")
        .decode_signature_only(&old_token)
        .expect("old JWT must verify during overlap");
    assert_eq!(decoded.claims.sub.as_deref(), Some("subject"));
}
#[test]
fn remote_signer_response_rejects_duplicate_members() {
    for body in [
        br#"{"key_id":"k","key_id":"other","algorithm":"ES256","signature":"AA=="}"#.as_slice(),
        br#"{"key_id":"k","algorithm":"ES256","signature":"AA==","extra":{"x":1,"x":2}}"#
            .as_slice(),
    ] {
        let err = parse_response_body(body).expect_err("duplicate members must fail closed");
        assert!(
            err.contains("duplicate JSON member name"),
            "unexpected error: {err}"
        );
    }
    let value = parse_response_body(br#"{"key_id":"k","algorithm":"ES256","signature":"AA=="}"#)
        .expect("valid response must parse");
    assert_eq!(value["key_id"], "k");
}
