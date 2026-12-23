use super::*;

#[test]
fn inbound_idp_token_rejects_hmac_alg_fail_closed() {
    use jsonwebtoken::{Algorithm, EncodingKey, Header};
    let now = qid_core::util::now_seconds() as usize;
    let claims = serde_json::json!({
        "iss": "https://login.corp.example",
        "aud": "corp-client",
        "exp": now + 600,
        "sub": "user-1",
    });
    let header = Header::new(Algorithm::HS256);
    let key = EncodingKey::from_secret(b"corp-client-secret-that-must-never-verify");
    let token = jsonwebtoken::encode(&header, &claims, &key).expect("sign HS token");
    // Provider carries both a code-exchange secret and a JWKS: the header
    // must not be able to reroute verification onto the secret.
    let provider = InboundIdentityProvider {
        id: "corp-oidc".to_string(),
        kind: InboundProviderKind::Oidc,
        issuer: "https://login.corp.example".to_string(),
        enabled: true,
        domains: vec!["corp.example".to_string()],
        social_provider: None,
        jit_provisioning: true,
        account_linking: true,
        client_id: Some("corp-client".to_string()),
        client_secret: Some("corp-client-secret-that-must-never-verify".to_string()),
        token_url: None,
        userinfo_url: None,
        jwks_uri: None,
        jwks: Some(serde_json::json!({"keys": []})),
        saml_signing_certificates: Vec::new(),
        trusted_audiences: Vec::new(),
        kerberos_spnego: None,
        claim_mappings: Vec::new(),
    };
    let err = verify_inbound_idp_token(
        &token,
        &provider,
        "https://login.corp.example",
        "corp-client",
    )
    .unwrap_err();
    assert_eq!(federation_error_code(&err), "symmetric_alg_not_allowed");
}

#[test]
fn inbound_idp_token_enforces_explicit_audience_trust() {
    use qid_crypto::jwk::generate_es256;

    let pair = generate_es256("aud-trust").expect("generate ES256");
    let mut public = serde_json::to_value(&pair.public_jwk).expect("jwk json");
    public["alg"] = serde_json::json!("ES256");
    let jwks = serde_json::json!({ "keys": [public] });
    let encoding =
        jsonwebtoken::EncodingKey::from_ec_pem(pair.private_pem.as_bytes()).expect("ec pem");

    fn provider_with_trust(
        jwks: serde_json::Value,
        trusted: Vec<String>,
    ) -> InboundIdentityProvider {
        InboundIdentityProvider {
            id: "corp-oidc".to_string(),
            kind: InboundProviderKind::Oidc,
            issuer: "https://login.corp.example".to_string(),
            enabled: true,
            domains: vec!["corp.example".to_string()],
            social_provider: None,
            jit_provisioning: true,
            account_linking: true,
            client_id: Some("corp-client".to_string()),
            client_secret: None,
            token_url: None,
            userinfo_url: None,
            jwks_uri: None,
            jwks: Some(jwks),
            saml_signing_certificates: Vec::new(),
            trusted_audiences: trusted,
            kerberos_spnego: None,
            claim_mappings: Vec::new(),
        }
    }

    fn sign(aud: serde_json::Value, key: &jsonwebtoken::EncodingKey) -> String {
        let now = qid_core::util::now_seconds() as usize;
        let claims = serde_json::json!({
            "iss": "https://login.corp.example",
            "aud": aud,
            "exp": now + 600,
            "sub": "user-1",
        });
        let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::ES256);
        header.kid = Some("aud-trust".to_string());
        jsonwebtoken::encode(&header, &claims, key).expect("sign token")
    }

    // String `aud` equal to the configured client_id verifies.
    let strict = provider_with_trust(jwks.clone(), Vec::new());
    let verified = verify_inbound_idp_token(
        &sign(serde_json::json!("corp-client"), &encoding),
        &strict,
        "https://login.corp.example",
        "corp-client",
    )
    .expect("string client_id audience verifies");
    assert_eq!(verified.get("sub").and_then(|v| v.as_str()), Some("user-1"));

    // One-element array holding only the client_id verifies.
    let verified = verify_inbound_idp_token(
        &sign(serde_json::json!(["corp-client"]), &encoding),
        &strict,
        "https://login.corp.example",
        "corp-client",
    )
    .expect("single-element client_id array verifies");
    assert_eq!(verified.get("sub").and_then(|v| v.as_str()), Some("user-1"));

    // Array without the client_id is rejected even though every entry is a string.
    let err = verify_inbound_idp_token(
        &sign(serde_json::json!(["other-app"]), &encoding),
        &strict,
        "https://login.corp.example",
        "corp-client",
    )
    .unwrap_err();
    assert!(
        matches!(
            federation_error_code(&err),
            "token_verification_failed" | "audience_mismatch"
        ),
        "array missing client_id must be rejected, got {}",
        federation_error_code(&err)
    );

    // Array pairing the client_id with an untrusted extra audience is rejected:
    // the expected audience is present, so only the explicit trust policy fails it.
    let err = verify_inbound_idp_token(
        &sign(
            serde_json::json!(["corp-client", "untrusted-extra"]),
            &encoding,
        ),
        &strict,
        "https://login.corp.example",
        "corp-client",
    )
    .unwrap_err();
    assert_eq!(federation_error_code(&err), "untrusted_audience");

    // The same array verifies once the extra audience is explicitly trusted.
    let trusting = provider_with_trust(jwks.clone(), vec!["untrusted-extra".to_string()]);
    let verified = verify_inbound_idp_token(
        &sign(
            serde_json::json!(["corp-client", "untrusted-extra"]),
            &encoding,
        ),
        &trusting,
        "https://login.corp.example",
        "corp-client",
    )
    .expect("explicitly trusted extra audience verifies");
    assert_eq!(verified.get("sub").and_then(|v| v.as_str()), Some("user-1"));

    // Malformed non-string `aud` members fail closed: jsonwebtoken rejects
    // the token during decoding, or the explicit trust check does.
    let err = verify_inbound_idp_token(
        &sign(serde_json::json!(["corp-client", 42]), &encoding),
        &trusting,
        "https://login.corp.example",
        "corp-client",
    )
    .unwrap_err();
    assert!(
        matches!(
            federation_error_code(&err),
            "token_verification_failed" | "invalid_audience"
        ),
        "malformed aud must fail closed, got {}",
        federation_error_code(&err)
    );
}

#[test]
fn inbound_idp_token_rejects_duplicate_payload_members() {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use qid_crypto::jwk::generate_es256;

    let pair = generate_es256("payload-dup").expect("generate ES256");
    let mut public = serde_json::to_value(&pair.public_jwk).expect("jwk json");
    public["alg"] = serde_json::json!("ES256");
    let provider = InboundIdentityProvider {
        id: "corp-oidc".to_string(),
        kind: InboundProviderKind::Oidc,
        issuer: "https://login.corp.example".to_string(),
        enabled: true,
        domains: vec!["corp.example".to_string()],
        social_provider: None,
        jit_provisioning: true,
        account_linking: true,
        client_id: Some("corp-client".to_string()),
        client_secret: None,
        token_url: None,
        userinfo_url: None,
        jwks_uri: None,
        jwks: Some(serde_json::json!({ "keys": [public] })),
        saml_signing_certificates: Vec::new(),
        trusted_audiences: Vec::new(),
        kerberos_spnego: None,
        claim_mappings: Vec::new(),
    };
    let encoding =
        jsonwebtoken::EncodingKey::from_ec_pem(pair.private_pem.as_bytes()).expect("ec pem");
    let now = qid_core::util::now_seconds() as usize;
    let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::ES256);
    header.kid = Some("payload-dup".to_string());
    let valid_claims = serde_json::json!({
        "iss": "https://login.corp.example",
        "aud": "corp-client",
        "exp": now + 600,
        "sub": "user-1",
    });
    let valid_token =
        jsonwebtoken::encode(&header, &valid_claims, &encoding).expect("sign valid token");
    let verified = verify_inbound_idp_token(
        &valid_token,
        &provider,
        "https://login.corp.example",
        "corp-client",
    )
    .expect("valid token verifies");
    assert_eq!(verified.get("sub").and_then(|v| v.as_str()), Some("user-1"));

    // Sign raw payload bytes so the configured key produces a genuinely valid
    // signature over a claims object with duplicate member names.
    let header_segment = valid_token.split('.').next().expect("JWT has a header");
    let sign_payload = |payload: &str| {
        let message = format!(
            "{header_segment}.{}",
            URL_SAFE_NO_PAD.encode(payload.as_bytes())
        );
        let signature = jsonwebtoken::crypto::sign(
            message.as_bytes(),
            &encoding,
            jsonwebtoken::Algorithm::ES256,
        )
        .expect("sign crafted token");
        format!("{message}.{signature}")
    };

    // jsonwebtoken would keep the last `sub` while another reader of the same
    // bytes could see the first; neither value may authorize the token.
    let duplicate_sub = sign_payload(&format!(
        r#"{{"iss":"https://login.corp.example","aud":"corp-client","exp":{},"sub":"user-1","sub":"attacker"}}"#,
        now + 600
    ));
    let err = verify_inbound_idp_token(
        &duplicate_sub,
        &provider,
        "https://login.corp.example",
        "corp-client",
    )
    .unwrap_err();
    assert_eq!(federation_error_code(&err), "token_payload_decode_failed");

    let nested_duplicate = sign_payload(&format!(
        r#"{{"iss":"https://login.corp.example","aud":"corp-client","exp":{},"sub":"user-1","claims":{{"acr":"loa-1","acr":"loa-3"}}}}"#,
        now + 600
    ));
    let err = verify_inbound_idp_token(
        &nested_duplicate,
        &provider,
        "https://login.corp.example",
        "corp-client",
    )
    .unwrap_err();
    assert_eq!(federation_error_code(&err), "token_payload_decode_failed");
}
