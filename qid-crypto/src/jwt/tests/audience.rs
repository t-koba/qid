use super::*;
use crate::jwk::generate_es256;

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
