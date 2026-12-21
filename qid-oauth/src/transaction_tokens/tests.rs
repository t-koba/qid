use super::*;

#[test]
fn transaction_token_constructs() {
    let tt = TransactionToken::new(
        "https://as.example.com",
        "user-1",
        "api://resource",
        "POST",
        "/api/data",
    );
    assert_eq!(tt.tx.method, "POST");
    assert!(tt.jti.len() > 10);
}

#[test]
fn encoded_transaction_token_preserves_optional_confirmation() {
    use qid_core::jwt::Signer;

    let key = qid_crypto::jwk::generate_es256("transaction-test").unwrap();
    let signer =
        qid_crypto::LocalSigner::from_ec_pem("transaction-test", key.private_pem.as_bytes())
            .unwrap();
    for cnf in [None, Some(serde_json::json!({"jkt": "key-thumbprint"}))] {
        let mut tt = TransactionToken::new(
            "https://as.example.com",
            "user-1",
            "api://resource",
            "POST",
            "/api/data",
        );
        if let Some(cnf) = &cnf {
            tt = tt.with_cnf(cnf.clone());
        }
        let token = tt.encode(&signer).unwrap();
        let decoded = signer.decode_with_aud(&token, &tt.aud).unwrap();
        let claims = serde_json::to_value(decoded.claims).unwrap();
        let mut expected = serde_json::json!({
            "iss": tt.iss,
            "sub": tt.sub,
            "aud": tt.aud,
            "exp": tt.exp,
            "nbf": tt.iat,
            "iat": tt.iat,
            "jti": tt.jti,
            "tx": tt.tx,
        });
        if let Some(cnf) = cnf {
            expected["cnf"] = cnf;
        } else {
            assert!(claims.get("cnf").is_none());
        }
        assert_eq!(claims, expected);
    }
}

#[test]
fn transaction_context_serializes() {
    let ctx = TransactionContext {
        method: "GET".to_string(),
        path: "/api/resource".to_string(),
        request: None,
        resource: Some("urn:example:resource".to_string()),
        action: Some("read".to_string()),
    };
    let json = serde_json::to_value(&ctx).unwrap();
    assert_eq!(json["method"], "GET");
    assert_eq!(json["action"], "read");
}
