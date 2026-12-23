use super::*;

#[test]
fn revoked_credential_rejects_presentation() {
    let claims = BTreeMap::from([("sub".to_string(), json!("user-1"))]);
    let (mut credential, _) = issue_sd_jwt_credential(
        "https://issuer.example",
        "user-1",
        claims,
        &[],
        3600,
        86400,
        "https://issuer.example/status/1",
    )
    .unwrap();
    let credential_id = credential.status.credential_id.clone();
    let registry = HashMap::from([(credential_id.clone(), credential.status.clone())]);
    let registry = revoke_credential(registry, &credential_id, "account_closed").unwrap();
    credential.status = registry.get(&credential_id).cloned().unwrap();

    let err = verify_presentation_claims(
        &credential,
        &BTreeMap::new(),
        &["sub".to_string()],
        credential.issued_at,
    )
    .unwrap_err();

    assert!(err.to_string().contains("revoked"));
}

#[test]
fn holder_bound_presentation_requires_matching_proof() {
    let key = generate_es256("holder").unwrap();
    let binding = holder_binding_from_jwk(&key.public_jwk).unwrap();
    let claims = BTreeMap::from([("sub".to_string(), json!("user-1"))]);
    let (mut credential, _) = issue_sd_jwt_credential(
        "https://issuer.example",
        "user-1",
        claims,
        &[],
        3600,
        86400,
        "https://issuer.example/status/1",
    )
    .unwrap();
    credential.holder_binding = Some(binding.clone());

    let now = credential.issued_at;
    let proof = sign_es256_jwt_with_jwk_header(
        key.private_pem.as_bytes(),
        &key.public_jwk,
        "openid4vp-proof+jwt",
        &json!({
            "iss": binding.jwk_thumbprint,
            "aud": "https://verifier.example",
            "nonce": "nonce-1",
            "iat": now,
            "jti": "proof-1",
            "credential_id": credential.status.credential_id,
            "cnf": { "jkt": binding.jwk_thumbprint }
        }),
    )
    .unwrap();

    verify_presentation_proof(
        &credential,
        credential.holder_binding.as_ref().unwrap(),
        &PresentationProof { jwt: proof.clone() },
        "https://verifier.example",
        "nonce-1",
        now,
    )
    .unwrap();

    let err = verify_presentation_proof(
        &credential,
        credential.holder_binding.as_ref().unwrap(),
        &PresentationProof { jwt: proof },
        "https://other-verifier.example",
        "nonce-1",
        now,
    )
    .unwrap_err();
    assert!(err.to_string().contains("audience"));
}
