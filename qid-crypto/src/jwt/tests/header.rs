use super::*;
use crate::jwk::generate_es256;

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
