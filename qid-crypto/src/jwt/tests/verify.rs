use super::*;
use crate::jwk::generate_es256;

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
