use super::*;
use qid_core::jwt::{Audience, JwtClaims, Signer};
use qid_crypto::{LocalSigner, jwk::generate_es256};
use std::collections::HashMap;

struct Fixture {
    issuer_signer: LocalSigner,
    holder_private_pem: String,
    issuer: String,
    vct: String,
    status: VcCredentialStatusRecord,
    audience: String,
    nonce: String,
    now: u64,
    issuer_jwt: String,
    disclosures: Vec<String>,
    sd_part: String,
    kb_jwt: String,
    presentation: String,
}

fn test_policy() -> DcSdJwtOid4VpPolicy {
    DcSdJwtOid4VpPolicy {
        max_presentation_bytes: 32_768,
        key_binding_max_age_seconds: 300,
        clock_skew_seconds: 60,
    }
}

fn salt_for(label: &str) -> String {
    // Deterministic 128-bit test salt: first 16 bytes of SHA-256.
    let hash = qid_core::util::sha256(format!("test-salt-{label}-0001").as_bytes());
    qid_core::util::base64_url_encode(&hash[..16])
}

fn holder_cnf_jwk(holder: &Jwk) -> Value {
    let mut map = serde_json::Map::new();
    map.insert("kty".to_string(), Value::String(holder.kty.clone()));
    if let Some(crv) = holder.crv.clone() {
        map.insert("crv".to_string(), Value::String(crv));
    }
    if let Some(x) = holder.x.clone() {
        map.insert("x".to_string(), Value::String(x));
    }
    if let Some(y) = holder.y.clone() {
        map.insert("y".to_string(), Value::String(y));
    }
    if let Some(n) = holder.n.clone() {
        map.insert("n".to_string(), Value::String(n));
    }
    if let Some(e) = holder.e.clone() {
        map.insert("e".to_string(), Value::String(e));
    }
    Value::Object(map)
}

fn build_fixture() -> Fixture {
    let now = qid_core::util::now_seconds();
    let issuer_key = generate_es256("test-issuer").expect("issuer key");
    let issuer_signer = LocalSigner::from_ec_pem("test-issuer", issuer_key.private_pem.as_bytes())
        .expect("issuer signer");
    let holder = generate_es256("test-holder").expect("holder key");
    let holder_signer = LocalSigner::from_ec_pem("test-holder", holder.private_pem.as_bytes())
        .expect("holder signer");
    let issuer = "https://id.example.com".to_string();
    let vct = "https://id.example.com/vc/v1/types/qid_identity/v1".to_string();
    let credential_id = format!("cred-{}", ulid::Ulid::new());
    let status_endpoint = format!("https://id.example.com/vc/v1/status/{credential_id}");
    let subject = "user-123".to_string();
    let issued_at = now;
    let expires_at = now + 3600;
    let claims: Vec<(String, Value)> = vec![
        ("sub".to_string(), Value::String(subject.clone())),
        (
            "email".to_string(),
            Value::String("user@example.com".to_string()),
        ),
        ("name".to_string(), Value::String("Test User".to_string())),
    ];
    let mut disclosures = Vec::new();
    let mut digests = Vec::new();
    for (name, value) in &claims {
        let salt = salt_for(name);
        let (disclosure, digest) =
            crate::issuer::rfc9901_object_disclosure(&salt, name, value).expect("disclosure");
        disclosures.push(disclosure);
        digests.push(digest);
    }
    disclosures.sort();
    digests.sort();
    let mut extra = HashMap::new();
    extra.insert("vct".to_string(), Value::String(vct.clone()));
    extra.insert(
        "cnf".to_string(),
        serde_json::json!({ "jwk": holder_cnf_jwk(&holder.public_jwk) }),
    );
    extra.insert(
        "qid_status".to_string(),
        serde_json::json!({
            "credential_id": credential_id,
            "status_endpoint": status_endpoint,
        }),
    );
    extra.insert("_sd_alg".to_string(), Value::String("sha-256".to_string()));
    extra.insert(
        "_sd".to_string(),
        Value::Array(digests.iter().map(|d| Value::String(d.clone())).collect()),
    );
    let issuer_claims = JwtClaims {
        iss: Some(issuer.clone()),
        sub: None,
        aud: None,
        exp: Some(expires_at as usize),
        nbf: Some(issued_at as usize),
        iat: Some(issued_at as usize),
        jti: None,
        extra,
    };
    let issuer_jwt = issuer_signer
        .sign_with_typ(&issuer_claims, "dc+sd-jwt")
        .expect("issuer jwt");
    let mut sd_part = issuer_jwt.clone();
    sd_part.push('~');
    for disclosure in &disclosures {
        sd_part.push_str(disclosure);
        sd_part.push('~');
    }
    let sd_hash = qid_core::util::sha256_base64url(sd_part.as_bytes());
    let audience = "https://verifier.example.com/cb".to_string();
    let nonce = "oid4vp-request-nonce-001".to_string();
    let mut kb_extra = HashMap::new();
    kb_extra.insert("nonce".to_string(), Value::String(nonce.clone()));
    kb_extra.insert("sd_hash".to_string(), Value::String(sd_hash));
    let kb_claims = JwtClaims {
        iss: None,
        sub: None,
        aud: Some(Audience::Single(audience.clone())),
        exp: None,
        nbf: None,
        iat: Some(now as usize),
        jti: None,
        extra: kb_extra,
    };
    let kb_jwt = holder_signer
        .sign_with_typ(&kb_claims, "kb+jwt")
        .expect("kb jwt");
    let presentation = format!("{sd_part}{kb_jwt}");
    let status = VcCredentialStatusRecord {
        credential_id: credential_id.clone(),
        realm_id: "test".to_string(),
        subject: subject.clone(),
        issuer: issuer.clone(),
        status_list_uri: status_endpoint.clone(),
        issued_at,
        expires_at,
        revoked: false,
        revocation_reason: None,
        revoked_at: None,
        status_list_index: None,
    };
    Fixture {
        issuer_signer,
        holder_private_pem: holder.private_pem.clone(),
        issuer,
        vct,
        status,
        audience,
        nonce,
        now,
        issuer_jwt,
        disclosures,
        sd_part,
        kb_jwt,
        presentation,
    }
}

fn requested(names: &[&str]) -> Vec<String> {
    names.iter().map(|s| s.to_string()).collect()
}

fn rebuild_kb(
    holder_private_pem: &str,
    audience: &str,
    nonce: &str,
    iat: u64,
    sd_hash: &str,
    typ: &str,
) -> String {
    use p256::ecdsa::signature::Signer as _;
    use p256::pkcs8::DecodePrivateKey;
    let header = serde_json::json!({ "alg": "ES256", "typ": typ });
    let payload = serde_json::json!({
        "aud": audience,
        "nonce": nonce,
        "iat": iat,
        "sd_hash": sd_hash,
    });
    let header_b64 =
        qid_core::util::base64_url_encode(serde_json::to_vec(&header).expect("header").as_slice());
    let payload_b64 = qid_core::util::base64_url_encode(
        serde_json::to_vec(&payload).expect("payload").as_slice(),
    );
    let signing_input = format!("{header_b64}.{payload_b64}");
    let key = p256::ecdsa::SigningKey::from_pkcs8_pem(holder_private_pem).expect("key");
    let signature: p256::ecdsa::Signature = key.sign(signing_input.as_bytes());
    format!(
        "{signing_input}.{}",
        qid_core::util::base64_url_encode(signature.to_bytes().as_slice())
    )
}

#[test]
fn accepts_valid_presentation_with_only_requested_claims() {
    let fixture = build_fixture();
    let policy = test_policy();
    let verification = verify_dc_sd_jwt_oid4vp_presentation(
        &fixture.issuer_signer,
        &fixture.issuer,
        &fixture.vct,
        &fixture.status,
        &fixture.presentation,
        &fixture.audience,
        &fixture.nonce,
        &requested(&["email"]),
        &policy,
        fixture.now,
    )
    .expect("valid presentation must verify");
    assert_eq!(verification.issuer, fixture.issuer);
    assert_eq!(verification.credential_id, fixture.status.credential_id);
    assert_eq!(verification.expires_at, fixture.status.expires_at);
    assert_eq!(verification.status_endpoint, fixture.status.status_list_uri);
    assert_eq!(verification.verified_claims.len(), 1);
    assert_eq!(
        verification.verified_claims.get("email"),
        Some(&Value::String("user@example.com".to_string()))
    );
    // Only requested claims are returned; disclosed sub was validated
    // but must not be returned when unrequested.
    assert!(!verification.verified_claims.contains_key("sub"));
    assert!(!verification.verified_claims.contains_key("name"));
    // No status subject is exposed outside explicitly requested claims.
    let json = serde_json::to_value(&verification).expect("serializes");
    assert!(json.get("subject").is_none(), "subject field must be gone");
    assert!(!json.to_string().contains(&fixture.status.subject));
}

fn disclosure_claim_name(disclosure: &str) -> String {
    let decoded = base64::Engine::decode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        disclosure.as_bytes(),
    )
    .expect("decode");
    let parsed: Value = serde_json::from_slice(&decoded).expect("json");
    parsed.as_array().expect("array")[1]
        .as_str()
        .expect("name")
        .to_string()
}

fn selective_presentation(fixture: &Fixture, keep: &[&str]) -> String {
    let kept: Vec<String> = fixture
        .disclosures
        .iter()
        .filter(|d| keep.contains(&disclosure_claim_name(d).as_str()))
        .cloned()
        .collect();
    assert!(
        !kept.is_empty(),
        "selective presentation must keep disclosures"
    );
    let mut sd_part = format!("{}~", fixture.issuer_jwt);
    for disclosure in &kept {
        sd_part.push_str(disclosure);
        sd_part.push('~');
    }
    let sd_hash = qid_core::util::sha256_base64url(sd_part.as_bytes());
    let kb_jwt = rebuild_kb(
        &fixture.holder_private_pem,
        &fixture.audience,
        &fixture.nonce,
        fixture.now,
        &sd_hash,
        "kb+jwt",
    );
    format!("{sd_part}{kb_jwt}")
}

#[test]
fn accepts_email_only_disclosure_for_email_only_request() {
    // Selective disclosure: only `email` is disclosed and only `email`
    // is requested; absent `sub` must be allowed.
    let fixture = build_fixture();
    let policy = test_policy();
    let presentation = selective_presentation(&fixture, &["email"]);
    let verification = verify_dc_sd_jwt_oid4vp_presentation(
        &fixture.issuer_signer,
        &fixture.issuer,
        &fixture.vct,
        &fixture.status,
        &presentation,
        &fixture.audience,
        &fixture.nonce,
        &requested(&["email"]),
        &policy,
        fixture.now,
    )
    .expect("email-only disclosure must verify for email-only request");
    assert_eq!(verification.verified_claims.len(), 1);
    assert_eq!(
        verification.verified_claims.get("email"),
        Some(&Value::String("user@example.com".to_string()))
    );
    assert!(!verification.verified_claims.contains_key("sub"));
    let json = serde_json::to_value(&verification).expect("serializes");
    assert!(json.get("subject").is_none());
    assert!(!json.to_string().contains(&fixture.status.subject));
}

#[test]
fn returns_subject_only_when_explicitly_requested() {
    let fixture = build_fixture();
    let policy = test_policy();
    let verification = verify_dc_sd_jwt_oid4vp_presentation(
        &fixture.issuer_signer,
        &fixture.issuer,
        &fixture.vct,
        &fixture.status,
        &fixture.presentation,
        &fixture.audience,
        &fixture.nonce,
        &requested(&["sub"]),
        &policy,
        fixture.now,
    )
    .expect("requested subject must verify");
    assert_eq!(verification.verified_claims.len(), 1);
    assert_eq!(
        verification.verified_claims.get("sub"),
        Some(&Value::String(fixture.status.subject.clone()))
    );
    let result = serde_json::to_value(&verification).expect("serializes");
    assert!(result.get("subject").is_none());
}

#[test]
fn rejects_disclosed_mismatched_sub_even_when_unrequested() {
    // A disclosed `sub` that does not match status must fail even when
    // only `email` was requested.
    let fixture = build_fixture();
    let policy = test_policy();
    let mut mismatched = fixture.status.clone();
    mismatched.subject = "someone-else".to_string();
    let result = verify_dc_sd_jwt_oid4vp_presentation(
        &fixture.issuer_signer,
        &fixture.issuer,
        &fixture.vct,
        &mismatched,
        &fixture.presentation,
        &fixture.audience,
        &fixture.nonce,
        &requested(&["email"]),
        &policy,
        fixture.now,
    );
    assert!(result.is_err(), "mismatched disclosed sub must fail");
    let message = result.expect_err("must fail").to_string();
    assert!(!message.contains("user-123"));
    assert!(!message.contains("someone-else"));
}

#[test]
fn rejects_malformed_presentations() {
    let fixture = build_fixture();
    let policy = test_policy();
    let requested = requested(&["email"]);
    for presentation in [
        String::new(),
        "not-a-presentation".to_string(),
        format!("{}~", fixture.issuer_jwt),
        format!("{}~~{}", fixture.issuer_jwt, fixture.kb_jwt),
        format!("{}~ ~{}", fixture.issuer_jwt, fixture.kb_jwt),
        format!("{}~{}~", fixture.issuer_jwt, "!!!not-base64!!!"),
        // Disclosure decodes but is not a [salt, name, value] triple.
        {
            let bad = qid_core::util::base64_url_encode(b"{}");
            format!("{}~{}~{}", fixture.issuer_jwt, bad, fixture.kb_jwt)
        },
    ] {
        let result = verify_dc_sd_jwt_oid4vp_presentation(
            &fixture.issuer_signer,
            &fixture.issuer,
            &fixture.vct,
            &fixture.status,
            &presentation,
            &fixture.audience,
            &fixture.nonce,
            &requested,
            &policy,
            fixture.now,
        );
        assert!(result.is_err(), "must reject {presentation:?}");
        let message = result.expect_err("must fail").to_string();
        assert!(
            !message.contains(&fixture.issuer_jwt),
            "error must not echo credential"
        );
    }
}

#[test]
fn rejects_invalid_issuer_signature() {
    let fixture = build_fixture();
    let policy = test_policy();
    let other_key = generate_es256("other-issuer").expect("key");
    let other_signer =
        LocalSigner::from_ec_pem("other-issuer", other_key.private_pem.as_bytes()).expect("signer");
    let result = verify_dc_sd_jwt_oid4vp_presentation(
        &other_signer,
        &fixture.issuer,
        &fixture.vct,
        &fixture.status,
        &fixture.presentation,
        &fixture.audience,
        &fixture.nonce,
        &requested(&["email"]),
        &policy,
        fixture.now,
    );
    assert!(result.is_err());
    // Tampered issuer JWT with the trusted signer must also fail.
    let mut tampered = fixture.presentation.clone();
    tampered.replace_range(10..11, "A");
    let tampered_result = verify_dc_sd_jwt_oid4vp_presentation(
        &fixture.issuer_signer,
        &fixture.issuer,
        &fixture.vct,
        &fixture.status,
        &tampered,
        &fixture.audience,
        &fixture.nonce,
        &requested(&["email"]),
        &policy,
        fixture.now,
    );
    assert!(tampered_result.is_err());
}

#[test]
fn does_not_classify_unverified_issuer_as_expired() {
    // An unverified issuer JWT must fail as an invalid signature even
    // when its payload claims to be expired.
    let fixture = build_fixture();
    let policy = test_policy();
    let other_key = generate_es256("other-issuer").expect("key");
    let other_signer =
        LocalSigner::from_ec_pem("other-issuer", other_key.private_pem.as_bytes()).expect("signer");
    let result = verify_dc_sd_jwt_oid4vp_presentation(
        &other_signer,
        &fixture.issuer,
        &fixture.vct,
        &fixture.status,
        &fixture.presentation,
        &fixture.audience,
        &fixture.nonce,
        &requested(&["email"]),
        &policy,
        fixture.status.expires_at + 1,
    );
    assert!(result.is_err());
    let message = result.expect_err("must fail").to_string();
    assert!(
        message.contains("invalid issuer credential signature"),
        "unverified JWT must not be classified as expired, got: {message}"
    );
}

#[test]
fn rejects_expired_credential() {
    let fixture = build_fixture();
    let policy = test_policy();
    let result = verify_dc_sd_jwt_oid4vp_presentation(
        &fixture.issuer_signer,
        &fixture.issuer,
        &fixture.vct,
        &fixture.status,
        &fixture.presentation,
        &fixture.audience,
        &fixture.nonce,
        &requested(&["email"]),
        &policy,
        fixture.status.expires_at + 1,
    );
    assert!(result.is_err());
}

#[test]
fn rejects_revoked_status() {
    let fixture = build_fixture();
    let policy = test_policy();
    let mut revoked = fixture.status.clone();
    revoked.revoked = true;
    let result = verify_dc_sd_jwt_oid4vp_presentation(
        &fixture.issuer_signer,
        &fixture.issuer,
        &fixture.vct,
        &revoked,
        &fixture.presentation,
        &fixture.audience,
        &fixture.nonce,
        &requested(&["email"]),
        &policy,
        fixture.now,
    );
    assert!(result.is_err());
    assert!(
        result
            .expect_err("must fail")
            .to_string()
            .contains("revoked")
    );
}

#[test]
fn rejects_disclosure_mismatch() {
    let fixture = build_fixture();
    let policy = test_policy();
    let forged_value = Value::String("attacker@example.com".to_string());
    let (forged, _) =
        crate::issuer::rfc9901_object_disclosure(&salt_for("email-x"), "email", &forged_value)
            .expect("forged disclosure");
    let forged_presentation = format!("{}~{}~{}", fixture.issuer_jwt, forged, fixture.kb_jwt);
    // sd_hash is now wrong too, but disclosure membership must fail first
    // or at least the presentation must fail without leaking the value.
    let result = verify_dc_sd_jwt_oid4vp_presentation(
        &fixture.issuer_signer,
        &fixture.issuer,
        &fixture.vct,
        &fixture.status,
        &forged_presentation,
        &fixture.audience,
        &fixture.nonce,
        &requested(&["email"]),
        &policy,
        fixture.now,
    );
    assert!(result.is_err());
    let message = result.expect_err("must fail").to_string();
    assert!(!message.contains("attacker@example.com"));
}

#[test]
fn rejects_missing_sub_disclosure() {
    let fixture = build_fixture();
    let policy = test_policy();
    // Keep only email/name; recompute sd_hash and re-sign KB so the only
    // failure is the missing explicitly requested `sub`.
    let kept: Vec<String> = fixture
        .disclosures
        .iter()
        .filter(|d| {
            let decoded = base64::Engine::decode(
                &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                d.as_bytes(),
            )
            .expect("decode");
            let parsed: Value = serde_json::from_slice(&decoded).expect("json");
            parsed.as_array().expect("array")[1] != Value::String("sub".to_string())
        })
        .cloned()
        .collect();
    assert!(!kept.is_empty());
    let mut sd_part = format!("{}~", fixture.issuer_jwt);
    for disclosure in &kept {
        sd_part.push_str(disclosure);
        sd_part.push('~');
    }
    let sd_hash = qid_core::util::sha256_base64url(sd_part.as_bytes());
    let kb_jwt = rebuild_kb(
        &fixture.holder_private_pem,
        &fixture.audience,
        &fixture.nonce,
        fixture.now,
        &sd_hash,
        "kb+jwt",
    );
    let presentation = format!("{sd_part}{kb_jwt}");
    let result = verify_dc_sd_jwt_oid4vp_presentation(
        &fixture.issuer_signer,
        &fixture.issuer,
        &fixture.vct,
        &fixture.status,
        &presentation,
        &fixture.audience,
        &fixture.nonce,
        &requested(&["sub"]),
        &policy,
        fixture.now,
    );
    assert!(result.is_err(), "requested-but-missing sub must fail");
}

#[test]
fn rejects_mismatched_sub() {
    let fixture = build_fixture();
    let policy = test_policy();
    let mut mismatched = fixture.status.clone();
    mismatched.subject = "someone-else".to_string();
    let result = verify_dc_sd_jwt_oid4vp_presentation(
        &fixture.issuer_signer,
        &fixture.issuer,
        &fixture.vct,
        &mismatched,
        &fixture.presentation,
        &fixture.audience,
        &fixture.nonce,
        &requested(&["sub"]),
        &policy,
        fixture.now,
    );
    assert!(result.is_err());
    let message = result.expect_err("must fail").to_string();
    assert!(!message.contains("user-123"));
    assert!(!message.contains("someone-else"));
}

#[test]
fn rejects_wrong_holder_key_signature() {
    let fixture = build_fixture();
    let policy = test_policy();
    let attacker = generate_es256("attacker-holder").expect("key");
    let sd_hash = qid_core::util::sha256_base64url(fixture.sd_part.as_bytes());
    let kb_jwt = rebuild_kb(
        &attacker.private_pem,
        &fixture.audience,
        &fixture.nonce,
        fixture.now,
        &sd_hash,
        "kb+jwt",
    );
    let presentation = format!("{}{}", fixture.sd_part, kb_jwt);
    let result = verify_dc_sd_jwt_oid4vp_presentation(
        &fixture.issuer_signer,
        &fixture.issuer,
        &fixture.vct,
        &fixture.status,
        &presentation,
        &fixture.audience,
        &fixture.nonce,
        &requested(&["email"]),
        &policy,
        fixture.now,
    );
    assert!(result.is_err());
}

#[test]
fn verifies_signature_before_trusting_kb_claims() {
    // A KB-JWT with both an invalid signature and a wrong audience must
    // fail as an invalid signature, proving claims are not trusted first.
    let fixture = build_fixture();
    let policy = test_policy();
    let attacker = generate_es256("attacker-holder").expect("key");
    let sd_hash = qid_core::util::sha256_base64url(fixture.sd_part.as_bytes());
    let kb_jwt = rebuild_kb(
        &attacker.private_pem,
        "https://other-verifier.example.com/cb",
        &fixture.nonce,
        fixture.now,
        &sd_hash,
        "kb+jwt",
    );
    let presentation = format!("{}{}", fixture.sd_part, kb_jwt);
    let result = verify_dc_sd_jwt_oid4vp_presentation(
        &fixture.issuer_signer,
        &fixture.issuer,
        &fixture.vct,
        &fixture.status,
        &presentation,
        &fixture.audience,
        &fixture.nonce,
        &requested(&["email"]),
        &policy,
        fixture.now,
    );
    assert!(result.is_err());
    let message = result.expect_err("must fail").to_string();
    assert!(
        message.contains("key binding signature is invalid"),
        "KB claims must not be trusted before signature, got: {message}"
    );
}

#[test]
fn rejects_wrong_sd_hash() {
    let fixture = build_fixture();
    let policy = test_policy();
    let wrong_hash = qid_core::util::sha256_base64url(b"wrong-sd-part");
    let kb_jwt = rebuild_kb(
        &fixture.holder_private_pem,
        &fixture.audience,
        &fixture.nonce,
        fixture.now,
        &wrong_hash,
        "kb+jwt",
    );
    let presentation = format!("{}{}", fixture.sd_part, kb_jwt);
    let result = verify_dc_sd_jwt_oid4vp_presentation(
        &fixture.issuer_signer,
        &fixture.issuer,
        &fixture.vct,
        &fixture.status,
        &presentation,
        &fixture.audience,
        &fixture.nonce,
        &requested(&["email"]),
        &policy,
        fixture.now,
    );
    assert!(result.is_err());
}

#[test]
fn rejects_wrong_audience() {
    let fixture = build_fixture();
    let policy = test_policy();
    let result = verify_dc_sd_jwt_oid4vp_presentation(
        &fixture.issuer_signer,
        &fixture.issuer,
        &fixture.vct,
        &fixture.status,
        &fixture.presentation,
        "https://other-verifier.example.com/cb",
        &fixture.nonce,
        &requested(&["email"]),
        &policy,
        fixture.now,
    );
    assert!(result.is_err());
}

#[test]
fn rejects_wrong_nonce() {
    let fixture = build_fixture();
    let policy = test_policy();
    let result = verify_dc_sd_jwt_oid4vp_presentation(
        &fixture.issuer_signer,
        &fixture.issuer,
        &fixture.vct,
        &fixture.status,
        &fixture.presentation,
        &fixture.audience,
        "wrong-nonce",
        &requested(&["email"]),
        &policy,
        fixture.now,
    );
    assert!(result.is_err());
}

#[test]
fn rejects_stale_key_binding() {
    let fixture = build_fixture();
    let policy = test_policy();
    let sd_hash = qid_core::util::sha256_base64url(fixture.sd_part.as_bytes());
    let stale_iat = fixture.now.saturating_sub(1000);
    let kb_jwt = rebuild_kb(
        &fixture.holder_private_pem,
        &fixture.audience,
        &fixture.nonce,
        stale_iat,
        &sd_hash,
        "kb+jwt",
    );
    let presentation = format!("{}{}", fixture.sd_part, kb_jwt);
    let result = verify_dc_sd_jwt_oid4vp_presentation(
        &fixture.issuer_signer,
        &fixture.issuer,
        &fixture.vct,
        &fixture.status,
        &presentation,
        &fixture.audience,
        &fixture.nonce,
        &requested(&["email"]),
        &policy,
        fixture.now,
    );
    assert!(result.is_err());
}

#[test]
fn enforces_configured_freshness_boundary() {
    let fixture = build_fixture();
    let policy = DcSdJwtOid4VpPolicy {
        max_presentation_bytes: 32_768,
        key_binding_max_age_seconds: 120,
        clock_skew_seconds: 30,
    };
    let sd_hash = qid_core::util::sha256_base64url(fixture.sd_part.as_bytes());
    // Boundary passes: exactly max age old and exactly skew in the future.
    for iat in [
        fixture.now.saturating_sub(120),
        fixture.now.saturating_add(30),
    ] {
        let kb_jwt = rebuild_kb(
            &fixture.holder_private_pem,
            &fixture.audience,
            &fixture.nonce,
            iat,
            &sd_hash,
            "kb+jwt",
        );
        let presentation = format!("{}{}", fixture.sd_part, kb_jwt);
        let result = verify_dc_sd_jwt_oid4vp_presentation(
            &fixture.issuer_signer,
            &fixture.issuer,
            &fixture.vct,
            &fixture.status,
            &presentation,
            &fixture.audience,
            &fixture.nonce,
            &requested(&["email"]),
            &policy,
            fixture.now,
        );
        assert!(result.is_ok(), "freshness boundary iat={iat} must verify");
    }
    // Just outside the configured window fails.
    for iat in [
        fixture.now.saturating_sub(121),
        fixture.now.saturating_add(31),
    ] {
        let kb_jwt = rebuild_kb(
            &fixture.holder_private_pem,
            &fixture.audience,
            &fixture.nonce,
            iat,
            &sd_hash,
            "kb+jwt",
        );
        let presentation = format!("{}{}", fixture.sd_part, kb_jwt);
        let result = verify_dc_sd_jwt_oid4vp_presentation(
            &fixture.issuer_signer,
            &fixture.issuer,
            &fixture.vct,
            &fixture.status,
            &presentation,
            &fixture.audience,
            &fixture.nonce,
            &requested(&["email"]),
            &policy,
            fixture.now,
        );
        assert!(result.is_err(), "stale/future iat={iat} must fail");
    }
}

#[test]
fn rejects_duplicate_requested_claims() {
    let fixture = build_fixture();
    let policy = test_policy();
    let result = verify_dc_sd_jwt_oid4vp_presentation(
        &fixture.issuer_signer,
        &fixture.issuer,
        &fixture.vct,
        &fixture.status,
        &fixture.presentation,
        &fixture.audience,
        &fixture.nonce,
        &requested(&["email", "email"]),
        &policy,
        fixture.now,
    );
    assert!(result.is_err());
}

#[test]
fn rejects_unsupported_requested_claim() {
    let fixture = build_fixture();
    let policy = test_policy();
    let result = verify_dc_sd_jwt_oid4vp_presentation(
        &fixture.issuer_signer,
        &fixture.issuer,
        &fixture.vct,
        &fixture.status,
        &fixture.presentation,
        &fixture.audience,
        &fixture.nonce,
        &requested(&["email", "phone_number"]),
        &policy,
        fixture.now,
    );
    assert!(result.is_err());
    let message = result.expect_err("must fail").to_string();
    assert!(!message.contains("user@example.com"));
    assert!(!message.contains(&fixture.presentation));
    for disclosure in &fixture.disclosures {
        assert!(!message.contains(disclosure));
    }
}

#[test]
fn rejects_presentation_exceeding_policy_byte_bound() {
    let fixture = build_fixture();
    let exact = DcSdJwtOid4VpPolicy {
        max_presentation_bytes: fixture.presentation.len(),
        key_binding_max_age_seconds: 300,
        clock_skew_seconds: 60,
    };
    let ok = verify_dc_sd_jwt_oid4vp_presentation(
        &fixture.issuer_signer,
        &fixture.issuer,
        &fixture.vct,
        &fixture.status,
        &fixture.presentation,
        &fixture.audience,
        &fixture.nonce,
        &requested(&["email"]),
        &exact,
        fixture.now,
    );
    assert!(ok.is_ok(), "exact byte bound must verify");
    let tight = DcSdJwtOid4VpPolicy {
        max_presentation_bytes: fixture.presentation.len().saturating_sub(1),
        key_binding_max_age_seconds: 300,
        clock_skew_seconds: 60,
    };
    let result = verify_dc_sd_jwt_oid4vp_presentation(
        &fixture.issuer_signer,
        &fixture.issuer,
        &fixture.vct,
        &fixture.status,
        &fixture.presentation,
        &fixture.audience,
        &fixture.nonce,
        &requested(&["email"]),
        &tight,
        fixture.now,
    );
    assert!(result.is_err());
    let message = result.expect_err("must fail").to_string();
    assert!(!message.contains(&fixture.presentation));
}

#[test]
fn rejects_missing_requested_claim_without_leaking_values() {
    let fixture = build_fixture();
    let policy = test_policy();
    // `sub` is disclosed but not requested here; requesting an unsupported
    // name must fail without leaking values. Use a supported-but-undisclosed
    // case via a presentation missing `name`? Instead request `name` after
    // removing it from the presentation.
    let kept: Vec<String> = fixture
        .disclosures
        .iter()
        .filter(|d| {
            let decoded = base64::Engine::decode(
                &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                d.as_bytes(),
            )
            .expect("decode");
            let parsed: Value = serde_json::from_slice(&decoded).expect("json");
            parsed.as_array().expect("array")[1] != Value::String("name".to_string())
        })
        .cloned()
        .collect();
    let mut sd_part = format!("{}~", fixture.issuer_jwt);
    for disclosure in &kept {
        sd_part.push_str(disclosure);
        sd_part.push('~');
    }
    let sd_hash = qid_core::util::sha256_base64url(sd_part.as_bytes());
    let kb_jwt = rebuild_kb(
        &fixture.holder_private_pem,
        &fixture.audience,
        &fixture.nonce,
        fixture.now,
        &sd_hash,
        "kb+jwt",
    );
    let presentation = format!("{sd_part}{kb_jwt}");
    let result = verify_dc_sd_jwt_oid4vp_presentation(
        &fixture.issuer_signer,
        &fixture.issuer,
        &fixture.vct,
        &fixture.status,
        &presentation,
        &fixture.audience,
        &fixture.nonce,
        &requested(&["name"]),
        &policy,
        fixture.now,
    );
    assert!(result.is_err());
    let message = result.expect_err("must fail").to_string();
    assert!(!message.contains("Test User"));
    assert!(!message.contains(&fixture.presentation));
}
