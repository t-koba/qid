use super::super::*;
use super::Fixture;
use super::*;

pub(super) fn test_policy() -> DcSdJwtOid4VpPolicy {
    DcSdJwtOid4VpPolicy {
        max_presentation_bytes: 32_768,
        key_binding_max_age_seconds: 300,
        clock_skew_seconds: 60,
    }
}

pub(super) fn salt_for(label: &str) -> String {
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

pub(super) fn build_fixture() -> Fixture {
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

pub(super) fn requested(names: &[&str]) -> Vec<String> {
    names.iter().map(|s| s.to_string()).collect()
}

pub(super) fn rebuild_kb(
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

pub(super) fn selective_presentation(fixture: &Fixture, keep: &[&str]) -> String {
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
