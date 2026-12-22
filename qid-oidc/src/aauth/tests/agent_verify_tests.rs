#![allow(clippy::expect_used, clippy::unwrap_used)]

use super::super::*;
use super::signing_support::*;
use qid_core::models::{AuditEvent, User};
use qid_storage::SqlRepository;
use qid_storage::prelude::{CiamRepository, RealmRepository, UserRepository};

const NOW: u64 = 1_700_000_000;

struct Fixture {
    repo: SqlRepository,
    realm: qid_core::tenant::RealmId,
    dir: TestDirectory,
}

impl Fixture {
    async fn close(self) {
        self.repo.close().await;
        self.dir.remove_now();
    }
}

fn audit(id: &str, action: &str) -> AuditEvent {
    AuditEvent {
        id: id.into(),
        realm_id: Some("r".into()),
        actor: "admin".into(),
        action: format!("aauth.agent_enrollment.{action}"),
        target_type: "user".into(),
        target_id: "owner".into(),
        reason: String::new(),
        metadata_json: serde_json::json!({}),
        created_at: NOW,
        previous_hash: None,
        event_hash: None,
    }
}

async fn fixture() -> Fixture {
    let dir = TestDirectory::new();
    let repo = dir.repository().await;
    repo.create_realm(&"tenant".into(), &"r".into(), "https://r.example.org", None)
        .await
        .expect("realm");
    repo.create_user(&User {
        id: "owner".into(),
        realm_id: "r".into(),
        email: None,
        email_verified: false,
        display_name: None,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    })
    .await
    .expect("user");
    Fixture {
        repo,
        realm: qid_core::tenant::RealmId::from("r"),
        dir,
    }
}

async fn enroll(
    fixture: &Fixture,
    agent: &str,
    public_jwk: serde_json::Value,
    created: u64,
    expires: u64,
) {
    fixture
        .repo
        .put_aauth_agent_enrollment(
            &qid_core::aauth::AgentEnrollment {
                realm_id: "r".into(),
                person_server_issuer: ISSUER.into(),
                agent_id: agent.into(),
                user_id: "owner".into(),
                public_key_jwk: public_jwk,
                created_at_epoch_seconds: created,
                expires_at_epoch_seconds: expires,
                revoked_at_epoch_seconds: None,
            },
            &audit(&format!("put-{agent}"), "put"),
        )
        .await
        .expect("enroll");
}

async fn verify(
    fixture: &Fixture,
    request: &AauthSignedRequest,
    now: u64,
) -> Result<qid_core::aauth::AgentEnrollment, AauthVerifyError> {
    verify_agent_request(&fixture.repo, &fixture.realm, ISSUER, request, now).await
}

#[test]
fn golden_signature_base_shape() {
    let request = AauthSignedRequest {
        method: "get".into(),
        authority: "ps.example.com".into(),
        path: "/resource".into(),
        signature_key: "hwk=KEY".into(),
        signature_input: String::new(),
        signature: String::new(),
        content_digest: None,
    };
    let params =
        "(\"@method\" \"@authority\" \"@path\" \"signature-key\");created=1700000000;alg=\"EdDSA\"";
    let base = signature_base(&request, &components().map(str::to_owned), params);
    assert_eq!(
        String::from_utf8(base).unwrap(),
        "\"@method\": GET\n\
             \"@authority\": ps.example.com\n\
             \"@path\": /resource\n\
             \"signature-key\": hwk=KEY\n\
             \"@signature-params\": (\"@method\" \"@authority\" \"@path\" \"signature-key\");created=1700000000;alg=\"EdDSA\""
    );
}

async fn valid_signature_case(
    alg: &str,
    keys: (serde_json::Value, String),
    sign: fn(&str, &[u8]) -> Vec<u8>,
    agent: &str,
) {
    let fixture = fixture().await;
    let (public_jwk, private) = keys;
    enroll(&fixture, agent, public_jwk.clone(), NOW - 100, NOW + 3600).await;
    let request = signed_request(
        "GET",
        "ps.example.com",
        "/resource",
        &public_jwk,
        |base| sign(&private, base),
        "sig1",
        &components(),
        NOW,
        Some(alg),
    );
    let enrollment = verify(&fixture, &request, NOW).await.expect(alg);
    assert_eq!(enrollment.agent_id, agent);
    fixture.close().await;
}

#[tokio::test]
async fn valid_signatures_verify_and_return_enrollment() {
    valid_signature_case("EdDSA", ed_keys(), ed_sign, "aauth:alice@example.com").await;
    valid_signature_case("ES256", ec_keys(), ec_sign, "aauth:bob@example.com").await;
}

/// P-256 order `n` (mirrors `super::P256_ORDER`) for the malleability test.
const TEST_P256_ORDER: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84, 0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x51,
];

/// Flip an ES256 `r || s` encoding to its `(r, n - s)` malleation.
fn flip_es256_s(raw: &[u8]) -> Vec<u8> {
    assert_eq!(raw.len(), 64);
    let (r, s) = raw.split_at(32);
    let mut flipped = [0u8; 32];
    let mut borrow: i16 = 0;
    for i in (0..32).rev() {
        let diff = TEST_P256_ORDER[i] as i16 - s[i] as i16 - borrow;
        if diff < 0 {
            flipped[i] = (diff + 256) as u8;
            borrow = 1;
        } else {
            flipped[i] = diff as u8;
            borrow = 0;
        }
    }
    assert_ne!(&flipped, s, "degenerate s (0 or n) cannot be malleated");
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(r);
    out.extend_from_slice(&flipped);
    out
}

/// Recover the raw signature bytes from a `sig1=:<base64>:` header value.
fn raw_of(request: &AauthSignedRequest) -> Vec<u8> {
    use base64::Engine as _;
    let value = &request.signature;
    let encoded = value
        .strip_prefix("sig1=:")
        .and_then(|rest| rest.strip_suffix(':'))
        .expect("test sig shape");
    base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .expect("test sig decodes")
}

#[tokio::test]
async fn es256_high_s_malleation_shares_replay_key() {
    let fixture = fixture().await;
    let (public_jwk, private) = ec_keys();
    enroll(
        &fixture,
        "aauth:bob@example.com",
        public_jwk.clone(),
        NOW - 100,
        NOW + 3600,
    )
    .await;
    let request = signed_request(
        "GET",
        "ps.example.com",
        "/resource",
        &public_jwk,
        |base| ec_sign(&private, base),
        "sig1",
        &components(),
        NOW,
        Some("ES256"),
    );
    // The genuine low-or-high-S request verifies exactly once.
    verify(&fixture, &request, NOW)
        .await
        .expect("original ES256 accepted once");
    // The `s -> n - s` malleation still verifies cryptographically (the
    // profile accepts both encodings), so re-encode it as the `Signature`
    // header and send it through the real verifier: it must be rejected
    // as a replay, not accepted a second time.
    let raw = raw_of(&request);
    let malleated_raw = flip_es256_s(&raw);
    assert_ne!(raw, malleated_raw);
    // Prove the acceptance-semantics premise independently of the replay
    // layer: the malleated encoding verifies against the same base.
    let params_text =
        request.signature_input[request.signature_input.find('(').unwrap()..].to_owned();
    let base = signature_base(&request, &components().map(str::to_owned), &params_text);
    qid_crypto::jwk::verify_es256_signature(&public_jwk, &base, &malleated_raw)
        .expect("malleated ES256 still verifies");
    let mut malleated = request.clone();
    malleated.signature = sig("sig1", &malleated_raw);
    assert_eq!(
        verify(&fixture, &malleated, NOW).await,
        Err(AauthVerifyError::InvalidSignature),
        "malleated replay rejected"
    );
    fixture.close().await;
}

#[tokio::test]
async fn signature_rejections() {
    use AauthVerifyError::{InvalidSignature, UnknownKey};

    let fixture = fixture().await;
    let (public_jwk, private) = ed_keys();
    let (_, other_private) = ed_keys();
    let (stranger_jwk, stranger_private) = ed_keys();
    enroll(
        &fixture,
        "aauth:alice@example.com",
        public_jwk.clone(),
        NOW - 100,
        NOW + 3600,
    )
    .await;
    let signed = |key: &serde_json::Value, private: &str| {
        signed_request(
            "GET",
            "ps.example.com",
            "/resource",
            key,
            |base| ed_sign(private, base),
            "sig1",
            &components(),
            NOW,
            Some("EdDSA"),
        )
    };
    let base_request = signed(&public_jwk, &private);
    let tampered = |tamper: fn(&mut AauthSignedRequest)| {
        let mut request = base_request.clone();
        tamper(&mut request);
        request
    };
    let cases = [
        (
            "tampered path",
            tampered(|request| request.path = "/other".into()),
            InvalidSignature,
        ),
        (
            "tampered method",
            tampered(|request| request.method = "POST".into()),
            InvalidSignature,
        ),
        (
            "tampered authority",
            tampered(|request| request.authority = "evil.example.com".into()),
            InvalidSignature,
        ),
        (
            "wrong private key",
            signed(&public_jwk, &other_private),
            InvalidSignature,
        ),
        (
            "unknown key",
            signed(&stranger_jwk, &stranger_private),
            UnknownKey,
        ),
    ];
    for (name, request, expected) in cases {
        assert_eq!(
            verify(&fixture, &request, NOW).await,
            Err(expected),
            "{name}"
        );
    }
    fixture.close().await;
}

#[tokio::test]
async fn unusable_enrollments_rejected_without_disclosure() {
    let fixture = fixture().await;
    // Revoked, already expired and not-yet-valid enrollments all deny as
    // invalid_key without disclosing which state failed.
    for (agent, created, expires, revoked) in [
        ("aauth:revoked@example.com", NOW - 100, NOW + 3600, true),
        ("aauth:old@example.com", NOW - 200, NOW - 10, false),
        ("aauth:future@example.com", NOW + 100, NOW + 3600, false),
    ] {
        let (public_jwk, private) = ed_keys();
        enroll(&fixture, agent, public_jwk.clone(), created, expires).await;
        if revoked {
            fixture
                .repo
                .revoke_aauth_agent_enrollment(
                    &fixture.realm,
                    ISSUER,
                    agent,
                    NOW - 10,
                    &audit("revoke", "revoke"),
                )
                .await
                .expect("revoke");
        }
        let request = signed_request(
            "GET",
            "ps.example.com",
            "/resource",
            &public_jwk,
            |base| ed_sign(&private, base),
            "sig1",
            &components(),
            NOW,
            Some("EdDSA"),
        );
        assert_eq!(
            verify(&fixture, &request, NOW).await,
            Err(AauthVerifyError::InvalidKey),
            "{agent}"
        );
    }
    fixture.close().await;
}

#[tokio::test]
async fn stale_created_rejected_at_window_edges() {
    let fixture = fixture().await;
    let (public_jwk, private) = ed_keys();
    enroll(
        &fixture,
        "aauth:alice@example.com",
        public_jwk.clone(),
        NOW - 100,
        NOW + 7200,
    )
    .await;
    for (created, fresh) in [
        (NOW - 61, false),
        (NOW - 60, true),
        (NOW, true),
        (NOW + 60, true),
        (NOW + 61, false),
    ] {
        let request = signed_request(
            "GET",
            "ps.example.com",
            "/resource",
            &public_jwk,
            |base| ed_sign(&private, base),
            "sig1",
            &components(),
            created,
            Some("EdDSA"),
        );
        let result = verify(&fixture, &request, NOW).await;
        if fresh {
            result.expect("fresh");
        } else {
            assert_eq!(
                result,
                Err(AauthVerifyError::InvalidSignature),
                "created={created}"
            );
        }
    }
    fixture.close().await;
}

#[tokio::test]
async fn replayed_pair_rejected() {
    let fixture = fixture().await;
    let (public_jwk, private) = ed_keys();
    enroll(
        &fixture,
        "aauth:alice@example.com",
        public_jwk.clone(),
        NOW - 100,
        NOW + 3600,
    )
    .await;
    let request = signed_request(
        "GET",
        "ps.example.com",
        "/resource",
        &public_jwk,
        |base| ed_sign(&private, base),
        "sig1",
        &components(),
        NOW,
        Some("EdDSA"),
    );
    verify(&fixture, &request, NOW).await.expect("first");
    assert_eq!(
        verify(&fixture, &request, NOW).await,
        Err(AauthVerifyError::InvalidSignature)
    );
    // A distinct request signed in the same second (different path,
    // hence a different signature) is not a replay.
    let other_path = signed_request(
        "GET",
        "ps.example.com",
        "/other-resource",
        &public_jwk,
        |base| ed_sign(&private, base),
        "sig1",
        &components(),
        NOW,
        Some("EdDSA"),
    );
    verify(&fixture, &other_path, NOW)
        .await
        .expect("distinct same-second request");
    // A new timestamp is a new pair and verifies.
    let again = signed_request(
        "GET",
        "ps.example.com",
        "/resource",
        &public_jwk,
        |base| ed_sign(&private, base),
        "sig1",
        &components(),
        NOW + 1,
        Some("EdDSA"),
    );
    verify(&fixture, &again, NOW + 1).await.expect("fresh pair");
    fixture.close().await;
}

#[tokio::test]
async fn replay_state_is_shared_across_repository_handles() {
    // A second handle over the same SQLite file stands in for another
    // daemon instance on one authority: the replay record written by the
    // first verify must reject the same signature on the second handle.
    let fixture = fixture().await;
    let second = SqlRepository::connect(&format!(
        "sqlite:{}",
        fixture.dir.0.join("aauth.db").display()
    ))
    .await
    .expect("connect second handle");
    let (public_jwk, private) = ed_keys();
    enroll(
        &fixture,
        "aauth:alice@example.com",
        public_jwk.clone(),
        NOW - 100,
        NOW + 3600,
    )
    .await;
    let request = signed_request(
        "GET",
        "ps.example.com",
        "/resource",
        &public_jwk,
        |base| ed_sign(&private, base),
        "sig1",
        &components(),
        NOW,
        Some("EdDSA"),
    );
    verify(&fixture, &request, NOW)
        .await
        .expect("first instance accepts");
    assert_eq!(
        verify_agent_request(&second, &fixture.realm, ISSUER, &request, NOW).await,
        Err(AauthVerifyError::InvalidSignature),
        "replay via the second instance rejects"
    );
    // The second handle is functional: a distinct request verifies
    // through it.
    let other = signed_request(
        "GET",
        "ps.example.com",
        "/other-resource",
        &public_jwk,
        |base| ed_sign(&private, base),
        "sig1",
        &components(),
        NOW,
        Some("EdDSA"),
    );
    verify_agent_request(&second, &fixture.realm, ISSUER, &other, NOW)
        .await
        .expect("second instance verifies fresh request");
    second.close().await;
    fixture.close().await;
}

#[tokio::test]
async fn missing_headers_are_invalid_request() {
    let opaque = HeaderValue::from_bytes(&[0xff]).expect("opaque header value");
    let signed = |signature_input: &str, signature: &str| {
        let mut headers = HeaderMap::new();
        headers.insert("host", "ps.example.com".parse().unwrap());
        headers.insert("signature-key", "hwk=abc".parse().unwrap());
        headers.insert("signature-input", signature_input.parse().unwrap());
        headers.insert("signature", signature.parse().unwrap());
        headers
    };
    let mut incomplete = HeaderMap::new();
    incomplete.insert("host", "ps.example.com".parse().unwrap());
    incomplete.insert("signature-key", "hwk=abc".parse().unwrap());
    let mut repeated = signed("sig1=(\"@method\");created=1", "sig1=:abc:");
    repeated.append(
        "signature-input",
        "sig2=(\"@method\");created=1".parse().unwrap(),
    );
    let mut malformed_member = signed("sig1=(\"@method\");created=1", "sig1=:abc:");
    malformed_member.append("signature-input", opaque.clone());
    let mut malformed_digest = signed("sig1=(\"@method\");created=1", "sig1=:abc:");
    malformed_digest.insert("content-digest", opaque);
    for (name, headers) in [
        ("no headers", HeaderMap::new()),
        ("missing signature headers", incomplete),
        ("malformed member beside a valid one", malformed_member),
        ("malformed optional content-digest", malformed_digest),
    ] {
        assert_eq!(
            extract_signed_request("GET", "/resource", &headers),
            Err(AauthVerifyError::InvalidRequest),
            "{name}"
        );
    }
    // Repeated Signature-Input values merge into two labels, which
    // verification rejects.
    let request = extract_signed_request("GET", "/resource", &repeated).expect("parts");
    let fixture = fixture().await;
    assert_eq!(
        verify(&fixture, &request, NOW).await,
        Err(AauthVerifyError::InvalidRequest)
    );
    fixture.close().await;
}

#[tokio::test]
async fn private_presented_key_is_invalid_key() {
    let fixture = fixture().await;
    let (public_jwk, private) = ed_keys();
    enroll(
        &fixture,
        "aauth:alice@example.com",
        public_jwk.clone(),
        NOW - 100,
        NOW + 3600,
    )
    .await;
    // The presented hwk carries private material; the signature itself is
    // genuinely from the enrolled key, so only the key gate can fire.
    let mut presented = public_jwk.clone();
    presented.as_object_mut().expect("object").insert(
        "d".into(),
        serde_json::json!("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
    );
    let signed = signed_request(
        "GET",
        "ps.example.com",
        "/resource",
        &public_jwk,
        |base| ed_sign(&private, base),
        "sig1",
        &components(),
        NOW,
        Some("EdDSA"),
    );
    let request = AauthSignedRequest {
        signature_key: hwk(&presented),
        ..signed
    };
    assert_eq!(
        verify(&fixture, &request, NOW).await,
        Err(AauthVerifyError::InvalidKey)
    );
    fixture.close().await;
}

#[tokio::test]
async fn rsa_key_is_unsupported_algorithm() {
    let fixture = fixture().await;
    let rsa = serde_json::json!({
        "kty": "RSA",
        "n": "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",
        "e": "AQAB",
    });
    enroll(
        &fixture,
        "aauth:rsa@example.com",
        rsa.clone(),
        NOW - 100,
        NOW + 3600,
    )
    .await;
    let mut request = signed_request(
        "GET",
        "ps.example.com",
        "/resource",
        &rsa,
        |_| vec![0u8; 64],
        "sig1",
        &components(),
        NOW,
        None,
    );
    // Even with a well-formed RSA enrollment behind it, the profile
    // rejects the key type before touching the signature.
    assert_eq!(
        verify(&fixture, &request, NOW).await,
        Err(AauthVerifyError::UnsupportedAlgorithm)
    );
    assert_eq!(
        AauthVerifyError::UnsupportedAlgorithm.header_value(),
        r#"error="unsupported_algorithm", supported_algorithms=("EdDSA" "ES256")"#
    );
    // Non-hwk schemes never reach algorithm selection.
    request.signature_key = "keyid=rsa-1".into();
    assert_eq!(
        verify(&fixture, &request, NOW).await,
        Err(AauthVerifyError::InvalidKey)
    );
    fixture.close().await;
}

#[tokio::test]
async fn algorithm_disagreements() {
    let fixture = fixture().await;
    let (public_jwk, private) = ed_keys();
    enroll(
        &fixture,
        "aauth:alice@example.com",
        public_jwk.clone(),
        NOW - 100,
        NOW + 3600,
    )
    .await;
    // Unknown `alg` parameter names an unsupported algorithm.
    let request = signed_request(
        "GET",
        "ps.example.com",
        "/resource",
        &public_jwk,
        |base| ed_sign(&private, base),
        "sig1",
        &components(),
        NOW,
        Some("RS256"),
    );
    assert_eq!(
        verify(&fixture, &request, NOW).await,
        Err(AauthVerifyError::UnsupportedAlgorithm)
    );
    // Supported but wrong `alg` parameter disagrees with the key.
    let request = signed_request(
        "GET",
        "ps.example.com",
        "/resource",
        &public_jwk,
        |base| ed_sign(&private, base),
        "sig1",
        &components(),
        NOW,
        Some("ES256"),
    );
    assert_eq!(
        verify(&fixture, &request, NOW).await,
        Err(AauthVerifyError::InvalidKey)
    );
    // A JWK `alg` that disagrees with the key type is an invalid key.
    let mut mismatched = public_jwk.clone();
    mismatched
        .as_object_mut()
        .expect("object")
        .insert("alg".into(), serde_json::json!("ES256"));
    let signed = signed_request(
        "GET",
        "ps.example.com",
        "/resource",
        &public_jwk,
        |base| ed_sign(&private, base),
        "sig1",
        &components(),
        NOW,
        None,
    );
    let request = AauthSignedRequest {
        signature_key: hwk(&mismatched),
        ..signed
    };
    assert_eq!(
        verify(&fixture, &request, NOW).await,
        Err(AauthVerifyError::InvalidKey)
    );
    fixture.close().await;
}

#[tokio::test]
async fn invalid_signature_inputs_are_rejected() {
    use AauthVerifyError::{InvalidInput, InvalidRequest};

    let fixture = fixture().await;
    let (public_jwk, private) = ed_keys();
    enroll(
        &fixture,
        "aauth:alice@example.com",
        public_jwk.clone(),
        NOW - 100,
        NOW + 3600,
    )
    .await;
    let template = signed_request(
        "GET",
        "ps.example.com",
        "/resource",
        &public_jwk,
        |base| ed_sign(&private, base),
        "sig1",
        &components(),
        NOW,
        Some("EdDSA"),
    );
    let bad_components = |covered: &[&str]| AauthSignedRequest {
        signature_input: input("sig1", covered, NOW, Some("EdDSA")),
        ..template.clone()
    };
    let bad_input = |signature_input: &str| AauthSignedRequest {
        signature_input: signature_input.to_owned(),
        ..template.clone()
    };
    let bad_signature = |signature: &str| AauthSignedRequest {
        signature: signature.to_owned(),
        ..template.clone()
    };
    // Bad component sets report invalid_input; structurally malformed
    // signature material reports invalid_request. Both fail before crypto.
    let cases = [
        (
            bad_components(&["@method", "@authority", "@path"]),
            InvalidInput,
        ),
        (
            bad_components(&["@method", "@authority", "@path", "signature-key", "@query"]),
            InvalidInput,
        ),
        (
            bad_components(&["@method", "@authority", "@path", "@signature-params"]),
            InvalidInput,
        ),
        (
            bad_components(&["@method", "@method", "@path", "signature-key"]),
            InvalidInput,
        ),
        (
            bad_components(&["@METHOD", "@authority", "@path", "signature-key"]),
            InvalidInput,
        ),
        (
            bad_input("sig1=(\"@method\");created=1, sig2=(\"@method\");created=1"),
            InvalidRequest,
        ),
        (
            bad_input("sig1=(\"@method\" \"@authority\" \"@path\" \"signature-key\")"),
            InvalidRequest,
        ),
        (
            bad_input(
                "sig1=(\"@method\" \"@authority\" \"@path\" \"signature-key\");created=yesterday",
            ),
            InvalidRequest,
        ),
        (bad_signature("sig1=not-base64!!"), InvalidRequest),
        (bad_signature(&sig("other", &[0u8; 64])), InvalidRequest),
    ];
    for (request, expected) in cases {
        assert_eq!(
            verify(&fixture, &request, NOW).await,
            Err(expected),
            "{request:?}"
        );
    }
    assert_eq!(
        AauthVerifyError::InvalidInput.header_value(),
        r#"error="invalid_input", required_input=("@method" "@authority" "@path" "signature-key")"#
    );
    fixture.close().await;
}

#[tokio::test]
async fn denial_responses_carry_only_the_code() {
    for error in [
        AauthVerifyError::InvalidRequest,
        AauthVerifyError::InvalidInput,
        AauthVerifyError::InvalidSignature,
        AauthVerifyError::UnsupportedAlgorithm,
        AauthVerifyError::InvalidKey,
        AauthVerifyError::UnknownKey,
    ] {
        let response = error.denial_response();
        assert_eq!(response.status(), axum::http::StatusCode::UNAUTHORIZED);
        let header = response
            .headers()
            .get("aauth-error")
            .expect("aauth-error")
            .to_str()
            .expect("ascii")
            .to_owned();
        assert!(
            header.contains(&format!("error=\"{}\"", error.code())),
            "{header}"
        );
        let body = http_body_util::BodyExt::collect(response.into_body())
            .await
            .expect("body")
            .to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
        assert_eq!(json, serde_json::json!({ "error": error.code() }));
    }
}
