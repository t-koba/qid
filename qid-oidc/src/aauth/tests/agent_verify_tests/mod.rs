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

mod disclosure;
mod enrollment;
mod replay;
mod requests;
mod signatures;
