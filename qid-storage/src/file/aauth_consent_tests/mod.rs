use super::*;
use crate::AnyRepository;
use crate::test_support::account;
use qid_core::aauth::{
    PersonTokenConsentDecision, PersonTokenConsentDecisionOutcome, PersonTokenInteraction,
    PersonTokenInteractionStatus, consent_grant_expiry,
};
use sqlx::Connection;

const ISSUER: &str = "https://ps.example.com";
const RESOURCE: &str = "https://api.example.com";
const OTHER_RESOURCE: &str = "https://other.example.com";

fn enrollment_for(user: &str) -> qid_core::aauth::AgentEnrollment {
    qid_core::aauth::AgentEnrollment {
        realm_id: "r".into(),
        person_server_issuer: ISSUER.into(),
        agent_id: "aauth:alice@example.com".into(),
        user_id: user.into(),
        public_key_jwk: serde_json::json!({"kty": "OKP", "crv": "Ed25519", "x": "abc"}),
        created_at_epoch_seconds: 100,
        expires_at_epoch_seconds: 100_000,
        revoked_at_epoch_seconds: None,
    }
}

fn thumbprint() -> String {
    qid_core::aauth::jwk_thumbprint(
        &serde_json::json!({"kty": "OKP", "crv": "Ed25519", "x": "abc"}),
    )
    .unwrap()
}

fn interaction(id: &str, code_hash: &str, resource: &str, created: u64) -> PersonTokenInteraction {
    PersonTokenInteraction {
        id: id.into(),
        code_hash: code_hash.into(),
        realm_id: "r".into(),
        person_server_issuer: ISSUER.into(),
        agent_id: "aauth:alice@example.com".into(),
        agent_key_thumbprint: thumbprint(),
        user_id: "u".into(),
        resource: resource.into(),
        status: PersonTokenInteractionStatus::Pending,
        created_at: created,
        expires_at: created + 600,
        decided_at: None,
    }
}

fn consent_audit(id: &str, op: &str) -> AuditEvent {
    AuditEvent {
        id: id.into(),
        realm_id: Some("r".into()),
        actor: "admin".into(),
        action: format!("aauth.person_token_consent.{op}"),
        target_type: "user".into(),
        target_id: "u".into(),
        reason: String::new(),
        metadata_json: serde_json::json!({}),
        created_at: 1500,
        previous_hash: None,
        event_hash: None,
    }
}

fn enrollment_audit(id: &str, op: &str) -> AuditEvent {
    AuditEvent {
        id: format!("enr-{id}"),
        realm_id: Some("r".into()),
        actor: "admin".into(),
        action: format!("aauth.agent_enrollment.{op}"),
        target_type: "user".into(),
        target_id: "u".into(),
        reason: String::new(),
        metadata_json: serde_json::json!({}),
        created_at: 100,
        previous_hash: None,
        event_hash: None,
    }
}

async fn seed(repo: &impl crate::Repository) {
    for realm in ["r", "peer"] {
        repo.create_realm(
            &"tenant".into(),
            &realm.into(),
            &format!("https://{realm}.example.org"),
            None,
        )
        .await
        .unwrap();
    }
    for (id, realm) in [("u", "r"), ("v", "r"), ("w", "peer")] {
        repo.create_user(&account(id, realm)).await.unwrap();
    }
    repo.put_aauth_agent_enrollment(&enrollment_for("u"), &enrollment_audit("seed", "put"))
        .await
        .unwrap();
}

async fn audit_ids(repo: &impl crate::Repository, realm: &RealmId) -> Vec<String> {
    repo.list_audit_events(Some(realm), 100)
        .await
        .unwrap()
        .into_iter()
        .map(|event| event.id)
        .collect()
}

mod consent;
mod guards;
mod replay;
mod sqlite;
