use super::*;
use crate::AnyRepository;
use crate::test_support::account;
use qid_core::aauth::AgentEnrollment;
use sqlx::Connection;

const ISSUER: &str = "https://ps.example.com";
const OTHER_ISSUER: &str = "https://other.example.com";

fn enrollment() -> AgentEnrollment {
    AgentEnrollment {
        realm_id: "r".into(),
        person_server_issuer: ISSUER.into(),
        agent_id: "aauth:alice@example.com".into(),
        user_id: "u".into(),
        public_key_jwk: serde_json::json!({"kty": "OKP", "crv": "Ed25519", "x": "abc"}),
        created_at_epoch_seconds: 10,
        expires_at_epoch_seconds: 20,
        revoked_at_epoch_seconds: None,
    }
}

fn sibling(agent: &str, user: &str, realm: &str, issuer: &str, expires: u64) -> AgentEnrollment {
    AgentEnrollment {
        realm_id: realm.into(),
        person_server_issuer: issuer.into(),
        agent_id: agent.into(),
        user_id: user.into(),
        public_key_jwk: serde_json::json!({"kty": "OKP", "crv": "Ed25519", "x": "abc"}),
        created_at_epoch_seconds: 10,
        expires_at_epoch_seconds: expires,
        revoked_at_epoch_seconds: None,
    }
}

fn audit(id: &str, op: &str) -> AuditEvent {
    AuditEvent {
        id: id.into(),
        realm_id: Some("r".into()),
        actor: "admin".into(),
        action: format!("aauth.agent_enrollment.{op}"),
        target_type: "user".into(),
        target_id: "u".into(),
        reason: String::new(),
        metadata_json: serde_json::json!({}),
        created_at: 10,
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
    repo.put_aauth_agent_enrollment(&enrollment(), &audit("seed", "put"))
        .await
        .unwrap();
}

mod invalid;
mod lifecycle;
mod lookup;
mod migration;
