#![cfg(test)]

//! Server-backed AAuth person-token consent lifecycle evidence. CI supplies a
//! reachable PostgreSQL server; this test creates its own owned database and
//! drops it afterwards. Local runs skip unless QID_TEST_POSTGRES_URL is set.
//! Never use a production database.
use qid_core::{
    aauth::{
        AgentEnrollment, PersonTokenConsentDecision, PersonTokenConsentDecisionOutcome,
        PersonTokenInteraction, PersonTokenInteractionStatus, consent_grant_expiry,
    },
    models::{AuditEvent, User},
    tenant::RealmId,
};
use qid_storage::{SqlRepository, prelude::*};
use sqlx::{ConnectOptions, PgPool, postgres::PgConnectOptions};

const ISSUER: &str = "https://ps.example.com";
const RESOURCE: &str = "https://api.example.com";
const RESOURCE_EXP: &str = "https://expired.example.com";
const AGENT_ALICE: &str = "aauth:alice@example.com";
const AGENT_BOB: &str = "aauth:bob@example.com";

fn jwk() -> serde_json::Value {
    serde_json::json!({"kty": "OKP", "crv": "Ed25519", "x": "abc"})
}

fn thumbprint() -> String {
    qid_core::aauth::jwk_thumbprint(&jwk()).unwrap()
}

mod consent;
mod replay;
