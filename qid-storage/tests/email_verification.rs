#![cfg(test)]

//! One confirmation contract, exercised against both supported stores.
use qid_core::{
    QidError,
    models::{CiamVerificationChallengeRecord, User},
    tenant::RealmId,
};
use qid_storage::{FileFlushMode, FileRepository, SqlRepository, prelude::*};
use std::{sync::Arc, time::Duration};

#[path = "support/sqlite_schema.rs"]
mod sqlite_schema;

async fn seed(repo: &impl Repository) -> CiamVerificationChallengeRecord {
    repo.create_realm(
        &"tenant".into(),
        &"test".into(),
        "https://id.example.com",
        None,
    )
    .await
    .unwrap();
    repo.create_user(&User {
        id: "owner".into(),
        realm_id: "test".into(),
        email: Some("owner@example.com".into()),
        email_verified: false,
        display_name: None,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    })
    .await
    .unwrap();
    CiamVerificationChallengeRecord {
        id: "challenge".into(),
        realm_id: "test".into(),
        user_id: "owner".into(),
        channel: "email".into(),
        address: "owner@example.com".into(),
        purpose: "email_verification".into(),
        code_hash: "trusted-bound-hash".into(),
        attempt_count: 0,
        expires_at_epoch_seconds: 200,
        consumed_at_epoch_seconds: None,
        created_at_epoch_seconds: 100,
    }
}

async fn row(repo: &impl Repository, id: &str) -> CiamVerificationChallengeRecord {
    repo.get_ciam_verification_challenge(&"test".into(), id)
        .await
        .unwrap()
        .unwrap()
}
async fn confirm(
    repo: &impl Repository,
    realm: &str,
    id: &str,
    owner: &str,
    hash: &str,
    now: u64,
    attempts: u32,
) -> bool {
    repo.confirm_ciam_email_verification(&RealmId::from(realm), id, owner, hash, now, attempts)
        .await
        .unwrap()
}

#[path = "email_verification/issuance.rs"]
mod issuance;
#[path = "email_verification/redemption.rs"]
mod redemption;
