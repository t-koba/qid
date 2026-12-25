#![cfg(test)]

//! Exact expiry boundaries are shared contracts for delivered challenges.
use qid_core::{
    models::{CiamVerificationChallengeRecord, User},
    tenant::{RealmId, TenantId},
};
use qid_storage::{FileRepository, SqlRepository, prelude::*};

#[path = "support/sqlite_schema.rs"]
mod sqlite_schema;

fn proof(prefix: &str) -> String {
    format!("{prefix}{}:{}", "a".repeat(64), "b".repeat(64))
}

fn challenge(
    id: &str,
    channel: &str,
    purpose: &str,
    address: &str,
    code_hash: String,
) -> CiamVerificationChallengeRecord {
    CiamVerificationChallengeRecord {
        id: id.into(),
        realm_id: "test".into(),
        user_id: "owner".into(),
        channel: channel.into(),
        address: address.into(),
        purpose: purpose.into(),
        code_hash,
        attempt_count: 0,
        expires_at_epoch_seconds: 200,
        consumed_at_epoch_seconds: None,
        created_at_epoch_seconds: 100,
    }
}

async fn row(repo: &impl Repository, id: &str) -> CiamVerificationChallengeRecord {
    repo.get_ciam_verification_challenge(&RealmId("test".into()), id)
        .await
        .unwrap()
        .unwrap()
}

async fn contract(repo: &impl Repository) {
    repo.create_realm(
        &TenantId("tenant".into()),
        &RealmId("test".into()),
        "https://id.example.com/test",
        None,
    )
    .await
    .unwrap();
    repo.create_user(&User {
        id: "owner".into(),
        realm_id: "test".into(),
        email: Some("owner@example.com".into()),
        email_verified: true,
        display_name: None,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    })
    .await
    .unwrap();

    let sms = challenge(
        "sms-boundary",
        "phone",
        "sms_recovery",
        "+12025550123",
        proof("sr1:"),
    );
    let email = challenge(
        "email-boundary",
        "email",
        "email_magic_link",
        "owner@example.com",
        proof("ml2:"),
    );
    repo.store_ciam_verification_challenge(&sms).await.unwrap();
    repo.store_ciam_verification_challenge(&email)
        .await
        .unwrap();

    // SMS is invalid at the exact expiry boundary and does not spend an attempt.
    assert!(
        repo.redeem_delivery_challenge(
            &RealmId("test".into()),
            &sms.id,
            &sms.code_hash,
            sms.expires_at_epoch_seconds,
            5,
            &sms.purpose,
        )
        .await
        .unwrap()
        .is_none()
    );
    let stored_sms = row(repo, &sms.id).await;
    assert_eq!(stored_sms.attempt_count, 0);
    assert_eq!(stored_sms.consumed_at_epoch_seconds, None);

    // Email verification keeps its inclusive expiry boundary.
    let redeemed = repo
        .redeem_delivery_challenge(
            &RealmId("test".into()),
            &email.id,
            &email.code_hash,
            email.expires_at_epoch_seconds,
            5,
            &email.purpose,
        )
        .await
        .unwrap();
    assert_eq!(
        redeemed.as_ref().map(|user| user.id.as_str()),
        Some("owner")
    );
    let stored_email = row(repo, &email.id).await;
    assert_eq!(stored_email.attempt_count, 1);
    assert_eq!(
        stored_email.consumed_at_epoch_seconds,
        Some(email.expires_at_epoch_seconds)
    );
}

#[tokio::test]
async fn file_delivery_challenge_expiry_contract() {
    let dir = std::env::temp_dir().join(format!("qid-delivery-{}", ulid::Ulid::new()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("store.json");
    let repo = FileRepository::new(path.to_str().unwrap()).await.unwrap();
    contract(&repo).await;
    drop(repo);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn sqlite_delivery_challenge_expiry_contract() {
    let dir = std::env::temp_dir().join(format!("qid-delivery-{}", ulid::Ulid::new()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("store.db");
    sqlite_schema::copy_schema_template(&db).await;
    let repo = SqlRepository::connect(&format!("sqlite:{}", db.display()))
        .await
        .unwrap();
    contract(&repo).await;
    repo.close().await;
    std::fs::remove_dir_all(dir).unwrap();
}
