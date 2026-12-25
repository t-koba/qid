use qid_core::{
    models::{CiamVerificationChallengeRecord, User},
    tenant::{RealmId, TenantId},
};
use qid_storage::prelude::*;

fn proof(prefix: &str) -> String {
    format!("{prefix}{}:{}", "a".repeat(64), "b".repeat(64))
}

fn challenge(
    realm_id: &RealmId,
    user_id: &str,
    id: &str,
    channel: &str,
    purpose: &str,
    address: &str,
    code_hash: String,
) -> CiamVerificationChallengeRecord {
    CiamVerificationChallengeRecord {
        id: id.into(),
        realm_id: realm_id.as_str().into(),
        user_id: user_id.into(),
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

async fn row(
    repo: &impl Repository,
    realm_id: &RealmId,
    id: &str,
) -> CiamVerificationChallengeRecord {
    repo.get_ciam_verification_challenge(realm_id, id)
        .await
        .unwrap()
        .unwrap()
}

pub async fn contract(repo: &impl Repository, suffix: &str) {
    let realm_id = RealmId(format!("delivery-expiry-{suffix}"));
    let tenant_id = TenantId(format!("delivery-expiry-{suffix}"));
    let user_id = format!("owner-{suffix}");
    let address = format!("{user_id}@example.test");
    repo.create_realm(
        &tenant_id,
        &realm_id,
        &format!("https://id.example.com/{}", realm_id.as_str()),
        None,
    )
    .await
    .unwrap();
    repo.create_user(&User {
        id: user_id.clone(),
        realm_id: realm_id.as_str().into(),
        email: Some(address.clone()),
        email_verified: true,
        display_name: None,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    })
    .await
    .unwrap();

    let sms = challenge(
        &realm_id,
        &user_id,
        &format!("sms-{suffix}"),
        "phone",
        "sms_recovery",
        "+12025550123",
        proof("sr1:"),
    );
    let email = challenge(
        &realm_id,
        &user_id,
        &format!("email-{suffix}"),
        "email",
        "email_magic_link",
        &address,
        proof("ml2:"),
    );
    repo.store_ciam_verification_challenge(&sms).await.unwrap();
    repo.store_ciam_verification_challenge(&email)
        .await
        .unwrap();

    // SMS is invalid at the exact expiry boundary and does not spend an attempt.
    assert!(
        repo.redeem_delivery_challenge(
            &realm_id,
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
    let stored_sms = row(repo, &realm_id, &sms.id).await;
    assert_eq!(stored_sms.attempt_count, 0);
    assert_eq!(stored_sms.consumed_at_epoch_seconds, None);

    // Email verification keeps its inclusive expiry boundary.
    let redeemed = repo
        .redeem_delivery_challenge(
            &realm_id,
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
        Some(user_id.as_str())
    );
    let stored_email = row(repo, &realm_id, &email.id).await;
    assert_eq!(stored_email.attempt_count, 1);
    assert_eq!(
        stored_email.consumed_at_epoch_seconds,
        Some(email.expires_at_epoch_seconds)
    );

    repo.delete_realm(&realm_id, &tenant_id).await.unwrap();
}
