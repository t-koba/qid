use super::*;
use qid_core::models::{Session, TokenFamily, User};
use qid_core::test_helpers::sample_cross_realm_client;

fn rotation_family(id: &str, user_id: &str, realm_id: &str, hash: &str) -> TokenFamily {
    TokenFamily {
        client_registration_id: Some("client-rotation".to_string()),
        userinfo_verified_claims: None,
        id: id.to_string(),
        user_id: user_id.to_string(),
        client_id: "client-rotation".to_string(),
        realm_id: realm_id.to_string(),
        current_refresh_hash: hash.to_string(),
        scopes: Vec::new(),
        auth_time: None,
        acr: None,
        amr: Vec::new(),
        audience: Vec::new(),
        resource: Vec::new(),
        authorization_details: None,
        sender_constraint: None,
        issued_at: qid_core::util::now_seconds(),
        refresh_expires_at: None,
        session_id: None,
        pairwise_subject: None,
        revoked: false,
    }
}

async fn rotation_fixture<R>(repo: &R, realm: &str, user: &str)
where
    R: ClientRepository + RealmRepository + UserRepository,
{
    repo.create_realm(
        &"tenant-rotation".into(),
        &realm.into(),
        &format!("https://{realm}.example.com"),
        None,
    )
    .await
    .expect("create rotation realm failed");
    repo.create_user(&User {
        id: user.to_string(),
        realm_id: realm.to_string(),
        email: None,
        email_verified: false,
        display_name: None,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    })
    .await
    .expect("create rotation user failed");
    repo.create_client(&sample_cross_realm_client(
        "client-rotation",
        realm,
        "client-rotation",
    ))
    .await
    .unwrap();
}

/// A refresh rotation succeeds only for the current hash: of two rotations
/// that start from the same hash exactly one wins, a stale hash is refused,
/// and the winner pins the new deadline.
pub async fn assert_token_family_rotation_single_winner<R>(repo: &R)
where
    R: ClientRepository + RealmRepository + UserRepository + TokenRepository,
{
    let realm = "realm-rotation-race";
    let user = "user-rotation-race";
    rotation_fixture(repo, realm, user).await;
    repo.create_token_family(&rotation_family("tf-race", user, realm, "hash-v0"))
        .await
        .expect("create rotation family failed");

    let first = repo.update_token_family_refresh_hash("tf-race", realm, "hash-v0", "hash-v1", 7000);
    let second =
        repo.update_token_family_refresh_hash("tf-race", realm, "hash-v0", "hash-v2", 7000);
    let (first, second) = tokio::join!(first, second);
    assert!(
        first.is_ok() ^ second.is_ok(),
        "exactly one overlapping rotation must win, got {first:?} / {second:?}"
    );

    let stored = repo
        .get_token_family("tf-race")
        .await
        .expect("get rotation family")
        .expect("rotation family missing");
    assert!(
        stored.current_refresh_hash == "hash-v1" || stored.current_refresh_hash == "hash-v2",
        "the winner's hash must be stored, got {}",
        stored.current_refresh_hash
    );
    assert_eq!(
        stored.refresh_expires_at,
        Some(7000),
        "rotation must pin the deadline"
    );

    let stale = repo
        .update_token_family_refresh_hash("tf-race", realm, "hash-v0", "hash-v3", 7000)
        .await;
    assert!(stale.is_err(), "stale expected hash must be rejected");
}

/// Revocation is final: revoking twice stays idempotent and a rotation from
/// the old hash cannot succeed afterwards.
pub async fn assert_token_family_rotation_after_revocation<R>(repo: &R)
where
    R: ClientRepository + RealmRepository + UserRepository + TokenRepository,
{
    let realm = "realm-rotation-revoked";
    let user = "user-rotation-revoked";
    rotation_fixture(repo, realm, user).await;
    repo.create_token_family(&rotation_family("tf-revoked", user, realm, "hash-v0"))
        .await
        .expect("create revoked family failed");

    repo.revoke_token_family("tf-revoked", realm)
        .await
        .expect("revoke family failed");
    repo.revoke_token_family("tf-revoked", realm)
        .await
        .expect("a second revoke stays idempotent");

    let rotated = repo
        .update_token_family_refresh_hash("tf-revoked", realm, "hash-v0", "hash-v1", 7000)
        .await;
    assert!(
        rotated.is_err(),
        "no successful consumption after revocation, got {rotated:?}"
    );
}

/// A token family keeps every field it was created with, rotates only from
/// its current hash, and stays revoked once revoked.
pub async fn assert_token_family_round_trip<R>(repo: &R)
where
    R: ClientRepository + RealmRepository + SessionRepository + UserRepository + TokenRepository,
{
    let realm = "realm-family-round-trip";
    let user = "user-family-round-trip";
    rotation_fixture(repo, realm, user).await;
    repo.create_session(&Session {
        id: "sess-family".into(),
        realm_id: realm.into(),
        user_id: user.into(),
        auth_time: 100,
        acr: None,
        amr: vec!["pwd".into()],
        idle_expires_at: 5_000,
        absolute_expires_at: 5_000,
        revoked: false,
        created_at: 100,
        cnf: None,
    })
    .await
    .expect("create family session failed");

    let mut family = rotation_family("tf-round-trip", user, realm, "hash1");
    family.refresh_expires_at = Some(4600);
    family.session_id = Some("sess-family".to_string());
    family.scopes = vec!["read".to_string(), "write".to_string()];
    family.auth_time = Some(1234);
    family.acr = Some("urn:qid:acr:password".to_string());
    family.amr = vec!["pwd".to_string()];
    family.audience = vec!["api://orders".to_string()];
    family.resource = vec!["https://api.example.com/orders".to_string()];
    family.authorization_details = Some(serde_json::json!([
        {"type":"payment_initiation","actions":["read"]}
    ]));
    family.sender_constraint = Some(serde_json::json!({"jkt":"refresh-thumbprint"}));
    repo.create_token_family(&family)
        .await
        .expect("create round-trip family failed");

    let fetched = repo
        .get_token_family("tf-round-trip")
        .await
        .expect("get round-trip family")
        .expect("round-trip family missing");
    assert_eq!(fetched.current_refresh_hash, "hash1");
    assert_eq!(fetched.refresh_expires_at, Some(4600));
    assert_eq!(fetched.session_id, Some("sess-family".to_string()));
    assert_eq!(
        fetched.scopes,
        vec!["read".to_string(), "write".to_string()]
    );
    assert_eq!(fetched.auth_time, Some(1234));
    assert_eq!(fetched.acr, Some("urn:qid:acr:password".to_string()));
    assert_eq!(fetched.amr, vec!["pwd".to_string()]);
    assert_eq!(fetched.audience, vec!["api://orders"]);
    assert_eq!(fetched.resource, vec!["https://api.example.com/orders"]);
    assert_eq!(
        fetched.authorization_details,
        Some(serde_json::json!([
            {"type":"payment_initiation","actions":["read"]}
        ]))
    );
    assert_eq!(
        fetched.sender_constraint,
        Some(serde_json::json!({"jkt":"refresh-thumbprint"}))
    );

    // Presenting the current hash as its own replacement is replay, not a rotation.
    let replay = repo
        .update_token_family_refresh_hash("tf-round-trip", realm, "hash1", "hash1", 7200)
        .await;
    assert!(
        replay.is_err(),
        "same hash reuse must be rejected as replay"
    );

    repo.update_token_family_refresh_hash("tf-round-trip", realm, "hash1", "hash2", 4600)
        .await
        .expect("rotate round-trip family");
    let updated = repo
        .get_token_family("tf-round-trip")
        .await
        .expect("get rotated family")
        .expect("rotated family missing");
    assert_eq!(updated.current_refresh_hash, "hash2");
    assert_eq!(updated.refresh_expires_at, Some(4600));

    repo.revoke_token_family("tf-round-trip", realm)
        .await
        .expect("revoke round-trip family");
    let revoked = repo
        .get_token_family("tf-round-trip")
        .await
        .expect("get revoked family")
        .expect("revoked family missing");
    assert!(revoked.revoked, "family must stay revoked");
}
