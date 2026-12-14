#![allow(clippy::unwrap_used)]

use qid_core::{error::QidError, models::Client, tenant::RealmId, util::now_seconds};
use qid_storage::{
    ClientRepository, DcrInitialAccessTokenUse, FileRepository, RealmRepository, SqlRepository,
};
use std::num::NonZeroU32;

fn client_in(realm: &str, id: &str) -> Client {
    serde_json::from_value(serde_json::json!({
        "id": id, "realm_id": realm, "client_id": id, "client_type": "public",
        "redirect_uris": [], "grant_types": [],
    }))
    .unwrap()
}

fn metered_use(byte: u8) -> Option<DcrInitialAccessTokenUse> {
    Some(DcrInitialAccessTokenUse {
        fingerprint: [byte; 32],
        expires_at: now_seconds() + 600,
        limit: NonZeroU32::new(10).unwrap(),
    })
}

async fn seed_realms(repo: &impl RealmRepository) {
    for realm in ["realm", "other"] {
        repo.create_realm(
            &"tenant".into(),
            &RealmId::from(realm),
            &format!("https://id.example.com/{realm}"),
            None,
        )
        .await
        .unwrap();
    }
}

/// Tokenless admission contract shared by both backends: the cap bounds live
/// clients per realm, deletion frees a slot, other realms are unaffected, an
/// absent cap is unlimited, and metered (IAT) registrations ignore the cap.
async fn open_cap_contract(repo: &(impl ClientRepository + RealmRepository)) {
    let realm = RealmId::from("realm");
    let other = RealmId::from("other");
    let cap: usize = 2;

    repo.create_client_with_dcr_admission(&client_in("realm", "c0"), None, Some(cap))
        .await
        .unwrap();
    repo.create_client_with_dcr_admission(&client_in("realm", "c1"), None, Some(cap))
        .await
        .unwrap();

    // Cap reached: a fresh registration is refused and inserts nothing.
    let extra = client_in("realm", "extra");
    match repo
        .create_client_with_dcr_admission(&extra, None, Some(cap))
        .await
    {
        Err(QidError::Conflict { message }) => {
            assert!(message.contains("realm"), "must name the realm: {message}");
            assert!(message.contains('2'), "must name the cap: {message}");
        }
        outcome => panic!("expected Conflict, got {outcome:?}"),
    }
    assert_eq!(repo.list_clients(&realm).await.unwrap().len(), 2);
    assert!(
        repo.get_client_by_client_id(&realm, "extra")
            .await
            .unwrap()
            .is_none(),
        "refused registration must not persist"
    );

    // A client-id conflict at a full realm is still a conflict.
    assert!(matches!(
        repo.create_client_with_dcr_admission(&client_in("realm", "c1"), None, Some(cap))
            .await,
        Err(QidError::Conflict { .. })
    ));

    // A different realm has its own budget.
    repo.create_client_with_dcr_admission(&client_in("other", "other-0"), None, Some(cap))
        .await
        .unwrap();
    repo.create_client_with_dcr_admission(&client_in("other", "other-1"), None, Some(cap))
        .await
        .unwrap();
    assert!(matches!(
        repo.create_client_with_dcr_admission(&client_in("other", "other-2"), None, Some(cap))
            .await,
        Err(QidError::Conflict { .. })
    ));
    assert_eq!(repo.list_clients(&other).await.unwrap().len(), 2);

    // Deleting a client frees a slot in its own realm only.
    repo.delete_client(&realm, "c0").await.unwrap();
    repo.create_client_with_dcr_admission(&client_in("realm", "replacement"), None, Some(cap))
        .await
        .unwrap();
    assert_eq!(repo.list_clients(&realm).await.unwrap().len(), 2);
    assert!(matches!(
        repo.create_client_with_dcr_admission(&client_in("realm", "overflow"), None, Some(cap))
            .await,
        Err(QidError::Conflict { .. })
    ));

    // No cap means unlimited, even past the configured count.
    repo.create_client_with_dcr_admission(&client_in("realm", "uncapped-0"), None, None)
        .await
        .unwrap();
    repo.create_client_with_dcr_admission(&client_in("realm", "uncapped-1"), None, None)
        .await
        .unwrap();

    // Metered (IAT) registrations ignore the open cap, even in a full realm.
    for (id, byte) in [("metered-0", 71), ("metered-1", 72)] {
        repo.create_client_with_dcr_admission(
            &client_in("realm", id),
            metered_use(byte),
            Some(cap),
        )
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn dcr_open_registration_cap_file() {
    let dir = tempfile::tempdir().unwrap();
    let repo = FileRepository::new(dir.path().join("open-cap.json").to_str().unwrap())
        .await
        .unwrap();
    seed_realms(&repo).await;
    open_cap_contract(&repo).await;
}

#[tokio::test]
async fn dcr_open_registration_cap_sqlite() {
    let dir = tempfile::tempdir().unwrap();
    let url = format!("sqlite:{}", dir.path().join("open-cap.db").display());
    let repo = SqlRepository::connect(&url).await.unwrap();
    repo.migrate().await.unwrap();
    seed_realms(&repo).await;
    open_cap_contract(&repo).await;
    repo.close().await;
}

#[tokio::test]
async fn dcr_open_registration_cap_above_i64_max_sqlite() {
    // A cap above i64::MAX is legal config the file backend accepts; the SQL
    // comparison must not wrap it negative and refuse every registration.
    let dir = tempfile::tempdir().unwrap();
    let url = format!("sqlite:{}", dir.path().join("open-cap-big.db").display());
    let repo = SqlRepository::connect(&url).await.unwrap();
    repo.migrate().await.unwrap();
    seed_realms(&repo).await;
    repo.create_client_with_dcr_admission(&client_in("realm", "big-cap"), None, Some(usize::MAX))
        .await
        .unwrap();
    repo.close().await;
}
