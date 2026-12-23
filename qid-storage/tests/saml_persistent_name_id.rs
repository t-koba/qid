#![cfg(test)]

mod support;

use qid_core::{error::QidError, models::SamlPersistentNameIdBinding, tenant::RealmId};
use qid_storage::SamlRepository;

fn binding(key: &str, name_id: &str) -> SamlPersistentNameIdBinding {
    SamlPersistentNameIdBinding {
        lookup_key: key.into(),
        realm_id: "realm".into(),
        sp_entity_id: "https://sp.example.com".into(),
        name_id: name_id.into(),
        user_id: "user".into(),
        session_id: "session".into(),
        pairwise_secret_fingerprint: "b".repeat(64),
        created_at: 100,
        expires_at: 200,
    }
}

async fn contract(repo: &impl SamlRepository) {
    let row = binding(&"a".repeat(64), "opaque-value");
    repo.store_saml_persistent_name_id(&row, 100).await.unwrap();
    assert_eq!(
        repo.get_saml_persistent_name_id(
            &RealmId("realm".into()),
            &row.sp_entity_id,
            &row.lookup_key,
            150
        )
        .await
        .unwrap(),
        Some(row.clone())
    );
    let realm = RealmId("realm".into());
    for (scope_realm, sp, key, now) in [
        (
            RealmId("other".into()),
            row.sp_entity_id.as_str(),
            row.lookup_key.as_str(),
            150,
        ),
        (
            realm.clone(),
            "https://other.example.com",
            row.lookup_key.as_str(),
            150,
        ),
        (
            realm.clone(),
            row.sp_entity_id.as_str(),
            "c".repeat(64).as_str(),
            150,
        ),
        (
            realm.clone(),
            row.sp_entity_id.as_str(),
            row.lookup_key.as_str(),
            99,
        ),
        (
            realm.clone(),
            row.sp_entity_id.as_str(),
            row.lookup_key.as_str(),
            200,
        ),
    ] {
        assert!(
            repo.get_saml_persistent_name_id(&scope_realm, sp, key, now)
                .await
                .unwrap()
                .is_none()
        );
    }

    // A repeated issuance in a different live session refreshes the same
    // owner's binding instead of being refused; session and expiry are mutable.
    let refreshed = SamlPersistentNameIdBinding {
        session_id: "second-session".into(),
        expires_at: 300,
        ..row.clone()
    };
    repo.store_saml_persistent_name_id(&refreshed, 100)
        .await
        .unwrap();
    assert_eq!(
        repo.get_saml_persistent_name_id(&realm, &row.sp_entity_id, &row.lookup_key, 250)
            .await
            .unwrap(),
        Some(refreshed.clone())
    );

    for changed in [
        SamlPersistentNameIdBinding {
            user_id: "other".into(),
            ..row.clone()
        },
        SamlPersistentNameIdBinding {
            name_id: "other".into(),
            ..row.clone()
        },
        SamlPersistentNameIdBinding {
            pairwise_secret_fingerprint: "c".repeat(64),
            ..row.clone()
        },
        SamlPersistentNameIdBinding {
            realm_id: "other".into(),
            ..row.clone()
        },
        SamlPersistentNameIdBinding {
            sp_entity_id: "other".into(),
            ..row.clone()
        },
    ] {
        assert!(matches!(
            repo.store_saml_persistent_name_id(&changed, 100).await,
            Err(QidError::Conflict { .. })
        ));
    }
    assert_eq!(
        repo.get_saml_persistent_name_id(&realm, &row.sp_entity_id, &row.lookup_key, 250)
            .await
            .unwrap(),
        Some(refreshed.clone())
    );

    // A later trusted time refreshes created_at alongside session and expiry.
    let later = SamlPersistentNameIdBinding {
        session_id: "third-session".into(),
        created_at: 120,
        expires_at: 400,
        ..refreshed.clone()
    };
    repo.store_saml_persistent_name_id(&later, 120)
        .await
        .unwrap();
    assert_eq!(
        repo.get_saml_persistent_name_id(&realm, &row.sp_entity_id, &row.lookup_key, 250)
            .await
            .unwrap(),
        Some(later.clone())
    );

    for invalid in [
        SamlPersistentNameIdBinding {
            lookup_key: "not-a-digest".into(),
            ..row.clone()
        },
        SamlPersistentNameIdBinding {
            created_at: 101,
            ..row.clone()
        },
        SamlPersistentNameIdBinding {
            expires_at: 100,
            ..row.clone()
        },
        SamlPersistentNameIdBinding {
            name_id: String::new(),
            ..row.clone()
        },
        SamlPersistentNameIdBinding {
            pairwise_secret_fingerprint: "FF".repeat(32),
            ..row.clone()
        },
    ] {
        assert!(matches!(
            repo.store_saml_persistent_name_id(&invalid, 100).await,
            Err(QidError::BadRequest { .. })
        ));
    }
    assert!(matches!(
        repo.cleanup_expired_saml_persistent_name_ids(300, 0).await,
        Err(QidError::BadRequest { .. })
    ));
    assert!(matches!(
        repo.cleanup_expired_saml_persistent_name_ids(300, 1001)
            .await,
        Err(QidError::BadRequest { .. })
    ));

    // Expired rows are removed by the writer under a hard per-call bound.
    let first = binding(&"1".repeat(64), "first");
    let second = binding(&"2".repeat(64), "second");
    let third = SamlPersistentNameIdBinding {
        expires_at: 400,
        ..binding(&"3".repeat(64), "third")
    };
    for row in [&first, &second, &third] {
        repo.store_saml_persistent_name_id(row, 100).await.unwrap();
    }
    assert_eq!(
        repo.cleanup_expired_saml_persistent_name_ids(200, 1)
            .await
            .unwrap(),
        1
    );
    assert!(
        repo.get_saml_persistent_name_id(&realm, &first.sp_entity_id, &first.lookup_key, 150)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        repo.cleanup_expired_saml_persistent_name_ids(200, 1000)
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        repo.get_saml_persistent_name_id(&realm, &row.sp_entity_id, &row.lookup_key, 250)
            .await
            .unwrap(),
        Some(later)
    );
    assert_eq!(
        repo.cleanup_expired_saml_persistent_name_ids(400, 1000)
            .await
            .unwrap(),
        2
    );

    // A bounded cleanup takes the soonest-expired row first, even when its
    // lookup key sorts last.
    let soonest = SamlPersistentNameIdBinding {
        expires_at: 500,
        ..binding(&"f".repeat(64), "soonest")
    };
    let latest = SamlPersistentNameIdBinding {
        expires_at: 900,
        ..binding(&"0".repeat(64), "latest")
    };
    for row in [&soonest, &latest] {
        repo.store_saml_persistent_name_id(row, 100).await.unwrap();
    }
    assert_eq!(
        repo.cleanup_expired_saml_persistent_name_ids(1000, 1)
            .await
            .unwrap(),
        1
    );
    assert!(
        repo.get_saml_persistent_name_id(&realm, &soonest.sp_entity_id, &soonest.lookup_key, 150)
            .await
            .unwrap()
            .is_none(),
        "the soonest-expired row must be cleaned first"
    );
    assert_eq!(
        repo.get_saml_persistent_name_id(&realm, &latest.sp_entity_id, &latest.lookup_key, 150)
            .await
            .unwrap(),
        Some(latest.clone())
    );
    assert_eq!(
        repo.cleanup_expired_saml_persistent_name_ids(1000, 1000)
            .await
            .unwrap(),
        1
    );
}

#[tokio::test]
async fn file_saml_persistent_name_id_contract() {
    contract(&support::file_repo("saml-binding").await).await;
}

#[tokio::test]
async fn sql_saml_persistent_name_id_contract() {
    contract(&support::sql_repo().await).await;
}

#[test]
fn binding_debug_redacts_the_pairwise_value() {
    let debug = format!("{:?}", binding(&"a".repeat(64), "secret-pairwise-value"));
    assert!(!debug.contains("secret-pairwise-value"));
    assert!(!debug.contains("lookup_key"));
    assert!(!debug.contains("fingerprint"));
}
