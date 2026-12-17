#![cfg(test)]

use qid_core::error::{QidError, QidResult};
use qid_core::{
    models::{ScimGroup, ScimUser},
    tenant::{RealmId, TenantId},
};
use qid_storage::{
    AnyRepository, RealmRepository, ScimDeviceRecord, ScimEventSubscriptionRecord, ScimMutation,
    ScimRepository, SqlRepository,
};
use sqlx::{ConnectOptions, PgPool, postgres::PgConnectOptions};
use std::time::Duration;

// Both writers have read the same version before either mutation. No scheduler
// ordering or sleeps are needed: exactly one changed replacement can succeed.
async fn exercise_cas(repo: &AnyRepository, prefix: &str) {
    let tenant_name = format!("{prefix}-tenant");
    let tenant = TenantId::from(tenant_name.as_str());
    let corp = format!("{prefix}-corp");
    let other = format!("{prefix}-other");
    for realm in [&corp, &other] {
        repo.create_realm(
            &tenant,
            &RealmId::from(realm.as_str()),
            &format!("https://id.example.com/{realm}"),
            None,
        )
        .await
        .unwrap();
    }
    let mut user = ScimUser {
        id: format!("{prefix}-user"),
        realm_id: corp.clone(),
        external_id: None,
        user_name: "alice".into(),
        name_json: serde_json::json!({}),
        emails_json: serde_json::json!([]),
        enterprise_json: serde_json::json!({}),
        custom_attributes: Default::default(),
        directory_provider_id: None,
        deprovisioned_at: None,
        active: true,
    };
    user.custom_attributes =
        serde_json::from_value(serde_json::json!({"urn:example:profile": {"badge": 7}})).unwrap();
    repo.create_scim_user(&user).await.unwrap();
    assert!(
        repo.delete_scim_user(&user.id, Some(&other))
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        serde_json::to_value(repo.get_scim_user(&user.id).await.unwrap()).unwrap(),
        serde_json::to_value(Some(&user)).unwrap()
    );
    assert_eq!(
        serde_json::to_value(repo.delete_scim_user(&user.id, Some(&corp)).await.unwrap()).unwrap(),
        serde_json::to_value(Some(&user)).unwrap()
    );
    assert!(
        repo.delete_scim_user(&user.id, Some(&corp))
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        repo.delete_scim_user(&user.id, None)
            .await
            .unwrap()
            .is_none()
    );
    repo.create_scim_user(&user).await.unwrap();
    assert!(
        repo.delete_scim_user(&user.id, None)
            .await
            .unwrap()
            .is_some()
    );
    repo.create_scim_user(&user).await.unwrap();
    let mut wrong_owner = user.clone();
    wrong_owner.realm_id = other.clone();
    wrong_owner.user_name = "intruder".into();
    assert!(repo.update_scim_user(&wrong_owner).await.is_err());
    assert_eq!(
        serde_json::to_value(repo.get_scim_user(&user.id).await.unwrap()).unwrap(),
        serde_json::to_value(Some(&user)).unwrap()
    );
    // Repeated failures exceed pool capacity: no transaction may leak a lock
    // or partially persist a failed mutation. Conversion errors occur after begin.
    for _ in 0..12 {
        assert!(
            repo.mutate_scim_user(
                &user.id,
                Box::new(|_| Err(QidError::BadRequest {
                    message: "caller rejected mutation".into(),
                }))
            )
            .await
            .is_err()
        );
        assert!(
            repo.mutate_scim_user("missing", Box::new(|_| panic!("missing callback")))
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            repo.mutate_scim_user(
                &user.id,
                Box::new(|current| {
                    let mut changed = current.clone();
                    changed.realm_id = other.clone();
                    Ok(ScimMutation::Replace(changed))
                })
            )
            .await
            .is_err()
        );
        if matches!(repo, AnyRepository::Sql(_)) {
            assert!(
                repo.mutate_scim_user(
                    &user.id,
                    Box::new(|current| {
                        let mut changed = current.clone();
                        changed.deprovisioned_at = Some(u64::MAX);
                        Ok(ScimMutation::Replace(changed))
                    })
                )
                .await
                .is_err()
            );
        }
        assert_eq!(
            serde_json::to_value(repo.get_scim_user(&user.id).await.unwrap()).unwrap(),
            serde_json::to_value(Some(&user)).unwrap()
        );
    }
    let mut occupied = user.clone();
    occupied.id = format!("{prefix}-occupied-user");
    occupied.user_name = "taken".into();
    repo.create_scim_user(&occupied).await.unwrap();
    let mut collision = user.clone();
    collision.user_name = occupied.user_name.clone();
    assert!(matches!(
        repo.update_scim_user(&collision).await,
        Err(QidError::UniqueViolation { .. })
    ));
    for expected in [&user, &occupied] {
        assert_eq!(
            serde_json::to_value(repo.get_scim_user(&expected.id).await.unwrap()).unwrap(),
            serde_json::to_value(Some(expected)).unwrap()
        );
    }
    for _ in 0..12 {
        // A uniqueness rejection, not just a callback error, must release
        // the writer lock before the next attempt.
        assert!(matches!(
            repo.mutate_scim_user(
                &user.id,
                Box::new(|current| {
                    let mut changed = current.clone();
                    changed.user_name = "taken".into();
                    Ok(ScimMutation::Replace(changed))
                })
            )
            .await,
            Err(QidError::UniqueViolation { .. })
        ));
        for expected in [&user, &occupied] {
            assert_eq!(
                serde_json::to_value(repo.get_scim_user(&expected.id).await.unwrap()).unwrap(),
                serde_json::to_value(Some(expected)).unwrap()
            );
        }
    }
    repo.delete_scim_user(&occupied.id, None).await.unwrap();
    let mut first = repo.get_scim_user(&user.id).await.unwrap().unwrap();
    let mut second = repo.get_scim_user(&user.id).await.unwrap().unwrap();
    first.user_name = "first".into();
    second.user_name = "second".into();
    let (a, b) = tokio::join!(
        cas_user(repo, &user, Some(&first)),
        cas_user(repo, &user, Some(&second)),
    );
    let a = a.unwrap();
    let b = b.unwrap();
    assert_ne!(a, b);
    let winner = if a { first } else { second };
    assert_eq!(
        repo.get_scim_user(&user.id)
            .await
            .unwrap()
            .unwrap()
            .user_name,
        winner.user_name
    );
    assert!(!cas_user(repo, &user, None).await.unwrap());
    // Same ID in a different realm must not satisfy the checked snapshot.
    let mut wrong_realm = winner.clone();
    wrong_realm.realm_id = other.clone();
    assert!(!cas_user(repo, &wrong_realm, None).await.unwrap());
    // Server-owned changes must not be overwritten by an old SCIM snapshot.
    let mut lifecycle = winner.clone();
    lifecycle.external_id = Some("external".into());
    lifecycle.user_name = "lifecycle".into();
    lifecycle.name_json = serde_json::json!({"givenName": "Alice"});
    lifecycle.emails_json = serde_json::json!([{"value": "alice@example.com"}]);
    lifecycle.enterprise_json = serde_json::json!({"department": "Engineering"});
    lifecycle
        .custom_attributes
        .get_mut("urn:example:profile")
        .unwrap()
        .insert("badge".into(), 8.into());
    lifecycle.directory_provider_id = Some("directory".into());
    lifecycle.deprovisioned_at = Some(1234);
    repo.update_scim_user(&lifecycle).await.unwrap();
    assert_eq!(
        serde_json::to_value(repo.get_scim_user(&user.id).await.unwrap()).unwrap(),
        serde_json::to_value(Some(&lifecycle)).unwrap()
    );
    assert!(!cas_user(repo, &winner, Some(&winner)).await.unwrap());
    // Deleting after an update succeeds only with the new snapshot; a stale
    // update after deletion must never resurrect the row (notably on files).
    let mut deactivated = lifecycle.clone();
    deactivated.active = false;
    let (updated, deleted) = tokio::join!(
        cas_user(repo, &lifecycle, Some(&deactivated)),
        cas_user(repo, &lifecycle, None),
    );
    let updated = updated.unwrap();
    assert_ne!(updated, deleted.unwrap());
    if updated {
        assert!(!cas_user(repo, &lifecycle, None).await.unwrap());
        assert!(cas_user(repo, &deactivated, None).await.unwrap());
    }
    assert!(!cas_user(repo, &lifecycle, Some(&winner)).await.unwrap());
    assert!(repo.get_scim_user(&user.id).await.unwrap().is_none());
    repo.update_scim_user(&lifecycle).await.unwrap();
    assert!(repo.get_scim_user(&user.id).await.unwrap().is_none());

    let group = ScimGroup {
        external_id: None,
        id: format!("{prefix}-group"),
        realm_id: corp.clone(),
        display_name: "Team".into(),
        members_json: serde_json::json!([]),
    };
    repo.create_scim_group(&group).await.unwrap();
    assert!(
        repo.delete_scim_group(&group.id, Some(&other))
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        serde_json::to_value(repo.get_scim_group(&group.id).await.unwrap()).unwrap(),
        serde_json::to_value(Some(&group)).unwrap()
    );
    assert_eq!(
        serde_json::to_value(
            repo.delete_scim_group(&group.id, Some(&corp))
                .await
                .unwrap()
        )
        .unwrap(),
        serde_json::to_value(Some(&group)).unwrap()
    );
    assert!(
        repo.delete_scim_group(&group.id, Some(&corp))
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        repo.delete_scim_group(&group.id, None)
            .await
            .unwrap()
            .is_none()
    );
    repo.create_scim_group(&group).await.unwrap();
    assert!(
        repo.delete_scim_group(&group.id, None)
            .await
            .unwrap()
            .is_some()
    );
    repo.create_scim_group(&group).await.unwrap();
    let mut wrong_owner = group.clone();
    wrong_owner.realm_id = other.clone();
    wrong_owner.display_name = "intruder".into();
    wrong_owner.members_json = serde_json::json!([{"value": "intruder"}]);
    assert!(matches!(
        repo.update_scim_group(&wrong_owner).await,
        Err(QidError::BadRequest { .. })
    ));
    assert_eq!(
        serde_json::to_value(repo.get_scim_group(&group.id).await.unwrap()).unwrap(),
        serde_json::to_value(Some(&group)).unwrap()
    );
    let mut group = group;
    group.display_name = "Updated Team".into();
    group.members_json = serde_json::json!([{"value": "member", "type": "User"}]);
    repo.update_scim_group(&group).await.unwrap();
    assert_eq!(
        serde_json::to_value(repo.get_scim_group(&group.id).await.unwrap()).unwrap(),
        serde_json::to_value(Some(&group)).unwrap()
    );
    let mut occupied = group.clone();
    occupied.id = format!("{prefix}-occupied-group");
    occupied.display_name = "taken".into();
    repo.create_scim_group(&occupied).await.unwrap();
    let mut collision = group.clone();
    collision.display_name = occupied.display_name.clone();
    assert!(matches!(
        repo.update_scim_group(&collision).await,
        Err(QidError::UniqueViolation { .. })
    ));
    for expected in [&group, &occupied] {
        assert_eq!(
            serde_json::to_value(repo.get_scim_group(&expected.id).await.unwrap()).unwrap(),
            serde_json::to_value(Some(expected)).unwrap()
        );
    }
    for _ in 0..12 {
        assert!(matches!(
            repo.mutate_scim_group(
                &group.id,
                Box::new(|current| {
                    let mut changed = current.clone();
                    changed.display_name = "taken".into();
                    Ok(ScimMutation::Replace(changed))
                })
            )
            .await,
            Err(QidError::UniqueViolation { .. })
        ));
        for expected in [&group, &occupied] {
            assert_eq!(
                serde_json::to_value(repo.get_scim_group(&expected.id).await.unwrap()).unwrap(),
                serde_json::to_value(Some(expected)).unwrap()
            );
        }
    }
    repo.delete_scim_group(&occupied.id, None).await.unwrap();
    let mut first = repo.get_scim_group(&group.id).await.unwrap().unwrap();
    let mut second = repo.get_scim_group(&group.id).await.unwrap().unwrap();
    first.display_name = "first".into();
    second.members_json = serde_json::json!([{"value": "member"}]);
    let (a, b) = tokio::join!(
        cas_group(repo, &group, Some(&first)),
        cas_group(repo, &group, Some(&second)),
    );
    let a = a.unwrap();
    let b = b.unwrap();
    assert_ne!(a, b);
    let winner = if a { first } else { second };
    assert_eq!(
        serde_json::to_value(repo.get_scim_group(&group.id).await.unwrap().unwrap()).unwrap(),
        serde_json::to_value(&winner).unwrap()
    );
    assert!(!cas_group(repo, &group, None).await.unwrap());
    let mut wrong_realm = winner.clone();
    wrong_realm.realm_id = other.clone();
    assert!(!cas_group(repo, &wrong_realm, None).await.unwrap());
    let mut changed = winner.clone();
    changed.display_name = "changed again".into();
    let (updated, deleted) = tokio::join!(
        cas_group(repo, &winner, Some(&changed)),
        cas_group(repo, &winner, None),
    );
    let updated = updated.unwrap();
    assert_ne!(updated, deleted.unwrap());
    if updated {
        assert!(!cas_group(repo, &winner, None).await.unwrap());
        assert!(cas_group(repo, &changed, None).await.unwrap());
    }
    assert!(!cas_group(repo, &winner, Some(&winner)).await.unwrap());
    assert!(repo.get_scim_group(&group.id).await.unwrap().is_none());
    repo.update_scim_group(&winner).await.unwrap();
    assert!(repo.get_scim_group(&group.id).await.unwrap().is_none());

    repo.delete_realm(&RealmId::from(corp.as_str()), &tenant)
        .await
        .unwrap();
    repo.delete_realm(&RealmId::from(other.as_str()), &tenant)
        .await
        .unwrap();
}

#[tokio::test]
async fn file_scim_compare_and_mutate() {
    let dir = std::env::temp_dir().join(format!("qid-scim-cas-{}", ulid::Ulid::new()));
    let repo = AnyRepository::connect(dir.join("store.json").to_str().unwrap())
        .await
        .unwrap();
    let prefix = format!("file-{}", ulid::Ulid::new());
    exercise_cas(&repo, &prefix).await;
    drop(repo);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn sqlite_scim_compare_and_mutate() {
    let dir = std::env::temp_dir().join(format!("qid-scim-cas-{}", ulid::Ulid::new()));
    std::fs::create_dir_all(&dir).unwrap();
    let repo = AnyRepository::connect(&format!("sqlite:{}", dir.join("store.db").display()))
        .await
        .unwrap();
    let prefix = format!("sqlite-{}", ulid::Ulid::new());
    exercise_cas(&repo, &prefix).await;
    if let AnyRepository::Sql(repo) = repo {
        repo.close().await;
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn postgres_scim_compare_and_mutate() {
    let url = match std::env::var("QID_TEST_POSTGRES_URL") {
        Ok(url) => url,
        Err(std::env::VarError::NotPresent) => {
            eprintln!(
                "skipping PostgreSQL SCIM compare-and-mutate: QID_TEST_POSTGRES_URL is unset"
            );
            return;
        }
        Err(_) => panic!("QID_TEST_POSTGRES_URL must be valid Unicode"),
    };
    assert!(
        url.starts_with("postgres://") || url.starts_with("postgresql://"),
        "QID_TEST_POSTGRES_URL must be a PostgreSQL URL"
    );

    let sql = SqlRepository::connect(&url).await.unwrap();
    sql.migrate().await.unwrap();
    let repo = AnyRepository::Sql(sql.clone());
    let prefix = format!("postgres-{}", ulid::Ulid::new());
    exercise_cas(&repo, &prefix).await;
    sql.close().await;
}

fn scim_row_lock_repository_url(options: &PgConnectOptions, app: &str) -> String {
    // PgConnectOptions::to_url_lossy omits application_name and custom options.
    let mut url = options.to_url_lossy();
    url.query_pairs_mut()
        .append_pair("application_name", app)
        .append_pair(
            "options",
            r"-c default_transaction_isolation=read\ committed",
        );
    url.to_string()
}

#[test]
fn scim_row_lock_repository_url_sets_isolation_and_application_name() {
    let options: PgConnectOptions = "postgres://qid_test:qid_test@localhost/qid_test"
        .parse()
        .unwrap();
    let url = scim_row_lock_repository_url(&options, "qid-scim-row-lock-test");
    let parsed: PgConnectOptions = url.parse().unwrap();

    assert_eq!(
        parsed.get_application_name(),
        Some("qid-scim-row-lock-test")
    );
    assert_eq!(
        parsed.get_options(),
        Some(r"-c default_transaction_isolation=read\ committed")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn postgres_scim_user_mutation_blocks_on_row_lock() {
    let url = match std::env::var("QID_TEST_POSTGRES_URL") {
        Ok(url) => url,
        Err(std::env::VarError::NotPresent) => {
            eprintln!("skipping PostgreSQL SCIM row-lock evidence: QID_TEST_POSTGRES_URL is unset");
            return;
        }
        Err(_) => panic!("QID_TEST_POSTGRES_URL must be valid Unicode"),
    };
    assert!(
        url.starts_with("postgres://") || url.starts_with("postgresql://"),
        "QID_TEST_POSTGRES_URL must be a PostgreSQL URL"
    );

    let options: PgConnectOptions = url.parse().expect("valid PostgreSQL test URL");
    let pool = PgPool::connect_with(options.clone()).await.unwrap();
    let app = format!("qid-scim-cas-{}", ulid::Ulid::new());
    let repo = SqlRepository::connect(&scim_row_lock_repository_url(&options, &app))
        .await
        .unwrap();
    repo.migrate().await.unwrap();

    let tag = ulid::Ulid::new().to_string();
    let tenant_name = format!("rowlock-{tag}-tenant");
    let tenant = TenantId::from(tenant_name.as_str());
    let realm_name = format!("rowlock-{tag}-corp");
    let realm_id = RealmId::from(realm_name.as_str());
    let user_id = format!("rowlock-{tag}-user");
    repo.create_realm(
        &tenant,
        &realm_id,
        &format!("https://id.example.com/{realm_name}"),
        None,
    )
    .await
    .unwrap();
    let user = scim_user(&user_id, &realm_name, "alice");
    repo.create_scim_user(&user).await.unwrap();

    // A separate control transaction holds the row lock that the repository
    // mutation must wait for. The lock is held before the mutation starts so
    // the blocked SELECT is the only possible outcome.
    let mut holder = pool.begin().await.unwrap();
    sqlx::query("SELECT id FROM scim_users WHERE id = $1 FOR UPDATE")
        .bind(&user_id)
        .fetch_one(&mut *holder)
        .await
        .unwrap();

    let wanted_user_name = "blocked-winner".to_string();
    let mutation = repo.mutate_scim_user(
        &user_id,
        Box::new(move |current| {
            let mut next = current.clone();
            next.user_name = wanted_user_name.clone();
            Ok(ScimMutation::Replace(next))
        }),
    );
    let release = async {
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let waiting: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM pg_stat_activity WHERE application_name = $1 AND wait_event_type = 'Lock' AND query LIKE 'SELECT * FROM scim_users WHERE id = $1 FOR UPDATE%'",
                )
                .bind(&app)
                .fetch_one(&pool)
                .await
                .unwrap();
                if waiting == 1 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("SCIM user mutation must block on the held row lock");
        holder.commit().await.unwrap();
    };
    let (mutated, ()) = tokio::time::timeout(Duration::from_secs(20), async {
        tokio::join!(mutation, release)
    })
    .await
    .expect("blocked mutation and lock release must complete");
    let result = mutated
        .unwrap()
        .expect("mutation must succeed after release");
    assert!(result.changed);
    assert_eq!(result.resource.user_name, "blocked-winner");
    assert_eq!(
        repo.get_scim_user(&user_id)
            .await
            .unwrap()
            .unwrap()
            .user_name,
        "blocked-winner"
    );

    repo.delete_scim_user(&user_id, Some(&realm_name))
        .await
        .unwrap();
    repo.delete_realm(&realm_id, &tenant).await.unwrap();
    repo.close().await;
    pool.close().await;
}

// Exact-snapshot equality is just one possible caller predicate, not storage
// policy (HTTP wildcard/list and ETag projection are tested in qid-scim).
async fn cas_user(
    repo: &AnyRepository,
    expected: &ScimUser,
    replacement: Option<&ScimUser>,
) -> QidResult<bool> {
    Ok(repo
        .mutate_scim_user(
            &expected.id,
            Box::new(move |current| {
                Ok(if current != expected {
                    ScimMutation::Reject
                } else {
                    replacement
                        .cloned()
                        .map_or(ScimMutation::Delete, ScimMutation::Replace)
                })
            }),
        )
        .await?
        .inspect(|result| {
            assert!(result.changed);
            assert_eq!(&result.resource, replacement.unwrap_or(expected));
        })
        .is_some())
}

// Exact-snapshot equality is just one possible caller predicate, not storage
// policy (HTTP wildcard/list and ETag projection are tested in qid-scim).
async fn cas_group(
    repo: &AnyRepository,
    expected: &ScimGroup,
    replacement: Option<&ScimGroup>,
) -> QidResult<bool> {
    Ok(repo
        .mutate_scim_group(
            &expected.id,
            Box::new(move |current| {
                Ok(if current != expected {
                    ScimMutation::Reject
                } else {
                    replacement
                        .cloned()
                        .map_or(ScimMutation::Delete, ScimMutation::Replace)
                })
            }),
        )
        .await?
        .inspect(|result| {
            assert!(result.changed);
            assert_eq!(&result.resource, replacement.unwrap_or(expected));
        })
        .is_some())
}

fn scim_user(id: &str, realm: &str, user_name: &str) -> ScimUser {
    ScimUser {
        id: id.into(),
        realm_id: realm.into(),
        external_id: None,
        user_name: user_name.into(),
        name_json: serde_json::json!({}),
        emails_json: serde_json::json!([]),
        enterprise_json: serde_json::json!({}),
        custom_attributes: Default::default(),
        directory_provider_id: None,
        deprovisioned_at: None,
        active: true,
    }
}

fn assert_create_conflict(result: QidResult<()>) {
    match result {
        Err(QidError::Conflict { .. }) => {}
        Err(other) => panic!("expected Conflict, got {other:?}"),
        Ok(()) => panic!("expected Conflict, got Ok"),
    }
}

// Shared create-only contract: a taken record ID or a taken
// (realm_id, user_name) is a conflict that changes no row, while the same
// user name in another realm succeeds.
async fn exercise_create_user_conflict(repo: &AnyRepository) {
    for realm in ["corp", "other"] {
        repo.create_realm(
            &TenantId::from("tenant"),
            &RealmId::from(realm),
            &format!("https://id.example.com/{realm}"),
            None,
        )
        .await
        .unwrap();
    }
    let alice = scim_user("alice-id", "corp", "alice");
    repo.create_scim_user(&alice).await.unwrap();

    // A duplicate record ID with a different user name is refused and the
    // incumbent is unchanged.
    let mut id_collision = scim_user("alice-id", "corp", "mallory");
    id_collision.active = false;
    assert_create_conflict(repo.create_scim_user(&id_collision).await);
    assert_eq!(
        serde_json::to_value(repo.get_scim_user("alice-id").await.unwrap()).unwrap(),
        serde_json::to_value(Some(&alice)).unwrap()
    );

    // A duplicate user name in the same realm is refused and the incumbent
    // is unchanged, including under a fresh record ID.
    let mut name_collision = scim_user("mallory-id", "corp", "alice");
    name_collision.active = false;
    assert_create_conflict(repo.create_scim_user(&name_collision).await);
    assert_eq!(
        serde_json::to_value(repo.get_scim_user("alice-id").await.unwrap()).unwrap(),
        serde_json::to_value(Some(&alice)).unwrap()
    );
    assert!(repo.get_scim_user("mallory-id").await.unwrap().is_none());
    assert_eq!(
        repo.list_scim_users(&RealmId::from("corp"))
            .await
            .unwrap()
            .len(),
        1
    );

    // A globally colliding ID from another realm is refused and creates
    // nothing in that realm.
    let foreign_id = scim_user("alice-id", "other", "alice");
    assert_create_conflict(repo.create_scim_user(&foreign_id).await);
    assert_eq!(
        repo.get_scim_user("alice-id")
            .await
            .unwrap()
            .unwrap()
            .realm_id,
        "corp"
    );
    assert!(
        repo.list_scim_users(&RealmId::from("other"))
            .await
            .unwrap()
            .is_empty()
    );

    // The same user name in another realm is allowed.
    let other_alice = scim_user("other-alice-id", "other", "alice");
    repo.create_scim_user(&other_alice).await.unwrap();
    assert_eq!(
        serde_json::to_value(repo.get_scim_user("other-alice-id").await.unwrap()).unwrap(),
        serde_json::to_value(Some(&other_alice)).unwrap()
    );
    assert_eq!(
        serde_json::to_value(repo.get_scim_user("alice-id").await.unwrap()).unwrap(),
        serde_json::to_value(Some(&alice)).unwrap()
    );
}

#[tokio::test]
async fn file_scim_create_user_conflict() {
    let dir = std::env::temp_dir().join(format!("qid-scim-create-{}", ulid::Ulid::new()));
    let repo = AnyRepository::connect(dir.join("store.json").to_str().unwrap())
        .await
        .unwrap();
    exercise_create_user_conflict(&repo).await;
    drop(repo);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn sqlite_scim_create_user_conflict() {
    let dir = std::env::temp_dir().join(format!("qid-scim-create-{}", ulid::Ulid::new()));
    std::fs::create_dir_all(&dir).unwrap();
    let repo = AnyRepository::connect(&format!("sqlite:{}", dir.join("store.db").display()))
        .await
        .unwrap();
    exercise_create_user_conflict(&repo).await;
    if let AnyRepository::Sql(repo) = repo {
        repo.close().await;
    }
    std::fs::remove_dir_all(dir).unwrap();
}

async fn exercise_auxiliary_create_conflict(repo: &AnyRepository) {
    let device = ScimDeviceRecord {
        id: "shared-id".into(),
        realm_id: "corp".into(),
        active: true,
        external_id: None,
        mud_url: None,
        display_name: Some("Original device".into()),
        manufacturer: None,
        model: None,
        os: None,
        os_version: None,
        last_seen: Some(1_000),
    };
    let sub = ScimEventSubscriptionRecord {
        id: device.id.clone(),
        realm_id: device.realm_id.clone(),
        callback_url: "https://events.example.com/original".into(),
        event_types: vec!["user.created".into()],
        enabled: true,
        created_at: 1_000,
    };
    repo.create_scim_device(&device).await.unwrap();
    repo.create_scim_event_subscription(&sub).await.unwrap();
    for realm in ["corp", "other"] {
        let duplicate_device = ScimDeviceRecord {
            realm_id: realm.into(),
            display_name: Some("Replacement device".into()),
            last_seen: None,
            ..device.clone()
        };
        assert_create_conflict(repo.create_scim_device(&duplicate_device).await);
        assert_eq!(
            repo.get_scim_device(&device.id).await.unwrap().as_ref(),
            Some(&device)
        );

        let duplicate_sub = ScimEventSubscriptionRecord {
            realm_id: realm.into(),
            callback_url: "https://events.example.com/replacement".into(),
            event_types: vec!["user.deleted".into()],
            enabled: false,
            created_at: 2_000,
            ..sub.clone()
        };
        assert_create_conflict(repo.create_scim_event_subscription(&duplicate_sub).await);
        assert_eq!(
            repo.get_scim_event_subscription(&sub.id)
                .await
                .unwrap()
                .as_ref(),
            Some(&sub)
        );
    }
}

#[tokio::test]
async fn file_scim_auxiliary_create_conflict() {
    let dir = std::env::temp_dir().join(format!("qid-scim-aux-create-{}", ulid::Ulid::new()));
    let repo = AnyRepository::connect(dir.join("store.json").to_str().unwrap())
        .await
        .unwrap();
    exercise_auxiliary_create_conflict(&repo).await;
    drop(repo);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn sqlite_scim_auxiliary_create_conflict() {
    let dir = std::env::temp_dir().join(format!("qid-scim-aux-create-{}", ulid::Ulid::new()));
    std::fs::create_dir_all(&dir).unwrap();
    let repo = AnyRepository::connect(&format!("sqlite:{}", dir.join("store.db").display()))
        .await
        .unwrap();
    exercise_auxiliary_create_conflict(&repo).await;
    if let AnyRepository::Sql(repo) = repo {
        repo.close().await;
    }
    std::fs::remove_dir_all(dir).unwrap();
}

fn scim_group(id: &str, realm: &str, display_name: &str) -> ScimGroup {
    ScimGroup {
        external_id: None,
        id: id.into(),
        realm_id: realm.into(),
        display_name: display_name.into(),
        members_json: serde_json::json!([]),
    }
}

// Shared create-only contract: a taken record ID or a taken
// (realm_id, display_name) is a conflict that changes no row, while the same
// display name in another realm succeeds.
async fn exercise_create_group_conflict(repo: &AnyRepository) {
    for realm in ["corp", "other"] {
        repo.create_realm(
            &TenantId::from("tenant"),
            &RealmId::from(realm),
            &format!("https://id.example.com/{realm}"),
            None,
        )
        .await
        .unwrap();
    }
    let mut engineers = scim_group("eng-id", "corp", "engineers");
    engineers.members_json = serde_json::json!(["alice"]);
    repo.create_scim_group(&engineers).await.unwrap();

    // A duplicate record ID with a different display name is refused and
    // the incumbent is unchanged.
    let mut id_collision = scim_group("eng-id", "corp", "executives");
    id_collision.members_json = serde_json::json!(["mallory"]);
    assert_create_conflict(repo.create_scim_group(&id_collision).await);
    assert_eq!(
        serde_json::to_value(repo.get_scim_group("eng-id").await.unwrap()).unwrap(),
        serde_json::to_value(Some(&engineers)).unwrap()
    );

    // A duplicate display name in the same realm is refused and the
    // incumbent is unchanged, including under a fresh record ID.
    let mut name_collision = scim_group("exec-id", "corp", "engineers");
    name_collision.members_json = serde_json::json!(["mallory"]);
    assert_create_conflict(repo.create_scim_group(&name_collision).await);
    assert_eq!(
        serde_json::to_value(repo.get_scim_group("eng-id").await.unwrap()).unwrap(),
        serde_json::to_value(Some(&engineers)).unwrap()
    );
    assert!(repo.get_scim_group("exec-id").await.unwrap().is_none());
    assert_eq!(
        repo.list_scim_groups(&RealmId::from("corp"))
            .await
            .unwrap()
            .len(),
        1
    );

    // A globally colliding ID from another realm is refused and creates
    // nothing in that realm.
    let foreign_id = scim_group("eng-id", "other", "engineers");
    assert_create_conflict(repo.create_scim_group(&foreign_id).await);
    assert_eq!(
        repo.get_scim_group("eng-id")
            .await
            .unwrap()
            .unwrap()
            .realm_id,
        "corp"
    );
    assert!(
        repo.list_scim_groups(&RealmId::from("other"))
            .await
            .unwrap()
            .is_empty()
    );

    // The same display name in another realm is allowed.
    let other_engineers = scim_group("other-eng-id", "other", "engineers");
    repo.create_scim_group(&other_engineers).await.unwrap();
    assert_eq!(
        serde_json::to_value(repo.get_scim_group("other-eng-id").await.unwrap()).unwrap(),
        serde_json::to_value(Some(&other_engineers)).unwrap()
    );
    assert_eq!(
        serde_json::to_value(repo.get_scim_group("eng-id").await.unwrap()).unwrap(),
        serde_json::to_value(Some(&engineers)).unwrap()
    );
}

#[tokio::test]
async fn file_scim_create_group_conflict() {
    let dir = std::env::temp_dir().join(format!("qid-scim-group-create-{}", ulid::Ulid::new()));
    let repo = AnyRepository::connect(dir.join("store.json").to_str().unwrap())
        .await
        .unwrap();
    exercise_create_group_conflict(&repo).await;
    drop(repo);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn sqlite_scim_create_group_conflict() {
    let dir = std::env::temp_dir().join(format!("qid-scim-group-create-{}", ulid::Ulid::new()));
    std::fs::create_dir_all(&dir).unwrap();
    let repo = AnyRepository::connect(&format!("sqlite:{}", dir.join("store.db").display()))
        .await
        .unwrap();
    exercise_create_group_conflict(&repo).await;
    if let AnyRepository::Sql(repo) = repo {
        repo.close().await;
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn group_external_id_survives_create_update_mutate_and_reopen() {
    for sql in [false, true] {
        let dir = std::env::temp_dir().join(format!("qid-group-external-{}", ulid::Ulid::new()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(if sql { "store.db" } else { "store.json" });
        let url = if sql {
            format!("sqlite:{}", path.display())
        } else {
            path.to_str().unwrap().into()
        };
        let repo = AnyRepository::connect(&url).await.unwrap();
        repo.create_realm(&"tenant".into(), &"corp".into(), "https://id.example", None)
            .await
            .unwrap();
        let mut group = scim_group("group", "corp", "Team");
        group.external_id = Some("source-id".into());
        repo.create_scim_group(&group).await.unwrap();
        assert_eq!(
            repo.get_scim_group(&group.id)
                .await
                .unwrap()
                .unwrap()
                .external_id,
            group.external_id
        );
        // externalId is not unique, even within one realm.
        let mut duplicate = group.clone();
        duplicate.id = "duplicate".into();
        duplicate.display_name = "Other team".into();
        repo.create_scim_group(&duplicate).await.unwrap();
        group.external_id = Some("updated-id".into());
        repo.update_scim_group(&group).await.unwrap();
        assert_eq!(
            repo.get_scim_group(&group.id)
                .await
                .unwrap()
                .unwrap()
                .external_id,
            group.external_id
        );
        repo.mutate_scim_group(
            &group.id,
            Box::new(|current| {
                let mut replacement = current.clone();
                replacement.external_id = Some("mutated-id".into());
                Ok(ScimMutation::Replace(replacement))
            }),
        )
        .await
        .unwrap()
        .unwrap();
        repo.create_scim_group(&scim_group("legacy", "corp", "Legacy"))
            .await
            .unwrap();
        match repo {
            AnyRepository::Sql(repo) => repo.close().await,
            AnyRepository::File(repo) => {
                repo.flush().await.unwrap();
                drop(repo);
            }
        }
        if !sql {
            // Recreate an unversioned legacy record and load it only through
            // the explicit conversion path.
            let current: serde_json::Value =
                serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
            let mut legacy = current["store"].clone();
            legacy["scim_groups"]["legacy"]
                .as_object_mut()
                .unwrap()
                .remove("external_id");
            let legacy_path = dir.join("legacy.json");
            std::fs::write(&legacy_path, serde_json::to_vec(&legacy).unwrap()).unwrap();
            std::fs::remove_file(&path).unwrap();
            qid_storage::migrate_legacy_file_store(&legacy_path, &path).unwrap();
        }
        let repo = AnyRepository::connect(&url).await.unwrap();
        assert_eq!(
            repo.get_scim_group("legacy")
                .await
                .unwrap()
                .unwrap()
                .external_id,
            None
        );
        assert_eq!(
            repo.list_scim_groups(&"corp".into())
                .await
                .unwrap()
                .into_iter()
                .find(|g| g.id == "group")
                .unwrap()
                .external_id
                .as_deref(),
            Some("mutated-id")
        );
        repo.mutate_scim_group(
            "group",
            Box::new(|current| {
                let mut replacement = current.clone();
                replacement.external_id = None;
                Ok(ScimMutation::Replace(replacement))
            }),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(
            repo.get_scim_group("group")
                .await
                .unwrap()
                .unwrap()
                .external_id,
            None
        );
        match repo {
            AnyRepository::Sql(repo) => repo.close().await,
            AnyRepository::File(repo) => {
                repo.flush().await.unwrap();
                drop(repo);
            }
        }
        std::fs::remove_dir_all(dir).unwrap();
    }
}
