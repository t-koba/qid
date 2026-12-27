#![cfg(test)]

//! Cross-backend contract for SCIM Device and EventSubscription mutations.
//!
//! File and SQLite cover realm checks and conditional mutation interleavings.
//! The same interleavings run on PostgreSQL when QID_TEST_POSTGRES_URL points
//! to a disposable test database.

use qid_storage::{
    AnyRepository, ScimDeleteOutcome, ScimDeviceRecord, ScimEventSubscriptionRecord, ScimMutation,
    ScimRepository, SqlRepository,
};
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

const STEP_TIMEOUT: Duration = Duration::from_secs(30);

// Conditions run synchronously under storage serialization. Blocking one on an
// executor worker can starve the runtime that must release the storage lock;
// a dedicated runtime on a blocking-pool thread blocks sacrificially instead.
fn run_on_dedicated_thread<Fut>(
    make_fut: impl FnOnce() -> Fut + Send + 'static,
) -> tokio::task::JoinHandle<Fut::Output>
where
    Fut: Future + Send + 'static,
    Fut::Output: Send + 'static,
{
    tokio::task::spawn_blocking(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("dedicated test runtime");
        rt.block_on(make_fut())
    })
}

async fn with_step_timeout<T>(step: &'static str, future: impl Future<Output = T>) -> T {
    tokio::time::timeout(STEP_TIMEOUT, future)
        .await
        .unwrap_or_else(|_| panic!("timed out while {step}"))
}

fn device(id: &str, realm: &str) -> ScimDeviceRecord {
    ScimDeviceRecord {
        id: id.into(),
        realm_id: realm.into(),
        active: true,
        external_id: Some("inventory-device".into()),
        mud_url: Some("https://example.com/device.mud".into()),
        display_name: Some("phone".into()),
        manufacturer: Some("Acme".into()),
        model: Some("One".into()),
        os: Some("QidOS".into()),
        os_version: Some("1.0".into()),
        last_seen: Some(1_000),
    }
}

fn subscription(id: &str, realm: &str) -> ScimEventSubscriptionRecord {
    ScimEventSubscriptionRecord {
        id: id.into(),
        realm_id: realm.into(),
        callback_url: "https://events.example.com/hook".into(),
        event_types: vec!["user.created".into()],
        enabled: true,
        created_at: 1_000,
    }
}

async fn exercise_aux_deletes(repo: &AnyRepository) {
    // Devices: wrong-owner preservation, success, missing, unrestricted.
    let record = device("aux-device", "corp");
    repo.upsert_scim_device(&record).await.unwrap();
    assert!(
        !repo
            .delete_scim_device("aux-device", Some("other"))
            .await
            .unwrap()
    );
    assert_eq!(
        repo.get_scim_device("aux-device").await.unwrap(),
        Some(record.clone())
    );
    assert!(
        repo.delete_scim_device("aux-device", Some("corp"))
            .await
            .unwrap()
    );
    assert_eq!(repo.get_scim_device("aux-device").await.unwrap(), None);
    assert!(
        !repo
            .delete_scim_device("aux-device", Some("corp"))
            .await
            .unwrap()
    );
    assert!(!repo.delete_scim_device("aux-device", None).await.unwrap());
    assert!(
        !repo
            .delete_scim_device("missing-device", Some("corp"))
            .await
            .unwrap()
    );
    assert!(
        !repo
            .delete_scim_device("missing-device", None)
            .await
            .unwrap()
    );
    repo.upsert_scim_device(&record).await.unwrap();
    assert!(repo.delete_scim_device("aux-device", None).await.unwrap());
    assert_eq!(repo.get_scim_device("aux-device").await.unwrap(), None);

    // Subscriptions: same contract.
    let sub = subscription("aux-sub", "corp");
    repo.upsert_scim_event_subscription(&sub).await.unwrap();
    assert!(
        !repo
            .delete_scim_event_subscription("aux-sub", Some("other"))
            .await
            .unwrap()
    );
    assert_eq!(
        repo.get_scim_event_subscription("aux-sub").await.unwrap(),
        Some(sub.clone())
    );
    assert!(
        repo.delete_scim_event_subscription("aux-sub", Some("corp"))
            .await
            .unwrap()
    );
    assert_eq!(
        repo.get_scim_event_subscription("aux-sub").await.unwrap(),
        None
    );
    assert!(
        !repo
            .delete_scim_event_subscription("aux-sub", Some("corp"))
            .await
            .unwrap()
    );
    assert!(
        !repo
            .delete_scim_event_subscription("aux-sub", None)
            .await
            .unwrap()
    );
    assert!(
        !repo
            .delete_scim_event_subscription("missing-sub", Some("corp"))
            .await
            .unwrap()
    );
    assert!(
        !repo
            .delete_scim_event_subscription("missing-sub", None)
            .await
            .unwrap()
    );
    repo.upsert_scim_event_subscription(&sub).await.unwrap();
    assert!(
        repo.delete_scim_event_subscription("aux-sub", None)
            .await
            .unwrap()
    );
    assert_eq!(
        repo.get_scim_event_subscription("aux-sub").await.unwrap(),
        None
    );

    // Stale-ID reuse: A is read and deleted, B recreates the same supplied ID
    // in another realm, and the stale A deletion with the old realm preserves B.
    let stale = device("stale-device", "corp");
    repo.upsert_scim_device(&stale).await.unwrap();
    let read = repo.get_scim_device("stale-device").await.unwrap().unwrap();
    assert_eq!(read, stale);
    assert!(
        repo.delete_scim_device("stale-device", Some("corp"))
            .await
            .unwrap()
    );
    let recreated = device("stale-device", "other");
    repo.upsert_scim_device(&recreated).await.unwrap();
    assert!(
        !repo
            .delete_scim_device("stale-device", Some("corp"))
            .await
            .unwrap()
    );
    assert_eq!(
        repo.get_scim_device("stale-device").await.unwrap(),
        Some(recreated.clone())
    );
    assert!(
        repo.delete_scim_device("stale-device", Some("other"))
            .await
            .unwrap()
    );

    let stale_sub = subscription("stale-sub", "corp");
    repo.upsert_scim_event_subscription(&stale_sub)
        .await
        .unwrap();
    let read_sub = repo
        .get_scim_event_subscription("stale-sub")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(read_sub, stale_sub);
    assert!(
        repo.delete_scim_event_subscription("stale-sub", Some("corp"))
            .await
            .unwrap()
    );
    let recreated_sub = subscription("stale-sub", "other");
    repo.upsert_scim_event_subscription(&recreated_sub)
        .await
        .unwrap();
    assert!(
        !repo
            .delete_scim_event_subscription("stale-sub", Some("corp"))
            .await
            .unwrap()
    );
    assert_eq!(
        repo.get_scim_event_subscription("stale-sub").await.unwrap(),
        Some(recreated_sub.clone())
    );
    assert!(
        repo.delete_scim_event_subscription("stale-sub", Some("other"))
            .await
            .unwrap()
    );
}

async fn exercise_conditional_aux_deletes(repo: &AnyRepository) {
    let initial_device = device("conditional-device", "corp");
    repo.upsert_scim_device(&initial_device).await.unwrap();
    let updated_device = ScimDeviceRecord {
        display_name: Some("updated phone".into()),
        ..initial_device.clone()
    };
    repo.upsert_scim_device(&updated_device).await.unwrap();

    let stale_device = repo
        .delete_scim_device_if(
            "conditional-device",
            Some("corp"),
            Box::new(|current| {
                if current.display_name.as_deref() == Some("phone") {
                    Ok(())
                } else {
                    Err("SCIM resource version mismatch")
                }
            }),
        )
        .await
        .unwrap();
    assert_eq!(
        stale_device,
        ScimDeleteOutcome::PreconditionFailed("SCIM resource version mismatch")
    );
    assert_eq!(
        repo.get_scim_device("conditional-device").await.unwrap(),
        Some(updated_device.clone())
    );

    let hidden_device = repo
        .delete_scim_device_if(
            "conditional-device",
            Some("other"),
            Box::new(|_| Err("invalid If-Match header")),
        )
        .await
        .unwrap();
    assert_eq!(hidden_device, ScimDeleteOutcome::NotFound);
    assert_eq!(
        repo.delete_scim_device_if(
            "conditional-device",
            Some("corp"),
            Box::new(|current| {
                if current == &updated_device {
                    Ok(())
                } else {
                    Err("SCIM resource version mismatch")
                }
            }),
        )
        .await
        .unwrap(),
        ScimDeleteOutcome::Deleted
    );
    assert_eq!(
        repo.get_scim_device("conditional-device").await.unwrap(),
        None
    );

    let initial_sub = subscription("conditional-sub", "corp");
    repo.upsert_scim_event_subscription(&initial_sub)
        .await
        .unwrap();
    let updated_sub = ScimEventSubscriptionRecord {
        callback_url: "https://events.example.com/updated".into(),
        ..initial_sub.clone()
    };
    repo.upsert_scim_event_subscription(&updated_sub)
        .await
        .unwrap();

    let stale_sub = repo
        .delete_scim_event_subscription_if(
            "conditional-sub",
            Some("corp"),
            Box::new(|current| {
                if current.callback_url == "https://events.example.com/hook" {
                    Ok(())
                } else {
                    Err("SCIM resource version mismatch")
                }
            }),
        )
        .await
        .unwrap();
    assert_eq!(
        stale_sub,
        ScimDeleteOutcome::PreconditionFailed("SCIM resource version mismatch")
    );
    assert_eq!(
        repo.get_scim_event_subscription("conditional-sub")
            .await
            .unwrap(),
        Some(updated_sub.clone())
    );

    let hidden_sub = repo
        .delete_scim_event_subscription_if(
            "conditional-sub",
            Some("other"),
            Box::new(|_| Err("invalid If-Match header")),
        )
        .await
        .unwrap();
    assert_eq!(hidden_sub, ScimDeleteOutcome::NotFound);
    assert_eq!(
        repo.delete_scim_event_subscription_if(
            "conditional-sub",
            Some("corp"),
            Box::new(|current| {
                if current == &updated_sub {
                    Ok(())
                } else {
                    Err("SCIM resource version mismatch")
                }
            }),
        )
        .await
        .unwrap(),
        ScimDeleteOutcome::Deleted
    );
    assert_eq!(
        repo.get_scim_event_subscription("conditional-sub")
            .await
            .unwrap(),
        None
    );
}

async fn exercise_device_delete_update_interleaving(repo: &Arc<AnyRepository>, id: &str) {
    let initial = device(id, "corp");
    repo.upsert_scim_device(&initial).await.unwrap();

    let (condition_entered_tx, condition_entered_rx) = tokio::sync::oneshot::channel();
    let (release_condition_tx, release_condition_rx) = std::sync::mpsc::channel();
    let expected = initial.clone();
    let delete_repo = repo.clone();
    let mut delete_task = run_on_dedicated_thread(move || async move {
        let id = expected.id.clone();
        delete_repo
            .delete_scim_device_if(
                &id,
                Some("corp"),
                Box::new(move |current| {
                    condition_entered_tx.send(current.clone()).unwrap();
                    release_condition_rx
                        .recv_timeout(STEP_TIMEOUT)
                        .unwrap_or_else(|_| panic!("delete condition release timed out"));
                    if current == &expected {
                        Ok(())
                    } else {
                        Err("SCIM resource version mismatch")
                    }
                }),
            )
            .await
            .unwrap()
    });
    assert_eq!(
        with_step_timeout("device delete condition entry", condition_entered_rx)
            .await
            .expect("device delete task ended before entering its condition"),
        initial
    );

    let updated = ScimDeviceRecord {
        display_name: Some("newer phone".into()),
        ..initial
    };
    let expected_updated = updated.clone();
    let update_repo = repo.clone();
    let (update_started_tx, update_started_rx) = tokio::sync::oneshot::channel();
    let mut update_task = tokio::spawn(async move {
        update_started_tx.send(()).unwrap();
        update_repo.upsert_scim_device(&updated).await.unwrap();
    });
    with_step_timeout("device update task start", update_started_rx)
        .await
        .expect("device update task ended before starting");
    // Give the competing update a bounded window to expose an unlocked delete.
    let update_before_release =
        tokio::time::timeout(Duration::from_secs(1), &mut update_task).await;

    // Always release the condition before asserting so a broken implementation
    // fails cleanly rather than leaving a blocked runtime worker.
    let _ = release_condition_tx.send(());
    assert_eq!(
        with_step_timeout("device delete task completion", &mut delete_task)
            .await
            .expect("device delete task failed"),
        ScimDeleteOutcome::Deleted
    );
    if update_before_release.is_err() {
        with_step_timeout("device update task completion", &mut update_task)
            .await
            .expect("device update task failed");
    }
    assert!(
        update_before_release.is_err(),
        "device update completed while the delete condition was held"
    );
    assert_eq!(
        repo.get_scim_device(id).await.unwrap(),
        Some(expected_updated)
    );
    assert!(repo.delete_scim_device(id, None).await.unwrap());
}

async fn exercise_subscription_delete_update_interleaving(repo: &Arc<AnyRepository>, id: &str) {
    let initial = subscription(id, "corp");
    repo.upsert_scim_event_subscription(&initial).await.unwrap();

    let (condition_entered_tx, condition_entered_rx) = tokio::sync::oneshot::channel();
    let (release_condition_tx, release_condition_rx) = std::sync::mpsc::channel();
    let expected = initial.clone();
    let delete_repo = repo.clone();
    let mut delete_task = run_on_dedicated_thread(move || async move {
        let id = expected.id.clone();
        delete_repo
            .delete_scim_event_subscription_if(
                &id,
                Some("corp"),
                Box::new(move |current| {
                    condition_entered_tx.send(current.clone()).unwrap();
                    release_condition_rx
                        .recv_timeout(STEP_TIMEOUT)
                        .unwrap_or_else(|_| {
                            panic!("subscription delete condition release timed out")
                        });
                    if current == &expected {
                        Ok(())
                    } else {
                        Err("SCIM resource version mismatch")
                    }
                }),
            )
            .await
            .unwrap()
    });
    assert_eq!(
        with_step_timeout("subscription delete condition entry", condition_entered_rx)
            .await
            .expect("subscription delete task ended before entering its condition"),
        initial
    );

    let updated = ScimEventSubscriptionRecord {
        callback_url: "https://events.example.com/newer".into(),
        ..initial
    };
    let expected_updated = updated.clone();
    let update_repo = repo.clone();
    let (update_started_tx, update_started_rx) = tokio::sync::oneshot::channel();
    let mut update_task = tokio::spawn(async move {
        update_started_tx.send(()).unwrap();
        update_repo
            .upsert_scim_event_subscription(&updated)
            .await
            .unwrap();
    });
    with_step_timeout("subscription update task start", update_started_rx)
        .await
        .expect("subscription update task ended before starting");
    // Give the competing update a bounded window to expose an unlocked delete.
    let update_before_release =
        tokio::time::timeout(Duration::from_secs(1), &mut update_task).await;

    let _ = release_condition_tx.send(());
    assert_eq!(
        with_step_timeout("subscription delete task completion", &mut delete_task)
            .await
            .expect("subscription delete task failed"),
        ScimDeleteOutcome::Deleted
    );
    if update_before_release.is_err() {
        with_step_timeout("subscription update task completion", &mut update_task)
            .await
            .expect("subscription update task failed");
    }
    assert!(
        update_before_release.is_err(),
        "subscription update completed while the delete condition was held"
    );
    assert_eq!(
        repo.get_scim_event_subscription(id).await.unwrap(),
        Some(expected_updated)
    );
    assert!(repo.delete_scim_event_subscription(id, None).await.unwrap());
}

// Hold the first callback while the second write starts, then let both finish.
// The second callback must observe the winner, not the shared original snapshot.
macro_rules! exercise_update_race {
    ($repo:expr, $initial:expr, $next:expr, $mutate:ident, $get:ident) => {{
        let repo = &$repo;
        let initial = $initial;
        let next = $next;
        let winner_repo = Arc::clone(repo);
        let expected = initial.clone();
        let replacement = next.clone();
        let (inside_tx, inside_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let winner = run_on_dedicated_thread(move || async move {
            let id = expected.id.clone();
            winner_repo
                .$mutate(
                    &id,
                    Box::new(move |current| {
                        if current != &expected {
                            return Ok(ScimMutation::Reject);
                        }
                        inside_tx.send(()).unwrap();
                        release_rx.recv_timeout(Duration::from_secs(5)).unwrap();
                        Ok(ScimMutation::Replace(replacement))
                    }),
                )
                .await
                .unwrap()
                .unwrap()
        });
        tokio::time::timeout(Duration::from_secs(5), inside_rx)
            .await
            .unwrap()
            .unwrap();
        let loser_repo = Arc::clone(repo);
        let id = initial.id.clone();
        let loser = async move {
            let expected = initial.clone();
            let mut update = std::pin::pin!(loser_repo.$mutate(
                &id,
                Box::new(move |current| {
                    Ok(if current == &expected {
                        ScimMutation::Replace(initial)
                    } else {
                        ScimMutation::Reject
                    })
                })
            ));
            // Hand off only after the competing write has polled storage.
            let first_poll =
                std::future::poll_fn(|cx| std::task::Poll::Ready(update.as_mut().poll(cx))).await;
            release_tx.send(()).unwrap();
            match first_poll {
                std::task::Poll::Ready(result) => result,
                std::task::Poll::Pending => update.await,
            }
            .unwrap()
        };
        let (winner, loser) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(winner, loser)
        })
        .await
        .unwrap();
        let winner = winner.unwrap();
        assert!(winner.changed);
        assert_eq!(winner.resource, next);
        assert!(loser.is_none());
        assert_eq!(repo.$get(&next.id).await.unwrap(), Some(next));
    }};
}

async fn exercise_conditional_updates(repo: &Arc<AnyRepository>, prefix: &str) {
    let device_id = format!("{prefix}cas-device");
    let initial = device(&device_id, "corp");
    repo.create_scim_device(&initial).await.unwrap();
    let mut invalid = initial.clone();
    invalid.realm_id = "other".into();
    assert!(matches!(
        repo.mutate_scim_device(
            &initial.id,
            Box::new(|_| Ok(ScimMutation::Replace(invalid)))
        )
        .await,
        Err(qid_core::error::QidError::BadRequest { .. })
    ));
    let next = ScimDeviceRecord {
        model: Some("updated model".into()),
        ..initial.clone()
    };
    exercise_update_race!(*repo, initial, next, mutate_scim_device, get_scim_device);
    assert!(repo.delete_scim_device(&device_id, None).await.unwrap());

    let sub_id = format!("{prefix}cas-subscription");
    let initial = subscription(&sub_id, "corp");
    repo.create_scim_event_subscription(&initial).await.unwrap();
    for invalid in [
        ScimEventSubscriptionRecord {
            created_at: 9_000,
            ..initial.clone()
        },
        ScimEventSubscriptionRecord {
            id: format!("{prefix}different"),
            ..initial.clone()
        },
    ] {
        assert!(matches!(
            repo.mutate_scim_event_subscription(
                &initial.id,
                Box::new(|_| Ok(ScimMutation::Replace(invalid)))
            )
            .await,
            Err(qid_core::error::QidError::BadRequest { .. })
        ));
    }
    let next = ScimEventSubscriptionRecord {
        callback_url: "https://events.example.com/changed".into(),
        event_types: vec!["user.deleted".into()],
        enabled: false,
        ..initial.clone()
    };
    exercise_update_race!(
        *repo,
        initial,
        next,
        mutate_scim_event_subscription,
        get_scim_event_subscription
    );
    assert!(
        repo.delete_scim_event_subscription(&sub_id, None)
            .await
            .unwrap()
    );
}

async fn exercise_conditional_delete_update_interleavings(repo: &Arc<AnyRepository>, prefix: &str) {
    exercise_device_delete_update_interleaving(repo, &format!("{prefix}racing-device")).await;
    exercise_subscription_delete_update_interleaving(repo, &format!("{prefix}racing-sub")).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn file_scim_aux_deletes_preserve_realm_and_serialize_updates() {
    let dir = std::env::temp_dir().join(format!("qid-scim-aux-{}", ulid::Ulid::new()));
    let repo = Arc::new(
        AnyRepository::connect(dir.join("store.json").to_str().unwrap())
            .await
            .unwrap(),
    );
    with_step_timeout(
        "File SCIM auxiliary delete contract",
        exercise_aux_deletes(&repo),
    )
    .await;
    with_step_timeout(
        "File SCIM conditional delete contract",
        exercise_conditional_aux_deletes(&repo),
    )
    .await;
    with_step_timeout(
        "File SCIM conditional update contract",
        exercise_conditional_updates(&repo, ""),
    )
    .await;
    with_step_timeout(
        "File SCIM delete/update interleavings",
        exercise_conditional_delete_update_interleavings(&repo, ""),
    )
    .await;
    drop(repo);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sqlite_scim_aux_deletes_preserve_realm_and_serialize_updates() {
    let dir = std::env::temp_dir().join(format!("qid-scim-aux-{}", ulid::Ulid::new()));
    std::fs::create_dir_all(&dir).unwrap();
    let repo = Arc::new(
        AnyRepository::connect(&format!("sqlite:{}", dir.join("store.db").display()))
            .await
            .unwrap(),
    );
    with_step_timeout(
        "SQLite SCIM auxiliary delete contract",
        exercise_aux_deletes(&repo),
    )
    .await;
    with_step_timeout(
        "SQLite SCIM conditional delete contract",
        exercise_conditional_aux_deletes(&repo),
    )
    .await;
    with_step_timeout(
        "SQLite SCIM conditional update contract",
        exercise_conditional_updates(&repo, ""),
    )
    .await;
    with_step_timeout(
        "SQLite SCIM delete/update interleavings",
        exercise_conditional_delete_update_interleavings(&repo, ""),
    )
    .await;
    let repo = match Arc::try_unwrap(repo) {
        Ok(repo) => repo,
        Err(_) => panic!("repository tasks remain after race tests"),
    };
    if let AnyRepository::Sql(repo) = repo {
        repo.close().await;
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn postgres_scim_aux_mutations_serialize_updates() {
    let url = match std::env::var("QID_TEST_POSTGRES_URL") {
        Ok(url) => url,
        Err(std::env::VarError::NotPresent) => {
            eprintln!(
                "skipping PostgreSQL SCIM auxiliary interleavings: QID_TEST_POSTGRES_URL is unset"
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
    let repo = Arc::new(AnyRepository::Sql(sql.clone()));
    let prefix = format!("qid-scim-aux-{}-", ulid::Ulid::new());
    eprintln!("running live PostgreSQL SCIM auxiliary mutation interleavings");
    with_step_timeout(
        "PostgreSQL SCIM conditional update contract",
        exercise_conditional_updates(&repo, &prefix),
    )
    .await;
    with_step_timeout(
        "PostgreSQL SCIM delete/update interleavings",
        exercise_conditional_delete_update_interleavings(&repo, &prefix),
    )
    .await;
    sql.close().await;
}
