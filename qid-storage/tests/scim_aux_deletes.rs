#![cfg(test)]

//! Cross-backend contract for realm-bound SCIM auxiliary deletes.
//!
//! Device and EventSubscription deletion carries an optional expected realm.
//! `None` is unrestricted administration; a supplied realm must match the
//! incumbent or no row is removed. Missing and mismatched rows report `false`.

use qid_storage::{
    AnyRepository, ScimDeleteOutcome, ScimDeviceRecord, ScimEventSubscriptionRecord, ScimRepository,
};
use std::sync::Arc;
use std::time::Duration;

fn device(id: &str, realm: &str) -> ScimDeviceRecord {
    ScimDeviceRecord {
        id: id.into(),
        realm_id: realm.into(),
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

async fn exercise_device_delete_update_interleaving(repo: Arc<AnyRepository>) {
    let initial = device("racing-device", "corp");
    repo.upsert_scim_device(&initial).await.unwrap();

    let (condition_entered_tx, condition_entered_rx) = tokio::sync::oneshot::channel();
    let (release_condition_tx, release_condition_rx) = std::sync::mpsc::channel();
    let expected = initial.clone();
    let delete_repo = repo.clone();
    let delete_task = tokio::spawn(async move {
        delete_repo
            .delete_scim_device_if(
                "racing-device",
                Some("corp"),
                Box::new(move |current| {
                    condition_entered_tx.send(current.clone()).unwrap();
                    release_condition_rx.recv().unwrap();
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
    assert_eq!(condition_entered_rx.await.unwrap(), initial);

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
    update_started_rx.await.unwrap();
    // The start handshake ensures the update has polled its storage future.
    // An unlocked check/delete lets it finish during this bounded pause; the
    // atomic implementation keeps it pending until the condition is released.
    let update_before_release =
        tokio::time::timeout(Duration::from_secs(1), &mut update_task).await;

    // Always release the condition before asserting so a broken implementation
    // fails cleanly rather than leaving a blocked runtime worker.
    let _ = release_condition_tx.send(());
    assert_eq!(delete_task.await.unwrap(), ScimDeleteOutcome::Deleted);
    if update_before_release.is_err() {
        update_task.await.unwrap();
    }
    assert!(
        update_before_release.is_err(),
        "device update completed while the delete condition was held"
    );
    assert_eq!(
        repo.get_scim_device("racing-device").await.unwrap(),
        Some(expected_updated)
    );
}

async fn exercise_subscription_delete_update_interleaving(repo: Arc<AnyRepository>) {
    let initial = subscription("racing-sub", "corp");
    repo.upsert_scim_event_subscription(&initial).await.unwrap();

    let (condition_entered_tx, condition_entered_rx) = tokio::sync::oneshot::channel();
    let (release_condition_tx, release_condition_rx) = std::sync::mpsc::channel();
    let expected = initial.clone();
    let delete_repo = repo.clone();
    let delete_task = tokio::spawn(async move {
        delete_repo
            .delete_scim_event_subscription_if(
                "racing-sub",
                Some("corp"),
                Box::new(move |current| {
                    condition_entered_tx.send(current.clone()).unwrap();
                    release_condition_rx.recv().unwrap();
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
    assert_eq!(condition_entered_rx.await.unwrap(), initial);

    let updated = ScimEventSubscriptionRecord {
        callback_url: "https://events.example.com/newer".into(),
        ..initial
    };
    let update_repo = repo.clone();
    let (update_started_tx, update_started_rx) = tokio::sync::oneshot::channel();
    let mut update_task = tokio::spawn(async move {
        update_started_tx.send(()).unwrap();
        update_repo
            .upsert_scim_event_subscription(&updated)
            .await
            .unwrap();
    });
    update_started_rx.await.unwrap();
    // The start handshake ensures the update has polled its storage future.
    // An unlocked check/delete lets it finish during this bounded pause; the
    // atomic implementation keeps it pending until the condition is released.
    let update_before_release =
        tokio::time::timeout(Duration::from_secs(1), &mut update_task).await;

    let _ = release_condition_tx.send(());
    assert_eq!(delete_task.await.unwrap(), ScimDeleteOutcome::Deleted);
    if update_before_release.is_err() {
        update_task.await.unwrap();
    }
    assert!(
        update_before_release.is_err(),
        "subscription update completed while the delete condition was held"
    );
    assert_eq!(
        repo.get_scim_event_subscription("racing-sub")
            .await
            .unwrap(),
        Some(ScimEventSubscriptionRecord {
            id: "racing-sub".into(),
            realm_id: "corp".into(),
            callback_url: "https://events.example.com/newer".into(),
            event_types: vec!["user.created".into()],
            enabled: true,
            created_at: 1_000,
        })
    );
}

async fn exercise_conditional_delete_update_interleavings(repo: Arc<AnyRepository>) {
    exercise_device_delete_update_interleaving(repo.clone()).await;
    exercise_subscription_delete_update_interleaving(repo).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn file_scim_aux_deletes_preserve_realm_and_serialize_updates() {
    let dir = std::env::temp_dir().join(format!("qid-scim-aux-{}", ulid::Ulid::new()));
    let repo = Arc::new(
        AnyRepository::connect(dir.join("store.json").to_str().unwrap())
            .await
            .unwrap(),
    );
    exercise_aux_deletes(&repo).await;
    exercise_conditional_aux_deletes(&repo).await;
    exercise_conditional_delete_update_interleavings(repo.clone()).await;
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
    exercise_aux_deletes(&repo).await;
    exercise_conditional_aux_deletes(&repo).await;
    exercise_conditional_delete_update_interleavings(repo.clone()).await;
    let repo = match Arc::try_unwrap(repo) {
        Ok(repo) => repo,
        Err(_) => panic!("repository tasks remain after race tests"),
    };
    if let AnyRepository::Sql(repo) = repo {
        repo.close().await;
    }
    std::fs::remove_dir_all(dir).unwrap();
}
