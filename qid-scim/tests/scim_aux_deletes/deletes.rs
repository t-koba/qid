use super::*;

#[tokio::test]
async fn scim_aux_deletes_enforce_realm() {
    let dir = std::env::temp_dir().join(format!("qid-scim-aux-{}", ulid::Ulid::new()));
    let path = dir.join("store.json");
    let repo = Arc::new(FileRepository::new(path.to_str().unwrap()).await.unwrap());
    repo.migrate().await.unwrap();
    let app = test_app(repo.clone());

    // Devices: wrong realm is 404 and preserves, correct realm is 204.
    repo.upsert_scim_device(&device("route-device", "corp"))
        .await
        .unwrap();
    assert_eq!(
        delete_request(&app, "/scim/v2/Devices/route-device", Some("other")).await,
        StatusCode::NOT_FOUND
    );
    assert!(
        repo.get_scim_device("route-device")
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(
        delete_request(&app, "/scim/v2/Devices/route-device", Some("corp")).await,
        StatusCode::NO_CONTENT
    );
    assert!(
        repo.get_scim_device("route-device")
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        delete_request(&app, "/scim/v2/Devices/route-device", Some("corp")).await,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        delete_request(&app, "/scim/v2/Devices/missing", Some("corp")).await,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        delete_request(&app, "/scim/v2/Devices/missing", None).await,
        StatusCode::NOT_FOUND
    );
    repo.upsert_scim_device(&device("route-device-open", "other"))
        .await
        .unwrap();
    assert_eq!(
        delete_request(&app, "/scim/v2/Devices/route-device-open", None).await,
        StatusCode::NO_CONTENT
    );

    // Subscriptions: same 404/204 semantics.
    repo.upsert_scim_event_subscription(&subscription("route-sub", "corp"))
        .await
        .unwrap();
    assert_eq!(
        delete_request(&app, "/scim/v2/EventSubscriptions/route-sub", Some("other")).await,
        StatusCode::NOT_FOUND
    );
    assert!(
        repo.get_scim_event_subscription("route-sub")
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(
        delete_request(&app, "/scim/v2/EventSubscriptions/route-sub", Some("corp")).await,
        StatusCode::NO_CONTENT
    );
    assert!(
        repo.get_scim_event_subscription("route-sub")
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        delete_request(&app, "/scim/v2/EventSubscriptions/route-sub", Some("corp")).await,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        delete_request(&app, "/scim/v2/EventSubscriptions/missing", Some("corp")).await,
        StatusCode::NOT_FOUND
    );
    repo.upsert_scim_event_subscription(&subscription("route-sub-open", "other"))
        .await
        .unwrap();
    assert_eq!(
        delete_request(&app, "/scim/v2/EventSubscriptions/route-sub-open", None).await,
        StatusCode::NO_CONTENT
    );

    drop(app);
    drop(repo);
    std::fs::remove_dir_all(dir).unwrap();
}
