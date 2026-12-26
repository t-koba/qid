use super::*;
use qid_core::error::QidError;
use qid_core::models::ParRequest;
use qid_core::test_helpers::sample_cross_realm_client;

pub async fn assert_par_request_consumption<R>(repo: &R)
where
    R: ClientRepository + RealmRepository + TokenRepository,
{
    repo.create_realm(
        &"tenant".into(),
        &"realm-par-consumption".into(),
        "https://fixture.example.com",
        None,
    )
    .await
    .unwrap();
    repo.create_client(&sample_cross_realm_client(
        "client-par-consumption",
        "realm-par-consumption",
        "client-par-consumption",
    ))
    .await
    .unwrap();
    let mut expected = ParRequest {
        client_registration_id: Some("client-par-consumption".into()),
        request_uri: "urn:par:consumption-contract".into(),
        client_id: "client-par-consumption".into(),
        realm_id: "realm-par-consumption".into(),
        params_json: serde_json::json!({"scope": "read", "state": "preserved"}),
        expires_at: 3000,
        used: false,
        created_at: 1,
    };
    let error = repo
        .mark_par_request_used(&expected.request_uri, 1)
        .await
        .expect_err("missing PAR request must return NotFound");
    assert!(matches!(
        error,
        QidError::NotFound { resource }
            if resource == format!("PAR request {}", expected.request_uri)
    ));
    assert!(
        repo.get_par_request(&expected.request_uri)
            .await
            .unwrap()
            .is_none()
    );

    repo.store_par_request(&expected).await.unwrap();
    let spend = |at| repo.mark_par_request_used(&expected.request_uri, at);
    for at in [0, 3000] {
        assert!(matches!(
            spend(at).await,
            Err(QidError::Unauthorized { .. })
        ));
    }
    let results = tokio::join!(spend(1), spend(1));
    assert!(matches!(
        results,
        (Ok(()), Err(QidError::Conflict { .. })) | (Err(QidError::Conflict { .. }), Ok(()))
    ));
    expected.used = true;
    let consumed = repo
        .get_par_request(&expected.request_uri)
        .await
        .unwrap()
        .expect("consumed PAR request must remain stored");
    assert_eq!(
        serde_json::to_value(&consumed).unwrap(),
        serde_json::to_value(&expected).unwrap(),
        "first consumption must change only used"
    );

    let error = repo
        .mark_par_request_used(&expected.request_uri, 1)
        .await
        .expect_err("replay must conflict");
    assert!(matches!(
        error,
        QidError::Conflict { message } if message == "PAR request already consumed"
    ));
    let after_replay = repo.get_par_request(&expected.request_uri).await.unwrap();
    assert_eq!(
        serde_json::to_value(&after_replay).unwrap(),
        serde_json::to_value(Some(&consumed)).unwrap(),
        "replay must preserve the entire incumbent"
    );
    let older = ParRequest {
        request_uri: "urn:par:older".into(),
        expires_at: 2999,
        used: false,
        ..expected.clone()
    };
    repo.store_par_request(&older).await.unwrap();
    assert_eq!(repo.cleanup_expired_par_requests(2998, 1).await.unwrap(), 0);
    assert_eq!(repo.cleanup_expired_par_requests(3000, 1).await.unwrap(), 1);
    assert!(
        repo.get_par_request(&older.request_uri)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(repo.cleanup_expired_par_requests(3000, 1).await.unwrap(), 1);
    assert!(
        repo.get_par_request(&expected.request_uri)
            .await
            .unwrap()
            .is_none()
    );
}

pub async fn assert_par_request_identity_conflict<R>(repo: &R)
where
    R: ClientRepository + RealmRepository + TokenRepository,
{
    repo.create_realm(
        &"tenant".into(),
        &"realm-par-contract".into(),
        "https://fixture.example.com",
        None,
    )
    .await
    .unwrap();
    repo.create_client(&sample_cross_realm_client(
        "client-par-contract",
        "realm-par-contract",
        "client-par-contract",
    ))
    .await
    .unwrap();
    let initial = ParRequest {
        client_registration_id: Some("client-par-contract".into()),
        request_uri: "urn:par:identity-contract".into(),
        client_id: "client-par-contract".into(),
        realm_id: "realm-par-contract".into(),
        params_json: serde_json::json!({"scope": "read"}),
        expires_at: 3000,
        used: false,
        created_at: 1,
    };
    repo.store_par_request(&initial)
        .await
        .expect("store initial PAR request");
    repo.mark_par_request_used(&initial.request_uri, 1)
        .await
        .expect("consume initial PAR request");

    repo.create_realm(
        &"tenant".into(),
        &"other-realm".into(),
        "https://other-fixture.example.com",
        None,
    )
    .await
    .unwrap();
    repo.create_client(&sample_cross_realm_client(
        "other-client",
        "other-realm",
        "other-client",
    ))
    .await
    .unwrap();
    let duplicate = ParRequest {
        client_registration_id: Some("other-client".into()),
        request_uri: initial.request_uri.clone(),
        client_id: "other-client".into(),
        realm_id: "other-realm".into(),
        params_json: serde_json::json!({"scope": "admin"}),
        expires_at: 4000,
        used: false,
        created_at: 2,
    };
    let error = repo
        .store_par_request(&duplicate)
        .await
        .expect_err("duplicate request URI must conflict");
    assert!(
        matches!(error, qid_core::error::QidError::Conflict { .. }),
        "duplicate PAR request URI returned {error:?}"
    );

    let stored = repo
        .get_par_request(&initial.request_uri)
        .await
        .expect("get incumbent PAR request")
        .expect("incumbent PAR request missing");
    assert_eq!(stored.request_uri, initial.request_uri);
    assert_eq!(stored.client_id, initial.client_id);
    assert_eq!(stored.realm_id, initial.realm_id);
    assert_eq!(stored.params_json, initial.params_json);
    assert_eq!(stored.expires_at, initial.expires_at);
    assert_eq!(stored.created_at, initial.created_at);
    assert!(stored.used, "duplicate reset the consumed PAR request");
}
