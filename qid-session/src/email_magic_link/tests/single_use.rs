use super::*;

#[tokio::test]
async fn outstanding_links_keep_one_browser_binding_and_each_consume_once() {
    let f = Fixture::new(|_| {}, true).await;
    let (cookie, first, _) = f.issue(None).await;
    let (second_cookie, second, _) = f.issue(Some(&cookie)).await;
    assert_eq!(cookie, second_cookie);
    assert_ne!(first["challenge_id"], second["challenge_id"]);
    for credential in [first, second] {
        let request = Request::builder()
            .method("POST")
            .uri("/api/v1/test/auth/email-magic-link/verify")
            .header(header::HOST, "id.example.com")
            .header(header::ORIGIN, "https://id.example.com")
            .header(header::COOKIE, &cookie)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(credential.to_string()))
            .unwrap();
        let response = f.app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        reject(&f.app, "test", Some(&cookie), credential).await;
    }
    assert_eq!(
        f.state
            .repo
            .list_sessions("test", None)
            .await
            .unwrap()
            .len(),
        2
    );
}

#[tokio::test]
async fn cookie_failure_stays_consumed() {
    let f = Fixture::new(
        |c| c.realms[0].sessions.browser.cookie_name = "invalid\r\nname".into(),
        true,
    )
    .await;
    let (cookie, credential, _) = f.issue(None).await;
    reject(&f.app, "test", Some(&cookie), credential.clone()).await;
    assert!(
        row(&*f.state.repo, &credential)
            .await
            .consumed_at_epoch_seconds
            .is_some()
    );
    reject(&f.app, "test", Some(&cookie), credential).await;
}

#[tokio::test]
async fn session_write_failure_stays_consumed() {
    let dir = tempfile::tempdir().unwrap();
    let url = format!("sqlite:{}", dir.path().join("store.db").display());
    let repo = Arc::new(SqlRepository::connect(&url).await.unwrap());
    repo.migrate().await.unwrap();
    seed(&*repo).await;
    let pool = sqlx::AnyPool::connect(&url).await.unwrap();
    sqlx::query("CREATE TRIGGER fail_session BEFORE INSERT ON sessions BEGIN SELECT RAISE(FAIL, 'session write rejected'); END").execute(&pool).await.unwrap();
    let delivery = Arc::new(Delivery::default());
    delivery.outcome.store(200, Ordering::Relaxed);
    let state = state(repo.clone(), config(), Some(delivery.clone()));
    let app = crate::auth_routes(&state.paths).with_state(state.clone());
    let response = post(
        &app,
        "/api/v1/test/auth/email-magic-link/send",
        None,
        json!({"email":user().email}),
    )
    .await;
    let cookie = cookie_value(&response);
    drop(
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            state.notification_delivery_slots.acquire(),
        )
        .await
        .unwrap()
        .unwrap(),
    );
    let request = delivery.requests.lock().unwrap().last().unwrap().clone();
    let link = url::Url::parse(request.body.lines().last().unwrap()).unwrap();
    let (id, token) = link.fragment().unwrap().split_once('.').unwrap();
    let credential = json!({"challenge_id":id,"token":token});
    reject(&app, "test", Some(&cookie), credential.clone()).await;
    assert!(
        row(&*repo, &credential)
            .await
            .consumed_at_epoch_seconds
            .is_some()
    );
    sqlx::query("DROP TRIGGER fail_session")
        .execute(&pool)
        .await
        .unwrap();
    reject(&app, "test", Some(&cookie), credential).await;
    assert!(repo.list_sessions("test", None).await.unwrap().is_empty());
    pool.close().await;
    drop(app);
    drop(state);
    Arc::try_unwrap(repo).ok().unwrap().close().await;
}
