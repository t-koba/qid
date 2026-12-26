use super::*;

async fn exercise<R: Repository>(f: &Fixture<R>) {
    let (browser, credential) = f.issue().await;
    let original = f.record(&credential).await;
    assert!(original.consumed_at_epoch_seconds.is_none());
    assert!(
        !original
            .code_hash
            .contains(credential["code"].as_str().unwrap())
    );
    assert!(
        f.state
            .repo
            .list_sessions("test", None)
            .await
            .unwrap()
            .is_empty()
    );
    let wrong_browser = format!("{COOKIE}={}", random_secret());
    for browser in [None, Some(wrong_browser.as_str())] {
        f.reject("test", browser, credential.clone()).await;
    }
    let mut wrong_owner = credential.clone();
    wrong_owner["user_id"] = json!("bob");
    f.reject("test", Some(&browser), wrong_owner).await;
    f.reject("other", Some(&browser), credential.clone()).await;
    assert_eq!(f.record(&credential).await, original);
    // SMS credentials cannot be exchanged as email login or email verification.
    let response = post(
        &f.app,
        "/api/v1/test/auth/email-magic-link/verify",
        Some(&browser),
        json!({"challenge_id":original.id, "token":credential["code"]}),
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert!(
        f.state
            .repo
            .redeem_email_magic_link_challenge(
                &"test".into(),
                &original.id,
                &original.code_hash,
                now_seconds(),
                5
            )
            .await
            .unwrap()
            .is_none()
    );
    let mut wrong = credential.clone();
    wrong["code"] = json!("not-a-code");
    f.reject("test", Some(&browser), wrong).await;
    assert_eq!(f.record(&credential).await.attempt_count, 1);
    // Concurrent redemption creates exactly one session.
    let redeem_path = path("test", "redeem");
    let (a, b) = tokio::join!(
        post(&f.app, &redeem_path, Some(&browser), credential.clone()),
        post(&f.app, &redeem_path, Some(&browser), credential.clone())
    );
    let statuses = [a.status(), b.status()];
    assert_eq!(statuses.iter().filter(|s| **s == StatusCode::OK).count(), 1);
    assert_eq!(
        statuses
            .iter()
            .filter(|s| **s == StatusCode::UNAUTHORIZED)
            .count(),
        1
    );
    let success = if a.status() == StatusCode::OK { a } else { b };
    assert_eq!(success.headers()[header::CACHE_CONTROL], "no-store");
    assert!(cookie(&success).starts_with(&f.state.plan.realms[0].browser_session.cookie_name));
    assert_eq!(body(success).await, "{\"status\":\"recovered\"}");
    let sessions = f.state.repo.list_sessions("test", None).await.unwrap();
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].user_id, "alice");
    assert_eq!(sessions[0].amr, ["sms_recovery"]);
    assert_eq!(sessions[0].acr.as_deref(), Some("urn:qid:acr:recovery"));
    let consumed = f.record(&credential).await;
    assert_eq!(consumed.attempt_count, 2);
    assert!(consumed.consumed_at_epoch_seconds.is_some());
    f.reject("test", Some(&browser), credential.clone()).await;
    assert_eq!(f.record(&credential).await, consumed);
    // Consumption does not reset the durable issuance budget.
    let mut next = original.clone();
    next.id = random_secret();
    assert!(
        !f.state
            .repo
            .try_issue_delivery_challenge(&next, 1, 3600)
            .await
            .unwrap()
    );
    assert!(
        f.state
            .repo
            .get_ciam_verification_challenge(&"test".into(), &next.id)
            .await
            .unwrap()
            .is_none()
    );
    // Finish real-time issuance before injecting a future record: it would
    // correctly suppress any subsequent backdated admission.
    {
        let (browser, credential) = f.issue().await;
        let mut wrong = credential.clone();
        let code = credential["code"].as_str().unwrap();
        wrong["code"] = json!(if code == "00000000" {
            "11111111"
        } else {
            "00000000"
        });
        for _ in 0..5 {
            f.reject("test", Some(&browser), wrong.clone()).await;
        }
        f.reject("test", Some(&browser), credential.clone()).await;
        assert_eq!(f.record(&credential).await.attempt_count, 5);
    }
    // Expiry, future creation and foreign purpose reject even with a matching proof.
    for case in ["expiry", "future", "purpose"] {
        let mut record = original.clone();
        record.id = random_secret();
        if case == "expiry" {
            record.created_at_epoch_seconds = now_seconds() - 20;
            record.expires_at_epoch_seconds = now_seconds();
        }
        if case == "future" {
            record.created_at_epoch_seconds = now_seconds() + 30;
            record.expires_at_epoch_seconds = now_seconds() + 60;
        }
        if case == "purpose" {
            record.purpose = "phone_verification".into();
        }
        record.code_hash = challenge_hash(
            &record,
            credential["code"].as_str().unwrap(),
            browser.split_once('=').unwrap().1,
        );
        f.state
            .repo
            .store_ciam_verification_challenge(&record)
            .await
            .unwrap();
        let mut c = credential.clone();
        c["challenge_id"] = json!(record.id);
        f.reject("test", Some(&browser), c).await;
    }
    // Retire unreferenced SMS history, but not a foreign purpose, on the next issuance.
    next.created_at_epoch_seconds += 4000;
    next.expires_at_epoch_seconds = next.created_at_epoch_seconds + 300;
    assert!(
        f.state
            .repo
            .try_issue_delivery_challenge(&next, 1, 3600)
            .await
            .unwrap()
    );
    assert!(
        f.state
            .repo
            .get_ciam_verification_challenge(&"test".into(), &original.id)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn file_recovery_end_to_end() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("store.json");
    let repo = Arc::new(FileRepository::new(file.to_str().unwrap()).await.unwrap());
    let f = Fixture::new(repo, config()).await;
    exercise(&f).await;
    let persisted = std::fs::read_to_string(file).unwrap();
    let last = f.delivery.requests.lock().unwrap().last().unwrap().clone();
    assert!(!persisted.contains(&last.body));
    assert!(!persisted.contains("\"code\":"));
    assert!(persisted.contains("sr1:"));
}

#[tokio::test]
async fn sqlite_recovery_end_to_end() {
    let dir = tempfile::tempdir().unwrap();
    let repo = Arc::new(
        SqlRepository::connect(&format!("sqlite:{}", dir.path().join("store.db").display()))
            .await
            .unwrap(),
    );
    repo.migrate().await.unwrap();
    let f = Fixture::new(repo.clone(), config()).await;
    exercise(&f).await;
    drop(f);
    Arc::try_unwrap(repo).ok().unwrap().close().await;
}
