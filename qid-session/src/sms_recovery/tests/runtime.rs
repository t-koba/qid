use super::*;

#[tokio::test]
async fn defaults_destination_and_runtime_prerequisites_fail_closed() {
    let dir = tempfile::tempdir().unwrap();
    let repo = Arc::new(
        FileRepository::new(dir.path().join("store.json").to_str().unwrap())
            .await
            .unwrap(),
    );
    let f = Fixture::new(repo.clone(), config()).await;
    let (browser, credential) = f.issue().await;
    for case in [
        "disabled",
        "unenrolled",
        "changed",
        "transport",
        "notification",
    ] {
        let mut c = config();
        match case {
            "disabled" => c.realms[0].authentication.mfa.sms_recovery = Default::default(),
            "unenrolled" => c.realms[0]
                .authentication
                .mfa
                .sms_recovery
                .destinations
                .clear(),
            "changed" => {
                c.realms[0]
                    .authentication
                    .mfa
                    .sms_recovery
                    .destinations
                    .insert("alice".into(), "+12025550456".into());
            }
            // Construct the checked configuration first, then remove prerequisites below.
            _ => {}
        }
        let mut s = Arc::try_unwrap(state(repo.clone(), c, Some(f.delivery.clone())))
            .ok()
            .unwrap();
        if case == "transport" {
            s.notification_transport = None;
        }
        if case == "notification" {
            s.config.server.notification = None;
        }
        let s = Arc::new(s);
        let app = crate::auth_routes(&s.paths).with_state(s);
        let response = post(
            &app,
            &path("test", "redeem"),
            Some(&browser),
            credential.clone(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        if case != "changed" {
            let n = f.delivery.requests.lock().unwrap().len();
            assert_eq!(
                post(
                    &app,
                    &path("test", "send"),
                    None,
                    json!({"user_id":"alice"})
                )
                .await
                .status(),
                StatusCode::ACCEPTED
            );
            f.drain().await;
            assert_eq!(f.delivery.requests.lock().unwrap().len(), n);
        }
    }
    // No login endpoint accepts a caller-supplied destination.
    let response = post(
        &f.app,
        &path("test", "send"),
        None,
        json!({"user_id":"alice", "phone":"+12025550999"}),
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert!(
        f.state
            .repo
            .list_sessions("test", None)
            .await
            .unwrap()
            .is_empty()
    );
}
