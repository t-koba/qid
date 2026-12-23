use super::*;
use axum::http::StatusCode;

#[tokio::test]
async fn directory_rejects_invalid_source_sessions_on_both_backends() {
    for sql in [false, true] {
        let f = Fixture::new(sql, |_| {}).await;
        let baseline = f
            .state
            .repo
            .get_admin_elevation(&f.session)
            .await
            .unwrap()
            .unwrap();
        let source = f.state.repo.get_session("source").await.unwrap().unwrap();
        let payload = body(1, vec![record("one", "joiner")]);
        for case in [
            "unbound", "empty", "missing", "foreign", "revoked", "idle", "absolute",
        ] {
            let mut elevation = baseline.clone();
            elevation.id = format!("elevation-{case}");
            let mut invalid = source.clone();
            invalid.id = format!("source-{case}");
            match case {
                "unbound" => elevation.source_session_id = None,
                "empty" => elevation.source_session_id = Some(String::new()),
                "missing" => elevation.source_session_id = Some("not-stored".into()),
                _ => {
                    match case {
                        "foreign" => invalid.user_id = "another-user".into(),
                        "revoked" => invalid.revoked = true,
                        "idle" => invalid.idle_expires_at = 0,
                        "absolute" => invalid.absolute_expires_at = 0,
                        _ => unreachable!(),
                    }
                    if case == "foreign" {
                        seed_source_session(&f.state.repo, "test", "another-user", "other-source")
                            .await;
                    }
                    f.state.repo.create_session(&invalid).await.unwrap();
                    elevation.source_session_id = Some(invalid.id);
                }
            }
            f.state
                .repo
                .store_admin_elevation(&elevation)
                .await
                .unwrap();
            let (status, _) = f
                .call(
                    "/directory/v1/providers/hr/hr?realm=test",
                    payload.clone(),
                    Some(&elevation.id),
                )
                .await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{case}: sql={sql}");
            f.assert_empty().await;
        }
        assert_eq!(f.post(&payload).await.0, StatusCode::OK);
        f.state
            .repo
            .revoke_session("source", Some("test"))
            .await
            .unwrap();
        assert_eq!(
            f.post(&body(2, vec![record("two", "joiner")])).await.0,
            StatusCode::UNAUTHORIZED
        );
        f.close().await;
    }
}
