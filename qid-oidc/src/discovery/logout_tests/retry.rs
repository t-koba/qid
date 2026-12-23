use super::super::*;
use super::*;
use axum::http::StatusCode;

#[tokio::test]
async fn browser_logout_retries_when_token_family_snapshot_changes() {
    let (_file, state) = logout_state().await;
    let sessions = faulty_sessions(&state).await;
    sessions
        .participants_changed_once
        .store(true, std::sync::atomic::Ordering::Relaxed);

    let response = browser_logout(&state, &sessions, "local-a").await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        sessions
            .revocation_attempts
            .load(std::sync::atomic::Ordering::Relaxed),
        2
    );
    assert!(sessions.revoked("local-a"));
    assert!(state.session_cache_get("local-a").is_none());
}

#[tokio::test]
async fn browser_session_failures_preserve_cookie_until_successful_retry() {
    for fault in [Fault::Get, Fault::Revoke("local-a")] {
        let (_file, state) = logout_state().await;
        let sessions = faulty_sessions(&state).await;
        *sessions.fault.lock().unwrap() = Some(fault);
        assert_session_failure(browser_logout(&state, &sessions, "local-a").await).await;
        assert!(!sessions.revoked("local-a"));
        if fault == Fault::Get {
            assert!(state.session_cache_get("local-a").is_some());
        } else {
            assert!(state.session_cache_get("local-a").is_none());
        }

        *sessions.fault.lock().unwrap() = None;
        for _ in 0..2 {
            let response = browser_logout(&state, &sessions, "local-a").await;
            assert_eq!(response.status(), StatusCode::OK);
            assert!(
                response.headers()[header::SET_COOKIE]
                    .to_str()
                    .unwrap()
                    .contains("Max-Age=0")
            );
            assert!(sessions.revoked("local-a"));
            assert!(state.session_cache_get("local-a").is_none());
        }
        assert!(!sessions.revoked("foreign"));
        assert!(!sessions.revoked("other-user"));
    }
}
