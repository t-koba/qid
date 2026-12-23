use super::super::*;
use super::*;
use axum::http::StatusCode;
use serde_json::json;

#[tokio::test]
async fn local_logout_keeps_missing_and_foreign_sessions_idempotent() {
    let (_file, state) = logout_state().await;
    let sessions = faulty_sessions(&state).await;
    for sid in ["missing", "foreign", "already-revoked"] {
        let response = browser_logout(&state, &sessions, sid).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers().contains_key(header::SET_COOKIE),
            sid != "foreign"
        );
        let mut claims = logout_claims(&state);
        claims.sub = None;
        claims.extra.insert("sid".into(), json!(sid));
        let response = backchannel_logout_with_sessions(
            &state,
            &sessions,
            BackchannelLogoutRequest {
                logout_token: state.signer.sign(&claims).unwrap(),
            },
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
    }
    assert!(!sessions.revoked("foreign"));
    assert!(state.session_cache_get("foreign").is_some());
}
