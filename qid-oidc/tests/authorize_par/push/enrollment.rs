use super::super::*;
use super::support::*;

#[tokio::test]
async fn enabled_or_disabled_delivery_never_bypasses_enrollment() {
    let (app, state, delivery) = fixture(false).await;
    // No registration preserves password behavior even when push is disabled.
    assert_code_issued(&post_form(app.clone(), authorize_query(&state, ""), LOGIN_FORM).await);
    enroll(&state).await;
    refused(&post_form(app, authorize_query(&state, ""), LOGIN_FORM).await);
    assert!(delivery.0.lock().unwrap().is_empty());
    assert!(
        state
            .repo
            .list_sessions("test", Some("par-user"))
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn missing_notification_transport_is_not_password_fallback() {
    let (app, state, _) = fixture(true).await;
    enroll(&state).await;
    drop(app);
    let mut state = Arc::try_unwrap(state).ok().unwrap();
    state.notification_transport = None;
    let state = Arc::new(state);
    let app = qid_oidc::routes(&state.paths).with_state(state.clone());
    refused(&post_form(app, authorize_query(&state, ""), LOGIN_FORM).await);
}
