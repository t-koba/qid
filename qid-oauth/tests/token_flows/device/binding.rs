use super::polling::resource_bound_polling_flow;
use super::*;

#[tokio::test]
async fn resource_binding_survives_approval_and_polling_for_both_grant_types() {
    for ciba in [false, true] {
        for require_proof in [false, true] {
            resource_bound_polling_flow(ciba, require_proof).await;
        }
    }
}

#[tokio::test]
async fn unconfigured_resource_targets_are_rejected_without_changing_default_grants() {
    let mut config = test_helpers::test_config();
    enable_device_authorization(&mut config);
    config.realms[0].protocols.oauth.ciba.enabled = true;
    let (app, _, state) = setup_with_config(config).await;
    state
        .repo
        .create_client(&device_test_client(
            "unconfigured-device",
            "unconfigured-device",
        ))
        .await
        .unwrap();
    state
        .repo
        .create_user(&verified_user(
            "unconfigured-resource-user",
            "unconfigured-resource@example.com",
        ))
        .await
        .unwrap();

    for (path, request, fallback) in [
        (
            state.paths.device_authorization.as_str(),
            "client_id=unconfigured-device&scope=read&resource=https://api.example.com/unknown",
            "client_id=unconfigured-device&scope=read",
        ),
        (
            state.paths.backchannel_authentication.as_str(),
            "client_id=ciba-client&client_secret=secret&login_hint=unconfigured-resource%40example.com&scope=openid&resource=https://api.example.com/unknown",
            "client_id=ciba-client&client_secret=secret&login_hint=unconfigured-resource%40example.com&scope=openid",
        ),
    ] {
        assert!(
            post_form(app.clone(), path, request)
                .await
                .status()
                .is_client_error()
        );
        assert_eq!(
            post_form(app.clone(), path, fallback).await.status(),
            StatusCode::OK
        );
    }
}
