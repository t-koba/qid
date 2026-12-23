use super::super::super::common::*;
use super::*;

#[tokio::test]
async fn dynamic_client_registration_initial_access_token_is_reusable_by_default() {
    let (app, _, state) = setup_with_config(test_config_with_dcr()).await;
    let path = &state.paths.dynamic_client_registration;
    let token = dcr_iat(&state, "default");
    for id in ["default-one", "default-two", "default-three"] {
        assert_eq!(
            dcr_register(&app, path, Some(&token), &dcr_metadata(id))
                .await
                .status(),
            StatusCode::OK
        );
    }
    assert_eq!(
        state
            .repo
            .cleanup_expired_dcr_iat_uses(u64::MAX, 10)
            .await
            .unwrap(),
        0
    );
}

#[tokio::test]
async fn dynamic_client_registration_initial_access_token_limits_successes_only() {
    let mut config = dcr_open_config();
    config.realms[0]
        .protocols
        .oauth
        .dynamic_client_registration
        .initial_access_token_max_registrations = std::num::NonZeroU32::new(2);
    let (app, _, state) = setup_with_config(config).await;
    let path = &state.paths.dynamic_client_registration;
    let token = dcr_iat_with_jti(&state, "limited", "limited-grant");
    let first = dcr_metadata("limited-one");
    assert_eq!(
        dcr_register(
            &app,
            path,
            Some(&token),
            &first.replace("https://", "http://")
        )
        .await
        .status(),
        StatusCode::BAD_REQUEST
    );
    let response = dcr_register(&app, path, Some(&token), &first).await;
    assert_eq!(response.status(), StatusCode::OK);
    let registration = json_body(response).await;
    assert_eq!(
        dcr_register(&app, path, Some(&token), &first)
            .await
            .status(),
        StatusCode::CONFLICT
    );
    assert_eq!(
        dcr_register(&app, path, Some(&token), &dcr_metadata("limited-two"))
            .await
            .status(),
        StatusCode::OK
    );
    let blocked = dcr_metadata("limited-three");
    assert_eq!(
        dcr_register(&app, path, Some(&token), &blocked)
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        dcr_register(&app, path, Some(&token), &dcr_metadata("limited-two"))
            .await
            .status(),
        StatusCode::CONFLICT
    );
    // Open creation and RAT-based deletion are independent of the exhausted IAT.
    assert_eq!(
        dcr_register(&app, path, None, &blocked).await.status(),
        StatusCode::OK
    );
    let management_path = state
        .paths
        .dynamic_client_registration_management
        .replace(":client_id", "limited-one");
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(management_path)
                .header(
                    "Authorization",
                    format!(
                        "Bearer {}",
                        registration["registration_access_token"].as_str().unwrap()
                    ),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    assert_eq!(
        dcr_register(&app, path, Some(&token), &first)
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    let fresh_token = dcr_iat_with_jti(&state, "fresh", "fresh-grant");
    assert_eq!(
        dcr_register(&app, path, Some(&fresh_token), &first)
            .await
            .status(),
        StatusCode::OK
    );
}
