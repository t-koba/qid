use super::super::common::*;

async fn refresh_audience_fixture() -> (
    Router,
    String,
    Arc<SharedState<SqlRepository>>,
    QidConfig,
    String,
    String,
) {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.resource_servers = vec![test_server(
        "api://refresh",
        &["api"],
        "introspection-client",
    )];
    let (app, token_path, state) = setup_with_config(config.clone()).await;
    let code = "refresh-audience-code";
    let verifier = "d1e2f3a4b5c60718293a4b5c6d7e8f9012345678abcdef";
    create_user_with_code(
        &state,
        "refresh-audience-user",
        code,
        verifier,
        vec!["api".to_string()],
        None,
        None,
        vec![],
        vec!["https://api.example.com/refresh".to_string()],
    )
    .await;
    let issued = post_token_json(
        app.clone(),
        &token_path,
        format!(
            "grant_type=authorization_code&code={}&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback&client_id=test-client&code_verifier={}",
            urlencoding::encode(code),
            urlencoding::encode(verifier)
        ),
    )
    .await;
    let refresh_token = issued["refresh_token"].as_str().unwrap().to_string();
    let family_id = decode_claims(&state, &refresh_token).extra["family_id"]
        .as_str()
        .unwrap()
        .to_string();
    let family = state
        .repo
        .get_token_family(&family_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(family.audience, ["api://refresh"]);
    assert_eq!(family.resource, ["https://api.example.com/refresh"]);
    (app, token_path, state, config, refresh_token, family_id)
}

fn refresh_body(refresh_token: &str) -> String {
    format!(
        "grant_type=refresh_token&client_id=test-client&refresh_token={}",
        urlencoding::encode(refresh_token)
    )
}

/// Rebuild the endpoint over the same storage and keys with a changed realm
/// policy, as an operator reload would.
fn app_with_changed_config(config: QidConfig, state: &Arc<SharedState<SqlRepository>>) -> Router {
    let changed = Arc::new(
        SharedState::new(
            config,
            state.repo.clone(),
            state.signer.clone(),
            state.jwks.clone(),
        )
        .unwrap(),
    );
    qid_oauth::routes(&changed.paths, changed.config.server.max_dcr_request_bytes)
        .with_state(changed)
}

#[tokio::test]
async fn refresh_rejects_removed_audience_without_consuming() {
    let (app, token_path, state, config, refresh_token, family_id) =
        refresh_audience_fixture().await;
    let before = state
        .repo
        .get_token_family(&family_id)
        .await
        .unwrap()
        .unwrap()
        .current_refresh_hash;
    let mut changed = config;
    changed.realms[0].protocols.oauth.resource_servers.clear();
    let status = post_token_status(
        app_with_changed_config(changed, &state),
        &token_path,
        refresh_body(&refresh_token),
    )
    .await;
    assert!(status.is_client_error(), "{status:?}");
    let after = state
        .repo
        .get_token_family(&family_id)
        .await
        .unwrap()
        .unwrap()
        .current_refresh_hash;
    assert_eq!(after, before, "a rejected refresh must consume nothing");
    // The same refresh token is still live under the issuance configuration.
    let retry = post_form(app.clone(), &token_path, refresh_body(&refresh_token)).await;
    assert_eq!(retry.status(), StatusCode::OK);
}

#[tokio::test]
async fn refresh_requires_sender_constraint_added_after_issuance() {
    let (app, token_path, state, config, refresh_token, family_id) =
        refresh_audience_fixture().await;
    let before = state
        .repo
        .get_token_family(&family_id)
        .await
        .unwrap()
        .unwrap()
        .current_refresh_hash;
    let mut changed = config;
    changed.realms[0].protocols.oauth.resource_servers[0].require_sender_constraint = true;
    let status = post_token_status(
        app_with_changed_config(changed, &state),
        &token_path,
        refresh_body(&refresh_token),
    )
    .await;
    assert!(status.is_client_error(), "{status:?}");
    assert_eq!(
        state
            .repo
            .get_token_family(&family_id)
            .await
            .unwrap()
            .unwrap()
            .current_refresh_hash,
        before
    );
    let retry = post_form(app.clone(), &token_path, refresh_body(&refresh_token)).await;
    assert_eq!(retry.status(), StatusCode::OK);
}

#[tokio::test]
async fn refresh_keeps_registered_audience_when_config_is_unchanged() {
    let (app, token_path, state, _, refresh_token, family_id) = refresh_audience_fixture().await;
    let before = state
        .repo
        .get_token_family(&family_id)
        .await
        .unwrap()
        .unwrap()
        .current_refresh_hash;
    let response = post_form(app.clone(), &token_path, refresh_body(&refresh_token)).await;
    assert_eq!(response.status(), StatusCode::OK);
    let json = json_body(response).await;
    let access = decode_claims(&state, json["access_token"].as_str().unwrap());
    assert_eq!(access.audiences(), ["api://refresh"]);
    assert_ne!(
        state
            .repo
            .get_token_family(&family_id)
            .await
            .unwrap()
            .unwrap()
            .current_refresh_hash,
        before
    );
}

#[tokio::test]
async fn refresh_keeps_implicit_client_audience_after_unrelated_server_registration() {
    // A family minted without any resource server has no target to re-resolve.
    // Registering an unrelated server later must not invalidate that lineage.
    let config = test_helpers::test_config();
    assert!(config.realms[0].protocols.oauth.resource_servers.is_empty());
    let (app, token_path, state) = setup_with_config(config.clone()).await;
    let code = "implicit-audience-code";
    let verifier = "f1e2d3c4b5a60718293a4b5c6d7e8f9012345678abcdef";
    create_user_with_code(
        &state,
        "implicit-audience-user",
        code,
        verifier,
        vec!["api".to_string()],
        None,
        None,
        vec![],
        Vec::new(),
    )
    .await;
    let issued = post_token_json(
        app.clone(),
        &token_path,
        format!(
            "grant_type=authorization_code&code={}&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback&client_id=test-client&code_verifier={}",
            urlencoding::encode(code),
            urlencoding::encode(verifier)
        ),
    )
    .await;
    let refresh_token = issued["refresh_token"].as_str().unwrap().to_string();
    let family_id = decode_claims(&state, &refresh_token).extra["family_id"]
        .as_str()
        .unwrap()
        .to_string();
    let family = state
        .repo
        .get_token_family(&family_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(family.audience, ["test-client"]);
    assert!(family.resource.is_empty());

    let mut changed = config;
    changed.realms[0].protocols.oauth.resource_servers = vec![test_server(
        "api://added-later",
        &["api"],
        "introspection-client",
    )];
    let response = post_form(
        app_with_changed_config(changed, &state),
        &token_path,
        refresh_body(&refresh_token),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let access = decode_claims(
        &state,
        json_body(response).await["access_token"].as_str().unwrap(),
    );
    assert_eq!(access.aud_primary(), Some("test-client"));
}
