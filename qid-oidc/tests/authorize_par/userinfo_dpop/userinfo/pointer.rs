use super::*;

#[tokio::test]
async fn userinfo_401_omits_pointer_when_userinfo_unconfigured() {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.resource_servers = vec![
        OAuthResourceServerConfig {
            audience: "api://one".to_string(),
            resources: vec!["https://api.example.com/one".to_string()],
            scopes: vec!["one".to_string()],
            introspection_client_ids: Vec::new(),
            token_exchange_requester_client_ids: Vec::new(),
            require_sender_constraint: false,
            high_risk: false,
        },
        OAuthResourceServerConfig {
            audience: "api://two".to_string(),
            resources: vec!["https://api.example.com/two".to_string()],
            scopes: vec!["two".to_string()],
            introspection_client_ids: Vec::new(),
            token_exchange_requester_client_ids: Vec::new(),
            require_sender_constraint: false,
            high_risk: false,
        },
    ];
    let (app, state) = setup_with_config(config).await;
    let response = get_uri(app, &state.paths.userinfo, None).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let challenge = response
        .headers()
        .get("www-authenticate")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(
        !challenge.contains("resource_metadata"),
        "unexpected challenge: {challenge}"
    );
}
