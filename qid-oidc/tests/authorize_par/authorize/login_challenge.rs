use super::super::*;

#[tokio::test]
async fn login_challenge_orders_only_enabled_authentication_methods() {
    for (passkeys, preferred, password, passwordless, expected) in [
        (false, false, true, false, vec!["password"]),
        (false, false, false, false, vec![]),
        (true, false, true, false, vec!["password", "webauthn"]),
        (true, true, true, false, vec!["webauthn", "password"]),
        (true, false, false, false, vec!["webauthn"]),
        (true, true, true, true, vec!["webauthn"]),
    ] {
        let mut config = test_helpers::test_config();
        let auth = &mut config.realms[0].authentication;
        auth.passkeys.enabled = passkeys;
        auth.passkeys.preferred = preferred;
        auth.password.enabled = password;
        auth.passwordless_only = passwordless;
        let (app, state) = setup_with_config(config).await;
        let body = get_json(app, authorize_query(&state, ""), None).await;
        assert_eq!(body["authentication_methods"], serde_json::json!(expected));
        assert_eq!(body["challenge"], "login_required");
        assert_eq!(body["client_id"], "par-client");
        assert_eq!(body["redirect_uri"], "https://app.example.com/callback");
        assert_eq!(body["state"], "s");
    }
}

#[tokio::test]
async fn login_challenge_offers_enabled_email_magic_link_as_primary_authentication() {
    let mut config = test_helpers::test_config();
    config.realms[0].authentication.email_magic_link.enabled = true;
    config.server.notification = Some(qid_core::config::ServerNotificationConfig {
        provider: "https://delivery.example.com".into(),
        timeout_seconds: 10,
        max_concurrent_deliveries: 1,
    });
    let (app, state) = setup_with_config(config).await;
    let body = get_json(app, authorize_query(&state, ""), None).await;
    assert_eq!(
        body["authentication_methods"],
        serde_json::json!(["password", "email_magic_link"])
    );
}

#[tokio::test]
async fn login_challenge_uses_the_validated_clients_realm_not_the_first_realm() {
    let mut config = test_helpers::test_config();
    config.realms[0].issuer = "https://id.example.com/realms/test".to_string();
    let mut other = config.realms[0].clone();
    other.id = "other".to_string();
    other.issuer = "https://id.example.com/realms/other".to_string();
    config.realms[0].authentication.passkeys.enabled = true;
    config.realms[0].authentication.passkeys.preferred = true;
    // The first realm offers only password; par-client belongs to the second.
    config.realms.insert(0, other);
    let (app, state) = setup_with_config(config).await;
    let body = get_json(app, authorize_query(&state, ""), None).await;
    assert_eq!(body["client_id"], "par-client");
    assert_eq!(
        body["authentication_methods"],
        serde_json::json!(["webauthn", "password"])
    );
}
