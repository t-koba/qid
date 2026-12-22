use super::super::minimal_config;

#[test]
fn oidc_logout_queue_limit_must_be_positive() {
    let mut config = minimal_config();
    config.realms[0]
        .protocols
        .oidc
        .logout
        .max_pending_deliveries = 0;
    let error = config.validate().unwrap_err();
    assert!(
        error
            .message()
            .contains("protocols.oidc.logout.max_pending_deliveries must be positive")
    );
}
