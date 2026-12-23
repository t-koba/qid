use super::*;

#[test]
fn tacacs_single_connect_idle_timeout_is_positive_only() {
    let mut config = minimal_config();
    config.realms[0]
        .protocols
        .network_aaa
        .tacacs_plus_single_connect_idle_timeout_seconds = 86401;
    assert!(config.validate().is_ok());

    config.realms[0]
        .protocols
        .network_aaa
        .tacacs_plus_single_connect_idle_timeout_seconds = 0;
    let result = config.validate();
    assert!(result.is_err(), "zero idle timeout must fail validation");
    if let Err(error) = result {
        assert!(
            error
                .message()
                .contains("tacacs_plus_single_connect_idle_timeout_seconds"),
            "{error}"
        );
    }
}
