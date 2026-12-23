use super::*;

#[test]
fn server_quic_defaults_to_disabled() {
    let quic = QuicConfig::default();
    assert!(!quic.enabled);
    assert_eq!(quic.bind, "[::]:4433");
    assert!(quic.certificate_path.is_none());
    assert!(quic.private_key_path.is_none());
    assert_eq!(quic.max_bidi_streams, 100);

    let config = minimal_config();
    assert!(!config.server.quic.enabled);
    assert!(config.validate().is_ok());
}

#[test]
fn server_quic_enabled_config_validates_fail_closed() {
    let mut config = minimal_config();
    config.server.quic.enabled = true;
    config.server.quic.certificate_path = Some("/etc/qid/quic-cert.pem".to_string());
    config.server.quic.private_key_path = Some("/etc/qid/quic-key.pem".to_string());
    assert!(config.validate().is_ok());

    let mut config = minimal_config();
    config.server.quic.enabled = true;
    config.server.quic.certificate_path = Some("/etc/qid/quic-cert.pem".to_string());
    let err = config.validate().unwrap_err();
    assert!(err.message().contains("private_key_path"));

    let mut config = minimal_config();
    config.server.quic.enabled = true;
    config.server.quic.private_key_path = Some("/etc/qid/quic-key.pem".to_string());
    let err = config.validate().unwrap_err();
    assert!(err.message().contains("certificate_path"));

    let mut config = minimal_config();
    config.server.quic.enabled = true;
    config.server.quic.certificate_path = Some("  ".to_string());
    config.server.quic.private_key_path = Some("/etc/qid/quic-key.pem".to_string());
    let err = config.validate().unwrap_err();
    assert!(err.message().contains("certificate_path"));

    let mut config = minimal_config();
    config.server.quic.enabled = true;
    config.server.quic.bind = "not-a-socket-address".to_string();
    config.server.quic.certificate_path = Some("/etc/qid/quic-cert.pem".to_string());
    config.server.quic.private_key_path = Some("/etc/qid/quic-key.pem".to_string());
    let err = config.validate().unwrap_err();
    assert!(err.message().contains("server.quic.bind"));

    let mut config = minimal_config();
    config.server.quic.enabled = true;
    config.server.quic.certificate_path = Some("/etc/qid/quic-cert.pem".to_string());
    config.server.quic.private_key_path = Some("/etc/qid/quic-key.pem".to_string());
    config.server.quic.max_bidi_streams = 0;
    let err = config.validate().unwrap_err();
    assert!(err.message().contains("max_bidi_streams"));
}
