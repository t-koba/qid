use super::*;

#[test]
fn syslog_config_construct() {
    let config = SyslogConfig {
        server: "127.0.0.1".to_string(),
        port: 514,
        protocol: SyslogProtocol::Udp,
        facility: "auth".to_string(),
        app_name: "qid".to_string(),
    };
    assert!(init_syslog_logging(config).is_ok());
}

#[test]
fn syslog_message_format_is_rfc5424_like() {
    let config = SyslogConfig {
        server: "127.0.0.1".to_string(),
        port: 514,
        protocol: SyslogProtocol::Udp,
        facility: "auth".to_string(),
        app_name: "qid".to_string(),
    };
    assert_eq!(
        format_syslog_message(&config, "test message"),
        "<4>1 test message"
    );
}

#[test]
fn signed_syslog_message_verifies_with_rsa_pkcs1v15_sha256() {
    use rsa::pkcs8::EncodePrivateKey;
    use rsa::sha2::Sha256 as RsaSha256;
    use rsa::signature::Verifier;

    let private = rsa::PrivateKey::new(&mut getrandom::SysRng, 2048).unwrap();
    let pem = private.to_pkcs8_pem(rsa::pkcs8::LineEnding::LF).unwrap();
    let signed = signed_syslog_message("test message", pem.as_bytes()).unwrap();
    let (message, signature_b64) = signed.split_once(" ::SIGNED::").unwrap();
    let signature_bytes = base64::engine::general_purpose::STANDARD
        .decode(signature_b64)
        .unwrap();
    let signature = rsa::pkcs1v15::Signature::try_from(signature_bytes.as_slice()).unwrap();
    let verifying_key = rsa::pkcs1v15::VerifyingKey::<RsaSha256>::new(private.to_public_key());
    verifying_key
        .verify(message.as_bytes(), &signature)
        .unwrap();
}
