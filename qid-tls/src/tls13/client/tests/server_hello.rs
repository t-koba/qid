use super::*;

#[test]
fn rejects_bad_server_hello_negotiation_without_changing_state() {
    let fx = fixture();
    let mut client = client(&fx);
    for options in [
        ServerHelloOptions {
            selected: 1,
            ..ServerHelloOptions::default()
        },
        ServerHelloOptions {
            cert_with_extern_psk: false,
            ..ServerHelloOptions::default()
        },
        ServerHelloOptions {
            group: 0x001d + 1,
            ..ServerHelloOptions::default()
        },
        ServerHelloOptions {
            session_id: b"other-session",
            ..ServerHelloOptions::default()
        },
    ] {
        assert!(
            client
                .receive_server_hello(&server_hello(&fx, options))
                .is_err()
        );
        assert!(client.handshake_secrets().is_none());
    }
    let early = ServerHelloOptions {
        early_data: true,
        ..ServerHelloOptions::default()
    };
    assert!(matches!(
        client.receive_server_hello(&server_hello(&fx, early)),
        Err(Error::ServerHello(
            crate::tls13::server_hello::Error::InvalidNegotiation
        ))
    ));
    client
        .receive_server_hello(&server_hello(&fx, ServerHelloOptions::default()))
        .expect("valid ServerHello still accepted after rejected ones");
    assert_eq!(
        client.receive_encrypted_extensions(&encrypted_extensions(false)),
        Err(Error::Negotiation)
    );
}
