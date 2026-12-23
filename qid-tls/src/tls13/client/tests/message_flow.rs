use super::*;

#[test]
fn rejects_wrong_peer_key_bad_signature_and_bad_finished() {
    let fx = fixture();
    let mut client = client(&fx);
    client
        .receive_server_hello(&server_hello(&fx, ServerHelloOptions::default()))
        .unwrap();
    client
        .receive_encrypted_extensions(&encrypted_extensions(true))
        .unwrap();
    client
        .receive_certificate_request(&certificate_request_message())
        .unwrap();

    let wrong_key = spki(&secret(&[0x99; 32]));
    assert_eq!(
        client.receive_certificate(&certificate_message(&wrong_key)),
        Err(Error::Certificate(certificate::Error::RawPublicKeyMismatch))
    );
    let correct = certificate_message(&fx.server_spki);
    client.receive_certificate(&correct).unwrap();

    let wrong_signer = certificate_verify_message(&client, &[0x88; 32]);
    assert_eq!(
        client.receive_certificate_verify(&wrong_signer),
        Err(Error::Signature)
    );
    let good_signer = certificate_verify_message(&client, &fx.server_bsk);
    client.receive_certificate_verify(&good_signer).unwrap();

    let bad_finished = finished_message(&client, true);
    assert_eq!(
        client.receive_finished(&bad_finished),
        Err(Error::KeySchedule(key_schedule::Error::FinishedMismatch))
    );
    let good_finished = finished_message(&client, false);
    client.receive_finished(&good_finished).unwrap();
    assert!(client.application_secrets().is_none());
}

#[test]
fn rejects_out_of_order_and_unexpected_messages() {
    let fx = fixture();
    let mut client = client(&fx);
    let certificate = certificate_message(&fx.server_spki);
    assert_eq!(
        client.receive_certificate(&certificate),
        Err(Error::UnexpectedMessage)
    );
    assert_eq!(
        client.receive_encrypted_extensions(&encrypted_extensions(true)),
        Err(Error::UnexpectedMessage)
    );
    assert_eq!(client.client_certificate(), Err(Error::UnexpectedMessage));
    assert_eq!(
        client.client_certificate_verify_content(),
        Err(Error::UnexpectedMessage)
    );

    let hello = server_hello(&fx, ServerHelloOptions::default());
    client.receive_server_hello(&hello).unwrap();
    assert_eq!(
        client.receive_server_hello(&hello),
        Err(Error::UnexpectedMessage)
    );
    let mut trailing = hello.clone();
    trailing.push(0);
    assert_eq!(
        client.receive_server_hello(&trailing),
        Err(Error::UnexpectedMessage)
    );
    let ch = client.client_hello().to_vec();
    assert_eq!(
        client.receive_server_hello(&ch),
        Err(Error::UnexpectedMessage)
    );
    client
        .receive_encrypted_extensions(&encrypted_extensions(true))
        .unwrap();
    client
        .receive_certificate_request(&certificate_request_message())
        .unwrap();
    assert_eq!(
        client.receive_finished(&finished_message(&client, false)),
        Err(Error::UnexpectedMessage)
    );
    client.receive_certificate(&certificate).unwrap();
    assert_eq!(
        client.receive_certificate(&certificate),
        Err(Error::UnexpectedMessage)
    );
    let verify = certificate_verify_message(&client, &fx.server_bsk);
    client.receive_certificate_verify(&verify).unwrap();
    assert_eq!(
        client.receive_certificate_verify(&verify),
        Err(Error::UnexpectedMessage)
    );
    assert_eq!(client.client_certificate(), Err(Error::UnexpectedMessage));
    let finished = finished_message(&client, false);
    client.receive_finished(&finished).unwrap();
    assert_eq!(
        client.receive_finished(&finished),
        Err(Error::UnexpectedMessage)
    );
}
