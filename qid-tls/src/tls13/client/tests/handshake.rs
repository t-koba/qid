use super::*;

#[test]
fn completes_both_authentication_legs_and_derives_application_secrets() {
    let fx = fixture();
    let mut client = client(&fx);
    assert_eq!(client.client_hello()[0], 0x01);
    // RFC 8446 4.2.8 and Appendix B.3.1: the extension body carries a
    // KeyShareEntry vector, then secp256r1 group 0x0017 and its point.
    assert!(
        client
            .client_hello()
            .windows(10)
            .any(|window| window == [0x00, 0x33, 0x00, 0x47, 0x00, 0x45, 0x00, 0x17, 0x00, 0x41])
    );
    assert!(client.handshake_secrets().is_none());
    assert!(client.application_secrets().is_none());

    let hello = server_hello(&fx, ServerHelloOptions::default());
    client.receive_server_hello(&hello).unwrap();
    let hello_hash = client.transcript.hash();
    assert_ne!(
        &client.handshake_secrets().unwrap().client_traffic[..],
        &client.handshake_secrets().unwrap().server_traffic[..]
    );
    let (client_traffic, server_traffic) = {
        let secrets = client.handshake_secrets().unwrap();
        (*secrets.client_traffic, *secrets.server_traffic)
    };

    let extensions = encrypted_extensions(true);
    client.receive_encrypted_extensions(&extensions).unwrap();
    let certificate_request = certificate_request_message();
    client
        .receive_certificate_request(&certificate_request)
        .unwrap();
    let server_certificate = certificate_message(&fx.server_spki);
    client.receive_certificate(&server_certificate).unwrap();
    let server_verify = certificate_verify_message(&client, &fx.server_bsk);
    client.receive_certificate_verify(&server_verify).unwrap();
    let server_finished = finished_message(&client, false);
    client.receive_finished(&server_finished).unwrap();

    let client_certificate = client.client_certificate().unwrap();
    assert_eq!(
        certificate::parse(&client_certificate[4..])
            .unwrap()
            .entries[0]
            .cert_data,
        fx.client_spki
    );
    let content = client.client_certificate_verify_content().unwrap();
    assert_eq!(content.len(), 64 + 33 + 1 + 32);
    let client_der = signature(&fx.client_bsk, &content);
    let client_verifier = p256::ecdsa::VerifyingKey::from_public_key_der(&fx.client_spki).unwrap();
    client_verifier
        .verify(
            &content,
            &p256::ecdsa::Signature::from_der(&client_der).unwrap(),
        )
        .expect("client signature verifies against its raw public key");
    let client_verify = client.client_certificate_verify(&client_der).unwrap();
    let client_finished = client.client_finished().unwrap();
    assert_eq!(client_finished.len(), 4 + KEY_LEN);
    let application = client.application_secrets().unwrap();

    // Recompute the whole schedule independently from the wire messages.
    let early = key_schedule::early_secret(&fx.imported_psk);
    let shared = p256::ecdh::diffie_hellman(
        secret(&fx.client_ecdhe).to_nonzero_scalar(),
        secret(&fx.server_ecdhe).public_key().as_affine(),
    );
    let mut dhe_secret = [0u8; KEY_LEN];
    dhe_secret.copy_from_slice(shared.raw_secret_bytes());
    let mut transcript = Transcript::new();
    transcript.update(client.client_hello()).unwrap();
    transcript.update(&hello).unwrap();
    assert_eq!(transcript.hash(), hello_hash);
    let expected_handshake =
        key_schedule::handshake_secrets(&early[..], &dhe_secret, &transcript.hash()).unwrap();
    assert_eq!(&expected_handshake.client_traffic[..], &client_traffic[..]);
    assert_eq!(&expected_handshake.server_traffic[..], &server_traffic[..]);

    let mut server_transcript = transcript.clone();
    for message in [
        &extensions,
        &certificate_request,
        &server_certificate,
        &server_verify,
    ] {
        server_transcript.update(message).unwrap();
    }
    let server_finished_key =
        key_schedule::finished_key(&expected_handshake.server_traffic[..]).unwrap();
    key_schedule::verify_finished(
        &server_finished_key[..],
        &server_transcript.hash(),
        &server_finished[4..],
    )
    .expect("server Finished matches the independent transcript");

    for message in [
        &extensions,
        &certificate_request,
        &server_certificate,
        &server_verify,
    ] {
        transcript.update(message).unwrap();
    }
    transcript.update(&server_finished).unwrap();
    let server_finished_hash = transcript.hash();
    for message in [&client_certificate, &client_verify] {
        transcript.update(message).unwrap();
    }
    let before_client_finished = transcript.hash();
    let client_finished_key = key_schedule::finished_key(&client_traffic[..]).unwrap();
    let expected_verify_data =
        key_schedule::finished_verify_data(&client_finished_key[..], &before_client_finished)
            .unwrap();
    assert_eq!(&client_finished[4..], &expected_verify_data[..]);

    transcript.update(&client_finished).unwrap();
    let master = key_schedule::master_secret(&expected_handshake.handshake_secret[..]).unwrap();
    let hash = server_finished_hash;
    assert_eq!(
        &key_schedule::traffic_secret(&master[..], b"c ap traffic", &hash).unwrap()[..],
        &application.client[..]
    );
    assert_eq!(
        &key_schedule::traffic_secret(&master[..], b"s ap traffic", &hash).unwrap()[..],
        &application.server[..]
    );
}

#[test]
fn echoes_the_certificate_request_context() {
    let fx = fixture();
    let mut client = client(&fx);
    client
        .receive_server_hello(&server_hello(&fx, ServerHelloOptions::default()))
        .unwrap();
    client
        .receive_encrypted_extensions(&encrypted_extensions(true))
        .unwrap();
    let extensions = [0x00, 0x0d, 0x00, 0x06, 0x00, 0x04, 0x04, 0x03, 0x08, 0x04];
    let mut body = vec![3];
    body.extend_from_slice(b"ctx");
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);
    let request = transcript::encode_message(CERTIFICATE_REQUEST, &body).unwrap();
    client.receive_certificate_request(&request).unwrap();
    assert_eq!(client.certificate_request_context, b"ctx");
}
