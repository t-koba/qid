use super::*;
use crate::test_support::p256_spki as spki;
use crate::tls13::external_psk::import_external_psk;
use crate::tls13::psk_extension::{
    CERT_WITH_EXTERN_PSK_TYPE, EARLY_DATA_TYPE, KEY_SHARE_TYPE, PRE_SHARED_KEY_TYPE,
};
use crate::tls13::tls_pok;
use p256::ecdsa::signature::{Signer, Verifier};

const SESSION_ID: &[u8] = b"qid-session";

struct Fixture {
    client_bsk: [u8; 32],
    server_bsk: [u8; 32],
    client_ecdhe: [u8; 32],
    server_ecdhe: [u8; 32],
    client_spki: Vec<u8>,
    server_spki: Vec<u8>,
    client_share: Vec<u8>,
    server_share: Vec<u8>,
    identity: ImportedIdentity,
    imported_psk: Zeroizing<Vec<u8>>,
}

#[derive(Clone, Copy)]
struct ServerHelloOptions<'a> {
    selected: u16,
    cert_with_extern_psk: bool,
    early_data: bool,
    group: u16,
    cipher_suite: u16,
    session_id: &'a [u8],
}

impl Default for ServerHelloOptions<'static> {
    fn default() -> Self {
        Self {
            selected: 0,
            cert_with_extern_psk: true,
            early_data: false,
            group: P256_GROUP,
            cipher_suite: AES_128_GCM_SHA256,
            session_id: SESSION_ID,
        }
    }
}

fn secret(bytes: &[u8; 32]) -> SecretKey {
    SecretKey::from_slice(bytes).expect("valid P-256 scalar")
}

fn share(key: &SecretKey) -> Vec<u8> {
    key.public_key().to_sec1_point(false).as_bytes().to_vec()
}

fn fixture() -> Fixture {
    let client_bsk = [0x11; 32];
    let server_bsk = [0x22; 32];
    let client_ecdhe = [0x33; 32];
    let server_ecdhe = [0x44; 32];
    let client_spki = spki(&secret(&client_bsk));
    let identity = tls_pok::imported_identity(&client_spki).expect("TLS-POK identity");
    let imported_psk = import_external_psk(&client_spki, &identity).expect("imported PSK");
    Fixture {
        client_bsk,
        server_bsk,
        client_ecdhe,
        server_ecdhe,
        server_spki: spki(&secret(&server_bsk)),
        client_share: share(&secret(&client_ecdhe)),
        server_share: share(&secret(&server_ecdhe)),
        client_spki,
        identity,
        imported_psk,
    }
}

fn client(fx: &Fixture) -> ClientHandshake {
    ClientHandshake::new(
        ClientHandshakeParams {
            random: [0x5a; 32],
            legacy_session_id: SESSION_ID,
            cipher_suite: AES_128_GCM_SHA256,
            ecdhe_secret: &fx.client_ecdhe,
            key_share: &fx.client_share,
            client_spki: &fx.client_spki,
            imported_identity: &fx.identity,
            imported_psk: &fx.imported_psk,
        },
        &fx.server_spki,
    )
    .expect("build TLS-POK client")
}

fn push_extension(out: &mut Vec<u8>, kind: u16, body: &[u8]) {
    out.extend_from_slice(&kind.to_be_bytes());
    out.extend_from_slice(&u16::try_from(body.len()).unwrap().to_be_bytes());
    out.extend_from_slice(body);
}

fn server_hello(fx: &Fixture, options: ServerHelloOptions<'_>) -> Vec<u8> {
    let mut extensions = Vec::new();
    push_extension(
        &mut extensions,
        PRE_SHARED_KEY_TYPE,
        &options.selected.to_be_bytes(),
    );
    let point = if options.group == P256_GROUP {
        fx.server_share.clone()
    } else {
        vec![0x55; 32]
    };
    let mut key_share = options.group.to_be_bytes().to_vec();
    key_share.extend_from_slice(&u16::try_from(point.len()).unwrap().to_be_bytes());
    key_share.extend_from_slice(&point);
    push_extension(&mut extensions, KEY_SHARE_TYPE, &key_share);
    push_extension(&mut extensions, 0x002b, &[0x03, 0x04]);
    if options.cert_with_extern_psk {
        push_extension(&mut extensions, CERT_WITH_EXTERN_PSK_TYPE, &[]);
    }
    if options.early_data {
        push_extension(&mut extensions, EARLY_DATA_TYPE, &[]);
    }

    let mut body = vec![0x03, 0x03];
    body.extend_from_slice(&[0x77; 32]);
    body.push(u8::try_from(options.session_id.len()).unwrap());
    body.extend_from_slice(options.session_id);
    body.extend_from_slice(&options.cipher_suite.to_be_bytes());
    body.push(0x00);
    body.extend_from_slice(&u16::try_from(extensions.len()).unwrap().to_be_bytes());
    body.extend_from_slice(&extensions);
    transcript::encode_message(SERVER_HELLO, &body).unwrap()
}

fn encrypted_extensions(raw_public_key: bool) -> Vec<u8> {
    let mut extensions = Vec::new();
    if raw_public_key {
        push_extension(
            &mut extensions,
            CLIENT_CERTIFICATE_TYPE_TYPE,
            &[tls_pok::RAW_PUBLIC_KEY],
        );
    }
    let mut body = u16::try_from(extensions.len())
        .unwrap()
        .to_be_bytes()
        .to_vec();
    body.extend_from_slice(&extensions);
    transcript::encode_message(ENCRYPTED_EXTENSIONS, &body).unwrap()
}

fn certificate_request_message() -> Vec<u8> {
    let extensions = [0x00, 0x0d, 0x00, 0x06, 0x00, 0x04, 0x04, 0x03, 0x08, 0x04];
    let mut body = vec![0x00];
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);
    transcript::encode_message(CERTIFICATE_REQUEST, &body).unwrap()
}

fn raw_public_key_body(spki: &[u8]) -> Vec<u8> {
    let mut entry = u24(spki.len()).unwrap().to_vec();
    entry.extend_from_slice(spki);
    entry.extend_from_slice(&[0x00, 0x00]);
    let mut body = vec![0x00];
    body.extend_from_slice(&u24(entry.len()).unwrap());
    body.extend_from_slice(&entry);
    body
}

fn certificate_message(spki: &[u8]) -> Vec<u8> {
    transcript::encode_message(CERTIFICATE, &raw_public_key_body(spki)).unwrap()
}

fn signature(key: &[u8; 32], content: &[u8]) -> Vec<u8> {
    let signing_key: p256::ecdsa::SigningKey = secret(key).into();
    let signed: p256::ecdsa::Signature = signing_key.sign(content);
    signed.to_der().as_bytes().to_vec()
}

fn certificate_verify_message(client: &ClientHandshake, signer: &[u8; 32]) -> Vec<u8> {
    let content = certificate_verify::signed_content(
        CertificateVerifySender::Server,
        &client.transcript.hash(),
    );
    let der = signature(signer, &content);
    let mut body = SignatureScheme::ECDSA_SECP256R1_SHA256
        .0
        .to_be_bytes()
        .to_vec();
    body.extend_from_slice(&u16::try_from(der.len()).unwrap().to_be_bytes());
    body.extend_from_slice(&der);
    transcript::encode_message(CERTIFICATE_VERIFY, &body).unwrap()
}

fn finished_message(client: &ClientHandshake, corrupt: bool) -> Vec<u8> {
    let handshake = client.handshake_secrets().unwrap();
    let key = key_schedule::finished_key(&handshake.server_traffic[..]).unwrap();
    let mut verify_data = key_schedule::finished_verify_data(&key[..], &client.transcript.hash())
        .unwrap()
        .to_vec();
    if corrupt {
        verify_data[0] ^= 0x01;
    }
    transcript::encode_message(FINISHED, &verify_data).unwrap()
}

fn advance_to_client_certificate(fx: &Fixture, client: &mut ClientHandshake) {
    client
        .receive_server_hello(&server_hello(fx, ServerHelloOptions::default()))
        .unwrap();
    client
        .receive_encrypted_extensions(&encrypted_extensions(true))
        .unwrap();
    client
        .receive_certificate_request(&certificate_request_message())
        .unwrap();
    client
        .receive_certificate(&certificate_message(&fx.server_spki))
        .unwrap();
    let verify = certificate_verify_message(client, &fx.server_bsk);
    client.receive_certificate_verify(&verify).unwrap();
    let finished = finished_message(client, false);
    client.receive_finished(&finished).unwrap();
}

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
        Err(Error::ServerHello(server_hello::Error::InvalidNegotiation))
    ));
    client
        .receive_server_hello(&server_hello(&fx, ServerHelloOptions::default()))
        .expect("valid ServerHello still accepted after rejected ones");
    assert_eq!(
        client.receive_encrypted_extensions(&encrypted_extensions(false)),
        Err(Error::Negotiation)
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

#[test]
fn rejects_wrong_client_signature_and_runs_to_completion() {
    let fx = fixture();
    let mut client = client(&fx);
    advance_to_client_certificate(&fx, &mut client);
    client.client_certificate().unwrap();
    let content = client.client_certificate_verify_content().unwrap();
    assert_eq!(
        client.client_certificate_verify(&signature(&[0x77; 32], &content)),
        Err(Error::Signature)
    );
    assert_eq!(
        client.client_certificate_verify(&[0x30, 0x00]),
        Err(Error::Signature)
    );
    let der = signature(&fx.client_bsk, &content);
    client.client_certificate_verify(&der).unwrap();
    assert_eq!(
        client.client_certificate_verify(&der),
        Err(Error::UnexpectedMessage)
    );
    client.client_finished().unwrap();
    assert_eq!(client.client_finished(), Err(Error::UnexpectedMessage));
    assert_eq!(
        client.client_certificate_verify_content(),
        Err(Error::UnexpectedMessage)
    );
}

#[test]
fn rejects_invalid_construction_inputs() {
    let fx = fixture();
    let identity = tls_pok::imported_identity(&fx.client_spki).unwrap();
    for (suite, share, spki, psk) in [
        (
            0x1302,
            fx.client_share.as_slice(),
            fx.client_spki.as_slice(),
            fx.imported_psk.as_slice(),
        ),
        (
            AES_128_GCM_SHA256,
            &fx.server_share,
            fx.client_spki.as_slice(),
            fx.imported_psk.as_slice(),
        ),
        (
            AES_128_GCM_SHA256,
            fx.client_share.as_slice(),
            &fx.server_spki,
            fx.imported_psk.as_slice(),
        ),
        (
            AES_128_GCM_SHA256,
            fx.client_share.as_slice(),
            fx.client_spki.as_slice(),
            &[0x00; 16],
        ),
    ] {
        assert!(
            ClientHandshake::new(
                ClientHandshakeParams {
                    random: [0x01; 32],
                    legacy_session_id: SESSION_ID,
                    cipher_suite: suite,
                    ecdhe_secret: &fx.client_ecdhe,
                    key_share: share,
                    client_spki: spki,
                    imported_identity: &identity,
                    imported_psk: psk,
                },
                &fx.server_spki,
            )
            .is_err()
        );
    }
    assert!(
        ClientHandshake::new(
            ClientHandshakeParams {
                random: [0x01; 32],
                legacy_session_id: SESSION_ID,
                cipher_suite: AES_128_GCM_SHA256,
                ecdhe_secret: &fx.client_ecdhe,
                key_share: &fx.client_share,
                client_spki: &fx.client_spki,
                imported_identity: &identity,
                imported_psk: &fx.imported_psk,
            },
            b"not a P-256 SPKI",
        )
        .is_err()
    );
}

#[test]
fn debug_output_redacts_secret_material() {
    let fx = fixture();
    let mut client = client(&fx);
    advance_to_client_certificate(&fx, &mut client);
    client.client_certificate().unwrap();
    let content = client.client_certificate_verify_content().unwrap();
    let der = signature(&fx.client_bsk, &content);
    client.client_certificate_verify(&der).unwrap();
    client.client_finished().unwrap();

    let params = ClientHandshakeParams {
        random: [0x5a; 32],
        legacy_session_id: SESSION_ID,
        cipher_suite: AES_128_GCM_SHA256,
        ecdhe_secret: &fx.client_ecdhe,
        key_share: &fx.client_share,
        client_spki: &fx.client_spki,
        imported_identity: &fx.identity,
        imported_psk: &fx.imported_psk,
    };
    let params_debug = format!("{params:?}");
    assert!(!params_debug.contains(&hex::encode(fx.client_ecdhe)));
    assert!(!params_debug.contains(&hex::encode(&fx.imported_psk[..])));
    let debug = format!("{client:?}");
    let secrets = client.application_secrets().unwrap();
    assert!(!debug.contains(&hex::encode(&fx.imported_psk[..])));
    assert!(!debug.contains(&hex::encode(&secrets.client[..])));
    assert!(!debug.contains(&hex::encode(&secrets.server[..])));
    assert_eq!(
        format!("{secrets:?}"),
        "ApplicationSecrets { client: [redacted], server: [redacted] }"
    );
}
