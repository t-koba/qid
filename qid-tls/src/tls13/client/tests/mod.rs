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

mod client_auth;
mod construction;
mod debug;
mod handshake;
mod message_flow;
mod server_hello;
