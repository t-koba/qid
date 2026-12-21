use super::super::HandshakeMessage;
use super::super::status::wrap_handshake_message;
use super::*;

// Botan tls_prf.vec, citing the IETF TLS test vector: TLS-12-PRF with
// HMAC(SHA-256), a 100-byte output and "test label".
#[test]
fn botan_tls12_prf_known_answer() {
    let secret = hex::decode("9bbe436ba940f017b17652849a71db35").unwrap();
    let salt = hex::decode("a0ba9f936cda311827a6f796ffd5198c").unwrap();
    let expected = hex::decode(
            "e3f229ba727be17b8d122620557cd453c2aab21d07c3d495329b52d4e61edb5a6b301791e90d35c9c9a46b4e14baf9af0fa022f7077def17abfd3797c0564bab4fbc91666e9def9b97fce34f796789baa48082d122ee42c5a72e5a5110fff70187347b66",
        )
        .unwrap();
    assert_eq!(expected.len(), 100);
    let mut out = [0u8; 100];
    tls12_prf(&mut out, &secret, b"test label", &salt);
    assert_eq!(out.as_slice(), expected.as_slice());
}

// RFC 4231 test case 2: HMAC-SHA-256 with a 20-byte 0x0b key.
#[test]
fn hmac_sha256_matches_rfc_4231() {
    let mut mac = HmacSha256::new_from_slice(&[0x0b; 20]).unwrap();
    mac.update(b"Hi There");
    assert_eq!(
        hex::encode(mac.finalize().into_bytes()),
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
    );
}

#[test]
fn master_secret_uses_the_right_seed_and_ems_changes_it() {
    let pms = [0x11; 32];
    let client = [0xA1; 32];
    let server = [0xB2; 32];
    let session_hash = [0xC3; 32];

    let mut seed = Vec::new();
    seed.extend_from_slice(&client);
    seed.extend_from_slice(&server);
    let mut expected = [0u8; 48];
    tls12_prf(&mut expected, &pms, b"master secret", &seed);
    assert_eq!(master_secret(&pms, &client, &server, None), expected);

    let mut ems = [0u8; 48];
    tls12_prf(&mut ems, &pms, b"extended master secret", &session_hash);
    assert_eq!(
        master_secret(&pms, &client, &server, Some(&session_hash)),
        ems
    );
    assert_ne!(ems, expected);
}

#[test]
fn key_block_matches_direct_prf_in_aead_field_order() {
    let master = [0x44; 48];
    let client = [0xA1; 32];
    let server = [0xB2; 32];
    let mut seed = Vec::new();
    seed.extend_from_slice(&server);
    seed.extend_from_slice(&client);
    let mut material = [0u8; 40];
    tls12_prf(&mut material, &master, b"key expansion", &seed);

    let block = key_block(&master, &server, &client);
    assert_eq!(block.client_write_key.as_slice(), &material[..16]);
    assert_eq!(block.server_write_key.as_slice(), &material[16..32]);
    assert_eq!(block.client_write_iv.as_slice(), &material[32..36]);
    assert_eq!(block.server_write_iv.as_slice(), &material[36..40]);
}

#[test]
fn ems_session_hash_hashes_the_supplied_transcript_through_cke() {
    let client_hello = [1u8, 0, 0, 2, 0x03, 0x03];
    let server_hello = HandshakeMessage {
        msg_type: 2,
        body: vec![0x03, 0x03],
    };
    let framed = wrap_handshake_message(server_hello.msg_type, &server_hello.body).unwrap();
    let expected: [u8; 32] =
        Sha256::digest([client_hello.as_slice(), framed.as_slice()].concat()).into();
    assert_eq!(
        ems_session_hash(&[client_hello.as_slice(), framed.as_slice()].concat()).as_slice(),
        expected.as_slice()
    );

    let other = HandshakeMessage {
        msg_type: 12,
        body: vec![0x03, 0x00, 0x17],
    };
    let mut later = framed.clone();
    later.extend_from_slice(&wrap_handshake_message(other.msg_type, &other.body).unwrap());
    assert_ne!(
        ems_session_hash(&[client_hello.as_slice(), later.as_slice()].concat()),
        expected
    );
}
