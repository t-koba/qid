use super::*;
use crate::tls12::{
    CERTIFICATE_STATUS, HandshakeMessage, build_certificate_status_multi, ecdh_pre_master,
    ems_session_hash, key_block, master_secret, verify_data,
};
use p256::elliptic_curve::sec1::ToSec1Point;
use sha2::{Digest, Sha256};

const CLIENT_SCALAR: [u8; 32] = [0x33; 32];
const SERVER_SCALAR: [u8; 32] = [0x11; 32];
const SIGNING_SCALAR: [u8; 32] = [0x22; 32];
const CLIENT_RANDOM: [u8; 32] = [0xA1; 32];
const SERVER_RANDOM: [u8; 32] = [0xB2; 32];
const CERT: &[u8] = &[0x30, 0x00];
const CERT2: &[u8] = &[0x30, 0x06, 0x02, 0x01, 0x02, 0x02, 0x01, 0x03];
// Hand-written test bytes, not real OCSP responses.
const STAPLE_A: &[u8] = &[0x30, 0x03, 0x02, 0x01, 0x01];
const STAPLE_B: &[u8] = &[0x30, 0x03, 0x02, 0x01, 0x02];
// RFC 6961 §2.2: extension 0x0011, length 9; list_len=7, status_type=2,
// request_len=4, empty ResponderID list and empty Extensions.
const V2_MULTI_BLOCK: &[u8] = &[
    0x00, 0x11, 0x00, 0x09, 0x00, 0x07, 0x02, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00,
];
// Legacy status_request(5) with status_type ocsp(1), offered on its own.
const LEGACY_STATUS_BLOCK: &[u8] = &[0x00, 0x05, 0x00, 0x01, 0x01];

struct Fixture {
    client_secret: SecretKey,
    server_secret: SecretKey,
    signing_key: SigningKey,
    client_random: [u8; 32],
}

impl Fixture {
    fn new() -> Self {
        Self {
            client_secret: SecretKey::from_slice(&CLIENT_SCALAR).expect("client scalar"),
            server_secret: SecretKey::from_slice(&SERVER_SCALAR).expect("server scalar"),
            signing_key: SigningKey::from_slice(&SIGNING_SCALAR).expect("signing scalar"),
            client_random: CLIENT_RANDOM,
        }
    }

    fn hello(&self, ems: bool) -> Vec<u8> {
        self.hello_with_extensions(ems, &[])
    }

    fn hello_with_extensions(&self, ems: bool, extra: &[u8]) -> Vec<u8> {
        let mut extensions = Vec::new();
        if ems {
            extensions.extend_from_slice(&0x0017u16.to_be_bytes());
            extensions.extend_from_slice(&0u16.to_be_bytes());
        }
        extensions.extend_from_slice(extra);
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&self.client_random);
        body.push(0);
        body.extend_from_slice(&2u16.to_be_bytes());
        body.extend_from_slice(&0xC02Bu16.to_be_bytes());
        body.extend_from_slice(&[1, 0]);
        body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        body.extend_from_slice(&extensions);
        let mut message = vec![CLIENT_HELLO, 0, 0, 0];
        message[1..4].copy_from_slice(&(body.len() as u32).to_be_bytes()[1..4]);
        message.extend_from_slice(&body);
        message
    }

    fn cke(&self) -> Vec<u8> {
        let point = self.client_secret.public_key().to_sec1_point(false);
        let mut body = vec![65];
        body.extend_from_slice(point.as_bytes());
        wrap_handshake_message(CLIENT_KEY_EXCHANGE, &body).expect("frame CKE")
    }

    fn config(&self) -> ServerHandshakeConfig<'_> {
        ServerHandshakeConfig {
            certificates: &[CERT],
            ocsp_responses: &[],
            signing_key: &self.signing_key,
            ecdhe_secret: &self.server_secret,
            server_random: SERVER_RANDOM,
        }
    }
}

/// Reconstruct the client script from the server's actual first flight,
/// including the freshly signed ServerKeyExchange and transcript.
struct Script {
    cke: Vec<u8>,
    finished: Vec<u8>,
    protector: RecordProtector,
    expected_server_finished: Vec<u8>,
    keys: KeyBlock,
}

impl Script {
    fn new(fixture: &Fixture, hello: &[u8], first_flight: &[u8], ems: bool) -> Self {
        let messages = reassemble(first_flight);
        let types = messages.iter().map(|msg| msg.msg_type).collect::<Vec<_>>();
        assert!(
            types == vec![2, 11, 12, 14] || types == vec![2, 11, CERTIFICATE_STATUS, 12, 14],
            "unexpected first-flight message types: {types:?}"
        );
        let params = messages
            .iter()
            .find(|msg| msg.msg_type == 12)
            .expect("ServerKeyExchange")
            .body
            .as_slice();
        assert_eq!(&params[..4], &[0x03, 0x00, 0x17, 65]);
        let pre_master =
            ecdh_pre_master(&fixture.client_secret, &params[4..69]).expect("client ECDHE");
        let mut transcript = hello.to_vec();
        for msg in &messages {
            transcript.extend_from_slice(
                &wrap_handshake_message(msg.msg_type, &msg.body).expect("frame flight message"),
            );
        }
        let cke = fixture.cke();
        let ems_seed = if ems {
            Some(ems_session_hash(
                &[transcript.as_slice(), cke.as_slice()].concat(),
            ))
        } else {
            None
        };
        let master = master_secret(
            &pre_master,
            &fixture.client_random,
            &SERVER_RANDOM,
            ems_seed.as_ref(),
        );
        let client_digest: [u8; 32] = Sha256::new_with_prefix(&transcript)
            .chain_update(&cke)
            .finalize()
            .into();
        let verify = verify_data(&master, &client_digest, b"client finished");
        let finished = wrap_handshake_message(FINISHED, &verify).expect("frame Finished");

        let mut server_digest = Sha256::new();
        server_digest.update(&transcript);
        server_digest.update(&cke);
        server_digest.update(&finished);
        let digest: [u8; 32] = server_digest.finalize().into();
        let expected_server_finished =
            wrap_handshake_message(FINISHED, &verify_data(&master, &digest, b"server finished"))
                .expect("frame server Finished");

        let keys = key_block(&master, &SERVER_RANDOM, &fixture.client_random);
        let client_keys = KeyBlock {
            client_write_key: keys.server_write_key,
            client_write_iv: keys.server_write_iv,
            server_write_key: keys.client_write_key,
            server_write_iv: keys.client_write_iv,
        };
        Self {
            cke,
            finished,
            protector: RecordProtector::new(&client_keys),
            expected_server_finished,
            keys,
        }
    }

    fn protected_finished(&mut self) -> Vec<u8> {
        self.protector
            .protect(HANDSHAKE, &self.finished)
            .expect("protect client Finished")
    }
}

fn reassemble(records: &[u8]) -> Vec<HandshakeMessage> {
    let mut reassembler = HandshakeReassembler::new();
    let messages = reassembler
        .push_records(records)
        .expect("reassemble flight");
    reassembler.finish().expect("complete messages");
    messages
}

fn open_server_finished(script: &mut Script, wire: &[u8]) -> Vec<u8> {
    assert!(
        wire.starts_with(&CCS_RECORD),
        "server CCS must be plaintext"
    );
    let (content_type, plaintext) = script
        .protector
        .open(&wire[CCS_RECORD.len()..])
        .expect("open server Finished");
    assert_eq!(content_type, HANDSHAKE);
    plaintext
}

#[test]
fn complete_roundtrip_transitions_and_emits_expected_records() {
    for ems in [true, false] {
        let fixture = Fixture::new();
        let hello = fixture.hello(ems);
        let mut server = ServerHandshake::new(fixture.config());
        assert_eq!(server.state(), &ServerHandshakeState::ExpectingClientHello);

        let first = server
            .push(&plaintext_record(HANDSHAKE, &hello).expect("hello record"))
            .expect("server accepts ClientHello");
        assert_eq!(server.state(), &ServerHandshakeState::ExpectingClientCcs);
        assert!(!server.selected_ocsp_multi());
        assert!(server.key_block().is_none());

        let mut script = Script::new(&fixture, &hello, &first, ems);
        let mut wire = plaintext_record(HANDSHAKE, &script.cke).expect("CKE record");
        wire.extend_from_slice(&CCS_RECORD);
        wire.extend_from_slice(&script.protected_finished());
        let second = server.push(&wire).expect("server completes handshake");

        assert_eq!(server.state(), &ServerHandshakeState::Complete);
        assert_eq!(
            open_server_finished(&mut script, &second),
            script.expected_server_finished
        );
        let keys = server.key_block().expect("key block after completion");
        assert_eq!(keys.client_write_key, script.keys.client_write_key);
        assert_eq!(keys.server_write_iv, script.keys.server_write_iv);
        assert!(
            server
                .push(b"unexpected post-handshake bytes")
                .expect("post-handshake noop")
                .is_empty()
        );
    }
}

#[test]
fn fragmented_client_hello_is_buffered_across_records() {
    let fixture = Fixture::new();
    let hello = fixture.hello(true);
    let mut server = ServerHandshake::new(fixture.config());
    let half = hello.len() / 2;
    let mut record = plaintext_record(HANDSHAKE, &hello[..half]).expect("first fragment");
    record
        .extend_from_slice(&plaintext_record(HANDSHAKE, &hello[half..]).expect("second fragment"));
    assert!(
        server
            .push(&record[..3])
            .expect("partial header")
            .is_empty()
    );
    assert_eq!(server.state(), &ServerHandshakeState::ExpectingClientHello);
    assert!(
        server
            .push(&record[3..10])
            .expect("partial fragment")
            .is_empty()
    );
    assert_eq!(server.state(), &ServerHandshakeState::ExpectingClientHello);
    let first = server.push(&record[10..]).expect("complete hello");
    assert_eq!(server.state(), &ServerHandshakeState::ExpectingClientCcs);
    assert_eq!(reassemble(&first).len(), 4);
}

#[test]
fn ccs_is_required_before_the_protected_finished() {
    let fixture = Fixture::new();
    let hello = fixture.hello(true);
    let mut server = ServerHandshake::new(fixture.config());
    let first = server
        .push(&plaintext_record(HANDSHAKE, &hello).expect("hello record"))
        .expect("first flight");
    let mut script = Script::new(&fixture, &hello, &first, true);

    let mut wire = plaintext_record(HANDSHAKE, &script.cke).expect("CKE record");
    wire.extend_from_slice(&script.protected_finished());
    assert_eq!(
        server.push(&wire).err(),
        Some(Tls12Error::UnexpectedContentType),
        "a protected record is not a CCS"
    );
    assert_eq!(server.state(), &ServerHandshakeState::ExpectingClientCcs);

    let second = server.push(&CCS_RECORD).expect("CCS accepted");
    assert!(second.is_empty());
    assert_eq!(
        server.state(),
        &ServerHandshakeState::ExpectingClientFinished
    );
    // A second CCS is never accepted.
    assert_eq!(
        server.push(&CCS_RECORD).err(),
        Some(Tls12Error::UnexpectedContentType)
    );
}

#[test]
fn tampered_finished_is_rejected_without_advancing_the_sequence() {
    let fixture = Fixture::new();
    let hello = fixture.hello(true);
    let mut server = ServerHandshake::new(fixture.config());
    let first = server
        .push(&plaintext_record(HANDSHAKE, &hello).expect("hello record"))
        .expect("first flight");
    let mut script = Script::new(&fixture, &hello, &first, true);

    let mut cke_and_ccs = plaintext_record(HANDSHAKE, &script.cke).expect("CKE record");
    cke_and_ccs.extend_from_slice(&CCS_RECORD);
    server.push(&cke_and_ccs).expect("CKE and CCS");

    let mut bad = script.protected_finished();
    *bad.last_mut().expect("tag byte") ^= 1;
    assert_eq!(
        server.push(&bad).err(),
        Some(Tls12Error::AuthenticationFailed)
    );
    assert_eq!(
        server.state(),
        &ServerHandshakeState::ExpectingClientFinished
    );

    // A rejected record leaves the server's read sequence at zero. The
    // client-side test protector is rewound so its retry also uses seq 0.
    script.protector.reset_write_sequence();
    let done = server
        .push(&script.protected_finished())
        .expect("genuine Finished after failed record");
    assert_eq!(server.state(), &ServerHandshakeState::Complete);
    assert_eq!(
        open_server_finished(&mut script, &done),
        script.expected_server_finished
    );
}

// Self-consistency fixture: this drives the qid driver with a hand-built
// v2 client. It is a byte-level oracle, not independent-implementation
// evidence; the planned Bouncy Castle peer must still pass in CI.
#[test]
fn synthetic_v2_client_completes_handshake_with_two_distinct_staples() {
    let fixture = Fixture::new();
    let hello = fixture.hello_with_extensions(true, V2_MULTI_BLOCK);
    let certificates: &[&[u8]] = &[CERT, CERT2];
    let responses: &[OcspResponse<'_>] =
        &[OcspResponse::Der(STAPLE_A), OcspResponse::Der(STAPLE_B)];
    let mut server = ServerHandshake::new(ServerHandshakeConfig {
        certificates,
        ocsp_responses: responses,
        signing_key: &fixture.signing_key,
        ecdhe_secret: &fixture.server_secret,
        server_random: SERVER_RANDOM,
    });

    let first = server
        .push(&plaintext_record(HANDSHAKE, &hello).expect("v2 ClientHello record"))
        .expect("server accepts v2 ClientHello");
    assert_eq!(server.state(), &ServerHandshakeState::ExpectingClientCcs);
    assert!(server.selected_ocsp_multi());

    let messages = reassemble(&first);
    assert_eq!(
        messages.iter().map(|msg| msg.msg_type).collect::<Vec<_>>(),
        vec![2, 11, CERTIFICATE_STATUS, 12, 14]
    );
    assert!(
        messages[0]
            .body
            .windows(4)
            .any(|window| window == [0x00, 0x11, 0x00, 0x00]),
        "usable ocsp_multi must be acknowledged with empty extension 17"
    );
    let expected_status =
        build_certificate_status_multi(2, responses).expect("build two-response CertificateStatus");
    assert_eq!(&messages[2].body, &expected_status);
    assert_ne!(STAPLE_A, STAPLE_B, "the two staples must be distinct");
    let first_at = expected_status
        .windows(STAPLE_A.len())
        .position(|window| window == STAPLE_A)
        .expect("first staple appears");
    let second_at = expected_status
        .windows(STAPLE_B.len())
        .position(|window| window == STAPLE_B)
        .expect("second staple appears");
    assert!(
        first_at < second_at,
        "staples must follow certificate order"
    );

    let mut script = Script::new(&fixture, &hello, &first, true);
    let mut wire = plaintext_record(HANDSHAKE, &script.cke).expect("CKE record");
    wire.extend_from_slice(&CCS_RECORD);
    wire.extend_from_slice(&script.protected_finished());
    let second = server.push(&wire).expect("v2 handshake completes");
    assert_eq!(server.state(), &ServerHandshakeState::Complete);
    assert_eq!(
        open_server_finished(&mut script, &second),
        script.expected_server_finished
    );
}

#[test]
fn legacy_status_request_only_client_gets_no_status_acknowledgement() {
    let fixture = Fixture::new();
    let hello = fixture.hello_with_extensions(true, LEGACY_STATUS_BLOCK);
    let mut server = ServerHandshake::new(fixture.config());

    let first = server
        .push(&plaintext_record(HANDSHAKE, &hello).expect("legacy ClientHello record"))
        .expect("server accepts legacy ClientHello");
    assert!(!server.selected_ocsp_multi());
    let messages = reassemble(&first);
    assert_eq!(
        messages.iter().map(|msg| msg.msg_type).collect::<Vec<_>>(),
        vec![2, 11, 12, 14]
    );
    assert!(
        !messages[0]
            .body
            .windows(4)
            .any(|window| window == [0x00, 0x11, 0x00, 0x00]),
        "legacy status_request must never be acknowledged as v2"
    );

    let mut script = Script::new(&fixture, &hello, &first, true);
    let mut wire = plaintext_record(HANDSHAKE, &script.cke).expect("CKE record");
    wire.extend_from_slice(&CCS_RECORD);
    wire.extend_from_slice(&script.protected_finished());
    let second = server.push(&wire).expect("legacy-only handshake completes");
    assert_eq!(server.state(), &ServerHandshakeState::Complete);
    assert_eq!(
        open_server_finished(&mut script, &second),
        script.expected_server_finished
    );
}

#[test]
fn plaintext_record_enforces_protocol_bounds() {
    assert_eq!(
        plaintext_record(HANDSHAKE, &[]).err(),
        Some(Tls12Error::EmptyFragment)
    );
    assert_eq!(
        plaintext_record(CHANGE_CIPHER_SPEC, &[]).err(),
        Some(Tls12Error::EmptyFragment)
    );
    assert_eq!(
        plaintext_record(HANDSHAKE, &[0; MAX_RECORD_FRAGMENT + 1]).err(),
        Some(Tls12Error::RecordTooLarge)
    );
    assert_eq!(
        plaintext_record(0x99, &[1]).err(),
        Some(Tls12Error::UnexpectedContentType)
    );
    let record = plaintext_record(HANDSHAKE, &[1, 2, 3]).expect("valid record");
    assert_eq!(&record[..5], &[0x16, 0x03, 0x03, 0x00, 0x03]);
}
