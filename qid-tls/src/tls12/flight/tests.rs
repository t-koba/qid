use super::super::{STATUS_REQUEST, STATUS_REQUEST_V2};
use super::*;
use crate::test_support::extension;
use p256::ecdsa::signature::hazmat::PrehashVerifier;

const CLIENT_RANDOM: [u8; 32] = [0xA1; 32];
const V2_MULTI_DATA: &[u8] = &[0x00, 0x07, 0x02, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00];
const V2_OCSP_DATA: &[u8] = &[0x00, 0x07, 0x01, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00];

fn u24(len: usize) -> [u8; 3] {
    [(len >> 16) as u8, (len >> 8) as u8, len as u8]
}

fn client_message(extensions: &[u8]) -> Vec<u8> {
    let mut body = vec![0x03, 0x03];
    body.extend_from_slice(&CLIENT_RANDOM);
    body.push(0);
    body.extend_from_slice(&2u16.to_be_bytes());
    body.extend_from_slice(&CIPHER_SUITE.to_be_bytes());
    body.extend_from_slice(&[1, 0]);
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(extensions);
    let mut message = vec![1];
    message.extend_from_slice(&u24(body.len()));
    message.extend_from_slice(&body);
    message
}

fn keys() -> (SecretKey, SigningKey) {
    let ecdhe = SecretKey::from_slice(&[0x11; 32]).expect("valid ECDHE scalar");
    let signing = SigningKey::from_bytes(&[0x22; 32].into()).expect("valid signing scalar");
    (ecdhe, signing)
}

fn input<'a>(
    message: &'a [u8],
    ecdhe: &'a SecretKey,
    signing: &'a SigningKey,
    certificates: &'a [&'a [u8]],
    responses: &'a [OcspResponse<'a>],
) -> ServerFirstFlightInput<'a> {
    ServerFirstFlightInput {
        client_hello_message: message,
        server_random: [0xB2; 32],
        certificates,
        ocsp_responses: responses,
        ecdhe_secret: ecdhe,
        signing_key: signing,
    }
}

fn v2_request() -> Vec<u8> {
    extension(STATUS_REQUEST_V2, V2_MULTI_DATA)
}

fn full_profile_extensions() -> Vec<u8> {
    let mut extensions = v2_request();
    extensions.extend_from_slice(&extension(EXT_EXTENDED_MASTER_SECRET, &[]));
    extensions.extend_from_slice(&extension(EXT_RENEGOTIATION_INFO, &[0xDE, 0xAD]));
    extensions.extend_from_slice(&extension(EXT_SUPPORTED_GROUPS, &[0x00, 0x02, 0x00, 0x17]));
    extensions.extend_from_slice(&extension(EXT_EC_POINT_FORMATS, &[0x01, 0x00]));
    extensions.extend_from_slice(&extension(
        EXT_SIGNATURE_ALGORITHMS,
        &[0x00, 0x02, 0x04, 0x03],
    ));
    extensions
}

fn framed(message: &HandshakeMessage) -> Vec<u8> {
    let mut framed = vec![message.msg_type];
    framed.extend_from_slice(&u24(message.body.len()));
    framed.extend_from_slice(&message.body);
    framed
}

fn expected_params(ecdhe: &SecretKey) -> Vec<u8> {
    let point = ecdhe.public_key().to_sec1_point(false);
    let mut params = vec![0x03, 0x00, 0x17, 0x41];
    params.extend_from_slice(point.as_bytes());
    params
}

#[test]
fn happy_path_encodes_ordered_messages_and_verifiable_signature() {
    let (ecdhe, signing) = keys();
    let message = client_message(&full_profile_extensions());
    let cert_a = [0x30, 0x82, 0x01, 0x02];
    let cert_b = [0x30, 0x03, 0x01, 0x02, 0x03];
    let cert_c = [0x30, 0x00];
    let staple_a = [0x01, 0x02, 0x03];
    let staple_b = [0x04, 0x05];
    let certificates: &[&[u8]] = &[&cert_a, &cert_b, &cert_c];
    let responses: &[OcspResponse<'_>] = &[
        OcspResponse::Der(&staple_a),
        OcspResponse::Der(&staple_b),
        OcspResponse::Missing,
    ];
    let flight =
        build_server_first_flight(&input(&message, &ecdhe, &signing, certificates, responses))
            .expect("build first flight");

    assert!(flight.selected_ocsp_multi);
    let types: Vec<u8> = flight.messages.iter().map(|m| m.msg_type).collect();
    assert_eq!(types, [2, 11, 22, 12, 14]);

    let mut expected_extensions = STATUS_REQUEST_V2_ACK.to_vec();
    expected_extensions.extend_from_slice(&extension(EXT_EXTENDED_MASTER_SECRET, &[]));
    expected_extensions.extend_from_slice(&extension(EXT_RENEGOTIATION_INFO, &[0xDE, 0xAD]));
    let mut expected_hello = vec![0x03, 0x03];
    expected_hello.extend_from_slice(&[0xB2; 32]);
    expected_hello.extend_from_slice(&[0x00, 0xC0, 0x2B, 0x00]);
    expected_hello.extend_from_slice(&(expected_extensions.len() as u16).to_be_bytes());
    expected_hello.extend_from_slice(&expected_extensions);
    assert_eq!(flight.messages[0].body, expected_hello);

    let mut expected_certificates = vec![0x00, 0x00, 0x14];
    expected_certificates.extend_from_slice(&[0x00, 0x00, 0x04]);
    expected_certificates.extend_from_slice(&cert_a);
    expected_certificates.extend_from_slice(&[0x00, 0x00, 0x05]);
    expected_certificates.extend_from_slice(&cert_b);
    expected_certificates.extend_from_slice(&[0x00, 0x00, 0x02]);
    expected_certificates.extend_from_slice(&cert_c);
    assert_eq!(flight.messages[1].body, expected_certificates);

    // 3 + 2 = 5 bytes of response data, plus 3 bytes per slot = 14.
    let expected_status = [
        0x02, 0x00, 0x00, 0x0E, 0x00, 0x00, 0x03, 0x01, 0x02, 0x03, 0x00, 0x00, 0x02, 0x04, 0x05,
        0x00, 0x00, 0x00,
    ];
    assert_eq!(flight.messages[2].body, expected_status);

    let params = expected_params(&ecdhe);
    assert_eq!(params[0..4], [0x03, 0x00, 0x17, 0x41]);
    let ske = &flight.messages[3].body;
    assert!(ske.starts_with(&params));
    assert_eq!(ske[params.len()..params.len() + 2], [0x04, 0x03]);
    let sig_len = u16::from_be_bytes([ske[params.len() + 2], ske[params.len() + 3]]) as usize;
    let signature = &ske[params.len() + 4..];
    assert_eq!(signature.len(), sig_len);
    assert!(ske.len() == params.len() + 4 + sig_len);

    let mut preimage = Vec::new();
    preimage.extend_from_slice(&CLIENT_RANDOM);
    preimage.extend_from_slice(&[0xB2; 32]);
    preimage.extend_from_slice(&params);
    let der = p256::ecdsa::DerSignature::from_bytes(signature).expect("DER signature");
    signing
        .verifying_key()
        .verify_prehash(&Sha256::digest(preimage), &der)
        .expect("signature over exact preimage");
    assert_eq!(flight.messages[4].body, Vec::<u8>::new());
}

#[test]
fn no_usable_v2_request_omits_status_and_ack_but_keeps_echoes() {
    let (ecdhe, signing) = keys();
    let mut extensions = extension(STATUS_REQUEST_V2, V2_OCSP_DATA);
    extensions.extend_from_slice(&extension(STATUS_REQUEST, V2_MULTI_DATA));
    extensions.extend_from_slice(&extension(EXT_EXTENDED_MASTER_SECRET, &[]));
    extensions.extend_from_slice(&extension(EXT_RENEGOTIATION_INFO, &[0xDE, 0xAD]));
    let message = client_message(&extensions);
    let cert = [0x30, 0x00];
    let staple = [0x01];
    let certificates: &[&[u8]] = &[&cert];
    let responses: &[OcspResponse<'_>] = &[OcspResponse::Der(&staple)];
    let flight =
        build_server_first_flight(&input(&message, &ecdhe, &signing, certificates, responses))
            .expect("build first flight");

    assert!(!flight.selected_ocsp_multi);
    let types: Vec<u8> = flight.messages.iter().map(|m| m.msg_type).collect();
    assert_eq!(types, [2, 11, 12, 14]);
    let mut expected_extensions = extension(EXT_EXTENDED_MASTER_SECRET, &[]);
    expected_extensions.extend_from_slice(&extension(EXT_RENEGOTIATION_INFO, &[0xDE, 0xAD]));
    assert!(flight.messages[0].body.ends_with(&expected_extensions));
    let ext_len = u16::from_be_bytes([
        flight.messages[0].body[flight.messages[0].body.len() - 2 - expected_extensions.len()],
        flight.messages[0].body[flight.messages[0].body.len() - 1 - expected_extensions.len()],
    ]) as usize;
    assert_eq!(ext_len, expected_extensions.len());
    assert!(
        !flight.messages[0]
            .body
            .windows(4)
            .any(|w| w == STATUS_REQUEST_V2_ACK)
    );
}

#[test]
fn unsupported_and_malformed_client_profiles_are_rejected() {
    let (ecdhe, signing) = keys();
    let cert = [0x30, 0x00];
    let certificates: &[&[u8]] = &[&cert];
    let responses: &[OcspResponse<'_>] = &[];
    let check = |extensions: &[u8]| {
        let message = client_message(extensions);
        build_server_first_flight(&input(&message, &ecdhe, &signing, certificates, responses)).err()
    };

    let mut tls13_suite = Vec::new();
    tls13_suite.extend_from_slice(&extension(STATUS_REQUEST_V2, V2_MULTI_DATA));
    // Replace the fixed suite with 0x1301 by building a custom message.
    let mut message = client_message(&tls13_suite);
    let suite_offset = 4 + 2 + 32 + 1 + 2;
    message[suite_offset..suite_offset + 2].copy_from_slice(&0x1301u16.to_be_bytes());
    assert_eq!(
        build_server_first_flight(&input(&message, &ecdhe, &signing, certificates, responses))
            .err(),
        Some(Tls12Error::UnsupportedCipherSuite)
    );

    message = client_message(&extension(EXT_SUPPORTED_GROUPS, &[0x00, 0x02, 0x00, 0x1D]));
    assert_eq!(
        build_server_first_flight(&input(&message, &ecdhe, &signing, certificates, responses))
            .err(),
        Some(Tls12Error::UnsupportedNamedCurve)
    );
    message = client_message(&extension(EXT_EC_POINT_FORMATS, &[0x01, 0x01]));
    assert_eq!(
        build_server_first_flight(&input(&message, &ecdhe, &signing, certificates, responses))
            .err(),
        Some(Tls12Error::UnsupportedPointFormat)
    );
    message = client_message(&extension(
        EXT_SIGNATURE_ALGORITHMS,
        &[0x00, 0x02, 0x04, 0x01],
    ));
    assert_eq!(
        build_server_first_flight(&input(&message, &ecdhe, &signing, certificates, responses))
            .err(),
        Some(Tls12Error::UnsupportedSignatureScheme)
    );
    message = client_message(&[]);
    message[0] = 2;
    assert_eq!(
        build_server_first_flight(&input(&message, &ecdhe, &signing, certificates, responses))
            .err(),
        Some(Tls12Error::InvalidClientHelloMessage)
    );
    message = client_message(&[]);
    message[3] += 1;
    assert_eq!(
        build_server_first_flight(&input(&message, &ecdhe, &signing, certificates, responses))
            .err(),
        Some(Tls12Error::InvalidClientHelloMessage)
    );
    assert_eq!(
        build_server_first_flight(&input(
            &message[..3],
            &ecdhe,
            &signing,
            certificates,
            responses
        ))
        .err(),
        Some(Tls12Error::InvalidClientHelloMessage)
    );
    message = client_message(&[]);
    message[4..6].copy_from_slice(&[0x03, 0x02]);
    assert_eq!(
        build_server_first_flight(&input(&message, &ecdhe, &signing, certificates, responses))
            .err(),
        Some(Tls12Error::UnsupportedVersion)
    );

    let duplicate = [
        extension(EXT_EXTENDED_MASTER_SECRET, &[]),
        extension(EXT_EXTENDED_MASTER_SECRET, &[]),
    ]
    .concat();
    assert_eq!(check(&duplicate), Some(Tls12Error::DuplicateExtension));
    message = client_message(&[]);
    message[4 + 2 + 32 + 1 + 2 + 2 + 1] = 1;
    assert_eq!(
        build_server_first_flight(&input(&message, &ecdhe, &signing, certificates, responses))
            .err(),
        Some(Tls12Error::UnsupportedCompressionMethod)
    );
    assert_eq!(
        check(&extension(EXT_SUPPORTED_GROUPS, &[0x00, 0x01, 0x17])),
        Some(Tls12Error::InvalidSupportedGroups)
    );
    assert_eq!(
        check(&extension(EXT_EC_POINT_FORMATS, &[0x03, 0x00, 0x01])),
        Some(Tls12Error::InvalidEcPointFormats)
    );
    assert_eq!(
        check(&extension(EXT_SIGNATURE_ALGORITHMS, &[0x00, 0x01, 0x04])),
        Some(Tls12Error::InvalidSignatureAlgorithms)
    );
}

#[test]
fn transcript_hashes_the_exact_client_message_and_emitted_messages() {
    let (ecdhe, signing) = keys();
    let message = client_message(&full_profile_extensions());
    let cert = [0x30, 0x01, 0x00];
    let staple = [0xAA];
    let certificates: &[&[u8]] = &[&cert];
    let responses: &[OcspResponse<'_>] = &[OcspResponse::Der(&staple)];
    let mut first = input(&message, &ecdhe, &signing, certificates, responses);
    let flight = build_server_first_flight(&first).expect("build first flight");
    let repeated =
        build_server_first_flight(&input(&message, &ecdhe, &signing, certificates, responses))
            .expect("build again");
    assert_eq!(flight.transcript_sha256, repeated.transcript_sha256);

    first.server_random[0] ^= 1;
    let changed = build_server_first_flight(&first).expect("build with changed random");
    assert_ne!(flight.transcript_sha256, changed.transcript_sha256);

    let mut joined = message.clone();
    for emitted in &flight.messages {
        joined.extend_from_slice(&framed(emitted));
    }
    assert_eq!(flight.transcript, joined);
    assert_eq!(
        flight.transcript_sha256.as_slice(),
        Sha256::digest(joined).as_slice()
    );
}

#[test]
fn no_available_staple_declines_ocsp_multi_without_failing_handshake() {
    let (ecdhe, signing) = keys();
    let message = client_message(&v2_request());
    let cert = [0x30, 0x00];
    let certificates: &[&[u8]] = &[&cert];
    let empty: &[OcspResponse<'_>] = &[];
    let missing: &[OcspResponse<'_>] = &[OcspResponse::Missing];

    for responses in [empty, missing] {
        let flight =
            build_server_first_flight(&input(&message, &ecdhe, &signing, certificates, responses))
                .expect("a usable request with no staple must not fail the handshake");
        assert!(!flight.selected_ocsp_multi);
        let types: Vec<u8> = flight.messages.iter().map(|m| m.msg_type).collect();
        assert_eq!(types, [2, 11, 12, 14]);
        assert!(
            !flight.messages[0]
                .body
                .windows(4)
                .any(|w| w == STATUS_REQUEST_V2_ACK),
            "ServerHello must not acknowledge ocsp_multi with no staple"
        );
    }
}

#[test]
fn response_count_is_checked_by_the_existing_status_encoder() {
    let (ecdhe, signing) = keys();
    let message = client_message(&v2_request());
    let cert_a = [0x30, 0x00];
    let staple_a = [0x01];
    let staple_b = [0x02];
    let certificates: &[&[u8]] = &[&cert_a];
    let responses: &[OcspResponse<'_>] =
        &[OcspResponse::Der(&staple_a), OcspResponse::Der(&staple_b)];
    assert_eq!(
        build_server_first_flight(&input(&message, &ecdhe, &signing, certificates, responses))
            .err(),
        Some(Tls12Error::TooManyResponses)
    );

    // An empty certificate list is encodable when no status is selected.
    let empty: &[&[u8]] = &[];
    let no_responses: &[OcspResponse<'_>] = &[];
    let flight = build_server_first_flight(&input(
        &client_message(&[]),
        &ecdhe,
        &signing,
        empty,
        no_responses,
    ))
    .expect("empty certificate list");
    assert_eq!(flight.messages[1].body, [0x00, 0x00, 0x00]);

    // A usable request with no available staple declines selection rather
    // than failing the handshake on an empty status message.
    let flight = build_server_first_flight(&input(&message, &ecdhe, &signing, empty, no_responses))
        .expect("no staple declines cleanly");
    assert!(!flight.selected_ocsp_multi);
    let types: Vec<u8> = flight.messages.iter().map(|m| m.msg_type).collect();
    assert_eq!(types, [2, 11, 12, 14]);
}
