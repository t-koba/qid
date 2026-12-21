use super::*;
use crate::tls13::external_psk::{import_external_psk, parse_empty_extension};
use crate::tls13::psk_extension::parse_extension;
use crate::tls13::tls_pok;
use crate::tls13::transcript::split_message;

// RFC 9966 Appendix A, prime256v1 BSK SubjectPublicKeyInfo.
const BSK_SPKI: &str = "3039301306072a8648ce3d020106082a8648ce3d0301070322000232f2f2a0eca48fcb052714a865fcda7ee544bccfa43580b1a440ba2884cb6fd8";
const ENCODED_IDENTITY: &str = "002005dfa52e583f11176d61a71fcc37e1d4b8dd2f4f905894077585e84bb2434a400009746c7331332d62736b03040001";

fn fixture() -> (Vec<u8>, ImportedIdentity) {
    let spki = hex::decode(BSK_SPKI).unwrap();
    let identity = tls_pok::imported_identity(&spki).unwrap();
    (spki, identity)
}

fn params<'a>(identity: &'a ImportedIdentity, psk: &'a [u8]) -> ClientHelloParams<'a> {
    ClientHelloParams {
        random: [0x42; 32],
        legacy_session_id: b"",
        cipher_suite: 0x1301,
        key_share_group: 0x001d,
        key_exchange: &[0x11; 32],
        imported_identity: identity,
        imported_psk: psk,
    }
}

fn body(message: &[u8]) -> &[u8] {
    let (msg, rest) = split_message(message).unwrap();
    assert!(rest.is_empty());
    assert_eq!(msg.msg_type, CLIENT_HELLO);
    msg.body
}

fn extension_types(body: &[u8]) -> Vec<u16> {
    // legacy_version + random + session_id + cipher_suites + compression_methods.
    let mut reader = &body[41..];
    let len = usize::from(u16::from_be_bytes([reader[0], reader[1]]));
    reader = &reader[2..];
    let mut ext = &reader[..len];
    let mut types = Vec::new();
    while !ext.is_empty() {
        assert!(ext.len() >= 4);
        types.push(u16::from_be_bytes([ext[0], ext[1]]));
        let body_len = usize::from(u16::from_be_bytes([ext[2], ext[3]]));
        ext = &ext[4 + body_len..];
    }
    types
}

#[test]
fn builds_certificate_external_psk_client_hello() {
    let (spki, identity) = fixture();
    let psk = import_external_psk(&spki, &identity).unwrap();
    let message = build_cert_with_extern_psk(&params(&identity, &psk)).unwrap();
    let body = body(&message);

    assert_eq!(&body[..2], &LEGACY_VERSION.to_be_bytes());
    assert_eq!(&body[2..34], &[0x42; 32]);
    assert_eq!(body[34], 0);
    assert_eq!(&body[35..39], &[0x00, 0x02, 0x13, 0x01]);
    assert_eq!(&body[39..41], &[0x01, 0x00]);
    assert_eq!(
        extension_types(body),
        vec![
            SUPPORTED_VERSIONS_TYPE,
            SUPPORTED_GROUPS_TYPE,
            SIGNATURE_ALGORITHMS_TYPE,
            PSK_KEY_EXCHANGE_MODES_TYPE,
            KEY_SHARE_TYPE,
            CERT_WITH_EXTERN_PSK_TYPE,
            CLIENT_CERTIFICATE_TYPE_TYPE,
            SERVER_CERTIFICATE_TYPE_TYPE,
            PRE_SHARED_KEY_TYPE,
        ]
    );

    let ext_bytes = &body[43..];
    assert_eq!(
        extension_body(ext_bytes, SUPPORTED_VERSIONS_TYPE),
        Some(&[0x02, 0x03, 0x04][..])
    );
    let mut expected_key_share = vec![0x00, 0x24, 0x00, 0x1d, 0x00, 0x20];
    expected_key_share.extend_from_slice(&[0x11; 32]);
    assert_eq!(
        extension_body(ext_bytes, KEY_SHARE_TYPE),
        Some(expected_key_share.as_slice())
    );
    let offered = parse_psk_extension(ext_bytes);
    assert_eq!(
        offered.identities[0].identity,
        hex::decode(ENCODED_IDENTITY).unwrap()
    );
    assert_eq!(offered.identities[0].obfuscated_ticket_age, 0);
    let binder = &offered.binders[0];
    assert_eq!(binder.len(), BINDER_LEN);

    let binder_offset = body.len() - BINDER_LEN;
    assert_eq!(&body[binder_offset..], binder.as_slice());
    let transcript_end = binder_offset - BINDER_FRAMING_LEN;
    // The three bytes after the identities field frame the binder; they
    // are sent on the wire but are not hashed as part of its transcript.
    assert_eq!(
        &body[transcript_end..binder_offset],
        &[0x00, (BINDER_LEN + 1) as u8, BINDER_LEN as u8]
    );
    let len = u32::try_from(body.len()).unwrap().to_be_bytes();
    assert_eq!(&message[..4], &[0x01, len[1], len[2], len[3]]);
    let framed_prefix = message[..4 + transcript_end].to_vec();
    let headerless_prefix = &body[..transcript_end];
    assert_ne!(framed_prefix, headerless_prefix);
    let expected = imported_psk_binder(&psk, &framed_prefix).unwrap();
    assert_eq!(binder.as_slice(), &expected[..]);
    assert_ne!(
        *binder,
        *imported_psk_binder(&psk, &message[..4 + binder_offset]).unwrap()
    );

    let cert_ext = extension_body(ext_bytes, CERT_WITH_EXTERN_PSK_TYPE).unwrap();
    assert!(cert_ext.is_empty());
    assert_eq!(parse_empty_extension(cert_ext), Ok(()));
}

fn extension_body(extensions: &[u8], wanted: u16) -> Option<&[u8]> {
    let mut reader = extensions;
    while reader.len() >= 4 {
        let kind = u16::from_be_bytes([reader[0], reader[1]]);
        let len = usize::from(u16::from_be_bytes([reader[2], reader[3]]));
        if reader.len() < 4 + len {
            return None;
        }
        if kind == wanted {
            return Some(&reader[4..4 + len]);
        }
        reader = &reader[4 + len..];
    }
    None
}

fn parse_psk_extension(extensions: &[u8]) -> OfferedPsks {
    let body = extension_body(extensions, PRE_SHARED_KEY_TYPE).unwrap();
    let mut wire = vec![0x00, 0x29];
    wire.extend_from_slice(&(body.len() as u16).to_be_bytes());
    wire.extend_from_slice(body);
    parse_extension(&wire).unwrap()
}

#[test]
fn signature_algorithms_use_byte_length_framing() {
    let (spki, identity) = fixture();
    let psk = import_external_psk(&spki, &identity).unwrap();
    let message = build_cert_with_extern_psk(&params(&identity, &psk)).unwrap();
    let body = body(&message);
    let offered = extension_body(&body[43..], SIGNATURE_ALGORITHMS_TYPE)
        .expect("signature algorithms extension");
    // RFC 8446 4.2.3: 0x0006 counts the six scheme bytes, not three schemes.
    assert_eq!(offered, &[0x00, 0x06, 0x04, 0x03, 0x08, 0x04, 0x08, 0x07]);

    let mut request = vec![0x00];
    request.extend_from_slice(&((offered.len() + 4) as u16).to_be_bytes());
    request.extend_from_slice(&SIGNATURE_ALGORITHMS_TYPE.to_be_bytes());
    request.extend_from_slice(&(offered.len() as u16).to_be_bytes());
    request.extend_from_slice(offered);
    crate::tls13::certificate_request::parse(&request)
        .expect("the ClientHello's own schemes are a valid CertificateRequest");
}

#[test]
fn binder_depends_on_identity_and_transcript() {
    let (spki, identity) = fixture();
    let psk = import_external_psk(&spki, &identity).unwrap();
    let base = build_cert_with_extern_psk(&params(&identity, &psk)).unwrap();
    let mut other = params(&identity, &psk);
    other.random[0] ^= 1;
    assert_ne!(base, build_cert_with_extern_psk(&other).unwrap());

    let other_identity = ImportedIdentity::new(vec![0x33; 32], CONTEXT.to_vec()).unwrap();
    let other_psk = import_external_psk(&spki, &other_identity).unwrap();
    assert_ne!(
        base,
        build_cert_with_extern_psk(&params(&other_identity, &other_psk)).unwrap()
    );
}

#[test]
fn rejects_invalid_inputs() {
    let (spki, identity) = fixture();
    let psk = import_external_psk(&spki, &identity).unwrap();
    let bad_identity = ImportedIdentity::new(
        identity.external_identity.clone(),
        b"wrong-context".to_vec(),
    )
    .unwrap();
    assert_eq!(
        build_cert_with_extern_psk(&params(&bad_identity, &psk)).unwrap_err(),
        Error::InvalidTlsPokIdentity
    );

    let mut p = params(&identity, &psk);
    p.legacy_session_id = &[0; 33];
    assert_eq!(
        build_cert_with_extern_psk(&p).unwrap_err(),
        Error::InvalidSessionId
    );

    let mut p = params(&identity, &psk);
    p.cipher_suite = 0x002f;
    assert_eq!(
        build_cert_with_extern_psk(&p).unwrap_err(),
        Error::InvalidCipherSuite
    );

    let mut p = params(&identity, &psk);
    p.key_exchange = b"";
    assert_eq!(
        build_cert_with_extern_psk(&p).unwrap_err(),
        Error::InvalidKeyShare
    );
}
