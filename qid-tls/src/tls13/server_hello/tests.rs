use super::*;
use crate::test_support::extension;

// RFC 8448 §3 ServerHello body: 90-byte message minus its four-byte header.
const RFC8448_BODY: &str = concat!(
    "0303a6af06a4121860dc5e6e60249cd34c95930c8ac5cb1434dac155772ed3e26928",
    "00130100002e00330024001d0020c9828876112095fe66762bdbf7c672e156d6cc253b833df1dd69b1b04e751f0f",
    "002b00020304"
);
const KEY_EXCHANGE: &str = "c9828876112095fe66762bdbf7c672e156d6cc253b833df1dd69b1b04e751f0f";
const KEY_SHARE_BODY: &str =
    "001d0020c9828876112095fe66762bdbf7c672e156d6cc253b833df1dd69b1b04e751f0f";
// legacy_version, random, session id, cipher suite and compression method.
const FIXED_HEADER_LEN: usize = 2 + RANDOM_LEN + 1 + 2 + 1;

fn rfc8448_body() -> Vec<u8> {
    hex::decode(RFC8448_BODY).unwrap()
}

fn body_with_extensions(extensions: &[u8]) -> Vec<u8> {
    let mut body = rfc8448_body()[..FIXED_HEADER_LEN].to_vec();
    body.extend_from_slice(&u16::try_from(extensions.len()).unwrap().to_be_bytes());
    body.extend_from_slice(extensions);
    body
}

fn extensions(parts: &[Vec<u8>]) -> Vec<u8> {
    parts.iter().flatten().copied().collect()
}

fn supported_versions() -> Vec<u8> {
    extension(SUPPORTED_VERSIONS_TYPE, &[0x03, 0x04])
}

#[test]
fn parses_rfc8448_server_hello() {
    let body = rfc8448_body();
    assert_eq!(body.len(), 86);
    let (hello, negotiated) = parse(&body).unwrap();

    assert_eq!(hello.legacy_version, 0x0303);
    assert_eq!(hello.random.len(), 32);
    assert!(hello.legacy_session_id_echo.is_empty());
    assert_eq!(hello.cipher_suite, 0x1301);
    assert_eq!(hello.legacy_compression_method, 0);
    assert_eq!(hello.extensions.len(), 46);
    let key_share = negotiated.key_share.unwrap();
    assert_eq!(key_share.group, 0x001d);
    assert_eq!(key_share.key_exchange, hex::decode(KEY_EXCHANGE).unwrap());
    assert_eq!(negotiated.selected_psk, None);
    assert!(!negotiated.cert_with_extern_psk);
    assert!(!negotiated.early_data);
}

#[test]
fn accepts_certificate_with_external_psk_negotiation() {
    let parts = [
        supported_versions(),
        extension(KEY_SHARE_TYPE, &hex::decode(KEY_SHARE_BODY).unwrap()),
        extension(PRE_SHARED_KEY_TYPE, &[0x00, 0x07]),
        extension(CERT_WITH_EXTERN_PSK_TYPE, &[]),
    ];
    let body = body_with_extensions(&extensions(&parts));
    let (hello, negotiated) = parse(&body).unwrap();

    assert_eq!(hello.legacy_version, 0x0303);
    assert_eq!(hello.cipher_suite, 0x1301);
    assert_eq!(negotiated.selected_psk, Some(7));
    let key_share = negotiated.key_share.unwrap();
    assert_eq!(key_share.group, 0x001d);
    assert_eq!(key_share.key_exchange, hex::decode(KEY_EXCHANGE).unwrap());
    assert!(negotiated.cert_with_extern_psk);
    assert!(!negotiated.early_data);
}

#[test]
fn validates_certificate_with_external_psk_companions() {
    let key_share = extension(KEY_SHARE_TYPE, &hex::decode(KEY_SHARE_BODY).unwrap());
    let psk = extension(PRE_SHARED_KEY_TYPE, &[0x00, 0x07]);
    let cert = extension(CERT_WITH_EXTERN_PSK_TYPE, &[]);
    let early_data = extension(EARLY_DATA_TYPE, &[]);
    let version = supported_versions();
    for parts in [
        vec![version.clone(), key_share.clone(), cert.clone()],
        vec![version.clone(), psk.clone(), cert.clone()],
        vec![
            version,
            key_share.clone(),
            psk.clone(),
            early_data,
            cert.clone(),
        ],
    ] {
        let body = body_with_extensions(&extensions(&parts));
        assert_eq!(parse(&body).unwrap_err(), Error::InvalidNegotiation);
    }
}

#[test]
fn rejects_malformed_extensions() {
    let key_share = extension(KEY_SHARE_TYPE, &hex::decode(KEY_SHARE_BODY).unwrap());
    let psk = extension(PRE_SHARED_KEY_TYPE, &[0x00, 0x07]);
    let cert = extension(CERT_WITH_EXTERN_PSK_TYPE, &[]);
    let nonempty_cert = extension(CERT_WITH_EXTERN_PSK_TYPE, &[0x00]);
    let version = supported_versions();
    let duplicate = extensions(&[
        version.clone(),
        key_share.clone(),
        psk.clone(),
        cert.clone(),
        cert,
    ]);

    let nonempty_cert_body = body_with_extensions(&extensions(&[
        version.clone(),
        key_share,
        psk.clone(),
        nonempty_cert,
    ]));
    assert_eq!(
        parse(&nonempty_cert_body).unwrap_err(),
        Error::MalformedExtensions
    );
    assert_eq!(
        parse(&body_with_extensions(&duplicate)).unwrap_err(),
        Error::DuplicateExtension
    );

    let rfc = rfc8448_body();
    // The declared extensions length outlives the truncated body.
    assert_eq!(
        parse(&rfc[..FIXED_HEADER_LEN + 1]).unwrap_err(),
        Error::TruncatedBody
    );
    let mut trailing = rfc;
    trailing.push(0);
    assert_eq!(parse(&trailing).unwrap_err(), Error::TrailingBytes);

    let bad_key_share = extension(KEY_SHARE_TYPE, &[0x00, 0x1d, 0x00, 0x20, 0x00]);
    assert_eq!(
        parse(&body_with_extensions(&extensions(&[
            version.clone(),
            bad_key_share
        ])))
        .unwrap_err(),
        Error::InvalidKeyShare
    );
    let empty_key_share = extension(KEY_SHARE_TYPE, &[0x00, 0x1d, 0x00, 0x00]);
    assert_eq!(
        parse(&body_with_extensions(&extensions(&[
            version.clone(),
            empty_key_share
        ])))
        .unwrap_err(),
        Error::InvalidKeyShare
    );
    assert_eq!(
        parse(&body_with_extensions(&[])).unwrap_err(),
        Error::MalformedExtensions
    );
    assert_eq!(
        parse(&body_with_extensions(&extensions(&[
            extension(KEY_SHARE_TYPE, &hex::decode(KEY_SHARE_BODY).unwrap()),
            psk
        ])))
        .unwrap_err(),
        Error::InvalidSupportedVersions
    );
    let tls12 = extension(SUPPORTED_VERSIONS_TYPE, &[0x03, 0x03]);
    let version_list = extension(SUPPORTED_VERSIONS_TYPE, &[0x02, 0x00, 0x03, 0x04]);
    assert_eq!(
        parse(&body_with_extensions(&tls12)).unwrap_err(),
        Error::InvalidSupportedVersions
    );
    assert_eq!(
        parse(&body_with_extensions(&version_list)).unwrap_err(),
        Error::InvalidSupportedVersions
    );
}

#[test]
fn rejects_invalid_legacy_fields_and_selected_identity() {
    let mut body = rfc8448_body();
    body[1] = 0x01;
    assert_eq!(parse(&body).unwrap_err(), Error::InvalidLegacyFields);

    let mut body = rfc8448_body();
    body[FIXED_HEADER_LEN - 1] = 1;
    assert_eq!(parse(&body).unwrap_err(), Error::InvalidLegacyFields);

    let body = body_with_extensions(&extensions(&[
        extension(PRE_SHARED_KEY_TYPE, &[0x00]),
        supported_versions(),
    ]));
    assert_eq!(parse(&body).unwrap_err(), Error::InvalidSelectedIdentity);

    for (length, accepted) in [(32, true), (33, false), (255, false)] {
        let mut session = rfc8448_body()[..FIXED_HEADER_LEN - 1 - 2 - 1].to_vec();
        session.push(u8::try_from(length).unwrap());
        session.extend(vec![0; length]);
        session.extend_from_slice(&rfc8448_body()[FIXED_HEADER_LEN - 3..]);
        let result = parse(&session);
        assert_eq!(result.is_ok(), accepted, "session id length {length}");
        if !accepted {
            assert_eq!(result.unwrap_err(), Error::InvalidLegacyFields);
        }
    }
}
