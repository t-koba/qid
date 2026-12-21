use super::*;
use crate::test_support::extension;

fn body(parts: &[Vec<u8>]) -> Vec<u8> {
    let extensions: Vec<u8> = parts.iter().flatten().copied().collect();
    let mut wire = (extensions.len() as u16).to_be_bytes().to_vec();
    wire.extend(extensions);
    wire
}

fn params(offered: &[u16], cert: bool) -> ParseParams<'_> {
    ParseParams {
        offered_extensions: offered,
        cert_with_extern_psk: cert,
    }
}

#[test]
fn accepts_empty_and_offered_extensions() {
    assert!(parse(&body(&[]), params(&[], false)).unwrap().is_empty());
    let wire = body(&[
        extension(0x000a, &[0x00, 0x02, 0x00, 0x1d]),
        extension(0x0010, &[0x00, 0x03, b'h', b'2', b'3']),
    ]);
    let parsed = parse(&wire, params(&[0x000a, 0x0010], false)).unwrap();
    assert_eq!(parsed.len(), 2);
    assert_eq!(parsed[0].kind, 0x000a);
    assert_eq!(parsed[1].body, &[0x00, 0x03, b'h', b'2', b'3']);
}

#[test]
fn rejects_certificate_psk_and_other_ch_sh_only_extensions() {
    let wire = body(&[extension(CERT_WITH_EXTERN_PSK_TYPE, &[])]);
    assert_eq!(
        parse(&wire, params(&[CERT_WITH_EXTERN_PSK_TYPE], true)).unwrap_err(),
        Error::ForbiddenExtension
    );
    for kind in [
        PRE_SHARED_KEY_TYPE,
        SUPPORTED_VERSIONS_TYPE,
        KEY_SHARE_TYPE,
        PSK_KEY_EXCHANGE_MODES_TYPE,
        COOKIE_TYPE,
    ] {
        let wire = body(&[extension(kind, &[])]);
        assert_eq!(
            parse(&wire, params(&[kind], false)).unwrap_err(),
            Error::ForbiddenExtension
        );
    }
}

#[test]
fn accepts_raw_public_key_certificate_type_response() {
    let response = extension(CLIENT_CERTIFICATE_TYPE_TYPE, &[RAW_PUBLIC_KEY]);
    let wire = body(&[response]);
    let parsed = parse(&wire, params(&[CLIENT_CERTIFICATE_TYPE_TYPE], true)).unwrap();
    assert_eq!(parsed[0].kind, CLIENT_CERTIFICATE_TYPE_TYPE);
    assert_eq!(parsed[0].body, &[RAW_PUBLIC_KEY]);

    let wrong = extension(CLIENT_CERTIFICATE_TYPE_TYPE, &[0x01]);
    assert_eq!(
        parse(
            &body(&[wrong]),
            params(&[CLIENT_CERTIFICATE_TYPE_TYPE], true)
        )
        .unwrap_err(),
        Error::Malformed
    );
}

#[test]
fn rejects_conflicting_and_unrequested_responses() {
    let early = extension(EARLY_DATA_TYPE, &[]);
    assert_eq!(
        parse(
            &body(std::slice::from_ref(&early)),
            params(&[EARLY_DATA_TYPE], true)
        )
        .unwrap_err(),
        Error::EarlyDataWithCertificatePsk
    );
    assert_eq!(
        parse(
            &body(&[extension(EARLY_DATA_TYPE, &[0x00])]),
            params(&[EARLY_DATA_TYPE], false)
        )
        .unwrap_err(),
        Error::Malformed
    );
    assert_eq!(
        parse(&body(&[early]), params(&[], false)).unwrap_err(),
        Error::UnrequestedExtension
    );
}

#[test]
fn rejects_duplicates_and_bad_framing() {
    let alpn = extension(0x0010, &[]);
    assert_eq!(
        parse(&body(&[alpn.clone(), alpn]), params(&[0x0010], false)).unwrap_err(),
        Error::DuplicateExtension
    );
    assert_eq!(
        parse(&[], params(&[], false)).unwrap_err(),
        Error::Malformed
    );
    let mut wrong_len = body(&[extension(0x0010, &[])]);
    wrong_len[1] += 1;
    assert_eq!(
        parse(&wrong_len, params(&[0x0010], false)).unwrap_err(),
        Error::Malformed
    );
    let mut trailing = body(&[extension(0x0010, &[])]);
    trailing.push(0);
    assert_eq!(
        parse(&trailing, params(&[0x0010], false)).unwrap_err(),
        Error::Malformed
    );
    let short = vec![0x00, 0x04, 0x00, 0x10];
    assert_eq!(
        parse(&short, params(&[0x0010], false)).unwrap_err(),
        Error::Malformed
    );
}
