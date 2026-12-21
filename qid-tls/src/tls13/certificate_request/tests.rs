use super::*;

fn body(context: &[u8], extensions: &[u8]) -> Vec<u8> {
    let mut out = vec![context.len() as u8];
    out.extend_from_slice(context);
    out.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    out.extend_from_slice(extensions);
    out
}

fn signature_algorithms() -> Vec<u8> {
    // Extension length 6: a two-byte byte-length prefix (4) and two schemes.
    vec![0x00, 0x0d, 0x00, 0x06, 0x00, 0x04, 0x04, 0x03, 0x08, 0x04]
}

#[test]
fn accepts_standard_signature_scheme_lists() {
    let single = [0x00, 0x0d, 0x00, 0x04, 0x00, 0x02, 0x04, 0x03];
    let single_body = body(&[], &single);
    let request = parse(&single_body).expect("single ECDSA scheme");
    assert_eq!(request.extensions.len(), 1);

    let two_body = body(&[], &signature_algorithms());
    let request = parse(&two_body).expect("two schemes");
    assert_eq!(request.extensions.len(), 1);
}

#[test]
fn rejects_mismatched_signature_scheme_lengths() {
    let odd = [0x00, 0x0d, 0x00, 0x06, 0x00, 0x03, 0x04, 0x03, 0x08, 0x04];
    assert_eq!(
        parse(&body(&[], &odd)).unwrap_err(),
        Error::UnsupportedSignatureScheme(vec![0x0403])
    );
}

#[test]
fn parses_tls13_certificate_request() {
    let mut extensions = signature_algorithms();
    extensions.extend_from_slice(&[0x00, 0x2f, 0x00, 0x00]);
    let bytes = body(b"req", &extensions);
    let request = parse(&bytes).unwrap();
    assert_eq!(request.certificate_request_context, b"req");
    assert_eq!(request.extensions.len(), 2);
    assert_eq!(request.extensions[0].kind, SIGNATURE_ALGORITHMS);
    assert_eq!(request.extensions[1].kind, 0x002f);
}

#[test]
fn rejects_malformed_requests() {
    assert_eq!(parse(&[]).unwrap_err(), Error::Truncated);
    let valid = signature_algorithms();
    let mut trailing = body(&[], &valid);
    trailing.push(0);
    assert_eq!(parse(&trailing).unwrap_err(), Error::TrailingBytes);
    assert_eq!(
        parse(&body(&[], &[])).unwrap_err(),
        Error::MalformedExtensions
    );
    assert_eq!(
        parse(&body(&[], &[0x00, 0x2f, 0x00, 0x00])).unwrap_err(),
        Error::MissingSignatureAlgorithms
    );
    let mut duplicate = signature_algorithms();
    duplicate.extend_from_slice(&signature_algorithms());
    assert_eq!(
        parse(&body(&[], &duplicate)).unwrap_err(),
        Error::DuplicateExtension
    );
    let mut wrong = signature_algorithms();
    wrong[6] = 0x08;
    wrong[7] = 0x04;
    assert_eq!(
        parse(&body(&[], &wrong)).unwrap_err(),
        Error::UnsupportedSignatureScheme(vec![0x0804, 0x0804])
    );
}
