use super::*;

// RFC 8448 §4 full ClientHello pre_shared_key extension.
const RFC8448_EXTENSION: &str = concat!(
    "002900dd00b800b22c035d829359ee5ff7af4ec900000000262a6494dc486d2c8a34cb33fa90bf1b0",
    "070ad3c498883c9367c09a2be785abc55cd226097a3a982117283f82a03a143efd3ff5dd36d64e861b",
    "e7fd61d2827db279cce145077d454a3664d4e6da4d29ee03725a6a4dafcd0fc67d2aea70529513e3da",
    "2677fa5906c5b3f7d8f92f228bda40dda721470f9fbf297b5aea617646fac5c03272e970727c621a7914",
    "1ef5f7de6505e5bfbc388e93343694093934ae4d357fad6aacb00212",
    "03add4fb2d8fdf822a0ca3cf7678ef5e88dae990141c5924d57bb6fa31b9e5f9d"
);
const RFC8448_BINDER: &str = "3add4fb2d8fdf822a0ca3cf7678ef5e88dae990141c5924d57bb6fa31b9e5f9d";

fn identity_wire(identity: &[u8], age: u32) -> Vec<u8> {
    let mut wire = u16::try_from(identity.len())
        .unwrap()
        .to_be_bytes()
        .to_vec();
    wire.extend_from_slice(identity);
    wire.extend_from_slice(&age.to_be_bytes());
    wire
}

fn binder_wire(len: u8) -> Vec<u8> {
    let mut wire = vec![0xab; usize::from(len) + 1];
    wire[0] = len;
    wire
}

fn frame(identities_wire: &[u8], binders_wire: &[u8]) -> Vec<u8> {
    let mut body = u16::try_from(identities_wire.len())
        .unwrap()
        .to_be_bytes()
        .to_vec();
    body.extend_from_slice(identities_wire);
    body.extend_from_slice(&u16::try_from(binders_wire.len()).unwrap().to_be_bytes());
    body.extend_from_slice(binders_wire);

    let mut wire = PRE_SHARED_KEY_TYPE.to_be_bytes().to_vec();
    wire.extend_from_slice(&u16::try_from(body.len()).unwrap().to_be_bytes());
    wire.extend_from_slice(&body);
    wire
}

fn sample() -> OfferedPsks {
    OfferedPsks {
        identities: vec![PskIdentity {
            identity: vec![1, 2, 3],
            obfuscated_ticket_age: 0x0102_0304,
        }],
        binders: vec![vec![0xab; 32]],
    }
}

#[test]
fn rfc8448_extension_parses_and_reencodes_exactly() {
    let wire = hex::decode(RFC8448_EXTENSION).unwrap();
    assert_eq!(wire.len(), 4 + 221);

    let psks = parse_extension(&wire).unwrap();
    assert_eq!(psks.identities.len(), 1);
    assert_eq!(psks.identities[0].identity.len(), 178);
    assert_eq!(psks.identities[0].obfuscated_ticket_age, 0xfad6_aacb);
    assert_eq!(psks.binders, vec![hex::decode(RFC8448_BINDER).unwrap()]);

    assert_eq!(encode_body(&psks).unwrap(), wire[4..]);
    assert_eq!(encode_extension(&psks).unwrap(), wire);
}

#[test]
fn synthetic_extension_round_trips_through_body_and_extension() {
    let psks = sample();
    let wire = encode_extension(&psks).unwrap();
    assert_eq!(parse_body(&encode_body(&psks).unwrap()).unwrap(), psks);
    assert_eq!(parse_extension(&wire).unwrap(), psks);
    assert_eq!(wire[..2], PRE_SHARED_KEY_TYPE.to_be_bytes());
    assert_eq!(u16::from_be_bytes([wire[2], wire[3]]), 46);
}

#[test]
fn rejects_wrong_extension_type() {
    let mut wire = encode_extension(&sample()).unwrap();
    wire[..2].copy_from_slice(&EARLY_DATA_TYPE.to_be_bytes());
    assert_eq!(
        parse_extension(&wire).unwrap_err(),
        Error::InvalidExtensionType
    );
}

#[test]
fn rejects_truncated_wire_and_body() {
    let wire = encode_extension(&sample()).unwrap();
    assert_eq!(
        parse_extension(&wire[..wire.len() - 1]).unwrap_err(),
        Error::Truncated
    );
    assert_eq!(parse_extension(&[]).unwrap_err(), Error::Truncated);

    let mut short_declared = wire.clone();
    short_declared[3] += 1;
    assert_eq!(
        parse_extension(&short_declared).unwrap_err(),
        Error::Truncated
    );
}

#[test]
fn rejects_trailing_bytes() {
    let mut wire = encode_extension(&sample()).unwrap();
    wire.push(0);
    assert_eq!(parse_extension(&wire).unwrap_err(), Error::TrailingBytes);

    let mut short_declared = encode_extension(&sample()).unwrap();
    short_declared[3] -= 1;
    assert_eq!(
        parse_extension(&short_declared).unwrap_err(),
        Error::TrailingBytes
    );
}

#[test]
fn rejects_empty_identity() {
    let mut psks = sample();
    psks.identities[0].identity.clear();
    assert_eq!(
        encode_body(&psks).unwrap_err(),
        Error::InvalidIdentityLength
    );

    let wire = frame(&identity_wire(&[], 0), &binder_wire(32));
    assert_eq!(
        parse_extension(&wire).unwrap_err(),
        Error::InvalidIdentityLength
    );
}

#[test]
fn rejects_binder_length_31() {
    let mut psks = sample();
    psks.binders[0] = vec![0xab; 31];
    assert_eq!(encode_body(&psks).unwrap_err(), Error::InvalidBinderLength);

    let wire = frame(&identity_wire(&[1, 2, 3], 0), &binder_wire(31));
    assert_eq!(
        parse_extension(&wire).unwrap_err(),
        Error::InvalidBinderLength
    );
}

#[test]
fn rejects_mismatched_identity_and_binder_counts() {
    let mut psks = sample();
    psks.identities.push(PskIdentity {
        identity: vec![4],
        obfuscated_ticket_age: 0,
    });
    assert_eq!(encode_body(&psks).unwrap_err(), Error::BinderCountMismatch);

    let mut identities = identity_wire(&[1, 2, 3], 0);
    identities.extend_from_slice(&identity_wire(&[4], 0));
    let wire = frame(&identities, &binder_wire(32));
    assert_eq!(
        parse_extension(&wire).unwrap_err(),
        Error::BinderCountMismatch
    );
}

#[test]
fn rejects_empty_and_inexact_vectors() {
    assert_eq!(
        encode_body(&OfferedPsks {
            identities: vec![],
            binders: vec![]
        })
        .unwrap_err(),
        Error::EmptyIdentities
    );
    let mut no_binders = sample();
    no_binders.binders.clear();
    assert_eq!(encode_body(&no_binders).unwrap_err(), Error::EmptyBinders);

    let wire = frame(&[], &binder_wire(32));
    assert_eq!(parse_extension(&wire).unwrap_err(), Error::EmptyIdentities);
    let wire = frame(&identity_wire(&[1], 0), &[]);
    assert_eq!(parse_extension(&wire).unwrap_err(), Error::EmptyBinders);

    let mut body = encode_body(&sample()).unwrap();
    body[1] -= 1;
    let mut wire = PRE_SHARED_KEY_TYPE.to_be_bytes().to_vec();
    wire.extend_from_slice(&u16::try_from(body.len()).unwrap().to_be_bytes());
    wire.extend_from_slice(&body);
    assert_eq!(parse_extension(&wire).unwrap_err(), Error::Truncated);

    let mut identities = identity_wire(&[1], 0);
    identities.push(0);
    let wire = frame(&identities, &binder_wire(32));
    assert_eq!(parse_extension(&wire).unwrap_err(), Error::Truncated);
}

#[test]
fn selected_identity_is_exactly_two_bytes() {
    assert_eq!(encode_selected_identity(0x0102), [0x01, 0x02]);
    assert_eq!(parse_selected_identity(&[0x01, 0x02]).unwrap(), 0x0102);
    assert_eq!(
        parse_selected_identity(&[0x01]).unwrap_err(),
        Error::InvalidSelectedIdentity
    );
    assert_eq!(
        parse_selected_identity(&[0x01, 0x02, 0x03]).unwrap_err(),
        Error::InvalidSelectedIdentity
    );
}

#[test]
fn companion_extensions_follow_rfc9973_policy() {
    let rfc8448_with_cert = [
        SUPPORTED_GROUPS_TYPE,
        KEY_SHARE_TYPE,
        PSK_KEY_EXCHANGE_MODES_TYPE,
        CERT_WITH_EXTERN_PSK_TYPE,
        PRE_SHARED_KEY_TYPE,
    ];
    assert_eq!(
        validate_client_hello_companion_extensions(&rfc8448_with_cert),
        Ok(())
    );
    assert_eq!(
        validate_client_hello_companion_extensions(&[
            SUPPORTED_GROUPS_TYPE,
            PSK_KEY_EXCHANGE_MODES_TYPE,
            CERT_WITH_EXTERN_PSK_TYPE,
            PRE_SHARED_KEY_TYPE,
        ]),
        Err(Error::MissingCompanionExtension)
    );
    assert_eq!(
        validate_client_hello_companion_extensions(&[
            SUPPORTED_GROUPS_TYPE,
            KEY_SHARE_TYPE,
            PSK_KEY_EXCHANGE_MODES_TYPE,
            CERT_WITH_EXTERN_PSK_TYPE,
            EARLY_DATA_TYPE,
            PRE_SHARED_KEY_TYPE,
        ]),
        Err(Error::EarlyDataConflict)
    );
    assert_eq!(
        validate_client_hello_companion_extensions(&[
            SUPPORTED_GROUPS_TYPE,
            KEY_SHARE_TYPE,
            PSK_KEY_EXCHANGE_MODES_TYPE,
            PRE_SHARED_KEY_TYPE,
            CERT_WITH_EXTERN_PSK_TYPE,
        ]),
        Err(Error::PreSharedKeyNotLast)
    );
    assert_eq!(
        validate_client_hello_companion_extensions(&[
            SUPPORTED_GROUPS_TYPE,
            KEY_SHARE_TYPE,
            PSK_KEY_EXCHANGE_MODES_TYPE,
            CERT_WITH_EXTERN_PSK_TYPE,
            PRE_SHARED_KEY_TYPE,
            PRE_SHARED_KEY_TYPE,
        ]),
        Err(Error::DuplicatePreSharedKey)
    );
    assert_eq!(validate_client_hello_companion_extensions(&[]), Ok(()));
}
