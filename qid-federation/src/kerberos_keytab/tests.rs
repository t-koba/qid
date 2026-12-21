use super::{KeytabError, parse_keytab};
use krb5::{
    Keytab,
    acceptor::{EncType, ServiceKey},
};
use qid_core::config::DEFAULT_KERBEROS_KEYTAB_MAX_BYTES;

const TEST_KEY: [u8; 16] = [0x5a; 16];

fn valid_keytab() -> Vec<u8> {
    let mut keytab = Keytab::new();
    keytab.add(ServiceKey::new(
        "HTTP/acceptor.qid.test",
        "QID.MIT.TEST",
        5,
        EncType::AES128CtsHmacSha196,
        TEST_KEY.to_vec(),
    ));
    keytab.to_bytes()
}

fn enctype_offset(bytes: &[u8]) -> Option<usize> {
    let mut offset = 6usize;
    let component_count = usize::from(u16::from_be_bytes([
        *bytes.get(offset)?,
        *bytes.get(offset + 1)?,
    ]));
    offset = offset.checked_add(2)?;
    let realm_len = usize::from(u16::from_be_bytes([
        *bytes.get(offset)?,
        *bytes.get(offset + 1)?,
    ]));
    offset = offset.checked_add(2)?.checked_add(realm_len)?;
    for _ in 0..component_count {
        let component_len = usize::from(u16::from_be_bytes([
            *bytes.get(offset)?,
            *bytes.get(offset + 1)?,
        ]));
        offset = offset.checked_add(2)?.checked_add(component_len)?;
    }
    offset.checked_add(8 + 1)
}

#[test]
fn parses_valid_entries_and_skips_a_bounded_hole() {
    let valid = valid_keytab();
    let parsed = parse_keytab(&valid, DEFAULT_KERBEROS_KEYTAB_MAX_BYTES)
        .unwrap_or_else(|_| panic!("valid fixture rejected"));
    assert_eq!(parsed.keys().len(), 1);
    let key = &parsed.keys()[0];
    assert_eq!(key.principal, "HTTP/acceptor.qid.test");
    assert_eq!(key.realm, "QID.MIT.TEST");
    assert_eq!(key.kvno, 5);
    assert_eq!(key.enctype.rfc_number(), 17);
    assert_eq!(key.key(), TEST_KEY);

    let mut with_hole = vec![0x05, 0x02, 0xff, 0xff, 0xff, 0xff, 0xaa];
    with_hole.extend_from_slice(&valid[2..]);
    let parsed = parse_keytab(&with_hole, DEFAULT_KERBEROS_KEYTAB_MAX_BYTES)
        .unwrap_or_else(|_| panic!("valid hole rejected"));
    assert_eq!(parsed.keys().len(), 1);
}

#[test]
fn rejects_truncation_overflow_and_malformed_entries() {
    let valid = valid_keytab();
    for end in 0..valid.len() {
        assert!(
            parse_keytab(&valid[..end], DEFAULT_KERBEROS_KEYTAB_MAX_BYTES).is_err(),
            "accepted truncated length {end}"
        );
    }

    let mut min_hole = vec![0x05, 0x02];
    min_hole.extend_from_slice(&i32::MIN.to_be_bytes());
    assert!(parse_keytab(&min_hole, DEFAULT_KERBEROS_KEYTAB_MAX_BYTES).is_err());

    let mut oversized_record = vec![0x05, 0x02];
    oversized_record.extend_from_slice(&i32::MAX.to_be_bytes());
    assert!(parse_keytab(&oversized_record, DEFAULT_KERBEROS_KEYTAB_MAX_BYTES).is_err());

    let mut empty_record = vec![0x05, 0x02, 0, 0, 0, 0];
    assert!(parse_keytab(&empty_record, DEFAULT_KERBEROS_KEYTAB_MAX_BYTES).is_err());
    empty_record[5] = 1;
    assert!(parse_keytab(&empty_record, DEFAULT_KERBEROS_KEYTAB_MAX_BYTES).is_err());

    assert!(parse_keytab(&[0x05, 0x02], DEFAULT_KERBEROS_KEYTAB_MAX_BYTES).is_err());

    let mut bad_version = valid.clone();
    bad_version[1] = 1;
    assert!(parse_keytab(&bad_version, DEFAULT_KERBEROS_KEYTAB_MAX_BYTES).is_err());

    let mut bad_utf8 = valid.clone();
    bad_utf8[10] = 0xff;
    assert!(parse_keytab(&bad_utf8, DEFAULT_KERBEROS_KEYTAB_MAX_BYTES).is_err());

    let mut unknown_enctype = valid.clone();
    let enctype = enctype_offset(&unknown_enctype)
        .unwrap_or_else(|| panic!("test keytab has no enctype field"));
    unknown_enctype[enctype..enctype + 2].copy_from_slice(&999u16.to_be_bytes());
    assert!(parse_keytab(&unknown_enctype, DEFAULT_KERBEROS_KEYTAB_MAX_BYTES).is_err());

    let mut wrong_key_size = valid.clone();
    let enctype = enctype_offset(&wrong_key_size)
        .unwrap_or_else(|| panic!("test keytab has no enctype field"));
    wrong_key_size[enctype + 2..enctype + 4].copy_from_slice(&15u16.to_be_bytes());
    assert!(parse_keytab(&wrong_key_size, DEFAULT_KERBEROS_KEYTAB_MAX_BYTES).is_err());

    let mut trailing_record_byte = valid;
    trailing_record_byte.push(0);
    assert!(parse_keytab(&trailing_record_byte, DEFAULT_KERBEROS_KEYTAB_MAX_BYTES).is_err());
}

#[test]
fn keytab_limit_includes_deleted_records() {
    let mut bytes = valid_keytab();
    let limit = DEFAULT_KERBEROS_KEYTAB_MAX_BYTES;
    let size = limit as usize + 1;
    let hole = (size - bytes.len() - 4) as i32;
    bytes.extend_from_slice(&(-hole).to_be_bytes());
    bytes.resize(size, 0);
    assert!(matches!(
        parse_keytab(&bytes, limit),
        Err(KeytabError::TooLarge)
    ));
    assert!(parse_keytab(&bytes, limit + 1).is_ok());
}

#[test]
fn debug_output_never_contains_key_material() {
    let parsed = parse_keytab(&valid_keytab(), u64::MAX)
        .unwrap_or_else(|_| panic!("valid fixture rejected"));
    let key = &parsed.keys()[0];
    let key_debug = format!("{key:?}");
    let keytab_debug = format!("{parsed:?}");
    let ascii_key = String::from_utf8_lossy(&TEST_KEY);
    assert!(!key_debug.contains(ascii_key.as_ref()), "{key_debug}");
    assert!(!keytab_debug.contains(ascii_key.as_ref()), "{keytab_debug}");
    assert!(!key_debug.contains("5a5a"), "{key_debug}");
    assert!(!keytab_debug.contains("5a5a"), "{keytab_debug}");
    assert!(key_debug.contains("principal"));
    assert!(keytab_debug.contains("StrictKeytab"));
}
