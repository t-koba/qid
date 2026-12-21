use super::*;

// Independently computed with OpenSSL EVP_aes_128_gcm in a disposable
// experiment: key 000102..0f, fixed IV 00010203, explicit nonce
// 0405060708090a0b, AAD 00000000000000001603030010. The AEAD bytes below
// are the EVP ciphertext and tag. The supplied vector's header printed a
// length of 0x0018 (`16030300180405060708090a0b876ca7c26719f4504ed466823fa97b04
// eb28201d21b37a0b8a70ecd5e9d9dc07`); RFC 5246 §6.2.3.3 counts
// nonce(8)+ciphertext(16)+tag(16) in TLSCiphertext.length, so the wire
// value is 0x0028. All AEAD bytes match the EVP result exactly.
const KAT_KEY: [u8; 16] = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
];
const KAT_IV: [u8; 4] = [0x00, 0x01, 0x02, 0x03];
const KAT_NONCE: [u8; 8] = [0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b];
const KAT_PLAINTEXT: &[u8] = &[
    0x14, 0x00, 0x00, 0x0c, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
];
const KAT_RECORD: &[u8] = &[
    0x16, 0x03, 0x03, 0x00, 0x28, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x87, 0x6c, 0xa7,
    0xc2, 0x67, 0x19, 0xf4, 0x50, 0x4e, 0xd4, 0x66, 0x82, 0x3f, 0xa9, 0x7b, 0x04, 0xeb, 0x28, 0x20,
    0x1d, 0x21, 0xb3, 0x7a, 0x0b, 0x8a, 0x70, 0xec, 0xd5, 0xe9, 0xd9, 0xdc, 0x07,
];

fn kat_protector() -> RecordProtector {
    let block = KeyBlock {
        client_write_key: KAT_KEY,
        server_write_key: KAT_KEY,
        client_write_iv: KAT_IV,
        server_write_iv: KAT_IV,
    };
    RecordProtector::new(&block)
}

// Two protectors with distinct keys, one per endpoint. `new` is server-side,
// so the client swaps read/write fields in its key block.
fn paired_protectors() -> (RecordProtector, RecordProtector) {
    let client_key = [0xA1; 16];
    let server_key = [0xB2; 16];
    let client_iv = [0xC1, 0xC2, 0xC3, 0xC4];
    let server_iv = [0xD1, 0xD2, 0xD3, 0xD4];
    let server = KeyBlock {
        client_write_key: client_key,
        client_write_iv: client_iv,
        server_write_key: server_key,
        server_write_iv: server_iv,
    };
    let client = KeyBlock {
        client_write_key: server_key,
        client_write_iv: server_iv,
        server_write_key: client_key,
        server_write_iv: client_iv,
    };
    (RecordProtector::new(&client), RecordProtector::new(&server))
}

#[test]
fn openssl_evp_known_answer_protects_and_opens_exact_bytes() {
    let mut protector = kat_protector();
    assert_eq!(
        protector
            .protect_with_nonce(HANDSHAKE, KAT_PLAINTEXT, &KAT_NONCE)
            .expect("KAT protection"),
        KAT_RECORD
    );
    let mut opener = kat_protector();
    assert_eq!(
        opener.open(KAT_RECORD).expect("KAT open"),
        (HANDSHAKE, KAT_PLAINTEXT.to_vec())
    );
}

#[test]
fn roundtrip_keeps_outer_type_for_all_protected_types_and_sequences() {
    let (mut sender, mut receiver) = paired_protectors();
    let mut expected_sequence = 0u64;
    for _ in 0..6 {
        for (content_type, plaintext) in [
            (HANDSHAKE, b"finished".as_slice()),
            (ALERT, b"\x02\x28".as_slice()),
            (APPLICATION_DATA, b"payload".as_slice()),
        ] {
            let record = sender.protect(content_type, plaintext).expect("protect");
            assert_eq!(record[0], content_type, "outer type must be unchanged");
            assert_eq!(&record[1..3], &RECORD_VERSION);
            assert_eq!(
                receiver.open(&record).expect("open"),
                (content_type, plaintext.to_vec())
            );
        }
        expected_sequence += 3;
        assert_eq!(receiver.read_sequence, Some(expected_sequence));
        assert_eq!(sender.write_sequence, Some(expected_sequence));
    }
}

#[test]
fn protect_uses_write_sequence_as_explicit_nonce() {
    let (mut sender, _) = paired_protectors();
    for expected in 0..2u64 {
        let record = sender
            .protect(APPLICATION_DATA, b"payload")
            .expect("protect");
        assert_eq!(
            &record[HEADER_LEN..HEADER_LEN + EXPLICIT_NONCE_LEN],
            &expected.to_be_bytes(),
            "explicit nonce must be the big-endian write sequence"
        );
    }
}

#[test]
fn tampered_ciphertext_tag_type_version_and_length_fail_closed() {
    let mut cases = Vec::new();
    let mut ciphertext = kat_protector()
        .protect_with_nonce(HANDSHAKE, KAT_PLAINTEXT, &KAT_NONCE)
        .expect("valid record");
    ciphertext[13] ^= 1;
    cases.push((ciphertext, Tls12Error::AuthenticationFailed));

    let mut tag = kat_protector()
        .protect_with_nonce(HANDSHAKE, KAT_PLAINTEXT, &KAT_NONCE)
        .expect("valid record");
    let last = tag.len() - 1;
    tag[last] ^= 1;
    cases.push((tag, Tls12Error::AuthenticationFailed));

    let mut inner_type = kat_protector()
        .protect_with_nonce(HANDSHAKE, KAT_PLAINTEXT, &KAT_NONCE)
        .expect("valid record");
    inner_type[0] = ALERT;
    cases.push((inner_type, Tls12Error::AuthenticationFailed));

    let mut version = kat_protector()
        .protect_with_nonce(HANDSHAKE, KAT_PLAINTEXT, &KAT_NONCE)
        .expect("valid record");
    version[1] = 0x02;
    cases.push((version, Tls12Error::InvalidRecordVersion));

    let mut length = kat_protector()
        .protect_with_nonce(HANDSHAKE, KAT_PLAINTEXT, &KAT_NONCE)
        .expect("valid record");
    length[3] += 1;
    cases.push((length, Tls12Error::InvalidCiphertext));

    let mut truncated = kat_protector()
        .protect_with_nonce(HANDSHAKE, KAT_PLAINTEXT, &KAT_NONCE)
        .expect("valid record");
    truncated.truncate(truncated.len() - 1);
    cases.push((truncated, Tls12Error::InvalidCiphertext));

    for (record, expected) in cases {
        assert_eq!(
            kat_protector().open(&record).err(),
            Some(expected),
            "{record:?}"
        );
    }
}

#[test]
fn sequence_is_bound_to_aad_and_replay_or_swap_fails() {
    let (mut sender, mut receiver) = paired_protectors();
    let first = sender.protect(HANDSHAKE, b"first").expect("first");
    let second = sender.protect(HANDSHAKE, b"second").expect("second");
    assert_eq!(
        receiver.open(&second).err(),
        Some(Tls12Error::AuthenticationFailed)
    );
    assert_eq!(
        receiver.open(&first).expect("first after rejected second"),
        (HANDSHAKE, b"first".to_vec())
    );
    assert_eq!(
        receiver.open(&first).err(),
        Some(Tls12Error::AuthenticationFailed),
        "replay at the next sequence must fail"
    );
    assert_eq!(
        receiver.open(&second).expect("second"),
        (HANDSHAKE, b"second".to_vec())
    );
}

#[test]
fn repeated_explicit_nonce_changes_ciphertext_only_with_sequence() {
    let mut sender = kat_protector();
    let first = sender
        .protect_with_nonce(HANDSHAKE, KAT_PLAINTEXT, &KAT_NONCE)
        .expect("first");
    let second = sender
        .protect_with_nonce(HANDSHAKE, KAT_PLAINTEXT, &KAT_NONCE)
        .expect("second");
    assert_eq!(&first[..HEADER_LEN + EXPLICIT_NONCE_LEN], &second[..13]);
    assert_ne!(&first[13..], &second[13..]);

    let mut receiver = kat_protector();
    assert_eq!(
        receiver.open(&first).expect("first"),
        (HANDSHAKE, KAT_PLAINTEXT.to_vec())
    );
    assert_eq!(
        receiver.open(&second).expect("second"),
        (HANDSHAKE, KAT_PLAINTEXT.to_vec())
    );
}

#[test]
fn resetting_sequences_installs_a_new_epoch() {
    let (mut sender, mut receiver) = paired_protectors();
    let old = sender.protect(APPLICATION_DATA, b"old").expect("old");
    assert!(receiver.open(&old).is_ok());

    sender.reset_write_sequence();
    receiver.reset_read_sequence();
    let fresh = sender.protect(APPLICATION_DATA, b"fresh").expect("fresh");
    assert_eq!(
        receiver.open(&fresh).expect("fresh after reset"),
        (APPLICATION_DATA, b"fresh".to_vec())
    );
    assert_eq!(
        receiver.open(&fresh).err(),
        Some(Tls12Error::AuthenticationFailed)
    );
}

#[test]
fn sequence_exhaustion_is_terminal() {
    let (mut sender, mut receiver) = paired_protectors();
    sender.write_sequence = Some(u64::MAX - 1);
    receiver.read_sequence = Some(u64::MAX - 1);
    let last = sender.protect(ALERT, b"\x01\x00").expect("last sequence");
    assert_eq!(
        sender.protect(ALERT, b"\x01\x00").err(),
        Some(Tls12Error::SequenceExhausted)
    );
    assert_eq!(
        receiver.open(&last).expect("last open"),
        (ALERT, b"\x01\x00".to_vec())
    );
    assert_eq!(
        receiver.open(&last).err(),
        Some(Tls12Error::SequenceExhausted)
    );

    sender.reset_write_sequence();
    receiver.reset_read_sequence();
    sender.write_sequence = Some(u64::MAX);
    receiver.read_sequence = Some(u64::MAX);
    assert_eq!(
        sender.protect(ALERT, b"\x01\x00").err(),
        Some(Tls12Error::SequenceExhausted)
    );
    let fresh = kat_protector()
        .protect_with_nonce(ALERT, b"\x01\x00", &KAT_NONCE)
        .expect("record for exhausted reader");
    assert_eq!(
        receiver.open(&fresh).err(),
        Some(Tls12Error::SequenceExhausted)
    );
}

#[test]
fn change_cipher_spec_is_plaintext_only() {
    assert_eq!(parse_ccs(&CCS_RECORD), Ok(()));
    for invalid in [
        &[][..],
        &CCS_RECORD[..5],
        &[0x15, 0x03, 0x03, 0x00, 0x01, 0x01][..],
        &[0x14, 0x02, 0x03, 0x00, 0x01, 0x01][..],
        &[0x14, 0x03, 0x03, 0x00, 0x02, 0x01, 0x01][..],
        &[0x14, 0x03, 0x03, 0x00, 0x01, 0x02][..],
    ] {
        assert_eq!(parse_ccs(invalid), Err(Tls12Error::InvalidChangeCipherSpec));
    }
    assert_eq!(
        kat_protector().protect(CHANGE_CIPHER_SPEC, &[0x01]).err(),
        Some(Tls12Error::UnexpectedContentType)
    );
    assert_eq!(
        kat_protector().open(&CCS_RECORD).err(),
        Some(Tls12Error::UnexpectedContentType)
    );
}

#[test]
fn bounds_and_unsupported_types_are_rejected() {
    let mut sender = kat_protector();
    assert_eq!(
        sender.protect(HANDSHAKE, &[]).err(),
        Some(Tls12Error::EmptyFragment)
    );
    assert!(
        sender
            .protect(APPLICATION_DATA, &[0x00; MAX_PLAINTEXT])
            .is_ok()
    );
    assert_eq!(
        kat_protector()
            .protect(HANDSHAKE, &[0x00; MAX_PLAINTEXT + 1])
            .err(),
        Some(Tls12Error::RecordTooLarge)
    );
    for unsupported in [0x00, CHANGE_CIPHER_SPEC, 0xFE] {
        assert_eq!(
            kat_protector().protect(unsupported, b"x").err(),
            Some(Tls12Error::UnexpectedContentType)
        );
        assert_eq!(
            kat_protector()
                .open(&[unsupported, 0x03, 0x03, 0x00, 0x18])
                .err(),
            Some(Tls12Error::UnexpectedContentType)
        );
    }

    // Declared length below nonce+tag, and a full-size record whose
    // plaintext would exceed 2^14 while ciphertext is still within bounds.
    let short = [HANDSHAKE, 0x03, 0x03, 0x00, 0x17];
    assert_eq!(
        kat_protector().open(&short).err(),
        Some(Tls12Error::InvalidCiphertext)
    );
    let too_long_plaintext = MAX_PLAINTEXT + 1;
    let mut over = vec![HANDSHAKE, 0x03, 0x03];
    over.extend_from_slice(
        &u16::try_from(MIN_CIPHERTEXT + too_long_plaintext)
            .unwrap()
            .to_be_bytes(),
    );
    over.resize(HEADER_LEN + MIN_CIPHERTEXT + too_long_plaintext, 0);
    assert_eq!(
        kat_protector().open(&over).err(),
        Some(Tls12Error::RecordTooLarge)
    );

    // Declared ciphertext beyond 2^14+2048 is rejected before decryption.
    let oversize = MAX_CIPHERTEXT + 1;
    let mut record = vec![HANDSHAKE, 0x03, 0x03];
    record.extend_from_slice(&u16::try_from(oversize).unwrap().to_be_bytes());
    record.resize(HEADER_LEN + oversize, 0);
    assert_eq!(
        kat_protector().open(&record).err(),
        Some(Tls12Error::InvalidCiphertext)
    );
    assert_eq!(
        kat_protector().open(&record[..4]).err(),
        Some(Tls12Error::TruncatedRecord)
    );
}
