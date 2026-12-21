use super::{hex_encode_lower, sha256_hex};

#[test]
fn hex_encoding_is_lowercase_and_byte_complete() {
    assert_eq!(
        hex_encode_lower(&[0x00, 0x0f, 0x10, 0xab, 0xff]),
        "000f10abff"
    );
}

#[test]
fn sha256_hex_matches_known_vector() {
    assert_eq!(
        sha256_hex("abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}
