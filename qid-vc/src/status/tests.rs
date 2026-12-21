use super::*;
use flate2::read::ZlibDecoder;
use std::io::Read;

fn inflate_lst(lst: &str) -> Vec<u8> {
    let compressed = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(lst)
        .unwrap();
    let mut decoder = ZlibDecoder::new(&compressed[..]);
    let mut bytes = Vec::new();
    decoder.read_to_end(&mut bytes).unwrap();
    bytes
}

fn bit_is_set(bytes: &[u8], index: usize) -> bool {
    bytes[index / 8] & (1 << (index % 8)) != 0
}

#[test]
fn encodes_lsb_first_with_gaps_as_zero() {
    let lst = encode_token_status_list(&[(0, false), (1, true), (7, true), (8, true)]).unwrap();
    let bytes = inflate_lst(&lst);
    // Known answer on the inflated bytes: bits 1 and 7 set the first
    // byte to 0x82; bit 8 sets the second byte to 0x01.
    assert_eq!(bytes, vec![0x82, 0x01]);
    assert!(!bit_is_set(&bytes, 0));
    assert!(bit_is_set(&bytes, 1));
    assert!(!bit_is_set(&bytes, 2));
    assert!(bit_is_set(&bytes, 7));
    assert!(bit_is_set(&bytes, 8));
    assert!(!bit_is_set(&bytes, 9));
}

#[test]
fn empty_list_yields_single_zero_byte() {
    let lst = encode_token_status_list(&[]).unwrap();
    assert_eq!(inflate_lst(&lst), vec![0x00]);
}

#[test]
fn byte_length_covers_highest_index() {
    // Highest index 9 needs two bytes; unlisted positions stay 0.
    let lst = encode_token_status_list(&[(9, false)]).unwrap();
    assert_eq!(inflate_lst(&lst), vec![0x00, 0x00]);
}
