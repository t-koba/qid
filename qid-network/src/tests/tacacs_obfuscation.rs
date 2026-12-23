use super::*;

#[test]
fn tacacs_obfuscation_round_trip() {
    let body: Vec<u8> = (0u8..48).collect();
    let key = b"secret";
    let obfuscated = tacacs_obfuscate_body(&body, key, 1, 0xc1, 1).unwrap();
    assert_ne!(obfuscated, body);
    let deobfuscated = tacacs_deobfuscate_body(&obfuscated, key, 1, 0xc1, 1).unwrap();
    assert_eq!(deobfuscated, body);
}

#[test]
fn tacacs_obfuscation_known_answer() {
    // 40-byte body spans three 16-byte pad blocks, so this exercises
    // the §4.4 chaining. Pads are hand-computed with one-shot MD5
    // digests, independent of the chaining loop under test.
    let key = b"shared-secret";
    let session_id = 0x01020304u32;
    let version = 0xc1u8;
    let sequence_number = 0x03u8;
    let body: Vec<u8> = (0u8..40).collect();
    let mut prefix = Vec::new();
    prefix.extend_from_slice(&session_id.to_be_bytes());
    prefix.extend_from_slice(key);
    prefix.push(version);
    prefix.push(sequence_number);
    let pad1 = Md5::digest(&prefix);
    let mut second = prefix.clone();
    second.extend_from_slice(&pad1);
    let pad2 = Md5::digest(&second);
    let mut third = prefix.clone();
    third.extend_from_slice(&pad2);
    let pad3 = Md5::digest(&third);
    let mut pad = Vec::new();
    pad.extend_from_slice(&pad1);
    pad.extend_from_slice(&pad2);
    pad.extend_from_slice(&pad3);
    pad.truncate(body.len());
    let expected: Vec<u8> = body.iter().zip(pad.iter()).map(|(a, b)| a ^ b).collect();
    assert_eq!(
        tacacs_obfuscate_body(&body, key, session_id, version, sequence_number).unwrap(),
        expected
    );
    // The old chaining (MD5 over the previous pad alone) must differ,
    // proving this test catches that ordering bug.
    let buggy_pad2 = Md5::digest(pad1);
    assert_ne!(pad2.as_slice(), buggy_pad2.as_slice());
}
