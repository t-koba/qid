use super::*;

// RFC 8448 §3: ClientHello and ServerHello from the full-handshake trace.
const CLIENT_HELLO: &str = "010000c00303cb34ecb1e78163ba1c38c6dacb196a6dffa21a8d9912ec18a2ef6283024dece7000006130113031302010000910000000b0009000006736572766572ff01000100000a00140012001d0017001800190100010101020103010400230000003300260024001d002099381de560e4bd43d23d8e435a7dbafeb3c06e51c13cae4d5413691e529aaf2c002b0003020304000d0020001e040305030603020308040805080604010501060102010402050206020202002d00020101001c00024001";
const SERVER_HELLO: &str = "020000560303a6af06a4121860dc5e6e60249cd34c95930c8ac5cb1434dac155772ed3e2692800130100002e00330024001d0020c9828876112095fe66762bdbf7c672e156d6cc253b833df1dd69b1b04e751f0f002b00020304";
const TRANSCRIPT_HASH: &str = "860c06edc07858ee8e78f0e7428c58edd6b43f2ca3e6e95f02ed063cf0e1cad8";

fn bytes(hex: &str) -> Vec<u8> {
    hex::decode(hex).unwrap()
}

#[test]
fn rfc8448_transcript_through_server_hello() {
    let client_hello = bytes(CLIENT_HELLO);
    let server_hello = bytes(SERVER_HELLO);
    assert_eq!(client_hello.len(), 196);
    assert_eq!(server_hello.len(), 90);

    let concatenated = [client_hello.as_slice(), server_hello.as_slice()].concat();
    let (first, remaining) = split_message(&concatenated).unwrap();
    assert_eq!(first.encoded, client_hello);
    assert_eq!(remaining, server_hello);

    let mut transcript = Transcript::new();
    transcript.update(&client_hello).unwrap();
    transcript.update(&server_hello).unwrap();
    assert_eq!(hex::encode(transcript.hash()), TRANSCRIPT_HASH);
    assert_eq!(
        hex::encode(Transcript::default().hash()),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
}

#[test]
fn encoded_messages_round_trip_through_split() {
    for hex_message in [CLIENT_HELLO, SERVER_HELLO] {
        let original = bytes(hex_message);
        let (parsed, remaining) = split_message(&original).unwrap();
        assert!(remaining.is_empty());
        let encoded = encode_message(parsed.msg_type, parsed.body).unwrap();
        assert_eq!(encoded, original);
        let (reparsed, remaining) = split_message(&encoded).unwrap();
        assert!(remaining.is_empty());
        assert_eq!(reparsed, parsed);
    }
}

#[test]
fn malformed_input_is_rejected_without_changing_the_hash() {
    let client_hello = bytes(CLIENT_HELLO);
    let mut transcript = Transcript::new();
    transcript.update(&client_hello).unwrap();
    let before = transcript.hash();

    assert_eq!(split_message(&[]), Err(Error::TruncatedHeader));
    assert_eq!(
        split_message(&client_hello[..3]),
        Err(Error::TruncatedHeader)
    );
    assert_eq!(
        split_message(&client_hello[..client_hello.len() - 1]),
        Err(Error::TruncatedBody)
    );

    let oversize = vec![0u8; MAX_HANDSHAKE_BODY_LEN + 1];
    assert_eq!(encode_message(0x01, &oversize), Err(Error::BodyTooLarge));

    let mut with_trailing = client_hello.clone();
    with_trailing.push(0);
    assert_eq!(transcript.update(&with_trailing), Err(Error::TrailingBytes));
    assert_eq!(transcript.update(&[]), Err(Error::TruncatedHeader));
    assert_eq!(
        transcript.update(&client_hello[..client_hello.len() - 1]),
        Err(Error::TruncatedBody)
    );
    assert_eq!(transcript.hash(), before);
}
