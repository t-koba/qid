use qid_core::error::QidError;
use qid_network::{
    RadiusCode, parse_radius_packet,
    server::{self, RadiusAccessDecision, RadiusAccessRequestContext},
};
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::Duration,
};
use tokio::net::UdpSocket;

// Fixed synthetic wire packets calculated with Python hashlib.md5 and hmac.digest
// from RFC 2865 §3/§4.1, RFC 2866 §4.1-4.2, RFC 3579 §3.1-3.2, RFC 5176 §2.3/§3.4.
const SECRET: &[u8] = b"testing123";
const CONTEXT: RadiusAccessRequestContext = RadiusAccessRequestContext {
    peer: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 42)), 41812),
};
const ACCESS: &str = "0117001b0f7a1c632d985be4a063db5979c2841f0107616c696365";
const ACCESS_MA: &str = concat!(
    "0117002d0f7a1c632d985be4a063db5979c2841f0107616c696365",
    "5012920eb12935a39cc2057e4e613ff0e631",
);
const ACCESS_ACCEPT: &str = "0217001e4fd230d8dc4f07c487b75087701a3ec31b0600000e1012046f6b";
const EAP: &str = concat!(
    "011700380f7a1c632d985be4a063db5979c2841f0107616c696365",
    "5012479ae079fc87f12cfdf8a9c7bc8cf6874f0b0209000901616c6963",
);
const EAP_SPLIT_HEADER: &str = "0117003a0f7a1c632d985be4a063db5979c2841f0107616c6963654f03024f0a09000901616c696350128bc7588549d41380db9425c5d122d306";
const EAP_MALFORMED: &str = "011700300f7a1c632d985be4a063db5979c2841f0107616c6963654f03025012f3428402448ab6268f947a764f660efc";
const EAP_ACCEPT: &str = "02170032ccca332f15fa729163fc46bb6b3bc5131b0600000e104f0603090004501234508f1bb6aa5143883b72b9537d2250";
const EAP_REJECT: &str =
    "0317002c6dfc93ff7ce974e15a830aa061a247904f0604090004501218e1c25157ece3a8a4902184c4262914";
const EAP_CHALLENGE: &str =
    "0b17002d030a1f65c29bd522c6bd365af6e9d6304f0701090005015012436320b2b3879d5eecf53d1fc57c5778";
const EAP_NO_USER: &str = "011700310f7a1c632d985be4a063db5979c2841f501208f3077cde57027e35744dfb4db59f124f0b0209000901616c6963";
const ACCOUNTING: &str = "04280020494504f973b4bccb32641b7f94e4fdb62806000000012c0673657373";
const ACCOUNTING_MA: &str = concat!(
    "0428003205f87bd30c93751f985280ccae1001152806000000012c0673657373",
    "501200000000000000000000000000000000",
);
const COA: &str = "2b390027a9f8d28250e93991b47b2b03cfdd3fbd0107616c6963650406c00002011b060000001e";
const COA_MA: &str = concat!(
    "2b390039faa1845ed1801f3ec88937a2b44ded650107616c6963650406c0000201",
    "1b060000001e5012d564110c38d609ffabc59030595c9b87",
);
const COA_ACK: &str = "2c390014799d1a68c8a72625d6d728b7bbd2f841";
const COA_MA_ACK: &str = "2c39001478c6e316d25d615846598ab424ea0a37";
const DISCONNECT: &str = "284a0021cb63bcd2d2e2f153c958be8d35cd4c030107616c6963652c0673657373";
const DISCONNECT_MA: &str = concat!(
    "284a00335aa1d17d7454dcf8c9c84ec8d205a8360107616c6963652c0673657373",
    "5012ad9474ad0cc4a2befbeef3c4b353f835",
);
const DISCONNECT_ACK: &str = "294a001435c667838e90aaaa6623c63c9c4ffc0d";
const DISCONNECT_MA_ACK: &str = "294a001429025b05033d68b58ea28a2d01a54af2";
const MA_MIDDLE: &str = "02170032fb94286bbae485a2549ba66e346fb6141b0600000e105012ac1d91f7191f0d0931ec812e380467284f0603090004";
const MA_FIRST: &str = "02170032e1ed771f5ef08e8621bd19820078e45d50128f7663ff9aa7bf153131b67011dddc8d1b0600000e104f0603090004";
const EXPLICIT_NON_EAP: &str = "02170030771b45791bc60b9fcd44fe1ab1fa0c431b0600000e1012046f6b501252e3e0b21f71b4957e6a3508b194f9dc";

fn wire(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0);
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16))
        .collect::<Result<_, _>>()
        .unwrap_or_else(|err| panic!("invalid hex fixture: {err}"))
}

fn attributes(packet: &[u8]) -> Vec<(u8, Vec<u8>)> {
    parse_radius_packet(packet)
        .unwrap_or_else(|err| panic!("invalid response fixture: {err}"))
        .attributes
        .iter()
        .map(|attr| (attr.kind, attr.value.to_vec()))
        .collect()
}

fn reply_message_present(packet: &[u8]) -> bool {
    attributes(packet)
        .iter()
        .any(|(kind, _)| *kind == server::attrs::REPLY_MESSAGE)
}

fn eap_messages(packet: &[u8]) -> Vec<Vec<u8>> {
    attributes(packet)
        .into_iter()
        .filter_map(|(kind, value)| (kind == server::attrs::EAP_MESSAGE).then_some(value))
        .collect()
}

#[test]
fn access_requires_message_authenticator_and_uses_client_nonce() {
    for (request, response) in [
        (ACCESS_MA, ACCESS_ACCEPT),
        (EAP, EAP_ACCEPT),
        (EAP_SPLIT_HEADER, EAP_ACCEPT),
    ] {
        let mut packet = wire(request);
        packet.extend_from_slice(&[80, 2]);
        let answer = server::handle_radius_access_request_bytes_with_authorizer(
            &packet,
            SECRET,
            CONTEXT,
            &|context, name, _| {
                assert_eq!(context.peer, CONTEXT.peer);
                assert_eq!(name, "alice");
                RadiusAccessDecision::Accept {
                    reply_message: "ok".into(),
                    session_timeout_seconds: Some(3600),
                }
            },
        )
        .unwrap();
        assert_eq!(answer, wire(response));
    }
}

#[test]
fn eap_reject_maps_to_failure_without_reply_message() {
    let rejected = server::handle_radius_access_request_bytes_with_authorizer(
        &wire(EAP),
        SECRET,
        CONTEXT,
        &|_, name, _| {
            assert_eq!(name, "alice");
            RadiusAccessDecision::Reject {
                reply_message: "not authorized".into(),
            }
        },
    )
    .unwrap();
    assert_eq!(rejected, wire(EAP_REJECT));
    assert!(
        !reply_message_present(&rejected),
        "RFC 3579 section 3.1 forbids Reply-Message with EAP-Message"
    );
    assert_eq!(eap_messages(&rejected), vec![vec![4, 9, 0, 4]]);
    let accepted = server::handle_radius_access_request_bytes_with_authorizer(
        &wire(EAP),
        SECRET,
        CONTEXT,
        &|_, _, _| RadiusAccessDecision::Accept {
            reply_message: "ok".into(),
            session_timeout_seconds: Some(3600),
        },
    )
    .unwrap();
    assert_eq!(accepted, wire(EAP_ACCEPT));
    assert!(!reply_message_present(&accepted));
    assert_eq!(eap_messages(&accepted), vec![vec![3, 9, 0, 4]]);
    let empty = server::handle_radius_access_request_bytes_with_authorizer(
        &wire(EAP_NO_USER),
        SECRET,
        CONTEXT,
        &|_, name, _| {
            assert!(name.is_empty());
            RadiusAccessDecision::Reject {
                reply_message: "not authorized".into(),
            }
        },
    )
    .unwrap();
    assert_eq!(empty, wire(EAP_REJECT));
    assert!(!reply_message_present(&empty));
    assert_eq!(eap_messages(&empty), vec![vec![4, 9, 0, 4]]);
    assert!(matches!(
        server::handle_radius_access_request_bytes_with_authorizer(
            &wire(EAP_MALFORMED),
            SECRET,
            CONTEXT,
            &|_, _, _| panic!("malformed EAP must not reach policy"),
        ),
        Err(QidError::BadRequest { .. })
    ));
}

#[test]
fn access_rejects_tampered_missing_duplicate_or_malformed_message_authenticator() {
    let reject = |packet: &[u8]| {
        server::handle_radius_access_request_bytes_with_authorizer(
            packet,
            SECRET,
            CONTEXT,
            &|_, _, _| panic!("invalid packets must not reach policy"),
        )
        .unwrap_err()
    };
    for (fixture, offsets) in [(EAP, &[1, 4, 22, 29, 55][..]), (ACCESS_MA, &[22, 29][..])] {
        for &offset in offsets {
            let mut tampered = wire(fixture);
            tampered[offset] ^= 1;
            assert!(matches!(reject(&tampered), QidError::Unauthorized { .. }));
        }
    }
    assert!(matches!(
        reject(&wire(ACCESS)),
        QidError::Unauthorized { .. }
    ));
    let missing =
        wire("011700260f7a1c632d985be4a063db5979c2841f0107616c6963654f0b0209000901616c6963");
    assert!(matches!(reject(&missing), QidError::Unauthorized { .. }));
    let mut duplicate = wire(ACCESS_MA);
    duplicate.extend_from_within(27..45);
    duplicate[3] = duplicate.len() as u8;
    assert!(matches!(reject(&duplicate), QidError::BadRequest { .. }));
    for attr_len in [2, 17, 34] {
        let mut wrong_length = wire(ACCESS);
        wrong_length.extend_from_slice(&[80, attr_len]);
        wrong_length.resize(27 + usize::from(attr_len), 0);
        wrong_length[3] = wrong_length.len() as u8;
        assert!(matches!(reject(&wrong_length), QidError::BadRequest { .. }));
    }
    let mut malformed = wire(ACCESS_MA);
    malformed[28] = 19;
    assert!(matches!(reject(&malformed), QidError::BadRequest { .. }));
    assert!(matches!(
        reject(&malformed[..44]),
        QidError::BadRequest { .. }
    ));
    malformed[3] = 19;
    assert!(matches!(reject(&malformed), QidError::BadRequest { .. }));
    assert!(matches!(
        reject(&wire(ACCOUNTING)),
        QidError::BadRequest { .. }
    ));
}

#[test]
fn response_signs_explicit_message_authenticator_at_any_position() {
    let request = wire(ACCESS);
    let request_authenticator: [u8; 16] = request[4..20].try_into().unwrap();
    for (attributes, code, expected) in [
        (
            vec![
                (27, vec![0, 0, 14, 16]),
                (80, vec![0; 16]),
                (79, vec![3, 9, 0, 4]),
            ],
            RadiusCode::AccessAccept,
            MA_MIDDLE,
        ),
        (
            vec![
                (80, vec![7; 16]),
                (27, vec![0, 0, 14, 16]),
                (79, vec![3, 9, 0, 4]),
            ],
            RadiusCode::AccessAccept,
            MA_FIRST,
        ),
        (
            vec![
                (27, vec![0, 0, 14, 16]),
                (18, b"ok".to_vec()),
                (80, vec![0xcc; 16]),
            ],
            RadiusCode::AccessAccept,
            EXPLICIT_NON_EAP,
        ),
        (
            vec![(79, vec![4, 9, 0, 4]), (80, vec![0; 16])],
            RadiusCode::AccessReject,
            EAP_REJECT,
        ),
        (
            vec![(79, wire("0109000501")), (80, vec![0; 16])],
            RadiusCode::AccessChallenge,
            EAP_CHALLENGE,
        ),
    ] {
        let answer = server::encode_radius_response(
            request[1],
            &request_authenticator,
            code,
            attributes,
            SECRET,
        )
        .unwrap();
        assert_eq!(answer, wire(expected));
    }
    let auto = server::encode_radius_response(
        request[1],
        &request_authenticator,
        RadiusCode::AccessAccept,
        vec![(27, vec![0, 0, 14, 16]), (79, vec![3, 9, 0, 4])],
        SECRET,
    )
    .unwrap();
    assert_eq!(auto, wire(EAP_ACCEPT));
    let auto_reject = server::encode_radius_response(
        request[1],
        &request_authenticator,
        RadiusCode::AccessReject,
        vec![(79, vec![4, 9, 0, 4])],
        SECRET,
    )
    .unwrap();
    assert_eq!(auto_reject, wire(EAP_REJECT));
}

#[test]
fn response_rejects_duplicate_malformed_or_forbidden_message_authenticator() {
    let request = wire(ACCESS);
    let request_authenticator: [u8; 16] = request[4..20].try_into().unwrap();
    assert!(matches!(
        server::encode_radius_response(
            request[1],
            &request_authenticator,
            RadiusCode::AccessReject,
            vec![(80, vec![0; 16]), (79, wire("04090004")), (80, vec![1; 16])],
            SECRET,
        )
        .unwrap_err(),
        QidError::BadRequest { .. }
    ));
    assert!(matches!(
        server::encode_radius_response(
            request[1],
            &request_authenticator,
            RadiusCode::AccessChallenge,
            vec![
                (80, vec![0; 16]),
                (79, wire("0109000501")),
                (80, vec![1; 16])
            ],
            SECRET,
        )
        .unwrap_err(),
        QidError::BadRequest { .. }
    ));
    for bad in [vec![0; 15], vec![0; 17], vec![0; 0]] {
        assert!(matches!(
            server::encode_radius_response(
                request[1],
                &request_authenticator,
                RadiusCode::AccessAccept,
                vec![(79, vec![3, 9, 0, 4]), (80, bad)],
                SECRET,
            )
            .unwrap_err(),
            QidError::BadRequest { .. }
        ));
    }
    assert!(matches!(
        server::encode_radius_response(
            40,
            &request_authenticator,
            RadiusCode::AccountingResponse,
            vec![(80, vec![0; 16])],
            SECRET,
        )
        .unwrap_err(),
        QidError::BadRequest { .. }
    ));
    assert!(matches!(
        server::encode_radius_response(
            40,
            &request_authenticator,
            RadiusCode::AccountingResponse,
            vec![(79, vec![3, 9, 0, 4]), (80, vec![0; 16])],
            SECRET,
        )
        .unwrap_err(),
        QidError::BadRequest { .. }
    ));
    assert!(matches!(
        server::encode_radius_response(
            40,
            &request_authenticator,
            RadiusCode::AccountingResponse,
            vec![(79, vec![3, 9, 0, 4])],
            SECRET,
        )
        .unwrap_err(),
        QidError::BadRequest { .. }
    ));
}

#[tokio::test]
async fn accounting_coa_and_disconnect_verify_and_sign_md5_wire_packets() {
    let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let receiver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let peer = receiver.local_addr().unwrap();
    for (packet, answer) in [
        (ACCOUNTING, "05280014d11c4bd1d1f24ea84602164f67b6c987"),
        (COA, COA_ACK),
        (DISCONNECT, DISCONNECT_ACK),
    ] {
        let handle = async |bytes| {
            if packet == ACCOUNTING {
                server::handle_radius_accounting_request(&sender, peer, bytes, SECRET).await
            } else {
                server::handle_radius_coa_request(&sender, peer, bytes, SECRET).await
            }
        };
        let request = wire(packet);
        let mut padded = request.clone();
        padded.extend_from_slice(&[0xaa, 0x55]);
        handle(padded).await.unwrap();
        let mut response = [0; 64];
        let size = tokio::time::timeout(Duration::from_secs(5), receiver.recv(&mut response))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&response[..size], wire(answer));
        for offset in [1, 4, request.len() - 1] {
            let mut tampered = request.clone();
            tampered[offset] ^= 1;
            assert!(matches!(
                handle(tampered).await,
                Err(QidError::Unauthorized { .. })
            ));
        }
        let wrong_type = if packet == ACCOUNTING {
            COA
        } else {
            ACCOUNTING
        };
        assert!(matches!(
            handle(wire(wrong_type)).await,
            Err(QidError::BadRequest { .. })
        ));
    }
}

#[tokio::test]
async fn coa_and_disconnect_verify_optional_message_authenticator() {
    let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let receiver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let peer = receiver.local_addr().unwrap();
    for (packet, answer) in [(COA_MA, COA_MA_ACK), (DISCONNECT_MA, DISCONNECT_MA_ACK)] {
        let request = wire(packet);
        let mut padded = request.clone();
        padded.extend_from_slice(&[0xaa, 0x55]);
        server::handle_radius_coa_request(&sender, peer, padded, SECRET)
            .await
            .unwrap();
        let mut response = [0; 64];
        let size = tokio::time::timeout(Duration::from_secs(5), receiver.recv(&mut response))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&response[..size], wire(answer));
        for offset in [1, 4, 22, request.len() - 16, request.len() - 1] {
            let mut tampered = request.clone();
            tampered[offset] ^= 1;
            assert!(
                matches!(
                    server::handle_radius_coa_request(&sender, peer, tampered, SECRET).await,
                    Err(QidError::Unauthorized { .. })
                ),
                "offset {offset} must fail"
            );
        }
        // Flipping the Code field changes the packet type, which is rejected
        // as a bad request before authenticator validation.
        {
            let mut tampered = request.clone();
            tampered[0] ^= 1;
            assert!(matches!(
                server::handle_radius_coa_request(&sender, peer, tampered, SECRET).await,
                Err(QidError::BadRequest { .. }) | Err(QidError::Unauthorized { .. })
            ));
        }
        let mut duplicate = request.clone();
        let ma_tlv = duplicate[duplicate.len() - 18..].to_vec();
        duplicate.extend_from_slice(&ma_tlv);
        duplicate[3] = duplicate.len() as u8;
        assert!(matches!(
            server::handle_radius_coa_request(&sender, peer, duplicate, SECRET).await,
            Err(QidError::BadRequest { .. })
        ));
        let base = if packet == COA_MA { COA } else { DISCONNECT };
        let mut wrong_length = wire(base);
        wrong_length.extend_from_slice(&[80, 2]);
        wrong_length.resize(wrong_length.len() + 2, 0);
        wrong_length[3] = wrong_length.len() as u8;
        assert!(matches!(
            server::handle_radius_coa_request(&sender, peer, wrong_length, SECRET).await,
            Err(QidError::BadRequest { .. })
        ));
    }
    for packet in [COA, DISCONNECT] {
        let request = wire(packet);
        for offset in [1, 4, request.len() - 1] {
            let mut tampered = request.clone();
            tampered[offset] ^= 1;
            assert!(matches!(
                server::handle_radius_coa_request(&sender, peer, tampered, SECRET).await,
                Err(QidError::Unauthorized { .. })
            ));
        }
    }
}

#[tokio::test]
async fn accounting_rejects_message_authenticator_presence() {
    let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let receiver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let peer = receiver.local_addr().unwrap();
    assert!(matches!(
        server::handle_radius_accounting_request(&sender, peer, wire(ACCOUNTING_MA), SECRET).await,
        Err(QidError::BadRequest { .. })
    ));
    let mut tampered = wire(ACCOUNTING_MA);
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    assert!(matches!(
        server::handle_radius_accounting_request(&sender, peer, tampered, SECRET).await,
        Err(QidError::BadRequest { .. }) | Err(QidError::Unauthorized { .. })
    ));
    let mut duplicate = wire(ACCOUNTING_MA);
    let ma_tlv = duplicate[duplicate.len() - 18..].to_vec();
    duplicate.extend_from_slice(&ma_tlv);
    duplicate[3] = duplicate.len() as u8;
    assert!(matches!(
        server::handle_radius_accounting_request(&sender, peer, duplicate, SECRET).await,
        Err(QidError::BadRequest { .. })
    ));
    server::handle_radius_accounting_request(&sender, peer, wire(ACCOUNTING), SECRET)
        .await
        .unwrap();
    let mut response = [0; 64];
    let size = tokio::time::timeout(Duration::from_secs(5), receiver.recv(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        &response[..size],
        wire("05280014d11c4bd1d1f24ea84602164f67b6c987")
    );
}
