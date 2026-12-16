use qid_core::error::QidError;
use qid_network::{
    RADIUS_MAX_PACKET_LEN, RadiusCode, parse_radius_packet,
    server::{self, RadiusAccessDecision, RadiusAccessRequest, RadiusAccessRequestContext},
};
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::net::UdpSocket;

struct CapturingSink {
    records: Arc<std::sync::Mutex<Vec<String>>>,
}

impl CapturingSink {
    fn new() -> Self {
        Self {
            records: Arc::default(),
        }
    }
}

impl qid_network::server::AccountingLineSink for CapturingSink {
    fn record(
        &self,
        line: String,
    ) -> std::pin::Pin<Box<dyn Future<Output = qid_core::QidResult<()>> + Send + '_>> {
        self.records
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(line);
        Box::pin(std::future::ready(Ok(())))
    }
}

struct FailingSink;

impl qid_network::server::AccountingLineSink for FailingSink {
    fn record(
        &self,
        _: String,
    ) -> std::pin::Pin<Box<dyn Future<Output = qid_core::QidResult<()>> + Send + '_>> {
        Box::pin(std::future::ready(Err(qid_core::QidError::Internal {
            message: "test sink failure".into(),
        })))
    }
}

fn accepting_sink() -> std::sync::Arc<dyn qid_network::server::AccountingLineSink> {
    std::sync::Arc::new(CapturingSink::new())
}

// Fixed synthetic wire packets calculated with Python hashlib.md5 and hmac.digest
// from RFC 2865 §3/§4.1, RFC 2866 §4.1-4.2, RFC 3579 §3.1-3.2, and RFC 5176 §§2.3/3.4/3.5.
const SECRET: &[u8] = b"testing123";
const CONTEXT: RadiusAccessRequestContext = RadiusAccessRequestContext::Udp(SocketAddr::new(
    IpAddr::V4(Ipv4Addr::new(192, 0, 2, 42)),
    41812,
));
const ACCESS: &str = "0117001b0f7a1c632d985be4a063db5979c2841f0107616c696365";
const ACCESS_MA: &str = concat!(
    "0117002d0f7a1c632d985be4a063db5979c2841f0107616c696365",
    "5012920eb12935a39cc2057e4e613ff0e631",
);
const ACCESS_ACCEPT: &str = "02170030a3caa33b41f49db1e22641d372c3c6c0501235b509687f5e9f6e4bc435f01392e24f1b0600000e1012046f6b";
const EAP: &str = concat!(
    "011700380f7a1c632d985be4a063db5979c2841f0107616c696365",
    "5012479ae079fc87f12cfdf8a9c7bc8cf6874f0b0209000901616c6963",
);
const EAP_SPLIT_HEADER: &str = "0117003a0f7a1c632d985be4a063db5979c2841f0107616c6963654f03024f0a09000901616c696350128bc7588549d41380db9425c5d122d306";
const EAP_MALFORMED: &str = "011700300f7a1c632d985be4a063db5979c2841f0107616c6963654f03025012f3428402448ab6268f947a764f660efc";
const EAP_ACCEPT: &str = "02170032e1ed771f5ef08e8621bd19820078e45d50128f7663ff9aa7bf153131b67011dddc8d1b0600000e104f0603090004";
const EAP_REJECT: &str =
    "0317002caeeaaa6a50e12c76cc1c47fe378c591650122c820a0281fd48f00f42bab39b7f1c454f0604090004";
const EAP_CHALLENGE: &str =
    "0b17002d404c7634347c51117ace4997b97a5cf2501260c78a2e27bdcad1ca46efc5017ec86e4f070109000501";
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
const COA_NAK: &str = "2d39001ac89eb55be8b359f294beaaf99ac0ace2650600000196";
const COA_MA_NAK: &str = "2d39001abd1c2c67ca12222cb7658204518f09a0650600000196";
const DISCONNECT: &str = "284a0021cb63bcd2d2e2f153c958be8d35cd4c030107616c6963652c0673657373";
const DISCONNECT_MA: &str = concat!(
    "284a00335aa1d17d7454dcf8c9c84ec8d205a8360107616c6963652c0673657373",
    "5012ad9474ad0cc4a2befbeef3c4b353f835",
);
const DISCONNECT_NAK: &str = "2a4a001a946aa78438215ed847374e48cbca4ca4650600000196";
const DISCONNECT_MA_NAK: &str = "2a4a001a8939179946f62a1adf02c6dd0d6d8419650600000196";
const MA_FIRST: &str = "02170032e1ed771f5ef08e8621bd19820078e45d50128f7663ff9aa7bf153131b67011dddc8d1b0600000e104f0603090004";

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

#[tokio::test]
async fn udp_listener_replays_exact_duplicate_without_authorizing_again() {
    let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    client.connect(server.local_addr().unwrap()).await.unwrap();
    let (stop, shutdown) = tokio::sync::oneshot::channel();
    let calls = Arc::new(AtomicUsize::new(0));
    let authorizer: server::RadiusAccessAuthorizer = Arc::new({
        let calls = calls.clone();
        move |_, _: &str, _: RadiusAccessRequest<'_>| {
            Box::pin(std::future::ready(RadiusAccessDecision::Accept {
                reply_message: calls.fetch_add(1, Ordering::Relaxed).to_string(),
                session_timeout_seconds: None,
            }))
        }
    });
    let listener = tokio::spawn(server::run_radius_server_with_socket(
        server,
        SECRET.to_vec(),
        authorizer,
        shutdown,
    ));
    let mut packet = wire(ACCESS_MA);
    // Even padding beyond the RADIUS Length and the protocol's maximum packet
    // length is part of the UDP datagram identity.
    packet.resize(RADIUS_MAX_PACKET_LEN + 1, 0);
    let exchange = async |packet: &[u8]| {
        client.send(packet).await.unwrap();
        let mut response = vec![0; RADIUS_MAX_PACKET_LEN];
        let len = tokio::time::timeout(Duration::from_secs(3), client.recv(&mut response))
            .await
            .unwrap()
            .unwrap();
        response.truncate(len);
        response
    };
    let first = exchange(&packet).await;
    assert_eq!(
        parse_radius_packet(&first).unwrap().code,
        RadiusCode::AccessAccept
    );
    assert!(
        exchange(&packet).await == first,
        "replay changed the encoded response"
    );
    assert_eq!(calls.load(Ordering::Relaxed), 1);
    packet[RADIUS_MAX_PACKET_LEN] = 1;
    assert!(
        exchange(&packet).await != first,
        "different datagram returned a cached response"
    );
    assert_eq!(calls.load(Ordering::Relaxed), 2);
    stop.send(()).unwrap();
    listener.await.unwrap().unwrap();
}

#[tokio::test]
async fn access_requires_message_authenticator_and_uses_client_nonce() {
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
                assert_eq!(context, CONTEXT);
                assert_eq!(name, "alice");
                Box::pin(std::future::ready(RadiusAccessDecision::Accept {
                    reply_message: "ok".into(),
                    session_timeout_seconds: Some(3600),
                }))
            },
        )
        .await
        .unwrap();
        assert_eq!(answer, wire(response));
    }
}

#[tokio::test]
async fn eap_reject_maps_to_failure_without_reply_message() {
    let rejected = server::handle_radius_access_request_bytes_with_authorizer(
        &wire(EAP),
        SECRET,
        CONTEXT,
        &|_, name, _| {
            assert_eq!(name, "alice");
            Box::pin(std::future::ready(RadiusAccessDecision::Reject {
                reply_message: "not authorized".into(),
            }))
        },
    )
    .await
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
        &|_, _, _| {
            Box::pin(std::future::ready(RadiusAccessDecision::Accept {
                reply_message: "ok".into(),
                session_timeout_seconds: Some(3600),
            }))
        },
    )
    .await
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
            Box::pin(std::future::ready(RadiusAccessDecision::Reject {
                reply_message: "not authorized".into(),
            }))
        },
    )
    .await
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
        )
        .await,
        Err(QidError::BadRequest { .. })
    ));
}

#[tokio::test]
async fn access_rejects_tampered_missing_duplicate_or_malformed_message_authenticator() {
    let reject = async |packet: &[u8]| {
        server::handle_radius_access_request_bytes_with_authorizer(
            packet,
            SECRET,
            CONTEXT,
            &|_, _, _| panic!("invalid packets must not reach policy"),
        )
        .await
        .unwrap_err()
    };
    for (fixture, offsets) in [(EAP, &[1, 4, 22, 29, 55][..]), (ACCESS_MA, &[22, 29][..])] {
        for &offset in offsets {
            let mut tampered = wire(fixture);
            tampered[offset] ^= 1;
            assert!(matches!(
                reject(&tampered).await,
                QidError::Unauthorized { .. }
            ));
        }
    }
    assert!(matches!(
        reject(&wire(ACCESS)).await,
        QidError::Unauthorized { .. }
    ));
    let missing =
        wire("011700260f7a1c632d985be4a063db5979c2841f0107616c6963654f0b0209000901616c6963");
    assert!(matches!(
        reject(&missing).await,
        QidError::Unauthorized { .. }
    ));
    let mut duplicate = wire(ACCESS_MA);
    duplicate.extend_from_within(27..45);
    duplicate[3] = duplicate.len() as u8;
    assert!(matches!(
        reject(&duplicate).await,
        QidError::BadRequest { .. }
    ));
    for attr_len in [2, 17, 34] {
        let mut wrong_length = wire(ACCESS);
        wrong_length.extend_from_slice(&[80, attr_len]);
        wrong_length.resize(27 + usize::from(attr_len), 0);
        wrong_length[3] = wrong_length.len() as u8;
        assert!(matches!(
            reject(&wrong_length).await,
            QidError::BadRequest { .. }
        ));
    }
    let mut malformed = wire(ACCESS_MA);
    malformed[28] = 19;
    assert!(matches!(
        reject(&malformed).await,
        QidError::BadRequest { .. }
    ));
    assert!(matches!(
        reject(&malformed[..44]).await,
        QidError::BadRequest { .. }
    ));
    malformed[3] = 19;
    assert!(matches!(
        reject(&malformed).await,
        QidError::BadRequest { .. }
    ));
    assert!(matches!(
        reject(&wire(ACCOUNTING)).await,
        QidError::BadRequest { .. }
    ));
}

#[test]
fn response_normalizes_access_message_authenticator_to_first_position() {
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
            MA_FIRST,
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
            ACCESS_ACCEPT,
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
        (COA, COA_NAK),
        (DISCONNECT, DISCONNECT_NAK),
    ] {
        let handle = async |bytes| {
            if packet == ACCOUNTING {
                server::handle_radius_accounting_request(
                    &sender,
                    peer,
                    bytes,
                    SECRET,
                    accepting_sink(),
                )
                .await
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
    for (packet, answer) in [(COA_MA, COA_MA_NAK), (DISCONNECT_MA, DISCONNECT_MA_NAK)] {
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
        server::handle_radius_accounting_request(
            &sender,
            peer,
            wire(ACCOUNTING_MA),
            SECRET,
            accepting_sink(),
        )
        .await,
        Err(QidError::BadRequest { .. })
    ));
    let mut tampered = wire(ACCOUNTING_MA);
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    assert!(matches!(
        server::handle_radius_accounting_request(&sender, peer, tampered, SECRET, accepting_sink())
            .await,
        Err(QidError::BadRequest { .. }) | Err(QidError::Unauthorized { .. })
    ));
    let mut duplicate = wire(ACCOUNTING_MA);
    let ma_tlv = duplicate[duplicate.len() - 18..].to_vec();
    duplicate.extend_from_slice(&ma_tlv);
    duplicate[3] = duplicate.len() as u8;
    assert!(matches!(
        server::handle_radius_accounting_request(
            &sender,
            peer,
            duplicate,
            SECRET,
            accepting_sink()
        )
        .await,
        Err(QidError::BadRequest { .. })
    ));
    server::handle_radius_accounting_request(
        &sender,
        peer,
        wire(ACCOUNTING),
        SECRET,
        accepting_sink(),
    )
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

#[tokio::test]
async fn accounting_sink_accepts_and_records_before_response() {
    let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let receiver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let peer = receiver.local_addr().unwrap();
    let sink = std::sync::Arc::new(CapturingSink::new());
    let sink_dyn: std::sync::Arc<dyn server::AccountingLineSink> = sink.clone();
    server::handle_radius_accounting_request(&sender, peer, wire(ACCOUNTING), SECRET, sink_dyn)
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
    let records = sink.records.lock().unwrap();
    assert_eq!(records.len(), 1);
    let value: serde_json::Value =
        serde_json::from_str(&records[0]).unwrap_or_else(|e| panic!("invalid JSON: {e}"));
    assert_eq!(value["acct_session_id"], "sess");
    assert_eq!(value["attribute_count"], 2);
}

#[tokio::test]
async fn accounting_sink_failure_withholds_datagram() {
    let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let receiver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let peer = receiver.local_addr().unwrap();
    let failing: std::sync::Arc<dyn server::AccountingLineSink> = std::sync::Arc::new(FailingSink);
    assert!(matches!(
        server::handle_radius_accounting_request(&sender, peer, wire(ACCOUNTING), SECRET, failing)
            .await,
        Err(QidError::Internal { .. })
    ));
    let mut response = [0; 64];
    assert!(
        tokio::time::timeout(Duration::from_millis(200), receiver.recv(&mut response))
            .await
            .is_err(),
        "failing sink must withhold the datagram"
    );
}
