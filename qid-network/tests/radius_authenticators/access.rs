use super::*;
use qid_core::error::QidError;
use qid_network::server::{self, RadiusAccessDecision, RadiusAccessRequestContext};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

const CONTEXT: RadiusAccessRequestContext = RadiusAccessRequestContext::Udp(SocketAddr::new(
    IpAddr::V4(Ipv4Addr::new(192, 0, 2, 42)),
    41812,
));

const EAP: &str = concat!(
    "011700380f7a1c632d985be4a063db5979c2841f0107616c696365",
    "5012479ae079fc87f12cfdf8a9c7bc8cf6874f0b0209000901616c6963",
);

const EAP_SPLIT_HEADER: &str = "0117003a0f7a1c632d985be4a063db5979c2841f0107616c6963654f03024f0a09000901616c696350128bc7588549d41380db9425c5d122d306";

const EAP_MALFORMED: &str = "011700300f7a1c632d985be4a063db5979c2841f0107616c6963654f03025012f3428402448ab6268f947a764f660efc";

const EAP_NO_USER: &str = "011700310f7a1c632d985be4a063db5979c2841f501208f3077cde57027e35744dfb4db59f124f0b0209000901616c6963";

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
