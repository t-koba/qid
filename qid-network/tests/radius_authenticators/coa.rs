use super::*;
use qid_core::error::QidError;
use qid_network::server::{self};
use std::time::Duration;
use tokio::net::UdpSocket;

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
