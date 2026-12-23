use super::*;
use qid_core::error::QidError;
use qid_network::server::{self};
use std::time::Duration;
use tokio::net::UdpSocket;

const ACCOUNTING_MA: &str = concat!(
    "0428003205f87bd30c93751f985280ccae1001152806000000012c0673657373",
    "501200000000000000000000000000000000",
);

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
