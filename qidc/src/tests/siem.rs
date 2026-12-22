use super::*;

#[test]
fn siem_delivery_status_parser_accepts_dlq_states() {
    assert_eq!(
        parse_siem_delivery_status("pending").unwrap(),
        SiemDeliveryStatus::Pending
    );
    assert_eq!(
        parse_siem_delivery_status("delivered").unwrap(),
        SiemDeliveryStatus::Delivered
    );
    assert_eq!(
        parse_siem_delivery_status("dead").unwrap(),
        SiemDeliveryStatus::Dead
    );
    assert!(parse_siem_delivery_status("unknown").is_err());
}
