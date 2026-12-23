use super::*;

#[tokio::test]
async fn session_timeout_encodes_as_four_octet_big_endian() -> QidResult<()> {
    let (_, attributes) = decide_radius_response("alice", None, |_| {
        Box::pin(std::future::ready(RadiusAccessDecision::Accept {
            reply_message: "accepted".to_string(),
            session_timeout_seconds: Some(3600),
        }))
    })
    .await?;
    let value = attributes
        .iter()
        .find(|(kind, _)| *kind == attrs::SESSION_TIMEOUT)
        .map(|(_, value)| value.clone())
        .expect("Session-Timeout present");
    // RFC 2865 §5.27: 3600 is 0x00000E10, not ASCII "3600".
    assert_eq!(value, 3600u32.to_be_bytes().to_vec());
    Ok(())
}
