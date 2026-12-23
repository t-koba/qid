use super::*;

#[tokio::test]
async fn empty_username_is_rejected() -> QidResult<()> {
    let (code, attributes) = decide_radius_response("", None, |_| {
        panic!("missing user-name must not reach the authorizer")
    })
    .await?;
    assert_eq!(code, RadiusCode::AccessReject);
    assert_eq!(attributes[0].0, attrs::REPLY_MESSAGE);
    Ok(())
}

#[tokio::test]
async fn named_user_is_rejected_without_authorizer_approval() -> QidResult<()> {
    let (code, attributes) = decide_radius_response("alice", None, |_| {
        Box::pin(std::future::ready(RadiusAccessDecision::Reject {
            reply_message: "not authorized".to_string(),
        }))
    })
    .await?;
    assert_eq!(code, RadiusCode::AccessReject);
    assert!(
        attributes
            .iter()
            .any(|(kind, _)| *kind == attrs::REPLY_MESSAGE)
    );
    Ok(())
}

#[tokio::test]
async fn named_user_is_accepted_with_authorizer_approval() -> QidResult<()> {
    let (code, attributes) = decide_radius_response("alice", None, |_| {
        Box::pin(std::future::ready(RadiusAccessDecision::Accept {
            reply_message: "accepted".to_string(),
            session_timeout_seconds: Some(3600),
        }))
    })
    .await?;
    assert_eq!(code, RadiusCode::AccessAccept);
    assert!(
        attributes
            .iter()
            .any(|(kind, _)| *kind == attrs::SESSION_TIMEOUT)
    );
    Ok(())
}
