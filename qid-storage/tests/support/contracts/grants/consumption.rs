use super::*;
use qid_core::error::QidError;

/// A grant that does not exist is not a replay: both backends name the
/// missing record instead of reporting it as already consumed.
pub async fn assert_missing_grant_consumption_is_not_found<R>(repo: &R)
where
    R: TokenRepository,
{
    let error = repo
        .consume_approved_grant(
            qid_storage::GrantKey::Device("absent-device-code".into()),
            "user",
            100,
        )
        .await
        .expect_err("consuming a missing device grant must fail");
    assert!(
        matches!(
            error,
            QidError::NotFound { ref resource }
                if resource == "device authorization grant absent-device-code"
        ),
        "missing device grant returned {error:?}"
    );
    let error = repo
        .consume_approved_grant(
            qid_storage::GrantKey::Backchannel("absent-auth-req".into()),
            "user",
            100,
        )
        .await
        .expect_err("consuming a missing backchannel grant must fail");
    assert!(
        matches!(
            error,
            QidError::NotFound { ref resource }
                if resource == "backchannel authentication grant absent-auth-req"
        ),
        "missing backchannel grant returned {error:?}"
    );
}
