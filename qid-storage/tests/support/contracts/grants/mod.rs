//! Grant contracts: PAR requests, device authorization grants, backchannel
//! authentication grants and authorization codes.

use qid_storage::prelude::*;

mod authorization_code;
mod backchannel;
mod consumption;
mod device;
mod par;

pub use authorization_code::*;
pub use backchannel::*;
pub use consumption::*;
pub use device::*;
pub use par::*;

async fn assert_poll_pacing(repo: &impl TokenRepository, target: qid_storage::GrantKey) {
    use qid_storage::PollOutcome::{Pending, SlowDown};
    let poll = |at| repo.record_pending_poll(target.clone(), at);
    let (a, b) = tokio::join!(poll(1090), poll(1090));
    assert!(matches!(
        (a.unwrap(), b.unwrap()),
        (Pending, SlowDown) | (SlowDown, Pending)
    ));
    assert_eq!(poll(1100).await.unwrap(), Pending);
}

async fn assert_approved_redemption(
    repo: &impl TokenRepository,
    target: qid_storage::GrantKey,
    user: &str,
) {
    use qid_core::QidError;
    let redeem = |at| repo.consume_approved_grant(target.clone(), user, at);
    assert!(matches!(
        redeem(1199).await,
        Err(QidError::Unauthorized { .. })
    ));
    assert!(matches!(
        redeem(3000).await,
        Err(QidError::Unauthorized { .. })
    ));
    assert!(matches!(
        repo.consume_approved_grant(target.clone(), "other", 1200)
            .await,
        Err(QidError::Unauthorized { .. })
    ));
    let (a, b) = tokio::join!(redeem(1200), redeem(1200));
    assert!(matches!(
        (a, b),
        (Ok(()), Err(QidError::Conflict { .. })) | (Err(QidError::Conflict { .. }), Ok(()))
    ));
}
