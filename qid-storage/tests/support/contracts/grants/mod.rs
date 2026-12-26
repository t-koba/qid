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

async fn assert_poll_pacing(repo: &impl TokenRepository, target: qid_storage::PollTarget) {
    use qid_storage::PollOutcome::{Pending, SlowDown};
    let poll = |at| repo.record_pending_poll(target.clone(), at);
    let (a, b) = tokio::join!(poll(1090), poll(1090));
    assert!(matches!(
        (a.unwrap(), b.unwrap()),
        (Pending, SlowDown) | (SlowDown, Pending)
    ));
    assert_eq!(poll(1100).await.unwrap(), Pending);
}
