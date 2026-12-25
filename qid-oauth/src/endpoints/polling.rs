//! The poll-interval rule shared by device authorization and CIBA grants.

use qid_core::{QidError, QidResult};
use std::future::Future;

/// Upper bound the interval can grow to after repeated too-fast polls.
const MAX_POLL_INTERVAL_SECONDS: u64 = 60;

/// The interval the next poll must respect, and whether this poll came too early.
///
/// A poll that respects the current interval keeps it; one that comes too early
/// makes the next interval longer, up to [`MAX_POLL_INTERVAL_SECONDS`].
pub(crate) fn next_poll_interval(
    last_poll_at: Option<u64>,
    poll_interval_seconds: u64,
    now: u64,
) -> (u64, bool) {
    let too_early = last_poll_at
        .is_some_and(|last_poll_at| now < last_poll_at.saturating_add(poll_interval_seconds));
    let next_interval = if too_early {
        poll_interval_seconds
            .saturating_add(5)
            .min(MAX_POLL_INTERVAL_SECONDS)
    } else {
        poll_interval_seconds
    };
    (next_interval, too_early)
}

/// Record a poll with the updated interval, then return the shared OAuth response.
pub(crate) async fn record_poll_and_enforce<F, Fut>(
    last_poll_at: Option<u64>,
    poll_interval_seconds: u64,
    now: u64,
    record_poll: F,
) -> QidResult<()>
where
    F: FnOnce(u64) -> Fut + Send,
    Fut: Future<Output = QidResult<()>> + Send,
{
    let (next_interval, too_early) = next_poll_interval(last_poll_at, poll_interval_seconds, now);
    record_poll(next_interval).await?;
    if too_early {
        return Err(QidError::Unauthorized {
            message: "slow_down".to_string(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_poll_keeps_the_interval() {
        assert_eq!(next_poll_interval(None, 5, 100), (5, false));
    }

    #[test]
    fn an_on_time_poll_keeps_the_interval() {
        assert_eq!(next_poll_interval(Some(100), 5, 105), (5, false));
    }

    #[test]
    fn an_early_poll_lengthens_the_interval() {
        assert_eq!(next_poll_interval(Some(100), 5, 104), (10, true));
    }

    #[test]
    fn an_early_poll_never_lengthens_past_the_cap() {
        assert_eq!(next_poll_interval(Some(100), 60, 101), (60, true));
        assert_eq!(next_poll_interval(Some(100), 58, 101), (60, true));
    }
}
