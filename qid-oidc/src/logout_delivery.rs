//! Durable dispatcher for OIDC back-channel logout callback intents.

use std::{sync::Arc, time::Duration};

use qid_core::{
    jwt::{Audience, JwtClaims},
    state::SharedState,
    tenant::RealmId,
};
use qid_storage::{OidcLogoutDeliveryRecord, Repository};
use tokio::{
    sync::oneshot,
    task::{JoinHandle, JoinSet},
    time::MissedTickBehavior,
};

const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
const POLL_INTERVAL: Duration = Duration::from_millis(250);
const LEASE_SECONDS: u64 = 15;
const MAX_ATTEMPTS: u32 = 5;
const CLEANUP_BATCH: usize = 128;

/// Owns the dispatcher and joins it before storage is closed.
#[must_use = "stop the OIDC logout delivery worker before closing storage"]
pub struct LogoutDeliveryWorker {
    shutdown: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<()>>,
}

impl LogoutDeliveryWorker {
    /// Stop claiming work, then drain in-flight requests through the shared
    /// shutdown deadline. Remaining tasks are cancelled at the deadline.
    pub async fn shutdown_until(mut self, deadline: tokio::time::Instant) {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(());
        }
        let Some(mut task) = self.task.take() else {
            return;
        };
        let timeout = deadline.saturating_duration_since(tokio::time::Instant::now());
        if tokio::time::timeout(timeout, &mut task).await.is_err() {
            task.abort();
            let _ = task.await;
        }
    }
}

/// Start one bounded dispatcher. Its durable poll means a missed wakeup or a
/// process restart cannot lose an accepted callback intent.
pub fn start_logout_delivery_worker<R: Repository>(
    state: Arc<SharedState<R>>,
) -> Result<LogoutDeliveryWorker, reqwest::Error> {
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(REQUEST_TIMEOUT)
        .build()?;
    let (shutdown, receiver) = oneshot::channel();
    let task = tokio::spawn(run_dispatcher(state, client, receiver));
    Ok(LogoutDeliveryWorker {
        shutdown: Some(shutdown),
        task: Some(task),
    })
}

async fn run_dispatcher<R: Repository>(
    state: Arc<SharedState<R>>,
    client: reqwest::Client,
    mut shutdown: oneshot::Receiver<()>,
) {
    let mut interval = tokio::time::interval(POLL_INTERVAL);
    interval.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut tasks = JoinSet::new();
    let slots = state.callback_delivery_slots.clone();

    loop {
        if let Err(error) = state
            .repo
            .cleanup_expired_oidc_logout_deliveries(now_seconds(), CLEANUP_BATCH)
            .await
        {
            tracing::warn!(error = %error, "OIDC logout delivery expiry cleanup failed");
        }

        let mut permits = Vec::new();
        while let Ok(permit) = slots.clone().try_acquire_owned() {
            permits.push(permit);
        }
        if !permits.is_empty() {
            let now = now_seconds();
            let lease_until = now.saturating_add(LEASE_SECONDS);
            match state
                .repo
                .claim_oidc_logout_deliveries(now, lease_until, permits.len())
                .await
            {
                Ok(deliveries) => {
                    for (delivery, permit) in deliveries.into_iter().zip(permits) {
                        let state = state.clone();
                        let client = client.clone();
                        tasks.spawn(async move {
                            let _permit = permit;
                            process_delivery(&state, &client, delivery).await;
                        });
                    }
                }
                Err(error) => {
                    drop(permits);
                    tracing::warn!(error = %error, "OIDC logout delivery claim failed");
                }
            }
        }

        tokio::select! {
            _ = &mut shutdown => break,
            result = tasks.join_next(), if !tasks.is_empty() => {
                if let Some(Err(error)) = result {
                    tracing::warn!(error = %error, "OIDC logout delivery task failed");
                }
            }
            _ = interval.tick() => {}
        }
    }

    while let Some(result) = tasks.join_next().await {
        if let Err(error) = result {
            tracing::warn!(error = %error, "OIDC logout delivery task failed during shutdown");
        }
    }
}

async fn process_delivery<R: Repository>(
    state: &SharedState<R>,
    client: &reqwest::Client,
    delivery: OidcLogoutDeliveryRecord,
) {
    let Some(lease_token) = delivery.lease_token.as_deref() else {
        tracing::error!(
            realm_id = %delivery.realm_id,
            client_id = %delivery.client_id,
            reason = "delivery_lease_missing",
            "invalid OIDC logout delivery claim"
        );
        return;
    };
    let Some(realm) = claimable_realm(state, &delivery, lease_token).await else {
        return;
    };
    let realm_id = RealmId::from(delivery.realm_id.clone());
    let current_client = match state
        .repo
        .get_client_by_client_id(&realm_id, &delivery.client_id)
        .await
    {
        Ok(client) => client,
        Err(_) => {
            retry_or_delete(state, &delivery, lease_token, "client_lookup_failed").await;
            return;
        }
    };
    let Some(current_client) = current_client.filter(|client| {
        client.id == delivery.client_registration_id
            && client.realm_id == delivery.realm_id
            && client.backchannel_logout_uri.as_deref() == Some(delivery.callback_uri.as_str())
    }) else {
        delete_delivery(state, &delivery, lease_token, "client_registration_changed").await;
        return;
    };
    let Some(subject) = delivery_subject(
        state,
        &delivery,
        lease_token,
        current_client.subject_type.as_deref(),
    )
    .await
    else {
        return;
    };

    let destination = match realm
        .client_callback_destinations
        .backchannel_logout
        .authorize(&delivery.callback_uri)
    {
        Ok(destination) => destination,
        Err(_) => {
            delete_delivery(state, &delivery, lease_token, "destination_denied").await;
            return;
        }
    };
    let Some(token) = sign_logout_token(state, &delivery, subject, lease_token).await else {
        return;
    };
    let response = client
        .post(destination)
        .form(&[("logout_token", token)])
        .send()
        .await;
    match response {
        Ok(response) if response.status().is_success() => {
            delete_delivery(state, &delivery, lease_token, "delivered").await;
        }
        Ok(response) => {
            let status = response.status().as_u16();
            if status == 408 || status == 429 || status >= 500 {
                retry_or_delete(state, &delivery, lease_token, "endpoint_retryable_status").await;
            } else {
                delete_delivery(state, &delivery, lease_token, "endpoint_rejected").await;
            }
        }
        Err(_) => retry_or_delete(state, &delivery, lease_token, "transport_failed").await,
    }
}

/// The realm this claimed delivery may still target, or deletion when it no
/// longer can be delivered.
async fn claimable_realm<'a, R: Repository>(
    state: &'a SharedState<R>,
    delivery: &OidcLogoutDeliveryRecord,
    lease_token: &str,
) -> Option<&'a qid_core::config::RealmConfig> {
    let now = now_seconds();
    if now >= delivery.expires_at {
        delete_delivery(state, delivery, lease_token, "token_expired").await;
        return None;
    }
    let Some(realm) = state
        .config
        .realms
        .iter()
        .find(|realm| realm.id == delivery.realm_id && realm.issuer == delivery.issuer)
    else {
        delete_delivery(state, delivery, lease_token, "realm_changed").await;
        return None;
    };
    if !realm.protocols.oidc.logout.backchannel {
        delete_delivery(state, delivery, lease_token, "logout_disabled").await;
        return None;
    }
    Some(realm)
}

async fn delivery_subject<R: Repository>(
    state: &SharedState<R>,
    delivery: &OidcLogoutDeliveryRecord,
    lease_token: &str,
    subject_type: Option<&str>,
) -> Option<String> {
    let browser_session = match state.repo.get_session(&delivery.session_id).await {
        Ok(Some(session)) if session.realm_id == delivery.realm_id => session,
        Ok(_) => {
            delete_delivery(state, delivery, lease_token, "session_missing_or_foreign").await;
            return None;
        }
        Err(_) => {
            retry_or_delete(state, delivery, lease_token, "session_lookup_failed").await;
            return None;
        }
    };
    let families = match state
        .repo
        .list_token_families_for_session(&delivery.realm_id, &delivery.session_id)
        .await
    {
        Ok(families) => families,
        Err(_) => {
            retry_or_delete(state, delivery, lease_token, "participant_lookup_failed").await;
            return None;
        }
    };
    let family_subjects = families
        .iter()
        .filter(|family| {
            family.realm_id == delivery.realm_id
                && family.session_id.as_deref() == Some(delivery.session_id.as_str())
                && family.user_id == browser_session.user_id
                && family.client_registration_id.as_deref()
                    == Some(delivery.client_registration_id.as_str())
                && family.client_id == delivery.client_id
        })
        .map(|family| match family.pairwise_subject.as_deref() {
            Some(subject) => Some(subject.to_owned()),
            None if subject_type != Some("pairwise") => Some(family.user_id.clone()),
            None => None,
        })
        .collect::<Option<Vec<_>>>();
    let Some(mut family_subjects) = family_subjects else {
        delete_delivery(state, delivery, lease_token, "participant_identity_missing").await;
        return None;
    };
    family_subjects.sort();
    family_subjects.dedup();
    let [subject] = family_subjects.as_slice() else {
        delete_delivery(
            state,
            delivery,
            lease_token,
            "participant_identity_ambiguous",
        )
        .await;
        return None;
    };
    Some(subject.clone())
}

async fn sign_logout_token<R: Repository>(
    state: &SharedState<R>,
    delivery: &OidcLogoutDeliveryRecord,
    subject: String,
    lease_token: &str,
) -> Option<String> {
    let Ok(iat) = usize::try_from(delivery.issued_at) else {
        delete_delivery(state, delivery, lease_token, "invalid_claim_time").await;
        return None;
    };
    let Ok(exp) = usize::try_from(delivery.expires_at) else {
        delete_delivery(state, delivery, lease_token, "invalid_claim_time").await;
        return None;
    };
    let claims = JwtClaims {
        iss: Some(delivery.issuer.clone()),
        sub: Some(subject),
        aud: Some(Audience::single(delivery.client_id.clone())),
        exp: Some(exp),
        nbf: Some(iat),
        iat: Some(iat),
        jti: Some(delivery.jti.clone()),
        extra: {
            let mut extra = std::collections::HashMap::new();
            extra.insert(
                "events".into(),
                serde_json::json!({
                    "http://schemas.openid.net/event/backchannel-logout": {}
                }),
            );
            extra
        },
    };
    let token = match state.signer.sign_with_typ(&claims, "logout+jwt") {
        Ok(token) => token,
        Err(_) => {
            retry_or_delete(state, delivery, lease_token, "token_signing_failed").await;
            return None;
        }
    };
    Some(token)
}

async fn retry_or_delete<R: Repository>(
    state: &SharedState<R>,
    delivery: &OidcLogoutDeliveryRecord,
    lease_token: &str,
    reason: &'static str,
) {
    let retry_number = delivery.attempts.saturating_add(1);
    let delay = 1u64 << delivery.attempts.min(MAX_ATTEMPTS - 1);
    let available_at = now_seconds().saturating_add(delay);
    if retry_number < MAX_ATTEMPTS && available_at < delivery.expires_at {
        match state
            .repo
            .retry_oidc_logout_delivery(&delivery.id, lease_token, available_at)
            .await
        {
            Ok(true) => tracing::warn!(
                realm_id = %delivery.realm_id,
                client_id = %delivery.client_id,
                reason,
                attempt = retry_number,
                "OIDC logout callback will be retried"
            ),
            Ok(false) => tracing::debug!(
                realm_id = %delivery.realm_id,
                client_id = %delivery.client_id,
                reason = "delivery_lease_lost",
                "OIDC logout retry was not scheduled"
            ),
            Err(error) => tracing::warn!(
                realm_id = %delivery.realm_id,
                client_id = %delivery.client_id,
                reason = "retry_persistence_failed",
                error = %error,
                "OIDC logout retry could not be recorded"
            ),
        }
    } else {
        delete_delivery(state, delivery, lease_token, reason).await;
    }
}

async fn delete_delivery<R: Repository>(
    state: &SharedState<R>,
    delivery: &OidcLogoutDeliveryRecord,
    lease_token: &str,
    reason: &'static str,
) {
    match state
        .repo
        .delete_oidc_logout_delivery(&delivery.id, lease_token)
        .await
    {
        Ok(true) if reason != "delivered" => tracing::warn!(
            realm_id = %delivery.realm_id,
            client_id = %delivery.client_id,
            reason,
            "OIDC logout callback delivery ended"
        ),
        Ok(false) => tracing::debug!(
            realm_id = %delivery.realm_id,
            client_id = %delivery.client_id,
            reason = "delivery_lease_lost",
            "OIDC logout delivery was not removed"
        ),
        Err(error) => tracing::warn!(
            realm_id = %delivery.realm_id,
            client_id = %delivery.client_id,
            reason = "delivery_delete_failed",
            error = %error,
            "OIDC logout delivery remains recoverable"
        ),
        _ => {}
    }
}

fn now_seconds() -> u64 {
    qid_core::util::now_seconds()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_backoff_is_bounded_by_attempt_budget() {
        let delays = (0..MAX_ATTEMPTS)
            .map(|attempt| 1u64 << attempt.min(MAX_ATTEMPTS - 1))
            .collect::<Vec<_>>();
        assert_eq!(delays, vec![1, 2, 4, 8, 16]);
        assert_eq!(MAX_ATTEMPTS, 5);
    }
}
