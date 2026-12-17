use crate::traits::OidcLogoutRevocationResult;
use async_trait::async_trait;
use rand::RngCore as _;

use super::*;

const MAX_LOGOUT_DELIVERY_BATCH: usize = 1_000;

impl FileRepository {
    /// Commit a store candidate before publishing it to readers. This operation
    /// forces a durable write even for interval-flush repositories; dropping
    /// the caller cannot cancel the transaction or expose an uncommitted queue.
    async fn mutate_logout_store<T, D, F>(&self, detect: D, mutate: F) -> QidResult<Option<T>>
    where
        T: Send + 'static,
        D: FnOnce(&Store) -> bool + Send + 'static,
        F: FnOnce(&mut Store) -> QidResult<T> + Send + 'static,
    {
        let repo = self.clone();
        tokio::spawn(async move {
            let save = repo.save_lock.lock().await;
            let mut store = repo.store.write().await;
            if !detect(&store) {
                return Ok(None);
            }
            let mut candidate = store.clone();
            let result = mutate(&mut candidate)?;
            let content = serde_json::to_string(&candidate).map_err(|_| QidError::Internal {
                message: "OIDC logout delivery serialization failed".into(),
            })?;
            if let Err(error) = repo.write_store_content_locked(&save, &content).await {
                // A write failure before rename leaves the old state. If a
                // failure is reported after rename, keep the live view aligned
                // with the durable file but return the uncertain outcome.
                if tokio::fs::read(&repo.path).await.ok().as_deref() == Some(content.as_bytes()) {
                    *store = candidate;
                    repo.dirty.store(false, Ordering::Release);
                }
                return Err(error);
            }
            *store = candidate;
            repo.dirty.store(false, Ordering::Release);
            Ok(Some(result))
        })
        .await
        .map_err(|error| QidError::Internal {
            message: format!("OIDC logout delivery storage task failed: {error}"),
        })?
    }
}

#[async_trait]
impl OidcLogoutDeliveryRepository for FileRepository {
    async fn revoke_session_and_enqueue_oidc_logout_deliveries(
        &self,
        session_id: &str,
        realm_id: &str,
        expected_family_ids: Option<&[String]>,
        deliveries: &[OidcLogoutDeliveryRecord],
        max_pending_deliveries: usize,
    ) -> QidResult<OidcLogoutRevocationResult> {
        crate::traits::validate_oidc_logout_delivery_batch(session_id, realm_id, deliveries)?;
        let (detect_id, detect_realm) = (session_id.to_owned(), realm_id.to_owned());
        let event_session_id = session_id.to_owned();
        let event_realm_id = realm_id.to_owned();
        let session_id = session_id.to_owned();
        let realm_id = realm_id.to_owned();
        let delivery_ids: Vec<_> = deliveries
            .iter()
            .map(|delivery| delivery.id.clone())
            .collect();
        let deliveries = deliveries.to_vec();
        let expected_family_ids = expected_family_ids.map(<[String]>::to_vec);
        let result = self
            .mutate_logout_store(
                move |store| {
                    store
                        .sessions
                        .get(&detect_id)
                        .is_some_and(|session| session.realm_id == detect_realm && !session.revoked)
                },
                move |store| {
                    if let Some(mut expected_family_ids) = expected_family_ids {
                        let mut current_family_ids: Vec<_> = store
                            .token_families
                            .values()
                            .filter(|family| {
                                family.realm_id == realm_id
                                    && family.session_id.as_deref() == Some(session_id.as_str())
                            })
                            .map(|family| family.id.clone())
                            .collect();
                        current_family_ids.sort_unstable();
                        expected_family_ids.sort_unstable();
                        if current_family_ids != expected_family_ids {
                            return Ok(OidcLogoutRevocationResult::ParticipantsChanged);
                        }
                    }
                    if !deliveries.is_empty()
                        && store
                            .oidc_logout_deliveries
                            .values()
                            .filter(|delivery| delivery.realm_id == realm_id)
                            .count()
                            .saturating_add(deliveries.len())
                            > max_pending_deliveries
                    {
                        return Err(QidError::PublicStorage {
                            message: "OIDC logout delivery capacity reached".into(),
                        });
                    }
                    if deliveries
                        .iter()
                        .any(|delivery| store.oidc_logout_deliveries.contains_key(&delivery.id))
                    {
                        return Err(QidError::Conflict {
                            message: "OIDC logout delivery ID already exists".into(),
                        });
                    }
                    let session = store
                        .sessions
                        .get_mut(&session_id)
                        .filter(|session| session.realm_id == realm_id && !session.revoked)
                        .ok_or_else(|| QidError::Internal {
                            message: "session changed during atomic OIDC logout admission".into(),
                        })?;
                    session.revoked = true;
                    let revoked = session.clone();
                    for delivery in deliveries {
                        store
                            .oidc_logout_delivery_due
                            .insert((delivery.available_at, delivery.id.clone()));
                        store
                            .oidc_logout_delivery_expiries
                            .insert((delivery.expires_at, delivery.id.clone()));
                        store
                            .oidc_logout_deliveries
                            .insert(delivery.id.clone(), delivery);
                    }
                    Ok(OidcLogoutRevocationResult::Revoked(Box::new(revoked)))
                },
            )
            .await;
        let result = match result {
            Ok(result) => result,
            Err(error) => {
                let store = self.store.read().await;
                if let Some(session) = store.sessions.get(&event_session_id)
                    && session.realm_id == event_realm_id
                    && session.revoked
                    && delivery_ids
                        .iter()
                        .all(|id| store.oidc_logout_deliveries.contains_key(id))
                {
                    crate::traits::publish_session_revoked(
                        session.realm_id.clone(),
                        session.user_id.clone(),
                        &session.id,
                    );
                }
                return Err(error);
            }
        };
        let result = result.unwrap_or(OidcLogoutRevocationResult::SessionUnavailable);
        if let OidcLogoutRevocationResult::Revoked(session) = &result {
            crate::traits::publish_session_revoked(
                session.realm_id.clone(),
                session.user_id.clone(),
                &session.id,
            );
        }
        Ok(result)
    }

    async fn claim_oidc_logout_deliveries(
        &self,
        now: u64,
        lease_until: u64,
        limit: usize,
    ) -> QidResult<Vec<OidcLogoutDeliveryRecord>> {
        if lease_until <= now || lease_until > i64::MAX as u64 {
            return Err(QidError::BadRequest {
                message: "OIDC logout delivery lease must end in the storage range and future"
                    .into(),
            });
        }
        let limit = limit.min(MAX_LOGOUT_DELIVERY_BATCH);
        if limit == 0 {
            return Ok(Vec::new());
        }
        let mut token_bytes = [0u8; 16];
        rand::rngs::OsRng
            .try_fill_bytes(&mut token_bytes)
            .map_err(|_| QidError::Internal {
                message: "failed to generate OIDC logout delivery lease token".into(),
            })?;
        let token = hex::encode(token_bytes);
        self.mutate_logout_store(
            move |store| {
                store
                    .oidc_logout_delivery_due
                    .iter()
                    .take_while(|(available_at, _)| *available_at <= now)
                    .filter(|(_, id)| {
                        store
                            .oidc_logout_deliveries
                            .get(id)
                            .is_some_and(|delivery| delivery.expires_at > now)
                    })
                    .take(limit)
                    .next()
                    .is_some()
            },
            move |store| {
                let due = store
                    .oidc_logout_delivery_due
                    .iter()
                    .take_while(|(available_at, _)| *available_at <= now)
                    .filter(|(_, id)| {
                        store
                            .oidc_logout_deliveries
                            .get(id)
                            .is_some_and(|delivery| delivery.expires_at > now)
                    })
                    .take(limit)
                    .map(|(_, id)| id.clone())
                    .collect::<Vec<_>>();
                let mut claimed = Vec::with_capacity(due.len());
                for id in due {
                    let delivery = store.oidc_logout_deliveries.get_mut(&id).ok_or_else(|| {
                        QidError::Internal {
                            message: "OIDC logout due index references a missing delivery".into(),
                        }
                    })?;
                    store
                        .oidc_logout_delivery_due
                        .remove(&(delivery.available_at, id.clone()));
                    delivery.available_at = lease_until;
                    delivery.lease_until = Some(lease_until);
                    delivery.lease_token = Some(token.clone());
                    store
                        .oidc_logout_delivery_due
                        .insert((lease_until, id.clone()));
                    claimed.push(delivery.clone());
                }
                Ok(claimed)
            },
        )
        .await
        .map(|result| result.unwrap_or_default())
    }

    async fn retry_oidc_logout_delivery(
        &self,
        id: &str,
        lease_token: &str,
        available_at: u64,
    ) -> QidResult<bool> {
        if available_at > i64::MAX as u64 {
            return Err(QidError::BadRequest {
                message: "OIDC logout retry time exceeds storage range".into(),
            });
        }
        let (detect_id, detect_token) = (id.to_owned(), lease_token.to_owned());
        let id = id.to_owned();
        self.mutate_logout_store(
            move |store| {
                store
                    .oidc_logout_deliveries
                    .get(&detect_id)
                    .is_some_and(|delivery| {
                        delivery.lease_token.as_deref() == Some(&detect_token)
                            && available_at < delivery.expires_at
                    })
            },
            move |store| {
                let delivery = store.oidc_logout_deliveries.get_mut(&id).ok_or_else(|| {
                    QidError::Internal {
                        message: "OIDC logout delivery disappeared during retry".into(),
                    }
                })?;
                let old_available_at = delivery.available_at;
                delivery.attempts =
                    delivery
                        .attempts
                        .checked_add(1)
                        .ok_or_else(|| QidError::Internal {
                            message: "OIDC logout delivery attempt count overflow".into(),
                        })?;
                delivery.available_at = available_at;
                delivery.lease_until = None;
                delivery.lease_token = None;
                store
                    .oidc_logout_delivery_due
                    .remove(&(old_available_at, id.clone()));
                store.oidc_logout_delivery_due.insert((available_at, id));
                Ok(())
            },
        )
        .await
        .map(|result| result.is_some())
    }

    async fn delete_oidc_logout_delivery(&self, id: &str, lease_token: &str) -> QidResult<bool> {
        let (detect_id, detect_token) = (id.to_owned(), lease_token.to_owned());
        let id = id.to_owned();
        self.mutate_logout_store(
            move |store| {
                store
                    .oidc_logout_deliveries
                    .get(&detect_id)
                    .is_some_and(|delivery| delivery.lease_token.as_deref() == Some(&detect_token))
            },
            move |store| {
                let delivery =
                    store
                        .oidc_logout_deliveries
                        .remove(&id)
                        .ok_or_else(|| QidError::Internal {
                            message: "OIDC logout delivery disappeared during delete".into(),
                        })?;
                store
                    .oidc_logout_delivery_due
                    .remove(&(delivery.available_at, id.clone()));
                store
                    .oidc_logout_delivery_expiries
                    .remove(&(delivery.expires_at, id));
                Ok(())
            },
        )
        .await
        .map(|result| result.is_some())
    }

    async fn cleanup_expired_oidc_logout_deliveries(
        &self,
        now: u64,
        limit: usize,
    ) -> QidResult<u64> {
        let limit = limit.min(MAX_LOGOUT_DELIVERY_BATCH);
        if limit == 0 {
            return Ok(0);
        }
        self.mutate_logout_store(
            move |store| {
                store
                    .oidc_logout_delivery_expiries
                    .iter()
                    .take_while(|(expires_at, _)| *expires_at <= now)
                    .take(limit)
                    .next()
                    .is_some()
            },
            move |store| {
                let expired = store
                    .oidc_logout_delivery_expiries
                    .iter()
                    .take_while(|(expires_at, _)| *expires_at <= now)
                    .take(limit)
                    .map(|(_, id)| id.clone())
                    .collect::<Vec<_>>();
                for id in &expired {
                    if let Some(delivery) = store.oidc_logout_deliveries.remove(id) {
                        store
                            .oidc_logout_delivery_due
                            .remove(&(delivery.available_at, id.clone()));
                        store
                            .oidc_logout_delivery_expiries
                            .remove(&(delivery.expires_at, id.clone()));
                    }
                }
                Ok(expired.len() as u64)
            },
        )
        .await
        .map(|result| result.unwrap_or_default())
    }
}

#[cfg(test)]
#[path = "oidc_logout_delivery_tests.rs"]
mod tests;
