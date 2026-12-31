use async_trait::async_trait;
use std::cmp::Reverse;
use std::collections::BinaryHeap;

use super::*;
use crate::domain::audit_retention_stream_id;

fn audit_event_in_scope(event: &AuditEvent, realm_id: Option<&RealmId>) -> bool {
    realm_id.is_none_or(|realm| event.realm_id.as_deref() == Some(realm.as_str()))
}

fn scoped_audit_events<'a>(
    events: &'a [AuditEvent],
    realm_id: Option<&'a RealmId>,
) -> impl Iterator<Item = &'a AuditEvent> {
    events
        .iter()
        .filter(move |event| audit_event_in_scope(event, realm_id))
}

pub(super) fn push_audit_event(events: &mut Vec<AuditEvent>, event: &AuditEvent) -> QidResult<()> {
    reject_duplicate_id(events.iter().any(|s| s.id == event.id), || {
        crate::domain::conflict::audit_event(&event.id)
    })?;
    let previous_hash = events
        .iter()
        .rfind(|s| s.realm_id == event.realm_id)
        .and_then(|event| event.event_hash.clone());
    events.push(event.clone().with_chain_hashes(previous_hash));
    Ok(())
}

#[async_trait]
impl AuditRepository for FileRepository {
    async fn append_audit_event(&self, event: &AuditEvent) -> QidResult<()> {
        let event = event.clone();
        self.commit_change(move |store| {
            push_audit_event(&mut store.audit_events, &event)?;
            Ok((
                (),
                Some(|store: &mut Store, ()| {
                    store.audit_events.pop();
                }),
            ))
        })
        .await
    }

    async fn list_audit_events(
        &self,
        realm_id: Option<&RealmId>,
        limit: usize,
    ) -> QidResult<Vec<AuditEvent>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let store = self.store.read().await;
        if limit >= store.audit_events.len() {
            let mut events: Vec<_> = scoped_audit_events(&store.audit_events, realm_id)
                .cloned()
                .collect();
            events.sort_by(|a, b| (b.created_at, &b.id).cmp(&(a.created_at, &a.id)));
            return Ok(events);
        }

        // Keep only the most recent `limit` references while scanning. Clone the
        // selected records after sorting their indices, not the full audit log.
        let mut selected = BinaryHeap::new();
        for (index, event) in store.audit_events.iter().enumerate() {
            if !audit_event_in_scope(event, realm_id) {
                continue;
            }
            let candidate = Reverse((event.created_at, event.id.as_str(), Reverse(index)));
            if selected.len() < limit {
                selected.push(candidate);
            } else if selected.peek().is_some_and(|oldest| candidate < *oldest) {
                selected.pop();
                selected.push(candidate);
            }
        }

        let mut events: Vec<_> = selected
            .into_iter()
            .map(|Reverse((_, _, Reverse(index)))| (index, store.audit_events[index].clone()))
            .collect();
        drop(store);
        events.sort_by(|(left_index, left), (right_index, right)| {
            right
                .created_at
                .cmp(&left.created_at)
                .then_with(|| right.id.cmp(&left.id))
                .then_with(|| left_index.cmp(right_index))
        });
        Ok(events.into_iter().map(|(_, event)| event).collect())
    }

    async fn count_audit_events(&self, realm_id: &RealmId) -> QidResult<u64> {
        let store = self.store.read().await;
        Ok(scoped_audit_events(&store.audit_events, Some(realm_id)).count() as u64)
    }

    async fn audit_retention_snapshot(
        &self,
        realm_id: Option<&RealmId>,
    ) -> QidResult<Vec<AuditEvent>> {
        let store = self.store.read().await;
        let mut events: Vec<_> = scoped_audit_events(&store.audit_events, realm_id)
            .cloned()
            .collect();
        events.sort_by(|a, b| (a.created_at, &a.id).cmp(&(b.created_at, &b.id)));
        Ok(events)
    }

    async fn verify_audit_chain(
        &self,
        realm_id: Option<&RealmId>,
    ) -> QidResult<AuditChainVerification> {
        let store = self.store.read().await;
        let events: Vec<_> = scoped_audit_events(&store.audit_events, realm_id).collect();
        if realm_id.is_some() {
            Ok(verify_audit_chain_linked(events))
        } else {
            Ok(verify_audit_chains_by_realm(events))
        }
    }

    async fn set_audit_retention_config(&self, config: &AuditRetentionConfig) -> QidResult<()> {
        let key = audit_retention_stream_id(config.realm_id.as_deref());
        let config = config.clone();
        self.commit_change(move |store| {
            let previous = store.audit_retention_configs.insert(key.clone(), config);
            Ok((
                (),
                Some(move |store: &mut Store, ()| {
                    store.audit_retention_configs.remove(&key);
                    if let Some(previous) = previous {
                        store.audit_retention_configs.insert(key, previous);
                    }
                }),
            ))
        })
        .await
    }

    async fn get_audit_retention_config(
        &self,
        realm_id: Option<&RealmId>,
    ) -> QidResult<Option<AuditRetentionConfig>> {
        let store = self.store.read().await;
        Ok(store
            .audit_retention_configs
            .get(&audit_retention_stream_id(realm_id.map(RealmId::as_str)))
            .cloned())
    }

    async fn plan_audit_retention(
        &self,
        realm_id: Option<&RealmId>,
        now_epoch: u64,
    ) -> QidResult<Option<AuditRetentionEnforcementPlan>> {
        let store = self.store.read().await;
        let Some(config) = store
            .audit_retention_configs
            .get(&audit_retention_stream_id(realm_id.map(RealmId::as_str)))
        else {
            return Ok(None);
        };
        let events: Vec<_> = scoped_audit_events(&store.audit_events, realm_id).collect();
        Ok(Some(plan_audit_retention_enforcement(
            config, now_epoch, events,
        )))
    }
}
