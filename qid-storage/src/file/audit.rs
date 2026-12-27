use async_trait::async_trait;

use super::*;
use crate::domain::audit_retention_stream_id;

fn scoped_audit_events<'a>(
    events: &'a [AuditEvent],
    realm_id: Option<&'a RealmId>,
) -> impl Iterator<Item = &'a AuditEvent> {
    events.iter().filter(move |event| {
        realm_id.is_none_or(|realm| event.realm_id.as_deref() == Some(realm.as_str()))
    })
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
        let store = self.store.read().await;
        let mut events: Vec<_> = scoped_audit_events(&store.audit_events, realm_id)
            .cloned()
            .collect();
        events.sort_by(|a, b| (b.created_at, &b.id).cmp(&(a.created_at, &a.id)));
        events.truncate(limit);
        Ok(events)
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
