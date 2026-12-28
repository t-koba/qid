use async_trait::async_trait;

use super::audit::push_audit_event;
use super::*;
use crate::policy_rollout::{
    plan_policy_bundle_rollout, policy_rollout_audit_event, same_policy_bundle,
};

#[async_trait]
impl PolicyRepository for FileRepository {
    async fn create_policy_bundle(&self, bundle: &PolicyBundle) -> QidResult<()> {
        self.insert_new(bundle, |store| &mut store.policy_bundles)
            .await
    }

    async fn get_active_policy_bundle(
        &self,
        realm_id: &RealmId,
    ) -> QidResult<Option<PolicyBundle>> {
        let store = self.store.read().await;
        Ok(unique_match(
            store
                .policy_bundles
                .values()
                .filter(|b| b.realm_id == realm_id.0 && b.active),
            crate::domain::conflict::MULTIPLE_ACTIVE_POLICY_BUNDLES,
        )?
        .cloned())
    }

    async fn list_policy_bundles(&self, realm_id: &RealmId) -> QidResult<Vec<PolicyBundle>> {
        let store = self.store.read().await;
        let mut bundles: Vec<_> = store
            .policy_bundles
            .values()
            .filter(|b| b.realm_id == realm_id.0)
            .cloned()
            .collect();
        bundles.sort_by(|a, b| {
            std::cmp::Reverse(a.version)
                .cmp(&std::cmp::Reverse(b.version))
                .then_with(|| a.id.cmp(&b.id))
        });
        Ok(bundles)
    }

    async fn delete_policy_bundle(&self, id: &str) -> QidResult<()> {
        self.remove_where(id, |store| &mut store.policy_bundles, |_| true)
            .await
    }

    async fn replace_policy_bundles(
        &self,
        realm_id: &RealmId,
        desired: &[PolicyBundle],
        audit_event: &AuditEvent,
    ) -> QidResult<(Vec<PolicyBundle>, bool)> {
        let realm_id = realm_id.clone();
        let desired = desired.to_vec();
        let audit_event = audit_event.clone();
        self.commit_change(move |store| {
            if !store.realm_tenants.contains_key(realm_id.as_str()) {
                return Err(QidError::NotFound {
                    resource: format!("realm {}", realm_id.as_str()),
                });
            }
            let current: Vec<_> = store
                .policy_bundles
                .values()
                .filter(|bundle| bundle.realm_id == realm_id.0)
                .cloned()
                .collect();
            let next = plan_policy_bundle_rollout(&realm_id, &current, &desired)?;
            let current_by_id: HashMap<_, _> = current
                .iter()
                .map(|bundle| (bundle.id.as_str(), bundle))
                .collect();
            let mut previous = Vec::new();
            for bundle in &next {
                if let Some(existing) = store.policy_bundles.get(&bundle.id)
                    && (existing.realm_id != realm_id.0 || existing.name != bundle.name)
                {
                    return Err(QidError::Conflict {
                        message: format!("policy bundle record ID {} is already in use", bundle.id),
                    });
                }
                match current_by_id.get(bundle.id.as_str()) {
                    Some(existing) if same_policy_bundle(existing, bundle) => {}
                    Some(existing) => {
                        previous.push((bundle.id.clone(), Some((**existing).clone())))
                    }
                    None => previous.push((bundle.id.clone(), None)),
                }
            }
            let event = policy_rollout_audit_event(&audit_event, &realm_id, &next)?;
            if previous.is_empty() {
                return Ok(((next, false), None));
            }
            push_audit_event(&mut store.audit_events, &event)?;
            for bundle in &next {
                if previous.iter().any(|(id, _)| id == &bundle.id) {
                    store
                        .policy_bundles
                        .insert(bundle.id.clone(), bundle.clone());
                }
            }
            Ok((
                (next, true),
                Some(move |store: &mut Store, _| {
                    for (id, prior) in previous {
                        if let Some(prior) = prior {
                            store.policy_bundles.insert(id, prior);
                        } else {
                            store.policy_bundles.remove(&id);
                        }
                    }
                    store.audit_events.pop();
                }),
            ))
        })
        .await
    }
}
