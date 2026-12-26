use async_trait::async_trait;

use super::*;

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
}
