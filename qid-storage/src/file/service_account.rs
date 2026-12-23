use async_trait::async_trait;

use super::*;

#[async_trait]
impl ServiceAccountRepository for FileRepository {
    async fn create_service_account(&self, sa: &ServiceAccount) -> QidResult<()> {
        let mut store = self.store.write().await;
        let accounts = &mut store.service_accounts;
        reject_duplicate_id(
            accounts.contains_key(&sa.id)
                || accounts
                    .values()
                    .any(|a| a.realm_id == sa.realm_id && a.client_id == sa.client_id),
            crate::domain::conflict::service_account,
        )?;
        store.put_service_account(sa.clone());
        drop(store);
        self.save().await
    }

    async fn get_service_account_by_client_id(
        &self,
        realm_id: &str,
        client_id: &str,
    ) -> QidResult<Option<ServiceAccount>> {
        let store = self.store.read().await;
        let matches = store
            .service_accounts
            .values()
            .filter(|sa| sa.realm_id == realm_id && sa.client_id == client_id);
        Ok(unique_match(
            matches,
            "ambiguous service account realm/client identity; repair externally",
        )?
        .cloned())
    }

    async fn list_service_account_ids_after(
        &self,
        realm_id: &str,
        after_id: Option<&str>,
        limit: usize,
    ) -> QidResult<Vec<String>> {
        let store = self.store.read().await;
        Ok(store
            .service_account_index
            .page(realm_id, after_id, limit, false))
    }

    async fn list_service_account_client_ids_after(
        &self,
        realm_id: &str,
        after_id: Option<&str>,
        limit: usize,
    ) -> QidResult<Vec<String>> {
        let store = self.store.read().await;
        Ok(store
            .service_account_index
            .page(realm_id, after_id, limit, true))
    }

    async fn list_service_accounts_page(
        &self,
        realm_id: &str,
        offset: usize,
        limit: usize,
    ) -> QidResult<Vec<ServiceAccount>> {
        let store = self.store.read().await;
        Ok(store
            .service_accounts
            .values()
            .filter(|record| record.realm_id == realm_id)
            .skip(offset)
            .take(limit)
            .cloned()
            .collect())
    }

    async fn delete_service_account(&self, realm: Option<&str>, id: &str) -> QidResult<()> {
        let mut store = self.store.write().await;
        let accounts = &store.service_accounts;
        if realm.is_some_and(|r| accounts.get(id).is_none_or(|a| a.realm_id != r)) {
            return crate::ownership::ensure_row_present(0, || {
                crate::domain::resource::service_account(id)
            });
        }
        store.remove_service_account(id);
        drop(store);
        self.save().await
    }
}
