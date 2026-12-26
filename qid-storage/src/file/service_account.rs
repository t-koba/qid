use async_trait::async_trait;

use super::*;

#[async_trait]
impl ServiceAccountRepository for FileRepository {
    async fn create_service_account(&self, sa: &ServiceAccount) -> QidResult<()> {
        self.commit_change(|store| {
            reject_duplicate_id(
                store.service_accounts.contains_key(&sa.id)
                    || store
                        .service_account_index
                        .owner(&sa.realm_id, &sa.client_id)
                        .is_some(),
                crate::domain::conflict::service_account,
            )?;
            store.put_service_account(sa.clone());
            let id = sa.id.clone();
            Ok((
                (),
                Some(move |store: &mut Store, ()| store.remove_service_account(&id)),
            ))
        })
        .await
    }

    async fn get_service_account_by_client_id(
        &self,
        realm_id: &str,
        client_id: &str,
    ) -> QidResult<Option<ServiceAccount>> {
        let store = self.store.read().await;
        Ok(store
            .service_account_index
            .owner(realm_id, client_id)
            .and_then(|id| store.service_accounts.get(id))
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
        self.commit_change(|store| {
            let old = store.service_accounts.get(id);
            if realm.is_some_and(|r| old.is_none_or(|a| a.realm_id != r)) {
                return Err(QidError::NotFound {
                    resource: crate::domain::resource::service_account(id),
                });
            }
            let Some(old) = old.cloned() else {
                return Ok(((), None));
            };
            store.remove_service_account(id);
            Ok((
                (),
                Some(move |store: &mut Store, ()| store.put_service_account(old)),
            ))
        })
        .await
    }
}
