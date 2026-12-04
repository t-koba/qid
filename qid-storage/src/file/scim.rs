use async_trait::async_trait;

use super::*;
use crate::{
    ScimGroupAttribute, ScimGroupFilter, ScimListFilter, ScimMutation, ScimMutationResult,
    ScimMutator, ScimSubstring, ScimUserAttribute, ScimUserFilter,
};

/// The input is already ordered by ID. Count every match, cloning only the page.
fn filtered_page<'a, T: Clone + 'a>(
    matches: impl Iterator<Item = &'a T>,
    offset: usize,
    limit: usize,
) -> (usize, Vec<T>) {
    let mut total = 0;
    let mut page = Vec::new();
    for resource in matches {
        if total >= offset && page.len() < limit {
            page.push(resource.clone());
        }
        total += 1;
    }
    (total, page)
}

fn matches_substring(stored: Option<&str>, op: ScimSubstring, value: &str) -> bool {
    stored
        .filter(|stored| !stored.is_empty())
        .is_some_and(|stored| match op {
            ScimSubstring::Contains => stored.contains(value),
            ScimSubstring::StartsWith => stored.starts_with(value),
            ScimSubstring::EndsWith => stored.ends_with(value),
        })
}

#[async_trait]
impl ScimRepository for FileRepository {
    async fn get_hr_receipt(
        &self,
        realm_id: &str,
        provider_id: &str,
    ) -> QidResult<Option<crate::HrReceipt>> {
        self.read_hr_receipt(realm_id, provider_id).await
    }
    async fn apply_hr_batch(&self, batch: &crate::HrBatch) -> QidResult<crate::HrBatchResult> {
        self.commit_hr_batch(batch).await
    }

    async fn create_scim_user(&self, user: &ScimUser) -> QidResult<()> {
        self.insert_new(user, |store| &mut store.scim_users).await
    }

    async fn get_scim_user(&self, id: &str) -> QidResult<Option<ScimUser>> {
        Ok(self.map_get(|store| store.scim_users.get(id)).await)
    }

    async fn list_scim_users(&self, realm_id: &RealmId) -> QidResult<Vec<ScimUser>> {
        self.list_scim_users_page(realm_id, 0, usize::MAX).await
    }

    async fn list_scim_users_page(
        &self,
        realm_id: &RealmId,
        offset: usize,
        limit: usize,
    ) -> QidResult<Vec<ScimUser>> {
        let store = self.store.read().await;
        Ok(store
            .scim_users
            .values()
            .filter(|u| u.realm_id == realm_id.0)
            .skip(offset)
            .take(limit)
            .cloned()
            .collect())
    }

    async fn list_filtered_scim_users(
        &self,
        realm_id: &RealmId,
        filters: &ScimListFilter<ScimUserFilter>,
        offset: usize,
        limit: usize,
    ) -> QidResult<(usize, Vec<ScimUser>)> {
        let store = self.store.read().await;
        let matches = store.scim_users.values().filter(|u| {
            let enterprise = |attribute: &crate::ScimEnterpriseAttribute| {
                u.enterprise_json
                    .get(attribute.key())
                    .and_then(serde_json::Value::as_str)
            };
            u.realm_id == realm_id.0
                && filters.matches(&|filter| match filter {
                    ScimUserFilter::UserName(value) => &u.user_name == value,
                    ScimUserFilter::ExternalId(value) => u.external_id.as_ref() == Some(value),
                    ScimUserFilter::Active(value) => u.active == *value,
                    ScimUserFilter::Enterprise(attribute, value) => {
                        enterprise(attribute) == Some(value.as_str())
                    }
                    ScimUserFilter::UserNameNotEqual(value) => {
                        !u.user_name.is_empty() && &u.user_name != value
                    }
                    ScimUserFilter::ExternalIdNotEqual(value) => u
                        .external_id
                        .as_ref()
                        .is_some_and(|id| !id.is_empty() && id != value),
                    ScimUserFilter::ActiveNotEqual(value) => u.active != *value,
                    ScimUserFilter::EnterpriseNotEqual(attribute, value) => enterprise(attribute)
                        .is_some_and(|stored| !stored.is_empty() && stored != value),
                    ScimUserFilter::UserNameSubstring(op, value) => {
                        matches_substring(Some(&u.user_name), *op, value)
                    }
                    ScimUserFilter::ExternalIdSubstring(op, value) => {
                        matches_substring(u.external_id.as_deref(), *op, value)
                    }
                    ScimUserFilter::EnterpriseSubstring(attribute, op, value) => {
                        matches_substring(enterprise(attribute), *op, value)
                    }
                    ScimUserFilter::Present(attribute) => match attribute {
                        ScimUserAttribute::UserName => !u.user_name.is_empty(),
                        ScimUserAttribute::ExternalId => {
                            u.external_id.as_ref().is_some_and(|id| !id.is_empty())
                        }
                        ScimUserAttribute::Active => true,
                        ScimUserAttribute::Enterprise(attribute) => {
                            enterprise(attribute).is_some_and(|value| !value.is_empty())
                        }
                    },
                    ScimUserFilter::Custom {
                        schema,
                        attribute,
                        multi_valued,
                        predicate,
                    } => u
                        .custom_attributes
                        .get(schema)
                        .and_then(|attrs| attrs.get(attribute))
                        .is_some_and(|stored| predicate.matches(stored, *multi_valued)),
                })
        });
        Ok(filtered_page(matches, offset, limit))
    }

    async fn count_scim_users(&self, realm_id: &RealmId) -> QidResult<usize> {
        let store = self.store.read().await;
        Ok(store
            .scim_users
            .values()
            .filter(|u| u.realm_id == realm_id.0)
            .count())
    }

    async fn update_scim_user(&self, user: &ScimUser) -> QidResult<()> {
        self.mutate_scim_user(
            &user.id,
            Box::new(|_| Ok(ScimMutation::Replace(user.clone()))),
        )
        .await
        .map(|_| ())
    }

    async fn mutate_scim_user(
        &self,
        id: &str,
        mutation: ScimMutator<'_, ScimUser>,
    ) -> QidResult<Option<ScimMutationResult<ScimUser>>> {
        self.mutate_resource(id, mutation, |store| &mut store.scim_users)
            .await
    }

    async fn create_scim_group(&self, group: &ScimGroup) -> QidResult<()> {
        self.insert_new(group, |store| &mut store.scim_groups).await
    }

    async fn list_scim_groups(&self, realm_id: &RealmId) -> QidResult<Vec<ScimGroup>> {
        self.list_scim_groups_page(realm_id, 0, usize::MAX).await
    }

    async fn list_scim_groups_page(
        &self,
        realm_id: &RealmId,
        offset: usize,
        limit: usize,
    ) -> QidResult<Vec<ScimGroup>> {
        let store = self.store.read().await;
        Ok(store
            .scim_groups
            .values()
            .filter(|g| g.realm_id == realm_id.0)
            .skip(offset)
            .take(limit)
            .cloned()
            .collect())
    }

    async fn list_filtered_scim_groups(
        &self,
        realm_id: &RealmId,
        filters: &ScimListFilter<ScimGroupFilter>,
        offset: usize,
        limit: usize,
    ) -> QidResult<(usize, Vec<ScimGroup>)> {
        let store = self.store.read().await;
        let matches = store.scim_groups.values().filter(|g| {
            g.realm_id == realm_id.0
                && filters.matches(&|filter| match filter {
                    ScimGroupFilter::DisplayName(value) => &g.display_name == value,
                    ScimGroupFilter::ExternalId(value) => g.external_id.as_ref() == Some(value),
                    ScimGroupFilter::DisplayNameNotEqual(value) => {
                        !g.display_name.is_empty() && &g.display_name != value
                    }
                    ScimGroupFilter::ExternalIdNotEqual(value) => g
                        .external_id
                        .as_ref()
                        .is_some_and(|id| !id.is_empty() && id != value),
                    ScimGroupFilter::Substring(attribute, op, value) => matches_substring(
                        match attribute {
                            ScimGroupAttribute::DisplayName => Some(&g.display_name),
                            ScimGroupAttribute::ExternalId => g.external_id.as_deref(),
                        },
                        *op,
                        value,
                    ),
                    ScimGroupFilter::Present(ScimGroupAttribute::DisplayName) => {
                        !g.display_name.is_empty()
                    }
                    ScimGroupFilter::Present(ScimGroupAttribute::ExternalId) => {
                        g.external_id.as_ref().is_some_and(|id| !id.is_empty())
                    }
                })
        });
        Ok(filtered_page(matches, offset, limit))
    }

    async fn count_scim_groups(&self, realm_id: &RealmId) -> QidResult<usize> {
        let store = self.store.read().await;
        Ok(store
            .scim_groups
            .values()
            .filter(|g| g.realm_id == realm_id.0)
            .count())
    }

    async fn get_scim_group(&self, id: &str) -> QidResult<Option<ScimGroup>> {
        Ok(self.map_get(|store| store.scim_groups.get(id)).await)
    }

    async fn update_scim_group(&self, group: &ScimGroup) -> QidResult<()> {
        self.mutate_scim_group(
            &group.id,
            Box::new(|_| Ok(ScimMutation::Replace(group.clone()))),
        )
        .await
        .map(|_| ())
    }

    async fn mutate_scim_group(
        &self,
        id: &str,
        mutation: ScimMutator<'_, ScimGroup>,
    ) -> QidResult<Option<ScimMutationResult<ScimGroup>>> {
        self.mutate_resource(id, mutation, |store| &mut store.scim_groups)
            .await
    }

    async fn upsert_scim_device(&self, device: &ScimDeviceRecord) -> QidResult<()> {
        let mut store = self.store.write().await;
        crate::ownership::ensure_same_binding(
            store
                .scim_devices
                .get(&device.id)
                .map(|existing| &existing.realm_id),
            &device.realm_id,
            || "SCIM device ID belongs to another realm".to_string(),
        )?;
        store.scim_devices.insert(device.id.clone(), device.clone());
        drop(store);
        self.save().await
    }

    async fn get_scim_device(&self, id: &str) -> QidResult<Option<ScimDeviceRecord>> {
        Ok(self.map_get(|store| store.scim_devices.get(id)).await)
    }

    async fn list_scim_devices(&self, realm_id: &RealmId) -> QidResult<Vec<ScimDeviceRecord>> {
        let store = self.store.read().await;
        let mut devices: Vec<_> = store
            .scim_devices
            .values()
            .filter(|device| device.realm_id == realm_id.0)
            .cloned()
            .collect();
        devices.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(devices)
    }

    async fn delete_scim_device(&self, id: &str, realm: Option<&str>) -> QidResult<bool> {
        let mut store = self.store.write().await;
        let in_scope =
            realm.is_none_or(|r| store.scim_devices.get(id).is_some_and(|d| d.realm_id == r));
        let removed = in_scope && store.scim_devices.remove(id).is_some();
        drop(store);
        if removed {
            self.save().await?;
        }
        Ok(removed)
    }

    async fn upsert_scim_event_subscription(
        &self,
        subscription: &ScimEventSubscriptionRecord,
    ) -> QidResult<()> {
        let mut store = self.store.write().await;
        let mut subscription = subscription.clone();
        let existing = store.scim_event_subscriptions.get(&subscription.id);
        crate::ownership::ensure_same_binding(
            existing.map(|existing| &existing.realm_id),
            &subscription.realm_id,
            || "SCIM event subscription ID belongs to another realm".to_string(),
        )?;
        subscription.created_at = existing.map_or(subscription.created_at, |s| s.created_at);
        store
            .scim_event_subscriptions
            .insert(subscription.id.clone(), subscription);
        drop(store);
        self.save().await
    }

    async fn get_scim_event_subscription(
        &self,
        id: &str,
    ) -> QidResult<Option<ScimEventSubscriptionRecord>> {
        let store = self.store.read().await;
        Ok(store.scim_event_subscriptions.get(id).cloned())
    }

    async fn list_scim_event_subscriptions(
        &self,
        realm_id: &RealmId,
    ) -> QidResult<Vec<ScimEventSubscriptionRecord>> {
        let store = self.store.read().await;
        let mut subscriptions: Vec<_> = store
            .scim_event_subscriptions
            .values()
            .filter(|subscription| subscription.realm_id == realm_id.0)
            .cloned()
            .collect();
        subscriptions.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(subscriptions)
    }

    async fn delete_scim_event_subscription(
        &self,
        id: &str,
        realm: Option<&str>,
    ) -> QidResult<bool> {
        let mut store = self.store.write().await;
        let existing = store.scim_event_subscriptions.get(id);
        let in_scope = realm.is_none_or(|r| existing.is_some_and(|d| d.realm_id == r));
        let removed = in_scope && store.scim_event_subscriptions.remove(id).is_some();
        drop(store);
        if removed {
            self.save().await?;
        }
        Ok(removed)
    }
}

impl FileRepository {
    /// Apply the callback under the exclusive store lock and flush applied writes.
    async fn mutate_resource<T: super::insert::InsertIdentity>(
        &self,
        id: &str,
        mutation: ScimMutator<'_, T>,
        resources: fn(&mut Store) -> &mut BTreeMap<String, T>,
    ) -> QidResult<Option<ScimMutationResult<T>>> {
        let mut store = self.store.write().await;
        let resources = resources(&mut store);
        let Some(current) = resources.get(id) else {
            return Ok(None);
        };
        let resource = match mutation(current)? {
            ScimMutation::Reject => return Ok(None),
            ScimMutation::Unchanged => {
                return Ok(Some(ScimMutationResult {
                    resource: current.clone(),
                    changed: false,
                }));
            }
            ScimMutation::Replace(replacement) => {
                if current.id() != replacement.id()
                    || current.identity().map(|(realm, _)| realm)
                        != replacement.identity().map(|(realm, _)| realm)
                {
                    return Err(QidError::BadRequest {
                        message: "serialized mutation cannot change resource identity".into(),
                    });
                }
                if resources
                    .iter()
                    .any(|(key, stored)| key != id && stored.identity() == replacement.identity())
                {
                    return Err(QidError::Storage {
                        message: format!("{} already exists in realm", T::IDENTITY),
                    });
                }
                resources.insert(id.to_string(), replacement.clone());
                replacement
            }
            ScimMutation::Delete => resources.remove(id).ok_or_else(|| QidError::Internal {
                message: "SCIM row disappeared".into(),
            })?,
        };
        drop(store);
        self.save().await?;
        Ok(Some(ScimMutationResult {
            resource,
            changed: true,
        }))
    }
}
