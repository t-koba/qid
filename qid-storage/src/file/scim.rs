use async_trait::async_trait;

use super::{
    insert::{InsertIdentity, InsertMap, insert_new_record},
    *,
};
use crate::{
    ScimCreate, ScimCreateError, ScimGroupAttribute, ScimGroupFilter, ScimListFilter, ScimMutation,
    ScimMutationResult, ScimMutator, ScimUserAttribute, ScimUserFilter, ScimUserSort,
    scim_filter::{matches_caseless, user_name_sort_key},
};

type Names = BTreeMap<Vec<u8>, BTreeSet<String>>;

/// Keep both traversal orders under the store lock. Persist only the rows;
/// the per-realm sort index is derived on load and updated with each write.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(transparent)]
pub(super) struct ScimUsers {
    rows: BTreeMap<String, ScimUser>,
    #[serde(skip)]
    by_name: BTreeMap<String, Names>,
}

impl<'de> Deserialize<'de> for ScimUsers {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let rows = BTreeMap::<String, ScimUser>::deserialize(deserializer)?;
        let mut by_name = BTreeMap::new();
        for (id, row) in &rows {
            Self::index(&mut by_name, id, row);
        }
        Ok(Self { rows, by_name })
    }
}

impl Deref for ScimUsers {
    type Target = BTreeMap<String, ScimUser>;

    fn deref(&self) -> &Self::Target {
        &self.rows
    }
}

impl ScimUsers {
    fn index(by_name: &mut BTreeMap<String, Names>, id: &str, row: &ScimUser) {
        by_name
            .entry(row.realm_id.clone())
            .or_default()
            .entry(user_name_sort_key(&row.user_name))
            .or_default()
            .insert(id.to_owned());
    }

    pub(super) fn delete_realm(&mut self, realm: &str) {
        self.rows.retain(|_, row| row.realm_id != realm);
        self.by_name.remove(realm);
    }

    fn sorted(&self, realm: &str, descending: bool) -> impl Iterator<Item = &ScimUser> {
        let mut names = self
            .by_name
            .get(realm)
            .into_iter()
            .flat_map(BTreeMap::values);
        // Only reverse the primary key; ties always use ID ascending.
        std::iter::from_fn(move || {
            if descending {
                names.next_back()
            } else {
                names.next()
            }
        })
        .flatten()
        .map(|id| &self.rows[id])
    }
}

impl InsertMap<ScimUser> for ScimUsers {
    fn contains_id(&self, id: &str) -> bool {
        self.rows.contains_id(id)
    }

    fn has_identity(&self, identity: (&str, &str)) -> bool {
        self.rows.has_identity(identity)
    }

    fn insert_record(&mut self, id: String, row: ScimUser) {
        self.remove(&id);
        Self::index(&mut self.by_name, &id, &row);
        self.rows.insert(id, row);
    }
}

trait ScimRows<T>: InsertMap<T> {
    fn rows(&self) -> &BTreeMap<String, T>;
    fn remove(&mut self, id: &str) -> Option<T>;
}

impl ScimRows<ScimUser> for ScimUsers {
    fn rows(&self) -> &BTreeMap<String, ScimUser> {
        &self.rows
    }

    fn remove(&mut self, id: &str) -> Option<ScimUser> {
        let row = self.rows.remove(id)?;
        if let Some(realm) = self.by_name.get_mut(&row.realm_id) {
            let key = user_name_sort_key(&row.user_name);
            if let Some(ids) = realm.get_mut(&key) {
                ids.remove(id);
                if ids.is_empty() {
                    realm.remove(&key);
                }
            }
            if realm.is_empty() {
                self.by_name.remove(&row.realm_id);
            }
        }
        Some(row)
    }
}

impl ScimRows<ScimGroup> for BTreeMap<String, ScimGroup> {
    fn rows(&self) -> &Self {
        self
    }

    fn remove(&mut self, id: &str) -> Option<ScimGroup> {
        BTreeMap::remove(self, id)
    }
}

// Undo only rows this batch inserted, while it still owns the store lock.
fn rollback_scim_creates(store: &mut Store, users: &[String], groups: &[String]) {
    for id in users {
        ScimRows::<ScimUser>::remove(&mut store.scim_users, id);
    }
    for id in groups {
        ScimRows::<ScimGroup>::remove(&mut store.scim_groups, id);
    }
}

/// The input is already in the requested order. Count every match, cloning only the page.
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

    async fn create_scim_batch(&self, records: &[ScimCreate<'_>]) -> Result<(), ScimCreateError> {
        if records.is_empty() {
            return Ok(());
        }
        let save = if self.flush_mode == FileFlushMode::Immediate {
            Some(self.save_lock.clone().lock_owned().await)
        } else {
            None
        };
        let mut store = self.store.clone().write_owned().await;
        let mut users = Vec::new();
        let mut groups = Vec::new();
        for (index, record) in records.iter().enumerate() {
            let result = match record {
                ScimCreate::User(user) => insert_new_record(&mut store.scim_users, *user)
                    .map(|()| users.push(user.id.clone())),
                ScimCreate::Group(group) => insert_new_record(&mut store.scim_groups, *group)
                    .map(|()| groups.push(group.id.clone())),
            };
            if let Err(error) = result {
                rollback_scim_creates(&mut store, &users, &groups);
                return Err(ScimCreateError {
                    index: Some(index),
                    error,
                });
            }
        }

        // Keep the store lock through persistence or rollback even if the
        // caller is cancelled. Interval mode marks the complete batch dirty;
        // immediate mode writes it while holding the save lock.
        let repo = self.clone();
        tokio::spawn(async move {
            let result = if let Some(save) = save.as_ref() {
                async {
                    #[cfg(test)]
                    repo.before_flush().await?;
                    match serde_json::to_string(&*store) {
                        Ok(content) => repo.write_store_content_locked(save, &content).await,
                        Err(error) => Err(QidError::Internal {
                            message: format!("failed to serialize store: {error}"),
                        }),
                    }
                }
                .await
            } else {
                repo.dirty.store(true, Ordering::Release);
                Ok(())
            };
            if let Err(error) = result {
                rollback_scim_creates(&mut store, &users, &groups);
                let tmp = repo.path.with_extension("tmp");
                let _ = tokio::fs::remove_file(&tmp).await;
                if let Some(save) = save.as_ref() {
                    let restore = async {
                        let content = serde_json::to_string(&*store).map_err(|e| {
                            QidError::Internal {
                                message: format!("failed to serialize store rollback: {e}"),
                            }
                        })?;
                        repo.write_store_content_locked(save, &content).await
                    }
                    .await;
                    if let Err(restore_error) = restore {
                        repo.dirty.store(true, Ordering::Release);
                        let _ = tokio::fs::remove_file(tmp).await;
                        return Err(QidError::Internal {
                            message: format!(
                                "SCIM batch persistence failed ({error}); restoring prior store failed ({restore_error})"
                            ),
                        });
                    }
                }
                return Err(error);
            }
            Ok(())
        })
        .await
        .unwrap_or_else(|_| {
            Err(QidError::Internal {
                message: "SCIM batch storage task failed".into(),
            })
        })
        .map_err(|error| ScimCreateError { index: None, error })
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

    async fn query_scim_users(
        &self,
        realm_id: &RealmId,
        filter: Option<&ScimListFilter<ScimUserFilter>>,
        sort: ScimUserSort,
        offset: usize,
        limit: usize,
    ) -> QidResult<(usize, Vec<ScimUser>)> {
        let store = self.store.read().await;
        let matches = |u: &&ScimUser| {
            if u.realm_id != realm_id.0 {
                return false;
            }
            let Some(filter) = filter else {
                return true;
            };
            let enterprise = |attribute: &crate::ScimEnterpriseAttribute| {
                u.enterprise_json
                    .get(attribute.key())
                    .and_then(serde_json::Value::as_str)
            };
            filter.matches(&|filter| match filter {
                ScimUserFilter::UserName(value) => {
                    matches_caseless(Some(&u.user_name), value, true)
                }
                ScimUserFilter::ExternalId(value) => u.external_id.as_ref() == Some(value),
                ScimUserFilter::Active(value) => u.active == *value,
                ScimUserFilter::Enterprise(attribute, value) => {
                    matches_caseless(enterprise(attribute), value, true)
                }
                ScimUserFilter::UserNameNotEqual(value) => {
                    matches_caseless(Some(&u.user_name), value, false)
                }
                ScimUserFilter::ExternalIdNotEqual(value) => u
                    .external_id
                    .as_ref()
                    .is_some_and(|id| !id.is_empty() && id != value),
                ScimUserFilter::ActiveNotEqual(value) => u.active != *value,
                ScimUserFilter::EnterpriseNotEqual(attribute, value) => {
                    matches_caseless(enterprise(attribute), value, false)
                }
                ScimUserFilter::UserNameSubstring(op, value) => {
                    op.matches(Some(&u.user_name), false, value)
                }
                ScimUserFilter::ExternalIdSubstring(op, value) => {
                    op.matches(u.external_id.as_deref(), true, value)
                }
                ScimUserFilter::EnterpriseSubstring(attribute, op, value) => {
                    op.matches(enterprise(attribute), false, value)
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
        };
        let users = &store.scim_users;
        Ok(match sort {
            ScimUserSort::Id => filtered_page(users.values().filter(matches), offset, limit),
            ScimUserSort::UserNameAscending | ScimUserSort::UserNameDescending => filtered_page(
                users
                    .sorted(
                        realm_id.as_str(),
                        matches!(sort, ScimUserSort::UserNameDescending),
                    )
                    .filter(matches),
                offset,
                limit,
            ),
        })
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
                    ScimGroupFilter::DisplayName(value) => {
                        matches_caseless(Some(&g.display_name), value, true)
                    }
                    ScimGroupFilter::ExternalId(value) => g.external_id.as_ref() == Some(value),
                    ScimGroupFilter::DisplayNameNotEqual(value) => {
                        matches_caseless(Some(&g.display_name), value, false)
                    }
                    ScimGroupFilter::ExternalIdNotEqual(value) => g
                        .external_id
                        .as_ref()
                        .is_some_and(|id| !id.is_empty() && id != value),
                    ScimGroupFilter::Substring(attribute, op, value) => match attribute {
                        ScimGroupAttribute::DisplayName => {
                            op.matches(Some(&g.display_name), false, value)
                        }
                        ScimGroupAttribute::ExternalId => {
                            op.matches(g.external_id.as_deref(), true, value)
                        }
                    },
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
    async fn mutate_resource<T: InsertIdentity, M: ScimRows<T>>(
        &self,
        id: &str,
        mutation: ScimMutator<'_, T>,
        resources: fn(&mut Store) -> &mut M,
    ) -> QidResult<Option<ScimMutationResult<T>>> {
        let mut store = self.store.write().await;
        let resources = resources(&mut store);
        let Some(current) = resources.rows().get(id) else {
            return Ok(None);
        };
        let resource =
            match mutation(current)? {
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
                    if resources.rows().iter().any(|(key, stored)| {
                        key != id && stored.identity() == replacement.identity()
                    }) {
                        return Err(QidError::Storage {
                            message: format!("{} already exists in realm", T::IDENTITY),
                        });
                    }
                    resources.insert_record(id.to_string(), replacement.clone());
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
