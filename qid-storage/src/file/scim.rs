use async_trait::async_trait;

use super::{
    insert::{InsertIdentity, InsertMap, insert_new_record},
    *,
};
use crate::{
    ScimCreate, ScimCreateError, ScimGroupAttribute, ScimGroupFilter, ScimGroupSort,
    ScimListFilter, ScimMutation, ScimMutationResult, ScimMutator, ScimUserAttribute,
    ScimUserFilter, ScimUserSort,
    scim_filter::{caseless_equality_key, caseless_sort_key, complex_values, matches_caseless},
    traits::AuxScimRow,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum IndexField {
    Name,
    ExternalId,
    ComplexValue,
}

// Declaration order puts a missing value after all assigned values in ASC.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum IndexKey {
    Value(Vec<u8>),
    Missing,
}

type BoundValueAtom<'a, F> = (&'a F, Option<&'a BTreeSet<String>>);

type IndexFields = BTreeMap<IndexField, BTreeMap<IndexKey, BTreeSet<String>>>;

pub(super) trait IndexedScimRow: InsertIdentity {
    fn realm(&self) -> &str;
    fn index_values(&self) -> (&str, Option<&str>, &serde_json::Value);

    fn index_keys(&self) -> impl Iterator<Item = (IndexField, IndexKey)> {
        let (name, external_id, values) = self.index_values();
        [
            (IndexField::Name, IndexKey::Value(caseless_sort_key(name))),
            (
                IndexField::ExternalId,
                external_id.map_or(IndexKey::Missing, |id| {
                    IndexKey::Value(id.as_bytes().to_vec())
                }),
            ),
        ]
        .into_iter()
        .chain(complex_values(values).map(|value| {
            (
                IndexField::ComplexValue,
                IndexKey::Value(caseless_equality_key(value)),
            )
        }))
    }
}

impl IndexedScimRow for ScimUser {
    fn realm(&self) -> &str {
        &self.realm_id
    }

    fn index_values(&self) -> (&str, Option<&str>, &serde_json::Value) {
        (
            &self.user_name,
            self.external_id.as_deref(),
            &self.emails_json,
        )
    }
}

impl IndexedScimRow for ScimGroup {
    fn realm(&self) -> &str {
        &self.realm_id
    }

    fn index_values(&self) -> (&str, Option<&str>, &serde_json::Value) {
        (
            &self.display_name,
            self.external_id.as_deref(),
            &self.members_json,
        )
    }
}

/// Persist only the rows; rebuild the per-realm indexes on load and
/// update them with each write while holding the store lock.
#[derive(Debug, Clone, Serialize)]
#[serde(transparent)]
pub(super) struct ScimRows<T> {
    rows: BTreeMap<String, T>,
    #[serde(skip)]
    by_realm: BTreeMap<String, IndexFields>,
}

impl<T> Default for ScimRows<T> {
    fn default() -> Self {
        Self {
            rows: BTreeMap::new(),
            by_realm: BTreeMap::new(),
        }
    }
}

impl<'de, T: Deserialize<'de> + IndexedScimRow> Deserialize<'de> for ScimRows<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let rows = BTreeMap::<String, T>::deserialize(deserializer)?;
        let mut by_realm = BTreeMap::new();
        for (id, row) in &rows {
            Self::index(&mut by_realm, id, row);
        }
        Ok(Self { rows, by_realm })
    }
}

impl<T> Deref for ScimRows<T> {
    type Target = BTreeMap<String, T>;

    fn deref(&self) -> &Self::Target {
        &self.rows
    }
}

impl<T: IndexedScimRow> ScimRows<T> {
    fn index(by_realm: &mut BTreeMap<String, IndexFields>, id: &str, row: &T) {
        let fields = by_realm.entry(row.realm().to_owned()).or_default();
        for (field, key) in row.index_keys() {
            fields
                .entry(field)
                .or_default()
                .entry(key)
                .or_default()
                .insert(id.to_owned());
        }
    }

    pub(super) fn delete_realm(&mut self, realm: &str) {
        self.rows.retain(|_, row| row.realm() != realm);
        self.by_realm.remove(realm);
    }

    // Resolve each complex-value atom to its realm-local posting list once.
    fn bind_complex_values<'a, F>(
        &'a self,
        realm: &str,
        filter: Option<&'a ScimListFilter<F>>,
        value: impl Fn(&F) -> Option<&str>,
    ) -> Option<ScimListFilter<BoundValueAtom<'a, F>>> {
        let keys = self
            .by_realm
            .get(realm)
            .and_then(|fields| fields.get(&IndexField::ComplexValue));
        filter.map(|filter| {
            filter.map(&|atom| {
                let ids = value(atom)
                    .and_then(|value| keys?.get(&IndexKey::Value(caseless_equality_key(value))));
                (atom, ids)
            })
        })
    }

    fn posting_page(
        &self,
        ids: Option<&BTreeSet<String>>,
        offset: usize,
        limit: usize,
    ) -> (usize, Vec<T>)
    where
        T: Clone,
    {
        // Posting lists are already in ID order and contain only matches.
        let Some(ids) = ids else {
            return (0, Vec::new());
        };
        (
            ids.len(),
            ids.iter()
                .skip(offset)
                .take(limit)
                .map(|id| self.rows[id].clone())
                .collect(),
        )
    }

    fn sorted(&self, realm: &str, field: IndexField, descending: bool) -> impl Iterator<Item = &T> {
        let mut keys = self
            .by_realm
            .get(realm)
            .and_then(|fields| fields.get(&field))
            .into_iter()
            .flat_map(BTreeMap::values);
        // Only reverse the primary key; ties always use ID ascending.
        std::iter::from_fn(move || {
            if descending {
                keys.next_back()
            } else {
                keys.next()
            }
        })
        .flatten()
        .map(|id| &self.rows[id])
    }

    fn remove(&mut self, id: &str) -> Option<T> {
        let row = self.rows.remove(id)?;
        if let Some(fields) = self.by_realm.get_mut(row.realm()) {
            for (field, key) in row.index_keys() {
                if let Some(keys) = fields.get_mut(&field) {
                    if let Some(ids) = keys.get_mut(&key) {
                        ids.remove(id);
                        if ids.is_empty() {
                            keys.remove(&key);
                        }
                    }
                    if keys.is_empty() {
                        fields.remove(&field);
                    }
                }
            }
            if fields.is_empty() {
                self.by_realm.remove(row.realm());
            }
        }
        Some(row)
    }
}

impl<T: IndexedScimRow> InsertMap<T> for ScimRows<T> {
    fn contains_id(&self, id: &str) -> bool {
        self.rows.contains_id(id)
    }

    fn has_identity(&self, identity: (&str, &str)) -> bool {
        self.rows.has_identity(identity)
    }

    fn insert_record(&mut self, id: String, row: T) {
        self.remove(&id);
        Self::index(&mut self.by_realm, &id, &row);
        self.rows.insert(id, row);
    }
}

// Undo only rows this batch inserted, while it still owns the store lock.
fn rollback_scim_creates(store: &mut Store, users: &[String], groups: &[String]) {
    for id in users {
        store.scim_users.remove(id);
    }
    for id in groups {
        store.scim_groups.remove(id);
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

fn aux_scim_page<'a, T: AuxScimRow + 'a>(
    rows: impl Iterator<Item = &'a T>,
    realm: &RealmId,
    offset: usize,
    limit: usize,
) -> (usize, Vec<T>) {
    let rows = rows.filter(|row| row.identity().1 == realm.as_str());
    if limit == 0 {
        return (rows.count(), Vec::new());
    }
    let mut rows: Vec<_> = rows.collect();
    let total = rows.len();
    if offset >= total {
        return (total, Vec::new());
    }
    rows.sort_unstable_by(|a, b| a.identity().0.cmp(b.identity().0));
    (
        total,
        rows.into_iter().skip(offset).take(limit).cloned().collect(),
    )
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
        let users = &store.scim_users;
        let filter = users.bind_complex_values(realm_id.as_str(), filter, |atom| match atom {
            ScimUserFilter::EmailValue(value) => Some(value),
            _ => None,
        });
        let matches = |u: &&ScimUser| {
            if u.realm_id != realm_id.0 {
                return false;
            }
            let Some(filter) = &filter else {
                return true;
            };
            let enterprise = |attribute: &crate::ScimEnterpriseAttribute| {
                u.enterprise_json
                    .get(attribute.key())
                    .and_then(serde_json::Value::as_str)
            };
            filter.matches(&|(filter, ids)| match filter {
                ScimUserFilter::EmailValue(_) => ids.is_some_and(|ids| ids.contains(&u.id)),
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
        let (field, descending) = match sort {
            ScimUserSort::Id => {
                if let Some(ScimListFilter::Atom((ScimUserFilter::EmailValue(_), ids))) = &filter {
                    return Ok(users.posting_page(*ids, offset, limit));
                }
                return Ok(filtered_page(users.values().filter(matches), offset, limit));
            }
            ScimUserSort::UserNameAscending => (IndexField::Name, false),
            ScimUserSort::UserNameDescending => (IndexField::Name, true),
            ScimUserSort::ExternalId { descending } => (IndexField::ExternalId, descending),
        };
        Ok(filtered_page(
            users
                .sorted(realm_id.as_str(), field, descending)
                .filter(matches),
            offset,
            limit,
        ))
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

    async fn query_scim_groups(
        &self,
        realm_id: &RealmId,
        filters: Option<&ScimListFilter<ScimGroupFilter>>,
        sort: ScimGroupSort,
        offset: usize,
        limit: usize,
    ) -> QidResult<(usize, Vec<ScimGroup>)> {
        let store = self.store.read().await;
        let groups = &store.scim_groups;
        let filters = groups.bind_complex_values(realm_id.as_str(), filters, |atom| match atom {
            ScimGroupFilter::MemberValue(value) => Some(value),
            _ => None,
        });
        let matches = |g: &&ScimGroup| {
            if g.realm_id != realm_id.0 {
                return false;
            }
            let Some(filter) = &filters else {
                return true;
            };
            filter.matches(&|(filter, member_ids)| match filter {
                ScimGroupFilter::MemberValue(_) => {
                    member_ids.is_some_and(|ids| ids.contains(&g.id))
                }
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
        };
        let (field, descending) = match sort {
            ScimGroupSort::Id => {
                if let Some(ScimListFilter::Atom((ScimGroupFilter::MemberValue(_), ids))) = &filters
                {
                    return Ok(groups.posting_page(*ids, offset, limit));
                }
                return Ok(filtered_page(
                    groups.values().filter(matches),
                    offset,
                    limit,
                ));
            }
            ScimGroupSort::DisplayName { descending } => (IndexField::Name, descending),
            ScimGroupSort::ExternalId { descending } => (IndexField::ExternalId, descending),
        };
        Ok(filtered_page(
            groups
                .sorted(realm_id.as_str(), field, descending)
                .filter(matches),
            offset,
            limit,
        ))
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

    async fn create_scim_device(&self, device: &ScimDeviceRecord) -> QidResult<()> {
        self.insert_id_if_absent(
            |store| &mut store.scim_devices,
            device.id.clone(),
            device.clone(),
            || "SCIM device ID already exists".to_string(),
        )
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

    async fn list_scim_devices_page(
        &self,
        realm_id: &RealmId,
        offset: usize,
        limit: usize,
    ) -> QidResult<(usize, Vec<ScimDeviceRecord>)> {
        let store = self.store.read().await;
        Ok(aux_scim_page(
            store.scim_devices.values(),
            realm_id,
            offset,
            limit,
        ))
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

    async fn mutate_scim_device(
        &self,
        id: &str,
        mutation: ScimMutator<'_, ScimDeviceRecord>,
    ) -> QidResult<Option<ScimMutationResult<ScimDeviceRecord>>> {
        self.mutate_aux_resource(id, mutation, |store| &mut store.scim_devices)
            .await
    }

    async fn create_scim_event_subscription(
        &self,
        subscription: &ScimEventSubscriptionRecord,
    ) -> QidResult<()> {
        self.insert_id_if_absent(
            |store| &mut store.scim_event_subscriptions,
            subscription.id.clone(),
            subscription.clone(),
            || "SCIM event subscription ID already exists".to_string(),
        )
        .await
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

    async fn list_scim_event_subscriptions_page(
        &self,
        realm_id: &RealmId,
        offset: usize,
        limit: usize,
    ) -> QidResult<(usize, Vec<ScimEventSubscriptionRecord>)> {
        let store = self.store.read().await;
        Ok(aux_scim_page(
            store.scim_event_subscriptions.values(),
            realm_id,
            offset,
            limit,
        ))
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

    async fn mutate_scim_event_subscription(
        &self,
        id: &str,
        mutation: ScimMutator<'_, ScimEventSubscriptionRecord>,
    ) -> QidResult<Option<ScimMutationResult<ScimEventSubscriptionRecord>>> {
        self.mutate_aux_resource(id, mutation, |store| &mut store.scim_event_subscriptions)
            .await
    }
}

impl FileRepository {
    async fn mutate_aux_resource<T: AuxScimRow>(
        &self,
        id: &str,
        mutation: ScimMutator<'_, T>,
        resources: fn(&mut Store) -> &mut HashMap<String, T>,
    ) -> QidResult<Option<ScimMutationResult<T>>> {
        let mut store = self.store.write().await;
        let std::collections::hash_map::Entry::Occupied(mut row) =
            resources(&mut store).entry(id.into())
        else {
            return Ok(None);
        };
        let resource = match mutation(row.get())? {
            ScimMutation::Reject => return Ok(None),
            ScimMutation::Unchanged => {
                return Ok(Some(ScimMutationResult {
                    resource: row.get().clone(),
                    changed: false,
                }));
            }
            ScimMutation::Replace(replacement) => {
                row.get().validate_replacement(&replacement)?;
                row.insert(replacement.clone());
                replacement
            }
            ScimMutation::Delete => row.remove(),
        };
        drop(store);
        self.save().await?;
        Ok(Some(ScimMutationResult {
            resource,
            changed: true,
        }))
    }

    /// Apply the callback under the exclusive store lock and flush applied writes.
    async fn mutate_resource<T: IndexedScimRow>(
        &self,
        id: &str,
        mutation: ScimMutator<'_, T>,
        resources: fn(&mut Store) -> &mut ScimRows<T>,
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
