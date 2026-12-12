use async_trait::async_trait;

use super::{
    insert::{InsertIdentity, InsertMap, insert_new_record},
    *,
};
use crate::{
    ScimCreate, ScimCreateError, ScimGroupAttribute, ScimGroupFilter, ScimGroupSort,
    ScimListFilter, ScimMutation, ScimMutationResult, ScimMutator, ScimResource,
    ScimResourceCursor, ScimResourceFilter, ScimResourceSort, ScimUserAttribute, ScimUserFilter,
    ScimUserSort,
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

    fn complex_present(&self) -> bool {
        complex_values(self.index_values().2).any(|v| !v.is_empty())
    }

    fn complex_substring(&self, op: crate::ScimSubstring, value: &str) -> bool {
        complex_values(self.index_values().2).any(|v| op.matches(Some(v), false, value))
    }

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
    #[serde(skip)]
    by_realm_ids: BTreeMap<String, BTreeSet<String>>,
}

impl<T> Default for ScimRows<T> {
    fn default() -> Self {
        Self {
            rows: BTreeMap::new(),
            by_realm: BTreeMap::new(),
            by_realm_ids: BTreeMap::new(),
        }
    }
}

impl<'de, T: Deserialize<'de> + IndexedScimRow> Deserialize<'de> for ScimRows<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let rows = BTreeMap::<String, T>::deserialize(deserializer)?;
        let mut by_realm = BTreeMap::new();
        let mut by_realm_ids: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for (id, row) in &rows {
            Self::index(&mut by_realm, id, row);
            by_realm_ids
                .entry(row.realm().to_owned())
                .or_default()
                .insert(id.clone());
        }
        Ok(Self {
            rows,
            by_realm,
            by_realm_ids,
        })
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
        self.by_realm.remove(realm);
        if let Some(ids) = self.by_realm_ids.remove(realm) {
            for id in ids {
                self.rows.remove(&id);
            }
        }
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

    fn ordered_ids(ids: &BTreeSet<String>, descending: bool) -> impl Iterator<Item = &String> {
        let mut iter = ids.iter();
        std::iter::from_fn(move || {
            if descending {
                iter.next_back()
            } else {
                iter.next()
            }
        })
    }

    fn posting_page(
        &self,
        ids: Option<&BTreeSet<String>>,
        descending: bool,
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
        if limit == 0 || offset >= ids.len() {
            return (ids.len(), Vec::new());
        }
        (
            ids.len(),
            Self::ordered_ids(ids, descending)
                .skip(offset)
                .take(limit)
                .map(|id| self.rows[id].clone())
                .collect(),
        )
    }

    fn realm_rows(&self, realm: &str, descending: bool) -> impl Iterator<Item = &T> {
        self.by_realm_ids
            .get(realm)
            .into_iter()
            .flat_map(move |ids| Self::ordered_ids(ids, descending))
            .map(|id| &self.rows[id])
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
        let realm = row.realm().to_owned();
        let realm_ids_empty = self.by_realm_ids.get_mut(&realm).is_some_and(|ids| {
            ids.remove(id);
            ids.is_empty()
        });
        if realm_ids_empty {
            self.by_realm_ids.remove(&realm);
        }
        if let Some(fields) = self.by_realm.get_mut(&realm) {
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
                self.by_realm.remove(&realm);
            }
        }
        Some(row)
    }

    /// Total and page use the same realm-local, ID-ordered index.
    fn exact_external_id_ids(&self, realm: &str, external_id: &str) -> Option<&BTreeSet<String>> {
        self.by_realm
            .get(realm)?
            .get(&IndexField::ExternalId)?
            .get(&IndexKey::Value(external_id.as_bytes().to_vec()))
    }

    fn realm_count(&self, realm: &str) -> usize {
        self.by_realm_ids.get(realm).map_or(0, BTreeSet::len)
    }

    fn exact_id_page(&self, realm: &str, id: &str, offset: usize, limit: usize) -> (usize, Vec<T>)
    where
        T: Clone,
    {
        let row = self.rows.get(id).filter(|row| row.realm() == realm);
        filtered_page(row.into_iter(), offset, limit)
    }

    fn id_page(&self, realm: &str, offset: usize, limit: usize) -> (usize, Vec<T>)
    where
        T: Clone,
    {
        self.posting_page(self.by_realm_ids.get(realm), false, offset, limit)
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
        let realm = row.realm().to_owned();
        Self::index(&mut self.by_realm, &id, &row);
        self.by_realm_ids
            .entry(realm)
            .or_default()
            .insert(id.clone());
        self.rows.insert(id, row);
    }
}

/// Persist only the rows; rebuild the per-realm ID-ordered index on load and
/// update it with each write while holding the store lock.
#[derive(Debug, Clone, Serialize)]
#[serde(transparent)]
pub(super) struct AuxScimRows<T> {
    rows: HashMap<String, T>,
    #[serde(skip)]
    by_realm: BTreeMap<String, BTreeSet<String>>,
    #[serde(skip)]
    by_realm_external_id: BTreeMap<String, BTreeMap<String, BTreeSet<String>>>,
}

impl<T> Default for AuxScimRows<T> {
    fn default() -> Self {
        Self {
            rows: HashMap::new(),
            by_realm: BTreeMap::new(),
            by_realm_external_id: BTreeMap::new(),
        }
    }
}

impl<'de, T: Deserialize<'de> + AuxScimRow> Deserialize<'de> for AuxScimRows<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let rows = HashMap::<String, T>::deserialize(deserializer)?;
        let mut by_realm: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut by_realm_external_id: BTreeMap<String, BTreeMap<String, BTreeSet<String>>> =
            BTreeMap::new();
        for (id, row) in &rows {
            if id != row.identity().0 {
                return Err(D::Error::custom(
                    "SCIM auxiliary map key does not match record ID",
                ));
            }
            Self::index_row(&mut by_realm, &mut by_realm_external_id, id, row);
        }
        Ok(Self {
            rows,
            by_realm,
            by_realm_external_id,
        })
    }
}

impl<T: AuxScimRow> AuxScimRows<T> {
    fn index_row(
        by_realm: &mut BTreeMap<String, BTreeSet<String>>,
        by_realm_external_id: &mut BTreeMap<String, BTreeMap<String, BTreeSet<String>>>,
        id: &str,
        row: &T,
    ) {
        let (_, realm, _) = row.identity();
        by_realm
            .entry(realm.to_owned())
            .or_default()
            .insert(id.to_owned());
        if let Some(external_id) = row.external_id() {
            by_realm_external_id
                .entry(realm.to_owned())
                .or_default()
                .entry(external_id.to_owned())
                .or_default()
                .insert(id.to_owned());
        }
    }

    fn unindex_row(
        by_realm: &mut BTreeMap<String, BTreeSet<String>>,
        by_realm_external_id: &mut BTreeMap<String, BTreeMap<String, BTreeSet<String>>>,
        id: &str,
        row: &T,
    ) {
        let (_, realm, _) = row.identity();
        if let Some(ids) = by_realm.get_mut(realm) {
            ids.remove(id);
            if ids.is_empty() {
                by_realm.remove(realm);
            }
        }
        if let Some(external_id) = row.external_id()
            && let Some(values) = by_realm_external_id.get_mut(realm)
        {
            if let Some(ids) = values.get_mut(external_id) {
                ids.remove(id);
                if ids.is_empty() {
                    values.remove(external_id);
                }
            }
            if values.is_empty() {
                by_realm_external_id.remove(realm);
            }
        }
    }

    pub(super) fn contains_key(&self, id: &str) -> bool {
        self.rows.contains_key(id)
    }

    pub(super) fn get(&self, id: &str) -> Option<&T> {
        self.rows.get(id)
    }

    pub(super) fn insert_indexed(&mut self, id: String, row: T) {
        if let Some(old) = self.rows.get(&id) {
            Self::unindex_row(&mut self.by_realm, &mut self.by_realm_external_id, &id, old);
        }
        Self::index_row(
            &mut self.by_realm,
            &mut self.by_realm_external_id,
            &id,
            &row,
        );
        self.rows.insert(id, row);
    }

    pub(super) fn remove(&mut self, id: &str) -> Option<T> {
        let row = self.rows.remove(id)?;
        Self::unindex_row(&mut self.by_realm, &mut self.by_realm_external_id, id, &row);
        Some(row)
    }

    pub(super) fn delete_realm(&mut self, realm: &str) {
        self.by_realm_external_id.remove(realm);
        if let Some(ids) = self.by_realm.remove(realm) {
            for id in ids {
                self.rows.remove(&id);
            }
        }
    }

    fn exact_external_id_ids(&self, realm: &str, external_id: &str) -> Option<&BTreeSet<String>> {
        self.by_realm_external_id.get(realm)?.get(external_id)
    }

    /// Total covers the same realm; only the page is cloned in ID order.
    pub(super) fn page(&self, realm: &str, offset: usize, limit: usize) -> (usize, Vec<T>)
    where
        T: Clone,
    {
        let Some(ids) = self.by_realm.get(realm) else {
            return (0, Vec::new());
        };
        let total = ids.len();
        if limit == 0 || offset >= total {
            return (total, Vec::new());
        }
        (
            total,
            ids.iter()
                .skip(offset)
                .take(limit)
                .map(|id| self.rows[id].clone())
                .collect(),
        )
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

#[cfg(test)]
thread_local! {
    static RESOURCE_RANGE_VISITS: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn reset_resource_range_visits() {
    RESOURCE_RANGE_VISITS.with(|visits| visits.set(0));
}

#[cfg(test)]
fn resource_range_visits() -> usize {
    RESOURCE_RANGE_VISITS.with(|visits| visits.get())
}

/// Test-only wrapper that counts each element yielded by the cursor-bounded
/// `BTreeSet::range` before row lookup. Production uses the bare `Range` with
/// no per-row bookkeeping.
#[cfg(test)]
struct CountingRange<'a> {
    inner: std::collections::btree_set::Range<'a, String>,
}

#[cfg(test)]
impl<'a> CountingRange<'a> {
    fn new(inner: std::collections::btree_set::Range<'a, String>) -> Self {
        Self { inner }
    }
}

#[cfg(test)]
impl<'a> Iterator for CountingRange<'a> {
    type Item = &'a String;

    fn next(&mut self) -> Option<Self::Item> {
        let next = self.inner.next();
        if next.is_some() {
            RESOURCE_RANGE_VISITS.with(|visits| visits.set(visits.get() + 1));
        }
        next
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.inner.size_hint()
    }
}

#[cfg(not(test))]
type ResourceIdRange<'a> = std::iter::Peekable<std::collections::btree_set::Range<'a, String>>;
#[cfg(test)]
type ResourceIdRange<'a> = std::iter::Peekable<CountingRange<'a>>;

fn resource_ids_after<'a>(
    ids: Option<&'a BTreeSet<String>>,
    rank: u8,
    sort: ScimResourceSort,
    after: &ScimResourceCursor,
) -> Option<ResourceIdRange<'a>> {
    if sort == ScimResourceSort::TypeThenId && rank < after.type_rank {
        return None;
    }
    let lower = match sort {
        ScimResourceSort::TypeThenId if rank > after.type_rank => std::ops::Bound::Unbounded,
        ScimResourceSort::Id if rank > after.type_rank => {
            std::ops::Bound::Included(after.id.clone())
        }
        _ => std::ops::Bound::Excluded(after.id.clone()),
    };
    ids.map(|ids| {
        #[cfg(not(test))]
        {
            ids.range((lower, std::ops::Bound::Unbounded)).peekable()
        }
        #[cfg(test)]
        {
            CountingRange::new(ids.range((lower, std::ops::Bound::Unbounded))).peekable()
        }
    })
}

fn resource_key_after(
    id: &str,
    rank: u8,
    sort: ScimResourceSort,
    after: &ScimResourceCursor,
) -> bool {
    match sort {
        ScimResourceSort::TypeThenId => (rank, id) > (after.type_rank, after.id.as_str()),
        ScimResourceSort::Id => (id, rank) > (after.id.as_str(), after.type_rank),
    }
}

type ResourceIdIterator<'a> = std::iter::Peekable<Box<dyn Iterator<Item = &'a String> + 'a>>;

fn resource_id_iterator<'a>(
    ids: Option<&'a BTreeSet<String>>,
    rank: u8,
    sort: ScimResourceSort,
    after: Option<&ScimResourceCursor>,
) -> ResourceIdIterator<'a> {
    let ids: Box<dyn Iterator<Item = &'a String> + 'a> = if let Some(after) = after {
        Box::new(
            resource_ids_after(ids, rank, sort, after)
                .into_iter()
                .flatten(),
        )
    } else {
        Box::new(ids.into_iter().flat_map(BTreeSet::iter))
    };
    ids.peekable()
}

fn next_resource_id(
    iterators: &mut [ResourceIdIterator<'_>; 4],
    sort: ScimResourceSort,
) -> Option<(u8, String)> {
    let mut best: Option<(u8, String)> = None;
    for (rank, ids) in iterators.iter_mut().enumerate() {
        if let Some(id) = ids.peek() {
            let rank = rank as u8;
            let before = best.as_ref().is_none_or(|(best_rank, best_id)| match sort {
                ScimResourceSort::TypeThenId => {
                    (rank, id.as_str()) < (*best_rank, best_id.as_str())
                }
                ScimResourceSort::Id => (id.as_str(), rank) < (best_id.as_str(), *best_rank),
            });
            if before {
                best = Some((rank, (*id).clone()));
            }
        }
    }
    let (rank, id) = best?;
    iterators[rank as usize].next();
    Some((rank, id))
}

fn resource_page_keys(
    ids: [Option<&BTreeSet<String>>; 4],
    sort: ScimResourceSort,
    offset: usize,
    after: Option<&ScimResourceCursor>,
    limit: usize,
) -> Vec<(u8, String)> {
    if limit == 0 {
        return Vec::new();
    }
    let mut iterators =
        std::array::from_fn(|rank| resource_id_iterator(ids[rank], rank as u8, sort, after));
    for _ in 0..offset {
        if next_resource_id(&mut iterators, sort).is_none() {
            return Vec::new();
        }
    }
    let mut page = Vec::with_capacity(limit);
    while page.len() < limit {
        let Some(key) = next_resource_id(&mut iterators, sort) else {
            break;
        };
        page.push(key);
    }
    page
}

fn resource_from_key(store: &super::Store, rank: u8, id: &str) -> Option<ScimResource> {
    match rank {
        0 => store.scim_users.get(id).cloned().map(ScimResource::User),
        1 => store.scim_groups.get(id).cloned().map(ScimResource::Group),
        2 => store
            .scim_devices
            .get(id)
            .cloned()
            .map(ScimResource::Device),
        _ => store
            .scim_event_subscriptions
            .get(id)
            .cloned()
            .map(ScimResource::EventSubscription),
    }
}

fn resource_type_selection<'a>(
    store: &'a super::Store,
    realm: &str,
    target: &str,
) -> Option<[Option<&'a BTreeSet<String>>; 4]> {
    let rank = ScimResourceFilter::resource_type_rank_for(target)?;
    let (users, groups, devices, subscriptions) = match rank {
        0 => (store.scim_users.by_realm_ids.get(realm), None, None, None),
        1 => (None, store.scim_groups.by_realm_ids.get(realm), None, None),
        2 => (None, None, store.scim_devices.by_realm.get(realm), None),
        _ => (
            None,
            None,
            None,
            store.scim_event_subscriptions.by_realm.get(realm),
        ),
    };
    Some([users, groups, devices, subscriptions])
}

fn resources_from_keys(store: &super::Store, keys: Vec<(u8, String)>) -> Vec<ScimResource> {
    keys.into_iter()
        .filter_map(|(rank, id)| resource_from_key(store, rank, &id))
        .collect()
}

fn differs_exactly(stored: Option<&str>, value: &str) -> bool {
    stored.is_some_and(|id| !id.is_empty() && id != value)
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
        Ok(store.scim_users.id_page(realm_id.as_str(), offset, limit).1)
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
        if let Some(ScimListFilter::Atom(ScimUserFilter::Id(id))) = filter {
            return Ok(users.exact_id_page(realm_id.as_str(), id, offset, limit));
        }
        let filter = users.bind_complex_values(realm_id.as_str(), filter, |atom| match atom {
            ScimUserFilter::EmailValue(value) => Some(value),
            _ => None,
        });
        let matches = |u: &&ScimUser| {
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
                ScimUserFilter::Id(value) => u.id == *value,
                ScimUserFilter::IdNotEqual(value) => differs_exactly(Some(&u.id), value),
                ScimUserFilter::ExternalId(value) => u.external_id.as_ref() == Some(value),
                ScimUserFilter::Active(value) => u.active == *value,
                ScimUserFilter::Enterprise(attribute, value) => {
                    matches_caseless(enterprise(attribute), value, true)
                }
                ScimUserFilter::UserNameNotEqual(value) => {
                    matches_caseless(Some(&u.user_name), value, false)
                }
                ScimUserFilter::ExternalIdNotEqual(value) => {
                    differs_exactly(u.external_id.as_deref(), value)
                }
                ScimUserFilter::ActiveNotEqual(value) => u.active != *value,
                ScimUserFilter::EnterpriseNotEqual(attribute, value) => {
                    matches_caseless(enterprise(attribute), value, false)
                }
                ScimUserFilter::EmailValueSubstring(op, value) => u.complex_substring(*op, value),
                ScimUserFilter::UserNameSubstring(op, value) => {
                    op.matches(Some(&u.user_name), false, value)
                }
                ScimUserFilter::IdSubstring(op, value) => op.matches(Some(&u.id), true, value),
                ScimUserFilter::ExternalIdSubstring(op, value) => {
                    op.matches(u.external_id.as_deref(), true, value)
                }
                ScimUserFilter::EnterpriseSubstring(attribute, op, value) => {
                    op.matches(enterprise(attribute), false, value)
                }
                ScimUserFilter::Present(attribute) => match attribute {
                    ScimUserAttribute::Id => !u.id.is_empty(),
                    ScimUserAttribute::EmailValue => u.complex_present(),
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
            ScimUserSort::Id | ScimUserSort::IdDescending => {
                let descending = matches!(sort, ScimUserSort::IdDescending);
                let ids = match &filter {
                    None => users.by_realm_ids.get(realm_id.as_str()),
                    Some(ScimListFilter::Atom((ScimUserFilter::EmailValue(_), ids))) => *ids,
                    Some(_) => {
                        let rows = users.realm_rows(realm_id.as_str(), descending);
                        return Ok(filtered_page(rows.filter(matches), offset, limit));
                    }
                };
                return Ok(users.posting_page(ids, descending, offset, limit));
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
        Ok(self.store.read().await.scim_users.realm_count(&realm_id.0))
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
            .id_page(realm_id.as_str(), offset, limit)
            .1)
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
        if let Some(ScimListFilter::Atom(ScimGroupFilter::Id(id))) = filters {
            return Ok(groups.exact_id_page(realm_id.as_str(), id, offset, limit));
        }
        let filters = groups.bind_complex_values(realm_id.as_str(), filters, |atom| match atom {
            ScimGroupFilter::MemberValue(value) => Some(value),
            _ => None,
        });
        let matches = |g: &&ScimGroup| {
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
                ScimGroupFilter::Id(value) => g.id == *value,
                ScimGroupFilter::IdNotEqual(value) => differs_exactly(Some(&g.id), value),
                ScimGroupFilter::ExternalId(value) => g.external_id.as_ref() == Some(value),
                ScimGroupFilter::DisplayNameNotEqual(value) => {
                    matches_caseless(Some(&g.display_name), value, false)
                }
                ScimGroupFilter::ExternalIdNotEqual(value) => {
                    differs_exactly(g.external_id.as_deref(), value)
                }
                ScimGroupFilter::Substring(attribute, op, value) => match attribute {
                    ScimGroupAttribute::Id => op.matches(Some(&g.id), true, value),
                    ScimGroupAttribute::MemberValue => g.complex_substring(*op, value),
                    ScimGroupAttribute::DisplayName => {
                        op.matches(Some(&g.display_name), false, value)
                    }
                    ScimGroupAttribute::ExternalId => {
                        op.matches(g.external_id.as_deref(), true, value)
                    }
                },
                ScimGroupFilter::Present(ScimGroupAttribute::Id) => !g.id.is_empty(),
                ScimGroupFilter::Present(ScimGroupAttribute::MemberValue) => g.complex_present(),
                ScimGroupFilter::Present(ScimGroupAttribute::DisplayName) => {
                    !g.display_name.is_empty()
                }
                ScimGroupFilter::Present(ScimGroupAttribute::ExternalId) => {
                    g.external_id.as_ref().is_some_and(|id| !id.is_empty())
                }
            })
        };
        let (field, descending) = match sort {
            ScimGroupSort::Id | ScimGroupSort::IdDescending => {
                let descending = matches!(sort, ScimGroupSort::IdDescending);
                let ids = match &filters {
                    None => groups.by_realm_ids.get(realm_id.as_str()),
                    Some(ScimListFilter::Atom((ScimGroupFilter::MemberValue(_), ids))) => *ids,
                    Some(_) => {
                        let rows = groups.realm_rows(realm_id.as_str(), descending);
                        return Ok(filtered_page(rows.filter(matches), offset, limit));
                    }
                };
                return Ok(groups.posting_page(ids, descending, offset, limit));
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
        Ok(self.store.read().await.scim_groups.realm_count(&realm_id.0))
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
        let mut store = self.store.write().await;
        if store.scim_devices.contains_key(&device.id) {
            return Err(QidError::Conflict {
                message: "SCIM device ID already exists".to_string(),
            });
        }
        store
            .scim_devices
            .insert_indexed(device.id.clone(), device.clone());
        drop(store);
        self.save().await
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
        store
            .scim_devices
            .insert_indexed(device.id.clone(), device.clone());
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
        Ok(store.scim_devices.page(realm_id.as_str(), offset, limit))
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
        let mut store = self.store.write().await;
        if store
            .scim_event_subscriptions
            .contains_key(&subscription.id)
        {
            return Err(QidError::Conflict {
                message: "SCIM event subscription ID already exists".to_string(),
            });
        }
        store
            .scim_event_subscriptions
            .insert_indexed(subscription.id.clone(), subscription.clone());
        drop(store);
        self.save().await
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
            .insert_indexed(subscription.id.clone(), subscription);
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
        Ok(store
            .scim_event_subscriptions
            .page(realm_id.as_str(), offset, limit))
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

    async fn query_scim_resources_page(
        &self,
        realm_id: &RealmId,
        sort: ScimResourceSort,
        filter: Option<&ScimResourceFilter>,
        offset: usize,
        limit: usize,
    ) -> QidResult<(usize, Vec<ScimResource>)> {
        // One read guard is the same-view snapshot.
        let store = self.store.read().await;
        let realm = realm_id.as_str();
        if let Some(ScimResourceFilter::ExternalId(target)) = filter {
            let ids = [
                store.scim_users.exact_external_id_ids(realm, target),
                store.scim_groups.exact_external_id_ids(realm, target),
                store.scim_devices.exact_external_id_ids(realm, target),
                None,
            ];
            let total = ids
                .iter()
                .map(|ids| ids.map_or(0, BTreeSet::len))
                .fold(0usize, usize::saturating_add);
            if limit == 0 || offset >= total {
                return Ok((total, Vec::new()));
            }
            let page =
                resources_from_keys(&store, resource_page_keys(ids, sort, offset, None, limit));
            return Ok((total, page));
        }
        if let Some(ScimResourceFilter::ResourceType(target)) = filter {
            let Some(ids) = resource_type_selection(&store, realm, target) else {
                return Ok((0, Vec::new()));
            };
            let total = ids
                .iter()
                .map(|ids| ids.map_or(0, BTreeSet::len))
                .fold(0usize, usize::saturating_add);
            if limit == 0 || offset >= total {
                return Ok((total, Vec::new()));
            }
            let page =
                resources_from_keys(&store, resource_page_keys(ids, sort, offset, None, limit));
            return Ok((total, page));
        }
        if let Some(ScimResourceFilter::Id(target)) = filter {
            let user_hit = store
                .scim_users
                .by_realm_ids
                .get(realm)
                .is_some_and(|ids| ids.contains(target));
            let group_hit = store
                .scim_groups
                .by_realm_ids
                .get(realm)
                .is_some_and(|ids| ids.contains(target));
            let device_hit = store
                .scim_devices
                .by_realm
                .get(realm)
                .is_some_and(|ids| ids.contains(target));
            let subscription_hit = store
                .scim_event_subscriptions
                .by_realm
                .get(realm)
                .is_some_and(|ids| ids.contains(target));
            let mut ranks = Vec::new();
            if user_hit {
                ranks.push(0u8);
            }
            if group_hit {
                ranks.push(1u8);
            }
            if device_hit {
                ranks.push(2u8);
            }
            if subscription_hit {
                ranks.push(3u8);
            }
            if sort == ScimResourceSort::Id {
                ranks.sort_unstable();
            }
            let total = ranks.len();
            if limit == 0 || offset >= total {
                return Ok((total, Vec::new()));
            }
            let mut page = Vec::new();
            for rank in ranks.into_iter().skip(offset).take(limit) {
                match rank {
                    0 => {
                        if let Some(record) = store.scim_users.get(target).cloned() {
                            page.push(ScimResource::User(record));
                        }
                    }
                    1 => {
                        if let Some(record) = store.scim_groups.get(target).cloned() {
                            page.push(ScimResource::Group(record));
                        }
                    }
                    2 => {
                        if let Some(record) = store.scim_devices.get(target).cloned() {
                            page.push(ScimResource::Device(record));
                        }
                    }
                    _ => {
                        if let Some(record) = store.scim_event_subscriptions.get(target).cloned() {
                            page.push(ScimResource::EventSubscription(record));
                        }
                    }
                }
            }
            return Ok((total, page));
        }
        if sort == ScimResourceSort::Id {
            let user_ids = store.scim_users.by_realm_ids.get(realm);
            let group_ids = store.scim_groups.by_realm_ids.get(realm);
            let device_ids = store.scim_devices.by_realm.get(realm);
            let subscription_ids = store.scim_event_subscriptions.by_realm.get(realm);
            let total = user_ids
                .map_or(0, |ids| ids.len())
                .saturating_add(group_ids.map_or(0, |ids| ids.len()))
                .saturating_add(device_ids.map_or(0, |ids| ids.len()))
                .saturating_add(subscription_ids.map_or(0, |ids| ids.len()));
            if limit == 0 || offset >= total {
                return Ok((total, Vec::new()));
            }
            let mut users = user_ids
                .map(|ids| ids.iter())
                .unwrap_or_default()
                .peekable();
            let mut groups = group_ids
                .map(|ids| ids.iter())
                .unwrap_or_default()
                .peekable();
            let mut devices = device_ids
                .map(|ids| ids.iter())
                .unwrap_or_default()
                .peekable();
            let mut subscriptions = subscription_ids
                .map(|ids| ids.iter())
                .unwrap_or_default()
                .peekable();
            let mut skipped = 0usize;
            while skipped < offset {
                let mut best: Option<(u8, &String)> = None;
                for (rank, head) in [
                    (0u8, users.peek()),
                    (1u8, groups.peek()),
                    (2u8, devices.peek()),
                    (3u8, subscriptions.peek()),
                ] {
                    if let Some(id) = head
                        && best
                            .is_none_or(|(best_rank, best_id)| (*id, rank) < (best_id, best_rank))
                    {
                        best = Some((rank, id));
                    }
                }
                let Some((rank, _)) = best else {
                    break;
                };
                match rank {
                    0 => {
                        users.next();
                    }
                    1 => {
                        groups.next();
                    }
                    2 => {
                        devices.next();
                    }
                    _ => {
                        subscriptions.next();
                    }
                }
                skipped += 1;
            }
            let mut page = Vec::new();
            while page.len() < limit {
                let mut best: Option<(u8, String)> = None;
                for (rank, head) in [
                    (0u8, users.peek()),
                    (1u8, groups.peek()),
                    (2u8, devices.peek()),
                    (3u8, subscriptions.peek()),
                ] {
                    if let Some(id) = head
                        && best
                            .as_ref()
                            .is_none_or(|existing| (*id, rank) < (&existing.1, existing.0))
                    {
                        best = Some((rank, (*id).clone()));
                    }
                }
                let Some((rank, id)) = best else {
                    break;
                };
                match rank {
                    0 => {
                        users.next();
                        if let Some(record) = store.scim_users.get(&id).cloned() {
                            page.push(ScimResource::User(record));
                        }
                    }
                    1 => {
                        groups.next();
                        if let Some(record) = store.scim_groups.get(&id).cloned() {
                            page.push(ScimResource::Group(record));
                        }
                    }
                    2 => {
                        devices.next();
                        if let Some(record) = store.scim_devices.get(&id).cloned() {
                            page.push(ScimResource::Device(record));
                        }
                    }
                    _ => {
                        subscriptions.next();
                        if let Some(record) = store.scim_event_subscriptions.get(&id).cloned() {
                            page.push(ScimResource::EventSubscription(record));
                        }
                    }
                }
            }
            return Ok((total, page));
        }
        let user_total = store.scim_users.id_page(realm, 0, 0).0;
        let group_total = store.scim_groups.id_page(realm, 0, 0).0;
        let device_total = store.scim_devices.page(realm, 0, 0).0;
        let subscription_total = store.scim_event_subscriptions.page(realm, 0, 0).0;
        let total = user_total
            .saturating_add(group_total)
            .saturating_add(device_total)
            .saturating_add(subscription_total);
        if limit == 0 || offset >= total {
            return Ok((total, Vec::new()));
        }
        let mut remaining_offset = offset;
        let mut remaining_limit = limit;
        let mut page = Vec::new();
        if remaining_limit > 0 {
            if remaining_offset < user_total {
                let local_offset = remaining_offset;
                remaining_offset = 0;
                let local_limit = (user_total - local_offset).min(remaining_limit);
                page.extend(
                    store
                        .scim_users
                        .id_page(realm, local_offset, local_limit)
                        .1
                        .into_iter()
                        .map(ScimResource::User),
                );
                remaining_limit -= local_limit;
            } else {
                remaining_offset -= user_total;
            }
        }
        if remaining_limit > 0 {
            if remaining_offset < group_total {
                let local_offset = remaining_offset;
                remaining_offset = 0;
                let local_limit = (group_total - local_offset).min(remaining_limit);
                page.extend(
                    store
                        .scim_groups
                        .id_page(realm, local_offset, local_limit)
                        .1
                        .into_iter()
                        .map(ScimResource::Group),
                );
                remaining_limit -= local_limit;
            } else {
                remaining_offset -= group_total;
            }
        }
        if remaining_limit > 0 {
            if remaining_offset < device_total {
                let local_offset = remaining_offset;
                remaining_offset = 0;
                let local_limit = (device_total - local_offset).min(remaining_limit);
                page.extend(
                    store
                        .scim_devices
                        .page(realm, local_offset, local_limit)
                        .1
                        .into_iter()
                        .map(ScimResource::Device),
                );
                remaining_limit -= local_limit;
            } else {
                remaining_offset -= device_total;
            }
        }
        if remaining_limit > 0 && remaining_offset < subscription_total {
            let local_offset = remaining_offset;
            let local_limit = (subscription_total - local_offset).min(remaining_limit);
            page.extend(
                store
                    .scim_event_subscriptions
                    .page(realm, local_offset, local_limit)
                    .1
                    .into_iter()
                    .map(ScimResource::EventSubscription),
            );
        }
        Ok((total, page))
    }

    async fn query_scim_resources_page_after(
        &self,
        realm_id: &RealmId,
        sort: ScimResourceSort,
        filter: Option<&ScimResourceFilter>,
        after: &ScimResourceCursor,
        limit: usize,
    ) -> QidResult<(usize, Vec<ScimResource>)> {
        if after.type_rank > 3 {
            return Err(QidError::BadRequest {
                message: "invalid cross-resource cursor key".into(),
            });
        }
        if let Some(ScimResourceFilter::ExternalId(target)) = filter {
            let store = self.store.read().await;
            let realm = realm_id.as_str();
            let ids = [
                store.scim_users.exact_external_id_ids(realm, target),
                store.scim_groups.exact_external_id_ids(realm, target),
                store.scim_devices.exact_external_id_ids(realm, target),
                None,
            ];
            let total = ids
                .iter()
                .map(|ids| ids.map_or(0, BTreeSet::len))
                .fold(0usize, usize::saturating_add);
            let page =
                resources_from_keys(&store, resource_page_keys(ids, sort, 0, Some(after), limit));
            return Ok((total, page));
        }
        if let Some(ScimResourceFilter::ResourceType(target)) = filter {
            let store = self.store.read().await;
            let realm = realm_id.as_str();
            let Some(ids) = resource_type_selection(&store, realm, target) else {
                return Ok((0, Vec::new()));
            };
            let total = ids
                .iter()
                .map(|ids| ids.map_or(0, BTreeSet::len))
                .fold(0usize, usize::saturating_add);
            let page =
                resources_from_keys(&store, resource_page_keys(ids, sort, 0, Some(after), limit));
            return Ok((total, page));
        }
        if let Some(ScimResourceFilter::Id(target)) = filter {
            // Exact-ID Search can match at most one row per type; fetch this
            // bounded set once and apply the cursor tuple locally.
            let exact_id = ScimResourceFilter::Id(target.clone());
            let (total, resources) = self
                .query_scim_resources_page(realm_id, sort, Some(&exact_id), 0, 4)
                .await?;
            let page = resources
                .into_iter()
                .filter(|resource| {
                    resource_key_after(resource.id(), resource.resource_type_rank(), sort, after)
                })
                .take(limit)
                .collect();
            return Ok((total, page));
        }

        // A single read guard keeps count and keyset page in the same view.
        let store = self.store.read().await;
        let realm = realm_id.as_str();
        let user_ids = store.scim_users.by_realm_ids.get(realm);
        let group_ids = store.scim_groups.by_realm_ids.get(realm);
        let device_ids = store.scim_devices.by_realm.get(realm);
        let subscription_ids = store.scim_event_subscriptions.by_realm.get(realm);
        let total = user_ids
            .map_or(0, BTreeSet::len)
            .saturating_add(group_ids.map_or(0, BTreeSet::len))
            .saturating_add(device_ids.map_or(0, BTreeSet::len))
            .saturating_add(subscription_ids.map_or(0, BTreeSet::len));
        if limit == 0 {
            return Ok((total, Vec::new()));
        }

        let mut users = resource_ids_after(user_ids, 0, sort, after);
        let mut groups = resource_ids_after(group_ids, 1, sort, after);
        let mut devices = resource_ids_after(device_ids, 2, sort, after);
        let mut subscriptions = resource_ids_after(subscription_ids, 3, sort, after);
        let mut page = Vec::with_capacity(limit);
        while page.len() < limit {
            let mut best: Option<(u8, String)> = None;
            for (rank, head) in [
                (0, users.as_mut().and_then(|ids| ids.peek())),
                (1, groups.as_mut().and_then(|ids| ids.peek())),
                (2, devices.as_mut().and_then(|ids| ids.peek())),
                (3, subscriptions.as_mut().and_then(|ids| ids.peek())),
            ] {
                if let Some(id) = head {
                    let before = best.as_ref().is_none_or(|(best_rank, best_id)| match sort {
                        ScimResourceSort::TypeThenId => {
                            (rank, id.as_str()) < (*best_rank, best_id.as_str())
                        }
                        ScimResourceSort::Id => {
                            (id.as_str(), rank) < (best_id.as_str(), *best_rank)
                        }
                    });
                    if before {
                        best = Some((rank, (*id).clone()));
                    }
                }
            }
            let Some((rank, id)) = best else {
                break;
            };
            let resource = match rank {
                0 => {
                    users.as_mut().and_then(Iterator::next);
                    store.scim_users.get(&id).cloned().map(ScimResource::User)
                }
                1 => {
                    groups.as_mut().and_then(Iterator::next);
                    store.scim_groups.get(&id).cloned().map(ScimResource::Group)
                }
                2 => {
                    devices.as_mut().and_then(Iterator::next);
                    store
                        .scim_devices
                        .get(&id)
                        .cloned()
                        .map(ScimResource::Device)
                }
                _ => {
                    subscriptions.as_mut().and_then(Iterator::next);
                    store
                        .scim_event_subscriptions
                        .get(&id)
                        .cloned()
                        .map(ScimResource::EventSubscription)
                }
            };
            if let Some(resource) = resource {
                page.push(resource);
            }
        }
        Ok((total, page))
    }
}

impl FileRepository {
    async fn mutate_aux_resource<T: AuxScimRow>(
        &self,
        id: &str,
        mutation: ScimMutator<'_, T>,
        resources: fn(&mut Store) -> &mut AuxScimRows<T>,
    ) -> QidResult<Option<ScimMutationResult<T>>> {
        let mut store = self.store.write().await;
        let Some(current) = resources(&mut store).get(id).cloned() else {
            return Ok(None);
        };
        let resource = match mutation(&current)? {
            ScimMutation::Reject => return Ok(None),
            ScimMutation::Unchanged => {
                return Ok(Some(ScimMutationResult {
                    resource: current,
                    changed: false,
                }));
            }
            ScimMutation::Replace(replacement) => {
                current.validate_replacement(&replacement)?;
                resources(&mut store).insert_indexed(id.to_owned(), replacement.clone());
                replacement
            }
            ScimMutation::Delete => {
                resources(&mut store)
                    .remove(id)
                    .ok_or_else(|| QidError::Internal {
                        message: "SCIM row disappeared".into(),
                    })?
            }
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
                    return Err(QidError::UniqueViolation {
                        message: "SCIM identity already exists".into(),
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

#[cfg(test)]
mod aux_page_tests {
    use super::super::persistence_tests::TestFile;
    use super::*;
    use crate::{RealmRepository, ScimRepository};

    fn user(id: &str, realm: &str) -> ScimUser {
        ScimUser {
            id: id.to_owned(),
            realm_id: realm.to_owned(),
            external_id: None,
            user_name: format!("user-{id}"),
            name_json: serde_json::json!({}),
            emails_json: serde_json::json!([]),
            enterprise_json: serde_json::json!({}),
            custom_attributes: Default::default(),
            directory_provider_id: None,
            deprovisioned_at: None,
            active: true,
        }
    }

    #[test]
    fn primary_id_pages_are_realm_local_and_indexes_rebuild() {
        let mut rows = ScimRows::<ScimUser>::default();
        for (id, realm) in [
            ("u3", "realm-a"),
            ("u1", "realm-a"),
            ("v2", "realm-b"),
            ("u2", "realm-a"),
        ] {
            rows.insert_record(id.to_owned(), user(id, realm));
        }

        let (total, page) = rows.id_page("realm-a", 0, 2);
        assert_eq!(total, 3);
        assert_eq!(
            page.iter().map(|row| row.id.as_str()).collect::<Vec<_>>(),
            ["u1", "u2"]
        );
        let (total, page) = rows.id_page("realm-a", 2, 2);
        assert_eq!(total, 3);
        assert_eq!(page[0].id, "u3");
        assert_eq!(rows.id_page("realm-a", 0, 0), (3, Vec::new()));
        assert_eq!(rows.id_page("missing", 0, 10), (0, Vec::new()));
        assert_eq!(rows.id_page("realm-a", 10, 1), (3, Vec::new()));

        // Derived indexes stay out of the persisted, ID-keyed map and rebuild
        // when a store is reopened.
        let persisted = serde_json::to_value(&rows).unwrap();
        assert_eq!(persisted.as_object().unwrap().len(), 4);
        let mut restored: ScimRows<ScimUser> = serde_json::from_value(persisted).unwrap();
        assert_eq!(restored.realm_count("realm-b"), 1);
        assert_eq!(restored.id_page("realm-a", 1, 1).1[0].id, "u2");

        // Replacement removes/reinserts the ID, and deletion updates the count.
        let mut replacement = user("u2", "realm-a");
        replacement.user_name = "renamed".to_owned();
        restored.insert_record("u2".to_owned(), replacement);
        assert_eq!(restored.id_page("realm-a", 1, 1).1[0].user_name, "renamed");
        assert_eq!(restored.remove("u1").unwrap().id, "u1");
        assert_eq!(restored.realm_count("realm-a"), 2);

        restored.delete_realm("realm-a");
        assert_eq!(restored.realm_count("realm-a"), 0);
        assert_eq!(restored.id_page("realm-a", 0, 10), (0, Vec::new()));
        assert_eq!(restored.id_page("realm-b", 0, 10).1[0].id, "v2");
    }

    fn device(id: &str, realm: &str) -> ScimDeviceRecord {
        ScimDeviceRecord {
            id: id.to_owned(),
            realm_id: realm.to_owned(),
            active: true,
            external_id: None,
            display_name: Some(format!("dev-{id}")),
            mud_url: None,
            manufacturer: None,
            model: None,
            os: None,
            os_version: None,
            last_seen: None,
        }
    }

    fn subscription(id: &str, realm: &str, created_at: u64) -> ScimEventSubscriptionRecord {
        ScimEventSubscriptionRecord {
            id: id.to_owned(),
            realm_id: realm.to_owned(),
            callback_url: "https://example.com/hook".to_owned(),
            event_types: vec!["urn:ietf:params:scim:event:create".to_owned()],
            enabled: true,
            created_at,
        }
    }

    #[tokio::test]
    async fn aux_pages_are_id_ordered_with_total_and_realm_isolation() {
        let (_file, repo) = TestFile::new().await;
        let a: RealmId = "realm-a".into();
        let b: RealmId = "realm-b".into();
        for id in ["d3", "d1", "d2"] {
            repo.create_scim_device(&device(id, "realm-a"))
                .await
                .unwrap();
        }
        for id in ["e2", "e1"] {
            repo.create_scim_device(&device(id, "realm-b"))
                .await
                .unwrap();
        }
        for (id, created_at) in [("s3", 3), ("s1", 1), ("s2", 2)] {
            repo.create_scim_event_subscription(&subscription(id, "realm-a", created_at))
                .await
                .unwrap();
        }
        repo.create_scim_event_subscription(&subscription("t1", "realm-b", 9))
            .await
            .unwrap();

        let (total, page) = repo.list_scim_devices_page(&a, 0, 10).await.unwrap();
        assert_eq!(total, 3);
        assert_eq!(
            page.iter().map(|d| d.id.as_str()).collect::<Vec<_>>(),
            ["d1", "d2", "d3"]
        );
        let (total, first) = repo.list_scim_devices_page(&a, 0, 2).await.unwrap();
        assert_eq!(total, 3);
        assert_eq!(
            first.iter().map(|d| d.id.as_str()).collect::<Vec<_>>(),
            ["d1", "d2"]
        );
        let (total, second) = repo.list_scim_devices_page(&a, 2, 2).await.unwrap();
        assert_eq!(total, 3);
        assert_eq!(
            second.iter().map(|d| d.id.as_str()).collect::<Vec<_>>(),
            ["d3"]
        );
        let (total, empty) = repo.list_scim_devices_page(&a, 3, 2).await.unwrap();
        assert_eq!((total, empty.len()), (3, 0));
        let (total, empty) = repo.list_scim_devices_page(&a, 0, 0).await.unwrap();
        assert_eq!((total, empty.len()), (3, 0));

        let (total, page) = repo.list_scim_devices_page(&b, 0, 10).await.unwrap();
        assert_eq!(total, 2);
        assert_eq!(
            page.iter().map(|d| d.id.as_str()).collect::<Vec<_>>(),
            ["e1", "e2"]
        );

        let (total, page) = repo
            .list_scim_event_subscriptions_page(&a, 0, 10)
            .await
            .unwrap();
        assert_eq!(total, 3);
        assert_eq!(
            page.iter().map(|d| d.id.as_str()).collect::<Vec<_>>(),
            ["s1", "s2", "s3"]
        );
        let (total, page) = repo
            .list_scim_event_subscriptions_page(&a, 1, 1)
            .await
            .unwrap();
        assert_eq!(total, 3);
        assert_eq!(
            page.iter().map(|d| d.id.as_str()).collect::<Vec<_>>(),
            ["s2"]
        );
        let (total, page) = repo
            .list_scim_event_subscriptions_page(&b, 0, 10)
            .await
            .unwrap();
        assert_eq!(total, 1);
        assert_eq!(page[0].id, "t1");
        let (total, page) = repo
            .list_scim_event_subscriptions_page(&"missing".into(), 0, 10)
            .await
            .unwrap();
        assert_eq!((total, page.len()), (0, 0));
    }

    #[tokio::test]
    async fn aux_mutation_and_delete_update_index() {
        let (_file, repo) = TestFile::new().await;
        let realm: RealmId = "realm-a".into();
        for id in ["d1", "d2", "d3"] {
            repo.create_scim_device(&device(id, "realm-a"))
                .await
                .unwrap();
        }
        for (id, created_at) in [("s1", 1), ("s2", 2)] {
            repo.create_scim_event_subscription(&subscription(id, "realm-a", created_at))
                .await
                .unwrap();
        }

        let mut replacement = device("d2", "realm-a");
        replacement.display_name = Some("renamed".to_owned());
        let result = repo
            .mutate_scim_device(
                "d2",
                Box::new(move |_| Ok(ScimMutation::Replace(replacement))),
            )
            .await
            .unwrap()
            .unwrap();
        assert!(result.changed);
        assert_eq!(result.resource.display_name.as_deref(), Some("renamed"));
        let (total, page) = repo.list_scim_devices_page(&realm, 0, 10).await.unwrap();
        assert_eq!(total, 3);
        assert_eq!(
            page.iter().map(|d| d.id.as_str()).collect::<Vec<_>>(),
            ["d1", "d2", "d3"]
        );

        let deleted = repo
            .mutate_scim_device("d1", Box::new(|_| Ok(ScimMutation::Delete)))
            .await
            .unwrap()
            .unwrap();
        assert!(deleted.changed);
        assert_eq!(deleted.resource.id, "d1");
        let (total, page) = repo.list_scim_devices_page(&realm, 0, 10).await.unwrap();
        assert_eq!(total, 2);
        assert_eq!(
            page.iter().map(|d| d.id.as_str()).collect::<Vec<_>>(),
            ["d2", "d3"]
        );

        assert!(
            repo.delete_scim_device("d3", Some("realm-a"))
                .await
                .unwrap()
        );
        let (total, page) = repo.list_scim_devices_page(&realm, 0, 10).await.unwrap();
        assert_eq!(total, 1);
        assert_eq!(page[0].id, "d2");

        let mut upserted = device("d2", "realm-a");
        upserted.display_name = Some("upserted".to_owned());
        repo.upsert_scim_device(&upserted).await.unwrap();
        let (total, page) = repo.list_scim_devices_page(&realm, 0, 10).await.unwrap();
        assert_eq!(total, 1);
        assert_eq!(page[0].display_name.as_deref(), Some("upserted"));
        let fresh = device("d9", "realm-a");
        repo.upsert_scim_device(&fresh).await.unwrap();
        let (total, page) = repo.list_scim_devices_page(&realm, 0, 10).await.unwrap();
        assert_eq!(total, 2);
        assert_eq!(
            page.iter().map(|d| d.id.as_str()).collect::<Vec<_>>(),
            ["d2", "d9"]
        );

        let mut updated = subscription("s1", "realm-a", 1);
        updated.callback_url = "https://example.com/changed".to_owned();
        let result = repo
            .mutate_scim_event_subscription(
                "s1",
                Box::new(move |_| Ok(ScimMutation::Replace(updated))),
            )
            .await
            .unwrap()
            .unwrap();
        assert!(result.changed);
        assert_eq!(result.resource.callback_url, "https://example.com/changed");
        let mut upserted_sub = subscription("s1", "realm-a", 99);
        upserted_sub.callback_url = "https://example.com/upserted".to_owned();
        repo.upsert_scim_event_subscription(&upserted_sub)
            .await
            .unwrap();
        let stored = repo
            .get_scim_event_subscription("s1")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.created_at, 1);
        assert_eq!(stored.callback_url, "https://example.com/upserted");
        assert!(
            repo.delete_scim_event_subscription("s2", Some("realm-a"))
                .await
                .unwrap()
        );
        let (total, page) = repo
            .list_scim_event_subscriptions_page(&realm, 0, 10)
            .await
            .unwrap();
        assert_eq!(total, 1);
        assert_eq!(page[0].id, "s1");
    }

    #[test]
    fn device_external_id_index_tracks_replacement_removal_and_reopen() {
        let mut rows = AuxScimRows::<ScimDeviceRecord>::default();
        let mut first = device("d1", "realm-a");
        first.external_id = Some("ref".to_owned());
        rows.insert_indexed(first.id.clone(), first);
        let mut second = device("d2", "realm-a");
        second.external_id = Some("ref".to_owned());
        rows.insert_indexed(second.id.clone(), second);
        assert_eq!(
            rows.exact_external_id_ids("realm-a", "ref")
                .unwrap()
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            ["d1", "d2"]
        );

        let persisted = serde_json::to_value(&rows).unwrap();
        let mut restored: AuxScimRows<ScimDeviceRecord> =
            serde_json::from_value(persisted).unwrap();
        let mut replacement = device("d1", "realm-a");
        replacement.external_id = Some("new-ref".to_owned());
        restored.insert_indexed(replacement.id.clone(), replacement);
        assert!(
            restored
                .exact_external_id_ids("realm-a", "ref")
                .unwrap()
                .contains("d2")
        );
        assert!(
            !restored
                .exact_external_id_ids("realm-a", "ref")
                .unwrap()
                .contains("d1")
        );
        assert!(
            restored
                .exact_external_id_ids("realm-a", "new-ref")
                .unwrap()
                .contains("d1")
        );
        restored.remove("d2");
        assert!(restored.exact_external_id_ids("realm-a", "ref").is_none());
        restored.delete_realm("realm-a");
        assert!(
            restored
                .exact_external_id_ids("realm-a", "new-ref")
                .is_none()
        );
    }

    #[test]
    fn aux_index_rejects_mismatched_persisted_ids() {
        let value = serde_json::json!({
            "map-id": serde_json::to_value(device("record-id", "realm-a")).unwrap()
        });
        assert!(serde_json::from_value::<AuxScimRows<ScimDeviceRecord>>(value).is_err());
    }

    #[tokio::test]
    async fn cross_resource_cursor_seeks_from_key_and_preserves_orders() {
        let (_file, repo) = TestFile::new().await;
        {
            let mut store = repo.store.write().await;
            for index in 0..512 {
                let id = format!("id-{index:04}");
                store
                    .scim_users
                    .insert_record(id.clone(), user(&id, "realm-a"));
                store.scim_groups.insert_record(
                    id.clone(),
                    ScimGroup {
                        external_id: None,
                        id: id.clone(),
                        realm_id: "realm-a".into(),
                        display_name: format!("group-{id}"),
                        members_json: serde_json::json!([]),
                    },
                );
                store
                    .scim_devices
                    .insert_indexed(id.clone(), device(&id, "realm-a"));
                store
                    .scim_event_subscriptions
                    .insert_indexed(id.clone(), subscription(&id, "realm-a", index));
            }
            store
                .scim_users
                .insert_record("a-foreign".into(), user("a-foreign", "realm-b"));
        }
        // Exercise the runtime repository wrapper used by application state;
        // it must forward the keyset method instead of falling back to offset.
        let repo = crate::AnyRepository::File(repo);

        let realm: RealmId = "realm-a".into();
        let after = ScimResourceCursor {
            id: "id-0510".into(),
            type_rank: 2,
        };
        let (total, page) = repo
            .query_scim_resources_page_after(&realm, ScimResourceSort::Id, None, &after, 5)
            .await
            .unwrap();
        assert_eq!(total, 2048);
        assert_eq!(
            page.iter()
                .map(|resource| (resource.id().to_owned(), resource.resource_type_rank()))
                .collect::<Vec<_>>(),
            [
                ("id-0510".into(), 3),
                ("id-0511".into(), 0),
                ("id-0511".into(), 1),
                ("id-0511".into(), 2),
                ("id-0511".into(), 3),
            ]
        );

        let type_order_after = ScimResourceCursor {
            id: "id-0510".into(),
            type_rank: 0,
        };
        let (total, page) = repo
            .query_scim_resources_page_after(
                &realm,
                ScimResourceSort::TypeThenId,
                None,
                &type_order_after,
                3,
            )
            .await
            .unwrap();
        assert_eq!(total, 2048);
        assert_eq!(
            page.iter()
                .map(|resource| (resource.id().to_owned(), resource.resource_type_rank()))
                .collect::<Vec<_>>(),
            [
                ("id-0511".into(), 0),
                ("id-0000".into(), 1),
                ("id-0001".into(), 1),
            ]
        );

        let filtered_after = ScimResourceCursor {
            id: "id-0510".into(),
            type_rank: 0,
        };
        let id_filter = ScimResourceFilter::Id("id-0510".into());
        let (total, page) = repo
            .query_scim_resources_page_after(
                &realm,
                ScimResourceSort::TypeThenId,
                Some(&id_filter),
                &filtered_after,
                10,
            )
            .await
            .unwrap();
        assert_eq!(total, 4);
        assert_eq!(
            page.iter()
                .map(ScimResource::resource_type_rank)
                .collect::<Vec<_>>(),
            [1, 2, 3]
        );

        // The same small page at early and deep anchors should yield only its
        // rows plus one lookahead per source. The test-only counter wraps the
        // actual cursor-bounded BTreeSet::range iterators used by this query.
        let work_limit = 8;
        let early = ScimResourceCursor {
            id: "id-0010".into(),
            type_rank: 2,
        };
        let deep = ScimResourceCursor {
            id: "id-0500".into(),
            type_rank: 2,
        };
        for sort in [ScimResourceSort::Id, ScimResourceSort::TypeThenId] {
            let mut visits = Vec::with_capacity(2);
            for (label, after) in [("early", &early), ("deep", &deep)] {
                super::reset_resource_range_visits();
                let (_, page) = repo
                    .query_scim_resources_page_after(&realm, sort, None, after, work_limit)
                    .await
                    .unwrap();
                let visited = super::resource_range_visits();
                assert_eq!(page.len(), work_limit);
                assert!(
                    visited >= work_limit,
                    "{label} {sort:?} counted only {visited} source keys for {work_limit}-row page"
                );
                assert!(
                    visited <= work_limit + 4,
                    "{label} {sort:?} visited {visited} source keys for {work_limit}-row page"
                );
                visits.push(visited);
            }
            assert!(
                visits[1] <= visits[0] + 4,
                "deep {sort:?} visited {} vs early {}; seek work must not grow with prefix",
                visits[1],
                visits[0]
            );
        }
    }

    #[tokio::test]
    async fn aux_index_survives_reopen_realm_delete_and_json_shape() {
        let (file, repo) = TestFile::new().await;
        repo.create_realm(
            &"tenant".into(),
            &"realm-a".into(),
            "https://issuer-a.example.com",
            None,
        )
        .await
        .unwrap();
        repo.create_realm(
            &"tenant".into(),
            &"realm-b".into(),
            "https://issuer-b.example.com",
            None,
        )
        .await
        .unwrap();
        for id in ["d2", "d1"] {
            repo.create_scim_device(&device(id, "realm-a"))
                .await
                .unwrap();
        }
        repo.create_scim_device(&device("e1", "realm-b"))
            .await
            .unwrap();
        repo.create_scim_event_subscription(&subscription("s2", "realm-a", 2))
            .await
            .unwrap();
        repo.create_scim_event_subscription(&subscription("s1", "realm-a", 1))
            .await
            .unwrap();

        let persisted: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&file.0).unwrap()).unwrap();
        assert!(persisted["scim_devices"]["d1"].is_object());
        assert!(persisted["scim_devices"]["d2"].is_object());
        assert!(persisted["scim_event_subscriptions"]["s1"].is_object());

        drop(repo);
        let repo = file.reopen().await;
        let (total, page) = repo
            .list_scim_devices_page(&"realm-a".into(), 0, 10)
            .await
            .unwrap();
        assert_eq!(total, 2);
        assert_eq!(
            page.iter().map(|d| d.id.as_str()).collect::<Vec<_>>(),
            ["d1", "d2"]
        );
        let (total, page) = repo
            .list_scim_event_subscriptions_page(&"realm-a".into(), 0, 10)
            .await
            .unwrap();
        assert_eq!(total, 2);
        assert_eq!(
            page.iter().map(|d| d.id.as_str()).collect::<Vec<_>>(),
            ["s1", "s2"]
        );

        repo.upsert_scim_device(&device("d3", "realm-a"))
            .await
            .unwrap();
        let (total, _) = repo
            .list_scim_devices_page(&"realm-a".into(), 0, 10)
            .await
            .unwrap();
        assert_eq!(total, 3);
        drop(repo);
        let repo = file.reopen().await;
        let (total, page) = repo
            .list_scim_devices_page(&"realm-a".into(), 0, 10)
            .await
            .unwrap();
        assert_eq!(total, 3);
        assert_eq!(
            page.iter().map(|d| d.id.as_str()).collect::<Vec<_>>(),
            ["d1", "d2", "d3"]
        );

        repo.delete_realm(&"realm-a".into(), &"tenant".into())
            .await
            .unwrap();
        let (total, page) = repo
            .list_scim_devices_page(&"realm-a".into(), 0, 10)
            .await
            .unwrap();
        assert_eq!((total, page.len()), (0, 0));
        let (total, page) = repo
            .list_scim_event_subscriptions_page(&"realm-a".into(), 0, 10)
            .await
            .unwrap();
        assert_eq!((total, page.len()), (0, 0));
        let (total, page) = repo
            .list_scim_devices_page(&"realm-b".into(), 0, 10)
            .await
            .unwrap();
        assert_eq!(total, 1);
        assert_eq!(page[0].id, "e1");
        drop(repo);
        let repo = file.reopen().await;
        let (total, _) = repo
            .list_scim_devices_page(&"realm-a".into(), 0, 10)
            .await
            .unwrap();
        assert_eq!(total, 0);
        let (total, page) = repo
            .list_scim_devices_page(&"realm-b".into(), 0, 10)
            .await
            .unwrap();
        assert_eq!(total, 1);
        assert_eq!(page[0].id, "e1");
    }
}
