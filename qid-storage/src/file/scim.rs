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
    traits::{AuxScimRow, scim_type_windows},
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

    fn remove_record(&mut self, id: &str) {
        self.remove(id);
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

type ResourceIdIterator<'a> = std::iter::Peekable<Box<dyn Iterator<Item = &'a String> + 'a>>;

fn resource_id_iterator<'a>(
    ids: Option<&'a BTreeSet<String>>,
    rank: u8,
    sort: ScimResourceSort,
    after: Option<&ScimResourceCursor>,
) -> ResourceIdIterator<'a> {
    use std::ops::Bound::Unbounded;
    let iter: Box<dyn Iterator<Item = &'a String>> = match (ids, sort.seek(rank, after)) {
        (Some(ids), Some(bound)) if sort == ScimResourceSort::IdDescending => {
            Box::new(ids.range::<str, _>((Unbounded, bound)).rev())
        }
        (Some(ids), Some(bound)) => Box::new(ids.range::<str, _>((bound, Unbounded))),
        _ => Box::new(std::iter::empty()),
    };
    #[cfg(test)]
    let iter: Box<dyn Iterator<Item = &'a String>> = Box::new(
        iter.inspect(|_| RESOURCE_RANGE_VISITS.with(|visits| visits.set(visits.get() + 1))),
    );
    iter.peekable()
}

fn next_resource_id<'a>(
    iterators: &mut [ResourceIdIterator<'a>; 4],
    sort: ScimResourceSort,
) -> Option<(u8, &'a str)> {
    let rank = iterators
        .iter_mut()
        .enumerate()
        .filter_map(|(rank, ids)| ids.peek().map(|id| (rank as u8, id.as_str())))
        .min_by(|a, b| sort.compare(*a, *b))?
        .0;
    Some((rank, iterators[rank as usize].next()?.as_str()))
}

fn indexed_resource_page(
    store: &super::Store,
    ids: [Option<&BTreeSet<String>>; 4],
    sort: ScimResourceSort,
    offset: usize,
    after: Option<&ScimResourceCursor>,
    limit: usize,
) -> (usize, Vec<ScimResource>) {
    let total = ids.iter().flatten().map(|set| set.len()).sum();
    if limit == 0 || offset >= total {
        return (total, Vec::new());
    }
    let mut iterators =
        std::array::from_fn(|rank| resource_id_iterator(ids[rank], rank as u8, sort, after));
    let page = std::iter::from_fn(|| next_resource_id(&mut iterators, sort))
        .skip(offset)
        .take(limit)
        .filter_map(|(rank, id)| resource_from_key(store, rank, id))
        .collect();
    (total, page)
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

mod repository;

#[cfg(test)]
mod aux_page_tests;
