//! SCIM list filters, ordering, mutation types and the SCIM repository trait.

use async_trait::async_trait;
use qid_core::{
    error::{QidError, QidResult},
    models::*,
    tenant::RealmId,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScimDeviceRecord {
    pub id: String,
    pub realm_id: String,
    pub active: bool,
    pub external_id: Option<String>,
    pub display_name: Option<String>,
    pub mud_url: Option<String>,
    pub manufacturer: Option<String>,
    pub model: Option<String>,
    pub os: Option<String>,
    pub os_version: Option<String>,
    pub last_seen: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScimEventSubscriptionRecord {
    pub id: String,
    pub realm_id: String,
    pub callback_url: String,
    pub event_types: Vec<String>,
    pub enabled: bool,
    pub created_at: u64,
}

/// A Boolean expression over typed SCIM list predicates.
#[derive(Debug)]
pub enum ScimListFilter<T> {
    False,
    Atom(T),
    All(Vec<Self>),
    Any(Vec<Self>),
    Not(Box<Self>),
}

impl<T> ScimListFilter<T> {
    pub(crate) fn map<'a, U>(&'a self, f: &impl Fn(&'a T) -> U) -> ScimListFilter<U> {
        match self {
            Self::False => ScimListFilter::False,
            Self::Atom(atom) => ScimListFilter::Atom(f(atom)),
            Self::All(terms) => ScimListFilter::All(terms.iter().map(|term| term.map(f)).collect()),
            Self::Any(terms) => ScimListFilter::Any(terms.iter().map(|term| term.map(f)).collect()),
            Self::Not(term) => ScimListFilter::Not(Box::new(term.map(f))),
        }
    }

    pub(crate) fn matches(&self, predicate: &impl Fn(&T) -> bool) -> bool {
        match self {
            Self::False => false,
            Self::Atom(atom) => predicate(atom),
            Self::All(terms) => terms.iter().all(|term| term.matches(predicate)),
            Self::Any(terms) => terms.iter().any(|term| term.matches(predicate)),
            Self::Not(term) => !term.matches(predicate),
        }
    }
}

/// User page order. Non-ID orders break ties by ascending ID and put
/// unassigned external IDs last ascending and first descending.
#[derive(Clone, Copy)]
pub enum ScimUserSort {
    Id,
    IdDescending,
    UserNameAscending,
    UserNameDescending,
    ExternalId { descending: bool },
}

/// Group page order. Non-ID orders break ties by ascending ID and put
/// unassigned external IDs last ascending and first descending.
#[derive(Clone, Copy)]
pub enum ScimGroupSort {
    Id,
    IdDescending,
    DisplayName { descending: bool },
    ExternalId { descending: bool },
}

/// List predicates on stored SCIM user fields.
#[derive(Debug)]
pub enum ScimUserFilter {
    UserName(String),
    EmailValue(String),
    Id(String),
    ExternalId(String),
    Active(bool),
    Enterprise(ScimEnterpriseAttribute, String),
    UserNameNotEqual(String),
    IdNotEqual(String),
    ExternalIdNotEqual(String),
    ActiveNotEqual(bool),
    EnterpriseNotEqual(ScimEnterpriseAttribute, String),
    EmailValueSubstring(ScimSubstring, String),
    UserNameSubstring(ScimSubstring, String),
    IdSubstring(ScimSubstring, String),
    ExternalIdSubstring(ScimSubstring, String),
    EnterpriseSubstring(ScimEnterpriseAttribute, ScimSubstring, String),
    Present(ScimUserAttribute),
    /// Schema uses the configured storage key; attribute is ASCII-lowercase.
    Custom {
        schema: String,
        attribute: String,
        multi_valued: bool,
        predicate: crate::ScimCustomFilter,
    },
}

#[derive(Debug, Clone, Copy)]
pub enum ScimUserAttribute {
    EmailValue,
    UserName,
    Id,
    ExternalId,
    Active,
    Enterprise(ScimEnterpriseAttribute),
}

#[derive(Debug, Clone, Copy)]
pub enum ScimEnterpriseAttribute {
    Department,
    EmployeeNumber,
    CostCenter,
    Organization,
    Division,
}

impl ScimEnterpriseAttribute {
    pub const fn key(self) -> &'static str {
        match self {
            Self::Department => "department",
            Self::EmployeeNumber => "employeeNumber",
            Self::CostCenter => "costCenter",
            Self::Organization => "organization",
            Self::Division => "division",
        }
    }
}

/// Substring tests on non-empty stored SCIM strings, using the field’s comparison rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScimSubstring {
    Contains,
    StartsWith,
    EndsWith,
}

/// List predicates on stored SCIM group fields.
#[derive(Debug)]
pub enum ScimGroupFilter {
    DisplayName(String),
    Id(String),
    ExternalId(String),
    MemberValue(String),
    DisplayNameNotEqual(String),
    IdNotEqual(String),
    ExternalIdNotEqual(String),
    Substring(ScimGroupAttribute, ScimSubstring, String),
    Present(ScimGroupAttribute),
}

#[derive(Debug, Clone, Copy)]
pub enum ScimGroupAttribute {
    MemberValue,
    DisplayName,
    Id,
    ExternalId,
}

/// A fully prepared, create-only record in a SCIM batch.
#[derive(Debug, Clone, Copy)]
pub enum ScimCreate<'a> {
    User(&'a ScimUser),
    Group(&'a ScimGroup),
}

#[derive(Debug)]
pub struct ScimCreateError {
    /// The zero-based index of a failed insert; `None` for a batch-wide error.
    pub index: Option<usize>,
    pub error: QidError,
}

/// A synchronous caller decision evaluated at the storage serialization point.
/// Storage deliberately knows nothing about ETags or SCIM match policy.
pub enum ScimMutation<T> {
    Reject,
    /// Accept the current row without persisting a write.
    Unchanged,
    Replace(T),
    Delete,
}

/// The accepted resource (the removed row for Delete) and whether a write applied.
#[derive(Debug)]
pub struct ScimMutationResult<T> {
    pub resource: T,
    pub changed: bool,
}

/// Evaluated synchronously while storage serializes the mutation (under the File
/// store lock / SQL transaction); must not block, wait, or call back into storage.
pub type ScimMutator<'a, T> = Box<dyn FnOnce(&T) -> QidResult<ScimMutation<T>> + Send + 'a>;

/// A condition evaluated against the current row while storage serializes deletion
/// (under the File store lock / SQL transaction); must not block, wait, or call
/// back into storage.
pub type ScimDeleteCondition<'a, T> = Box<dyn FnOnce(&T) -> Result<(), &'static str> + Send + 'a>;

/// The outcome of an atomic SCIM delete with a caller-defined condition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScimDeleteOutcome {
    NotFound,
    PreconditionFailed(&'static str),
    Deleted,
}

pub(crate) trait AuxScimRow: Clone + Send + Sync {
    fn identity(&self) -> (&str, &str, Option<u64>);

    fn external_id(&self) -> Option<&str> {
        None
    }

    fn validate_replacement(&self, replacement: &Self) -> QidResult<()> {
        if self.identity() != replacement.identity() {
            return Err(QidError::BadRequest {
                message: "serialized mutation cannot change server-owned resource fields".into(),
            });
        }
        Ok(())
    }
}

impl AuxScimRow for ScimDeviceRecord {
    fn identity(&self) -> (&str, &str, Option<u64>) {
        (&self.id, &self.realm_id, None)
    }

    fn external_id(&self) -> Option<&str> {
        self.external_id.as_deref()
    }
}

impl AuxScimRow for ScimEventSubscriptionRecord {
    fn identity(&self) -> (&str, &str, Option<u64>) {
        (&self.id, &self.realm_id, Some(self.created_at))
    }
}

fn aux_delete_mutator<'a, T: AuxScimRow + 'a>(
    realm: Option<&'a str>,
    condition: ScimDeleteCondition<'a, T>,
    outcome: &'a mut ScimDeleteOutcome,
) -> ScimMutator<'a, T> {
    Box::new(move |current| {
        if realm.is_some_and(|realm| current.identity().1 != realm) {
            return Ok(ScimMutation::Reject);
        }
        match condition(current) {
            Ok(()) => {
                *outcome = ScimDeleteOutcome::Deleted;
                Ok(ScimMutation::Delete)
            }
            Err(detail) => {
                *outcome = ScimDeleteOutcome::PreconditionFailed(detail);
                Ok(ScimMutation::Reject)
            }
        }
    })
}

/// One SCIM resource for cross-resource paging.
///
/// The same ID string in different types names distinct resources and never
/// collapses. `ScimResourceSort::TypeThenId` pages User, Group, Device,
/// EventSubscription with ascending ID within each type; global ID sorts
/// page all types in either direction with the same type rank as a
/// deterministic tie-break.
#[derive(Debug, Clone, PartialEq)]
pub enum ScimResource {
    User(ScimUser),
    Group(ScimGroup),
    Device(ScimDeviceRecord),
    EventSubscription(ScimEventSubscriptionRecord),
}

impl ScimResource {
    /// Stable resource type name in the page order.
    pub fn resource_type(&self) -> &'static str {
        match self {
            Self::User(_) => "User",
            Self::Group(_) => "Group",
            Self::Device(_) => "Device",
            Self::EventSubscription(_) => "EventSubscription",
        }
    }

    /// The resource ID within its own type namespace.
    pub fn id(&self) -> &str {
        match self {
            Self::User(user) => &user.id,
            Self::Group(group) => &group.id,
            Self::Device(device) => &device.id,
            Self::EventSubscription(subscription) => &subscription.id,
        }
    }

    /// The owning realm of the resource.
    pub fn realm_id(&self) -> &str {
        match self {
            Self::User(user) => &user.realm_id,
            Self::Group(group) => &group.realm_id,
            Self::Device(device) => &device.realm_id,
            Self::EventSubscription(subscription) => &subscription.realm_id,
        }
    }

    /// Deterministic type rank used as the global-ID tie-break
    /// (User < Group < Device < EventSubscription).
    pub fn resource_type_rank(&self) -> u8 {
        match self {
            Self::User(_) => 0,
            Self::Group(_) => 1,
            Self::Device(_) => 2,
            Self::EventSubscription(_) => 3,
        }
    }
}

/// Opaque keyset position after one cross-resource result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScimResourceCursor {
    /// Resource ID at the page boundary.
    pub id: String,
    /// Deterministic type rank (User=0, Group=1, Device=2, EventSubscription=3).
    pub type_rank: u8,
}

impl ScimResourceCursor {
    /// A cursor must name one of the resource types this store paginates.
    pub fn validate(&self) -> QidResult<()> {
        if self.type_rank > 3 {
            return Err(QidError::BadRequest {
                message: "invalid cross-resource cursor key".into(),
            });
        }
        Ok(())
    }
}

/// Exact root Search predicate applied before cross-resource pagination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScimResourceFilter {
    /// Match the server-assigned SCIM resource ID.
    Id(String),
    /// Match the case-exact common SCIM externalId attribute.
    ExternalId(String),
    /// Match one canonical `meta.resourceType` value (`User`, `Group`,
    /// `Device`, or `EventSubscription`, case-sensitive). Any other quoted
    /// string matches nothing.
    ResourceType(String),
    /// Restrict an exact ID lookup to a canonical resource type.
    TypedId { resource_type: String, id: String },
    /// Restrict an exact external ID lookup to a canonical resource type.
    TypedExternalId {
        resource_type: String,
        external_id: String,
    },
}

pub(crate) struct ScimLookup<'a> {
    pub value: &'a str,
    resource_type: Option<&'a str>,
}

impl ScimLookup<'_> {
    pub fn includes(&self, rank: u8) -> bool {
        self.resource_type
            .is_none_or(|name| ScimResourceFilter::resource_type_rank_for(name) == Some(rank))
    }
}

impl ScimResourceFilter {
    pub(crate) fn id_lookup(&self) -> Option<ScimLookup<'_>> {
        let (value, resource_type) = match self {
            Self::Id(id) => (id, None),
            Self::TypedId { resource_type, id } => (id, Some(resource_type.as_str())),
            _ => return None,
        };
        Some(ScimLookup {
            value,
            resource_type,
        })
    }

    pub(crate) fn external_lookup(&self) -> Option<ScimLookup<'_>> {
        let (value, resource_type) = match self {
            Self::ExternalId(id) => (id, None),
            Self::TypedExternalId {
                resource_type,
                external_id,
            } => (external_id, Some(resource_type.as_str())),
            _ => return None,
        };
        Some(ScimLookup {
            value,
            resource_type,
        })
    }

    /// Deterministic type rank for a canonical `meta.resourceType` value.
    pub(crate) fn resource_type_rank_for(value: &str) -> Option<u8> {
        match value {
            "User" => Some(0),
            "Group" => Some(1),
            "Device" => Some(2),
            "EventSubscription" => Some(3),
            _ => None,
        }
    }
}

/// Cross-resource page order for `query_scim_resources_page`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScimResourceSort {
    /// User, Group, Device, EventSubscription with ascending ID in each type.
    TypeThenId,
    /// Global ascending ID with resource type rank as deterministic tie-break.
    Id,
    /// Global descending ID, still breaking ties by ascending type rank.
    IdDescending,
}

/// Intersect a TypeThenId page with each resource type in rank order.
pub(crate) fn scim_type_windows(
    counts: [usize; 4],
    mut offset: usize,
    mut limit: usize,
) -> [std::ops::Range<usize>; 4] {
    counts.map(|count| {
        let start = count.min(offset);
        offset -= start;
        let take = (count - start).min(limit);
        limit -= take;
        start..start + take
    })
}

impl ScimResourceSort {
    pub(crate) fn compare(
        self,
        (rank, id): (u8, &str),
        (other, key): (u8, &str),
    ) -> std::cmp::Ordering {
        match self {
            Self::TypeThenId => (rank, id).cmp(&(other, key)),
            Self::Id => (id, rank).cmp(&(key, other)),
            Self::IdDescending => key.cmp(id).then(rank.cmp(&other)),
        }
    }

    pub(crate) fn follows(self, rank: u8, id: &str, after: Option<&ScimResourceCursor>) -> bool {
        after.is_none_or(|cursor| {
            self.compare((rank, id), (cursor.type_rank, &cursor.id))
                .is_gt()
        })
    }

    /// Per-type seek in traversal direction. None skips an exhausted type.
    pub(crate) fn seek(
        self,
        rank: u8,
        after: Option<&ScimResourceCursor>,
    ) -> Option<std::ops::Bound<&str>> {
        use std::ops::Bound::*;
        let Some(cursor) = after else {
            return Some(Unbounded);
        };
        if self == Self::TypeThenId && rank != cursor.type_rank {
            return (rank > cursor.type_rank).then_some(Unbounded);
        }
        Some(if rank > cursor.type_rank {
            Included(&cursor.id)
        } else {
            Excluded(&cursor.id)
        })
    }
}

#[async_trait]
pub trait ScimRepository: Send + Sync + 'static {
    async fn get_hr_receipt(
        &self,
        realm_id: &str,
        provider_id: &str,
    ) -> QidResult<Option<crate::HrReceipt>>;
    /// Atomically revalidate targets, mutate users and advance the durable receipt.
    /// Errors on uncertain storage outcomes require retrying identical sequence/body.
    async fn apply_hr_batch(&self, batch: &crate::HrBatch) -> QidResult<crate::HrBatchResult>;

    /// Insert every record with the same uniqueness rules as a single create,
    /// or insert none. The caller prepares IDs and resolves references first.
    async fn create_scim_batch(&self, records: &[ScimCreate<'_>]) -> Result<(), ScimCreateError>;

    /// Create a SCIM user.
    ///
    /// Creation is create-only: the record `id` is globally unique and
    /// `user_name` is unique within its realm. A write whose record ID is
    /// taken, or whose user name the realm already holds, is refused with
    /// [`qid_core::error::QidError::Conflict`] and leaves every incumbent
    /// unchanged. The same user name in another realm is allowed. Use
    /// `update_scim_user` or `mutate_scim_user` to change an existing user.
    async fn create_scim_user(&self, user: &ScimUser) -> QidResult<()>;
    async fn get_scim_user(&self, id: &str) -> QidResult<Option<ScimUser>>;
    async fn list_scim_users(&self, realm_id: &RealmId) -> QidResult<Vec<ScimUser>> {
        self.list_scim_users_page(realm_id, 0, usize::MAX).await
    }
    async fn list_scim_users_page(
        &self,
        realm_id: &RealmId,
        offset: usize,
        limit: usize,
    ) -> QidResult<Vec<ScimUser>>;
    /// Return the realm's total and slice in ID order for rows matching the filter.
    async fn list_filtered_scim_users(
        &self,
        realm_id: &RealmId,
        filters: &ScimListFilter<ScimUserFilter>,
        offset: usize,
        limit: usize,
    ) -> QidResult<(usize, Vec<ScimUser>)> {
        self.query_scim_users(realm_id, Some(filters), ScimUserSort::Id, offset, limit)
            .await
    }
    /// Return the exact match count and one sorted page from the same view.
    async fn query_scim_users(
        &self,
        realm_id: &RealmId,
        filter: Option<&ScimListFilter<ScimUserFilter>>,
        sort: ScimUserSort,
        offset: usize,
        limit: usize,
    ) -> QidResult<(usize, Vec<ScimUser>)>;
    async fn count_scim_users(&self, realm_id: &RealmId) -> QidResult<usize> {
        Ok(self.list_scim_users(realm_id).await?.len())
    }
    async fn update_scim_user(&self, user: &ScimUser) -> QidResult<()> {
        self.mutate_scim_user(
            &user.id,
            Box::new(|_| Ok(ScimMutation::Replace(user.clone()))),
        )
        .await
        .map(|_| ())
    }
    /// Delete only within the expected realm, or unrestricted when absent. Missing/mismatched rows return None.
    async fn delete_scim_user(&self, id: &str, realm: Option<&str>) -> QidResult<Option<ScimUser>> {
        self.mutate_scim_user(
            id,
            Box::new(|current| {
                Ok(match realm {
                    Some(r) if r != current.realm_id => ScimMutation::Reject,
                    _ => ScimMutation::Delete,
                })
            }),
        )
        .await
        .map(|result| result.map(|value| value.resource))
    }
    /// Evaluate against the current row under the storage lock/transaction.
    /// Missing/rejected rows return None. Unchanged returns the current row
    /// without a write; Replace/Delete return the new/removed row with changed set.
    /// Callbacks must not re-enter storage and must preserve id and realm.
    /// SQL errors/cancellation roll back the transaction.
    async fn mutate_scim_user(
        &self,
        id: &str,
        mutation: ScimMutator<'_, ScimUser>,
    ) -> QidResult<Option<ScimMutationResult<ScimUser>>>;
    /// Create a SCIM group.
    ///
    /// Creation is create-only: the record `id` is globally unique and
    /// `display_name` is unique within its realm. A write whose record ID is
    /// taken, or whose display name the realm already holds, is refused with
    /// [`qid_core::error::QidError::Conflict`] and leaves every incumbent
    /// unchanged. The same display name in another realm is allowed. Use
    /// `update_scim_group` or `mutate_scim_group` to change an existing group.
    async fn create_scim_group(&self, group: &ScimGroup) -> QidResult<()>;
    async fn list_scim_groups(&self, realm_id: &RealmId) -> QidResult<Vec<ScimGroup>> {
        self.list_scim_groups_page(realm_id, 0, usize::MAX).await
    }
    async fn list_scim_groups_page(
        &self,
        realm_id: &RealmId,
        offset: usize,
        limit: usize,
    ) -> QidResult<Vec<ScimGroup>>;
    /// Return the realm's total and slice in ID order for rows matching the filter.
    async fn list_filtered_scim_groups(
        &self,
        realm_id: &RealmId,
        filters: &ScimListFilter<ScimGroupFilter>,
        offset: usize,
        limit: usize,
    ) -> QidResult<(usize, Vec<ScimGroup>)> {
        self.query_scim_groups(realm_id, Some(filters), ScimGroupSort::Id, offset, limit)
            .await
    }
    /// Return the exact match count and one sorted page from the same view.
    async fn query_scim_groups(
        &self,
        realm_id: &RealmId,
        filter: Option<&ScimListFilter<ScimGroupFilter>>,
        sort: ScimGroupSort,
        offset: usize,
        limit: usize,
    ) -> QidResult<(usize, Vec<ScimGroup>)>;
    async fn count_scim_groups(&self, realm_id: &RealmId) -> QidResult<usize> {
        Ok(self.list_scim_groups(realm_id).await?.len())
    }
    async fn get_scim_group(&self, id: &str) -> QidResult<Option<ScimGroup>>;
    async fn update_scim_group(&self, group: &ScimGroup) -> QidResult<()> {
        self.mutate_scim_group(
            &group.id,
            Box::new(|_| Ok(ScimMutation::Replace(group.clone()))),
        )
        .await
        .map(|_| ())
    }
    /// Delete only within the expected realm, or unrestricted when absent. Missing/mismatched rows return None.
    async fn delete_scim_group(
        &self,
        id: &str,
        realm: Option<&str>,
    ) -> QidResult<Option<ScimGroup>> {
        self.mutate_scim_group(
            id,
            Box::new(|current| {
                Ok(match realm {
                    Some(r) if r != current.realm_id => ScimMutation::Reject,
                    _ => ScimMutation::Delete,
                })
            }),
        )
        .await
        .map(|result| result.map(|value| value.resource))
    }
    /// Group counterpart of `mutate_scim_user`.
    async fn mutate_scim_group(
        &self,
        id: &str,
        mutation: ScimMutator<'_, ScimGroup>,
    ) -> QidResult<Option<ScimMutationResult<ScimGroup>>>;
    /// Atomically insert a new device. An existing ID in any realm returns
    /// `QidError::Conflict` without changing the incumbent.
    async fn create_scim_device(&self, device: &ScimDeviceRecord) -> QidResult<()>;
    /// Insert or update within the owning realm. A globally colliding ID from another
    /// realm must atomically return `QidError::Conflict` without changing the record.
    async fn upsert_scim_device(&self, device: &ScimDeviceRecord) -> QidResult<()>;
    async fn get_scim_device(&self, id: &str) -> QidResult<Option<ScimDeviceRecord>>;
    async fn list_scim_devices(&self, realm_id: &RealmId) -> QidResult<Vec<ScimDeviceRecord>> {
        self.list_scim_devices_page(realm_id, 0, usize::MAX)
            .await
            .map(|(_, rows)| rows)
    }
    /// Return the exact realm total and one ID-ordered page from the same view.
    async fn list_scim_devices_page(
        &self,
        realm_id: &RealmId,
        offset: usize,
        limit: usize,
    ) -> QidResult<(usize, Vec<ScimDeviceRecord>)>;
    /// Apply a mutation to the existing row, as in `mutate_scim_user`,
    /// preserving ID, realm, and any server-owned creation timestamp.
    async fn mutate_scim_device(
        &self,
        id: &str,
        mutation: ScimMutator<'_, ScimDeviceRecord>,
    ) -> QidResult<Option<ScimMutationResult<ScimDeviceRecord>>>;
    async fn delete_scim_device(&self, id: &str, realm: Option<&str>) -> QidResult<bool>;
    /// Check a condition and delete the device at one storage serialization point.
    async fn delete_scim_device_if(
        &self,
        id: &str,
        realm: Option<&str>,
        condition: ScimDeleteCondition<'_, ScimDeviceRecord>,
    ) -> QidResult<ScimDeleteOutcome> {
        let mut outcome = ScimDeleteOutcome::NotFound;
        self.mutate_scim_device(id, aux_delete_mutator(realm, condition, &mut outcome))
            .await?;
        Ok(outcome)
    }
    /// Atomically insert a new subscription, with the same duplicate-ID contract
    /// as `create_scim_device`.
    async fn create_scim_event_subscription(
        &self,
        subscription: &ScimEventSubscriptionRecord,
    ) -> QidResult<()>;
    /// Insert or update within the owning realm, with the same atomic ID ownership
    /// contract as `upsert_scim_device`.
    async fn upsert_scim_event_subscription(
        &self,
        subscription: &ScimEventSubscriptionRecord,
    ) -> QidResult<()>;
    async fn get_scim_event_subscription(
        &self,
        id: &str,
    ) -> QidResult<Option<ScimEventSubscriptionRecord>>;
    async fn list_scim_event_subscriptions(
        &self,
        realm_id: &RealmId,
    ) -> QidResult<Vec<ScimEventSubscriptionRecord>> {
        self.list_scim_event_subscriptions_page(realm_id, 0, usize::MAX)
            .await
            .map(|(_, rows)| rows)
    }
    /// Return the exact realm total and one ID-ordered page from the same view.
    async fn list_scim_event_subscriptions_page(
        &self,
        realm_id: &RealmId,
        offset: usize,
        limit: usize,
    ) -> QidResult<(usize, Vec<ScimEventSubscriptionRecord>)>;
    /// Apply a mutation to the existing row, as in `mutate_scim_user`,
    /// preserving ID, realm, and any server-owned creation timestamp.
    async fn mutate_scim_event_subscription(
        &self,
        id: &str,
        mutation: ScimMutator<'_, ScimEventSubscriptionRecord>,
    ) -> QidResult<Option<ScimMutationResult<ScimEventSubscriptionRecord>>>;
    async fn delete_scim_event_subscription(
        &self,
        id: &str,
        realm: Option<&str>,
    ) -> QidResult<bool>;
    /// Check a condition and delete the subscription at one storage serialization point.
    async fn delete_scim_event_subscription_if(
        &self,
        id: &str,
        realm: Option<&str>,
        condition: ScimDeleteCondition<'_, ScimEventSubscriptionRecord>,
    ) -> QidResult<ScimDeleteOutcome> {
        let mut outcome = ScimDeleteOutcome::NotFound;
        self.mutate_scim_event_subscription(id, aux_delete_mutator(realm, condition, &mut outcome))
            .await?;
        Ok(outcome)
    }
    /// Return the exact realm-only filtered total and one ordered page from one
    /// same-view snapshot. `sort` selects the default resource-type-then-ID
    /// order or global ID order in either direction with resource type rank as the
    /// deterministic tie-break; an optional exact `id`, `externalId` or resource type
    /// predicate is applied before pagination. A zero limit or an out-of-range offset returns
    /// the exact (filtered) total and an empty page.
    async fn query_scim_resources_page(
        &self,
        realm_id: &RealmId,
        sort: ScimResourceSort,
        filter: Option<&ScimResourceFilter>,
        offset: usize,
        limit: usize,
    ) -> QidResult<(usize, Vec<ScimResource>)>;

    /// Continue a cross-resource page strictly after `after`. The logical
    /// HTTP offset is intentionally not part of this storage query; it remains
    /// in the response cursor only for `startIndex` reporting.
    async fn query_scim_resources_page_after(
        &self,
        realm_id: &RealmId,
        sort: ScimResourceSort,
        filter: Option<&ScimResourceFilter>,
        after: &ScimResourceCursor,
        limit: usize,
    ) -> QidResult<(usize, Vec<ScimResource>)>;
}
