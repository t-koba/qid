#![cfg(test)]

use qid_core::error::{QidError, QidResult};
use qid_core::{
    models::{ScimGroup, ScimUser},
    tenant::{RealmId, TenantId},
};
use qid_storage::{
    AnyRepository, RealmRepository, ScimDeviceRecord, ScimEventSubscriptionRecord, ScimMutation,
    ScimRepository, SqlRepository,
};
use sqlx::{ConnectOptions, PgPool, postgres::PgConnectOptions};
use std::time::Duration;

// Both writers have read the same version before either mutation. No scheduler
// ordering or sleeps are needed: exactly one changed replacement can succeed.

// Exact-snapshot equality is just one possible caller predicate, not storage
// policy (HTTP wildcard/list and ETag projection are tested in qid-scim).

// Exact-snapshot equality is just one possible caller predicate, not storage
// policy (HTTP wildcard/list and ETag projection are tested in qid-scim).

// Shared create-only contract: a taken record ID or a taken
// (realm_id, user_name) is a conflict that changes no row, while the same
// user name in another realm succeeds.

// Shared create-only contract: a taken record ID or a taken
// (realm_id, display_name) is a conflict that changes no row, while the same
// display name in another realm succeeds.
mod cas;
mod create_conflict;
mod lifecycle;
mod row_lock;
