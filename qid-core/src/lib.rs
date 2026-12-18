#![forbid(unsafe_code)]

pub mod aauth;
pub mod cache;
pub mod config;
pub mod dpop;
pub mod error;
pub mod event;
pub mod identity_assurance;
pub mod jwk;
pub mod jwt;
pub mod models;
pub mod notification;
pub mod oauth;
pub mod pkce;
pub mod plan;
pub mod spiffe;
pub mod state;
pub mod tenant;
pub mod throttle;
pub mod util;
pub mod web;

#[cfg(feature = "test-utils")]
pub mod test_helpers;

pub use util::{compute_pairwise_identifier, compute_pairwise_sub, sector_identifier_for_client};

#[cfg(feature = "redis-cache")]
pub use cache::redis_cache;
pub use cache::{CounterPairWindows, MemoryCache, SharedCache};
pub use config::QidConfig;
pub use error::{QidError, QidResult};
pub use models::*;
pub use plan::RuntimePlan;
pub use tenant::{RealmId, TenantId};
pub use throttle::FailureBudget;
// Re-exported for shared-cache generation tokens without adding dependencies
// to downstream crates that already depend on qid-core.
pub use ulid::Ulid;
