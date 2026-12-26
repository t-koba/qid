//! CIAM contracts: consent grants, progressive profiles, verification challenges, password reset, brands and identity links.

use qid_core::error::QidError;
use qid_core::models::{
    CiamBrand, CiamConsentGrant, CiamIdentityLink, CiamProgressiveProfile,
    CiamVerificationChallengeRecord, PasswordResetToken, User,
};
use qid_core::tenant::{RealmId, TenantId};
use qid_core::test_helpers::sample_cross_realm_client;
use qid_storage::prelude::*;

mod brand;
mod consent;
mod identity_link;
mod password_reset;
mod profile;
mod verification;

pub use brand::*;
pub use consent::*;
pub use identity_link::*;
pub use password_reset::*;
pub use profile::*;
pub use verification::*;
