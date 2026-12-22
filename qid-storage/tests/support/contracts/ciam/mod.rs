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

#[allow(unused_imports)] // Facade for support::assert_* paths; each test target uses a subset.
pub use brand::*;
#[allow(unused_imports)] // Facade for support::assert_* paths; each test target uses a subset.
pub use consent::*;
#[allow(unused_imports)] // Facade for support::assert_* paths; each test target uses a subset.
pub use identity_link::*;
#[allow(unused_imports)] // Facade for support::assert_* paths; each test target uses a subset.
pub use password_reset::*;
#[allow(unused_imports)] // Facade for support::assert_* paths; each test target uses a subset.
pub use profile::*;
#[allow(unused_imports)] // Facade for support::assert_* paths; each test target uses a subset.
pub use verification::*;
