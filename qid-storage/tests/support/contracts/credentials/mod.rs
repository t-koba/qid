//! Credential contracts: WebAuthn, TOTP and verifiable-credential ownership.

use qid_core::error::QidError;
use qid_core::models::{TotpCredential, User, VcCredentialStatusRecord, WebAuthnCredential};
use qid_core::tenant::{RealmId, TenantId};
use qid_storage::prelude::*;

mod webauthn;

mod totp;

mod vc_status;

pub use {totp::*, vc_status::*, webauthn::*};
