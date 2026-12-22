//! Client contracts: client identity and client-delete cascade over sessions, tokens and pending grants.

use qid_core::error::QidError;
use qid_core::models::{
    AccessToken, AuthorizationCode, BackchannelAuthenticationGrant, Client,
    DeviceAuthorizationGrant, ParRequest, Session, TokenFamily, TokenFormat, User,
};
use qid_core::tenant::{RealmId, TenantId};
use qid_core::test_helpers::sample_cross_realm_client;
use qid_storage::prelude::*;

pub(super) fn access_token(jti: &str, client: &Client, user_id: &str) -> AccessToken {
    AccessToken {
        jti: jti.into(),
        family_id: None,
        user_id: user_id.into(),
        client_id: client.client_id.clone(),
        client_registration_id: Some(client.id.clone()),
        realm_id: client.realm_id.clone(),
        scopes: vec!["read".into()],
        audience: Vec::new(),
        resource: Vec::new(),
        authorization_details: None,
        cnf: None,
        auth_time: None,
        acr: None,
        amr: Vec::new(),
        nonce: None,
        sender_constraint: None,
        pairwise_subject: None,
        token_format: TokenFormat::Jwt,
        expires_at: 9_999_999_999,
        revoked: false,
        issued_at: 100,
    }
}
pub(super) async fn revoked<R: TokenRepository>(repo: &R, jti: &str) -> bool {
    repo.get_access_token(jti)
        .await
        .expect("get access token failed")
        .expect("access token must remain stored for audit history")
        .revoked
}

mod deletion_access_tokens;
mod deletion_pending_grants;
mod deletion_realm_scope;
mod deletion_refresh_families;
mod identity;
mod session;

// Re-exported for the contract tests. The support module is included with #[path]
// in several test binaries, and rustc's unused_imports lint does not follow names
// through that chain, so each glob is allowed here.
#[allow(unused_imports)]
pub use deletion_access_tokens::*;
#[allow(unused_imports)]
pub use deletion_pending_grants::*;
#[allow(unused_imports)]
pub use deletion_realm_scope::*;
#[allow(unused_imports)]
pub use deletion_refresh_families::*;
#[allow(unused_imports)]
pub use identity::*;
#[allow(unused_imports)]
pub use session::*;
