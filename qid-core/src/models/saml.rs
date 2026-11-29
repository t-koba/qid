use serde::{Deserialize, Serialize};
use std::fmt;

/// Reverse index for one persistent SAML NameID issued at SSO.
///
/// The lookup key is a one-way digest of `(realm, SP entity ID, issued NameID)`;
/// the raw pairwise value is kept only for a constant-time equality check after
/// the exact key has been read. Both the secret fingerprint and the binding are
/// server-authored; never derive the key from an unauthenticated query alone.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SamlPersistentNameIdBinding {
    /// Lowercase hex SHA-256 of the length-prefixed realm/SP/NameID tuple.
    pub lookup_key: String,
    pub realm_id: String,
    pub sp_entity_id: String,
    pub name_id: String,
    pub user_id: String,
    pub session_id: String,
    /// Lowercase hex fingerprint of the pairwise secret that issued the value.
    pub pairwise_secret_fingerprint: String,
    pub created_at: u64,
    /// End of life: the binding is unusable at or after this server time.
    pub expires_at: u64,
}

impl fmt::Debug for SamlPersistentNameIdBinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SamlPersistentNameIdBinding")
            .field("realm_id", &self.realm_id)
            .field("sp_entity_id", &self.sp_entity_id)
            .field("user_id", &self.user_id)
            .field("session_id", &self.session_id)
            .field("created_at", &self.created_at)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}
