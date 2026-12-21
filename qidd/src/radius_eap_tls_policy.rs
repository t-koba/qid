use std::collections::HashMap;

use qid_core::{QidResult, config::RealmConfig, tenant::RealmId, util::sha256_hex};
use qid_network::radius_eap_tls::RadiusEapTlsAuthorization;
use qid_storage::UserRepository;
use rustls_pki_types::CertificateDer;

pub(super) struct RadiusEapTlsPolicy {
    realm: RealmId,
    users_by_fingerprint: HashMap<String, String>,
}

impl RadiusEapTlsPolicy {
    pub(super) fn new(realm: &RealmConfig) -> QidResult<Self> {
        Ok(Self {
            realm: RealmId::from(realm.id.as_str()),
            users_by_fingerprint: realm
                .protocols
                .network_aaa
                .eap_tls_users_by_fingerprint(&realm.id)?,
        })
    }

    /// Resolve the authenticated leaf to a current same-realm user ID.
    /// Unmapped identities return `None`; repository errors propagate so callers can deny.
    pub(super) async fn authorize(
        &self,
        repo: &impl UserRepository,
        authorization: &RadiusEapTlsAuthorization,
    ) -> QidResult<Option<String>> {
        self.resolve_chain(repo, authorization.peer_certificate_chain())
            .await
    }

    async fn resolve_chain(
        &self,
        repo: &impl UserRepository,
        chain: &[CertificateDer<'_>],
    ) -> QidResult<Option<String>> {
        let Some(leaf) = chain.first().filter(|leaf| !leaf.is_empty()) else {
            return Ok(None);
        };
        let Some(user_id) = self.users_by_fingerprint.get(&sha256_hex(leaf)) else {
            return Ok(None);
        };
        Ok(repo
            .get_user_by_id_in_realm(&self.realm, user_id)
            .await?
            .map(|user| user.id))
    }
}

#[cfg(test)]
#[path = "radius_eap_tls_policy/tests.rs"]
mod tests;
