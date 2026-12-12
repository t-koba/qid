use super::{MetadataError, MetadataSource};
use qid_core::{
    QidError,
    config::RealmConfig,
    models::{Client, ClientType},
    state::SharedState,
    tenant::RealmId,
};
use qid_storage::{ClientLookup, prelude::Repository};

/// Part of the opaque code (and therefore its hash), not a routing hint.
pub const CODE_PREFIX: &str = "cimd_ac_";

pub fn supported(realm: &RealmConfig) -> bool {
    let protocols = &realm.protocols;
    !protocols.oauth.cimd_clients.is_empty()
        && protocols.oidc.enabled
        && protocols.oidc.authorization_code.enabled
        && !protocols
            .oidc
            .authorization_code
            .require_signed_request_object
        && !protocols.oauth.require_pushed_authorization_requests
}

#[derive(Debug, thiserror::Error)]
pub enum ResolutionError {
    #[error(transparent)]
    Storage(#[from] QidError),
    #[error(transparent)]
    Metadata(#[from] MetadataError),
}

/// Only direct authorize and authorization-code redemption may discover a client.
/// None means no configured policy; errors must never fall back to registration.
pub async fn resolve<R: Repository>(
    state: &SharedState<R>,
    id: &str,
) -> Result<Option<Client>, ResolutionError> {
    let realms = &state.config.realms;
    let mut selected = None;
    for realm in realms {
        for policy in &realm.protocols.oauth.cimd_clients {
            if policy.client_id != id {
                continue;
            }
            if selected.is_some() || !supported(realm) {
                return Err(MetadataError::Invalid.into());
            }
            selected = Some((realm, policy));
        }
    }
    let Some((realm, policy)) = selected else {
        return Ok(None);
    };
    let ids: Vec<_> = realms.iter().map(|r| RealmId::from(r.id.clone())).collect();
    if !matches!(
        qid_storage::lookup_client_across_realms(state.repo.as_ref(), &ids, id).await?,
        ClientLookup::Unknown
    ) {
        return Err(MetadataError::Invalid.into());
    }
    let source = MetadataSource::from(policy);
    let doc = fetch(&source, id).await?;
    Ok(Some(Client {
        id: id.into(),
        realm_id: realm.id.clone(),
        client_id: doc.client_id,
        client_type: ClientType::Public,
        token_endpoint_auth_method: "none".into(),
        redirect_uris: doc.redirect_uris.into_iter().collect(),
        grant_types: vec!["authorization_code".into()],
        jwks: qid_core::models::default_client_jwks(),
        client_secret_hash: None,
        mtls_certificate_thumbprints: vec![],
        client_name: None,
        client_uri: None,
        logo_uri: None,
        contacts: vec![],
        post_logout_redirect_uris: vec![],
        default_max_age: None,
        require_auth_time: false,
        sector_identifier_uri: None,
        subject_type: None,
        backchannel_logout_uri: None,
        frontchannel_logout_uri: None,
        backchannel_client_notification_endpoint: None,
        require_pushed_authorization_requests: false,
    }))
}

#[cfg(test)]
tokio::task_local! {pub(crate) static DOCUMENT: Result<&'static [u8],MetadataError>;}

async fn fetch(
    source: &MetadataSource<'_>,
    id: &str,
) -> Result<super::PublicCodeClient, MetadataError> {
    #[cfg(test)]
    if let Ok(body) = DOCUMENT.try_with(|body| *body) {
        return super::validate_public_code_client(id, source.client_id, body?);
    }
    source.fetch(id).await
}
