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
    (!protocols.oauth.cimd_clients.is_empty() || protocols.oauth.cimd_boundary.is_some())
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
    if let Some((realm, policy)) = selected {
        let ids: Vec<_> = realms.iter().map(|r| RealmId::from(r.id.clone())).collect();
        if !matches!(
            qid_storage::lookup_client_across_realms(state.repo.as_ref(), &ids, id).await?,
            ClientLookup::Unknown
        ) {
            return Err(MetadataError::Invalid.into());
        }
        let source = MetadataSource::from(policy);
        let doc = fetch(state, &source, id).await?;
        return Ok(Some(client_from_document(realm, doc)));
    }
    let mut boundary_selected: Option<&RealmConfig> = None;
    for realm in realms {
        let Some(admission) = realm.protocols.oauth.cimd_admission(id) else {
            continue;
        };
        if !admission.is_boundary() {
            continue;
        }
        if boundary_selected.is_some() || !supported(realm) {
            return Err(MetadataError::Invalid.into());
        }
        boundary_selected = Some(realm);
    }
    let Some(realm) = boundary_selected else {
        return Ok(None);
    };
    let ids: Vec<_> = realms.iter().map(|r| RealmId::from(r.id.clone())).collect();
    if !matches!(
        qid_storage::lookup_client_across_realms(state.repo.as_ref(), &ids, id).await?,
        ClientLookup::Unknown
    ) {
        return Err(MetadataError::Invalid.into());
    }
    let source = MetadataSource::boundary(
        id,
        realm
            .protocols
            .oauth
            .cimd_boundary
            .as_ref()
            .ok_or(MetadataError::Invalid)?,
    );
    let doc = fetch(state, &source, id).await?;
    Ok(Some(client_from_document(realm, doc)))
}

fn client_from_document(realm: &RealmConfig, doc: super::PublicCodeClient) -> Client {
    Client {
        id: doc.client_id.clone(),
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
    }
}

#[cfg(any(test, feature = "test-utils"))]
tokio::task_local! {
    static DOCUMENT: Fixture;
}

#[cfg(any(test, feature = "test-utils"))]
struct Fixture {
    state: std::sync::Arc<dyn std::any::Any + Send + Sync>,
    id: &'static str,
    body: Result<&'static [u8], MetadataError>,
}

/// Substitute only the transport result for one test state and client while
/// polling this future. Other routers and spawned tasks never inherit it.
#[cfg(any(test, feature = "test-utils"))]
pub async fn with_document<R: Repository, F: Future>(
    state: std::sync::Arc<SharedState<R>>,
    id: &'static str,
    body: Result<&'static [u8], MetadataError>,
    future: F,
) -> F::Output {
    DOCUMENT.scope(Fixture { state, id, body }, future).await
}

async fn fetch<R: Repository>(
    _state: &SharedState<R>,
    source: &MetadataSource<'_>,
    id: &str,
) -> Result<super::PublicCodeClient, MetadataError> {
    #[cfg(any(test, feature = "test-utils"))]
    if let Ok(Some(result)) = DOCUMENT.try_with(|fixture| {
        let owner = fixture.state.downcast_ref::<SharedState<R>>()?;
        std::ptr::eq(owner, _state).then_some((fixture.id, fixture.body))
    }) {
        let (key, body) = result;
        let body = body?;
        let request = source
            .request(id)?
            .build()
            .map_err(|_| MetadataError::Invalid)?;
        if key != id || body.len() > source.max_bytes {
            return Err(MetadataError::Invalid);
        }
        return super::validate_public_code_client(id, request.url().as_str(), body);
    }
    source.fetch(id).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use qid_core::test_helpers;

    fn boundary_realm() -> RealmConfig {
        let mut config = test_helpers::test_config();
        let realm = &mut config.realms[0];
        realm.protocols.oauth.resource_servers.push(
            serde_json::from_value(serde_json::json!({
                "audience": "api://profile",
                "resources": ["https://api.example.com/profile"],
                "scopes": ["read"]
            }))
            .unwrap(),
        );
        realm.protocols.oauth.cimd_boundary = Some(
            serde_json::from_value(serde_json::json!({
                "allowed_host_suffixes": ["example.com"],
                "timeout_seconds": 1,
                "max_bytes": 4096,
                "resource": "https://api.example.com/profile",
                "allowed_scopes": ["read"]
            }))
            .unwrap(),
        );
        config.realms.into_iter().next().unwrap()
    }

    #[test]
    fn supported_boundary_only_under_same_gates() {
        let mut realm = boundary_realm();
        assert!(supported(&realm));
        realm.protocols.oauth.require_pushed_authorization_requests = true;
        assert!(!supported(&realm));
        realm.protocols.oauth.require_pushed_authorization_requests = false;
        realm
            .protocols
            .oidc
            .authorization_code
            .require_signed_request_object = true;
        assert!(!supported(&realm));
    }

    #[test]
    fn boundary_source_request_stays_offline() {
        let realm = boundary_realm();
        let boundary = realm.protocols.oauth.cimd_boundary.as_ref().unwrap();
        let id = "https://sub.example.com/client";
        let source = MetadataSource::boundary(id, boundary);
        assert!(source.is_resolve());
        assert!(source.request(id).is_ok());
        assert!(source.request("https://evil-example.com/client").is_err());
        assert!(source.request("https://1.1.1.1/client").is_err());
    }

    #[tokio::test]
    async fn boundary_resolve_uses_fixture_and_blocks_collisions() {
        use qid_core::state::SharedState;
        use qid_core::tenant::{RealmId as CoreRealmId, TenantId};
        use qid_crypto::LocalSigner;
        use qid_storage::FileRepository;
        use qid_storage::prelude::*;
        use std::sync::Arc;

        async fn state_with(
            config: qid_core::config::QidConfig,
        ) -> (Arc<SharedState<FileRepository>>, Arc<FileRepository>) {
            let tmp = std::env::temp_dir().join(format!("qid_cimd_b_{}.json", ulid::Ulid::new()));
            let repo = Arc::new(FileRepository::new(tmp.to_str().unwrap()).await.unwrap());
            repo.migrate().await.unwrap();
            let signer = Arc::new(LocalSigner::from_secret("test", b"test-secret-for-tests"));
            let state = Arc::new(
                SharedState::new(config, repo.clone(), signer, serde_json::json!({})).unwrap(),
            );
            (state, repo)
        }

        const ID: &str = "https://sub.example.com/client";
        const DOC: &[u8] = br#"{"client_id":"https://sub.example.com/client","redirect_uris":["https://sub.example.com/cb"]}"#;
        let mut config = test_helpers::test_config();
        let realm = &mut config.realms[0];
        realm.protocols.oauth.resource_servers.push(
            serde_json::from_value(serde_json::json!({
                "audience": "api://profile",
                "resources": ["https://api.example.com/profile"],
                "scopes": ["read"]
            }))
            .unwrap(),
        );
        realm.protocols.oauth.cimd_boundary = Some(
            serde_json::from_value(serde_json::json!({
                "allowed_host_suffixes": ["example.com"],
                "timeout_seconds": 1,
                "max_bytes": 4096,
                "resource": "https://api.example.com/profile",
                "allowed_scopes": ["read"]
            }))
            .unwrap(),
        );
        let (state, repo) = state_with(config).await;
        qid_storage::RealmRepository::create_realm(
            repo.as_ref(),
            &TenantId::from("tenant-1"),
            &CoreRealmId::from("test"),
            "https://id.example.com",
            None,
        )
        .await
        .unwrap();
        // Admitted host resolves via the offline fixture.
        let client = with_document(state.clone(), ID, Ok(DOC), resolve(&state, ID))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(client.client_id, ID);
        assert_eq!(client.realm_id, "test");
        // Non-admitted host resolves to no policy without touching the network.
        let none = with_document(
            state.clone(),
            "https://evil-example.com/client",
            Ok(DOC),
            resolve(&state, "https://evil-example.com/client"),
        )
        .await
        .unwrap();
        assert!(none.is_none());
        // A stored client with a boundary-admitted ID blocks discovery.
        repo.create_client(&qid_core::models::Client {
            id: "stored".into(),
            realm_id: "test".into(),
            client_id: ID.into(),
            client_type: qid_core::models::ClientType::Confidential,
            token_endpoint_auth_method: "client_secret_basic".into(),
            client_secret_hash: None,
            mtls_certificate_thumbprints: vec![],
            jwks: serde_json::json!({"keys": []}),
            redirect_uris: vec!["https://sub.example.com/cb".into()],
            grant_types: vec!["authorization_code".into()],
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
        })
        .await
        .unwrap();
        let blocked = with_document(state.clone(), ID, Ok(DOC), resolve(&state, ID)).await;
        assert!(matches!(blocked, Err(ResolutionError::Metadata(_))));
    }
}
