use super::admission::unsupported_par_client_metadata_response;
use super::management::sign_dcr_registration_access_token;
use super::*;

pub(super) fn reject_unsupported_par_metadata<R: Repository>(
    state: &SharedState<R>,
    realm_id: &str,
    req: &DynamicClientRegistrationRequest,
) -> Option<Response> {
    if req.require_pushed_authorization_requests
        && !oauth_feature_enabled(state, realm_id, |oauth| oauth.par.enabled)
    {
        return Some(unsupported_par_client_metadata_response());
    }
    None
}

pub(super) fn requested_or_generated_client_id(req: &DynamicClientRegistrationRequest) -> String {
    req.client_id
        .clone()
        .unwrap_or_else(|| format!("client_{}", ulid::Ulid::new()))
}

pub(super) fn generated_client_secret(metadata: &DynamicClientMetadata) -> Option<String> {
    (metadata.client_type == ClientType::Confidential
        && matches!(
            metadata.auth_method.as_str(),
            "client_secret_basic" | "client_secret_post"
        ))
    .then(|| format!("secret_{}", ulid::Ulid::new()))
}

pub(super) fn new_client_record(
    realm_id: &str,
    client_id: String,
    metadata: &DynamicClientMetadata,
    req: &DynamicClientRegistrationRequest,
    generated_secret: Option<&str>,
) -> Client {
    Client {
        id: format!("cl_{}", ulid::Ulid::new()),
        realm_id: realm_id.to_string(),
        client_id,
        client_type: metadata.client_type.clone(),
        token_endpoint_auth_method: metadata.auth_method.clone(),
        client_secret_hash: generated_secret.map(qid_core::util::client_secret_hash),
        mtls_certificate_thumbprints: req.mtls_certificate_thumbprints.clone(),
        jwks: req.jwks.clone(),
        redirect_uris: req.redirect_uris.clone(),
        grant_types: metadata.grant_types.clone(),
        client_name: req.client_name.clone(),
        client_uri: req.client_uri.clone(),
        logo_uri: req.logo_uri.clone(),
        contacts: req.contacts.clone(),
        post_logout_redirect_uris: req.post_logout_redirect_uris.clone(),
        default_max_age: req.default_max_age,
        require_auth_time: req.require_auth_time,
        sector_identifier_uri: req.sector_identifier_uri.clone(),
        subject_type: req.subject_type.clone(),
        backchannel_logout_uri: req.backchannel_logout_uri.clone(),
        frontchannel_logout_uri: req.frontchannel_logout_uri.clone(),
        backchannel_client_notification_endpoint: req
            .backchannel_client_notification_endpoint
            .clone(),
        require_pushed_authorization_requests: req.require_pushed_authorization_requests,
    }
}

pub(super) async fn ensure_client_id_available<R: Repository>(
    state: &SharedState<R>,
    client: &Client,
) -> QidResult<()> {
    let served_realm_ids: Vec<RealmId> = state
        .config
        .realms
        .iter()
        .map(|realm_config| RealmId::from(realm_config.id.clone()))
        .collect();
    qid_storage::ensure_client_id_unambiguous(
        state.repo.as_ref(),
        &served_realm_ids,
        &client.client_id,
        &RealmId::from(client.realm_id.clone()),
    )
    .await
}

pub(super) fn registration_response<R: Repository>(
    state: &SharedState<R>,
    issuer: &str,
    client_id: String,
    client: &Client,
    generated_secret: Option<String>,
    metadata: DynamicClientMetadata,
    req: DynamicClientRegistrationRequest,
) -> QidResult<DynamicClientRegistrationResponse> {
    build_dynamic_client_registration_response(
        state,
        issuer,
        DynamicClientRegistrationResponseInput {
            client_id,
            client_id_issued_at: Some(qid_core::util::now_seconds()),
            client_record_id: client.id.clone(),
            client_secret: generated_secret,
            redirect_uris: req.redirect_uris,
            grant_types: metadata.grant_types,
            token_endpoint_auth_method: metadata.auth_method,
            mtls_certificate_thumbprints: req.mtls_certificate_thumbprints,
            jwks: req.jwks,
            client_name: req.client_name,
            client_uri: req.client_uri,
            logo_uri: req.logo_uri,
            contacts: req.contacts,
            post_logout_redirect_uris: req.post_logout_redirect_uris,
            default_max_age: req.default_max_age,
            require_auth_time: req.require_auth_time,
            sector_identifier_uri: req.sector_identifier_uri,
            subject_type: req.subject_type,
            backchannel_logout_uri: req.backchannel_logout_uri,
            frontchannel_logout_uri: req.frontchannel_logout_uri,
            backchannel_client_notification_endpoint: req
                .backchannel_client_notification_endpoint
                .clone(),
            require_pushed_authorization_requests: req.require_pushed_authorization_requests,
        },
    )
}

pub(super) struct DynamicClientRegistrationResponseInput {
    pub(super) client_id: String,
    pub(super) client_id_issued_at: Option<u64>,
    pub(super) client_record_id: String,
    pub(super) client_secret: Option<String>,
    pub(super) redirect_uris: Vec<String>,
    pub(super) grant_types: Vec<String>,
    pub(super) token_endpoint_auth_method: String,
    pub(super) mtls_certificate_thumbprints: Vec<String>,
    pub(super) jwks: serde_json::Value,
    pub(super) client_name: Option<String>,
    pub(super) client_uri: Option<String>,
    pub(super) logo_uri: Option<String>,
    pub(super) contacts: Vec<String>,
    pub(super) post_logout_redirect_uris: Vec<String>,
    pub(super) default_max_age: Option<u64>,
    pub(super) require_auth_time: bool,
    pub(super) sector_identifier_uri: Option<String>,
    pub(super) subject_type: Option<String>,
    pub(super) backchannel_logout_uri: Option<String>,
    pub(super) frontchannel_logout_uri: Option<String>,
    pub(super) backchannel_client_notification_endpoint: Option<String>,
    pub(super) require_pushed_authorization_requests: bool,
}

pub(super) fn build_dynamic_client_registration_response<R: Repository>(
    state: &SharedState<R>,
    issuer: &str,
    input: DynamicClientRegistrationResponseInput,
) -> QidResult<DynamicClientRegistrationResponse> {
    let registration_client_uri = dcr_registration_client_uri(state, &input.client_id);
    let registration_access_token = sign_dcr_registration_access_token(
        state,
        issuer,
        &input.client_id,
        &input.client_record_id,
        &registration_client_uri,
    )?;
    let client_secret_expires_at = input.client_secret.as_ref().map(|_| 0);
    Ok(DynamicClientRegistrationResponse {
        client_id: input.client_id,
        client_id_issued_at: input.client_id_issued_at,
        registration_access_token: Some(registration_access_token),
        registration_client_uri: Some(registration_client_uri),
        client_secret: input.client_secret,
        client_secret_expires_at,
        redirect_uris: input.redirect_uris,
        grant_types: input.grant_types,
        token_endpoint_auth_method: input.token_endpoint_auth_method,
        mtls_certificate_thumbprints: input.mtls_certificate_thumbprints,
        jwks: input.jwks,
        client_name: input.client_name,
        client_uri: input.client_uri,
        logo_uri: input.logo_uri,
        contacts: input.contacts,
        post_logout_redirect_uris: input.post_logout_redirect_uris,
        default_max_age: input.default_max_age,
        require_auth_time: Some(input.require_auth_time),
        sector_identifier_uri: input.sector_identifier_uri,
        subject_type: input.subject_type,
        backchannel_logout_uri: input.backchannel_logout_uri,
        frontchannel_logout_uri: input.frontchannel_logout_uri,
        backchannel_client_notification_endpoint: input.backchannel_client_notification_endpoint,
        require_pushed_authorization_requests: input.require_pushed_authorization_requests,
    })
}

pub(super) fn dcr_registration_client_uri<R: Repository>(
    state: &SharedState<R>,
    client_id: &str,
) -> String {
    let base = state.plan.public_base_url.trim_end_matches('/');
    let path = state
        .paths
        .dynamic_client_registration_management
        .replace(":client_id", client_id);
    format!("{base}{path}")
}
