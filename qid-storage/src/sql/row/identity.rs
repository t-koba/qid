use super::{StoredJson, StoredOptJson, StoredOptStrings, StoredRequiredStrings, StoredStrings};
use qid_core::{
    error::{QidError, QidResult},
    models::*,
};

#[derive(sqlx::FromRow)]
pub(in crate::sql) struct UserRow {
    id: String,
    realm_id: String,
    email: Option<String>,
    email_verified: i64,
    display_name: Option<String>,
    failed_login_attempts: i64,
    locked_until: Option<i64>,
    org: Option<String>,
}

impl TryFrom<UserRow> for User {
    type Error = QidError;
    fn try_from(row: UserRow) -> QidResult<Self> {
        Ok(Self {
            id: row.id,
            realm_id: row.realm_id,
            email: row.email,
            email_verified: super::stored_flag(row.email_verified)?,
            display_name: row.display_name,
            failed_login_attempts: row.failed_login_attempts.try_into().map_err(|_| {
                QidError::Internal {
                    message: "invalid stored login failure count".into(),
                }
            })?,
            locked_until: row.locked_until.map(super::stored_time).transpose()?,
            org: row.org,
        })
    }
}

#[derive(sqlx::FromRow)]
pub(in crate::sql) struct ClientRow {
    id: String,
    realm_id: String,
    client_id: String,
    client_type: String,
    token_endpoint_auth_method: Option<String>,
    client_secret_hash: Option<String>,
    #[sqlx(try_from = "Option<String>")]
    mtls_certificate_thumbprints: StoredOptStrings,
    #[sqlx(try_from = "String")]
    jwks: StoredJson,
    #[sqlx(try_from = "String")]
    redirect_uris: StoredStrings,
    #[sqlx(try_from = "String")]
    grant_types: StoredStrings,
    client_name: Option<String>,
    client_uri: Option<String>,
    logo_uri: Option<String>,
    #[sqlx(try_from = "Option<String>")]
    contacts: StoredOptStrings,
    #[sqlx(try_from = "Option<String>")]
    post_logout_redirect_uris: StoredOptStrings,
    default_max_age: Option<i64>,
    require_auth_time: i64,
    sector_identifier_uri: Option<String>,
    subject_type: Option<String>,
    backchannel_logout_uri: Option<String>,
    frontchannel_logout_uri: Option<String>,
    backchannel_client_notification_endpoint: Option<String>,
    require_pushed_authorization_requests: i64,
}

impl From<ClientRow> for Client {
    fn from(row: ClientRow) -> Self {
        Self {
            id: row.id,
            realm_id: row.realm_id,
            client_id: row.client_id,
            client_type: match row.client_type.as_str() {
                "public" => ClientType::Public,
                _ => ClientType::Confidential,
            },
            token_endpoint_auth_method: row.token_endpoint_auth_method.unwrap_or_else(|| match row
                .client_type
                .as_str()
            {
                "public" => "none".to_string(),
                _ => qid_core::models::default_token_endpoint_auth_method(),
            }),
            client_secret_hash: row.client_secret_hash,
            mtls_certificate_thumbprints: row.mtls_certificate_thumbprints.0,
            jwks: row.jwks.0,
            redirect_uris: row.redirect_uris.0,
            grant_types: row.grant_types.0,
            client_name: row.client_name,
            client_uri: row.client_uri,
            logo_uri: row.logo_uri,
            contacts: row.contacts.0,
            post_logout_redirect_uris: row.post_logout_redirect_uris.0,
            default_max_age: row.default_max_age.map(|v| v as u64),
            require_auth_time: row.require_auth_time != 0,
            sector_identifier_uri: row.sector_identifier_uri,
            subject_type: row.subject_type,
            backchannel_logout_uri: row.backchannel_logout_uri,
            frontchannel_logout_uri: row.frontchannel_logout_uri,
            backchannel_client_notification_endpoint: row.backchannel_client_notification_endpoint,
            require_pushed_authorization_requests: row.require_pushed_authorization_requests != 0,
        }
    }
}

#[derive(sqlx::FromRow)]
pub(in crate::sql) struct SessionRow {
    id: String,
    realm_id: String,
    user_id: String,
    auth_time: i64,
    acr: Option<String>,
    #[sqlx(try_from = "String")]
    amr: StoredStrings,
    idle_expires_at: i64,
    absolute_expires_at: i64,
    revoked: i64,
    created_at: i64,
    #[sqlx(try_from = "Option<String>")]
    cnf: StoredOptJson,
}

impl TryFrom<SessionRow> for Session {
    type Error = QidError;
    fn try_from(row: SessionRow) -> QidResult<Self> {
        Ok(Self {
            id: row.id,
            realm_id: row.realm_id,
            user_id: row.user_id,
            auth_time: super::stored_time(row.auth_time)?,
            acr: row.acr,
            amr: row.amr.0,
            idle_expires_at: super::stored_time(row.idle_expires_at)?,
            absolute_expires_at: super::stored_time(row.absolute_expires_at)?,
            revoked: super::stored_flag(row.revoked)?,
            created_at: super::stored_time(row.created_at)?,
            cnf: row.cnf.0,
        })
    }
}

#[derive(sqlx::FromRow)]
pub(in crate::sql) struct AuthCodeRow {
    id_token_verified_claims: Option<String>,
    userinfo_verified_claims: Option<String>,
    code_hash: String,
    client_id: String,
    client_registration_id: Option<String>,
    user_id: String,
    realm_id: String,
    redirect_uri: String,
    state: Option<String>,
    nonce: Option<String>,
    auth_time: Option<i64>,
    acr: Option<String>,
    #[sqlx(try_from = "Option<String>")]
    amr: StoredOptStrings,
    code_challenge: Option<String>,
    code_challenge_method: Option<String>,
    #[sqlx(try_from = "String")]
    scopes: StoredStrings,
    #[sqlx(try_from = "Option<String>")]
    resource: StoredRequiredStrings,
    #[sqlx(try_from = "Option<String>")]
    authorization_details: StoredOptJson,
    expires_at: i64,
    used: i64,
    redemption: Option<String>,
    created_at: i64,
    session_id: Option<String>,
    dpop_jkt: Option<String>,
}

impl TryFrom<AuthCodeRow> for AuthorizationCode {
    type Error = QidError;
    fn try_from(row: AuthCodeRow) -> QidResult<Self> {
        let code = Self {
            id_token_verified_claims: selector(row.id_token_verified_claims)?,
            userinfo_verified_claims: selector(row.userinfo_verified_claims)?,
            code_hash: row.code_hash,
            client_id: row.client_id,
            client_registration_id: row.client_registration_id,
            user_id: row.user_id,
            realm_id: row.realm_id,
            redirect_uri: row.redirect_uri,
            state: row.state,
            nonce: row.nonce,
            auth_time: row.auth_time.map(super::stored_time).transpose()?,
            acr: row.acr,
            amr: row.amr.0,
            code_challenge: row.code_challenge,
            code_challenge_method: row.code_challenge_method,
            scopes: row.scopes.0,
            resource: row.resource.0,
            authorization_details: row.authorization_details.0,
            expires_at: super::stored_time(row.expires_at)?,
            used: super::stored_flag(row.used)?,
            redemption: row
                .redemption
                .map(|value| {
                    serde_json::from_str(&value).map_err(|_| QidError::Storage {
                        message: "invalid stored authorization code redemption state".into(),
                    })
                })
                .transpose()?,
            created_at: super::stored_time(row.created_at)?,
            session_id: row.session_id,
            dpop_jkt: row.dpop_jkt,
        };
        crate::domain::validate_authorization_code(&code)?;
        Ok(code)
    }
}

fn selector(value: Option<String>) -> QidResult<Option<VerifiedClaimsSelector>> {
    value
        .map(|s| {
            serde_json::from_str(&s).map_err(|_| QidError::Storage {
                message: "invalid stored verified claims selector".into(),
            })
        })
        .transpose()
}

#[derive(sqlx::FromRow)]
pub(in crate::sql) struct TokenFamilyRow {
    userinfo_verified_claims: Option<String>,
    id: String,
    user_id: String,
    client_id: String,
    client_registration_id: Option<String>,
    realm_id: String,
    current_refresh_hash: String,
    #[sqlx(try_from = "Option<String>")]
    scopes: StoredOptStrings,
    auth_time: Option<i64>,
    acr: Option<String>,
    #[sqlx(try_from = "Option<String>")]
    amr: StoredOptStrings,
    #[sqlx(try_from = "Option<String>")]
    audience: StoredRequiredStrings,
    #[sqlx(try_from = "Option<String>")]
    resource: StoredRequiredStrings,
    #[sqlx(try_from = "Option<String>")]
    authorization_details: StoredOptJson,
    #[sqlx(try_from = "Option<String>")]
    sender_constraint: StoredOptJson,
    issued_at: i64,
    refresh_expires_at: i64,
    session_id: Option<String>,
    pairwise_subject: Option<String>,
    revoked: i64,
}

impl TryFrom<TokenFamilyRow> for TokenFamily {
    type Error = QidError;
    fn try_from(row: TokenFamilyRow) -> QidResult<Self> {
        let family = Self {
            userinfo_verified_claims: selector(row.userinfo_verified_claims)?,
            id: row.id,
            user_id: row.user_id,
            client_id: row.client_id,
            client_registration_id: row.client_registration_id,
            realm_id: row.realm_id,
            current_refresh_hash: row.current_refresh_hash,
            scopes: row.scopes.0,
            auth_time: row.auth_time.map(super::stored_time).transpose()?,
            acr: row.acr,
            amr: row.amr.0,
            audience: row.audience.0,
            resource: row.resource.0,
            authorization_details: row.authorization_details.0,
            sender_constraint: row.sender_constraint.0,
            issued_at: super::stored_time(row.issued_at)?,
            refresh_expires_at: super::stored_time(row.refresh_expires_at)?,
            session_id: row.session_id,
            pairwise_subject: row.pairwise_subject,
            revoked: super::stored_flag(row.revoked)?,
        };
        crate::domain::validate_token_family(&family)?;
        Ok(family)
    }
}

#[derive(sqlx::FromRow)]
pub(in crate::sql) struct AccessTokenRow {
    jti: String,
    family_id: Option<String>,
    user_id: String,
    client_id: String,
    client_registration_id: Option<String>,
    realm_id: String,
    #[sqlx(try_from = "String")]
    scopes: StoredStrings,
    #[sqlx(try_from = "Option<String>")]
    audience: StoredRequiredStrings,
    #[sqlx(try_from = "Option<String>")]
    resource: StoredRequiredStrings,
    #[sqlx(try_from = "Option<String>")]
    authorization_details: StoredOptJson,
    #[sqlx(try_from = "Option<String>")]
    cnf: StoredOptJson,
    auth_time: Option<i64>,
    acr: Option<String>,
    #[sqlx(try_from = "Option<String>")]
    amr: StoredOptStrings,
    nonce: Option<String>,
    #[sqlx(try_from = "Option<String>")]
    sender_constraint: StoredOptJson,
    pairwise_subject: Option<String>,
    token_format: Option<String>,
    expires_at: i64,
    revoked: i64,
    issued_at: i64,
}

impl TryFrom<AccessTokenRow> for AccessToken {
    type Error = QidError;
    fn try_from(row: AccessTokenRow) -> QidResult<Self> {
        let token = Self {
            jti: row.jti,
            family_id: row.family_id,
            user_id: row.user_id,
            client_id: row.client_id,
            client_registration_id: row.client_registration_id,
            realm_id: row.realm_id,
            scopes: row.scopes.0,
            audience: row.audience.0,
            resource: row.resource.0,
            authorization_details: row.authorization_details.0,
            cnf: row.cnf.0,
            auth_time: row.auth_time.map(super::stored_time).transpose()?,
            acr: row.acr,
            amr: row.amr.0,
            nonce: row.nonce,
            sender_constraint: row.sender_constraint.0,
            pairwise_subject: row.pairwise_subject,
            token_format: token_format_from_str(row.token_format.as_deref()),
            expires_at: super::stored_time(row.expires_at)?,
            revoked: super::stored_flag(row.revoked)?,
            issued_at: super::stored_time(row.issued_at)?,
        };
        crate::domain::validate_access_token_times(&token).map_err(|_| QidError::Internal {
            message: "invalid stored access token timestamps".into(),
        })?;
        Ok(token)
    }
}

pub(in crate::sql) fn token_format_to_str(format: qid_core::models::TokenFormat) -> &'static str {
    match format {
        qid_core::models::TokenFormat::Jwt => "jwt",
        qid_core::models::TokenFormat::Opaque => "opaque",
    }
}

pub(in crate::sql) fn token_format_from_str(value: Option<&str>) -> qid_core::models::TokenFormat {
    match value {
        Some("opaque") => qid_core::models::TokenFormat::Opaque,
        _ => qid_core::models::TokenFormat::Jwt,
    }
}

#[derive(sqlx::FromRow)]
pub(in crate::sql) struct DeviceAuthorizationGrantRow {
    device_code_hash: String,
    user_code: String,
    client_id: String,
    client_registration_id: Option<String>,
    realm_id: String,
    scopes: String,
    resource: String,
    audience: String,
    user_id: Option<String>,
    expires_at: i64,
    approved_at: Option<i64>,
    denied_at: Option<i64>,
    consumed: i64,
    last_poll_at: Option<i64>,
    poll_interval_seconds: i64,
    created_at: i64,
}

fn parse_grant_values(value: &str, field: &str) -> QidResult<Vec<String>> {
    serde_json::from_str(value).map_err(|_| QidError::Storage {
        message: format!("invalid stored OAuth grant {field}"),
    })
}

impl TryFrom<DeviceAuthorizationGrantRow> for DeviceAuthorizationGrant {
    type Error = QidError;

    fn try_from(row: DeviceAuthorizationGrantRow) -> QidResult<Self> {
        let grant = Self {
            device_code_hash: row.device_code_hash,
            user_code: row.user_code,
            client_id: row.client_id,
            client_registration_id: row.client_registration_id,
            realm_id: row.realm_id,
            scopes: parse_grant_values(&row.scopes, "scopes")?,
            resource: parse_grant_values(&row.resource, "resource")?,
            audience: parse_grant_values(&row.audience, "audience")?,
            user_id: row.user_id,
            expires_at: super::stored_time(row.expires_at)?,
            approved_at: row.approved_at.map(super::stored_time).transpose()?,
            denied_at: row.denied_at.map(super::stored_time).transpose()?,
            consumed: super::stored_flag(row.consumed)?,
            last_poll_at: row.last_poll_at.map(super::stored_time).transpose()?,
            poll_interval_seconds: super::stored_time(row.poll_interval_seconds)?,
            created_at: super::stored_time(row.created_at)?,
        };
        crate::domain::GrantState::from(&grant)
            .validate()
            .map_err(|_| QidError::Internal {
                message: "invalid stored grant interval".into(),
            })?;
        Ok(grant)
    }
}

#[derive(sqlx::FromRow)]
pub(in crate::sql) struct BackchannelAuthenticationGrantRow {
    auth_req_id_hash: String,
    client_id: String,
    client_registration_id: Option<String>,
    realm_id: String,
    login_hint: String,
    binding_message: Option<String>,
    scopes: String,
    resource: String,
    audience: String,
    user_id: Option<String>,
    expires_at: i64,
    approved_at: Option<i64>,
    denied_at: Option<i64>,
    consumed: i64,
    last_poll_at: Option<i64>,
    poll_interval_seconds: i64,
    client_notification_token: Option<String>,
    created_at: i64,
}

impl TryFrom<BackchannelAuthenticationGrantRow> for BackchannelAuthenticationGrant {
    type Error = QidError;

    fn try_from(row: BackchannelAuthenticationGrantRow) -> QidResult<Self> {
        let grant = Self {
            auth_req_id_hash: row.auth_req_id_hash,
            client_id: row.client_id,
            client_registration_id: row.client_registration_id,
            realm_id: row.realm_id,
            login_hint: row.login_hint,
            binding_message: row.binding_message,
            scopes: parse_grant_values(&row.scopes, "scopes")?,
            resource: parse_grant_values(&row.resource, "resource")?,
            audience: parse_grant_values(&row.audience, "audience")?,
            user_id: row.user_id,
            expires_at: super::stored_time(row.expires_at)?,
            approved_at: row.approved_at.map(super::stored_time).transpose()?,
            denied_at: row.denied_at.map(super::stored_time).transpose()?,
            consumed: super::stored_flag(row.consumed)?,
            last_poll_at: row.last_poll_at.map(super::stored_time).transpose()?,
            poll_interval_seconds: super::stored_time(row.poll_interval_seconds)?,
            client_notification_token: row
                .client_notification_token
                .map(ClientNotificationToken::new),
            created_at: super::stored_time(row.created_at)?,
        };
        crate::domain::GrantState::from(&grant)
            .validate()
            .map_err(|_| QidError::Internal {
                message: "invalid stored grant interval".into(),
            })?;
        Ok(grant)
    }
}

#[derive(sqlx::FromRow)]
pub(in crate::sql) struct AdminRow {
    id: String,
    tenant_id: String,
    subject: String,
    #[sqlx(try_from = "String")]
    roles_json: StoredStrings,
    created_at: i64,
}

impl From<AdminRow> for Admin {
    fn from(row: AdminRow) -> Self {
        Self {
            id: row.id,
            tenant_id: row.tenant_id,
            subject: row.subject,
            roles: row.roles_json.0,
            created_at: row.created_at as u64,
        }
    }
}

#[derive(sqlx::FromRow)]
pub(in crate::sql) struct AdminElevationRow {
    id: String,
    tenant_id: String,
    admin_id: String,
    source_session_id: Option<String>,
    acr: Option<String>,
    #[sqlx(try_from = "String")]
    amr_json: StoredStrings,
    elevation_expires_at: i64,
    created_at: i64,
}

impl From<AdminElevationRow> for AdminElevation {
    fn from(row: AdminElevationRow) -> Self {
        Self {
            id: row.id,
            tenant_id: row.tenant_id,
            admin_id: row.admin_id,
            source_session_id: row.source_session_id,
            acr: row.acr,
            amr: row.amr_json.0,
            elevation_expires_at: row.elevation_expires_at as u64,
            created_at: row.created_at as u64,
        }
    }
}

#[derive(sqlx::FromRow)]
pub(in crate::sql) struct AdminApprovalRow {
    id: String,
    tenant_id: String,
    approver_admin_id: String,
    target_admin_id: String,
    reason: Option<String>,
    approved_at: i64,
    expires_at: i64,
    consumed: i64,
}

impl From<AdminApprovalRow> for AdminApproval {
    fn from(row: AdminApprovalRow) -> Self {
        Self {
            id: row.id,
            tenant_id: row.tenant_id,
            approver_admin_id: row.approver_admin_id,
            target_admin_id: row.target_admin_id,
            reason: row.reason,
            approved_at: row.approved_at as u64,
            expires_at: row.expires_at as u64,
            consumed: row.consumed != 0,
        }
    }
}
