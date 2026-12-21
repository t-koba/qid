use axum::{
    Json, Router,
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use qid_core::{
    QidError,
    models::{AuditEvent, CiamIdentityLink, User},
    state::SharedState,
    tenant::RealmId,
};
use qid_storage::prelude::*;
use serde::Deserialize;
use std::sync::Arc;

use crate::{
    BrokerAccountLink, ExternalIdentityClaims, HomeRealmDiscoveryRequest, InboundIdentityProvider,
    InboundProviderKind, plan_inbound_login,
};

pub mod discovery;
pub mod oidc;
pub mod saml;
pub mod social;
pub mod spnego;
pub(crate) mod transaction;
pub mod trust_chain;

pub use oidc::{exchange_code_for_tokens, fetch_userinfo};
pub use trust_chain::{TrustChainValidationRequest, TrustChainValidationResponse};

/// Convert config `InboundProviderConfig` vec to broker `InboundIdentityProvider` vec.
pub fn providers_from_config(
    cfgs: &[qid_core::config::InboundProviderConfig],
) -> Vec<InboundIdentityProvider> {
    cfgs.iter()
        .filter_map(|cfg| {
            let kind = InboundProviderKind::from_kind_str(&cfg.kind)?;
            Some(InboundIdentityProvider {
                id: cfg.id.clone(),
                kind,
                issuer: cfg.issuer.clone(),
                enabled: cfg.enabled,
                domains: cfg.domains.clone(),
                social_provider: cfg.social_provider.clone(),
                client_id: cfg.client_id.clone(),
                client_secret: cfg.client_secret.clone(),
                token_url: cfg.token_url.clone(),
                userinfo_url: cfg.userinfo_url.clone(),
                jit_provisioning: cfg.jit_provisioning,
                account_linking: cfg.account_linking,
                claim_mappings: cfg
                    .claim_mappings
                    .iter()
                    .map(|cm| crate::ClaimMapping {
                        source: cm.source.clone(),
                        target: cm.target.clone(),
                        required: cm.required,
                    })
                    .collect(),
                jwks_uri: cfg.jwks_uri.clone(),
                jwks: cfg.jwks.clone(),
                saml_signing_certificates: cfg.saml_signing_certificates.clone(),
                trusted_audiences: cfg.trusted_audiences.clone(),
                kerberos_spnego: cfg.kerberos_spnego.clone(),
            })
        })
        .collect()
}

/// Load existing broker account links from the CIAM identity link store.
async fn load_broker_links<R: Repository>(
    repo: &R,
    realm_id: &str,
    provider: &str,
    claims: &ExternalIdentityClaims,
) -> Result<Vec<BrokerAccountLink>, QidError> {
    let realm = RealmId(realm_id.to_string());
    Ok(repo
        .get_ciam_identity_link_by_external_subject(&realm, provider, &claims.subject)
        .await?
        .into_iter()
        .map(|link| BrokerAccountLink {
            provider_id: link.provider,
            external_subject: claims.subject.clone(),
            local_subject: link.user_id,
        })
        .collect())
}

#[derive(Debug)]
enum BrokerLoginPlanError {
    LinkLookup,
    Plan(QidError),
}

async fn plan_broker_login<R: Repository>(
    repo: &R,
    realm_id: &str,
    provider_id: &str,
    providers: &[InboundIdentityProvider],
    request: &HomeRealmDiscoveryRequest,
    claims: &ExternalIdentityClaims,
) -> Result<crate::BrokerLoginPlan, BrokerLoginPlanError> {
    let links = load_broker_links(repo, realm_id, provider_id, claims)
        .await
        .map_err(|_| BrokerLoginPlanError::LinkLookup)?;
    plan_inbound_login(providers, request, claims, &links).map_err(BrokerLoginPlanError::Plan)
}

fn broker_login_error_response(error: QidError, route_error: &str) -> Response {
    let status =
        StatusCode::from_u16(error.status_code()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    (status, Json(serde_json::json!({"error": route_error}))).into_response()
}

fn broker_login_plan_error_response(error: BrokerLoginPlanError) -> Response {
    match error {
        BrokerLoginPlanError::LinkLookup => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": "identity_link_lookup_failed"})),
        )
            .into_response(),
        BrokerLoginPlanError::Plan(error) => {
            broker_login_error_response(error, "login_plan_failed")
        }
    }
}

/// Execute a broker login plan: create a local user and persist its CIAM identity
/// link on first login, or reuse the already verified link on returning login.
async fn exec_broker_login_plan<R: Repository>(
    repo: &R,
    realm_id: &str,
    provider_id: &str,
    claims: &ExternalIdentityClaims,
    plan: &crate::BrokerLoginPlan,
) -> Result<String, QidError> {
    let now = qid_core::util::now_seconds();

    // §8.2: Check email_verified before JIT account creation to prevent
    // account takeover via an unverified email claim.
    if plan.create_subject && plan.route.jit_provisioning {
        let email_present = plan.normalized_claims.contains_key("email");
        let email_verified = plan
            .normalized_claims
            .get("email_verified")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        if email_present && !email_verified {
            return Err(QidError::BadRequest {
                message: "JIT provisioning requires email_verified to be true".to_string(),
            });
        }
    }

    if let Some(linked) = &plan.linked_subject {
        // §8.3: Audit JIT account linking (re-link to existing subject).
        let audit_event = jit_audit_event(
            linked,
            realm_id,
            provider_id,
            "jit_account_linked",
            plan,
            now,
        );
        repo.append_audit_event(&audit_event).await?;
        return Ok(linked.clone());
    }
    if !plan.create_subject {
        return Err(QidError::BadRequest {
            message: "login plan did not resolve to a local subject".to_string(),
        });
    }
    if !plan.route.account_linking || !plan.route.jit_provisioning {
        return Err(QidError::BadRequest {
            message: "JIT provisioning is disabled and no account link exists".to_string(),
        });
    }

    let email = plan
        .normalized_claims
        .get("email")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let display_name = plan
        .normalized_claims
        .get("display_name")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let user = User {
        id: format!("usr_{}", ulid::Ulid::new()),
        realm_id: realm_id.to_string(),
        email,
        email_verified: false,
        display_name,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    };
    let link = CiamIdentityLink {
        id: format!("cil_{}", ulid::Ulid::new()),
        realm_id: realm_id.to_string(),
        user_id: user.id.clone(),
        provider: provider_id.to_string(),
        external_subject: claims.subject.clone(),
        external_email: claims
            .claims
            .get("email")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string()),
        profile_json: serde_json::Value::Object(claims.claims.clone().into_iter().collect()),
        linked_at_epoch_seconds: now,
        verified: true,
    };
    let account_audit = jit_audit_event(
        &user.id,
        realm_id,
        provider_id,
        "jit_account_created",
        plan,
        now,
    );
    let link_audit = jit_audit_event(
        &user.id,
        realm_id,
        provider_id,
        "ciam_identity_link_stored",
        plan,
        now,
    );
    repo.provision_federated_identity(&user, &link, &account_audit, &link_audit)
        .await?;
    Ok(user.id)
}

/// Build an audit event for a broker JIT provisioning operation.
fn jit_audit_event(
    local_user_id: &str,
    realm_id: &str,
    provider_id: &str,
    action: &str,
    plan: &crate::BrokerLoginPlan,
    now: u64,
) -> AuditEvent {
    AuditEvent {
        id: format!("fed_jit_{}_{}", action, ulid::Ulid::new()),
        realm_id: Some(realm_id.to_string()),
        actor: "federation-broker".to_string(),
        action: format!("federation.{}", action),
        target_type: "ciam_identity".to_string(),
        target_id: local_user_id.to_string(),
        reason: format!("JIT provisioning via provider {provider_id}"),
        metadata_json: serde_json::json!({
            "provider_id": provider_id,
            "external_subject": plan.normalized_claims.get("external_subject"),
            "create_subject": plan.create_subject,
            "linked_subject": plan.linked_subject,
        }),
        created_at: now,
        previous_hash: None,
        event_hash: None,
    }
}

pub fn federation_routes<R: Repository>() -> Router<Arc<SharedState<R>>> {
    Router::new()
        .route(
            "/.well-known/openid-federation",
            get(discovery::entity_statement::<R>),
        )
        .route(
            "/federation/v1/trust-chain/validate",
            post(trust_chain::validate_trust_chain_endpoint::<R>),
        )
        .route(
            "/federation/:realm/discover",
            post(discovery::discover_provider::<R>),
        )
        .route(
            "/federation/:realm/oidc/callback",
            get(oidc::oidc_inbound_callback::<R>),
        )
        .route(
            "/federation/:realm/oidc/:provider/callback",
            get(oidc::oidc_inbound_callback_for_provider::<R>),
        )
        .route(
            "/federation/:realm/saml/acs",
            post(saml::saml_inbound_acs::<R>),
        )
        .route(
            "/federation/:realm/spnego/negotiate",
            post(spnego::spnego_negotiate::<R>),
        )
        .route(
            "/federation/:realm/social/id/:provider/callback",
            get(social::social_login_callback_for_provider::<R>),
        )
        .route(
            "/federation/:realm/social/:provider/callback",
            get(social::social_login_callback::<R>),
        )
        .merge(transaction::routes::<R>())
}

#[derive(Debug, Deserialize)]
pub(crate) struct OidcCallbackQuery {
    code: String,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    pub(crate) iss: Option<String>,
}

/// Whether the selected provider is configured as advertising RFC 9207
/// front-channel issuer support.
pub(crate) fn authorization_response_iss_supported(
    cfgs: &[qid_core::config::InboundProviderConfig],
    provider_id: &str,
) -> bool {
    cfgs.iter()
        .find(|cfg| cfg.id == provider_id)
        .is_some_and(|cfg| cfg.authorization_response_iss_parameter_supported)
}

/// Bind an upstream authorization response to the provider selected by the
/// verified transaction proof. `ambiguous_target` is true when several enabled
/// providers share this callback target. `supported` is the selected provider's
/// RFC 9207 configuration: a provider that advertises support must supply `iss`
/// even on an unambiguous callback target.
pub(crate) fn verify_authorization_response_issuer(
    received: Option<&str>,
    expected: &str,
    ambiguous_target: bool,
    supported: bool,
) -> Result<(), QidError> {
    match received {
        Some(issuer) if issuer == expected => Ok(()),
        Some(_) => Err(QidError::BadRequest {
            message: "authorization response issuer mismatch".to_string(),
        }),
        None if supported => Err(QidError::BadRequest {
            message: "authorization response issuer required by provider configuration".to_string(),
        }),
        None if ambiguous_target => Err(QidError::BadRequest {
            message: "authorization response issuer required for this callback target".to_string(),
        }),
        None => Ok(()),
    }
}

#[cfg(test)]
mod issuer_binding_tests;

#[derive(Debug, Deserialize)]
pub(crate) struct SamlAcsForm {
    #[serde(default, rename = "SAMLResponse")]
    saml_response: Option<String>,
}

#[cfg(test)]
mod login_tests;

#[cfg(test)]
mod broker_login_error_sanitization_tests;
