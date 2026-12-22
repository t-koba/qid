//! Canonical PEP pep_decision endpoint.

use axum::{
    Json, Router,
    extract::{Request, State},
    http::{HeaderMap, StatusCode, header::CONTENT_TYPE},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use qid_core::web::JsonObject;
use qid_core::{
    config::{PepDecisionCacheConfig, QidConfig, ServerPaths},
    error::{QidError, QidResult},
    models::AuditEvent as StoredAuditEvent,
    state::SharedState,
};

use qid_observability::audit::AuditEvent;

use qid_ops::{CacheKey, CachePut};
use qid_policy::{Decision, DecisionDetails, NativePolicyEngine, PolicyContext, PolicyEngine};
use qid_risk::{
    DestinationReputation, DevicePostureSignal, DeviceTrustState, PepSignal, RiskInput,
    RiskOutcome, TokenSignal, evaluate_risk,
};
use qid_storage::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

mod authzen_search;
pub use authzen_search::{
    AUTHZEN_SEARCH_RESOURCE_TYPE_RESOURCE_SERVER, AUTHZEN_SEARCH_SUBJECT_TYPE_SERVICE_ACCOUNT,
    AUTHZEN_SEARCH_SUBJECT_TYPE_USER, AuthZenActionSearchRequest, AuthZenActionSearchResult,
    AuthZenResourceQuery, AuthZenResourceSearchRequest, AuthZenResourceSearchResult,
    AuthZenSearchPage, AuthZenSearchPageRequest, AuthZenSearchResponse, AuthZenSubjectQuery,
    AuthZenSubjectSearchRequest, AuthZenSubjectSearchResult,
};

/// Add the canonical PEP pep_decision route.
pub fn pep_decision_routes<R: Repository>(
    paths: &ServerPaths,
    public_base_url: &str,
) -> Router<Arc<SharedState<R>>> {
    // Authorization API 1.0 §9.2 discovery routing: a PDP identified by
    // e.g. `https://example.com/tenant` is discovered at
    // `/.well-known/authzen-configuration/tenant` (the identifier path
    // appended to the configured well-known base). Only that exact discovery
    // path and its trailing-slash form are served.
    let authzen_configuration_base = paths.well_known_authzen_configuration.trim_end_matches('/');
    let mut router = Router::new()
        .route(
            &paths.authzen_evaluation,
            post(authzen_evaluate_single).layer(middleware::from_fn(require_authzen_content_type)),
        )
        .route(
            &paths.authzen_evaluations,
            post(authzen_evaluate_boxcar).layer(middleware::from_fn(require_authzen_content_type)),
        )
        .route(
            &paths.authzen_search_subject,
            post(authzen_search::authzen_search_subject)
                .layer(middleware::from_fn(require_authzen_content_type)),
        )
        .route(
            &paths.authzen_search_resource,
            post(authzen_search::authzen_search_resource)
                .layer(middleware::from_fn(require_authzen_content_type)),
        )
        .route(
            &paths.authzen_search_action,
            post(authzen_search::authzen_search_action)
                .layer(middleware::from_fn(require_authzen_content_type)),
        )
        .route(&paths.pep_decision, post(check));
    // Register the discovery path (trimmed base plus the identifier path)
    // and its trailing-slash form exactly once. An empty trimmed base is
    // rejected by config validation, so nothing is mounted for it here.
    if !authzen_configuration_base.is_empty() {
        // Computed discovery route shares the `ServerPaths::authzen_discovery_route`
        // derivation validated in qid-core, so validation and routing cannot drift.
        let discovery = paths.authzen_discovery_route(public_base_url);
        let slash_form = format!("{discovery}/");
        router = router.route(&discovery, get(authzen_configuration));
        if slash_form != discovery {
            router = router.route(&slash_form, get(authzen_configuration));
        }
    }
    router
}

/// Authorization API 1.0 §9 PDP metadata. The document describes the PDP
/// identified by the configured `server.public_base_url`: the deployment must
/// expose this handler at that base's well-known location (reverse-proxy the
/// configured well-known path to this route when the public base differs from
/// the listen address). Per §9.2.3 the `policy_decision_point` is the PDP
/// identifier, returned verbatim from `public_base_url` (the spec requires
/// https; a deployment serving plain http gets an http value here — qid never
/// fabricates https).
///
/// The document carries the three evaluation endpoint fields plus the
/// three Authorization API 1.0 §8 search endpoint fields. Neither
/// `capabilities` nor `signed_metadata` is published.
mod types;
use types::DecisionPepCapability;
pub use types::*;

async fn check<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
    JsonObject(mut req): JsonObject<PepDecisionRequest>,
) -> impl IntoResponse {
    let auth = match authenticate_pep_decision_adapter(&headers, &state, &req) {
        Ok(auth) => auth,
        Err(e) => return qid_http::error_response(e),
    };
    req.adapter_capabilities = auth.capabilities;
    req.adapter_realm_id = Some(auth.realm_id.clone());
    req.adapter_tenant_id = auth.tenant_id;
    match do_check(&state, &req).await {
        Ok(resp) => {
            qid_core::event::record_pep_decision(qid_core::event::PepDecisionRecord {
                decision_id: resp.decision_id.clone(),
                realm: auth.realm_id.clone(),
                decision: resp.decision.clone(),
                policy_id: Some(resp.policy_id.clone()),
                policy_tags: resp.audit.policy_tags.clone(),
                request_id: req.request_id.clone(),
                created_at: qid_core::util::now_seconds(),
            });
            Json(resp).into_response()
        }
        Err(e) => {
            // Only authenticated, opted-in system failures may fail open.
            if let Some(resp) = pep_decision_fail_open(&state, &req, &auth.realm_id, &e) {
                record_pep_fail_open_audit(state.repo.as_ref(), &req, &auth.realm_id).await;
                metrics::counter!("qid_proxy_pep_decision_fail_open_total").increment(1);
                return Json(resp).into_response();
            }
            metrics::counter!("qid_proxy_pep_decision_fail_closed_total").increment(1);
            deny_response(&e)
        }
    }
}

/// Return a noncacheable fallback only for an authenticated registration's
/// opt-in system failure. All other errors keep the existing fail-closed path.
async fn authzen_configuration<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
) -> Json<AuthZenPdpMetadata> {
    // §9.2.3: the identifier is the configured `public_base_url` verbatim.
    // Only endpoint concatenation trims a trailing `/` to avoid `//`.
    let identifier = state.config.server.public_base_url.clone();
    let base = identifier.trim_end_matches('/').to_string();
    Json(AuthZenPdpMetadata {
        policy_decision_point: identifier,
        access_evaluation_endpoint: format!(
            "{base}{}",
            state.config.server.paths.authzen_evaluation
        ),
        access_evaluations_endpoint: format!(
            "{base}{}",
            state.config.server.paths.authzen_evaluations
        ),
        search_subject_endpoint: format!(
            "{base}{}",
            state.config.server.paths.authzen_search_subject
        ),
        search_resource_endpoint: format!(
            "{base}{}",
            state.config.server.paths.authzen_search_resource
        ),
        search_action_endpoint: format!(
            "{base}{}",
            state.config.server.paths.authzen_search_action
        ),
    })
}

fn pep_decision_fail_open<R: Repository>(
    state: &SharedState<R>,
    req: &PepDecisionRequest,
    realm_id: &str,
    err: &QidError,
) -> Option<PepDecisionResponse> {
    if !matches!(err, QidError::Internal { .. } | QidError::Storage { .. }) {
        return None;
    }
    let allow = state
        .config
        .realms
        .iter()
        .find(|realm| realm.id == realm_id)?
        .pep_registrations
        .registrations
        .iter()
        .find(|registration| registration.name == req.proxy.proxy_name)
        .is_some_and(|registration| registration.decision.fail_policy == "allow");
    if !allow {
        return None;
    }
    let event = AuditEvent {
        r#type: "pep_decision.check".to_string(),
        time: qid_core::util::now_seconds().to_string(),
        tenant: req.adapter_tenant_id.clone(),
        realm: Some(realm_id.to_string()),
        subject: None,
        decision: Some("fail_open".to_string()),
        decision_id: Some("fail-open".to_string()),
        extra: HashMap::new(),
    };
    tracing::info!(target: "audit", "{:?}", event);
    Some(PepDecisionResponse {
        schema_id: PEP_DECISION_RESPONSE_SCHEMA_ID.to_string(),
        decision: "allow".to_string(),
        decision_id: "fail-open".to_string(),
        policy_id: "fail-open".to_string(),
        policy_revision: String::new(),
        ttl_ms: 0,
        cacheable: false,
        decision_scope: "request".to_string(),
        obligations: Vec::new(),
        audit: PepDecisionAuditInfo {
            severity: "high".to_string(),
            policy_id: "fail-open".to_string(),
            policy_tags: Vec::new(),
            risk_score: None,
        },
        extensions: HashMap::new(),
    })
}

/// Persist only the rare, security-significant fail-open decision. Normal PEP
/// decisions remain on the low-latency response/log path rather than serializing
/// every request through the durable audit chain.
async fn record_pep_fail_open_audit<R: AuditRepository>(
    repository: &R,
    req: &PepDecisionRequest,
    realm_id: &str,
) {
    let event = StoredAuditEvent {
        id: ulid::Ulid::new().to_string(),
        realm_id: Some(realm_id.to_string()),
        actor: format!("pep:{}", req.proxy.proxy_name),
        action: "pep_decision.fail_open".to_string(),
        target_type: "pep_registration".to_string(),
        target_id: req.proxy.proxy_name.clone(),
        reason: "evaluation system error; configured fail-open policy applied".to_string(),
        metadata_json: serde_json::json!({
            "decision": "allow",
            "decision_id": "fail-open",
            "policy_id": "fail-open",
        }),
        created_at: qid_core::util::now_seconds(),
        previous_hash: None,
        event_hash: None,
    };
    if repository.append_audit_event(&event).await.is_err() {
        metrics::counter!("qid_audit_append_failures_total").increment(1);
        tracing::warn!(
            target: "audit",
            action = "pep_decision.fail_open",
            registration = %req.proxy.proxy_name,
            "failed to append durable PEP fail-open audit event; preserving configured allow result"
        );
    }
}

#[derive(Debug)]
struct AdapterAuthentication {
    capabilities: HashSet<String>,
    realm_id: String,
    tenant_id: Option<String>,
}

fn authenticate_pep_decision_adapter<R: Repository>(
    headers: &HeaderMap,
    state: &SharedState<R>,
    req: &PepDecisionRequest,
) -> QidResult<AdapterAuthentication> {
    let token = bearer_token(headers).ok_or_else(|| QidError::Unauthorized {
        message: "PEP registration authentication token is required".to_string(),
    })?;
    let missing_audience = format!(
        "PEP registration {} must declare audience",
        req.proxy.proxy_name
    );
    let (matches, _) = qid_core::oauth::match_pep_adapter_token(
        token,
        state.signer.as_ref(),
        &state.config.realms,
        |_, adapter| adapter.name == req.proxy.proxy_name,
        Some(&missing_audience),
        |candidate| {
            validate_pep_registration_token(
                state,
                candidate.claims,
                &candidate.adapter.auth,
                &candidate.realm.id,
                &candidate.adapter.name,
            )?;
            let capabilities = normalize_capabilities(&candidate.adapter.capabilities);
            validate_pep_request_binding(
                req,
                &candidate.realm.id,
                candidate.audience,
                &capabilities,
            )?;
            Ok(req
                .declared_capabilities
                .iter()
                .all(|capability| capabilities.contains(capability)))
        },
    )?;
    match matches.len() {
        1 => {
            let matched = &matches[0];
            Ok(AdapterAuthentication {
                capabilities: normalize_capabilities(&matched.adapter.capabilities),
                realm_id: matched.realm.id.clone(),
                tenant_id: matched.realm.tenant_id.clone(),
            })
        }
        0 => Err(QidError::Unauthorized {
            message: "invalid PEP registration authentication token".to_string(),
        }),
        _ => Err(QidError::Config {
            message: format!(
                "PEP registration {} authentication is ambiguous across realms",
                req.proxy.proxy_name
            ),
        }),
    }
}

fn validate_pep_registration_token<R: Repository>(
    state: &SharedState<R>,
    claims: &qid_core::jwt::JwtClaims,
    auth: &qid_core::config::PepRegistrationAuthConfig,
    realm_id: &str,
    registration_name: &str,
) -> QidResult<()> {
    let now = qid_core::util::now_seconds();
    let skew = auth.clock_skew_seconds;
    let Some(iat) = claims.iat.map(|value| value as u64) else {
        return Err(QidError::Unauthorized {
            message: "PEP registration token must include iat".to_string(),
        });
    };
    if iat > now.saturating_add(skew) {
        return Err(QidError::Unauthorized {
            message: "PEP registration token iat is in the future".to_string(),
        });
    }
    if now.saturating_sub(iat) > auth.token_max_age_seconds.saturating_add(skew) {
        return Err(QidError::Unauthorized {
            message: "PEP registration token is too old".to_string(),
        });
    }
    if auth.replay_protection {
        let Some(jti) = claims.jti.as_deref() else {
            return Err(QidError::Unauthorized {
                message:
                    "PEP registration token must include jti when replay protection is enabled"
                        .to_string(),
            });
        };
        let expires_at = iat
            .saturating_add(auth.token_max_age_seconds)
            .saturating_add(skew)
            .max(now.saturating_add(1));
        state
            .assertion_replay_cache
            .record_replay_key(
                &format!("pep-registration:{realm_id}:{registration_name}:{jti}"),
                expires_at,
                now,
                "PEP registration token replay detected",
            )
            .map_err(|err| QidError::Unauthorized {
                message: err.message().to_string(),
            })?;
    }
    Ok(())
}

fn validate_pep_request_binding(
    req: &PepDecisionRequest,
    realm_id: &str,
    audience: &str,
    capabilities: &HashSet<String>,
) -> QidResult<()> {
    let Some(assertions) = req.auth_assertions.as_ref() else {
        return Ok(());
    };
    if let Some(asserted_realm) = assertions.realm.as_deref()
        && asserted_realm != realm_id
    {
        return Err(QidError::Unauthorized {
            message: "PEP request realm assertion does not match authenticated credential"
                .to_string(),
        });
    }
    if let Some(asserted_audience) = assertions.audience.as_deref()
        && asserted_audience != audience
    {
        return Err(QidError::Unauthorized {
            message: "PEP request audience assertion does not match authenticated credential"
                .to_string(),
        });
    }
    let asserted_capabilities = normalize_string_capabilities(&assertions.capabilities);
    if !asserted_capabilities
        .iter()
        .all(|capability| capabilities.contains(capability))
    {
        return Err(QidError::Unauthorized {
            message: "PEP request capability assertion exceeds authenticated credential"
                .to_string(),
        });
    }
    Ok(())
}

fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    qid_oauth::endpoints::extract_bearer_token(headers).ok()
}

/// Return a fail-closed 403 deny response for any error in the pep_decision path.
fn deny_response(_err: &QidError) -> axum::response::Response {
    (
        StatusCode::FORBIDDEN,
        Json(serde_json::json!({
            "schema_id": PEP_DECISION_RESPONSE_SCHEMA_ID,
            "decision": "deny",
            "decision_id": "fail-closed",
            "policy_id": "fail-closed",
            "policy_revision": "",
            "ttl_ms": 0,
            "cacheable": false,
            "decision_scope": "request",
            "obligations": [{
                "namespace": "urn:qid:decision:obligation:pep",
                "version": "1",
                "name": "local_response",
                "parameters": {
                    "status": 403,
                    "content_type": "application/json",
                    "body": {
                        "error": "access_denied",
                        "decision_id": "fail-closed"
                    }
                }
            }],
            "audit": {
                "severity": "high",
                "policy_id": "fail-closed"
            }
        })),
    )
        .into_response()
}

fn require_authzen_json_content_type(headers: &HeaderMap) -> QidResult<()> {
    let reject = || QidError::BadRequest {
        message: "AuthZEN requests require Content-Type: application/json".to_string(),
    };
    let content_type = qid_http::sole_header_value(headers, &CONTENT_TYPE).map_err(|_| reject())?;
    let is_json = content_type
        .and_then(|value| value.split(';').next())
        .map(str::trim)
        .is_some_and(|value| value.eq_ignore_ascii_case("application/json"));
    if is_json { Ok(()) } else { Err(reject()) }
}

async fn require_authzen_content_type(request: Request, next: Next) -> Response {
    if let Err(error) = require_authzen_json_content_type(request.headers()) {
        return qid_http::error_response(error);
    }
    next.run(request).await
}

mod decision;

use decision::*;
pub use decision::{pep_decision_cache_key, pep_decision_cache_put};

mod authzen;
mod pep;
mod policy;

use authzen::{authzen_evaluate_boxcar, authzen_evaluate_single};
use pep::{do_check, normalize_capabilities, normalize_string_capabilities};

#[cfg(test)]
mod tests;
