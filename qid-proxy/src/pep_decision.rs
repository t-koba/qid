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

/// The Authorization API 1.0 §10.1 Table 1 request type each endpoint serves.
#[derive(Clone, Copy, PartialEq, Eq)]
enum EvaluationEndpoint {
    Single,
    Boxcar,
}

async fn authzen_evaluate_single<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
    JsonObject(req): JsonObject<AuthZenEvaluationRequest>,
) -> Response {
    authzen_evaluate(&state, &headers, req, EvaluationEndpoint::Single).await
}

async fn authzen_evaluate_boxcar<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
    JsonObject(req): JsonObject<AuthZenEvaluationRequest>,
) -> Response {
    // §7.1: an absent or empty evaluations array is the single request.
    let endpoint = if req.evaluations.as_ref().is_none_or(Vec::is_empty) {
        EvaluationEndpoint::Single
    } else {
        EvaluationEndpoint::Boxcar
    };
    authzen_evaluate(&state, &headers, req, endpoint).await
}

/// Serve the §7.1 single evaluation on `authzen_evaluation` and the §7.2
/// boxcar on `authzen_evaluations`, which also serves the single request when
/// its evaluations array is absent or empty. A non-empty evaluations array on
/// the singular endpoint is a request error instead of silently changing the
/// response shape.
async fn authzen_evaluate<R: Repository>(
    state: &SharedState<R>,
    headers: &HeaderMap,
    req: AuthZenEvaluationRequest,
    endpoint: EvaluationEndpoint,
) -> Response {
    if let Err(e) = require_authzen_json_content_type(headers) {
        return qid_http::error_response(e);
    }
    let auth = match authenticate_authzen_adapter(headers, state) {
        Ok(auth) => auth,
        Err(e) => return qid_http::error_response(e),
    };
    if endpoint == EvaluationEndpoint::Boxcar {
        return match do_authzen_evaluations(state, &req, &auth).await {
            Ok(resp) => Json(resp).into_response(),
            Err(e) => qid_http::error_response(e),
        };
    }
    if req
        .evaluations
        .as_ref()
        .is_some_and(|evaluations| !evaluations.is_empty())
    {
        return qid_http::error_response(QidError::BadRequest {
            message: "the evaluation endpoint accepts one evaluation, not an evaluations array"
                .into(),
        });
    }
    let mut missing = Vec::new();
    if req.subject.is_none() {
        missing.push("subject");
    }
    if req.action.is_none() {
        missing.push("action");
    }
    if req.resource.is_none() {
        missing.push("resource");
    }
    if !missing.is_empty() {
        return qid_http::error_response(QidError::BadRequest {
            message: format!(
                "the request body does not match the expected shape: missing {}",
                missing.join(", ")
            ),
        });
    }
    match do_authzen_evaluate(state, &req, &auth).await {
        Ok(resp) => Json(resp).into_response(),
        Err(e) => qid_http::error_response(e),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AuthZenEvaluationsSemantic {
    ExecuteAll,
    DenyOnFirstDeny,
    PermitOnFirstPermit,
}

/// Evaluate one Authorization API 1.0 §7 boxcar. Top-level
/// subject/action/resource/context are the defaults each item overrides
/// whole; a per-item failure reports `decision: false` with
/// `context.error` while whole-payload failures stay HTTP errors. A malformed
/// item shape is such a per-item failure; only envelope and count failures
/// are whole-payload errors.
async fn do_authzen_evaluations<R: Repository>(
    state: &SharedState<R>,
    req: &AuthZenEvaluationRequest,
    auth: &AdapterAuthentication,
) -> QidResult<AuthZenEvaluationsResponse> {
    let items = req.evaluations.as_deref().unwrap_or(&[]);
    let max = state.config.server.paths.authzen_evaluations_max;
    if items.len() > max {
        return Err(QidError::BadRequest {
            message: format!("AuthZEN evaluations must not exceed {max} items"),
        });
    }
    let semantic = match req
        .options
        .as_ref()
        .and_then(|options| options.evaluations_semantic.as_deref())
    {
        None | Some("execute_all") => AuthZenEvaluationsSemantic::ExecuteAll,
        Some("deny_on_first_deny") => AuthZenEvaluationsSemantic::DenyOnFirstDeny,
        Some("permit_on_first_permit") => AuthZenEvaluationsSemantic::PermitOnFirstPermit,
        Some(unknown) => {
            return Err(QidError::BadRequest {
                message: format!("unknown AuthZEN evaluations_semantic: {unknown}"),
            });
        }
    };
    let mut evaluations = Vec::with_capacity(items.len());
    for raw in items {
        let item: AuthZenEvaluationItem = match serde_json::from_value(raw.clone()) {
            Ok(item) => item,
            Err(error) => {
                let mut malformed = authzen_evaluation_error(
                    400,
                    format!("the request body does not match the expected shape: {error}"),
                );
                if semantic == AuthZenEvaluationsSemantic::DenyOnFirstDeny {
                    mark_authzen_deny_truncation(&mut malformed);
                    evaluations.push(malformed);
                    break;
                }
                evaluations.push(malformed);
                continue;
            }
        };
        let merged = AuthZenEvaluationRequest {
            subject: item.subject.clone().or_else(|| req.subject.clone()),
            action: item.action.clone().or_else(|| req.action.clone()),
            resource: item.resource.clone().or_else(|| req.resource.clone()),
            context: item.context.clone().unwrap_or_else(|| req.context.clone()),
            evaluations: None,
            options: None,
        };
        let missing = if merged.subject.is_none() {
            Some("subject")
        } else if merged.action.is_none() {
            Some("action")
        } else if merged.resource.is_none() {
            Some("resource")
        } else {
            None
        };
        if let Some(field) = missing {
            let mut error =
                authzen_evaluation_error(400, format!("AuthZEN {field} must not be missing"));
            if semantic == AuthZenEvaluationsSemantic::DenyOnFirstDeny {
                mark_authzen_deny_truncation(&mut error);
                evaluations.push(error);
                break;
            }
            evaluations.push(error);
            continue;
        }
        match do_authzen_evaluate(state, &merged, auth).await {
            Ok(mut decision) => {
                let terminal = match semantic {
                    AuthZenEvaluationsSemantic::ExecuteAll => false,
                    AuthZenEvaluationsSemantic::DenyOnFirstDeny => !decision.decision,
                    AuthZenEvaluationsSemantic::PermitOnFirstPermit => decision.decision,
                };
                if terminal && semantic == AuthZenEvaluationsSemantic::DenyOnFirstDeny {
                    mark_authzen_deny_truncation(&mut decision);
                }
                evaluations.push(decision);
                if terminal {
                    break;
                }
            }
            Err(QidError::BadRequest { message }) => {
                let mut error = authzen_evaluation_error(400, message);
                if semantic == AuthZenEvaluationsSemantic::DenyOnFirstDeny {
                    mark_authzen_deny_truncation(&mut error);
                    evaluations.push(error);
                    break;
                }
                evaluations.push(error);
            }
            Err(e) => return Err(e),
        }
    }
    Ok(AuthZenEvaluationsResponse { evaluations })
}

fn authzen_evaluation_error(status: u16, message: String) -> AuthZenEvaluationResponse {
    AuthZenEvaluationResponse {
        decision: false,
        context: AuthZenDecisionContext {
            decision_id: String::new(),
            policy_id: String::new(),
            reason: "error".to_string(),
            code: None,
            error: Some(AuthZenDecisionError { status, message }),
            matched_rules: Vec::new(),
            policy_tags: Vec::new(),
            obligations: Vec::new(),
        },
    }
}

/// Mark the item that truncated a `deny_on_first_deny` boxcar, per the §7
/// example. A per-item `error` detail is preserved alongside the marker.
fn mark_authzen_deny_truncation(response: &mut AuthZenEvaluationResponse) {
    response.context.code = Some("200".to_string());
    response.context.reason = "deny_on_first_deny".to_string();
}

fn authenticate_authzen_adapter<R: Repository>(
    headers: &HeaderMap,
    state: &SharedState<R>,
) -> QidResult<AdapterAuthentication> {
    let token = bearer_token(headers).ok_or_else(|| QidError::Unauthorized {
        message: "AuthZEN adapter authentication token is required".to_string(),
    })?;
    let (matches, _) = qid_core::oauth::match_pep_adapter_token(
        token,
        state.signer.as_ref(),
        &state.config.realms,
        |_, adapter| normalize_capabilities(&adapter.capabilities).contains("authzen"),
        None,
        |candidate| {
            Ok(validate_pep_registration_token(
                state,
                candidate.claims,
                &candidate.adapter.auth,
                &candidate.realm.id,
                &candidate.adapter.name,
            )
            .is_ok())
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
            message: "invalid AuthZEN adapter authentication token".to_string(),
        }),
        _ => Err(QidError::Config {
            message: "AuthZEN adapter authentication is ambiguous across realms".to_string(),
        }),
    }
}

async fn do_authzen_evaluate<R: Repository>(
    state: &SharedState<R>,
    req: &AuthZenEvaluationRequest,
    auth: &AdapterAuthentication,
) -> QidResult<AuthZenEvaluationResponse> {
    let _start = std::time::Instant::now();
    let policy_engine = load_policy_engine(state, &auth.realm_id).await?;
    let (allowed, details) = authzen_permit(&policy_engine, req).await?;
    let reason = match details.decision {
        Decision::Allow => "allow",
        Decision::Deny => "deny",
        Decision::StepUp => "challenge",
        Decision::ConsentRequired => "consent_required",
        Decision::LocalResponse => "local_response",
        Decision::ApprovalRequired => "approval_required",
        Decision::Quarantine => "quarantine",
        Decision::AuditOnly => "audit_only",
        Decision::Conditional => "conditional",
    };

    let event = AuditEvent {
        r#type: "authzen.evaluate".to_string(),
        time: qid_core::util::now_seconds().to_string(),
        tenant: auth.tenant_id.clone(),
        realm: Some(auth.realm_id.clone()),
        subject: req.subject.as_ref().map(|subject| subject.id.clone()),
        decision: Some(reason.to_string()),
        decision_id: Some(details.policy_id.clone()),
        extra: HashMap::new(),
    };
    tracing::info!(target: "audit", "{:?}", event);

    metrics::counter!("qid_proxy_authzen_evaluations_total", "decision" => reason.to_string())
        .increment(1);
    metrics::counter!("qid_policy_decisions_total", "decision" => reason.to_string()).increment(1);
    metrics::histogram!("qid_proxy_pep_decision_duration_seconds", "endpoint" => "authzen_evaluate")
        .record(_start.elapsed().as_secs_f64());
    let obligations = authzen_obligations(&details, &auth.capabilities)?;

    Ok(AuthZenEvaluationResponse {
        decision: allowed,
        context: AuthZenDecisionContext {
            decision_id: details.policy_id.clone(),
            policy_id: details.policy_id,
            reason: reason.to_string(),
            code: None,
            error: None,
            matched_rules: details.matched_rules,
            policy_tags: details.policy_tags,
            obligations,
        },
    })
}

fn authzen_obligations(
    details: &DecisionDetails,
    capabilities: &HashSet<String>,
) -> QidResult<Vec<AuthZenObligation>> {
    let mut obligations = Vec::new();
    for obligation in &details.obligations {
        if let Some(capability) = obligation.capability.as_deref() {
            require_authzen_capability(capabilities, capability)?;
        }
        obligations.push(AuthZenObligation {
            namespace: obligation.namespace.clone(),
            version: obligation.version.clone(),
            name: obligation.name.clone(),
            parameters: obligation.payload.clone(),
        });
    }

    match details.decision {
        Decision::Quarantine => {
            require_authzen_capability(capabilities, "quarantine")?;
            obligations.push(qid_pep_obligation("quarantine", serde_json::json!({})));
        }
        Decision::AuditOnly => {
            require_authzen_capability(capabilities, "audit")?;
            obligations.push(qid_pep_obligation(
                "audit",
                serde_json::json!({ "mode": "audit_only" }),
            ));
        }
        Decision::StepUp => {
            require_authzen_capability(capabilities, "challenge")?;
            obligations.push(qid_pep_obligation(
                "challenge",
                serde_json::json!({ "type": "step_up" }),
            ));
        }
        Decision::ConsentRequired => {
            require_authzen_capability(capabilities, "challenge")?;
            obligations.push(qid_pep_obligation(
                "challenge",
                serde_json::json!({ "type": "consent" }),
            ));
        }
        Decision::LocalResponse | Decision::ApprovalRequired => {
            require_authzen_capability(capabilities, "local_response")?;
            obligations.push(qid_pep_obligation(
                "local_response",
                serde_json::json!({ "decision": format!("{:?}", details.decision).to_ascii_lowercase() }),
            ));
        }
        Decision::Allow | Decision::Deny | Decision::Conditional => {}
    }

    if let Some(headers) = &details.inject_headers {
        require_authzen_capability(capabilities, "inject_headers")?;
        obligations.push(qid_pep_obligation(
            "inject_headers",
            serde_json::json!({ "request_set": headers }),
        ));
    }
    if let Some(profile) = &details.rate_limit_profile {
        require_authzen_capability_any(capabilities, &["rate_limit_profile", "rate_limit"])?;
        obligations.push(qid_pep_obligation(
            "rate_limit_profile",
            serde_json::json!({ "profile": profile }),
        ));
    }
    if details.pep.override_upstream.is_some()
        || details.pep.timeout_override_ms.is_some()
        || !details.pep.mirror_upstreams.is_empty()
    {
        require_authzen_capability(capabilities, "override_upstream")?;
        obligations.push(qid_pep_obligation(
            "override_upstream",
            serde_json::json!({
                "override_upstream": details.pep.override_upstream,
                "timeout_override_ms": details.pep.timeout_override_ms,
                "mirror_upstreams": details.pep.mirror_upstreams,
            }),
        ));
    }
    if let Some(enabled) = details.pep.force_inspect {
        require_authzen_capability(capabilities, "force_inspect")?;
        obligations.push(qid_pep_obligation(
            "force_inspect",
            serde_json::json!({ "enabled": enabled }),
        ));
    }
    if let Some(enabled) = details.pep.force_tunnel {
        require_authzen_capability(capabilities, "force_tunnel")?;
        obligations.push(qid_pep_obligation(
            "force_tunnel",
            serde_json::json!({ "enabled": enabled }),
        ));
    }
    if let Some(enabled) = details.pep.cache_bypass {
        require_authzen_capability(capabilities, "cache_bypass")?;
        obligations.push(qid_pep_obligation(
            "cache_bypass",
            serde_json::json!({ "enabled": enabled }),
        ));
    }
    if !details.policy_tags.is_empty() {
        require_authzen_capability(capabilities, "policy_tags")?;
        obligations.push(qid_pep_obligation(
            "policy_tags",
            serde_json::json!({ "tags": details.policy_tags }),
        ));
    }

    Ok(obligations)
}

fn qid_pep_obligation(name: &str, parameters: serde_json::Value) -> AuthZenObligation {
    AuthZenObligation {
        namespace: "urn:qid:authzen:extension:qid:pep".to_string(),
        version: "1".to_string(),
        name: name.to_string(),
        parameters,
    }
}

fn require_authzen_capability(capabilities: &HashSet<String>, capability: &str) -> QidResult<()> {
    if capabilities.contains(capability) {
        return Ok(());
    }
    Err(QidError::Unauthorized {
        message: format!("AuthZEN adapter lacks required obligation capability {capability}"),
    })
}

fn require_authzen_capability_any(
    capabilities: &HashSet<String>,
    accepted: &[&str],
) -> QidResult<()> {
    if accepted
        .iter()
        .any(|capability| capabilities.contains(*capability))
    {
        return Ok(());
    }
    Err(QidError::Unauthorized {
        message: format!(
            "authenticated AuthZEN adapter does not advertise required capability {}",
            accepted.join("|")
        ),
    })
}

async fn do_check<R: Repository>(
    state: &SharedState<R>,
    req: &PepDecisionRequest,
) -> QidResult<PepDecisionResponse> {
    let _start = std::time::Instant::now();

    // --- Decision cache lookup ---
    let cache_key_digest = {
        let revision = state.policy_revision();
        if !revision.is_empty() {
            pep_decision_cache_key(req, &revision)
                .ok()
                .map(|k| k.digest)
        } else {
            None
        }
    };
    if let Some(cached) = cached_pep_decision(state, &cache_key_digest)? {
        return Ok(cached);
    }
    metrics::counter!("qid_proxy_pep_decision_cache_misses_total").increment(1);

    let adapter_realm_id = req.adapter_realm_id.clone().unwrap_or_else(|| {
        state
            .config
            .realms
            .first()
            .map(|realm| realm.id.clone())
            .unwrap_or_default()
    });
    let policy_engine = load_policy_engine(state, &adapter_realm_id).await?;

    let risk = pep_decision_risk_advisory(req);
    let ctx = pep_decision_context(req, &risk);

    let details = policy_engine.decide(&ctx).await;
    let decision_kind = details.decision.clone();

    for t in &details.trace {
        tracing::debug!(target: "policy", "{t}");
    }

    let decision = pep_decision_wire_decision(&decision_kind);

    let audit_extra = pep_decision_audit_extra(req);
    let event = AuditEvent {
        r#type: "pep_decision.check".to_string(),
        time: qid_core::util::now_seconds().to_string(),
        tenant: req.adapter_tenant_id.clone(),
        realm: Some(adapter_realm_id.clone()),
        subject: ctx.subject_id.clone(),
        decision: Some(pep_decision_policy_decision_label(&decision_kind).to_string()),
        decision_id: Some(details.policy_id.clone()),
        extra: audit_extra,
    };
    tracing::info!(target: "audit", "{:?}", event);

    metrics::counter!("qid_proxy_pep_decision_requests_total", "decision" => decision.to_string())
        .increment(1);
    metrics::counter!("qid_policy_decisions_total", "decision" => decision.to_string())
        .increment(1);
    metrics::histogram!("qid_proxy_pep_decision_duration_seconds", "decision" => decision)
        .record(_start.elapsed().as_secs_f64());
    metrics::histogram!("qid_policy_decision_duration_seconds", "realm" => adapter_realm_id.clone())
        .record(_start.elapsed().as_secs_f64());

    let policy_id = details.policy_id.clone();
    let policy_revision = state.policy_revision();
    let policy_tags = merge_policy_tags(details.policy_tags.clone(), risk.policy_tags.clone());
    let cache_bypass = details
        .pep
        .cache_bypass
        .or(risk.cache_bypass)
        .unwrap_or(false);
    // The registration names how long the decision cache may keep a decision
    // of each class: a stable or held outcome, including quarantine, uses the
    // positive lifetime while a refusal or deferral uses the negative one.
    // Quarantine is still reported to the PEP as `deny`.
    let cache_config = pep_decision_cache_config(state, &adapter_realm_id, &req.proxy.proxy_name);
    let ttl_ms = cache_config.ttl_ms(decision_kind.cache_class());
    let response = PepDecisionResponse {
        schema_id: PEP_DECISION_RESPONSE_SCHEMA_ID.to_string(),
        decision: decision.to_string(),
        decision_id: details.policy_id.clone(),
        policy_id: details.policy_id.clone(),
        policy_revision: policy_revision.clone(),
        ttl_ms,
        cacheable: ttl_ms > 0 && !cache_bypass,
        decision_scope: "request".to_string(),
        obligations: pep_decision_obligations(
            &details,
            &risk,
            &policy_id,
            &req.adapter_capabilities,
        )?,
        audit: PepDecisionAuditInfo {
            severity: audit_severity(&decision_kind).to_string(),
            policy_id: details.policy_id,
            policy_tags,
            risk_score: Some(req.risk_score.unwrap_or(risk.score)),
        },
        extensions: HashMap::new(),
    };

    // --- Store in decision cache ---
    if let Some(digest) = cache_key_digest
        && response.cacheable
        && let Ok(response_json) = serde_json::to_value(&response)
    {
        // Best-effort: a decision cache write failure must not fail the request.
        let _ = state.decision_cache_put(digest, response_json, ttl_ms.div_ceil(1000).max(1));
    }

    Ok(response)
}
fn cached_pep_decision<R: Repository>(
    state: &SharedState<R>,
    cache_key_digest: &Option<String>,
) -> QidResult<Option<PepDecisionResponse>> {
    if let Some(digest) = cache_key_digest
        && let Some(cached_json) = state.decision_cache_get(digest)
    {
        let cached: PepDecisionResponse =
            serde_json::from_value(cached_json).map_err(|e| QidError::Internal {
                message: format!("failed to deserialize cached pep_decision decision: {e}"),
            })?;
        metrics::counter!("qid_proxy_pep_decision_cache_hits_total").increment(1);
        return Ok(Some(cached));
    }
    Ok(None)
}

fn pep_decision_context(req: &PepDecisionRequest, risk: &PepDecisionRiskAdvisory) -> PolicyContext {
    let identity = req.identity.as_ref();
    PolicyContext {
        subject_id: identity.and_then(|i| i.user.clone()),
        groups: identity.map(|i| i.groups.clone()).unwrap_or_default(),
        roles: identity.map(|i| i.roles.clone()).unwrap_or_default(),
        entitlements: identity.map(|i| i.entitlements.clone()).unwrap_or_default(),
        device_id: identity.and_then(|i| i.device_id.clone()),
        posture: identity.map(|i| i.posture.clone()).unwrap_or_default(),
        acr: identity.and_then(|i| i.auth_strength.clone()),
        auth_age_seconds: decision::context_auth_age_seconds(&req.context),
        risk_score: Some(req.risk_score.unwrap_or(risk.score)),
        resource_host: req.request.as_ref().and_then(|r| r.host.clone()),
        resource_action: req.proxy.action.clone(),
        pep_registration: Some(req.proxy.proxy_name.clone()),
    }
}

fn pep_decision_audit_extra(req: &PepDecisionRequest) -> HashMap<String, serde_json::Value> {
    let mut audit_extra = HashMap::new();
    if let Some(ref request_id) = req.request_id {
        audit_extra.insert(
            "request_id".to_string(),
            serde_json::Value::String(request_id.clone()),
        );
    }
    audit_extra.insert(
        "schema_id".to_string(),
        serde_json::Value::String(req.schema_id.clone()),
    );
    if let Some(traceparent) = &req.traceparent {
        audit_extra.insert(
            "traceparent".to_string(),
            serde_json::Value::String(traceparent.clone()),
        );
    }
    if !req.context.is_empty() {
        let mut keys = req.context.keys().cloned().collect::<Vec<_>>();
        keys.sort();
        audit_extra.insert("context_keys".to_string(), serde_json::json!(keys));
    }
    if !req.extensions.is_empty() {
        let mut keys = req.extensions.keys().cloned().collect::<Vec<_>>();
        keys.sort();
        audit_extra.insert("extension_keys".to_string(), serde_json::json!(keys));
    }
    audit_extra
}

/// The decision cache settings of the registration that answers the request,
/// or the product defaults when the deployment configures no such
/// registration.
fn pep_decision_cache_config<R: Repository>(
    state: &SharedState<R>,
    realm_id: &str,
    registration: &str,
) -> PepDecisionCacheConfig {
    state
        .config
        .realms
        .iter()
        .find(|realm| realm.id == realm_id)
        .and_then(|realm| {
            realm
                .pep_registrations
                .served()
                .iter()
                .find(|adapter| adapter.name == registration)
        })
        .map(|adapter| adapter.decision.cache.clone())
        .unwrap_or_default()
}

fn normalize_capabilities(
    capabilities: &[qid_core::config::PepCapabilityConfig],
) -> HashSet<String> {
    capabilities
        .iter()
        .map(|capability| capability.effect.trim().to_ascii_lowercase())
        .filter(|capability| !capability.is_empty())
        .collect()
}

fn normalize_string_capabilities(capabilities: &[String]) -> HashSet<String> {
    capabilities
        .iter()
        .map(|capability| capability.trim().to_ascii_lowercase())
        .filter(|capability| !capability.is_empty())
        .collect()
}

fn normalize_wire_capabilities(capabilities: &[DecisionPepCapability]) -> HashSet<String> {
    capabilities
        .iter()
        .map(|capability| capability.effect.trim().to_ascii_lowercase())
        .filter(|capability| !capability.is_empty())
        .collect()
}

fn pep_decision_obligations(
    details: &DecisionDetails,
    risk: &PepDecisionRiskAdvisory,
    decision_id: &str,
    capabilities: &HashSet<String>,
) -> QidResult<Vec<PepDecisionObligation>> {
    let mut obligations = Vec::new();
    for obligation in &details.obligations {
        if let Some(capability) = obligation.capability.as_deref() {
            require_pep_capability(capabilities, capability)?;
        }
        obligations.push(PepDecisionObligation {
            namespace: obligation.namespace.clone(),
            version: obligation.version.clone(),
            name: obligation.name.clone(),
            parameters: obligation.payload.clone(),
        });
    }

    match details.decision {
        Decision::StepUp | Decision::ConsentRequired => {
            require_pep_capability(capabilities, "challenge")?;
            obligations.push(qid_decision_obligation(
                "challenge",
                serde_json::json!({
                    "reason": pep_decision_policy_decision_label(&details.decision),
                    "decision_id": decision_id,
                }),
            ));
        }
        Decision::Deny
        | Decision::LocalResponse
        | Decision::ApprovalRequired
        | Decision::Quarantine
        | Decision::Conditional => {
            require_pep_capability(capabilities, "local_response")?;
            obligations.push(qid_decision_obligation(
                "local_response",
                qid_local_response_payload(&details.decision, decision_id),
            ));
        }
        Decision::Allow | Decision::AuditOnly => {}
    }

    if let Some(headers) = &details.inject_headers {
        require_pep_capability(capabilities, "inject_headers")?;
        obligations.push(qid_decision_obligation(
            "inject_headers",
            serde_json::json!({
                "request_set": headers,
                "request_add": {
                    "x-qid-decision-id": [decision_id],
                },
            }),
        ));
    }
    if let Some(profile) = details
        .rate_limit_profile
        .as_ref()
        .or(risk.rate_limit_profile.as_ref())
    {
        require_pep_capability_any(capabilities, &["rate_limit_profile", "rate_limit"])?;
        obligations.push(qid_decision_obligation(
            "rate_limit_profile",
            serde_json::json!({ "profile": profile }),
        ));
    }
    if details.pep.override_upstream.is_some()
        || details.pep.timeout_override_ms.is_some()
        || !details.pep.mirror_upstreams.is_empty()
    {
        require_pep_capability(capabilities, "override_upstream")?;
        obligations.push(qid_decision_obligation(
            "override_upstream",
            serde_json::json!({
                "override_upstream": details.pep.override_upstream,
                "timeout_override_ms": details.pep.timeout_override_ms,
                "mirror_upstreams": details.pep.mirror_upstreams,
            }),
        ));
    }
    if let Some(enabled) = details.pep.force_inspect.or(risk.force_inspect) {
        require_pep_capability(capabilities, "force_inspect")?;
        obligations.push(qid_decision_obligation(
            "force_inspect",
            serde_json::json!({ "enabled": enabled }),
        ));
    }
    if let Some(enabled) = details.pep.force_tunnel.or(risk.force_tunnel) {
        require_pep_capability(capabilities, "force_tunnel")?;
        obligations.push(qid_decision_obligation(
            "force_tunnel",
            serde_json::json!({ "enabled": enabled }),
        ));
    }
    if let Some(enabled) = details.pep.cache_bypass.or(risk.cache_bypass) {
        require_pep_capability(capabilities, "cache_bypass")?;
        obligations.push(qid_decision_obligation(
            "cache_bypass",
            serde_json::json!({ "enabled": enabled }),
        ));
    }
    Ok(obligations)
}

fn qid_decision_obligation(name: &str, parameters: serde_json::Value) -> PepDecisionObligation {
    PepDecisionObligation {
        namespace: "urn:qid:decision:obligation:pep".to_string(),
        version: "1".to_string(),
        name: name.to_string(),
        parameters,
    }
}

fn require_pep_capability(capabilities: &HashSet<String>, capability: &str) -> QidResult<()> {
    if capabilities.contains(capability) {
        return Ok(());
    }
    Err(QidError::Unauthorized {
        message: format!("PEP registration lacks required decision capability {capability}"),
    })
}

fn require_pep_capability_any(capabilities: &HashSet<String>, accepted: &[&str]) -> QidResult<()> {
    if accepted
        .iter()
        .any(|capability| capabilities.contains(*capability))
    {
        return Ok(());
    }
    Err(QidError::Unauthorized {
        message: format!(
            "PEP registration lacks required decision capability {}",
            accepted.join("|")
        ),
    })
}

fn pep_decision_wire_decision(decision: &Decision) -> &'static str {
    match decision {
        Decision::Allow | Decision::AuditOnly => "allow",
        Decision::Deny | Decision::Quarantine | Decision::Conditional => "deny",
        Decision::StepUp | Decision::ConsentRequired => "challenge",
        Decision::LocalResponse | Decision::ApprovalRequired => "local_response",
    }
}

fn pep_decision_policy_decision_label(decision: &Decision) -> &'static str {
    match decision {
        Decision::Allow => "allow",
        Decision::Deny => "deny",
        Decision::StepUp => "step_up",
        Decision::ConsentRequired => "consent_required",
        Decision::LocalResponse => "local_response",
        Decision::ApprovalRequired => "approval_required",
        Decision::Quarantine => "quarantine",
        Decision::AuditOnly => "audit_only",
        Decision::Conditional => "conditional",
    }
}

fn qid_local_response_payload(decision: &Decision, decision_id: &str) -> serde_json::Value {
    let (status, error) = match decision {
        Decision::Deny => (403, "access_denied"),
        Decision::StepUp => (302, "step_up_required"),
        Decision::ConsentRequired => (302, "consent_required"),
        Decision::LocalResponse => (403, "access_denied"),
        Decision::ApprovalRequired => (403, "approval_required"),
        Decision::Quarantine => (403, "quarantine_required"),
        Decision::Conditional => (403, "conditional_decision_unenforceable"),
        Decision::Allow | Decision::AuditOnly => (200, "ok"),
    };
    serde_json::json!({
        "status": status,
        "content_type": "application/json",
        "body": {
            "error": error,
            "decision_id": decision_id,
        },
    })
}

fn audit_severity(decision: &Decision) -> &'static str {
    match decision {
        Decision::Allow | Decision::AuditOnly | Decision::Quarantine => "normal",
        Decision::StepUp | Decision::ConsentRequired | Decision::ApprovalRequired => "medium",
        Decision::Deny | Decision::LocalResponse | Decision::Conditional => "high",
    }
}

mod decision;

use decision::*;
pub use decision::{pep_decision_cache_key, pep_decision_cache_put};
/// Fallback bundle for a realm without a configured policy bundle: no
/// rules, with the realm's configured default decision.
fn fallback_bundle_for_realm(
    config: &QidConfig,
    realm_id: &str,
) -> QidResult<qid_policy::PolicyBundle> {
    let name = config
        .realms
        .iter()
        .find(|realm| realm.id == realm_id)
        .map(|realm| realm.policy.default_decision.clone())
        .unwrap_or_else(|| "deny".to_string());
    let Some(default_decision) = qid_policy::Decision::parse(&name) else {
        return Err(QidError::Config {
            message: format!("realm {realm_id} has invalid policy default_decision: {name}"),
        });
    };
    Ok(qid_policy::PolicyBundle {
        version: "1".to_string(),
        rules: Vec::new(),
        default_decision,
    })
}

/// Tenant scope for ReBAC namespaces in policy decisions: the realm's tenant
/// when configured, otherwise the realm itself. The fallback matches nothing
/// the tenant-scoped admin API wrote, keeping relationship checks fail-closed.
fn rebac_scope_for_realm(config: &QidConfig, realm_id: &str) -> String {
    config
        .realms
        .iter()
        .find(|realm| realm.id == realm_id)
        .and_then(|realm| realm.tenant_id.clone())
        .unwrap_or_else(|| realm_id.to_string())
}

async fn load_policy_engine<R: Repository>(
    state: &SharedState<R>,
    realm_id: &str,
) -> QidResult<NativePolicyEngine> {
    // Try the in-memory cache first (fast path, no DB)
    if let Ok(guard) = state.policy_bundle_cache.read()
        && let Some((ref name, ref compiled_json)) = *guard
    {
        let cache_prefix = format!("{realm_id}:");
        if name.starts_with(&cache_prefix) {
            if let Ok(policy_bundle) =
                serde_json::from_value::<qid_policy::PolicyBundle>(compiled_json.clone())
            {
                let mut engine = NativePolicyEngine::new().with_rebac_evaluator(
                    qid_iga::tenant_scoped_rebac_evaluator(
                        state.repo.clone(),
                        &rebac_scope_for_realm(&state.config, realm_id),
                    ),
                );
                engine.load(policy_bundle, name.clone());
                return Ok(engine);
            }
            tracing::warn!("cached policy bundle is invalid, falling back to DB");
        }
    }

    // Cold path: load from DB and cache
    let mut engine =
        NativePolicyEngine::new().with_rebac_evaluator(qid_iga::tenant_scoped_rebac_evaluator(
            state.repo.clone(),
            &rebac_scope_for_realm(&state.config, realm_id),
        ));

    if let Some(bundle) = state
        .repo
        .get_active_policy_bundle(&realm_id.to_string().into())
        .await?
    {
        let policy_bundle: qid_policy::PolicyBundle =
            serde_json::from_value(bundle.compiled_json.clone()).map_err(|e| QidError::Config {
                message: format!("invalid policy bundle: {e}"),
            })?;
        // Use name before moving into cache
        engine.load(policy_bundle, bundle.name.clone());
        // Cache for subsequent requests (fast path avoids DB)
        *state
            .policy_bundle_cache
            .write()
            .unwrap_or_else(|e| e.into_inner()) =
            Some((format!("{realm_id}:{}", bundle.name), bundle.compiled_json));
    } else {
        // No bundle is configured: fall back to the realm's configured
        // default (deny unless configured). Unknown values fail closed and
        // loudly; startup validation rejects them first.
        metrics::counter!("qid_proxy_pep_decision_fail_closed_total").increment(1);
        let default = fallback_bundle_for_realm(&state.config, realm_id)?;
        engine.load(default, "default".to_string());
    }

    Ok(engine)
}

#[cfg(test)]
mod tests;
