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
            post(authzen_evaluate).layer(middleware::from_fn(require_authzen_content_type)),
        )
        .route(
            &paths.authzen_evaluations,
            post(authzen_evaluate).layer(middleware::from_fn(require_authzen_content_type)),
        )
        .route(
            &paths.authzen_search_subject,
            post(authzen_search_subject).layer(middleware::from_fn(require_authzen_content_type)),
        )
        .route(
            &paths.authzen_search_resource,
            post(authzen_search_resource).layer(middleware::from_fn(require_authzen_content_type)),
        )
        .route(
            &paths.authzen_search_action,
            post(authzen_search_action).layer(middleware::from_fn(require_authzen_content_type)),
        )
        .route(&paths.pep_decision, post(check));
    // Register the discovery path (trimmed base plus the identifier path)
    // and its trailing-slash form exactly once. An empty trimmed base is
    // rejected by config validation, so nothing is mounted for it here.
    if !authzen_configuration_base.is_empty() {
        let discovery = format!(
            "{authzen_configuration_base}{}",
            authzen_identifier_path(public_base_url)
        );
        let slash_form = format!("{discovery}/");
        router = router.route(&discovery, get(authzen_configuration));
        if slash_form != discovery {
            router = router.route(&slash_form, get(authzen_configuration));
        }
    }
    router
}

/// Identifier path for §9.2 discovery routing: the path component of the
/// configured PDP identifier (`server.public_base_url`). A root identifier
/// yields `""`; `https://example.com/tenant` yields `"/tenant"`.
fn authzen_identifier_path(public_base_url: &str) -> String {
    let after_scheme = match public_base_url.find("://") {
        Some(idx) => &public_base_url[idx + 3..],
        None => match public_base_url.find('/') {
            Some(slash) => return public_base_url[slash..].trim_end_matches('/').to_string(),
            None => return String::new(),
        },
    };
    match after_scheme.find('/') {
        Some(slash) => after_scheme[slash..].trim_end_matches('/').to_string(),
        None => String::new(),
    }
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
#[derive(Debug, Clone, Serialize)]
pub struct AuthZenPdpMetadata {
    pub policy_decision_point: String,
    pub access_evaluation_endpoint: String,
    pub access_evaluations_endpoint: String,
    pub search_subject_endpoint: String,
    pub search_resource_endpoint: String,
    pub search_action_endpoint: String,
}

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

/// AuthZEN evaluation request. Unknown JSON fields are ignored per
/// Authorization API 1.0 §10 so future revisions may only augment the contract.
///
/// Top-level `subject`/`action`/`resource`/`context` are the defaults for an
/// Authorization API 1.0 §7 boxcar: each entry of `evaluations` overrides
/// them whole-object, and an absent or empty `evaluations` keeps the §6
/// single-evaluation shape. Boxcar entries stay raw `Value`s at extraction
/// so a malformed item shape is a per-item payload error per §7.2.1, while
/// envelope failures (non-array `evaluations`, over-limit counts) stay
/// request errors.
#[derive(Debug, Clone, Deserialize)]
pub struct AuthZenEvaluationRequest {
    #[serde(default)]
    pub subject: Option<AuthZenEntity>,
    #[serde(default)]
    pub action: Option<AuthZenAction>,
    #[serde(default)]
    pub resource: Option<AuthZenEntity>,
    #[serde(
        default,
        deserialize_with = "qid_core::web::deserialize_preserved_string_map"
    )]
    pub context: HashMap<String, serde_json::Value>,
    #[serde(default)]
    pub evaluations: Option<Vec<serde_json::Value>>,
    #[serde(default)]
    pub options: Option<AuthZenEvaluationsOptions>,
}

/// One evaluation inside an Authorization API 1.0 §7 boxcar. Every present
/// key overrides the corresponding top-level default whole; absent keys
/// inherit it. Unknown fields are ignored per §10.
#[derive(Debug, Clone, Deserialize)]
pub struct AuthZenEvaluationItem {
    #[serde(default)]
    pub subject: Option<AuthZenEntity>,
    #[serde(default)]
    pub action: Option<AuthZenAction>,
    #[serde(default)]
    pub resource: Option<AuthZenEntity>,
    #[serde(
        default,
        deserialize_with = "qid_core::web::deserialize_optional_preserved_string_map"
    )]
    pub context: Option<HashMap<String, serde_json::Value>>,
}

/// Boxcar options. Unknown keys are ignored per §10; an unknown
/// `evaluations_semantic` value is a whole-payload error.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct AuthZenEvaluationsOptions {
    #[serde(default)]
    pub evaluations_semantic: Option<String>,
}

/// AuthZEN subject/resource entity. Unknown fields are ignored per §10.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthZenEntity {
    pub r#type: String,
    pub id: String,
    #[serde(
        default,
        deserialize_with = "qid_core::web::deserialize_preserved_string_map"
    )]
    pub properties: HashMap<String, serde_json::Value>,
}

/// AuthZEN action. Unknown fields are ignored per §10.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthZenAction {
    pub name: String,
    #[serde(
        default,
        deserialize_with = "qid_core::web::deserialize_preserved_string_map"
    )]
    pub properties: HashMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuthZenEvaluationResponse {
    pub decision: bool,
    pub context: AuthZenDecisionContext,
}

/// Boxcar response: one decision per evaluated item, in request order. The
/// top-level single-evaluation `decision` is omitted.
#[derive(Debug, Clone, Serialize)]
pub struct AuthZenEvaluationsResponse {
    pub evaluations: Vec<AuthZenEvaluationResponse>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuthZenDecisionContext {
    pub decision_id: String,
    pub policy_id: String,
    pub reason: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<AuthZenDecisionError>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub matched_rules: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub policy_tags: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub obligations: Vec<AuthZenObligation>,
}

/// Per-evaluation failure detail. Whole-payload failures stay HTTP errors;
/// only per-item failures are reported here.
#[derive(Debug, Clone, Serialize)]
pub struct AuthZenDecisionError {
    pub status: u16,
    pub message: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuthZenObligation {
    pub namespace: String,
    pub version: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "serde_json::Value::is_null")]
    pub parameters: serde_json::Value,
}

pub const PEP_DECISION_REQUEST_SCHEMA_ID: &str = "urn:qid:schema:pep-decision-request:v1";
pub const PEP_DECISION_RESPONSE_SCHEMA_ID: &str = "urn:qid:schema:pep-decision-response:v1";

#[derive(Debug)]
pub struct PepDecisionRequest {
    schema_id: String,
    request_id: Option<String>,
    traceparent: Option<String>,
    proxy: ProxyInfo,
    request: Option<RequestInfo>,
    identity: Option<IdentityInfo>,
    destination: Option<DestinationInfo>,
    risk_score: Option<u64>,
    context: HashMap<String, serde_json::Value>,
    extensions: HashMap<String, serde_json::Value>,
    auth_assertions: Option<PepAuthAssertions>,
    declared_capabilities: HashSet<String>,
    adapter_capabilities: HashSet<String>,
    adapter_realm_id: Option<String>,
    adapter_tenant_id: Option<String>,
}

impl<'de> Deserialize<'de> for PepDecisionRequest {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let wire = WirePepDecisionRequest::deserialize(deserializer)?;
        Self::try_from(wire).map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WirePepDecisionRequest {
    #[serde(default)]
    schema_id: Option<String>,
    #[serde(default)]
    request_id: Option<String>,
    #[serde(default)]
    traceparent: Option<String>,
    #[serde(default)]
    principal: Option<DecisionPrincipal>,
    resource: DecisionResource,
    operation: DecisionOperation,
    pep: DecisionPep,
    #[serde(default)]
    risk: Option<DecisionRisk>,
    #[serde(
        default,
        deserialize_with = "qid_core::web::deserialize_preserved_string_map"
    )]
    context: HashMap<String, serde_json::Value>,
    #[serde(
        default,
        deserialize_with = "qid_core::web::deserialize_preserved_string_map"
    )]
    extensions: HashMap<String, serde_json::Value>,
    #[serde(default)]
    auth_assertions: Option<PepAuthAssertions>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct DecisionPrincipal {
    id: Option<String>,
    groups: Vec<String>,
    roles: Vec<String>,
    entitlements: Vec<String>,
    device_id: Option<String>,
    posture: Vec<String>,
    assurance_level: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DecisionResource {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    host: Option<String>,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    port: Option<u16>,
    #[serde(default)]
    sni: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DecisionOperation {
    name: String,
    #[serde(default)]
    method: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DecisionPep {
    registration: String,
    #[serde(default)]
    capabilities: Vec<DecisionPepCapability>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DecisionPepCapability {
    effect: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DecisionRisk {
    #[serde(default)]
    score: Option<u64>,
    #[serde(default)]
    destination_category: Option<String>,
    #[serde(default)]
    destination_reputation: Option<String>,
    #[serde(default)]
    destination_application: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PepAuthAssertions {
    #[serde(default)]
    realm: Option<String>,
    #[serde(default)]
    audience: Option<String>,
    #[serde(default)]
    capabilities: Vec<String>,
}

impl TryFrom<WirePepDecisionRequest> for PepDecisionRequest {
    type Error = String;

    fn try_from(value: WirePepDecisionRequest) -> Result<Self, Self::Error> {
        let schema_id = value
            .schema_id
            .unwrap_or_else(|| PEP_DECISION_REQUEST_SCHEMA_ID.to_string());
        if schema_id != PEP_DECISION_REQUEST_SCHEMA_ID {
            return Err(format!(
                "unsupported PEP decision request schema_id: {schema_id}"
            ));
        }
        let registration = value.pep.registration.trim();
        if registration.is_empty() {
            return Err("pep.registration must not be empty".to_string());
        }
        let operation_name = value.operation.name.trim();
        if operation_name.is_empty() {
            return Err("operation.name must not be empty".to_string());
        }
        let declared_capabilities = normalize_wire_capabilities(&value.pep.capabilities);
        let principal = value.principal.unwrap_or_default();
        let destination = value.risk.as_ref().and_then(|risk| {
            (risk.destination_category.is_some()
                || risk.destination_reputation.is_some()
                || risk.destination_application.is_some())
            .then(|| DestinationInfo {
                category: risk.destination_category.clone(),
                reputation: risk.destination_reputation.clone(),
                application: risk.destination_application.clone(),
            })
        });

        Ok(Self {
            schema_id,
            request_id: value.request_id.clone(),
            traceparent: value.traceparent,
            proxy: ProxyInfo {
                proxy_name: registration.to_string(),
                action: Some(operation_name.to_ascii_lowercase()),
            },
            request: Some(RequestInfo {
                dst_port: value.resource.port,
                host: value.resource.host.or(value.resource.id),
                sni: value.resource.sni,
                method: value.operation.method,
                path: value.resource.path,
            }),
            identity: Some(IdentityInfo {
                user: principal.id,
                groups: principal.groups,
                roles: principal.roles,
                entitlements: principal.entitlements,
                device_id: principal.device_id,
                posture: principal.posture,
                auth_strength: principal.assurance_level,
            }),
            destination,
            risk_score: value
                .risk
                .and_then(|risk| risk.score)
                .map(|score| score.min(100)),
            context: value.context,
            extensions: value.extensions,
            auth_assertions: value.auth_assertions,
            declared_capabilities,
            adapter_capabilities: HashSet::new(),
            adapter_realm_id: None,
            adapter_tenant_id: None,
        })
    }
}

#[derive(Debug)]
pub struct ProxyInfo {
    proxy_name: String,
    action: Option<String>,
}

#[derive(Debug)]
pub struct RequestInfo {
    dst_port: Option<u16>,
    host: Option<String>,
    sni: Option<String>,
    method: Option<String>,
    path: Option<String>,
}

#[derive(Debug)]
pub struct IdentityInfo {
    user: Option<String>,
    groups: Vec<String>,
    roles: Vec<String>,
    entitlements: Vec<String>,
    device_id: Option<String>,
    posture: Vec<String>,
    auth_strength: Option<String>,
}

#[derive(Debug)]
pub struct DestinationInfo {
    category: Option<String>,
    reputation: Option<String>,
    application: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PepDecisionResponse {
    pub schema_id: String,
    pub decision: String,
    pub decision_id: String,
    pub policy_id: String,
    pub policy_revision: String,
    pub ttl_ms: u64,
    pub cacheable: bool,
    pub decision_scope: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub obligations: Vec<PepDecisionObligation>,
    pub audit: PepDecisionAuditInfo,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub extensions: HashMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PepDecisionObligation {
    pub namespace: String,
    pub version: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "serde_json::Value::is_null")]
    pub parameters: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PepDecisionAuditInfo {
    pub severity: String,
    pub policy_id: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub policy_tags: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub risk_score: Option<u64>,
}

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
        Ok(resp) => Json(resp).into_response(),
        Err(e) => {
            // Only authenticated, opted-in system failures may fail open.
            if let Some(resp) = pep_decision_fail_open(&state, &req, &auth.realm_id, &e) {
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
    let mut matches = Vec::new();
    for realm in &state.config.realms {
        for adapter in realm
            .pep_registrations
            .served()
            .iter()
            .filter(|adapter| adapter.name == req.proxy.proxy_name)
        {
            let audience = adapter
                .audience
                .as_deref()
                .ok_or_else(|| QidError::Config {
                    message: format!(
                        "PEP registration {} must declare audience",
                        req.proxy.proxy_name
                    ),
                })?;
            let Ok(decoded) = state.signer.decode_with_aud(token, audience) else {
                continue;
            };
            let claims = decoded.claims;
            if qid_core::oauth::reject_sender_constrained_bearer_token(&claims).is_err() {
                continue;
            }
            if claims.sub.as_deref() != Some(req.proxy.proxy_name.as_str()) {
                continue;
            }
            if let Some(realm_id) = claims
                .extra
                .get("realm_id")
                .and_then(|value| value.as_str())
                && realm_id != realm.id
            {
                continue;
            }
            validate_pep_registration_token(
                state,
                &claims,
                &adapter.auth,
                &realm.id,
                &adapter.name,
            )?;
            let capabilities = normalize_capabilities(&adapter.capabilities);
            validate_pep_request_binding(req, &realm.id, audience, &capabilities)?;
            if !req
                .declared_capabilities
                .iter()
                .all(|capability| capabilities.contains(capability))
            {
                continue;
            }
            matches.push(AdapterAuthentication {
                capabilities,
                realm_id: realm.id.clone(),
                tenant_id: realm.tenant_id.clone(),
            });
        }
    }
    match matches.len() {
        1 => Ok(matches.remove(0)),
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

async fn authzen_evaluate<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
    JsonObject(req): JsonObject<AuthZenEvaluationRequest>,
) -> impl IntoResponse {
    if let Err(e) = require_authzen_json_content_type(&headers) {
        return qid_http::error_response(e);
    }
    let auth = match authenticate_authzen_adapter(&headers, &state) {
        Ok(auth) => auth,
        Err(e) => return qid_http::error_response(e),
    };
    if req
        .evaluations
        .as_ref()
        .is_some_and(|evaluations| !evaluations.is_empty())
    {
        return match do_authzen_evaluations(&state, &req, &auth).await {
            Ok(resp) => Json(resp).into_response(),
            Err(e) => qid_http::error_response(e),
        };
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
    match do_authzen_evaluate(&state, &req, &auth).await {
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

// ---------------------------------------------------------------------------
// Authorization API 1.0 §8 search.
// ---------------------------------------------------------------------------
//
// Streaming keyset pagination over a sorted candidate universe. Each request
// evaluates only the suffix after the token cursor, in sorted order, until
// the page fills or the per-request scan budget runs out — never the whole
// universe. Responses carry no exact total, which would force full evaluation;
// continuation is positional.

/// Realm users by record ID and email.
pub const AUTHZEN_SEARCH_SUBJECT_TYPE_USER: &str = "user";
/// Realm service accounts by record ID and OAuth client ID.
pub const AUTHZEN_SEARCH_SUBJECT_TYPE_SERVICE_ACCOUNT: &str = "service_account";
/// Canonical resource type whose declared inventory is the realm's configured
/// OAuth resource servers (audiences plus resource indicators), used when
/// `authzen_resource_types` has no entry for it.
pub const AUTHZEN_SEARCH_RESOURCE_TYPE_RESOURCE_SERVER: &str = "resource_server";
// Missing pagination fields are optional; explicit null is not a value.
fn present_page_field<'de, T: Deserialize<'de>, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

/// §8.2.1. Like evaluation, ignore unknown members.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct AuthZenSearchPageRequest {
    #[serde(default, deserialize_with = "present_page_field")]
    pub token: Option<String>,
    #[serde(default, deserialize_with = "present_page_field")]
    pub limit: Option<usize>,
}

/// §8.2.2 page descriptor. There is intentionally no exact `total`:
/// computing one would force evaluating the whole universe on every page
/// request. `count` is the number of results in this page; it may be smaller
/// than the requested limit when the scan budget ran out while candidates
/// remained (a partial page, which §8.2 allows). A non-empty `next_token`
/// resumes after the last evaluated candidate.
#[derive(Debug, Clone, Serialize)]
pub struct AuthZenSearchPage {
    pub next_token: String,
    pub count: usize,
}

/// Authorization API 1.0 §8 subject search request. The searched subject
/// carries its type only: a present `id` is rejected, while a missing `type`
/// fails request-shape validation exactly like evaluation. Every other
/// entity is complete exactly as in evaluation. Unknown fields are ignored
/// per §10.
#[derive(Debug, Clone, Deserialize)]
pub struct AuthZenSubjectSearchRequest {
    #[serde(default)]
    pub subject: Option<AuthZenSubjectQuery>,
    #[serde(default)]
    pub action: Option<AuthZenAction>,
    #[serde(default)]
    pub resource: Option<AuthZenEntity>,
    #[serde(
        default,
        deserialize_with = "qid_core::web::deserialize_preserved_string_map"
    )]
    pub context: HashMap<String, serde_json::Value>,
    #[serde(default, deserialize_with = "present_page_field")]
    pub page: Option<AuthZenSearchPageRequest>,
}

/// Authorization API 1.0 §8 resource search request, mirroring the subject
/// search shape with the searched resource carrying its type only.
#[derive(Debug, Clone, Deserialize)]
pub struct AuthZenResourceSearchRequest {
    #[serde(default)]
    pub subject: Option<AuthZenEntity>,
    #[serde(default)]
    pub action: Option<AuthZenAction>,
    #[serde(default)]
    pub resource: Option<AuthZenResourceQuery>,
    #[serde(
        default,
        deserialize_with = "qid_core::web::deserialize_preserved_string_map"
    )]
    pub context: HashMap<String, serde_json::Value>,
    #[serde(default, deserialize_with = "present_page_field")]
    pub page: Option<AuthZenSearchPageRequest>,
}

/// Authorization API 1.0 §8 action search request: the action is searched, so
/// the field is omitted entirely and a present one is rejected. Subject and
/// resource are complete exactly as in evaluation.
#[derive(Debug, Clone, Deserialize)]
pub struct AuthZenActionSearchRequest {
    #[serde(default)]
    pub subject: Option<AuthZenEntity>,
    #[serde(default)]
    pub action: Option<AuthZenAction>,
    #[serde(default)]
    pub resource: Option<AuthZenEntity>,
    #[serde(
        default,
        deserialize_with = "qid_core::web::deserialize_preserved_string_map"
    )]
    pub context: HashMap<String, serde_json::Value>,
    #[serde(default, deserialize_with = "present_page_field")]
    pub page: Option<AuthZenSearchPageRequest>,
}

/// The searched subject of a §8 subject search: type only, no identifier.
/// `properties` ride along on every candidate evaluation exactly as
/// evaluation consumes them; they filter nothing by themselves.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthZenSubjectQuery {
    pub r#type: String,
    #[serde(default)]
    pub id: Option<String>,
    #[serde(
        default,
        deserialize_with = "qid_core::web::deserialize_preserved_string_map"
    )]
    pub properties: HashMap<String, serde_json::Value>,
}

/// The searched resource of a §8 resource search: type only, no identifier.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthZenResourceQuery {
    pub r#type: String,
    #[serde(default)]
    pub id: Option<String>,
    #[serde(
        default,
        deserialize_with = "qid_core::web::deserialize_preserved_string_map"
    )]
    pub properties: HashMap<String, serde_json::Value>,
}

/// Authorization API 1.0 §8 search response: the permitted members of the
/// searched dimension, with metadata when requested or truncated.
#[derive(Debug, Clone, Serialize)]
pub struct AuthZenSearchResponse<T: Serialize> {
    pub results: Vec<T>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub page: Option<AuthZenSearchPage>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuthZenSubjectSearchResult {
    pub r#type: String,
    pub id: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuthZenResourceSearchResult {
    pub r#type: String,
    pub id: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuthZenActionSearchResult {
    pub name: String,
}

async fn authzen_search_subject<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
    JsonObject(req): JsonObject<AuthZenSubjectSearchRequest>,
) -> impl IntoResponse {
    if let Err(e) = require_authzen_json_content_type(&headers) {
        return qid_http::error_response(e);
    }
    let auth = match authenticate_authzen_adapter(&headers, &state) {
        Ok(auth) => auth,
        Err(e) => return qid_http::error_response(e),
    };
    match do_authzen_search_subject(&state, &req, &auth).await {
        Ok(resp) => Json(resp).into_response(),
        Err(e) => qid_http::error_response(e),
    }
}

async fn authzen_search_resource<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
    JsonObject(req): JsonObject<AuthZenResourceSearchRequest>,
) -> impl IntoResponse {
    if let Err(e) = require_authzen_json_content_type(&headers) {
        return qid_http::error_response(e);
    }
    let auth = match authenticate_authzen_adapter(&headers, &state) {
        Ok(auth) => auth,
        Err(e) => return qid_http::error_response(e),
    };
    match do_authzen_search_resource(&state, &req, &auth).await {
        Ok(resp) => Json(resp).into_response(),
        Err(e) => qid_http::error_response(e),
    }
}

async fn authzen_search_action<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
    JsonObject(req): JsonObject<AuthZenActionSearchRequest>,
) -> impl IntoResponse {
    if let Err(e) = require_authzen_json_content_type(&headers) {
        return qid_http::error_response(e);
    }
    let auth = match authenticate_authzen_adapter(&headers, &state) {
        Ok(auth) => auth,
        Err(e) => return qid_http::error_response(e),
    };
    match do_authzen_search_action(&state, &req, &auth).await {
        Ok(resp) => Json(resp).into_response(),
        Err(e) => qid_http::error_response(e),
    }
}

/// Reject a §8 search whose required entities are absent, with the same
/// missing-entity shape error the single-evaluation endpoint reports.
fn authzen_search_missing(entities: &[(&str, bool)]) -> QidResult<()> {
    let missing: Vec<String> = entities
        .iter()
        .filter(|(_, present)| !present)
        .map(|(name, _)| (*name).to_string())
        .collect();
    if missing.is_empty() {
        return Ok(());
    }
    Err(QidError::BadRequest {
        message: format!(
            "the request body does not match the expected shape: missing {}",
            missing.join(", ")
        ),
    })
}

/// Borrow an entity whose presence the caller just validated. The missing
/// case is unreachable; it surfaces as an internal error, never a 400.
fn search_present<'a, T>(value: Option<&'a T>, entity: &str) -> QidResult<&'a T> {
    value.ok_or_else(|| QidError::Internal {
        message: format!("AuthZEN {entity} validated present but missing"),
    })
}

// Current-thread Tokio tests count IDs returned by storage and policy trials.
#[cfg(test)]
thread_local! {
    static SEARCH_FETCH_COUNT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static SEARCH_EVALUATION_COUNT: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
}

struct SearchPagination {
    requested: bool,
    limit: usize,
    scan_max: usize,
    fingerprint: [u8; 32],
    cursor: Option<String>,
}

impl SearchPagination {
    fn new(
        page: Option<&AuthZenSearchPageRequest>,
        max: usize,
        scan_max: usize,
        auth: &AdapterAuthentication,
        query: impl Serialize,
    ) -> QidResult<Self> {
        let limit = page.and_then(|p| p.limit);
        // Zero cannot advance a continuation with an unchanged limit.
        if limit == Some(0) {
            return Err(QidError::BadRequest {
                message: "AuthZEN page.limit must allow progress".into(),
            });
        }
        let mut capabilities: Vec<_> = auth.capabilities.iter().collect();
        capabilities.sort_unstable();
        let effective_limit = limit.unwrap_or(max).min(max);
        let mut binding = serde_json::json!([
            auth.realm_id,
            auth.tenant_id,
            capabilities,
            query,
            limit,
            effective_limit,
            scan_max
        ]);
        binding.sort_all_objects();
        let fingerprint = qid_core::util::sha256(binding.to_string());
        let cursor = page
            .and_then(|p| p.token.as_ref())
            .map(|token| {
                qid_core::util::base64_url_decode(token)
                    .and_then(|bytes| {
                        String::from_utf8(bytes.strip_prefix(&fingerprint)?.to_vec()).ok()
                    })
                    .filter(|id| !id.is_empty())
                    .ok_or_else(Self::invalid_token)
            })
            .transpose()?;
        Ok(Self {
            requested: page.is_some(),
            limit: effective_limit,
            scan_max,
            fingerprint,
            cursor,
        })
    }

    fn invalid_token() -> QidError {
        QidError::BadRequest {
            message: "AuthZEN page.token is invalid or stale".into(),
        }
    }

    /// Resume offset in the sorted candidate universe: the first candidate
    /// strictly after the cursor, or the start for a first page. The cursor
    /// names a candidate position, not a permit: a denied or since-deleted
    /// candidate resumes positionally without error (searches are non-atomic
    /// per §8.2), so the token needs no membership recheck.
    fn start_index(&self, candidates: &[String]) -> usize {
        match self.cursor.as_deref() {
            None => 0,
            Some(cursor) => candidates.partition_point(|candidate| candidate.as_str() <= cursor),
        }
    }

    /// Close the page. A page descriptor is present when the client asked for
    /// one or when candidates remain for a later page (the §8.2 MAY); a fully
    /// evaluated first page with no continuation omits it. `last_evaluated`
    /// is the cursor the continuation resumes after; it is always `Some`
    /// when `complete` is false.
    fn finish(
        self,
        count: usize,
        last_evaluated: Option<String>,
        complete: bool,
    ) -> QidResult<Option<AuthZenSearchPage>> {
        if !self.requested && complete {
            return Ok(None);
        }
        let next_token = if complete {
            String::new()
        } else {
            let cursor = last_evaluated.ok_or_else(|| QidError::Internal {
                message: "AuthZEN search closed a continued page without a cursor".to_string(),
            })?;
            qid_core::util::base64_url_encode(
                &[self.fingerprint.as_slice(), cursor.as_bytes()].concat(),
            )
        };
        Ok(Some(AuthZenSearchPage { next_token, count }))
    }
}

/// Evaluate sorted `candidates` from `start` in order until the page holds
/// `limit` permits, the per-request `scan_max` evaluation budget runs out, or
/// the universe is exhausted — whichever comes first. Returns the permits in
/// sorted order, the last evaluated candidate (the resume cursor), and whether
/// the universe was exhausted. No separate probe evaluation is needed to
/// decide continuation: the cursor plus the exhaustion flag carry it.
///
/// Cost per request is at most `scan_max` evaluations — and at most `limit`
/// when permits are dense, since evaluation stops as soon as the page fills.
/// Sparse permits can still scan `scan_max` candidates per page; pages advance
/// monotonically because every page resumes strictly after the previously
/// evaluated suffix.
async fn stream_search_permits<F, Fut>(
    candidates: &[String],
    start: usize,
    limit: usize,
    scan_max: usize,
    mut evaluate: F,
) -> QidResult<(Vec<String>, Option<String>, bool)>
where
    F: FnMut(String) -> Fut,
    Fut: std::future::Future<Output = QidResult<bool>>,
{
    let mut permits = Vec::new();
    let mut evaluated = 0usize;
    let mut index = start.min(candidates.len());
    while index < candidates.len() && permits.len() < limit && evaluated < scan_max {
        let candidate = candidates[index].clone();
        #[cfg(test)]
        SEARCH_EVALUATION_COUNT.set(SEARCH_EVALUATION_COUNT.get() + 1);
        if evaluate(candidate.clone()).await? {
            permits.push(candidate);
        }
        evaluated += 1;
        index += 1;
    }
    let last_evaluated = (evaluated > 0).then(|| candidates[index - 1].clone());
    Ok((permits, last_evaluated, index == candidates.len()))
}

async fn do_authzen_search_subject<R: Repository>(
    state: &SharedState<R>,
    req: &AuthZenSubjectSearchRequest,
    auth: &AdapterAuthentication,
) -> QidResult<AuthZenSearchResponse<AuthZenSubjectSearchResult>> {
    authzen_search_missing(&[
        ("subject", req.subject.is_some()),
        ("action", req.action.is_some()),
        ("resource", req.resource.is_some()),
    ])?;
    let query = search_present(req.subject.as_ref(), "subject")?;
    if query.id.is_some() {
        return Err(QidError::BadRequest {
            message: "AuthZEN subject.id must not be present in a subject search".to_string(),
        });
    }
    if query.r#type.trim().is_empty() {
        return Err(QidError::BadRequest {
            message: "AuthZEN subject.type must not be empty".to_string(),
        });
    }
    let action = search_present(req.action.as_ref(), "action")?;
    let resource = search_present(req.resource.as_ref(), "resource")?;
    // Validate the fixed entities once with the same mapping evaluation
    // uses, so a malformed action or resource fails even with no candidates.
    authzen_policy_context(&AuthZenEvaluationRequest {
        subject: Some(AuthZenEntity {
            r#type: query.r#type.clone(),
            id: "authzen-search-probe".to_string(),
            properties: HashMap::new(),
        }),
        action: Some(action.clone()),
        resource: Some(resource.clone()),
        context: req.context.clone(),
        evaluations: None,
        options: None,
    })?;
    let max = state.config.server.paths.authzen_search_max;
    let scan_max = state.config.server.paths.authzen_search_scan_max;
    let pagination = SearchPagination::new(
        req.page.as_ref(),
        max,
        scan_max,
        auth,
        (
            "subject",
            &req.subject,
            &req.action,
            &req.resource,
            &req.context,
        ),
    )?;
    // One extra ID distinguishes exhaustion from a budget cut without a trial.
    let fetch = scan_max.checked_add(1).ok_or_else(|| QidError::Internal {
        message: "AuthZEN scan budget leaves no room for a continuation probe".into(),
    })?;
    let after = pagination.cursor.as_deref();
    // Subject types are qid's own kinds: only `user` and `service_account`
    // name an enumerable inventory, under their canonical type. Any other
    // requested type has no members in qid's subject model, so it returns
    // empty rather than relabeling another kind's identifiers. Each branch
    // is already distinct, so merging the (at most two) branches suffices.
    let mut candidates = Vec::new();
    match query.r#type.as_str() {
        AUTHZEN_SEARCH_SUBJECT_TYPE_USER => {
            let realm = auth.realm_id.clone().into();
            candidates.extend(state.repo.list_user_ids_after(&realm, after, fetch).await?);
            candidates.extend(
                state
                    .repo
                    .list_user_emails_after(&realm, after, fetch)
                    .await?,
            );
        }
        AUTHZEN_SEARCH_SUBJECT_TYPE_SERVICE_ACCOUNT => {
            candidates.extend(
                state
                    .repo
                    .list_service_account_ids_after(&auth.realm_id, after, fetch)
                    .await?,
            );
            candidates.extend(
                state
                    .repo
                    .list_service_account_client_ids_after(&auth.realm_id, after, fetch)
                    .await?,
            );
        }
        _ => {}
    }
    candidates.sort_unstable();
    candidates.dedup();
    candidates.truncate(fetch);
    #[cfg(test)]
    SEARCH_FETCH_COUNT.set(SEARCH_FETCH_COUNT.get() + candidates.len());
    let policy_engine = load_policy_engine(state, &auth.realm_id).await?;
    let engine = &policy_engine;
    let (ids, last_evaluated, complete) = stream_search_permits(
        &candidates,
        0,
        pagination.limit,
        pagination.scan_max,
        |id| {
            let trial = AuthZenEvaluationRequest {
                subject: Some(AuthZenEntity {
                    r#type: query.r#type.clone(),
                    id,
                    properties: query.properties.clone(),
                }),
                action: Some(action.clone()),
                resource: Some(resource.clone()),
                context: req.context.clone(),
                evaluations: None,
                options: None,
            };
            async move { Ok(authzen_permit(engine, &trial).await?.0) }
        },
    )
    .await?;
    let page = pagination.finish(ids.len(), last_evaluated, complete)?;
    let results = ids
        .into_iter()
        .map(|id| AuthZenSubjectSearchResult {
            r#type: query.r#type.clone(),
            id,
        })
        .collect();
    Ok(AuthZenSearchResponse { results, page })
}

async fn do_authzen_search_resource<R: Repository>(
    state: &SharedState<R>,
    req: &AuthZenResourceSearchRequest,
    auth: &AdapterAuthentication,
) -> QidResult<AuthZenSearchResponse<AuthZenResourceSearchResult>> {
    authzen_search_missing(&[
        ("subject", req.subject.is_some()),
        ("action", req.action.is_some()),
        ("resource", req.resource.is_some()),
    ])?;
    let query = search_present(req.resource.as_ref(), "resource")?;
    if query.id.is_some() {
        return Err(QidError::BadRequest {
            message: "AuthZEN resource.id must not be present in a resource search".to_string(),
        });
    }
    if query.r#type.trim().is_empty() {
        return Err(QidError::BadRequest {
            message: "AuthZEN resource.type must not be empty".to_string(),
        });
    }
    let subject = search_present(req.subject.as_ref(), "subject")?;
    let action = search_present(req.action.as_ref(), "action")?;
    // Validate the fixed entities once with the same mapping evaluation
    // uses, so a malformed subject or action fails even with no candidates.
    authzen_policy_context(&AuthZenEvaluationRequest {
        subject: Some(subject.clone()),
        action: Some(action.clone()),
        resource: Some(AuthZenEntity {
            r#type: query.r#type.clone(),
            id: "authzen-search-probe".to_string(),
            properties: HashMap::new(),
        }),
        context: req.context.clone(),
        evaluations: None,
        options: None,
    })?;
    let max = state.config.server.paths.authzen_search_max;
    let scan_max = state.config.server.paths.authzen_search_scan_max;
    let pagination = SearchPagination::new(
        req.page.as_ref(),
        max,
        scan_max,
        auth,
        (
            "resource",
            &req.subject,
            &req.action,
            &req.resource,
            &req.context,
        ),
    )?;
    let candidates = authzen_resource_candidates(&state.config, &auth.realm_id, &query.r#type);
    let start = pagination.start_index(&candidates);
    let policy_engine = load_policy_engine(state, &auth.realm_id).await?;
    let engine = &policy_engine;
    let (ids, last_evaluated, complete) = stream_search_permits(
        &candidates,
        start,
        pagination.limit,
        pagination.scan_max,
        |id| {
            let trial = AuthZenEvaluationRequest {
                subject: Some(subject.clone()),
                action: Some(action.clone()),
                resource: Some(AuthZenEntity {
                    r#type: query.r#type.clone(),
                    id,
                    properties: query.properties.clone(),
                }),
                context: req.context.clone(),
                evaluations: None,
                options: None,
            };
            async move { Ok(authzen_permit(engine, &trial).await?.0) }
        },
    )
    .await?;
    let page = pagination.finish(ids.len(), last_evaluated, complete)?;
    let results = ids
        .into_iter()
        .map(|id| AuthZenResourceSearchResult {
            r#type: query.r#type.clone(),
            id,
        })
        .collect();
    Ok(AuthZenSearchResponse { results, page })
}

async fn do_authzen_search_action<R: Repository>(
    state: &SharedState<R>,
    req: &AuthZenActionSearchRequest,
    auth: &AdapterAuthentication,
) -> QidResult<AuthZenSearchResponse<AuthZenActionSearchResult>> {
    authzen_search_missing(&[
        ("subject", req.subject.is_some()),
        ("resource", req.resource.is_some()),
    ])?;
    if req.action.is_some() {
        return Err(QidError::BadRequest {
            message: "AuthZEN action must not be present in an action search".to_string(),
        });
    }
    let subject = search_present(req.subject.as_ref(), "subject")?;
    let resource = search_present(req.resource.as_ref(), "resource")?;
    // Validate the fixed entities once with the same mapping evaluation
    // uses, so a malformed subject or resource fails even with no candidates.
    authzen_policy_context(&AuthZenEvaluationRequest {
        subject: Some(subject.clone()),
        action: Some(AuthZenAction {
            name: "authzen-search-probe".to_string(),
            properties: HashMap::new(),
        }),
        resource: Some(resource.clone()),
        context: req.context.clone(),
        evaluations: None,
        options: None,
    })?;
    let max = state.config.server.paths.authzen_search_max;
    let scan_max = state.config.server.paths.authzen_search_scan_max;
    let pagination = SearchPagination::new(
        req.page.as_ref(),
        max,
        scan_max,
        auth,
        (
            "action",
            &req.subject,
            &req.action,
            &req.resource,
            &req.context,
        ),
    )?;
    let candidates = authzen_action_candidates(state, &auth.realm_id).await?;
    let start = pagination.start_index(&candidates);
    let policy_engine = load_policy_engine(state, &auth.realm_id).await?;
    let engine = &policy_engine;
    let (names, last_evaluated, complete) = stream_search_permits(
        &candidates,
        start,
        pagination.limit,
        pagination.scan_max,
        |name| {
            let trial = AuthZenEvaluationRequest {
                subject: Some(subject.clone()),
                action: Some(AuthZenAction {
                    name,
                    properties: HashMap::new(),
                }),
                resource: Some(resource.clone()),
                context: req.context.clone(),
                evaluations: None,
                options: None,
            };
            async move { Ok(authzen_permit(engine, &trial).await?.0) }
        },
    )
    .await?;
    let page = pagination.finish(names.len(), last_evaluated, complete)?;
    let results = names
        .into_iter()
        .map(|name| AuthZenActionSearchResult { name })
        .collect();
    Ok(AuthZenSearchResponse { results, page })
}

/// Resource universe for §8 resource search: the identifiers declared under
/// the requested type in the realm's `protocols.oauth.authzen_resource_types`
/// mapping, sorted and deduplicated. A requested type with no mapping entry
/// enumerates empty rather than relabeling another type's identifiers, with
/// one canonical exception: unmapped `resource_server` falls back to the
/// realm's configured OAuth resource servers (audiences plus resource
/// indicators), the inventory existing deployments already have before any
/// mapping is declared. An explicit `resource_server` mapping entry wins.
fn authzen_resource_candidates(
    config: &QidConfig,
    realm_id: &str,
    requested_type: &str,
) -> Vec<String> {
    let mut candidates = Vec::new();
    if let Some(realm) = config.realms.iter().find(|realm| realm.id == realm_id) {
        if let Some(identifiers) = realm
            .protocols
            .oauth
            .authzen_resource_types
            .get(requested_type)
        {
            candidates.extend(identifiers.iter().cloned());
        } else if requested_type == AUTHZEN_SEARCH_RESOURCE_TYPE_RESOURCE_SERVER {
            for server in &realm.protocols.oauth.resource_servers {
                candidates.push(server.audience.clone());
                candidates.extend(server.resources.iter().cloned());
            }
        }
    }
    candidates.sort();
    candidates.dedup();
    candidates
}

/// Action universe for §8 action search: the distinct concrete action names
/// in the realm's active policy bundle, sorted. Without
/// a bundle there is nothing to enumerate, so the universe is empty. Every
/// candidate is verified through the shared evaluation core, so each
/// returned name genuinely permits for the given subject and resource.
async fn authzen_action_candidates<R: Repository>(
    state: &SharedState<R>,
    realm_id: &str,
) -> QidResult<Vec<String>> {
    let active = state
        .repo
        .get_active_policy_bundle(&realm_id.to_string().into())
        .await?;
    let Some(bundle) = active else {
        return Ok(Vec::new());
    };
    let policy: qid_policy::PolicyBundle = serde_json::from_value(bundle.compiled_json.clone())
        .map_err(|e| QidError::Config {
            message: format!("invalid policy bundle: {e}"),
        })?;
    Ok(policy.named_actions())
}

fn authenticate_authzen_adapter<R: Repository>(
    headers: &HeaderMap,
    state: &SharedState<R>,
) -> QidResult<AdapterAuthentication> {
    let token = bearer_token(headers).ok_or_else(|| QidError::Unauthorized {
        message: "AuthZEN adapter authentication token is required".to_string(),
    })?;
    let mut matches = Vec::new();
    for realm in &state.config.realms {
        for adapter in realm.pep_registrations.served() {
            let capabilities = normalize_capabilities(&adapter.capabilities);
            if !capabilities.contains("authzen") {
                continue;
            }
            let Some(audience) = adapter.audience.as_deref() else {
                continue;
            };
            let Ok(decoded) = state.signer.decode_with_aud(token, audience) else {
                continue;
            };
            let claims = decoded.claims;
            if qid_core::oauth::reject_sender_constrained_bearer_token(&claims).is_err() {
                continue;
            }
            if claims.sub.as_deref() != Some(adapter.name.as_str()) {
                continue;
            }
            if let Some(realm_id) = claims
                .extra
                .get("realm_id")
                .and_then(|value| value.as_str())
                && realm_id != realm.id
            {
                continue;
            }
            if validate_pep_registration_token(
                state,
                &claims,
                &adapter.auth,
                &realm.id,
                &adapter.name,
            )
            .is_err()
            {
                continue;
            }
            matches.push(AdapterAuthentication {
                capabilities,
                realm_id: realm.id.clone(),
                tenant_id: realm.tenant_id.clone(),
            });
        }
    }
    match matches.len() {
        1 => Ok(matches.remove(0)),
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
    if let Some(ref digest) = cache_key_digest
        && let Some(cached_json) = state.decision_cache_get(digest)
    {
        let cached: PepDecisionResponse =
            serde_json::from_value(cached_json).map_err(|e| QidError::Internal {
                message: format!("failed to deserialize cached pep_decision decision: {e}"),
            })?;
        metrics::counter!("qid_proxy_pep_decision_cache_hits_total").increment(1);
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

    let identity = req.identity.as_ref();
    let risk = pep_decision_risk_advisory(req);
    let ctx = PolicyContext {
        subject_id: identity.and_then(|i| i.user.clone()),
        groups: identity.map(|i| i.groups.clone()).unwrap_or_default(),
        roles: identity.map(|i| i.roles.clone()).unwrap_or_default(),
        entitlements: identity.map(|i| i.entitlements.clone()).unwrap_or_default(),
        device_id: identity.and_then(|i| i.device_id.clone()),
        posture: identity.map(|i| i.posture.clone()).unwrap_or_default(),
        acr: identity.and_then(|i| i.auth_strength.clone()),
        auth_age_seconds: None,
        risk_score: Some(req.risk_score.unwrap_or(risk.score)),
        resource_host: req.request.as_ref().and_then(|r| r.host.clone()),
        resource_action: req.proxy.action.clone(),
        pep_registration: Some(req.proxy.proxy_name.clone()),
    };

    let details = policy_engine.decide(&ctx).await;
    let decision_kind = details.decision.clone();

    for t in &details.trace {
        tracing::debug!(target: "policy", "{t}");
    }

    let decision = pep_decision_wire_decision(&decision_kind);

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
