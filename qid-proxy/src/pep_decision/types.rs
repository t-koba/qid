//! Wire types for AuthZEN and PEP decision requests and responses.

use super::pep::normalize_wire_capabilities;
use super::*;

#[derive(Debug, Clone, Serialize)]
pub struct AuthZenPdpMetadata {
    pub policy_decision_point: String,
    pub access_evaluation_endpoint: String,
    pub access_evaluations_endpoint: String,
    pub search_subject_endpoint: String,
    pub search_resource_endpoint: String,
    pub search_action_endpoint: String,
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
    pub(super) schema_id: String,
    pub(super) request_id: Option<String>,
    pub(super) traceparent: Option<String>,
    pub(super) proxy: ProxyInfo,
    pub(super) request: Option<RequestInfo>,
    pub(super) identity: Option<IdentityInfo>,
    pub(super) destination: Option<DestinationInfo>,
    pub(super) risk_score: Option<u64>,
    pub(super) context: HashMap<String, serde_json::Value>,
    pub(super) extensions: HashMap<String, serde_json::Value>,
    pub(super) auth_assertions: Option<PepAuthAssertions>,
    pub(super) declared_capabilities: HashSet<String>,
    pub(super) adapter_capabilities: HashSet<String>,
    pub(super) adapter_realm_id: Option<String>,
    pub(super) adapter_tenant_id: Option<String>,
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
    pub(super) schema_id: Option<String>,
    #[serde(default)]
    pub(super) request_id: Option<String>,
    #[serde(default)]
    pub(super) traceparent: Option<String>,
    #[serde(default)]
    pub(super) principal: Option<DecisionPrincipal>,
    pub(super) resource: DecisionResource,
    pub(super) operation: DecisionOperation,
    pub(super) pep: DecisionPep,
    #[serde(default)]
    pub(super) risk: Option<DecisionRisk>,
    #[serde(
        default,
        deserialize_with = "qid_core::web::deserialize_preserved_string_map"
    )]
    pub(super) context: HashMap<String, serde_json::Value>,
    #[serde(
        default,
        deserialize_with = "qid_core::web::deserialize_preserved_string_map"
    )]
    pub(super) extensions: HashMap<String, serde_json::Value>,
    #[serde(default)]
    pub(super) auth_assertions: Option<PepAuthAssertions>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct DecisionPrincipal {
    pub(super) id: Option<String>,
    pub(super) groups: Vec<String>,
    pub(super) roles: Vec<String>,
    pub(super) entitlements: Vec<String>,
    pub(super) device_id: Option<String>,
    pub(super) posture: Vec<String>,
    pub(super) assurance_level: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DecisionResource {
    #[serde(default)]
    pub(super) id: Option<String>,
    #[serde(default)]
    pub(super) host: Option<String>,
    #[serde(default)]
    pub(super) path: Option<String>,
    #[serde(default)]
    pub(super) port: Option<u16>,
    #[serde(default)]
    pub(super) sni: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DecisionOperation {
    pub(super) name: String,
    #[serde(default)]
    pub(super) method: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DecisionPep {
    pub(super) registration: String,
    #[serde(default)]
    pub(super) capabilities: Vec<DecisionPepCapability>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DecisionPepCapability {
    pub(super) effect: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DecisionRisk {
    #[serde(default)]
    pub(super) score: Option<u64>,
    #[serde(default)]
    pub(super) destination_category: Option<String>,
    #[serde(default)]
    pub(super) destination_reputation: Option<String>,
    #[serde(default)]
    pub(super) destination_application: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PepAuthAssertions {
    #[serde(default)]
    pub(super) realm: Option<String>,
    #[serde(default)]
    pub(super) audience: Option<String>,
    #[serde(default)]
    pub(super) capabilities: Vec<String>,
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
        let identity = value.principal.and_then(|principal| {
            let present = principal.id.is_some()
                || !principal.groups.is_empty()
                || !principal.roles.is_empty()
                || !principal.entitlements.is_empty()
                || principal.device_id.is_some()
                || !principal.posture.is_empty()
                || principal.assurance_level.is_some();
            present.then_some(IdentityInfo {
                user: principal.id,
                groups: principal.groups,
                roles: principal.roles,
                entitlements: principal.entitlements,
                device_id: principal.device_id,
                posture: principal.posture,
                auth_strength: principal.assurance_level,
            })
        });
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
            identity,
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
    pub(super) proxy_name: String,
    pub(super) action: Option<String>,
}

#[derive(Debug)]
pub struct RequestInfo {
    pub(super) dst_port: Option<u16>,
    pub(super) host: Option<String>,
    pub(super) sni: Option<String>,
    pub(super) method: Option<String>,
    pub(super) path: Option<String>,
}

#[derive(Debug)]
pub struct IdentityInfo {
    pub(super) user: Option<String>,
    pub(super) groups: Vec<String>,
    pub(super) roles: Vec<String>,
    pub(super) entitlements: Vec<String>,
    pub(super) device_id: Option<String>,
    pub(super) posture: Vec<String>,
    pub(super) auth_strength: Option<String>,
}

#[derive(Debug)]
pub struct DestinationInfo {
    pub(super) category: Option<String>,
    pub(super) reputation: Option<String>,
    pub(super) application: Option<String>,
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
