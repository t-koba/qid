use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;

use qid_core::config::DecisionCacheClass;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    Allow,
    #[default]
    Deny,
    StepUp,
    ConsentRequired,
    LocalResponse,
    ApprovalRequired,
    Quarantine,
    AuditOnly,
    /// AuthZEN §4: a decision that depends on additional runtime information
    /// supplied by the PEP. The `obligations` field on `DecisionDetails`
    /// carries the typed shape of the required input.
    Conditional,
}

impl Decision {
    /// Snake-case name matching the serialized form (`allow`, `step_up`, …).
    pub fn as_str(&self) -> &'static str {
        match self {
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

    /// A positive decision is a stable or held outcome (allow, audit-only,
    /// quarantine), not a grant. Quarantine is still a wire `deny` with a
    /// 403 local response; the registration or product default sets the TTL.
    pub fn cache_class(&self) -> DecisionCacheClass {
        match self {
            Decision::Allow | Decision::AuditOnly | Decision::Quarantine => {
                DecisionCacheClass::Positive
            }
            Decision::Deny
            | Decision::StepUp
            | Decision::ConsentRequired
            | Decision::LocalResponse
            | Decision::ApprovalRequired
            | Decision::Conditional => DecisionCacheClass::Negative,
        }
    }

    /// Parse a snake-case decision name; `None` for unknown values so
    /// configuration surfaces reject them instead of ignoring them.
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "allow" => Some(Decision::Allow),
            "deny" => Some(Decision::Deny),
            "step_up" => Some(Decision::StepUp),
            "consent_required" => Some(Decision::ConsentRequired),
            "local_response" => Some(Decision::LocalResponse),
            "approval_required" => Some(Decision::ApprovalRequired),
            "quarantine" => Some(Decision::Quarantine),
            "audit_only" => Some(Decision::AuditOnly),
            "conditional" => Some(Decision::Conditional),
            _ => None,
        }
    }
}

/// AuthZEN §7.1 typed obligation. Each obligation carries a namespace and
/// version, an opaque name, and a JSON payload that the PEP knows how to
/// interpret. INTEROP §3 forbids using bare string obligations because
/// the PEP cannot negotiate the shape of the requested input.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TypedObligation {
    pub namespace: String,
    pub version: String,
    pub name: String,
    #[serde(default)]
    pub capability: Option<String>,
    #[serde(default)]
    pub payload: Value,
}

/// AuthZEN §7.1 typed decision context extension. Lets the PDP return
/// structured per-decision context such as `evaluator`, `reason_admin`,
/// or a custom capability hint without flattening the response to
/// untyped strings.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct DecisionContextExtension {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evaluator: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason_admin: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason_user: Option<String>,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub extra: HashMap<String, Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DecisionDetails {
    pub decision: Decision,
    pub policy_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rate_limit_profile: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub policy_tags: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inject_headers: Option<HashMap<String, String>>,
    #[serde(default, skip_serializing_if = "PepPolicyActions::is_empty")]
    pub pep: PepPolicyActions,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub matched_rules: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub trace: Vec<String>,
    /// AuthZEN §7.1 typed obligations. INTEROP §3 mandates namespace and
    /// version metadata on every obligation so the PEP can negotiate
    /// compatibility.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub obligations: Vec<TypedObligation>,
    /// AuthZEN §7.1 typed decision-context extension. Free-form, but
    /// preserves the well-known `evaluator` and `reason_*` fields as
    /// first-class JSON.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<DecisionContextExtension>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PepPolicyActions {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub override_upstream: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timeout_override_ms: Option<u64>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub mirror_upstreams: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub force_inspect: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub force_tunnel: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache_bypass: Option<bool>,
}

impl PepPolicyActions {
    pub fn is_empty(&self) -> bool {
        self.override_upstream.is_none()
            && self.timeout_override_ms.is_none()
            && self.mirror_upstreams.is_empty()
            && self.force_inspect.is_none()
            && self.force_tunnel.is_none()
            && self.cache_bypass.is_none()
    }
}
