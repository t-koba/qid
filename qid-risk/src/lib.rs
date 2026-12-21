//! Adaptive risk scoring.
#![forbid(unsafe_code)]

use axum::{
    Json, Router,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    routing::post,
};
use qid_core::web::JsonObject;
use qid_core::{
    error::{QidError, QidResult},
    models::AuditEvent,
    oauth::bearer_token,
    state::SharedState,
};
use qid_storage::prelude::*;
use serde::{Deserialize, Serialize};
use std::sync::{Arc, Mutex};

pub fn risk_routes<R: Repository>() -> Router<Arc<SharedState<R>>> {
    Router::new().route("/risk/v1/evaluate", post(evaluate))
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RiskOutcome {
    Allow,
    StepUp,
    Deny,
    Quarantine,
    ForceInspect,
    ForceTunnel,
    RateLimit,
    AuditHigh,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DeviceTrustState {
    Managed,
    Registered,
    Unknown,
    Unmanaged,
    Compromised,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DestinationReputation {
    KnownGood,
    Unknown,
    Suspicious,
    Malicious,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct GeoPoint {
    pub latitude: f64,
    pub longitude: f64,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct LoginSignal {
    pub epoch_seconds: u64,
    #[serde(default)]
    pub location: Option<GeoPoint>,
    #[serde(default)]
    pub ip: Option<String>,
    #[serde(default)]
    pub asn: Option<u32>,
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct PepSignal {
    #[serde(default)]
    pub edge_name: Option<String>,
    #[serde(default)]
    pub route: Option<String>,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub sni: Option<String>,
    #[serde(default)]
    pub method: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub destination_category: Option<String>,
    #[serde(default)]
    pub destination_reputation: Option<DestinationReputation>,
    #[serde(default)]
    pub application: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct DevicePostureSignal {
    #[serde(default)]
    pub managed: bool,
    #[serde(default)]
    pub encrypted: bool,
    #[serde(default)]
    pub edr: bool,
    #[serde(default)]
    pub os_outdated: bool,
    #[serde(default)]
    pub jailbreak_or_root: bool,
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct TenantPolicySignal {
    #[serde(default)]
    pub current_country: Option<String>,
    #[serde(default)]
    pub allowed_countries: Vec<String>,
    #[serde(default)]
    pub network_allowed: Option<bool>,
    #[serde(default)]
    pub working_hours_allowed: Option<bool>,
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct TokenSignal {
    #[serde(default)]
    pub sender_constrained: bool,
    #[serde(default)]
    pub token_age_seconds: Option<u64>,
    #[serde(default)]
    pub auth_time_age_seconds: Option<u64>,
    #[serde(default)]
    pub acr: Option<String>,
    #[serde(default)]
    pub amr: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct RiskInput {
    #[serde(default)]
    pub realm_id: Option<String>,
    #[serde(default)]
    pub subject: Option<String>,
    #[serde(default)]
    pub previous_login: Option<LoginSignal>,
    #[serde(default)]
    pub current_login: Option<LoginSignal>,
    #[serde(default = "default_device_trust_state")]
    pub device_trust: DeviceTrustState,
    #[serde(default)]
    pub high_risk_asn: bool,
    #[serde(default)]
    pub anonymous_network: bool,
    #[serde(default = "default_destination_reputation")]
    pub destination_reputation: DestinationReputation,
    #[serde(default)]
    pub phishing_resistant_mfa_satisfied: bool,
    #[serde(default)]
    pub step_up_succeeded: bool,
    #[serde(default)]
    pub new_device: bool,
    #[serde(default)]
    pub impossible_travel: bool,
    #[serde(default)]
    pub unmanaged_device: bool,
    #[serde(default)]
    pub malicious_destination: bool,
    #[serde(default)]
    pub pep: Option<PepSignal>,
    #[serde(default)]
    pub device_posture: Option<DevicePostureSignal>,
    #[serde(default)]
    pub tenant_policy: Option<TenantPolicySignal>,
    #[serde(default)]
    pub token: Option<TokenSignal>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
pub struct RiskEvaluation {
    pub score: u64,
    pub labels: Vec<String>,
    pub outcome: RiskOutcome,
    pub required_acr: Option<String>,
    pub required_amr: Vec<String>,
    pub pep_force_inspect: bool,
    pub pep_force_tunnel: bool,
    pub rate_limit_profile: Option<String>,
    pub audit_level: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RiskEventRecord {
    pub realm_id: String,
    pub eval_id: String,
    pub score: u64,
    pub labels: Vec<String>,
    pub outcome: RiskOutcome,
    pub subject: Option<String>,
    pub created_at: u64,
}

static RISK_EVENTS: std::sync::LazyLock<
    Mutex<qid_core::event::RealmBoundedHistory<RiskEventRecord>>,
> = std::sync::LazyLock::new(|| Mutex::new(qid_core::event::RealmBoundedHistory::new(1000)));

/// Record a risk evaluation for later viewing.
pub fn record_risk_event(record: RiskEventRecord) {
    let Ok(mut events) = RISK_EVENTS.lock() else {
        return;
    };
    let realm_id = record.realm_id.clone();
    events.push(&realm_id, record);
}

/// Get recorded risk events for one realm (for admin API).
pub fn risk_events(realm_id: &str) -> Vec<RiskEventRecord> {
    RISK_EVENTS
        .lock()
        .map(|events| events.get(realm_id))
        .unwrap_or_default()
}

async fn evaluate<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
    JsonObject(input): JsonObject<RiskInput>,
) -> impl IntoResponse {
    let adapter = match authenticate_risk_adapter(&headers, &state) {
        Ok(adapter) => adapter,
        Err(error) => return unauthorized_response(error),
    };
    let audit_realm_id = match input.realm_id.as_deref() {
        Some(realm_id) if realm_id != adapter.realm_id => {
            return unauthorized_response(QidError::Unauthorized {
                message: "risk evaluation realm does not match adapter realm".to_string(),
            });
        }
        Some(realm_id) => realm_id.to_string(),
        None => adapter.realm_id,
    };
    let evaluation = evaluate_risk(&input);
    let eval_id = ulid::Ulid::new().to_string();
    let now = qid_core::util::now_seconds();
    let record = RiskEventRecord {
        realm_id: audit_realm_id.clone(),
        eval_id: eval_id.clone(),
        score: evaluation.score,
        labels: evaluation.labels.clone(),
        outcome: evaluation.outcome.clone(),
        subject: input.subject.clone(),
        created_at: now,
    };
    record_risk_event(record);
    // Persist risk event as an audit event for durability.
    if let Err(err) = state
        .repo
        .append_audit_event(&AuditEvent {
            id: format!("risk_{eval_id}"),
            realm_id: Some(audit_realm_id),
            actor: input.subject.clone().unwrap_or_default(),
            action: "risk.evaluate".to_string(),
            target_type: "risk_event".to_string(),
            target_id: eval_id.clone(),
            reason: format!(
                "score={},outcome={:?}",
                evaluation.score, evaluation.outcome
            ),
            metadata_json: serde_json::json!({
                "score": evaluation.score,
                "labels": evaluation.labels,
                "outcome": format!("{:?}", evaluation.outcome),
                "subject": input.subject,
            }),
            created_at: now,
            previous_hash: None,
            event_hash: None,
        })
        .await
    {
        tracing::warn!("failed to persist risk evaluation audit event: {err}");
    }
    Json(evaluation).into_response()
}

#[derive(Debug)]
struct RiskAdapterAuthentication {
    realm_id: String,
}

fn authenticate_risk_adapter<R: Repository>(
    headers: &HeaderMap,
    state: &SharedState<R>,
) -> QidResult<RiskAdapterAuthentication> {
    let token = bearer_token(headers)?.ok_or_else(|| QidError::Unauthorized {
        message: "risk evaluation adapter token is required".to_string(),
    })?;
    let (matches, last_rejection) = qid_core::oauth::match_pep_adapter_token(
        token,
        state.signer.as_ref(),
        &state.config.realms,
        |_, _| true,
        None,
        |_| Ok(true),
    )?;
    let last_error = match last_rejection {
        Some(qid_core::oauth::PepAdapterRejection::InvalidToken) => {
            Some("invalid risk evaluation adapter token".to_string())
        }
        Some(qid_core::oauth::PepAdapterRejection::SubjectMismatch) => {
            Some("risk evaluation adapter token subject mismatch".to_string())
        }
        Some(qid_core::oauth::PepAdapterRejection::RealmMismatch) => {
            Some("risk evaluation adapter realm mismatch".to_string())
        }
        None => None,
    };
    let mut matches: Vec<RiskAdapterAuthentication> = matches
        .iter()
        .map(|matched| RiskAdapterAuthentication {
            realm_id: matched.realm.id.clone(),
        })
        .collect();
    match matches.len() {
        0 => Err(QidError::Unauthorized {
            message: last_error.unwrap_or_else(|| "unknown risk evaluation adapter".to_string()),
        }),
        1 => Ok(matches.remove(0)),
        _ => Err(QidError::Config {
            message: "risk evaluation adapter authentication is ambiguous across realms"
                .to_string(),
        }),
    }
}

fn unauthorized_response(error: QidError) -> axum::response::Response {
    (
        StatusCode::UNAUTHORIZED,
        Json(serde_json::json!({ "error": error.message() })),
    )
        .into_response()
}

pub fn evaluate_risk(input: &RiskInput) -> RiskEvaluation {
    let mut score = 10_u64;
    let mut labels = vec!["baseline".to_string()];

    apply_login_anomalies(input, &mut score, &mut labels);
    apply_device_trust(input, &mut score, &mut labels);
    apply_unmanaged_device(input, &mut score, &mut labels);
    apply_network_signals(input, &mut score, &mut labels);
    apply_destination_reputation(input, &mut score, &mut labels);

    let pep_destination_reputation = effective_destination_reputation(input);
    apply_pep_signals(input, &mut score, &mut labels);

    apply_malicious_destination(input, &mut score, &mut labels);
    apply_device_posture(input, &mut score, &mut labels);
    apply_tenant_policy(input, &mut score, &mut labels);
    apply_token_signals(input, &mut score, &mut labels);
    apply_mfa_signals(input, &mut score, &mut labels);

    score = score.min(100);

    let outcome = select_outcome(input, score, pep_destination_reputation);
    let (required_acr, required_amr) = required_authentication(&outcome, &mut labels);

    build_evaluation(score, labels, outcome, required_acr, required_amr)
}

fn apply_login_anomalies(input: &RiskInput, score: &mut u64, labels: &mut Vec<String>) {
    if input.new_device {
        *score += 20;
        labels.push("new-device".to_string());
    }
    if input.impossible_travel || detects_impossible_travel(input) {
        *score += 40;
        labels.push("impossible-travel".to_string());
    }
}

fn apply_device_trust(input: &RiskInput, score: &mut u64, labels: &mut Vec<String>) {
    match input.device_trust {
        DeviceTrustState::Managed => {
            labels.push("managed-device".to_string());
        }
        DeviceTrustState::Registered => {
            *score += 5;
            labels.push("registered-device".to_string());
        }
        DeviceTrustState::Unknown => {
            *score += 15;
            labels.push("unknown-device".to_string());
        }
        DeviceTrustState::Unmanaged => {
            *score += 25;
            labels.push("unmanaged-device".to_string());
        }
        DeviceTrustState::Compromised => {
            *score += 90;
            labels.push("compromised-device".to_string());
        }
    }
}

fn apply_unmanaged_device(input: &RiskInput, score: &mut u64, labels: &mut Vec<String>) {
    if input.unmanaged_device {
        *score += 25;
        labels.push("unmanaged-device".to_string());
    }
}

fn apply_network_signals(input: &RiskInput, score: &mut u64, labels: &mut Vec<String>) {
    if input.high_risk_asn {
        *score += 25;
        labels.push("high-risk-asn".to_string());
    }
    if input.anonymous_network {
        *score += 30;
        labels.push("anonymous-network".to_string());
    }
}

fn apply_destination_reputation(input: &RiskInput, score: &mut u64, labels: &mut Vec<String>) {
    match input.destination_reputation {
        DestinationReputation::KnownGood => {
            labels.push("known-good-destination".to_string());
        }
        DestinationReputation::Unknown => {
            *score += 10;
            labels.push("unknown-destination".to_string());
        }
        DestinationReputation::Suspicious => {
            *score += 35;
            labels.push("suspicious-destination".to_string());
        }
        DestinationReputation::Malicious => {
            *score += 80;
            labels.push("malicious-destination".to_string());
        }
    }
}

fn effective_destination_reputation(input: &RiskInput) -> &DestinationReputation {
    input
        .pep
        .as_ref()
        .and_then(|pep| pep.destination_reputation.as_ref())
        .unwrap_or(&input.destination_reputation)
}

fn apply_pep_signals(input: &RiskInput, score: &mut u64, labels: &mut Vec<String>) {
    if let Some(pep) = &input.pep {
        apply_pep_metadata(pep, labels);
        apply_pep_category(pep, score, labels);
        apply_pep_reputation(input, pep, score, labels);
    }
}

fn apply_pep_metadata(pep: &PepSignal, labels: &mut Vec<String>) {
    if let Some(edge_name) = &pep.edge_name {
        labels.push(format!("pep-edge:{edge_name}"));
    }
    if let Some(route) = &pep.route {
        labels.push(format!("pep-route:{route}"));
    }
}

fn apply_pep_category(pep: &PepSignal, score: &mut u64, labels: &mut Vec<String>) {
    if let Some(category) = &pep.destination_category {
        labels.push(format!("pep-destination-category:{category}"));
        match category.as_str() {
            "malware" | "phishing" | "command-and-control" => {
                *score += 90;
                labels.push("pep-malicious-category".to_string());
            }
            "privacy" | "health" | "banking" => {
                *score += 5;
                labels.push("pep-sensitive-category".to_string());
            }
            "newly-registered-domain" | "unknown" => {
                *score += 20;
                labels.push("pep-unknown-category".to_string());
            }
            _ => {}
        }
    }
}

fn apply_pep_reputation(
    input: &RiskInput,
    pep: &PepSignal,
    score: &mut u64,
    labels: &mut Vec<String>,
) {
    if let Some(pep_reputation) = pep.destination_reputation.as_ref() {
        let additional = *pep_reputation != input.destination_reputation;
        match pep_reputation {
            DestinationReputation::KnownGood => {}
            DestinationReputation::Unknown => {
                if additional {
                    *score += 10;
                }
                labels.push("pep-unknown-destination".to_string());
            }
            DestinationReputation::Suspicious => {
                if additional {
                    *score += 35;
                }
                labels.push("pep-suspicious-destination".to_string());
            }
            DestinationReputation::Malicious => {
                if additional {
                    *score += 80;
                }
                labels.push("pep-malicious-destination".to_string());
            }
        }
    }
}

fn apply_malicious_destination(input: &RiskInput, score: &mut u64, labels: &mut Vec<String>) {
    if input.malicious_destination {
        *score += 80;
        labels.push("malicious-destination".to_string());
    };
}

fn apply_device_posture(input: &RiskInput, score: &mut u64, labels: &mut Vec<String>) {
    if let Some(posture) = &input.device_posture {
        if posture.managed {
            labels.push("posture-managed".to_string());
        }
        if !posture.encrypted {
            *score += 15;
            labels.push("posture-unencrypted".to_string());
        }
        if !posture.edr {
            *score += 10;
            labels.push("posture-no-edr".to_string());
        }
        if posture.os_outdated {
            *score += 15;
            labels.push("posture-outdated-os".to_string());
        }
        if posture.jailbreak_or_root {
            *score += 90;
            labels.push("posture-jailbreak-or-root".to_string());
        }
    }
}

fn apply_tenant_policy(input: &RiskInput, score: &mut u64, labels: &mut Vec<String>) {
    if let Some(policy) = &input.tenant_policy {
        if let (Some(country), false) = (
            policy.current_country.as_ref(),
            policy.allowed_countries.is_empty(),
        ) {
            labels.push(format!("country:{country}"));
        }
        if let Some(country) = &policy.current_country
            && !policy.allowed_countries.is_empty()
            && !policy.allowed_countries.contains(country)
        {
            *score += 40;
            labels.push("country-not-allowed".to_string());
        }
        if policy.network_allowed == Some(false) {
            *score += 45;
            labels.push("network-not-allowed".to_string());
        }
        if policy.working_hours_allowed == Some(false) {
            *score += 15;
            labels.push("outside-working-hours".to_string());
        }
    }
}

fn apply_token_signals(input: &RiskInput, score: &mut u64, labels: &mut Vec<String>) {
    if let Some(token) = &input.token {
        if token.sender_constrained {
            *score = score.saturating_sub(10);
            labels.push("sender-constrained-token".to_string());
        } else {
            *score += 15;
            labels.push("bearer-token".to_string());
        }
        if token.token_age_seconds.is_some_and(|age| age > 3600) {
            *score += 10;
            labels.push("old-token".to_string());
        }
        if token.auth_time_age_seconds.is_some_and(|age| age > 900) {
            *score += 15;
            labels.push("stale-auth-time".to_string());
        }
        if token.acr.as_deref().is_some_and(|acr| acr == "phr")
            || token
                .amr
                .iter()
                .any(|amr| amr == "webauthn" || amr == "hwk")
        {
            *score = score.saturating_sub(10);
            labels.push("strong-token-auth".to_string());
        }
    }
}

fn apply_mfa_signals(input: &RiskInput, score: &mut u64, labels: &mut Vec<String>) {
    if input.phishing_resistant_mfa_satisfied {
        *score = score.saturating_sub(20);
        labels.push("phishing-resistant-mfa".to_string());
    } else if input.step_up_succeeded {
        *score = score.saturating_sub(10);
        labels.push("step-up-succeeded".to_string());
    };
}

fn select_outcome(
    input: &RiskInput,
    score: u64,
    pep_destination_reputation: &DestinationReputation,
) -> RiskOutcome {
    let pep_privacy_category = input
        .pep
        .as_ref()
        .and_then(|pep| pep.destination_category.as_deref())
        .is_some_and(|category| matches!(category, "privacy" | "health" | "banking"));
    let pep_suspicious = input.pep.as_ref().is_some_and(|pep| {
        pep.destination_reputation == Some(DestinationReputation::Suspicious)
            || pep
                .destination_category
                .as_deref()
                .is_some_and(|category| matches!(category, "newly-registered-domain" | "unknown"))
    });
    let deny_required = score >= 80
        || input.device_trust == DeviceTrustState::Compromised
        || input
            .device_posture
            .as_ref()
            .is_some_and(|posture| posture.jailbreak_or_root);
    if deny_required {
        RiskOutcome::Deny
    } else if input.impossible_travel && input.anonymous_network {
        RiskOutcome::Quarantine
    } else if pep_privacy_category {
        RiskOutcome::ForceTunnel
    } else if pep_suspicious {
        RiskOutcome::ForceInspect
    } else if input.anonymous_network
        && matches!(
            pep_destination_reputation,
            DestinationReputation::Unknown | DestinationReputation::Suspicious
        )
    {
        RiskOutcome::RateLimit
    } else if score >= 50 {
        RiskOutcome::StepUp
    } else if score >= 45 {
        RiskOutcome::AuditHigh
    } else {
        RiskOutcome::Allow
    }
}

fn required_authentication(
    outcome: &RiskOutcome,
    labels: &mut Vec<String>,
) -> (Option<String>, Vec<String>) {
    match outcome {
        RiskOutcome::Allow
        | RiskOutcome::ForceInspect
        | RiskOutcome::ForceTunnel
        | RiskOutcome::RateLimit
        | RiskOutcome::AuditHigh => (None, Vec::new()),
        RiskOutcome::StepUp | RiskOutcome::Quarantine => {
            (Some("phr".to_string()), vec!["webauthn".to_string()])
        }
        RiskOutcome::Deny => {
            labels.push("admin-review-required".to_string());
            (None, Vec::new())
        }
    }
}

fn build_evaluation(
    score: u64,
    labels: Vec<String>,
    outcome: RiskOutcome,
    required_acr: Option<String>,
    required_amr: Vec<String>,
) -> RiskEvaluation {
    RiskEvaluation {
        score,
        labels: dedupe_labels(labels),
        pep_force_inspect: outcome == RiskOutcome::ForceInspect,
        pep_force_tunnel: outcome == RiskOutcome::ForceTunnel,
        rate_limit_profile: (outcome == RiskOutcome::RateLimit).then(|| "pep-standard".to_string()),
        audit_level: matches!(
            outcome,
            RiskOutcome::AuditHigh
                | RiskOutcome::ForceInspect
                | RiskOutcome::ForceTunnel
                | RiskOutcome::RateLimit
                | RiskOutcome::Quarantine
                | RiskOutcome::Deny
        )
        .then(|| "high".to_string()),
        outcome,
        required_acr,
        required_amr,
    }
}

pub fn detects_impossible_travel(input: &RiskInput) -> bool {
    let Some(previous) = &input.previous_login else {
        return false;
    };
    let Some(current) = &input.current_login else {
        return false;
    };
    let Some(previous_location) = &previous.location else {
        return false;
    };
    let Some(current_location) = &current.location else {
        return false;
    };
    if current.epoch_seconds <= previous.epoch_seconds {
        return false;
    }

    let elapsed_hours = (current.epoch_seconds - previous.epoch_seconds) as f64 / 3600.0;
    if elapsed_hours <= 0.0 {
        return false;
    }

    let distance_km = haversine_km(previous_location, current_location);
    distance_km / elapsed_hours > 900.0
}

fn haversine_km(a: &GeoPoint, b: &GeoPoint) -> f64 {
    let radius_km = 6371.0_f64;
    let lat1 = a.latitude.to_radians();
    let lat2 = b.latitude.to_radians();
    let delta_lat = (b.latitude - a.latitude).to_radians();
    let delta_lon = (b.longitude - a.longitude).to_radians();

    let h =
        (delta_lat / 2.0).sin().powi(2) + lat1.cos() * lat2.cos() * (delta_lon / 2.0).sin().powi(2);
    2.0 * radius_km * h.sqrt().asin()
}

fn dedupe_labels(labels: Vec<String>) -> Vec<String> {
    let mut unique = Vec::new();
    for label in labels {
        if !unique.contains(&label) {
            unique.push(label);
        }
    }
    unique
}

fn default_device_trust_state() -> DeviceTrustState {
    DeviceTrustState::Unknown
}

fn default_destination_reputation() -> DestinationReputation {
    DestinationReputation::Unknown
}

impl Default for RiskInput {
    fn default() -> Self {
        Self {
            realm_id: None,
            subject: None,
            previous_login: None,
            current_login: None,
            device_trust: default_device_trust_state(),
            high_risk_asn: false,
            anonymous_network: false,
            destination_reputation: default_destination_reputation(),
            phishing_resistant_mfa_satisfied: false,
            step_up_succeeded: false,
            new_device: false,
            impossible_travel: false,
            unmanaged_device: false,
            malicious_destination: false,
            pep: None,
            device_posture: None,
            tenant_policy: None,
            token: None,
        }
    }
}

#[cfg(test)]
mod tests;
