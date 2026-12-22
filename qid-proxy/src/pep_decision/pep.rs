use super::policy::load_policy_engine;
use super::*;

pub(super) async fn do_check<R: Repository>(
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

pub(super) fn normalize_capabilities(
    capabilities: &[qid_core::config::PepCapabilityConfig],
) -> HashSet<String> {
    capabilities
        .iter()
        .map(|capability| capability.effect.trim().to_ascii_lowercase())
        .filter(|capability| !capability.is_empty())
        .collect()
}

pub(super) fn normalize_string_capabilities(capabilities: &[String]) -> HashSet<String> {
    capabilities
        .iter()
        .map(|capability| capability.trim().to_ascii_lowercase())
        .filter(|capability| !capability.is_empty())
        .collect()
}

pub(super) fn normalize_wire_capabilities(
    capabilities: &[DecisionPepCapability],
) -> HashSet<String> {
    capabilities
        .iter()
        .map(|capability| capability.effect.trim().to_ascii_lowercase())
        .filter(|capability| !capability.is_empty())
        .collect()
}

pub(super) fn pep_decision_obligations(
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

pub(super) fn qid_decision_obligation(
    name: &str,
    parameters: serde_json::Value,
) -> PepDecisionObligation {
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

pub(super) fn pep_decision_wire_decision(decision: &Decision) -> &'static str {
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

pub(super) fn qid_local_response_payload(
    decision: &Decision,
    decision_id: &str,
) -> serde_json::Value {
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

pub(super) fn audit_severity(decision: &Decision) -> &'static str {
    match decision {
        Decision::Allow | Decision::AuditOnly | Decision::Quarantine => "normal",
        Decision::StepUp | Decision::ConsentRequired | Decision::ApprovalRequired => "medium",
        Decision::Deny | Decision::LocalResponse | Decision::Conditional => "high",
    }
}
