use super::pep::normalize_capabilities;
use super::policy::load_effective_policy;
use super::*;

/// The Authorization API 1.0 §10.1 Table 1 request type each endpoint serves.
#[derive(Clone, Copy, PartialEq, Eq)]

enum EvaluationEndpoint {
    Single,
    Boxcar,
}

pub(super) async fn authzen_evaluate_single<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
    JsonObject(req): JsonObject<AuthZenEvaluationRequest>,
) -> Response {
    authzen_evaluate(&state, &headers, req, EvaluationEndpoint::Single).await
}

pub(super) async fn authzen_evaluate_boxcar<R: Repository>(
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

pub(super) fn authenticate_authzen_adapter<R: Repository>(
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
    let policy_engine = load_effective_policy(state, &auth.realm_id).await?.engine;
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
