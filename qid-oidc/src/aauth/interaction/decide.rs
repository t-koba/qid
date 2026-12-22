use super::consents::person_token_audit_event;
use super::pages::html_error_page;
use super::*;

/// Shared decide core behind the JSON and form decision endpoints.
///
/// Resolves the code, validates the decision, and commits the decision
/// atomically with its audit event through the single storage call. Both
/// surfaces invoke this one function so the decision semantics cannot drift;
/// only the success rendering differs (JSON body vs `303` redirect). The
/// error triple mirrors the JSON problem contract (`status`, `error`,
/// `detail`) so the form handler renders the same statuses as HTML.
pub(super) struct DecideSuccess {
    pub(super) interaction_id: String,
    pub(super) agent_id: String,
    pub(super) resource: String,
    pub(super) expires_at: u64,
    pub(super) grant_expires_at: Option<u64>,
    pub(super) approved: bool,
    pub(super) code_raw: String,
}

pub(super) async fn decide_interaction_core<R>(
    state: &SharedState<R>,
    realm: &qid_core::config::RealmConfig,
    issuer: &str,
    realm_id: &qid_core::tenant::RealmId,
    session: &qid_core::models::Session,
    code_raw: &str,
    decision_raw: &str,
) -> Result<DecideSuccess, DecideError>
where
    R: qid_storage::prelude::Repository,
{
    let Some(normalized) = normalize_interaction_code(code_raw) else {
        return Err(invalid_code());
    };
    let decision = parse_consent_decision(decision_raw)?;
    let now = qid_core::util::now_seconds();
    let code_hash = interaction_code_hash(&normalized);
    let interaction = match state
        .repo
        .aauth_person_token_interaction_by_code_hash(realm_id, issuer, &code_hash)
        .await
    {
        Ok(Some(interaction)) => interaction,
        Ok(None) => return Err(invalid_code()),
        Err(_) => return Err(server_error()),
    };
    if interaction.user_id != session.user_id {
        return Err(not_bound_to_session());
    }
    let audit = consent_audit_event(realm, session, interaction, &decision, now);
    match state
        .repo
        .decide_aauth_person_token_interaction(
            realm_id,
            issuer,
            &code_hash,
            &session.user_id,
            decision,
            now,
            &audit,
        )
        .await
    {
        Err(_) => Err(server_error()),
        Ok(outcome) => decide_success(outcome, code_raw),
    }
}

/// A decide error as the endpoints render it: status, code and optional detail.
pub(super) type DecideError = (StatusCode, &'static str, Option<String>);

fn invalid_code() -> DecideError {
    (StatusCode::GONE, "invalid_code", None)
}

fn server_error() -> DecideError {
    (StatusCode::INTERNAL_SERVER_ERROR, "server_error", None)
}

fn not_bound_to_session() -> DecideError {
    (
        StatusCode::FORBIDDEN,
        "invalid_code",
        Some("code is not bound to this session".to_string()),
    )
}

fn parse_consent_decision(
    decision_raw: &str,
) -> Result<qid_core::aauth::PersonTokenConsentDecision, DecideError> {
    use qid_core::aauth::PersonTokenConsentDecision;

    match decision_raw {
        "approve" => Ok(PersonTokenConsentDecision::Approve),
        "deny" => Ok(PersonTokenConsentDecision::Deny),
        _ => Err((
            StatusCode::BAD_REQUEST,
            "invalid_request",
            Some("decision must be approve or deny".to_string()),
        )),
    }
}

fn consent_audit_event(
    realm: &qid_core::config::RealmConfig,
    session: &qid_core::models::Session,
    interaction: qid_core::aauth::PersonTokenInteraction,
    decision: &qid_core::aauth::PersonTokenConsentDecision,
    now: u64,
) -> qid_core::models::AuditEvent {
    use qid_core::aauth::PersonTokenConsentDecision;

    let action = match decision {
        PersonTokenConsentDecision::Approve => "aauth.person_token_consent.granted",
        PersonTokenConsentDecision::Deny => "aauth.person_token_consent.denied",
    };
    person_token_audit_event(
        realm,
        session,
        action,
        serde_json::json!({
            "agent_id": interaction.agent_id,
            "resource": interaction.resource,
            "interaction_id": interaction.id,
        }),
        now,
    )
}

fn decide_success(
    outcome: qid_core::aauth::PersonTokenConsentDecisionOutcome,
    code_raw: &str,
) -> Result<DecideSuccess, DecideError> {
    use qid_core::aauth::{PersonTokenConsentDecisionOutcome, PersonTokenInteractionStatus};

    match outcome {
        PersonTokenConsentDecisionOutcome::Decided { interaction, grant } => {
            let approved = interaction.status == PersonTokenInteractionStatus::Approved;
            Ok(DecideSuccess {
                interaction_id: interaction.id.clone(),
                agent_id: interaction.agent_id.clone(),
                resource: interaction.resource.clone(),
                expires_at: interaction.expires_at,
                grant_expires_at: grant.map(|grant| grant.expires_at),
                approved,
                code_raw: code_raw.to_owned(),
            })
        }
        PersonTokenConsentDecisionOutcome::UserMismatch => Err(not_bound_to_session()),
        PersonTokenConsentDecisionOutcome::NotFound => Err(invalid_code()),
        PersonTokenConsentDecisionOutcome::Unavailable(existing) => match existing.status {
            PersonTokenInteractionStatus::Approved
            | PersonTokenInteractionStatus::Denied
            | PersonTokenInteractionStatus::Superseded => Err(invalid_code()),
            _ => Err((
                StatusCode::CONFLICT,
                "interaction_unavailable",
                Some("interaction can no longer be decided".to_string()),
            )),
        },
    }
}

/// interaction URL, which renders the decided completion state for HTML
/// clients. Failures render the HTML error page at the same status the JSON
/// handler would answer.
/// No-JS consent decision form endpoint: plain `POST` with form-encoded
/// `{code, decision}`.
///
/// Invokes the same [`decide_interaction_core`] as the JSON handler under
/// the same session and CSRF checks (same-origin form POSTs pass through
/// the Origin/Referer layer unchanged). Success `303` redirects back to the
pub(in crate::aauth) async fn post_person_token_interaction_decide<R>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
    Form(fields): Form<HashMap<String, String>>,
) -> Response
where
    R: qid_storage::prelude::Repository,
{
    let Some((realm, issuer, realm_id)) = person_token_scope(&state, &headers) else {
        return problem(StatusCode::NOT_FOUND, "not_found", None);
    };
    let session = match active_session(&state, &headers, &realm).await {
        Ok(session) => session,
        Err(response) => return response,
    };
    let render_failure = |status: StatusCode, error: &str, detail: Option<String>| {
        html_response(status, html_error_page(error, detail.as_deref()))
    };
    let (code_raw, decision_raw) = match (fields.get("code"), fields.get("decision")) {
        (Some(code), Some(decision)) => (code.clone(), decision.clone()),
        (None, _) => {
            return render_failure(StatusCode::GONE, "invalid_code", None);
        }
        (_, None) => {
            return render_failure(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                Some("decision must be approve or deny".to_string()),
            );
        }
    };
    match decide_interaction_core(
        &state,
        &realm,
        &issuer,
        &realm_id,
        &session,
        &code_raw,
        &decision_raw,
    )
    .await
    {
        Ok(success) => {
            let location_value = format!(
                "{PERSON_TOKEN_INTERACTION_PATH}?code={}",
                urlencoding::encode(&success.code_raw)
            );
            let mut headers_out = no_store_headers();
            match HeaderValue::from_str(&location_value) {
                Ok(location) => {
                    headers_out.insert(header::LOCATION, location);
                }
                Err(_) => {
                    return render_failure(StatusCode::INTERNAL_SERVER_ERROR, "server_error", None);
                }
            }
            (StatusCode::SEE_OTHER, headers_out).into_response()
        }
        Err((status, error, detail)) => render_failure(status, error, detail),
    }
}
