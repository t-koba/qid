use super::responses::poll_status_response;
use super::*;

/// Signed agent poll for one interaction.
///
/// Verifies the agent signature first (denial on error), then loads the
/// interaction by id. A missing interaction or one bound to another agent
/// or key is `404 not_found` with no disclosure. Pending interactions
/// report `202` with `Retry-After`; approved ones report `200` without any
/// token; denied ones report the denial; superseded codes are `410
/// invalid_code`; expired interactions (pending past expiry or otherwise
/// expired) are `408 expired`.
pub(in crate::aauth) async fn poll_person_token<R>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response
where
    R: qid_storage::prelude::Repository,
{
    let Some((realm, issuer, realm_id)) = person_token_scope(&state, &headers) else {
        return problem(StatusCode::NOT_FOUND, "not_found", None);
    };
    let _ = &realm;
    let now = qid_core::util::now_seconds();
    let path = format!("/person-token/pending/{id}");
    let signed = match extract_signed_request("GET", &path, &headers) {
        Ok(signed) => signed,
        Err(error) => return error.denial_response(),
    };
    let enrollment =
        match verify_agent_request(state.repo.as_ref(), &realm_id, &issuer, &signed, now).await {
            Ok(enrollment) => enrollment,
            Err(error) => return error.denial_response(),
        };
    match load_bound_interaction(&state, &realm_id, &issuer, &id, &enrollment).await {
        Ok(interaction) => poll_status_response(interaction, now),
        Err(response) => response,
    }
}

async fn load_bound_interaction<R>(
    state: &SharedState<R>,
    realm_id: &qid_core::tenant::RealmId,
    issuer: &str,
    id: &str,
    enrollment: &qid_core::aauth::AgentEnrollment,
) -> Result<qid_core::aauth::PersonTokenInteraction, Response>
where
    R: qid_storage::prelude::Repository,
{
    let interaction = match state
        .repo
        .aauth_person_token_interaction_by_id(realm_id, issuer, id)
        .await
    {
        Ok(Some(interaction)) => interaction,
        Ok(None) => return Err(problem(StatusCode::NOT_FOUND, "not_found", None)),
        Err(_) => {
            return Err(problem(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                None,
            ));
        }
    };
    let Some(thumbprint) = qid_core::aauth::jwk_thumbprint(&enrollment.public_key_jwk) else {
        return Err(problem(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            None,
        ));
    };
    if interaction.agent_id != enrollment.agent_id || interaction.agent_key_thumbprint != thumbprint
    {
        return Err(problem(StatusCode::NOT_FOUND, "not_found", None));
    }
    Ok(interaction)
}
