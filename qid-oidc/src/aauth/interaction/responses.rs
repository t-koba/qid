use super::decide::{DecideError, DecideSuccess};
use super::pages::{consent_page, decided_page, html_error_page};
use super::*;

pub(super) fn invalid_code_response(html: bool) -> Response {
    if html {
        html_response(StatusCode::GONE, html_error_page("invalid_code", None))
    } else {
        problem(StatusCode::GONE, "invalid_code", None)
    }
}

pub(super) fn server_error_response(html: bool) -> Response {
    if html {
        html_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            html_error_page("server_error", None),
        )
    } else {
        problem(StatusCode::INTERNAL_SERVER_ERROR, "server_error", None)
    }
}

pub(super) fn decided_interaction_response(
    interaction: &qid_core::aauth::PersonTokenInteraction,
) -> Response {
    use qid_core::aauth::PersonTokenInteractionStatus as Status;

    match interaction.status {
        Status::Approved => html_response(
            StatusCode::OK,
            decided_page(
                &interaction.agent_id,
                &interaction.resource,
                &interaction.id,
                true,
            ),
        ),
        Status::Denied => html_response(
            StatusCode::OK,
            decided_page(
                &interaction.agent_id,
                &interaction.resource,
                &interaction.id,
                false,
            ),
        ),
        _ => invalid_code_response(true),
    }
}

pub(super) fn expired_interaction_response(html: bool) -> Response {
    if html {
        html_response(
            StatusCode::REQUEST_TIMEOUT,
            html_error_page("expired", Some("interaction expired")),
        )
    } else {
        problem(
            StatusCode::REQUEST_TIMEOUT,
            "expired",
            Some("interaction expired"),
        )
    }
}

pub(super) fn pending_interaction_response(
    html: bool,
    interaction: &qid_core::aauth::PersonTokenInteraction,
    code_raw: &str,
) -> Response {
    if html {
        return html_response(
            StatusCode::OK,
            consent_page(
                &interaction.agent_id,
                &interaction.resource,
                &interaction.id,
                code_raw,
                interaction.expires_at,
            ),
        );
    }
    (
        StatusCode::OK,
        no_store_headers(),
        Json(serde_json::json!({
            "interaction_id": interaction.id,
            "agent_id": interaction.agent_id,
            "resource": interaction.resource,
            "status": "pending",
            "created_at": interaction.created_at,
            "expires_at": interaction.expires_at,
        })),
    )
        .into_response()
}

pub(super) fn decide_response(result: Result<DecideSuccess, DecideError>) -> Response {
    match result {
        Ok(success) => decide_success_response(success),
        Err((status, error, detail)) => problem(status, error, detail.as_deref()),
    }
}

fn decide_success_response(success: DecideSuccess) -> Response {
    if success.approved {
        (
            StatusCode::OK,
            no_store_headers(),
            Json(serde_json::json!({
                "status": "approved",
                "interaction_id": success.interaction_id,
                "agent_id": success.agent_id,
                "resource": success.resource,
                "expires_at": success.expires_at,
                "grant_expires_at": success.grant_expires_at.unwrap_or(success.expires_at),
            })),
        )
            .into_response()
    } else {
        (
            StatusCode::OK,
            no_store_headers(),
            Json(serde_json::json!({
                "status": "denied",
                "interaction_id": success.interaction_id,
                "agent_id": success.agent_id,
                "resource": success.resource,
            })),
        )
            .into_response()
    }
}

pub(super) fn poll_status_response(
    interaction: qid_core::aauth::PersonTokenInteraction,
    now: u64,
) -> Response {
    use qid_core::aauth::PersonTokenInteractionStatus;

    match interaction.status {
        PersonTokenInteractionStatus::Pending => {
            if now < interaction.expires_at {
                let mut response_headers = no_store_headers();
                response_headers.insert(header::RETRY_AFTER, HeaderValue::from_static("5"));
                (
                    StatusCode::ACCEPTED,
                    response_headers,
                    Json(serde_json::json!({
                        "status": "pending",
                        "expires_at": interaction.expires_at,
                    })),
                )
                    .into_response()
            } else {
                problem(
                    StatusCode::REQUEST_TIMEOUT,
                    "expired",
                    Some("interaction expired"),
                )
            }
        }
        PersonTokenInteractionStatus::Approved => (
            StatusCode::OK,
            no_store_headers(),
            Json(serde_json::json!({
                "status": "approved",
                "agent_id": interaction.agent_id,
                "resource": interaction.resource,
                "expires_at": interaction.expires_at,
            })),
        )
            .into_response(),
        PersonTokenInteractionStatus::Denied => (
            StatusCode::FORBIDDEN,
            [(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/problem+json"),
            )],
            Json(serde_json::json!({
                "error": "denied",
                "status": "denied",
                "detail": "the user denied the interaction",
            })),
        )
            .into_response(),
        PersonTokenInteractionStatus::Superseded => problem(StatusCode::GONE, "invalid_code", None),
        PersonTokenInteractionStatus::Expired => problem(
            StatusCode::REQUEST_TIMEOUT,
            "expired",
            Some("interaction expired"),
        ),
    }
}
