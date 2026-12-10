use axum::{
    Json,
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use qid_core::state::SharedState;
use qid_core::util::now_seconds;
use qid_core::web::JsonObject;
use qid_storage::prelude::*;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

/// Step-up authentication challenge request.
#[derive(Debug, Deserialize)]
pub struct ChallengeRequest {
    pub access_token: String,
    #[serde(default)]
    pub acr_values: Vec<String>,
    #[serde(default)]
    pub max_age: Option<u64>,
}

#[derive(Debug, Serialize)]
pub struct ChallengeResponse {
    pub error: String,
    pub error_description: String,
    pub acr_values: Option<Vec<String>>,
    pub max_age: Option<u64>,
    pub claims: Option<ClaimsParameter>,
}

#[derive(Debug, Serialize)]
pub struct ClaimsParameter {
    pub id_token: IdTokenClaimsRequest,
}

#[derive(Debug, Serialize)]
pub struct IdTokenClaimsRequest {
    pub acr: AcrClaim,
}

#[derive(Debug, Serialize)]
pub struct AcrClaim {
    pub essential: bool,
    pub values: Vec<String>,
}

pub async fn challenge<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    JsonObject(req): JsonObject<ChallengeRequest>,
) -> Response {
    let now = now_seconds();
    let token_info = match decode_and_inspect_token::<R>(&state, &req.access_token, now).await {
        Some(info) => info,
        None => {
            return (
                StatusCode::UNAUTHORIZED,
                Json(ChallengeResponse {
                    error: "invalid_token".to_string(),
                    error_description: "access token is invalid, expired, or revoked".to_string(),
                    acr_values: None,
                    max_age: None,
                    claims: None,
                }),
            )
                .into_response();
        }
    };

    let current_acr = token_info
        .acr
        .unwrap_or_else(|| "urn:qid:acr:low".to_string());
    let _current_amr: std::collections::BTreeSet<String> = token_info.amr.into_iter().collect();

    // An explicit list is always honored. Without one, the historical `phr`
    // default applies only when no `max_age` is requested; a `max_age`-only
    // request checks freshness alone and imposes no ACR requirement.
    let required_acrs: Option<Vec<String>> = if !req.acr_values.is_empty() {
        Some(req.acr_values.clone())
    } else if req.max_age.is_some() {
        None
    } else {
        Some(vec!["phr".to_string()])
    };

    let acr_satisfied = match &required_acrs {
        None => true,
        Some(required) => required.contains(&current_acr),
    };

    let fresh = match req.max_age {
        None => true,
        Some(max_age) => max_age_satisfied(token_info.auth_time, max_age, now),
    };

    if acr_satisfied && fresh {
        return (
            StatusCode::OK,
            Json(serde_json::json!({ "active": true, "acr": current_acr })),
        )
            .into_response();
    }

    let error_description = if !acr_satisfied {
        let required = required_acrs.clone().unwrap_or_default();
        format!(
            "current acr {} does not satisfy required {:?}",
            current_acr, required
        )
    } else {
        format!(
            "authentication is too old or missing auth_time for max_age {:?}",
            req.max_age
        )
    };
    let claims = required_acrs.clone().map(|required| ClaimsParameter {
        id_token: IdTokenClaimsRequest {
            acr: AcrClaim {
                essential: true,
                values: required,
            },
        },
    });

    (
        StatusCode::UNAUTHORIZED,
        Json(ChallengeResponse {
            error: "insufficient_auth_strength".to_string(),
            error_description,
            acr_values: required_acrs,
            max_age: req.max_age,
            claims,
        }),
    )
        .into_response()
}

/// Freshness against the stored access-token `auth_time`: the time must be
/// present, must not be in the future, and `now - auth_time` must not exceed
/// `max_age`. Missing or future times fail closed.
fn max_age_satisfied(auth_time: Option<u64>, max_age: u64, now: u64) -> bool {
    matches!(
        auth_time,
        Some(auth_time) if auth_time <= now && now - auth_time <= max_age
    )
}

struct DecodedTokenInfo {
    acr: Option<String>,
    amr: Vec<String>,
    auth_time: Option<u64>,
}

async fn decode_and_inspect_token<R: Repository>(
    state: &Arc<SharedState<R>>,
    token: &str,
    now: u64,
) -> Option<DecodedTokenInfo> {
    let repo = &state.repo;
    if let Ok(Some(record)) = repo.get_access_token(token).await {
        if record.revoked || record.expires_at <= now {
            return None;
        }
        return Some(DecodedTokenInfo {
            acr: record.acr,
            amr: record.amr,
            auth_time: record.auth_time,
        });
    }
    None
}

#[cfg(test)]
mod tests {
    use super::max_age_satisfied;

    #[test]
    fn max_age_freshness_boundary_cases() {
        let now = 1_700_000_000u64;
        assert!(max_age_satisfied(Some(now), 60, now));
        assert!(max_age_satisfied(Some(now - 60), 60, now));
        assert!(!max_age_satisfied(Some(now - 61), 60, now));
        assert!(max_age_satisfied(Some(now - 10), 60, now));
        assert!(!max_age_satisfied(None, 60, now));
        assert!(!max_age_satisfied(Some(now + 1), 60, now));
        assert!(!max_age_satisfied(Some(now + 3_600), 3_600, now));
        assert!(max_age_satisfied(Some(now), 0, now));
        assert!(!max_age_satisfied(Some(now - 1), 0, now));
    }
}
