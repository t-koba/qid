use super::AppState;
use axum::{
    extract::State,
    http::{HeaderMap, Method, StatusCode, header},
    middleware,
    response::{IntoResponse, Response},
};
use qid_core::QidError;
use std::collections::HashSet;

#[derive(Debug, PartialEq, Eq)]
pub(super) enum ScimScopeDenial {
    Missing,
    Read,
    Write,
}

enum ScimAuthRejection {
    Auth(QidError),
    MissingCredentials,
    Scope(ScimScopeDenial),
}

impl From<QidError> for ScimAuthRejection {
    fn from(error: QidError) -> Self {
        Self::Auth(error)
    }
}

impl IntoResponse for ScimAuthRejection {
    fn into_response(self) -> Response {
        let (status, challenge) = match self {
            Self::Auth(error) => return qid_http::error_response(error),
            Self::MissingCredentials => (StatusCode::UNAUTHORIZED, r#"Bearer realm="qid""#),
            Self::Scope(ScimScopeDenial::Missing) => (
                StatusCode::FORBIDDEN,
                r#"Bearer realm="qid", error="insufficient_scope""#,
            ),
            Self::Scope(ScimScopeDenial::Read) => (
                StatusCode::FORBIDDEN,
                r#"Bearer realm="qid", error="insufficient_scope", scope="scim.read""#,
            ),
            Self::Scope(ScimScopeDenial::Write) => (
                StatusCode::FORBIDDEN,
                r#"Bearer realm="qid", error="insufficient_scope", scope="scim.write""#,
            ),
        };
        (status, [(header::WWW_AUTHENTICATE, challenge)]).into_response()
    }
}

pub(super) fn scim_scope_denial(
    method: &Method,
    path: &str,
    scopes: &HashSet<&str>,
) -> Option<ScimScopeDenial> {
    let has_scim = scopes.contains("scim");
    let path = path.trim_end_matches('/');
    // SearchRequest uses POST for a read; all other POST operations mutate.
    let is_search_post = method.as_str() == "POST" && path.ends_with("/.search");
    let write_operation =
        !is_search_post && matches!(method.as_str(), "POST" | "PUT" | "PATCH" | "DELETE");

    if !has_scim && !scopes.contains("scim.read") && !scopes.contains("scim.write") {
        Some(ScimScopeDenial::Missing)
    } else if write_operation && !(has_scim || scopes.contains("scim.write")) {
        Some(ScimScopeDenial::Write)
    } else if !(write_operation || has_scim || scopes.contains("scim.read")) {
        Some(ScimScopeDenial::Read)
    } else {
        None
    }
}

pub(super) async fn scim_resource_server_auth(
    State(state): State<AppState>,
    mut request: axum::http::Request<axum::body::Body>,
    next: middleware::Next,
) -> Response {
    match authorize_scim_request(
        &state,
        request.method(),
        request.uri().path(),
        request.headers(),
    )
    .await
    {
        Ok(context) => {
            request.extensions_mut().insert(context);
            next.run(request).await
        }
        Err(error) => qid_scim::scim_auth_error_response(request.headers(), error.into_response()),
    }
}

fn has_bearer_authorization(headers: &HeaderMap) -> Result<bool, QidError> {
    let value = qid_http::sole_header_value(headers, &header::AUTHORIZATION).map_err(|_| {
        QidError::Unauthorized {
            message: "ambiguous Authorization header".to_string(),
        }
    })?;
    Ok(value
        .and_then(|value| value.split_ascii_whitespace().next())
        .is_some_and(|scheme| scheme.eq_ignore_ascii_case("Bearer")))
}

async fn authorize_scim_request(
    state: &AppState,
    method: &Method,
    path: &str,
    headers: &HeaderMap,
) -> Result<qid_scim::ScimRequestContext, ScimAuthRejection> {
    if !has_bearer_authorization(headers)? {
        return Err(ScimAuthRejection::MissingCredentials);
    }
    let htu = format!("{}{path}", state.plan.public_base_url.trim_end_matches('/'));
    let token = qid_oauth::endpoints::extract_bearer_token(headers)?;
    let decoded = qid_oauth::endpoints::decode_access_token(state, token).await?;
    qid_oauth::endpoints::enforce_sender_constrained_access_token(
        state, headers, method, &htu, token, &decoded,
    )?;
    let realm = state
        .config
        .realms
        .iter()
        .find(|realm| realm.id == decoded.realm_id)
        .ok_or_else(|| QidError::Unauthorized {
            message: "SCIM token realm is not configured".to_string(),
        })?;
    if !realm.protocols.scim.enabled {
        return Err(QidError::Unauthorized {
            message: "SCIM is disabled for token realm".to_string(),
        }
        .into());
    }
    let bound_resource_server = realm.protocols.oauth.resource_servers.iter().any(|server| {
        let scope_allowed = server
            .scopes
            .iter()
            .any(|scope| matches!(scope.as_str(), "scim" | "scim.read" | "scim.write"));
        scope_allowed
            && (decoded
                .aud
                .iter()
                .any(|audience| audience == &server.audience)
                || decoded
                    .resource
                    .iter()
                    .any(|resource| server.resources.iter().any(|allowed| allowed == resource)))
    });
    if !bound_resource_server {
        return Err(QidError::Unauthorized {
            message: "SCIM token is not bound to a configured SCIM resource server".to_string(),
        }
        .into());
    }
    let scopes = decoded.scope.split_whitespace().collect::<HashSet<_>>();
    if let Some(denial) = scim_scope_denial(method, path, &scopes) {
        return Err(ScimAuthRejection::Scope(denial));
    }
    Ok(qid_scim::ScimRequestContext {
        realm_id: decoded.realm_id,
    })
}
