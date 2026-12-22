//! OIDC Provider routes.

use crate::provider::{authorize_get, authorize_post};
use crate::{bad_request, internal_error, not_found, unauthorized};
use axum::{
    Extension, Form, Json, Router,
    extract::{Path, Query, State},
    http::{HeaderValue, Method, header},
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
};
use qid_core::{
    config::{OAuthProtocolConfig, OAuthResourceServerConfig, OidcProtocolConfig, ServerPaths},
    error::QidResult,
    jwt::{Audience, JwtClaims},
    state::SharedState,
    tenant::RealmId,
    util,
};
use qid_session::PasswordAttemptLimiter;
use qid_storage::prelude::*;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use std::collections::HashMap;
use std::sync::Arc;

mod logout;
#[cfg(test)]
use logout::{
    BackchannelLogoutRequest, LogoutRequest, backchannel_logout_with_sessions, logout_with_sessions,
};
use logout::{backchannel_logout, logout, logout_get};

/// Build OIDC discovery routes with shared state and configurable paths.
///
/// The routes carry a password admission limiter of their own, so a test
/// that builds a router does not share its counts with another test.
pub fn routes<R: Repository>(paths: &ServerPaths) -> Router<Arc<SharedState<R>>> {
    routes_with_password_attempt_limiter(paths, Arc::new(PasswordAttemptLimiter::new()))
}

/// Build OIDC discovery routes with the password admission limiter the
/// caller owns.
///
/// A deployment that serves the authorization endpoint and the session
/// routes from one process passes one limiter to both, so the two
/// password login paths enforce the same admission numbers.
pub fn routes_with_password_attempt_limiter<R: Repository>(
    paths: &ServerPaths,
    limiter: Arc<PasswordAttemptLimiter>,
) -> Router<Arc<SharedState<R>>> {
    let protected_resource_path_inserted = format!(
        "{}/*suffix",
        paths
            .well_known_oauth_protected_resource
            .trim_end_matches('/')
    );
    Router::new()
        .route(
            &paths.well_known_openid_configuration,
            get(openid_configuration),
        )
        .route(
            &paths.well_known_oauth_authorization_server,
            get(oauth_authorization_server),
        )
        .route(
            &paths.well_known_oauth_protected_resource,
            get(oauth_protected_resource),
        )
        .route(
            &protected_resource_path_inserted,
            get(oauth_protected_resource_path_inserted),
        )
        .route(
            "/realms/:realm/.well-known/openid-configuration",
            get(openid_configuration_for_realm::<R>),
        )
        .route(
            "/.well-known/oauth-authorization-server/realms/:realm",
            get(oauth_authorization_server_for_realm::<R>),
        )
        .route(
            "/realms/:realm/session/check",
            get(check_session_iframe_for_realm::<R>),
        )
        .route(&paths.authorize, get(authorize_get).post(authorize_post))
        .route(
            &format!("{}/push/decision", paths.authorize),
            post(crate::provider::push::decision::<R>),
        )
        .route(
            &format!("{}/push/resend", paths.authorize),
            post(crate::provider::push::resend::<R>),
        )
        .route(
            &format!("{}/push/complete", paths.authorize),
            post(crate::provider::push::complete::<R>),
        )
        .route(&paths.userinfo, get(userinfo))
        .route(
            &paths.logout,
            get(logout_get)
                .head(|| async { axum::http::StatusCode::METHOD_NOT_ALLOWED })
                .post(logout),
        )
        .route(&paths.backchannel_logout, post(backchannel_logout))
        .route("/session/check", get(check_session_iframe::<R>))
        .route("/.well-known/webfinger", get(webfinger::<R>))
        .merge(crate::aauth::routes::<R>())
        .layer(Extension(limiter))
}

mod metadata;
use metadata::{
    oauth_authorization_server, oauth_authorization_server_for_realm, openid_configuration,
    openid_configuration_for_realm,
};
mod protected_resource;
use protected_resource::{oauth_protected_resource, oauth_protected_resource_path_inserted};
mod userinfo;
use userinfo::userinfo;
mod webfinger;
use webfinger::webfinger;
mod session;
use session::{check_session_iframe, check_session_iframe_for_realm};

#[cfg(test)]
mod logout_tests;
