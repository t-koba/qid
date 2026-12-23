use super::super::common::*;

use super::registration::{dcr_open_config, test_config_with_dcr};

pub(crate) async fn register_dcr_client(
    app: &Router,
    path: &str,
    metadata: &str,
) -> serde_json::Value {
    let response = dcr_register(app, path, None, metadata).await;
    assert_eq!(response.status(), StatusCode::OK);
    json_body(response).await
}

pub(crate) async fn dcr_register(
    app: &Router,
    path: &str,
    iat: Option<&str>,
    metadata: &str,
) -> axum::response::Response {
    let mut req = Request::builder()
        .method(Method::POST)
        .uri(path)
        .header("Content-Type", "application/json");
    if let Some(iat) = iat {
        req = req.header("Authorization", format!("Bearer {iat}"));
    }
    app.clone()
        .oneshot(req.body(Body::from(metadata.to_string())).unwrap())
        .await
        .unwrap()
}

pub(crate) fn dcr_iat(state: &SharedState<SqlRepository>, subject: &str) -> String {
    dcr_iat_with_jti_opt(state, subject, None)
}

pub(crate) fn dcr_iat_with_jti_opt(
    state: &SharedState<SqlRepository>,
    subject: &str,
    jti: Option<&str>,
) -> String {
    let issuer = &state.plan.realms[0].issuer;
    state
        .signer
        .sign(&JwtClaims {
            iss: Some(issuer.clone()),
            sub: Some(subject.to_string()),
            aud: Some(Audience::single(format!(
                "{}{}",
                issuer.trim_end_matches('/'),
                state.paths.dynamic_client_registration
            ))),
            exp: Some((util::now_seconds() + 600) as usize),
            nbf: None,
            iat: None,
            jti: jti.map(str::to_string),
            extra: HashMap::new(),
        })
        .unwrap()
}

pub(crate) fn dcr_iat_with_jti(
    state: &SharedState<SqlRepository>,
    subject: &str,
    jti: &str,
) -> String {
    dcr_iat_with_jti_opt(state, subject, Some(jti))
}

pub(crate) fn dcr_metadata(client_id: &str) -> String {
    serde_json::json!({
        "client_id": client_id,
        "redirect_uris": ["https://app.example.com/cb"],
        "grant_types": ["authorization_code"],
        "token_endpoint_auth_method": "none",
    })
    .to_string()
}

mod initial_access_token;
mod management;
mod metered;
mod rat_binding;
