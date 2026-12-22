use super::*;

pub(super) fn redirect_location(response: &axum::response::Response) -> String {
    response
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string()
}

pub(super) async fn assert_login_challenge(response: axum::response::Response) {
    assert_eq!(response.status(), StatusCode::OK);
    assert!(response.headers().get("location").is_none());
    assert_eq!(json_body(response).await["challenge"], "login_required");
}

pub(super) fn assert_code_issued(response: &axum::response::Response) {
    assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
    assert!(redirect_location(response).contains("code=ac_"));
}

pub(super) async fn json_body(response: axum::response::Response) -> serde_json::Value {
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

pub(super) fn extract_query_param(url: &str, name: &str) -> Option<String> {
    let query = url.split_once('?')?.1;
    query.split('&').find_map(|pair| {
        let (key, value) = pair.split_once('=')?;
        (key == name).then(|| urlencoding::decode(value).ok().map(|v| v.into_owned()))?
    })
}

pub(super) fn assert_jarm_issuer_only_in_jwt(location: &str, claims: &JwtClaims, issuer: &str) {
    assert_eq!(location.matches('?').count(), 1, "{location}");
    let url = reqwest::Url::parse(location).unwrap();
    let query: Vec<_> = url.query_pairs().into_owned().collect();
    assert_eq!(query.len(), 1, "{location}");
    assert_eq!(query[0].0.as_str(), "response", "{location}");
    assert!(extract_query_param(location, "iss").is_none(), "{location}");
    assert_eq!(claims.iss.as_deref(), Some(issuer));
}

pub(super) fn decode_verified(extra: &serde_json::Value) -> Option<&serde_json::Value> {
    extra.get("verified_claims")
}
