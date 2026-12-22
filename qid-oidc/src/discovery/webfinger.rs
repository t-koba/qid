use super::*;

/// WebFinger (RFC 7033) endpoint for OIDC issuer discovery.
/// Supports `resource=acct:user@domain` and
/// `rel=http://openid.net/specs/connect/1.0/issuer`.
#[derive(Debug, Deserialize)]
pub(super) struct WebFingerQuery {
    resource: Option<String>,
    rel: Option<String>,
}

pub(super) async fn webfinger<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    Query(query): Query<WebFingerQuery>,
) -> Response {
    let resource = match query.resource {
        Some(r) => r,
        None => {
            return qid_http::error_response(bad_request(
                "WebFinger requires a resource parameter",
            ));
        }
    };
    let rel = query.rel.unwrap_or_default();
    let issuer = match issuer_for_webfinger_resource(&state, &resource) {
        Ok(issuer) => issuer,
        Err(error) => return qid_http::error_response(error),
    };
    let mut links: Vec<serde_json::Value> = Vec::new();
    if rel.is_empty() || rel == "http://openid.net/specs/connect/1.0/issuer" {
        links.push(serde_json::json!({
            "rel": "http://openid.net/specs/connect/1.0/issuer",
            "href": issuer,
        }));
    }
    Json(serde_json::json!({
        "subject": resource,
        "links": links,
    }))
    .into_response()
}

fn issuer_for_webfinger_resource<R: Repository>(
    state: &SharedState<R>,
    resource: &str,
) -> QidResult<String> {
    let domain = resource
        .strip_prefix("acct:")
        .and_then(|acct| acct.rsplit_once('@').map(|(_, domain)| domain))
        .map(str::trim)
        .filter(|domain| !domain.is_empty())
        .ok_or_else(|| bad_request("WebFinger resource must be acct:user@domain"))?;
    let mut matched = None;
    for realm in &state.config.realms {
        let issuer_host = issuer_host(&realm.issuer);
        if issuer_host.as_deref() == Some(domain) || realm.id == domain {
            if matched.is_some() {
                return Err(bad_request(
                    "WebFinger resource domain matches multiple realms",
                ));
            }
            matched = Some(realm.issuer.clone());
        }
    }
    matched.ok_or_else(|| not_found(format!("issuer for WebFinger resource {resource}")))
}

fn issuer_host(issuer: &str) -> Option<String> {
    let without_scheme = issuer.split_once("://")?.1;
    let authority = without_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or(without_scheme);
    let host = authority
        .rsplit_once('@')
        .map(|(_, host)| host)
        .unwrap_or(authority);
    let host = host
        .strip_prefix('[')
        .and_then(|value| value.split_once(']').map(|(host, _)| host))
        .unwrap_or_else(|| host.split_once(':').map(|(host, _)| host).unwrap_or(host));
    (!host.trim().is_empty()).then(|| host.trim().to_string())
}
