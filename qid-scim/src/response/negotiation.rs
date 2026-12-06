use axum::{
    extract::Request,
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    middleware::Next,
    response::Response,
};

use super::scim_error;

const SCIM_JSON: &str = "application/scim+json";
const JSON: &str = "application/json";

pub(crate) async fn negotiate(request: Request, next: Next) -> Response {
    let media_type = preferred_media_type(request.headers());
    // Reject before running a handler that could write and return a representation.
    // Successful DELETEs never return a representation, so only negotiate their errors.
    if media_type.is_none() && request.method() != Method::DELETE {
        return not_acceptable();
    }
    let mut response = next.run(request).await;
    if response
        .headers()
        .get(header::CONTENT_TYPE)
        .is_some_and(|value| value == JSON)
    {
        let Some(media_type) = media_type else {
            return not_acceptable();
        };
        set_representation(&mut response, media_type);
    }
    response
}

/// Render a rejection from the outer SCIM authorization boundary as a SCIM Error.
/// Keep the original status and challenge headers, and fall back to SCIM JSON
/// if negotiation fails rather than replacing the authorization result with 406.
pub fn scim_auth_error_response(headers: &HeaderMap, mut response: Response) -> Response {
    *response.body_mut() = scim_error(response.status(), "SCIM authorization failed").into_body();
    set_representation(
        &mut response,
        preferred_media_type(headers).unwrap_or(SCIM_JSON),
    );
    response
}

fn not_acceptable() -> Response {
    let mut response = scim_error(
        StatusCode::NOT_ACCEPTABLE,
        "SCIM responses support application/scim+json and application/json",
    );
    set_representation(&mut response, SCIM_JSON);
    response
}

fn set_representation(response: &mut Response, media_type: &'static str) {
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(media_type));
    headers.append(header::VARY, HeaderValue::from_static("Accept"));
}

fn preferred_media_type(headers: &HeaderMap) -> Option<&'static str> {
    let Some(accept) = qid_http::combined_header_value(headers, &header::ACCEPT, ", ").ok()? else {
        return Some(SCIM_JSON);
    };
    // RFC 9110 §12.5.1: each representation takes its quality from its most
    // specific match, so a wildcard cannot override an explicit exclusion.
    let mut best = [(0, 0); 2];
    for range in media_ranges(&accept) {
        let (media, parameters) = range.split_once(';').unwrap_or((range, ""));
        let media = media.trim_ascii();
        let Some(quality) = range_quality(parameters) else {
            continue;
        };
        for (candidate, score) in [SCIM_JSON, JSON].into_iter().zip(&mut best) {
            let specificity = if media.eq_ignore_ascii_case(candidate) {
                3
            } else if media.eq_ignore_ascii_case("application/*") {
                2
            } else if media == "*/*" {
                1
            } else {
                continue;
            };
            *score = (*score).max((specificity, quality));
        }
    }
    let [
        (scim_specificity, scim_quality),
        (json_specificity, json_quality),
    ] = best;
    match (scim_quality, json_quality) {
        (0, 0) => None,
        _ if (json_quality, json_specificity) > (scim_quality, scim_specificity) => Some(JSON),
        _ => Some(SCIM_JSON),
    }
}

fn media_ranges(accept: &str) -> impl Iterator<Item = &str> {
    // A comma in a quoted parameter does not start a new media range.
    let (mut quoted, mut escaped) = (false, false);
    accept.split(move |ch| {
        if escaped {
            escaped = false;
        } else if quoted && ch == '\\' {
            escaped = true;
        } else if ch == '"' {
            quoted = !quoted;
        } else if !quoted && ch == ',' {
            return true;
        }
        false
    })
}

fn range_quality(parameters: &str) -> Option<u16> {
    let mut parameters = parameters
        .split(';')
        .map(str::trim_ascii)
        .filter(|p| !p.is_empty());
    let Some(weight) = parameters.next() else {
        return Some(1000);
    };
    // Neither supported representation has media type parameters.
    let (name, value) = weight.split_once('=')?;
    if !name.eq_ignore_ascii_case("q") || parameters.next().is_some() {
        return None;
    }
    let (whole, fraction) = value.split_once('.').unwrap_or((value, ""));
    if fraction.len() > 3 || !fraction.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let thousandths = fraction.parse::<u16>().unwrap_or(0) * 10u16.pow(3 - fraction.len() as u32);
    match whole {
        "0" => Some(thousandths),
        "1" if thousandths == 0 => Some(1000),
        _ => None,
    }
}
