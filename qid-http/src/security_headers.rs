//! Web security response headers: Referrer-Policy, Permissions-Policy,
//! X-Content-Type-Options, X-Frame-Options.

use axum::http::header::{self, HeaderValue};
use axum::response::Response;

pub fn apply_security_headers(response: &mut Response) {
    let headers = response.headers_mut();

    // Referrer-Policy (RFC 7044)
    if !headers.contains_key("Referrer-Policy") {
        headers.insert(
            header::HeaderName::from_static("referrer-policy"),
            HeaderValue::from_static("strict-origin-when-cross-origin"),
        );
    }

    // Permissions-Policy (W3C)
    if !headers.contains_key("Permissions-Policy") {
        headers.insert(
            header::HeaderName::from_static("permissions-policy"),
            HeaderValue::from_static(
                "camera=(), microphone=(), geolocation=(), interest-cohort=()",
            ),
        );
    }

    // X-Content-Type-Options: never let a browser sniff a response away from
    // its declared Content-Type (OWASP HTTP Headers cheat sheet).
    if !headers.contains_key("x-content-type-options") {
        headers.insert(
            header::HeaderName::from_static("x-content-type-options"),
            HeaderValue::from_static("nosniff"),
        );
    }

    // X-Frame-Options (RFC 7034)
    if !headers.contains_key("x-frame-options") && !headers.contains_key("content-security-policy")
    {
        headers.insert(
            header::HeaderName::from_static("x-frame-options"),
            HeaderValue::from_static("DENY"),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::response::IntoResponse;

    #[test]
    fn apply_security_headers_adds_referrer_policy() {
        use axum::http::StatusCode;
        let mut resp = StatusCode::OK.into_response();
        apply_security_headers(&mut resp);
        assert!(resp.headers().contains_key("referrer-policy"));
    }

    #[test]
    fn apply_security_headers_adds_nosniff() {
        use axum::http::StatusCode;
        let mut resp = StatusCode::OK.into_response();
        apply_security_headers(&mut resp);
        assert_eq!(resp.headers()["x-content-type-options"], "nosniff");
    }

    #[test]
    fn apply_security_headers_adds_permissions_policy() {
        use axum::http::StatusCode;
        let mut resp = StatusCode::OK.into_response();
        apply_security_headers(&mut resp);
        assert!(resp.headers().contains_key("permissions-policy"));
    }
}
