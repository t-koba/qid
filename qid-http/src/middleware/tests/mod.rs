use super::http_message_signatures::*;
use super::*;
use axum::http::HeaderValue;
use qid_core::config::CorsConfig;

fn origin_form_uri() -> Uri {
    Uri::from_static("/")
}

fn headers(values: &[(&str, &str)]) -> HeaderMap {
    let mut headers = HeaderMap::new();
    for (name, value) in values {
        headers.insert(
            axum::http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
            HeaderValue::from_str(value).unwrap(),
        );
    }
    headers
}

mod cors;
mod csp;
mod csrf;
mod request_id;
mod signatures;
mod transport;
