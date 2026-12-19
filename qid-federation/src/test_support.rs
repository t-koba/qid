//! Helpers shared by the federation route test modules.

use axum::http::{HeaderMap, header};

pub(crate) fn callback_headers(cookie: Option<&str>) -> HeaderMap {
    let mut headers = HeaderMap::new();
    if let Some(cookie) = cookie {
        headers.insert(header::COOKIE, cookie.parse().unwrap());
    }
    headers
}
