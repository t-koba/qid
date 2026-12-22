use super::*;

mod admin;
pub use admin::*;

mod ops;
pub use ops::*;

mod server;
pub use server::*;

mod http;
pub use http::*;

/// Default maximum number of entries in one Authorization API 1.0 §7 boxcar.
pub const DEFAULT_AUTHZEN_EVALUATIONS_MAX: usize = 100;
/// Default maximum page size (results returned) for one Authorization API
/// 1.0 §8 search request. Per-request evaluation work is bounded separately by
/// `authzen_search_scan_max`.
pub const DEFAULT_AUTHZEN_SEARCH_MAX: usize = 100;
/// Default per-request evaluation budget for one Authorization API 1.0 §8
/// search request: at most this many universe candidates are verified through
/// the evaluation core before the page closes (possibly partially) with a
/// continuation token.
pub const DEFAULT_AUTHZEN_SEARCH_SCAN_MAX: usize = 1000;

mod paths;
pub use paths::*;

mod transport;
pub use transport::*;

fn default_auth_email_magic_link_send_path() -> String {
    "/api/v1/:realm/auth/email-magic-link/send".into()
}
fn default_auth_email_magic_link_verify_path() -> String {
    "/api/v1/:realm/auth/email-magic-link/verify".into()
}
