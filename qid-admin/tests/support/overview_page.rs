//! Driver that executes the delivered admin overview page script in a
//! JavaScript engine with each page `fetch` entering the combined
//! admin/session router through its HTTP `oneshot` service.
//!
//! The page script runs unmodified; this module only supplies the browser
//! host surface it touches (see overview_page_harness.js for the DOM,
//! cookie-aware fetch, and passkey ceremony glue): blocking HTTP for
//! `fetch`, `atob`/`btoa`, and the synthetic authenticator behind
//! `navigator.credentials.get`. The driver fills the sign-in form and
//! dispatches the page's own submit/click handlers, then reports the
//! rendered DOM text and the requests the page itself made.

use axum::{Router, body::Body, http::Request};
use base64::{Engine, engine::general_purpose::STANDARD};
use http_body_util::BodyExt;
use rquickjs::{Context, Ctx, Error as JsError, Function, Runtime, Value};
use serde::Deserialize;
use std::time::{Duration, Instant};

use super::webauthn_login::WebAuthnTestConfig;
use tokio::runtime::Handle;
use tower::ServiceExt;

const HARNESS_JS: &str = include_str!("overview_page_harness.js");

#[derive(Debug, Deserialize, PartialEq, Eq)]
pub(crate) struct RecordedRequest {
    pub method: String,
    pub path: String,
    pub status: u64,
}

#[derive(Debug, Deserialize)]
pub(crate) struct RecordedCookie {
    pub name: String,
    pub value: String,
}

pub(crate) struct PageJourneyOutcome {
    pub overview_text: String,
    pub status_text: String,
    pub requests: Vec<RecordedRequest>,
    pub cookies: Vec<RecordedCookie>,
}

/// Extract the inline page script from the delivered HTML.
pub(crate) fn extract_script(html: &str) -> String {
    let open = html
        .find("<script")
        .expect("page must contain a script tag");
    let open_end = html[open..].find('>').expect("script open tag must close") + open + 1;
    let end = html[open_end..]
        .find("</script>")
        .expect("page script must close")
        + open_end;
    html[open_end..end].to_string()
}

fn js_err(ctx: &Ctx, error: JsError) -> String {
    match error {
        JsError::Exception => {
            let caught: Value = ctx.catch();
            format!("JavaScript exception: {caught:?}")
        }
        other => format!("{other:?}"),
    }
}

fn eval_run(ctx: &Ctx, source: &str) -> Result<(), String> {
    ctx.eval::<(), _>(source.to_string())
        .map_err(|e| js_err(ctx, e))
}

fn eval_text(ctx: &Ctx, source: &str) -> Result<String, String> {
    ctx.eval::<String, _>(source.to_string())
        .map_err(|e| js_err(ctx, e))
}

fn pump(ctx: &Ctx) -> Result<(), String> {
    ctx.drain_jobs()
        .map_err(|error| format!("JavaScript promise job failed: {error:?}"))
}

fn wait_for_text(ctx: &Ctx, expression: &str, needle: &str, label: &str) -> Result<String, String> {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        pump(ctx)?;
        let value = eval_text(ctx, expression)?;
        if value.contains(needle) {
            return Ok(value);
        }
        if Instant::now() >= deadline {
            let status = eval_text(ctx, "__text('status')").unwrap_or_default();
            let requests = eval_text(ctx, "__requestsJson()").unwrap_or_default();
            return Err(format!(
                "timed out waiting for {label}; status={status:?} requests={requests}"
            ));
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn host_atob(input: String) -> String {
    let cleaned: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    let bytes = STANDARD
        .decode(cleaned.as_bytes())
        .expect("atob input must be valid base64");
    bytes.iter().map(|b| *b as char).collect()
}

fn host_btoa(input: String) -> String {
    let bytes: Vec<u8> = input
        .chars()
        .map(|c| {
            let code = c as u32;
            assert!(code < 256, "btoa input must be a Latin-1 string");
            code as u8
        })
        .collect();
    STANDARD.encode(bytes)
}

/// Send one page `fetch` through the combined production router.
///
/// The JavaScript page controls method, path, headers, body and call order;
/// `oneshot` avoids adding a real network stack to this script-level test.
fn http_exchange(
    router: &Router,
    runtime: &Handle,
    method: &str,
    path: &str,
    headers_json: &str,
    body: Option<String>,
) -> String {
    let headers: serde_json::Map<String, serde_json::Value> =
        serde_json::from_str(headers_json).expect("__http headers must be a JSON object");
    let mut builder = Request::builder().method(method).uri(path);
    for (name, value) in headers {
        builder = builder.header(
            name,
            value
                .as_str()
                .expect("__http header values must be strings"),
        );
    }
    let request = builder
        .body(body.map(Body::from).unwrap_or_else(Body::empty))
        .expect("page request must be valid HTTP");
    let (status, headers, body) = runtime.block_on(async {
        let response = router
            .clone()
            .oneshot(request)
            .await
            .expect("combined admin/session router response");
        let status = response.status();
        let headers: Vec<(String, String)> = response
            .headers()
            .iter()
            .map(|(name, value)| {
                (
                    name.as_str().to_string(),
                    value
                        .to_str()
                        .expect("response header must be text")
                        .to_string(),
                )
            })
            .collect();
        let body = response
            .into_body()
            .collect()
            .await
            .expect("response body must collect")
            .to_bytes();
        (status, headers, body)
    });
    serde_json::json!({
        "status": status.as_u16(),
        "statusText": status.canonical_reason().unwrap_or(""),
        "headers": headers,
        "body": String::from_utf8_lossy(&body).into_owned(),
    })
    .to_string()
}

/// Run the delivered page through a fresh-browser journey: fill the
/// sign-in form, submit it, enroll the first passkey through the page's
/// session-bound handlers, sign in with it, and wait for the rendered overview.
pub(crate) fn run_page_journey(
    router: Router,
    runtime: Handle,
    html: &str,
    authenticator: WebAuthnTestConfig,
    realm: &str,
    email: &str,
    password: &str,
) -> Result<PageJourneyOutcome, String> {
    let script = extract_script(html);
    let dom_html = html.split("<script").next().unwrap_or(html);
    let js_runtime = Runtime::new().map_err(|e| format!("{e:?}"))?;
    let context = Context::full(&js_runtime).map_err(|e| format!("{e:?}"))?;
    let request_router = router;
    let request_runtime = runtime;
    let assertion_rp_id = authenticator.rp_id.clone();
    let registration_rp_id = authenticator.rp_id.clone();
    context.with(|ctx| {
        let globals = ctx.globals();
        globals
            .set("__pageOrigin", authenticator.origin.clone())
            .map_err(|e| js_err(&ctx, e))?;
        globals
            .set(
                "__http",
                Function::new(
                    ctx.clone(),
                    move |method: String, path: String, headers: String, body: Option<String>| {
                        http_exchange(
                            &request_router,
                            &request_runtime,
                            &method,
                            &path,
                            &headers,
                            body,
                        )
                    },
                )
                .map_err(|e| js_err(&ctx, e))?,
            )
            .map_err(|e| js_err(&ctx, e))?;
        globals
            .set(
                "__signAssertion",
                Function::new(
                    ctx.clone(),
                    move |challenge: String, allow_id: String, origin: String| -> String {
                        super::webauthn_login::synthetic_assertion(
                            &challenge,
                            &allow_id,
                            &assertion_rp_id,
                            &origin,
                        )
                        .to_string()
                    },
                )
                .map_err(|e| js_err(&ctx, e))?,
            )
            .map_err(|e| js_err(&ctx, e))?;
        globals
            .set(
                "__createRegistration",
                Function::new(
                    ctx.clone(),
                    move |challenge: String, origin: String| -> String {
                        super::webauthn_login::synthetic_registration_response(
                            &challenge,
                            &registration_rp_id,
                            &origin,
                        )
                        .to_string()
                    },
                )
                .map_err(|e| js_err(&ctx, e))?,
            )
            .map_err(|e| js_err(&ctx, e))?;
        globals
            .set(
                "atob",
                Function::new(ctx.clone(), host_atob).map_err(|e| js_err(&ctx, e))?,
            )
            .map_err(|e| js_err(&ctx, e))?;
        globals
            .set(
                "btoa",
                Function::new(ctx.clone(), host_btoa).map_err(|e| js_err(&ctx, e))?,
            )
            .map_err(|e| js_err(&ctx, e))?;
        drop(globals);

        eval_run(&ctx, HARNESS_JS)?;
        eval_run(
            &ctx,
            &format!(
                "__initDom({})",
                serde_json::to_string(dom_html).expect("DOM html must serialize")
            ),
        )?;
        eval_run(&ctx, &script)?;

        let quoted = |value: &str| serde_json::to_string(value).expect("string must serialize");
        eval_run(
            &ctx,
            &format!(
                "__setValue('realm', {}); __setValue('email', {}); __setValue('password', {});",
                quoted(realm),
                quoted(email),
                quoted(password)
            ),
        )?;
        eval_run(&ctx, "__dispatch('password-form', 'submit')")?;
        wait_for_text(&ctx, "__text('status')", "step-up", "step-up status")?;
        eval_run(&ctx, "__dispatch('passkey-enroll', 'click')")?;
        wait_for_text(
            &ctx,
            "__text('status')",
            "Passkey enrolled",
            "passkey enrollment",
        )?;
        // Explicit passkey sign-in follows the email the operator selected,
        // not the account captured for session-bound enrollment.
        eval_run(
            &ctx,
            "__setValue('email', 'different-account@example.invalid'); __dispatch('passkey-signin', 'click')",
        )?;
        wait_for_text(
            &ctx,
            "__text('status')",
            "404",
            "passkey sign-in for the selected account",
        )?;
        eval_run(
            &ctx,
            &format!("__setValue('email', {}); __dispatch('passkey-signin', 'click')", quoted(email)),
        )?;
        let overview_text =
            wait_for_text(&ctx, "__text('overview')", "Realm: ", "rendered overview")?;
        pump(&ctx)?;
        let requests: Vec<RecordedRequest> =
            serde_json::from_str(&eval_text(&ctx, "__requestsJson()")?)
                .map_err(|e| format!("recorded requests must parse: {e}"))?;
        let cookies: Vec<RecordedCookie> =
            serde_json::from_str(&eval_text(&ctx, "__cookiesJson()")?)
                .map_err(|e| format!("recorded cookies must parse: {e}"))?;
        Ok(PageJourneyOutcome {
            overview_text,
            status_text: eval_text(&ctx, "__text('status')")?,
            requests,
            cookies,
        })
    })
}
