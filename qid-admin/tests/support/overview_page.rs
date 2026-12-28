//! Driver that executes the delivered admin overview page script in a
//! JavaScript engine against the combined admin/session router served over
//! a loopback socket.
//!
//! The page script runs unmodified; this module only supplies the browser
//! host surface it touches (see overview_page_harness.js for the DOM,
//! cookie-aware fetch, and passkey ceremony glue): blocking HTTP for
//! `fetch`, `atob`/`btoa`, and the synthetic authenticator behind
//! `navigator.credentials.get`. The driver fills the sign-in form and
//! dispatches the page's own submit/click handlers, then reports the
//! rendered DOM text and the requests the page itself made.

use base64::{Engine, engine::general_purpose::STANDARD};
use rquickjs::{Context, Ctx, Error as JsError, Function, Runtime, Value};
use serde::Deserialize;
use std::{
    io::{Read, Write},
    net::TcpStream,
    time::{Duration, Instant},
};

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

fn pump(ctx: &Ctx) {
    while ctx.execute_pending_job() {}
}

fn wait_for_text(ctx: &Ctx, expression: &str, needle: &str, label: &str) -> Result<String, String> {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        pump(ctx);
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

/// One blocking HTTP/1.1 exchange with the loopback test server, returned
/// as a JSON string the harness `fetch` parses. Connections are closed per
/// request, matching the harness's fresh-request-per-fetch model.
fn http_exchange(
    port: u16,
    method: &str,
    path: &str,
    headers_json: &str,
    body: Option<String>,
) -> String {
    let headers: serde_json::Map<String, serde_json::Value> =
        serde_json::from_str(headers_json).expect("__http headers must be a JSON object");
    let mut stream =
        TcpStream::connect(("127.0.0.1", port)).expect("connect to overview test server");
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .expect("set read timeout");
    stream
        .set_write_timeout(Some(Duration::from_secs(15)))
        .expect("set write timeout");
    let mut request =
        format!("{method} {path} HTTP/1.1\r\nhost: 127.0.0.1:{port}\r\nconnection: close\r\n");
    for (name, value) in &headers {
        let value = value
            .as_str()
            .expect("__http header values must be strings");
        request.push_str(&format!("{name}: {value}\r\n"));
    }
    if let Some(body) = &body {
        request.push_str(&format!("content-length: {}\r\n", body.len()));
    }
    request.push_str("\r\n");
    stream
        .write_all(request.as_bytes())
        .expect("write overview test request");
    if let Some(body) = &body {
        stream
            .write_all(body.as_bytes())
            .expect("write overview test body");
    }
    let mut raw = Vec::new();
    stream
        .read_to_end(&mut raw)
        .expect("read overview test response");
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("response must contain a header terminator");
    let head = String::from_utf8_lossy(&raw[..split]).into_owned();
    let mut lines = head.lines();
    let status_line = lines.next().expect("response status line");
    let mut status_parts = status_line.splitn(3, ' ');
    let _version = status_parts.next();
    let status: u64 = status_parts
        .next()
        .expect("response status code")
        .parse()
        .expect("response status code must be numeric");
    let status_text = status_parts.next().unwrap_or("").to_string();
    let mut response_headers: Vec<(String, String)> = Vec::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            response_headers.push((name.trim().to_string(), value.trim().to_string()));
        }
    }
    let body_bytes = &raw[split + 4..];
    let chunked = response_headers.iter().any(|(name, value)| {
        name.eq_ignore_ascii_case("transfer-encoding")
            && value.to_ascii_lowercase().contains("chunked")
    });
    let decoded: Vec<u8> = if chunked {
        decode_chunked(body_bytes)
    } else if let Some((_, length)) = response_headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
    {
        let length: usize = length.parse().expect("content-length must be numeric");
        body_bytes[..length.min(body_bytes.len())].to_vec()
    } else {
        body_bytes.to_vec()
    };
    serde_json::json!({
        "status": status,
        "statusText": status_text,
        "headers": response_headers,
        "body": String::from_utf8_lossy(&decoded).into_owned(),
    })
    .to_string()
}

fn decode_chunked(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut rest = bytes;
    loop {
        let line_end = rest
            .windows(2)
            .position(|w| w == b"\r\n")
            .expect("chunk size line must terminate");
        let size_text = String::from_utf8_lossy(&rest[..line_end]).into_owned();
        let size = usize::from_str_radix(size_text.trim().split(';').next().unwrap(), 16)
            .expect("chunk size must be hex");
        rest = &rest[line_end + 2..];
        if size == 0 {
            return out;
        }
        out.extend_from_slice(&rest[..size]);
        rest = &rest[size + 2..];
    }
}

/// Run the delivered page through a fresh-browser journey: fill the
/// sign-in form, submit it (the page's own handler), then click the
/// passkey button (the page's own handler) once the page reports the
/// step-up requirement, and wait for the rendered overview.
pub(crate) fn run_page_journey(
    port: u16,
    html: &str,
    realm: &str,
    email: &str,
    password: &str,
) -> Result<PageJourneyOutcome, String> {
    let script = extract_script(html);
    let dom_html = html.split("<script").next().unwrap_or(html);
    let runtime = Runtime::new().map_err(|e| format!("{e:?}"))?;
    let context = Context::full(&runtime).map_err(|e| format!("{e:?}"))?;
    context.with(|ctx| {
        let globals = ctx.globals();
        globals
            .set(
                "__http",
                Function::new(
                    ctx.clone(),
                    move |method: String, path: String, headers: String, body: Option<String>| {
                        http_exchange(port, &method, &path, &headers, body)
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
                    |challenge: String, allow_id: String| -> String {
                        super::webauthn_login::synthetic_assertion(&challenge, &allow_id)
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
        eval_run(&ctx, "__dispatch('passkey-signin', 'click')")?;
        let overview_text =
            wait_for_text(&ctx, "__text('overview')", "Realm: ", "rendered overview")?;
        pump(&ctx);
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
