use super::*;

#[tokio::test]
async fn browser_consent_on_person_server_host() {
    let (app, _state, public_jwk, private_pem, _dir) = setup().await;

    // 1. Agent opens an interaction through the real signed flow.
    let open_body = serde_json::json!({"resource": RESOURCE, "capabilities": ["interaction"]});
    let open_bytes = serde_json::to_vec(&open_body).unwrap();
    let digest = content_digest(&open_bytes);
    let (status, headers, _) = send(
        app.clone(),
        Method::POST,
        "/person-token",
        signed_headers(
            "POST",
            "/person-token",
            &public_jwk,
            &private_pem,
            qid_core::util::now_seconds(),
            Some(&digest),
        ),
        Some(open_body),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let code = requirement_code(&headers);
    let interaction_id = pending_id(&headers);

    let page_uri = format!(
        "/person-token/interaction?code={}",
        urlencoding_encode(&code)
    );
    assert_no_credentials_in_url(&page_uri);
    let mut no_cookie = HeaderMap::new();
    no_cookie.insert("host", HeaderValue::from_static(PS_HOST));

    // 2a. Browser without a cookie gets the no-JS sign-in page on the same
    // host, with no interaction details leaked. Production CSP applies.
    let mut html_headers = no_cookie.clone();
    html_headers.insert("accept", HeaderValue::from_static("text/html"));
    let (status, response_headers, body) = send(
        app.clone(),
        Method::GET,
        &page_uri,
        html_headers.clone(),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(
        response_headers["content-type"]
            .to_str()
            .unwrap()
            .starts_with("text/html")
    );
    let csp = response_headers
        .get("content-security-policy")
        .expect("production CSP must be present")
        .to_str()
        .unwrap()
        .to_owned();
    assert!(
        csp.contains("script-src 'none'"),
        "production CSP must disable scripts: {csp}"
    );
    let page = String::from_utf8(body).unwrap();
    assert!(page.contains("Sign in to continue"), "{page}");
    assert!(
        !page.contains("<script"),
        "no-JS page must not contain scripts: {page}"
    );
    assert!(
        page.contains("method=\"post\""),
        "sign-in must be a plain POST form: {page}"
    );
    let signin_action = form_action(&page);
    assert_eq!(signin_action, "/person-token/interaction/signin", "{page}");
    let signin_return_to = hidden_input(&page, "return_to");
    assert_eq!(signin_return_to, page_uri, "{page}");
    assert!(
        !page.contains(AGENT),
        "sign-in page must not leak the agent"
    );
    assert!(
        !page.contains(RESOURCE),
        "sign-in page must not leak the resource"
    );

    // 2b. The JSON API keeps its 401 contract for non-HTML clients.
    let (status, _, body) =
        send(app.clone(), Method::GET, &page_uri, no_cookie.clone(), None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["error"], "unauthorized");

    // 3. The browser submits the sign-in form exactly as a JS-disabled
    // browser would: form-encoded credentials in the body, never in the URL.
    let mut form_headers = no_cookie.clone();
    form_headers.insert("origin", HeaderValue::from_static(ISSUER));
    let (status, login_headers, body) = send_form(
        app.clone(),
        Method::POST,
        &signin_action,
        form_headers.clone(),
        &[
            ("email", OWNER_EMAIL),
            ("password", PASSWORD),
            ("return_to", &signin_return_to),
        ],
    )
    .await;
    assert_eq!(
        status,
        StatusCode::SEE_OTHER,
        "{}",
        String::from_utf8_lossy(&body)
    );
    let location = login_headers["location"].to_str().unwrap().to_owned();
    assert_eq!(location, page_uri, "{location}");
    assert_no_credentials_in_url(&location);
    let set_cookie = login_headers["set-cookie"].to_str().unwrap().to_owned();
    assert!(set_cookie.contains("HttpOnly"), "{set_cookie}");
    assert!(
        !set_cookie.to_ascii_lowercase().contains("domain="),
        "host-only: {set_cookie}"
    );
    let session = session_cookie_value(&set_cookie);

    // 3b. An evil form return_to falls back instead of redirecting away.
    let (status, evil_headers, _) = send_form(
        app.clone(),
        Method::POST,
        &signin_action,
        form_headers.clone(),
        &[
            ("email", OWNER_EMAIL),
            ("password", PASSWORD),
            ("return_to", "https://evil.example/x"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let evil_location = evil_headers["location"].to_str().unwrap().to_owned();
    assert!(!evil_location.contains("evil.example"), "{evil_location}");
    assert_no_credentials_in_url(&evil_location);

    let mut cookie_headers = HeaderMap::new();
    cookie_headers.insert("host", HeaderValue::from_static(PS_HOST));
    cookie_headers.insert("cookie", format!("__Host-qid={session}").parse().unwrap());
    let mut cookie_html = cookie_headers.clone();
    cookie_html.insert("accept", HeaderValue::from_static("text/html"));

    // 4. The JSON lookup still works for API callers after login.
    let (status, _, body) = send(
        app.clone(),
        Method::GET,
        &page_uri,
        cookie_headers.clone(),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["interaction_id"], interaction_id);
    assert_eq!(json["agent_id"], AGENT);

    // 5. Following the sign-in redirect lands on the no-JS consent page.
    assert_no_credentials_in_url(&location);
    let (status, response_headers, body) = send(
        app.clone(),
        Method::GET,
        &location,
        cookie_html.clone(),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        response_headers["content-type"]
            .to_str()
            .unwrap()
            .starts_with("text/html")
    );
    let csp = response_headers
        .get("content-security-policy")
        .expect("production CSP must be present")
        .to_str()
        .unwrap()
        .to_owned();
    assert!(csp.contains("script-src 'none'"), "{csp}");
    let page = String::from_utf8(body).unwrap();
    assert!(!page.contains("<script"), "{page}");
    assert!(page.contains(AGENT), "{page}");
    assert!(page.contains(RESOURCE), "{page}");
    assert!(page.contains(&interaction_id), "{page}");
    assert!(page.contains("Approve") && page.contains("Deny"), "{page}");
    assert!(
        page.contains("/person-token/interaction/decide"),
        "consent forms must post to the form decide endpoint: {page}"
    );
    assert!(
        page.contains(&format!("/person-token/pending/{interaction_id}"))
            || page.contains(&interaction_id),
        "{page}"
    );
    let decide_action = form_action(&page);
    assert_eq!(decide_action, "/person-token/interaction/decide", "{page}");
    let decide_code = hidden_input(&page, "code");

    // 5b. An evil return_to is ignored: the consent page renders with no
    // trace of the attacker host.
    let evil_uri = format!("{page_uri}&return_to=https://evil.example/x");
    assert_no_credentials_in_url(&evil_uri);
    let (status, _, body) = send(
        app.clone(),
        Method::GET,
        &evil_uri,
        cookie_html.clone(),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let page = String::from_utf8(body).unwrap();
    assert!(!page.contains("evil.example"), "{page}");
    assert!(page.contains(AGENT), "{page}");

    // 5c. Without a session, an evil return_to falls back to the interaction
    // URL in the sign-in page.
    let (status, _, body) = send(
        app.clone(),
        Method::GET,
        &evil_uri,
        html_headers.clone(),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let page = String::from_utf8(body).unwrap();
    assert!(!page.contains("evil.example"), "{page}");
    assert!(!page.contains("<script"), "{page}");
    assert!(page.contains("/person-token/interaction?code="), "{page}");
    assert_eq!(hidden_input(&page, "return_to"), page_uri);

    // 6. Approve through the no-JS consent form (same-origin form POST).
    let mut decide_headers = cookie_headers.clone();
    decide_headers.insert("origin", HeaderValue::from_static(ISSUER));
    let (status, decide_response, body) = send_form(
        app.clone(),
        Method::POST,
        &decide_action,
        decide_headers.clone(),
        &[("code", &decide_code), ("decision", "approve")],
    )
    .await;
    assert_eq!(
        status,
        StatusCode::SEE_OTHER,
        "{}",
        String::from_utf8_lossy(&body)
    );
    let decided_location = decide_response["location"].to_str().unwrap().to_owned();
    assert_no_credentials_in_url(&decided_location);
    assert!(
        decided_location.contains("/person-token/interaction?code="),
        "{decided_location}"
    );

    // 6b. Following the decide redirect renders the decided completion view:
    // the agent can now fetch the token.
    let (status, _, body) = send(
        app.clone(),
        Method::GET,
        &decided_location,
        cookie_html.clone(),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let page = String::from_utf8(body).unwrap();
    assert!(!page.contains("<script"), "{page}");
    assert!(page.contains("Approved"), "{page}");
    assert!(
        page.contains(&format!("/person-token/pending/{interaction_id}")),
        "completion view must point the agent at its pending poll: {page}"
    );

    // 7. The agent now completes issuance through the existing flow.
    let issue_body = serde_json::json!({"resource": RESOURCE});
    let issue_bytes = serde_json::to_vec(&issue_body).unwrap();
    let digest = content_digest(&issue_bytes);
    let (status, _, body) = send(
        app.clone(),
        Method::POST,
        "/person-token",
        signed_headers(
            "POST",
            "/person-token",
            &public_jwk,
            &private_pem,
            qid_core::util::now_seconds(),
            Some(&digest),
        ),
        Some(issue_body),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert!(json.get("person_token").and_then(|v| v.as_str()).is_some());

    // 8. Deny path works too: open a second interaction for a resource
    // with no active grant yet, and deny it through the no-JS form.
    let open_body = serde_json::json!({"resource": "https://other.example.com", "capabilities": ["interaction"]});
    let open_bytes = serde_json::to_vec(&open_body).unwrap();
    let digest = content_digest(&open_bytes);
    let (status, headers, _) = send(
        app.clone(),
        Method::POST,
        "/person-token",
        signed_headers(
            "POST",
            "/person-token",
            &public_jwk,
            &private_pem,
            qid_core::util::now_seconds(),
            Some(&digest),
        ),
        Some(open_body),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let deny_code = requirement_code(&headers);
    let deny_pending = pending_id(&headers);
    let deny_uri = format!(
        "/person-token/interaction?code={}",
        urlencoding_encode(&deny_code)
    );
    assert_no_credentials_in_url(&deny_uri);
    let (status, _, body) = send(
        app.clone(),
        Method::GET,
        &deny_uri,
        cookie_html.clone(),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let deny_page = String::from_utf8(body).unwrap();
    assert!(!deny_page.contains("<script"), "{deny_page}");
    let deny_action = form_action(&deny_page);
    let deny_form_code = hidden_input(&deny_page, "code");
    let mut deny_headers = cookie_headers.clone();
    deny_headers.insert("origin", HeaderValue::from_static(ISSUER));
    let (status, deny_response, _) = send_form(
        app.clone(),
        Method::POST,
        &deny_action,
        deny_headers,
        &[("code", &deny_form_code), ("decision", "deny")],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let deny_location = deny_response["location"].to_str().unwrap().to_owned();
    assert_no_credentials_in_url(&deny_location);
    let (status, _, body) = send(
        app.clone(),
        Method::GET,
        &deny_location,
        cookie_html.clone(),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let denied_page = String::from_utf8(body).unwrap();
    assert!(denied_page.contains("Denied"), "{denied_page}");
    let (status, _, body) = send(
        app.clone(),
        Method::GET,
        &format!("/person-token/pending/{deny_pending}"),
        signed_headers(
            "GET",
            &format!("/person-token/pending/{deny_pending}"),
            &public_jwk,
            &private_pem,
            qid_core::util::now_seconds(),
            None,
        ),
        None,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "{}",
        String::from_utf8_lossy(&body)
    );

    // 9. Negative: deciding without the session cookie fails closed.
    let mut anon = HeaderMap::new();
    anon.insert("host", HeaderValue::from_static(PS_HOST));
    anon.insert("origin", HeaderValue::from_static(ISSUER));
    let (status, _, _) = send_form(
        app.clone(),
        Method::POST,
        "/person-token/interaction/decide",
        anon,
        &[("code", &deny_code), ("decision", "approve")],
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // 10. Negative: a cross-origin form decide is rejected by the CSRF layer.
    let mut cross = cookie_headers.clone();
    cross.insert("origin", HeaderValue::from_static("https://evil.example"));
    let (status, _, _) = send_form(
        app.clone(),
        Method::POST,
        "/person-token/interaction/decide",
        cross,
        &[("code", &deny_code), ("decision", "approve")],
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

// --- Push-required browser fixtures (mirrors qid-session/tests/password_push.rs) ---
//
// Reuses the storage enrollment pattern (`try_issue_push_registration` +
// `attempt_push_registration`) and the strict COSE device-proof pattern
// (`registration/login_payload` + `verify_login` via the JSON decision
// endpoint) from the session push tests: `push_factor_satisfied` flips to
// unsatisfied only once this device is enrolled, and approval goes through
// the same `push::record_decision` core the JSON API uses. Delivery is
// observed through the same `NotificationTransport` stub the session tests
// use.
