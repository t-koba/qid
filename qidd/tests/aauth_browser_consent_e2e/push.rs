use super::*;

#[tokio::test]
async fn browser_push_approval_on_person_server_host() {
    let (app, state, public_jwk, private_pem, delivery, device_key, _dir) = setup_push().await;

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

    let page_uri = format!(
        "/person-token/interaction?code={}",
        urlencoding_encode(&code)
    );
    assert_no_credentials_in_url(&page_uri);
    let mut no_cookie = HeaderMap::new();
    no_cookie.insert("host", HeaderValue::from_static(PS_HOST));
    let mut html_headers = no_cookie.clone();
    html_headers.insert("accept", HeaderValue::from_static("text/html"));

    // 2. Form sign-in with valid credentials starts a push challenge and
    // renders the no-JS approval-pending page (no session yet).
    let (status, _, body) = send(
        app.clone(),
        Method::GET,
        &page_uri,
        html_headers.clone(),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let page = String::from_utf8(body).unwrap();
    let signin_action = form_action(&page);
    assert_eq!(signin_action, "/person-token/interaction/signin", "{page}");
    let signin_return_to = hidden_input(&page, "return_to");
    assert_eq!(signin_return_to, page_uri);

    let mut form_headers = no_cookie.clone();
    form_headers.insert("origin", HeaderValue::from_static(ISSUER));
    let (status, pending_headers, body) = send_form(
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
        StatusCode::ACCEPTED,
        "{}",
        String::from_utf8_lossy(&body)
    );
    // A push challenge was actually started: the delivery stub observed it.
    assert_eq!(delivery.requests.lock().unwrap().len(), 1);
    let sent = delivery.requests.lock().unwrap().last().unwrap().clone();
    assert_eq!(
        sent.channel,
        qid_core::notification::NotificationChannel::Push
    );
    assert_eq!(sent.recipient, "account-owned-destination");
    // No session is created before approval.
    assert!(
        !has_session_cookie(&pending_headers),
        "pending must not set a session cookie: {pending_headers:?}"
    );
    let push_cookie =
        push_binding_cookie(&pending_headers).expect("pending must set the push binding cookie");
    assert!(push_cookie.starts_with("__Host-qid-password-push="));
    for protection in [
        "HttpOnly",
        "Secure",
        "SameSite=Strict",
        "Path=/",
        "Max-Age=",
    ] {
        let raw: Vec<String> = pending_headers
            .get_all("set-cookie")
            .iter()
            .filter_map(|v| v.to_str().ok().map(str::to_owned))
            .collect();
        assert!(
            raw.iter().any(|v| v.contains(protection)),
            "push cookie must carry {protection}: {raw:?}"
        );
    }
    let csp = pending_headers
        .get("content-security-policy")
        .expect("production CSP must be present")
        .to_str()
        .unwrap()
        .to_owned();
    assert!(csp.contains("script-src 'none'"), "{csp}");
    assert!(
        pending_headers["content-type"]
            .to_str()
            .unwrap()
            .starts_with("text/html"),
        "{pending_headers:?}"
    );
    let page = String::from_utf8(body).unwrap();
    assert!(!page.contains("<script"), "{page}");
    assert!(page.contains("Approve sign-in"), "{page}");
    assert_no_credentials_in_url(&page);
    let push_action = form_action(&page);
    assert_eq!(
        push_action, "/person-token/interaction/signin/push",
        "{page}"
    );
    let challenge_id = hidden_input(&page, "challenge_id");
    let push_user_id = hidden_input(&page, "user_id");
    assert_eq!(push_user_id, OWNER);
    let push_return_to = hidden_input(&page, "return_to");
    assert_eq!(push_return_to, page_uri);
    assert!(
        !page.contains(PASSWORD),
        "challenge page must not echo credentials"
    );
    // Display-only transaction number matches the device delivery.
    assert!(
        page.contains(sent.data_json["transaction_number"].as_str().unwrap()),
        "{page}"
    );
    assert_eq!(
        challenge_id,
        sent.data_json["challenge_id"].as_str().unwrap()
    );
    // The challenge is stored and still undecided.
    let stored = state
        .repo
        .get_push_login(&RealmId::from(REALM), OWNER, &challenge_id)
        .await
        .unwrap()
        .expect("push challenge must be stored");
    assert!(stored.decision.is_none());
    assert_eq!(stored.user_id, OWNER);

    // 3. Completion POST before approval renders pending again with no
    // session cookie.
    let mut push_headers = no_cookie.clone();
    push_headers.insert("origin", HeaderValue::from_static(ISSUER));
    push_headers.insert("cookie", push_cookie.parse().unwrap());
    let (status, waiting_headers, body) = send_form(
        app.clone(),
        Method::POST,
        &push_action,
        push_headers.clone(),
        &[
            ("challenge_id", &challenge_id),
            ("user_id", &push_user_id),
            ("return_to", &push_return_to),
        ],
    )
    .await;
    assert_eq!(
        status,
        StatusCode::ACCEPTED,
        "{}",
        String::from_utf8_lossy(&body)
    );
    assert!(
        !has_session_cookie(&waiting_headers),
        "waiting must not set a session cookie: {waiting_headers:?}"
    );
    let waiting_page = String::from_utf8(body).unwrap();
    assert!(waiting_page.contains("Still waiting"), "{waiting_page}");
    assert!(!waiting_page.contains("<script"), "{waiting_page}");

    // 3b. Swapped hidden fields and a missing binding both fail closed
    // with no session, exactly as the JSON API rejects them.
    let mut swapped = push_headers.clone();
    swapped.insert("cookie", push_cookie.parse().unwrap());
    let (status, swapped_headers, _) = send_form(
        app.clone(),
        Method::POST,
        &push_action,
        swapped,
        &[
            ("challenge_id", &challenge_id),
            ("user_id", "other-user"),
            ("return_to", &push_return_to),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(!has_session_cookie(&swapped_headers));
    let mut anon_push = no_cookie.clone();
    anon_push.insert("origin", HeaderValue::from_static(ISSUER));
    let (status, anon_headers, _) = send_form(
        app.clone(),
        Method::POST,
        &push_action,
        anon_push,
        &[
            ("challenge_id", &challenge_id),
            ("user_id", &push_user_id),
            ("return_to", &push_return_to),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(!has_session_cookie(&anon_headers));

    // 4. The device approves through the existing JSON decision path.
    let nonce = sent.data_json["nonce"].as_str().unwrap().to_owned();
    let proof = push_sign(
        &device_key,
        qid_mfa::push::login_payload(&stored, &nonce, PushDecision::Approve).unwrap(),
    );
    let decision_path = "/api/v1/test/auth/password/push/decision";
    let mut decision_headers = HeaderMap::new();
    decision_headers.insert("host", HeaderValue::from_static(PS_HOST));
    let (status, _, body) = send(
        app.clone(),
        Method::POST,
        decision_path,
        decision_headers,
        Some(serde_json::json!({
            "realm_id": REALM,
            "user_id": OWNER,
            "challenge_id": challenge_id,
            "nonce": nonce,
            "decision": PushDecision::Approve,
            "proof": PUSH_URL_SAFE.encode(proof),
        })),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::NO_CONTENT,
        "{}",
        String::from_utf8_lossy(&body)
    );

    // 5. Completion POST after approval sets the session cookie and 303
    // redirects to the interaction, clearing the push binding.
    let (status, complete_headers, body) = send_form(
        app.clone(),
        Method::POST,
        &push_action,
        push_headers.clone(),
        &[
            ("challenge_id", &challenge_id),
            ("user_id", &push_user_id),
            ("return_to", &push_return_to),
        ],
    )
    .await;
    assert_eq!(
        status,
        StatusCode::SEE_OTHER,
        "{}",
        String::from_utf8_lossy(&body)
    );
    let location = complete_headers["location"].to_str().unwrap().to_owned();
    assert_eq!(location, page_uri, "{location}");
    assert_no_credentials_in_url(&location);
    assert!(
        has_session_cookie(&complete_headers),
        "approved completion must set a session cookie: {complete_headers:?}"
    );
    let raw: Vec<String> = complete_headers
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok().map(str::to_owned))
        .collect();
    assert!(
        raw.iter()
            .any(|v| v.starts_with("__Host-qid-password-push=") && v.contains("Max-Age=0")),
        "approved completion must clear the push binding: {raw:?}"
    );
    let session = raw
        .iter()
        .find(|v| v.starts_with("__Host-qid=") && !v.starts_with("__Host-qid-password-push="))
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .strip_prefix("__Host-qid=")
        .unwrap()
        .to_owned();

    // 6. Following the redirect lands on the consent page; approve through
    // the no-JS decide form and the agent is issued a token.
    let mut cookie_headers = HeaderMap::new();
    cookie_headers.insert("host", HeaderValue::from_static(PS_HOST));
    cookie_headers.insert("cookie", format!("__Host-qid={session}").parse().unwrap());
    let mut cookie_html = cookie_headers.clone();
    cookie_html.insert("accept", HeaderValue::from_static("text/html"));
    let (status, _, body) = send(
        app.clone(),
        Method::GET,
        &location,
        cookie_html.clone(),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let page = String::from_utf8(body).unwrap();
    assert!(page.contains(AGENT), "{page}");
    assert!(page.contains(RESOURCE), "{page}");
    let decide_action = form_action(&page);
    assert_eq!(decide_action, "/person-token/interaction/decide", "{page}");
    let decide_code = hidden_input(&page, "code");
    let mut decide_headers = cookie_headers.clone();
    decide_headers.insert("origin", HeaderValue::from_static(ISSUER));
    let (status, _decide_response, body) = send_form(
        app.clone(),
        Method::POST,
        &decide_action,
        decide_headers,
        &[("code", &decide_code), ("decision", "approve")],
    )
    .await;
    assert_eq!(
        status,
        StatusCode::SEE_OTHER,
        "{}",
        String::from_utf8_lossy(&body)
    );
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
}
