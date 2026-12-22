use super::*;

#[test]
fn builds_assertion_request_from_valid_authn_request() {
    let sp = import_sp_metadata(&sp_metadata()).unwrap();
    let req = inspect_saml_authn_request(&authn_request_xml(), None).unwrap();
    let assertion_req = build_assertion_request_from_authn(
        &req,
        &sp,
        "https://idp.example.com/realms/corp",
        test_subject(None, &[]),
        1_000,
        300,
        Some("session-1".to_string()),
    )
    .unwrap();
    assert_eq!(assertion_req.request_id.as_deref(), Some("req-123"));
    assert_eq!(assertion_req.sp_entity_id, sp.entity_id);
    assert_eq!(assertion_req.acs_url, sp.acs_url);
    assert_eq!(assertion_req.name_id_format, EMAIL_NAME_ID_FORMAT);
    assert_eq!(assertion_req.not_on_or_after, 1_300);
    let issued = build_saml_response(&assertion_req, Some(&test_pairwise_secret())).unwrap();
    assert!(issued.xml.contains("InResponseTo=\"req-123\""));
    assert!(issued.xml.contains("SessionIndex=\"session-1\""));
}

#[test]
fn builds_subject_and_post_response_from_browser_session() {
    let browser_subject = SamlBrowserSubject {
        session: test_session(Some("urn:qid:acr:password"), &["pwd"]),
        user: User {
            id: "user-1".to_string(),
            realm_id: "corp".to_string(),
            email: Some("alice@example.com".to_string()),
            email_verified: true,
            display_name: Some("Alice Example".to_string()),
            failed_login_attempts: 0,
            locked_until: None,
            org: None,
        },
    };
    assert!(is_active_session_for_realm(
        &browser_subject.session,
        "corp"
    ));
    let subject = subject_from_browser_session(&browser_subject);
    assert_eq!(subject.user_id, "user-1");
    assert_eq!(subject.email.as_deref(), Some("alice@example.com"));
    assert_eq!(subject.display_name.as_deref(), Some("Alice Example"));

    let issued = SamlIssuedResponse {
        response_id: "resp-1".to_string(),
        assertion_id: "assert-1".to_string(),
        xml: "<samlp:Response/>".to_string(),
    };
    let post = build_saml_post_response(&issued, "https://sp.example.com/acs", Some("/app/home"));
    assert_eq!(post.acs_url, "https://sp.example.com/acs");
    assert_eq!(post.relay_state.as_deref(), Some("/app/home"));
    assert!(post.html.contains("name=\"SAMLResponse\""));
    assert!(post.html.contains("name=\"RelayState\""));
    assert!(post.html.contains("document.forms[0].submit()"));
}

#[test]
fn cookie_and_session_checks_are_strict() {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::COOKIE,
        "other=x; qid_session=sid-1; theme=light".parse().unwrap(),
    );
    assert_eq!(
        extract_cookie(&headers, "qid_session").as_deref(),
        Some("sid-1")
    );
    assert!(extract_cookie(&headers, "missing").is_none());

    headers.insert(
        header::COOKIE,
        "qid_session=sid-1; qid_session=sid-2".parse().unwrap(),
    );
    assert!(extract_cookie(&headers, "qid_session").is_none());

    let mut session = test_session(None, &[]);
    assert!(is_active_session_for_realm(&session, "corp"));
    assert!(!is_active_session_for_realm(&session, "other"));
    session.revoked = true;
    assert!(!is_active_session_for_realm(&session, "corp"));
}

#[test]
fn validates_relay_state_policy() {
    let policy = SamlRelayStatePolicy {
        max_len: 16,
        allowed_prefixes: vec!["/app".to_string()],
    };
    validate_relay_state(Some("/app/home"), &policy).unwrap();
    assert_bad_request(validate_relay_state(Some("https://evil.example"), &policy));
    assert_bad_request(validate_relay_state(Some("/app/home\nx"), &policy));
}
