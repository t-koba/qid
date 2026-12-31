use super::{
    BearerCredentialError, RedirectUriError, bearer_credential, bearer_token_from,
    client_registration_matches, registered_redirect_uri_matches,
    reject_sender_constrained_bearer_token, validate_authorization_details, validate_redirect_uri,
};
use crate::config::{OAuthProtocolConfig, OAuthResourceServerConfig, ProtocolConfig, RealmConfig};
use axum::http::{HeaderMap, HeaderValue};

#[test]
fn validates_authorization_details_shape() {
    validate_authorization_details(&serde_json::json!([
        {
            "type": "payment_initiation",
            "actions": ["initiate"]
        }
    ]))
    .unwrap();

    assert!(validate_authorization_details(&serde_json::json!({ "type": "payment" })).is_err());
    assert!(validate_authorization_details(&serde_json::json!([])).is_err());
    assert!(validate_authorization_details(&serde_json::json!([{ "actions": ["read"] }])).is_err());
    assert!(validate_authorization_details(&serde_json::json!([{ "type": " " }])).is_err());
}

#[test]
fn bearer_credential_owns_token_syntax_and_named_header_intake() {
    assert_eq!(bearer_credential("Bearer token"), Ok("token"));
    assert_eq!(bearer_credential(" bearer   token "), Ok("token"));
    assert_eq!(
        bearer_credential("Basic token"),
        Err(BearerCredentialError::Scheme)
    );
    assert_eq!(
        bearer_credential("Bearer"),
        Err(BearerCredentialError::Scheme)
    );
    assert_eq!(
        bearer_credential("Bearer   "),
        Err(BearerCredentialError::Scheme)
    );
    assert_eq!(
        bearer_credential("Bearer a b"),
        Err(BearerCredentialError::Malformed)
    );

    let mut headers = HeaderMap::new();
    assert_eq!(bearer_token_from(&headers, "x-test").unwrap(), None);
    headers.insert("x-test", HeaderValue::from_static("Bearer one"));
    assert_eq!(bearer_token_from(&headers, "x-test").unwrap(), Some("one"));
    headers.append("x-test", HeaderValue::from_static("Bearer two"));
    assert!(bearer_token_from(&headers, "x-test").is_err());
}

#[test]
fn redirect_uri_rejects_wildcard_fragment_and_spoofed_loopback() {
    assert_eq!(
        validate_redirect_uri("https://*.example.com/cb"),
        Err(RedirectUriError::Wildcard)
    );
    assert_eq!(
        validate_redirect_uri("https://client.example.com/cb#frag"),
        Err(RedirectUriError::Fragment)
    );
    assert_eq!(
        validate_redirect_uri("http://127.evil.example/cb"),
        Err(RedirectUriError::InsecureScheme)
    );
    assert!(matches!(
        validate_redirect_uri("not a url"),
        Err(RedirectUriError::InvalidUrl(_))
    ));
    assert_eq!(
        validate_redirect_uri("http://app.example.com/cb"),
        Err(RedirectUriError::InsecureScheme)
    );
}

#[test]
fn redirect_uri_rejects_userinfo_and_accepts_query() {
    for uri in [
        "https://user@rp.example/cb",
        "https://@rp.example/cb",
        "https://user:pass@rp.example/cb",
        "https:user@rp.example/cb",
        "HTTPS:user@rp.example/cb",
        "https:/user@rp.example/cb",
        r"https:\user@rp.example/cb",
        r"https:\\user@rp.example/cb",
        "https:///@user@rp.example/cb",
    ] {
        assert!(
            matches!(
                validate_redirect_uri(uri),
                Err(RedirectUriError::InvalidUrl(_))
            ),
            "{uri} should be rejected as userinfo"
        );
    }
    validate_redirect_uri("https://client.example.com/cb?next=%2Fhome")
        .expect("a query in a normal redirect URI is allowed");
}

#[test]
fn redirect_uri_rejects_reserved_response_parameters_in_query() {
    for name in [
        "code",
        "state",
        "iss",
        "error",
        "error_description",
        "response",
        "%63ode",
        "State",
        "CODE",
        "Response",
        "Error",
        "ISS",
        "Error_Description",
    ] {
        let uri = format!("https://client.example.com/cb?{name}=injected");
        assert!(
            matches!(
                validate_redirect_uri(&uri),
                Err(RedirectUriError::InvalidUrl(_))
            ),
            "{uri} should be rejected as a reserved response parameter"
        );
    }
    for uri in [
        "https://client.example.com/cb?tenant=acme",
        "https://client.example.com/cb?tenant=acme&next=%2Fhome&code_challenge=abc",
    ] {
        validate_redirect_uri(uri).expect(uri);
    }
}

#[test]
fn redirect_uri_accepts_https_and_true_loopback_http() {
    for uri in [
        "https://client.example.com/cb",
        "http://localhost:3000/cb",
        "http://127.0.0.1/cb",
        "http://127.1.2.3:8080/cb",
        "http://[::1]/cb",
        "http://[::1]:3000/cb",
    ] {
        validate_redirect_uri(uri).expect(uri);
    }
}

#[test]
fn loopback_redirect_matching_varies_only_the_port_when_enabled() {
    let registered = vec![
        "http://127.0.0.1:3000/callback?tenant=acme".to_string(),
        "http://[::1]:3000/callback?tenant=acme".to_string(),
    ];
    let ipv4 = "http://127.0.0.1:51004/callback?tenant=acme";
    let ipv6 = "http://[::1]:61023/callback?tenant=acme";
    assert!(registered_redirect_uri_matches(&registered, ipv4, true));
    assert!(registered_redirect_uri_matches(&registered, ipv6, true));
    assert!(!registered_redirect_uri_matches(&registered, ipv4, false));
    assert!(registered_redirect_uri_matches(
        &registered,
        "http://127.0.0.1:3000/callback?tenant=acme",
        false
    ));

    for changed in [
        "http://127.0.0.2:51004/callback?tenant=acme",
        "http://127.0.0.1:51004/other?tenant=acme",
        "http://127.0.0.1:51004/callback?tenant=other",
        "https://127.0.0.1:51004/callback?tenant=acme",
        "http://192.0.2.1:51004/callback?tenant=acme",
        "http://localhost:51004/callback?tenant=acme",
    ] {
        assert!(
            !registered_redirect_uri_matches(&registered, changed, true),
            "accepted {changed}"
        );
    }
}

#[test]
fn resolves_registered_resource_audience_and_sender_constraint() {
    let realm = realm_with_resource_servers(vec![
        OAuthResourceServerConfig {
            audience: "api://payments".to_string(),
            resources: vec!["https://api.example.com/payments".to_string()],
            scopes: vec!["payments".to_string()],
            introspection_client_ids: Vec::new(),
            token_exchange_requester_client_ids: Vec::new(),
            require_sender_constraint: false,
            high_risk: true,
        },
        OAuthResourceServerConfig {
            audience: "api://profile".to_string(),
            resources: vec!["https://api.example.com/profile".to_string()],
            scopes: vec!["profile".to_string()],
            introspection_client_ids: Vec::new(),
            token_exchange_requester_client_ids: Vec::new(),
            require_sender_constraint: false,
            high_risk: false,
        },
    ]);
    let cnf = serde_json::json!({"jkt": "thumbprint"});
    let audiences = super::resolve_token_audience(
        &realm,
        &[],
        &["https://api.example.com/payments".to_string()],
        &["payments".to_string()],
        Some(&cnf),
    )
    .unwrap();
    assert_eq!(audiences, vec!["api://payments"]);
    assert!(
        super::resolve_token_audience(
            &realm,
            &["api://payments".to_string()],
            &[],
            &["payments".to_string()],
            None,
        )
        .is_err()
    );
    assert!(
        super::resolve_token_audience(
            &realm,
            &["api://payments".to_string()],
            &["https://api.example.com/profile".to_string()],
            &["payments".to_string()],
            Some(&cnf),
        )
        .is_err()
    );
    assert!(
        super::resolve_token_audience(
            &realm,
            &["api://profile".to_string()],
            &[],
            &["payments".to_string()],
            Some(&cnf),
        )
        .is_err()
    );
}

#[test]
fn explicit_targets_require_registered_resource_servers() {
    let realm = realm_with_resource_servers(Vec::new());
    // Untargeted grants keep the client-audience fallback at issuance;
    // the resolver returns no target for issuance to fill in.
    assert_eq!(
        super::resolve_token_audience(&realm, &[], &[], &[], None).unwrap(),
        Vec::<String>::new()
    );
    assert_eq!(
        super::resolve_authorization_audience(&realm, &[], &[], &[]).unwrap(),
        Vec::<String>::new()
    );
    // An explicitly chosen target must be checked against a registration,
    // even when the realm has no resource servers at all.
    assert!(
        super::resolve_token_audience(&realm, &["api://unregistered".to_string()], &[], &[], None,)
            .is_err()
    );
    assert!(
        super::resolve_token_audience(
            &realm,
            &[],
            &["https://api.example.com/unregistered".to_string()],
            &[],
            None,
        )
        .is_err()
    );
    assert!(
        super::resolve_authorization_audience(
            &realm,
            &["api://unregistered".to_string()],
            &[],
            &[],
        )
        .is_err()
    );
}

#[test]
fn rejects_cnf_without_usable_sender_key() {
    let mut target = server("api://workload", Vec::new());
    target.require_sender_constraint = true;
    let realm = realm_with_resource_servers(vec![target]);
    let audience = vec!["api://workload".to_string()];
    let resolve = |cnf: &serde_json::Value| {
        super::resolve_token_audience(&realm, &audience, &[], &[], Some(cnf))
    };

    let empty = serde_json::json!({});
    let unrelated = serde_json::json!({ "other": "value" });
    let jkt = serde_json::json!({ "jkt": "thumbprint" });
    let x5t = serde_json::json!({ "x5t#S256": "abc" });
    assert!(resolve(&empty).is_err());
    assert!(resolve(&unrelated).is_err());
    assert_eq!(resolve(&jkt).unwrap(), audience);
    assert_eq!(resolve(&x5t).unwrap(), audience);
}

fn server(audience: &str, scopes: Vec<&str>) -> OAuthResourceServerConfig {
    OAuthResourceServerConfig {
        audience: audience.to_string(),
        resources: Vec::new(),
        scopes: scopes.into_iter().map(str::to_string).collect(),
        introspection_client_ids: Vec::new(),
        token_exchange_requester_client_ids: Vec::new(),
        require_sender_constraint: false,
        high_risk: false,
    }
}

#[test]
fn untargeted_grants_need_no_resource_in_realms_with_servers() {
    let realm = realm_with_resource_servers(vec![server("api://reader", vec!["read"])]);
    // A plain OIDC login names no target: it must resolve to no audience
    // instead of being refused for lacking one.
    assert_eq!(
        super::resolve_token_audience(&realm, &[], &[], &["openid".to_string()], None).unwrap(),
        Vec::<String>::new()
    );
    assert_eq!(
        super::resolve_authorization_audience(&realm, &[], &[], &["openid".to_string()]).unwrap(),
        Vec::<String>::new()
    );
}

#[test]
fn scope_ceiling_applies_per_target() {
    let realm = realm_with_resource_servers(vec![
        server("api://reader", vec!["read"]),
        server("api://admin", vec!["admin"]),
    ]);
    // Single restrictive target still enforces its ceiling.
    assert!(
        super::resolve_token_audience(
            &realm,
            &["api://reader".to_string()],
            &[],
            &["admin".to_string()],
            None,
        )
        .is_err()
    );
    // Adding a permissive target must not widen the restrictive ceiling.
    assert!(
        super::resolve_token_audience(
            &realm,
            &["api://reader".to_string(), "api://admin".to_string()],
            &[],
            &["admin".to_string()],
            None,
        )
        .is_err()
    );
    // A scope inside every selected ceiling succeeds with both audiences.
    let audiences = super::resolve_token_audience(
        &realm_with_resource_servers(vec![
            server("api://reader", vec!["read", "admin"]),
            server("api://admin", vec!["admin"]),
        ]),
        &["api://reader".to_string(), "api://admin".to_string()],
        &[],
        &["admin".to_string()],
        None,
    )
    .unwrap();
    assert_eq!(audiences, vec!["api://admin", "api://reader"]);
}

#[test]
fn unrestricted_target_imposes_no_scope_ceiling() {
    let realm = realm_with_resource_servers(vec![
        server("api://open", Vec::new()),
        server("api://reader", vec!["read"]),
    ]);
    assert!(
        super::resolve_token_audience(
            &realm,
            &["api://open".to_string(), "api://reader".to_string()],
            &[],
            &["read".to_string()],
            None,
        )
        .is_ok()
    );
    assert!(
        super::resolve_token_audience(
            &realm,
            &["api://open".to_string()],
            &[],
            &["anything".to_string()],
            None,
        )
        .is_ok()
    );
}

#[test]
fn bearer_adapters_reject_any_cnf_claim() {
    use std::collections::HashMap;

    let unbound = crate::jwt::JwtClaims {
        iss: None,
        sub: None,
        aud: None,
        exp: None,
        nbf: None,
        iat: None,
        jti: None,
        extra: HashMap::new(),
    };
    assert!(reject_sender_constrained_bearer_token(&unbound).is_ok());

    for cnf in [
        serde_json::json!({"jkt": "thumbprint"}),
        serde_json::json!({"x5t#S256": "thumbprint"}),
        serde_json::json!({}),
        serde_json::json!(null),
    ] {
        let constrained = crate::jwt::JwtClaims {
            iss: None,
            sub: None,
            aud: None,
            exp: None,
            nbf: None,
            iat: None,
            jti: None,
            extra: HashMap::from([("cnf".to_string(), cnf)]),
        };
        assert!(
            reject_sender_constrained_bearer_token(&constrained).is_err(),
            "cnf-bearing token must fail closed as a bearer credential"
        );
    }
}

fn registration_client(id: &str, client_id: &str) -> crate::models::Client {
    crate::models::Client {
        id: id.to_string(),
        realm_id: "test".to_string(),
        client_id: client_id.to_string(),
        client_type: crate::models::ClientType::Public,
        token_endpoint_auth_method: "none".to_string(),
        client_secret_hash: None,
        mtls_certificate_thumbprints: Vec::new(),
        jwks: serde_json::json!({ "keys": [] }),
        redirect_uris: Vec::new(),
        grant_types: Vec::new(),
        client_name: None,
        client_uri: None,
        logo_uri: None,
        contacts: Vec::new(),
        post_logout_redirect_uris: Vec::new(),
        default_max_age: None,
        require_auth_time: false,
        sector_identifier_uri: None,
        subject_type: None,
        backchannel_logout_uri: None,
        frontchannel_logout_uri: None,
        backchannel_client_notification_endpoint: None,
        require_pushed_authorization_requests: false,
    }
}

#[test]
fn registration_binds_grant_to_live_registration() {
    let live = registration_client("reg-new", "public-id");
    assert!(client_registration_matches(Some("reg-new"), &live));
    assert!(!client_registration_matches(Some("reg-old"), &live));
    assert!(!client_registration_matches(None, &live));
    let empty = registration_client("", "public-id");
    assert!(!client_registration_matches(Some(""), &empty));
}

fn realm_with_resource_servers(resource_servers: Vec<OAuthResourceServerConfig>) -> RealmConfig {
    RealmConfig {
        client_callback_destinations: Default::default(),
        pairwise_subject_secret: None,
        pairwise_sector_memberships: Default::default(),

        id: "test".to_string(),
        issuer: "https://id.example.com".to_string(),
        display_name: None,
        tenant_id: None,
        clients: Vec::new(),
        protocols: ProtocolConfig {
            oauth: OAuthProtocolConfig {
                resource_servers,
                ..OAuthProtocolConfig::default()
            },
            ..ProtocolConfig::default()
        },
        authentication: Default::default(),
        sessions: Default::default(),
        pep_registrations: Default::default(),
        policy: Default::default(),
    }
}
