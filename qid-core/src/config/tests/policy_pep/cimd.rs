use super::super::*;

fn cimd_config() -> QidConfig {
    let mut config = minimal_config();
    config.realms[0].protocols.oauth = serde_json::from_value(serde_json::json!({
        "resource_servers":[{"audience":"api://payments","resources":["https://api.example/pay"],"scopes":["read","write"]}],
        "cimd_clients":[{"client_id":"https://rp.example/client?version=1","address":"1.1.1.1",
            "timeout_seconds":2,"max_bytes":4096,"resource":"https://api.example/pay","allowed_scopes":["read"]}]
    })).unwrap();
    config
}

#[test]
fn cimd_exact_lookup_and_request_limits() {
    assert!(OAuthProtocolConfig::default().cimd_clients.is_empty());
    assert!(
        OAuthProtocolConfig::default()
            .oauth2_1_code_redemption_client_ids
            .is_empty()
    );
    let parsed: OAuthProtocolConfig = serde_json::from_value(serde_json::json!({
        "oauth2_1_code_redemption_client_ids": ["draft-client"]
    }))
    .unwrap();
    assert_eq!(parsed.oauth2_1_code_redemption_client_ids, ["draft-client"]);
    let config = cimd_config();
    config.validate().unwrap();
    let oauth = &config.realms[0].protocols.oauth;
    assert!(oauth.cimd_client("https://rp.example/client").is_none());
    let policy = oauth
        .cimd_client("https://rp.example/client?version=1")
        .unwrap();
    let resources = [policy.resource.clone()];
    let read = ["read".to_string()];
    assert!(policy.allows(&resources, &read));
    assert!(!policy.allows(&[], &read));
    assert!(!policy.allows(&["api://payments".into()], &read));
    assert!(!policy.allows(&[policy.resource.clone(), policy.resource.clone()], &read));
    assert!(!policy.allows(&resources, &[]));
    assert!(!policy.allows(&resources, &["read".into(), "write".into()]));
}

#[test]
fn cimd_rejects_invalid_sources_and_targets() {
    let reject = |change: fn(&mut CimdClientConfig)| {
        let mut config = cimd_config();
        change(&mut config.realms[0].protocols.oauth.cimd_clients[0]);
        assert!(
            config
                .validate()
                .unwrap_err()
                .message()
                .contains("cimd_clients")
        );
    };
    reject(|p| p.client_id = "https://RP.example/client".into());
    reject(|p| p.client_id = "https://1.1.1.1/client".into());
    reject(|p| p.address = "::1".parse().unwrap());
    reject(|p| p.timeout_seconds = 0);
    reject(|p| p.max_bytes = 0);
    reject(|p| p.resource = "api://payments".into());
    reject(|p| p.allowed_scopes.push("other".into()));
    reject(|p| p.allowed_scopes.clear());
    let mut config = cimd_config();
    config.realms[0].protocols.oauth.resource_servers[0]
        .scopes
        .clear();
    config.validate().unwrap();
    for scope in [
        "",
        "read",
        "read write",
        "réad",
        "a\\b",
        "a\"b",
        "openid",
        "offline_access",
    ] {
        config.realms[0].protocols.oauth.cimd_clients[0].allowed_scopes =
            vec!["read".into(), scope.into()];
        assert!(config.validate().is_err(), "{scope}");
    }
}

#[test]
fn cimd_id_is_reserved_across_realms() {
    let mut config = cimd_config();
    let mut other = config.realms[0].clone();
    other.id = "other".into();
    other.issuer = "https://id.example.com/realms/other".into();
    config.realms.push(other);
    assert!(
        config
            .validate()
            .unwrap_err()
            .message()
            .contains("duplicate CIMD")
    );
    let policy = config.realms[1].protocols.oauth.cimd_clients.pop().unwrap();
    config.realms[1].clients.push(
        serde_json::from_value(serde_json::json!({
            "client_id":policy.client_id,"redirect_uris":["https://rp.example/cb"]
        }))
        .unwrap(),
    );
    assert!(
        config
            .validate()
            .unwrap_err()
            .message()
            .contains("static client_id collision")
    );
    config.realms.reverse();
    assert!(
        config
            .validate()
            .unwrap_err()
            .message()
            .contains("static client_id collision")
    );
}

fn cimd_boundary_config() -> QidConfig {
    let mut config = cimd_config();
    config.realms[0].protocols.oauth.cimd_boundary = Some(
        serde_json::from_value(serde_json::json!({
            "allowed_host_suffixes": ["example.com"],
            "timeout_seconds": 2,
            "max_bytes": 4096,
            "resource": "https://api.example/pay",
            "allowed_scopes": ["read"]
        }))
        .unwrap(),
    );
    config
}

#[test]
fn cimd_boundary_validates_and_admits() {
    let config = cimd_boundary_config();
    config.validate().unwrap();
    let oauth = &config.realms[0].protocols.oauth;
    assert!(oauth.cimd_boundary.is_some());
    // Exact entry wins over the boundary on an exact ID match.
    let exact_id = "https://rp.example/client?version=1";
    let admission = oauth.cimd_admission(exact_id).unwrap();
    assert!(matches!(admission, CimdAdmission::Exact(_)));
    assert!(!admission.is_boundary());
    // Boundary exact-host and subdomain matches.
    for id in [
        "https://example.com/client",
        "https://sub.example.com/client",
        "https://deep.sub.example.com/client?x=1",
    ] {
        let admission = oauth.cimd_admission(id).unwrap();
        assert!(admission.is_boundary(), "{id}");
        let resource = ["https://api.example/pay".to_string()];
        let scopes = ["read".to_string()];
        assert!(admission.allows(&resource, &scopes));
        assert!(!admission.allows(&[], &scopes));
        assert!(!admission.allows(&resource, &[]));
    }
    // Lookalikes and IP hosts never match.
    for id in [
        "https://evil-example.com/client",
        "https://example.com.evil.com/client",
        "https://1.1.1.1/client",
        "https://other.example/client",
        "http://example.com/client",
        "https://example.com",
    ] {
        assert!(oauth.cimd_admission(id).is_none(), "{id}");
    }
    // allows() mirrors exact scope/resource rules.
    let admission = oauth
        .cimd_admission("https://sub.example.com/client")
        .unwrap();
    assert_eq!(admission.timeout(), std::time::Duration::from_secs(2));
    assert_eq!(admission.max_bytes(), 4096);
    assert_eq!(admission.resource(), "https://api.example/pay");
    assert_eq!(admission.allowed_scopes(), &["read".to_string()]);
    let resource = ["https://api.example/pay".to_string()];
    assert!(admission.allows(&resource, &["read".to_string()]));
    assert!(!admission.allows(&resource, &["write".to_string()]));
    assert!(!admission.allows(
        &["https://api.example/other".to_string()],
        &["read".to_string()]
    ));
}

#[test]
fn cimd_boundary_rejects_invalid() {
    fn check(config: QidConfig) {
        let err = config.validate().unwrap_err();
        assert!(
            err.message().contains("protocols.oauth.cimd_boundary"),
            "{}",
            err.message()
        );
    }
    fn mutate(change: fn(&mut crate::config::CimdBoundaryConfig)) -> QidConfig {
        let mut config = cimd_boundary_config();
        change(
            config.realms[0]
                .protocols
                .oauth
                .cimd_boundary
                .as_mut()
                .unwrap(),
        );
        config
    }
    check(mutate(|b| b.allowed_host_suffixes.clear()));
    check(mutate(|b| {
        b.allowed_host_suffixes = vec!["example.com".into(), "example.com".into()];
    }));
    for suffix in [
        "example",
        "Example.com",
        "example..com",
        ".example.com",
        "example.com.",
        "-example.com",
        "example-.com",
        "ex_ample.com",
        "1.1.1.1",
        "::1",
    ] {
        let mut config = cimd_boundary_config();
        config.realms[0]
            .protocols
            .oauth
            .cimd_boundary
            .as_mut()
            .unwrap()
            .allowed_host_suffixes = vec![suffix.into()];
        check(config);
    }
    check(mutate(|b| b.timeout_seconds = 0));
    check(mutate(|b| b.max_bytes = 0));
    check(mutate(|b| b.resource = "api://payments".into()));
    check(mutate(|b| {
        b.resource = "https://api.example/unknown".into()
    }));
    check(mutate(|b| b.allowed_scopes.clear()));
    check(mutate(|b| {
        b.allowed_scopes = vec!["read".into(), "read".into()];
    }));
    for scope in ["openid", "offline_access"] {
        let mut config = cimd_boundary_config();
        config.realms[0]
            .protocols
            .oauth
            .cimd_boundary
            .as_mut()
            .unwrap()
            .allowed_scopes = vec![scope.into()];
        check(config);
    }
    check(mutate(|b| b.allowed_scopes = vec!["other".into()]));
    let mut config = cimd_boundary_config();
    config.realms[0].protocols.oauth.resource_servers[0]
        .scopes
        .clear();
    config.validate().unwrap();
}
