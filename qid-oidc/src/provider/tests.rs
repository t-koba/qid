use super::parse_request_object_payload;
use base64::Engine;

#[test]
fn cimd_requires_explicit_target_and_s256_even_when_optional() {
    use serde_json::json;
    let mut config = qid_core::test_helpers::test_config();
    let realm = &mut config.realms[0];
    realm.protocols.oidc.authorization_code.pkce_required = false;
    let id = "https://app.example.com/client.json";
    let uri = "https://app.example.com/callback";
    let resource = "https://api.example.com/";
    realm.protocols.oauth.cimd_clients.push(
        serde_json::from_value(json!({
            "client_id":id,"resource":resource,"allowed_scopes":["read"],
            "timeout_seconds":1,"max_bytes":1024,"address":"8.8.8.8"
        }))
        .unwrap(),
    );
    let client = serde_json::from_value(json!({
        "id":id,"client_id":id,"realm_id":realm.id,"client_type":"public",
        "token_endpoint_auth_method":"none","redirect_uris":[uri],"grant_types":["authorization_code"]
    })).unwrap();
    let params = json!({"client_id":id,"cimd":true,"response_type":"code","redirect_uri":uri,
        "code_challenge":qid_core::util::sha256_base64url("test verifier"),"code_challenge_method":"S256","scope":"read","resource":resource});
    let validate = |p| {
        super::validate_authorize_request(&config, &serde_json::from_value(p).unwrap(), &client)
    };
    validate(params.clone()).unwrap();
    for (key, value) in [
        ("scope", json!(null)),
        ("scope", json!("read write")),
        ("resource", json!(null)),
        ("code_challenge", json!(null)),
        ("code_challenge_method", json!("plain")),
        ("authorization_details", json!([{"type":"payment"}])),
        ("redirect_uri", json!(format!("{uri}/"))),
        ("cimd", json!(false)),
    ] {
        let mut invalid = params.clone();
        invalid[key] = value;
        assert!(validate(invalid).is_err(), "{key}");
    }
}

#[test]
fn public_clients_require_s256_and_optional_confidential_clients_reject_other_methods() {
    use serde_json::json;

    let mut config = qid_core::test_helpers::test_config();
    let realm = &mut config.realms[0];
    realm.protocols.oidc.authorization_code.pkce_required = false;
    let realm_id = realm.id.clone();
    let uri = "https://app.example.com/callback";
    let make_client = |client_type: &str| -> qid_core::models::Client {
        serde_json::from_value(json!({
            "id": "client-registration",
            "client_id": "client",
            "realm_id": realm_id,
            "client_type": client_type,
            "token_endpoint_auth_method": if client_type == "public" { "none" } else { "client_secret_basic" },
            "redirect_uris": [uri],
            "grant_types": ["authorization_code"]
        }))
        .unwrap()
    };
    let make_request = |challenge: Option<&str>, method: Option<&str>| {
        serde_json::from_value(json!({
            "client_id": "client",
            "response_type": "code",
            "redirect_uri": uri,
            "code_challenge": challenge,
            "code_challenge_method": method
        }))
        .unwrap()
    };
    let valid_challenge = qid_core::util::sha256_base64url("test verifier");
    let validate = |client: &qid_core::models::Client, challenge, method| {
        super::validate_authorize_request(&config, &make_request(challenge, method), client)
    };

    let public = make_client("public");
    assert!(validate(&public, None, None).is_err());
    validate(&public, Some(&valid_challenge), Some("S256")).unwrap();

    let confidential = make_client("confidential");
    validate(&confidential, None, None).unwrap();
    for (challenge, method) in [
        (Some(valid_challenge.as_str()), None),
        (Some(valid_challenge.as_str()), Some("plain")),
        (None, Some("S256")),
        (Some("short"), Some("S256")),
    ] {
        assert!(
            validate(&confidential, challenge, method).is_err(),
            "accepted challenge={challenge:?}, method={method:?}"
        );
    }
}

#[test]
fn loopback_redirect_port_variance_is_limited_to_public_clients() {
    use serde_json::json;

    let config = qid_core::test_helpers::test_config();
    let realm_id = config.realms[0].id.clone();
    let registered = "http://127.0.0.1:3000/callback?tenant=acme";
    let requested = "http://127.0.0.1:51004/callback?tenant=acme";
    let make_client = |client_type: &str| -> qid_core::models::Client {
        serde_json::from_value(json!({
            "id": "client-registration",
            "client_id": "client",
            "realm_id": realm_id,
            "client_type": client_type,
            "token_endpoint_auth_method": if client_type == "public" { "none" } else { "client_secret_basic" },
            "redirect_uris": [registered],
            "grant_types": ["authorization_code"]
        }))
        .unwrap()
    };
    let challenge = qid_core::util::sha256_base64url("test verifier");
    let make_request = |redirect_uri: &str| {
        serde_json::from_value(json!({
            "client_id": "client",
            "response_type": "code",
            "redirect_uri": redirect_uri,
            "code_challenge": challenge,
            "code_challenge_method": "S256"
        }))
        .unwrap()
    };

    let public = make_client("public");
    super::validate_authorize_request(&config, &make_request(requested), &public).unwrap();

    let confidential = make_client("confidential");
    assert!(
        super::validate_authorize_request(&config, &make_request(requested), &confidential)
            .is_err()
    );
    assert!(
        super::validate_authorize_request(&config, &make_request(registered), &confidential)
            .is_ok()
    );
}

#[test]
fn cimd_boundary_admits_suffix_and_blocks_lookalikes() {
    use serde_json::json;
    let mut config = qid_core::test_helpers::test_config();
    let realm = &mut config.realms[0];
    realm.protocols.oidc.authorization_code.pkce_required = false;
    realm.protocols.oauth.resource_servers.push(
        serde_json::from_value(json!({
            "audience": "api://profile",
            "resources": ["https://api.example.com/"],
            "scopes": ["read"]
        }))
        .unwrap(),
    );
    realm.protocols.oauth.cimd_boundary = Some(
        serde_json::from_value(json!({
            "allowed_host_suffixes": ["example.com"],
            "timeout_seconds": 1,
            "max_bytes": 1024,
            "resource": "https://api.example.com/",
            "allowed_scopes": ["read"]
        }))
        .unwrap(),
    );
    assert!(qid_oauth::client_metadata::supported(realm));
    let realm_id = realm.id.clone();
    let uri = "https://sub.example.com/cb";
    let resource = "https://api.example.com/";
    for id in [
        "https://example.com/client",
        "https://sub.example.com/client",
    ] {
        let client = serde_json::from_value(json!({
            "id": id, "client_id": id, "realm_id": realm_id, "client_type": "public",
            "token_endpoint_auth_method": "none", "redirect_uris": [uri],
            "grant_types": ["authorization_code"]
        }))
        .unwrap();
        let params = json!({"client_id": id, "cimd": true, "response_type": "code",
            "redirect_uri": uri, "code_challenge": qid_core::util::sha256_base64url("test verifier"),
            "code_challenge_method": "S256", "scope": "read", "resource": resource});
        super::validate_authorize_request(
            &config,
            &serde_json::from_value(params).unwrap(),
            &client,
        )
        .unwrap();
    }
    for id in [
        "https://evil-example.com/client",
        "https://example.com.evil.com/client",
    ] {
        let client = serde_json::from_value(json!({
            "id": id, "client_id": id, "realm_id": realm_id, "client_type": "public",
            "token_endpoint_auth_method": "none", "redirect_uris": [uri],
            "grant_types": ["authorization_code"]
        }))
        .unwrap();
        let params = json!({"client_id": id, "cimd": true, "response_type": "code",
            "redirect_uri": uri, "code_challenge": qid_core::util::sha256_base64url("test verifier"),
            "code_challenge_method": "S256", "scope": "read", "resource": resource});
        assert!(
            super::validate_authorize_request(
                &config,
                &serde_json::from_value(params).unwrap(),
                &client,
            )
            .is_err(),
            "{id}"
        );
    }
    // Stored path is blocked for any admitted ID.
    let stored: qid_core::models::Client = serde_json::from_value(json!({
        "id": "stored", "client_id": "https://sub.example.com/client",
        "realm_id": realm_id, "client_type": "confidential",
        "token_endpoint_auth_method": "client_secret_basic",
        "redirect_uris": [uri], "grant_types": ["authorization_code"]
    }))
    .unwrap();
    let params = json!({"client_id": "https://sub.example.com/client", "cimd": false,
        "response_type": "code", "redirect_uri": uri,
        "code_challenge": qid_core::util::sha256_base64url("test verifier"), "code_challenge_method": "S256"});
    assert!(
        super::validate_authorize_request(
            &config,
            &serde_json::from_value(params).unwrap(),
            &stored,
        )
        .is_err()
    );
}

#[test]
fn rejects_duplicate_request_object_payload_members() {
    let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(
        br#"{"client_id":"client","redirect_uri":"https://one.example/callback","redirect_uri":"https://two.example/callback"}"#,
    );
    let error = parse_request_object_payload(&format!("header.{payload}.signature"))
        .expect_err("a duplicate payload member is rejected");
    assert!(
        error.message().contains("invalid request object payload"),
        "unexpected error: {}",
        error.message()
    );
}
