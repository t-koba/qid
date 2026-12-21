use super::*;

fn client_with_method(method: &str) -> Client {
    serde_json::from_value(serde_json::json!({
        "id": "client-id",
        "realm_id": "realm",
        "client_id": "client",
        "client_type": "confidential",
        "token_endpoint_auth_method": method,
        "redirect_uris": [],
        "grant_types": [],
    }))
    .unwrap()
}

#[test]
fn credential_precedence_and_method_resolution_are_shared() {
    let basic = BasicClientAuth {
        client_id: "basic-client".to_string(),
        client_secret: "secret".to_string(),
    };
    let mtls_client = client_with_method("tls_client_auth");
    let all = ClientCredentials {
        client_assertion: Some("assertion"),
        asserted_client_id: Some("jwt-client"),
        basic: Some(&basic),
        form_client_secret: Some("form-secret"),
        mtls_x5t_s256: Some("thumbprint"),
    };
    assert_eq!(
        all.routed_client_id(Some("form-client")),
        Some("jwt-client")
    );
    assert_eq!(all.used_auth_method(&mtls_client), "private_key_jwt");

    let without_assertion = ClientCredentials {
        asserted_client_id: None,
        ..all
    };
    assert_eq!(
        without_assertion.routed_client_id(Some("form-client")),
        Some("basic-client")
    );
    assert_eq!(
        without_assertion.used_auth_method(&mtls_client),
        "client_secret_basic"
    );

    let without_basic = ClientCredentials {
        basic: None,
        ..without_assertion
    };
    assert_eq!(
        without_basic.routed_client_id(Some("form-client")),
        Some("form-client")
    );
    assert_eq!(
        without_basic.used_auth_method(&client_with_method("client_secret_post")),
        "client_secret_post"
    );

    let certificate_only = ClientCredentials {
        form_client_secret: None,
        ..without_basic
    };
    assert_eq!(
        certificate_only.used_auth_method(&mtls_client),
        "tls_client_auth"
    );
    // A certificate binds a token but never replaces a different method.
    assert_eq!(
        certificate_only.used_auth_method(&client_with_method("client_secret_basic")),
        "none"
    );
}

#[test]
fn stronger_credential_must_match_routed_client_id() {
    assert!(reject_client_id_mismatch("client", None).is_ok());
    assert!(reject_client_id_mismatch("client", Some("client")).is_ok());
    let error = reject_client_id_mismatch("client", Some("other")).unwrap_err();
    assert_eq!(
        error.message(),
        "unauthorized: authenticated client does not match request client_id"
    );
}

#[test]
fn shared_mtls_verifier_requires_a_registered_thumbprint() {
    let mut client = client_with_method("tls_client_auth");
    client.mtls_certificate_thumbprints = vec!["registered".to_string()];
    assert!(verify_mtls_thumbprint(&client, Some("registered")).is_ok());
    assert_eq!(
        verify_mtls_thumbprint(&client, None).unwrap_err().message(),
        "unauthorized: mTLS client certificate is required"
    );
    assert_eq!(
        verify_mtls_thumbprint(&client, Some("other"))
            .unwrap_err()
            .message(),
        "unauthorized: mTLS certificate thumbprint is not allowed"
    );
    client.mtls_certificate_thumbprints.clear();
    assert_eq!(
        verify_mtls_thumbprint(&client, Some("registered"))
            .unwrap_err()
            .message(),
        "unauthorized: mTLS certificate thumbprint is not configured"
    );
}
