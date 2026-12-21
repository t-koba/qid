use super::*;

const USER: &str = "/scim/v2/Users/user-1";

#[test]
fn scim_user_response_never_exposes_directory_provider_id() {
    let user = ScimUser {
        id: "user-1".to_string(),
        realm_id: "corp".to_string(),
        external_id: Some("uid=alice,dc=example,dc=com".to_string()),
        user_name: "alice@example.com".to_string(),
        name_json: serde_json::json!({}),
        emails_json: serde_json::json!([]),
        enterprise_json: serde_json::json!({
            "source": "urn:qid:directory:ldap",
            "department": "Platform",
        }),
        custom_attributes: Default::default(),
        directory_provider_id: Some("ad-main".to_string()),
        deprovisioned_at: None,
        active: true,
    };
    let body = scim_user(user, None, &Default::default(), USER).1;
    assert_eq!(body["userName"], "alice@example.com");
    // Server-owned ownership stays out of the wire projection, even when set.
    assert!(body.get("directory_provider_id").is_none());
    assert!(body.get("directoryProviderId").is_none());
    assert_eq!(body[ENTERPRISE_USER_SCHEMA]["department"], "Platform");
}

fn lifecycle_user(deprovisioned_at: Option<u64>, enterprise: serde_json::Value) -> ScimUser {
    ScimUser {
        id: "user-1".to_string(),
        realm_id: "corp".to_string(),
        external_id: None,
        user_name: "alice@example.com".to_string(),
        name_json: serde_json::json!({}),
        emails_json: serde_json::json!([]),
        enterprise_json: enterprise,
        custom_attributes: Default::default(),
        directory_provider_id: None,
        deprovisioned_at,
        active: true,
    }
}

#[test]
fn if_match_rejects_mixed_wildcards_and_quoted_commas() {
    let version = "W/\"current\"";
    assert_eq!(
        check_resource_version("*, W/\"current\"", version),
        Err("invalid If-Match header")
    );
    assert_eq!(
        check_resource_version("W/\"current\", *", version),
        Err("invalid If-Match header")
    );
    assert_eq!(
        check_resource_version("W/\"a,b\", W/\"current\"", version),
        Ok(())
    );
    assert_eq!(
        check_resource_version("W/\"a,b\"", "W/\"a\""),
        Err("SCIM resource version mismatch")
    );
    assert_eq!(check_resource_version("*", version), Ok(()));
    assert_eq!(
        check_resource_version(" , W/\"current\", ", version),
        Ok(())
    );
}

#[test]
fn etags_ignore_object_member_order_recursively() {
    let first = serde_json::json!({
        "outer": {"z": 1, "a": 2},
        "items": [{"y": 3, "x": 4}]
    });
    let second = serde_json::json!({
        "items": [{"x": 4, "y": 3}],
        "outer": {"a": 2, "z": 1}
    });
    assert_eq!(weak_etag(&first), weak_etag(&second));
}

#[test]
fn keyed_user_versions_ignore_nested_custom_member_order() {
    use std::collections::BTreeMap;

    let protocol = ScimProtocolConfig {
        cursor_secret: Some("test-secret".to_string()),
        ..Default::default()
    };
    let mut first = lifecycle_user(None, serde_json::json!({}));
    first.custom_attributes = BTreeMap::from([(
        "urn:test".to_string(),
        BTreeMap::from([("profile".to_string(), serde_json::json!({"z": 1, "a": 2}))]),
    )]);
    let mut second = first.clone();
    second
        .custom_attributes
        .get_mut("urn:test")
        .unwrap()
        .insert("profile".to_string(), serde_json::json!({"a": 2, "z": 1}));

    assert_eq!(
        scim_user_version(&first, Some(&protocol), USER),
        scim_user_version(&second, Some(&protocol), USER)
    );
}

#[test]
fn enterprise_projection_hides_forged_marker_when_authority_is_none() {
    let user = lifecycle_user(
        None,
        serde_json::json!({ "department": "Platform", "deprovisioned_at": 1_050 }),
    );
    let body = scim_user(user, None, &Default::default(), USER).1;
    let enterprise = &body[ENTERPRISE_USER_SCHEMA];
    assert_eq!(enterprise["department"], "Platform");
    assert!(enterprise.get("deprovisioned_at").is_none());
    // Forged marker must not affect the version either.
    let forged_version = scim_user_version(
        &lifecycle_user(
            None,
            serde_json::json!({ "department": "Platform", "deprovisioned_at": 9_999 }),
        ),
        None,
        USER,
    );
    let clean_version = scim_user_version(
        &lifecycle_user(None, serde_json::json!({ "department": "Platform" })),
        None,
        USER,
    );
    assert_eq!(forged_version, clean_version);
}

#[test]
fn enterprise_projection_uses_trusted_timestamp_when_authority_is_some() {
    let user = lifecycle_user(
        Some(1_050),
        serde_json::json!({ "department": "Platform", "deprovisioned_at": 9_999 }),
    );
    let body = scim_user(user, None, &Default::default(), USER).1;
    let enterprise = &body[ENTERPRISE_USER_SCHEMA];
    assert_eq!(enterprise["department"], "Platform");
    assert_eq!(enterprise["deprovisioned_at"], 1_050);
    // Trusted value is part of the version, distinct from None.
    let some_version = scim_user_version(
        &lifecycle_user(Some(1_050), serde_json::json!({ "department": "Platform" })),
        None,
        USER,
    );
    let none_version = scim_user_version(
        &lifecycle_user(None, serde_json::json!({ "department": "Platform" })),
        None,
        USER,
    );
    assert_ne!(some_version, none_version);
}
