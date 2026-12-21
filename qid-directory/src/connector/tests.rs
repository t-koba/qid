use super::connector_tests::TestDirectoryConnector;
use super::*;

#[test]
fn resolves_base_dn_from_url() {
    let config = DirectoryConnectionConfig {
        page_size: None,
        url: "ldaps://ad.example.com:636".to_string(),
        ..Default::default()
    };
    assert_eq!(resolve_search_base(&config), "dc=ad,dc=example,dc=com");
}

#[test]
fn uses_explicit_base_dn() {
    let config = DirectoryConnectionConfig {
        page_size: None,
        url: "ldaps://ad.example.com:636".to_string(),
        base_dn: Some("dc=custom,dc=com".to_string()),
        ..Default::default()
    };
    assert_eq!(resolve_search_base(&config), "dc=custom,dc=com");
}

#[test]
fn returns_empty_when_no_ldap_url() {
    let config = DirectoryConnectionConfig {
        page_size: None,
        url: "https://api.example.com/scim".to_string(),
        ..Default::default()
    };
    assert_eq!(resolve_search_base(&config), "");
}

#[test]
fn map_ldap_entry_extracts_attributes() {
    let mut attrs = std::collections::BTreeMap::new();
    attrs.insert("sAMAccountName".to_string(), vec!["alice".to_string()]);
    attrs.insert("mail".to_string(), vec!["alice@example.com".to_string()]);
    attrs.insert("displayName".to_string(), vec!["Alice Example".to_string()]);
    attrs.insert("department".to_string(), vec!["Engineering".to_string()]);
    attrs.insert(
        "manager".to_string(),
        vec!["CN=Bob,OU=Users,DC=example,DC=com".to_string()],
    );
    attrs.insert("userAccountControl".to_string(), vec!["512".to_string()]);

    let mapping = DirectoryAttributeMapping::default();
    let entry = map_ldap_entry(
        "CN=Alice,OU=Users,DC=example,DC=com",
        &attrs,
        &mapping,
        true,
    )
    .unwrap();

    assert_eq!(entry.uid, "alice");
    assert_eq!(entry.mail, Some("alice@example.com".to_string()));
    assert_eq!(entry.display_name, Some("Alice Example".to_string()));
    assert_eq!(entry.department, Some("Engineering".to_string()));
    assert_eq!(
        entry.manager_dn,
        Some("CN=Bob,OU=Users,DC=example,DC=com".to_string())
    );
    assert!(entry.enabled);
}

#[test]
fn maps_ldap_attribute_descriptions_case_insensitively() {
    let attrs = std::collections::BTreeMap::from([
        ("SAMACCOUNTNAME".to_string(), vec!["alice".to_string()]),
        ("MAIL".to_string(), vec!["alice@example.com".to_string()]),
        ("DISPLAYNAME".to_string(), vec!["Alice Example".to_string()]),
        ("DEPARTMENT".to_string(), vec!["Engineering".to_string()]),
        (
            "MANAGER".to_string(),
            vec!["CN=Bob,OU=Users,DC=example,DC=com".to_string()],
        ),
        ("USERACCOUNTCONTROL".to_string(), vec!["514".to_string()]),
    ]);

    let entry = map_ldap_entry(
        "CN=Alice,OU=Users,DC=example,DC=com",
        &attrs,
        &DirectoryAttributeMapping::default(),
        true,
    )
    .unwrap();

    assert_eq!(entry.uid, "alice");
    assert_eq!(entry.mail.as_deref(), Some("alice@example.com"));
    assert_eq!(entry.display_name.as_deref(), Some("Alice Example"));
    assert_eq!(entry.department.as_deref(), Some("Engineering"));
    assert_eq!(
        entry.manager_dn.as_deref(),
        Some("CN=Bob,OU=Users,DC=example,DC=com")
    );
    assert!(!entry.enabled);
}

#[test]
fn rejects_duplicate_case_insensitive_ldap_attribute_descriptions() {
    let attrs = std::collections::BTreeMap::from([
        ("sAMAccountName".to_string(), vec!["alice".to_string()]),
        ("SAMACCOUNTNAME".to_string(), vec!["mallory".to_string()]),
    ]);
    let error = map_ldap_entry(
        "CN=Alice,OU=Users,DC=example,DC=com",
        &attrs,
        &DirectoryAttributeMapping::default(),
        true,
    )
    .unwrap_err();
    assert!(
        error
            .message()
            .contains("duplicate equivalent attribute descriptions")
    );
}

#[test]
fn detects_disabled_user_via_user_account_control() {
    let mut attrs = std::collections::BTreeMap::new();
    attrs.insert(
        "sAMAccountName".to_string(),
        vec!["disabled-user".to_string()],
    );
    // Bit 1 (ACCOUNTDISABLE) is set: 2
    attrs.insert(
        "userAccountControl".to_string(),
        vec!["514".to_string()], // 512 (NORMAL_ACCOUNT) + 2 (ACCOUNTDISABLE)
    );

    let mapping = DirectoryAttributeMapping::default();
    let entry = map_ldap_entry(
        "CN=Disabled User,OU=Users,DC=example,DC=com",
        &attrs,
        &mapping,
        true,
    )
    .unwrap();

    assert!(!entry.enabled);
    assert_eq!(entry.uid, "disabled-user");
}

#[test]
fn missing_user_account_control_is_an_error() {
    let attrs = std::collections::BTreeMap::new();

    let mapping = DirectoryAttributeMapping::default();
    let error = map_ldap_entry(
        "CN=No UAC,OU=Users,DC=example,DC=com",
        &attrs,
        &mapping,
        true,
    )
    .unwrap_err();

    assert!(error.message().contains("missing userAccountControl"));
}

#[test]
fn custom_attribute_mapping_uses_configured_ldap_attributes() {
    let mut attrs = std::collections::BTreeMap::new();
    attrs.insert("cn".to_string(), vec!["bob".to_string()]);
    attrs.insert(
        "proxyAddresses".to_string(),
        vec!["bob@example.com".to_string()],
    );

    let mapping = DirectoryAttributeMapping {
        uid: Some("cn".to_string()),
        mail: Some("proxyAddresses".to_string()),
        enabled: None,
        ..Default::default()
    };

    let entry =
        map_ldap_entry("CN=Bob,OU=Users,DC=example,DC=com", &attrs, &mapping, true).unwrap();

    assert_eq!(entry.uid, "bob");
    assert_eq!(entry.mail, Some("bob@example.com".to_string()));
    assert!(entry.enabled);
}

#[test]
fn test_connector_returns_configured_entries() {
    let entries = vec![LdapDirectoryEntry {
        dn: "uid=alice,ou=people,dc=example,dc=com".to_string(),
        uid: "alice".to_string(),
        mail: Some("alice@example.com".to_string()),
        display_name: Some("Alice Example".to_string()),
        department: Some("Engineering".to_string()),
        manager_dn: None,
        enabled: true,
    }];
    let config = DirectoryConnectionConfig::default();
    let sync = DirectorySyncConfig::default();
    let mapping = DirectoryAttributeMapping::default();

    let rt = tokio::runtime::Runtime::new().unwrap();
    let result = rt.block_on(async {
        let mut c = TestDirectoryConnector::new(entries.clone());
        c.connect(&config).await.unwrap();
        c.fetch_users(&sync, &mapping).await.unwrap()
    });
    assert_eq!(result.len(), 1);
    assert_eq!(result[0].uid, "alice");
}

#[test]
fn test_connector_disconnect_clears_state() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let mut c = TestDirectoryConnector::new(Vec::new());
        c.connect(&DirectoryConnectionConfig::default())
            .await
            .unwrap();
        c.disconnect().await.unwrap();
        // Can reconnect after disconnect
        c.connect(&DirectoryConnectionConfig::default())
            .await
            .unwrap();
    });
}

#[test]
fn evaluate_enabled_true_for_normal_account() {
    assert!(
        evaluate_enabled_expression(
            "!(userAccountControl:1.2.840.113556.1.4.803:=2)",
            Some("512")
        )
        .unwrap()
    );
}

#[test]
fn evaluate_enabled_false_for_disabled_account() {
    assert!(
        !evaluate_enabled_expression(
            "!(userAccountControl:1.2.840.113556.1.4.803:=2)",
            Some("514")
        )
        .unwrap()
    );
}

#[test]
fn evaluate_enabled_accepts_whitespace_and_case_variation() {
    assert!(
        evaluate_enabled_expression(
            "! (USERACCOUNTCONTROL : 1.2.840.113556.1.4.803 := 2)",
            Some("512")
        )
        .unwrap()
    );
    assert!(
        !evaluate_enabled_expression(
            "! (USERACCOUNTCONTROL : 1.2.840.113556.1.4.803 := 2)",
            Some("514")
        )
        .unwrap()
    );
}

#[test]
fn evaluate_enabled_rejects_inverse_predicate() {
    let error = evaluate_enabled_expression(
        "(userAccountControl:1.2.840.113556.1.4.803:=2)",
        Some("512"),
    )
    .unwrap_err();
    assert!(error.message().contains("unsupported enabled expression"));
}

#[test]
fn evaluate_enabled_rejects_unrelated_expression() {
    let error = evaluate_enabled_expression("(objectClass=user)", Some("512")).unwrap_err();
    assert!(error.message().contains("unsupported enabled expression"));
}

#[test]
fn evaluate_enabled_rejects_missing_user_account_control() {
    let error =
        evaluate_enabled_expression("!(userAccountControl:1.2.840.113556.1.4.803:=2)", None)
            .unwrap_err();
    assert!(error.message().contains("missing userAccountControl"));
}

#[test]
fn evaluate_enabled_rejects_malformed_user_account_control() {
    let error = evaluate_enabled_expression(
        "!(userAccountControl:1.2.840.113556.1.4.803:=2)",
        Some("not-a-number"),
    )
    .unwrap_err();
    assert!(error.message().contains("malformed userAccountControl"));
}

#[test]
fn map_ldap_entry_rejects_unsupported_enabled_expression() {
    let mut attrs = std::collections::BTreeMap::new();
    attrs.insert("sAMAccountName".to_string(), vec!["alice".to_string()]);
    attrs.insert("userAccountControl".to_string(), vec!["512".to_string()]);
    let mapping = DirectoryAttributeMapping {
        enabled: Some("(userAccountControl:1.2.840.113556.1.4.803:=2)".to_string()),
        ..Default::default()
    };
    let error = map_ldap_entry(
        "CN=Alice,OU=Users,DC=example,DC=com",
        &attrs,
        &mapping,
        true,
    )
    .unwrap_err();
    assert!(error.message().contains("unsupported enabled expression"));
}

#[test]
fn map_ldap_entry_rejects_malformed_user_account_control() {
    let attrs = std::collections::BTreeMap::from([
        ("sAMAccountName".to_string(), vec!["alice".to_string()]),
        ("userAccountControl".to_string(), vec!["bogus".to_string()]),
    ]);
    let error = map_ldap_entry(
        "CN=Alice,OU=Users,DC=example,DC=com",
        &attrs,
        &DirectoryAttributeMapping::default(),
        true,
    )
    .unwrap_err();
    assert!(error.message().contains("malformed userAccountControl"));
}

#[test]
fn the_ldap_search_rejects_an_unsupported_enabled_expression_before_connecting() {
    let mapping = DirectoryAttributeMapping {
        enabled: Some("(userAccountControl:1.2.840.113556.1.4.803:=2)".to_string()),
        ..Default::default()
    };

    let error = run_ldap_search_with_options(
        "not-an-ldap-url",
        None,
        None,
        "dc=example,dc=com",
        "(objectClass=user)",
        &mapping,
        LdapSearchOptions::default(),
    )
    .unwrap_err();
    assert!(error.message().contains("unsupported enabled expression"));
}

#[test]
fn validate_enabled_expression_rejects_unsupported_upfront() {
    let error = validate_enabled_expression("(objectClass=user)").unwrap_err();
    assert!(error.message().contains("unsupported enabled expression"));
    validate_enabled_expression("!(userAccountControl:1.2.840.113556.1.4.803:=2)").unwrap();
}

#[test]
fn ldap_search_options_default() {
    let opts = LdapSearchOptions::default();
    assert_eq!(opts.page_size, None);
}
