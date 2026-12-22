use super::*;

#[test]
fn scim_custom_schemas_are_reported_as_supported_without_echoing_ids() {
    use qid_core::config::{CustomScimAttributeConfig, CustomScimSchemaConfig};
    fn custom(id: &str) -> CustomScimSchemaConfig {
        CustomScimSchemaConfig {
            id: id.to_string(),
            storage_key: None,
            name: "Custom".to_string(),
            description: "custom".to_string(),
            attributes: vec![CustomScimAttributeConfig {
                name: "customAttr".to_string(),
                r#type: "string".to_string(),
                multi_valued: false,
                required: false,
                case_exact: false,
                mutability: "readWrite".to_string(),
                returned: "default".to_string(),
            }],
        }
    }

    let schema_id = "urn:example:Custom";
    let mut enabled = qid_core::test_helpers::corp_config();
    enabled.realms[0].protocols.scim.enabled = true;
    enabled.realms[0].protocols.scim.custom_schemas = vec![custom(schema_id)];
    let checks = check_scim_schemas(&enabled);
    let check = checks
        .iter()
        .find(|c| c.name == "scim.realm.corp")
        .expect("enabled SCIM realm must be reported");
    assert_eq!(check.status, CheckStatus::Ok, "{check:?}");
    assert!(check.message.contains("custom User schemas"), "{check:?}");
    assert!(
        !checks.iter().any(|c| c.status == CheckStatus::Error),
        "supported schemas must not be reported as an error: {checks:?}"
    );
    assert!(
        checks.iter().all(|c| !c.message.contains(schema_id)),
        "diagnostics must not echo configured schema IDs: {checks:?}"
    );

    let mut disabled = qid_core::test_helpers::corp_config();
    disabled.realms[0].protocols.scim.custom_schemas = vec![custom(schema_id)];
    let checks = check_scim_schemas(&disabled);
    assert!(
        checks.iter().all(|c| c.status != CheckStatus::Error),
        "disabled SCIM configuration must remain inert: {checks:?}"
    );
    assert!(checks.iter().all(|c| !c.message.contains(schema_id)));

    let mut clean = qid_core::test_helpers::corp_config();
    clean.realms[0].protocols.scim.enabled = true;
    let checks = check_scim_schemas(&clean);
    assert!(
        checks
            .iter()
            .any(|c| c.name == "scim.realm.corp" && c.status == CheckStatus::Ok)
    );
    assert!(
        !checks
            .iter()
            .any(|c| c.status == CheckStatus::Error && c.name.starts_with("scim.schema"))
    );
}
