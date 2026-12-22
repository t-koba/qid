use super::*;

#[test]
fn scim_custom_schema_config_rejects_ambiguous_or_unsupported_definitions() {
    let mut config = scim_test_config();
    config.realms.truncate(1);
    config.realms[0].issuer = "https://id.example.com/realms/corp".into();
    config.realms[0].protocols.scim.enabled = true;
    let valid = custom_schema(CUSTOM_URN, "Custom", "customAttr");
    let lower = custom_schema(LOWER_CUSTOM_URN, "Other", "customAttr");
    config.realms[0].protocols.scim.custom_schemas = vec![
        qid_core::config::CustomScimSchemaConfig {
            storage_key: Some("custom-key".into()),
            ..valid.clone()
        },
        custom_schema(CUSTOM_DISCOVERY_URN, "Profile", "label"),
    ];
    config.validate().unwrap();

    // Disabled protocol configuration is still validated.
    config.realms[0].protocols.scim.enabled = false;
    let mut lower_with_distinct_key = lower.clone();
    lower_with_distinct_key.storage_key = Some("custom-case-variant".into());
    let mut invalid = vec![
        (vec![valid.clone(), lower], "schema URN"),
        (vec![valid.clone(), lower_with_distinct_key], "schema URN"),
    ];
    let mut duplicate_key = custom_schema(CUSTOM_DISCOVERY_URN, "Profile", "label");
    duplicate_key.storage_key = Some(LOWER_CUSTOM_URN.into());
    invalid.push((vec![valid.clone(), duplicate_key], "unique storage key"));
    for key in [
        "",
        " ",
        "surrounding ",
        "tab\tkey",
        "quote\"key",
        "slash\\key",
    ] {
        let mut schema = valid.clone();
        schema.storage_key = Some(key.into());
        invalid.push((vec![schema], "non-blank storage key"));
    }
    for id in [
        "urn:x:bad",
        "urn:example:",
        "urn:example:bad%q",
        CORE_USER_SCHEMA,
        ENTERPRISE_USER_SCHEMA,
        &ENTERPRISE_USER_SCHEMA.to_ascii_uppercase(),
    ] {
        invalid.push((
            vec![custom_schema(id, "Custom", "customAttr")],
            "schema URN",
        ));
    }
    invalid.push((
        vec![
            valid.clone(),
            custom_schema(CUSTOM_ALIAS, "Duplicate", "ok"),
        ],
        "schema URN",
    ));
    invalid.push((
        vec![
            custom_schema(CUSTOM_DISCOVERY_URN, "Profile", "label"),
            custom_schema("urn:example:Profile/Region%2fUnit", "Duplicate", "ok"),
        ],
        "schema URN",
    ));
    invalid.push((
        vec![
            valid.clone(),
            custom_schema(&format!("{CUSTOM_URN}:customAttr"), "Collision", "ok"),
        ],
        "attribute path",
    ));
    invalid.push((vec![custom_schema(CUSTOM_URN, " ", "ok")], "schema name"));
    invalid.push((
        vec![custom_schema(CUSTOM_URN, "Custom", "invalid.name")],
        "attribute name",
    ));
    let mut duplicate = valid.clone();
    duplicate
        .attributes
        .push(qid_core::config::CustomScimAttributeConfig {
            name: "CUSTOMATTR".into(),
            ..valid.attributes[0].clone()
        });
    invalid.push((vec![duplicate], "attribute name"));
    for (field, value, detail) in [
        ("type", "complex", "subattributes"),
        ("type", "number", "type"),
        ("mutability", "ignored", "mutability"),
        ("returned", "ignored", "returned"),
        ("mutability", "writeOnly", "returned"),
    ] {
        let mut schema = valid.clone();
        let attr = &mut schema.attributes[0];
        *match field {
            "type" => &mut attr.r#type,
            "mutability" => &mut attr.mutability,
            _ => &mut attr.returned,
        } = value.into();
        invalid.push((vec![schema], detail));
    }
    for (schemas, detail) in invalid {
        config.realms[0].protocols.scim.custom_schemas = schemas;
        let error = config.validate().unwrap_err().to_string();
        assert!(error.contains(detail), "{detail}: {error}");
    }
}
