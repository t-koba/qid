use super::*;

#[test]
fn imports_sp_metadata_and_rejects_sha1() {
    let imported = import_sp_metadata(&sp_metadata()).unwrap();
    assert_eq!(imported.entity_id, "https://sp.example.com/metadata");
    assert_eq!(imported.acs_url, "https://sp.example.com/acs");
    assert_eq!(
        imported.slo_url.as_deref(),
        Some("https://sp.example.com/slo")
    );
    assert_eq!(imported.name_id_formats, vec![EMAIL_NAME_ID_FORMAT]);
    assert_eq!(
        imported.entity_categories,
        vec!["http://refeds.org/category/research-and-scholarship"]
    );
    assert_eq!(imported.signing_certificates, vec![test_sp_cert_body()]);
    assert_eq!(imported.encryption_certificates, vec![test_sp_cert_body()]);
    assert!(imported.want_assertions_signed);

    let insecure = sp_metadata().replace(
            "</md:SPSSODescriptor>",
            r#"<ds:SignatureMethod Algorithm="http://www.w3.org/2000/09/xmldsig#rsa-sha1"/></md:SPSSODescriptor>"#,
        );
    assert_bad_request(import_sp_metadata(&insecure));
}

#[test]
fn imports_federation_metadata_aggregate_entity_categories_and_rollover_keys() {
    let rollover_metadata = sp_metadata()
            .replace(
                r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://sp.example.com/metadata">"#,
                r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://rollover.example.com/metadata">"#,
            )
            .replace(
                "https://sp.example.com/acs",
                "https://rollover.example.com/acs",
            )
            .replace(
                "https://sp.example.com/slo",
                "https://rollover.example.com/slo",
            )
            .replace(
                "</md:KeyDescriptor>",
                "</md:KeyDescriptor><md:KeyDescriptor use=\"signing\"><ds:KeyInfo xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"><ds:X509Data><ds:X509Certificate>MIIBnextsigningcertificate</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>",
            );
    let aggregate = include_str!("../../tests/fixtures/entities-descriptor-test.xml")
        .replace("{first}", &sp_metadata())
        .replace("{rollover}", &rollover_metadata)
        .replace("{duplicate}", &sp_metadata());

    let imported = import_sp_metadata_aggregate(&aggregate).unwrap();

    assert_eq!(imported.service_providers.len(), 2);
    assert_eq!(
        imported.duplicate_entity_ids,
        vec!["https://sp.example.com/metadata"]
    );
    assert_eq!(
        imported.rollover_entity_ids,
        vec!["https://rollover.example.com/metadata"]
    );
    assert_eq!(
        imported.entity_category_index["http://refeds.org/category/research-and-scholarship"],
        vec![
            "https://sp.example.com/metadata".to_string(),
            "https://rollover.example.com/metadata".to_string()
        ]
    );
    assert_eq!(imported.rejected[0].reason, "duplicate_entity_id");
}

#[test]
fn builds_sp_metadata_from_static_config() {
    let configured = service_provider_from_config(&SamlServiceProviderConfig {
        entity_id: "https://sp.example.com/metadata".to_string(),
        acs_url: "https://sp.example.com/acs".to_string(),
        slo_url: Some("https://sp.example.com/slo".to_string()),
        name_id_formats: vec![EMAIL_NAME_ID_FORMAT.to_string()],
        attribute_release_policy: vec![],
        signing_certificates: vec![test_sp_cert_body()],
        encryption_certificates: vec![test_sp_cert_body()],
        want_assertions_signed: true,
    });
    assert_eq!(configured.entity_id, "https://sp.example.com/metadata");
    assert_eq!(configured.acs_url, "https://sp.example.com/acs");
    assert_eq!(
        configured.slo_url.as_deref(),
        Some("https://sp.example.com/slo")
    );
    assert_eq!(configured.name_id_formats, vec![EMAIL_NAME_ID_FORMAT]);
    assert_eq!(configured.signing_certificates, vec![test_sp_cert_body()]);
    assert_eq!(
        configured.encryption_certificates,
        vec![test_sp_cert_body()]
    );
    assert!(configured.want_assertions_signed);
}
