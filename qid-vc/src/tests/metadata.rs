use super::*;

#[test]
fn issuer_algorithm_controls_standard_configuration_advertisement() {
    let default = default_credential_configurations();
    let private_default = default
        .iter()
        .find(|configuration| configuration.id == QID_IDENTITY_SD_JWT_CONFIGURATION_ID)
        .unwrap();
    // Default helpers never embed fake example VCTs.
    assert_eq!(default.len(), 2, "only private and jwt_vc_json by default");
    assert!(
        !serde_json::to_string(&default)
            .unwrap()
            .contains("example.com"),
        "default configs must not contain example VCTs"
    );

    for alg in SUPPORTED_VC_ISSUER_SIGNING_ALGS {
        let base = "https://id.example.com";
        let configurations = credential_configurations_for_issuer(base, alg);
        let standard = configurations
            .iter()
            .find(|configuration| configuration.id == QID_IDENTITY_JWT_VC_JSON_CONFIGURATION_ID)
            .expect("supported asymmetric signer advertises jwt_vc_json");
        assert_eq!(
            standard.credential_signing_alg_values_supported,
            vec![alg.to_string()]
        );
        assert_eq!(
            configurations
                .iter()
                .find(|configuration| configuration.id == QID_IDENTITY_SD_JWT_CONFIGURATION_ID)
                .unwrap(),
            private_default,
            "private metadata remains unchanged"
        );
        let dc = configurations
            .iter()
            .find(|configuration| configuration.id == QID_IDENTITY_DC_SD_JWT_CONFIGURATION_ID)
            .expect("supported asymmetric signer advertises dc+sd-jwt");
        assert_eq!(
            dc.credential_signing_alg_values_supported,
            vec![alg.to_string()]
        );
        let expected_vct = dc_sd_jwt_vct(base);
        assert_eq!(dc.vct.as_deref(), Some(expected_vct.as_str()));
        let metadata = dc.credential_metadata.as_ref().unwrap();
        assert!(
            !serde_json::to_value(metadata)
                .unwrap()
                .to_string()
                .contains("example.com"),
            "canonical dc config must derive vct from base URL"
        );
    }

    for alg in ["HS256", "none", "unknown"] {
        let configurations = credential_configurations_for_issuer("https://id.example.com", alg);
        assert!(
            configurations
                .iter()
                .all(|configuration| configuration.id != QID_IDENTITY_JWT_VC_JSON_CONFIGURATION_ID)
        );
        assert!(
            configurations
                .iter()
                .all(|configuration| configuration.id != QID_IDENTITY_DC_SD_JWT_CONFIGURATION_ID)
        );
        assert_eq!(configurations.len(), 1, "private config remains advertised");
    }
}

#[test]
fn canonical_dc_configuration_derives_vct_from_base_url() {
    for base in ["https://id.example.com", "https://id.example.com/"] {
        let config = dc_sd_jwt_configuration(base, "ES256");
        assert_eq!(config.format, CredentialFormat::DcSdJwt);
        assert_eq!(
            config.vct.as_deref(),
            Some(dc_sd_jwt_vct("https://id.example.com").as_str())
        );
        assert_eq!(
            config.vct.as_deref(),
            Some("https://id.example.com/vc/v1/types/qid_identity/v1")
        );
        let metadata = config.credential_metadata.as_ref().unwrap();
        // OID4VCI: top-level vct only, never nested.
        let value = serde_json::to_value(&config).unwrap();
        assert!(value["credential_metadata"].get("vct").is_none());
        assert_eq!(
            value["vct"],
            "https://id.example.com/vc/v1/types/qid_identity/v1"
        );
        let _ = metadata;
    }
    // http base URLs are preserved as-is; gating decides issuance.
    assert_eq!(
        dc_sd_jwt_vct("http://id.example.com"),
        "http://id.example.com/vc/v1/types/qid_identity/v1"
    );
    assert_eq!(
        dc_sd_jwt_vct("http://id.example.com:8080"),
        "http://id.example.com:8080/vc/v1/types/qid_identity/v1"
    );
    assert_eq!(
        dc_sd_jwt_vct("http://id.example.com:8080/"),
        "http://id.example.com:8080/vc/v1/types/qid_identity/v1"
    );
}

#[test]
fn http_base_preserves_vct_but_gates_dc_sd_jwt() {
    // VCT helper preserves scheme and port, trimming only trailing `/`.
    assert_eq!(
        dc_sd_jwt_vct("http://id.example.com:8080"),
        "http://id.example.com:8080/vc/v1/types/qid_identity/v1"
    );
    assert_eq!(
        qid_core::config::oid4vci_dc_sd_jwt_vct("http://id.example.com:8080"),
        "http://id.example.com:8080/vc/v1/types/qid_identity/v1"
    );
    assert_eq!(
        dc_sd_jwt_vct("https://id.example.com"),
        "https://id.example.com/vc/v1/types/qid_identity/v1"
    );

    // HTTPS validity gate: host required, no credentials/query/fragment.
    assert!(qid_core::config::oid4vci_dc_sd_jwt_base_is_https(
        "https://id.example.com"
    ));
    assert!(qid_core::config::oid4vci_dc_sd_jwt_base_is_https(
        "https://id.example.com:8443"
    ));
    for bad in [
        "http://id.example.com:8080",
        "http://id.example.com",
        "https://user@id.example.com",
        "https://id.example.com/?query",
        "https://id.example.com/#fragment",
        "https://",
        "not-a-url",
    ] {
        assert!(
            !qid_core::config::oid4vci_dc_sd_jwt_base_is_https(bad),
            "{bad} must not qualify for dc+sd-jwt"
        );
        assert!(
            ensure_dc_sd_jwt_available(bad).is_err(),
            "{bad} issuance must fail"
        );
        let error = ensure_dc_sd_jwt_available(bad).unwrap_err();
        assert!(
            !error.to_string().contains(bad),
            "issuance error must stay sanitized, got: {error}"
        );
    }
    ensure_dc_sd_jwt_available("https://id.example.com").unwrap();

    // Advertisement: HTTP base omits dc+sd-jwt but retains jwt_vc_json
    // and the private format.
    let http_configs = credential_configurations_for_issuer("http://id.example.com:8080", "ES256");
    assert!(
        http_configs
            .iter()
            .all(|c| c.id != QID_IDENTITY_DC_SD_JWT_CONFIGURATION_ID),
        "http base must not advertise dc+sd-jwt"
    );
    assert!(
        http_configs
            .iter()
            .any(|c| c.id == QID_IDENTITY_JWT_VC_JSON_CONFIGURATION_ID),
        "http base retains jwt_vc_json"
    );
    assert!(
        http_configs
            .iter()
            .any(|c| c.id == QID_IDENTITY_SD_JWT_CONFIGURATION_ID),
        "http base retains private format"
    );
    assert_eq!(http_configs.len(), 2);

    // HTTPS base retains all three issuance profiles.
    let https_configs = credential_configurations_for_issuer("https://id.example.com", "ES256");
    assert_eq!(https_configs.len(), 3);
    assert!(
        https_configs
            .iter()
            .any(|c| c.id == QID_IDENTITY_DC_SD_JWT_CONFIGURATION_ID)
    );

    // Type Metadata error path stays sanitized.
    let error = ensure_dc_sd_jwt_available("http://id.example.com:8080").unwrap_err();
    let response = error_response(error);
    assert_eq!(response.status(), axum::http::StatusCode::BAD_REQUEST);
    assert_eq!(
        oauth_error_code(&bad_request("dc+sd-jwt issuance is not available")),
        "invalid_request"
    );
}

#[test]
fn oid4vci_and_type_metadata_use_distinct_claim_shapes() {
    // OID4VCI credential_metadata: claim path + display name/locale,
    // mandatory retained, but no nested vct and no draft-specific sd.
    let oid4vci = oid4vci_credential_metadata();
    let oid4vci_value = serde_json::to_value(&oid4vci).unwrap();
    assert!(oid4vci_value.get("vct").is_none(), "no nested vct");
    for claim in oid4vci_value["claims"].as_array().unwrap() {
        assert!(claim.get("path").is_some());
        assert!(claim.get("mandatory").is_some());
        assert!(claim.get("sd").is_none(), "sd is draft-specific");
        assert!(claim.get("vct").is_none());
        for display in claim["display"].as_array().unwrap() {
            assert!(display.get("name").is_some());
            assert!(
                display.get("label").is_none(),
                "label is type-metadata only"
            );
            assert!(display.get("locale").is_some());
        }
    }
    // Draft-28 Type Metadata: top-level vct/name/description, claim
    // path/sd/mandatory, display label/locale (never name).
    let type_meta = dc_sd_jwt_type_metadata("https://id.example.com");
    let type_value = serde_json::to_value(&type_meta).unwrap();
    assert_eq!(
        type_value["vct"],
        "https://id.example.com/vc/v1/types/qid_identity/v1"
    );
    assert_eq!(type_value["name"], "Qid Identity");
    assert!(type_value.get("description").is_some());
    for claim in type_value["claims"].as_array().unwrap() {
        assert!(claim.get("path").is_some());
        assert!(claim.get("sd").is_some());
        assert!(claim.get("mandatory").is_some());
        for display in claim["display"].as_array().unwrap() {
            assert!(display.get("label").is_some());
            assert!(display.get("name").is_none(), "name is OID4VCI only");
        }
    }
    // Spot-check sd values: identity always disclosed, status never.
    let by_path = |name: &str| {
        type_meta
            .claims
            .iter()
            .find(|c| c.path == vec![name.to_string()])
            .unwrap()
    };
    assert_eq!(by_path("sub").sd, "always");
    assert_eq!(by_path("qid_status").sd, "never");
}
