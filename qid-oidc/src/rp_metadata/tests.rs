use super::*;

#[test]
fn rp_metadata_round_trip() {
    let meta = RpMetadata {
        client_id: "rp-1".to_string(),
        client_name: Some("Test RP".to_string()),
        subject_type: Some("pairwise".to_string()),
        id_token_signed_response_alg: Some("ES256".to_string()),
        token_endpoint_auth_method: Some("private_key_jwt".to_string()),
        ..Default::default()
    };
    let json = serde_json::to_string(&meta).unwrap();
    let parsed: RpMetadata = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed.client_id, "rp-1");
}

#[test]
fn validate_rejects_ephemeral_subject_type() {
    let meta = RpMetadata {
        client_id: "rp-1".to_string(),
        subject_type: Some("ephemeral".to_string()),
        ..Default::default()
    };
    let err = validate_rp_metadata(&meta).unwrap_err();
    assert!(err.contains("unsupported subject_type"));
}

#[test]
fn validate_accepts_public_pairwise_and_default_subject_type() {
    for subject_type in [None, Some("public"), Some("pairwise")] {
        let meta = RpMetadata {
            client_id: "rp-1".to_string(),
            subject_type: subject_type.map(str::to_string),
            ..Default::default()
        };
        validate_rp_metadata(&meta).unwrap();
    }
}

#[test]
fn validate_rejects_empty_client_id() {
    let meta = RpMetadata {
        client_id: String::new(),
        ..Default::default()
    };
    assert!(validate_rp_metadata(&meta).is_err());
}

#[test]
fn validate_requires_https_for_logo_uri() {
    let meta = RpMetadata {
        client_id: "rp-1".to_string(),
        logo_uri: Some("http://example.com/logo.png".to_string()),
        ..Default::default()
    };
    assert!(validate_rp_metadata(&meta).is_err());
}
