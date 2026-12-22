use super::super::super::*;

#[test]
fn introspection_signing_policy_accepts_only_public_algorithms() {
    let default: IntrospectionConfig = serde_json::from_str("true").unwrap();
    assert_eq!(
        default.signed_response_alg,
        IntrospectionSigningAlgorithm::Rs256
    );
    let explicit: IntrospectionConfig =
        serde_json::from_str(r#"{"signed_response_alg":"ES256"}"#).unwrap();
    assert_eq!(
        explicit.signed_response_alg,
        IntrospectionSigningAlgorithm::Es256
    );
    for alg in ["HS256", "none"] {
        assert!(
            serde_json::from_value::<IntrospectionConfig>(
                serde_json::json!({"signed_response_alg": alg})
            )
            .is_err()
        );
    }
}
