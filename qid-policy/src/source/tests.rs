use super::*;

fn minimal_bundle_json() -> String {
    serde_json::json!({
        "version": "1",
        "default_decision": "deny",
        "rules": [{
            "name": "allow-read",
            "type": "allow",
            "action": "read",
            "resource_host": "*"
        }]
    })
    .to_string()
}

#[test]
fn resolves_relative_file_and_bare_paths_from_config_dir() {
    let config_dir = std::env::temp_dir().join("qid-policy-source-test");
    let config = config_dir.join("qid.yaml");
    let expected = config_dir.join("policies/bundle.json");
    assert_eq!(
        resolve_policy_bundle_path(&config, "policies/bundle.json").expect("bare"),
        expected
    );
    assert_eq!(
        resolve_policy_bundle_path(&config, "file://policies/bundle.json").expect("file"),
        expected
    );
    assert_eq!(
        resolve_policy_bundle_path(&config, "file://./policies/bundle.json").expect("dot"),
        expected
    );
}

#[test]
fn preserves_absolute_paths_and_rejects_remote_or_empty_sources() {
    let config_dir = std::env::temp_dir().join("qid-policy-source-test");
    let config = config_dir.join("qid.yaml");
    let absolute = std::env::temp_dir().join("qid-policy-bundle.json");
    assert_eq!(
        resolve_policy_bundle_path(&config, absolute.to_str().expect("absolute path"))
            .expect("abs"),
        absolute
    );
    let file_uri = format!("file://{}", absolute.display());
    assert_eq!(
        resolve_policy_bundle_path(&config, &file_uri).expect("file abs"),
        absolute
    );
    let err =
        resolve_policy_bundle_path(&config, "https://example.com/bundle.json").expect_err("remote");
    assert!(err.contains("not supported at startup"), "{err}");
    let err = resolve_policy_bundle_path(&config, "file://").expect_err("empty file URI");
    assert!(err.contains("source path is empty"), "{err}");
}

#[test]
fn parses_valid_native_bundle_and_rejects_other_content() {
    assert!(parse_native_policy_bundle(&minimal_bundle_json()).is_ok());
    assert!(parse_native_policy_bundle("{}").is_err());
    assert!(parse_native_policy_bundle("not json").is_err());
}
