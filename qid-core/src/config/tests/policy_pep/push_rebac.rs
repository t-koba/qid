use super::super::*;

#[test]
fn push_policy_is_disabled_positive_and_strict() {
    let defaults: AuthenticationConfig = serde_json::from_str("{}").unwrap();
    assert!(!defaults.mfa.push.enabled);
    assert_eq!(defaults.mfa.push.retention_seconds, None);
    assert_eq!(defaults.mfa.push.resend_cooldown_seconds, 30);
    assert_eq!(defaults.mfa.push, PushConfig::default());
    let policy: PushConfig = serde_json::from_str(r#"{"enabled":true}"#).unwrap();
    assert!(policy.validate().is_ok());
    for proof_bytes in [1, 128, 256, 100_000] {
        assert!(
            PushConfig {
                max_proof_bytes: proof_bytes,
                ..PushConfig::default()
            }
            .validate()
            .is_ok(),
            "max_proof_bytes={proof_bytes}"
        );
    }
    for key in [
        "ttl_seconds",
        "max_attempts",
        "max_issuances_per_window",
        "issuance_window_seconds",
        "retention_seconds",
        "resend_cooldown_seconds",
        "recent_reauth_seconds",
        "max_destination_bytes",
        "max_proof_bytes",
    ] {
        let candidate = serde_json::json!({key: 0});
        let policy: PushConfig = serde_json::from_value(candidate).unwrap();
        assert!(policy.validate().is_err(), "{key}=0");
        // Any positive deployment policy loads, including values above the
        // previously documented ceilings.
        let candidate = serde_json::json!({key: 100_000});
        let policy: PushConfig = serde_json::from_value(candidate).unwrap();
        assert!(policy.validate().is_ok(), "{key}=100000");
    }
    assert!(serde_json::from_str::<MfaConfig>(r#"{"push":{"algorithm":"none"}}"#).is_err());
    assert!(serde_json::from_str::<MfaConfig>(r#"{"require_step_up":true}"#).is_err());
}

#[test]
fn rebac_budgets_config_defaults_and_validation() {
    let base = r#"
server:
  listen: "127.0.0.1:8443"
  public_base_url: "https://id.example.com"
realms:
  - id: corp
    issuer: "https://id.example.com/realms/corp"
"#;
    for section in ["", "iga: {}", "iga: {rebac: {}}"] {
        let config: QidConfig = Figment::from(Yaml::string(&format!("{base}\n{section}")))
            .extract()
            .unwrap();
        assert_eq!(config.iga.rebac.expand_max_response_bytes.get(), 2_097_152);
        assert_eq!(config.iga.rebac.expand_max_tuples.get(), 10_000);
    }
    for key in ["expand_max_response_bytes", "expand_max_tuples"] {
        for (value, valid) in [
            ("1", true),
            ("12345", true),
            ("0", false),
            ("-1", false),
            ("1.5", false),
            ("18446744073709551616", false),
        ] {
            let result = Figment::from(Yaml::string(&format!(
                "{base}\niga:\n  rebac:\n    {key}: {value}\n"
            )))
            .extract::<QidConfig>();
            assert_eq!(result.is_ok(), valid);
            if let Ok(config) = result {
                assert_eq!(
                    if key == "expand_max_tuples" {
                        config.iga.rebac.expand_max_tuples.get()
                    } else {
                        config.iga.rebac.expand_max_response_bytes.get()
                    },
                    value.parse::<usize>().unwrap()
                );
            }
        }
    }
}

#[test]
fn rebac_budgets_environment_override() {
    // Re-execute in a child rather than mutate the parallel test process's env.
    // Keep its libtest output out of the parent Cargo timing stream.
    if std::env::var_os("REBAC_BUDGET_ENV_CHILD").is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "config::tests::rebac_budgets_environment_override",
            ])
            .env("REBAC_BUDGET_ENV_CHILD", "1")
            .env("QID_IGA__REBAC__EXPAND_MAX_RESPONSE_BYTES", "37")
            .env("QID_IGA__REBAC__EXPAND_MAX_TUPLES", "19")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "isolated config test process exited with {}",
            output.status
        );
        return;
    }
    let path = temp_config_path("rebac-env.yaml");
    std::fs::write(
        &path,
        r#"
server:
  listen: "127.0.0.1:8443"
  public_base_url: "https://id.example.com"
realms:
  - id: corp
    issuer: "https://id.example.com/realms/corp"
iga:
  rebac:
    expand_max_response_bytes: 2097152
"#,
    )
    .unwrap();
    let config = QidConfig::from_file(path.to_str().unwrap()).unwrap();
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    assert_eq!(config.iga.rebac.expand_max_response_bytes.get(), 37);
    assert_eq!(config.iga.rebac.expand_max_tuples.get(), 19);
}
