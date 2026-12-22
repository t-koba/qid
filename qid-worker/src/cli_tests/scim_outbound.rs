use super::*;

#[tokio::test]
async fn scim_outbound_cli_defaults_to_dry_run_and_keeps_credentials_out_of_reports() {
    use clap::Parser;
    let dir = temp_dir("scim-outbound");
    std::fs::create_dir_all(&dir).unwrap();
    let (config, _) = write_config(&dir);
    let token_file = dir.join("token");
    std::fs::write(&token_file, "fixture-token\n").unwrap();
    let base = [
        "qid-worker",
        "--config",
        config.to_str().unwrap(),
        "scim-outbound-sync",
        "--realm",
        "corp",
        "--endpoint",
        "https://scim.invalid/v2",
        "--token-file",
        token_file.to_str().unwrap(),
    ];
    let parsed = Args::try_parse_from(base).unwrap();
    match &parsed.command {
        Command::ScimOutboundSync {
            apply,
            orphan_action,
            page_size,
            max_resources,
            ..
        } => {
            assert!(!apply);
            assert!(matches!(orphan_action, ScimOrphanAction::None));
            assert_eq!((*page_size, *max_resources), (100, 10_000));
        }
        _ => panic!("wrong command"),
    }
    // Empty registry performs no HTTP writes or reads, but still produces its audit/report.
    let result = run(parsed).await.unwrap();
    assert_eq!(result["report"]["dry_run"], true);
    assert_eq!(result["report"]["failed"], 0);
    assert!(
        !serde_json::to_string(&result)
            .unwrap()
            .contains("fixture-token")
    );
    let apply =
        Args::try_parse_from(
            base.into_iter()
                .chain(["--apply", "--orphan-action", "delete"]),
        )
        .unwrap();
    assert!(matches!(
        apply.command,
        Command::ScimOutboundSync {
            apply: true,
            orphan_action: ScimOrphanAction::Delete,
            ..
        }
    ));
    for args in [
        ["--page-size", "0"],
        ["--max-resources", "0"],
        ["--orphan-action", "unknown"],
    ] {
        assert!(Args::try_parse_from(base.into_iter().chain(args)).is_err());
    }
    assert!(Args::try_parse_from(["qid-worker", "scim-outbound-sync", "--realm", "corp"]).is_err());
    for endpoint in [
        "http://scim.invalid/v2",
        "https://user:password@scim.invalid/v2",
        "https://scim.invalid/v2?token=value",
        "https://scim.invalid/v2#fragment",
    ] {
        assert!(scim_token(endpoint, &token_file).is_err());
    }
    for token in ["", "two tokens", "value\r\ninjected"] {
        std::fs::write(&token_file, token).unwrap();
        let error = scim_token("https://scim.invalid/v2", &token_file)
            .unwrap_err()
            .to_string();
        assert_eq!(error, "invalid SCIM token file");
    }
    std::fs::remove_file(&token_file).unwrap();
    assert_eq!(
        scim_token("https://scim.invalid/v2", &token_file)
            .unwrap_err()
            .to_string(),
        "cannot read SCIM token file"
    );
    std::fs::remove_dir_all(dir).unwrap();
}
