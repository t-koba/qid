use crate::*;

pub(crate) async fn run_totp(
    config_paths: Vec<PathBuf>,
    command: TotpCommand,
) -> anyhow::Result<()> {
    let config = load_config(&config_paths).context("failed to load config")?;
    let repo = open_repo(&config).await?;
    match command {
        TotpCommand::Enroll(args) => run_totp_enroll(config, repo, args).await,
    }
}

pub(crate) async fn run_totp_enroll(
    config: QidConfig,
    repo: AnyRepository,
    args: TotpEnroll,
) -> anyhow::Result<()> {
    let plan = qid_core::plan::RuntimePlan::from_config(&config)?;
    let user = repo
        .get_user_by_id(&args.user_id)
        .await?
        .context("no such user")?;
    ensure_totp_offered(&plan, &user.realm_id)?;
    let id = new_id();
    let secret = TotpVerifier::generate_secret();
    let now = qid_core::util::now_seconds();
    let cred = TotpCredential {
        id: id.clone(),
        user_id: args.user_id.clone(),
        secret: secret.clone(),
        algorithm: "SHA1".to_string(),
        digits: 6,
        period: 30,
        enabled: true,
        last_used_step: None,
        created_at: now,
    };
    repo.store_totp_credential(&cred).await?;
    let qr_url = format!(
        "otpauth://totp/qid:{}?secret={}&issuer=qid&algorithm=SHA1&digits=6&period=30",
        args.user_id, secret
    );
    println!("TOTP enrolled: id={id} secret={secret}");
    println!("QR URL: {qr_url}");
    Ok(())
}
