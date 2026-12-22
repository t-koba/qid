use crate::*;

pub(crate) async fn run_session(
    config_paths: Vec<PathBuf>,
    command: SessionCommand,
) -> anyhow::Result<()> {
    let config = load_config(&config_paths).context("failed to load config")?;
    let repo = open_repo(&config).await?;
    match command {
        SessionCommand::Create(args) => run_session_create(repo, args).await,
        SessionCommand::Revoke(args) => run_session_revoke(repo, args).await,
    }
}

pub(crate) async fn run_session_create(
    repo: AnyRepository,
    args: CreateSession,
) -> anyhow::Result<()> {
    let now = qid_core::util::now_seconds();
    let session = Session {
        id: new_id(),
        realm_id: args.realm.clone(),
        user_id: args.user_id.clone(),
        auth_time: now,
        acr: None,
        amr: vec!["password".to_string()],
        idle_expires_at: now + args.idle_minutes * 60,
        absolute_expires_at: now + args.absolute_hours * 3600,
        revoked: false,
        created_at: now,
        cnf: None,
    };
    repo.create_session(&session).await?;
    println!("session created: {}", session.id);
    Ok(())
}

pub(crate) async fn run_session_revoke(
    repo: AnyRepository,
    args: RevokeSession,
) -> anyhow::Result<()> {
    repo.revoke_session(&args.session_id, None).await?;
    println!("session revoked: {}", args.session_id);
    Ok(())
}
