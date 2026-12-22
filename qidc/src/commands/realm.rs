use crate::*;

pub(crate) async fn run_realm(
    config_paths: Vec<PathBuf>,
    command: RealmCommand,
) -> anyhow::Result<()> {
    let config = load_config(&config_paths).context("failed to load config")?;
    let repo = open_repo(&config).await?;
    match command {
        RealmCommand::Create(args) => run_realm_create(config, repo, args).await,
        RealmCommand::List => run_realm_list(repo).await,
        RealmCommand::Get(args) => run_realm_get(repo, args).await,
        RealmCommand::Delete(args) => run_realm_delete(repo, args).await,
    }
}

pub(crate) async fn run_realm_create(
    config: QidConfig,
    repo: AnyRepository,
    args: CreateRealm,
) -> anyhow::Result<()> {
    // The configuration owns a realm it declares: the
    // daemon serves that realm with the issuer the
    // configuration names and refuses to start when the
    // stored issuer differs, so the command writes the
    // configured issuer and refuses a different one.
    if let Some(declared) = declared_realm(&config, &args.id) {
        if let Some(message) = realm_issuer_conflict(&config, &args.id, &args.issuer) {
            bail!("{message}");
        }
        ensure_realm_row(&repo, &config, &args.id).await?;
        println!(
            "realm {} is declared in the configuration with issuer {}",
            args.id, declared.issuer
        );
    } else {
        // A realm the configuration does not declare lives
        // in the repository only, and the stored issuer of
        // such a realm is not changed by the command.
        if let Some(stored) = repo
            .get_realm_issuer(&RealmId::from(args.id.clone()))
            .await?
        {
            bail!(
                "realm {} already exists with issuer {stored}; the issuer of a stored \
                                 realm is not changed by the CLI",
                args.id
            );
        }
        repo.create_realm(
            &TenantId::from("default"),
            &RealmId::from(args.id.clone()),
            &args.issuer,
            args.display_name.as_deref(),
        )
        .await?;
        println!("realm created: {}", args.id);
        if let Some(note) = realm_declaration_note(&config, &args.id) {
            println!("{note}");
        }
    }
    Ok(())
}

pub(crate) async fn run_realm_list(repo: AnyRepository) -> anyhow::Result<()> {
    let realms = repo.list_realms().await?;
    if realms.is_empty() {
        println!("no realms found");
    } else {
        for (id, issuer) in &realms {
            println!("{id}  {issuer}");
        }
    }
    Ok(())
}

pub(crate) async fn run_realm_get(repo: AnyRepository, args: GetRealm) -> anyhow::Result<()> {
    let issuer = repo
        .get_realm_issuer(&RealmId::from(args.id.clone()))
        .await?;
    match issuer {
        Some(issuer) => println!("{}  {}", args.id, issuer),
        None => println!("realm not found: {}", args.id),
    }
    Ok(())
}

pub(crate) async fn run_realm_delete(repo: AnyRepository, args: DeleteRealm) -> anyhow::Result<()> {
    let realm = RealmId::from(args.id.clone());
    if let Some(tenant) = repo.get_realm_tenant(&realm).await? {
        repo.delete_realm(&realm, &tenant.into()).await?;
    }
    println!("realm deleted: {}", args.id);
    Ok(())
}
