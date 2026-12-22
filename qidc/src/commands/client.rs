use crate::*;

pub(crate) async fn run_client(
    config_paths: Vec<PathBuf>,
    command: ClientCommand,
) -> anyhow::Result<()> {
    let config = load_config(&config_paths).context("failed to load config")?;
    let repo = open_repo(&config).await?;
    match command {
        ClientCommand::Create(args) => run_client_create(config, repo, args).await,
        ClientCommand::List(args) => run_client_list(repo, args).await,
        ClientCommand::Delete(args) => run_client_delete(repo, args).await,
    }
}

pub(crate) async fn run_client_create(
    config: QidConfig,
    repo: AnyRepository,
    args: CreateClient,
) -> anyhow::Result<()> {
    // The realm the client belongs to must be in the
    // repository, and a client id the configuration
    // declares belongs to the configuration: the daemon
    // serves that client from the configuration and
    // refuses to start when the stored record differs.
    ensure_realm_row(&repo, &config, &args.realm).await?;
    if let Some(message) = configured_client_conflict(&config, &args.realm, &args.client_id) {
        bail!("{message}");
    }
    if repo
        .get_client_by_client_id(&RealmId::from(args.realm.clone()), &args.client_id)
        .await?
        .is_some()
    {
        bail!(
            "client {} already exists in realm {}",
            args.client_id,
            args.realm
        );
    }
    // A client id names one client among the realms the
    // deployment serves, so the command refuses an id
    // another of them holds.
    let served_realm_ids: Vec<RealmId> = config
        .realms
        .iter()
        .map(|realm| RealmId::from(realm.id.clone()))
        .collect();
    qid_storage::ensure_client_id_unambiguous(
        &repo,
        &served_realm_ids,
        &args.client_id,
        &RealmId::from(args.realm.clone()),
    )
    .await?;
    let id = new_id();
    let client_type = match args.client_type {
        CliClientType::Confidential => ClientType::Confidential,
        CliClientType::Public => ClientType::Public,
    };
    let token_endpoint_auth_method = match client_type {
        ClientType::Public => "none".to_string(),
        ClientType::Confidential => qid_core::models::default_token_endpoint_auth_method(),
    };
    let grant_types = vec!["authorization_code".to_string()];
    let raw_secret = (client_type == ClientType::Confidential).then(|| {
        args.secret
            .clone()
            .unwrap_or_else(|| format!("secret_{}", ulid::Ulid::new()))
    });
    repo.create_client(&Client {
        id,
        realm_id: args.realm.clone(),
        client_id: args.client_id.clone(),
        client_type,
        token_endpoint_auth_method,
        client_secret_hash: raw_secret
            .as_deref()
            .map(qid_core::util::client_secret_hash),
        mtls_certificate_thumbprints: Vec::new(),
        jwks: qid_core::models::default_client_jwks(),
        redirect_uris: vec![args.redirect_uri],
        grant_types,
        client_name: None,
        client_uri: None,
        logo_uri: None,
        contacts: Vec::new(),
        post_logout_redirect_uris: Vec::new(),
        default_max_age: None,
        require_auth_time: false,
        sector_identifier_uri: None,
        subject_type: None,
        backchannel_logout_uri: None,
        frontchannel_logout_uri: None,
        backchannel_client_notification_endpoint: None,
        require_pushed_authorization_requests: false,
    })
    .await?;
    if let Some(secret) = raw_secret {
        println!("client created: {} (secret: {secret})", args.client_id);
    } else {
        println!("client created: {}", args.client_id);
    }
    Ok(())
}

pub(crate) async fn run_client_list(repo: AnyRepository, args: ListClients) -> anyhow::Result<()> {
    let clients = repo
        .list_clients(&RealmId::from(args.realm.clone()))
        .await?;
    if clients.is_empty() {
        println!("no clients found");
    } else {
        for c in &clients {
            println!("{}  {}  {:?}", c.id, c.client_id, c.client_type);
        }
    }
    Ok(())
}

pub(crate) async fn run_client_delete(
    repo: AnyRepository,
    args: DeleteClient,
) -> anyhow::Result<()> {
    repo.delete_client(&RealmId::from(args.realm.clone()), &args.id)
        .await?;
    println!("client deleted: {}", args.id);
    Ok(())
}

pub(crate) async fn run_admin_grant(
    config_paths: Vec<PathBuf>,
    args: GrantAdmin,
) -> anyhow::Result<()> {
    let config = load_config(&config_paths)?;
    let repo = open_repo(&config).await?;
    let admin = grant_admin(&repo, &config, &args, &new_id()).await?;
    println!("{}", serde_json::to_string_pretty(&admin)?);
    Ok(())
}
