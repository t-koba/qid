use crate::*;

pub(crate) async fn run_user(
    config_paths: Vec<PathBuf>,
    command: UserCommand,
) -> anyhow::Result<()> {
    let config = load_config(&config_paths).context("failed to load config")?;
    let repo = open_repo(&config).await?;
    match command {
        UserCommand::Create(args) => run_user_create(config, repo, args).await,
        UserCommand::List(args) => run_user_list(repo, args).await,
        UserCommand::Get(args) => run_user_get(repo, args).await,
        UserCommand::Delete(args) => run_user_delete(repo, args).await,
    }
}

pub(crate) async fn run_user_create(
    config: QidConfig,
    repo: AnyRepository,
    args: CreateUser,
) -> anyhow::Result<()> {
    // The realm's own Argon2id cost, so a credential the
    // product creates carries the deployment's calibration.
    // The realm is resolved before the user is written so a
    // rejected realm leaves no half-created account behind.
    let context = realm_password_context(&config, &args.realm)?;
    // The realm the user belongs to must be in the
    // repository, so the write names the realm that
    // holds the user.
    ensure_realm_row(&repo, &config, &args.realm).await?;
    let hash = context.prepare(&args.password).await?;
    let id = new_id();
    repo.create_user(&User {
        id: id.clone(),
        realm_id: args.realm.clone(),
        email: Some(args.email.clone()),
        email_verified: false,
        display_name: args.display_name.clone(),
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    })
    .await?;
    repo.store_password_credential(&PasswordCredential {
        user_id: id.clone(),
        hash,
        algorithm: ARGON2ID_ALGORITHM.to_string(),
    })
    .await?;
    println!("user created: {id} ({})", args.email);
    Ok(())
}

pub(crate) async fn run_user_list(repo: AnyRepository, args: ListUsers) -> anyhow::Result<()> {
    let users = repo.list_users(&RealmId::from(args.realm.clone())).await?;
    if users.is_empty() {
        println!("no users found");
    } else {
        for u in &users {
            let email = u.email.as_deref().unwrap_or("-");
            let name = u.display_name.as_deref().unwrap_or("-");
            println!("{}  {email}  {name}", u.id);
        }
    }
    Ok(())
}

pub(crate) async fn run_user_get(repo: AnyRepository, args: GetUser) -> anyhow::Result<()> {
    let user = repo.get_user_by_id(&args.id).await?;
    match user {
        Some(u) => {
            let email = u.email.as_deref().unwrap_or("-");
            let name = u.display_name.as_deref().unwrap_or("-");
            println!("id: {}", u.id);
            println!("realm_id: {}", u.realm_id);
            println!("email: {email}");
            println!("email_verified: {}", u.email_verified);
            println!("display_name: {name}");
        }
        None => println!("user not found: {}", args.id),
    }
    Ok(())
}

pub(crate) async fn run_user_delete(repo: AnyRepository, args: DeleteUser) -> anyhow::Result<()> {
    repo.delete_user(&args.id, None).await?;
    println!("user deleted: {}", args.id);
    Ok(())
}
