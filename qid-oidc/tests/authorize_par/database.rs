use super::*;

pub(super) fn sqlite_main_path(path: &Path) -> PathBuf {
    let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
        return path.to_path_buf();
    };
    ["-wal", "-shm", "-journal"]
        .iter()
        .find_map(|suffix| name.strip_suffix(suffix))
        .map_or_else(|| path.to_path_buf(), |name| path.with_file_name(name))
}

pub(super) fn remove_with_lock_retry(
    path: &Path,
    remove: fn(&Path) -> std::io::Result<()>,
) -> std::io::Result<()> {
    const ERROR_SHARING_VIOLATION: i32 = 32;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(1);
    loop {
        match remove(path) {
            Err(error)
                if cfg!(windows)
                    && (error.kind() == std::io::ErrorKind::PermissionDenied
                        || error.raw_os_error() == Some(ERROR_SHARING_VIOLATION))
                    && std::time::Instant::now() < deadline =>
            {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            result => return result,
        }
    }
}

pub(super) fn remove_sqlite_database_files(path: &Path) -> Result<(), CleanupError> {
    for suffix in ["-wal", "-shm", "-journal", ""] {
        let mut candidate = path.as_os_str().to_os_string();
        candidate.push(suffix);
        let candidate = PathBuf::from(candidate);
        match remove_with_lock_retry(&candidate, |path: &Path| std::fs::remove_file(path)) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err((candidate, error)),
        }
    }
    Ok(())
}

pub(super) fn clean_oidc_test_databases(dir: &Path) -> Result<(), CleanupError> {
    let entries = std::fs::read_dir(dir).map_err(|error| (dir.to_path_buf(), error))?;
    for entry in entries {
        let entry = entry.map_err(|error| (dir.to_path_buf(), error))?;
        let database = sqlite_main_path(&entry.path());
        let name = database
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or_default();
        if name.starts_with("test_") && name.ends_with(".db") {
            remove_sqlite_database_files(&database)?;
        }
    }
    Ok(())
}

pub(super) async fn schema_template() -> &'static [u8] {
    SCHEMA_TEMPLATE
        .get_or_init(|| async {
            let path = DATABASES
                .with(|databases| databases.borrow().directory.0.join("schema_template.db"));
            let repo = SqlRepository::connect(&format!("sqlite:{}", path.display()))
                .await
                .unwrap();
            repo.migrate().await.unwrap();
            repo.close().await;
            for suffix in ["-wal", "-shm", "-journal"] {
                let mut sidecar = path.as_os_str().to_os_string();
                sidecar.push(suffix);
                let sidecar = PathBuf::from(sidecar);
                assert!(
                    !sidecar.exists(),
                    "schema template has a sidecar after closing the pool: {}",
                    sidecar.display()
                );
            }
            let bytes = std::fs::read(&path).expect("read closed OIDC schema template");
            remove_sqlite_database_files(&path).expect("remove closed OIDC schema template");
            bytes
        })
        .await
}

pub(super) fn db_url() -> String {
    DATABASES.with(|databases| {
        let path = databases
            .borrow()
            .directory
            .0
            .join(format!("test_{}.db", ulid::Ulid::new()));
        format!("sqlite:{}", path.display())
    })
}

pub(super) async fn sql_repo() -> Arc<SqlRepository> {
    let url = db_url();
    let path = std::path::Path::new(url.strip_prefix("sqlite:").unwrap());
    // Migrations are run once here and covered on fresh databases by qid-storage;
    // copying keeps every OIDC case isolated without repeating the migration set.
    let schema = schema_template().await;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .unwrap()
        .write_all(schema)
        .unwrap();
    let repo = Arc::new(SqlRepository::connect(&url).await.unwrap());
    DATABASES.with(|databases| databases.borrow_mut().repositories.push((*repo).clone()));
    repo
}
