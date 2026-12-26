#![cfg(test)]
#![allow(dead_code)]

use std::cell::RefCell;
use std::path::{Path, PathBuf};

use qid_storage::{FileRepository, SqlRepository};

pub mod attestation;

#[path = "sqlite_schema.rs"]
mod sqlite_schema;
#[allow(unused_imports)]
pub use qid_core::test_helpers::sample_cross_realm_client;
pub use sqlite_schema::{copy_schema_template, remove_sqlite_database_files};

pub fn sqlite_main_path(path: &Path) -> PathBuf {
    let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
        return path.to_path_buf();
    };
    ["-wal", "-shm", "-journal"]
        .iter()
        .find_map(|suffix| name.strip_suffix(suffix))
        .map_or_else(|| path.to_path_buf(), |name| path.with_file_name(name))
}

pub fn clean_storage_test_databases(dir: &Path) -> std::io::Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let database = sqlite_main_path(&entry?.path());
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

struct TestDirectory(PathBuf);

impl TestDirectory {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("qid_storage_{}", ulid::Ulid::new()));
        // Exclusive creation: never reuse or sweep a different process's files.
        std::fs::create_dir(&path).expect("create isolated storage test directory");
        Self(path)
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        clean_storage_test_databases(&self.0).expect("remove isolated storage test database files");
        std::fs::remove_dir(&self.0).expect("remove isolated storage test directory");
    }
}

struct TestDatabases {
    directory: TestDirectory,
    repositories: Vec<SqlRepository>,
}

impl Drop for TestDatabases {
    fn drop(&mut self) {
        if !self.repositories.is_empty() {
            // libtest drops this guard after the test future and its runtime.
            // Close SQLite workers before deleting files, including on Windows.
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("create storage database cleanup runtime");
            runtime.block_on(async {
                for repo in self.repositories.drain(..) {
                    repo.close().await;
                }
            });
        }
        // TestDirectory removes only this thread's databases and sidecars next.
    }
}

thread_local! {
    // Each libtest thread owns an exclusive namespace, even across binaries.
    // RAII cleans up on normal exit and unwinding; abort/kill may leave files,
    // but no later process will reuse or sweep that abandoned namespace.
    static DATABASES: RefCell<TestDatabases> = RefCell::new(TestDatabases {
        directory: TestDirectory::new(),
        repositories: Vec::new(),
    });
}

pub fn db_url() -> String {
    DATABASES.with(|databases| {
        let path = databases
            .borrow()
            .directory
            .0
            .join(format!("test_{}.db", ulid::Ulid::new()));
        // Reserve this empty database exclusively; fresh-migration callers still
        // start without a schema, and template copies overwrite only our file.
        std::fs::File::options()
            .write(true)
            .create_new(true)
            .open(&path)
            .expect("reserve isolated storage test database");
        format!("sqlite:{}", path.display())
    })
}

pub async fn sql_repo() -> SqlRepository {
    sql_repo_with_url().await.0
}

pub async fn sql_repo_with_url() -> (SqlRepository, String) {
    let url = db_url();
    let path = Path::new(
        url.strip_prefix("sqlite:")
            .expect("test database url has sqlite prefix"),
    );
    // Migrations run once in the schema template and fresh-database coverage stays
    // in test_connect_and_migrate; copying keeps every test database isolated
    // without repeating the migration set.
    copy_schema_template(path).await;
    let repo = SqlRepository::connect(&url).await.expect("connect failed");
    DATABASES.with(|databases| databases.borrow_mut().repositories.push(repo.clone()));
    (repo, url)
}

pub async fn file_repo(prefix: &str) -> FileRepository {
    file_repo_with_path(prefix).await.0
}

/// Obstruct the owned staging slot for exactly one immediate File write.
pub async fn assert_staging_failure<T>(
    path: &Path,
    write: impl Future<Output = qid_core::QidResult<T>>,
) {
    let slot = path.with_added_extension("stage").join("current.tmp");
    std::fs::create_dir(&slot).unwrap();
    let result = write.await;
    std::fs::remove_dir(slot).unwrap();
    assert!(result.is_err());
}

pub async fn file_repo_with_path(prefix: &str) -> (FileRepository, PathBuf) {
    let dir = std::env::temp_dir().join("qid_test");
    std::fs::create_dir_all(&dir).ok();
    let path = dir.join(format!("{prefix}_{}.json", ulid::Ulid::new()));
    let repo = FileRepository::new(path.to_str().expect("test path is not UTF-8"))
        .await
        .expect("file repository creation failed");
    repo.migrate().await.expect("file migration failed");
    (repo, path)
}
