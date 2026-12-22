use sqlx::sqlite::SqlitePoolOptions;

const INDEX_VERSION: i64 = 20261201000001;
const AUX_PAGE_INDEX_VERSION: i64 = 20261206000014;

async fn sqlite_repo() -> super::SqlRepository {
    use super::{SqlDatabaseKind, SqlRepository};

    sqlx::any::install_default_drivers();
    let repo = SqlRepository {
        pool: sqlx::any::AnyPoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap(),
        database_kind: SqlDatabaseKind::Sqlite,
    };
    repo.migrate().await.unwrap();
    repo
}

mod filter_backfill;
mod migrations;
mod mutations;
mod pagination;
mod placeholders;
