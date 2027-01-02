use base64::Engine;
use qid_core::{
    error::{QidError, QidResult},
    models::*,
    tenant::{RealmId, TenantId},
};
use sqlx::{
    AnyConnection, AnyPool, AssertSqlSafe, SqlSafeStr,
    migrate::{AppliedMigration, Migrate, MigrateError, Migration, Migrator},
};
use std::collections::BTreeMap;

use crate::{
    AdminRepository, AuditRepository, AuthorizationCodeClaimResult, CiamRepository,
    ClientRepository, CredentialRepository, DeviceRepository, FedCmRepository, IgaRepository,
    OidcLogoutDeliveryRecord, OidcLogoutDeliveryRepository, PolicyRepository, RealmRepository,
    RebacRepository, SaasRepository, ScimDeviceRecord, ScimEventSubscriptionRecord, ScimRepository,
    ServiceAccountRepository, SessionRepository, SiemDeliveryRecord, SiemDeliveryRepository,
    SiemDeliveryStatus, SsfRepository, SsfStreamRecord, TokenRepository, UserRepository,
    VcRepository, WorkloadRepository,
};

// Leave room for scope parameters below SQLite's common 999-bind limit.
const ID_BATCH_SIZE: usize = 500;

fn bind_slots(first: usize, count: usize) -> String {
    (first..first + count)
        .map(|n| format!("${n}"))
        .collect::<Vec<_>>()
        .join(", ")
}

// SQLite serializes writers. PostgreSQL needs a row lock through the
// INSERT: deletion takes FOR UPDATE before sweeping grants, so it either
// sees the committed insert or the insert sees a missing registration.
macro_rules! fenced_insert {
    // Only a document identity bypasses registration lookup. Cast before
    // IS NULL so PostgreSQL can infer the type even for a null bind.
    ($repo:expr, $insert:literal, $id:literal, $realm:literal, $client:literal, $after:literal) => {
        fenced_insert!(
            $repo,
            concat!(
                $insert,
                " WHERE CAST(",
                $id,
                " AS TEXT) IS NULL OR EXISTS (SELECT 1 FROM clients WHERE id <> '' AND id = ",
                $id,
                " AND realm_id = ",
                $realm,
                " AND client_id = ",
                $client
            ),
            $after
        )
    };
    ($repo:expr, $before:expr, $after:literal) => {
        match $repo.database_kind {
            SqlDatabaseKind::Postgres => concat!($before, " FOR KEY SHARE", $after),
            SqlDatabaseKind::Sqlite => concat!($before, $after),
        }
    };
}

// Keep validated parent rows stable until the dependent write commits.
// SQLite's BEGIN IMMEDIATE already excludes other writers.
macro_rules! for_share {
    ($repo:expr, $select:literal) => {
        match $repo.database_kind {
            SqlDatabaseKind::Sqlite => $select,
            SqlDatabaseKind::Postgres => concat!($select, " FOR SHARE"),
        }
    };
}

mod admin;
mod audit;
mod ciam;
mod client;
mod credential;
mod device;
mod fedcm;
mod hr;
mod iga;
#[cfg(test)]
pub(crate) mod iga_tests;
mod oidc_continuation;
mod oidc_logout_delivery;
mod policy;
mod push;
mod realm;
#[cfg(test)]
mod realm_tests;
mod rebac;
mod row;
mod sqlite_url;
use sqlite_url::{
    ensure_sqlite_file_exists, read_only_pool_options, reject_read_only_wal_sqlite,
    sqlite_read_only_url, validate_read_only_sqlite_journal,
};
pub(crate) use sqlite_url::{sqlite_effective_mode, sqlite_path_from_url};
mod saas;
mod saml;
mod scim;
mod service_account;
mod session;
mod siem;
mod ssf;
mod token;
mod user;
mod vc;
mod workload;

use row::*;

static MIGRATOR: Migrator = sqlx::migrate!("./migrations");
/// Serializes concurrent SQLite migrations in this process without a database
/// transaction, so each migration keeps its standard per-migration transaction
/// and `no_tx` keeps working.
static SQLITE_MIGRATE_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
const POSTGRES_EPOCH_DEFAULT: &str = "FLOOR(EXTRACT(EPOCH FROM NOW()))::BIGINT";

fn page_bound(value: usize) -> i64 {
    value.min(i64::MAX as usize) as i64
}

/// SQL-backed repository implementation.
#[derive(Debug, Clone)]
pub struct SqlRepository {
    pool: AnyPool,
    database_kind: SqlDatabaseKind,
}

impl SqlRepository {
    fn id_collation(&self) -> &'static str {
        match self.database_kind {
            SqlDatabaseKind::Sqlite => "BINARY",
            SqlDatabaseKind::Postgres => r#""C""#,
        }
    }

    async fn realm_identifiers_after(
        &self,
        table: &'static str,
        column: &'static str,
        realm_id: &str,
        after: Option<&str>,
        limit: usize,
    ) -> QidResult<Vec<String>> {
        // Empty identifiers are excluded even on the first page. Match str::trim's Unicode whitespace.
        const WHITESPACE: &str = " \t\n\r\x0b\x0c\u{85}\u{a0}\u{1680}\u{2000}\u{2001}\u{2002}\u{2003}\u{2004}\u{2005}\u{2006}\u{2007}\u{2008}\u{2009}\u{200a}\u{2028}\u{2029}\u{202f}\u{205f}\u{3000}";
        let trim = match self.database_kind {
            SqlDatabaseKind::Sqlite => "trim",
            SqlDatabaseKind::Postgres => "btrim",
        };
        let key = format!("{column} COLLATE {}", self.id_collation());
        sqlx::query_scalar(AssertSqlSafe(format!(
            "SELECT DISTINCT {key} FROM {table} WHERE realm_id = $1 AND {key} > $2 \
             AND {column} IS NOT NULL AND {trim}({column}, $3) <> '' ORDER BY {key} LIMIT $4"
        )))
        .bind(realm_id)
        .bind(after.unwrap_or_default())
        .bind(WHITESPACE)
        .bind(page_bound(limit))
        .fetch_all(&self.pool)
        .await
        .map_err(storage_to_qid_error)
    }

    /// Whether the named internal client registration still exists under the
    /// same realm and public client id. Creation statements check this
    /// atomically with the insert; this read only classifies a zero-row
    /// write as a fence refusal or an identity conflict.
    async fn client_registration_live(
        &self,
        registration_id: Option<&str>,
        realm_id: &str,
        client_id: &str,
    ) -> QidResult<bool> {
        let Some(registration_id) = registration_id else {
            return Ok(true);
        };
        let present: Option<i32> = sqlx::query_scalar(
            "SELECT 1 FROM clients WHERE id = $1 AND realm_id = $2 AND client_id = $3",
        )
        .bind(registration_id)
        .bind(realm_id)
        .bind(client_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(storage_to_qid_error)?;
        Ok(present.is_some())
    }

    pub async fn connect(url: &str) -> Result<Self, sqlx::Error> {
        sqlx::any::install_default_drivers();
        ensure_sqlite_file_exists(url)?;
        let database_kind = SqlDatabaseKind::from_url(url);
        let pool = sqlx::any::AnyPoolOptions::new()
            .max_connections(10)
            .acquire_timeout(std::time::Duration::from_secs(5))
            .connect(url)
            .await?;
        Ok(Self {
            pool,
            database_kind,
        })
    }

    /// Connect without creating files, running migrations, or backfilling
    /// derived rows. Reads observe the deployed schema as-is; a pending
    /// migration surfaces as a storage error instead of a write.
    ///
    /// SQLite disk opens are forced onto the read-only access mode at the
    /// driver boundary (the URL is rewritten by `sqlite_read_only_url`): even a
    /// `mode=rwc` URL (or the default read/write mode) cannot run hot-journal
    /// recovery or any other engine write through this path. WAL-mode files
    /// are refused before opening because this SQLite stack may create or
    /// update `-wal`/`-shm` sidecars even on a read-only connection. The
    /// SQLite pool uses one connection in exclusive locking mode for the
    /// life of the repository: the engine validates the journal mode under
    /// that lock at open and holds it afterwards, so a concurrent writer
    /// cannot switch the database to WAL in the gap between the file check
    /// and the open (or replace the path — the open file is already pinned).
    /// The pool never reaps that connection (`min_connections(1)` with no
    /// idle or lifetime timeout), so the lock is held for the repository
    /// lifetime; closing or dropping the repository (e.g. process exit)
    /// releases it. Consequently writers must stay stopped while a
    /// read-only SQLite repository is open.
    ///
    /// In-memory targets are rejected as a configuration error before
    /// opening anything: this build's SQLite does not engine-block writes
    /// on shared-cache in-memory databases despite `mode=ro` (pinned by
    /// `memory_readonly_flag_does_not_block_writes_on_this_stack`), so a
    /// `mode=memory&mode=ro` open would hand back a WRITABLE repository.
    /// Failing closed keeps the read-only promise instead of breaking it.
    pub async fn connect_read_only(url: &str) -> Result<Self, sqlx::Error> {
        sqlx::any::install_default_drivers();
        let database_kind = SqlDatabaseKind::from_url(url);
        let read_only_url = sqlite_read_only_url(url)?;
        let is_sqlite = database_kind == SqlDatabaseKind::Sqlite;
        if is_sqlite {
            reject_read_only_wal_sqlite(url)?;
        }
        let options = read_only_pool_options(is_sqlite);
        let pool = options.connect(&read_only_url).await?;
        if is_sqlite {
            // Establish the sole connection now and validate its journal
            // mode under the exclusive lock, rather than deferring both to
            // the first query. This closes the check-to-open race: a WAL
            // transition that wins the race against the file preflight
            // fails here without sidecars, and a transition attempted after
            // validation blocks on the lock this connection now holds.
            let mut conn = match pool.acquire().await {
                Ok(conn) => conn,
                Err(error) => {
                    pool.close().await;
                    return Err(error);
                }
            };
            if let Err(error) = validate_read_only_sqlite_journal(&mut conn).await {
                drop(conn);
                pool.close().await;
                return Err(error);
            }
            drop(conn);
        }
        Ok(Self {
            pool,
            database_kind,
        })
    }

    /// Close the connection pool, wait for active connections, and release this handle.
    pub async fn close(self) {
        self.pool.close().await;
    }

    pub async fn migrate(&self) -> Result<(), MigrateError> {
        match self.database_kind {
            SqlDatabaseKind::Sqlite => self.migrate_sqlite().await,
            SqlDatabaseKind::Postgres => self.migrate_postgres().await,
        }?;
        self.backfill_scim_projections().await?;
        self.backfill_aauth_enrollment_thumbprints().await
    }

    async fn migrate_sqlite(&self) -> Result<(), MigrateError> {
        let _guard = SQLITE_MIGRATE_LOCK.lock().await;
        {
            let mut conn = self.pool.acquire().await?;
            conn.ensure_migrations_table(&MIGRATOR.table_name).await?;
            let applied = conn.list_applied_migrations(&MIGRATOR.table_name).await?;
            repair_crlf_checksums(
                &mut conn,
                &MIGRATOR.table_name,
                &applied,
                SqlDatabaseKind::Sqlite,
            )
            .await?;
        }
        MIGRATOR.run(&self.pool).await
    }

    async fn migrate_postgres(&self) -> Result<(), MigrateError> {
        let mut conn = self.pool.acquire().await?;
        // The advisory lock is session-scoped. Do not return the session to
        // the pool if migration or unlock is cancelled or the lock state is uncertain.
        conn.close_on_drop();
        conn.lock().await?;
        let result = run_migrations_locked(&mut conn, self.database_kind).await;
        let unlock = conn.unlock().await;
        result.and(unlock)
    }

    pub async fn migration_plan(&self) -> QidResult<MigrationPlan> {
        migration_plan_for_pool(&self.pool, self.database_kind).await
    }

    // Take the SQLite writer slot before reading. PostgreSQL writers lock
    // the affected rows and must see commits made while waiting for locks.
    fn write_begin_sql(&self) -> &'static str {
        match self.database_kind {
            SqlDatabaseKind::Sqlite => "BEGIN IMMEDIATE",
            SqlDatabaseKind::Postgres => "BEGIN ISOLATION LEVEL READ COMMITTED",
        }
    }

    async fn begin_write(&self) -> QidResult<sqlx::Transaction<'_, sqlx::Any>> {
        self.pool
            .begin_with(self.write_begin_sql())
            .await
            .map_err(storage_to_qid_error)
    }

    // Multi-query reads (counts and pages) need a single consistent view.
    async fn begin_snapshot(&self) -> QidResult<sqlx::Transaction<'_, sqlx::Any>> {
        self.pool
            .begin_with(match self.database_kind {
                SqlDatabaseKind::Sqlite => "BEGIN",
                SqlDatabaseKind::Postgres => "BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY",
            })
            .await
            .map_err(storage_to_qid_error)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SqlDatabaseKind {
    Sqlite,
    Postgres,
}

impl SqlDatabaseKind {
    fn from_url(url: &str) -> Self {
        let lower = url.to_ascii_lowercase();
        if lower.starts_with("postgres:") || lower.starts_with("postgresql:") {
            Self::Postgres
        } else {
            Self::Sqlite
        }
    }
}

fn unlocked_migrator() -> Migrator {
    Migrator {
        migrations: MIGRATOR.migrations.clone(),
        ignore_missing: MIGRATOR.ignore_missing,
        locking: false,
        no_tx: MIGRATOR.no_tx,
        table_name: MIGRATOR.table_name.clone(),
        create_schemas: MIGRATOR.create_schemas.clone(),
    }
}

async fn run_migrations_locked(
    conn: &mut AnyConnection,
    database_kind: SqlDatabaseKind,
) -> Result<(), MigrateError> {
    let mut migrator = unlocked_migrator();
    conn.ensure_migrations_table(&migrator.table_name).await?;
    let applied = conn.list_applied_migrations(&migrator.table_name).await?;
    repair_crlf_checksums(conn, &migrator.table_name, &applied, database_kind).await?;
    if database_kind == SqlDatabaseKind::Postgres {
        adapt_postgres_migrations(&mut migrator);
    }
    migrator.run_direct(None, conn, false).await
}

/// Rewrite applied checksums recorded over the CRLF form of a migration
/// source to the canonical checksum, once. Only an exact CRLF-form match
/// qualifies; any other divergence stays a `VersionMismatch`.
async fn repair_crlf_checksums(
    conn: &mut AnyConnection,
    table_name: &str,
    applied: &[AppliedMigration],
    kind: SqlDatabaseKind,
) -> Result<(), MigrateError> {
    for row in applied {
        if let Ok(index) = MIGRATOR
            .migrations
            .binary_search_by_key(&row.version, |migration| migration.version)
        {
            let source = &MIGRATOR.migrations[index];
            if source.checksum != row.checksum && matches_crlf_checksum(source, &row.checksum) {
                let statement = match kind {
                    SqlDatabaseKind::Sqlite => {
                        format!("UPDATE {table_name} SET checksum = ?1 WHERE version = ?2")
                    }
                    SqlDatabaseKind::Postgres => {
                        format!("UPDATE {table_name} SET checksum = $1 WHERE version = $2")
                    }
                };
                sqlx::query(AssertSqlSafe(statement).into_sql_str())
                    .bind(source.checksum.as_ref())
                    .bind(row.version)
                    .execute(&mut *conn)
                    .await?;
            }
        }
    }
    Ok(())
}

fn matches_crlf_checksum(source: &Migration, applied: &[u8]) -> bool {
    // Hash the CRLF form of the canonical source, never the dialect-adapted SQL.
    // Normalize first so the helper is correct even if the source already
    // contains CRLF sequences.
    let normalized = source.sql.as_str().replace("\r\n", "\n");
    let crlf = AssertSqlSafe(normalized.replace('\n', "\r\n")).into_sql_str();
    let legacy = Migration::new(
        source.version,
        source.description.clone(),
        source.migration_type,
        crlf,
        source.no_tx,
    );
    legacy.checksum.as_ref() == applied
}

// The shared migration set contains SQLite-specific PRAGMAs, time expressions and collations.
// Adapt them for PostgreSQL while retaining the source checksums and shared schema.
fn adapt_postgres_migrations(migrator: &mut Migrator) {
    for migration in migrator.migrations.to_mut() {
        // Only embedded migrations and fixed SQL replacements enter this statement.
        migration.sql = AssertSqlSafe(
            migration.sql.as_str()
                .replace("PRAGMA foreign_keys = off;", "")
                .replace("\r\n", "\n")
                .replace("PRAGMA foreign_keys = on;", "")
                .replace("DATETIME", "BIGINT")
                .replace("CURRENT_TIMESTAMP", POSTGRES_EPOCH_DEFAULT)
                .replace("strftime('%s', 'now')", POSTGRES_EPOCH_DEFAULT)
                .replace("COLLATE BINARY", "COLLATE \"C\"")
                .replace(
                    "LOWER(hostname) FROM custom_domains\n    GROUP BY LOWER(hostname) HAVING",
                    "LOWER(hostname COLLATE \"C\") FROM custom_domains\n    GROUP BY LOWER(hostname COLLATE \"C\") HAVING",
                )
                .replace(
                    "ON custom_domains (LOWER(hostname));",
                    "ON custom_domains (LOWER(hostname COLLATE \"C\"));",
                )
        )
        .into_sql_str();
    }
}

#[cfg(test)]
mod postgres_migration_tests;

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MigrationPlan {
    pub current_version: Option<i64>,
    pub target_version: Option<i64>,
    pub applied: Vec<MigrationPlanItem>,
    pub pending: Vec<MigrationPlanItem>,
    pub divergent: Vec<MigrationPlanItem>,
    pub unknown_applied: Vec<MigrationPlanItem>,
    pub ready: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MigrationPlanItem {
    pub version: i64,
    pub description: String,
    pub checksum_hex: Option<String>,
    pub expected_checksum_hex: Option<String>,
}

async fn migration_plan_for_pool(
    pool: &AnyPool,
    database_kind: SqlDatabaseKind,
) -> QidResult<MigrationPlan> {
    let embedded = MIGRATOR
        .iter()
        .map(|migration| (migration.version, migration))
        .collect::<BTreeMap<_, _>>();
    let applied = load_applied_migrations(pool, database_kind).await?;

    let mut applied_items = Vec::new();
    let mut pending = Vec::new();
    let mut divergent = Vec::new();
    let mut unknown_applied = Vec::new();

    for (&version, migration) in &embedded {
        let mut item = MigrationPlanItem {
            version,
            description: migration.description.to_string(),
            checksum_hex: None,
            expected_checksum_hex: Some(qid_core::util::hex_encode_lower(&migration.checksum)),
        };
        match applied.get(&version) {
            Some((description, checksum)) => {
                item.checksum_hex = Some(qid_core::util::hex_encode_lower(checksum));
                if checksum == migration.checksum.as_ref() {
                    applied_items.push(item);
                } else {
                    item.description = description.clone();
                    divergent.push(item);
                }
            }
            None => pending.push(item),
        }
    }

    for (&version, (description, checksum)) in &applied {
        if !embedded.contains_key(&version) {
            unknown_applied.push(MigrationPlanItem {
                version,
                description: description.clone(),
                checksum_hex: Some(qid_core::util::hex_encode_lower(checksum)),
                expected_checksum_hex: None,
            });
        }
    }

    Ok(MigrationPlan {
        current_version: applied.keys().next_back().copied(),
        target_version: embedded.keys().next_back().copied(),
        ready: divergent.is_empty() && unknown_applied.is_empty(),
        applied: applied_items,
        pending,
        divergent,
        unknown_applied,
    })
}

async fn load_applied_migrations(
    pool: &AnyPool,
    database_kind: SqlDatabaseKind,
) -> QidResult<BTreeMap<i64, (String, Vec<u8>)>> {
    let exists: Option<(i64,)> =
        match database_kind {
            SqlDatabaseKind::Sqlite => sqlx::query_as(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = '_sqlx_migrations'",
            )
            .fetch_optional(pool)
            .await,
            SqlDatabaseKind::Postgres => {
                sqlx::query_as("SELECT 1::BIGINT WHERE to_regclass('_sqlx_migrations') IS NOT NULL")
                    .fetch_optional(pool)
                    .await
            }
        }
        .map_err(storage_to_qid_error)?;
    if exists.is_none() {
        return Ok(BTreeMap::new());
    }

    let rows: Vec<(i64, String, Vec<u8>)> = sqlx::query_as(
        "SELECT version, description, checksum FROM _sqlx_migrations ORDER BY version ASC",
    )
    .fetch_all(pool)
    .await
    .map_err(storage_to_qid_error)?;
    Ok(rows
        .into_iter()
        .map(|(version, description, checksum)| (version, (description, checksum)))
        .collect())
}

#[cfg(test)]
mod read_only_url_tests;

#[cfg(test)]
mod sqlite_path_tests;

#[cfg(test)]
mod read_only_pool_tests;

#[cfg(test)]
mod crlf_checksum_repair_tests;
