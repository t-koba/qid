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
    AdminRepository, AuditRepository, CiamRepository, ClientRepository, CredentialRepository,
    DeviceRepository, FedCmRepository, IgaRepository, PolicyRepository, RealmRepository,
    RebacRepository, SaasRepository, ScimDeviceRecord, ScimEventSubscriptionRecord, ScimRepository,
    ServiceAccountRepository, SessionRepository, SiemDeliveryRecord, SiemDeliveryRepository,
    SiemDeliveryStatus, SsfRepository, SsfStreamRecord, TokenRepository, UserRepository,
    VcRepository, WorkloadRepository,
};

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
mod policy;
mod push;
mod realm;
#[cfg(test)]
mod realm_tests;
mod rebac;
mod row;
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

    pub async fn connect(url: &str) -> Result<Self, sqlx::Error> {
        sqlx::any::install_default_drivers();
        ensure_sqlite_file_exists(url);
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
    /// SQLite opens are forced onto the read-only access mode at the sqlx
    /// options level (see [`sqlite_read_only_url`]): even a `mode=rwc` URL
    /// (or the default read/write mode) cannot run hot-journal recovery or
    /// any other engine write through this path.
    pub async fn connect_read_only(url: &str) -> Result<Self, sqlx::Error> {
        sqlx::any::install_default_drivers();
        let database_kind = SqlDatabaseKind::from_url(url);
        let pool = sqlx::any::AnyPoolOptions::new()
            .max_connections(10)
            .acquire_timeout(std::time::Duration::from_secs(5))
            .connect(&sqlite_read_only_url(url)?)
            .await?;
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
        // Keep the same lock across the canonical run and any compatibility retry.
        let _guard = SQLITE_MIGRATE_LOCK.lock().await;
        match MIGRATOR.run(&self.pool).await {
            Err(MigrateError::VersionMismatch(version)) => {
                match self.sqlite_crlf_retry_migrator(version).await {
                    Some(migrator) => migrator.run(&self.pool).await,
                    None => Err(MigrateError::VersionMismatch(version)),
                }
            }
            result => result,
        }
    }

    async fn sqlite_crlf_retry_migrator(&self, version: i64) -> Option<Migrator> {
        let mut conn = self.pool.acquire().await.ok()?;
        let applied = conn
            .list_applied_migrations(&MIGRATOR.table_name)
            .await
            .ok()?;
        let row = applied.iter().find(|row| row.version == version)?;
        let source = MIGRATOR
            .iter()
            .find(|migration| migration.version == version)?;
        // Only an exact legacy CRLF checksum qualifies for a single retry.
        if !matches_crlf_checksum(source, &row.checksum) {
            return None;
        }

        let mut migrator = Migrator {
            migrations: MIGRATOR.migrations.clone(),
            ignore_missing: MIGRATOR.ignore_missing,
            locking: MIGRATOR.locking,
            no_tx: MIGRATOR.no_tx,
            table_name: MIGRATOR.table_name.clone(),
            create_schemas: MIGRATOR.create_schemas.clone(),
        };
        apply_crlf_adjustment(&mut migrator, &applied);
        Some(migrator)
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

    async fn begin_push_write(&self) -> QidResult<sqlx::Transaction<'_, sqlx::Any>> {
        self.begin_write("BEGIN ISOLATION LEVEL READ COMMITTED")
            .await
    }

    async fn begin_write(
        &self,
        postgres_begin: &'static str,
    ) -> QidResult<sqlx::Transaction<'_, sqlx::Any>> {
        self.pool
            .begin_with(match self.database_kind {
                SqlDatabaseKind::Sqlite => "BEGIN IMMEDIATE",
                SqlDatabaseKind::Postgres => postgres_begin,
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
    apply_crlf_adjustment(&mut migrator, &applied);
    if database_kind == SqlDatabaseKind::Postgres {
        adapt_postgres_migrations(&mut migrator);
    }
    migrator.run_direct(None, conn, false).await
}

fn apply_crlf_adjustment(migrator: &mut Migrator, applied: &[AppliedMigration]) {
    for row in applied {
        if let Ok(index) = MIGRATOR
            .migrations
            .binary_search_by_key(&row.version, |migration| migration.version)
        {
            let source = &MIGRATOR.migrations[index];
            if source.checksum != row.checksum && matches_crlf_checksum(source, &row.checksum) {
                // Only substitute an in-memory checksum for an already-applied version.
                migrator.migrations.to_mut()[index].checksum = row.checksum.clone();
            }
        }
    }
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
                if checksum == migration.checksum.as_ref()
                    || matches_crlf_checksum(migration, checksum)
                {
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

/// Percent-decode a SQLite URL component the way the driver does.
///
/// Verified against the pinned sqlx-sqlite 0.9.1 (`src/options/parse.rs`):
/// the filename goes through `percent_decode_str(..).decode_utf8()`, i.e.
/// every valid `%XX` hex pair (either case) decodes to that byte, while a
/// `%` not followed by two hex digits — a non-hex pair or a truncated tail —
/// stays literal, and `+` is left alone (only form-urlencoded query parsing
/// maps `+` to space; the path never goes through that). One deliberate
/// approximation: the driver rejects decoded bytes that are not valid UTF-8
/// (`decode_utf8` fails the connect), while this helper maps lossily so the
/// filesystem helpers keep a total function. Every valid-UTF-8 filename —
/// everything that can name an openable store — matches exactly. An encoded
/// `%2F` decodes to `/`, i.e. the driver's subdirectories too (creation
/// keeps creating parents as before).
fn sqlite_percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(byte) = u8::from_str_radix(hex, 16)
        {
            out.push(byte);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// SQLite `mode` query parameter (`ro`/`rw`/`rwc`/`memory`), if present.
/// Keys and values are percent-decoded before comparison (reviewer
/// seq 897): SQLite decodes them too, so `mode=%72w` must not bypass the
/// non-creating-mode guard.
fn sqlite_url_mode(url: &str) -> Option<String> {
    let query = url.split_once('?').map(|(_, query)| query)?;
    query.split('&').find_map(|pair| {
        let (key, value) = pair.split_once('=')?;
        (sqlite_percent_decode(key).trim() == "mode")
            .then(|| sqlite_percent_decode(value).trim().to_lowercase())
    })
}

/// Rewrite a SQLite URL onto the read-only access mode (auditor seq 912).
///
/// The URL is parsed with the driver's own parser and rebuilt with
/// `read_only(true)` plus `create_if_missing(false)`. `establish` then opens
/// with `SQLITE_OPEN_READONLY`, under which the engine can neither create
/// the file nor run hot-journal recovery (a write that mutates the database
/// file and deletes the journal); the cleared create flag is belt-and-braces
/// so no creating mode survives even if flag precedence ever changed.
/// Other query parameters (`cache`, `immutable`, `vfs`) round-trip through
/// the driver's URL builder. Non-SQLite URLs pass through unchanged, and
/// path handling stays with the driver's parser (the same parsing the
/// mutating connect already goes through).
fn sqlite_read_only_url(url: &str) -> Result<String, sqlx::Error> {
    if SqlDatabaseKind::from_url(url) != SqlDatabaseKind::Sqlite {
        return Ok(url.to_string());
    }
    // The driver's parser only strips a lowercase `sqlite:` prefix, while URL
    // parsing itself treats the scheme case-insensitively. Normalize just the
    // scheme so `SQLITE:...` keeps the meaning the mutating connect gives it.
    let normalized = match url.find(':') {
        Some(i) if url[..i].eq_ignore_ascii_case("sqlite") => {
            format!("sqlite:{}", &url[i + 1..])
        }
        _ => url.to_string(),
    };
    use std::str::FromStr as _;
    let options = sqlx::sqlite::SqliteConnectOptions::from_str(&normalized)?
        .read_only(true)
        .create_if_missing(false);
    Ok(sqlx::ConnectOptions::to_url_lossy(&options).to_string())
}

fn ensure_sqlite_file_exists(url: &str) {
    // Honor SQLite's creation mode (reviewer seq 891): `mode=ro`/`rw`
    // require an existing database and `mode=memory` stores in memory, so
    // the mutating connect must not create the bare-path file for them —
    // SQLite itself enforces the missing-file failure / in-memory storage.
    // Only creating modes (the default and `rwc`) may create the file.
    if matches!(
        sqlite_url_mode(url).as_deref(),
        Some("ro" | "rw" | "memory")
    ) {
        return;
    }
    let Some(path) = sqlite_path_from_url(url) else {
        return;
    };
    if std::path::Path::new(&path).exists() {
        return;
    }
    if let Some(parent) = std::path::Path::new(&path).parent()
        && !parent.as_os_str().is_empty()
        && !parent.exists()
    {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::File::create(&path);
}

pub(crate) fn sqlite_path_from_url(url: &str) -> Option<String> {
    let lower = url.to_lowercase();
    if !lower.starts_with("sqlite:") {
        return None;
    }
    let after = &url["sqlite:".len()..];
    // sqlite:relative, sqlite://relative, sqlite:///absolute
    // The URL query (`?mode=rwc` etc.) is not part of the filesystem path:
    // existence checks and file creation must use the bare path. Split on
    // the FIRST LITERAL `?`, exactly as the driver's parser does
    // (`splitn(2, '?')` in sqlx-sqlite `FromStr`): an encoded `%3F` is
    // filename data, not the delimiter, so `store%3Fone.db` addresses the
    // file literally named `store?one.db`. The bare path is then
    // percent-decoded like the driver before opening (auditor seq 914).
    let bare = after.trim_start_matches("//");
    let raw = bare.split_once('?').map(|(path, _)| path).unwrap_or(bare);
    // Match the driver's `:memory:`/empty handling on the raw form, as
    // today: the driver compares before decoding, so an encoded
    // `%3Amemory%3A` stays a filename here too.
    if raw.is_empty() || raw == ":memory:" {
        return None;
    }
    Some(sqlite_percent_decode(raw))
}

#[cfg(test)]
mod read_only_url_tests {
    use super::sqlite_read_only_url;

    fn assert_read_only(rewritten: &str, url: &str) {
        // `mode=ro` present and no read/write `mode=rw` (which also covers
        // `rwc`) may remain: the open can no longer create or recover.
        assert!(
            rewritten.contains("mode=ro"),
            "url: {url} rewrote to {rewritten}"
        );
        assert!(
            !rewritten.contains("mode=rw"),
            "url: {url} rewrote to {rewritten}"
        );
    }

    #[test]
    fn creating_and_default_modes_become_read_only() {
        for url in [
            "sqlite:/tmp/qid-ro.db?mode=rwc",
            "sqlite:/tmp/qid-ro.db?mode=rw",
            "sqlite:/tmp/qid-ro.db?mode=ro",
            "sqlite:/tmp/qid-ro.db",
        ] {
            let rewritten = sqlite_read_only_url(url).expect("rewrite must succeed");
            assert_read_only(&rewritten, url);
        }
    }

    #[test]
    fn encoded_creating_mode_cannot_survive() {
        // SQLite percent-decodes query values, so `mode=%72wc` is `rwc`.
        let url = "sqlite:/tmp/qid-ro.db?mode=%72wc";
        let rewritten = sqlite_read_only_url(url).expect("rewrite must succeed");
        assert_read_only(&rewritten, url);
    }

    #[test]
    fn other_sqlite_options_round_trip() {
        let url = "sqlite:/tmp/qid-ro.db?mode=rwc&cache=shared";
        let rewritten = sqlite_read_only_url(url).expect("rewrite must succeed");
        assert_read_only(&rewritten, url);
        assert!(
            rewritten.contains("cache=shared"),
            "unrelated options must survive: {rewritten}"
        );
    }

    #[test]
    fn non_sqlite_urls_pass_through() {
        let url = "postgres://qid@db.example.com/qid?sslmode=require";
        assert_eq!(sqlite_read_only_url(url).expect("passthrough"), url);
    }
}

#[cfg(test)]
mod sqlite_path_tests {
    use super::sqlite_path_from_url;

    #[test]
    fn encoded_sequences_decode_like_the_driver() {
        for (url, expected) in [
            ("sqlite:/tmp/store%3Fone.db?mode=rwc", "/tmp/store?one.db"),
            ("sqlite:/tmp/store%3fone.db", "/tmp/store?one.db"),
            ("sqlite:/tmp/my%20store.db", "/tmp/my store.db"),
            // An encoded slash is a path separator to the driver as well.
            ("sqlite:/tmp/dir%2Fstore.db", "/tmp/dir/store.db"),
            // Invalid `%` sequences stay literal, as `percent_decode_str` leaves them.
            ("sqlite:/tmp/store%zz.db", "/tmp/store%zz.db"),
            ("sqlite:/tmp/store%.db", "/tmp/store%.db"),
            ("sqlite:/tmp/store%2.db", "/tmp/store%2.db"),
            ("sqlite:/tmp/store%.db?mode=rwc", "/tmp/store%.db"),
            // `+` is literal in the path (only form-urlencoded query parsing maps it to space).
            ("sqlite:/tmp/a+b.db", "/tmp/a+b.db"),
            // Ordinary names and query stripping are unchanged.
            (
                "sqlite:/tmp/store.db?mode=rwc&cache=shared",
                "/tmp/store.db",
            ),
            ("sqlite:///tmp/store.db", "/tmp/store.db"),
            ("sqlite:relative.db", "relative.db"),
        ] {
            assert_eq!(
                sqlite_path_from_url(url).as_deref(),
                Some(expected),
                "url: {url}"
            );
        }
    }

    #[test]
    fn special_names_stay_special() {
        for url in [
            "sqlite::memory:",
            "sqlite://:memory:",
            "sqlite:",
            "sqlite://?mode=memory",
        ] {
            assert_eq!(sqlite_path_from_url(url), None, "url: {url}");
        }
        assert_eq!(
            sqlite_path_from_url("postgres://qid@db.example.com/qid"),
            None
        );
    }
}
