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
    DeviceRepository, FedCmRepository, IgaRepository, OidcLogoutDeliveryRecord,
    OidcLogoutDeliveryRepository, PolicyRepository, RealmRepository, RebacRepository,
    SaasRepository, ScimDeviceRecord, ScimEventSubscriptionRecord, ScimRepository,
    ServiceAccountRepository, SessionRepository, SiemDeliveryRecord, SiemDeliveryRepository,
    SiemDeliveryStatus, SsfRepository, SsfStreamRecord, TokenRepository, UserRepository,
    VcRepository, WorkloadRepository,
};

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

/// Shared percent-decode core for SQLite URL components, mirroring the
/// driver's `percent_encoding::percent_decode` (verified against pinned
/// `percent-encoding 2.3.2::after_percent_sign`, which uses
/// `char::to_digit(16)` and `sqlx-sqlite 0.9.1::from_db_and_params`, which
/// runs the filename through `percent_decode_str(..).decode_utf8()`).
///
/// A `%` decodes only when BOTH following bytes are ASCII hexdigits (either
/// case). A non-hex pair, a truncated tail, or a bare `%` stays literal, and
/// `+` is left alone here: only form-urlencoded query parsing maps `+` to
/// space, never the path. The explicit hexdigit gate matters (reviewer seq
/// 929a): `u8::from_str_radix("+1", 16)` succeeds and would wrongly decode
/// `%+1` to `0x01`, while the driver and the `percent_encoding` crate leave
/// `%+1` literal.
fn sqlite_percent_decode_bytes(input: &str) -> Vec<u8> {
    fn hex_val(byte: u8) -> u8 {
        match byte {
            b'0'..=b'9' => byte - b'0',
            b'a'..=b'f' => byte - b'a' + 10,
            b'A'..=b'F' => byte - b'A' + 10,
            _ => unreachable!("hexdigit gate must hold"),
        }
    }
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 3 <= bytes.len()
            && bytes[i + 1].is_ascii_hexdigit()
            && bytes[i + 2].is_ascii_hexdigit()
        {
            out.push((hex_val(bytes[i + 1]) << 4) | hex_val(bytes[i + 2]));
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    out
}

/// Tolerant percent-decode for SQLite `mode` query keys/values.
///
/// Choice (reviewer seq 929b): keep the lossy mapping for mode values so the
/// seq 897 guard (`mode=%72w` must count as `rw`) behaves exactly as before;
/// invalid-UTF-8 mode values (e.g. `%FF`) decode to U+FFFD, match no known
/// mode, and fall through to the path check below, where the strict filename
/// decode rejects them before any filesystem side effect. An encoded `%2F`
/// still decodes to `/` here, matching the driver's query decoding.
fn sqlite_percent_decode_lossy(input: &str) -> String {
    String::from_utf8_lossy(&sqlite_percent_decode_bytes(input)).into_owned()
}

/// Strict percent-decode for SQLite filenames: decoded bytes must be valid
/// UTF-8 (reviewer seq 929b). The driver rejects such URLs at connect time
/// (`decode_utf8` fails); returning the error here lets the callers refuse
/// before creating or opening anything.
fn sqlite_percent_decode_strict(input: &str) -> Result<String, std::string::FromUtf8Error> {
    String::from_utf8(sqlite_percent_decode_bytes(input))
}

/// Whether a raw query key segment names the SQLite `mode` parameter.
///
/// Mirrors the driver's `url::form_urlencoded::parse` key decoding for this
/// comparison only: `+` becomes a space first, then strict percent-decode
/// (so `%6Dode` decodes to `mode` and must be dropped, while `mo+de`
/// decodes to `mo de` and is kept as an unknown parameter the driver will
/// reject). The `+` step runs before `%XX` decoding so a literal `%2B`
/// correctly decodes to `+`, not to a space. Undecodable keys (e.g. invalid
/// UTF-8) cannot equal `mode` and are kept verbatim. Whether the pair is
/// valid is decided separately by [`sqlite_effective_mode`], which validates
/// every `mode` value.
fn sqlite_query_key_is_mode(raw_key: &str) -> bool {
    let plus_to_space = raw_key.replace('+', " ");
    match sqlite_percent_decode_strict(&plus_to_space) {
        Ok(decoded) => decoded == "mode",
        Err(_) => false,
    }
}

/// SQLite `mode` query parameter (`ro`/`rw`/`rwc`/`memory`), if present.
/// Keys and values are percent-decoded before comparison (reviewer
/// seq 897): SQLite decodes them too, so `mode=%72w` must not bypass the
/// non-creating-mode guard.
fn sqlite_url_mode(url: &str) -> Option<String> {
    let query = url.split_once('?').map(|(_, query)| query)?;
    query.split('&').find_map(|pair| {
        let (key, value) = pair.split_once('=')?;
        (sqlite_percent_decode_lossy(key).trim() == "mode")
            .then(|| sqlite_percent_decode_lossy(value).trim().to_lowercase())
    })
}

/// Decode a raw `mode` query value the way the driver does.
///
/// Mirrors `url::form_urlencoded::parse` value decoding (verified against
/// pinned `form_urlencoded 1.2.3` + `sqlx-sqlite 0.9.1::from_db_and_params`):
/// `+` becomes a space first, then `%XX` pairs decode only when BOTH
/// trailing bytes are ASCII hexdigits (so `%+1` stays literal), then the
/// bytes map lossily to UTF-8 (invalid sequences become U+FFFD via
/// `decode_utf8_lossy`).
fn sqlite_decoded_mode_value(raw_value: &str) -> String {
    sqlite_percent_decode_lossy(&raw_value.replace('+', " "))
}

/// Whether a decoded `mode` value is one the driver accepts.
///
/// Verified against pinned `sqlx-sqlite 0.9.1::from_db_and_params`: exactly
/// `ro`/`rw`/`rwc`/`memory`, compared case-sensitively with no trimming.
/// Anything else (including the empty value, which the driver's
/// `splitn`-without-`=` default also produces) is a configuration error.
fn sqlite_mode_value_is_valid(decoded: &str) -> bool {
    matches!(decoded, "ro" | "rw" | "rwc" | "memory")
}

/// Effective SQLite `mode` of a URL under the driver's cumulative flags.
///
/// Scans ALL query pairs (reviewer seq 931 + 932, corrected to cumulative
/// semantics): every pair whose key decodes to `mode` (see
/// [`sqlite_query_key_is_mode`]) has its value decoded with
/// [`sqlite_decoded_mode_value`] and must be valid — ANY invalid value (even
/// behind or ahead of valid ones) is a configuration error, mirroring the
/// driver's rejection of unknown `mode` values.
///
/// The pinned sqlx-sqlite 0.9.1 parser (`options/parse.rs:39-67`) applies
/// `mode` pairs CUMULATIVELY to flags, never clearing them: `ro` sets
/// `read_only=true`, `rwc` sets `create_if_missing=true`, `memory` sets
/// `in_memory=true` (+ `shared_cache=true`), and `rw` is a no-op.
/// `establish.rs` then opens with `SQLITE_OPEN_READONLY` when `read_only`
/// is set (dominating `create`) plus `SQLITE_OPEN_MEMORY` when `in_memory`
/// is set. Precedence is therefore `in_memory > read_only > create`. This
/// helper mirrors that: a URL is memory-target iff the raw filename segment
/// (before the first literal `?`, after `sqlite:` scheme stripping exactly
/// as `sqlite_path_from_url` treats it — literal `:memory:` only, NOT
/// `%3Amemory%3A`) equals `:memory:`, OR any valid `mode` pair's decoded
/// value is `memory`. A later `rw`/`ro` pair never clears an earlier
/// `memory` flag, so `mode=memory&mode=rw` stays in-memory where last-wins
/// would wrongly redirect onto a same-named DISK file.
///
/// Returns `Some("memory")` for a memory-target, `Some("ro")` when any
/// valid pair is `ro` (sticky `read_only`), `Some("rwc")`/`Some("rw")` for
/// the remaining creating/non-creating modes, or `None` when no `mode`
/// pair is present and the filename is not `:memory:`. Non-SQLite URLs
/// yield `None` without validation.
///
/// Returns the error BEFORE any connect/filesystem effect so callers can
/// refuse configurations (e.g. `mode=typo`) that the driver itself could
/// never start.
pub(crate) fn sqlite_effective_mode(url: &str) -> Result<Option<String>, sqlx::Error> {
    if SqlDatabaseKind::from_url(url) != SqlDatabaseKind::Sqlite {
        return Ok(None);
    }
    // Raw filename check on the same raw segment `sqlite_path_from_url`
    // uses: after the `sqlite:` scheme, trimmed of leading `//`, up to the
    // first LITERAL `?` (exactly the driver's `splitn(2, '?')` in sqlx-sqlite
    // 0.9.1 `FromStr`). Only the literal `:memory:` counts; an encoded
    // `%3Amemory%3A` stays a filename here too.
    let after = &url["sqlite:".len()..];
    let bare = after.trim_start_matches("//");
    let raw_filename = bare.split_once('?').map(|(path, _)| path).unwrap_or(bare);
    let filename_is_memory = raw_filename == ":memory:";
    // Split on the FIRST LITERAL `?`, exactly as the driver's parser does.
    let query = url.split_once('?').map(|(_, query)| query);
    let mut has_memory = false;
    let mut has_ro = false;
    let mut has_rwc = false;
    let mut has_rw = false;
    if let Some(query) = query {
        for pair in query.split('&') {
            // Empty sequences are ignored, mirroring the driver's
            // `form_urlencoded::parse`.
            if pair.is_empty() {
                continue;
            }
            let (raw_key, raw_value) = match pair.split_once('=') {
                Some((key, value)) => (key, value),
                // A bare pair without `=` decodes to an empty value, exactly as
                // the driver's `unwrap_or(&[][..])` default does.
                None => (pair, ""),
            };
            if !sqlite_query_key_is_mode(raw_key) {
                continue;
            }
            let decoded = sqlite_decoded_mode_value(raw_value);
            if !sqlite_mode_value_is_valid(&decoded) {
                return Err(sqlx::Error::Configuration(
                    format!("unknown value {decoded:?} for `mode`").into(),
                ));
            }
            match decoded.as_str() {
                "memory" => has_memory = true,
                "ro" => has_ro = true,
                "rwc" => has_rwc = true,
                "rw" => has_rw = true,
                _ => unreachable!("validated above"),
            }
        }
    }
    if filename_is_memory || has_memory {
        Ok(Some("memory".to_string()))
    } else if has_ro {
        Ok(Some("ro".to_string()))
    } else if has_rwc {
        Ok(Some("rwc".to_string()))
    } else if has_rw {
        Ok(Some("rw".to_string()))
    } else {
        Ok(None)
    }
}

/// Rewrite a SQLite URL onto the read-only access mode (auditor seq 912,
/// reworked for reviewer seq 926/927/931/932 with cumulative `mode` flags,
/// fail-closed for memory targets).
///
/// The rewrite is purely textual: everything up to the first literal `?` is
/// kept VERBATIM (still-encoded filename and scheme, exactly what the
/// mutating `connect` was given), then a rebuilt query carrying exactly one
/// forced `mode=ro` pair is appended, followed by the original query pairs
/// preserved verbatim EXCEPT any pair whose key is `mode` (compared with
/// [`sqlite_query_key_is_mode`]). If no `?` is present, `?mode=ro` is
/// appended; if `?` is present with an empty query, the result is likewise
/// just `?mode=ro`.
/// Empty `&`-separated segments are skipped, mirroring the driver's
/// `form_urlencoded::parse`, which ignores empty sequences.
///
/// Every `mode` value is validated first: an unknown value anywhere in the
/// query (reviewer seq 932, e.g. `mode=typo`) is a configuration error, so a
/// dry run never reports success for a configuration the driver itself
/// could never start. Validation runs before the memory-target check, so
/// `mode=memory&mode=typo` still fails as an unknown value rather than as
/// an unsupported target.
///
/// Memory targets (reviewer seq 931/934: the raw filename is `:memory:`,
/// or ANY `mode` pair decodes to `memory` per the cumulative
/// [`sqlite_effective_mode`]) are rejected as a configuration error instead
/// of being rewritten. A lone `mode=ro` rewrite would redirect a named
/// shared in-memory database (`sqlite:/path/store.db?mode=memory&cache=shared`)
/// onto a same-named DISK file (or fail), while `mode=memory&mode=ro` keeps
/// the target but does NOT enforce read-only on this stack's SQLite: the
/// engine accepts writes on the shared-cache in-memory database despite the
/// `read_only` flag (pinned by
/// `memory_readonly_flag_does_not_block_writes_on_this_stack`), so emitting
/// it would hand back a writable repository. Failing closed keeps the
/// read-only promise; use a file-backed database for read-only opens.
///
/// Textual rewriting (instead of the earlier
/// `SqliteConnectOptions::from_str` + `read_only(true)` + `to_url_lossy`
/// round-trip from seq 912 work) avoids double-decoding the filename
/// (reviewer seq 926): `to_url_lossy` emits the DECODED filename into a
/// fresh URL, so `sqlite:/tmp/a%252fb.db` (file `/tmp/a%2fb.db`) would
/// reparse to `/tmp/a/b.db`. It also avoids the `:memory:` panic path of
/// the options round-trip (reviewer seq 927) by rejecting `:memory:` before
/// any driver call.
///
/// Read-only enforcement stays at the driver boundary: `mode=ro` in the
/// rewritten URL makes `establish` open with `SQLITE_OPEN_READONLY`, under
/// which the engine can neither create the file nor run hot-journal
/// recovery. Non-SQLite URLs pass through unchanged.
/// Pool options for read-only opens. The SQLite branch pins the sole
/// connection for the repository lifetime (`min_connections(1)` with no
/// idle or lifetime reaping) so the exclusive lock taken at validation is
/// never lost to the reaper; every connection the pool ever opens
/// (including a replacement) starts in exclusive locking mode and is
/// journal-validated before use. The Postgres branch keeps the shared
/// defaults.
fn read_only_pool_options(is_sqlite: bool) -> sqlx::any::AnyPoolOptions {
    let mut options = sqlx::any::AnyPoolOptions::new()
        .max_connections(if is_sqlite { 1 } else { 10 })
        .acquire_timeout(std::time::Duration::from_secs(5));
    if is_sqlite {
        // Every SQLite connection this pool ever establishes (including
        // a replacement after a dropped connection) starts in exclusive
        // locking mode and is journal-validated before use. Setting the
        // pragma does not touch the database file; the first real access
        // under it either takes the exclusive lock on a rollback-journal
        // database or fails on a WAL database before any `-wal`/`-shm`
        // sidecar is created.
        options = options
            .min_connections(1)
            .idle_timeout(None)
            .max_lifetime(None)
            .after_connect(|conn, _meta| {
                Box::pin(async move {
                    sqlx::query("PRAGMA locking_mode=EXCLUSIVE")
                        .execute(&mut *conn)
                        .await?;
                    validate_read_only_sqlite_journal(conn).await?;
                    Ok(())
                })
            });
    }
    options
}

fn sqlite_read_only_url(url: &str) -> Result<String, sqlx::Error> {
    if SqlDatabaseKind::from_url(url) != SqlDatabaseKind::Sqlite {
        return Ok(url.to_string());
    }
    // Validate every `mode` value BEFORE any connect/filesystem effect.
    // THEN fail closed on memory targets: emitting `mode=memory&mode=ro`
    // would keep the in-memory target but stay writable on this stack's
    // SQLite (see above), so no rewrite can satisfy both "same target" and
    // "read-only". Rejecting here (rather than only in `connect_read_only`)
    // means no path can bypass the fail-closed check via this rewrite.
    if sqlite_effective_mode(url)?.as_deref() == Some("memory") {
        return Err(sqlx::Error::Configuration(
            "in-memory SQLite targets are unsupported for read-only connect; use a file-backed database"
                .into(),
        ));
    }
    let forced_prefix = "mode=ro";
    // Split on the FIRST LITERAL `?`, exactly as the driver's parser does
    // (`splitn(2, '?')` in sqlx-sqlite 0.9.1 `FromStr`): an encoded `%3F` is
    // filename data, not the delimiter, and any `#` fragment after the `?`
    // stays inside the query pairs (the driver has no fragment handling).
    let (prefix, query) = match url.split_once('?') {
        Some((prefix, query)) => (prefix, Some(query)),
        None => (url, None),
    };
    let Some(query) = query else {
        return Ok(format!("{prefix}?{forced_prefix}"));
    };
    let mut kept: Vec<&str> = Vec::new();
    if !query.is_empty() {
        for pair in query.split('&') {
            if pair.is_empty() {
                continue;
            }
            let raw_key = match pair.split_once('=') {
                Some((key, _)) => key,
                None => pair,
            };
            if sqlite_query_key_is_mode(raw_key) {
                continue;
            }
            kept.push(pair);
        }
    }
    if kept.is_empty() {
        Ok(format!("{prefix}?{forced_prefix}"))
    } else {
        Ok(format!("{prefix}?{forced_prefix}&{}", kept.join("&")))
    }
}

/// Validate the journal mode on the single read-only SQLite connection
/// while it holds exclusive locking mode (see `connect_read_only`). The
/// journal-mode read is the first database access on that connection, so it
/// is where the exclusive lock is taken on a rollback-journal database; on
/// a WAL database the read fails in this mode before SQLite creates any
/// sidecar, and that failure is reported as a refusal rather than opened.
async fn validate_read_only_sqlite_journal(conn: &mut AnyConnection) -> Result<(), sqlx::Error> {
    let mode: String = sqlx::query_scalar("PRAGMA journal_mode")
        .fetch_one(&mut *conn)
        .await
        .map_err(|error| {
            sqlx::Error::Configuration(
                format!("cannot verify SQLite journal mode for read-only connect: {error}").into(),
            )
        })?;
    if mode.eq_ignore_ascii_case("wal") {
        return Err(sqlx::Error::Configuration(
            "read-only SQLite connect refuses WAL databases because the driver may create or update WAL sidecars; use a non-WAL copy"
                .into(),
        ));
    }
    Ok(())
}

/// Refuse SQLite WAL databases before the driver opens them read-only.
/// SQLite may still create `-wal` and `-shm` sidecars on this access path;
/// immutable mode is deliberately not used because it can ignore live WAL
/// changes. The file-header check is read-only, and existing sidecars also
/// cause refusal so a WAL transition already in progress is not opened.
fn reject_read_only_wal_sqlite(url: &str) -> Result<(), sqlx::Error> {
    let Some(path) = sqlite_path_from_url(url)? else {
        return Ok(());
    };
    let wal_refusal = || {
        sqlx::Error::Configuration(
            "read-only SQLite connect refuses WAL databases because the driver may create or update WAL sidecars; use a non-WAL copy"
                .into(),
        )
    };
    for suffix in ["-wal", "-shm"] {
        let sidecar = format!("{path}{suffix}");
        match std::fs::symlink_metadata(sidecar) {
            Ok(_) => return Err(wal_refusal()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => {
                return Err(sqlx::Error::Configuration(
                    "cannot verify SQLite WAL sidecars before read-only connect".into(),
                ));
            }
        }
    }
    let mut file = match std::fs::File::open(&path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(_) => {
            return Err(sqlx::Error::Configuration(
                "cannot inspect SQLite database before read-only connect".into(),
            ));
        }
    };
    // A zero-byte file is a valid empty SQLite database: the driver opens
    // it read-only and reports an empty schema, which a migration dry run
    // must be able to plan against. Only a non-empty file whose header
    // cannot be read is uninspectable.
    if file.metadata().is_ok_and(|meta| meta.len() == 0) {
        return Ok(());
    }
    let mut header = [0_u8; 20];
    use std::io::Read as _;
    if file.read_exact(&mut header).is_err() {
        return Err(sqlx::Error::Configuration(
            "cannot inspect SQLite database before read-only connect".into(),
        ));
    }
    if &header[..16] == b"SQLite format 3\0" && (header[18] == 2 || header[19] == 2) {
        return Err(wal_refusal());
    }
    Ok(())
}

fn ensure_sqlite_file_exists(url: &str) -> Result<(), sqlx::Error> {
    // Honor SQLite's creation mode (reviewer seq 891): `mode=ro`/`rw`
    // require an existing database and `mode=memory` stores in memory, so
    // the mutating connect must not create the bare-path file for them —
    // SQLite itself enforces the missing-file failure / in-memory storage.
    // Only creating modes (the default and `rwc`) may create the file.
    if matches!(
        sqlite_url_mode(url).as_deref(),
        Some("ro" | "rw" | "memory")
    ) {
        return Ok(());
    }
    // The strict filename decode runs BEFORE any filesystem side effect, so
    // undecodable names (e.g. `%FF`) error without creating anything.
    let Some(path) = sqlite_path_from_url(url)? else {
        return Ok(());
    };
    if std::path::Path::new(&path).exists() {
        return Ok(());
    }
    if let Some(parent) = std::path::Path::new(&path).parent()
        && !parent.as_os_str().is_empty()
        && !parent.exists()
    {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::File::create(&path);
    Ok(())
}

pub(crate) fn sqlite_path_from_url(url: &str) -> Result<Option<String>, sqlx::Error> {
    let lower = url.to_lowercase();
    if !lower.starts_with("sqlite:") {
        return Ok(None);
    }
    let after = &url["sqlite:".len()..];
    // sqlite:relative, sqlite://relative, sqlite:///absolute
    // The URL query (`?mode=rwc` etc.) is not part of the filesystem path:
    // existence checks and file creation must use the bare path. Split on
    // the FIRST LITERAL `?`, exactly as the driver's parser does
    // (`splitn(2, '?')` in sqlx-sqlite `FromStr`): an encoded `%3F` is
    // filename data, not the delimiter, so `store%3Fone.db` addresses the
    // file literally named `store?one.db`. The bare path is then
    // percent-decoded like the driver before opening (auditor seq 914),
    // strictly: undecodable bytes (e.g. `%FF`) are a configuration error,
    // never a lossy stand-in filename.
    let bare = after.trim_start_matches("//");
    let raw = bare.split_once('?').map(|(path, _)| path).unwrap_or(bare);
    // Match the driver's `:memory:`/empty handling on the raw form, as
    // today: the driver compares before decoding, so an encoded
    // `%3Amemory%3A` stays a filename here too.
    if raw.is_empty() || raw == ":memory:" {
        return Ok(None);
    }
    let decoded = sqlite_percent_decode_strict(raw).map_err(|err| {
        sqlx::Error::Configuration(format!("invalid percent-encoded SQLite filename: {err}").into())
    })?;
    Ok(Some(decoded))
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
        // Textual rewrite: the original mode pair is removed, `mode=ro`
        // comes first; the default (no query) gains exactly `?mode=ro`.
        for (url, expected) in [
            (
                "sqlite:/tmp/qid-ro.db?mode=rwc",
                "sqlite:/tmp/qid-ro.db?mode=ro",
            ),
            (
                "sqlite:/tmp/qid-ro.db?mode=rw",
                "sqlite:/tmp/qid-ro.db?mode=ro",
            ),
            (
                "sqlite:/tmp/qid-ro.db?mode=ro",
                "sqlite:/tmp/qid-ro.db?mode=ro",
            ),
            ("sqlite:/tmp/qid-ro.db", "sqlite:/tmp/qid-ro.db?mode=ro"),
            ("sqlite:/tmp/qid-ro.db?", "sqlite:/tmp/qid-ro.db?mode=ro"),
        ] {
            let rewritten = sqlite_read_only_url(url).expect("rewrite must succeed");
            assert_eq!(rewritten, expected, "url: {url}");
            assert_read_only(&rewritten, url);
        }
    }

    #[test]
    fn encoded_creating_mode_key_cannot_survive() {
        // The key `%6Dode` decodes to `mode`, so it is dropped like a plain
        // `mode` pair; `mode=ro` is still forced first.
        let url = "sqlite:/tmp/qid-ro.db?%6Dode=rwc";
        let rewritten = sqlite_read_only_url(url).expect("rewrite must succeed");
        assert_eq!(rewritten, "sqlite:/tmp/qid-ro.db?mode=ro", "url: {url}");
        assert_read_only(&rewritten, url);

        // A plain `mode` key with a percent-encoded value is validated
        // after decoding (`%72wc` is `rwc`) and likewise removed.
        let url = "sqlite:/tmp/qid-ro.db?mode=%72wc";
        let rewritten = sqlite_read_only_url(url).expect("rewrite must succeed");
        assert_eq!(rewritten, "sqlite:/tmp/qid-ro.db?mode=ro", "url: {url}");
        assert_read_only(&rewritten, url);
    }

    #[test]
    fn plus_in_key_is_not_mode() {
        // The driver decodes `+` to a space in query keys, so `mo+de`
        // becomes `mo de` and must be preserved verbatim (it stays an
        // unknown parameter the driver will reject, in both connects).
        let url = "sqlite:/tmp/qid-ro.db?mo+de=rwc";
        let rewritten = sqlite_read_only_url(url).expect("rewrite must succeed");
        assert_eq!(
            rewritten, "sqlite:/tmp/qid-ro.db?mode=ro&mo+de=rwc",
            "url: {url}"
        );
        assert_read_only(&rewritten, url);
    }

    #[test]
    fn other_sqlite_options_survive_verbatim() {
        let url = "sqlite:/tmp/qid-ro.db?mode=rwc&cache=shared";
        let rewritten = sqlite_read_only_url(url).expect("rewrite must succeed");
        assert_eq!(
            rewritten, "sqlite:/tmp/qid-ro.db?mode=ro&cache=shared",
            "url: {url}"
        );
        assert_read_only(&rewritten, url);
    }

    #[test]
    fn encoded_filename_bytes_stay_verbatim() {
        // Reviewer seq 926: no decode/re-encode round-trip. The still-encoded
        // `%252f` substring must survive untouched so the driver decodes it
        // exactly once (to `/tmp/a%2fb.db`, not `/tmp/a/b.db`).
        for (url, expected) in [
            (
                "sqlite:/tmp/a%252fb.db?mode=rwc",
                "sqlite:/tmp/a%252fb.db?mode=ro",
            ),
            (
                "sqlite:/tmp/x%2523.db?mode=rwc",
                "sqlite:/tmp/x%2523.db?mode=ro",
            ),
            (
                "sqlite:/tmp/a%252fb.db?mode=rwc&cache=shared",
                "sqlite:/tmp/a%252fb.db?mode=ro&cache=shared",
            ),
        ] {
            let rewritten = sqlite_read_only_url(url).expect("rewrite must succeed");
            assert_eq!(rewritten, expected, "url: {url}");
            assert!(
                rewritten.contains("%252f") || rewritten.contains("%2523"),
                "encoded bytes must stay verbatim: {rewritten}"
            );
        }
    }

    #[test]
    fn memory_targets_are_rejected_without_panic() {
        // Reviewer seq 927/934 (Branch A: fail closed): the textual rewrite
        // must not panic on `:memory:` the way the options round-trip did,
        // and must not emit a `mode=memory&mode=ro` URL either. This stack's
        // SQLite accepts writes on a shared-cache in-memory database despite
        // the `read_only` flag (pinned by
        // `memory_readonly_flag_does_not_block_writes_on_this_stack`), so
        // any such rewrite would hand back a WRITABLE repository. Memory
        // targets — the bare `:memory:` filename (itself a memory-target
        // under the cumulative rule) or any cumulative `mode=memory` — are
        // therefore a configuration error before any connect/filesystem
        // effect; the message names the unsupported target.
        for url in [
            "sqlite::memory:",
            "sqlite::memory:?mode=rwc&cache=shared",
            // The `:memory:` filename dominates even a later non-memory pair.
            "sqlite::memory:?mode=rw",
            "sqlite:/tmp/qid-ro.db?mode=memory&cache=shared",
            "sqlite:/tmp/qid-ro.db?cache=shared&mode=memory",
            "sqlite:/tmp/qid-ro.db?mode=memory",
            "sqlite:/tmp/qid-ro.db?mode=mem%6Fry&cache=shared",
            "sqlite:/tmp/qid-ro.db?%6Dode=memory&cache=shared",
            "sqlite:/tmp/qid-ro.db?mode=rw&mode=memory",
            "sqlite:/tmp/qid-ro.db?mode=memory&mode=rw",
            "sqlite:/tmp/qid-ro.db?mode=memory&mode=ro",
            "sqlite:/tmp/qid-ro.db?mode=memory&mode=rwc&cache=shared",
            "sqlite:/tmp/qid-ro.db?mode=memory&mode=memory",
            "sqlite:/tmp/qid-ro.db?mode=%6Demory",
        ] {
            let err = match sqlite_read_only_url(url) {
                Ok(rewritten) => {
                    panic!("memory URL must be rejected, rewrote to {rewritten}: {url}")
                }
                Err(err) => err,
            };
            assert!(
                err.to_string().contains("in-memory"),
                "memory rejection must name the unsupported target, got: {err} ({url})"
            );
        }
    }

    #[test]
    fn non_sqlite_urls_pass_through() {
        let url = "postgres://qid@db.example.com/qid?sslmode=require";
        assert_eq!(sqlite_read_only_url(url).expect("passthrough"), url);
    }

    fn assert_single_mode_pair(rewritten: &str, url: &str) {
        // Exactly one `mode=` pair may survive for disk targets: the
        // originals are all dropped and the rewrite emits a single `mode=ro`.
        assert_eq!(
            rewritten.matches("mode=").count(),
            1,
            "url: {url} rewrote to {rewritten}"
        );
    }

    #[test]
    fn disk_modes_are_cumulative_without_memory() {
        // The pinned sqlx-sqlite 0.9.1 parser applies `mode` pairs
        // CUMULATIVELY (`options/parse.rs:39-67`): flags are never cleared,
        // so ANY `ro` pair keeps the URL read-only (`read_only > create` in
        // `establish.rs`). Disk URLs therefore collapse to a single
        // `mode=ro`; memory-bearing combinations are rejected above and
        // covered there, not here.
        for (url, expected) in [
            (
                "sqlite:/tmp/qid-ro.db?mode=ro&mode=rwc",
                "sqlite:/tmp/qid-ro.db?mode=ro",
            ),
            (
                "sqlite:/tmp/qid-ro.db?mode=rwc&mode=ro",
                "sqlite:/tmp/qid-ro.db?mode=ro",
            ),
            (
                "sqlite:/tmp/qid-ro.db?mode=ro&mode=ro",
                "sqlite:/tmp/qid-ro.db?mode=ro",
            ),
        ] {
            let rewritten = sqlite_read_only_url(url).expect("rewrite must succeed");
            assert_eq!(rewritten, expected, "url: {url}");
            assert_single_mode_pair(&rewritten, url);
            assert_read_only(&rewritten, url);
        }
    }

    #[test]
    fn unknown_mode_values_are_configuration_errors() {
        // Reviewer seq 932: the driver rejects unknown `mode` values as a
        // configuration error, so the rewrite must too — ANY invalid value
        // fails, even alongside valid pairs, and before any
        // connect/filesystem effect. Validation runs before the
        // memory-target check, so `mode=memory&mode=typo` fails here as an
        // unknown value, not as an unsupported target.
        for url in [
            "sqlite:/tmp/qid-ro.db?mode=typo",
            "sqlite:/tmp/qid-ro.db?mode=rw&mode=typo",
            "sqlite:/tmp/qid-ro.db?mode=typo&mode=ro",
            "sqlite:/tmp/qid-ro.db?mode=memory&mode=typo",
            // The empty value is rejected by the driver as well: a bare
            // `mode` pair and `mode=` both decode to `""`.
            "sqlite:/tmp/qid-ro.db?mode=",
            "sqlite:/tmp/qid-ro.db?mode",
            // Values compare exactly like the driver: case-sensitively with
            // no trimming.
            "sqlite:/tmp/qid-ro.db?mode=RO",
            "sqlite:/tmp/qid-ro.db?mode= ro",
            // `+` decodes to a space in query values, so these match no
            // known mode.
            "sqlite:/tmp/qid-ro.db?mode=ro+",
            "sqlite:/tmp/qid-ro.db?mode=me+mory",
            // Invalid UTF-8 decodes lossily to U+FFFD and matches nothing.
            "sqlite:/tmp/qid-ro.db?mode=%FF",
            // `%+1` is not a hex pair and stays literal.
            "sqlite:/tmp/qid-ro.db?mode=%+1",
        ] {
            assert!(
                sqlite_read_only_url(url).is_err(),
                "url must be rejected: {url}"
            );
        }
    }

    #[test]
    fn encoded_valid_modes_rewrite_successfully() {
        // Valid values stay valid through query decoding: `%72wc` is `rwc`
        // and forces `mode=ro`. An encoded `memory` is still a memory target
        // and is rejected (covered in `memory_targets_are_rejected_without_panic`).
        let rewritten =
            sqlite_read_only_url("sqlite:/tmp/qid-ro.db?mode=%72wc").expect("rewrite ok");
        assert_eq!(rewritten, "sqlite:/tmp/qid-ro.db?mode=ro");
        assert_single_mode_pair(&rewritten, "mode=%72wc");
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
            // `%2B` is a valid hex pair and decodes to `+`.
            ("sqlite:/tmp/a%2Bb.db", "/tmp/a+b.db"),
            // Invalid `%` sequences stay literal, as `percent_decode_str` leaves them.
            ("sqlite:/tmp/store%zz.db", "/tmp/store%zz.db"),
            ("sqlite:/tmp/store%.db", "/tmp/store%.db"),
            ("sqlite:/tmp/store%2.db", "/tmp/store%2.db"),
            ("sqlite:/tmp/store%.db?mode=rwc", "/tmp/store%.db"),
            // `%+1` stays literal (reviewer seq 929a): `+` is not a hexdigit.
            ("sqlite:/tmp/store%+1.db", "/tmp/store%+1.db"),
            ("sqlite:/tmp/store%+1.db?mode=rwc", "/tmp/store%+1.db"),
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
                sqlite_path_from_url(url)
                    .expect("valid-UTF-8 decode must succeed")
                    .as_deref(),
                Some(expected),
                "url: {url}"
            );
        }
    }

    #[test]
    fn invalid_utf8_percent_escapes_are_an_error() {
        // Reviewer seq 929b: decoded bytes that are not valid UTF-8 (e.g.
        // `%FF`) must error so callers refuse before any filesystem side
        // effect, matching the driver's `decode_utf8` failure.
        for url in [
            "sqlite:/tmp/bad%FF.db?mode=rwc",
            "sqlite:/tmp/bad%FF.db",
            "sqlite:/tmp/%FF.db?mode=rwc",
        ] {
            assert!(
                sqlite_path_from_url(url).is_err(),
                "url must be rejected: {url}"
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
            assert_eq!(
                sqlite_path_from_url(url).expect("special name check"),
                None,
                "url: {url}"
            );
        }
        assert_eq!(
            sqlite_path_from_url("postgres://qid@db.example.com/qid").expect("non-sqlite"),
            None
        );
    }
}

#[cfg(test)]
mod read_only_pool_tests {
    use super::{read_only_pool_options, sqlite_read_only_url, validate_read_only_sqlite_journal};

    #[test]
    fn sqlite_pool_pins_single_connection_for_repository_lifetime() {
        // Auditor seq1120: the reaper defaults (idle 10min, lifetime 30min)
        // must not close the sole read-only SQLite connection while the
        // repository is live, or the exclusive lock is lost.
        let options = read_only_pool_options(true);
        assert_eq!(options.get_max_connections(), 1);
        assert_eq!(options.get_min_connections(), 1);
        assert_eq!(options.get_idle_timeout(), None);
        assert_eq!(options.get_max_lifetime(), None);
    }

    #[test]
    fn postgres_read_only_pool_keeps_shared_defaults() {
        // No behavior change for the mutating connect or Postgres
        // read-only: the shared pool reaping stays in place there.
        let options = read_only_pool_options(false);
        assert_eq!(options.get_max_connections(), 10);
        assert_eq!(options.get_min_connections(), 0);
        assert!(options.get_idle_timeout().is_some());
        assert!(options.get_max_lifetime().is_some());
    }

    #[tokio::test]
    async fn replacement_connection_is_journal_validated() {
        // Every connection the read-only SQLite pool opens (including a
        // replacement for a dropped connection) runs the same
        // exclusive-lock plus journal validation as the eager open, so a
        // pool opened directly against a WAL-swapped file — bypassing the
        // file preflight exactly as a replacement would — still fails
        // before any `-wal`/`-shm` sidecar is created.
        sqlx::any::install_default_drivers();
        let fixture = tempfile::tempdir().expect("create pool fixture dir");

        let rollback = fixture.path().join("rollback.db");
        let rollback_url = format!("sqlite:{}?mode=rwc", rollback.display());
        let seed = sqlx::sqlite::SqlitePool::connect(&rollback_url)
            .await
            .expect("seed rollback database");
        sqlx::query("CREATE TABLE ro_fixture (value INTEGER)")
            .execute(&seed)
            .await
            .expect("create rollback fixture table");
        seed.close().await;

        let wal = fixture.path().join("wal.db");
        let wal_url = format!("sqlite:{}?mode=rwc", wal.display());
        let wal_seed = sqlx::sqlite::SqlitePool::connect(&wal_url)
            .await
            .expect("seed WAL database");
        sqlx::query("PRAGMA journal_mode=WAL")
            .fetch_one(&wal_seed)
            .await
            .expect("enable WAL mode");
        sqlx::query("CREATE TABLE ro_fixture (value INTEGER)")
            .execute(&wal_seed)
            .await
            .expect("create WAL fixture table");
        wal_seed.close().await;
        for suffix in ["-wal", "-shm"] {
            let sidecar = std::path::PathBuf::from(format!("{}{suffix}", wal.display()));
            if sidecar.exists() {
                std::fs::remove_file(&sidecar).expect("remove clean WAL sidecar");
            }
        }

        // A rollback-journal file opens and serves through the same
        // options a replacement connection would use.
        let rollback_ro = sqlite_read_only_url(&rollback_url).expect("rewrite rollback url");
        let rollback_pool = read_only_pool_options(true)
            .connect(&rollback_ro)
            .await
            .expect("rollback pool must open");
        let served = rollback_pool.acquire().await;
        // Bound the close: a healthy pool drains at once, and bounding it
        // keeps a pool regression a fast failure instead of a hung test.
        let _ =
            tokio::time::timeout(std::time::Duration::from_secs(10), rollback_pool.close()).await;
        assert!(
            served.is_ok(),
            "rollback pool must serve a connection, got {:?}",
            served.err()
        );

        // A WAL file must never yield a usable connection even though the
        // file preflight was bypassed by connecting directly: the pool
        // keeps refusing the replacement until checkout fails. The refusal
        // surfaces as a checkout failure (the pool retries the rejected
        // connection until the acquire timeout).
        let wal_ro = sqlite_read_only_url(&wal_url).expect("rewrite WAL url");
        // Every pool await is time-bounded: refusal must be prompt, and
        // the pool is dropped without awaiting close (close can wait on
        // the maintenance loop that keeps retrying the refused connection).
        match tokio::time::timeout(
            std::time::Duration::from_secs(20),
            read_only_pool_options(true).connect(&wal_ro),
        )
        .await
        {
            Err(_elapsed) => panic!("WAL pool connect must fail promptly, not hang"),
            Ok(Err(error)) => {
                assert!(
                    error.to_string().contains("WAL") || error.to_string().contains("timed out"),
                    "WAL refusal must name the mode or surface the connect timeout, got {error}"
                );
            }
            Ok(Ok(pool)) => {
                let acquired =
                    tokio::time::timeout(std::time::Duration::from_secs(20), pool.acquire()).await;
                assert!(
                    matches!(acquired, Ok(Err(_)) | Err(_)),
                    "WAL replacement connection must be refused, got {acquired:?}"
                );
            }
        }
        for suffix in ["-wal", "-shm"] {
            assert!(
                !std::path::PathBuf::from(format!("{}{suffix}", wal.display())).exists(),
                "journal validation must not create a {suffix} sidecar"
            );
        }

        // The shared validation behind `after_connect` names the refusal.
        {
            use sqlx::Connection as _;
            let mut probe = sqlx::AnyConnection::connect(&wal_ro)
                .await
                .expect("open WAL probe connection");
            let error = validate_read_only_sqlite_journal(&mut probe)
                .await
                .expect_err("WAL probe must be refused");
            assert!(
                error.to_string().contains("WAL"),
                "WAL refusal must name the unsupported mode, got {error}"
            );
        }
    }
}
