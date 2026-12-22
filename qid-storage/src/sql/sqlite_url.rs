use super::*;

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
pub(super) fn read_only_pool_options(is_sqlite: bool) -> sqlx::any::AnyPoolOptions {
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

pub(super) fn sqlite_read_only_url(url: &str) -> Result<String, sqlx::Error> {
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
pub(super) async fn validate_read_only_sqlite_journal(
    conn: &mut AnyConnection,
) -> Result<(), sqlx::Error> {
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
pub(super) fn reject_read_only_wal_sqlite(url: &str) -> Result<(), sqlx::Error> {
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

pub(super) fn ensure_sqlite_file_exists(url: &str) -> Result<(), sqlx::Error> {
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
