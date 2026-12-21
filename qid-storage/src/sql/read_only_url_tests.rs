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
    let rewritten = sqlite_read_only_url("sqlite:/tmp/qid-ro.db?mode=%72wc").expect("rewrite ok");
    assert_eq!(rewritten, "sqlite:/tmp/qid-ro.db?mode=ro");
    assert_single_mode_pair(&rewritten, "mode=%72wc");
}
