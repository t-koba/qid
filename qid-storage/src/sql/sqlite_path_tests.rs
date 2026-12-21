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
