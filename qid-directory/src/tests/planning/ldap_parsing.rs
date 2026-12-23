#[test]
fn bind_dn_is_preserved_or_rejected_when_unusable() {
    use qid_core::config::DirectoryConnectionConfig;
    for bind_dn in [
        "CN=svc,OU=Users,DC=example,DC=com",
        "CN=svc\\,ou,OU=Users,DC=example,DC=com",
    ] {
        let config = DirectoryConnectionConfig {
            url: "ldaps://ad.example.com:636".to_string(),
            bind_dn: Some(bind_dn.to_string()),
            ..Default::default()
        };
        assert_eq!(
            crate::connector::bind_dn_for(&config).unwrap().as_deref(),
            Some(bind_dn),
            "a valid bind DN survives unchanged"
        );
    }
    let config = DirectoryConnectionConfig {
        url: "ldaps://ad.example.com:636".to_string(),
        bind_dn: Some("CN=svc\u{1},DC=example".to_string()),
        ..Default::default()
    };
    assert!(crate::connector::bind_dn_for(&config).is_err());
}

#[test]
fn paged_results_cookie_is_read_or_rejected() {
    use ldap3::controls::{Control, ControlType, PagedResults, RawControl};
    let err = crate::connector::paged_results_cookie(&[]).unwrap_err();
    assert!(err.message().contains("PagedResults"), "{}", err.message());
    let unrelated = Control(
        None,
        RawControl {
            ctype: "1.2.3".to_string(),
            crit: false,
            val: None,
        },
    );
    assert!(crate::connector::paged_results_cookie(&[unrelated]).is_err());

    let raw: RawControl = PagedResults {
        size: 1,
        cookie: vec![7],
    }
    .into();
    let ctrls = vec![Control(Some(ControlType::PagedResults), raw)];
    assert_eq!(
        crate::connector::paged_results_cookie(&ctrls).unwrap(),
        vec![7]
    );

    for val in [None, Some(b"not a paged results value".to_vec())] {
        let ctrls = vec![Control(
            Some(ControlType::PagedResults),
            RawControl {
                ctype: "1.2.840.113556.1.4.319".to_string(),
                crit: false,
                val,
            },
        )];
        let err = crate::connector::paged_results_cookie(&ctrls)
            .expect_err("an unusable control must fail closed");
        assert!(err.message().contains("unusable"), "{}", err.message());
    }
}

#[test]
fn bind_credentials_must_be_usable_in_both_directions() {
    for (dn, password, expected) in [
        (Some("CN=svc"), Some("secret"), Some(("CN=svc", "secret"))),
        (None, None, None),
        (None, Some("  "), None),
    ] {
        assert_eq!(
            qid_core::config::bind_credentials(dn, password).unwrap(),
            expected,
            "for {dn:?}/{password:?}"
        );
    }
    for (dn, password, named) in [
        (Some("CN=svc"), None, "bind password"),
        (Some("CN=svc"), Some(""), "bind password"),
        (Some("CN=svc"), Some("  "), "bind password"),
        (Some("  "), Some("secret"), "bind DN"),
        (None, Some("secret"), "bind DN"),
    ] {
        let err = qid_core::config::bind_credentials(dn, password)
            .expect_err("unusable credentials are a configuration fault");
        assert!(
            matches!(err, qid_core::error::QidError::Config { .. }),
            "expected a configuration error, got {err:?}"
        );
        assert!(err.message().contains(named), "{}", err.message());
    }
}

#[test]
fn paged_results_parses_never_leak_a_panic() {
    use ldap3::controls::{Control, ControlType, RawControl};

    // ldap3 panics on some malformed values; the parser turns them into an
    // error instead of letting the panic escape.
    for val in [Some(vec![0x30, 0x00]), None] {
        let ctrls = vec![Control(
            Some(ControlType::PagedResults),
            RawControl {
                ctype: "1.2.840.113556.1.4.319".to_string(),
                crit: false,
                val,
            },
        )];
        let err = crate::connector::paged_results_cookie(&ctrls)
            .expect_err("an unusable control is an error");
        assert!(
            err.message().contains("unusable PagedResults control"),
            "{}",
            err.message()
        );
    }

    // Concurrent parses share no process-wide state and none of them panics.
    let handles: Vec<_> = (0..8)
        .map(|_| {
            std::thread::spawn(|| {
                for _ in 0..50 {
                    let raw = RawControl {
                        ctype: "1.2.840.113556.1.4.319".to_string(),
                        crit: false,
                        val: Some(vec![0x30, 0x00]),
                    };
                    let ctrls = vec![Control(Some(ControlType::PagedResults), raw)];
                    let _ = crate::connector::paged_results_cookie(&ctrls);
                }
            })
        })
        .collect();
    for handle in handles {
        handle.join().expect("the parse thread finishes");
    }
}
