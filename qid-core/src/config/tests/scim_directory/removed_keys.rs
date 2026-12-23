use super::super::*;

#[test]
fn the_removed_directory_default_provider_key_is_rejected() {
    // `default_provider_id` named a provider the sync never consulted: every
    // call path requires an explicit provider id. A configuration that still
    // sets it is a configuration error, not a silently ignored key.
    let err = serde_json::from_str::<ProtocolConfig>(
        r#"{"directory":{"default_provider_id":"corp-ldap"}}"#,
    )
    .expect_err("the removed key is rejected");
    assert!(
        err.to_string().contains("default_provider_id"),
        "the error names the removed key: {err}"
    );
}

#[test]
fn the_removed_directory_sync_keys_are_rejected() {
    // `group_search_filter` and `full_sync_on_start` named behaviour the
    // product never had: there is no group search, and a sync always runs
    // its full pass. A configuration that still sets them is a configuration
    // error, not a silently ignored key.
    for (key, value) in [
        ("group_search_filter", "\"(objectClass=group)\""),
        ("full_sync_on_start", "true"),
    ] {
        let err = serde_json::from_str::<ProtocolConfig>(&format!(
            r#"{{"directory":{{"providers":[{{"id":"corp-ldap","type":"ldap","sync":{{"{key}":{value}}}}}]}}}}"#
        ))
        .expect_err("the removed key is rejected");
        assert!(
            err.to_string().contains(key),
            "the error names the removed key: {err}"
        );
    }
}

#[test]
fn directory_sync_rejects_the_removed_interval_setting() {
    let error = serde_json::from_str::<DirectorySyncConfig>(r#"{"sync_interval_minutes":60}"#)
        .expect_err("unsupported settings must not be silently ignored");
    assert!(error.to_string().contains("unknown field"));
}
