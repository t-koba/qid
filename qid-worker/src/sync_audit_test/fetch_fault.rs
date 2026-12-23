use super::*;

#[tokio::test]
async fn a_directory_fetch_fault_is_reported_instead_of_swallowed() {
    crate::test_support::with_repo(async |repo, dir| {
        // A test build used to fall back to an empty test connector, so a fetch
        // fault completed the sync and deactivated every user instead of
        // reporting the fault.
        let (any, config) = sync_fixture(repo, &dir).await;
        let error = crate::sync::run_directory_sync_job_with_connector(
            any.clone(),
            &config,
            sync_job_config(),
            Box::new(|| {
                Box::new(StubDirectoryConnector::failing(QidError::Config {
                    message: "bind DN and bind password must both be set".to_string(),
                }))
            }),
        )
        .await
        .expect_err("the fetch fault is reported");

        assert!(
            matches!(error, QidError::Config { .. }),
            "a configuration fault stays a configuration fault: {error:?}"
        );
        assert!(
            error.message().contains("directory fetch failed"),
            "the fault carries the fetch context: {error:?}"
        );
    })
    .await;
}

#[test]
fn a_directory_fetch_fault_keeps_its_kind() {
    use qid_core::error::QidError;
    // The classification is outside the production-only branch, so the kind
    // a connector reports is the kind the operator sees.
    let config = QidError::Config {
        message: "bind DN and bind password must both be set".to_string(),
    };
    let error = crate::sync::directory_fetch_error(config);
    assert!(
        matches!(error, QidError::Config { .. }),
        "a configuration fault stays a configuration fault"
    );
    assert!(error.message().contains("directory fetch failed"));
    let public_config = QidError::PublicConfig {
        message: "safe configuration guidance".to_string(),
    };
    let error = crate::sync::directory_fetch_error(public_config);
    assert!(
        matches!(error, QidError::PublicConfig { .. }),
        "explicitly public configuration guidance keeps its classification"
    );
    let internal = QidError::Internal {
        message: "the directory is unreachable".to_string(),
    };
    let error = crate::sync::directory_fetch_error(internal);
    assert!(
        matches!(error, QidError::Internal { .. }),
        "a transport fault stays a server fault"
    );
}

#[test]
fn a_directory_fetch_fault_keeps_every_kind() {
    use qid_core::error::QidError;
    // The third arm passes every other kind through unchanged.
    let storage = QidError::Storage {
        message: "the store is unavailable".to_string(),
    };
    let error = crate::sync::directory_fetch_error(storage);
    assert!(
        matches!(error, QidError::Storage { .. }),
        "a storage fault keeps its kind"
    );
    let public_storage = QidError::PublicStorage {
        message: "safe storage guidance".to_string(),
    };
    let error = crate::sync::directory_fetch_error(public_storage);
    assert!(
        matches!(error, QidError::PublicStorage { .. }),
        "an explicitly public storage detail keeps its classification"
    );
    let public_internal = QidError::PublicInternal {
        message: "safe internal guidance".to_string(),
    };
    let error = crate::sync::directory_fetch_error(public_internal);
    assert!(
        matches!(error, QidError::PublicInternal { .. }),
        "an explicitly public internal detail keeps its classification"
    );
}
