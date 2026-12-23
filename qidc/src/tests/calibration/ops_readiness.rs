use super::*;

#[test]
fn ops_readiness_descriptions_state_no_runtime_guarantee() {
    let readiness = ops_readiness_descriptions();
    let emergency = readiness["emergency_read_only"]
        .as_str()
        .expect("emergency string");
    assert!(
        emergency.contains("restore/orchestration interlock"),
        "{readiness}"
    );
    assert!(emergency.contains("not daemon-enforced"), "{readiness}");
    let backup = readiness["backup"].as_str().expect("backup string");
    assert!(backup.contains("external backup target"), "{readiness}");
    assert!(backup.contains("not evidence a backup ran"), "{readiness}");
    let cluster = readiness["cluster"].as_str().expect("cluster string");
    assert!(cluster.contains("declared topology label"), "{readiness}");
    assert!(
        cluster.contains("not validated active-active HA"),
        "{readiness}"
    );
}

#[test]
fn authoritative_qidc_reports_fail_the_command() {
    for status in ["error", "rejected", "failed"] {
        assert!(
            crate::report_failed(&serde_json::json!({ "status": status })),
            "status {status} must fail"
        );
    }
    for status in ["ok", "warning", "ready", "restored", "dry_run_verified"] {
        assert!(
            !crate::report_failed(&serde_json::json!({ "status": status })),
            "status {status} must pass"
        );
    }
    assert!(!crate::report_failed(&serde_json::json!({ "count": 0 })));
}
