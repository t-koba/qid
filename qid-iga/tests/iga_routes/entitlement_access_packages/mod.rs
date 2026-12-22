use super::*;

async fn seed_erp_conflicts(
    app: &Router,
    session_id: &str,
    admin_conflicts: &[&str],
    audit_conflicts: &[&str],
) {
    for (id, conflicts) in [
        ("app:erp:admin", admin_conflicts),
        ("app:erp:audit", audit_conflicts),
    ] {
        post_json(
            app.clone(),
            "/iga/v1/entitlements",
            serde_json::json!({
                "id": id,
                "display_name": id,
                "owner": "security-admin",
                "risk_level": "high",
                "conflicting_entitlements": conflicts,
                "max_duration_seconds": 30 * 24 * 60 * 60,
                "active": true
            }),
            session_id,
        )
        .await;
    }
}

async fn seed_conflicting_erp_pair(app: &Router, session_id: &str) {
    seed_erp_conflicts(app, session_id, &["app:erp:audit"], &["app:erp:admin"]).await;
}

async fn create_package_and_request(
    app: &Router,
    session_id: &str,
    package: serde_json::Value,
    subject: &str,
) -> serde_json::Value {
    let package_id = package["id"].clone();
    post_json(app.clone(), "/iga/v1/access-packages", package, session_id).await;
    post_json(
        app.clone(),
        "/iga/v1/access-requests",
        serde_json::json!({
            "subject": subject,
            "access_package_id": package_id,
            "reason": "package request",
        }),
        session_id,
    )
    .await
}

mod access_request;
mod catalog;
mod package_conflicts;
mod package_grants;
mod package_routes;
