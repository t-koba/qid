use super::*;

async fn store_approved_jit_source_request(
    repo: &FileRepository,
    request_id: &str,
    expires_at_epoch_seconds: Option<u64>,
    approved_at_epoch_seconds: Option<u64>,
) {
    let now = qid_core::util::now_seconds();
    let created_at_epoch_seconds = expires_at_epoch_seconds
        .filter(|expires_at| *expires_at <= now)
        .map_or(now, |expires_at| expires_at.saturating_sub(2));
    repo.store_iga_access_request(&IgaAccessRequestRecord {
        id: request_id.to_string(),
        tenant_id: "test".to_string(),
        subject: "user-1".to_string(),
        entitlement: "app:custom:admin".to_string(),
        reason: Some("Emergency fix".to_string()),
        status: "approved".to_string(),
        approval_steps_json: serde_json::json!([
            {"approver":"security-admin","reason":"owner_approval_required"}
        ]),
        violations_json: serde_json::json!([]),
        package_entitlement_ids_json: serde_json::json!([]),
        expires_at_epoch_seconds,
        created_at_epoch_seconds,
    })
    .await
    .expect("store JIT source access request failed");
    repo.store_iga_approval(&IgaApprovalRecord {
        id: format!("stored-security-admin-{request_id}"),
        tenant_id: "test".to_string(),
        request_id: request_id.to_string(),
        approver: "security-admin".to_string(),
        decision: "approved".to_string(),
        approved_at_epoch_seconds: approved_at_epoch_seconds.unwrap_or(now),
        expires_at_epoch_seconds: None,
        reason: Some("stored approval".to_string()),
    })
    .await
    .expect("store JIT approval failed");
}

mod issuance;
mod validation;
