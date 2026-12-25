use super::*;

#[tokio::test]
async fn rebac_tuple_identity_conflict_holds_in_both_backends() {
    let sql = support::sql_repo().await;
    support::assert_rebac_tuple_identity_conflict(&sql).await;
    let file = support::file_repo("ownership-contract-rebac-tuple").await;
    support::assert_rebac_tuple_identity_conflict(&file).await;
}

#[tokio::test]
async fn rebac_tuple_delete_namespace_isolated_holds_in_both_backends() {
    let sql = support::sql_repo().await;
    support::assert_rebac_tuple_delete_namespace_isolated(&sql).await;
    let file = support::file_repo("ownership-contract-rebac-tuple-delete").await;
    support::assert_rebac_tuple_delete_namespace_isolated(&file).await;
}

#[tokio::test]
async fn par_request_consumption_holds_in_both_backends() {
    let file = support::file_repo("ownership-contract-par-consumption").await;
    support::assert_par_request_consumption(&file).await;
    let sql = support::sql_repo().await;
    support::assert_par_request_consumption(&sql).await;
}

#[tokio::test]
async fn par_request_identity_conflict_holds_in_both_backends() {
    let sql = support::sql_repo().await;
    support::assert_par_request_identity_conflict(&sql).await;
    let file = support::file_repo("ownership-contract-par-request").await;
    support::assert_par_request_identity_conflict(&file).await;
}

#[tokio::test]
async fn device_authorization_grant_create_only_holds_in_both_backends() {
    let sql = support::sql_repo().await;
    support::assert_device_authorization_grant_create_only(&sql).await;
    let file = support::file_repo("ownership-contract-device-grant").await;
    support::assert_device_authorization_grant_create_only(&file).await;
}

#[tokio::test]
async fn device_authorization_grant_expiry_cleanup_is_bounded_in_both_backends() {
    let sql = support::sql_repo().await;
    support::assert_device_authorization_grant_expiry_cleanup(&sql).await;
    let file = support::file_repo("ownership-contract-device-grant-cleanup").await;
    support::assert_device_authorization_grant_expiry_cleanup(&file).await;
}

#[tokio::test]
async fn device_authorization_grant_decision_is_one_time_holds_in_both_backends() {
    let sql = support::sql_repo().await;
    support::assert_device_authorization_grant_decision_is_one_time(&sql).await;
    let file = support::file_repo("ownership-contract-device-approval").await;
    support::assert_device_authorization_grant_decision_is_one_time(&file).await;
}

#[tokio::test]
async fn device_authorization_grant_approval_requires_live_grant_in_both_backends() {
    let sql = support::sql_repo().await;
    support::assert_device_authorization_grant_approval_requires_live_grant(&sql).await;
    let file = support::file_repo("ownership-contract-device-approval-liveness").await;
    support::assert_device_authorization_grant_approval_requires_live_grant(&file).await;
}

#[tokio::test]
async fn missing_grant_consumption_is_not_a_replay_in_both_backends() {
    let sql = support::sql_repo().await;
    support::assert_missing_grant_consumption_is_not_found(&sql).await;
    let file = support::file_repo("ownership-contract-grant-consumption").await;
    support::assert_missing_grant_consumption_is_not_found(&file).await;
}

#[tokio::test]
async fn backchannel_authentication_grant_create_only_holds_in_both_backends() {
    let sql = support::sql_repo().await;
    support::assert_backchannel_authentication_grant_create_only(&sql).await;
    let file = support::file_repo("ownership-contract-backchannel-grant").await;
    support::assert_backchannel_authentication_grant_create_only(&file).await;
}

#[tokio::test]
async fn backchannel_authentication_grant_decision_is_one_time_and_live_holds_in_both_backends() {
    let sql = support::sql_repo().await;
    support::assert_backchannel_authentication_grant_decision_is_one_time_and_live(&sql).await;
    let file = support::file_repo("ownership-contract-backchannel-approval").await;
    support::assert_backchannel_authentication_grant_decision_is_one_time_and_live(&file).await;
}

#[tokio::test]
async fn expired_backchannel_authentication_grants_are_cleaned_in_both_backends() {
    let sql = support::sql_repo().await;
    support::assert_backchannel_authentication_grant_expiry_cleanup(&sql).await;
    let file = support::file_repo("ownership-contract-backchannel-cleanup").await;
    support::assert_backchannel_authentication_grant_expiry_cleanup(&file).await;
}

#[tokio::test]
async fn totp_step_claim_is_user_bound_in_both_backends() {
    let sql = support::sql_repo().await;
    support::assert_totp_step_owner_bound(&sql).await;
    let file = support::file_repo("ownership-contract-totp-step").await;
    support::assert_totp_step_owner_bound(&file).await;
}

#[tokio::test]
async fn ssf_stream_realm_ownership_holds_in_both_backends() {
    let sql = support::sql_repo().await;
    support::assert_ssf_stream_realm_ownership(&sql).await;
    let file = support::file_repo("ownership-contract-ssf-stream").await;
    support::assert_ssf_stream_realm_ownership(&file).await;
}

#[tokio::test]
async fn ssf_set_jti_replay_key_holds_in_both_backends() {
    let sql = support::sql_repo().await;
    support::assert_ssf_set_jti_replay_key(&sql).await;
    let file = support::file_repo("ownership-contract-ssf-set-jti").await;
    support::assert_ssf_set_jti_replay_key(&file).await;
}

#[tokio::test]
async fn custom_domain_tenant_ownership_holds_in_both_backends() {
    let sql = support::sql_repo().await;
    support::assert_custom_domain_tenant_ownership(&sql).await;
    let file = support::file_repo("ownership-contract-custom-domain").await;
    support::assert_custom_domain_tenant_ownership(&file).await;
}

#[tokio::test]
async fn delegated_admin_lifecycle_holds_in_both_backends() {
    let sql = support::sql_repo().await;
    support::assert_delegated_admin_lifecycle(&sql).await;
    sql.close().await;
    let file = support::file_repo("ownership-contract-delegated-admin").await;
    support::assert_delegated_admin_lifecycle(&file).await;
}

#[tokio::test]
async fn ciam_brand_tenant_ownership_holds_in_both_backends() {
    let sql = support::sql_repo().await;
    support::assert_ciam_brand_tenant_ownership(&sql).await;
    let file = support::file_repo("ownership-contract-ciam-brand").await;
    support::assert_ciam_brand_tenant_ownership(&file).await;
}

#[tokio::test]
async fn ciam_identity_link_ownership_holds_in_both_backends() {
    let sql = support::sql_repo().await;
    support::assert_ciam_identity_link_ownership(&sql).await;
    let file = support::file_repo("ownership-contract-ciam-identity-link-owner").await;
    support::assert_ciam_identity_link_ownership(&file).await;
}

#[tokio::test]
async fn ciam_identity_link_delete_scope_holds_in_both_backends() {
    let sql = support::sql_repo().await;
    support::assert_ciam_identity_link_delete_scope(&sql).await;
    let file = support::file_repo("ownership-contract-ciam-link-delete").await;
    support::assert_ciam_identity_link_delete_scope(&file).await;
}

#[tokio::test]
async fn marketplace_connector_tenant_ownership_holds_in_both_backends() {
    let sql = support::sql_repo().await;
    support::assert_marketplace_connector_tenant_ownership(&sql).await;
    let file = support::file_repo("ownership-contract-marketplace-connector").await;
    support::assert_marketplace_connector_tenant_ownership(&file).await;
}

#[tokio::test]
async fn usage_billing_event_tenant_ownership_holds_in_both_backends() {
    let sql = support::sql_repo().await;
    support::assert_usage_billing_event_tenant_ownership(&sql).await;
    let file = support::file_repo("ownership-contract-usage-billing-event").await;
    support::assert_usage_billing_event_tenant_ownership(&file).await;
}

#[tokio::test]
async fn vc_credential_status_identity_collision_holds_in_both_backends() {
    let sql = support::sql_repo().await;
    support::assert_vc_credential_status_identity_collision(&sql).await;
    let file = support::file_repo("ownership-contract-vc-status").await;
    support::assert_vc_credential_status_identity_collision(&file).await;
}

#[tokio::test]
async fn audit_retention_stream_identity_holds_in_both_backends() {
    let sql = support::sql_repo().await;
    support::assert_audit_retention_stream_identity(&sql).await;
    let file = support::file_repo("ownership-contract-audit-retention").await;
    support::assert_audit_retention_stream_identity(&file).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_session_creation_holds_in_both_backends() {
    let sql = support::sql_repo().await;
    support::assert_concurrent_session_creation(&sql).await;
    sql.close().await;
    let file = support::file_repo("ownership-contract-session-create").await;
    support::assert_concurrent_session_creation(&file).await;
}

#[tokio::test]
async fn session_revocation_stays_visible_in_both_backends() {
    let sql = support::sql_repo().await;
    support::assert_session_revocation(&sql).await;
    let file = support::file_repo("ownership-contract-session-revoke").await;
    support::assert_session_revocation(&file).await;
}

#[tokio::test]
async fn admin_elevation_without_source_session_stays_unbound_in_both_backends() {
    let sql = support::sql_repo().await;
    support::assert_admin_elevation_without_source_session(&sql).await;
    let file = support::file_repo("ownership-contract-admin-elevation-unbound").await;
    support::assert_admin_elevation_without_source_session(&file).await;
}

#[tokio::test]
async fn token_family_rotation_single_winner_holds_in_both_backends() {
    let sql = support::sql_repo().await;
    support::assert_token_family_rotation_single_winner(&sql).await;
    let file = support::file_repo("ownership-contract-token-rotation").await;
    support::assert_token_family_rotation_single_winner(&file).await;
}

#[tokio::test]
async fn token_family_rotation_after_revocation_holds_in_both_backends() {
    let sql = support::sql_repo().await;
    support::assert_token_family_rotation_after_revocation(&sql).await;
    let file = support::file_repo("ownership-contract-token-revoked").await;
    support::assert_token_family_rotation_after_revocation(&file).await;
}

#[tokio::test]
async fn token_family_round_trip_holds_in_both_backends() {
    let sql = support::sql_repo().await;
    support::assert_token_family_round_trip(&sql).await;
    let file = support::file_repo("ownership-contract-token-round-trip").await;
    support::assert_token_family_round_trip(&file).await;
}

#[tokio::test]
async fn authorization_code_identity_is_named_in_both_backends() {
    let sql = support::sql_repo().await;
    support::assert_authorization_code_identity_is_named(&sql).await;
    let file = support::file_repo("ownership-contract-code-identity").await;
    support::assert_authorization_code_identity_is_named(&file).await;
}
