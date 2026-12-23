use super::super::*;
use super::*;
use crate::ENTERPRISE_USER_SCHEMA;

#[test]
fn outbound_mapping_renders_app_specific_scim_user() {
    let mut mapping = default_outbound_user_mapping();
    mapping.enterprise.insert(
        "costCenter".to_string(),
        OutboundAttributeSource::Enterprise("costCenter".to_string()),
    );
    mapping.enterprise.insert(
        "appRole".to_string(),
        OutboundAttributeSource::Constant(serde_json::Value::String("employee".to_string())),
    );

    let rendered = render_outbound_user(&local_user(), &mapping).unwrap();

    assert_eq!(rendered["userName"], "alice@example.com");
    assert_eq!(rendered["externalId"], "ext-1");
    assert_eq!(rendered["active"], true);
    assert_eq!(rendered["name"]["formatted"], "Alice Example");
    assert_eq!(rendered["emails"][0]["value"], "alice@example.com");
    assert_eq!(rendered[ENTERPRISE_USER_SCHEMA]["department"], "Platform");
    assert_eq!(rendered[ENTERPRISE_USER_SCHEMA]["costCenter"], "RND");
    assert_eq!(rendered[ENTERPRISE_USER_SCHEMA]["appRole"], "employee");
}

#[test]
fn outbound_plan_reports_create_replace_noop_and_drift() {
    let user = local_user();
    let mapping = default_outbound_user_mapping();
    let create_plan = plan_outbound_user_provisioning(&user, None, &mapping, true).unwrap();
    assert!(create_plan.dry_run);
    assert_eq!(create_plan.operation, OutboundOperation::Create);
    assert!(create_plan.drift.is_empty());

    let desired = render_outbound_user(&user, &mapping).unwrap();
    let noop_plan = plan_outbound_user_provisioning(&user, Some(&desired), &mapping, true).unwrap();
    assert_eq!(noop_plan.operation, OutboundOperation::Noop);
    assert!(noop_plan.drift.is_empty());

    let mut remote = desired;
    remote["id"] = serde_json::json!("user-1");
    remote["active"] = serde_json::Value::Bool(false);
    remote[ENTERPRISE_USER_SCHEMA]["department"] = serde_json::Value::String("Sales".to_string());
    let replace_plan =
        plan_outbound_user_provisioning(&user, Some(&remote), &mapping, true).unwrap();
    assert_eq!(replace_plan.operation, OutboundOperation::Replace);
    assert_eq!(
        replace_plan
            .drift
            .iter()
            .map(|item| item.path.as_str())
            .collect::<Vec<_>>(),
        vec![
            "active",
            "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User.department"
        ]
    );
}

#[test]
fn outbound_retry_policy_uses_capped_exponential_backoff() {
    let policy = OutboundRetryPolicy {
        max_attempts: 4,
        initial_delay_ms: 500,
        max_delay_ms: 2_000,
        multiplier: 3,
    };

    let first = plan_outbound_retry(&policy, 0, 10_000);
    assert_eq!(
        first,
        OutboundRetryDecision {
            attempt: 1,
            retry: true,
            delay_ms: Some(500),
            next_attempt_at_ms: Some(10_500),
        }
    );
    let capped = plan_outbound_retry(&policy, 2, 10_000);
    assert_eq!(capped.delay_ms, Some(2_000));
    assert_eq!(capped.next_attempt_at_ms, Some(12_000));

    let exhausted = plan_outbound_retry(&policy, 3, 10_000);
    assert_eq!(
        exhausted,
        OutboundRetryDecision {
            attempt: 4,
            retry: false,
            delay_ms: None,
            next_attempt_at_ms: None,
        }
    );
}

#[test]
fn outbound_execution_plan_combines_dry_run_drift_and_retry() {
    let user = local_user();
    let mapping = default_outbound_user_mapping();
    let mut remote = render_outbound_user(&user, &mapping).unwrap();
    remote["id"] = serde_json::json!("user-1");
    remote["active"] = serde_json::Value::Bool(false);

    let execution = plan_outbound_user_execution(
        &user,
        Some(&remote),
        &mapping,
        true,
        default_outbound_retry_policy(),
        1,
        1_000,
    )
    .unwrap();

    assert!(execution.provisioning.dry_run);
    assert_eq!(execution.provisioning.operation, OutboundOperation::Replace);
    assert_eq!(execution.provisioning.drift[0].path, "active");
    assert_eq!(execution.retry_after_failure.attempt, 2);
    assert!(execution.retry_after_failure.retry);
    assert_eq!(execution.retry_after_failure.delay_ms, Some(2_000));
}
