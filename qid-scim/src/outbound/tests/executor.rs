use super::super::*;
use super::*;

#[tokio::test]
async fn outbound_executor_sends_create_replace_and_skips_dry_run() {
    let user = local_user();
    let mapping = default_outbound_user_mapping();
    let config = OutboundScimClientConfig {
        base_url: "https://scim.example.com/scim/v2/".to_string(),
        bearer_token: Some("secret-token".to_string()),
    };

    let create_plan = plan_outbound_user_provisioning(&user, None, &mapping, false).unwrap();
    let transport = RecordingTransport::new(201);
    let result = execute_outbound_user_provisioning(&create_plan, &config, &transport)
        .await
        .unwrap();
    assert!(result.sent);
    assert_eq!(result.operation, OutboundOperation::Create);
    let request = result.request.unwrap();
    assert_eq!(request.method, "POST");
    assert_eq!(request.url, "https://scim.example.com/scim/v2/Users");
    assert_eq!(
        request.headers.get("Authorization").map(String::as_str),
        Some("Bearer secret-token")
    );
    assert_eq!(request.body.unwrap()["userName"], "alice@example.com");
    assert_eq!(
        transport
            .sent
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len(),
        1
    );

    let mut remote = render_outbound_user(&user, &mapping).unwrap();
    remote["id"] = serde_json::json!("user-1");
    remote["active"] = serde_json::Value::Bool(false);
    let mut replace_plan =
        plan_outbound_user_provisioning(&user, Some(&remote), &mapping, false).unwrap();
    replace_plan.path = "/Users/user-1".to_string();
    let transport = RecordingTransport::new(200);
    let result = execute_outbound_user_provisioning(&replace_plan, &config, &transport)
        .await
        .unwrap();
    assert!(result.sent);
    let request = result.request.unwrap();
    assert_eq!(request.method, "PUT");
    assert_eq!(request.url, "https://scim.example.com/scim/v2/Users/user-1");

    let dry_run_plan = plan_outbound_user_provisioning(&user, None, &mapping, true).unwrap();
    let transport = RecordingTransport::new(201);
    let result = execute_outbound_user_provisioning(&dry_run_plan, &config, &transport)
        .await
        .unwrap();
    assert!(!result.sent);
    assert!(result.request.is_none());
    assert!(
        transport
            .sent
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_empty()
    );
}

#[tokio::test]
async fn outbound_executor_rejects_failed_status_and_invalid_config() {
    let user = local_user();
    let mapping = default_outbound_user_mapping();
    let plan = plan_outbound_user_provisioning(&user, None, &mapping, false).unwrap();
    let config = OutboundScimClientConfig {
        base_url: "https://scim.example.com/scim/v2".to_string(),
        bearer_token: None,
    };
    let transport = RecordingTransport::new(500);
    assert!(matches!(
        execute_outbound_user_provisioning(&plan, &config, &transport).await,
        Err(qid_core::error::QidError::BadRequest { .. })
    ));

    for base_url in ["", "http://scim.example/scim/v2"] {
        let invalid_config = OutboundScimClientConfig {
            base_url: base_url.to_string(),
            bearer_token: None,
        };
        assert!(matches!(
            build_outbound_scim_request(&plan, &invalid_config),
            Err(qid_core::error::QidError::BadRequest { .. })
        ));
    }
}
