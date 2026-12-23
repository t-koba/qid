use super::*;

pub(super) fn bulk_success(
    method: String,
    bulk_id: Option<String>,
    status: &str,
    location: Option<String>,
    response: Option<Value>,
) -> serde_json::Value {
    let mut item = serde_json::json!({ "method": method, "status": status });
    if let Some(bulk_id) = bulk_id {
        item["bulkId"] = serde_json::Value::String(bulk_id);
    }
    if let Some(location) = location {
        item["location"] = serde_json::Value::String(location);
    }
    if let Some(response) = response {
        item["response"] = response;
    }
    item
}

pub(super) fn bulk_error(
    method: Option<&str>,
    bulk_id: Option<String>,
    status: &str,
    detail: &str,
) -> serde_json::Value {
    bulk_error_item(
        method,
        bulk_id,
        status,
        scim_error_body(status, detail, None),
    )
}

pub(super) fn bulk_write_error(
    method: Option<&str>,
    bulk_id: Option<String>,
    error: WriteError,
) -> serde_json::Value {
    let status = error.status_code().to_string();
    let detail = match &error {
        WriteError::Other(error) => bulk_error_detail(error),
        _ => error.message(),
    };
    bulk_error_item(
        method,
        bulk_id,
        &status,
        scim_error_body(&status, &detail, error.scim_type()),
    )
}

pub(super) fn bulk_error_detail(error: &QidError) -> String {
    match error {
        QidError::UniqueViolation { .. } => "SCIM resource name already exists".to_string(),
        error => super::super::scim_backend_failure(error)
            .map(|(_, detail)| detail.to_string())
            .unwrap_or_else(|| error.message()),
    }
}

pub(super) fn bulk_error_item(
    method: Option<&str>,
    bulk_id: Option<String>,
    status: &str,
    response: serde_json::Value,
) -> serde_json::Value {
    let mut item = serde_json::json!({ "status": status, "response": response });
    if let Some(method) = method {
        item["method"] = serde_json::Value::String(method.to_ascii_uppercase());
    }
    if let Some(bulk_id) = bulk_id {
        item["bulkId"] = serde_json::Value::String(bulk_id);
    }
    item
}
