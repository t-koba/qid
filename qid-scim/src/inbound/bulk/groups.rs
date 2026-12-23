use super::*;

pub(super) async fn apply_group_create_or_replace<R: Repository>(
    state: &SharedState<R>,
    context_realm: Option<&str>,
    op: BulkOperation,
    base: &str,
    verb: &str,
    path: &str,
) -> serde_json::Value {
    let method = op.method.to_ascii_uppercase();
    let version = op.version.as_deref();
    let id = (verb == "PUT").then(|| path.trim_start_matches("/Groups/"));
    let expected = if let Some(id) = id {
        match check_group_preconditions(state, id, context_realm, version, base).await {
            Ok(expected) => expected,
            Err((status, detail)) => {
                return bulk_error(Some(&method), op.bulk_id, &status.to_string(), &detail);
            }
        }
    } else {
        None
    };
    let Some(data) = op.data else {
        return bulk_error(Some(&method), op.bulk_id, "400", "data required");
    };
    let mut req = match super::super::parse_create_group(data) {
        Ok(req) => req,
        Err(e) => {
            return bulk_error(
                Some(&method),
                op.bulk_id,
                &e.status_code().to_string(),
                &e.message(),
            );
        }
    };
    if let Some(realm_id) = context_realm {
        req.realm = Some(realm_id.to_string());
    }
    let result = if let Some(id) = id {
        replace_group_record(state, id, req, expected, context_realm).await
    } else {
        create_group_record(state, req)
            .await
            .map_err(WriteError::from)
    };
    let status = if id.is_some() { "200" } else { "201" };
    match result {
        Ok(group) => {
            let (location, response) = group_response(group, base);
            bulk_success(method, op.bulk_id, status, Some(location), Some(response))
        }
        Err(e) => bulk_write_error(Some(&method), op.bulk_id, e),
    }
}

pub(super) async fn apply_group_patch<R: Repository>(
    state: &SharedState<R>,
    context_realm: Option<&str>,
    op: BulkOperation,
    base: &str,
    path: &str,
) -> serde_json::Value {
    let method = op.method.to_ascii_uppercase();
    let version = op.version.as_deref();
    let id = path.trim_start_matches("/Groups/");
    let expected = match check_group_preconditions(state, id, context_realm, version, base).await {
        Ok(expected) => expected,
        Err((status, detail)) => {
            return bulk_error(Some(&method), op.bulk_id, &status.to_string(), &detail);
        }
    };
    let Some(data) = op.data else {
        return bulk_error(Some(&method), op.bulk_id, "400", "data required");
    };
    let req = match super::super::parse_patch(data, "group patch") {
        Ok(req) => req,
        Err(e) => {
            return bulk_error(
                Some(&method),
                op.bulk_id,
                &e.status_code().to_string(),
                &e.message(),
            );
        }
    };
    match patch_group_record(state, id, req, expected, context_realm).await {
        Ok(group) => {
            let (location, response) = group_response(group, base);
            bulk_success(method, op.bulk_id, "200", Some(location), Some(response))
        }
        Err(e) => bulk_write_error(Some(&method), op.bulk_id, e),
    }
}

pub(super) async fn apply_group_delete<R: Repository>(
    state: &SharedState<R>,
    context_realm: Option<&str>,
    op: BulkOperation,
    base: &str,
    path: &str,
) -> serde_json::Value {
    let method = op.method.to_ascii_uppercase();
    let version = op.version.as_deref();
    let id = path.trim_start_matches("/Groups/");
    let expected = match check_group_preconditions(state, id, context_realm, version, base).await {
        Ok(expected) => expected,
        Err((status, detail)) => {
            return bulk_error(Some(&method), op.bulk_id, &status.to_string(), &detail);
        }
    };
    match delete_group_record(state, id, expected, context_realm).await {
        Ok(()) => bulk_success(method, op.bulk_id, "204", None, None),
        Err(e) => bulk_write_error(Some(&method), op.bulk_id, e),
    }
}

pub(super) fn group_response(group: qid_core::models::ScimGroup, base: &str) -> (String, Value) {
    let location = resource_location(&format!("{base}/Groups"), &group.id);
    let value = response::scim_group(group, &location).1;
    (location, value)
}

pub(super) async fn check_group_preconditions<R: Repository>(
    state: &SharedState<R>,
    id: &str,
    context_realm: Option<&str>,
    version: Option<&str>,
    base: &str,
) -> Result<Option<super::super::write::Condition>, (u16, String)> {
    if context_realm.is_none() && version.is_none() {
        return Ok(None);
    }
    let group = state
        .repo
        .get_scim_group(id)
        .await
        .map_err(|error| (error.status_code(), bulk_error_detail(&error)))?
        .ok_or_else(|| (404, "scim group not found".to_string()))?;
    if context_realm.is_some_and(|realm_id| group.realm_id != realm_id) {
        return Err((404, "scim group not found".to_string()));
    }
    let Some(version) = version else {
        return Ok(None);
    };
    let location = resource_location(&format!("{base}/Groups"), &group.id);
    crate::response::check_resource_version(
        version,
        &crate::response::scim_group_version(&group, &location),
    )
    .map_err(|detail| (412, detail.to_string()))?;
    Ok(Some(super::super::write::Condition::new(
        group.realm_id,
        version,
        &location,
    )))
}
