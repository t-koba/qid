use super::*;

pub(super) async fn apply_user_create_or_replace<R: Repository>(
    state: &SharedState<R>,
    context_realm: Option<&str>,
    op: BulkOperation,
    base: &str,
    verb: &str,
    path: &str,
) -> serde_json::Value {
    let method = op.method.to_ascii_uppercase();
    let version = op.version.as_deref();
    let Some(data) = op.data else {
        return bulk_error(Some(&method), op.bulk_id, "400", "data required");
    };
    let id = (verb == "PUT").then(|| path.trim_start_matches("/Users/"));
    let expected = if let Some(id) = id {
        match check_user_preconditions(state, id, context_realm, version, base).await {
            Ok(expected) => expected,
            Err((status, detail)) => {
                return bulk_error(Some(&method), op.bulk_id, &status.to_string(), &detail);
            }
        }
    } else {
        None
    };
    let mut req = match super::super::parse_create_user(data) {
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
    let projection = Projection::for_write(&req.custom);
    let result = if let Some(id) = id {
        replace_user_record(state, id, req, expected, context_realm).await
    } else {
        create_user_record(state, req)
            .await
            .map_err(WriteError::from)
    };
    let status = if id.is_some() { "200" } else { "201" };
    match result {
        Ok(user) => {
            let (location, response) = user_response(state, user, &projection, base);
            bulk_success(method, op.bulk_id, status, Some(location), Some(response))
        }
        Err(e) => bulk_write_error(Some(&method), op.bulk_id, e),
    }
}

pub(super) async fn apply_user_patch<R: Repository>(
    state: &SharedState<R>,
    context_realm: Option<&str>,
    op: BulkOperation,
    base: &str,
    path: &str,
) -> serde_json::Value {
    let method = op.method.to_ascii_uppercase();
    let version = op.version.as_deref();
    let id = path.trim_start_matches("/Users/");
    let expected = match check_user_preconditions(state, id, context_realm, version, base).await {
        Ok(expected) => expected,
        Err((status, detail)) => {
            return bulk_error(Some(&method), op.bulk_id, &status.to_string(), &detail);
        }
    };
    let Some(data) = op.data else {
        return bulk_error(Some(&method), op.bulk_id, "400", "data required");
    };
    let req = match super::super::parse_user_patch(data) {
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
    let projection = Projection::for_patch(&req);
    match patch_user_record(state, id, req, expected, context_realm).await {
        Ok(user) => {
            let (location, response) = user_response(state, user, &projection, base);
            bulk_success(method, op.bulk_id, "200", Some(location), Some(response))
        }
        Err(e) => bulk_write_error(Some(&method), op.bulk_id, e),
    }
}

pub(super) async fn apply_user_delete<R: Repository>(
    state: &SharedState<R>,
    context_realm: Option<&str>,
    op: BulkOperation,
    base: &str,
    path: &str,
    query: Option<&str>,
) -> serde_json::Value {
    let method = op.method.to_ascii_uppercase();
    let version = op.version.as_deref();
    let hard_delete = match super::super::parse_hard_delete_query(query) {
        Ok(value) => value,
        Err(error) => {
            return bulk_error(Some(&method), op.bulk_id, "400", &error.message());
        }
    };
    let id = path.trim_start_matches("/Users/");
    let expected = match check_user_preconditions(state, id, context_realm, version, base).await {
        Ok(expected) => expected,
        Err((status, detail)) => {
            return bulk_error(Some(&method), op.bulk_id, &status.to_string(), &detail);
        }
    };
    match delete_user_record(state, id, hard_delete, expected, context_realm).await {
        Ok(()) => bulk_success(method, op.bulk_id, "204", None, None),
        Err(e) => bulk_write_error(Some(&method), op.bulk_id, e),
    }
}

pub(super) fn user_response<R: Repository>(
    state: &SharedState<R>,
    user: qid_core::models::ScimUser,
    projection: &Projection,
    base: &str,
) -> (String, Value) {
    let protocol = custom::protocol(state, &user.realm_id);
    let location = resource_location(&format!("{base}/Users"), &user.id);
    let value = response::scim_user(user, protocol, projection, &location).1;
    (location, value)
}

pub(super) async fn check_user_preconditions<R: Repository>(
    state: &SharedState<R>,
    id: &str,
    context_realm: Option<&str>,
    version: Option<&str>,
    base: &str,
) -> Result<Option<super::super::write::Condition>, (u16, String)> {
    if context_realm.is_none() && version.is_none() {
        return Ok(None);
    }
    let user = state
        .repo
        .get_scim_user(id)
        .await
        .map_err(|error| (error.status_code(), bulk_error_detail(&error)))?
        .ok_or_else(|| (404, "scim user not found".to_string()))?;
    if context_realm.is_some_and(|realm_id| user.realm_id != realm_id) {
        return Err((404, "scim user not found".to_string()));
    }
    let Some(version) = version else {
        return Ok(None);
    };
    let location = resource_location(&format!("{base}/Users"), &user.id);
    crate::response::check_resource_version(version, &user_version(state, &user, &location))
        .map_err(|detail| (412, detail.to_string()))?;
    Ok(Some(super::super::write::Condition::new(
        user.realm_id,
        version,
        &location,
    )))
}
