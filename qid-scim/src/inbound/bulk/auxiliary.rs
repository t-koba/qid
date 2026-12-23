use super::*;

pub(super) fn auxiliary_id(path: &str) -> &str {
    path.strip_prefix('/')
        .and_then(|rest| rest.split_once('/'))
        .map(|(_, id)| id)
        .unwrap_or_default()
}

pub(super) async fn auxiliary_create<R: Repository, T: AuxiliaryResource>(
    state: &SharedState<R>,
    context_realm: Option<&str>,
    op: BulkOperation,
    base: &str,
) -> Value {
    let method = op.method.to_ascii_uppercase();
    let Some(data) = op.data else {
        return bulk_error(Some(&method), op.bulk_id, "400", "data required");
    };
    match create_record::<R, T>(state, data, context_realm).await {
        Ok(record) => {
            let location = resource_location(&format!("{base}/{}", T::COLLECTION), record.id());
            let (_, response) = record.render(&location);
            bulk_success(method, op.bulk_id, "201", Some(location), Some(response))
        }
        Err(error) => bulk_write_error(Some(&method), op.bulk_id, error),
    }
}

pub(super) async fn auxiliary_update<R: Repository, T: AuxiliaryResource>(
    state: &SharedState<R>,
    context_realm: Option<&str>,
    op: BulkOperation,
    path: &str,
    base: &str,
) -> Value {
    let method = op.method.to_ascii_uppercase();
    let id = auxiliary_id(path);
    let Some(data) = op.data else {
        return bulk_error(Some(&method), op.bulk_id, "400", "data required");
    };
    let location = resource_location(&format!("{base}/{}", T::COLLECTION), id);
    match mutate_record::<R, T>(
        state,
        id,
        method == "PUT",
        data,
        context_realm,
        op.version.as_deref(),
        &location,
    )
    .await
    {
        Ok(result) => {
            let (_, response) = result.resource.render(&location);
            bulk_success(method, op.bulk_id, "200", Some(location), Some(response))
        }
        Err(error) => bulk_write_error(Some(&method), op.bulk_id, error),
    }
}

pub(super) async fn auxiliary_delete<R: Repository, T: AuxiliaryResource>(
    state: &SharedState<R>,
    context_realm: Option<&str>,
    op: BulkOperation,
    path: &str,
    base: &str,
) -> Value {
    let method = op.method.to_ascii_uppercase();
    let id = auxiliary_id(path);
    let location = resource_location(&format!("{base}/{}", T::COLLECTION), id);
    let condition = op.version.map(|version| {
        Box::new(move |current: &T| {
            response::check_resource_version(&version, &current.render(&location).0)
        }) as ScimDeleteCondition<'_, T>
    });
    match delete_record::<R, T>(state, id, context_realm, condition).await {
        Ok(ScimDeleteOutcome::Deleted) => bulk_success(method, op.bulk_id, "204", None, None),
        Ok(ScimDeleteOutcome::NotFound) => {
            bulk_error(Some(&method), op.bulk_id, "404", "SCIM resource not found")
        }
        Ok(ScimDeleteOutcome::PreconditionFailed(detail)) => {
            bulk_error(Some(&method), op.bulk_id, "412", detail)
        }
        Err(error) => {
            let status = error.status_code().to_string();
            bulk_error(
                Some(&method),
                op.bulk_id,
                &status,
                &bulk_error_detail(&error),
            )
        }
    }
}
