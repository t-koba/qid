use super::*;

pub(crate) async fn update_directory_user<R: Repository>(
    state: &SharedState<R>,
    planned: &ScimUser,
) -> QidResult<()> {
    state
        .repo
        .mutate_scim_user(
            &planned.id,
            Box::new(|current| {
                if current.realm_id != planned.realm_id
                    || current.directory_provider_id != planned.directory_provider_id
                    || current.external_id != planned.external_id
                {
                    return Err(QidError::Conflict {
                        message: "directory user changed since planning".into(),
                    });
                }
                let mut updated = planned.clone();
                // Retain custom attributes from the locked row, not the directory snapshot.
                updated.custom_attributes = current.custom_attributes.clone();
                Ok(ScimMutation::Replace(updated))
            }),
        )
        .await
        .map(|_| ())
}

pub(crate) fn scim_user_semantic_eq(left: &ScimUser, right: &ScimUser) -> bool {
    left.external_id == right.external_id
        && left.user_name == right.user_name
        && left.name_json == right.name_json
        && left.emails_json == right.emails_json
        && left.enterprise_json == right.enterprise_json
        && left.directory_provider_id == right.directory_provider_id
        && left.deprovisioned_at == right.deprovisioned_at
        && left.active == right.active
}
