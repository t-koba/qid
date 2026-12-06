//! Deterministic interleaving: capture the client condition at V1, commit V2,
//! then evaluate each mutation against the current resource.
use super::*;
use crate::inbound::{PatchRequest, groups::delete_group_record, write::WriteError};
use axum::{http::StatusCode, response::IntoResponse};
use qid_core::{
    models::{ScimGroup, ScimUser},
    tenant::{RealmId, TenantId},
    test_helpers,
};
use qid_crypto::LocalSigner;
use qid_storage::{AnyRepository, RealmRepository, ScimRepository};

const USER_LOCATION: &str = "/scim/v2/Users/user";
const GROUP_LOCATION: &str = "/scim/v2/Groups/group";

fn patch(path: &str, value: &str) -> PatchRequest {
    super::super::parse_patch(
        serde_json::json!({"Operations": [{"op": "replace", "path": path, "value": value}]}),
        "patch request",
    )
    .unwrap()
}

fn remove_missing(collection: &str) -> PatchRequest {
    super::super::parse_patch(
        serde_json::json!({"Operations": [{
            "op": "remove", "path": format!(r#"{collection}[value eq "absent"]"#)
        }]}),
        "patch request",
    )
    .unwrap()
}

fn assert_stale<T: std::fmt::Debug>(result: Result<T, WriteError>) {
    let error = result.unwrap_err();
    assert_eq!(error.status_code(), 412);
    assert_eq!(
        error.into_response().status(),
        StatusCode::PRECONDITION_FAILED
    );
}

/// Deterministically release every backend handle before the temp directory is
/// deleted. Windows fails `remove_dir_all` with ERROR_SHARING_VIOLATION while
/// any handle is open: the file backend holds an exclusive `.lock` file and
/// SQLite holds the database file in its pool. Each variant is released
/// explicitly so the drop is sequenced before directory removal.
async fn close_repository_for_cleanup(repo: std::sync::Arc<AnyRepository>) {
    let repo = std::sync::Arc::try_unwrap(repo).ok().unwrap();
    match repo {
        AnyRepository::Sql(repo) => repo.close().await,
        AnyRepository::File(repo) => {
            repo.flush().await.unwrap();
            drop(repo);
        }
    }
}

#[tokio::test]
async fn conditions_match_current_resources_on_both_backends() {
    for sql in [false, true] {
        let dir = std::env::temp_dir().join(format!("qid-scim-conditional-{}", ulid::Ulid::new()));
        std::fs::create_dir_all(&dir).unwrap();
        let url = if sql {
            format!("sqlite:{}", dir.join("store.db").display())
        } else {
            dir.join("store.json").to_str().unwrap().to_string()
        };
        let repo = Arc::new(AnyRepository::connect(&url).await.unwrap());
        repo.create_realm(
            &TenantId::from("tenant"),
            &RealmId::from("corp"),
            "https://id.example.com",
            None,
        )
        .await
        .unwrap();
        let state = SharedState::new(
            test_helpers::test_config(),
            repo.clone(),
            Arc::new(LocalSigner::from_secret("test", b"test-secret")),
            serde_json::json!({}),
        )
        .unwrap();
        let user = ScimUser {
            id: "user".into(),
            realm_id: "corp".into(),
            external_id: None,
            user_name: "alice".into(),
            name_json: serde_json::json!({}),
            emails_json: serde_json::json!([]),
            enterprise_json: serde_json::json!({}),
            custom_attributes: Default::default(),
            directory_provider_id: Some("directory".into()),
            deprovisioned_at: Some(1234),
            active: true,
        };
        let group = ScimGroup {
            external_id: None,
            id: "group".into(),
            realm_id: "corp".into(),
            display_name: "Team".into(),
            members_json: serde_json::json!([]),
        };
        repo.create_scim_user(&user).await.unwrap();
        repo.create_scim_group(&group).await.unwrap();
        exercise_unconditional_realms(&state, &user, &group).await;
        exercise_current_conditions(&state, &user, &group).await;
        // A specific stale condition (including a list with no current match)
        // must reject every mutation after an intervening write or deletion.
        let version = format!(
            "W/\"other\", {}",
            crate::response::scim_user_version(&user, None, USER_LOCATION)
        );
        let checked_user =
            check_user_preconditions(&state, &user.id, Some("corp"), Some(&version), "/scim/v2")
                .await
                .unwrap();
        let group_version = crate::response::scim_group_version(&group, GROUP_LOCATION);
        let checked_group = check_group_preconditions(
            &state,
            &group.id,
            Some("corp"),
            Some(&group_version),
            "/scim/v2",
        )
        .await
        .unwrap();
        patch_user_record(
            &state,
            &user.id,
            patch("userName", "winner"),
            checked_user.clone(),
            None,
        )
        .await
        .unwrap();
        patch_group_record(
            &state,
            &group.id,
            patch("displayName", "winner"),
            checked_group.clone(),
            None,
        )
        .await
        .unwrap();
        for missing in [false, true] {
            if missing {
                repo.delete_scim_user(&user.id, None).await.unwrap();
                repo.delete_scim_group(&group.id, None).await.unwrap();
            }
            let put_user = super::super::parse_create_user(
                serde_json::json!({"realm": "corp", "userName": "loser"}),
            )
            .unwrap();
            let put_group = serde_json::from_value(
                serde_json::json!({"realm": "corp", "displayName": "loser"}),
            )
            .unwrap();
            assert_stale(
                replace_user_record(&state, &user.id, put_user, checked_user.clone(), None).await,
            );
            assert_stale(
                patch_user_record(
                    &state,
                    &user.id,
                    remove_missing("emails"),
                    checked_user.clone(),
                    None,
                )
                .await,
            );
            assert_stale(
                delete_user_record(&state, &user.id, false, checked_user.clone(), None).await,
            );
            assert_stale(
                delete_user_record(&state, &user.id, true, checked_user.clone(), None).await,
            );
            assert_stale(
                replace_group_record(&state, &group.id, put_group, checked_group.clone(), None)
                    .await,
            );
            assert_stale(
                patch_group_record(
                    &state,
                    &group.id,
                    remove_missing("members"),
                    checked_group.clone(),
                    None,
                )
                .await,
            );
            assert_stale(delete_group_record(&state, &group.id, checked_group.clone(), None).await);
            let stored_user = repo.get_scim_user(&user.id).await.unwrap();
            let stored_group = repo.get_scim_group(&group.id).await.unwrap();
            if missing {
                assert!(stored_user.is_none());
                assert!(stored_group.is_none());
            } else {
                let stored_user = stored_user.unwrap();
                assert_eq!(stored_user.user_name, "winner");
                assert_eq!(
                    stored_user.directory_provider_id.as_deref(),
                    Some("directory")
                );
                assert_eq!(stored_user.deprovisioned_at, Some(1234));
                assert!(stored_user.active);
                assert_eq!(stored_group.unwrap().display_name, "winner");
            }
        }
        drop(state);
        close_repository_for_cleanup(repo).await;
        std::fs::remove_dir_all(dir).unwrap();
    }
}

// Capture the condition while V1 is current, then deterministically commit V2.
// Both entry points (HTTP headers and Bulk's precheck) must retain all candidates.
async fn exercise_current_conditions(
    state: &SharedState<AnyRepository>,
    user: &ScimUser,
    group: &ScimGroup,
) {
    use crate::inbound::write::Condition;
    use axum::http::{HeaderMap, HeaderValue, header::IF_MATCH};
    for provider_only in [false, true] {
        for mode in ["wildcard", "list", "specific"] {
            for operation in ["patch", "put", "soft_delete", "hard_delete"] {
                state.repo.update_scim_user(user).await.unwrap();
                state.repo.update_scim_group(group).await.unwrap();
                let mut v2 = user.clone();
                v2.directory_provider_id = Some("new-directory".into());
                let mut g2 = group.clone();
                if !provider_only {
                    v2.name_json = serde_json::json!({"familyName": "V2"});
                    v2.deprovisioned_at = Some(5678);
                    g2.members_json = serde_json::json!([{"value": "V2"}]);
                }
                let version = |v1: String, v2: String| match mode {
                    "wildcard" => "*".to_string(),
                    "list" => format!("{v1}, {v2}"),
                    _ => v1,
                };
                let uv = version(
                    crate::response::scim_user_version(user, None, USER_LOCATION),
                    crate::response::scim_user_version(&v2, None, USER_LOCATION),
                );
                let gv = version(
                    crate::response::scim_group_version(group, GROUP_LOCATION),
                    crate::response::scim_group_version(&g2, GROUP_LOCATION),
                );
                let mut headers = HeaderMap::new();
                headers.insert(IF_MATCH, HeaderValue::from_str(&uv).unwrap());
                crate::response::check_if_match(
                    &headers,
                    &crate::response::scim_user_version(user, None, USER_LOCATION),
                )
                .unwrap();
                let uc = Condition::from_headers(user.realm_id.clone(), &headers, USER_LOCATION)
                    .unwrap();
                let gc = check_group_preconditions(
                    state,
                    &group.id,
                    Some("corp"),
                    Some(&gv),
                    "/scim/v2",
                )
                .await
                .unwrap();
                // Also exercise Bulk's user precheck; the same condition is applied.
                let bulk_uc =
                    check_user_preconditions(state, &user.id, Some("corp"), Some(&uv), "/scim/v2")
                        .await
                        .unwrap();
                let uc = if operation == "put" { bulk_uc } else { uc };
                state.repo.update_scim_user(&v2).await.unwrap();
                state.repo.update_scim_group(&g2).await.unwrap();
                let ur = match operation {
                    "patch" => {
                        patch_user_record(state, &user.id, patch("userName", "requested"), uc, None)
                            .await
                            .map(Some)
                    }
                    "put" => replace_user_record(
                        state,
                        &user.id,
                        super::super::parse_create_user(
                            serde_json::json!({"realm": "corp", "userName": "requested"}),
                        )
                        .unwrap(),
                        uc,
                        None,
                    )
                    .await
                    .map(Some),
                    _ => delete_user_record(state, &user.id, operation == "hard_delete", uc, None)
                        .await
                        .map(|_| None),
                };
                let gr = match operation {
                    "patch" => patch_group_record(
                        state,
                        &group.id,
                        patch("displayName", "requested"),
                        gc,
                        None,
                    )
                    .await
                    .map(Some),
                    "put" => replace_group_record(
                        state,
                        &group.id,
                        serde_json::from_value(
                            serde_json::json!({"realm": "corp", "displayName": "requested"}),
                        )
                        .unwrap(),
                        gc,
                        None,
                    )
                    .await
                    .map(Some),
                    _ => delete_group_record(state, &group.id, gc, None)
                        .await
                        .map(|_| None),
                };
                if mode == "specific" && !provider_only {
                    assert_stale(ur);
                    assert_stale(gr);
                    assert_eq!(
                        serde_json::to_value(state.repo.get_scim_user(&user.id).await.unwrap())
                            .unwrap(),
                        serde_json::to_value(Some(&v2)).unwrap()
                    );
                    assert_eq!(
                        serde_json::to_value(state.repo.get_scim_group(&group.id).await.unwrap())
                            .unwrap(),
                        serde_json::to_value(Some(&g2)).unwrap()
                    );
                } else {
                    let ur = ur.unwrap();
                    let gr = gr.unwrap();
                    let stored = state.repo.get_scim_user(&user.id).await.unwrap();
                    if operation == "hard_delete" {
                        assert!(stored.is_none());
                    } else {
                        let stored = stored.unwrap();
                        assert_eq!(stored.directory_provider_id, v2.directory_provider_id);
                        assert_eq!(stored.deprovisioned_at, v2.deprovisioned_at);
                        assert_eq!(stored.name_json, v2.name_json);
                        if let Some(returned) = ur {
                            assert_eq!(stored.user_name, "requested");
                            assert_eq!(
                                serde_json::to_value(returned).unwrap(),
                                serde_json::to_value(stored).unwrap()
                            );
                        } else {
                            assert!(!stored.active);
                        }
                    }
                    let stored = state.repo.get_scim_group(&group.id).await.unwrap();
                    if let Some(returned) = gr {
                        let stored = stored.unwrap();
                        assert_eq!(stored.display_name, "requested");
                        assert_eq!(stored.members_json, g2.members_json);
                        assert_eq!(
                            serde_json::to_value(returned).unwrap(),
                            serde_json::to_value(stored).unwrap()
                        );
                    } else {
                        assert!(stored.is_none());
                    }
                }
                // Recreate rows deleted by successful conditions before next case.
                if state.repo.get_scim_user(&user.id).await.unwrap().is_none() {
                    state.repo.create_scim_user(user).await.unwrap();
                }
                if state
                    .repo
                    .get_scim_group(&group.id)
                    .await
                    .unwrap()
                    .is_none()
                {
                    state.repo.create_scim_group(group).await.unwrap();
                }
            }
        }
    }
    // An ownership-only change must be preserved AND its restrictions must be
    // enforced using the new owner, not the unowned precheck row.
    for operation in ["patch", "put"] {
        let mut unowned = user.clone();
        unowned.directory_provider_id = None;
        state.repo.update_scim_user(&unowned).await.unwrap();
        let version = crate::response::scim_user_version(&unowned, None, USER_LOCATION);
        let condition =
            check_user_preconditions(state, &user.id, Some("corp"), Some(&version), "/scim/v2")
                .await
                .unwrap();
        state.repo.update_scim_user(user).await.unwrap();
        assert_eq!(
            version,
            crate::response::scim_user_version(user, None, USER_LOCATION)
        );
        let result = if operation == "patch" {
            patch_user_record(
                state,
                &user.id,
                patch("externalId", "client"),
                condition,
                None,
            )
            .await
        } else {
            replace_user_record(state, &user.id, super::super::parse_create_user(
                serde_json::json!({"realm": "corp", "userName": "requested", "externalId": "client"})).unwrap(), condition, None).await
        };
        assert_eq!(result.unwrap_err().status_code(), 409);
        assert_eq!(
            serde_json::to_value(state.repo.get_scim_user(&user.id).await.unwrap()).unwrap(),
            serde_json::to_value(Some(user)).unwrap()
        );
    }
    state.repo.update_scim_user(user).await.unwrap();
    state.repo.update_scim_group(group).await.unwrap();
}
#[tokio::test]
async fn conditional_put_rejects_explicit_realm_move_preserves_omitted() {
    use crate::inbound::write::Condition;
    const USER_LOCATION: &str = "/scim/v2/Users/u-realm";
    const GROUP_LOCATION: &str = "/scim/v2/Groups/g-realm";
    use axum::http::{HeaderMap, HeaderValue, header::IF_MATCH};
    for sql in [false, true] {
        let dir = std::env::temp_dir().join(format!("qid-scim-realm-{}", ulid::Ulid::new()));
        std::fs::create_dir_all(&dir).unwrap();
        let url = if sql {
            format!("sqlite:{}", dir.join("store.db").display())
        } else {
            dir.join("store.json").to_str().unwrap().to_string()
        };
        let repo = std::sync::Arc::new(AnyRepository::connect(&url).await.unwrap());
        repo.create_realm(
            &TenantId::from("tenant"),
            &RealmId::from("corp"),
            "https://id.example.com",
            None,
        )
        .await
        .unwrap();
        repo.create_realm(
            &TenantId::from("tenant"),
            &RealmId::from("other"),
            "https://other.example.com",
            None,
        )
        .await
        .unwrap();
        let state = SharedState::new(
            test_helpers::test_config(),
            repo.clone(),
            std::sync::Arc::new(LocalSigner::from_secret("test", b"test-secret")),
            serde_json::json!({}),
        )
        .unwrap();
        let user = ScimUser {
            id: "u-realm".into(),
            realm_id: "other".into(),
            external_id: None,
            user_name: "base".into(),
            name_json: serde_json::json!({}),
            emails_json: serde_json::json!([]),
            enterprise_json: serde_json::json!({}),
            custom_attributes: Default::default(),
            directory_provider_id: None,
            deprovisioned_at: None,
            active: true,
        };
        let group = ScimGroup {
            external_id: None,
            id: "g-realm".into(),
            realm_id: "other".into(),
            display_name: "base".into(),
            members_json: serde_json::json!([]),
        };
        repo.create_scim_user(&user).await.unwrap();
        repo.create_scim_group(&group).await.unwrap();
        // Omitted realm on create keeps the documented default.
        let created = create_user_record(
            &state,
            super::super::parse_create_user(serde_json::json!({"userName": "created"})).unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(created.realm_id, "corp");
        let req = serde_json::from_value::<super::super::CreateGroup>(
            serde_json::json!({"displayName": "created"}),
        )
        .unwrap();
        assert!(req.realm.is_none());
        assert_eq!(
            create_group_record(&state, req).await.unwrap().realm_id,
            "corp"
        );
        // Direct If-Match and Bulk version share the record path.
        for via_bulk in [false, true] {
            let before_user = repo.get_scim_user(&user.id).await.unwrap().unwrap();
            let version = crate::response::scim_user_version(&before_user, None, USER_LOCATION);
            let expected = if via_bulk {
                check_user_preconditions(&state, &user.id, None, Some(&version), "/scim/v2")
                    .await
                    .unwrap()
            } else {
                let mut headers = HeaderMap::new();
                headers.insert(IF_MATCH, HeaderValue::from_str(&version).unwrap());
                Condition::from_headers("other".to_string(), &headers, USER_LOCATION).unwrap()
            };
            let explicit = super::super::parse_create_user(
                serde_json::json!({"realm": "corp", "userName": "moved"}),
            )
            .unwrap();
            assert_eq!(
                replace_user_record(&state, &user.id, explicit, expected, None)
                    .await
                    .unwrap_err()
                    .status_code(),
                400
            );
            let stored = repo.get_scim_user(&user.id).await.unwrap().unwrap();
            assert_eq!(stored.realm_id, "other");
            assert_eq!(stored.user_name, before_user.user_name);
            let version = crate::response::scim_user_version(&stored, None, USER_LOCATION);
            let expected = if via_bulk {
                check_user_preconditions(&state, &user.id, None, Some(&version), "/scim/v2")
                    .await
                    .unwrap()
            } else {
                let mut headers = HeaderMap::new();
                headers.insert(IF_MATCH, HeaderValue::from_str(&version).unwrap());
                Condition::from_headers("other".to_string(), &headers, USER_LOCATION).unwrap()
            };
            let omitted =
                super::super::parse_create_user(serde_json::json!({"userName": "kept"})).unwrap();
            assert!(omitted.realm.is_none());
            let kept = replace_user_record(&state, &user.id, omitted, expected, None)
                .await
                .unwrap();
            assert_eq!(kept.realm_id, "other");
            assert_eq!(kept.user_name, "kept");
            let before_group = repo.get_scim_group(&group.id).await.unwrap().unwrap();
            let version = crate::response::scim_group_version(&before_group, GROUP_LOCATION);
            let expected = if via_bulk {
                check_group_preconditions(&state, &group.id, None, Some(&version), "/scim/v2")
                    .await
                    .unwrap()
            } else {
                let mut headers = HeaderMap::new();
                headers.insert(IF_MATCH, HeaderValue::from_str(&version).unwrap());
                Condition::from_headers("other".to_string(), &headers, GROUP_LOCATION).unwrap()
            };
            let explicit = serde_json::from_value::<super::super::CreateGroup>(
                serde_json::json!({"realm": "corp", "displayName": "moved"}),
            )
            .unwrap();
            assert_eq!(
                replace_group_record(&state, &group.id, explicit, expected, None)
                    .await
                    .unwrap_err()
                    .status_code(),
                400
            );
            let stored = repo.get_scim_group(&group.id).await.unwrap().unwrap();
            assert_eq!(stored.realm_id, "other");
            assert_eq!(stored.display_name, before_group.display_name);
            let version = crate::response::scim_group_version(&stored, GROUP_LOCATION);
            let expected = if via_bulk {
                check_group_preconditions(&state, &group.id, None, Some(&version), "/scim/v2")
                    .await
                    .unwrap()
            } else {
                let mut headers = HeaderMap::new();
                headers.insert(IF_MATCH, HeaderValue::from_str(&version).unwrap());
                Condition::from_headers("other".to_string(), &headers, GROUP_LOCATION).unwrap()
            };
            let omitted = serde_json::from_value::<super::super::CreateGroup>(
                serde_json::json!({"displayName": "kept"}),
            )
            .unwrap();
            assert!(omitted.realm.is_none());
            let kept = replace_group_record(&state, &group.id, omitted, expected, None)
                .await
                .unwrap();
            assert_eq!(kept.realm_id, "other");
            assert_eq!(kept.display_name, "kept");
        }
        // Scoped context stays authoritative over an explicit body realm.
        {
            let current = repo.get_scim_user(&user.id).await.unwrap().unwrap();
            let expected = check_user_preconditions(
                &state,
                &user.id,
                Some("other"),
                Some(&crate::response::scim_user_version(
                    &current,
                    None,
                    USER_LOCATION,
                )),
                "/scim/v2",
            )
            .await
            .unwrap();
            let mut req = super::super::parse_create_user(
                serde_json::json!({"realm": "corp", "userName": "ctx"}),
            )
            .unwrap();
            req.realm = Some("other".to_string());
            let kept = replace_user_record(&state, &user.id, req, expected, None)
                .await
                .unwrap();
            assert_eq!(kept.realm_id, "other");
            assert_eq!(kept.user_name, "ctx");
            let current = repo.get_scim_group(&group.id).await.unwrap().unwrap();
            let expected = check_group_preconditions(
                &state,
                &group.id,
                Some("other"),
                Some(&crate::response::scim_group_version(
                    &current,
                    GROUP_LOCATION,
                )),
                "/scim/v2",
            )
            .await
            .unwrap();
            let mut req = serde_json::from_value::<super::super::CreateGroup>(
                serde_json::json!({"realm": "corp", "displayName": "ctx"}),
            )
            .unwrap();
            req.realm = Some("other".to_string());
            let kept = replace_group_record(&state, &group.id, req, expected, None)
                .await
                .unwrap();
            assert_eq!(kept.realm_id, "other");
            assert_eq!(kept.display_name, "ctx");
        }
        drop(state);
        close_repository_for_cleanup(repo).await;
        std::fs::remove_dir_all(dir).unwrap();
    }
}

// Capture the request's successful visibility check, then replace the ID before
// mutation. This is an artificial interleaving, not a claim about generated IDs.
async fn exercise_unconditional_realms(
    state: &SharedState<AnyRepository>,
    user: &ScimUser,
    group: &ScimGroup,
) {
    use crate::inbound::write::{Condition, checked_resource};
    let repo = &state.repo;
    repo.create_realm(
        &TenantId::from("tenant"),
        &RealmId::from("replacement"),
        "https://replacement.example.com",
        None,
    )
    .await
    .unwrap();
    for same_realm in [false, true] {
        for operation in ["put", "patch", "noop", "soft_delete", "hard_delete"] {
            let headers = axum::http::HeaderMap::new();
            let checked_user = checked_resource(
                repo.get_scim_user(&user.id).await,
                Some(&user.realm_id),
                Some(&headers),
                |u| &u.realm_id,
                |user| crate::response::scim_user_version(user, None, USER_LOCATION),
            )
            .unwrap();
            let checked_group = checked_resource(
                repo.get_scim_group(&group.id).await,
                None,
                Some(&headers),
                |g| &g.realm_id,
                |group| crate::response::scim_group_version(group, GROUP_LOCATION),
            )
            .unwrap();
            let uc =
                Condition::from_headers(checked_user.realm_id.clone(), &headers, USER_LOCATION)
                    .unwrap();
            let gc =
                Condition::from_headers(checked_group.realm_id.clone(), &headers, GROUP_LOCATION)
                    .unwrap();
            assert!(uc.is_none() && gc.is_none());
            repo.delete_scim_user(&user.id, None).await.unwrap();
            repo.delete_scim_group(&group.id, None).await.unwrap();
            let mut replacement_user = user.clone();
            let mut replacement_group = group.clone();
            if !same_realm {
                replacement_user.realm_id = "replacement".into();
                replacement_group.realm_id = "replacement".into();
            }
            replacement_user.name_json = serde_json::json!({"familyName": "latest"});
            replacement_group.members_json = serde_json::json!([{"value": "latest"}]);
            repo.create_scim_user(&replacement_user).await.unwrap();
            repo.create_scim_group(&replacement_group).await.unwrap();
            let realm = Some(checked_user.realm_id.as_str());
            let ur = match operation {
                "put" => replace_user_record(
                    state,
                    &user.id,
                    super::super::parse_create_user(serde_json::json!({
                        "realm": "corp", "userName": "requested"
                    }))
                    .unwrap(),
                    uc,
                    realm,
                )
                .await
                .map(|_| ()),
                "patch" => {
                    patch_user_record(state, &user.id, patch("userName", "requested"), uc, realm)
                        .await
                        .map(|_| ())
                }
                "noop" => patch_user_record(state, &user.id, remove_missing("emails"), uc, realm)
                    .await
                    .map(|_| ()),
                _ => {
                    delete_user_record(state, &user.id, operation == "hard_delete", uc, realm).await
                }
            };
            let realm = Some(checked_group.realm_id.as_str());
            let gr = match operation {
                "put" => replace_group_record(
                    state,
                    &group.id,
                    serde_json::from_value(serde_json::json!({
                        "realm": "corp", "displayName": "requested"
                    }))
                    .unwrap(),
                    gc,
                    realm,
                )
                .await
                .map(|_| ()),
                "patch" => patch_group_record(
                    state,
                    &group.id,
                    patch("displayName", "requested"),
                    gc,
                    realm,
                )
                .await
                .map(|_| ()),
                "noop" => {
                    patch_group_record(state, &group.id, remove_missing("members"), gc, realm)
                        .await
                        .map(|_| ())
                }
                _ => delete_group_record(state, &group.id, gc, realm).await,
            };
            if same_realm {
                ur.unwrap();
                gr.unwrap();
                let stored = repo.get_scim_user(&user.id).await.unwrap();
                if operation == "hard_delete" {
                    assert!(stored.is_none());
                } else {
                    let stored = stored.unwrap();
                    assert_eq!(stored.name_json, replacement_user.name_json);
                    assert_eq!(stored.active, operation != "soft_delete");
                    if operation == "noop" {
                        assert_eq!(stored, replacement_user);
                    } else if operation != "soft_delete" {
                        assert_eq!(stored.user_name, "requested");
                    }
                }
                let stored = repo.get_scim_group(&group.id).await.unwrap();
                if matches!(operation, "put" | "patch" | "noop") {
                    let stored = stored.unwrap();
                    if operation == "noop" {
                        assert_eq!(stored, replacement_group);
                    } else {
                        assert_eq!(stored.display_name, "requested");
                        assert_eq!(stored.members_json, replacement_group.members_json);
                    }
                } else {
                    assert!(stored.is_none());
                }
            } else {
                // Unconditional hard deletes retain their idempotent no-op result.
                if operation == "hard_delete" {
                    ur.unwrap();
                } else {
                    assert_eq!(ur.unwrap_err().status_code(), 404);
                }
                if matches!(operation, "put" | "patch" | "noop") {
                    assert_eq!(gr.unwrap_err().status_code(), 404);
                } else {
                    gr.unwrap();
                }
                assert_eq!(
                    serde_json::to_value(repo.get_scim_user(&user.id).await.unwrap()).unwrap(),
                    serde_json::to_value(Some(&replacement_user)).unwrap()
                );
                assert_eq!(
                    serde_json::to_value(repo.get_scim_group(&group.id).await.unwrap()).unwrap(),
                    serde_json::to_value(Some(&replacement_group)).unwrap()
                );
            }
            repo.delete_scim_user(&user.id, None).await.unwrap();
            repo.delete_scim_group(&group.id, None).await.unwrap();
            repo.create_scim_user(user).await.unwrap();
            repo.create_scim_group(group).await.unwrap();
        }
    }
}

#[tokio::test]
async fn missing_row_after_unconditional_mutation_returns_scim_not_found() {
    use http_body_util::BodyExt;

    for resource in ["scim user", "scim group"] {
        let error =
            crate::inbound::write::resolve_mutation::<()>(None, None, false, resource).unwrap_err();
        let response = error.into_response();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            body["schemas"],
            serde_json::json!(["urn:ietf:params:scim:api:messages:2.0:Error"])
        );
        assert_eq!(body["status"], "404");
        assert_eq!(body["detail"], "SCIM resource not found");
    }

    let conditional =
        crate::inbound::write::resolve_mutation::<()>(None, None, true, "scim user").unwrap_err();
    assert_eq!(conditional.status_code(), 412);
    assert_eq!(
        conditional.into_response().status(),
        StatusCode::PRECONDITION_FAILED
    );
}

#[test]
fn condition_rejects_non_text_if_match_instead_of_dropping_it() {
    use crate::inbound::write::Condition;
    use axum::http::{HeaderMap, HeaderValue, header::IF_MATCH};
    let mut headers = HeaderMap::new();
    assert!(
        Condition::from_headers("corp".into(), &headers, USER_LOCATION)
            .unwrap()
            .is_none()
    );
    headers.insert(IF_MATCH, HeaderValue::from_bytes(b"\xff").unwrap());
    assert!(matches!(
        Condition::from_headers("corp".into(), &headers, USER_LOCATION),
        Err(WriteError::PreconditionFailed)
    ));
}

#[test]
fn split_if_match_field_lines_keep_every_candidate() {
    use crate::inbound::write::Condition;
    use axum::http::{HeaderMap, HeaderValue, header::IF_MATCH};

    let user = ScimUser {
        id: "user".into(),
        realm_id: "corp".into(),
        external_id: None,
        user_name: "alice".into(),
        name_json: serde_json::json!({}),
        emails_json: serde_json::json!([]),
        enterprise_json: serde_json::json!({}),
        custom_attributes: Default::default(),
        directory_provider_id: None,
        deprovisioned_at: None,
        active: true,
    };
    let version = crate::response::scim_user_version(&user, None, USER_LOCATION);

    let mut headers = HeaderMap::new();
    headers.append(IF_MATCH, HeaderValue::from_static("\"stale\""));
    headers.append(IF_MATCH, HeaderValue::from_str(&version).unwrap());
    assert!(crate::response::check_if_match(&headers, &version).is_ok());
    let condition = Condition::from_headers("corp".into(), &headers, USER_LOCATION)
        .unwrap()
        .unwrap();
    assert!(
        condition.matches_user(&user, |location| crate::response::scim_user_version(
            &user, None, location
        ))
    );

    let mut stale = HeaderMap::new();
    stale.append(IF_MATCH, HeaderValue::from_static("\"one\""));
    stale.append(IF_MATCH, HeaderValue::from_static("\"two\""));
    assert!(crate::response::check_if_match(&stale, &version).is_err());
    let condition = Condition::from_headers("corp".into(), &stale, USER_LOCATION)
        .unwrap()
        .unwrap();
    assert!(
        !condition.matches_user(&user, |location| crate::response::scim_user_version(
            &user, None, location
        ))
    );

    let mut bad = HeaderMap::new();
    bad.append(IF_MATCH, HeaderValue::from_str(&version).unwrap());
    bad.append(IF_MATCH, HeaderValue::from_bytes(b"\xff").unwrap());
    assert_eq!(
        crate::response::check_if_match(&bad, &version),
        Err("invalid If-Match header")
    );
    assert!(matches!(
        Condition::from_headers("corp".into(), &bad, USER_LOCATION),
        Err(WriteError::PreconditionFailed)
    ));
}
