use super::support::*;

fn scim_user(id: &str, realm: &str) -> qid_core::models::ScimUser {
    qid_core::models::ScimUser {
        id: id.into(),
        realm_id: realm.into(),
        user_name: id.into(),
        external_id: None,
        name_json: serde_json::json!({}),
        emails_json: serde_json::json!([]),
        enterprise_json: serde_json::json!({}),
        custom_attributes: Default::default(),
        directory_provider_id: None,
        deprovisioned_at: None,
        active: true,
    }
}

fn scim_group(id: &str, realm: &str) -> qid_core::models::ScimGroup {
    qid_core::models::ScimGroup {
        id: id.into(),
        realm_id: realm.into(),
        display_name: id.into(),
        external_id: None,
        members_json: serde_json::json!([]),
    }
}

async fn get_status(app: &Router, uri: &str) -> StatusCode {
    app.clone()
        .oneshot(Request::get(uri).body(Body::empty()).unwrap())
        .await
        .unwrap()
        .status()
}

async fn seed_realms(repo: &impl Repository) {
    for realm in ["corp", "other"] {
        repo.create_realm(
            &"tenant".into(),
            &realm.into(),
            &format!("https://{realm}.example.com"),
            None,
        )
        .await
        .unwrap();
    }
}

macro_rules! both_backends {
    ($run:ident) => {{
        let (app, repo, path) = setup_with_store().await;
        $run(&app, repo.as_ref()).await;
        drop(app);
        drop(repo);
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
        let db = SqliteTestDb::setup().await;
        let app = test_app(db.repo.clone());
        $run(&app, db.repo.as_ref()).await;
        drop(app);
        db.cleanup().await;
    }};
}

mod custom_filters;
mod filter_sort;
mod pages;
mod sorting;
mod tests;
