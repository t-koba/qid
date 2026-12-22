use super::create_conflict::scim_group;
use super::*;

#[tokio::test]
async fn group_external_id_survives_create_update_mutate_and_reopen() {
    for sql in [false, true] {
        let dir = std::env::temp_dir().join(format!("qid-group-external-{}", ulid::Ulid::new()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(if sql { "store.db" } else { "store.json" });
        let url = if sql {
            format!("sqlite:{}", path.display())
        } else {
            path.to_str().unwrap().into()
        };
        let repo = AnyRepository::connect(&url).await.unwrap();
        repo.create_realm(&"tenant".into(), &"corp".into(), "https://id.example", None)
            .await
            .unwrap();
        let mut group = scim_group("group", "corp", "Team");
        group.external_id = Some("source-id".into());
        repo.create_scim_group(&group).await.unwrap();
        assert_eq!(
            repo.get_scim_group(&group.id)
                .await
                .unwrap()
                .unwrap()
                .external_id,
            group.external_id
        );
        // externalId is not unique, even within one realm.
        let mut duplicate = group.clone();
        duplicate.id = "duplicate".into();
        duplicate.display_name = "Other team".into();
        repo.create_scim_group(&duplicate).await.unwrap();
        group.external_id = Some("updated-id".into());
        repo.update_scim_group(&group).await.unwrap();
        assert_eq!(
            repo.get_scim_group(&group.id)
                .await
                .unwrap()
                .unwrap()
                .external_id,
            group.external_id
        );
        repo.mutate_scim_group(
            &group.id,
            Box::new(|current| {
                let mut replacement = current.clone();
                replacement.external_id = Some("mutated-id".into());
                Ok(ScimMutation::Replace(replacement))
            }),
        )
        .await
        .unwrap()
        .unwrap();
        repo.create_scim_group(&scim_group("legacy", "corp", "Legacy"))
            .await
            .unwrap();
        match repo {
            AnyRepository::Sql(repo) => repo.close().await,
            AnyRepository::File(repo) => {
                repo.flush().await.unwrap();
                drop(repo);
            }
        }
        if !sql {
            // Recreate an unversioned legacy record and load it only through
            // the explicit conversion path.
            let current: serde_json::Value =
                serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
            let mut legacy = current["store"].clone();
            legacy["scim_groups"]["legacy"]
                .as_object_mut()
                .unwrap()
                .remove("external_id");
            let legacy_path = dir.join("legacy.json");
            std::fs::write(&legacy_path, serde_json::to_vec(&legacy).unwrap()).unwrap();
            std::fs::remove_file(&path).unwrap();
            qid_storage::migrate_legacy_file_store(&legacy_path, &path).unwrap();
        }
        let repo = AnyRepository::connect(&url).await.unwrap();
        assert_eq!(
            repo.get_scim_group("legacy")
                .await
                .unwrap()
                .unwrap()
                .external_id,
            None
        );
        assert_eq!(
            repo.list_scim_groups(&"corp".into())
                .await
                .unwrap()
                .into_iter()
                .find(|g| g.id == "group")
                .unwrap()
                .external_id
                .as_deref(),
            Some("mutated-id")
        );
        repo.mutate_scim_group(
            "group",
            Box::new(|current| {
                let mut replacement = current.clone();
                replacement.external_id = None;
                Ok(ScimMutation::Replace(replacement))
            }),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(
            repo.get_scim_group("group")
                .await
                .unwrap()
                .unwrap()
                .external_id,
            None
        );
        match repo {
            AnyRepository::Sql(repo) => repo.close().await,
            AnyRepository::File(repo) => {
                repo.flush().await.unwrap();
                drop(repo);
            }
        }
        std::fs::remove_dir_all(dir).unwrap();
    }
}
